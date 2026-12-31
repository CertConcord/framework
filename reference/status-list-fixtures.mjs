import { X509Certificate } from 'node:crypto';
import { createServer } from 'node:http';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import {
  issueIACA,
  issueMdocCertificate,
  MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
} from './mdoc-pki.mjs';
import { MDOC_CONFIG, annexCPresent, issueMdoc } from './mdoc.mjs';
import { decodeJWS, dpopProof, issueSDJWT, publicJWK, signJWS, thumbprint } from './jose.mjs';
import { createCSR, verifyCSR } from './enrollment.mjs';
import { assessKeyAttestation } from './key-attestation.mjs';
import { CredentialLog } from './credential-log.mjs';
import { TlogMirror } from './transparency.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import {
  CredentialIssuer,
  PresentationVerifier,
  walletMdocPresentation,
  walletPresentation,
  CONFIG_ID,
  VC_TYPE,
} from './openid.mjs';
import { AnnexCVerifier } from './annex-verifier.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { PersonalMdocCA } from './signer-mdoc.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { createProtocolHandler } from './http.mjs';
import { listenLoopback } from './example-network.mjs';

const PRE_AUTH = 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
  clientID = 'https://wallet.example',
  profileID = 'CERTCONCORD-PERSON-SIGN-v1';

/** Synthetic keys and an ML-DSA-65 issuer certificate for one credential issuer. */
export function issuerIdentity() {
  const rootKey = c.generate('ml-dsa-65'),
    root = issueIACA({
      publicKey: rootKey.publicKey,
      privateKey: rootKey.privateKey,
      subject: p.name('Synthetic status list IACA'),
      serial: 1,
      issuerAltName: 'https://synthetic.example',
      crlURL: 'https://synthetic.example/crl',
    }),
    key = c.generate('ml-dsa-65');
  return {
    ...key,
    certificate: issueMdocCertificate({
      publicKey: key.publicKey,
      subject: p.name('Synthetic status list issuer'),
      serial: 2,
      issuerCertificate: root,
      issuerKey: rootKey.privateKey,
      certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    }),
    roots: [new X509Certificate(root)],
  };
}

/** The wallet side of one pre-authorized grant, driven through the public issuer methods. */
export function redeem(issuer, wallet, offer, { configurationID, holder }) {
  const url = issuer.issuer,
    dpop = (path, accessToken) =>
      dpopProof(wallet.dpop.privateKey, { method: 'POST', url: url + path, accessToken }),
    access = issuer.token(
      {
        client_id: clientID,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: signJWS(
          {
            iss: clientID,
            sub: clientID,
            aud: url,
            iat: c.now(),
            exp: c.now() + 60,
            jti: c.b64u(c.random()),
          },
          wallet.client.privateKey,
          { typ: 'JWT' },
        ),
        grant_type: PRE_AUTH,
        'pre-authorized_code': offer.grants[PRE_AUTH]['pre-authorized_code'],
      },
      { dpop: dpop('/token') },
    ).access_token;
  // Each call is one credential request with a fresh nonce and proof. `target` selects another
  // instance of the same issuer.
  return (target = issuer) =>
    target.credential(
      {
        credential_configuration_id: configurationID,
        proofs: {
          jwt: [
            signJWS(
              { iss: clientID, aud: url, iat: c.now(), nonce: target.nonce().c_nonce },
              holder.privateKey,
              { typ: 'openid4vci-proof+jwt', jwk: publicJWK(holder.publicKey) },
            ),
          ],
        },
      },
      { authorization: 'DPoP ' + access, dpop: dpop('/credential', access) },
    ).credentials[0];
}

export function walletIdentity() {
  const client = c.generate('ml-dsa-65');
  return {
    client,
    dpop: c.generate('ml-dsa-65'),
    clients: new Map([
      [clientID, { publicKey: client.publicKey, redirectURIs: [clientID + '/return'] }],
    ]),
  };
}

/** Marks every index of a list as allocated except `free`. */
export function fillList(journal, uri, { size, free = [] }) {
  const row = journal.get('status-list', uri);
  journal.put(
    'status-list',
    uri,
    {
      bytes: row?.value.bytes ?? Buffer.alloc(size),
      used: Array.from({ length: size * 8 }, (_, i) => i).filter((i) => !free.includes(i)),
    },
    row?.revision ?? -1,
  );
}

/** A CredentialIssuer that issues to a fresh ML-DSA-65 holder on each call of `issue`. */
export function openIDIssuerFixture({ issuer: url, journal = new Journal(), ...options }) {
  const identity = issuerIdentity(),
    wallet = walletIdentity(),
    issuer = new CredentialIssuer({
      issuer: url,
      journal,
      privateKey: identity.privateKey,
      certificate: identity.certificate,
      clients: wallet.clients,
      ...options,
    });
  return {
    identity,
    wallet,
    journal,
    issuer,
    issue(configurationID, claims = { qualification: 'SYNTHETIC' }) {
      const holder = c.generate('ml-dsa-65'),
        offer = issuer.offer({
          configurationID,
          claims,
          subjectID: 'synthetic-subject',
          preAuthorized: true,
        });
      return { holder, ...redeem(issuer, wallet, offer, { configurationID, holder })() };
    },
  };
}

/**
 * A PersonalMdocCA with its own credential log and three mirrors. The device-binding registry is
 * a synthetic map; every other component is the reference implementation.
 */
export function personalMdocFixture({
  issuer: url = 'https://issuer.example',
  journal = new Journal(),
  logJournal = new Journal(),
  keyBindings,
  ...options
} = {}) {
  const identity = issuerIdentity(),
    wallet = walletIdentity(),
    trustDomainID = c.random(),
    policyHash = c.random(64),
    control = (serial) => {
      const key = c.generate('ml-dsa-87'),
        label = p.name('Synthetic status list authority ' + serial);
      return {
        ...key,
        certificate: p.issueCertificate(
          {
            publicKey: key.publicKey,
            subject: label,
            issuer: label,
            serial,
            profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
          },
          key.privateKey,
        ),
      };
    },
    ra = control(3),
    seal = control(4),
    log = {
      ...c.generate('ml-dsa-87'),
      name: 'synthetic.example/status-list-log',
      scheme: 'mldsa87-log',
    },
    members = [0, 1, 2].map((i) => ({
      ...c.generate('ml-dsa-87'),
      name: 'synthetic-status-mirror-' + i,
      operatorID: 'synthetic-status-operator-' + i,
      scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
    })),
    mirrorJournals = members.map(() => new Journal()),
    mirrors = members.map((signer, i) => ({
      operatorID: signer.operatorID,
      service: new TlogMirror({
        journal: mirrorJournals[i],
        signer,
        logs: new Map([[log.name, log]]),
      }),
    })),
    network = { available: true },
    raw = (publicKey, role) => ({
      mode: 'RAW_KEY',
      publicKeyDER: c.spki(publicKey),
      knownAt: c.now() - 60,
      validFrom: c.now() - 60,
      validUntil: c.now() + 86400,
      roles: [role],
    }),
    authorityResolver = exampleAuthorityResolver({
      trustDomainID,
      authorities: [
        { certificate: ra.certificate, roles: ['REGISTRATION_AUTHORITY'] },
        { certificate: identity.certificate, roles: ['ISSUER', 'STATUS_AUTHORITY'] },
        { certificate: seal.certificate, roles: ['DOCUMENT_SEAL'] },
        raw(log.publicKey, 'TRANSPARENCY_LOG'),
        ...members.map((member) => raw(member.publicKey, 'MIRROR')),
      ],
    }),
    issuanceScope = {
      trustDomainID,
      issuerID: url,
      issuerKeyID: c.keyID(identity.publicKey),
      representation: 'MDOC',
    },
    registered = new Map(),
    bindings = {
      active: (id) => {
        const binding = registered.get(typeof id === 'string' ? id : c.b64u(id));
        c.requireThat(binding, 'DEVICE_BINDING_INACTIVE');
        return binding;
      },
      qualificationClaims: (id, { qualification }) => ({
        qualification,
        device_binding_id: c.b64u(id),
        binding_epoch: 0,
      }),
      authorizeCredential: ({ offer, holderJWK }) =>
        c.requireThat(
          thumbprint(holderJWK) ===
            bindings.active(offer.claims.device_binding_id).holderThumbprint,
          'CREDENTIAL_DEVICE_BINDING',
        ),
    },
    credentialLogTrust = { log, members, threshold: 2 },
    // Another instance of the same issuer over other journal connections.
    instance = (state = journal, logState = logJournal) =>
      new PersonalMdocCA({
        issuer: url,
        journal: state,
        privateKey: identity.privateKey,
        certificate: identity.certificate,
        clients: wallet.clients,
        bindings,
        raCertificate: ra.certificate,
        sealCertificate: seal.certificate,
        sealKey: seal.privateKey,
        credentialLog: new CredentialLog({
          journal: logState,
          log,
          mirrors: mirrors.map(({ operatorID, service }) => ({
            operatorID,
            get service() {
              if (!network.available) throw Error('mirror unavailable');
              return service;
            },
          })),
        }),
        credentialLogTrust,
        keyBindings,
        issuanceScope,
        authorityResolver,
        ...options,
      }),
    issuer = instance();
  // One approved registration. The returned function performs one credential request.
  const grant = () => {
    const holder = c.generate('ml-dsa-65'),
      documentKey = c.generate('ml-dsa-87'),
      csr = createCSR({ ...documentKey, subject: p.name('Synthetic registered subject') }),
      keyAdmission = assessKeyAttestation(undefined, {
        holderPublicKey: holder.publicKey,
        challenge: c.b64u(c.random()),
        allowUnattested: true,
      }),
      binding = {
        bindingID: c.random(),
        trustDomainID,
        subjectID: c.random(),
        policyHash,
        documentKeyID: c.keyID(documentKey.publicKey),
        holderSPKI: c.spki(holder.publicKey),
        holderThumbprint: thumbprint(publicJWK(holder.publicKey)),
        profileID,
        keyAdmission,
        expiresAt: c.now() + 3600,
      };
    registered.set(c.b64u(binding.bindingID), binding);
    const rar = p.signCMS(
        {
          certificate: ra.certificate,
          content: c.D('RegistrationAuthorization', {
            schemaVersion: 2,
            requestID: c.random(),
            subjectID: binding.subjectID,
            profileID,
            policyHash,
            identityEvidenceHash: c.random(64),
            issuanceScope,
            spkiHash: c.sha512(c.spki(documentKey.publicKey)),
            csrHash: c.sha512(csr),
            possessionMode: verifyCSR(csr).possessionMode,
            issuedAt: c.now(),
            expiresAt: c.now() + 120,
            trustDomainID,
            audience: url,
            credentialFormat: 'mso_mdoc',
            identityAssurance: 'SYNTHETIC',
          }),
        },
        ra.privateKey,
      ),
      offer = issuer.offer({ csr, rar, bindingID: binding.bindingID, preAuthorized: true }),
      request = redeem(issuer, wallet, offer, { configurationID: MDOC_CONFIG, holder });
    return Object.assign(request, { reservationKey: c.b64u(c.sha512(rar)), holder });
  };
  return {
    identity,
    wallet,
    journal,
    logJournal,
    issuer,
    instance,
    grant,
    network,
    // Relying-party trust for one issued credential, without a status token or list URI.
    trust: (issued) => ({
      issuanceScope,
      authorityResolver,
      issuerCertificate: identity.certificate,
      issuerPublicKey: identity.publicKey,
      issuerRoots: identity.roots,
      sealCertificate: seal.certificate,
      raCertificate: ra.certificate,
      trustDomainID,
      policyHash,
      credentialLogTrust,
      seal: c.unb64u(issued.certconcord_credential_seal),
    }),
    close() {
      for (const each of [journal, logJournal, ...mirrorJournals]) each.close();
    },
  };
}
/**
 * OpenID4VP and ISO 18013-7 Annex C verifiers with one registered issuer. `entry` overrides the
 * status members of the registry entry. Each `present` function runs one complete exchange.
 */
export function presentationFixture({ issuer, identity, journal }, entry) {
  const origin = 'https://verifier.example',
    rootKey = c.generate('ec', { classicalException: ISO_18013_IDENTITY }),
    root = issueIACA({
      publicKey: rootKey.publicKey,
      privateKey: rootKey.privateKey,
      subject: p.name('Synthetic reader IACA'),
      serial: 1,
      issuerAltName: 'https://synthetic.example',
      crlURL: 'https://synthetic.example/crl',
    }),
    readerKey = c.generate('ec', { classicalException: ISO_18013_IDENTITY }),
    readerCertificate = issueMdocCertificate({
      publicKey: readerKey.publicKey,
      subject: p.name('Synthetic reader'),
      serial: 2,
      issuerCertificate: root,
      issuerKey: rootKey.privateKey,
      reader: true,
      certificateProfile: 'ISO_MDOC',
    }),
    readerRoots = [new X509Certificate(root)],
    options = {
      journal,
      privateKey: readerKey.privateKey,
      certificate: readerCertificate,
      trustRoots: identity.roots,
      issuerRegistry: new Map([
        [
          issuer.issuer,
          {
            publicKey: identity.publicKey,
            certificate: identity.certificate,
            certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
            statusURI: issuer.issuer + '/status/1',
            fetchStatus: async (uri) => issuer.status.token(uri),
            ...entry,
          },
        ],
      ]),
    },
    openid4vp = new PresentationVerifier({ ...options, baseURL: origin }),
    annexC = new AnnexCVerifier(options),
    sessionID = 'synthetic-session-1';
  return {
    openid4vp,
    annexC,
    present: {
      async 'dc+sd-jwt'(issued, { activationHash, ...rest } = {}) {
        const request = openid4vp.request({ sessionID, activationHash, format: 'dc+sd-jwt' }),
          { response } = walletPresentation(request.signed, {
            credential: issued.credential,
            holderKey: issued.holder.privateKey,
            verifierRoots: readerRoots,
            expectedResponseOrigin: origin,
            approveTransaction: () => true,
          });
        return openid4vp.response(request.id, response, rest);
      },
      async mso_mdoc(issued, { activationHash, ...rest } = {}) {
        const request = openid4vp.request({ sessionID, activationHash }),
          { response } = await walletMdocPresentation(request.signed, {
            credential: issued.credential,
            holderKey: issued.holder.privateKey,
            verifierRoots: readerRoots,
            expectedResponseOrigin: origin,
            approveTransaction: async () => true,
          });
        return openid4vp.response(request.id, response, rest);
      },
      async 'annex-c'(issued, { activationHash = c.random(64), ...rest } = {}) {
        const { id, request } = annexC.request({
            sessionID,
            origin,
            issuerID: issuer.issuer,
            activationHash,
            displayText: 'Synthetic activation',
            claims: ['qualification'],
          }),
          response = await annexCPresent(request, {
            origin,
            credential: c.unb64u(issued.credential),
            holderKey: issued.holder.privateKey,
            readerPublicKey: readerKey.publicKey,
            readerCertificate,
            approveTransaction: async () => true,
          });
        return annexC.response(id, response, { sessionID, origin, ...rest });
      },
    },
    configuration: { 'dc+sd-jwt': CONFIG_ID, mso_mdoc: MDOC_CONFIG, 'annex-c': MDOC_CONFIG },
  };
}

/**
 * One credential received by the reference wallet from a loopback issuer. `prepare` gets the
 * issuer fixture before the offer is made.
 */
export async function receiveWithWallet(configurationID, prepare = () => {}) {
  let handler;
  const server = createServer((req, res) => handler(req, res));
  await listenLoopback(server);
  const f = openIDIssuerFixture({ issuer: 'http://127.0.0.1:' + server.address().port });
  try {
    prepare(f);
    handler = createProtocolHandler({ issuer: f.issuer });
    const wallet = new OpenIDWallet({
      issuer: f.issuer.issuer,
      clientID,
      clientKey: f.wallet.client.privateKey,
      dpopKey: f.wallet.dpop.privateKey,
      holderKey: c.generate('ml-dsa-65').privateKey,
      issuerCertificate: f.identity.certificate,
      issuerRoots: f.identity.roots,
      mdocCertificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
      allowLoopback: true,
    });
    return await wallet.preAuthorized(
      f.issuer.offer({
        configurationID,
        claims: { qualification: 'SYNTHETIC' },
        subjectID: 'synthetic-subject',
        preAuthorized: true,
      }),
      { configurationID },
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
    f.journal.close();
  }
}

export function uncheckedCredentialStatus({ issuer }, change) {
  issuer.mintCredential = ({ offer, holderJWK, status, configurationID }) => {
    if (configurationID === MDOC_CONFIG)
      return {
        credential: c.b64u(
          issueMdoc({
            claims: { ...offer.claims, issuer: issuer.issuer, status: change(status) },
            holderJWK,
            privateKey: issuer.privateKey,
            certificate: issuer.certificate,
            docType: issuer.mdocDocType,
            namespace: issuer.mdocNamespace,
          }),
        ),
      };
    const issued = issueSDJWT(
      {
        claims: offer.claims,
        issuer: issuer.issuer,
        holderJWK,
        status,
        vct: VC_TYPE,
      },
      issuer.privateKey,
      { x5c: [issuer.certificate.toString('base64')] },
    );
    const [jwt, ...disclosures] = issued.credential.split('~'),
      { header, payload } = decodeJWS(jwt),
      claims = JSON.parse(payload);
    claims.status = change(status);
    return { credential: [signJWS(claims, issuer.privateKey, header), ...disclosures].join('~') };
  };
}
