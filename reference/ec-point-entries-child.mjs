// One entry that turns received bytes into a public key, in its own process. It runs the entry twice,
// with the key of the fixture and with the replacement that the second argument names, and prints
// both results. The two inputs differ in this key, and in the signature and the hash over it. With
// 'its own signature' the signature is one that holds for the point at infinity. The names of
// `inspections` and `searches` give one line with everything that they return.
import { readFileSync } from 'node:fs';
import { X509Certificate, createECDH, createHash, createPublicKey } from 'node:crypto';
import { mock } from 'node:test';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { ACMEClient } from './acme.mjs';
import { activationEvidenceCommitment, verifyActivationEvidence } from './activation-evidence.mjs';
import { inspectRFC3161Token } from './ades-cms.mjs';
import { createERS, verifyERS, verifyERSPreservation } from './archive.mjs';
import { androidFixture } from './attestation-fixtures.mjs';
import * as cades from './cades.mjs';
import * as cadesFixtures from './cades-fixtures.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { protectCMP, verifyCMP } from './cmp.mjs';
import { decode, encode } from './cose.mjs';
import { derToP1363 } from './ecdsa.mjs';
import { createCSR, verifyCSR } from './enrollment.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { importPublicJWK, publicJWK } from './jose.mjs';
import { assessKeyAttestation, attestationPathReason, verifiedChain } from './key-attestation.mjs';
import { runDemo } from './demo.mjs';
import { createEvidencePackage } from './evidence-plan.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { inspectIssuerSigned, issueMdoc, verifyIssuerSigned } from './mdoc.mjs';
import { withIssuerCertificate } from './mdoc-issuer-fixtures.mjs';
import { issueIACA, issueMdocCertificate, validateMdocCertificate } from './mdoc-pki.mjs';
import { MDOC_SIGNING_V3_PROFILE, evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { verifyX5C } from './openid.mjs';
import { evaluateOrganizationRequest } from './organization-delegation-evidence.mjs';
import {
  createOrganizationFixture,
  emptyOrganizationState,
} from './organization-delegation-fixtures.mjs';
import * as pades from './pades.mjs';
import * as padesFixtures from './pades-fixtures.mjs';
import { issueCRL, issueOCSP, ocspRequest, verifyCRL, verifyOCSP } from './revocation.mjs';
import { createVerifier } from './sdk/index.mjs';
import { PASSKEY_SIGN_PROFILE } from './raw-signing.mjs';
import { DEVICE_SIGN_PROFILE, prepareMdocDocument, verifyMdocDocument } from './signer-mdoc.mjs';
import { snapshotTrust } from './sdk/trust-snapshot.mjs';
import { readControl } from './state.mjs';
import { issuerIdentity } from './status-list-fixtures.mjs';
import { timestampRequest, verifyTimestampToken } from './timestamp.mjs';
import { classicalTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { SIGNING_NAMESPACE, issueIssuerSigned } from './vendor/mdoc-signing/base.mjs';
import { cosePublicKey, verifyRegistration } from './webauthn.mjs';
import { packedAttestations } from './webauthn-packed-fixtures.mjs';

const { der, seq, set, oid, octet, bit, integer, parseDER } = c,
  vector = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url))),
  hex = (value) => Buffer.from(value, 'hex');

const curves = {
  'P-256': '1.2.840.10045.3.1.7',
  'P-384': '1.3.132.0.34',
  'P-521': '1.3.132.0.35',
  secp256k1: '1.3.132.0.10',
};
const [, , selected, variant = 'P-256'] = process.argv,
  ownSignature = variant === 'its own signature',
  curve = ownSignature ? 'P-256' : variant;
// The encoding of the point at infinity is one zero octet.
const replacementAlgorithm = seq(oid('1.2.840.10045.2.1'), oid(curves[curve])),
  replacement = seq(replacementAlgorithm, bit(Buffer.alloc(1)));

const nativeKey = (key) => createPublicKey({ key, format: 'der', type: 'spki' });
/**
 * An ECDSA signature with SHA-256 for the point at infinity on P-256. The term with the public key
 * then falls away, so r is the first coordinate of e * G and s is 1, and no private key is needed.
 */
function signatureForInfinity(message) {
  const order = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
    octets = (value) => Buffer.from(value.toString(16).padStart(64, '0'), 'hex'),
    number = (value) => BigInt('0x' + value.toString('hex')),
    ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(octets(number(c.sha256(message)) % order));
  return seq(integer(number(ecdh.getPublicKey().subarray(1, 33)) % order), integer(1));
}
/** The signature of the holder of the replaced key. */
const signReplaced = (message, privateKey) =>
  ownSignature ? signatureForInfinity(message) : c.sign(message, privateKey);
/** The certificate with the replaced key, signed again when the key of its issuer is there. */
function certificate(raw, issuer) {
  const [tbs, algorithm, signature] = parseDER(raw).children,
    fields = tbs.children.map((node) => node.raw);
  fields[6] = replacement;
  const next = seq(...fields);
  return seq(next, algorithm.raw, issuer ? bit(c.sign(next, issuer.privateKey)) : signature.raw);
}
/** The same bytes with every occurrence of one value replaced by another of the same length. */
function exchanged(raw, from, to) {
  const result = Buffer.from(raw);
  for (let at = result.indexOf(from); at >= 0; at = result.indexOf(from, at + 1))
    to.copy(result, at);
  return result;
}
/** The CMS object with another signer certificate, which the signed attributes then name. */
function withSigner(cms, from, to, privateKey) {
  const view = cadesFixtures.cmsView(cms),
    signed = view.signed.map((node) =>
      [c.sha256, c.sha512].reduce((raw, hash) => exchanged(raw, hash(from), hash(to)), node.raw),
    );
  return cadesFixtures.rewriteCMS(cms, {
    certificates: view.certificates.map((node) => (c.equal(node.raw, from) ? to : node.raw)),
    signed,
    signature: signReplaced(set(...signed), privateKey),
  });
}
const timestampSigner = ({ tsa, root }, token) =>
  withSigner(token, tsa.der, certificate(tsa.der, root), tsa.privateKey);
const signatureTimestamp = '1.2.840.113549.1.9.16.2.14';
function withTimestamp(f, cms) {
  const [token] = cadesFixtures.unsignedValues(cms, signatureTimestamp);
  return cadesFixtures.replaceUnsigned(cms, signatureTimestamp, [timestampSigner(f, token)]);
}
const at = c.now(),
  classicalDeadlines = { 'ecdsa-p256': at + 3000 },
  authority = () => ({ ...classicalFixtureKey('ec'), name: p.name('Issuer') }),
  issued = (issuer, publicKey, options) =>
    p.issueCertificate(
      { publicKey, issuer: issuer.name, subject: p.name('Subject'), serial: 7, ...options },
      issuer.privateKey,
    );
/** A CRL or OCSP response is checked with the key of the certificate of its issuer. */
const issuerCertificate = (issuer) =>
  issued(issuer, issuer.publicKey, { subject: issuer.name, serial: 1, ca: true });
const good = () => ({
  status: 'GOOD',
  checkedAt: at,
  nextUpdate: at + 60,
  evidenceHash: Buffer.alloc(64, 1),
});

const withFixture = async (make, run) => {
  const f = make();
  try {
    return await run(f);
  } finally {
    f.close();
  }
};
const cadesEntry = (level, change) => (replace) =>
  withFixture(cadesFixtures.fixture, (f) => {
    const signed = f.baseCMS(cades),
      cms =
        level === 'B'
          ? signed
          : f.augment(cades, signed, 'T', { at: cadesFixtures.epoch + 20 }).cms;
    return cadesFixtures.decision(cades, f, replace ? change(f, cms) : cms, level);
  });
// A PAdES timestamp is the last signature of the file.
const padesEntry = (level, change) => (replace) =>
  withFixture(padesFixtures.padesFixture, async (f) => {
    const signed = await f.sign(pades),
      pdf =
        level === 'B'
          ? signed
          : (await f.augment(pades, signed, 'T', { at: cadesFixtures.epoch + 20 })).pdf;
    return padesFixtures.decision(
      pades,
      f,
      replace ? padesFixtures.replaceCMS(pdf, -1, (cms) => change(f, cms)) : pdf,
      level,
    );
  });
const documentSigner = (f, cms) =>
  withSigner(cms, f.signer.der, certificate(f.signer.der, f.root), f.signer.privateKey);
const additional = (f, cms) => {
  const other = f.certificate('Other', { issuer: f.root }).der;
  return cadesFixtures.rewriteCMS(cms, {
    certificates: [
      ...cadesFixtures.cmsView(cms).certificates.map((node) => node.raw),
      certificate(other, f.root),
    ],
  });
};

/** An external timestamp token, with the trust that the relying party has for it. */
function externalTimestamp(replace) {
  const tsa = classicalTimestampAuthority({ clock: () => at }),
    changed = replace ? certificate(tsa.certificate, tsa.root) : tsa.certificate;
  return {
    issue: (imprint, hashOID) => {
      const token = tsa.issue(imprint, hashOID);
      return replace ? withSigner(token, tsa.certificate, changed, tsa.key.privateKey) : token;
    },
    trust: { ...tsa.trust, signatureProfile: 'EXTERNAL-RFC3161', certificate: changed, at: at + 5 },
  };
}
function externalCMS(replace) {
  const root = authority(),
    signer = classicalFixtureKey('ec'),
    original = issued(root, signer.publicKey),
    content = Buffer.from('content'),
    signed = set(
      p.attribute(p.OID.contentType, oid(p.OID.data)),
      p.attribute(p.OID.messageDigest, octet(c.sha256(content))),
      p.attribute(p.OID.ess, seq(seq(seq(octet(c.sha256(original)))))),
    ),
    { issuer, serial } = p.parseCertificate(original),
    cms = seq(
      oid(p.OID.signed),
      der(
        0xa0,
        seq(
          integer(1),
          set(p.algID(p.OID.sha256)),
          seq(oid(p.OID.data)),
          der(0xa0, original),
          set(
            seq(
              integer(1),
              seq(issuer, integer(serial)),
              p.algID(p.OID.sha256),
              der(0xa0, parseDER(signed).value),
              seq(oid('1.2.840.10045.4.3.2')),
              octet(c.sign(signed, signer.privateKey)),
            ),
          ),
        ),
      ),
    );
  if (!replace) return { cms, content, certificate: original };
  const changed = certificate(original, root);
  return {
    cms: withSigner(cms, original, changed, signer.privateKey),
    content,
    certificate: changed,
  };
}
async function evidenceRecord(replace, verify) {
  const data = Buffer.from('archived'),
    { issue, trust } = externalTimestamp(replace),
    record = await createERS(data, { tsa: async (imprint, hashOID) => issue(imprint, hashOID) });
  return verify(record, data, trust);
}
function pathOf(replace, place) {
  const top = authority(),
    middle = { ...classicalFixtureKey('ec'), name: p.name('Intermediate') },
    leaf = issued(middle, classicalFixtureKey('ec').publicKey),
    intermediate = issued(top, middle.publicKey, { subject: middle.name, serial: 2, ca: true });
  // issueCertificate limits every CA to one below it, so the last certificate has the leaf only.
  if (place === 'leaf') {
    const direct = issued(top, classicalFixtureKey('ec').publicKey);
    return { x5c: [replace ? certificate(direct, top) : direct], root: issuerCertificate(top) };
  }
  return {
    x5c: replace
      ? [signedByReplaced(leaf, middle), certificate(intermediate, top)]
      : [leaf, intermediate],
    root: unlimited(issuerCertificate(top), top),
  };
}
function signedByReplaced(raw, issuer) {
  const [tbs, algorithm] = parseDER(raw).children;
  return seq(tbs.raw, algorithm.raw, bit(signReplaced(tbs.raw, issuer.privateKey)));
}
function unlimited(raw, issuer) {
  const [tbs, algorithm] = parseDER(raw).children,
    fields = tbs.children.map((node) => node.raw),
    list = parseDER(fields.at(-1)).children[0].children,
    ca = p.extension('2.5.29.19', seq(der(1, Buffer.from([255]))), true);
  fields[fields.length - 1] = der(
    0xa3,
    seq(...list.map((node) => (c.oidText(node.children[0]) === '2.5.29.19' ? ca : node.raw))),
  );
  const next = seq(...fields);
  return seq(next, algorithm.raw, bit(c.sign(next, issuer.privateKey)));
}
const x5cEntry = (place) => (replace) => {
  const { x5c, root } = pathOf(replace, place);
  return verifyX5C({ x5c: x5c.map((raw) => raw.toString('base64')) }, [new X509Certificate(root)], {
    at,
  });
};
const attestationPath = (place) => (replace) => {
  const { x5c, root } = pathOf(replace, place);
  return verifiedChain(x5c, { roots: [root], status: good }, at);
};
function packedRegistration(change) {
  const corpus = vector('./vectors/webauthn-packed-attestation.json'),
    ceremony = { origin: 'https://website.example', rpID: 'website.example' },
    make = packedAttestations(corpus, ceremony),
    row = corpus.cases.find(({ id }) => id === 'leaf-below-root'),
    challenge = c.random(),
    credential = make.registration(row, challenge),
    object = decode(c.unb64u(credential.response.attestationObject));
  change(object);
  credential.response.attestationObject = c.b64u(encode(object));
  return verifyRegistration(credential, {
    challenge,
    ...ceremony,
    attestationRoots: make.roots(row).map((raw) => new X509Certificate(raw)),
    attestationStatus: make.statusAdapter(row).status,
    at: corpus.at,
  });
}
/** A COSE key with zero octets as coordinates, which is no point of the curve either. */
const emptyPoint = (cose, octets = 32) =>
  new Map(cose).set(-2, Buffer.alloc(octets)).set(-3, Buffer.alloc(octets));
const coseP256 = () => {
  const { x, y } = classicalFixtureKey('ec').publicKey.export({ format: 'jwk' });
  return new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, c.unb64u(x)],
    [-3, c.unb64u(y)],
  ]);
};
function organization(replace) {
  return withFixture(createOrganizationFixture, (f) => {
    if (replace) {
      const [{ body }] = f.persons;
      body.publicKeyDER = replacement;
      f.signRegistrations();
      f.refreshStatuses();
    }
    return evaluateOrganizationRequest({ ...f.pureInput(), state: emptyOrganizationState() });
  });
}
function retainedActivation(replace) {
  const key = classicalFixtureKey('ec'),
    rpID = 'rp.example',
    origin = 'https://rp.example',
    activation = {
      schemaVersion: 1,
      trustDomainID: Buffer.alloc(32, 1),
      transactionID: Buffer.alloc(32, 2),
      operationID: c.random(),
      serverNonce: c.random(),
      policyHash: Buffer.alloc(64, 3),
      origin,
      rpID,
      audience: 'gateway',
      issuedAt: at,
      expiresAt: at + 60,
    },
    clientDataJSON = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: c.b64u(c.H('ActivationContext', activation)),
        origin,
        crossOrigin: false,
      }),
    ),
    authenticatorData = Buffer.concat([
      c.sha256(Buffer.from(rpID)),
      Buffer.from([5]),
      Buffer.from([0, 0, 0, 1]),
    ]),
    evidence = {
      schemaVersion: 1,
      kind: 'WEBAUTHN_ASSERTION',
      assertion: {
        credentialID: c.random(),
        clientDataJSON,
        authenticatorData,
        signature: (replace ? signReplaced : c.sign)(
          Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]),
          key.privateKey,
        ),
      },
      credential: {
        publicKeyDER: replace ? replacement : c.spki(key.publicKey),
        backupEligible: false,
      },
    };
  return verifyActivationEvidence(c.dcbor(evidence), {
    permit: {
      proofMode: 'HUMAN_WEBAUTHN',
      activation,
      activationEvidenceHash: activationEvidenceCommitment(evidence),
    },
  });
}
/** Without configured issuers, the presented certificate itself is read. */
async function mdocActivation(replace) {
  const { mdocActivationCommitment } = await import('./activation-evidence.mjs'),
    { bundle, trust } = await runDemo({
      activationMode: 'HUMAN_MDOC',
      presentationTransport: 'annex-c',
    }),
    payload = (name) => bundle.objects.find(({ type }) => type === name).payload,
    permit = readControl(payload('OperationPermit'), 'OperationPermit', trust.permitCertificate),
    policy = c.decodeCBOR(payload('SignaturePolicy')),
    body = c.decodeCBOR(payload('ActivationEvidence'));
  if (replace) {
    const auth = decode(body.issuer.issuerAuth),
      from = decode(auth[0]).get(33) ?? auth[1].get(33),
      header = decode(auth[0]);
    if (header.has(33)) auth[0] = encode(header.set(33, certificate(from)));
    else auth[1].set(33, certificate(from));
    body.issuer.issuerAuth = encode(auth);
    permit.activationEvidenceHash = mdocActivationCommitment(body, {
      activationHash: c.H('ActivationContext', permit.activation),
      issuerAuth: body.issuer.issuerAuth,
    });
  }
  return verifyActivationEvidence(c.dcbor(body), { permit, policy, format: 'CMS' });
}
function mdocIdentity() {
  const options = { classicalException: ISO_18013_IDENTITY },
    root = c.generate('ec', options),
    issuer = c.generate('ec', options),
    iaca = issueIACA({
      ...root,
      subject: p.name('Identity root'),
      serial: 801,
      issuerAltName: 'https://issuer.example',
      crlURL: 'https://issuer.example/a.crl',
    }),
    original = issueMdocCertificate({
      publicKey: issuer.publicKey,
      subject: p.name('Document signer'),
      serial: 802,
      issuerCertificate: iaca,
      issuerKey: root.privateKey,
      certificateProfile: 'ISO_MDOC',
    });
  return { root, issuer, original };
}
const identityType = 'org.iso.18013.5.1.mDL';
/** A credential under the certificate `original`, whose x5chain and binding then name `used`. */
function identityCredential(issuer, original, used) {
  const credential = issueMdoc({
      claims: { family_name: 'Example', given_name: 'Alice', age_over_18: true },
      holderJWK: c.generate('ec', { classicalException: ISO_18013_IDENTITY }).publicKey.export({
        format: 'jwk',
      }),
      certificate: original,
      privateKey: issuer.privateKey,
      docType: identityType,
      namespace: 'org.iso.18013.5.1',
    }),
    signed = decode(credential),
    auth = signed.get('issuerAuth');
  auth[0] = exchanged(auth[0], c.sha256(original), c.sha256(used));
  auth[1].set(33, used);
  return encode(signed);
}
function issuerSigned(replace, replaceKey) {
  const { root, issuer, original } = mdocIdentity(),
    used = replace ? certificate(original, root) : original;
  return verifyIssuerSigned(identityCredential(issuer, original, used), {
    // The key that the caller has pinned, so only the certificate is refused.
    issuerKey: replaceKey ? nativeKey(replacement) : issuer.publicKey,
    certificate: used,
    docType: identityType,
    // After the issuance above, which reads the clock.
    at: c.now(),
    classicalException: ISO_18013_IDENTITY,
  });
}
function signedDocument(replace) {
  const saved = vector(process.env.MDOC_SIGNING_VECTOR),
    input = { ...saved.base, ...saved.cases.find(({ id }) => id === 'before-deadline') },
    bytes = Object.fromEntries(
      [
        'document',
        'signature',
        'credential',
        'deviceSigned',
        'sessionTranscript',
        'certificate',
      ].map((name) => [name, hex(input[name])]),
    );
  if (replace) bytes.certificate = certificate(bytes.certificate);
  return evaluateMdocSigningDocument({
    ...bytes,
    profileID: input.profileID,
    documentKeyMode: input.documentKeyMode,
    stateTime: input.stateTime,
    knowledgeTime: input.knowledgeTime,
    classicalDeadlines: { 'ecdsa-p256': input.deadline },
    statusEvidence: input.statusEvidence,
    statusURI: 'https://historical.example/status/1',
    authorizeIssuer: () => ({ overall: 'VALID' }),
    authorizeStatusIssuer: () => ({ overall: 'VALID' }),
    allowLegacyClassical: true,
  });
}

/** A retained ES256 document signature, with a key that the caller gives. */
const documentSignature = (profileID) => (replace) => {
  const saved = vector('./vectors/mdoc-legacy-document-frozen.json').cases.find(
      (item) => item.profileID === profileID,
    ),
    document = hex(saved.document),
    options = {
      credential: hex(saved.credential),
      publicKey: nativeKey(hex(saved.publicKeySPKI)),
      context: { ...saved.context, trustDomainID: hex(saved.context.trustDomainID) },
      simHash: hex(saved.simHash),
      policyHash: hex(saved.policyHash),
    };
  if (!replace) return void verifyMdocDocument(hex(saved.normal), document, options);
  const signed = decode(hex(saved.normal));
  if (ownSignature)
    signed[3] = derToP1363(
      signatureForInfinity(verifyMdocDocument(hex(saved.normal), document, options).tbs),
    );
  verifyMdocDocument(encode(signed), document, { ...options, publicKey: nativeKey(replacement) });
};
/** The check of a credential before a document is signed. */
function signingCredential(replace, replaceKey) {
  const issuer = issuerIdentity(),
    { publicKey } = c.generate('ml-dsa-65'),
    signingKey = replace ? replacement : c.spki(publicKey),
    at = c.now(),
    credential = issueIssuerSigned({
      namespaces: {
        [SIGNING_NAMESPACE]: {
          subject_id: Buffer.alloc(32, 3),
          credential_id: Buffer.alloc(32, 4),
          issuer: 'https://issuer.example',
          signing_key: signingKey,
          signing_key_id: createHash('sha512').update(signingKey).digest(),
          document_key_mode: 'INDEPENDENT_PQ',
          allowed_purposes: ['DOCUMENT_SIGN'],
          profile_id: MDOC_SIGNING_V3_PROFILE,
          status: { status_list: { uri: 'https://issuer.example/status/1', idx: 0 } },
        },
      },
      holderJWK: publicJWK(c.generate('ml-dsa-65').publicKey),
      certificate: issuer.certificate,
      privateKey: issuer.privateKey,
      signed: at,
      validFrom: at,
      validUntil: at + 3600,
    });
  prepareMdocDocument(Buffer.from('document'), {
    credential,
    publicKey: replaceKey ? nativeKey(replacement) : publicKey,
    context: { profileID: 'CERTCONCORD-PERSON-SIGN-v1' },
    simHash: Buffer.alloc(64, 2),
    policyHash: Buffer.alloc(64, 3),
    credentialCheck: {
      profileID: MDOC_SIGNING_V3_PROFILE,
      certificate: issuer.certificate,
      issuerKey: issuer.publicKey,
      trustAnchorCertificate: issuer.roots[0].raw,
      at,
    },
  });
}

const entries = {
  'the document signer in CAdES': cadesEntry('B', documentSigner),
  'another certificate in CAdES': cadesEntry('B', additional),
  'the timestamp authority in CAdES': cadesEntry('T', withTimestamp),
  'the document signer in PAdES': padesEntry('B', documentSigner),
  'the timestamp authority in PAdES': padesEntry('T', timestampSigner),
  'the inspection of an RFC 3161 token': (replace) =>
    withFixture(cadesFixtures.fixture, (f) => {
      const imprint = c.sha256(Buffer.from('stamped')),
        token = f.token(
          timestampRequest(imprint, { hashOID: p.OID.sha256, policy: cadesFixtures.O.policy }).der,
        ),
        used = replace ? timestampSigner(f, token) : token;
      return inspectRFC3161Token(used);
    }),
  'an external timestamp token': (replace) => {
    const imprint = c.sha512(Buffer.from('stamped')),
      { issue, trust } = externalTimestamp(replace);
    return verifyTimestampToken(issue(imprint), { ...trust, imprint });
  },
  'an external CMS signature': (replace) => {
    const { cms, ...options } = externalCMS(replace);
    return verifyExternalCMS(cms, { ...options, expectedContentType: p.OID.data });
  },
  'a classical CMS signature': (replace) => {
    const { cms, ...options } = externalCMS(replace);
    return verifyClassicalCMS(cms, { ...options, at, classicalDeadlines });
  },
  'an evidence record': (replace) => evidenceRecord(replace, verifyERS),
  'an evidence record for preservation': (replace) =>
    evidenceRecord(replace, (record, data, trust) =>
      verifyERSPreservation(record, data, {
        at: at + 5,
        classicalDeadlines,
        dataValidUntil: at + 3000,
        hashValidUntil: { [p.OID.sha512]: at + 3000 },
        resolveTimestamp: () => ({ ...trust, validUntil: at + 3000, status: () => true }),
      }),
    ),
  'the certificate of a CRL issuer': (replace) => {
    const issuer = authority(),
      raw = issuerCertificate(issuer),
      crl = issueCRL({
        issuer: issuer.name,
        privateKey: issuer.privateKey,
        number: 1,
        thisUpdate: at - 10,
        nextUpdate: at + 60,
      });
    return verifyCRL(crl, {
      issuer: issuer.name,
      publicKey: p.parseCertificate(replace ? certificate(raw, issuer) : raw).publicKey,
      serial: 7n,
      at,
    });
  },
  'the certificate of an OCSP issuer': (replace) => {
    const issuer = authority(),
      raw = issuerCertificate(issuer),
      scope = { issuer: issuer.name, issuerPublicKey: issuer.publicKey },
      { raw: request } = ocspRequest({ ...scope, serial: 7n }),
      response = issueOCSP(request, {
        ...scope,
        privateKey: issuer.privateKey,
        records: new Map([['7', { status: 'GOOD' }]]),
        thisUpdate: at - 10,
        clock: { read: () => ({ genTime: at - 10 }) },
      });
    return verifyOCSP(response, {
      request,
      issuerPublicKey: p.parseCertificate(replace ? certificate(raw, issuer) : raw).publicKey,
      at,
    });
  },
  'a PKCS #10 request': (replace) => {
    const key = classicalFixtureKey('ec'),
      raw = createCSR({ subject: p.name('Subject'), ...key });
    if (!replace) return verifyCSR(raw);
    const [info, algorithm] = parseDER(raw).children,
      fields = info.children.map((node) => node.raw);
    fields[2] = replacement;
    const next = seq(...fields);
    return verifyCSR(seq(next, algorithm.raw, bit(signReplaced(next, key.privateKey))));
  },
  'the certificate of a CMP sender': (replace) => {
    const sender = authority(),
      raw = issuerCertificate(sender),
      names = { sender: sender.name, recipient: p.name('Recipient') },
      message = protectCMP({
        ...names,
        privateKey: sender.privateKey,
        bodyTag: 19,
        body: der(5, Buffer.alloc(0)),
        messageTime: at,
      });
    return verifyCMP(message, {
      ...names,
      publicKey: p.parseCertificate(replace ? certificate(raw, sender) : raw).publicKey,
      at,
    });
  },
  'a certificate from an ACME server': async (replace) => {
    const issuer = authority(),
      holder = classicalFixtureKey('ec'),
      leaf = issued(issuer, holder.publicKey),
      body = Buffer.from(
        [replace ? certificate(leaf, issuer) : leaf, issuerCertificate(issuer)]
          .map((raw) => cadesFixtures.pem('CERTIFICATE', raw))
          .join(''),
      ),
      client = new ACMEClient({
        directoryURL: 'https://acme.example/directory',
        privateKey: classicalFixtureKey('ec').privateKey,
      });
    client.post = async (url) =>
      url.endsWith('/finalize')
        ? { json: { status: 'valid', certificate: 'https://acme.example/certificate' } }
        : { headers: new Headers({ 'content-type': 'application/pem-certificate-chain' }), body };
    const chain = await client.complete(
      { authorizations: [], finalize: 'https://acme.example/finalize' },
      { csr: createCSR({ subject: p.name('Subject'), ...holder }) },
    );
    return { overall: 'VALID', reason: `TIER ${chain.classicalTier}` };
  },
  'the last certificate of x5c': x5cEntry('leaf'),
  'an intermediate certificate of x5c': x5cEntry('intermediate'),
  'the last certificate of a key attestation path': attestationPath('leaf'),
  'an intermediate certificate of a key attestation path': attestationPath('intermediate'),
  'an Android key attestation': (replace) => {
    const holder = classicalFixtureKey('ec'),
      challenge = c.b64u(c.random()),
      { evidence, policy, authority: root } = androidFixture(holder.publicKey, challenge);
    if (replace) evidence.x5c[0] = certificate(evidence.x5c[0], root);
    assessKeyAttestation(evidence, { holderPublicKey: holder.publicKey, challenge, policy });
  },
  'the attestation certificate of a WebAuthn registration': (replace) =>
    packedRegistration((object) => {
      const statement = object.get('attStmt'),
        [leaf, ...rest] = statement.get('x5c');
      statement.set('x5c', [replace ? certificate(leaf) : leaf, ...rest]);
    }),
  'the credential key of a WebAuthn registration': (replace) =>
    packedRegistration((object) => {
      if (!replace) return;
      const data = object.get('authData'),
        start = 55 + data.readUInt16BE(53);
      object.set(
        'authData',
        Buffer.concat([data.subarray(0, start), encode(emptyPoint(decode(data.subarray(start))))]),
      );
    }),
  'the key in retained activation evidence': retainedActivation,
  'the issuer certificate in retained mdoc activation evidence': mdocActivation,
  'the key of an organization approver': organization,
  'the x5chain of an mdoc': (replace) => issuerSigned(replace),
  'an mdoc certificate': (replace) => {
    const { root, original } = mdocIdentity();
    validateMdocCertificate(replace ? certificate(original, root) : original, {
      issuerKey: root.publicKey,
      certificateProfile: 'ISO_MDOC',
      at,
    });
  },
  'the certificate of an mdoc signing document': signedDocument,
  'the certificate of an mdoc whose structure is read': (replace) => {
    const { root, issuer, original } = mdocIdentity(),
      used = replace ? certificate(original, root) : original;
    inspectIssuerSigned(identityCredential(issuer, original, used), {
      issuerKey: issuer.publicKey,
      certificate: used,
      docType: identityType,
    });
  },
  'the key of an mdoc issuer': (replace) => issuerSigned(false, replace),
  'the key of an mdoc document signature': documentSignature(DEVICE_SIGN_PROFILE),
  'the key of an mdoc document signature, passkey': documentSignature(PASSKEY_SIGN_PROFILE),
  'the key that is to sign an mdoc document': (replace) => signingCredential(false, replace),
  'the signing key in an mdoc credential': (replace) => signingCredential(replace),
  'a JWK': (replace) => {
    const { crv, kty, x, y } = classicalFixtureKey('ec').publicKey.export({ format: 'jwk' }),
      zero = c.b64u(Buffer.alloc(32));
    importPublicJWK({ kty, crv, ...(replace ? { x: zero, y: zero } : { x, y }) });
  },
  'a COSE key': (replace) => {
    const key = coseP256();
    cosePublicKey(replace ? emptyPoint(key) : key);
  },
};
/** What verifyCAdES reports, with every failure, for keys that cannot be read. */
const inspected = (level, change, originalOf) => () =>
    withFixture(cadesFixtures.fixture, (f) => {
      const made = f.lifecycle(cades),
        cms = change(f, made[level.toLowerCase()]),
        { failures, ...rest } = cadesFixtures.decision(cades, f, cms, level, {
          ...(originalOf && { originalCMS: originalOf(made, cms) }),
        });
      return {
        result: `${rest.overall}/${rest.reason}`,
        failures: failures.map(({ overall, reason }) => `${overall}/${reason}`),
        ...(originalOf && { linkage: rest.originalCMSLinkage ?? null }),
      };
    }),
  withArchiveTimestamp = (f, cms) => {
    const { archiveTimestamp } = cadesFixtures.O,
      [token] = cadesFixtures.unsignedValues(cms, archiveTimestamp);
    return cadesFixtures.replaceUnsigned(cms, archiveTimestamp, [timestampSigner(f, token)]);
  };
const inspections = {
  'the document signer, B': inspected('B', documentSigner),
  'the document signer, T': inspected('T', documentSigner),
  'the document signer, LTA': inspected('LTA', documentSigner),
  'the document signer, with the same original': inspected('B', documentSigner, (_, cms) => cms),
  'the document signer, with another original': inspected('B', documentSigner, ({ b }) => b),
  'the signature timestamp, T': inspected('T', withTimestamp),
  'the signature timestamp, LTA': inspected('LTA', withTimestamp),
  'the signature timestamp, with the original': inspected('T', withTimestamp, ({ b }) => b),
  'the archive timestamp, LTA': inspected('LTA', withArchiveTimestamp),
  'the archive timestamp, with the original': inspected('LTA', withArchiveTimestamp, ({ b }) => b),
  'a timestamp token that names its authority': () =>
    withFixture(cadesFixtures.fixture, (f) => {
      const subject = parseDER(f.tsa.der).children[0].children[5].raw,
        { der: request } = timestampRequest(c.sha256(Buffer.from('stamped')), {
          hashOID: p.OID.sha256,
          policy: cadesFixtures.O.policy,
        }),
        token = f.token(request, {
          mutateTSTInfo: (info) =>
            seq(...parseDER(info).children.map((node) => node.raw), der(0xa0, der(0xa4, subject))),
        }),
        read = (raw) => inspectRFC3161Token(raw).failures.map((failure) => failure.reason);
      return [read(token), read(timestampSigner(f, token))];
    }),
};

const octetsOf = (publicKey) => parseDER(c.spki(publicKey)).children[1].value.subarray(1),
  spkiOf = (point) => seq(replacementAlgorithm, bit(point)),
  /** A valid length in more octets than DER allows. */
  longer = (raw) => Buffer.concat([Buffer.from([0x30, 0x81]), raw.subarray(1)]);
/** The certificate with changed fields, signed again. */
function edited(raw, issuer, edit) {
  const [tbs, algorithm] = parseDER(raw).children,
    fields = tbs.children.map((node) => node.raw);
  edit(fields);
  const next = seq(...fields);
  return seq(next, algorithm.raw, bit(c.sign(next, issuer.privateKey)));
}
const unreadableRoots = {
  'the point at infinity': (root, top) => certificate(root, top),
  'the hybrid form': (root, top) =>
    edited(root, top, (fields) => {
      const point = octetsOf(top.publicKey);
      fields[6] = spkiOf(Buffer.concat([Buffer.from([6 + (point.at(-1) & 1)]), point.subarray(1)]));
    }),
  'a point that is not on the curve': (root, top) =>
    edited(root, top, (fields) => {
      const point = Buffer.from(octetsOf(top.publicKey));
      point[point.length - 1] ^= 1;
      fields[6] = spkiOf(point);
    }),
  'not DER': (root, top) =>
    edited(root, top, (fields) => {
      fields[5] = longer(fields[5]);
    }),
  'not DER, with another key': (root, top) =>
    edited(root, top, (fields) => {
      fields[5] = longer(fields[5]);
      fields[6] = c.spki(classicalFixtureKey('ec').publicKey);
    }),
};
const native = (roots) => roots.map((raw) => new X509Certificate(raw)),
  forms = {
    DER: (roots) => roots,
    X509Certificate: native,
    snapshotTrust: (roots) => snapshotTrust(native(roots)),
  };
/** Every entry that searches a trust root, with a root of the same name that cannot be read. */
const rootSearch = (change) => async () => {
  const top = authority(),
    root = issuerCertificate(top),
    bad = change(root, top),
    leaf = issued(top, classicalFixtureKey('ec').publicKey),
    status = (value) => () => ({ ...good(), status: value }),
    results = {};
  for (const [place, roots] of Object.entries({
    first: [bad, root],
    last: [root, bad],
    alone: [bad],
  }))
    for (const [form, make] of Object.entries(forms)) {
      const trust = make(roots),
        runs = {
          verifiedChain: () => verifiedChain([leaf], { roots: trust, status: good }, at),
          'verifiedChain, revoked': () =>
            verifiedChain([leaf], { roots: trust, status: status('REVOKED') }, at),
          attestationPathReason: () =>
            attestationPathReason([leaf], { roots: trust, status: good }, at),
          'attestationPathReason, revoked': () =>
            attestationPathReason([leaf], { roots: trust, status: status('REVOKED') }, at),
          verifyX5C: () => verifyX5C({ x5c: [leaf.toString('base64')] }, native(roots), { at }),
        };
      if (form === 'snapshotTrust')
        runs.verifyX5C = () => verifyX5C({ x5c: [leaf.toString('base64')] }, trust, { at });
      for (const [name, run] of Object.entries(runs))
        (results[name] ??= {})[`${place}, ${form}`] = await outcome(() => {
          const reason = run();
          return typeof reason === 'string' ? { overall: 'INVALID', reason } : undefined;
        });
    }
  return results;
};
/** The available checks of an incomplete package, whose issuer certificate contradicts itself. */
async function availableChecks() {
  // Before the deadline that the demonstration sets for classical signatures.
  mock.timers.enable({ apis: ['Date'], now: 1796000000 * 1000 });
  let bundle, trust;
  await runFoundationDemo({ onComplete: (value) => ({ bundle, trust } = value) });
  const top = authority(),
    root = issuerCertificate(top),
    plain = issued(
      top,
      c.generate('ed25519', { classicalException: ISO_18013_IDENTITY }).publicKey,
    ),
    // RFC 9608 forbids noRevAvail together with a location of revocation data.
    contradiction = edited(plain, top, (fields) => {
      fields[fields.length - 1] = der(
        0xa3,
        seq(
          ...parseDER(fields.at(-1)).children[0].children.map((node) => node.raw),
          p.extension('2.5.29.56', der(5, Buffer.alloc(0))),
          p.extension('2.5.29.46', seq()),
        ),
      );
    }),
    objects = bundle.objects.filter(({ type }) => type !== 'CredentialStatusList'),
    incomplete = (values) => c.dcbor(createEvidencePackage(bundle.plan.profile, values)),
    results = {};
  for (const [kind, change] of Object.entries(unreadableRoots))
    for (const [place, roots] of Object.entries({
      first: [change(root, top), root],
      last: [root, change(root, top)],
    }))
      results[`${kind}, ${place}`] = [
        [plain, withIssuerCertificate(objects, plain)],
        [contradiction, withIssuerCertificate(objects, contradiction)],
        // The credential carries the certificate of the demonstration.
        [plain, objects],
        [contradiction, objects],
      ].map(([issuerCertificate, values]) => {
        const { overall, reason } = createVerifier({
          format: 'MDOC',
          trust: { ...trust, issuerCertificate, issuerRoots: native(roots) },
        }).verify(incomplete(values));
        return `${overall}/${reason}`;
      });
  return results;
}
const searches = {
  ...Object.fromEntries(
    Object.entries(unreadableRoots).map(([kind, change]) => [kind, rootSearch(change)]),
  ),
  'the available checks': availableChecks,
};
async function outcome(run, replace) {
  try {
    const result = await run(replace);
    return `${result?.overall ?? 'VALID'}/${result?.reason ?? ''}`;
  } catch (error) {
    if (process.env.EC_POINT_TRACE) console.error(error.stack, error.failures);
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
}
const single = { ...inspections, ...searches };
if (selected === undefined)
  console.log(JSON.stringify([entries, inspections, searches].map(Object.keys)));
else if (Object.hasOwn(single, selected)) console.log(JSON.stringify(await single[selected]()));
else
  for (const replace of [false, true])
    process.stdout.write(JSON.stringify(await outcome(entries[selected], replace)) + '\n');
