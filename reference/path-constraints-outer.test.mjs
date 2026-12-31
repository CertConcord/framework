import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { judging, making } from './no-revocation-fixtures.mjs';

// An entry that verifies a certificate path and then checks more reports a path constraint after
// those checks too. Each fault is tried with a certificate that has the constraint and with one
// that does not: the reason is the same, and only the clean case differs.
const load = (file) => import(new URL(file, import.meta.url).href);
const c = await load('core.mjs'),
  p = await load('pki.mjs'),
  { verificationOutcome } = await load('verification-result.mjs'),
  { Journal } = await load('state.mjs'),
  { decodeJWS, publicJWK, signJWS } = await load('jose.mjs'),
  { decodeJSON } = await load('json.mjs'),
  openid = await load('openid.mjs'),
  mdoc = await load('mdoc.mjs'),
  fixtures = await load('status-list-fixtures.mjs');

const CODE = 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
  policy = [p.extension('2.5.29.36', c.seq(c.der(0x80, Buffer.from([0]))), false)],
  issuerURL = 'https://issuer.example',
  carries = (raw) => p.parseCertificate(raw).extensions.has('2.5.29.36'),
  /** Runs `make` with policyConstraints in the certificates of signers, or without. */
  constraining = (constrained, make) =>
    making(({ ca }) => (!ca && constrained ? policy : []), make),
  // As a version without the rule about path constraints did it.
  unchecked = (make) => making(() => [], make);
/** `VALID`, or the outcome and the reason of what `run` raises. */
async function outcome(run) {
  try {
    await run();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
}
/** The expected result with the constraint, when `plain` is the one without it. */
const expected = (plain, constrained, code) =>
  constrained && plain === 'VALID' ? 'UNSUPPORTED/' + code : plain;

async function signer(constrained) {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    issue = (subject, publicKey, options) =>
      p.issueCertificate(
        { publicKey, issuer: p.name('Example root'), subject: p.name(subject), ...options },
        root.privateKey,
      ),
    certificate = await constraining(constrained, () =>
      issue('Example signer', key.publicKey, { serial: 2 }),
    );
  assert.equal(carries(certificate), constrained);
  return {
    ...key,
    certificate,
    header: { x5c: [certificate.toString('base64')] },
    root: new X509Certificate(issue('Example root', root.publicKey, { serial: 1, ca: true })),
  };
}
async function online(run, options) {
  const f = fixtures.openIDIssuerFixture({ issuer: issuerURL, ...options });
  try {
    return await run(f);
  } finally {
    f.journal.close();
  }
}

test('path constraints: a wallet checks its whole presentation before the holder is asked', async () => {
  const origin = 'https://verifier.example',
    readers = { false: await signer(false), true: await signer(true) },
    transaction = (change) => (r) => {
      const t = decodeJSON(c.unb64u(r.transaction_data[0]));
      change(t);
      r.transaction_data[0] = c.b64u(Buffer.from(JSON.stringify(t)));
    },
    claim = (path) => (r) => r.dcql_query.credentials[0].claims.push({ id: 'other', path }),
    shared = [
      [(r) => delete r.client_metadata.jwks.keys[0].kid, 'INVALID/VP_ENCRYPTION_KEY'],
      // RFC 7517 section 4.2 makes use optional.
      [(r) => delete r.client_metadata.jwks.keys[0].use, 'VALID'],
      [(r) => (r.client_metadata.jwks.keys[0].use = 'sig'), 'INVALID/VP_ENCRYPTION_KEY'],
      [undefined, 'INVALID/TRANSACTION_CONSENT_REQUIRED', { approveTransaction: undefined }],
    ],
    entries = {
      'dc+sd-jwt': [
        openid.walletPresentation,
        [
          ...shared,
          [
            (r) => (r.dcql_query.credentials[0].meta.vct_values = ['urn:example:other']),
            'INVALID/DCQL_QUERY',
          ],
          [claim(['qualification', 'other']), 'INVALID/DCQL_CLAIM_PATH'],
          [transaction((t) => (t.credential_ids = ['other'])), 'INVALID/TRANSACTION_DECLINED'],
        ],
      ],
      mso_mdoc: [
        openid.walletMdocPresentation,
        [
          ...shared,
          [
            (r) => (r.dcql_query.credentials[0].meta.doctype_value = 'org.example.other'),
            'INVALID/DCQL_QUERY',
          ],
          [
            (r) =>
              (r.dcql_query.credentials[0].trusted_authorities = [
                { type: 'aki', values: [c.b64u(c.random(20))] },
              ]),
            'INVALID/DCQL_TRUSTED_AUTHORITY',
          ],
          [transaction((t) => (t.credential_ids = ['other'])), 'INVALID/TRANSACTION_DATA'],
        ],
      ],
    };
  await online(async (f) => {
    const verifier = fixtures.presentationFixture(f);
    for (const [format, [present, faults]] of Object.entries(entries)) {
      const issued = f.issue(verifier.configuration[format]),
        { signed } = verifier.openid4vp.request({
          sessionID: 'synthetic-session-1',
          activationHash: c.random(64),
          format,
        });
      for (const constrained of [false, true])
        for (const [change, plain, options] of [[undefined, 'VALID'], ...faults]) {
          const reader = readers[constrained],
            request = decodeJSON(decodeJWS(signed).payload);
          request.client_id = 'x509_hash:' + c.b64u(c.sha256(reader.certificate));
          change?.(request);
          let asked = 0;
          const result = await outcome(() =>
            present(
              signJWS(request, reader.privateKey, {
                typ: 'oauth-authz-req+jwt',
                ...reader.header,
              }),
              {
                credential: issued.credential,
                holderKey: issued.holder.privateKey,
                verifierRoots: [reader.root],
                expectedResponseOrigin: origin,
                approveTransaction: () => Boolean(++asked),
                ...options,
              },
            ),
          );
          const label = `${format}, ${plain}, constrained ${constrained}`;
          assert.equal(result, expected(plain, constrained, 'X5C_' + CODE), label);
          assert.equal(asked, result === 'VALID' ? 1 : 0, label);
        }
      // Without the constraint the credential itself is read after the holder agreed.
      for (const constrained of [false, true]) {
        const reader = readers[constrained],
          request = decodeJSON(decodeJWS(signed).payload);
        request.client_id = 'x509_hash:' + c.b64u(c.sha256(reader.certificate));
        if (format === 'mso_mdoc') claim([mdoc.NAMESPACE, 'other'])(request);
        let asked = 0;
        const result = await outcome(() =>
          present(
            signJWS(request, reader.privateKey, { typ: 'oauth-authz-req+jwt', ...reader.header }),
            {
              credential: issued.credential + (format === 'mso_mdoc' ? '' : 'other'),
              holderKey: issued.holder.privateKey,
              verifierRoots: [reader.root],
              expectedResponseOrigin: origin,
              approveTransaction: () => Boolean(++asked),
            },
          ),
        );
        assert.equal(
          result,
          format === 'mso_mdoc' ? 'INVALID/MDOC_REQUESTED_CLAIM' : 'INVALID/SD_ISSUANCE_FORM',
          format,
        );
        assert.equal(asked, constrained ? 0 : 1, format);
      }
    }
  });
});

test('path constraints: the holder is not asked about an incomplete Annex C request', async () => {
  const origin = 'https://verifier.example',
    transaction = { activationHash: c.random(64), displayText: 'Synthetic activation' };
  for (const constrained of [false, true])
    await online(async (f) => {
      const { annexC, configuration } = await constraining(constrained, () =>
          fixtures.presentationFixture(f),
        ),
        issued = f.issue(configuration['annex-c']);
      assert.equal(carries(annexC.certificate), constrained);
      const known = new Map([['org.certconcord.rra.1', ['qualification']]]);
      for (const [requested, plain, options] of [
        [known, 'VALID'],
        [known, 'INVALID/ANNEX_C_TRANSACTION_CONSENT', { approveTransaction: undefined }],
        [new Map([['org.example.other', ['qualification']]]), 'INVALID/MDOC_NAMESPACE'],
        [new Map([[[...known.keys()][0], ['other']]]), 'INVALID/MDOC_REQUESTED_CLAIM'],
      ]) {
        const { request } = mdoc.annexCRequest({
          origin,
          readerKey: annexC.privateKey,
          readerCertificate: annexC.certificate,
          requested,
          ...transaction,
        });
        let asked = 0;
        const result = await outcome(() =>
          mdoc.annexCPresent(request, {
            origin,
            credential: c.unb64u(issued.credential),
            holderKey: issued.holder.privateKey,
            readerPublicKey: p.parseCertificate(annexC.certificate).publicKey,
            readerCertificate: annexC.certificate,
            approveTransaction: async () => Boolean(++asked),
            ...options,
          }),
        );
        assert.equal(result, expected(plain, constrained, CODE));
        assert.equal(asked, constrained || options ? 0 : 1);
      }
    });
});

test('path constraints: a credential request is checked whole, and a refused one leaves nothing', async () => {
  for (const constrained of [false, true]) {
    const attester = await signer(constrained);
    for (const [name, plain] of [
      ['clean', 'VALID'],
      ['algorithm', 'INVALID/invalid_proof'],
      ['same key twice', 'INVALID/invalid_proof'],
      ['encryption', 'INVALID/invalid_encryption_parameters'],
      ['authorization', 'INVALID/credential_request_denied'],
    ]) {
      let allowed = name !== 'authorization';
      await online(
        async ({ issuer, wallet, journal }) => {
          const configurationID = mdoc.MDOC_CONFIG,
            holder = c.generate('ml-dsa-65'),
            other = c.generate('ml-dsa-87'),
            offer = issuer.offer({
              configurationID,
              claims: { qualification: 'SYNTHETIC' },
              subjectID: 'synthetic-subject',
              preAuthorized: true,
            }),
            send = fixtures.redeem(issuer, wallet, offer, { configurationID, holder });
          const proof = (key, nonce, attested) => {
            const jwk = publicJWK(key.publicKey);
            return signJWS(
              { iss: 'https://wallet.example', aud: issuerURL, iat: c.now(), nonce },
              key.privateKey,
              {
                typ: 'openid4vci-proof+jwt',
                jwk,
                ...(attested
                  ? {
                      key_attestation: signJWS(
                        { iat: c.now(), exp: c.now() + 60, nonce, attested_keys: [jwk] },
                        attester.privateKey,
                        { typ: 'key-attestation+jwt', ...attester.header },
                      ),
                    }
                  : {}),
              },
            );
          };
          const target = {
              nonce: () => issuer.nonce(),
              credential(params, headers) {
                const { nonce } = decodeJSON(decodeJWS(params.proofs.jwt[0]).payload),
                  first = proof(name === 'algorithm' ? other : holder, nonce, true),
                  jwt = name === 'same key twice' ? [first, proof(holder, nonce, false)] : [first];
                return issuer.credential(
                  {
                    ...params,
                    proofs: { jwt },
                    ...(name === 'encryption'
                      ? { credential_response_encryption: { alg: 'ECDH-ES', enc: 'other' } }
                      : {}),
                  },
                  headers,
                );
              },
            },
            label = `${name}, constrained ${constrained}`,
            before = journal.list('oid4vci').length;
          const result = await outcome(() => send(target));
          assert.equal(result, expected(plain, constrained, 'X5C_' + CODE), label);
          assert.equal(journal.list('credential-results').length, result === 'VALID' ? 1 : 0);
          assert.equal(journal.list('oid4vci').length, before);
          // The grant is not used up by a refused request.
          allowed = true;
          if (result !== 'VALID') assert.equal(await outcome(() => send()), 'VALID', label);
        },
        { keyAttestationRoots: [attester.root], authorizeCredential: () => allowed },
      );
    }
  }
});

test('path constraints: a CMP client compares the certificate with its request first', async () => {
  const { CMPClient, CMPService, protectCMP, verifyCMP } = await load('cmp.mjs'),
    { createCSR, verifyCSR } = await load('enrollment.mjs'),
    profile = 'CERTCONCORD-PERSON-SIGN-v1',
    sender = p.name('Synthetic CMP Client'),
    recipient = p.name('Synthetic CMP RA');
  for (const constrained of [false, true])
    for (const [other, plain] of [
      [false, 'VALID'],
      [true, 'INVALID/CMP_CERTIFICATE_BINDING'],
    ]) {
      const journal = new Journal(),
        clientKey = c.generate(),
        serverKey = c.generate('ml-dsa-87'),
        issuerKey = c.generate('ml-dsa-87'),
        holder = c.generate(),
        rejected = [];
      try {
        const service = new CMPService({
            journal,
            privateKey: serverKey.privateKey,
            sender: recipient,
            clientName: sender,
            clientPublicKey: clientKey.publicKey,
            profiles: [profile],
            authorize: async () => ({ approved: true }),
            issue: ({ csr }) =>
              constraining(constrained, () => {
                const { publicKey, subject } = verifyCSR(csr);
                return p.issueCertificate(
                  {
                    publicKey,
                    subject,
                    issuer: p.name('Synthetic CMP CA'),
                    serial: 1,
                    profileID: profile,
                  },
                  issuerKey.privateKey,
                );
              }),
            rejectCertificate: async (certificate) => rejected.push(certificate),
          }),
          client = new CMPClient({
            privateKey: clientKey.privateKey,
            sender,
            recipient,
            serverPublicKey: serverKey.publicKey,
            issuerPublicKey: issuerKey.publicKey,
          });
        // The RA gets another request than the one that the client compares with.
        client.post = (bytes) => {
          if (!other) return service.handle(bytes);
          const { bodyTag, transactionID, senderNonce } = verifyCMP(bytes, {
            sender,
            recipient,
            publicKey: clientKey.publicKey,
          });
          if (bodyTag !== 4) return service.handle(bytes);
          return service.handle(
            protectCMP({
              ...client,
              transactionID,
              senderNonce,
              bodyTag,
              body: createCSR({ subject: p.name('Different Subject'), ...holder }),
              profile,
            }),
          );
        };
        const result = await outcome(() =>
          client.enroll({
            csr: createCSR({ subject: p.name('Synthetic CMP Subject'), ...holder }),
            profile,
          }),
        );
        assert.equal(result, expected(plain, constrained, CODE));
        assert.equal(rejected.length, result === 'VALID' ? 0 : 1);
        if (rejected.length) assert.equal(carries(rejected[0]), constrained);
      } finally {
        journal.close();
      }
    }
});

test('path constraints: an archive renewal checks the publication first and keeps its reservation', async () => {
  const { ArchivePublicationStore, ArchiveRenewalCoordinator } = await load(
      'retained-authorities.mjs',
    ),
    { TimestampAuthority, timestampRequest, tokenFromResponse } = await load('timestamp.mjs'),
    policyOID = '1.3.6.1.4.1.32473.90.1',
    dataHash = c.sha512(Buffer.from('Archived document')),
    T = 1_796_083_200;
  for (const constrained of [false, true])
    for (const [change, plain] of [
      [{}, 'VALID'],
      [{ archiveID: 'other' }, 'INVALID/ARCHIVE_RENEWAL_PUBLICATION_BINDING'],
      [{ previousHash: c.random(64) }, 'INVALID/ARCHIVE_RENEWAL_PUBLICATION_BINDING'],
    ]) {
      const journal = new Journal(),
        root = c.generate('ml-dsa-87'),
        key = c.generate('ml-dsa-87'),
        certificate = await constraining(constrained, () =>
          p.issueCertificate(
            {
              publicKey: key.publicKey,
              serial: 1,
              subject: p.name('Synthetic TSA'),
              issuer: p.name('Synthetic TSA root'),
              notBefore: T - 60,
              notAfter: T + 86400,
              profileID: 'CERTCONCORD-TSA-v1',
            },
            root.privateKey,
          ),
        ),
        authority = new TimestampAuthority({
          certificate,
          privateKey: key.privateKey,
          policy: policyOID,
          journal,
          clock: () => T,
          accuracySeconds: 0,
        }),
        operationID = c.random();
      try {
        const coordinator = new ArchiveRenewalCoordinator({
            journal,
            store: new ArchivePublicationStore(journal, {
              validatePublication: () => ({ overall: 'VALID' }),
            }),
            clock: () => T + 10,
            timestampTrust: {
              certificate,
              issuerKey: root.publicKey,
              policy: policyOID,
              validUntil: T + 30000,
              status: () => true,
              trustDomainID: c.random(),
              authorityResolver: () => ({ overall: 'VALID', reason: 'AUTHORITY_VALID' }),
            },
            requestTimestamp: async () => {
              throw Error('response lost');
            },
            buildPublication: (request, token) => ({
              archiveID: request.archiveID,
              previousHash: request.previousHash,
              dataHash,
              evidenceRecord: token,
              history: [],
              ...change,
            }),
          }),
          request = timestampRequest(dataHash, { policy: policyOID, nonce: 5n }).der;
        await assert.rejects(
          coordinator.renew({
            operationID,
            archiveID: 'document',
            previousHash: null,
            timestampRequest: request,
            protectionDeadline: T + 100,
          }),
          /response lost/,
        );
        const pending = coordinator.result(operationID).status,
          token = tokenFromResponse(authority.issue(request)),
          result = await outcome(() => coordinator.reconcile(operationID, token));
        assert.equal(result, expected(plain, constrained, 'TSA_' + CODE));
        assert.equal(
          coordinator.result(operationID).status,
          result === 'VALID' ? 'COMPLETED' : pending,
        );
      } finally {
        journal.close();
      }
    }
});

test('path constraints: a classical timestamp keeps its reason in the post-quantum subset', async () => {
  const { POST_QUANTUM_SUBSET, verifyTimestampToken } = await load('timestamp.mjs'),
    { classicalTimestampAuthority } = await load('timestamp-pq-subset-fixtures.mjs'),
    imprint = c.sha512(Buffer.from('Example'));
  for (const constrained of [false, true]) {
    const tsa = await constraining(constrained, () => classicalTimestampAuthority()),
      token = tsa.issue(imprint),
      verify = (changes) =>
        outcome(() =>
          verifyTimestampToken(token, { ...tsa.trust, imprint, at: c.now() + 5, ...changes }),
        );
    assert.equal(carries(tsa.trust.certificate), constrained);
    assert.equal(await verify(), expected('VALID', constrained, 'TSA_' + CODE));
    assert.equal(
      await verify({ postQuantumSubset: POST_QUANTUM_SUBSET }),
      'UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP',
    );
    assert.equal(
      await verify({ postQuantumSubset: POST_QUANTUM_SUBSET, imprint: c.sha512(imprint) }),
      'INVALID/TSA_REQUEST_BINDING',
    );
  }
});

test('path constraints: a wallet checks holder and status of a received credential first', async (t) => {
  const { OpenIDWallet } = await load('wallet.mjs'),
    { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } = await load('mdoc-pki.mjs');
  let served, held;
  t.mock.method(globalThis, 'fetch', async () => new Response(served));
  for (const constrained of [false, true]) {
    const f = await constraining(constrained, () =>
      fixtures.openIDIssuerFixture({ issuer: issuerURL }),
    );
    try {
      assert.equal(carries(f.identity.certificate), constrained);
      const issued = await unchecked(() => f.issue(mdoc.MDOC_CONFIG)),
        receive = async (holderPublicKey = issued.holder.publicKey) => {
          let accepted = 0;
          const wallet = new OpenIDWallet({
            issuer: issuerURL,
            clientID: 'https://wallet.example',
            clientAuthentication: async () => ({ parameters: {}, headers: {} }),
            holderPublicKey,
            issuerCertificate: f.identity.certificate,
            issuerRoots: f.identity.roots,
            mdocCertificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
            verifyCredentialExtension: async () => ++accepted,
          });
          held = wallet.statusCache.entries;
          wallet.metadata = {};
          wallet.issuerPublicKey = f.identity.publicKey;
          wallet.post = async () => ({ credentials: [{ credential: issued.credential }] });
          return [await outcome(() => wallet.receive({ transactionID: 'synthetic' })), accepted];
        };
      served = f.issuer.status.token();
      const clean = expected('VALID', constrained, CODE);
      assert.deepEqual(await receive(), [clean, constrained ? 0 : 1]);
      // The status token has the key of the constrained certificate, so it is not held.
      assert.equal(held.size, constrained ? 0 : 1);
      assert.deepEqual(await receive(c.generate('ml-dsa-65').publicKey), [
        'INVALID/CREDENTIAL_HOLDER',
        0,
      ]);
      const [uri] = f.issuer.status.uris();
      f.issuer.status.revoke(f.journal.get('status-list', uri).value.used[0]);
      served = f.issuer.status.token();
      assert.deepEqual(await receive(), ['INVALID/STATUS_LIST_REVOKED', 0]);
    } finally {
      f.journal.close();
    }
  }
});

test('path constraints: every recipient of a document is checked first', async () => {
  const { runDocumentDemo } = await load('document-demo.mjs'),
    { encryptDocument } = await load('document-encryption.mjs');
  for (const constrained of [false, true])
    await making(
      ({ profileID }) => (constrained && profileID === 'CERTCONCORD-DOC-ENC-v1' ? policy : []),
      () =>
        runDocumentDemo({
          onComplete: ({ recipient, replacement, trust: { trustDomainID } }) =>
            judging(async () => {
              const bytes = Buffer.from('Example'),
                encrypt = (...recipients) =>
                  outcome(() => encryptDocument(bytes, recipients, { trustDomainID })),
                elsewhere = {
                  ...replacement,
                  trust: { ...replacement.trust, trustDomainID: c.random() },
                };
              assert.equal(carries(recipient.evidence.certificate), constrained);
              assert.equal(await encrypt(recipient), expected('VALID', constrained, 'MTC_' + CODE));
              assert.equal(
                await encrypt(recipient, recipient),
                'INVALID/DOCUMENT_DUPLICATE_RECIPIENT',
              );
              assert.equal(
                await encrypt(recipient, elsewhere),
                'INVALID/DOCUMENT_RECIPIENT_DOMAIN',
              );
            }),
        }),
    );
});

/** The issuers that take a passkey binding, for requests with `body` and the changes of a case. */
async function issuers({ journals, keyBindings, csr, body }) {
  const { AuthorizedIssuer, issueRAR, verifyCSR } = await load('enrollment.mjs'),
    { MTCIssuer } = await load('issuance.mjs'),
    { issuanceRequestID } = await load('enrollment-scope.mjs'),
    { Mirror, logEntryFromTBS } = await load('mtc.mjs'),
    { rawMTCTBS } = await load('mtc-raw-fixtures.mjs'),
    { exampleAuthorityResolver } = await load('example-authorities.mjs'),
    journal = () => {
      const value = new Journal();
      journals.push(value);
      return value;
    },
    ca = c.generate('ml-dsa-87'),
    raKey = c.generate('ml-dsa-87'),
    issuer = p.name('Example CA'),
    raCertificate = p.issueCertificate(
      {
        publicKey: raKey.publicKey,
        issuer,
        subject: p.name('Example RA'),
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      ca.privateKey,
    ),
    members = [0, 1].map((i) => ({
      id: '32473.' + (20 + i),
      operatorID: 'example-mirror-' + i,
      ...c.generate('ml-dsa-87'),
    })),
    trustDomainID = c.random(),
    rawKey = (publicKey, role) => ({
      mode: 'RAW_KEY',
      publicKeyDER: c.spki(publicKey),
      knownAt: c.now() - 60,
      validFrom: c.now() - 60,
      validUntil: c.now() + 86400,
      roles: [role],
    }),
    common = {
      raCertificate,
      privateKey: ca.privateKey,
      policyHash: body.policyHash,
      allowedProfiles: [body.profileID],
      keyBindings,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID,
        authorities: [
          { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
          rawKey(ca.publicKey, 'ISSUER'),
          ...members.map(({ publicKey }) => rawKey(publicKey, 'COSIGNER')),
        ],
      }),
    },
    issue = (representation, Issuer, options) => {
      const issuanceScope = {
          trustDomainID,
          issuerID: '32473.10',
          issuerKeyID: c.keyID(ca.publicKey),
          representation,
        },
        authority = new Issuer({ ...common, journal: journal(), issuanceScope, ...options }),
        { spki, possessionMode, publicKey } = verifyCSR(csr);
      const request = (changes) => {
        const authorization = {
          schemaVersion: 2,
          requestID: c.random(),
          ...body,
          issuanceScope,
          spkiHash: c.sha512(spki),
          csrHash: c.sha512(csr),
          possessionMode,
          issuedAt: c.now(),
          expiresAt: c.now() + 120,
          ...changes,
        };
        return {
          id: issuanceRequestID(authorization),
          csr,
          rar: issueRAR(authorization, {
            privateKey: raKey.privateKey,
            certificate: raCertificate,
          }),
        };
      };
      const issue = (changes) => {
        const { csr, rar } = request(changes);
        return authority.issue({ csr, rar });
      };
      /** Issues a request that is in the log already. Returns the outcome and the stored request. */
      issue.logged = async (changes) => {
        const { id, csr, rar } = request(changes),
          index = authority.log.head().size,
          tbs = rawMTCTBS(
            { publicKey, subject: p.name('Example subject'), profileID: body.profileID },
            { caID: issuanceScope.issuerID, logNumber: 1, index },
          );
        assert.equal(authority.log.append(logEntryFromTBS(tbs), id), index);
        authority.journal.put('mtc-issuance', id, {
          state: 'APPENDED',
          tbs,
          index,
          rarHash: c.sha512(rar),
          profileID: body.profileID,
          appendedAt: c.now(),
        });
        const result = await outcome(() => authority.issue({ csr, rar })),
          { state, reason } = authority.journal.get('mtc-issuance', id).value;
        return [result, state, reason];
      };
      return issue;
    };
  return [
    issue('X509', AuthorizedIssuer, { issuer }),
    issue('MTC', MTCIssuer, {
      caID: '32473.10',
      members,
      threshold: 2,
      rtmHash: c.random(64),
      membershipEpoch: 1,
      logNumber: 1,
      mirrors: members.map(
        ({ id, privateKey }) => new Mirror({ journal: journal(), id, privateKey }),
      ),
    }),
  ];
}

test('path constraints: each step of a passkey enrollment is checked whole and then stores nothing', async () => {
  const { examplePasskey } = await load('example-passkey.mjs'),
    { PasskeySigningRegistry } = await load('passkey-credentials.mjs'),
    { WEBAUTHN_EXTERNAL_AUTHENTICATOR } = await load('classical-exceptions.mjs'),
    { createRawSigningKey, rawSign } = await load('browser.mjs'),
    ATTESTATION = 'KEY_ATTESTATION_' + CODE,
    rpID = 'website.example';
  for (const constrained of [false, true]) {
    const journal = new Journal(),
      journals = [journal],
      { attestationPolicy, credentials } = await constraining(constrained, () => examplePasskey()),
      options = {
        journal,
        trustDomainID: c.random(),
        policyHash: c.random(64),
        rpID,
        origin: 'https://' + rpID,
        attestationPolicy,
        certificateVerifier: () => true,
        classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR,
      },
      registry = new PasskeySigningRegistry(options),
      state = (id) => journal.get('passkey-enrollment', c.b64u(id)).value.state,
      clean = expected('VALID', constrained, ATTESTATION);
    try {
      const { context, challenge } = registry.begin({
          subjectID: c.random(),
          subject: p.name('Synthetic Person'),
          identityEvidenceHash: c.random(64),
        }),
        { registration, key } = await createRawSigningKey(
          {
            challenge,
            rp: { id: rpID, name: 'Example' },
            user: { id: c.random(), name: 'example', displayName: 'Synthetic Person' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            attestation: 'direct',
          },
          { version: context.version, algorithms: [-9], credentials },
        ),
        generatedKey = Object.fromEntries(
          Object.entries(key).map(([k, v]) => [k, k === 'algorithm' ? v : Buffer.from(v)]),
        ),
        request = { requestID: context.requestID, ceremony: registration, generatedKey },
        started = state(context.requestID);
      assert.equal(
        await outcome(() => registry.stage({ ...request, derivationIKM: c.random() })),
        'INVALID/PASSKEY_UNEXPECTED_DERIVATION',
      );
      if (constrained) {
        assert.equal(await outcome(() => registry.stage(request)), clean);
        assert.equal(state(context.requestID), started);
        assert.deepEqual(journal.list('passkey-parent-registration'), []);
      }
      const staged = await unchecked(() => registry.stage(request)),
        possession = await rawSign({ ...staged, credentials }),
        finish = (signature = Buffer.from(possession.signature)) =>
          registry.finish({
            bindingID: staged.bindingID,
            assertion: possession.assertion,
            signature,
          }),
        waiting = state(context.requestID);
      assert.equal(await outcome(() => finish(c.random(64))), 'INVALID/RAW_SIGNATURE_DUAL_BINDING');
      if (constrained) {
        assert.equal(await outcome(() => finish()), clean);
        assert.equal(state(context.requestID), waiting);
      }
      await unchecked(() => finish());
      // A binding that an earlier version admitted is refused when it is used.
      const { csr } = journal.get('passkey-enrollment', c.b64u(context.requestID)).value,
        use = (changes) =>
          outcome(() =>
            new PasskeySigningRegistry({ ...options, ...changes }).forIssuance(staged.bindingID, {
              csr,
              subjectID: context.subjectID,
              policyHash: options.policyHash,
              profileID: context.profileID ?? 'CERTCONCORD-PERSON-SIGN-PASSKEY-v1',
              identityEvidenceHash: context.identityEvidenceHash,
            }),
          );
      assert.equal(await use(), clean);
      assert.equal(
        await use({
          attestationPolicy: {
            ...attestationPolicy,
            models: attestationPolicy.models.map((model) => ({ ...model, label: 'changed' })),
          },
        }),
        'INVALID/PASSKEY_ATTESTATION_POLICY_CHANGED',
      );
      // An issuer compares the binding of the request before it reports the constraint.
      const body = {
          subjectID: context.subjectID,
          policyHash: options.policyHash,
          profileID: context.profileID,
          identityEvidenceHash: context.identityEvidenceHash,
          keyBindingID: staged.bindingID,
        },
        { hash } = await unchecked(() => registry.forIssuance(staged.bindingID, { ...body, csr }));
      const made = await issuers({ journals, keyBindings: registry, csr, body });
      for (const issue of made) {
        assert.equal(
          await outcome(() => issue({ keyBindingHash: c.random(64) })),
          'INVALID/PASSKEY_RA_BINDING',
        );
        assert.equal(await outcome(() => issue({ keyBindingHash: hash })), clean);
      }
      // A request in the log is voided with the reason that the issuer reports.
      const { logged } = made.at(-1);
      assert.deepEqual(await logged({ keyBindingHash: c.random(64) }), [
        'INVALID/PASSKEY_RA_BINDING',
        'VOIDED',
        'PASSKEY_RA_BINDING',
      ]);
      if (constrained)
        assert.deepEqual(await logged({ keyBindingHash: hash }), [clean, 'VOIDED', ATTESTATION]);
    } finally {
      journals.forEach((value) => value.close());
    }
  }
});

test('path constraints: the content of an mdoc is checked before its document signer', async () => {
  const { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } = await load('mdoc-pki.mjs');
  for (const constrained of [false, true]) {
    const identity = await constraining(constrained, () => fixtures.issuerIdentity()),
      issue = (changes) =>
        outcome(() =>
          mdoc.issueMdoc({
            claims: { qualification: 'SYNTHETIC' },
            holderJWK: publicJWK(c.generate('ml-dsa-65').publicKey),
            certificate: identity.certificate,
            privateKey: identity.privateKey,
            certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
            ...changes,
          }),
        );
    assert.equal(await issue(), expected('VALID', constrained, CODE));
    assert.equal(await issue({ validUntil: c.now() - 1 }), 'INVALID/MDOC_VALIDITY');
    assert.equal(
      await issue({ additionalNamespaces: { [mdoc.NAMESPACE]: {} } }),
      'INVALID/MDOC_NAMESPACE_COLLISION',
    );
  }
});
