import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as e from './enrollment.mjs';
import * as r from './revocation.mjs';
import { Journal, activationContext, issuePermit } from './state.mjs';
import { evidenceLeaf, createEvidencePackage, verifyEvidencePackage } from './evidence-plan.mjs';
import { EpochTransition, wrapperHeader, wrapRoot, answerKEMChallenge } from './protection.mjs';
import {
  SoftwareProvider,
  RemoteCryptoKey,
  RemoteCryptoKeyService,
  CSCProvider,
} from './providers.mjs';
import { readBody, sendJSON } from './transport.mjs';
import { parseJSON } from './json.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

test('CRL and OCSP bind issuer, serial, nonce, publication interval and revocation', () => {
  const ca = c.generate('ml-dsa-87'),
    issuer = p.name('Synthetic Issuer'),
    serial = 19n,
    at = c.now();
  const crl = r.issueCRL({
    issuer,
    privateKey: ca.privateKey,
    number: 2n,
    thisUpdate: at,
    entries: [{ serial, revokedAt: at, invalidityDate: at - 30, reason: 1 }],
  });
  assert.equal(
    r.verifyCRL(crl, { issuer, publicKey: ca.publicKey, serial, at: at - 10, knowledgeTime: at })
      .status,
    'REVOKED',
  );
  assert.equal(r.verifyCRL(crl, { issuer, publicKey: ca.publicKey, serial, minNumber: 3n }).reason,
    'CRL_ROLLBACK');
  const q = r.ocspRequest({ issuer, issuerPublicKey: ca.publicKey, serial }),
    response = r.issueOCSP(q.raw, {
      issuer,
      issuerPublicKey: ca.publicKey,
      privateKey: ca.privateKey,
      records: new Map([[serial.toString(), { status: 'REVOKED', revokedAt: at - 30, reason: 1 }]]),
      thisUpdate: at,
      clock: { read: () => ({ genTime: at }) },
    });
  assert.equal(
    r.verifyOCSP(response, { request: q.raw, issuerPublicKey: ca.publicKey }).status,
    'REVOKED',
  );
  const q2 = r.ocspRequest({ issuer, issuerPublicKey: ca.publicKey, serial });
  assert.equal(r.verifyOCSP(response, { request: q2.raw, issuerPublicKey: ca.publicKey }).reason,
    'OCSP_NONCE');
  assert.equal(r.verifyOCSP(response, { request: q.raw, issuerPublicKey: ca.publicKey,
    at: at + 301 }).overall, 'INVALID');
});
test('PKCS10 direct signing proof and RFC9883 signed KEM possession statement', () => {
  const holder = c.generate(),
    kem = c.generate('ml-kem-768'),
    ca = c.generate('ml-dsa-87'),
    subject = p.name('Synthetic Subject'),
    cert = p.issueCertificate(
      { publicKey: holder.publicKey, subject, issuer: p.name('Synthetic CA'), serial: 1 },
      ca.privateKey,
    );
  const csr = e.createCSR({ subject, publicKey: holder.publicKey, privateKey: holder.privateKey });
  assert.equal(e.verifyCSR(csr).possessionMode, 'DIRECT_SIGNATURE');
  const ks = e.createCSR({
    subject,
    publicKey: kem.publicKey,
    privateKey: holder.privateKey,
    possessionCertificate: cert,
  });
  const policy = (raw) => {
    p.validateCertificate(raw, ca.publicKey);
    return true;
  };
  assert.equal(
    e.verifyCSR(ks, { validatePossessionCertificate: policy }).possessionMode,
    'SIGNED_STATEMENT',
  );
  assert.throws(() => e.verifyCSR(ks, { validatePossessionCertificate: () => false }), /TRUST/);
  const wrong = e.createCSR({
    subject: p.name('Other Subject'),
    publicKey: kem.publicKey,
    privateKey: holder.privateKey,
    possessionCertificate: cert,
  });
  assert.throws(() => e.verifyCSR(wrong, { validatePossessionCertificate: policy }), /SUBJECT/);
});
test('RA decision and signed RAR bind issuer policy, profile, subject request and one issuance', async () => {
  const journal = new Journal(),
    ca = c.generate('ml-dsa-87'),
    ra = c.generate(),
    holder = c.generate(),
    issuer = p.name('Synthetic CA'),
    subject = p.name('Synthetic Subject'),
    certificate = p.issueCertificate(
      {
        publicKey: ra.publicKey,
        subject: p.name('Synthetic RA'),
        issuer,
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      ca.privateKey,
    ),
    policyHash = c.random(64),
    issuanceScope = {
      trustDomainID: c.random(),
      issuerID: 'https://synthetic.example/ca',
      issuerKeyID: c.keyID(ca.publicKey),
      representation: 'X509',
    },
    authorityResolver = exampleAuthorityResolver({
      trustDomainID: issuanceScope.trustDomainID,
      authorities: [
        { certificate, roles: ['REGISTRATION_AUTHORITY'] },
        {
          mode: 'RAW_KEY',
          publicKeyDER: c.spki(ca.publicKey),
          roles: ['ISSUER'],
          knownAt: c.now() - 60,
          validFrom: c.now() - 60,
          validUntil: c.now() + 86400,
        },
      ],
    }),
    csr = e.createCSR({ subject, publicKey: holder.publicKey, privateKey: holder.privateKey });
  try {
    const raService = new e.RegistrationAuthority({
        journal,
        certificate,
        privateKey: ra.privateKey,
        approve: async () => ({ approved: true }),
      }),
      rar = await raService.authorize({
        csr,
        subjectID: c.random(),
        profileID: 'CERTCONCORD-PERSON-SIGN-v1',
        policyHash,
        identityEvidenceHash: c.random(64),
        issuanceScope,
      }),
      service = new e.AuthorizedIssuer({
        journal,
        raCertificate: certificate,
        privateKey: ca.privateKey,
        issuer,
        policyHash,
        allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
        issuanceScope,
        authorityResolver,
      }),
      cert = service.issue({ csr, rar });
    p.validateCertificate(cert, ca.publicKey, { profileID: 'CERTCONCORD-PERSON-SIGN-v1' });
    assert(c.equal(cert, service.issue({ csr, rar })));
    const other = e.createCSR({
      subject,
      publicKey: c.generate().publicKey,
      privateKey: holder.privateKey,
    });
    assert.throws(() => service.issue({ csr: other, rar }));
  } finally {
    journal.close();
  }
});
test('an authorized issuer writes the key identifier of its certificate when that has its name', async () => {
  const ca = c.generate('ml-dsa-87'),
    ra = c.generate('ml-dsa-65'),
    holder = c.generate('ml-dsa-65'),
    issuer = p.name('Synthetic CA'),
    custom = Buffer.from('custom identifier'),
    authority = (publicKey, subject, options) => p.issueCertificate({ publicKey, subject, issuer: subject,
      serial: 1, ...options }, ca.privateKey),
    raCertificate = authority(ra.publicKey, p.name('Synthetic RA'), { profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }),
    policyHash = c.random(64),
    issuanceScope = { trustDomainID: c.random(), issuerID: 'https://synthetic.example/ca',
      issuerKeyID: c.keyID(ca.publicKey), representation: 'X509' },
    csr = e.createCSR({ subject: p.name('Synthetic Subject'), publicKey: holder.publicKey,
      privateKey: holder.privateKey });
  for (const [subject, expected] of [
    [issuer, custom],
    [p.name('synthetic  ca'), custom],
    // The certificate of the issuing role does not have to be the one of the CA.
    [p.name('Synthetic issuing role'), c.sha256(c.spki(ca.publicKey))],
  ]) {
    const journal = new Journal();
    try {
      const issuerCertificate = authority(ca.publicKey, subject, { ca: true, subjectKeyIdentifier: custom }),
        rar = await new e.RegistrationAuthority({ journal, certificate: raCertificate, privateKey: ra.privateKey,
          approve: async () => ({ approved: true }) }).authorize({ csr, subjectID: c.random(),
          profileID: 'CERTCONCORD-PERSON-SIGN-v1', policyHash, identityEvidenceHash: c.random(64), issuanceScope }),
        certificate = new e.AuthorizedIssuer({ journal, raCertificate, issuerCertificate, privateKey: ca.privateKey,
          issuer, policyHash, allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'], issuanceScope,
          authorityResolver: exampleAuthorityResolver({ trustDomainID: issuanceScope.trustDomainID, authorities: [
            { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
            { certificate: issuerCertificate, roles: ['ISSUER'] }] }) }).issue({ csr, rar });
      assert.deepEqual(p.parseCertificate(certificate).extensions.get('2.5.29.35').value,
        c.seq(c.der(0x80, expected)));
    } finally {
      journal.close();
    }
  }
});
test('an identical X.509 issuance retry returns the stored certificate after the RAR expires', async (t) => {
  let clock = 1_900_000_000;
  t.mock.method(Date, 'now', () => clock * 1000);
  const journal = new Journal(),
    ca = c.generate('ml-dsa-87'),
    ra = c.generate('ml-dsa-65'),
    holder = c.generate('ml-dsa-65'),
    issuer = p.name('Synthetic CA'),
    subject = p.name('Synthetic Subject'),
    certificate = p.issueCertificate({ publicKey: ra.publicKey, subject: p.name('Synthetic RA'), issuer,
      serial: 1, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, ca.privateKey),
    policyHash = c.random(64),
    issuanceScope = { trustDomainID: c.random(), issuerID: 'https://synthetic.example/ca',
      issuerKeyID: c.keyID(ca.publicKey), representation: 'X509' },
    authorityResolver = exampleAuthorityResolver({ trustDomainID: issuanceScope.trustDomainID, authorities: [
      { certificate, roles: ['REGISTRATION_AUTHORITY'] },
      { mode: 'RAW_KEY', publicKeyDER: c.spki(ca.publicKey), roles: ['ISSUER'], knownAt: clock - 60,
        validFrom: clock - 60, validUntil: clock + 86400 }] }),
    csr = e.createCSR({ subject, publicKey: holder.publicKey, privateKey: holder.privateKey });
  try {
    const raService = new e.RegistrationAuthority({ journal, certificate, privateKey: ra.privateKey,
      approve: async () => ({ approved: true }) });
    const authorize = () => raService.authorize({ csr, subjectID: c.random(), profileID: 'CERTCONCORD-PERSON-SIGN-v1',
      policyHash, identityEvidenceHash: c.random(64), issuanceScope });
    const rar = await authorize(), unused = await authorize();
    const service = (resolver) => new e.AuthorizedIssuer({ journal, raCertificate: certificate,
      privateKey: ca.privateKey, issuer, policyHash, allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
      issuanceScope, authorityResolver: resolver });
    const issued = service(authorityResolver).issue({ csr, rar });
    // Research BH I1: one second after the 120-second RAR lifetime, the identical retry
    // returns the durable result.
    clock += 121;
    assert(c.equal(service(authorityResolver).issue({ csr, rar }), issued));
    // A RAR that was never consumed is still refused after its expiry.
    assert.throws(() => service(authorityResolver).issue({ csr, rar: unused }), { code: 'ISSUANCE_AUTHORIZATION' });
    // I2: after the RA is revoked the retry is refused.
    const revoked = (query) => query?.role === 'REGISTRATION_AUTHORITY'
      ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' } : authorityResolver(query);
    assert.throws(() => service(revoked).issue({ csr, rar }), { code: 'AUTHORITY_REVOKED' });
  } finally {
    journal.close();
  }
});
test('direct KEM challenge consumes once and rejects another subject', () => {
  const journal = new Journal(),
    kem = c.generate('ml-kem-768'),
    subjectID = c.random(),
    service = new e.KEMPossessionService({ journal, audience: 'https://ra.example' });
  try {
    const ch = service.challenge(kem.publicKey, { subjectID }),
      answer = answerKEMChallenge(kem.privateKey, ch, { audience: 'https://ra.example' });
    assert.throws(() =>
      service.verify(ch.context.requestID, answer, {
        subjectID: c.random(),
        publicKey: kem.publicKey,
      }),
    );
    assert.equal(
      service.verify(ch.context.requestID, answer, { subjectID, publicKey: kem.publicKey })
        .possessionMode,
      'DIRECT_PROOF',
    );
    assert.throws(() =>
      service.verify(ch.context.requestID, answer, { subjectID, publicKey: kem.publicKey }),
    );
  } finally {
    journal.close();
  }
});
test('RA rejects a KEM challenge valid for more than 120 seconds or already expired', (t) => {
  let clock = 1_900_000_000;
  t.mock.method(Date, 'now', () => clock * 1000);
  const journal = new Journal(),
    kem = c.generate('ml-kem-768'),
    subjectID = c.random(),
    audience = 'https://ra.example',
    service = new e.KEMPossessionService({ journal, audience }),
    attempt = (lifetime, elapsed) => {
      const ch = service.challenge(kem.publicKey, { subjectID, lifetime }),
        answer = answerKEMChallenge(kem.privateKey, ch, { audience, at: clock });
      clock += elapsed;
      return () => service.verify(ch.context.requestID, answer, { subjectID, publicKey: kem.publicKey });
    };
  try {
    assert.equal(e.KEM_POSSESSION_MAX_LIFETIME, 120);
    const atBound = attempt(120, 119);
    assert.equal(atBound().possessionMode, 'DIRECT_PROOF');
    assert.throws(
      () => service.challenge(kem.publicKey, { subjectID, lifetime: 121 }),
      { message: 'KEM_POP_LIFETIME' },
    );
    const oversized = service.challenge(kem.publicKey, { subjectID, lifetime: 120 }),
      oversizedID = c.b64u(oversized.context.requestID),
      stored = journal.get('kem-pop', oversizedID);
    journal.put('kem-pop', oversizedID, { ...stored.value, createdAt: stored.value.createdAt - 1 },
      stored.revision);
    const oversizedAnswer = answerKEMChallenge(kem.privateKey, oversized, { audience, at: clock });
    assert.throws(
      () => service.verify(oversized.context.requestID, oversizedAnswer,
        { subjectID, publicKey: kem.publicKey }),
      { message: 'KEM_POP_LIFETIME' },
    );
    const expired = attempt(120, 120);
    assert.throws(expired, { message: 'KEM_POP_INVALID_OR_REPLAY' });
  } finally {
    journal.close();
  }
});
test('epoch commit requires the same root and the evidence plan binds its leaf commitments', () => {
  const journal = new Journal(),
    oldPRF = c.random(),
    newPRF = c.random(),
    root = c.random(),
    h = wrapperHeader({
      trustDomainID: c.random(),
      subjectID: c.random(),
      credentialIDHash: c.random(),
      contextID: c.random(),
      rpID: 'example.org',
      purpose: 'ACCOUNT_WRAP',
    }),
    h2 = { ...h, epoch: 1, prfSalt: c.random(), kdfSalt: c.random(), wrapperID: c.random() },
    transition = new EpochTransition(journal);
  try {
    transition.prepare('good', {
      oldWrapper: wrapRoot(oldPRF, root, h),
      newWrapper: wrapRoot(newPRF, root, h2),
    });
    const revision = transition.commit('good', newPRF, oldPRF);
    transition.retire('good', revision);
    // Epoch 1 of this context is committed, so a substitution there is refused at prepare.
    assert.throws(
      () =>
        transition.prepare('bad-committed', {
          oldWrapper: wrapRoot(oldPRF, root, h),
          newWrapper: wrapRoot(newPRF, c.random(), h2),
        }),
      { code: 'EPOCH_WATERMARK' },
    );
    assert.equal(journal.get('epoch', 'bad-committed'), undefined);
    // The root substitution check at commit runs in a fresh context.
    const contextID = c.random();
    transition.prepare('bad', {
      oldWrapper: wrapRoot(oldPRF, root, { ...h, contextID }),
      newWrapper: wrapRoot(newPRF, c.random(), { ...h2, contextID }),
    });
    assert.throws(() => transition.commit('bad', newPRF, oldPRF), /ROOT_CHANGED/);
    const leaf = evidenceLeaf('Certificate', Buffer.from('original')),
      bundle = createEvidencePackage('synthetic-plan', [leaf]);
    assert.equal(verifyEvidencePackage(bundle).closure, 'COMPLETE');
    assert.throws(
      () =>
        verifyEvidencePackage({
          ...bundle,
          plan: { ...bundle.plan, objects: { Certificate: c.random(64) } },
        }),
      { code: 'ECP_PLAN_OBJECT' },
    );
  } finally {
    journal.close();
  }
});
test('Remote CryptoKey recovers a lost HTTP response after journal reopen without signing again', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-remote-http-')),
    journalPath = join(directory, 'operations.sqlite');
  let journal = new Journal(journalPath);
  const holder = c.generate(),
    authority = c.generate(),
    issuer = p.name('Synthetic Authority'),
    certificate = p.issueCertificate(
      {
        publicKey: authority.publicKey,
        issuer,
        subject: issuer,
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      authority.privateKey,
    ),
    auth = c.b64u(c.random()),
    trustDomainID = c.random(),
    authorityResolver = exampleAuthorityResolver({
      trustDomainID,
      authorities: [{ certificate, roles: ['PERMIT_AUTHORITY'] }],
    }),
    provider = new SoftwareProvider(new Map([['document-key', holder]])),
    serviceOptions = {
      provider,
      permitCertificate: certificate,
      authorityResolver,
      audience: 'test-gateway',
      authorize: async ({ permit }) => {
        assert.equal(permit.proofMode, 'HUMAN_WEBAUTHN');
        return true;
      },
    };
  let signCalls = 0,
    committedResult = null,
    dropFirstResponse = true,
    service = new RemoteCryptoKeyService({ ...serviceOptions, journal });
  const sign = provider.sign.bind(provider);
  provider.sign = async (input) => {
    signCalls++;
    return sign(input);
  };
  const server = createServer(async (req, res) => {
      try {
        c.requireThat(req.headers.authorization === 'Bearer ' + auth, 'AUTH');
        const data = parseJSON((await readBody(req)).toString('utf8'));
        const path = req.url.split('/').at(-1),
          result = await service.handle(path, data);
        if (path === 'sign' && dropFirstResponse) {
          dropFirstResponse = false;
          committedResult = result;
          res.destroy();
          return;
        }
        sendJSON(res, 200, result);
      } catch (error) {
        sendJSON(res, 400, { error: error.code ?? 'INVALID_REQUEST' });
      }
    });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const remote = new RemoteCryptoKey({
        url: 'http://127.0.0.1:' + server.address().port,
        token: auth,
        allowLoopback: true,
      }),
      tbs = Buffer.from('Frozen exact synthetic TBS'),
      a = activationContext({
        trustDomainID,
        tbs,
        publicKey: holder.publicKey,
        simHash: c.random(64),
        certificateID: c.random(64),
        certificateRepresentationHash: c.random(64),
        transactionID: c.random(),
        policyHash: c.random(64),
        origin: 'https://example.org',
        rpID: 'example.org',
        audience: 'test-gateway',
      }),
      permit = issuePermit(a, {
        certificate,
        privateKey: authority.privateKey,
        activationEvidenceHash: c.random(64),
        proofMode: 'HUMAN_WEBAUTHN',
      }),
      args = { keyRef: 'document-key', tbs, operationID: c.b64u(a.operationID), permit };
    await assert.rejects(remote.sign(args), { name: 'TypeError' });
    assert.equal(signCalls, 1);
    journal.close();
    journal = null;
    journal = new Journal(journalPath);
    service = new RemoteCryptoKeyService({ ...serviceOptions, journal });
    const recovered = await remote.getOperationResult(args.operationID, {
        tbs,
        publicKey: holder.publicKey,
      }),
      signature = c.unb64u(recovered.signature);
    assert.equal(recovered.status, 'COMPLETED');
    assert.equal(recovered.operationID, args.operationID);
    assert.equal(recovered.tbsHash, c.b64u(c.sha512(tbs)));
    assert.equal(recovered.signature, committedResult.signature);
    assert(c.verify(tbs, signature, holder.publicKey));
    assert(c.equal(signature, await remote.sign(args)));
    assert.equal(signCalls, 1);
    await assert.rejects(remote.sign({ ...args, tbs: Buffer.from('changed') }), /HTTP_400/);
    assert.equal(signCalls, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    journal?.close();
    rmSync(directory, { recursive: true, force: true });
  }
});
