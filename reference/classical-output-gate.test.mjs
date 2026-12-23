import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  CLASSICAL_EXCEPTIONS,
  CLASSICAL_OUTPUT_UNSUPPORTED,
  CLASSICAL_EXCEPTION_UNKNOWN,
  ISO_18013_IDENTITY,
  OPENID_TRANSPORT,
  WEBAUTHN_EXTERNAL_AUTHENTICATOR,
  HARDWARE_KEY_ATTESTATION,
  CSC_REMOTE_SIGNING,
  GOOGLE_CLOUD_KMS,
  ACME_TLS_ACQUISITION,
  classicalExceptionEntry,
  classicalExceptionKnown,
  classicalExceptionCovers,
  classicalFixtureBinder,
} from './classical-exceptions.mjs';
import { CLASSICAL_ALGORITHMS } from './classical-deadline.mjs';
import { issueCRL, verifyCRL, issueOCSP, ocspRequest } from './revocation.mjs';
import { createCSR } from './enrollment.mjs';
import { signJWS, verifyJWS, encryptJWE, publicJWK } from './jose.mjs';
import { sign1, verify1 } from './cose.mjs';
import { issueMdoc, annexCRequest } from './mdoc.mjs';
import { CredentialIssuer } from './openid.mjs';
import { examplePasskey } from './example-passkey.mjs';
import { noteSignature } from './transparency.mjs';
import { SoftwareProvider, CSCProvider, GoogleKMSProvider } from './providers.mjs';
import { WindowsTPMProvider } from './windows-tpm.mjs';
import { AppleNativeProvider } from './native-driver.mjs';
import { remoteCryptoSign } from './browser.mjs';
import { prepareCAdESSignature } from './cades.mjs';
import { TimestampService } from './timestamp-service.mjs';
import { PasskeySigningRegistry } from './passkey-credentials.mjs';
import { PersonalMdocCA, prepareMdocDocument, DEVICE_SIGN_PROFILE } from './signer-mdoc.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { classicalFixtureKey, CLASSICAL_VERIFICATION_FIXTURE } from './classical-fixtures.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const UNKNOWN = 'NOT-A-NAMED-EXCEPTION';
// A classical key that no named exception covers: generated outside the gate.
const unbound = (type = 'ec') =>
  generateKeyPairSync(type, type === 'ec' ? { namedCurve: 'P-256' } : {});
const bound = (id, type = 'ec') => c.generate(type, { classicalException: id });
const refused = (fn, code = CLASSICAL_OUTPUT_UNSUPPORTED) => assert.throws(fn, { code });
const refusedAsync = (fn, code = CLASSICAL_OUTPUT_UNSUPPORTED) => assert.rejects(fn, { code });
// The call passes the gate; a later, unrelated input check may still refuse it.
function passesGate(fn) {
  try {
    fn();
  } catch (error) {
    assert.ok(
      ![CLASSICAL_OUTPUT_UNSUPPORTED, CLASSICAL_EXCEPTION_UNKNOWN].includes(error.code) &&
        !String(error.message).startsWith('CLASSICAL_'),
      String(error.code ?? error.message),
    );
  }
}
async function passesGateAsync(fn) {
  try {
    await fn();
  } catch (error) {
    assert.ok(
      ![CLASSICAL_OUTPUT_UNSUPPORTED, CLASSICAL_EXCEPTION_UNKNOWN].includes(error.code) &&
        !String(error.message).startsWith('CLASSICAL_'),
      String(error.code ?? error.message),
    );
  }
}

test('the registry names each ruled exception once, with rows, isolation and S2 algorithms', () => {
  assert.deepEqual(Object.keys(CLASSICAL_EXCEPTIONS).sort(), [
    ACME_TLS_ACQUISITION,
    CSC_REMOTE_SIGNING,
    GOOGLE_CLOUD_KMS,
    HARDWARE_KEY_ATTESTATION,
    ISO_18013_IDENTITY,
    OPENID_TRANSPORT,
    WEBAUTHN_EXTERNAL_AUTHENTICATOR,
  ]);
  const rows = new Set();
  for (const [id, entry] of Object.entries(CLASSICAL_EXCEPTIONS)) {
    assert.ok(Object.isFrozen(entry) && Object.isFrozen(entry.primitives), id);
    assert.equal(entry.postQuantumClaim, false, id);
    assert.ok(entry.rows.length > 0 && entry.isolation.length > 40, id);
    assert.ok(
      entry.deadlineAlgorithms.every((a) => CLASSICAL_ALGORITHMS.includes(a)),
      id,
    );
    for (const row of entry.rows) rows.add(row);
  }
  for (const row of ['P07', 'P10', 'P13', 'P14', 'P15', 'P16', 'P25', 'P30', 'V05', 'V13'])
    assert.ok(rows.has(row), row);
  // Verification-only exceptions admit no output, and no entry admits every primitive.
  assert.deepEqual(CLASSICAL_EXCEPTIONS[HARDWARE_KEY_ATTESTATION].primitives, []);
  for (const [id, entry] of Object.entries(CLASSICAL_EXCEPTIONS))
    assert.equal(entry.primitives.includes('*'), false, id);
});

test('no string identifier releases fixture output; the fixture token is unforgeable', () => {
  const old = 'CLASSICAL-VERIFICATION-FIXTURE';
  assert.equal(classicalExceptionEntry(old), undefined);
  assert.equal(classicalExceptionKnown(old), false);
  assert.equal(classicalExceptionCovers(old, 'core.sign'), false);
  refused(() => c.generate('ec', { classicalException: old }), CLASSICAL_EXCEPTION_UNKNOWN);
  refused(() => c.requireClassicalPrimitive('core.generate', old), CLASSICAL_EXCEPTION_UNKNOWN);
  refused(
    () => c.sign(Buffer.from('x'), unbound().privateKey, { classicalException: old }),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  refused(() => c.bindClassicalException(unbound().privateKey, old), CLASSICAL_EXCEPTION_UNKNOWN);
  // The token is a frozen object, not a string, and only classical-fixtures.mjs obtained it.
  assert.equal(typeof CLASSICAL_VERIFICATION_FIXTURE, 'object');
  assert.ok(Object.isFrozen(CLASSICAL_VERIFICATION_FIXTURE));
  assert.equal(String(Object.getPrototypeOf(CLASSICAL_VERIFICATION_FIXTURE)), 'null');
  assert.ok(classicalExceptionKnown(CLASSICAL_VERIFICATION_FIXTURE));
  refused(() => classicalFixtureBinder());
  for (const lookalike of [Object.freeze(Object.create(null)), {}, Symbol('fixture'), 1])
    refused(() => c.generate('ec', { classicalException: lookalike }), CLASSICAL_EXCEPTION_UNKNOWN);
  const k = classicalFixtureKey('ec');
  assert.equal(c.classicalExceptionOf(k.privateKey), CLASSICAL_VERIFICATION_FIXTURE);
  assert.ok(c.verify(Buffer.from('x'), c.sign(Buffer.from('x'), k.privateKey), k.publicKey));
});

test('core.generate refuses classical keys without a named exception', () => {
  for (const type of ['ec', 'ed25519']) {
    refused(() => c.generate(type));
    refused(() => c.generate(type, { classicalException: CSC_REMOTE_SIGNING }));
    refused(() => c.generate(type, { classicalException: UNKNOWN }), CLASSICAL_EXCEPTION_UNKNOWN);
    const k = c.generate(type, { classicalException: ISO_18013_IDENTITY });
    assert.equal(c.classicalExceptionOf(k.privateKey), ISO_18013_IDENTITY);
    assert.equal(c.classicalExceptionOf(k.publicKey), ISO_18013_IDENTITY);
  }
  // Post-quantum generation is unchanged and needs no exception.
  for (const type of ['ml-dsa-65', 'ml-dsa-87', 'ml-kem-768'])
    assert.equal(c.generate(type).privateKey.asymmetricKeyType, type);
});

test('core.sign refuses unbound classical keys and never gates verification', () => {
  const message = Buffer.from('classical output gate');
  for (const type of ['ec', 'ed25519']) {
    const k = unbound(type);
    refused(() => c.sign(message, k.privateKey));
    refused(
      () => c.sign(message, k.privateKey, { classicalException: UNKNOWN }),
      CLASSICAL_EXCEPTION_UNKNOWN,
    );
    refused(() => c.sign(message, k.privateKey, { classicalException: OPENID_TRANSPORT }));
    const s = c.sign(message, k.privateKey, { classicalException: ISO_18013_IDENTITY });
    assert.ok(c.verify(message, s, k.publicKey));
    // A signature made outside the gate still verifies.
    const external = nodeSign(type === 'ec' ? 'sha256' : null, message, k.privateKey);
    assert.ok(c.verify(message, external, k.publicKey));
  }
  // A key bound to one exception cannot be used under another.
  const iso = bound(ISO_18013_IDENTITY);
  refused(() =>
    c.sign(message, iso.privateKey, { classicalException: CLASSICAL_VERIFICATION_FIXTURE }),
  );
  refused(() => c.bindClassicalException(iso.privateKey, OPENID_TRANSPORT));
  refused(
    () => c.bindClassicalException(unbound().privateKey, UNKNOWN),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  refused(() => c.sign(message, 'not a key object'), 'NOT_SIGNING_KEY');
  const pq = c.generate('ml-dsa-65');
  assert.ok(c.verify(message, c.sign(message, pq.privateKey), pq.publicKey));
});

test('pki.issueCertificate gates classical issuer and subject keys', () => {
  const subject = p.name('Synthetic gate subject');
  const self = (k, options = {}) =>
    p.issueCertificate(
      { publicKey: k.publicKey, subject, issuer: subject, serial: 1, ca: true, ...options },
      k.privateKey,
    );
  refused(() => self(unbound()));
  refused(() => self(bound(OPENID_TRANSPORT)));
  passesGate(() => self(bound(ISO_18013_IDENTITY)));
  const unknownIssuer = unbound();
  refused(
    () => c.bindClassicalException(unknownIssuer.privateKey, UNKNOWN),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  refused(() => self(unknownIssuer));
  // A post-quantum issuer certifies a classical subject key only under a named exception.
  const ca = c.generate('ml-dsa-87'),
    leaf = (publicKey, options = {}) =>
      p.issueCertificate(
        {
          publicKey,
          subject,
          issuer: p.name('Synthetic PQ CA'),
          serial: 2,
          profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
          ...options,
        },
        ca.privateKey,
      );
  refused(() => leaf(unbound().publicKey));
  refused(() => leaf(unbound().publicKey, { classicalException: OPENID_TRANSPORT }));
  refused(
    () => leaf(unbound().publicKey, { classicalException: UNKNOWN }),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  passesGate(() => leaf(unbound().publicKey, { classicalException: ACME_TLS_ACQUISITION }));
  passesGate(() => leaf(c.generate('ml-dsa-65').publicKey));
});

test('CRL, OCSP and CSR issuance refuse classical keys outside their exceptions', () => {
  const issuer = p.name('Synthetic gate status issuer');
  const crl = (k) => issueCRL({ issuer, privateKey: k.privateKey, number: 1 });
  refused(() => crl(unbound()));
  refused(() => crl(bound(OPENID_TRANSPORT)));
  const iso = bound(ISO_18013_IDENTITY);
  // Verification of the classical CRL is not gated.
  assert.equal(verifyCRL(crl(iso), { issuer, publicKey: iso.publicKey }).overall, 'VALID');
  const ocsp = (k) => {
    const options = { issuer, issuerPublicKey: k.publicKey, serial: 7n },
      request = ocspRequest(options).raw;
    return issueOCSP(request, {
      issuer,
      issuerPublicKey: k.publicKey,
      privateKey: k.privateKey,
      records: new Map([['7', { status: 'GOOD' }]]),
    });
  };
  refused(() => ocsp(unbound()));
  refused(() => ocsp(bound(ISO_18013_IDENTITY)));
  passesGate(() => ocsp(classicalFixtureKey('ec')));
  const csr = (k) =>
    createCSR({ subject: issuer, publicKey: k.publicKey, privateKey: k.privateKey });
  refused(() => csr(unbound()));
  refused(() => csr(bound(ISO_18013_IDENTITY)));
  passesGate(() => csr(bound(ACME_TLS_ACQUISITION)));
  passesGate(() => csr(c.generate('ml-dsa-65')));
});

test('JWS, JWE, COSE_Sign1 and note signatures are gated by the exception that covers them', () => {
  const payload = Buffer.from('gate');
  refused(() => signJWS(payload, unbound().privateKey));
  const csc = unbound();
  c.bindClassicalException(csc.privateKey, CSC_REMOTE_SIGNING);
  refused(() => signJWS(payload, csc.privateKey));
  const openid = bound(OPENID_TRANSPORT);
  verifyJWS(signJWS(payload, openid.privateKey), openid.publicKey);
  // Verification never depends on a binding: the public key here is a fresh, unbound object.
  verifyJWS(signJWS(payload, openid.privateKey), c.publicFromDER(c.spki(openid.publicKey)));
  const recipient = publicJWK(bound(OPENID_TRANSPORT).publicKey);
  refused(() => encryptJWE({ a: 1 }, recipient));
  refused(() => encryptJWE({ a: 1 }, recipient, { classicalException: ISO_18013_IDENTITY }));
  refused(
    () => encryptJWE({ a: 1 }, recipient, { classicalException: UNKNOWN }),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  assert.equal(
    encryptJWE({ a: 1 }, recipient, { classicalException: OPENID_TRANSPORT }).split('.').length,
    5,
  );
  refused(() => sign1(payload, unbound().privateKey));
  refused(() => sign1(payload, bound(OPENID_TRANSPORT).privateKey));
  const iso = bound(ISO_18013_IDENTITY);
  assert.deepEqual(verify1(sign1(payload, iso.privateKey), iso.publicKey).payload, payload);
  const signer = (k) => ({ name: 'synthetic.example/gate', scheme: 'ed25519-cosign', ...k });
  const body = 'synthetic.example/gate\n1\n' + Buffer.alloc(32).toString('base64') + '\n';
  refused(() => noteSignature(body, signer(unbound('ed25519'))));
  refused(() => noteSignature(body, signer(bound(ISO_18013_IDENTITY, 'ed25519'))));
  passesGate(() => noteSignature(body, signer(classicalFixtureKey('ed25519'))));
});

test('providers: software signing, CSC, Google KMS, TPM, Secure Enclave and browser keys', async () => {
  const tbs = Buffer.from('provider gate');
  const software = (k) => new SoftwareProvider(new Map([['k', k]])).sign({ keyRef: 'k', tbs });
  await refusedAsync(() => software(unbound()));
  await refusedAsync(() => software(bound(ISO_18013_IDENTITY)));
  await passesGateAsync(() => software(classicalFixtureKey('ec')));
  await passesGateAsync(() => software(c.generate('ml-dsa-65')));
  const csc = (classicalException) =>
    new CSCProvider({
      url: 'https://csc.example',
      accessToken: 'synthetic',
      credentials: new Map(),
      authorize: async () => ({}),
      classicalException,
    });
  refused(() => csc());
  refused(() => csc(CLASSICAL_VERIFICATION_FIXTURE));
  refused(() => csc(UNKNOWN), CLASSICAL_EXCEPTION_UNKNOWN);
  passesGate(() => csc(CSC_REMOTE_SIGNING));
  const kms = (classicalException) =>
    new GoogleKMSProvider({
      credentials: new Map(),
      accessToken: async () => 'x',
      classicalException,
    });
  refused(() => kms());
  refused(() => kms(CSC_REMOTE_SIGNING));
  refused(() => kms(UNKNOWN), CLASSICAL_EXCEPTION_UNKNOWN);
  passesGate(() => kms(GOOGLE_CLOUD_KMS));
  refused(() => new WindowsTPMProvider());
  refused(() => new WindowsTPMProvider({ classicalException: ISO_18013_IDENTITY }));
  refused(
    () => new WindowsTPMProvider({ classicalException: UNKNOWN }),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  if (process.platform !== 'win32')
    assert.throws(
      () => new WindowsTPMProvider({ classicalException: CLASSICAL_VERIFICATION_FIXTURE }),
      { code: 'WINDOWS_REQUIRED' },
    );
  const apple = (classicalException) =>
    new AppleNativeProvider({
      executable: '/x',
      executableSHA256: '',
      reason: 'r',
      classicalException,
    });
  refused(() => apple());
  refused(() => apple(UNKNOWN), CLASSICAL_EXCEPTION_UNKNOWN);
  if (process.platform !== 'darwin')
    assert.throws(() => apple(CLASSICAL_VERIFICATION_FIXTURE), {
      code: 'APPLE_PLATFORM_OR_CONTEXT',
    });
  const remote = (classicalException) =>
    remoteCryptoSign(
      { key: {}, tbs, publicKeySPKI: Buffer.alloc(0) },
      { subtle: {}, classicalException },
    );
  await assert.rejects(() => remote(), /^Error: CLASSICAL_OUTPUT_UNSUPPORTED$/);
  await assert.rejects(
    () => remote(WEBAUTHN_EXTERNAL_AUTHENTICATOR),
    /CLASSICAL_OUTPUT_UNSUPPORTED/,
  );
  await assert.rejects(() => remote(UNKNOWN), /CLASSICAL_OUTPUT_UNSUPPORTED/);
  await assert.rejects(
    () => remote(CLASSICAL_VERIFICATION_FIXTURE),
    /REMOTE_CRYPTOKEY_UNAVAILABLE/,
  );
});

test('bare CAdES/PAdES signing and the standalone timestamp application are verify-only', () => {
  const k = classicalFixtureKey('ec'),
    subject = p.name('Synthetic AdES signer'),
    certificate = p.issueCertificate(
      { publicKey: k.publicKey, subject, issuer: subject, serial: 3, ca: true },
      k.privateKey,
    ),
    cades = (classicalException) =>
      prepareCAdESSignature({
        content: Buffer.from('content'),
        certificate,
        signingTime: c.now(),
        classicalException,
      });
  refused(() => cades());
  refused(() => cades(ISO_18013_IDENTITY));
  refused(() => cades(UNKNOWN), CLASSICAL_EXCEPTION_UNKNOWN);
  for (const id of [undefined, ISO_18013_IDENTITY, UNKNOWN])
    assert.equal(
      (() => {
        try {
          cades(id);
        } catch (error) {
          return error.overall;
        }
      })(),
      'UNSUPPORTED',
    );
  passesGate(() => cades(CLASSICAL_VERIFICATION_FIXTURE));
  const service = (classicalException) =>
    new TimestampService({
      journal: {},
      serviceID: 'synthetic',
      certificate,
      signer: { publicKeyDER: c.spki(k.publicKey), sign: async () => Buffer.alloc(64) },
      policyOID: '1.3.6.1.4.1.32473.1',
      clock: { read: async () => ({}) },
      readContext: async () => ({}),
      ...(classicalException === undefined ? {} : { classicalException }),
    });
  refused(() => service());
  refused(() => service(ISO_18013_IDENTITY));
  refused(() => service(UNKNOWN));
  passesGate(() => service(CLASSICAL_VERIFICATION_FIXTURE));
});

test('DEVICE_KEY, PASSKEY_KEY and v2 issuance refuse; passkey raw signing needs its exception', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const issuer = bound(ISO_18013_IDENTITY),
    subject = p.name('Synthetic v2 issuer'),
    certificate = p.issueCertificate(
      { publicKey: issuer.publicKey, subject, issuer: subject, serial: 4, ca: true },
      issuer.privateKey,
    );
  refused(
    () =>
      new PersonalMdocCA({
        issuer: 'https://issuer.example',
        privateKey: issuer.privateKey,
        certificate,
        allowLegacyClassical: true,
      }),
  );
  const documentOptions = (publicKey, classicalException) => ({
    credential: Buffer.from('opaque credential'),
    publicKey,
    context: {
      schemaVersion: 1,
      trustDomainID: c.random(32),
      profileID: DEVICE_SIGN_PROFILE,
      container: 'COSE',
      adapterID: 'certconcord-mdoc-document-v1',
      credentialType: 'MDOC',
    },
    simHash: c.random(64),
    policyHash: c.random(64),
    classicalException,
  });
  const mdocDocument = Buffer.from('document');
  refused(() => prepareMdocDocument(mdocDocument, documentOptions(unbound().publicKey)));
  refused(() =>
    prepareMdocDocument(mdocDocument, documentOptions(bound(ISO_18013_IDENTITY).publicKey)),
  );
  refused(() =>
    prepareMdocDocument(
      mdocDocument,
      documentOptions(unbound().publicKey, WEBAUTHN_EXTERNAL_AUTHENTICATOR),
    ),
  );
  refused(
    () => prepareMdocDocument(mdocDocument, documentOptions(unbound().publicKey, UNKNOWN)),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  // The selected component no longer prepares a classical signing document,
  // even when a test-only fixture token passed the Framework output gate.
  assert.throws(() =>
    prepareMdocDocument(
      mdocDocument,
      documentOptions(unbound().publicKey, CLASSICAL_VERIFICATION_FIXTURE),
    ), { code: 'MDOC_DOCUMENT_ALGORITHM' });
  for (const options of [
    { documentKeyMode: 'DEVICE_KEY' },
    { documentKeyMode: 'PASSKEY_KEY' },
    { issuerModel: 'direct' },
    { attestationFactory: () => undefined },
    { nativeMdocSuite: 'legacy-v2' },
    { mirrorSchemes: ['ed25519-cosign', 'ed25519-cosign', 'ed25519-cosign'] },
    { documentKeyMode: 'DEVICE_KEY', classicalException: ISO_18013_IDENTITY },
  ])
    await refusedAsync(() => runFoundationDemo(options));
  await refusedAsync(
    () => runFoundationDemo({ documentKeyMode: 'DEVICE_KEY', classicalException: UNKNOWN }),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  for (const flag of ['--device-key', '--raw-passkey', '--direct']) {
    const r = spawnSync(process.execPath, [join(here, 'foundation-demo.mjs'), flag], {
      encoding: 'utf8',
    });
    assert.notEqual(r.status, 0, flag);
    assert.match(r.stderr, /CLASSICAL_OUTPUT_UNSUPPORTED/, flag);
  }
  const registry = (classicalException) =>
    new PasskeySigningRegistry({
      journal: {},
      trustDomainID: c.random(),
      policyHash: c.random(64),
      rpID: 'website.example',
      origin: 'https://website.example',
      certificateVerifier: () => true,
      classicalException,
    });
  refused(() => registry());
  refused(() => registry(OPENID_TRANSPORT));
  refused(() => registry(UNKNOWN), CLASSICAL_EXCEPTION_UNKNOWN);
  passesGate(() => registry(WEBAUTHN_EXTERNAL_AUTHENTICATOR));
  // The passkey CMS container carries the authenticator's value only under its exception.
  const { evidence, document } = await runPasskeyDemo();
  const container = (classicalException) =>
    p.prepareCMS({ content: document, certificate: evidence.certificate, classicalException });
  refused(() => container());
  refused(() => container(OPENID_TRANSPORT));
  refused(() => container(UNKNOWN), CLASSICAL_EXCEPTION_UNKNOWN);
  assert.ok(container(WEBAUTHN_EXTERNAL_AUTHENTICATOR).tbs.length > 0);
});

// Every gated primitive, invoked with a key bound to `id` (or with `id` named explicitly where
// the primitive has no key of its own).
const subjectName = p.name('Synthetic matrix subject');
const pqSubject = c.generate('ml-dsa-65');
const pqCA = c.generate('ml-dsa-87');
const fixtureSigner = classicalFixtureKey('ec');
const fixtureCertificate = p.issueCertificate(
  {
    publicKey: fixtureSigner.publicKey,
    subject: subjectName,
    issuer: subjectName,
    serial: 9,
    ca: true,
  },
  fixtureSigner.privateKey,
);
let passkeyCMS;
const matrixBody = 'synthetic.example/matrix\n1\n' + Buffer.alloc(32).toString('base64') + '\n';
const keyFor = (id, type = 'ec') =>
  CLASSICAL_EXCEPTIONS[id].primitives.includes('core.generate')
    ? bound(id, type)
    : (() => {
        const k = unbound(type);
        c.bindClassicalException(k.privateKey, id);
        c.bindClassicalException(k.publicKey, id);
        return k;
      })();
const matrix = {
  'core.sign': (id) => c.sign(Buffer.from('m'), keyFor(id).privateKey),
  'pki.issueCertificate': (id) =>
    p.issueCertificate(
      { publicKey: pqSubject.publicKey, subject: subjectName, issuer: subjectName, serial: 1 },
      keyFor(id).privateKey,
    ),
  'pki.classicalSubject': (id) =>
    p.issueCertificate(
      {
        publicKey: keyFor(id).publicKey,
        subject: subjectName,
        issuer: p.name('Synthetic PQ CA'),
        serial: 2,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      pqCA.privateKey,
    ),
  'pki.signCMS': (id) =>
    p.signCMS(
      { content: Buffer.from('m'), certificate: fixtureCertificate },
      keyFor(id).privateKey,
    ),
  // A Passkey certificate: the only CMS container profile with a classical signer.
  'pki.prepareCMS': (id) =>
    p.prepareCMS({
      content: passkeyCMS.document,
      certificate: passkeyCMS.evidence.certificate,
      classicalException: id,
    }),
  'revocation.issueCRL': (id) =>
    issueCRL({ issuer: subjectName, privateKey: keyFor(id).privateKey, number: 1 }),
  'revocation.issueOCSP': (id) => {
    const k = keyFor(id),
      options = { issuer: subjectName, issuerPublicKey: k.publicKey, serial: 7n };
    return issueOCSP(ocspRequest(options).raw, {
      ...options,
      privateKey: k.privateKey,
      records: new Map([['7', { status: 'GOOD' }]]),
    });
  },
  'enrollment.createCSR': (id) => {
    const k = keyFor(id);
    return createCSR({ subject: subjectName, publicKey: k.publicKey, privateKey: k.privateKey });
  },
  'jose.signJWS': (id) => signJWS(Buffer.from('m'), keyFor(id).privateKey),
  'jose.encryptJWE': (id) =>
    encryptJWE({ a: 1 }, publicJWK(fixtureSigner.publicKey), { classicalException: id }),
  'cose.sign1': (id) => sign1(Buffer.from('m'), keyFor(id).privateKey),
  'transparency.noteSignature': (id) =>
    noteSignature(matrixBody, {
      name: 'synthetic.example/matrix',
      scheme: 'ed25519-cosign',
      ...keyFor(id, 'ed25519'),
    }),
  'mdoc.issueMdoc': (id) =>
    issueMdoc({ privateKey: keyFor(id).privateKey, certificate: fixtureCertificate, claims: {} }),
  'passkey.rawSigning': (id) =>
    new PasskeySigningRegistry({
      journal: {},
      trustDomainID: c.random(),
      policyHash: c.random(64),
      rpID: 'website.example',
      origin: 'https://website.example',
      certificateVerifier: () => true,
      classicalException: id,
    }),
  'openid.mdocProofES256': (id) =>
    new CredentialIssuer({
      issuer: 'https://issuer.example',
      statusURI: 'https://issuer.example/status',
      journal: {},
      privateKey: pqSubject.privateKey,
      mdocProofAlgorithms: ['ES256'],
      classicalException: id,
    }),
};

test('cross-primitive matrix: a production exception releases only the primitives it lists', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  passkeyCMS = await runPasskeyDemo();
  const production = Object.keys(CLASSICAL_EXCEPTIONS);
  let refusedCount = 0;
  for (const id of production)
    for (const [primitive, invoke] of Object.entries(matrix)) {
      const label = id + ' on ' + primitive;
      if (classicalExceptionCovers(id, primitive)) passesGate(() => invoke(id));
      else {
        assert.throws(() => invoke(id), { code: CLASSICAL_OUTPUT_UNSUPPORTED }, label);
        refusedCount++;
      }
    }
  // The cases Review named explicitly.
  for (const [id, primitive] of [
    [WEBAUTHN_EXTERNAL_AUTHENTICATOR, 'pki.signCMS'],
    [WEBAUTHN_EXTERNAL_AUTHENTICATOR, 'cose.sign1'],
    [WEBAUTHN_EXTERNAL_AUTHENTICATOR, 'jose.signJWS'],
    [WEBAUTHN_EXTERNAL_AUTHENTICATOR, 'revocation.issueCRL'],
    [WEBAUTHN_EXTERNAL_AUTHENTICATOR, 'transparency.noteSignature'],
    [ISO_18013_IDENTITY, 'pki.signCMS'],
    [ISO_18013_IDENTITY, 'transparency.noteSignature'],
    [OPENID_TRANSPORT, 'pki.issueCertificate'],
  ]) {
    assert.equal(classicalExceptionCovers(id, primitive), false, id + ' ' + primitive);
    assert.throws(() => matrix[primitive](id), { code: CLASSICAL_OUTPUT_UNSUPPORTED });
  }
  assert.ok(refusedCount > production.length * 8);
  // pki.issueCertificate stays on the WebAuthn list for the authenticator vendor attestation
  // chain only: its root and attestation certificate are P-256, issued by a P-256 key.
  const authenticator = examplePasskey();
  for (const raw of [authenticator.rootCertificate, authenticator.attestationCertificate]) {
    const parsed = p.parseCertificate(raw);
    assert.equal(parsed.publicKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
  }
});

test('Annex C HPKE is reached only from mdoc.mjs and its recipient key is ISO-bound', () => {
  const importers = [];
  const walk = (dir) => {
    for (const dirent of readdirSync(dir, { withFileTypes: true })) {
      const entry = dirent.name;
      if (['node_modules', 'dist', 'vendor'].includes(entry)) continue;
      const path = join(dir, entry);
      if (dirent.isDirectory()) walk(path);
      else if (
        dirent.isFile() &&
        entry.endsWith('.mjs') &&
        /['"]@hpke\//.test(readFileSync(path, 'utf8'))
      )
        importers.push(path.slice(here.length + 1));
    }
  };
  walk(here);
  assert.deepEqual(importers, ['mdoc.mjs']);
  const reader = bound(ISO_18013_IDENTITY),
    readerName = p.name('Synthetic Annex C reader'),
    readerCertificate = p.issueCertificate(
      { publicKey: reader.publicKey, subject: readerName, issuer: readerName, serial: 5, ca: true },
      reader.privateKey,
    ),
    session = annexCRequest({
      origin: 'https://verifier.example',
      requested: new Map([['org.iso.18013.5.1', ['family_name']]]),
      readerKey: reader.privateKey,
      readerCertificate,
    });
  assert.equal(c.classicalExceptionOf(session.privateKey), ISO_18013_IDENTITY);
  assert.equal(session.privateKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
});

test('CredentialIssuer selects ML-DSA-65 holder proofs; ES256 needs the ISO exception', () => {
  const issuer = (options) =>
    new CredentialIssuer({
      issuer: 'https://issuer.example',
      statusURI: 'https://issuer.example/status',
      journal: {},
      privateKey: pqSubject.privateKey,
      ...options,
    });
  assert.deepEqual(issuer({}).mdocProofAlgorithms, ['ML-DSA-65']);
  refused(() => issuer({ mdocProofAlgorithms: ['ES256'] }));
  refused(() => issuer({ mdocProofAlgorithms: ['ES256'], classicalException: OPENID_TRANSPORT }));
  refused(
    () => issuer({ mdocProofAlgorithms: ['ES256'], classicalException: UNKNOWN }),
    CLASSICAL_EXCEPTION_UNKNOWN,
  );
  assert.deepEqual(
    issuer({ mdocProofAlgorithms: ['ES256'], classicalException: ISO_18013_IDENTITY })
      .mdocProofAlgorithms,
    ['ES256'],
  );
});

// Test, fixture, vector and diagnostic modules that may use the fixture exception.
const fixtureModule = (file) =>
  /\.test\.mjs$|-fixtures?\.mjs$|^fixtures-|-child\.mjs$/.test(file) ||
  [
    'classical-fixtures.mjs',
    'verify-vectors.mjs',
    'mtc08-cms-vectors.mjs',
    'human-mdoc-vectors.mjs',
    'hardware-check.mjs',
    'tpm-simulator-check.mjs',
  ].includes(file);

test('no production module reaches the classical fixture generator or the fixture exception', () => {
  const offenders = [];
  for (const dir of ['.', 'sdk', 'storage', 'governance', 'interop']) {
    let files;
    try {
      files = readdirSync(join(here, dir)).filter((f) => f.endsWith('.mjs'));
    } catch {
      continue;
    }
    for (const file of files) {
      if (dir === '.' && fixtureModule(file)) continue;
      if (dir === '.' && file === 'classical-exceptions.mjs') continue;
      const text = readFileSync(join(here, dir, file), 'utf8');
      if (
        /classical-fixtures\.mjs|CLASSICAL_VERIFICATION_FIXTURE|classicalFixtureBinder/.test(text)
      )
        offenders.push(join(dir, file));
    }
  }
  assert.deepEqual(offenders, []);
});

test('only classical-fixtures.mjs imports the fixture binder; the old string id is gone', () => {
  const root = resolve(here, '..'),
    binder = [],
    oldString = [];
  const walk = (dir) => {
    for (const dirent of readdirSync(dir, { withFileTypes: true })) {
      const entry = dirent.name;
      if (['node_modules', 'dist', '.git', '.runtime'].includes(entry)) continue;
      const path = join(dir, entry);
      if (dirent.isDirectory()) walk(path);
      else if (dirent.isFile() && /\.(mjs|js|cjs|ts)$/.test(entry)) {
        const text = readFileSync(path, 'utf8'),
          rel = path.slice(root.length + 1);
        if (
          /classicalFixtureBinder/.test(text) &&
          !['reference/classical-fixtures.mjs', 'reference/classical-exceptions.mjs'].includes(
            rel,
          ) &&
          rel !== 'reference/classical-output-gate.test.mjs'
        )
          binder.push(rel);
        if (
          text.includes('CLASSICAL-VERIFICATION-' + 'FIXTURE') &&
          rel !== 'reference/classical-output-gate.test.mjs'
        )
          oldString.push(rel);
      }
    }
  };
  walk(root);
  assert.deepEqual(binder, []);
  assert.deepEqual(oldString, []);
});

test('the SDK entry point does not reach the classical fixture generator', () => {
  const seen = new Set(),
    pending = [resolve(here, 'sdk/public.mjs')];
  while (pending.length) {
    const file = pending.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(/(?:from|import)\s*\(?\s*['"](\.{1,2}\/[^'"]+\.mjs)['"]/g))
      pending.push(resolve(dirname(file), m[1]));
  }
  assert.ok(seen.has(resolve(here, 'core.mjs')));
  assert.ok(seen.has(resolve(here, 'classical-exceptions.mjs')));
  assert.equal(seen.has(resolve(here, 'classical-fixtures.mjs')), false);
});
