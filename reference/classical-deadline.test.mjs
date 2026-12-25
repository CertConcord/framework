import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkPrimeSync,
  constants,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  publicEncrypt,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { createERS, renewERS, verifyERSPreservation } from './archive.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { CredentialLog, verifyCredentialLog } from './credential-log.mjs';
import { TlogMirror, noteSignature } from './transparency.mjs';
import { verifyPasskeyOperation } from './passkey-credentials.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import {
  CLASSICAL_ALGORITHMS,
  CLASSICAL_TIER_DEADLINES,
  UNSUPPORTED_CLASSICAL_ALGORITHM,
  classicalDeadlineFailure,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  cmsSignatureValue,
} from './classical-deadline.mjs';
import { inspectRFC3161Token } from './ades-cms.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  classicalTimestampAuthority,
  mldsa44Token,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';
import { classicalFixtureKey, fixtureKey, bindClassicalFixture } from './classical-fixtures.mjs';

// S2: per-algorithm classical signature deadlines on the verification side. Every key and
// signature here is generated per run; the times sit around the tier A default deadline D of
// P-256 and Ed25519. DB is the tier B default of P-384, P-521 and RSA.
const D = CLASSICAL_TIER_DEADLINES.A,
  DB = CLASSICAL_TIER_DEADLINES.B,
  NO_POE = 'INDETERMINATE CLASSICAL_DEADLINE_NO_POE',
  CONFIG = 'INVALID CLASSICAL_DEADLINE_CONFIG',
  OID_SHA384 = '2.16.840.1.101.3.4.2.2';
const outcome = (callback) => {
  try {
    callback();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};
const sha256hex = (value) => createHash('sha256').update(value).digest('hex');
// A GeneralizedTime string for whole seconds plus an optional fraction such as '999'.
const generalized = (seconds, fraction) =>
  new Date(seconds * 1000).toISOString().slice(0, 19).replace(/[-:T]/g, '') +
  (fraction ? '.' + fraction : '') +
  'Z';
const accuracy = { none: c.seq(), second: c.seq(c.integer(1)) };
accuracy.micros999 = c.seq(c.der(0x81, Buffer.from([0x03, 0xe7])));
accuracy.millis1 = c.seq(c.der(0x80, Buffer.from([1])));

const root = c.generate('ml-dsa-87'),
  rootName = p.name('Synthetic S2 root');
let serial = 100;
// A certificate under the synthetic root. A key type that the certificate profiles refuse
// (RSA, secp256k1), or an end that they do not issue, is placed into an issued template and
// signed again by the root.
function certify(publicKey, profileID = 'CERTCONCORD-SERVICE-SIGN-v1', notAfter) {
  const options = {
    serial: serial++,
    issuer: rootName,
    subject: p.name('Synthetic S2 subject ' + serial),
    profileID,
    notBefore: D - 86400,
    notAfter: D + 20 * 86400,
  };
  const issued = publicKey.asymmetricKeyType !== 'rsa' && publicKey.asymmetricKeyDetails?.namedCurve !== 'secp256k1';
  if (issued && notAfter === undefined) return p.issueCertificate({ ...options, publicKey }, root.privateKey);
  const template = c
    .parseDER(
      p.parseCertificate(p.issueCertificate({ ...options, publicKey: issued ? publicKey : classicalFixtureKey('ec').publicKey }, root.privateKey)).tbs,
    )
    .children.map((n) => n.raw);
  template[6] = c.spki(publicKey);
  if (notAfter !== undefined)
    template[4] = c.seq(c.parseDER(template[4]).children[0].raw, c.der(23, Buffer.from(generalized(notAfter).slice(2))));
  const tbs = c.seq(...template);
  return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
}

const signers = {
  'ecdsa-p256': () => {
    const key = classicalFixtureKey('ec');
    return { key, hashOID: p.OID.sha256, hash: 'sha256', sigAlg: c.seq(c.oid('1.2.840.10045.4.3.2')) };
  },
  'ecdsa-p384': () => {
    const key = bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-384' }));
    return { key, hashOID: OID_SHA384, hash: 'sha384', sigAlg: c.seq(c.oid('1.2.840.10045.4.3.3')) };
  },
  'ecdsa-secp256k1': () => {
    const key = bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }));
    return { key, hashOID: p.OID.sha256, hash: 'sha256', sigAlg: c.seq(c.oid('1.2.840.10045.4.3.2')) };
  },
  rsa: () => {
    const key = bindClassicalFixture(generateKeyPairSync('rsa', { modulusLength: 2048 }));
    return {
      key,
      hashOID: p.OID.sha256,
      hash: 'sha256',
      sigAlg: c.seq(c.oid('1.2.840.113549.1.1.1'), c.der(5, Buffer.alloc(0))),
      padding: constants.RSA_PKCS1_PADDING,
    };
  },
};

// A detached RFC 5652 SignedData over `content` with one SignerInfo under `certificate`.
function signedDocument(algorithm, content, { tamper = false } = {}) {
  const s = signers[algorithm](),
    certificate = certify(s.key.publicKey),
    parsed = p.parseCertificate(certificate);
  const signed = c.set(
    p.attribute(p.OID.contentType, c.oid(p.OID.data)),
    p.attribute(p.OID.messageDigest, c.octet(createHash(s.hash).update(content).digest())),
    p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
  );
  const key = s.padding ? { key: s.key.privateKey, padding: s.padding } : s.key.privateKey;
  const signature = cryptoSign(s.hash, tamper ? Buffer.from('other') : signed, key);
  const signer = c.seq(
    c.integer(1),
    c.seq(parsed.issuer, c.integer(parsed.serial)),
    p.algID(s.hashOID),
    c.der(0xa0, c.parseDER(signed).value),
    s.sigAlg,
    c.octet(signature),
  );
  const cms = c.seq(
    c.oid(p.OID.signed),
    c.der(
      0xa0,
      c.seq(c.integer(1), c.set(p.algID(s.hashOID)), c.seq(c.oid(p.OID.data)), c.der(0xa0, certificate), c.set(signer)),
    ),
  );
  return { cms, certificate, signature, content };
}

// An EXTERNAL-RFC3161 TSA signing with ML-DSA-65, whose tokens carry a chosen GeneralizedTime
// (with milliseconds) and a chosen accuracy, so that exact upper bounds can be placed.
function postQuantumTSA(notAfter) {
  const key = c.generate('ml-dsa-65'),
    policy = '1.3.6.1.4.1.32473.90.9',
    certificate = certify(key.publicKey, 'CERTCONCORD-TSA-v1', notAfter),
    parsed = p.parseCertificate(certificate);
  let next = 1n;
  const issue = (
    imprint,
    time,
    precision = accuracy.second,
    contentType = p.OID.tstInfo,
    hashAlgorithm = p.algID(p.OID.sha512),
    ess = true,
  ) => {
    const info = c.seq(
      c.integer(1),
      c.oid(policy),
      c.seq(hashAlgorithm, c.octet(imprint)),
      c.integer(next++),
      c.der(24, Buffer.from(time)),
      precision,
    );
    const signed = c.set(
      p.attribute(p.OID.contentType, c.oid(contentType)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(info))),
      ...(ess ? [p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate))))))] : []),
    );
    const signer = c.seq(
      c.integer(1),
      c.seq(parsed.issuer, c.integer(parsed.serial)),
      p.algID(p.OID.sha512),
      c.der(0xa0, c.parseDER(signed).value),
      c.seq(c.oid('2.16.840.1.101.3.4.3.18')),
      c.octet(cryptoSign(null, signed, key.privateKey)),
    );
    return c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(3),
          c.set(p.algID(p.OID.sha512)),
          c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
          c.der(0xa0, certificate),
          c.set(signer),
        ),
      ),
    );
  };
  return {
    issue,
    trust: {
      certificate,
      issuerKey: root.publicKey,
      trustedIssuerName: Buffer.from(parsed.issuer),
      policy,
      signatureProfile: 'EXTERNAL-RFC3161',
      status: () => true,
    },
  };
}

const content = Buffer.from('S2 classical document\n'),
  pqTSA = postQuantumTSA(),
  // Its certificate is still valid after the tier B deadlines.
  longTSA = postQuantumTSA(DB + 86400),
  doc = signedDocument('ecdsa-p256', content),
  imprintOf = (signature) => c.sha512(signature);
// A post-quantum signature timestamp over doc's signature value at a chosen time.
const stamp = (time, precision, document = doc, tsa = pqTSA) => ({
  token: tsa.issue(imprintOf(document.signature), time, precision),
  trust: tsa.trust,
});
const verify = (options = {}, document = doc) =>
  outcome(() =>
    verifyClassicalCMS(document.cms, {
      content: document.content,
      certificate: document.certificate,
      ...options,
    }),
  );
const after = D + 3600;

test('S2 code table: a P-256 CMS signature before and after its deadline', () => {
  const covered = stamp(generalized(D - 100)),
    late = stamp(generalized(D + 10));
  // [label, options, result]
  for (const [label, options, expected] of [
    ['before the deadline, no cover', { at: D - 1 }, 'VALID'],
    ['before the deadline, post-quantum cover', { at: D - 1, signatureTimestamp: covered }, 'VALID'],
    ['at the deadline, no cover', { at: D }, NO_POE],
    ['after the deadline, no cover', { at: after }, NO_POE],
    ['after the deadline, cover bound before it', { at: after, signatureTimestamp: covered }, 'VALID'],
    ['after the deadline, cover bound equal to it', { at: after, signatureTimestamp: stamp(generalized(D - 1)) }, NO_POE],
    ['after the deadline, cover bound after it', { at: after, signatureTimestamp: late }, NO_POE],
  ])
    assert.equal(verify(options), expected, label);
  const result = verifyClassicalCMS(doc.cms, {
    content,
    certificate: doc.certificate,
    at: after,
    signatureTimestamp: covered,
  });
  assert.equal(result.algorithm, 'ecdsa-p256');
  assert.equal(result.deadline, D);
  assert.equal(result.classicalDeadline, 'COVERED');
  assert.equal(result.postQuantumCoverMicros, String(BigInt(D - 99) * 1000000n));
  // The signature hash is the SignerInfo signature value only, never the whole CMS.
  assert.equal(result.signatureHash, sha256hex(doc.signature));
  assert.notEqual(result.signatureHash, sha256hex(doc.cms));
  assert.equal(
    verifyClassicalCMS(doc.cms, { content, certificate: doc.certificate, at: D - 1 }).classicalDeadline,
    'NOT_REACHED',
  );
});

test('S2 compares the exact cover upper bound with the deadline', () => {
  // [label, GeneralizedTime, accuracy, result]: bounds in microseconds around D.
  for (const [label, time, precision, expected] of [
    ['deadline minus one microsecond', generalized(D - 1, '999'), accuracy.micros999, 'VALID'],
    ['deadline minus one millisecond', generalized(D - 1, '999'), accuracy.none, 'VALID'],
    ['exactly the deadline from a fraction', generalized(D - 1, '999'), accuracy.millis1, NO_POE],
    ['deadline plus one millisecond', generalized(D, '001'), accuracy.none, NO_POE],
    ['deadline plus one microsecond', generalized(D - 1, '999'), c.seq(c.der(0x80, Buffer.from([1])), c.der(0x81, Buffer.from([1]))), NO_POE],
  ])
    assert.equal(verify({ at: after, signatureTimestamp: stamp(time, precision) }), expected, label);
  // A cover without accuracy has no upper bound at all.
  assert.equal(
    verify({ at: after, signatureTimestamp: { token: pqTSA.issue(imprintOf(doc.signature), generalized(D - 100), Buffer.alloc(0)), trust: pqTSA.trust } }),
    'INDETERMINATE SIGNATURE_TIMESTAMP_ACCURACY_REQUIRED',
  );
});

// RFC 3161 as updated by draft-housley-lamps-rfc3161-update-02 section 5: the content-type
// signed attribute of a timestamp must be id-ct-TSTInfo. id-data there is its own INVALID code.
test('a timestamp whose content-type attribute is id-data is INVALID CMS_CONTENT_TYPE_ATTRIBUTE', () => {
  const token = pqTSA.issue(imprintOf(doc.signature), generalized(D - 100), accuracy.second, p.OID.data);
  for (const at of [D - 1, after])
    assert.equal(
      verify({ at, signatureTimestamp: { token, trust: pqTSA.trust } }),
      'INVALID CMS_CONTENT_TYPE_ATTRIBUTE',
    );
});

test('S2 INVALID outranks the deadline result at either time', () => {
  const tampered = signedDocument('ecdsa-p256', content, { tamper: true });
  for (const at of [D - 1, after])
    for (const signatureTimestamp of [undefined, stamp(generalized(D - 100), accuracy.second, tampered)])
      assert.equal(verify({ at, signatureTimestamp }, tampered), 'INVALID CMS_SIGNATURE', String(at));
  // A cover over another signature value is a binding failure, not a missing cover.
  const other = signedDocument('ecdsa-p256', content);
  assert.equal(
    verify({ at: after, signatureTimestamp: stamp(generalized(D - 100), accuracy.second, other) }),
    'INVALID TSA_REQUEST_BINDING',
  );
});

test('a signature timestamp counts until the end of its TSA certificate', () => {
  const EXPIRED = 'INDETERMINATE SIGNATURE_TIMESTAMP_TSA_EXPIRED_NO_POE',
    end = after + 100,
    tsa = postQuantumTSA(end),
    signatureTimestamp = stamp(generalized(D - 100), accuracy.second, doc, tsa),
    // The relying party's own source, for example an evidence record over the document.
    classicalCoverage = (query) =>
      query.signatureHash === sha256hex(doc.signature) ? { coverUpperBound: D - 50 } : undefined,
    p384 = signedDocument('ecdsa-p384', content),
    tampered = signedDocument('ecdsa-p256', content, { tamper: true });
  // [label, options, document, result]
  for (const [label, options, document, expected] of [
    ['one second before the end', { at: end - 1, signatureTimestamp }, doc, 'VALID'],
    ['at the end', { at: end, signatureTimestamp }, doc, EXPIRED],
    ['after the end', { at: end + 1, signatureTimestamp }, doc, EXPIRED],
    // The record says nothing about this token. Without the token it covers the signature.
    ['next to a valid record', { at: end, signatureTimestamp, classicalCoverage }, doc, EXPIRED],
    ['the record alone', { at: end, classicalCoverage }, doc, 'VALID'],
    [
      'where the signature needs no cover',
      { at: end, signatureTimestamp: stamp(generalized(D - 100), accuracy.second, p384, tsa) },
      p384,
      EXPIRED,
    ],
    [
      'too late for the deadline',
      { at: end, signatureTimestamp: stamp(generalized(D + 10), accuracy.second, doc, tsa) },
      doc,
      NO_POE,
    ],
    [
      'a wrong signature',
      { at: end, signatureTimestamp: stamp(generalized(D - 100), accuracy.second, tampered, tsa) },
      tampered,
      'INVALID CMS_SIGNATURE',
    ],
    [
      'a revoked TSA',
      {
        at: end,
        signatureTimestamp: {
          token: signatureTimestamp.token,
          trust: { ...tsa.trust, status: () => ({ overall: 'INVALID', reason: 'TSA_REVOKED' }) },
        },
      },
      doc,
      'INVALID TSA_REVOKED',
    ],
  ])
    assert.equal(verify(options, document), expected, label);
});

test('S2 deadlines are per algorithm and configurable earlier or later', () => {
  const p384 = signedDocument('ecdsa-p384', content);
  // [label, document, options, result]
  for (const [label, document, options, expected] of [
    ['later P-256 deadline', doc, { at: after, classicalDeadlines: { 'ecdsa-p256': after + 1 } }, 'VALID'],
    ['earlier P-256 deadline', doc, { at: D - 3600, classicalDeadlines: { 'ecdsa-p256': D - 7200 } }, NO_POE],
    ['earlier deadline, cover after it', doc, { at: D - 1, classicalDeadlines: { 'ecdsa-p256': D - 7200 }, signatureTimestamp: stamp(generalized(D - 7100)) }, NO_POE],
    ['earlier deadline, cover before it', doc, { at: D - 1, classicalDeadlines: { 'ecdsa-p256': D - 7200 }, signatureTimestamp: stamp(generalized(D - 7300)) }, 'VALID'],
    ['another algorithm configured', doc, { at: after, classicalDeadlines: { 'ecdsa-p384': after + 1, rsa: after + 1 } }, NO_POE],
    ['P-384 later deadline', p384, { at: after, classicalDeadlines: { 'ecdsa-p384': after + 1 } }, 'VALID'],
    ['P-384 after tier A, before its tier B default', p384, { at: after }, 'VALID'],
    ['P-384 tier B default deadline', p384, { at: DB + 3600, classicalDeadlines: { 'ecdsa-p256': DB + 3601 } }, NO_POE],
    ['deadline zero', doc, { at: D - 1, classicalDeadlines: { 'ecdsa-p256': 0 } }, NO_POE],
  ])
    assert.equal(verify(options, document), expected, label);
  assert.equal(
    verifyClassicalCMS(p384.cms, { content, certificate: p384.certificate, at: D - 1 }).algorithm,
    'ecdsa-p384',
  );
});

test('S2 RSA signatures of every length share the rsa deadline', () => {
  // rsa is tier B.
  const rsa = signedDocument('rsa', content);
  const options = (extra) => ({ content, certificate: rsa.certificate, ...extra });
  const afterB = DB + 3600;
  assert.equal(verifyClassicalCMS(rsa.cms, options({ at: D - 1 })).algorithm, 'rsa');
  assert.equal(verifyClassicalCMS(rsa.cms, options({ at: after })).deadline, DB);
  assert.equal(verify({ at: afterB }, rsa), NO_POE);
  assert.equal(verify({ at: afterB, classicalDeadlines: { rsa: afterB + 1 } }, rsa), 'VALID');
  assert.equal(verify({ at: afterB, classicalDeadlines: { 'ecdsa-p256': afterB + 1 } }, rsa), NO_POE);
  assert.equal(
    verify({ at: afterB, signatureTimestamp: stamp(generalized(D - 100), accuracy.second, rsa, longTSA) }, rsa),
    'VALID',
  );
});

test('S2 configuration errors are INVALID CLASSICAL_DEADLINE_CONFIG before any evidence', () => {
  const symbol = Symbol('ecdsa-p256');
  const hidden = {};
  Object.defineProperty(hidden, 'ecdsa-p256', { value: D, enumerable: false });
  const accessor = {};
  Object.defineProperty(accessor, 'ecdsa-p256', { get: () => D, enumerable: true });
  const tampered = signedDocument('ecdsa-p256', content, { tamper: true });
  for (const [label, classicalDeadlines] of [
    ['null', null],
    ['array', [D]],
    ['string', 'ecdsa-p256'],
    ['map', new Map([['ecdsa-p256', D]])],
    ['inherited prototype', Object.create({ 'ecdsa-p256': D })],
    ['class instance', new (class Deadlines {})()],
    ['proxy', new Proxy({ 'ecdsa-p256': D }, {})],
    ['unknown key', { 'ecdsa-p255': D }],
    ['upper-case key', { RSA: D }],
    ['negative', { 'ecdsa-p256': -1 }],
    ['fraction', { 'ecdsa-p256': D + 0.5 }],
    ['string value', { 'ecdsa-p256': String(D) }],
    ['bigint value', { 'ecdsa-p256': BigInt(D) }],
    ['unsafe integer', { 'ecdsa-p256': 2 ** 53 }],
    ['not a number', { 'ecdsa-p256': NaN }],
    ['infinity', { 'ecdsa-p256': Infinity }],
    ['symbol key', { [symbol]: D }],
    ['non-enumerable key', hidden],
    ['accessor', accessor],
  ]) {
    assert.equal(verify({ at: D - 1, classicalDeadlines }), CONFIG, label);
    // Configuration is read first, so it is reported for broken evidence too.
    assert.equal(verify({ at: D - 1, classicalDeadlines }, tampered), CONFIG, label + ' tampered');
  }
  for (const classicalCoverage of [null, 'x', {}, [() => undefined]])
    assert.equal(verify({ at: D - 1, classicalCoverage }), CONFIG, String(classicalCoverage));
  // Accepted shapes: a null-prototype object, a frozen object, zero and every listed key.
  const bare = Object.assign(Object.create(null), { rsa: 0 });
  assert.equal(verify({ at: D - 1, classicalDeadlines: bare }), 'VALID');
  assert.equal(
    verify({
      at: D - 1,
      classicalDeadlines: Object.freeze(Object.fromEntries(CLASSICAL_ALGORITHMS.map((a) => [a, D]))),
    }),
    'VALID',
  );
  // The configuration is read once into a snapshot.
  const mutable = { 'ecdsa-p256': after + 1 };
  const policy = classicalDeadlinePolicy({ classicalDeadlines: mutable });
  mutable['ecdsa-p256'] = 0;
  assert.equal(policy.deadline('ecdsa-p256'), after + 1);
  assert.equal(policy.deadline('ed448'), undefined);
  // The snapshot is the full resolved map: tier defaults with the configured entries over them.
  assert.deepEqual(
    { ...policy.deadlines },
    { ed25519: D, 'ecdsa-p256': after + 1, 'ecdsa-p384': DB, 'ecdsa-p521': DB, rsa: DB },
  );
  assert(Object.isFrozen(policy.deadlines));
  assert(Object.isFrozen(policy));
});

test('S2 external coverage source: strict bound, exact query and malformed answers', () => {
  const queries = [];
  const source = (answer) => (query) => {
    queries.push(query);
    return typeof answer === 'function' ? answer(query) : answer;
  };
  // [label, answer, result]
  for (const [label, answer, expected] of [
    ['bound one second before', { coverUpperBound: D - 1 }, 'VALID'],
    ['bound half a second before', { coverUpperBound: D - 0.5 }, 'VALID'],
    ['bound equal to the deadline', { coverUpperBound: D }, NO_POE],
    ['bound half a second after', { coverUpperBound: D + 0.5 }, NO_POE],
    ['no answer', undefined, NO_POE],
    ['throwing source', () => { throw new Error('unavailable'); }, NO_POE],
    ['bound zero', { coverUpperBound: 0 }, 'VALID'],
    ['string bound', { coverUpperBound: String(D - 1) }, 'INVALID CLASSICAL_COVERAGE_DECISION'],
    ['negative bound', { coverUpperBound: -1 }, 'INVALID CLASSICAL_COVERAGE_DECISION'],
    ['infinite bound', { coverUpperBound: -Infinity }, 'INVALID CLASSICAL_COVERAGE_DECISION'],
    ['extra field', { coverUpperBound: D - 1, verified: true }, 'INVALID CLASSICAL_COVERAGE_DECISION'],
    ['boolean answer', true, 'INVALID CLASSICAL_COVERAGE_DECISION'],
    ['null answer', null, 'INVALID CLASSICAL_COVERAGE_DECISION'],
  ])
    assert.equal(verify({ at: after, classicalCoverage: source(answer) }), expected, label);
  const query = queries[0];
  assert.deepEqual(
    { ...query },
    {
      algorithm: 'ecdsa-p256',
      tier: 'A',
      role: 'DOCUMENT_SIGNATURE',
      signatureHash: sha256hex(doc.signature),
      certificateHash: sha256hex(doc.certificate),
      deadline: D,
    },
  );
  assert(Object.isFrozen(query));
  // The source is asked only after the deadline and only without a post-quantum cover.
  queries.length = 0;
  assert.equal(verify({ at: D - 1, classicalCoverage: source(undefined) }), 'VALID');
  assert.equal(
    verify({ at: after, classicalCoverage: source(undefined), signatureTimestamp: stamp(generalized(D - 100)) }),
    'VALID',
  );
  assert.equal(queries.length, 0);
  // The query carries the configured deadline.
  assert.equal(
    verify({
      at: D - 1,
      classicalDeadlines: { 'ecdsa-p256': D - 10 },
      classicalCoverage: source(({ deadline }) => ({ coverUpperBound: deadline - 1 })),
    }),
    'VALID',
  );
  assert.equal(queries.at(-1).deadline, D - 10);
});

test('S2 coverage answer with an extra symbol key is INVALID CLASSICAL_COVERAGE_DECISION', () => {
  const answer = { coverUpperBound: D - 1, [Symbol('verified')]: true };
  assert.equal(
    verify({ at: after, classicalCoverage: () => answer }),
    'INVALID CLASSICAL_COVERAGE_DECISION',
  );
  const hidden = { coverUpperBound: D - 1 };
  Object.defineProperty(hidden, 'verified', { value: true, enumerable: false });
  assert.equal(
    verify({ at: after, classicalCoverage: () => hidden }),
    'INVALID CLASSICAL_COVERAGE_DECISION',
  );
});

test('S2 coverage answer with a getter bound is INVALID and the getter never runs', () => {
  let calls = 0;
  const answer = {};
  Object.defineProperty(answer, 'coverUpperBound', {
    enumerable: true,
    get() {
      calls += 1;
      return D - 1;
    },
  });
  assert.equal(
    verify({ at: after, classicalCoverage: () => answer }),
    'INVALID CLASSICAL_COVERAGE_DECISION',
  );
  const hidden = {};
  Object.defineProperty(hidden, 'coverUpperBound', { value: D - 1, enumerable: false });
  assert.equal(
    verify({ at: after, classicalCoverage: () => hidden }),
    'INVALID CLASSICAL_COVERAGE_DECISION',
  );
  assert.equal(calls, 0);
});

test('S2 applies to a classical signature timestamp as well as the signature it covers', () => {
  const classical = classicalTimestampAuthority({
    clock: () => D - 100,
    validity: { notBefore: D - 86400, notAfter: D + 20 * 86400 },
  });
  const signatureTimestamp = {
    token: classical.issue(imprintOf(doc.signature)),
    trust: { ...classical.trust, status: () => true },
  };
  const roles = (covered) => (query) =>
    covered.includes(query.role) ? { coverUpperBound: D - 50 } : undefined;
  assert.equal(verify({ at: D - 1, signatureTimestamp }), 'VALID');
  assert.equal(verify({ at: after, signatureTimestamp }), NO_POE);
  assert.equal(
    verify({ at: after, signatureTimestamp, classicalCoverage: roles(['DOCUMENT_SIGNATURE']) }),
    NO_POE,
  );
  assert.equal(
    verify({
      at: after,
      signatureTimestamp,
      classicalCoverage: roles(['DOCUMENT_SIGNATURE', 'SIGNATURE_TIMESTAMP']),
    }),
    'VALID',
  );
});

test('S2 reports UNSUPPORTED before the deadline result, and an earlier INVALID still wins', () => {
  const tsa = selectedTimestampAuthority({ at: D - 100, clock: () => D - 100 });
  const unselected = mldsa44Token(tsa, imprintOf(doc.signature));
  const signatureTimestamp = {
    token: unselected.token,
    trust: { ...tsa.trust, certificate: unselected.certificate, status: () => true },
  };
  const unsupported = verify({ at: after, signatureTimestamp });
  assert.match(unsupported, /^UNSUPPORTED /);
  assert.equal(verify({ at: D - 1, signatureTimestamp }), unsupported);
  // A broken evidence record is INVALID and outranks the unselected timestamp algorithm.
  assert.match(
    verify({ at: after, signatureTimestamp, evidenceRecord: { record: Buffer.from('3000', 'hex'), policy: {} } }),
    /^INVALID /,
  );
  const tampered = signedDocument('ecdsa-p256', content, { tamper: true });
  assert.equal(
    verify(
      {
        at: after,
        signatureTimestamp: {
          token: mldsa44Token(tsa, imprintOf(tampered.signature)).token,
          trust: signatureTimestamp.trust,
        },
      },
      tampered,
    ),
    'INVALID CMS_SIGNATURE',
  );
});

// A classical key outside the five S2 identifiers has no deadline: UNSUPPORTED at any time.
test('S2 out-of-table classical keys are UNSUPPORTED CLASSICAL_ALGORITHM_UNSUPPORTED', () => {
  const keys = {
    ed448: bindClassicalFixture(generateKeyPairSync('ed448')).publicKey,
    dsa: bindClassicalFixture(generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 })).publicKey,
    secp256k1: bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'secp256k1' })).publicKey,
    'P-192': bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'prime192v1' })).publicKey,
  };
  const s2 = classicalDeadlinePolicy();
  for (const [label, key] of Object.entries(keys)) {
    const algorithm = classicalKeyAlgorithm(key);
    assert.equal(algorithm, UNSUPPORTED_CLASSICAL_ALGORITHM, label);
    assert(!CLASSICAL_ALGORITHMS.includes(algorithm), label);
    for (const at of [0, D - 1, D + 1]) {
      const failure = classicalDeadlineFailure(
        [{ algorithm, role: 'DOCUMENT_SIGNATURE', signature: Buffer.from('signature'), cover: 0n }],
        { at, policy: s2 },
      );
      assert.equal(
        `${failure.overall} ${failure.code} ${failure.dimension}`,
        'UNSUPPORTED CLASSICAL_ALGORITHM_UNSUPPORTED integrity',
        label,
      );
    }
  }
  // The five identifiers and post-quantum keys keep their results.
  assert.equal(classicalKeyAlgorithm(bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-384' })).publicKey), 'ecdsa-p384');
  assert.equal(classicalKeyAlgorithm(c.generate('ml-dsa-65').publicKey), undefined);
});

test('S2 an ECDSA secp256k1 CMS is UNSUPPORTED at any time, and INVALID still wins', () => {
  const document = signedDocument('ecdsa-secp256k1', content);
  const unsupported = 'UNSUPPORTED CLASSICAL_ALGORITHM_UNSUPPORTED';
  for (const at of [D - 1, after]) assert.equal(verify({ at }, document), unsupported);
  // A post-quantum timestamp before the deadline does not make it count.
  assert.equal(verify({ at: after, signatureTimestamp: stamp(generalized(D - 100), accuracy.second, document) }, document), unsupported);
  const tampered = signedDocument('ecdsa-secp256k1', content, { tamper: true });
  assert.equal(verify({ at: D - 1 }, tampered), 'INVALID CMS_SIGNATURE');
});

test('an RFC 3161 token without signing-certificate is INVALID CADES_SIGNING_CERTIFICATE_MISSING', () => {
  const token = (ess) =>
    pqTSA.issue(imprintOf(doc.signature), generalized(D - 100), accuracy.second, p.OID.tstInfo, p.algID(p.OID.sha512), ess);
  const missing = inspectRFC3161Token(token(false));
  assert.equal(missing.overall, 'INVALID');
  assert(missing.failures.some((f) => f.reason === 'CADES_SIGNING_CERTIFICATE_MISSING' && f.overall === 'INVALID'));
  assert(!inspectRFC3161Token(token(true)).failures.some((f) => f.reason === 'CADES_SIGNING_CERTIFICATE_MISSING'));
});

// Evidence records: a classical layer counts after its deadline only under a later
// post-quantum layer bound strictly before that deadline.
test('S2 evidence-record layers and an evidence record over a classical CMS', async () => {
  // A fixed evaluation time before the tier A default deadline of the P-256 layer.
  const at = D - 86_400;
  let clock;
  const validity = { notBefore: at - 600, notAfter: at + 3600 },
    classical = classicalTimestampAuthority({ clock: () => clock, validity }),
    pq65 = selectedTimestampAuthority({ at, clock: () => clock }),
    authorities = { classical, pq65 },
    issued = [],
    data = Buffer.from('classical first, post-quantum renewal');
  const tsa = (name, time) => async (h) => {
    clock = time;
    const token = authorities[name].issue(h);
    issued.push({ name, token });
    return token;
  };
  const policy = (extra = {}) => ({
    at: at + 60,
    dataValidUntil: 2_000_000_000,
    hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
    resolveTimestamp: (token) => {
      const { name } = issued.find((entry) => entry.token.equals(Buffer.from(token)));
      return { ...authorities[name].trust, validUntil: 2_000_000_000, status: () => true };
    },
    ...extra,
  });
  const single = await createERS(data, { tsa: tsa('classical', at) });
  const renewed = await renewERS(single, data, { tsa: tsa('pq65', at + 10) });
  const preserved = (record, extra) =>
    outcome(() => verifyERSPreservation(record, data, policy(extra)));
  // The post-quantum layer at at + 10 with one second accuracy is bound at at + 11.
  for (const [label, record, deadline, expected] of [
    ['classical only, default deadline', single, undefined, 'VALID'],
    ['classical only, deadline passed', single, at + 30, NO_POE],
    ['renewed, bound before the deadline', renewed, at + 12, 'VALID'],
    ['renewed, bound equal to the deadline', renewed, at + 11, NO_POE],
    ['renewed, deadline before the classical layer', renewed, at - 1, NO_POE],
  ])
    assert.equal(
      preserved(record, deadline === undefined ? {} : { classicalDeadlines: { 'ecdsa-p256': deadline } }),
      expected,
      label,
    );
  assert.equal(
    preserved(single, {
      classicalDeadlines: { 'ecdsa-p256': at + 30 },
      classicalCoverage: ({ role }) => (role === 'ERS_TIMESTAMP' ? { coverUpperBound: at + 29 } : undefined),
    }),
    'VALID',
  );
  assert.equal(preserved(single, { classicalDeadlines: { 'ecdsa-p25': at } }), CONFIG);

  // An evidence record over the CMS bytes renews the document signature.
  const document = signedDocument('ecdsa-p256', content);
  const recordAt = async (time) => {
    const authority = selectedTimestampAuthority({ at: time, clock: () => time });
    const record = await createERS(document.cms, {
      tsa: async (h) => authority.issue(h),
    });
    return {
      record,
      policy: {
        dataValidUntil: 2_000_000_000,
        hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
        resolveTimestamp: () => ({ ...authority.trust, validUntil: 2_000_000_000, status: () => true }),
      },
    };
  };
  // The record's TSA certificates expire an hour after their tokens, so validate before then.
  const early = await recordAt(D - 100),
    late = await recordAt(D + 10),
    within = D + 1800;
  assert.equal(verify({ at: within, evidenceRecord: early }, document), 'VALID');
  assert.equal(verify({ at: within, evidenceRecord: late }, document), NO_POE);
  assert.equal(verify({ at: D - 1, evidenceRecord: early }, document), 'VALID');
  const result = verifyClassicalCMS(document.cms, {
    content,
    certificate: document.certificate,
    at: within,
    evidenceRecord: early,
  });
  assert.equal(result.postQuantumCoverMicros, String(BigInt(D - 99) * 1000000n));
  assert.equal(result.preservation.proofOfExistenceUpperBound, D - 99);
});

// Credential log: an ML-DSA-87 log key with two ML-DSA-87 and two ed25519-cosign mirrors.
// `legacy` is the same proof with its checkpoint signed instead by a verify-only Ed25519 log
// key under the same name, as a log signed before it moved to ML-DSA-87.
function credentialLog(t) {
  const journals = Array.from({ length: 5 }, () => new Journal());
  t.after(() => {
    for (const journal of journals) journal.close();
  });
  const log = { ...c.generate('ml-dsa-87'), name: 'synthetic/s2-log', scheme: 'mldsa87-log' },
    legacyLog = { ...classicalFixtureKey('ed25519'), name: log.name, scheme: 'ed25519-log' },
    schemes = [
      'CERTCONCORD-MLDSA87-SUBTREE-v1',
      'CERTCONCORD-MLDSA87-SUBTREE-v1',
      'ed25519-cosign',
      'ed25519-cosign',
    ],
    members = schemes.map((scheme, i) => ({
      ...fixtureKey(scheme === 'ed25519-cosign' ? 'ed25519' : 'ml-dsa-87'),
      name: 'synthetic-s2-mirror-' + i,
      operatorID: 's2-operator-' + i,
      scheme,
    })),
    ledger = new CredentialLog({
      journal: journals[0],
      log,
      mirrors: members.map((member, i) => ({
        operatorID: member.operatorID,
        service: new TlogMirror({
          journal: journals[i + 1],
          signer: member,
          logs: new Map([[log.name, log]]),
        }),
      })),
    }),
    entry = {
      schemaVersion: 1,
      trustDomainID: c.random(),
      credentialID: c.random(64),
      raAuthorizationHash: c.random(64),
      documentKeyID: c.random(64),
      policyHash: c.random(64),
    };
  const proof = ledger.append(entry),
    body = proof.checkpoint.slice(0, proof.checkpoint.indexOf('\n\n') + 1);
  return {
    log,
    legacyLog,
    members,
    entry,
    proof,
    legacy: { ...proof, checkpoint: body + '\n' + noteSignature(body, legacyLog) },
  };
}

test('S2 applies to a verify-only Ed25519 credential-log checkpoint and classical mirrors', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (D - 3600) * 1000 });
  const { legacyLog: log, members, entry, legacy: proof } = credentialLog(t);
  const passed = { ed25519: c.now() - 10 };
  const covering = (roles) => (query) =>
    roles.includes(query.role) ? { coverUpperBound: query.deadline - 1 } : undefined;
  const check = (threshold, extra = {}, changed = proof) =>
    outcome(() => verifyCredentialLog(changed, entry, { log, members, threshold, ...extra }));
  const swapped = {
    ...proof,
    receipts: proof.receipts.map((receipt) =>
      receipt.operatorID === members[2].operatorID
        ? { ...receipt, note: proof.receipts[3].note }
        : receipt,
    ),
  };
  // [label, threshold, options, proof, result]
  for (const [label, threshold, extra, changed, expected] of [
    ['before the deadline', 3, {}, proof, 'VALID'],
    ['checkpoint after the deadline', 2, { classicalDeadlines: passed }, proof, 'INDETERMINATE CLASSICAL_DEADLINE_NO_POE'],
    ['after the default deadline', 2, { knowledgeTime: D + 60 }, proof, 'INDETERMINATE CLASSICAL_DEADLINE_NO_POE'],
    ['checkpoint covered, ML-DSA-87 mirrors reach 2', 2, { classicalDeadlines: passed, classicalCoverage: covering(['CREDENTIAL_LOG_CHECKPOINT']) }, proof, 'VALID'],
    ['checkpoint covered, threshold 3 needs a classical mirror', 3, { classicalDeadlines: passed, classicalCoverage: covering(['CREDENTIAL_LOG_CHECKPOINT']) }, proof, 'INDETERMINATE CLASSICAL_DEADLINE_NO_POE'],
    ['checkpoint and mirrors covered', 3, { classicalDeadlines: passed, classicalCoverage: covering(['CREDENTIAL_LOG_CHECKPOINT', 'CREDENTIAL_LOG_MIRROR']) }, proof, 'VALID'],
    ['forged classical receipt after the deadline', 3, { classicalDeadlines: passed }, swapped, 'INVALID NOTE_UNTRUSTED_SIGNATURE'],
    ['configuration error', 2, { classicalDeadlines: { ed448: 0 } }, proof, CONFIG],
  ])
    assert.equal(check(threshold, extra, changed), expected, label);
});

test('S2 needs no coverage for an ML-DSA-87 credential-log checkpoint', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (D - 3600) * 1000 });
  const { log, members, entry, proof } = credentialLog(t);
  const check = (threshold, extra = {}) =>
    outcome(() => verifyCredentialLog(proof, entry, { log, members, threshold, ...extra }));
  assert.equal(check(2, { knowledgeTime: D + 60 }), 'VALID');
  assert.equal(check(3, { knowledgeTime: D + 60 }), NO_POE);
  assert.equal(check(2, { classicalDeadlines: { ed25519: c.now() - 10 } }), 'VALID');
});

test('S2 applies to passkey raw signatures, an ecdsa-p256 external-authenticator exception', async (t) => {
  // A fixed clock before the tier A deadline of these ecdsa-p256 signatures (S2).
  t.mock.timers.enable({ apis: ['Date'], now: (D - 3600) * 1000 });
  for (const algorithm of [-9, -300, -65539]) {
    const result = await runPasskeyDemo({ algorithm, mtc: algorithm === -300 });
    const passed = { 'ecdsa-p256': c.now() - 10 };
    const queries = [];
    const operation = (extra) =>
      outcome(() => verifyPasskeyOperation(result.evidence, { ...result.trust, ...extra }));
    assert.equal(operation({}), 'VALID', String(algorithm));
    assert.equal(operation({ classicalDeadlines: passed }), NO_POE, String(algorithm));
    assert.equal(
      operation({
        classicalDeadlines: passed,
        classicalCoverage: (query) => {
          queries.push(query);
          return { coverUpperBound: query.deadline - 1 };
        },
      }),
      'VALID',
      String(algorithm),
    );
    // The raw signature, then the retained activation assertion of the same parent credential.
    assert.deepEqual(queries.map((query) => query.role),
      ['PASSKEY_RAW_SIGNATURE', 'WEBAUTHN_ACTIVATION']);
    assert.equal(queries[0].algorithm, 'ecdsa-p256');
    assert.equal(queries[0].signatureHash, sha256hex(result.evidence.signature));
    // A passkey raw signature is verified under a bare key, so the query has no certificateHash.
    assert(!Object.hasOwn(queries[0], 'certificateHash'));
    queries.length = 0;
    assert.equal(operation({ classicalDeadlines: { 'ecdsa-p256': 'later' } }), CONFIG);
    // An algorithm-independent failure still wins after the deadline.
    assert.match(
      outcome(() =>
        verifyPasskeyOperation(
          { ...result.evidence, tbs: Buffer.from('substituted') },
          { ...result.trust, classicalDeadlines: passed },
        ),
      ),
      /^INVALID .*ACTIVATION_BINDING/,
    );
    // The package verifier reports the same signature once, as the document signature.
    const packaged = (extra) =>
      outcome(() => verifySignaturePackage(result.bundle, { ...result.packageTrust, ...extra }));
    assert.equal(packaged({}), 'VALID', String(algorithm));
    assert.equal(packaged({ classicalDeadlines: passed }), NO_POE, String(algorithm));
    const roles = [];
    assert.equal(
      packaged({
        classicalDeadlines: passed,
        classicalCoverage: (query) => {
          roles.push(query.role);
          return { coverUpperBound: query.deadline - 1 };
        },
      }),
      'VALID',
    );
    assert(!roles.includes('PASSKEY_RAW_SIGNATURE'));
    assert(roles.includes('DOCUMENT_SIGNATURE'));
    assert.equal(roles.filter((role) => role === 'WEBAUTHN_ACTIVATION').length, 1);
  }
});

// Tervoort items 2 and 3. S2 coverage, from a post-quantum timestamp over the signature value
// or from the relying party's callback keyed by signatureHash, says nothing about which key
// made the signature. An RSA signature value s verifies under a forged key (n', e') with
// s^e' = EM' (mod n') for chosen content, so coverage is safe only because the verifier first
// requires signing-certificate-v2 bound to the verification certificate. These cases build such
// a forgery per run and show that the ESS check rejects it before S2 is reached.
const toHex = (value) => {
  const hex = value.toString(16);
  return hex.length % 2 ? '0' + hex : hex;
};
const rsaJWK = (n, e) => ({ kty: 'RSA', n: Buffer.from(toHex(n), 'hex').toString('base64url'),
  e: Buffer.from(toHex(e), 'hex').toString('base64url') });
// b^e mod m through OpenSSL's raw RSA public operation, which accepts any odd modulus of at
// most 3072 bits with an exponent of any size.
const modPow = (b, e, m) => {
  b %= m;
  if (e === 0n || b <= 1n) return e === 0n ? 1n : b;
  const length = Math.ceil(m.toString(16).length / 2);
  const out = publicEncrypt(
    { key: createPublicKey({ key: rsaJWK(m, e), format: 'jwk' }), padding: constants.RSA_NO_PADDING },
    Buffer.from(b.toString(16).padStart(length * 2, '0'), 'hex'),
  );
  return BigInt('0x' + out.toString('hex'));
};
const modInverse = (a, m) => {
  let [r0, r1, s0, s1] = [((a % m) + m) % m, m, 1n, 0n];
  while (r1) {
    const q = r0 / r1;
    [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1];
  }
  assert.equal(r0, 1n);
  return ((s0 % m) + m) % m;
};
const oddPrimes = [];
for (let n = 3; n < 8000; n += 2)
  if (oddPrimes.every((q) => q * q > n || n % q !== 0)) oddPrimes.push(n);
const sievePrimes = oddPrimes.filter((q) => q < 2000).map(BigInt),
  smoothFactors = oddPrimes.filter((q) => q > 1000).map(BigInt);
// A 1024-bit prime P with P - 1 = 2 * (distinct small primes outside `used`), chosen by a fixed
// label, so that discrete logarithms modulo P are easy (Pohlig-Hellman). No key is stored.
function smoothPrime(label, used) {
  let counter = 0,
    pool = Buffer.alloc(0);
  const next = () => {
    if (pool.length < 4) pool = createHash('sha256').update(label + ':' + counter++).digest();
    const value = pool.readUInt32BE(0);
    pool = pool.subarray(4);
    return value;
  };
  const low = 15n << 1020n,
    high = 1n << 1024n;
  for (;;) {
    const factors = new Set();
    let m = 2n;
    while (m * 8000n < low) {
      const q = smoothFactors[next() % smoothFactors.length];
      if (!used.has(q) && !factors.has(q)) {
        factors.add(q);
        m *= q;
      }
    }
    for (const q of smoothFactors) {
      const P = m * q + 1n;
      if (used.has(q) || factors.has(q) || P <= low || P >= high) continue;
      if (sievePrimes.some((r) => P % r === 0n) || !checkPrimeSync(P, { checks: 16 })) continue;
      return { P, factors: [2n, ...factors, q] };
    }
  }
}
// The order of s modulo P and, for each prime factor f of it, the baby steps of s^(order/f),
// computed once per signature value and prime.
const logContexts = new Map();
function logContext(s, { P, factors }) {
  const key = s.toString(16) + ':' + P.toString(16);
  if (logContexts.has(key)) return logContexts.get(key);
  let order = P - 1n;
  for (const f of factors) if (modPow(s, order / f, P) === 1n) order /= f;
  const parts = factors
    .filter((f) => order % f === 0n)
    .map((f) => {
      const g = modPow(s, order / f, P),
        m = BigInt(Math.ceil(Math.sqrt(Number(f)))),
        table = new Map();
      let current = 1n;
      for (let j = 0n; j < m; j++, current = (current * g) % P) table.set(current, j);
      return { f, m, table, step: modInverse(modPow(g, m, P), P) };
    });
  const context = { P, order, parts };
  logContexts.set(key, context);
  return context;
}
const smoothOrder = (s, prime) => logContext(s, prime).order;
// x with s^x = h (mod P) and the order of s, or undefined when h is outside the group of s.
function smoothLog(s, h, prime) {
  const { P, order, parts } = logContext(s, prime);
  if (modPow(h, order, P) !== 1n) return undefined;
  let x = 0n,
    modulus = 1n;
  for (const { f, m, table, step } of parts) {
    let gamma = modPow(h, order / f, P),
      r;
    for (let i = 0n; i <= m && r === undefined; i++, gamma = (gamma * step) % P)
      if (table.has(gamma)) r = i * m + table.get(gamma);
    if (r === undefined) return undefined;
    x += modulus * (((((r - x) * modInverse(modulus, f)) % f) + f) % f);
    modulus *= f;
  }
  return { x, order };
}
let forgeryPrimes;
function forgedModulus() {
  if (!forgeryPrimes) {
    const used = new Set(),
      first = smoothPrime('CertConcord Tervoort forged modulus P', used);
    for (const f of first.factors) used.add(f);
    forgeryPrimes = [first, smoothPrime('CertConcord Tervoort forged modulus Q', used)];
  }
  return forgeryPrimes[0].P * forgeryPrimes[1].P;
}
// Whether a signature value suits the forgery: below n' and of index at most 2 modulo P and Q,
// so that a chosen padded digest lies in its group with probability at least 1/4.
function forgeable(signature) {
  const s = BigInt('0x' + signature.toString('hex'));
  return (
    s < forgedModulus() &&
    forgeryPrimes.every((prime) => (prime.P - 1n) / smoothOrder(s, prime) <= 2n)
  );
}
// An RSA public key (n', e') under which `signature` is a valid PKCS #1 v1.5 SHA-256 signature
// of the signed attributes that `attributes(k)` returns for some k. The signature value must
// be below n'.
function substituteKey(signature, attributes) {
  const n = forgedModulus(),
    [A, B] = forgeryPrimes,
    s = BigInt('0x' + signature.toString('hex'));
  assert(s < n);
  for (let k = 0; k < 64; k++) {
    const signed = attributes(k),
      info = Buffer.concat([
        Buffer.from('3031300d060960864801650304020105000420', 'hex'),
        createHash('sha256').update(signed).digest(),
      ]),
      EM = BigInt(
        '0x' + Buffer.concat([Buffer.from([0, 1]), Buffer.alloc(256 - 3 - info.length, 0xff), Buffer.from([0]), info]).toString('hex'),
      ),
      a = smoothLog(s, EM, A),
      b = a && smoothLog(s, EM, B);
    if (!b) continue;
    // e' = a.x (mod a.order) and b.x (mod b.order); the two orders share at most the factor 2.
    const g = a.order % 2n === 0n && b.order % 2n === 0n ? 2n : 1n;
    if ((a.x - b.x) % g !== 0n) continue;
    const mb = b.order / g,
      lcm = a.order * mb;
    let e = a.x + a.order * (((((b.x - a.x) / g) * modInverse(a.order / g, mb)) % mb + mb) % mb);
    e %= lcm;
    if (e % 2n === 0n) {
      if (lcm % 2n === 0n) continue;
      e += lcm;
    }
    return { k, signed, publicKey: createPublicKey({ key: rsaJWK(n, e), format: 'jwk' }) };
  }
  throw new Error('no substitute key');
}

const ESS_V1 = '1.2.840.113549.1.9.16.2.12';
// Signed attributes over `content`: ESSCertIDv2 for `ess` (a certificate), ESSCertID v1 for
// { v1: certificate }, or none for false.
function rsaAttributes(content, ess) {
  return c.set(
    p.attribute(p.OID.contentType, c.oid(p.OID.data)),
    p.attribute(p.OID.messageDigest, c.octet(createHash('sha256').update(content).digest())),
    ...(ess === false
      ? []
      : ess.v1
        ? [p.attribute(ESS_V1, c.seq(c.seq(c.seq(c.octet(createHash('sha1').update(ess.v1).digest())))))]
        : [p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(ess))))))]),
  );
}
function rsaSignedData(certificate, signed, signature) {
  const parsed = p.parseCertificate(certificate),
    signer = c.seq(
      c.integer(1),
      c.seq(parsed.issuer, c.integer(parsed.serial)),
      p.algID(p.OID.sha256),
      c.der(0xa0, c.parseDER(signed).value),
      c.seq(c.oid('1.2.840.113549.1.1.1'), c.der(5, Buffer.alloc(0))),
      c.octet(signature),
    );
  return c.seq(
    c.oid(p.OID.signed),
    c.der(0xa0, c.seq(c.integer(1), c.set(p.algID(p.OID.sha256)), c.seq(c.oid(p.OID.data)), c.der(0xa0, certificate), c.set(signer))),
  );
}
function rsaDocument(text, ess = (certificate) => certificate) {
  const key = bindClassicalFixture(generateKeyPairSync('rsa', { modulusLength: 2048 })),
    certificate = certify(key.publicKey),
    content = Buffer.from(text),
    signed = rsaAttributes(content, ess(certificate)),
    signature = cryptoSign('sha256', signed, { key: key.privateKey, padding: constants.RSA_PKCS1_PADDING });
  return { cms: rsaSignedData(certificate, signed, signature), certificate, signature, content };
}
const coveredBefore = (document, tsa) => stamp(generalized(D - 100), accuracy.second, document, tsa);
const coverBySignature = (document) => (query) =>
  query.signatureHash === sha256hex(document.signature) ? { coverUpperBound: D - 100 } : undefined;

test('Tervoort T1, T6, T7: S2 coverage needs signing-certificate-v2 on the covered RSA signature', () => {
  const noESS = rsaDocument('Original classical document\n', () => false);
  // T1: no ESS, covered by an ML-DSA signature timestamp or by the callback.
  for (const options of [
    {},
    { signatureTimestamp: coveredBefore(noESS) },
    { classicalCoverage: coverBySignature(noESS) },
  ])
    assert.equal(verify({ at: after, ...options }, noESS), 'INVALID CMS_ESS_REQUIRED');
  // T6: ESSCertID v1 only.
  const v1 = rsaDocument('Original classical document\n', (certificate) => ({ v1: certificate }));
  assert.equal(verify({ at: after, signatureTimestamp: coveredBefore(v1) }, v1), 'INVALID CMS_ESS_REQUIRED');
  // T7: the control with ESSCertIDv2 bound to its certificate, after the tier B rsa deadline.
  const victim = rsaDocument('Original contract: pay 100\n');
  const afterB = DB + 3600;
  const result = verifyClassicalCMS(victim.cms, {
    content: victim.content,
    certificate: victim.certificate,
    at: afterB,
    signatureTimestamp: coveredBefore(victim, longTSA),
  });
  assert.equal(result.classicalDeadline, 'COVERED');
  assert.equal(verify({ at: afterB, classicalCoverage: coverBySignature(victim) }, victim), 'VALID');
  assert.equal(verify({ at: afterB }, victim), NO_POE);
});

test('Tervoort T2-T5: an RSA key-substitution forgery of a covered signature value is INVALID', () => {
  // The attacker selects a victim whose signature value suits the forged modulus.
  let victim;
  do victim = rsaDocument('Original contract: pay 100\n');
  while (!forgeable(victim.signature));
  // [label, ESS in the forged attributes, expected]
  for (const [label, ess, expected] of [
    ['no ESS', () => false, 'INVALID CMS_ESS_REQUIRED'],
    ['ESS copied from the victim', () => victim.certificate, 'INVALID CMS_ESS_CERTIFICATE'],
  ]) {
    const text = (i) => Buffer.from('Forged contract: pay 1000000 #' + i + '\n');
    const { k, signed, publicKey } = substituteKey(victim.signature, (i) => rsaAttributes(text(i), ess()));
    // The same signature value verifies under the forged key, certified by the old CA key.
    assert(cryptoVerify('sha256', signed, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, victim.signature), label);
    const certificate = certify(publicKey),
      forged = { cms: rsaSignedData(certificate, signed, victim.signature), certificate, content: text(k) };
    assert.deepEqual(cmsSignatureValue(forged.cms), victim.signature, label);
    assert.equal(verify({ at: after, signatureTimestamp: coveredBefore(victim) }, forged), expected, label);
    assert.equal(verify({ at: after, classicalCoverage: coverBySignature(victim) }, forged), expected, label);
  }
});

test('Tervoort T8-T10: MD5 and SHA-1 message imprints are refused on the timestamp and ERS paths', async () => {
  const data = Buffer.from('preserved data'),
    valid = D + 10 ** 7,
    victim = rsaDocument('Original classical document\n');
  for (const [name, oid] of [['SHA-1', '1.3.14.3.2.26'], ['MD5', '1.2.840.113549.2.5']]) {
    const hashAlgorithm = c.seq(c.oid(oid), c.der(5, Buffer.alloc(0))),
      imprint = createHash(name === 'MD5' ? 'md5' : 'sha1').update(data).digest(),
      token = pqTSA.issue(imprint, generalized(D - 100), accuracy.second, p.OID.tstInfo, hashAlgorithm),
      policy = {
        at: after,
        dataValidUntil: valid,
        hashValidUntil: { [p.OID.sha512]: valid, [oid]: valid },
        resolveTimestamp: () => ({ ...pqTSA.trust, validUntil: valid }),
      };
    // T8: the timestamp path, with the imprint hash named or defaulted.
    for (const hashOID of [oid, undefined])
      assert.equal(
        outcome(() => verifyTimestampToken(token, { ...pqTSA.trust, imprint, ...(hashOID ? { hashOID } : {}), at: after, maxFutureSkew: 0 })),
        'INVALID TST_HASH',
        name,
      );
    assert.equal(
      verify({ at: after, signatureTimestamp: { token, trust: { ...pqTSA.trust, hashOID: oid } } }, victim),
      'INVALID SIGNATURE_TIMESTAMP_TRUST_REQUIRED',
      name,
    );
    // T9 and T10: the ERS digest algorithm, a layer hash algorithm, and a bare token.
    const layer = (algorithm) => c.seq(c.seq(c.seq(...(algorithm ? [c.der(0xa0, c.oid(oid))] : []), token)));
    for (const [record, expected] of [
      [c.seq(c.integer(1), c.seq(c.seq(c.oid(oid))), layer(true)), 'INVALID ERS_ALGORITHMS'],
      [c.seq(c.integer(1), c.seq(p.algID(p.OID.sha512)), layer(true)), 'INVALID ERS_HASH_CHANGE'],
      [c.seq(c.integer(1), c.seq(p.algID(p.OID.sha512)), layer(false)), 'INVALID TST_HASH'],
    ])
      assert.equal(outcome(() => verifyERSPreservation(record, data, policy)), expected, name);
    await assert.rejects(createERS(data, { tsa: async () => token, hashOID: oid }), { message: /ERS_HASH/ });
  }
});
