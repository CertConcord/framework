import test from 'node:test';
import assert from 'node:assert/strict';
import { constants, createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { createERS, renewERS, verifyERSPreservation } from './archive.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { CredentialLog, verifyCredentialLog } from './credential-log.mjs';
import { TlogMirror } from './transparency.mjs';
import { verifyPasskeyOperation } from './passkey-credentials.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import {
  CLASSICAL_ALGORITHMS,
  CLASSICAL_DEADLINE_DEFAULT,
  classicalDeadlinePolicy,
} from './classical-deadline.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  classicalTimestampAuthority,
  mldsa44Token,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';

// S2: per-algorithm classical signature deadlines on the verification side. Every key and
// signature here is generated per run; the times sit around the default deadline D.
const D = CLASSICAL_DEADLINE_DEFAULT,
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
// (RSA) is placed into an issued template and signed again by the root.
function certify(publicKey, profileID = 'CERTCONCORD-SERVICE-SIGN-v1') {
  const options = {
    serial: serial++,
    issuer: rootName,
    subject: p.name('Synthetic S2 subject ' + serial),
    profileID,
    notBefore: D - 86400,
    notAfter: D + 20 * 86400,
  };
  if (publicKey.asymmetricKeyType !== 'rsa')
    return p.issueCertificate({ ...options, publicKey }, root.privateKey);
  const template = c
    .parseDER(
      p.parseCertificate(p.issueCertificate({ ...options, publicKey: c.generate('ec').publicKey }, root.privateKey)).tbs,
    )
    .children.map((n) => n.raw);
  template[6] = c.spki(publicKey);
  const tbs = c.seq(...template);
  return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
}

const signers = {
  'ecdsa-p256': () => {
    const key = c.generate('ec');
    return { key, hashOID: p.OID.sha256, hash: 'sha256', sigAlg: c.seq(c.oid('1.2.840.10045.4.3.2')) };
  },
  'ecdsa-p384': () => {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-384' });
    return { key, hashOID: OID_SHA384, hash: 'sha384', sigAlg: c.seq(c.oid('1.2.840.10045.4.3.3')) };
  },
  rsa: () => {
    const key = generateKeyPairSync('rsa', { modulusLength: 2048 });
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
function postQuantumTSA() {
  const key = c.generate('ml-dsa-65'),
    policy = '1.3.6.1.4.1.32473.90.9',
    certificate = certify(key.publicKey, 'CERTCONCORD-TSA-v1'),
    parsed = p.parseCertificate(certificate);
  let next = 1n;
  const issue = (imprint, time, precision = accuracy.second, contentType = p.OID.tstInfo) => {
    const info = c.seq(
      c.integer(1),
      c.oid(policy),
      c.seq(p.algID(p.OID.sha512), c.octet(imprint)),
      c.integer(next++),
      c.der(24, Buffer.from(time)),
      precision,
    );
    const signed = c.set(
      p.attribute(p.OID.contentType, c.oid(contentType)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(info))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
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
  doc = signedDocument('ecdsa-p256', content),
  imprintOf = (signature) => c.sha512(signature);
// A post-quantum signature timestamp over doc's signature value at a chosen time.
const stamp = (time, precision, document = doc) => ({
  token: pqTSA.issue(imprintOf(document.signature), time, precision),
  trust: pqTSA.trust,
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
    ['P-384 default deadline', p384, { at: after, classicalDeadlines: { 'ecdsa-p256': after + 1 } }, NO_POE],
    ['deadline zero', doc, { at: D - 1, classicalDeadlines: { 'ecdsa-p256': 0 } }, NO_POE],
  ])
    assert.equal(verify(options, document), expected, label);
  assert.equal(
    verifyClassicalCMS(p384.cms, { content, certificate: p384.certificate, at: D - 1 }).algorithm,
    'ecdsa-p384',
  );
});

test('S2 RSA signatures of every length share the rsa deadline', () => {
  const rsa = signedDocument('rsa', content);
  const options = (extra) => ({ content, certificate: rsa.certificate, ...extra });
  assert.equal(verifyClassicalCMS(rsa.cms, options({ at: D - 1 })).algorithm, 'rsa');
  assert.equal(verify({ at: after }, rsa), NO_POE);
  assert.equal(verify({ at: after, classicalDeadlines: { rsa: after + 1 } }, rsa), 'VALID');
  assert.equal(verify({ at: after, classicalDeadlines: { 'ecdsa-p256': after + 1 } }, rsa), NO_POE);
  assert.equal(
    verify({ at: after, signatureTimestamp: stamp(generalized(D - 100), accuracy.second, rsa) }, rsa),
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
  assert.equal(policy.deadline('ed448'), D);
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
    { algorithm: 'ecdsa-p256', role: 'DOCUMENT_SIGNATURE', signatureHash: sha256hex(doc.signature), deadline: D },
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

// Evidence records: a classical layer counts after its deadline only under a later
// post-quantum layer bound strictly before that deadline.
test('S2 evidence-record layers and an evidence record over a classical CMS', async () => {
  const at = 1_800_000_000;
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

// Credential log: an ed25519-log key with two ML-DSA-87 and two ed25519-cosign mirrors.
function credentialLog(t) {
  const journals = Array.from({ length: 5 }, () => new Journal());
  t.after(() => {
    for (const journal of journals) journal.close();
  });
  const log = { ...c.generate('ed25519'), name: 'synthetic/s2-log', scheme: 'ed25519-log' },
    schemes = [
      'CERTCONCORD-MLDSA87-SUBTREE-v1',
      'CERTCONCORD-MLDSA87-SUBTREE-v1',
      'ed25519-cosign',
      'ed25519-cosign',
    ],
    members = schemes.map((scheme, i) => ({
      ...c.generate(scheme === 'ed25519-cosign' ? 'ed25519' : 'ml-dsa-87'),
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
  return { log, members, entry, proof: ledger.append(entry) };
}

test('S2 applies to the Ed25519 credential-log checkpoint and classical mirrors', (t) => {
  const { log, members, entry, proof } = credentialLog(t);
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

test('S2 applies to passkey raw signatures, an ecdsa-p256 external-authenticator exception', async () => {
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
    assert.equal(queries.at(-1).role, 'PASSKEY_RAW_SIGNATURE');
    assert.equal(queries.at(-1).algorithm, 'ecdsa-p256');
    assert.equal(queries.at(-1).signatureHash, sha256hex(result.evidence.signature));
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
  }
});
