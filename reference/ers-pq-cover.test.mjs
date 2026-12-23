import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, sign as cryptoSign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  evaluateERSPreservation,
  renewERS,
  renewXMLERS,
  verifyERSPreservation,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import { POST_QUANTUM_SUBSET } from './post-quantum-subset.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import {
  classicalTimestampAuthority,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';

// S2 cover from an RFC 4998 record whose post-quantum layers have overlapping accuracy
// intervals. Each layer covers every earlier layer and the data, so the cover is the earliest
// upper bound among all later verified post-quantum layers, not the bound of the first one.
// Times sit around the tier A default P-256 deadline D and the record is judged at D + 60. Every key
// is generated per run. Each case reports its actual result as a test diagnostic.
const D = CLASSICAL_TIER_DEADLINES.A,
  at = D + 60,
  micros = (seconds) => BigInt(seconds) * 1000000n,
  subset = { postQuantumSubset: POST_QUANTUM_SUBSET };

let clock;
const validity = { notBefore: D - 600, notAfter: D + 3600 },
  authorities = {
    classical: classicalTimestampAuthority({ clock: () => clock, validity }),
    // ML-DSA-65 with 20 seconds of accuracy, so its interval can contain a later token's.
    wide: selectedTimestampAuthority({ at: D, clock: () => clock, accuracySeconds: 20 }),
    narrow: selectedTimestampAuthority({ at: D, clock: () => clock }),
  },
  issued = [];
const nameOf = (token) => issued.find((entry) => entry.token.equals(Buffer.from(token))).name;
const tsa = (name, time) => async (imprint) => {
  clock = time;
  const token = authorities[name].issue(imprint);
  issued.push({ name, token });
  return token;
};
// Layers in walk order as [authority, genTime]; the upper bound adds the authority's accuracy.
const layers = {
  classical: ['classical', D - 40], // P-256, bound D - 39
  wide: ['wide', D - 10], // ML-DSA-65, bound D + 10
  early: ['narrow', D - 10], // ML-DSA-65, bound D - 9
  narrow: ['narrow', D - 5], // ML-DSA-65, bound D - 4
  afterDeadline: ['narrow', D + 5], // ML-DSA-65, bound D + 6
  contradicting: ['narrow', D - 35], // ML-DSA-65, bound D - 34, before the wide layer's lower bound
  classicalLate: ['classical', D - 5], // P-256, bound D - 4
  beforeDeadline: ['narrow', D - 100], // ML-DSA-65, bound D - 99
};
async function record(names, data, { xml = false } = {}) {
  let raw;
  for (const [index, name] of names.entries()) {
    const options = { tsa: tsa(...layers[name]) };
    raw =
      index === 0
        ? await (xml ? createXMLERS : createERS)(data, options)
        : await (xml ? renewXMLERS : renewERS)(raw, data, options);
  }
  return raw;
}
const statusFor = (flag) =>
  flag.postQuantumSubset
    ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-65'] })
    : () => true;
const policy = (flag, extra = {}, status = () => statusFor(flag)) => ({
  at,
  dataValidUntil: 2_000_000_000,
  hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
  resolveTimestamp: (token) => ({
    ...authorities[nameOf(token)].trust,
    validUntil: 2_000_000_000,
    status: status(token),
    ...flag,
  }),
  ...extra,
});
const settle = (callback) => {
  try {
    return { status: 'VALID', value: callback() };
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return { status: overall, code: reason };
  }
};
const cover = (value) => (value === undefined ? null : value.toString());
// One preservation result as reported: status, code, proof-of-existence bound and cover.
function preservation(raw, data, flag, extra, status) {
  const outcome = settle(() => evaluateERSPreservation(raw, data, policy(flag, extra, status)));
  return outcome.status === 'VALID'
    ? {
        status: 'VALID',
        poe: outcome.value.result.proofOfExistenceUpperBound,
        cover: cover(outcome.value.postQuantumCoverMicros),
      }
    : { status: outcome.status, code: outcome.code };
}
const report = (t, actual) =>
  t.diagnostic('ers-pq-cover ' + JSON.stringify({ name: t.name, ...actual }));

const data = Buffer.from('S2 cover over overlapping post-quantum layers\n');
const NO_POE = { status: 'INDETERMINATE', code: 'CLASSICAL_DEADLINE_NO_POE' };
// [label, layers, extra policy, expected without the subset, expected under the subset]
const cases = [
  [
    'case 1 monotone layers',
    ['classical', 'early', 'narrow'],
    {},
    { status: 'VALID', poe: D - 39, cover: String(micros(D - 9)) },
    { status: 'VALID', poe: D - 9, cover: String(micros(D - 9)) },
  ],
  [
    'case 2 deadline moved later',
    ['classical', 'wide', 'narrow'],
    { classicalDeadlines: { 'ecdsa-p256': D + 100 } },
    { status: 'VALID', poe: D - 39, cover: String(micros(D - 4)) },
    { status: 'VALID', poe: D - 4, cover: String(micros(D - 4)) },
  ],
  [
    'case 3 every post-quantum layer after the deadline',
    ['classical', 'wide', 'afterDeadline'],
    {},
    NO_POE,
    NO_POE,
  ],
  [
    'case 4 later layer with the earlier bound',
    ['classical', 'wide', 'narrow'],
    {},
    { status: 'VALID', poe: D - 39, cover: String(micros(D - 4)) },
    { status: 'VALID', poe: D - 4, cover: String(micros(D - 4)) },
  ],
  [
    'case 5 single post-quantum layer',
    ['classical', 'narrow'],
    {},
    { status: 'VALID', poe: D - 39, cover: String(micros(D - 4)) },
    { status: 'VALID', poe: D - 4, cover: String(micros(D - 4)) },
  ],
  [
    'case 6 contradictory order',
    ['classical', 'wide', 'contradicting'],
    {},
    { status: 'INVALID', code: 'ERS_TIME_ORDER' },
    { status: 'INVALID', code: 'ERS_TIME_ORDER' },
  ],
  // A later classical layer with the earlier bound never provides cover.
  [
    'case 7 later classical layer with the earlier bound',
    ['classical', 'wide', 'classicalLate'],
    {},
    NO_POE,
    { status: 'UNSUPPORTED', code: 'PQ_SUBSET_CLASSICAL_TIMESTAMP' },
  ],
];
for (const [label, names, extra, plain, selected] of cases)
  test(`S2 ERS cover ${label}`, async (t) => {
    const raw = await record(names, data);
    const actual = {
      layers: names,
      withoutSubset: preservation(raw, data, {}, extra),
      underSubset: preservation(raw, data, subset, extra),
    };
    report(t, actual);
    assert.deepEqual(actual.withoutSubset, plain, 'without the subset');
    assert.deepEqual(actual.underSubset, selected, 'under the subset');
  });

// A layer whose TSA status cannot be evaluated is not verified, and the record is not VALID.
test('S2 ERS cover case 8 later layer without a status decision', async (t) => {
  const raw = await record(['classical', 'wide', 'narrow'], data);
  const unavailable = (flag) => (token) =>
    authorities[nameOf(token)] === authorities.narrow
      ? () => {
          throw Error('status unavailable');
        }
      : statusFor(flag);
  const actual = {
    layers: ['classical', 'wide', 'narrow'],
    withoutSubset: preservation(raw, data, {}, {}, unavailable({})),
    underSubset: preservation(raw, data, subset, {}, unavailable(subset)),
  };
  report(t, actual);
  const expected = { status: 'INDETERMINATE', code: 'ERS_TSA_STATUS_UNAVAILABLE' };
  assert.deepEqual(actual.withoutSubset, expected);
  assert.deepEqual(actual.underSubset, expected);
});

test('S2 XMLERS cover case 4 later layer with the earlier bound', async (t) => {
  const xml = await record(['classical', 'wide', 'narrow'], data, { xml: true });
  const outcome = (flag) => {
    const result = settle(() => verifyXMLERSPreservation(xml, data, policy(flag)));
    return result.status === 'VALID'
      ? { status: 'VALID', poe: result.value.proofOfExistenceUpperBound }
      : { status: result.status, code: result.code };
  };
  const actual = { withoutSubset: outcome({}), underSubset: outcome(subset) };
  report(t, actual);
  assert.deepEqual(actual.withoutSubset, { status: 'VALID', poe: D - 39 });
  assert.deepEqual(actual.underSubset, { status: 'VALID', poe: D - 4 });
  // The DER encoding of the same layers agrees.
  const der = await record(['classical', 'wide', 'narrow'], data);
  assert.equal(verifyERSPreservation(der, data, policy(subset)).proofOfExistenceUpperBound, D - 4);
});

// A detached P-256 SignedData over `content`, pinned by its signer certificate.
const root = c.generate('ml-dsa-87');
function signedDocument(content) {
  const key = classicalFixtureKey('ec'),
    certificate = p.issueCertificate(
      {
        publicKey: key.publicKey,
        serial: 300,
        issuer: p.name('Synthetic S2 cover root'),
        subject: p.name('Synthetic S2 cover signer'),
        profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
        notBefore: D - 86400,
        notAfter: D + 20 * 86400,
      },
      root.privateKey,
    ),
    parsed = p.parseCertificate(certificate);
  const signed = c.set(
    p.attribute(p.OID.contentType, c.oid(p.OID.data)),
    p.attribute(p.OID.messageDigest, c.octet(createHash('sha256').update(content).digest())),
    p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
  );
  const signature = cryptoSign('sha256', signed, key.privateKey);
  const signer = c.seq(
    c.integer(1),
    c.seq(parsed.issuer, c.integer(parsed.serial)),
    p.algID(p.OID.sha256),
    c.der(0xa0, c.parseDER(signed).value),
    c.seq(c.oid('1.2.840.10045.4.3.2')),
    c.octet(signature),
  );
  const cms = c.seq(
    c.oid(p.OID.signed),
    c.der(
      0xa0,
      c.seq(
        c.integer(1),
        c.set(p.algID(p.OID.sha256)),
        c.seq(c.oid(p.OID.data)),
        c.der(0xa0, certificate),
        c.set(signer),
      ),
    ),
  );
  return { cms, certificate, signature, content };
}

// Downstream consumers of the exported cover: verifyClassicalCMS here, verifyPreservedDocument
// below.
test('S2 cover reaches a classical CMS', async (t) => {
  const actual = {};
  // a. Only two ML-DSA-65 layers: the earlier bound D + 10, the later bound D - 4.
  const both = await record(['wide', 'narrow'], data);
  actual.a = preservation(both, data, {});
  // b. A P-256 CMS whose only evidence is such a record over the CMS bytes.
  const doc = signedDocument(Buffer.from('S2 cover classical document\n'));
  // verifyClassicalCMS evaluates the record at its own validation time.
  const recordPolicy = (raw) => ({ record: raw, policy: { ...policy({}), at: undefined } });
  const cms = (options) => {
    const outcome = settle(() =>
      verifyClassicalCMS(doc.cms, {
        content: doc.content,
        certificate: doc.certificate,
        at,
        ...options,
      }),
    );
    return outcome.status === 'VALID'
      ? { status: 'VALID', cover: outcome.value.postQuantumCoverMicros ?? null }
      : { status: outcome.status, code: outcome.code };
  };
  const twoLayers = await record(['wide', 'narrow'], doc.cms);
  actual.b = cms({ evidenceRecord: recordPolicy(twoLayers) });
  // c. Control: the record with only the later layer.
  const laterOnly = await record(['narrow'], doc.cms);
  actual.cRecord = preservation(laterOnly, doc.cms, {});
  actual.c = cms({ evidenceRecord: recordPolicy(laterOnly) });
  // d. Control: case b with a post-quantum signature timestamp bound at D - 4.
  clock = D - 5;
  actual.d = cms({
    evidenceRecord: recordPolicy(twoLayers),
    signatureTimestamp: {
      token: authorities.narrow.issue(c.sha512(doc.signature)),
      trust: { ...authorities.narrow.trust, status: () => true },
    },
  });
  report(t, actual);
  assert.deepEqual(actual.a, { status: 'VALID', poe: D - 4, cover: String(micros(D - 4)) });
  assert.deepEqual(actual.b, { status: 'VALID', cover: String(micros(D - 4)) });
  assert.deepEqual(actual.cRecord, { status: 'VALID', poe: D - 4, cover: String(micros(D - 4)) });
  assert.deepEqual(actual.c, { status: 'VALID', cover: String(micros(D - 4)) });
  assert.deepEqual(actual.d, { status: 'VALID', cover: String(micros(D - 4)) });
});

// e. A passkey ESP256 package preserved by the two overlapping ML-DSA-65 layers.
test('S2 cover reaches verifyPreservedDocument', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (D - 120) * 1000 });
  const r = await runPasskeyDemo({ algorithm: -9 });
  const bytes = c.dcbor(r.bundle);
  const judged = (names) =>
    record(names, bytes).then((evidenceRecord) => {
      const result = verifyPreservedDocument({
        format: 'CMS',
        originalBytes: bytes,
        evidenceRecord,
        preservationPolicy: {
          dataValidUntil: at + 86400,
          hashValidUntil: { [p.OID.sha512]: at + 86400 },
          resolveTimestamp: policy({}).resolveTimestamp,
        },
        historicalTrust: r.packageTrust,
        currentTrust: r.packageTrust,
        authorityResolver: r.packageTrust.authorityResolver,
        historicalKnowledgeTime: at,
        currentKnowledgeTime: at,
      });
      const dimension = (d) => (d.overall === 'VALID' ? 'VALID' : `${d.overall} ${d.reason}`);
      return {
        preservation: result.preservation.overall,
        historicalAuthorization: dimension(result.historicalAuthorization),
        currentAdmissibility: dimension(result.currentAdmissibility),
        overall: result.overall,
      };
    });
  const actual = { e: await judged(['wide', 'narrow']), control: await judged(['narrow']) };
  report(t, actual);
  const valid = {
    preservation: 'VALID',
    historicalAuthorization: 'VALID',
    currentAdmissibility: 'VALID',
    overall: 'VALID',
  };
  assert.deepEqual(actual.control, valid);
  assert.deepEqual(actual.e, valid);
});

// A signature timestamp token is passed beside the CMS, so an evidence record over the CMS bytes
// does not cover it. After the deadline a classical P-256 signature timestamp counts only
// through the relying party's coverage source, whatever covers the document signature.
test('S2 CMS signature timestamp is not covered by the record over the CMS', async (t) => {
  const judgedAt = D + 1800,
    doc = signedDocument(Buffer.from('S2 classical signature timestamp document\n'));
  const classicalStamp = (time) => {
    clock = time;
    return {
      token: authorities.classical.issue(c.sha512(doc.signature)),
      trust: { ...authorities.classical.trust, status: () => true },
    };
  };
  const evidenceRecord = {
    record: await record(['beforeDeadline'], doc.cms),
    policy: { ...policy({}), at: undefined },
  };
  const cms = (options) => {
    const outcome = settle(() =>
      verifyClassicalCMS(doc.cms, {
        content: doc.content,
        certificate: doc.certificate,
        at: judgedAt,
        ...options,
      }),
    );
    if (outcome.status !== 'VALID') return { status: outcome.status, code: outcome.code };
    const { classicalDeadline, postQuantumCoverMicros, timestampGenerationTime } = outcome.value;
    return {
      status: 'VALID',
      classicalDeadline,
      cover: postQuantumCoverMicros ?? null,
      timestampGenerationTime: timestampGenerationTime ?? null,
    };
  };
  const late = classicalStamp(D + 1000),
    early = classicalStamp(D - 100);
  const timestampOnly = (query) =>
    query.role === 'SIGNATURE_TIMESTAMP' ? { coverUpperBound: D - 50 } : undefined;
  const actual = {
    a: cms({ signatureTimestamp: late }),
    b: cms({ signatureTimestamp: early, evidenceRecord }),
    c: cms({ evidenceRecord }),
    d: cms({ signatureTimestamp: late, evidenceRecord }),
    e: cms({ signatureTimestamp: early }),
    // Control: the relying party's own source still covers the classical token.
    f: cms({ signatureTimestamp: early, evidenceRecord, classicalCoverage: timestampOnly }),
  };
  report(t, actual);
  const covered = {
    status: 'VALID',
    classicalDeadline: 'COVERED',
    cover: String(micros(D - 99)),
  };
  assert.deepEqual(actual.a, NO_POE, 'post-deadline classical token only');
  assert.deepEqual(actual.b, NO_POE, 'pre-deadline classical token and record');
  assert.deepEqual(actual.c, { ...covered, timestampGenerationTime: null }, 'record only');
  assert.deepEqual(actual.d, NO_POE, 'post-deadline classical token and record');
  assert.deepEqual(actual.e, NO_POE, 'pre-deadline classical token only');
  assert.deepEqual(actual.f, { ...covered, timestampGenerationTime: D - 100 }, 'own coverage');
});
