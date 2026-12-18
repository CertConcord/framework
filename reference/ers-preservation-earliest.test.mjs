import test from 'node:test';
import assert from 'node:assert/strict';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  evaluateERSPreservation,
  renewERS,
  renewXMLERS,
  verifyERSOriginalProof,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import { POST_QUANTUM_SUBSET } from './post-quantum-subset.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  classicalTimestampAuthority,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';

// The preservation result of a record with no classical layer proves existence at the earliest
// upper bound among its verified layers. Under RFC 4998 section 5.3 each layer covers the data,
// and accuracy intervals may overlap, so a renewal can end before the first layer's interval.
// Downstream case a of the S2 cover regressions: two ML-DSA-65 layers bound D + 10, then D - 4.
// Case c: three ML-DSA-65 layers bound D + 10, D - 7 and D - 4, so the earliest is the middle one.
// D is the tier A default deadline of the P-256 layer.
const D = CLASSICAL_TIER_DEADLINES.A,
  at = D + 60,
  subset = { postQuantumSubset: POST_QUANTUM_SUBSET };
let clock;
const authorities = {
    classical: classicalTimestampAuthority({
      clock: () => clock,
      validity: { notBefore: D - 600, notAfter: D + 3600 },
    }),
    wide: selectedTimestampAuthority({ at: D, clock: () => clock, accuracySeconds: 20 }),
    narrow: selectedTimestampAuthority({ at: D, clock: () => clock }),
  },
  issued = [];
const nameOf = (token) => issued.find((entry) => entry.token.equals(Buffer.from(token))).name;
// [authority, genTime]; the upper bound adds the authority's accuracy.
const layers = {
  classical: ['classical', D - 40], // P-256, bound D - 39
  wide: ['wide', D - 10], // ML-DSA-65, bound D + 10
  early: ['narrow', D - 10], // ML-DSA-65, bound D - 9
  middle: ['narrow', D - 8], // ML-DSA-65, bound D - 7
  narrow: ['narrow', D - 5], // ML-DSA-65, bound D - 4
};
async function record(names, data, { xml = false } = {}) {
  let raw;
  for (const [index, name] of names.entries()) {
    const [authority, time] = layers[name];
    const tsa = async (imprint) => {
      clock = time;
      const token = authorities[authority].issue(imprint);
      issued.push({ name: authority, token });
      return token;
    };
    raw =
      index === 0
        ? await (xml ? createXMLERS : createERS)(data, { tsa })
        : await (xml ? renewXMLERS : renewERS)(raw, data, { tsa });
  }
  return raw;
}
const policy = (flag) => ({
  at,
  dataValidUntil: 2_000_000_000,
  hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
  resolveTimestamp: (token) => ({
    ...authorities[nameOf(token)].trust,
    validUntil: 2_000_000_000,
    status: flag.postQuantumSubset
      ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-65'] })
      : () => true,
    ...flag,
  }),
});
const settle = (callback) => {
  try {
    return { status: 'VALID', poe: callback() };
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return { status: overall, code: reason };
  }
};
const data = Buffer.from('Earliest preservation bound over overlapping layers\n');
const report = (t, actual) =>
  t.diagnostic('ers-earliest ' + JSON.stringify({ name: t.name, ...actual }));
const preservation = (raw, flag) =>
  settle(() => evaluateERSPreservation(raw, data, policy(flag)).result.proofOfExistenceUpperBound);

test('ERS preservation case a: later ML-DSA layer with the earlier bound', async (t) => {
  const raw = await record(['wide', 'narrow'], data);
  const actual = {
    withoutSubset: preservation(raw, {}),
    underSubset: preservation(raw, subset),
    originalProof: settle(
      () => verifyERSOriginalProof(raw, data, policy({})).proofOfExistenceUpperBound,
    ),
    latestRenewal: evaluateERSPreservation(raw, data, policy({})).result.latestRenewalUpperBound,
  };
  report(t, actual);
  assert.deepEqual(actual.withoutSubset, { status: 'VALID', poe: D - 4 });
  assert.deepEqual(actual.underSubset, { status: 'VALID', poe: D - 4 });
  // The original proof keeps the first layer's bound; the latest renewal bound is unchanged.
  assert.deepEqual(actual.originalProof, { status: 'VALID', poe: D + 10 });
  assert.equal(actual.latestRenewal, D - 4);
});

test('XMLERS preservation case a: later ML-DSA layer with the earlier bound', async (t) => {
  const xml = await record(['wide', 'narrow'], data, { xml: true });
  const actual = {
    withoutSubset: settle(
      () => verifyXMLERSPreservation(xml, data, policy({})).proofOfExistenceUpperBound,
    ),
  };
  report(t, actual);
  assert.deepEqual(actual.withoutSubset, { status: 'VALID', poe: D - 4 });
});

test('ERS preservation case c: the middle of three ML-DSA layers has the earliest bound', async (t) => {
  const raw = await record(['wide', 'middle', 'narrow'], data);
  const actual = {
    withoutSubset: preservation(raw, {}),
    underSubset: preservation(raw, subset),
    originalProof: settle(
      () => verifyERSOriginalProof(raw, data, policy({})).proofOfExistenceUpperBound,
    ),
    latestRenewal: evaluateERSPreservation(raw, data, policy({})).result.latestRenewalUpperBound,
  };
  report(t, actual);
  assert.deepEqual(actual.withoutSubset, { status: 'VALID', poe: D - 7 });
  assert.deepEqual(actual.underSubset, { status: 'VALID', poe: D - 7 });
  assert.deepEqual(actual.originalProof, { status: 'VALID', poe: D + 10 });
  assert.equal(actual.latestRenewal, D - 4);
});

test('XMLERS preservation case c: the middle of three ML-DSA layers has the earliest bound', async (t) => {
  const xml = await record(['wide', 'middle', 'narrow'], data, { xml: true });
  const actual = {
    withoutSubset: settle(
      () => verifyXMLERSPreservation(xml, data, policy({})).proofOfExistenceUpperBound,
    ),
    underSubset: settle(
      () => verifyXMLERSPreservation(xml, data, policy(subset)).proofOfExistenceUpperBound,
    ),
  };
  report(t, actual);
  assert.deepEqual(actual.withoutSubset, { status: 'VALID', poe: D - 7 });
  assert.deepEqual(actual.underSubset, { status: 'VALID', poe: D - 7 });
});

for (const [label, names, expected] of [
  ['monotone ML-DSA layers keep the first bound', ['early', 'narrow'], D - 9],
  ['single ML-DSA layer', ['narrow'], D - 4],
  ['classical first layer without the subset keeps its bound', ['classical', 'narrow'], D - 39],
])
  test('ERS preservation control: ' + label, async (t) => {
    const raw = await record(names, data);
    const actual = { layers: names, withoutSubset: preservation(raw, {}) };
    report(t, actual);
    assert.deepEqual(actual.withoutSubset, { status: 'VALID', poe: expected });
  });
