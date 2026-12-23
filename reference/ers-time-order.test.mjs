import test from 'node:test';
import assert from 'node:assert/strict';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  renewERS,
  renewXMLERS,
  verifyERS,
  verifyERSPreservation,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';

// Times sit around the tier A default deadline of the P-256 layers.
const D = CLASSICAL_TIER_DEADLINES.A;
import { POST_QUANTUM_SUBSET } from './post-quantum-subset.mjs';
import { selectedTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';
import { TimestampAuthority, timestampRequest, tokenFromResponse } from './timestamp.mjs';

// Chain order of evidence-record timestamps (DOCUMENT-draft-03 section 8.1 item 6). Overlapping
// accuracy intervals are consistent even when genTime decreases; a timestamp whose interval ends
// before the preceding one begins contradicts the order. DER and XML records, with and without
// the post-quantum subset. Cases P1 and P2 follow the Labs research run.
let clock = D;
const wide = selectedTimestampAuthority({ at: D, clock: () => clock, accuracySeconds: 20 });
const narrow = new TimestampAuthority({
  certificate: wide.certificate,
  privateKey: wide.key.privateKey,
  policy: wide.policy,
  journal: { put() {} },
  clock: () => clock,
  accuracySeconds: 1,
});
const issuers = {
  wide: (h) => wide.issue(h),
  narrow: (h) => tokenFromResponse(narrow.issue(timestampRequest(h, { policy: wide.policy }).der)),
};
const tsa = (kind, time) => async (h) => {
  clock = time;
  return Buffer.from(issuers[kind](h));
};
const data = Buffer.from('CertConcord synthetic ERS time-order document\n');
const T = D - 100,
  at = T + 200;
const trust = { ...wide.trust, validUntil: 2_000_000_000, status: () => true };
const configs = {
  withoutSubset: {},
  underSubset: {
    postQuantumSubset: POST_QUANTUM_SUBSET,
    status: () => ({ overall: 'VALID', reason: 'GOOD', evidenceAlgorithms: ['ML-DSA-65'] }),
  },
};
const policy = (config) => ({
  at,
  dataValidUntil: 2_000_000_000,
  hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
  resolveTimestamp: () => ({ ...trust, ...config }),
});
const settle = (run) => {
  try {
    const r = run();
    return {
      integrity: r.integrity,
      preservation: r.preservation,
      poe: r.proofOfExistenceUpperBound,
    };
  } catch (error) {
    const e = Array.isArray(error) ? error[0] : error;
    return { code: e?.code ?? e?.message };
  }
};
async function records(layers) {
  let der = await createERS(data, { tsa: tsa(...layers[0]) }),
    xml = await createXMLERS(data, { tsa: tsa(...layers[0]) });
  for (const layer of layers.slice(1)) {
    der = await renewERS(der, data, { tsa: tsa(...layer) });
    xml = await renewXMLERS(xml, data, { tsa: tsa(...layer) });
  }
  return { der: Buffer.from(der), xml };
}
function outcomes({ der, xml }) {
  const out = {};
  for (const [name, config] of Object.entries(configs))
    out[name] = {
      verifyERS: settle(() => verifyERS(der, data, { ...trust, ...config, at })),
      verifyERSPreservation: settle(() => verifyERSPreservation(der, data, policy(config))),
      verifyXMLERS: settle(() => verifyXMLERS(xml, data, { ...trust, ...config, at })),
      verifyXMLERSPreservation: settle(() => verifyXMLERSPreservation(xml, data, policy(config))),
    };
  return out;
}
const expectAll = (der, xml) =>
  Object.fromEntries(
    Object.keys(configs).map((name) => [
      name,
      {
        verifyERS: der.plain,
        verifyERSPreservation: der.preserved,
        verifyXMLERS: xml.plain,
        verifyXMLERSPreservation: xml.preserved,
      },
    ]),
  );
const valid = (poe) => ({
  plain: { integrity: 'VALID', preservation: 'NOT_EVALUATED', poe: undefined },
  preserved: { integrity: 'VALID', preservation: 'VALID', poe },
});
const order = (code) => ({ plain: { code }, preserved: { code } });

for (const [name, layers, expected] of [
  [
    'P1: overlapping intervals with decreasing genTime are VALID',
    [
      ['narrow', T],
      ['wide', T + 30],
      ['narrow', T + 20],
    ],
    expectAll(valid(T + 1), valid(T + 1)),
  ],
  [
    'P2: an interval wholly before the preceding one is a time-order failure',
    [
      ['narrow', T],
      ['wide', T + 30],
      ['narrow', T + 5],
    ],
    expectAll(order('ERS_TIME_ORDER'), order('XMLERS_TIME_ORDER')),
  ],
  [
    'control: increasing genTime',
    [
      ['narrow', T],
      ['wide', T + 30],
      ['narrow', T + 40],
    ],
    expectAll(valid(T + 1), valid(T + 1)),
  ],
])
  test('ERS time order ' + name, async (t) => {
    const actual = outcomes(await records(layers));
    t.diagnostic('ers-time-order ' + JSON.stringify({ name, actual }));
    assert.deepEqual(actual, expected);
  });
