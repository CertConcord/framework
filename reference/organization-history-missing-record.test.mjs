import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadOrganizationHistoryVectorCorpus } from './organization-vector-corpus.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
} from './sdk/index.mjs';

const corpus = loadOrganizationHistoryVectorCorpus();
const positive = () =>
  corpus.input(corpus.manifest.cases.find((c) => c.id === 'expired-issuer-scoped-successor'));

function verify(t, mode, change, readKnowledge) {
  const { configuration, publicationAuthority, knowledge, originalBytes, evidenceRecord } =
    positive();
  let databasePath;
  if (mode === 'SQLite') {
    const directory = mkdtempSync(join(tmpdir(), 'organization-missing-record-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    databasePath = join(directory, 'history.sqlite');
  }
  const source = createOrganizationHistorySource({
    configuration,
    publicationAuthority,
    readKnowledge: readKnowledge ?? (() => knowledge),
    ...(databasePath ? { databasePath } : {}),
  });
  try {
    return createOrganizationHistoryVerifier({ source }).verify(
      change({ originalBytes, evidenceRecord }),
    );
  } finally {
    source.close();
  }
}
const check = (result, name) => result.checks.find((row) => row.check === name);
const unavailable = 'ORG_HISTORY_PROOF_UNAVAILABLE';
const missing = [
  ['an omitted record', ({ originalBytes }) => ({ originalBytes })],
  ['an undefined record', (input) => ({ ...input, evidenceRecord: undefined })],
  ['a null record', (input) => ({ ...input, evidenceRecord: null })],
];

for (const mode of ['memory', 'SQLite']) {
  for (const [label, change] of missing)
    test(`${mode}: ${label} leaves the history undetermined`, (t) => {
      const result = verify(t, mode, change);
      assert.equal(result.overall, 'INDETERMINATE');
      assert.equal(result.reason, unavailable);
      assert.equal(result.preservation.overall, 'INDETERMINATE');
      assert.equal(result.preservation.reason, unavailable);
      assert.equal(check(result, 'original-proof').reason, unavailable);
      assert.equal(result.proofOfExistenceUpperBound, null);
      // The original package is still inspected, and neither view is authorized without a proof.
      assert.equal(check(result, 'input').overall, 'VALID');
      assert.equal(result.operationTime, 1800000000);
      assert.equal(result.historicalAuthorization.overall, 'INDETERMINATE');
      assert.equal(result.currentAdmissibility.overall, 'INDETERMINATE');
      if (mode === 'SQLite') {
        assert.equal(result.knowledgeReceipt.state, 'COMMITTED');
        assert.equal(result.knowledgeReceipt.evidenceID, null);
      }
    });
}

const without = ({ originalBytes }) => ({ originalBytes });
const inputs = [
  ['the unchanged input', (input) => input, 'VALID', 'ORG_HISTORY_VALID'],
  ...missing.map(([label, change]) => [label, change, 'INDETERMINATE', unavailable]),
  [
    'an empty record',
    (input) => ({ ...input, evidenceRecord: Buffer.alloc(0) }),
    'INVALID',
    'DER_LIMIT_OR_TRUNCATION',
    'DER_LIMIT_OR_TRUNCATION',
  ],
  [
    'a truncated record',
    (input) => ({ ...input, evidenceRecord: input.evidenceRecord.subarray(0, -1) }),
    'INVALID',
    'DER_TRUNCATED',
    'DER_TRUNCATED',
  ],
  [
    'a record that is not bytes',
    (input) => ({ ...input, evidenceRecord: 'record' }),
    'INVALID',
    'DER_TRUNCATED',
    'DER_TRUNCATED',
  ],
  [
    'an unknown field beside no record',
    (input) => ({ ...without(input), record: null }),
    'INVALID',
    'UNKNOWN_FIELD',
  ],
  ['no original', ({ evidenceRecord }) => ({ evidenceRecord }), 'INVALID', 'MISSING_FIELD'],
  [
    'an empty original',
    (input) => ({ ...input, originalBytes: Buffer.alloc(0) }),
    'INVALID',
    'ORG_HISTORY_INPUT',
  ],
  [
    'a truncated original without a record',
    ({ originalBytes }) => ({ originalBytes: originalBytes.subarray(0, -1) }),
    'INVALID',
    'CBOR_LIMIT_OR_TRUNCATION',
  ],
  [
    'a proxy with a null record',
    (input) => new Proxy({ ...input, evidenceRecord: null }, {}),
    'INVALID',
    'MALFORMED_EVIDENCE',
  ],
  [
    'an array with a null record',
    (input) => Object.assign([], input, { evidenceRecord: null }),
    'INVALID',
    'MALFORMED_EVIDENCE',
  ],
];
for (const [label, change, overall, reason, preservationReason] of inputs)
  test(`memory and SQLite agree on ${label}`, (t) => {
    const outcomes = ['memory', 'SQLite'].map((mode) => {
      const { overall, reason, preservation } = verify(t, mode, change);
      return [overall, reason, preservation.overall, preservation.reason];
    });
    const preservation =
      overall === 'VALID'
        ? ['VALID', 'ORG_HISTORY_PRESERVED']
        : preservationReason
          ? ['INVALID', preservationReason]
          : ['INDETERMINATE', unavailable];
    assert.deepEqual(outcomes[0], [overall, reason, ...preservation]);
    assert.deepEqual(outcomes[1], outcomes[0]);
  });

// A record that is not a nonempty byte string fails at every knowledge time, so the preservation
// result does not depend on the knowledge read. A truncated record is decoded at that time only.
for (const [label, evidenceRecord, overall, reason] of [
  ['an empty record', Buffer.alloc(0), 'INVALID', 'DER_LIMIT_OR_TRUNCATION'],
  ['a record that is not bytes', 'record', 'INVALID', 'DER_TRUNCATED'],
  ['a truncated record', null, 'INDETERMINATE', unavailable],
  ['an omitted record', undefined, 'INDETERMINATE', unavailable],
])
  for (const mode of ['memory', 'SQLite'])
    test(`${mode}: ${label} with a failed knowledge read`, (t) => {
      const result = verify(
        t,
        mode,
        (input) => ({
          ...input,
          evidenceRecord:
            evidenceRecord === null ? input.evidenceRecord.subarray(0, -1) : evidenceRecord,
        }),
        () => {
          throw new Error('knowledge unavailable');
        },
      );
      assert.notEqual(check(result, 'knowledge')?.overall, 'VALID');
      assert.deepEqual(
        [result.preservation.overall, result.preservation.reason],
        [overall, reason],
      );
      assert.notEqual(result.overall, 'VALID');
      if (mode === 'SQLite') assert.equal(result.knowledgeReceipt.state, 'NOT_COMMITTED');
    });
