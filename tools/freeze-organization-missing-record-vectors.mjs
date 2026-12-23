import assert from 'node:assert/strict';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseDER } from '../reference/core.mjs';
import {
  canonicalVectorJSON,
  loadOrganizationHistoryVectorCorpus,
  vectorHash,
} from '../reference/organization-vector-corpus.mjs';
import {
  defaultMissingRecordVectorDirectory,
  missingRecordVectorProfile,
  verifyMissingRecordInput,
} from '../reference/organization-missing-record-vectors.mjs';

const baseCase = 'expired-issuer-scoped-successor';
const unavailable = ['INDETERMINATE', 'ORG_HISTORY_PROOF_UNAVAILABLE'];
// Outcomes are fixed here before any complete result is captured.
const definitions = [
  {
    id: 'record-absent',
    description: 'The input has no evidenceRecord member.',
    record: 'absent',
    outcome: unavailable,
  },
  {
    id: 'record-null',
    description: 'The input has a null evidenceRecord member.',
    record: 'null',
    outcome: unavailable,
  },
  {
    id: 'renewal-removed',
    description:
      'The evidence record keeps only its first archive timestamp, whose protection ends before the knowledge time.',
    record: 'bytes',
    outcome: ['INVALID', 'ERS_FINAL_PROTECTION_EXPIRED'],
  },
];

const sequence = (...parts) => {
  const value = Buffer.concat(parts);
  assert(value.length > 255 && value.length < 65536);
  return Buffer.concat([Buffer.from([0x30, 0x82, value.length >> 8, value.length & 255]), value]);
};
/** Copy the record without the archive timestamps after the first. Nothing is signed. */
export function withoutRenewals(record) {
  const { children } = parseDER(record);
  const first = children.at(-1).children[0].children[0];
  return sequence(...children.slice(0, -1).map((node) => node.raw), sequence(sequence(first.raw)));
}

export function buildMissingRecordVectors() {
  const corpus = loadOrganizationHistoryVectorCorpus();
  const base = corpus.input(corpus.manifest.cases.find((value) => value.id === baseCase));
  const files = new Map();
  const cases = definitions.map(({ id, description, record, outcome }) => {
    const evidenceRecord = record === 'bytes' ? withoutRenewals(base.evidenceRecord) : null;
    const actual = verifyMissingRecordInput(base, {
      originalBytes: base.originalBytes,
      ...(record === 'absent' ? {} : { evidenceRecord }),
    });
    assert.deepEqual([actual.overall, actual.reason], outcome, id);
    const expected = canonicalVectorJSON(actual);
    const value = { id, description, record };
    if (evidenceRecord) {
      value.recordFile = `${id}.bin.b64`;
      value.recordSHA256 = vectorHash(evidenceRecord);
      files.set(value.recordFile, Buffer.from(evidenceRecord.toString('base64') + '\n'));
    }
    value.expectedFile = `${id}.expected.json`;
    value.expectedSHA256 = vectorHash(expected);
    files.set(value.expectedFile, expected);
    return value;
  });
  files.set(
    'manifest.json',
    canonicalVectorJSON({
      schemaVersion: 1,
      profile: missingRecordVectorProfile,
      description:
        'Organization history inputs without an evidence record or without its renewal. All other inputs are those of the base case. The renewal-removed record was cut from the evidence record of the base case.',
      base: {
        corpus: 'organization-history-rar2',
        case: baseCase,
        originalSHA256: vectorHash(base.originalBytes),
        evidenceRecordSHA256: vectorHash(base.evidenceRecord),
      },
      cases,
    }),
  );
  return files;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.deepEqual(process.argv.slice(2), ['--write'], 'Use --write to create the vectors');
  const directory = defaultMissingRecordVectorDirectory;
  assert(!existsSync(join(directory, 'manifest.json')), 'The vectors already exist');
  const files = buildMissingRecordVectors();
  mkdirSync(directory, { recursive: true });
  for (const [name, bytes] of files) writeFileSync(join(directory, name), bytes, { flag: 'wx' });
  console.log(`Wrote ${files.size} files`);
}
