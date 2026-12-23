import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseDER } from './core.mjs';
import {
  canonicalVectorJSON,
  loadOrganizationHistoryVectorCorpus,
} from './organization-vector-corpus.mjs';
import {
  defaultMissingRecordVectorDirectory,
  loadMissingRecordVectors,
  runMissingRecordVectors,
} from './organization-missing-record-vectors.mjs';
import { buildMissingRecordVectors } from '../tools/freeze-organization-missing-record-vectors.mjs';

const byID = (results) => new Map(results.map(({ id, actual }) => [id, actual]));

test('missing-record vectors reproduce their complete results', () => {
  const results = byID(runMissingRecordVectors());
  assert.deepEqual([...results.keys()], ['record-absent', 'record-null', 'renewal-removed']);
  for (const id of ['record-absent', 'record-null']) {
    assert.equal(results.get(id).overall, 'INDETERMINATE');
    assert.equal(results.get(id).reason, 'ORG_HISTORY_PROOF_UNAVAILABLE');
  }
  assert.deepEqual(results.get('record-null'), results.get('record-absent'));
});

test('a removed renewal and a late renewal are both INVALID with their own reasons', () => {
  const removed = byID(runMissingRecordVectors()).get('renewal-removed');
  const corpus = loadOrganizationHistoryVectorCorpus();
  const late = corpus.expected(corpus.manifest.cases.find((value) => value.id === 'late-renewal'));
  assert.deepEqual(removed.preservation.overall, 'INVALID');
  assert.deepEqual(removed.preservation.reason, 'ERS_FINAL_PROTECTION_EXPIRED');
  assert.deepEqual(late.preservation.overall, 'INVALID');
  assert.deepEqual(late.preservation.reason, 'ERS_RENEWAL_LATE');
  // The first proof still stands; only the protection after it is missing.
  assert.equal(removed.checks.find((row) => row.check === 'original-proof').overall, 'VALID');
  assert.equal(removed.historicalAuthorization.overall, 'VALID');
});

test('the cut record holds only the first archive timestamp of the base record', () => {
  const { base, cases } = loadMissingRecordVectors();
  const cut = parseDER(cases.find((value) => value.id === 'renewal-removed').input.evidenceRecord);
  const full = parseDER(base.evidenceRecord);
  const stamps = (record) => record.children.at(-1).children.flatMap((chain) => chain.children);
  assert(stamps(full).length > 1);
  assert.equal(stamps(cut).length, 1);
  assert.deepEqual(stamps(cut)[0].raw, stamps(full)[0].raw);
  assert.deepEqual(
    cut.children.slice(0, -1).map((node) => node.raw),
    full.children.slice(0, -1).map((node) => node.raw),
  );
});

test('the authoring utility reproduces the saved files', () => {
  const files = buildMissingRecordVectors();
  for (const [name, bytes] of files)
    assert.deepEqual(fs.readFileSync(join(defaultMissingRecordVectorDirectory, name)), bytes, name);
  assert.deepEqual(
    fs.readdirSync(defaultMissingRecordVectorDirectory).sort(),
    ['README.md', ...files.keys()].sort(),
  );
});

test('the loader rejects changed declarations and bytes', (t) => {
  const directory = fs.mkdtempSync(join(tmpdir(), 'organization-missing-record-vectors-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.cpSync(defaultMissingRecordVectorDirectory, directory, { recursive: true });
  const manifestPath = join(directory, 'manifest.json');
  const saved = fs.readFileSync(manifestPath);
  for (const [change, code] of [
    [(m) => (m.profile = 'other'), 'MISSING_RECORD_VECTOR_VERSION'],
    [(m) => (m.base.evidenceRecordSHA256 = '0'.repeat(64)), 'MISSING_RECORD_VECTOR_BASE'],
    [(m) => (m.cases[0].record = 'omitted'), 'MISSING_RECORD_VECTOR_SCHEMA'],
    [(m) => (m.cases[0].recordFile = 'renewal-removed.bin.b64'), 'MISSING_RECORD_VECTOR_SCHEMA'],
    [(m) => delete m.cases[2].recordFile, 'MISSING_RECORD_VECTOR_SCHEMA'],
    [(m) => (m.cases[2].recordSHA256 = '0'.repeat(64)), 'MISSING_RECORD_VECTOR_HASH'],
    [(m) => (m.cases[0].expectedSHA256 = '0'.repeat(64)), 'MISSING_RECORD_VECTOR_HASH'],
    [(m) => (m.cases[1].id = m.cases[0].id), 'MISSING_RECORD_VECTOR_SCHEMA'],
  ]) {
    const manifest = JSON.parse(saved);
    change(manifest);
    fs.writeFileSync(manifestPath, canonicalVectorJSON(manifest));
    assert.throws(() => loadMissingRecordVectors(directory), { code });
  }
});
