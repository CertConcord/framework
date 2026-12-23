import { isDeepStrictEqual } from 'node:util';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as sourceSDK from './sdk/index.mjs';
import { createVectorReader } from './vector-corpus.mjs';
import {
  assertLosslessVectorJSON,
  canonicalVectorJSON,
  loadOrganizationHistoryVectorCorpus,
  vectorHash,
} from './organization-vector-corpus.mjs';

export const defaultMissingRecordVectorDirectory = fileURLToPath(
  new URL('./vectors/organization-history-missing-record/', import.meta.url),
);
export const missingRecordVectorProfile =
  'certconcord-organization-history-missing-record-vectors-v1';
const limit = 4 * 1024 * 1024;
const need = (condition, code) => {
  if (!condition) throw Object.assign(new Error(code), { code });
};
const keys = (value, required) =>
  need(
    value !== null &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      isDeepStrictEqual(Object.keys(value).sort(), [...required].sort()),
    'MISSING_RECORD_VECTOR_SCHEMA',
  );
const hash = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

/** Load the supplement and the saved positive case that supplies every other input. */
export function loadMissingRecordVectors(directory = defaultMissingRecordVectorDirectory) {
  const { readContained } = createVectorReader(directory);
  const readJSON = (name) => {
    const bytes = readContained(name, limit, 'MISSING_RECORD_VECTOR_SIZE');
    let value;
    try {
      value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      need(false, 'MISSING_RECORD_VECTOR_JSON');
    }
    need(canonicalVectorJSON(value).equals(bytes), 'MISSING_RECORD_VECTOR_JSON');
    return { bytes, value };
  };
  const manifest = readJSON('manifest.json').value;
  keys(manifest, ['schemaVersion', 'profile', 'description', 'base', 'cases']);
  need(
    manifest.schemaVersion === 1 && manifest.profile === missingRecordVectorProfile,
    'MISSING_RECORD_VECTOR_VERSION',
  );
  keys(manifest.base, ['corpus', 'case', 'originalSHA256', 'evidenceRecordSHA256']);
  need(manifest.base.corpus === 'organization-history-rar2', 'MISSING_RECORD_VECTOR_BASE');
  const corpus = loadOrganizationHistoryVectorCorpus();
  const entry = corpus.manifest.cases.find((value) => value.id === manifest.base.case);
  need(entry, 'MISSING_RECORD_VECTOR_BASE');
  const base = corpus.input(entry);
  need(
    vectorHash(base.originalBytes) === manifest.base.originalSHA256 &&
      vectorHash(base.evidenceRecord) === manifest.base.evidenceRecordSHA256,
    'MISSING_RECORD_VECTOR_BASE',
  );
  need(
    Array.isArray(manifest.cases) && manifest.cases.length > 0 && manifest.cases.length <= 16,
    'MISSING_RECORD_VECTOR_SCHEMA',
  );
  const ids = new Set();
  const cases = manifest.cases.map((value) => {
    // `absent` leaves the member out of the input, `null` passes null, and `bytes` names a file.
    const supplied = value?.record === 'bytes';
    keys(value, [
      'id',
      'description',
      'record',
      ...(supplied ? ['recordFile', 'recordSHA256'] : []),
      'expectedFile',
      'expectedSHA256',
    ]);
    need(
      typeof value.id === 'string' &&
        /^[a-z][a-z0-9-]{0,95}$/.test(value.id) &&
        !ids.has(value.id) &&
        typeof value.description === 'string' &&
        value.description.length > 0 &&
        ['absent', 'null', 'bytes'].includes(value.record) &&
        hash(value.expectedSHA256),
      'MISSING_RECORD_VECTOR_SCHEMA',
    );
    ids.add(value.id);
    const expected = readJSON(value.expectedFile);
    need(vectorHash(expected.bytes) === value.expectedSHA256, 'MISSING_RECORD_VECTOR_HASH');
    let evidenceRecord = null;
    if (supplied) {
      const stored = readContained(value.recordFile, limit, 'MISSING_RECORD_VECTOR_SIZE');
      evidenceRecord = Buffer.from(stored.toString('ascii'), 'base64');
      need(
        Buffer.from(evidenceRecord.toString('base64') + '\n').equals(stored),
        'MISSING_RECORD_VECTOR_BASE64',
      );
      need(vectorHash(evidenceRecord) === value.recordSHA256, 'MISSING_RECORD_VECTOR_HASH');
    }
    return {
      id: value.id,
      input: {
        originalBytes: base.originalBytes,
        ...(value.record === 'absent' ? {} : { evidenceRecord }),
      },
      expected: expected.value,
    };
  });
  return { manifest, base, cases };
}

export function verifyMissingRecordInput(
  base,
  input,
  {
    createOrganizationHistorySource = sourceSDK.createOrganizationHistorySource,
    createOrganizationHistoryVerifier = sourceSDK.createOrganizationHistoryVerifier,
  } = {},
) {
  const source = createOrganizationHistorySource({
    configuration: base.configuration,
    publicationAuthority: base.publicationAuthority,
    readKnowledge: () => base.knowledge,
  });
  try {
    const actual = createOrganizationHistoryVerifier({ source }).verify(input);
    assertLosslessVectorJSON(actual);
    return actual;
  } finally {
    source.close();
  }
}

/** Compare every complete result with its frozen expectation. */
export function runMissingRecordVectors({ directory, ...factories } = {}) {
  const { base, cases } = loadMissingRecordVectors(directory);
  return cases.map(({ id, input, expected }) => {
    const actual = verifyMissingRecordInput(base, input, factories);
    if (!isDeepStrictEqual(actual, expected))
      throw Object.assign(new Error('MISSING_RECORD_VECTOR_MISMATCH'), {
        code: 'MISSING_RECORD_VECTOR_MISMATCH',
        id,
        actual,
        expected,
      });
    return { id, actual };
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const results = runMissingRecordVectors(
    process.argv[2] ? { directory: resolve(process.argv[2]) } : {},
  );
  for (const { id, actual } of results) console.log(`${id}: ${actual.overall}/${actual.reason}`);
}
