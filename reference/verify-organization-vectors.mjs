import { isDeepStrictEqual } from 'node:util';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as sourceSDK from './sdk/index.mjs';
import {
  loadOrganizationHistoryVectorCorpus,
  assertLosslessVectorJSON,
} from './organization-vector-corpus.mjs';

export {
  defaultOrganizationHistoryVectorDirectory,
  loadOrganizationHistoryVectorCorpus,
} from './organization-vector-corpus.mjs';

export const PUBLICATION_AUTHORITY_UNRESOLVED = 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED';
const resultParts = ['historicalAuthorization', 'currentAdmissibility', 'preservation'];
const sharedFields = [
  'purpose',
  'operationTime',
  'knowledgeTime',
  'originalProtectionDeadline',
  'protectionLedger',
  'limitations',
  'coreRevision',
  'profile',
];
const unresolved = (part) =>
  part?.overall === 'INDETERMINATE' && part.reason === PUBLICATION_AUTHORITY_UNRESOLVED;

/**
 * Compare a complete result with its frozen expectation under the publication-authority
 * rule (D4c). The saved corpora configure no external TIMESTAMP_AUTHORITY appointment for
 * the TSA that publishes their retained RTM history, and the pins inside them admit none,
 * so every part that depended on that history is now INDETERMINATE
 * HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED. An earlier established overall failure keeps
 * its frozen decision; the frozen bytes stay unchanged. Returns 'FROZEN',
 * 'PUBLICATION_AUTHORITY_UNRESOLVED' or null for a mismatch.
 */
export function organizationVectorExpectation(actual, expected) {
  if (isDeepStrictEqual(actual, expected)) return 'FROZEN';
  if (!actual || !expected || typeof actual !== 'object' || typeof expected !== 'object') return null;
  const parts = resultParts.map((name) => {
    const part = actual[name],
      frozen = expected[name];
    if (isDeepStrictEqual(part, frozen)) return 'FROZEN';
    // Unresolved, or an earlier established decision with its publication checks unresolved.
    const kept =
      part?.overall === frozen?.overall &&
      part?.reason === frozen?.reason &&
      Array.isArray(part.checks) &&
      part.checks.some(unresolved);
    return (unresolved(part) || kept) && 'UNRESOLVED';
  });
  const overallKept = actual.overall === expected.overall && actual.reason === expected.reason;
  return parts.every(Boolean) &&
    parts.includes('UNRESOLVED') &&
    actual.proofOfExistenceUpperBound === null &&
    (overallKept || unresolved(actual)) &&
    sharedFields.every((name) => isDeepStrictEqual(actual[name], expected[name]))
    ? 'PUBLICATION_AUTHORITY_UNRESOLVED'
    : null;
}

/** Inject the two installed public exports; fixture expectations never become decisions. */
export function runOrganizationHistoryVectors({
  directory,
  createOrganizationHistorySource = sourceSDK.createOrganizationHistorySource,
  createOrganizationHistoryVerifier = sourceSDK.createOrganizationHistoryVerifier,
} = {}) {
  const corpus = loadOrganizationHistoryVectorCorpus(directory);
  if (
    typeof createOrganizationHistorySource !== 'function' ||
    typeof createOrganizationHistoryVerifier !== 'function'
  )
    throw Object.assign(new Error('ORG_VECTOR_FACTORY'), { code: 'ORG_VECTOR_FACTORY' });
  return corpus.manifest.cases.map((entry) => {
    const { configuration, knowledge, originalBytes, evidenceRecord } = corpus.input(entry);
    const source = createOrganizationHistorySource({
      configuration,
      readKnowledge: () => knowledge,
    });
    let actual;
    try {
      actual = createOrganizationHistoryVerifier({ source }).verify({
        originalBytes,
        evidenceRecord,
      });
      assertLosslessVectorJSON(actual);
    } finally {
      source.close();
    }
    // Expected JSON is interpreted only after verification and complete-result validation.
    const expected = corpus.expected(entry);
    if (!organizationVectorExpectation(actual, expected))
      throw Object.assign(new Error('ORG_VECTOR_EXPECTATION_MISMATCH'), {
        code: 'ORG_VECTOR_EXPECTATION_MISMATCH',
        id: entry.id,
        actual,
        expected,
      });
    return Object.freeze({ id: entry.id, actual });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    if (process.argv.length > 3)
      throw Object.assign(new Error('ORG_VECTOR_ARGUMENTS'), { code: 'ORG_VECTOR_ARGUMENTS' });
    console.log(
      JSON.stringify(
        runOrganizationHistoryVectors(
          process.argv[2] ? { directory: resolve(process.argv[2]) } : {},
        ),
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(
      JSON.stringify(
        {
          error: error.code ?? error.message,
          id: error.id,
          actual: error.actual,
          expected: error.expected,
        },
        null,
        2,
      ),
    );
    process.exitCode = 1;
  }
}
