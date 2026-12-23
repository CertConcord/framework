import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import {
  loadOrganizationHistoryVectorCorpus,
  runOrganizationHistoryVectors,
} from './verify-organization-vectors.mjs';
import {
  organizationHistoryBoundarySemantics,
  assertOrganizationHistoryBoundaryOutcome,
} from './organization-history-boundary-semantics.mjs';

const directory = fileURLToPath(
  new URL('./vectors/organization-history-boundaries/', import.meta.url),
);

test('saved boundary cases have the outcomes that were fixed before their capture', async (t) => {
  const corpus = loadOrganizationHistoryVectorCorpus(directory);
  assert.deepEqual(
    corpus.manifest.cases.map(({ id, description }) => ({ id, description })),
    organizationHistoryBoundarySemantics.map(({ id, description }) => ({ id, description })),
  );
  const results = runOrganizationHistoryVectors({ directory });
  for (const [index, entry] of corpus.manifest.cases.entries())
    await t.test(entry.id, () => {
      assertOrganizationHistoryBoundaryOutcome(corpus.input(entry), results[index].actual);
      assert.deepEqual(results[index].actual, corpus.expected(entry));
    });
});

test('saved boundary cases carry no private key', () => {
  const corpus = loadOrganizationHistoryVectorCorpus(directory);
  for (const file of corpus.manifest.files)
    assert(!corpus.read(file.path).toString('latin1').includes('PRIVATE KEY'));
});
