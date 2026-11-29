import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { decodeCBOR } from './core.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import {
  loadVectorCorpus,
  retainedVectorExpectation,
  runDocumentVectors,
  runRetainedVectors,
} from './verify-vectors.mjs';

const directory = fileURLToPath(
  new URL('./vectors/original-status-proof-mtc07-rar2/', import.meta.url),
);
const S = 1792454400,
  Ps = S + 1,
  P = S + 2,
  H = P,
  R = P,
  D = S + 100,
  K = 1792627202;
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const inputFor = (corpus, id) =>
  corpus.config(
    corpus.manifest.retained.find((entry) => entry.id === 'original-status-' + id).options,
  );
const resolverFor = (input) =>
  createRetainedAuthorityResolver({
    ...input.historyTrust,
    history: decodeCBOR(input.history),
    verifyPublication: ({ imprint, proof, at }) => ({
      overall: 'VALID',
      certificate: input.publicationTSA.certificate,
      ...verifyTimestampToken(proof, { ...input.publicationTSA, imprint, at, maxFutureSkew: 0 }),
    }),
  });
const decision = (result) => ({ overall: result.overall, reason: result.reason });

test('fixed original status corpus retains exact public CMS and ERS with a three-field selection', () => {
  const corpus = loadVectorCorpus(directory);
  const previous = loadVectorCorpus(
    fileURLToPath(new URL('./vectors/cms-retirement-mtc07-rar2/', import.meta.url)),
  );
  const prior = previous.config(
    previous.manifest.retained.find((entry) => entry.id === 'cms-retirement-successor').options,
  );
  const positive = inputFor(corpus, 'early-status-proof');
  assert.equal(corpus.manifest.retained.length, 21);
  assert.equal(corpus.manifest.documents.length, 1);
  assert.equal(corpus.manifest.files.length, 85);
  assert.deepEqual(positive.originalBytes, prior.originalBytes);
  assert.deepEqual(positive.evidenceRecord, prior.evidenceRecord);
  assert.deepEqual(corpus.config(positive.historicalTrust), previous.config(prior.historicalTrust));
  assert.equal(
    hash(positive.originalBytes),
    '09e93450939c93b3dce9daa2ab8f278a357701b46d2d93f0c4fba3c9a0839133',
  );
  assert.equal(
    hash(positive.evidenceRecord),
    '148c25cb9fb9c16846eb14ece6bc8927bdf442444d7ff76168b680236b343050',
  );
  const cms = decodeCBOR(positive.originalBytes).objects.find(
    (entry) => entry.type === 'CertificateStatus',
  ).payload;
  assert.equal(hash(cms), '65f5d18908b652ac34182411a19b96bf8f1bc1f0c951da74365dd3c7fe92b99e');
  assert.equal(
    hash(positive.originalStatusProof.evidenceRecord),
    '59d7e66f2170e58d6d9dfa3f22e0c088cc8c743634802eec054ebeaec14d6b3d',
  );
  assert.notDeepEqual(positive.historyTrust.governance.roots, prior.historyTrust.governance.roots);
  for (const entry of corpus.manifest.retained) {
    const input = corpus.config(entry.options);
    assert.deepEqual(input.originalBytes, positive.originalBytes, entry.id);
    assert.equal(input.currentKnowledgeTime, K, entry.id);
    if (Object.hasOwn(input, 'originalStatusProof'))
      assert.deepEqual(
        Object.keys(input.originalStatusProof).sort(),
        ['evidenceRecord', 'preservationPolicy', 'protectionTrust'],
        entry.id,
      );
    else assert.equal(entry.id, 'original-status-without-status-proof');
  }
  assert.equal(runDocumentVectors({ directory })[0].actual.overall, 'VALID');
});

// D4c: the saved corpus configures no TIMESTAMP_AUTHORITY appointment for the TSA that
// publishes its retained history, and the verifier never derives one from the vector itself.
const unresolved = { overall: 'INDETERMINATE', reason: 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED' };

test('saved status history stops S, Ps and retirement queries at the unresolved TSA authority', () => {
  const corpus = loadVectorCorpus(directory),
    input = inputFor(corpus, 'early-status-proof');
  const trust = corpus.config(input.historicalTrust).trust,
    resolver = resolverFor(input);
  const query = {
    certificate: trust.statusCertificate,
    role: 'STATUS_AUTHORITY',
    scope: { trustDomainID: trust.trustDomainID },
    knowledgeTime: H,
  };
  for (const stateTime of [S, Ps, P]) assert.deepEqual(decision(resolver({ ...query, stateTime })), unresolved);
  for (const role of ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY'])
    assert.deepEqual(decision(resolver({ ...query, role, stateTime: P })), unresolved, role);
  assert(S < Ps && Ps < R && R === P);
});

test('fixed status proof replay is offline and keeps only history-independent decisions', (t) => {
  const network = t.mock.method(globalThis, 'fetch', () => {
    throw Error('Unexpected network');
  });
  let now = 0;
  t.mock.method(Date, 'now', () => now);
  const first = runRetainedVectors({ directory });
  now = 4102444800000;
  assert.deepEqual(runRetainedVectors({ directory }), first);
  assert.equal(network.mock.callCount(), 0);
  const corpus = loadVectorCorpus(directory);
  const rows = new Map(first.map((entry) => [entry.id.slice('original-status-'.length), entry.actual]));
  assert.equal(rows.size, 21);
  for (const entry of first) {
    const expected = corpus.manifest.retained.find((row) => row.id === entry.id).expected;
    // Only the unadmitted revocation fails before the retained history.
    assert.equal(
      retainedVectorExpectation(entry.actual, expected),
      entry.id === 'original-status-unadmitted-revocation' ? 'FROZEN' : 'PUBLICATION_AUTHORITY_UNRESOLVED',
      entry.id,
    );
  }
  assert.deepEqual(decision(rows.get('unadmitted-revocation').historicalAuthorization), {
    overall: 'INVALID',
    reason: 'TSA_REQUEST_BINDING',
  });
  assert.deepEqual(decision(rows.get('empty-status-proof').historicalAuthorization), {
    overall: 'INVALID',
    reason: 'ORIGINAL_STATUS_PROOF',
  });
  assert.equal(rows.get('missing-original-proof').preservation.reason, 'MALFORMED_EVIDENCE');
  assert.deepEqual(decision(rows.get('stale-current-status').currentAdmissibility), {
    overall: 'INDETERMINATE',
    reason: 'ECP_STATUS_STALE',
  });
  assert.deepEqual(decision(rows.get('wrong-current-target').currentAdmissibility), {
    overall: 'INVALID',
    reason: 'ECP_STATUS_BINDING',
  });
  for (const name of ['early-status-proof', 'without-status-proof', 'status-tsa-h-covered'])
    assert.deepEqual(decision(rows.get(name).historicalAuthorization), unresolved, name);
});

test('saved initial status TSA queries stop at the unresolved publication authority', () => {
  const corpus = loadVectorCorpus(directory);
  const positive = inputFor(corpus, 'status-tsa-h-covered');
  const negative = inputFor(corpus, 'status-tsa-stale-at-h');
  assert.deepEqual(positive.originalStatusProof, negative.originalStatusProof);
  const firstTSA = positive.originalStatusProof.preservationPolicy.timestampAuthorities.find(
    (entry) => entry.validUntil === D,
  );
  assert.ok(firstTSA);
  const query = {
    certificate: firstTSA.certificate,
    role: 'TIMESTAMP_AUTHORITY',
    scope: { trustDomainID: positive.historyTrust.trustDomainID },
    stateTime: Ps,
  };
  for (const input of [positive, negative])
    for (const knowledgeTime of [Ps, H, K])
      assert.deepEqual(decision(resolverFor(input)({ ...query, knowledgeTime })), unresolved);
  const oldRecord = decodeCBOR(positive.history)[0].manifest.authorities.find(
    (entry) => entry.roles.includes('TIMESTAMP_AUTHORITY') && entry.validUntil === D,
  );
  const staleRecord = decodeCBOR(negative.history)[0].manifest.authorities.find(
    (entry) => entry.roles.includes('TIMESTAMP_AUTHORITY') && entry.validUntil === D,
  );
  assert.ok(oldRecord && staleRecord);
  assert.equal(oldRecord.status.nextUpdate, H + 300);
  assert.equal(staleRecord.status.nextUpdate, H);
});