import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dcbor, decodeCBOR, keyID, spki } from './core.mjs';
import { parseCertificate, verifyCMS } from './pki.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import {
  loadVectorCorpus,
  runDocumentVectors,
  runRetainedVectors,
} from './verify-vectors.mjs';

const directory = fileURLToPath(new URL('./vectors/cms-retirement-mtc07-rar2/', import.meta.url));
const S = 1792454400,
  P = 1792454402,
  R = 1792454502,
  K = 1792627202;
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const optionsFor = (corpus, name) =>
  corpus.config(corpus.manifest.retained.find(({ id }) => id === 'cms-retirement-' + name).options);
const statusLeaf = (bytes) =>
  decodeCBOR(bytes).objects.find(({ type }) => type === 'CertificateStatus');

test('fixed CMS retirement corpus preserves the original and limits current changes to status', () => {
  const corpus = loadVectorCorpus(directory),
    previous = loadVectorCorpus();
  const input = optionsFor(corpus, 'successor');
  const old = previous.config(
    previous.manifest.retained.find(({ id }) => id === 'cms-retained-renewed').options,
  );
  assert.equal(corpus.manifest.documents.length, 1);
  assert.equal(corpus.manifest.retained.length, 14);
  assert.deepEqual(input.originalBytes, old.originalBytes);
  assert.deepEqual(input.evidenceRecord, old.evidenceRecord);
  assert.equal(
    hash(input.originalBytes),
    '09e93450939c93b3dce9daa2ab8f278a357701b46d2d93f0c4fba3c9a0839133',
  );
  assert.equal(
    hash(input.evidenceRecord),
    '148c25cb9fb9c16846eb14ece6bc8927bdf442444d7ff76168b680236b343050',
  );
  const original = decodeCBOR(input.originalBytes),
    current = decodeCBOR(input.currentBytes);
  assert.deepEqual(
    current.objects.filter(({ type }) => type !== 'CertificateStatus'),
    original.objects.filter(({ type }) => type !== 'CertificateStatus'),
  );
  assert.equal(
    hash(statusLeaf(input.originalBytes).payload),
    '65f5d18908b652ac34182411a19b96bf8f1bc1f0c951da74365dd3c7fe92b99e',
  );
  for (const entry of corpus.manifest.retained) {
    const variant = corpus.config(entry.options);
    assert.deepEqual(variant.originalBytes, input.originalBytes, entry.id);
    assert.deepEqual(
      corpus.config(variant.historicalTrust),
      corpus.config(input.historicalTrust),
      entry.id,
    );
  }
  const result = runDocumentVectors({ directory })[0].actual;
  assert.equal(result.overall, 'VALID');
  for (const name of [
    'integrity',
    'issuerTrust',
    'qualification',
    'keyBinding',
    'authorization',
    'status',
    'time',
    'transparency',
  ])
    assert.equal(result.dimensions[name].overall, 'VALID', name);
});

test('fixed successor and wrong-target status have valid signatures from the same distinct key', () => {
  const corpus = loadVectorCorpus(directory),
    input = optionsFor(corpus, 'successor');
  const oldCertificate = corpus.config(input.historicalTrust).trust.statusCertificate;
  const newCertificate = corpus.config(input.currentTrust).trust.statusCertificate;
  assert.notDeepEqual(
    keyID(parseCertificate(oldCertificate).publicKey),
    keyID(parseCertificate(newCertificate).publicKey),
  );
  const oldStatus = decodeCBOR(
    verifyCMS(statusLeaf(input.originalBytes).payload, { expectedCertificate: oldCertificate })
      .content,
  )[3];
  const payload = statusLeaf(input.currentBytes).payload;
  const currentStatus = decodeCBOR(
    verifyCMS(payload, { expectedCertificate: newCertificate }).content,
  )[3];
  assert.equal(oldStatus.publishedAt, S);
  assert.deepEqual(
    dcbor(currentStatus),
    dcbor({ ...oldStatus, publishedAt: K, nextUpdate: K + 300 }),
  );
  const wrong = optionsFor(corpus, 'wrong-target');
  const wrongStatus = decodeCBOR(
    verifyCMS(statusLeaf(wrong.currentBytes).payload, { expectedCertificate: newCertificate })
      .content,
  )[3];
  assert.notDeepEqual(wrongStatus.certificateID, currentStatus.certificateID);
  assert.deepEqual(
    dcbor({ ...wrongStatus, certificateID: currentStatus.certificateID }),
    dcbor(currentStatus),
  );
  const corrupted = Buffer.from(payload);
  corrupted[corrupted.length - 1] ^= 1;
  assert.throws(() => verifyCMS(corrupted, { expectedCertificate: newCertificate }));
});

// D4c: the saved corpus configures no TIMESTAMP_AUTHORITY appointment for the TSA that
// publishes its retained history, and the verifier never derives one from the vector itself.
const unresolved = { overall: 'INDETERMINATE', reason: 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED' };

test('saved retirement history stops every authority query at the unresolved TSA authority', () => {
  const corpus = loadVectorCorpus(directory),
    input = optionsFor(corpus, 'successor');
  const oldTrust = corpus.config(input.historicalTrust).trust;
  const newTrust = corpus.config(input.currentTrust).trust;
  const resolver = createRetainedAuthorityResolver({
    ...input.historyTrust,
    history: decodeCBOR(input.history),
    verifyPublication: ({ imprint, proof, at }) => ({
      overall: 'VALID',
      certificate: input.publicationTSA.certificate,
      ...verifyTimestampToken(proof, { ...input.publicationTSA, imprint, at, maxFutureSkew: 0 }),
    }),
  });
  const scope = { trustDomainID: input.historyTrust.trustDomainID };
  for (const authority of [
    { certificate: oldTrust.statusCertificate, role: 'STATUS_AUTHORITY' },
    { publicKeyDER: spki(oldTrust.mtc.caPublicKey), role: 'ISSUER' },
    { certificate: newTrust.statusCertificate, role: 'STATUS_AUTHORITY' },
    { certificate: oldTrust.statusCertificate, role: 'PERMIT_AUTHORITY' },
  ])
    for (const [stateTime, knowledgeTime] of [[S, P], [P, P], [R - 1, K], [R, K], [K, K]])
      assert.deepEqual(resolver({ ...authority, scope, stateTime, knowledgeTime }), unresolved);
  assert.equal(input.historicalKnowledgeTime, P);
  assert.equal(input.currentKnowledgeTime, K);
  assert(S < P && P < R && R < K);
});

test('fixed retirement replay separates all three decisions offline at explicit knowledge times', async (t) => {
  const network = t.mock.method(globalThis, 'fetch', () => {
    throw Error('Unexpected network');
  });
  let wallClock = 0;
  t.mock.method(Date, 'now', () => wallClock);
  const first = runRetainedVectors({ directory });
  wallClock = 4102444800000;
  assert.deepEqual(runRetainedVectors({ directory }), first);
  assert.equal(network.mock.callCount(), 0);
  const rows = new Map(
    first.map(({ id, actual, details }) => [
      id.slice('cms-retirement-'.length),
      { actual, details },
    ]),
  );
  // D4c: without the publication TSA appointment every history-dependent decision is
  // INDETERMINATE HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED; decisions established without the
  // history (ERS protection, current status binding and staleness) keep their frozen values.
  const U = 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED',
    I = 'INDETERMINATE';
  const cases = [
    ['successor', I, I, I, I, 'currentAdmissibility', U],
    ['missing', I, I, I, I, 'currentAdmissibility', U],
    ['wrong-role', I, I, I, I, 'currentAdmissibility', U],
    ['wrong-scope', I, I, I, I, 'currentAdmissibility', U],
    ['stale-current', I, I, I, I, 'currentAdmissibility', 'ECP_STATUS_STALE'],
    ['missing-proof', 'INVALID', 'INVALID', I, I, 'historicalAuthorization', U],
    ['before-first-proof', I, I, I, I, 'historicalAuthorization', U],
    ['missing-renewal', 'INVALID', 'INVALID', I, I, 'preservation', 'ERS_FINAL_PROTECTION_EXPIRED'],
    ['late-renewal', 'INVALID', 'INVALID', I, I, 'preservation', 'ERS_HASH_RENEWAL_LATE'],
    ['later-compromise', I, I, I, I, 'currentAdmissibility', U],
    ['later-historical-compromise', I, I, I, I, 'historicalAuthorization', 'ECP_STATUS_STALE'],
    ['history-conflict', I, I, I, I, 'preservation', U],
    ['wrong-target', 'INVALID', I, I, 'INVALID', 'currentAdmissibility', 'ECP_STATUS_BINDING'],
    ['changed-operation', 'INVALID', I, I, 'INVALID', 'currentAdmissibility', 'HISTORICAL_OPERATION_CHANGED'],
  ];
  assert.equal(rows.size, cases.length);
  for (const [name, overall, preservation, historical, current, part, reason] of cases)
    await t.test(name, () => {
      const { actual } = rows.get(name);
      assert.deepEqual(
        [
          actual.overall,
          actual.preservation.overall,
          actual.historicalAuthorization.overall,
          actual.currentAdmissibility.overall,
        ],
        [overall, preservation, historical, current],
      );
      assert.equal(actual[part].reason, reason);
      assert.equal(actual.currentKnowledgeTime, K);
      assert.equal(
        actual.historicalKnowledgeTime,
        name === 'before-first-proof' ? P - 1 : name === 'later-historical-compromise' ? K : P,
      );
    });
  assert.equal(rows.get('missing-proof').actual.preservation.reason, 'MALFORMED_EVIDENCE');
});
