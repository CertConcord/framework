import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createVerifier } from './sdk/index.mjs';
import { decodeCBOR } from './core.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import {
  ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS,
  ACTIVATION_EVIDENCE_RETAINED_EXPECTATIONS,
  CURRENT_MDOC_DOCUMENT_EXPECTATIONS,
  CURRENT_MDOC_RETAINED_EXPECTATIONS,
  loadTrust,
} from './verify-vectors.mjs';
import {
  MTC08_CMS_VECTOR_PROFILE,
  loadMtc08CmsVectorCorpus,
  mtc08CmsVectorDirectory,
  runMtc08CmsDocumentVectors,
  runMtc08CmsPackageVectors,
  runMtc08CmsRetainedVectors,
} from './mtc08-cms-vectors.mjs';

const documents = Object.freeze({
  'cms-webauthn-valid': ['VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
  'cms-webauthn-missing-evidence': ['INDETERMINATE', 'ECP_MISSING_OBJECT'],
  'cms-webauthn-missing-evidence-wrong-role': ['INVALID', 'AUTHORITY_ROLE'],
  'cms-webauthn-assertion-changed': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'cms-webauthn-credential-changed': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'cms-webauthn-commitment-changed': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'cms-webauthn-permit-signer-wrong-role': ['INVALID', 'AUTHORITY_ROLE'],
  'cms-webauthn-registration-authority-wrong-role': ['INVALID', 'AUTHORITY_ROLE'],
  'cms-webauthn-late-timestamp': ['INVALID', 'DOCUMENT_TIMESTAMP_OPERATION_WINDOW'],
  'cms-webauthn-late-execution': ['INVALID', 'ECP_PERMIT'],
});
const retained = Object.freeze({
  'cms-webauthn-retained-renewed': [
    'VALID',
    'VALID',
    'VALID',
    'VALID',
    'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
  ],
  'cms-webauthn-retained-stale-current': [
    'INDETERMINATE',
    'VALID',
    'VALID',
    'INDETERMINATE',
    'ECP_STATUS_STALE',
  ],
  'cms-webauthn-retained-known-compromise': [
    'INVALID',
    'VALID',
    'VALID',
    'INVALID',
    'AUTHORITY_REVOKED',
  ],
  'cms-webauthn-retained-missing-evidence': [
    'INDETERMINATE',
    'VALID',
    'INDETERMINATE',
    'INDETERMINATE',
    'ECP_MISSING_OBJECT',
  ],
});
const pairs = (results) =>
  Object.fromEntries(results.map(({ id, actual }) => [id, [actual.overall, actual.reason]]));

test('published MTC -08 CMS vectors replay to their manifest expectations', () => {
  const results = runMtc08CmsDocumentVectors();
  assert.deepEqual(pairs(results), documents);
  const [positive] = results;
  assert.equal(positive.id, 'cms-webauthn-valid');
  assert.deepEqual(positive.actual.activation, {
    activation: 'EVIDENCE_VERIFIED',
    activationCredential: 'PERMIT_AUTHORITY_ATTESTED',
  });
  assert.equal(positive.actual.profile, 'certconcord-ecp-cms-document-draft-03');
  for (const decision of Object.values(positive.actual.dimensions))
    assert.equal(decision.overall, 'VALID');
  // The manifest is the only expectation source: no overlay table names these cases.
  for (const table of [
    ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS,
    ACTIVATION_EVIDENCE_RETAINED_EXPECTATIONS,
    CURRENT_MDOC_DOCUMENT_EXPECTATIONS,
    CURRENT_MDOC_RETAINED_EXPECTATIONS,
  ])
    for (const id of [...Object.keys(documents), ...Object.keys(retained)])
      assert.equal(Object.hasOwn(table, id), false, id);
});

test('published MTC -08 CMS vectors give the same decision through verifySignaturePackage', () => {
  const results = runMtc08CmsPackageVectors();
  assert.deepEqual(pairs(results), {
    ...documents,
    'cms-webauthn-valid': ['VALID_UNDER_POLICY', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
  });
  const corpus = loadMtc08CmsVectorCorpus();
  const [entry] = corpus.manifest.documents;
  const verified = verifySignaturePackage(
    decodeCBOR(corpus.read(entry.bytes)),
    loadTrust(corpus, entry.trust),
  );
  assert.equal(verified.activation, 'EVIDENCE_VERIFIED');
  assert.equal(verified.time, 'TRUSTED_PROOF_OF_EXISTENCE');
  assert.equal(verified.proofOfExistenceUpperBound, corpus.manifest.timeChoices.documentProofOfExistence);
  assert.equal(verified.knowledgeTime, corpus.manifest.timeChoices.knowledgeTime);
});

test('published MTC -08 CMS retained cases separate preservation, H and current K', () => {
  const results = runMtc08CmsRetainedVectors();
  assert.deepEqual(
    Object.fromEntries(
      results.map(({ id, actual }) => [
        id,
        [
          actual.overall,
          actual.preservation.overall,
          actual.historicalAuthorization.overall,
          actual.currentAdmissibility.overall,
          actual.currentAdmissibility.reason,
        ],
      ]),
    ),
    retained,
  );
  const { timeChoices } = loadMtc08CmsVectorCorpus().manifest;
  for (const { actual } of results) {
    assert.equal(actual.historicalKnowledgeTime, timeChoices.historicalKnowledgeTime);
    assert.equal(actual.currentKnowledgeTime, timeChoices.currentKnowledgeTime);
  }
});

test('MTC -08 CMS vector time choices are explicit and replay ignores the clock', (t) => {
  const corpus = loadMtc08CmsVectorCorpus();
  const times = corpus.manifest.timeChoices;
  assert(times.operationTime <= times.documentProofOfExistence);
  assert(times.documentProofOfExistence < times.lateDocumentProofOfExistence);
  assert(times.lateDocumentProofOfExistence < times.knowledgeTime);
  assert.equal(times.historicalKnowledgeTime, times.knowledgeTime);
  assert.equal(times.firstPreservationProof, times.historicalKnowledgeTime);
  assert(times.historicalKnowledgeTime < times.currentKnowledgeTime);
  for (const entry of corpus.manifest.documents)
    assert.equal(JSON.parse(corpus.read(entry.trust)).trust.knowledgeTime, times.knowledgeTime);
  const positive = corpus.manifest.documents[0];
  const result = createVerifier({
    format: 'CMS',
    trust: loadTrust(corpus, positive.trust),
  }).verify(corpus.read(positive.bytes));
  assert.equal(result.proofOfExistenceUpperBound, times.documentProofOfExistence);
  assert.equal(result.stateTime, times.documentProofOfExistence);
  const before = [
    runMtc08CmsDocumentVectors(),
    runMtc08CmsPackageVectors(),
    runMtc08CmsRetainedVectors(),
  ];
  const now = Date.now();
  t.mock.method(Date, 'now', () => now + 1500 * 86400 * 1000);
  const network = t.mock.method(globalThis, 'fetch', () => {
    throw new Error('network unavailable');
  });
  assert.deepEqual(
    [runMtc08CmsDocumentVectors(), runMtc08CmsPackageVectors(), runMtc08CmsRetainedVectors()],
    before,
  );
  assert.equal(network.mock.callCount(), 0);
});

test('MTC -08 CMS vector inventory contains only public material and exact hashes', () => {
  const corpus = loadMtc08CmsVectorCorpus();
  const listed = new Set(corpus.manifest.files.map((file) => file.path));
  const present = fs
    .readdirSync(join(mtc08CmsVectorDirectory, 'files'))
    .map((name) => 'files/' + name);
  assert.deepEqual([...listed].sort(), present.sort());
  for (const path of listed) {
    const text = corpus.read(path).toString('latin1');
    assert.equal(/PRIVATE KEY|privateKey/.test(text), false, path);
  }
  const trustFiles = new Set([
    ...corpus.manifest.documents.map((entry) => entry.trust),
    ...corpus.manifest.retained.flatMap((entry) => {
      const input = JSON.parse(corpus.read(entry.options));
      return [input.historicalTrust, input.currentTrust];
    }),
  ]);
  for (const name of trustFiles) {
    const input = JSON.parse(corpus.read(name));
    assert.deepEqual(Object.keys(input).sort(), [
      'authorities',
      'schemaVersion',
      'timestampStatus',
      'trust',
    ]);
    assert.equal(Object.hasOwn(input.trust, 'authorityResolver'), false);
    assert.equal(input.trust.expectedPolicy.activationMode, 'HUMAN_WEBAUTHN');
    assert.equal(input.trust.issuanceScope.representation, 'MTC');
    for (const record of [input.timestampStatus, ...input.authorities.map((a) => a.status)])
      assert(record.nextUpdate - record.publishedAt <= 604800);
  }
});

test('MTC -08 CMS vector loader rejects a changed file and an undeclared profile', () => {
  const copy = fs.mkdtempSync(join(tmpdir(), 'mtc08-cms-vectors-'));
  try {
    fs.cpSync(mtc08CmsVectorDirectory, copy, { recursive: true });
    const manifest = JSON.parse(fs.readFileSync(join(copy, 'manifest.json')));
    assert.equal(manifest.profile, MTC08_CMS_VECTOR_PROFILE);
    const file = manifest.files.find((entry) => entry.encoding === 'base64');
    const bytes = fs.readFileSync(join(copy, file.path));
    bytes[0] = bytes[0] === 0x41 ? 0x42 : 0x41;
    fs.writeFileSync(join(copy, file.path), bytes);
    assert.throws(() => loadMtc08CmsVectorCorpus(copy), { code: 'VECTOR_FILE_HASH' });
    fs.writeFileSync(
      join(copy, 'manifest.json'),
      JSON.stringify({ ...manifest, profile: 'certconcord-document-acceptance-vectors-draft-03-mtc07-rar2-mdoc2' }),
    );
    assert.throws(() => loadMtc08CmsVectorCorpus(copy), { code: 'VECTOR_VERSION' });
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
});

test('MTC -08 CMS vector runner rejects an incorrect manifest expectation', () => {
  const copy = fs.mkdtempSync(join(tmpdir(), 'mtc08-cms-vectors-'));
  try {
    fs.cpSync(mtc08CmsVectorDirectory, copy, { recursive: true });
    const manifest = JSON.parse(fs.readFileSync(join(copy, 'manifest.json')));
    manifest.documents[1].expected = manifest.documents[0].expected;
    fs.writeFileSync(join(copy, 'manifest.json'), JSON.stringify(manifest));
    assert.throws(() => runMtc08CmsDocumentVectors({ directory: copy }), {
      code: 'VECTOR_EXPECTATION_MISMATCH',
    });
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
});
