import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createVerifier } from './sdk/index.mjs';
import { decodeCBOR } from './core.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import {
  ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS,
  ACTIVATION_EVIDENCE_RETAINED_EXPECTATIONS,
  CURRENT_MDOC_DOCUMENT_EXPECTATIONS,
  CURRENT_MDOC_RETAINED_EXPECTATIONS,
  archivePolicy,
  loadTrust,
  retainedHistoryResolver,
} from './verify-vectors.mjs';
import {
  MTC08_CMS_VECTOR_PROFILE,
  loadMtc08CmsVectorCorpus,
  mtc08CmsVectorDirectory,
  runMtc08CmsDocumentVectors,
  runMtc08CmsPackageVectors,
  runMtc08CmsRetainedVectors,
} from './mtc08-cms-vectors.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';

// Every time choice of this corpus is after the tier A deadline, so the retained ES256
// WebAuthn activation assertion has no post-quantum time evidence before it (S2). The
// manifest keeps the verdicts published before that rule as historicalExpected.
const documents = Object.freeze({
  'cms-webauthn-valid': ['INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE'],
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
    'INDETERMINATE',
    'VALID',
    'INDETERMINATE',
    'INDETERMINATE',
    'CLASSICAL_DEADLINE_NO_POE',
  ],
  'cms-webauthn-retained-stale-current': [
    'INDETERMINATE',
    'VALID',
    'INDETERMINATE',
    'INDETERMINATE',
    'ECP_STATUS_STALE',
  ],
  'cms-webauthn-retained-known-compromise': [
    'INVALID',
    'VALID',
    'INDETERMINATE',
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
  assert.equal(positive.actual.activation, undefined);
  assert.equal(positive.actual.profile, 'certconcord-ecp-cms-document-draft-03');
  assert.deepEqual(positive.actual.dimensions.time, {
    overall: 'INDETERMINATE',
    reason: 'CLASSICAL_DEADLINE_NO_POE',
  });
  // The verdict published before the tier deadlines.
  const [published] = loadMtc08CmsVectorCorpus().manifest.documents;
  assert.deepEqual(published.historicalExpected.activation, {
    activation: 'EVIDENCE_VERIFIED',
    activationCredential: 'PERMIT_AUTHORITY_ATTESTED',
  });
  for (const decision of Object.values(published.historicalExpected.dimensions))
    assert.equal(decision.overall, 'VALID');
  assert.equal(published.historicalPackageVerifier.overall, 'VALID_UNDER_POLICY');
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
  assert.deepEqual(pairs(results), documents);
  const corpus = loadMtc08CmsVectorCorpus();
  const [entry] = corpus.manifest.documents;
  const { timeChoices } = corpus.manifest;
  // The DOCUMENT timestamp is after the tier A deadline, so it cannot cover the assertion.
  assert(timeChoices.documentProofOfExistence >= CLASSICAL_TIER_DEADLINES.A);
  assert.throws(
    () => verifySignaturePackage(decodeCBOR(corpus.read(entry.bytes)), loadTrust(corpus, entry.trust)),
    (error) =>
      error.code === 'CLASSICAL_DEADLINE_NO_POE' &&
      error.classicalSignature.role === 'WEBAUTHN_ACTIVATION' &&
      error.classicalSignature.deadline === CLASSICAL_TIER_DEADLINES.A,
  );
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

test('the DOCUMENT proof can cover the activation before the first archive proof', () => {
  const corpus = loadMtc08CmsVectorCorpus();
  const { documentProofOfExistence: upper, firstPreservationProof: first } = corpus.manifest.timeChoices;
  const timely = upper + 1;
  assert(timely < first);
  const policy = (name, deadline) => ({
    ...loadTrust(corpus, name),
    classicalDeadlines: { 'ecdsa-p256': deadline },
  });
  const evaluate = (id, historical, current) => {
    const entry = corpus.manifest.retained.find((item) => item.id === 'cms-webauthn-retained-' + id);
    const input = corpus.config(entry.options);
    const resolver = retainedHistoryResolver(corpus, input);
    return verifyPreservedDocument({
      ...input,
      authorityResolver: resolver,
      preservationPolicy: archivePolicy(input.preservationPolicy, resolver, input.historyTrust.trustDomainID),
      historicalTrust: policy(input.historicalTrust, historical),
      currentTrust: policy(input.currentTrust, current),
    });
  };

  const positive = evaluate('renewed', timely, timely);
  assert.equal(positive.overall, 'VALID');
  assert.equal(positive.preservation.proofOfExistenceUpperBound, first);
  for (const result of [positive.historicalAuthorization, positive.currentAdmissibility]) {
    assert.equal(result.overall, 'VALID');
    assert.equal(result.proofOfExistenceUpperBound, upper);
    assert.equal(result.activation, 'EVIDENCE_VERIFIED');
  }

  // A deadline equal to the DOCUMENT upper bound excludes that proof at just the selected evaluation.
  for (const [historical, current, excluded, covered] of [
    [upper, timely, 'historicalAuthorization', 'currentAdmissibility'],
    [timely, upper, 'currentAdmissibility', 'historicalAuthorization'],
  ]) {
    const result = evaluate('renewed', historical, current);
    assert.equal(result.preservation.overall, 'VALID');
    assert.equal(result[covered].overall, 'VALID');
    assert.equal(result[excluded].overall, 'INDETERMINATE');
    assert.equal(result[excluded].reason, 'CLASSICAL_DEADLINE_NO_POE');
    assert.equal(result.overall, 'INDETERMINATE');
  }

  for (const [id, overall, reason] of [
    ['stale-current', 'INDETERMINATE', 'ECP_STATUS_STALE'],
    ['known-compromise', 'INVALID', 'AUTHORITY_REVOKED'],
    ['missing-evidence', 'INDETERMINATE', 'ECP_MISSING_OBJECT'],
  ]) {
    const result = evaluate(id, timely, timely);
    assert.equal(result.preservation.overall, 'VALID');
    assert.equal(result.currentAdmissibility.reason, reason);
    assert.equal(result.overall, overall);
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
  assert.deepEqual([result.overall, result.reason], ['INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE']);
  assert(times.operationTime >= CLASSICAL_TIER_DEADLINES.A);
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
