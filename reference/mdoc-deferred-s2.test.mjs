import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { signatureValueHash } from './classical-deadline.mjs';
import { decode, get, sign1SignatureValue } from './cose.mjs';
import { evaluateSignedDocument, inspectIssuerSigned } from './vendor/mdoc-signing/base.mjs';

const read = name => JSON.parse(readFileSync(new URL(
  `../spec/external/mdoc-signing/vectors/${name}.json`, import.meta.url), 'utf8'));
const historical = read('historical-v2-deferred-s2');
const presented = read('pqc-presented-document');
const legacyBase = read('base');
const bytes = value => Buffer.from(value, 'hex');
const outcome = result => ({ overall: result.overall,
  ...(result.reason ? { reason: result.reason } : {}) });
function selectedHistorical(id = 'before-deadline') {
  const entry = historical.cases.find(item => item.id === id);
  const input = { ...historical.base, ...entry };
  return { document: bytes(input.document), signature: bytes(input.signature),
    credential: bytes(input.credential), deviceSigned: bytes(input.deviceSigned),
    sessionTranscript: bytes(input.sessionTranscript), certificate: bytes(input.certificate),
    profileID: input.profileID, documentKeyMode: input.documentKeyMode,
    stateTime: input.stateTime, knowledgeTime: input.knowledgeTime,
    // Each saved case declares its own ES256 deadline beside its fixed times.
    classicalDeadlines: { 'ecdsa-p256': input.deadline },
    statusEvidence: input.statusEvidence, statusURI: 'https://historical.example/status/1',
    authorizeIssuer: () => ({ overall: 'VALID' }),
    authorizeStatusIssuer: () => ({ overall: 'VALID' }) };
}

test('saved historical v2 signer bytes require Boolean selection and retain the legacy label', () => {
  const input = selectedHistorical();
  for (const selection of [undefined, false, 'true', 'false', 1, {}])
    assert.deepEqual(outcome(evaluateMdocSigningDocument({ ...input,
      ...(selection === undefined ? {} : { allowLegacyClassical: selection }) })),
    { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' });
  const selected = evaluateMdocSigningDocument({ ...input, allowLegacyClassical: true });
  assert.equal(selected.overall, 'VALID');
  assert.equal(selected.profileClass, 'LEGACY_CLASSICAL');
  assert.equal(selected.legacyClassical, true);
  assert.equal(selected.satisfiesSelectedPolicy, false);
  assert.equal(selected.algorithmAssurance, 'CLASSICAL');
  assert.equal(selected.issuerAlgorithm, 'ES256');
  assert.deepEqual(outcome(evaluateMdocSigningDocument({ ...input,
    profileID: 'MDOC-SIGNING-PERSON-PQ-v3', allowLegacyClassical: true })),
    { overall: 'INVALID', reason: 'MDOC_PROFILE' });
});

test('saved historical v2 signer bytes follow the tier A default without a declared deadline', () => {
  // The saved knowledge time 1797000001 is after the tier A default 1796169600 of ES256, and
  // the case carries no post-quantum time evidence before it.
  const { classicalDeadlines, ...input } = selectedHistorical();
  assert.equal(classicalDeadlines['ecdsa-p256'], 1797000003);
  assert.deepEqual(outcome(evaluateMdocSigningDocument({ ...input, allowLegacyClassical: true })),
    { overall: 'INDETERMINATE', reason: 'CLASSICAL_DEADLINE_NO_POE' });
  // At the case's own deadline the same bytes count as before it.
  assert.equal(evaluateMdocSigningDocument({ ...input, classicalDeadlines,
    allowLegacyClassical: true }).overall, 'VALID');
});

test('saved historical issuer invalidity precedes unselected profile', () => {
  const input = selectedHistorical('bad-issuer-before-cover');
  assert.deepEqual(outcome(evaluateMdocSigningDocument(input)),
    { overall: 'INVALID', reason: 'COSE_SIGNATURE' });
});

test('saved historical digest mismatch remains invalid before S2', () => {
  const input = legacyBase.cases.find(item => item.id === 'changed-issuer-item');
  assert.throws(() => inspectIssuerSigned(bytes(input.credential), {
    certificate: bytes(input.certificate),
    issuerKey: new X509Certificate(bytes(input.certificate)).publicKey,
    docType: 'org.certconcord.signer.1',
  }), error => error.code === 'MDOC_DIGEST');
});

test('saved DEVICE_KEY historical document remains verifiable without runtime issuance', () => {
  const input = legacyBase.cases.find(item => item.id === 'explicit-device-document-key');
  const certificate = bytes(input.certificate);
  const result = evaluateSignedDocument(bytes(input.document), bytes(input.signature),
    bytes(input.credential), { certificate,
      issuerKey: new X509Certificate(certificate).publicKey,
      profileID: input.profileID, documentKeyMode: input.documentKeyMode,
      allowLegacyClassical: true, stateTime: input.stateTime,
      knowledgeTime: input.knowledgeTime, statusEvidence: input.statusEvidence,
      authorizeIssuer: () => ({ overall: 'VALID' }),
      resolveStatus: () => ({ status: 'GOOD', overall: 'VALID' }),
    });
  assert.equal(result.overall, 'VALID');
  assert.equal(result.documentKeyMode, 'DEVICE_KEY');
});

for (const entry of historical.cases) {
  test(`selected historical mdoc H/K presentation: ${entry.id}`, () => {
    const input = { ...historical.base, ...entry };
    const syntheticCover = new Set(entry.derivedRoles ?? []);
    const queries = [];
    const result = evaluateMdocSigningDocument({
      document: bytes(input.document),
      signature: bytes(input.signature),
      credential: bytes(input.credential),
      deviceSigned: bytes(input.deviceSigned),
      sessionTranscript: bytes(input.sessionTranscript),
      certificate: bytes(input.certificate),
      profileID: input.profileID,
      documentKeyMode: input.documentKeyMode,
      allowLegacyClassical: input.allowLegacyClassical ?? true,
      stateTime: input.stateTime,
      knowledgeTime: entry.knowledgeTime,
      statusEvidence: input.statusEvidence,
      statusURI: 'https://historical.example/status/1',
      authorizeIssuer: () => ({ overall: 'VALID' }),
      authorizeStatusIssuer: () => ({ overall: 'VALID' }),
      classicalDeadlines: { 'ecdsa-p256': entry.deadline },
      classicalCoverage: query => {
        queries.push(query);
        const role = {
          MDOC_ISSUER_AUTH: 'ISSUER_AUTH',
          DOCUMENT_SIGNATURE: 'DOCUMENT_SIGNATURE',
          MDOC_STATUS: 'STATUS_JWS',
        }[query.role];
        if (syntheticCover.has(role)) return { coverUpperBound: entry.deadline - 1 };
        if (entry.cover === 'malformed') return { coverUpperBound: 'not a time' };
        if (entry.cover === 'none' ||
            (entry.cover === 'issuer-missing' && role === 'ISSUER_AUTH') ||
            (entry.cover === 'document-missing' && role === 'DOCUMENT_SIGNATURE') ||
            (entry.cover === 'status-missing' && role === 'STATUS_JWS')) return undefined;
        return { coverUpperBound: entry.cover === 'equal'
          ? entry.deadline : entry.deadline - 1 };
      },
    });
    assert.deepEqual(outcome(result), entry.expected);
    if (['before-deadline', 'bad-document-before-cover', 'bad-holder-before-cover'].includes(entry.id))
      assert.equal(queries.length, 0);
    if (['crossed-no-cover', 'crossed-malformed'].includes(entry.id))
      assert.equal(queries.length, 1);
    if (entry.id === 'crossed-covered') {
      assert.deepEqual(queries.map(query => query.role),
        ['MDOC_ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'MDOC_STATUS']);
      assert.deepEqual(queries.map(query => query.signatureHash), [
        signatureValueHash(sign1SignatureValue(get(decode(bytes(input.credential)), 'issuerAuth'))),
        signatureValueHash(sign1SignatureValue(bytes(input.signature))),
        signatureValueHash(Buffer.from(input.statusEvidence.split('.')[2], 'base64url')),
      ]);
      const issuerHash = signatureValueHash(bytes(input.certificate));
      assert.equal(queries[0].certificateHash, issuerHash);
      assert.equal(queries[1].certificateHash, undefined);
      assert.equal(queries[2].certificateHash, issuerHash);
      assert(queries.every(query => query.deadline === entry.deadline && Object.isFrozen(query)));
    }
  });
}

const missingIDs = [
  'presented-pq-status-missing',
  'presented-pq-missing-status-document-bytes-changed',
  'presented-pq-missing-status-holder-signature-bytes-changed',
  'presented-pq-missing-status-document-bytes-and-holder-signature-bytes-changed',
];
const presentedCases = new Map(presented.cases.map(entry => [entry.id, entry]));
for (const id of missingIDs) {
  test(`selected PQ mdoc MISSING status precedence: ${id}`, () => {
    const entry = presentedCases.get(id);
    const input = { ...presented.base };
    for (const part of entry.combines ?? []) Object.assign(input, presentedCases.get(part));
    Object.assign(input, entry);
    const result = evaluateMdocSigningDocument({
      document: bytes(input.document),
      signature: bytes(input.signature),
      credential: bytes(input.credential),
      deviceSigned: bytes(input.deviceSigned),
      sessionTranscript: bytes(input.sessionTranscript),
      certificate: bytes(input.certificate),
      trustAnchorCertificate: bytes(presented.trust.rootCertificate),
      profileID: input.profileID,
      documentKeyMode: input.documentKeyMode,
      stateTime: input.stateTime,
      knowledgeTime: input.knowledgeTime,
      statusEvidence: input.statusEvidence,
      statusURI: presented.trust.statusURI,
      authorizeIssuer: () => ({ overall: 'VALID' }),
    });
    assert.deepEqual(outcome(result), entry.expected);
  });
}
