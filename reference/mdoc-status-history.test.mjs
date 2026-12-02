import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate, verify } from 'node:crypto';
import { evaluateSignedDocument } from './vendor/mdoc-signing/base.mjs';
import {
  createMdocStatusResolver,
  evaluateMdocSigningDocument,
  verifyPqMdocStatusList,
} from './mdoc-signing-pq.mjs';

const corpus = JSON.parse(readFileSync(new URL('./vectors/pqc-status-history.json', import.meta.url)));
const bytes = (hex) => Buffer.from(hex, 'hex');
const result = ({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) });

function evaluate(vector) {
  const certificate = bytes(vector.certificate);
  const issuerKey = new X509Certificate(certificate).publicKey;
  const input = {
    document: bytes(vector.document),
    signature: bytes(vector.signature),
    credential: bytes(vector.credential),
    deviceSigned: bytes(vector.deviceSigned),
    sessionTranscript: bytes(vector.sessionTranscript),
    certificate,
    issuerKey,
    trustAnchorCertificate: bytes(corpus.trust.rootCertificate),
    profileID: vector.profileID,
    documentKeyMode: vector.documentKeyMode,
    stateTime: vector.stateTime,
    knowledgeTime: vector.knowledgeTime,
    statusEvidence: vector.statusEvidence,
    statusURI: corpus.trust.statusURI,
    authorizeIssuer: () => ({ overall: 'VALID' }),
    resolveStatus: createMdocStatusResolver({ issuerKey, statusURI: corpus.trust.statusURI }),
  };
  return {
    document: result(evaluateSignedDocument(input.document, input.signature, input.credential, input)),
    complete: result(evaluateMdocSigningDocument(input)),
  };
}

for (const [id, expected] of [
  ['pqc-status-token-issued-after-state', { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_UNKNOWN' }],
  ['pqc-status-token-covers-state', { overall: 'VALID' }],
  ['pqc-status-token-unselected-bits-outside-state', { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' }],
]) {
  test(`signed PQ mdoc status history: ${id}`, () => {
    const vector = { ...corpus.base, ...corpus.cases.find((item) => item.id === id) };
    const tokenParts = vector.statusEvidence.split('.');
    assert.equal(tokenParts.length, 3);
    assert(verify(null, Buffer.from(`${tokenParts[0]}.${tokenParts[1]}`),
      new X509Certificate(bytes(vector.certificate)).publicKey,
      Buffer.from(tokenParts[2], 'base64url')));
    const direct = verifyPqMdocStatusList(vector.statusEvidence, {
      publicKey: new X509Certificate(bytes(vector.certificate)).publicKey,
      uri: corpus.trust.statusURI,
      index: 0,
      at: vector.knowledgeTime,
      stateTime: vector.stateTime,
    });
    assert.equal(direct.overall, expected.overall);
    const assessed = evaluate(vector);
    assert.deepEqual(assessed.document, expected);
    assert.deepEqual(assessed.complete, expected);
  });
}

test('a bad status signature remains invalid before historical coverage is considered', () => {
  const vector = { ...corpus.base, ...corpus.cases.find((item) =>
    item.id === 'pqc-status-token-issued-after-state') };
  const parts = vector.statusEvidence.split('.');
  const signature = Buffer.from(parts[2], 'base64url');
  signature[0] ^= 1;
  vector.statusEvidence = `${parts[0]}.${parts[1]}.${signature.toString('base64url')}`;
  const key = new X509Certificate(bytes(vector.certificate)).publicKey;
  const status = verifyPqMdocStatusList(vector.statusEvidence, {
    publicKey: key, uri: corpus.trust.statusURI, index: vector.statusIndex,
    at: vector.knowledgeTime, stateTime: vector.stateTime,
  });
  assert.equal(status.overall, 'INVALID');
  const assessed = evaluate(vector);
  assert.deepEqual(assessed.document, { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
  assert.deepEqual(assessed.complete, { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
});
