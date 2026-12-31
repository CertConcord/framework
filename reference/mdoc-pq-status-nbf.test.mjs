import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate, verify } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { evaluateMdocSigningDocument, verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { generate, b64u } from './core.mjs';
import { signJWS } from './jose.mjs';
import { issueCertificate, name } from './pki.mjs';

// Preserve the component's original signed status tokens and complete mdoc bytes.
const vector = JSON.parse(readFileSync(new URL('./vectors/pq-status-nbf-time.json', import.meta.url)));
const bytes = (hex) => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vector.rootCertificate));
const leaf = new X509Certificate(bytes(vector.certificate));
const caseByID = (id) => {
  const selected = vector.cases.find((entry) => entry.id === id);
  assert(selected, id);
  return selected;
};
const authorizeIssuer = (context) => ({
  overall: Buffer.from(context.certificate).equals(leaf.raw) &&
    Buffer.from(context.trustAnchorCertificate).equals(root.raw) &&
    leaf.issuer === root.subject && leaf.verify(root.publicKey) &&
    leaf.keyUsage.includes('1.0.18013.5.1.2') &&
    context.purpose === 'DOCUMENT_SIGN' &&
    context.statusAlgorithm === 'ML-DSA-65' &&
    context.profileID === vector.base.profileID &&
    context.documentKeyMode === vector.base.documentKeyMode ? 'VALID' : 'INVALID',
});

function documentAt(statusEvidence, knowledgeTime, issuerPolicy = authorizeIssuer) {
  return evaluateMdocSigningDocument({
    document: bytes(vector.base.document),
    signature: bytes(vector.base.signature),
    credential: bytes(vector.base.credential),
    deviceSigned: bytes(vector.base.deviceSigned),
    sessionTranscript: bytes(vector.base.sessionTranscript),
    certificate: leaf.raw,
    trustAnchorCertificate: root.raw,
    stateTime: vector.stateTime,
    knowledgeTime,
    statusEvidence,
    statusURI: vector.selectedURI,
    authorizeIssuer: issuerPolicy,
    documentKeyMode: vector.base.documentKeyMode,
    profileID: vector.base.profileID,
  });
}
function statusAt(token, knowledgeTime) {
  return verifyPqMdocStatusList(token, {
    publicKey: leaf.publicKey,
    uri: vector.selectedURI,
    index: vector.reference.idx,
    at: knowledgeTime,
    stateTime: vector.stateTime,
  });
}

test('signed nbf gates processing at knowledge time, not historical state time', () => {
  const token = caseByID('pq-status-token-not-before-knowledge').evidence;
  const parts = token.split('.');
  assert.equal(parts.length, 3);
  assert(verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), leaf.publicKey,
    Buffer.from(parts[2], 'base64url')));
  for (const [time, overall, reason] of [
    [1795710000, 'INVALID', 'MDOC_STATUS_INVALID'],
    [1795710001, 'VALID', undefined],
    [1795710002, 'VALID', undefined],
  ]) {
    const status = statusAt(token, time);
    const full = documentAt(token, time);
    assert.equal(status.overall, overall, `status at ${time}`);
    assert.equal(full.overall, overall, `complete document and holder at ${time}`);
    if (reason) assert.equal(full.reason, reason);
  }
});

test('no-nbf signed GOOD retains historical coverage across the same three instants', () => {
  const token = caseByID('pq-status-token-selected-good').evidence;
  for (const time of [1795710000, 1795710001, 1795710002]) {
    assert.equal(statusAt(token, time).overall, 'VALID');
    assert.equal(documentAt(token, time).overall, 'VALID');
  }
});

test('signature, issuance, freshness and issuer policy still gate selected PQ status', () => {
  for (const [id, overall, knowledgeTime] of [
    ['pq-status-token-damaged-signature', 'INVALID', vector.knowledgeTime],
    ['pq-status-token-after-state', 'INDETERMINATE', vector.knowledgeTime],
    ['pq-status-token-ttl-stale', 'INDETERMINATE', 1795710050],
  ]) {
    const selected = caseByID(id);
    assert.equal(documentAt(selected.evidence, knowledgeTime).overall, overall, id);
  }
  const good = caseByID('pq-status-token-selected-good').evidence;
  assert.equal(documentAt(good, vector.knowledgeTime, () => ({ overall: 'INVALID' })).overall,
    'INVALID');
});


test('a signed token that is both before nbf and past its TTL is INVALID, not STALE', () => {
  const { privateKey, publicKey } = generate('ml-dsa-65');
  const uri = 'https://example.invalid/pq-status';
  const token = (claims) => signJWS({
    iss: uri, sub: uri, iat: 100, ttl: 60, exp: 300,
    status_list: { bits: 1, lst: b64u(deflateSync(Buffer.from([0]))) },
    ...claims,
  }, privateKey, { typ: 'statuslist+jwt' });
  const status = (evidence, at) => verifyPqMdocStatusList(evidence, {
    publicKey, uri, index: 0, at, stateTime: 120,
  });
  // The TTL ends at 160 and nbf is 200: at 180 the token is both expired and early.
  assert.deepEqual(status(token({ nbf: 200 }), 180),
    { status: 'INVALID', overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
  // Controls: without nbf, or once nbf has passed, the expired TTL is STALE.
  assert.equal(status(token({}), 180).reason, 'MDOC_STATUS_TTL_EXPIRED');
  assert.equal(status(token({ nbf: 200 }), 250).reason, 'MDOC_STATUS_TTL_EXPIRED');
});

test('the selected status token takes one spelling of its type', () => {
  const { privateKey, publicKey } = generate('ml-dsa-65'), uri = 'https://example.invalid/pq-status';
  for (const [typ, reason] of [
    ['statuslist+jwt', undefined],
    ['application/statuslist+jwt', 'JWS_TYPE'], ['StatusList+JWT', 'JWS_TYPE'], ['JWT', 'JWS_TYPE'],
  ]) {
    const token = signJWS({ iss: uri, sub: uri, iat: 100, ttl: 60, exp: 300,
        status_list: { bits: 1, lst: b64u(deflateSync(Buffer.from([0]))) } }, privateKey, { typ }),
      result = verifyPqMdocStatusList(token, { publicKey, uri, index: 0, at: 130, stateTime: 120 });
    assert.equal(result.overall, reason ? 'INVALID' : 'VALID', typ);
    if (reason) assert.equal(result.reason, reason, typ);
  }
});

test('signed status expires at its exclusive bound', () => {
  const token = caseByID('pq-status-token-not-before-knowledge').evidence;
  const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
  const status = statusAt(token, claims.exp);
  const full = documentAt(token, claims.exp);
  assert.notEqual(status.overall, 'VALID');
  assert.notEqual(full.overall, 'VALID');
});

test('the status signing certificate ends at an exclusive issuance time', () => {
  const { privateKey, publicKey } = generate('ml-dsa-65');
  const uri = 'https://example.invalid/pq-status';
  const subject = name('Synthetic status issuer');
  const signingCertificate = issueCertificate({
    publicKey, subject, issuer: subject, serial: 1, notBefore: 90, notAfter: 120,
  }, privateKey);
  const evaluate = (iat) => verifyPqMdocStatusList(signJWS({
    iss: uri, sub: uri, iat, ttl: 60, exp: 180,
    status_list: { bits: 1, lst: b64u(deflateSync(Buffer.from([0]))) },
  }, privateKey, { typ: 'statuslist+jwt' }), {
    publicKey, uri, index: 0, at: 120, signingCertificate,
  });
  assert.equal(evaluate(119).overall, 'VALID');
  assert.deepEqual(evaluate(120),
    { status: 'INVALID', overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
});
