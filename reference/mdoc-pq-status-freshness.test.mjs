import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inflateSync } from 'node:zlib';
import { evaluateMdocSigningDocument, createMdocStatusResolver,
  verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { evaluateSignedDocument } from './vendor/mdoc-signing/base.mjs';

const vector = JSON.parse(readFileSync(new URL('../spec/external/mdoc-signing/vectors/pqc-base.json', import.meta.url)));
const frozen = JSON.parse(readFileSync(new URL('./vectors/pq-status-distinct-ttl.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const base = vector.base;
const trust = vector.trust;
const leaf = new X509Certificate(bytes(base.certificate));
const root = new X509Certificate(bytes(trust.rootCertificate));
const revoked = vector.cases.find(row => row.id === 'pqc-status-revoked');
assert(revoked);

function signedStatus(token, publicKey, bit) {
  const parts = token.split('.');
  assert.equal(parts.length, 3);
  assert(verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), publicKey,
    Buffer.from(parts[2], 'base64url')));
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
  const list = inflateSync(Buffer.from(claims.status_list.lst, 'base64url'));
  assert.equal((list[0] >> 1) & 1, bit);
  return claims;
}

function authorized(context) {
  return { overall: context.certificate.equals(leaf.raw) &&
    context.trustAnchorCertificate.equals(root.raw) &&
    leaf.verify(root.publicKey) ? 'VALID' : 'INVALID' };
}

function document(token, at) {
  return evaluateSignedDocument(bytes(base.document), bytes(base.signature),
    bytes(base.credential), {
      certificate: leaf.raw,
      issuerKey: leaf.publicKey,
      trustAnchorCertificate: root.raw,
      profileID: base.profileID,
      documentKeyMode: base.documentKeyMode,
      stateTime: base.stateTime,
      knowledgeTime: at,
      statusEvidence: token,
      authorizeIssuer: authorized,
      resolveStatus: createMdocStatusResolver({ issuerKey: leaf.publicKey,
        statusURI: trust.statusURI }),
    });
}

function presentation(token, at) {
  return evaluateMdocSigningDocument({
    document: bytes(base.document),
    signature: bytes(base.signature),
    credential: bytes(base.credential),
    deviceSigned: bytes(base.deviceSigned),
    sessionTranscript: bytes(base.sessionTranscript),
    certificate: leaf.raw,
    trustAnchorCertificate: root.raw,
    profileID: base.profileID,
    documentKeyMode: base.documentKeyMode,
    stateTime: base.stateTime,
    knowledgeTime: at,
    statusEvidence: token,
    statusURI: trust.statusURI,
    authorizeIssuer: authorized,
  });
}

test('signed revoked status becomes stale at exp in document and presentation', () => {
  const revokedClaims = signedStatus(revoked.statusEvidence, leaf.publicKey, 1);
  const clearClaims = signedStatus(base.statusEvidence, leaf.publicKey, 0);
  assert.equal(revokedClaims.exp, clearClaims.exp);
  for (const [token, bit] of [[revoked.statusEvidence, 1], [base.statusEvidence, 0]]) {
    for (const [at, expected] of [
      [revokedClaims.exp - 1, bit ? ['INVALID', 'MDOC_STATUS_REVOKED'] : ['VALID', undefined]],
      [revokedClaims.exp, ['INDETERMINATE', 'MDOC_STATUS_STALE']],
    ]) {
      for (const result of [document(token, at), presentation(token, at)])
        assert.deepEqual([result.overall, result.reason], expected);
    }
  }
});

test('signed revoked status becomes stale at a distinct earlier TTL cutoff', () => {
  const publicKey = createPublicKey({ key: Buffer.from(frozen.publicKeySPKI, 'base64'),
    type: 'spki', format: 'der' });
  assert.equal(publicKey.asymmetricKeyType, 'ml-dsa-65');
  for (const [name, bit] of [['clear', 0], ['revoked', 1], ['earlyRevoked', 1]]) {
    const claims = JSON.parse(Buffer.from(frozen.tokens[name].split('.')[1], 'base64url'));
    assert(verify(null, Buffer.from(frozen.tokens[name].split('.').slice(0, 2).join('.')),
      publicKey, Buffer.from(frozen.tokens[name].split('.')[2], 'base64url')));
    assert.equal(inflateSync(Buffer.from(claims.status_list.lst, 'base64url'))[0] & 1, bit);
    assert.equal(claims.iat + claims.ttl, 160);
    assert.equal(claims.exp, 300);
  }
  const result = (name, at, options = {}) => verifyPqMdocStatusList(frozen.tokens[name], {
    publicKey, uri: frozen.uri, index: 0, at, stateTime: 120, ...options,
  });
  assert.deepEqual([result('revoked', 159).status, result('revoked', 159).overall],
    ['REVOKED', 'INVALID']);
  assert.deepEqual([result('revoked', 160).status, result('revoked', 160).reason],
    ['STALE', 'MDOC_STATUS_TTL_EXPIRED']);
  assert.equal(result('clear', 160).status, 'STALE');
  assert.equal(result('wrongIssuer', 160).status, 'INVALID');
  assert.equal(result('malformedList', 160).status, 'INVALID');
  assert.equal(result('revoked', 160, { signingCertificate: leaf.raw }).status, 'INVALID');
  assert.equal(result('revoked', 160, { index: 8 }).status, 'INVALID');
  assert.equal(result('earlyRevoked', 160).status, 'INVALID');
  assert.equal(result('earlyRevoked', 180).status, 'INVALID');
  assert.equal(result('earlyRevoked', 250).status, 'STALE');
  assert.equal(verifyPqMdocStatusList(frozen.tokens.revoked, {
    publicKey, uri: frozen.uri, index: 0, at: 159, stateTime: 99,
  }).status, 'UNKNOWN');
  const damaged = frozen.tokens.revoked.slice(0, -1) +
    (frozen.tokens.revoked.at(-1) === 'A' ? 'B' : 'A');
  assert.equal(verifyPqMdocStatusList(damaged, {
    publicKey, uri: frozen.uri, index: 0, at: 160, stateTime: 120,
  }).status, 'INVALID');
  assert.equal(verifyPqMdocStatusList(frozen.tokens.revoked, {
    publicKey, uri: frozen.uri, index: 8, at: 300, stateTime: 120,
  }).status, 'INVALID');
});
