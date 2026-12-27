import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate, createHash, sign, verify } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { evaluateMdocSigningDocument, verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { verifyStatusList } from './openid.mjs';
import { generate, b64u, spki } from './core.mjs';
import { publicJWK, signJWS } from './jose.mjs';
import { name } from './pki.mjs';
import { issueIACA, issueMdocCertificate, MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import { issueIssuerSigned, prepareDocumentSignature, SIGNING_NAMESPACE, BASE_PROFILE } from './vendor/mdoc-signing/base.mjs';
import { prepareHolderAuthentication } from './vendor/mdoc-signing/holder-auth.mjs';

// Frozen signed originals from mdoc-signing@d53a09f4ed458c87ae5d3daa9ba75dbf55e56ace.
// Their source file SHA-256 is 916e261c5cf823844548eb727a8fab5f4bf9cf739b8a000fe1b025abea1219ec.
const vector = JSON.parse(readFileSync(new URL('./vectors/pq-status-zlib-stream.json', import.meta.url)));
const bytes = (hex) => Buffer.from(hex, 'hex');
const root = new X509Certificate(bytes(vector.rootCertificate));
const leaf = new X509Certificate(bytes(vector.certificate));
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

function evaluate(statusEvidence) {
  return evaluateMdocSigningDocument({
    document: bytes(vector.base.document),
    signature: bytes(vector.base.signature),
    credential: bytes(vector.base.credential),
    deviceSigned: bytes(vector.base.deviceSigned),
    sessionTranscript: bytes(vector.base.sessionTranscript),
    certificate: leaf.raw,
    trustAnchorCertificate: root.raw,
    stateTime: vector.stateTime,
    knowledgeTime: vector.knowledgeTime,
    statusEvidence,
    statusURI: vector.selectedURI,
    authorizeIssuer,
    documentKeyMode: vector.base.documentKeyMode,
    profileID: vector.base.profileID,
  });
}

test('selected PQ mdoc admits only one fully consumed signed zlib stream', () => {
  const [good, trailing] = vector.cases;
  assert.equal(good.id, 'pq-status-zlib-selected-good');
  assert.equal(trailing.id, 'pq-status-zlib-trailing-bytes');
  for (const item of [good, trailing]) {
    const parts = item.evidence.split('.');
    assert.equal(parts.length, 3);
    assert(verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), leaf.publicKey,
      Buffer.from(parts[2], 'base64url')));
  }
  const accepted = evaluate(good.evidence);
  assert.equal(accepted.overall, 'VALID');
  assert.equal(accepted.status.status, 'GOOD');
  // The generic OpenID status-list path keeps its previously selected policy.
  assert.equal(verifyStatusList(trailing.evidence, {
    publicKey: leaf.publicKey, uri: vector.selectedURI,
    index: vector.reference.idx, at: vector.knowledgeTime,
  }).status, 'GOOD');
  assert.deepEqual(evaluate(trailing.evidence), {
    overall: 'INVALID', reason: 'MDOC_STATUS_INVALID',
  });
  assert.deepEqual(verifyPqMdocStatusList(trailing.evidence, {
    publicKey: leaf.publicKey,
    uri: vector.selectedURI,
    index: vector.reference.idx,
    at: vector.knowledgeTime,
    stateTime: vector.stateTime,
  }), { status: 'INVALID', overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
});

test('the selected PQ status path retains its one MiB decompression cap', () => {
  const { privateKey, publicKey } = generate('ml-dsa-65');
  const uri = 'https://example.invalid/pq-status';
  const token = signJWS({
    iss: uri, sub: uri, iat: 100, exp: 200,
    status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(1048577))) },
  }, privateKey, { typ: 'statuslist+jwt' });
  const actual = verifyPqMdocStatusList(token, {
    publicKey, uri, index: 0, at: 120, stateTime: 120,
  });
  assert.equal(actual.overall, 'INVALID');
});

test('a second complete zlib stream is not part of the selected PQ status list', () => {
  const { privateKey, publicKey } = generate('ml-dsa-65');
  const uri = 'https://example.invalid/pq-status';
  const stream = deflateSync(Buffer.from([0]));
  const token = signJWS({
    iss: uri, sub: uri, iat: 100, exp: 200,
    status_list: { bits: 1, lst: b64u(Buffer.concat([stream, stream])) },
  }, privateKey, { typ: 'statuslist+jwt' });
  assert.deepEqual(verifyPqMdocStatusList(token, {
    publicKey, uri, index: 0, at: 120, stateTime: 120,
  }), { status: 'INVALID', overall: 'INVALID', reason: 'MDOC_STATUS_INVALID' });
});

test('the complete selected PQ document entry preserves the decompression cap', () => {
  const at = 1796233110;
  const rootKey = generate('ml-dsa-65');
  const iaca = issueIACA({
    publicKey: rootKey.publicKey, privateKey: rootKey.privateKey,
    subject: name('Synthetic PQ IACA'), serial: 1,
    issuerAltName: 'https://example.invalid', crlURL: 'https://example.invalid/crl',
    notBefore: at - 100, notAfter: at + 10000,
  });
  const issuer = generate('ml-dsa-65');
  const certificate = issueMdocCertificate({
    publicKey: issuer.publicKey, subject: name('Synthetic PQ mdoc issuer'), serial: 2,
    issuerCertificate: iaca, issuerKey: rootKey.privateKey,
    certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    notBefore: at - 100, notAfter: at + 10000,
  });
  const holder = generate('ml-dsa-65');
  const documentKey = generate('ml-dsa-65');
  const statusURI = 'https://example.invalid/status/1';
  const documentSPKI = spki(documentKey.publicKey);
  const credential = issueIssuerSigned({
    namespaces: {
      [SIGNING_NAMESPACE]: {
        subject_id: Buffer.alloc(32, 3), credential_id: Buffer.alloc(32, 4),
        issuer: 'https://example.invalid/', signing_key: documentSPKI,
        signing_key_id: createHash('sha512').update(documentSPKI).digest(),
        document_key_mode: 'INDEPENDENT_PQ', allowed_purposes: ['DOCUMENT_SIGN'],
        profile_id: BASE_PROFILE, status: { status_list: { uri: statusURI, idx: 0 } },
      },
    },
    holderJWK: publicJWK(holder.publicKey), certificate,
    privateKey: issuer.privateKey, signed: at - 10,
    validFrom: at - 10, validUntil: at + 3600,
  });
  const document = Buffer.from('Synthetic PQ mdoc document\n');
  const prepared = prepareDocumentSignature(document, { credential, publicKey: documentKey.publicKey,
    credentialCheck: 'NOT_CHECKED' });
  const signature = prepared.finish(sign(null, prepared.tbs, documentKey.privateKey));
  const holderVectors = JSON.parse(readFileSync(new URL('../spec/external/mdoc-signing/vectors/holder-auth.json', import.meta.url)));
  const sessionTranscript = Buffer.from(holderVectors.base.sessionTranscript, 'hex');
  const proof = prepareHolderAuthentication(sessionTranscript, {
    holderPublicKey: holder.publicKey, profileID: BASE_PROFILE, credentialCheck: 'NOT_CHECKED',
  });
  const deviceSigned = proof.finish(sign(null, proof.tbs, holder.privateKey));
  const authorizeIssuer = (context) => ({
    overall: Buffer.from(context.trustAnchorCertificate).equals(iaca) &&
      context.statusAlgorithm === 'ML-DSA-65' && context.profileID === BASE_PROFILE &&
      context.purpose === 'DOCUMENT_SIGN' ? 'VALID' : 'INVALID',
  });
  const evaluate = (list) => evaluateMdocSigningDocument({
    document, signature, credential, deviceSigned, sessionTranscript,
    certificate, trustAnchorCertificate: iaca, stateTime: at, knowledgeTime: at,
    statusEvidence: signJWS({
      iss: statusURI, sub: statusURI, iat: at - 5, exp: at + 295, ttl: 300,
      status_list: { bits: 1, lst: b64u(deflateSync(list)) },
    }, issuer.privateKey, { typ: 'statuslist+jwt' }),
    statusURI, authorizeIssuer, profileID: BASE_PROFILE,
    documentKeyMode: 'INDEPENDENT_PQ',
  });
  const good = evaluate(Buffer.alloc(16));
  assert.equal(good.overall, 'VALID');
  assert.equal(good.status.status, 'GOOD');
  assert.deepEqual(evaluate(Buffer.alloc(1048577)), {
    overall: 'INVALID', reason: 'MDOC_STATUS_INVALID',
  });
});
