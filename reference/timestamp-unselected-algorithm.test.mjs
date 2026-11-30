import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// R1: a well-formed RFC 3161 token signed with a standardized but unselected algorithm
// (SLH-DSA) is an unsupported capability in both timestamp profiles, not invalid evidence.
// The ML-DSA-87 token over the same imprint is the control.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/timestamp-unselected-algorithm.json', import.meta.url)),
);
const bytes = (item) => {
  const value = Buffer.from(item.der, 'base64');
  assert.equal(value.length, item.bytes);
  assert.equal(c.sha256(value).toString('hex'), item.sha256);
  return value;
};
const issuerKey = c.publicFromDER(bytes(vectors.issuerSPKI));
const outcome = (kind, signatureProfile) => {
  const { token, certificate } = vectors.tokens[kind];
  try {
    const info = verifyTimestampToken(bytes(token), {
      imprint: Buffer.alloc(64, vectors.imprintByte),
      hashOID: p.OID.sha512,
      policy: vectors.policy,
      certificate: bytes(certificate),
      issuerKey,
      trustedIssuerName: p.name(vectors.trustedIssuerName),
      at: vectors.at,
      maxFutureSkew: 0,
      signatureProfile,
    });
    assert(Number.isFinite(info.poeUpperBound));
    return { overall: 'VALID' };
  } catch (error) {
    return verificationOutcome(error);
  }
};

for (const signatureProfile of ['CERTCONCORD-PQ', 'EXTERNAL-RFC3161'])
  test(`${signatureProfile} classifies an unselected SLH-DSA timestamp signer as UNSUPPORTED`, () => {
    assert.deepEqual(outcome('mldsa', signatureProfile), { overall: 'VALID' });
    assert.deepEqual(outcome('slh', signatureProfile), {
      overall: 'UNSUPPORTED',
      reason: 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
    });
  });
