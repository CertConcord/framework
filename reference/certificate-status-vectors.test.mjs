import test from 'node:test';
import assert from 'node:assert/strict';
import { runCertificateStatusVectors } from './certificate-status-vectors.mjs';
import { createVerifier } from './sdk/index.mjs';
import { evaluateStatus } from './state.mjs';

test('signed CertificateStatus versions through standalone MTC ECP and SDK verification', () => {
  runCertificateStatusVectors(createVerifier);
});

test('certificate status version precedes freshness and revocation only for CertificateStatus', () => {
  const scope = 'CERTIFICATE';
  const body = { scope, publishedAt: 10, nextUpdate: 20, status: 'REVOKED', effectiveTime: 5 };
  const verify = (statement, knowledgeTime) =>
    evaluateStatus(statement, { stateTime: 5, knowledgeTime, scope });
  for (const knowledgeTime of [9, 10, 20]) {
    for (const version of [undefined, null, true, 0, 2, '1']) {
      const statement = version === undefined ? body : { ...body, schemaVersion: version };
      const result = verify(statement, knowledgeTime);
      assert.equal(result.overall, 'INVALID');
      assert.equal(result.reason, 'STATUS_SCHEMA');
    }
  }
  const inherited = Object.assign(Object.create({ schemaVersion: 1 }), body);
  assert.equal(verify(inherited, 10).reason, 'STATUS_SCHEMA');
  const v1 = { ...body, schemaVersion: 1 };
  assert.equal(verify(v1, 9).reason, 'STATUS_NOT_YET_KNOWN');
  assert.equal(verify(v1, 20).reason, 'STATUS_REVOKED');
  assert.equal(verify(undefined, 10).reason, 'STATUS_MISSING');
  for (const other of ['ORGANIZATION_AUTHORIZATION', 'ORGANIZATION_DELEGATION']) {
    const result = evaluateStatus(
      { ...body, scope: other },
      { stateTime: 5, knowledgeTime: 20, scope: other },
    );
    assert.equal(result.reason, 'STATUS_REVOKED');
  }
});
