import test from 'node:test';
import assert from 'node:assert/strict';
import { runCertificateStatusVectors } from './certificate-status-vectors.mjs';
import { createVerifier } from './sdk/index.mjs';
import { evaluateStatus } from './state.mjs';

test('signed CertificateStatus versions and revocation times through standalone MTC ECP and SDK verification', () => {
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

test('signed certificate time fields have an integer shape even when revocation does not apply', () => {
  const scope = 'CERTIFICATE';
  const body = { schemaVersion: 1, scope, publishedAt: 10, nextUpdate: 20 };
  const verify = (statement, knowledgeTime = 10) =>
    evaluateStatus(statement, { stateTime: 5, knowledgeTime, scope });
  for (const status of ['GOOD', 'FUTURE_STATUS', 'REVOKED']) {
    const statement = { ...body, status, effectiveTime: 1, compromiseStart: 0 };
    for (const key of ['effectiveTime', 'compromiseStart']) {
      for (const value of [null, undefined, true, false, '1', 0.5, -1, Number.MAX_SAFE_INTEGER + 1]) {
        for (const at of [9, 10, 20]) {
          const result = verify({ ...statement, [key]: value }, at);
          assert.equal(result.overall, 'INVALID');
          assert.equal(result.reason, 'STATUS_REVOCATION_TIME');
        }
      }
    }
  }
  const times = { effectiveTime: 0, compromiseStart: Number.MAX_SAFE_INTEGER };
  assert.equal(verify({ ...body, ...times, status: 'GOOD' }).overall, 'VALID');
  assert.equal(verify({ ...body, ...times, status: 'FUTURE_STATUS' }).reason, 'STATUS_UNKNOWN');
  assert.equal(verify({ ...body, status: 'REVOKED', compromiseStart: 0 }).reason, 'STATUS_REVOCATION_TIME');
  for (const other of ['ORGANIZATION_AUTHORIZATION', 'ORGANIZATION_DELEGATION']) {
    const otherStatus = { ...body, scope: other, status: 'GOOD', effectiveTime: '1' };
    const result = evaluateStatus(otherStatus, { scope: other, stateTime: 5, knowledgeTime: 10 });
    assert.equal(result.overall, 'VALID');
  }
});
