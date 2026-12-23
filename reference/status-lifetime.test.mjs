import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import { authorityStatus } from './authority-history.mjs';
import { evaluateStatus } from './state.mjs';

// CertConcord rule for its own signed status controls: nextUpdate - publishedAt <= 604800 s.
const T = 1800000000;

test('authority status admits a seven-day lifetime and rejects one second more', () => {
  const authorityID = c.random(64), trustDomainID = c.random();
  const statement = (lifetime) => ({ authorityID, trustDomainID, scope: 'AUTHORITY', status: 'GOOD',
    publishedAt: T, nextUpdate: T + lifetime });
  const at = { authorityID, trustDomainID, stateTime: T + 10, knowledgeTime: T + 10 };
  assert.equal(c.STATUS_MAX_LIFETIME, 604800);
  assert.equal(authorityStatus(statement(604800), at).overall, 'VALID');
  assert.deepEqual({ ...authorityStatus(statement(604801), at) }, { overall: 'INVALID', reason: 'STATUS_LIFETIME' });
  // A revocation statement with an excessive lifetime is rejected as a statement, not applied.
  assert.equal(authorityStatus({ ...statement(604801), status: 'REVOKED', effectiveTime: T }, at).reason,
    'STATUS_LIFETIME');
});

test('certificate status admits a seven-day lifetime and rejects one second more', () => {
  const statement = (lifetime) => ({ schemaVersion: 1, scope: 'CERTIFICATE', status: 'GOOD', publishedAt: T, nextUpdate: T + lifetime });
  const context = { stateTime: T + 10, knowledgeTime: T + 10, scope: 'CERTIFICATE' };
  assert.equal(evaluateStatus(statement(604800), context).overall, 'VALID');
  const rejected = evaluateStatus(statement(604801), context);
  assert.equal(rejected.overall, 'INVALID');
  assert.equal(rejected.reason, 'STATUS_LIFETIME');
});
