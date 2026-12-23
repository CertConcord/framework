import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { H } from './core.mjs';
import { readControl, evaluateStatus } from './state.mjs';

const vector = JSON.parse(readFileSync(new URL('./vectors/document-field-shapes.json', import.meta.url)));

test('fixed signed certificate statuses distinguish unknown text from malformed values', () => {
  const certificate = Buffer.from(vector.statusCertificateDER, 'hex');
  for (const row of vector.statusCases) {
    const statement = readControl(Buffer.from(row.signedControlDER, 'hex'),
      'CertificateStatus', certificate);
    const actual = evaluateStatus(statement, {
      stateTime: vector.stateTime,
      knowledgeTime: vector.knowledgeTime,
      scope: 'CERTIFICATE',
    });
    assert.equal(actual.overall, row.overall, row.id);
    assert.equal(actual.reason, row.reason, row.id);
  }
});

test('fixed policy extension changes the committed exact hash', () => {
  const core = H('SignaturePolicy', vector.policy.core).toString('hex');
  const extended = H('SignaturePolicy', vector.policy.extended).toString('hex');
  assert.equal(core, vector.policy.coreHash);
  assert.equal(extended, vector.policy.extendedHash);
  assert.notEqual(core, extended);
});
