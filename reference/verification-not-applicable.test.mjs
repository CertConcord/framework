import test from 'node:test';
import assert from 'node:assert/strict';
import { NOT_APPLICABLE, VerificationEvaluation, verificationResult } from './verification-result.mjs';

// Owner decision 2026-11-29: a dimension a path does not produce is NOT_APPLICABLE and
// does not enter the overall result; such a path can still be VALID.
test('NOT_APPLICABLE is a dimension value only and never an overall result', () => {
  const result = verificationResult({ overall: 'VALID', reason: 'OK',
    dimensions: { integrity: { overall: 'VALID', reason: 'OK' },
      transparency: { overall: NOT_APPLICABLE, reason: 'TRANSPARENCY_NOT_SELECTED' } } });
  assert.equal(result.overall, 'VALID');
  assert.equal(result.dimensions.transparency.overall, 'NOT_APPLICABLE');
  assert.throws(() => verificationResult({ overall: NOT_APPLICABLE, reason: 'X' }), /VERIFICATION_RESULT_SHAPE/);
  assert.throws(() => verificationResult({ overall: 'VALID', reason: 'OK',
    dimensions: { transparency: { overall: 'SKIPPED', reason: 'X' } } }), /VERIFICATION_RESULT_DIMENSION/);
});

test('an observed outcome replaces NOT_APPLICABLE, and NOT_APPLICABLE never replaces an outcome', () => {
  const marked = new VerificationEvaluation();
  marked.notApplicable('transparency', 'TRANSPARENCY_NOT_SELECTED');
  marked.observe('transparency', 'INVALID', 'COSIGNER_AUTHORITY_QUORUM_REJECTED');
  assert.deepEqual(marked.result().transparency, { overall: 'INVALID', reason: 'COSIGNER_AUTHORITY_QUORUM_REJECTED' });
  const observed = new VerificationEvaluation();
  observed.observe('transparency', 'VALID', 'SELECTED_TRANSPARENCY_VALID');
  observed.notApplicable('transparency', 'TRANSPARENCY_NOT_SELECTED');
  assert.equal(observed.result().transparency.overall, 'VALID');
  // observe() itself cannot write NOT_APPLICABLE.
  const direct = new VerificationEvaluation();
  direct.observe('status', NOT_APPLICABLE, 'X');
  assert.equal(Object.hasOwn(direct.result(), 'status'), false);
});
