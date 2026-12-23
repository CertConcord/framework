import test from 'node:test';
import assert from 'node:assert/strict';
import { runDemo } from './demo.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verifyPasskeyOperation } from './passkey-credentials.mjs';
import * as c from './core.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';

// S2: the WebAuthn exemption covers the authentication at the time of use only. A retained
// activation assertion relied on later is preservation evidence under the deadline of its key.
// Each package is made one day before the tier A deadline T0, and verified two minutes later
// against a relying-party deadline D = T0 + 60 for ecdsa-p256, so the status statements of
// the package are still current and only the configured deadline separates the cases.
const T0 = CLASSICAL_TIER_DEADLINES.A - 86_400,
  D = T0 + 60,
  deadlines = { 'ecdsa-p256': D },
  P = T0 - 60,
  past = { 'ecdsa-p256': P };
const noPoE =
  (role, deadline = D) =>
  (error) =>
    error.code === 'CLASSICAL_DEADLINE_NO_POE' &&
    error.overall === 'INDETERMINATE' &&
    error.classicalSignature?.role === role &&
    error.classicalSignature.algorithm === 'ecdsa-p256' &&
    error.classicalSignature.tier === 'A' &&
    error.classicalSignature.deadline === deadline;

test('a retained WebAuthn activation assertion in a package needs coverage after its deadline', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  const { bundle, trust, verification } = await runDemo({ activationMode: 'HUMAN_WEBAUTHN' });
  const valid = verification.overall;
  t.mock.timers.setTime((T0 + 120) * 1000);
  // Before its deadline the assertion counts alone.
  assert.equal(verifySignaturePackage(bundle, trust).overall, valid);
  // After it, nothing in the package covers the assertion.
  assert.throws(
    () => verifySignaturePackage(bundle, { ...trust, classicalDeadlines: deadlines }),
    noPoE('WEBAUTHN_ACTIVATION'),
  );
  // The relying party's coverage source is asked once, for the assertion only.
  const asked = [];
  const covered = verifySignaturePackage(bundle, {
    ...trust,
    classicalDeadlines: deadlines,
    classicalCoverage: (query) => {
      asked.push(query);
      return { coverUpperBound: D - 1 };
    },
  });
  assert.equal(covered.overall, valid);
  assert.deepEqual(
    asked.map(({ role, algorithm, tier, deadline }) => [role, algorithm, tier, deadline]),
    [['WEBAUTHN_ACTIVATION', 'ecdsa-p256', 'A', D]],
  );
  // A bound at the deadline does not cover.
  assert.throws(
    () =>
      verifySignaturePackage(bundle, {
        ...trust,
        classicalDeadlines: deadlines,
        classicalCoverage: () => ({ coverUpperBound: D }),
      }),
    noPoE('WEBAUTHN_ACTIVATION'),
  );
});

test('a post-quantum DOCUMENT timestamp covers the retained WebAuthn activation assertion', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  const { bundle, trust, verification } = await runDemo({
    activationMode: 'HUMAN_WEBAUTHN',
    trustedTime: true,
  });
  t.mock.timers.setTime((T0 + 120) * 1000);
  const after = verifySignaturePackage(bundle, { ...trust, classicalDeadlines: deadlines });
  assert.equal(after.overall, verification.overall);
});

test('verifyPasskeyOperation evaluates the retained activation assertion with the raw signature', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  const { evidence, trust, bundle, packageTrust, packageVerification } = await runPasskeyDemo();
  // A passkey permit lives 30 seconds, so the clock stays at T0 and the relying party's deadline
  // P = T0 - 60 is already past.
  assert.equal(verifyPasskeyOperation(evidence, trust).cryptographicValidity, 'VALID');
  // Coverage of the raw signature alone leaves the activation assertion uncovered.
  const rawOnly = (query) =>
    query.role === 'PASSKEY_RAW_SIGNATURE' ? { coverUpperBound: P - 1 } : undefined;
  assert.throws(
    () =>
      verifyPasskeyOperation(evidence, {
        ...trust,
        classicalDeadlines: past,
        classicalCoverage: rawOnly,
      }),
    noPoE('WEBAUTHN_ACTIVATION', P),
  );
  assert.equal(
    verifyPasskeyOperation(evidence, {
      ...trust,
      classicalDeadlines: past,
      classicalCoverage: () => ({ coverUpperBound: P - 1 }),
    }).cryptographicValidity,
    'VALID',
  );
  // The PSCP package verifier evaluates the same assertion once, beside the document signature.
  const roles = [];
  assert.throws(
    () =>
      verifySignaturePackage(bundle, {
        ...packageTrust,
        classicalDeadlines: past,
        classicalCoverage: (query) => {
          roles.push(query.role);
          return query.role === 'WEBAUTHN_ACTIVATION' ? undefined : { coverUpperBound: P - 1 };
        },
      }),
    noPoE('WEBAUTHN_ACTIVATION', P),
  );
  assert.equal(roles.filter((role) => role === 'WEBAUTHN_ACTIVATION').length, 1);
  assert.equal(
    verifySignaturePackage(bundle, {
      ...packageTrust,
      classicalDeadlines: past,
      classicalCoverage: () => ({ coverUpperBound: P - 1 }),
    }).overall,
    packageVerification.overall,
  );
});

test('a forged retained activation assertion stays INVALID after its deadline', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  const { evidence, trust } = await runPasskeyDemo();
  const body = c.decodeCBOR(evidence.activationEvidence);
  body.assertion.signature = Buffer.from(body.assertion.signature);
  body.assertion.signature[body.assertion.signature.length - 1] ^= 1;
  assert.throws(
    () =>
      verifyPasskeyOperation(
        { ...evidence, activationEvidence: c.dcbor(body) },
        { ...trust, classicalDeadlines: past },
      ),
    (error) => verificationOutcome(error).overall === 'INVALID',
  );
});
