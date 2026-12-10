// Test-only classical key material for fixtures and vector generators that exercise the
// retained classical verification. This is the only module that imports
// classicalFixtureBinder; no production module imports this file, and the SDK does not bundle
// it (classical-output-gate.test.mjs checks all three).
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { generate, bindClassicalException, isClassicalKey } from './core.mjs';
import { classicalFixtureBinder } from './classical-exceptions.mjs';

/**
 * The fixture token: an unforgeable object, not a string. Passing it as `classicalException`
 * releases classical output on any gated primitive; no registry identifier does.
 */
export const CLASSICAL_VERIFICATION_FIXTURE = classicalFixtureBinder();

/** A classical key pair ('ec' P-256 or 'ed25519') bound to the fixture token. */
export function classicalFixtureKey(algorithm = 'ec') {
  return generate(algorithm, { classicalException: CLASSICAL_VERIFICATION_FIXTURE });
}

/** Binds an existing classical key object (or a key pair's halves) to the fixture token. */
export function bindClassicalFixture(key) {
  if (key && typeof key === 'object' && 'privateKey' in key) {
    bindClassicalFixture(key.privateKey);
    if (key.publicKey) bindClassicalFixture(key.publicKey);
    return key;
  }
  if (isClassicalKey(key)) bindClassicalException(key, CLASSICAL_VERIFICATION_FIXTURE);
  return key;
}

/** A private key object, imported from PEM, DER or JWK input and bound to the fixture token. */
export const classicalFixturePrivateKey = (input) => bindClassicalFixture(createPrivateKey(input));

/** A public key object, imported and bound to the fixture token. */
export const classicalFixturePublicKey = (input) => bindClassicalFixture(createPublicKey(input));

/** A key pair for `algorithm`: classical algorithms come bound to the fixture token. */
export const fixtureKey = (algorithm) =>
  algorithm === 'ec' || algorithm === 'ed25519'
    ? classicalFixtureKey(algorithm)
    : generate(algorithm);
