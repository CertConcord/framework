import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { requireThat } from './errors.mjs';

// Names shared with the Framework S2 per-algorithm deadline contract. Keep them here so
// a later S2 rename changes one place.
export const CLASSICAL_DEADLINES_OPTION = 'classicalDeadlines';
export const CLASSICAL_COVERAGE_OPTION = 'classicalCoverage';
export const CLASSICAL_ALGORITHMS = Object.freeze(['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa']);
// Frozen classical tiers. Tier A: ECDSA below P-384 and EdDSA. Tier B: ECDSA P-384 and
// P-521 and RSA, including RSA-2048 as legacy. Each tier default is a Unix-seconds deadline:
// A is 2026-12-02T00:00:00Z and B is 2027-03-15T00:00:00Z.
export const CLASSICAL_TIERS = Object.freeze({
  A: Object.freeze(['ed25519', 'ecdsa-p256']),
  B: Object.freeze(['ecdsa-p384', 'ecdsa-p521', 'rsa']),
});
export const CLASSICAL_TIER_DEADLINES = Object.freeze({ A: 1796169600, B: 1805068800 });
export function classicalTier(algorithm) {
  const tier = Object.keys(CLASSICAL_TIERS).find(name => CLASSICAL_TIERS[name].includes(algorithm));
  requireThat(tier !== undefined, CLASSICAL_DEADLINE_CONFIG);
  return tier;
}
export function classicalDefaultDeadline(algorithm) {
  return CLASSICAL_TIER_DEADLINES[classicalTier(algorithm)];
}
// The one named live-use exception: an ISO 18013 identity issuerAuth verified for live use is
// evaluated without the deadline and reports its tier. Every other entry and use keeps S2.
export const CLASSICAL_LIVE_EXCEPTION_OPTION = 'classicalException';
export const CLASSICAL_LIVE_EXCEPTIONS = Object.freeze(['ISO-18013-IDENTITY']);
// Verifier configuration error, raised before any evidence is evaluated: classicalDeadlines
// is not a plain object, has an unknown, symbol, non-enumerable or accessor key, or holds a
// value that is not a nonnegative safe integer; or classicalCoverage is not a function.
export const CLASSICAL_DEADLINE_CONFIG = 'MDOC_CLASSICAL_DEADLINE_CONFIG';
// A coverage callback returned something other than undefined or { coverUpperBound }.
export const CLASSICAL_COVERAGE_DECISION = 'MDOC_CLASSICAL_COVERAGE_DECISION';
// No proof of existence before the deadline: missing, failing or late coverage.
export const CLASSICAL_DEADLINE_NO_POE = 'MDOC_CLASSICAL_DEADLINE_NO_POE';

const plainRecord = value => value !== null && typeof value === 'object' && !types.isProxy(value) &&
  !Array.isArray(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value));
const instant = value => Number.isSafeInteger(value) && value >= 0;

// Returns a frozen snapshot with one deadline per classical algorithm.
export function selectClassicalDeadlines(value) {
  const selected = Object.create(null);
  for (const algorithm of CLASSICAL_ALGORITHMS) selected[algorithm] = classicalDefaultDeadline(algorithm);
  if (value === undefined) return Object.freeze(selected);
  requireThat(plainRecord(value), CLASSICAL_DEADLINE_CONFIG);
  for (const key of Reflect.ownKeys(value)) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    requireThat(typeof key === 'string' && CLASSICAL_ALGORITHMS.includes(key) && field.enumerable &&
      Object.hasOwn(field, 'value') && instant(field.value), CLASSICAL_DEADLINE_CONFIG);
    selected[key] = field.value;
  }
  return Object.freeze(selected);
}

// classicalCoverage is optional verifier configuration; when given it must be a function.
export function selectClassicalCoverage(value) {
  requireThat(value === undefined || typeof value === 'function', CLASSICAL_DEADLINE_CONFIG);
  return value;
}

// classicalException is undefined or exactly one listed live-use exception name.
export function selectClassicalException(value) {
  requireThat(value === undefined || CLASSICAL_LIVE_EXCEPTIONS.includes(value), CLASSICAL_DEADLINE_CONFIG);
  return value;
}

// Validates both S2 options at an entry point, before any evidence is evaluated.
export function selectClassicalOptions({ classicalDeadlines, classicalCoverage } = {}) {
  return { classicalDeadlines: selectClassicalDeadlines(classicalDeadlines),
    classicalCoverage: selectClassicalCoverage(classicalCoverage) };
}

// A throwing callback supplies no proof of existence. A returned value must be undefined
// or a plain object whose only property is a finite, nonnegative data-valued coverUpperBound.
function coverUpperBound(callback, input) {
  let decision;
  try { decision = callback(input); } catch { return undefined; }
  if (decision === undefined) return undefined;
  const keys = plainRecord(decision) ? Reflect.ownKeys(decision) : [];
  const field = keys.length === 1 && keys[0] === 'coverUpperBound' ?
    Object.getOwnPropertyDescriptor(decision, 'coverUpperBound') : undefined;
  requireThat(field?.enumerable === true && Object.hasOwn(field, 'value') && typeof field.value === 'number' &&
    Number.isFinite(field.value) && field.value >= 0, CLASSICAL_COVERAGE_DECISION);
  return field.value;
}

// A classical signature at or after its algorithm's deadline counts only when the caller
// proves a post-quantum layer over these exact signature bytes, bound strictly before the
// deadline. Missing, failing or late coverage proves nothing, so the result is
// INDETERMINATE rather than a forgery finding.
// certificate: the pinned DER certificate for an issuer signature; bare-key signatures omit it.
export function requireClassicalCoverage({ deadlines, coverage, at, algorithm, role, signature, certificate }) {
  const deadline = selectClassicalDeadlines(deadlines)[algorithm];
  const callback = selectClassicalCoverage(coverage);
  if (at < deadline) return undefined;
  const signatureHash = createHash('sha256').update(signature).digest('hex');
  const certificateHash = certificate === undefined ? undefined :
    createHash('sha256').update(certificate).digest('hex');
  const query = { algorithm, role, signatureHash, deadline, ...(certificateHash ? { certificateHash } : {}) };
  const bound = callback === undefined ? undefined : coverUpperBound(callback, Object.freeze(query));
  requireThat(bound !== undefined && bound < deadline, CLASSICAL_DEADLINE_NO_POE, 'INDETERMINATE');
  return { ...query, coverUpperBound: bound, tier: classicalTier(algorithm) };
}
