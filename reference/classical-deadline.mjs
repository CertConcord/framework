import { createHash } from 'node:crypto';
import { types } from 'node:util';
import { parseDER, requireThat } from './core.mjs';
import { VerificationError } from './verification-result.mjs';

/**
 * S2: per-algorithm deadlines for classical signatures on the verification side.
 *
 * Every classical signature that a verification relies on carries the deadline of its
 * algorithm. At a validation time before that deadline the signature stands alone. At or
 * after it, the signature counts only with coverage: post-quantum evidence over the
 * signature value whose time upper bound is strictly earlier than the deadline. Without
 * coverage the positive conclusion becomes INDETERMINATE/CLASSICAL_DEADLINE_NO_POE: there is
 * no proof that the signature existed while its algorithm was still relied on.
 *
 * The relying party configures the deadlines as `classicalDeadlines` and may add an external
 * coverage source as `classicalCoverage`. Both are verifier configuration, never evidence.
 */

/** 2027-03-15T00:00:00Z, the default deadline of every classical algorithm. */
export const CLASSICAL_DEADLINE_DEFAULT = 1805068800;

/** The configurable algorithm identifiers. `rsa` covers every RSA modulus length. */
export const CLASSICAL_ALGORITHMS = Object.freeze([
  'ed25519',
  'ecdsa-p256',
  'ecdsa-p384',
  'ecdsa-p521',
  'rsa',
]);

const curves = Object.freeze({
  prime256v1: 'ecdsa-p256',
  'P-256': 'ecdsa-p256',
  secp384r1: 'ecdsa-p384',
  'P-384': 'ecdsa-p384',
  secp521r1: 'ecdsa-p521',
  'P-521': 'ecdsa-p521',
});

/**
 * The S2 algorithm identifier of a verified signature key, or undefined for a post-quantum
 * key. A classical key outside the five configurable identifiers (such as Ed448 or another
 * curve) is still classical: it takes the default deadline and cannot be configured.
 */
export function classicalKeyAlgorithm(key) {
  const type = key?.asymmetricKeyType;
  if (type === 'ed25519') return 'ed25519';
  if (type === 'rsa' || type === 'rsa-pss') return 'rsa';
  if (type === 'ec') {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    return curves[curve] ?? 'ecdsa-' + String(curve);
  }
  if (type === 'ed448' || type === 'dsa') return type;
  return undefined;
}

const plainRecord = (value) =>
  value !== null &&
  typeof value === 'object' &&
  !types.isProxy(value) &&
  !Array.isArray(value) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));

/**
 * Read the relying party's S2 configuration into a frozen snapshot. `classicalDeadlines` must
 * be a plain object (no proxy, array or other prototype). Every own key is checked: an unknown
 * algorithm key, a symbol or non-enumerable key, an accessor, or a value that is not a
 * non-negative safe integer is a configuration error, as is a `classicalCoverage` that is not
 * a function: INVALID/CLASSICAL_DEADLINE_CONFIG, raised before any evidence is evaluated, as
 * for the other trust-configuration codes.
 */
export function classicalDeadlinePolicy({ classicalDeadlines, classicalCoverage } = {}) {
  const deadlines = Object.create(null);
  if (classicalDeadlines !== undefined) {
    requireThat(plainRecord(classicalDeadlines), 'CLASSICAL_DEADLINE_CONFIG');
    for (const name of Reflect.ownKeys(classicalDeadlines)) {
      const field = Object.getOwnPropertyDescriptor(classicalDeadlines, name);
      requireThat(
        typeof name === 'string' &&
          CLASSICAL_ALGORITHMS.includes(name) &&
          field.enumerable &&
          Object.hasOwn(field, 'value') &&
          Number.isSafeInteger(field.value) &&
          field.value >= 0,
        'CLASSICAL_DEADLINE_CONFIG',
      );
      deadlines[name] = field.value;
    }
  }
  requireThat(
    classicalCoverage === undefined || typeof classicalCoverage === 'function',
    'CLASSICAL_DEADLINE_CONFIG',
  );
  Object.freeze(deadlines);
  return Object.freeze({
    deadline: (algorithm) => deadlines[algorithm] ?? CLASSICAL_DEADLINE_DEFAULT,
    coverage: classicalCoverage,
  });
}

/** Lowercase hex SHA-256 of the signature value bytes, never of the enclosing structure. */
export const signatureValueHash = (signature) =>
  createHash('sha256').update(signature).digest('hex');

/**
 * The content of the SignerInfo.signature OCTET STRING of a CMS SignedData with exactly one
 * signer, such as an RFC 3161 token. The structure itself is verified by the caller.
 */
export function cmsSignatureValue(raw) {
  const root = parseDER(raw),
    signedData = root.children?.[1]?.children?.[0]?.children,
    signers = signedData?.at(-1),
    signer = signers?.tag === 0x31 && signers.children?.length === 1 ? signers.children[0] : undefined,
    value = signer?.children?.[5];
  requireThat(value?.tag === 4, 'CMS_SIGNER_STRUCTURE');
  return Buffer.from(value.value);
}

/** Exact upper bound of an RFC 3161 interval, in integer microseconds. */
export function timestampUpperMicros(info) {
  return info?.accuracyMicros === undefined
    ? undefined
    : BigInt(info.genTimeMicros) + BigInt(info.accuracyMicros);
}

// Coverage holds only if the upper bound is strictly earlier than the deadline. Microsecond
// bounds are compared exactly; a seconds value is compared as the exact binary number given.
function covered(bound, deadline) {
  if (typeof bound === 'bigint') return bound < BigInt(deadline) * 1000000n;
  return typeof bound === 'number' && Number.isFinite(bound) && bound < deadline;
}

function externalCoverage(policy, query) {
  if (!policy.coverage) return undefined;
  let decision;
  try {
    decision = policy.coverage(query);
  } catch {
    // A failing coverage source supplies no proof of existence.
    return undefined;
  }
  if (decision === undefined) return undefined;
  requireThat(
    plainRecord(decision) &&
      Object.keys(decision).length === 1 &&
      typeof decision.coverUpperBound === 'number' &&
      Number.isFinite(decision.coverUpperBound) &&
      decision.coverUpperBound >= 0,
    'CLASSICAL_COVERAGE_DECISION',
  );
  return decision.coverUpperBound;
}

/**
 * Whether one classical signature counts at validation time `at`. `cover` is the exact upper
 * bound of post-quantum evidence over the signature value that the verifier itself derived:
 * integer microseconds as a bigint, or undefined. Returns true when the signature counts.
 */
export function classicalSignatureCounts({ algorithm, role, signature, cover }, { at, policy }) {
  if (algorithm === undefined) return true;
  const deadline = policy.deadline(algorithm);
  if (at < deadline || covered(cover, deadline)) return true;
  if (!policy.coverage) return false;
  const external = externalCoverage(
    policy,
    Object.freeze({ algorithm, role, signatureHash: signatureValueHash(read(signature)), deadline }),
  );
  return covered(external, deadline);
}

// A signature value may be given as a function, so that it is read only when S2 needs it.
const read = (signature) => (typeof signature === 'function' ? signature() : signature);

/**
 * The S2 result for every classical signature a positive conclusion relies on, or undefined.
 * Each entry is { algorithm, role, signature, cover }; a post-quantum entry has no algorithm.
 * The caller ranks it after every INVALID and UNSUPPORTED result of the same verification.
 */
export function classicalDeadlineFailure(signatures, { at, policy, dimension = 'time' }) {
  requireThat(Number.isFinite(at), 'CLASSICAL_DEADLINE_TIME');
  for (const entry of signatures)
    if (!classicalSignatureCounts(entry, { at, policy })) {
      const error = new VerificationError('CLASSICAL_DEADLINE_NO_POE', 'INDETERMINATE', dimension);
      error.classicalSignature = Object.freeze({
        algorithm: entry.algorithm,
        role: entry.role,
        signatureHash: signatureValueHash(read(entry.signature)),
        deadline: policy.deadline(entry.algorithm),
      });
      return error;
    }
  return undefined;
}
