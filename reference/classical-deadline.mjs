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
 * Each algorithm belongs to a tier whose deadline is its default. The relying party may
 * configure other deadlines as `classicalDeadlines` and may add an external coverage source as
 * `classicalCoverage`. Both are verifier configuration, never evidence.
 *
 * Every entry that turns a classical signature into evidence for later applies this rule.
 * The list of live uses evaluated without the deadline is closed: WebAuthn authentication,
 * ACME retrieval and the ISO-18013-IDENTITY live presentation. None of them calls this module's
 * gate; each of their results reports `classicalTier` instead.
 *
 * Coverage is keyed by the signature value, not by the key that made it: an RSA or ECDSA
 * signature value also verifies under a substituted key chosen for other content. Coverage is
 * therefore sound only because every caller has already verified, before S2, that the signed
 * content binds the verification certificate (ESSCertIDv2 in CMS and RFC 3161 tokens) or that
 * the key is fixed by relying-party configuration or a post-quantum control. A new caller must
 * establish that binding first.
 */

/**
 * The frozen classical tiers. Tier A is Ed25519 and ECDSA P-256; tier B is ECDSA P-384 and
 * P-521 and RSA of every modulus length, RSA-2048 included as legacy. Ed448, ECDSA on other
 * curves and pairing-based signatures belong to tier A for documentation only: they have no
 * identifier and stay UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED.
 */
export const CLASSICAL_TIERS = Object.freeze({
  A: Object.freeze(['ed25519', 'ecdsa-p256']),
  B: Object.freeze(['ecdsa-p384', 'ecdsa-p521', 'rsa']),
});

/**
 * The default deadline of each tier, in Unix seconds: tier A 2026-12-02T00:00:00Z, tier B
 * 2027-03-15T00:00:00Z. An instant exactly at a deadline is after it.
 */
export const CLASSICAL_TIER_DEADLINES = Object.freeze({ A: 1796169600, B: 1805068800 });

/** The configurable algorithm identifiers. `rsa` covers every RSA modulus length. */
export const CLASSICAL_ALGORITHMS = Object.freeze([
  'ed25519',
  'ecdsa-p256',
  'ecdsa-p384',
  'ecdsa-p521',
  'rsa',
]);

/** The tier, 'A' or 'B', of a configurable algorithm identifier, or undefined. */
export function classicalTier(algorithm) {
  if (CLASSICAL_TIERS.A.includes(algorithm)) return 'A';
  if (CLASSICAL_TIERS.B.includes(algorithm)) return 'B';
  return undefined;
}

/** The default deadline of a configurable algorithm identifier: the deadline of its tier. */
export function classicalDefaultDeadline(algorithm) {
  const tier = classicalTier(algorithm);
  return tier === undefined ? undefined : CLASSICAL_TIER_DEADLINES[tier];
}

/**
 * The tier of a verified key, for a result of one of the three named live uses (WebAuthn
 * authentication, ACME retrieval and the ISO-18013-IDENTITY live presentation), which are
 * evaluated without the deadline. Undefined for a post-quantum or unsupported key.
 */
export const classicalKeyTier = (key) => classicalTier(classicalKeyAlgorithm(key));

const curves = Object.freeze({
  prime256v1: 'ecdsa-p256',
  'P-256': 'ecdsa-p256',
  secp384r1: 'ecdsa-p384',
  'P-384': 'ecdsa-p384',
  secp521r1: 'ecdsa-p521',
  'P-521': 'ecdsa-p521',
});

/**
 * The S2 identifier of every key that is neither one of the five configurable identifiers nor a
 * listed post-quantum signature key: Ed448, DSA, ECDSA on another curve, and any key type this
 * module does not know. It has no deadline: a signature under it is
 * UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED, before any deadline is evaluated.
 */
export const UNSUPPORTED_CLASSICAL_ALGORITHM = 'unsupported-classical';

// The post-quantum signature key types of FIPS 204 and FIPS 205, by their Node names.
const postQuantumKeyTypes = new Set([
  'ml-dsa-44',
  'ml-dsa-65',
  'ml-dsa-87',
  ...['sha2', 'shake'].flatMap((hash) =>
    ['128s', '128f', '192s', '192f', '256s', '256f'].map((set) => `slh-dsa-${hash}-${set}`),
  ),
]);

/**
 * The S2 algorithm identifier of a verified signature key: one of CLASSICAL_ALGORITHMS,
 * undefined for a post-quantum key (ML-DSA, SLH-DSA), or UNSUPPORTED_CLASSICAL_ALGORITHM for
 * anything else. An unknown key type is never taken for a post-quantum one, which would have
 * no deadline.
 */
export function classicalKeyAlgorithm(key) {
  const type = key?.asymmetricKeyType;
  if (type === 'ed25519') return 'ed25519';
  if (type === 'rsa' || type === 'rsa-pss') return 'rsa';
  if (type === 'ec') return curves[key.asymmetricKeyDetails?.namedCurve] ?? UNSUPPORTED_CLASSICAL_ALGORITHM;
  return postQuantumKeyTypes.has(type) ? undefined : UNSUPPORTED_CLASSICAL_ALGORITHM;
}

/**
 * UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED in the integrity dimension when any entry is
 * under a classical key outside the five identifiers, or undefined. A caller ranks it with its
 * other UNSUPPORTED results: after every INVALID result and before INDETERMINATE ones.
 */
export function classicalAlgorithmFailure(signatures) {
  return signatures.some((entry) => entry?.algorithm === UNSUPPORTED_CLASSICAL_ALGORITHM)
    ? new VerificationError('CLASSICAL_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED', 'integrity')
    : undefined;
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
 * for the other trust-configuration codes. The snapshot freezes the full resolved map, the
 * tier defaults with the relying party's entries over them, as `deadlines`.
 */
export function classicalDeadlinePolicy({ classicalDeadlines, classicalCoverage } = {}) {
  const deadlines = Object.create(null);
  for (const algorithm of CLASSICAL_ALGORITHMS)
    deadlines[algorithm] = classicalDefaultDeadline(algorithm);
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
    deadlines,
    deadline: (algorithm) => deadlines[algorithm],
    coverage: classicalCoverage && crlAskedOnce(classicalCoverage),
  });
}

/**
 * The same coverage source, asked once for each CRL inside a timestamp token: such a CRL is judged
 * again when more is known about the token that carries it. Another query goes to it unchanged.
 */
export function crlAskedOnce(coverage) {
  const answers = new Map();
  return (query) => {
    if (query.role !== 'TSA_REVOCATION_LIST') return coverage(query);
    const key = query.signatureHash + ':' + query.deadline;
    if (!answers.has(key)) {
      // A source that fails gives no coverage. The value is kept and not the object of the source,
      // which can change later; what is not a decision is refused each time.
      let answer;
      try {
        answer = coverage(query);
      } catch {
        answer = undefined;
      }
      if (answer !== undefined)
        try {
          answer = Object.freeze({ coverUpperBound: coverageBound(answer) });
        } catch {
          answer = null;
        }
      answers.set(key, answer);
    }
    return answers.get(key);
  };
}

/**
 * For a verification that reads several policies: returns a function that gives a policy or a trust
 * entry back with its own coverage source asked once, also when another one names the same source.
 */
export function coverageAskedOnce() {
  const sources = new Map();
  return (policy) => {
    const source = policy?.classicalCoverage;
    // A malformed source is refused where it is read.
    if (typeof source !== 'function') return policy;
    if (!sources.has(source)) sources.set(source, crlAskedOnce(source));
    // The methods of an instance stay on this copy. A caller that spreads it loses them.
    return Object.create(
      Object.getPrototypeOf(policy),
      Object.getOwnPropertyDescriptors({ ...policy, classicalCoverage: sources.get(source) }),
    );
  };
}

/**
 * The relying party's `proofOfExistence` of a document timestamp trust entry: undefined, or
 * exactly { token, upperBound }, its own assertion that these token bytes existed no later than
 * `upperBound` in Unix seconds, which may carry a fraction. Like the deadline configuration it
 * is read once, before any evidence, and refused when malformed even if it is not needed:
 * INVALID/DOCUMENT_TIMESTAMP_PROOF_CONFIG.
 */
export function documentTimestampProof(timestamp) {
  const proof = timestamp?.proofOfExistence;
  if (proof === undefined) return undefined;
  requireThat(
    plainRecord(proof) && Reflect.ownKeys(proof).length === 2,
    'DOCUMENT_TIMESTAMP_PROOF_CONFIG',
  );
  const [token, upperBound] = ['token', 'upperBound'].map((name) => {
    const field = Object.getOwnPropertyDescriptor(proof, name);
    requireThat(
      field?.enumerable && Object.hasOwn(field, 'value'),
      'DOCUMENT_TIMESTAMP_PROOF_CONFIG',
    );
    return field.value;
  });
  requireThat(
    Buffer.isBuffer(token) &&
      token.length > 0 &&
      typeof upperBound === 'number' &&
      Number.isFinite(upperBound) &&
      upperBound >= 0,
    'DOCUMENT_TIMESTAMP_PROOF_CONFIG',
  );
  return Object.freeze({ token: Buffer.from(token), upperBound });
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
  return decision === undefined ? undefined : coverageBound(decision);
}
function coverageBound(decision) {
  // As strict as the configuration: exactly one own key, symbols included, and the bound an
  // own enumerable data property, read from its descriptor so that no getter runs.
  requireThat(
    plainRecord(decision) && Reflect.ownKeys(decision).length === 1,
    'CLASSICAL_COVERAGE_DECISION',
  );
  const field = Object.getOwnPropertyDescriptor(decision, 'coverUpperBound');
  requireThat(
    field !== undefined &&
      field.enumerable &&
      Object.hasOwn(field, 'value') &&
      typeof field.value === 'number' &&
      Number.isFinite(field.value) &&
      field.value >= 0,
    'CLASSICAL_COVERAGE_DECISION',
  );
  return field.value;
}

/**
 * Whether one classical signature counts at validation time `at`. `cover` is the exact upper
 * bound of post-quantum evidence over the signature value that the verifier itself derived:
 * integer microseconds as a bigint, or undefined. Returns true when the signature counts.
 * `certificate`, when the signature was verified under a certificate, is its DER, given as
 * bytes or as a function.
 */
export function classicalSignatureCounts(
  { algorithm, role, signature, certificate, cover },
  { at, policy },
) {
  if (algorithm === undefined) return true;
  const unsupported = classicalAlgorithmFailure([{ algorithm }]);
  if (unsupported) throw unsupported;
  const deadline = policy.deadline(algorithm);
  if (at < deadline || covered(cover, deadline)) return true;
  if (!policy.coverage) return false;
  // certificateHash lets the coverage source cross-check which certificate the signature was
  // verified under. It is not the defence: the caller's ESSCertIDv2 check is. The field is
  // absent for a bare key, such as a passkey raw key or a log checkpoint key.
  const certificateBytes = read(certificate);
  const external = externalCoverage(
    policy,
    Object.freeze({
      algorithm,
      tier: classicalTier(algorithm),
      role,
      signatureHash: signatureValueHash(read(signature)),
      ...(certificateBytes === undefined
        ? {}
        : { certificateHash: signatureValueHash(certificateBytes) }),
      deadline,
    }),
  );
  return covered(external, deadline);
}

// A signature value may be given as a function, so that it is read only when S2 needs it.
const read = (signature) => (typeof signature === 'function' ? signature() : signature);

/**
 * The S2 result for every classical signature a positive conclusion relies on, or undefined.
 * Each entry is { algorithm, role, signature, certificate, cover }; a post-quantum entry has no
 * algorithm. UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED comes first, for any entry; otherwise
 * the caller ranks the result after every INVALID and UNSUPPORTED result of the same
 * verification.
 */
export function classicalDeadlineFailure(signatures, { at, policy, dimension = 'time' }) {
  requireThat(Number.isFinite(at), 'CLASSICAL_DEADLINE_TIME');
  const unsupported = classicalAlgorithmFailure(signatures);
  if (unsupported) return unsupported;
  for (const entry of signatures)
    if (!classicalSignatureCounts(entry, { at, policy })) {
      const error = new VerificationError('CLASSICAL_DEADLINE_NO_POE', 'INDETERMINATE', dimension);
      error.classicalSignature = Object.freeze({
        algorithm: entry.algorithm,
        tier: classicalTier(entry.algorithm),
        role: entry.role,
        signatureHash: signatureValueHash(read(entry.signature)),
        deadline: policy.deadline(entry.algorithm),
      });
      return error;
    }
  return undefined;
}
