import { requireThat } from './core.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';

/**
 * Relying-party selection of the post-quantum subset. It is verifier configuration, set as
 * `postQuantumSubset` on the trust entry that configures a dependency, never signed evidence.
 * Without it, verification is unchanged.
 */
export const POST_QUANTUM_SUBSET = 'CERTCONCORD-PQ-SUBSET-v1';

// Signature keys inside the subset: TSA signers and X.509 document certificate issuers.
const subsetKeyTypes = new Set(['ml-dsa-65', 'ml-dsa-87']);
// Declared status-evidence signature algorithms inside the subset.
const subsetStatusAlgorithms = new Set(['ML-DSA-65', 'ML-DSA-87']);

/** The only credential-log mirror cosignature scheme that counts toward a subset threshold. */
export const POST_QUANTUM_SUBSET_MIRROR_SCHEME = 'CERTCONCORD-MLDSA87-SUBTREE-v1';

/** Read a selection: absent is false, the exact identifier is true, any other value fails. */
export function postQuantumSubsetSelected(value, code) {
  requireThat(value === undefined || value === POST_QUANTUM_SUBSET, code);
  return value === POST_QUANTUM_SUBSET;
}

export function postQuantumSubsetKey(key) {
  return subsetKeyTypes.has(key?.asymmetricKeyType);
}

/**
 * Classify a status decision's declared evidence algorithms: UNDECLARED, SUBSET, OUTSIDE, or
 * MALFORMED for a value that is not a non-empty list of algorithm names. The declaration is the
 * caller's; the verifier cannot check it against the status evidence.
 */
export function declaredStatusAlgorithms(value) {
  if (value === undefined) return 'UNDECLARED';
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > 16 ||
    !value.every((name) => typeof name === 'string' && name.length > 0 && name.length <= 64)
  )
    return 'MALFORMED';
  return value.every((name) => subsetStatusAlgorithms.has(name)) ? 'SUBSET' : 'OUTSIDE';
}

const subsetCodes = new Set([
  'PQ_SUBSET_CLASSICAL_TIMESTAMP',
  'PQ_SUBSET_CLASSICAL_STATUS',
  'PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED',
  'PQ_SUBSET_CLASSICAL_ISSUER',
  'PQ_SUBSET_CLASSICAL_TRANSPARENCY',
]);

/**
 * Run a nested check whose post-quantum subset result has to be ranked with the caller's own
 * remaining checks. A subset result is added to failures and the check returns undefined; any
 * other error propagates. The caller's ranking keeps INVALID first.
 */
export function collectPostQuantumSubsetFailure(check, failures) {
  try {
    return check();
  } catch (error) {
    if (!(error instanceof VerificationError) || !subsetCodes.has(error.code)) throw error;
    if (verificationOutcome(error).overall === 'INVALID') throw error;
    failures.push(error);
    return undefined;
  }
}
