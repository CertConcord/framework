import { requireThat, parseDER, oidText } from './core.mjs';
import { VerificationError } from './verification-result.mjs';
import { declaredStatusAlgorithms, postQuantumSubsetSelected } from './post-quantum-subset.mjs';
import { isPromise, isProxy } from 'node:util/types';

// RFC 9608 noRevAvail (2.5.29.56) in a certificate's extensions.
function carriesNoRevocationAvailable(certificate) {
  const tbs = parseDER(certificate).children?.[0];
  const extensions = tbs?.children?.find((field) => field.tag === 0xa3)?.children?.[0];
  return (extensions?.children ?? []).some((entry) => oidText(entry.children[0]) === '2.5.29.56');
}

// The three-state core shared by every external status callback. A throw is an unavailable
// evaluator (INDETERMINATE <code>_UNAVAILABLE), `false` is INVALID <code>, a Proxy or a
// promise is a caller programming error (INVALID <code>_DECISION), and any other value must
// be a plain {overall, reason} decision. `inspect` reads further fields of that decision;
// anything it throws is a malformed decision.
function callerDecision(evaluate, query, code, dimension, inspect) {
  let decision;
  try {
    decision = evaluate(query);
  } catch {
    // Exceptions describe an unavailable evaluator, not an authenticated verdict.
    throw new VerificationError(code + '_UNAVAILABLE', 'INDETERMINATE', dimension);
  }
  // Legacy booleans cannot distinguish missing information from a rejection.
  if (decision === true) return { legacy: true };
  if (decision === false) throw new VerificationError(code, 'INVALID', dimension);
  if (isProxy(decision))
    throw new VerificationError(code + '_DECISION', 'INVALID', dimension);
  if (isPromise(decision)) {
    // Observe ordinary native rejections without invoking a supplied thenable.
    try { Promise.prototype.then.call(decision, undefined, () => {}); }
    catch { /* Custom constructors/species can prevent rejection observation. */ }
    throw new VerificationError(code + '_DECISION', 'INVALID', dimension);
  }
  try {
    const prototype = decision && Object.getPrototypeOf(decision);
    const selected = decision && Object.getOwnPropertyDescriptor(decision, 'overall');
    const explanation = decision && Object.getOwnPropertyDescriptor(decision, 'reason');
    if (
      decision === null ||
      typeof decision !== 'object' ||
      (prototype !== Object.prototype && prototype !== null) ||
      Object.hasOwn(decision, 'then') ||
      !selected ||
      !Object.hasOwn(selected, 'value') ||
      !explanation ||
      !Object.hasOwn(explanation, 'value') ||
      !['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(selected.value) ||
      typeof explanation.value !== 'string' ||
      explanation.value.trim().length === 0
    )
      throw new Error('Invalid status decision');
    return { overall: selected.value, reason: explanation.value, details: inspect?.(decision) };
  } catch {
    throw new VerificationError(code + '_DECISION', 'INVALID', dimension);
  }
}

/**
 * Admit a caller status callback such as `passkeyStatus` or `executionStatus`, called with
 * `args`. A missing callback is INDETERMINATE with `missingCode`; the callback's result
 * follows the three-state core above, and a non-VALID structured decision keeps its outcome
 * and reason.
 */
export function requireCallerStatus(callback, args, code, missingCode, dimension = 'status') {
  if (typeof callback !== 'function')
    throw new VerificationError(missingCode, 'INDETERMINATE', dimension);
  const decision = callerDecision(() => callback(...args), undefined, code, dimension);
  if (!decision.legacy && decision.overall !== 'VALID')
    throw new VerificationError(decision.reason, decision.overall, dimension);
}

/**
 * A copy of a TSA status query. A callback can change the certificate and the carried revocation
 * records in it without changing the live trust input, the token or a later query.
 */
export function copyStatusQuery(query) {
  const certificate = query?.certificate,
    records = query?.unevaluatedRevocation;
  const copy =
    certificate instanceof Uint8Array ? { ...query, certificate: Buffer.from(certificate) } : query;
  if (!records) return copy;
  const bytes = (list) => list.map((item) => Buffer.from(item));
  return {
    ...copy,
    unevaluatedRevocation: {
      crls: bytes(records.crls),
      ocsp: bytes(records.ocsp),
      other: bytes(records.other),
    },
  };
}

/**
 * Admit a synchronous, explicit decision from an external status evaluator. The callers
 * evaluate a TSA certificate. When `query.certificate` carries noRevAvail, its issuer provides
 * no revocation information, so a VALID decision is not admitted; a non-VALID one keeps its
 * outcome.
 *
 * With the post-quantum subset selected on the TSA trust entry, the decision also declares
 * `evidenceAlgorithms`, the signature algorithms of the status evidence it relied on. The
 * declaration is the evaluator's own; the verifier cannot check it. An INVALID decision keeps
 * its outcome. A declaration outside ML-DSA-65 and ML-DSA-87 is UNSUPPORTED
 * PQ_SUBSET_CLASSICAL_STATUS and outranks an INDETERMINATE decision. A VALID decision without
 * a declaration, a legacy `true` included, is INDETERMINATE
 * PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED. Without the subset the field is not read.
 */
export function requireStatusDecision(
  evaluate,
  query,
  code,
  dimension = 'time',
  { postQuantumSubset } = {},
) {
  const subset = postQuantumSubsetSelected(postQuantumSubset, 'TSA_POST_QUANTUM_SUBSET');
  const decision = callerDecision(evaluate, copyStatusQuery(query), code, dimension, subset ? (value) => {
    const declared = Object.getOwnPropertyDescriptor(value, 'evidenceAlgorithms');
    if (declared && (!Object.hasOwn(declared, 'value') || isProxy(declared.value)))
      throw new Error('Invalid status decision');
    const algorithms = declaredStatusAlgorithms(declared?.value);
    if (algorithms === 'MALFORMED') throw new Error('Invalid status decision');
    return algorithms;
  } : undefined);
  // Every current caller evaluates a TSA certificate, so the code carries the TSA role. A
  // caller for another role must pass its own role prefix instead.
  const requireRevocationAvailable = () => {
    const certificate = query?.certificate;
    if (certificate instanceof Uint8Array &&
        carriesNoRevocationAvailable(Buffer.from(certificate)))
      throw new VerificationError('TSA_NO_REVOCATION_AVAILABLE', 'INDETERMINATE', dimension);
  };
  const undeclared = () =>
    new VerificationError('PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED', 'INDETERMINATE', dimension);
  if (decision.legacy) {
    requireRevocationAvailable();
    if (subset) throw undeclared();
    return;
  }
  const { overall, reason, details: algorithms } = decision;
  if (overall === 'INVALID') throw new VerificationError(reason, overall, dimension);
  if (algorithms === 'OUTSIDE' && overall !== 'UNSUPPORTED')
    throw new VerificationError('PQ_SUBSET_CLASSICAL_STATUS', 'UNSUPPORTED', dimension);
  if (overall !== 'VALID') throw new VerificationError(reason, overall, dimension);
  requireRevocationAvailable();
  if (algorithms === 'UNDECLARED') throw undeclared();
}

/** Shared decision boundary for authenticated status evidence. */
export function statusResult(status, reason, details = {}) {
  const outcomes = {
    GOOD: 'VALID',
    REVOKED: 'INVALID',
    INVALID: 'INVALID',
    STALE: 'INDETERMINATE',
    UNKNOWN: 'INDETERMINATE',
    NOT_YET_KNOWN: 'INDETERMINATE',
    UNAVAILABLE: 'INDETERMINATE',
    UNSUPPORTED: 'UNSUPPORTED',
  };
  requireThat(Object.hasOwn(outcomes, status), 'STATUS_RESULT');
  const selected = ['NOT_YET_KNOWN', 'UNAVAILABLE'].includes(status) ? 'UNKNOWN' : status;
  return Object.freeze({
    ...details,
    status: selected,
    overall: outcomes[status],
    ...(reason ? { reason } : {}),
  });
}

export function evaluateStatusEvidence(verify, prefix) {
  try {
    return verify();
  } catch (error) {
    const reason = error.code ?? prefix + '_MALFORMED';
    return statusResult(
      [
        'STATUS_CRITICAL_EXTENSION',
        'STATUS_CRL_EXTENSION_UNSUPPORTED',
        'DELTA_CRL_UNSUPPORTED',
        'SCOPED_CRL_UNSUPPORTED',
      ].includes(reason)
        ? 'UNSUPPORTED'
        : 'INVALID',
      reason,
    );
  }
}
