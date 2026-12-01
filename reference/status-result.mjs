import { requireThat, parseDER, oidText } from './core.mjs';
import { VerificationError } from './verification-result.mjs';
import { isPromise, isProxy } from 'node:util/types';

// RFC 9608 noRevAvail (2.5.29.56) in a certificate's extensions.
function carriesNoRevocationAvailable(certificate) {
  const tbs = parseDER(certificate).children?.[0];
  const extensions = tbs?.children?.find((field) => field.tag === 0xa3)?.children?.[0];
  return (extensions?.children ?? []).some((entry) => oidText(entry.children[0]) === '2.5.29.56');
}

/**
 * Admit a synchronous, explicit decision from an external status evaluator. The callers
 * evaluate a TSA certificate. When `query.certificate` carries noRevAvail, its issuer provides
 * no revocation information, so a VALID decision is not admitted; a non-VALID one keeps its
 * outcome.
 */
export function requireStatusDecision(evaluate, query, code, dimension = 'time') {
  let decision;
  try {
    decision = evaluate(query);
  } catch {
    // Exceptions describe an unavailable evaluator, not an authenticated verdict.
    throw new VerificationError(code + '_UNAVAILABLE', 'INDETERMINATE', dimension);
  }
  // Every current caller evaluates a TSA certificate, so the code carries the TSA role. A
  // caller for another role must pass its own role prefix instead.
  const requireRevocationAvailable = () => {
    const certificate = query?.certificate;
    if (certificate instanceof Uint8Array &&
        carriesNoRevocationAvailable(Buffer.from(certificate)))
      throw new VerificationError('TSA_NO_REVOCATION_AVAILABLE', 'INDETERMINATE', dimension);
  };
  // Legacy booleans cannot distinguish missing information from a rejection.
  if (decision === true) return requireRevocationAvailable();
  if (decision === false) throw new VerificationError(code, 'INVALID', dimension);
  if (isProxy(decision))
    throw new VerificationError(code + '_DECISION', 'INVALID', dimension);
  if (isPromise(decision)) {
    // Observe ordinary native rejections without invoking a supplied thenable.
    try { Promise.prototype.then.call(decision, undefined, () => {}); }
    catch { /* Custom constructors/species can prevent rejection observation. */ }
    throw new VerificationError(code + '_DECISION', 'INVALID', dimension);
  }
  let overall, reason;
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
    overall = selected.value;
    reason = explanation.value;
  } catch {
    throw new VerificationError(code + '_DECISION', 'INVALID', dimension);
  }
  if (overall !== 'VALID') throw new VerificationError(reason, overall, dimension);
  requireRevocationAvailable();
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
