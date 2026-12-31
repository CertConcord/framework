import { requireThat, parseDER, oidText } from './core.mjs';
import { VerificationError } from './verification-result.mjs';
import { declaredStatusAlgorithms, postQuantumSubsetSelected } from './post-quantum-subset.mjs';
import {
  isAgainstKey,
  isHistoryFailure,
  isOrdinaryEnd,
  keepHistoryFailure,
  publicKeyIdentity,
} from './authority-history.mjs';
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
  // The answer itself, for the mark of a history that is not usable.
  let answer;
  const asked = typeof evaluate === 'function' ? (question) => (answer = evaluate(question)) : evaluate;
  const decision = callerDecision(asked, copyStatusQuery(query), code, dimension, subset ? (value) => {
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
  if (overall === 'INVALID')
    throw keepHistoryFailure(answer, new VerificationError(reason, overall, dimension));
  if (algorithms === 'OUTSIDE' && overall !== 'UNSUPPORTED')
    throw new VerificationError('PQ_SUBSET_CLASSICAL_STATUS', 'UNSUPPORTED', dimension);
  if (overall !== 'VALID') throw new VerificationError(reason, overall, dimension);
  requireRevocationAvailable();
  if (algorithms === 'UNDECLARED') throw undeclared();
}

/**
 * Ask the status evaluator of a TSA once more, now for the time by which other evidence proves that
 * the token existed, or the knowledge time without such evidence. `query` is the one for the upper
 * bound of the token itself, and the new one has `revocationProbe: true`; `ask` returns the failure of
 * its answer. A key that was revoked by then leaves the token unproven: INDETERMINATE
 * TSA_REVOKED_NO_POE, also for `false` and for an INVALID decision with another reason. The end of an
 * appointment is no revocation. An evaluator that cannot answer is INDETERMINATE, as for the first
 * query.
 */
function requireStatusUntilProof(query, existedBy, ask, code) {
  const stateTime = Math.min(existedBy, query.knowledgeTime);
  if (!(stateTime > query.stateTime)) return;
  const failure = ask({ ...query, stateTime, revocationProbe: true });
  if (!failure) return;
  const { overall, code: reason } = failure;
  if (overall !== 'INVALID' || reason === code + '_DECISION' || isHistoryFailure(failure)) throw failure;
  if (!isOrdinaryEnd({ overall, reason }))
    throw new VerificationError('TSA_REVOKED_NO_POE', 'INDETERMINATE', 'time');
}

/**
 * Whether an evaluator refused the first timestamp with this failure. As for the second question, every
 * INVALID answer does, except the end of an appointment and the failure of a retained history itself. A
 * malformed answer is none.
 */
export const saysRevoked = (failure, code) =>
  failure?.code === 'TSA_REVOKED_NO_POE' ||
  (failure?.overall === 'INVALID' &&
    failure.code !== code + '_DECISION' &&
    !isHistoryFailure(failure) &&
    !isOrdinaryEnd({ overall: failure.overall, reason: failure.code }));

/** The sources for the public key. One that cannot be read, on either side, is not the same key. */
export function sourcesOf(sources, publicKey) {
  if (!sources.length || !publicKey) return [];
  const identity = publicKeyIdentity(publicKey);
  return sources.filter((s) => s.publicKey && publicKeyIdentity(s.publicKey) === identity);
}
/**
 * The earliest time from which a CRL in the token of one of these sources puts the key in doubt, as
 * known at `at`, or undefined.
 */
export function keyDoubtedFrom(sources, publicKey, at) {
  const times = sourcesOf(sources, publicKey)
    .map(({ from }) => from?.(at))
    .filter((from) => from !== undefined);
  return times.length ? Math.min(...times) : undefined;
}
/**
 * What the sources of other tokens know by `at` against a key for a token that existed by `time`:
 * the INVALID failure of one, or that of a source that cannot tell, or undefined. It makes no difference
 * whether a source is for the same certificate or for another one of the key.
 */
export function keyDoubt(sources, publicKey, time, at) {
  let doubt;
  for (const { against } of sourcesOf(sources, publicKey)) {
    const failure = against?.(time, at);
    if (failure?.overall === 'INVALID') return failure;
    doubt ??= failure;
  }
  return doubt;
}
/**
 * What the status evaluator of a TSA says about the certificate of one token, as known at `at`. An
 * answer is kept, because a token is judged several times. `query` is the one for the upper bound of
 * the token, and `notBefore` the start of the certificate. What an evaluator cannot tell is reported with
 * the token of the source. With `reportsOpen` it counts for the other tokens too.
 */
export function statusSource(evaluate, query, code, { notBefore = -Infinity, reportsOpen = false, ...options } = {}) {
  const answers = new Map(),
    // For each knowledge time the latest time at which the key was good and the earliest at which it was
    // revoked. A record can have many timestamps under one key, and each one asks about its own time.
    known = new Map(),
    ask = (key, change) => {
      if (!answers.has(key))
        try {
          requireStatusDecision(evaluate, { ...query, ...change }, code, 'time', options);
          answers.set(key, undefined);
        } catch (error) {
          answers.set(key, error);
        }
      return answers.get(key);
    },
    /** The failure at the upper bound of the token itself. */
    atBound = (at = query.knowledgeTime) =>
      ask(`bound ${at}`, { stateTime: Math.min(query.stateTime, at), knowledgeTime: at }),
    /** The failure when the token is proven to have existed by `existedBy`. */
    revokedBy = (existedBy, at = query.knowledgeTime) => {
      const failure = atBound(at);
      if (failure) return failure;
      try {
        requireStatusUntilProof(
          { ...query, knowledgeTime: at },
          existedBy,
          (probe) => ask(`probe ${probe.stateTime} ${at}`, probe),
          code,
        );
        return undefined;
      } catch (error) {
        return error;
      }
    },
    // An answer about the certificate of this token, for another token under its key.
    aboutKey = (failure, time) => {
      if (
        !failure ||
        isHistoryFailure(failure) ||
        !isAgainstKey({ overall: failure.overall, reason: failure.code })
      )
        return undefined;
      // `false` before the certificate starts does not have to be about the key.
      if (failure.code === code && time < notBefore) return undefined;
      const revoked = failure.overall === 'INVALID' && failure.code !== code + '_DECISION';
      return revoked || reportsOpen ? failure : undefined;
    },
    /**
     * What the evaluator knows against the key for another token that existed by `time`, as for
     * keyDoubt.
     */
    against = (time, at = query.knowledgeTime) => {
      const until = Math.min(time, at),
        times = known.get(at) ?? { good: -Infinity, revokedAt: Infinity };
      known.set(at, times);
      if (until >= times.revokedAt) return times.revoked;
      if (until <= times.good) return undefined;
      const bound = query.stateTime;
      let failure,
        answered = true;
      const count = (answer, asked) => {
        if (answer) answered = false;
        const counted = aboutKey(answer, asked);
        if (counted?.overall === 'INVALID' && asked < times.revokedAt)
          Object.assign(times, { revokedAt: asked, revoked: counted });
        if (!failure || counted?.overall === 'INVALID') failure = counted ?? failure;
      };
      if (until >= bound) count(atBound(at), bound);
      if (until !== bound && failure?.overall !== 'INVALID') {
        // A later good answer about the key settles what the first one left open.
        if (until > bound) failure = undefined;
        const probe = { stateTime: until, knowledgeTime: at, revocationProbe: true };
        count(ask(`probe ${until} ${at}`, probe), until);
      }
      if (answered) times.good = until;
      return failure;
    };
  return { certificate: Buffer.from(query.certificate), atBound, revokedBy, against };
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

export function requireGoodStatus(assessment) {
  if (assessment.overall !== 'VALID')
    throw new VerificationError(assessment.reason, assessment.overall, 'status');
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
