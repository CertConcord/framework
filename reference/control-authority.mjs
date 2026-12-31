import { requireAuthority, AuthorityError } from './authority-history.mjs';
import { b64u, keyID, publicFromDER, PublicKeyAlgorithmError, requireThat } from './core.mjs';
import { evaluatedCheck, verificationOutcome } from './verification-result.mjs';

export function collectAuthorityFailure(check, failures) {
  try {
    return check();
  } catch (error) {
    if (!(error instanceof AuthorityError)) throw error;
    failures.push(error);
    return undefined;
  }
}

/**
 * Run one component of a composite verification. An INDETERMINATE or UNSUPPORTED result is
 * held in `failures` so the remaining components still run; an INVALID result, or any
 * exception without an implementation-owned outcome, propagates at once.
 */
export function collectComponentFailure(check, failures) {
  try {
    return check();
  } catch (error) {
    if (verificationOutcome(error).overall === 'INVALID') throw error;
    failures.push(error);
    return undefined;
  }
}

/** The first INVALID result, else the first UNSUPPORTED one, else the first held result. */
export function rankedFailure(failures) {
  const outcome = (error) => verificationOutcome(error).overall;
  return (
    failures.find((error) => outcome(error) === 'INVALID') ??
    failures.find((error) => outcome(error) === 'UNSUPPORTED') ??
    failures[0]
  );
}

// Only verified participants supplied by the cryptographic primitive may contribute a vote.
// A rejected extra participant cannot veto a quorum of independently admitted operators.
export function requireAuthorityQuorum(
  resolver,
  { members, threshold, role, scope, stateTime, stateTimes = [stateTime], knowledgeTime },
) {
  requireThat(
    Array.isArray(members) &&
      Number.isSafeInteger(threshold) &&
      threshold > 0 &&
      Array.isArray(stateTimes) &&
      stateTimes.length > 0,
    'AUTHORITY_QUORUM_CONFIGURATION',
  );
  const operators = new Map(),
    keys = new Set();
  for (const member of members) {
    requireThat(
      typeof member.operatorID === 'string' &&
        member.operatorID.length > 0 &&
        Buffer.isBuffer(member.publicKeyDER),
      'AUTHORITY_QUORUM_MEMBER',
    );
    const failures = [];
    let key;
    try {
      key = b64u(keyID(publicFromDER(member.publicKeyDER)));
    } catch (error) {
      requireThat(error instanceof PublicKeyAlgorithmError, 'AUTHORITY_QUORUM_MEMBER');
      key = 'spki:' + b64u(member.publicKeyDER);
      failures.push(error);
    }
    requireThat(!keys.has(key), 'AUTHORITY_QUORUM_DUPLICATE_KEY');
    keys.add(key);
    for (const time of failures.length ? [] : stateTimes)
      collectAuthorityFailure(
        () =>
          requireAuthority(resolver, {
            publicKeyDER: member.publicKeyDER,
            role,
            scope,
            stateTime: time,
            knowledgeTime,
          }),
        failures,
      );
    const overall = failures.some((error) => error.overall === 'INVALID')
      ? 'INVALID'
      : failures.some((error) => error.overall === 'UNSUPPORTED')
        ? 'UNSUPPORTED'
        : failures.length
          ? 'INDETERMINATE'
          : 'VALID';
    const votes = operators.get(member.operatorID) ?? new Set();
    votes.add(overall);
    operators.set(member.operatorID, votes);
  }
  const counts = { VALID: 0, INDETERMINATE: 0, UNSUPPORTED: 0, INVALID: 0 };
  for (const votes of operators.values()) {
    const best = ['VALID', 'INDETERMINATE', 'UNSUPPORTED', 'INVALID'].find((value) =>
      votes.has(value),
    );
    counts[best]++;
  }
  if (counts.VALID >= threshold) return { admittedOperatorCount: counts.VALID };
  const possible = counts.VALID + counts.INDETERMINATE + counts.UNSUPPORTED;
  const overall =
    possible < threshold
      ? 'INVALID'
      : counts.VALID + counts.INDETERMINATE < threshold
        ? 'UNSUPPORTED'
        : 'INDETERMINATE';
  throw new AuthorityError({
    overall,
    reason:
      role +
      '_AUTHORITY_QUORUM_' +
      { INVALID: 'REJECTED', UNSUPPORTED: 'UNSUPPORTED', INDETERMINATE: 'UNAVAILABLE' }[overall],
  });
}

export function requireAuthorities(
  resolver,
  queries,
  unavailable = [],
  priorFailures = [],
  quorums = [],
  evaluation,
) {
  const failures = [...priorFailures];
  for (const query of queries) {
    try {
      requireAuthority(resolver, query);
    } catch (error) {
      if (!(error instanceof AuthorityError)) throw error;
      failures.push(error);
    }
  }
  // A post-quantum subset quorum repeats a quorum over its ML-DSA-87 members only. When
  // they cannot reach it, the members outside the subset carried it: UNSUPPORTED. The same holds
  // for a quorum over the counted mirrors of a credential log.
  for (const { postQuantumSubset, countedMirrors, ...quorum } of quorums) {
    const carried =
      (postQuantumSubset && 'PQ_SUBSET_TRANSPARENCY_THRESHOLD') ||
      (countedMirrors && 'CREDENTIAL_LOG_MIRROR_ALGORITHM');
    collectAuthorityFailure(
      () =>
        evaluatedCheck(evaluation, 'transparency', () => {
          try {
            return requireAuthorityQuorum(resolver, quorum);
          } catch (error) {
            if (carried && error instanceof AuthorityError && error.overall !== 'INDETERMINATE')
              throw new AuthorityError({ overall: 'UNSUPPORTED', reason: carried });
            throw error;
          }
        }),
      failures,
    );
  }
  const failure =
    failures.find((error) => error.overall === 'INVALID') ??
    failures.find((error) => error.overall === 'UNSUPPORTED') ??
    failures[0];
  if (failure?.overall === 'INVALID' || failure?.overall === 'UNSUPPORTED') throw failure;
  if (unavailable.length)
    throw new AuthorityError({ overall: 'INDETERMINATE', reason: unavailable[0] });
  if (failure) throw failure;
}

// The relying party pins the permit and receipt control certificates. Neither pin is read from
// the evidence, and a missing pin fails closed before any control or authority is evaluated.
export function requireOperationControlPins({ permitCertificate, receiptCertificate } = {}) {
  requireThat(
    Buffer.isBuffer(permitCertificate) && Buffer.isBuffer(receiptCertificate),
    'CONTROL_TRUST_REQUIRED',
  );
}

export function operationAuthorityQueries(trust, scope, stateTime, knowledgeTime = stateTime) {
  requireOperationControlPins(trust);
  return [
    ['PERMIT_AUTHORITY', trust.permitCertificate],
    ['RECEIPT_AUTHORITY', trust.receiptCertificate],
  ].map(([role, certificate]) => ({
    certificate,
    role,
    scope,
    stateTime,
    knowledgeTime,
  }));
}

export function requireOperationAuthorities(trust, scope, stateTime, knowledgeTime = stateTime) {
  requireAuthorities(
    trust.authorityResolver,
    operationAuthorityQueries(trust, scope, stateTime, knowledgeTime),
  );
}

// A service that consumes a permit and returns no receipt resolves the permit authority alone.
export function requirePermitAuthority(trust, scope, stateTime, knowledgeTime = stateTime) {
  requireThat(Buffer.isBuffer(trust.permitCertificate), 'CONTROL_TRUST_REQUIRED');
  requireAuthorities(trust.authorityResolver, [
    {
      certificate: trust.permitCertificate,
      role: 'PERMIT_AUTHORITY',
      scope,
      stateTime,
      knowledgeTime,
    },
  ]);
}
