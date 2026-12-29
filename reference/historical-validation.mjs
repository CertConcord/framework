import { originalStatusContext, verifyOriginalStatusProof } from './original-status-proof.mjs';
import { decodeCBOR, equal, requireThat } from './core.mjs';
import { parseCertificate } from './pki.mjs';
import {
  classicalDeadlinePolicy,
  coverageAskedOnce,
  documentTimestampProof,
} from './classical-deadline.mjs';
import { evaluateERSOriginalProof, evaluateERSPreservation } from './archive.mjs';
import { intervalBound, timestampKeyInDoubt } from './timestamp.mjs';
import { createPreservedCurrentVerifier, createVerifier } from './sdk/index.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { requireAuthorities } from './control-authority.mjs';
import { isRevocationProbe } from './authority-history.mjs';
import { copyStatusQuery, requireStatusDecision } from './status-result.mjs';
import { failureMark } from './timestamp.mjs';
import { constraintsOnly, faultHold } from './no-revocation.mjs';
import {
  VerificationError,
  VerificationEvaluation,
  outranks,
  verificationOutcome,
  verificationResult,
} from './verification-result.mjs';

// S2 roles whose signature values lie in leaves that a refresh of the retained evidence
// cannot change, so an evidence record over the original bytes covers them.
const recordCoveredRoles = new Set([
  'DOCUMENT_SIGNATURE',
  'CERTIFICATE_ISSUER',
  'MDOC_ISSUER_AUTH',
  'CREDENTIAL_LOG_CHECKPOINT',
  'CREDENTIAL_LOG_MIRROR',
  'WEBAUTHN_ACTIVATION',
  'MDOC_ACTIVATION_ISSUER_AUTH',
  'MDOC_ACTIVATION_DEVICE_AUTH',
]);
// An evidence record that fails still names its timestamps with unevaluated revocation records.
function failure(error) {
  const outcome = verificationOutcome(error),
    unevaluatedRevocation = failureMark(error);
  return unevaluatedRevocation ? Object.freeze({ ...outcome, unevaluatedRevocation }) : outcome;
}
function evaluate(action) {
  try {
    return action();
  } catch (error) {
    return failure(error);
  }
}

/** Preserve original bytes; evaluate refreshed retained evidence without changing the operation. */
export function verifyPreservedDocument({
  originalStatusProof,
  format,
  originalBytes,
  currentBytes = originalBytes,
  evidenceRecord,
  preservationPolicy,
  historicalTrust,
  currentTrust,
  authorityResolver,
  historicalKnowledgeTime,
  currentKnowledgeTime,
}) {
  requireThat(
    Number.isFinite(historicalKnowledgeTime) &&
      Number.isFinite(currentKnowledgeTime) &&
      historicalKnowledgeTime <= currentKnowledgeTime &&
      typeof authorityResolver === 'function',
    'HISTORICAL_POLICY',
  );
  // A source that several of the policies name is asked once about a CRL inside a token.
  const askingOnce = coverageAskedOnce();
  preservationPolicy = askingOnce(preservationPolicy);
  historicalTrust = askingOnce(historicalTrust);
  currentTrust = askingOnce(currentTrust);
  const timestampToken = (raw) =>
    decodeCBOR(raw).objects.find((item) => item.type === 'DocumentTimestamp')?.payload;
  // The keys of document timestamps that a CRL inside such a token puts in doubt by `at`. What
  // cannot be read here is refused where the package is verified.
  const keysInDoubt = (at, packages) =>
    packages.flatMap(([trust, raw]) => {
      const doubt = evaluate(() => ({
        key: timestampKeyInDoubt(timestampToken(raw), trust.timestamp, {
          at,
          policy: classicalDeadlinePolicy(trust),
        }),
      }));
      return doubt.key ? [doubt.key] : [];
    });
  const doubtsAtH = keysInDoubt(historicalKnowledgeTime, [[historicalTrust, originalBytes]]),
    doubtsAtK = keysInDoubt(currentKnowledgeTime, [
      [historicalTrust, originalBytes],
      [currentTrust, originalBytes],
      [currentTrust, currentBytes],
    ]);
  const record = {};
  const preservation = evaluate(() => {
    const { result, postQuantumCoverMicros, ...evaluated } = evaluateERSPreservation(
      evidenceRecord,
      originalBytes,
      { ...preservationPolicy, at: currentKnowledgeTime },
      undefined,
      doubtsAtK,
    );
    record.cover = postQuantumCoverMicros;
    record.evaluated = evaluated;
    return { overall: 'VALID', ...result };
  });
  // S2: a valid evidence record with a post-quantum layer bound before a deadline covers every
  // signature value inside the original bytes; the earliest such bound is the record's cover,
  // whichever layer carries it. It is offered to the document verifiers as coverage for the
  // signatures of leaves that a refresh cannot change; the mutable leaves (status, DOCUMENT
  // timestamp) are left to the relying party's own source.
  // Evidence counts for a verification only if its bound is not later than that knowledge
  // time. A malformed relying-party source is passed on unchanged, so it is still refused.
  const withRecordCoverage = (trust, knowledgeTime) => {
    const own = trust?.classicalCoverage;
    if (
      preservation.overall !== 'VALID' ||
      record.cover === undefined ||
      (own !== undefined && typeof own !== 'function')
    )
      return trust;
    const bound = intervalBound(record.cover, 1);
    if (!(bound <= knowledgeTime)) return trust;
    return {
      ...trust,
      classicalCoverage(query) {
        if (recordCoveredRoles.has(query.role) && bound < query.deadline)
          return { coverUpperBound: bound };
        return own?.(query);
      },
    };
  };
  // A path constraint of a TSA certificate is reported after what the proofs show at their bounds.
  // The result still names the timestamps with unevaluated revocation records.
  const recordFaults = faultHold(),
    statusFaults = faultHold(),
    constrained = (result, { faults }) => {
      const fault = faults.length ? verificationOutcome(faults[0]) : undefined;
      if (!fault || !outranks(fault, result)) return result;
      const { unevaluatedRevocation } = result;
      return unevaluatedRevocation ? Object.freeze({ ...fault, unevaluatedRevocation }) : fault;
    };
  const timestampStatuses = [];
  let firstLayerCountsAt, firstLayer;
  const originalProof = evaluate(() => {
    if (
      evidenceRecord == null ||
      (evidenceRecord instanceof Uint8Array && evidenceRecord.length === 0)
    )
      throw new VerificationError('HISTORICAL_BYTES_UNPROVEN', 'INDETERMINATE', 'time');
    const { result, countsAt, ...evaluated } = evaluateERSOriginalProof(
      evidenceRecord,
      originalBytes,
      {
        ...preservationPolicy,
        resolveTimestamp(token) {
          const selected = preservationPolicy.resolveTimestamp(token);
          if (typeof selected?.status !== 'function') return selected;
          return {
            ...selected,
            status(query) {
              timestampStatuses.push({
                evaluate: selected.status,
                postQuantumSubset: selected.postQuantumSubset,
                query: copyStatusQuery(query),
              });
              return selected.status(query);
            },
          };
        },
      },
      constraintsOnly(recordFaults.hold),
    );
    firstLayerCountsAt = countsAt;
    firstLayer = evaluated;
    return { overall: 'VALID', ...result };
  });
  const P = originalProof.proofOfExistenceUpperBound;
  const selectedStatusProof = originalStatusProof !== undefined;
  const statusContext = selectedStatusProof
    ? evaluate(() => originalStatusContext(format, originalBytes, historicalTrust))
    : undefined;
  const statusProof = selectedStatusProof
    ? evaluate(() =>
        verifyOriginalStatusProof(
          statusContext,
          originalStatusProof,
          historicalKnowledgeTime,
          currentKnowledgeTime,
          constraintsOnly(statusFaults.hold),
          askingOnce,
        ),
      )
    : undefined;
  const statusAdmission = [];
  const selectedResolver = selectedStatusProof
    ? new VerificationEvaluation().authority(authorityResolver)
    : undefined;
  const visibility = evaluate(() => {
    if (originalProof.overall !== 'VALID')
      return { overall: originalProof.overall, reason: originalProof.reason };
    if (P > historicalKnowledgeTime)
      throw new VerificationError('HISTORICAL_BYTES_NOT_YET_PROVEN', 'INDETERMINATE', 'time');
    // Initial mathematics and its P-based admission remain independent of later
    // renewal. Historical knowledge must also retain TSA incidents known by H.
    // The CRLs in its token are judged at H too, with the evidence that the record gives by then.
    const revoked = (record.evaluated ?? firstLayer).firstFailure(
      historicalKnowledgeTime,
      doubtsAtH,
    );
    if (revoked && verificationOutcome(revoked).overall === 'INVALID') throw revoked;
    for (const status of timestampStatuses)
      requireStatusDecision(
        status.evaluate,
        { ...status.query, knowledgeTime: historicalKnowledgeTime },
        'ERS_TSA_STATUS',
        'time',
        { postQuantumSubset: status.postQuantumSubset },
      );
    if (revoked) throw revoked;
    return { overall: 'VALID', reason: 'HISTORICAL_BYTES_PROVEN' };
  });
  const historicalBytesVisibility = constrained(visibility, recordFaults);
  // The record covers the document timestamp token inside the original bytes at P. It is offered
  // only when the evaluated package still carries that token and P is before the end of its TSA
  // certificate. Otherwise the relying party's own proof is passed on unchanged, and so is a
  // malformed one, which is still refused. When the key of the document timestamp is in doubt,
  // only the archive timestamps that prove something without that key count.
  const withTimestampProof = (trust, raw, accepted, knowledgeTime, doubts) => {
    if (!accepted || !trust?.timestamp) return trust;
    const token = evaluate(() => {
      documentTimestampProof(trust.timestamp);
      const original = timestampToken(originalBytes);
      return (
        original &&
        equal(original, timestampToken(raw)) &&
        P < parseCertificate(trust.timestamp.certificate).notAfter &&
        original
      );
    });
    if (!Buffer.isBuffer(token)) return trust;
    const own = documentTimestampProof(trust.timestamp);
    return {
      ...trust,
      timestamp: {
        ...trust.timestamp,
        proofOfExistence: { token, upperBound: P },
        // `doubts` has the key of this token when a CRL puts it in doubt.
        existedWithout: () =>
          [
            (record.evaluated ?? firstLayer).existedBy(knowledgeTime, doubts),
            own && equal(own.token, token) ? own.upperBound : undefined,
          ].filter((bound) => bound <= knowledgeTime),
      },
    };
  };
  // At H the first proof stands on its own while its timestamp still counts: a renewal that
  // fails later does not erase it. After that only a preserved record carries it. No later
  // layer covers the first one here, because the record that contains it is not VALID. A
  // malformed decision of the relying party's coverage source is no coverage.
  const provenAtH =
    historicalBytesVisibility.overall === 'VALID' &&
    (preservation.overall === 'VALID' ||
      evaluate(() => firstLayerCountsAt(historicalKnowledgeTime)) === true);
  const provenAtK = originalProof.overall === 'VALID' && preservation.overall === 'VALID';
  const binding = evaluate(() => {
    const original = decodeCBOR(originalBytes),
      current = decodeCBOR(currentBytes);
    requireThat(
      equal(
        documentTimestampImprint(format, original.objects),
        documentTimestampImprint(format, current.objects),
      ),
      'HISTORICAL_OPERATION_CHANGED',
    );
    requireThat(
      equal(historicalTrust.trustDomainID, currentTrust.trustDomainID),
      'HISTORICAL_DOMAIN_CHANGED',
    );
    return { overall: 'VALID' };
  });
  const historical = evaluate(() =>
    createVerifier({
      format,
      trust: {
        ...withTimestampProof(
          withRecordCoverage(historicalTrust, historicalKnowledgeTime),
          originalBytes,
          provenAtH,
          historicalKnowledgeTime,
          doubtsAtH,
        ),
        knowledgeTime: historicalKnowledgeTime,
        // The preserved original bytes, or a selected earlier status proof, bound the
        // original status statement's existence.
        ...(originalProof.overall === 'VALID' && P <= historicalKnowledgeTime
          ? {
              statusExistenceUpperBound:
                statusProof?.overall === 'VALID'
                  ? Math.min(P, statusProof.proofOfExistenceUpperBound)
                  : P,
            }
          : {}),
        authorityResolver(query) {
          // A revocation probe at that bound asks the selected authorities directly;
          // the claimed-time admission below keeps its own proof-time rules.
          if (isRevocationProbe(query)) return authorityResolver(query);
          if (
            statusContext?.overall === 'VALID' &&
            statusContext.matches(query, historicalKnowledgeTime)
          ) {
            const queries = [query],
              proofFailures = [];
            if (statusProof.overall !== 'VALID')
              proofFailures.push(
                new VerificationError(statusProof.reason, statusProof.overall, 'status'),
              );
            proofFailures.push(...statusFaults.faults);
            if (originalProof.overall === 'VALID' && P <= historicalKnowledgeTime) {
              if (query.stateTime > P)
                proofFailures.push(
                  new VerificationError('HISTORICAL_STATUS_PROOF_TIME', 'INVALID', 'status'),
                );
              else if (visibility.overall === 'VALID' && statusProof.overall === 'VALID')
                queries.push({
                  ...query,
                  stateTime: Math.min(P, statusProof.proofOfExistenceUpperBound),
                });
            }
            let claimed, authorityFailure;
            try {
              requireAuthorities((selected) => {
                const result = selectedResolver(selected);
                if (selected === query) claimed = result;
                return result;
              }, queries);
            } catch (error) {
              authorityFailure = error;
            }
            statusAdmission.push({
              S: query.stateTime,
              H: query.knowledgeTime,
              B: queries[1]?.stateTime ?? null,
              proof: constrained(statusProof, statusFaults),
              authority: authorityFailure
                ? verificationOutcome(authorityFailure)
                : { overall: 'VALID', reason: 'ORIGINAL_STATUS_AUTHORITY_ADMITTED' },
            });
            const failures = [...(authorityFailure ? [authorityFailure] : []), ...proofFailures];
            for (const overall of ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']) {
              const failure = failures.find(
                (error) => verificationOutcome(error).overall === overall,
              );
              if (failure) throw failure;
            }
            return claimed;
          }
          if (
            query.role !== 'STATUS_AUTHORITY' ||
            originalProof.overall !== 'VALID' ||
            P > historicalKnowledgeTime
          )
            return authorityResolver(query);
          if (query.stateTime > P)
            throw new VerificationError('HISTORICAL_STATUS_PROOF_TIME', 'INVALID', 'status');
          // A claimed publication time is not an authenticated signing instant.
          // Original status authority must still be admissible at the byte bound.
          let claimed;
          requireAuthorities(
            (selected) => {
              const result = authorityResolver(selected);
              if (selected === query) claimed = result;
              return result;
            },
            [query, { ...query, stateTime: P }],
          );
          return claimed;
        },
      },
    }).verify(originalBytes),
  );
  const stronger = (a, b) => outranks(a, b ?? { overall: 'VALID' });
  // A selected mdoc status window cannot mask missing original-byte visibility.
  // Other formats retain their existing reason precedence.
  const visibilityDominates = (other) =>
    stronger(historicalBytesVisibility, other) ||
    (format === 'MDOC' &&
      historicalBytesVisibility.overall === 'INDETERMINATE' &&
      other?.reason === 'MDOC_STATUS_HISTORY_UNKNOWN');
  const historicalAuthorization =
    historicalBytesVisibility.overall === 'VALID'
      ? historical
      : verificationResult({
          ...historical,
          ...(visibilityDominates(historical) ? historicalBytesVisibility : {}),
          dimensions: {
            ...historical.dimensions,
            ...(visibilityDominates(historical.dimensions?.time)
              ? { time: historicalBytesVisibility }
              : {}),
          },
        });
  const currentAdmissibility =
    binding.overall === 'VALID'
      ? evaluate(() =>
          createPreservedCurrentVerifier({
            format,
            trust: {
              ...withTimestampProof(
                withRecordCoverage(currentTrust, currentKnowledgeTime),
                currentBytes,
                provenAtK,
                currentKnowledgeTime,
                doubtsAtK,
              ),
              authorityResolver,
              knowledgeTime: currentKnowledgeTime,
            },
          }).verify(currentBytes),
        )
      : binding;
  const decisions = [
    preservation,
    historicalAuthorization,
    currentAdmissibility,
    ...(selectedStatusProof ? [constrained(statusProof, statusFaults)] : []),
    // An established original status-authority failure is part of the decision itself.
    ...(selectedStatusProof ? statusAdmission.map((row) => row.authority) : []),
  ];
  const overall =
    ['INVALID', 'UNSUPPORTED', 'INDETERMINATE'].find((value) =>
      decisions.some((decision) => decision.overall === value),
    ) ?? 'VALID';
  return Object.freeze({
    ...(selectedStatusProof
      ? {
          originalStatusProof: constrained(statusProof, statusFaults),
          originalStatusAdmission: statusAdmission,
        }
      : {}),
    overall,
    preservation,
    originalProof: constrained(originalProof, recordFaults),
    historicalBytesVisibility,
    historicalAuthorization,
    currentAdmissibility,
    historicalKnowledgeTime,
    currentKnowledgeTime,
  });
}
