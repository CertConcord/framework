import { originalStatusContext, verifyOriginalStatusProof } from './original-status-proof.mjs';
import { decodeCBOR, equal, requireThat } from './core.mjs';
import { verifyERSOriginalProof, verifyERSPreservation } from './archive.mjs';
import { createPreservedCurrentVerifier, createVerifier } from './sdk/index.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { requireAuthorities } from './control-authority.mjs';
import { isRevocationProbe } from './authority-history.mjs';
import { requireStatusDecision } from './status-result.mjs';
import {
  VerificationError,
  VerificationEvaluation,
  verificationOutcome,
  verificationResult,
} from './verification-result.mjs';

function failure(error) {
  return verificationOutcome(error);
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
  const preservation = evaluate(() => ({
    overall: 'VALID',
    ...verifyERSPreservation(evidenceRecord, originalBytes, {
      ...preservationPolicy,
      at: currentKnowledgeTime,
    }),
  }));
  const timestampStatuses = [];
  const originalProof = evaluate(() => {
    if (
      evidenceRecord == null ||
      (evidenceRecord instanceof Uint8Array && evidenceRecord.length === 0)
    )
      throw new VerificationError('HISTORICAL_BYTES_UNPROVEN', 'INDETERMINATE', 'time');
    return {
      overall: 'VALID',
      ...verifyERSOriginalProof(evidenceRecord, originalBytes, {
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
                query: { ...query, certificate: Buffer.from(query.certificate) },
              });
              return selected.status(query);
            },
          };
        },
      }),
    };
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
        ),
      )
    : undefined;
  const statusAdmission = [];
  const selectedResolver = selectedStatusProof
    ? new VerificationEvaluation().authority(authorityResolver)
    : undefined;
  const historicalBytesVisibility = evaluate(() => {
    if (originalProof.overall !== 'VALID') return originalProof;
    if (P > historicalKnowledgeTime)
      throw new VerificationError('HISTORICAL_BYTES_NOT_YET_PROVEN', 'INDETERMINATE', 'time');
    // Initial mathematics and its P-based admission remain independent of later
    // renewal. Historical knowledge must also retain TSA incidents known by H.
    for (const status of timestampStatuses)
      requireStatusDecision(
        status.evaluate,
        { ...status.query, knowledgeTime: historicalKnowledgeTime },
        'ERS_TSA_STATUS',
        'time',
        { postQuantumSubset: status.postQuantumSubset },
      );
    return { overall: 'VALID', reason: 'HISTORICAL_BYTES_PROVEN' };
  });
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
        ...historicalTrust,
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
            if (originalProof.overall === 'VALID' && P <= historicalKnowledgeTime) {
              if (query.stateTime > P)
                proofFailures.push(
                  new VerificationError('HISTORICAL_STATUS_PROOF_TIME', 'INVALID', 'status'),
                );
              else if (
                historicalBytesVisibility.overall === 'VALID' &&
                statusProof.overall === 'VALID'
              )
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
              proof: statusProof,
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
  const order = ['VALID', 'INDETERMINATE', 'UNSUPPORTED', 'INVALID'];
  const stronger = (a, b) => order.indexOf(a.overall) > order.indexOf(b?.overall ?? 'VALID');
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
            trust: { ...currentTrust, authorityResolver, knowledgeTime: currentKnowledgeTime },
          }).verify(currentBytes),
        )
      : binding;
  const decisions = [
    preservation,
    historicalAuthorization,
    currentAdmissibility,
    ...(selectedStatusProof ? [statusProof] : []),
    // An established original status-authority failure is part of the decision itself.
    ...(selectedStatusProof ? statusAdmission.map((row) => row.authority) : []),
  ];
  const overall =
    ['INVALID', 'UNSUPPORTED', 'INDETERMINATE'].find((value) =>
      decisions.some((decision) => decision.overall === value),
    ) ?? 'VALID';
  return Object.freeze({
    ...(selectedStatusProof
      ? { originalStatusProof: statusProof, originalStatusAdmission: statusAdmission }
      : {}),
    overall,
    preservation,
    originalProof,
    historicalBytesVisibility,
    historicalAuthorization,
    currentAdmissibility,
    historicalKnowledgeTime,
    currentKnowledgeTime,
  });
}
