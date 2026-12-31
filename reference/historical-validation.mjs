import { originalStatusContext, verifyOriginalStatusProof } from './original-status-proof.mjs';
import { decodeCBOR, equal, requireThat } from './core.mjs';
import { parseCertificate } from './pki.mjs';
import {
  classicalDeadlinePolicy,
  coverageAskedOnce,
  documentTimestampProof,
} from './classical-deadline.mjs';
import { evaluateERSOriginalProof, evaluateERSPreservation, requireProof } from './archive.mjs';
import { intervalBound, timestampKeyInDoubt, timestampStatusQuery } from './timestamp.mjs';
import { createPreservedCurrentVerifier, createVerifier } from './sdk/index.mjs';
import { documentAuthorityScope, documentTimestampImprint } from './document-evidence.mjs';
import { requireAuthorities } from './control-authority.mjs';
import { isRevocationProbe, keepHistoryFailure, requireAuthority } from './authority-history.mjs';
import {
  copyStatusQuery,
  keyDoubt,
  keyDoubtedFrom,
  requireStatusDecision,
  sourcesOf,
  statusSource,
} from './status-result.mjs';
import { failureMark, timestampTokenInfo } from './timestamp.mjs';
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
  // A revocation concerns the key of a TSA. What says something about one is therefore collected from
  // every token of this verification first, and each token is judged with all of it: what the timestamps
  // of evidence records tell, `told`, and the document timestamps with their status source, the authority
  // resolver and the CRLs inside the token.
  const told = [],
    record = {};
  let firstLayerCountsAt, firstLayer;
  const timestampToken = (raw) =>
    decodeCBOR(raw).objects.find((item) => item.type === 'DocumentTimestamp')?.payload;
  // What cannot be read here is refused where the package is verified.
  const attempt = (read) => {
    try {
      return read();
    } catch {
      return undefined;
    }
  };
  const toldByDocument = (trust, raw) => {
    const token = timestampToken(raw),
      { timestamp } = trust,
      { certificate, postQuantumSubset } = timestamp,
      { publicKey, notBefore } = parseCertificate(certificate, { deferUnsupported: true });
    // Nothing can be said about a key that cannot be compared.
    if (!publicKey) return [];
    const info = timestampTokenInfo(token, timestamp),
      [sim] = decodeCBOR(raw).objects.filter((item) => item.type === 'SIM'),
      query = timestampStatusQuery(certificate, info, token, currentKnowledgeTime),
      policy = classicalDeadlinePolicy(trust),
      // The authority is asked in the same scope as where the package is verified.
      askAuthority = ({ stateTime, knowledgeTime, revocationProbe }) => {
        try {
          return {
            overall: requireAuthority(authorityResolver, {
              certificate,
              role: 'TIMESTAMP_AUTHORITY',
              scope: documentAuthorityScope(decodeCBOR(sim.payload), trust),
              stateTime,
              knowledgeTime,
              ...(revocationProbe ? { revocationProbe } : {}),
            }).overall,
            reason: 'AUTHORITY_ADMITTED',
          };
        } catch (error) {
          return keepHistoryFailure(error, { ...verificationOutcome(error) });
        }
      },
      told = [];
    if (typeof timestamp.status === 'function')
      told.push(
        statusSource(timestamp.status, query, 'DOCUMENT_TIMESTAMP_STATUS', {
          notBefore,
          postQuantumSubset,
        }),
      );
    told.push(
      statusSource(askAuthority, query, 'DOCUMENT_TIMESTAMP_AUTHORITY', {
        notBefore,
        // The current decision about this certificate is one for its key in every place.
        reportsOpen: true,
      }),
    );
    return [
      {
        publicKey,
        from: (at) => attempt(() => timestampKeyInDoubt(token, timestamp, { at, policy }))?.from,
      },
      ...told.map(({ against }) => ({ publicKey, against })),
    ];
  };
  const documentsAtH = attempt(() => toldByDocument(historicalTrust, originalBytes)) ?? [],
    documentsAtK = [
      ...documentsAtH,
      ...[...new Set([originalBytes, currentBytes])].flatMap(
        (raw) => attempt(() => toldByDocument(currentTrust, raw)) ?? [],
      ),
    ],
    toldAtH = () => [...documentsAtH, ...told],
    toldAtK = () => [...documentsAtK, ...told];
  // The document timestamp is judged with everything that is told, too.
  const withToldDoubts = (trust, sources, at) => {
    const { timestamp } = trust ?? {};
    if (typeof timestamp?.status !== 'function') return trust;
    const publicKey = attempt(
      () => parseCertificate(timestamp.certificate, { deferUnsupported: true }).publicKey,
    );
    if (!publicKey) return trust;
    const doubtedFrom = keyDoubtedFrom(sources, publicKey, at);
    return {
      ...trust,
      timestamp: {
        ...timestamp,
        ...(doubtedFrom === undefined ? {} : { keyDoubtedFrom: doubtedFrom }),
        status(query) {
          const doubt = keyDoubt(sources, publicKey, query.stateTime, query.knowledgeTime);
          if (!doubt) return timestamp.status(query);
          // Its own answer comes first among those of the same class.
          const own = evaluate(() => {
              requireStatusDecision(timestamp.status, query, 'DOCUMENT_TIMESTAMP_STATUS', 'time', {
                postQuantumSubset: timestamp.postQuantumSubset,
              });
              return { overall: 'VALID' };
            }),
            told = verificationOutcome(doubt),
            { overall, reason } = outranks(told, own) ? told : own;
          return { overall, reason };
        },
      },
    };
  };
  const requireRecord = (missing) => {
    if (missing)
      throw new VerificationError('HISTORICAL_BYTES_UNPROVEN', 'INDETERMINATE', 'time');
  };
  const preserve = (registered) =>
    evaluate(() => {
      requireRecord(evidenceRecord == null);
      const { result, ...evaluated } = evaluateERSPreservation(
        evidenceRecord,
        originalBytes,
        { ...preservationPolicy, at: currentKnowledgeTime },
        undefined,
        toldAtK(),
        registered,
      );
      record.evaluated = evaluated;
      return { overall: 'VALID', ...requireProof(result) };
    });
  let preservation = preserve(told);
  const ownRecord = told.length;
  // S2: a valid evidence record with a post-quantum layer bound before a deadline covers every
  // signature value inside the original bytes; the earliest such bound is the record's cover,
  // whichever layer carries it, among those that prove something at the knowledge time. It is
  // offered to the document verifiers as coverage for the signatures of leaves that a refresh
  // cannot change; the mutable leaves (status, DOCUMENT timestamp) are left to the relying party's
  // own source.
  // Evidence counts for a verification only if its bound is not later than that knowledge
  // time. A malformed relying-party source is passed on unchanged, so it is still refused.
  const withRecordCoverage = (trust, knowledgeTime, doubts) => {
    const own = trust?.classicalCoverage;
    if (preservation.overall !== 'VALID' || (own !== undefined && typeof own !== 'function'))
      return trust;
    const { coverMicros } = record.evaluated.provenBy(knowledgeTime, doubts);
    if (coverMicros === undefined) return trust;
    const bound = intervalBound(coverMicros, 1);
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
  const originalProof = evaluate(() => {
    requireRecord(
      evidenceRecord == null ||
        (evidenceRecord instanceof Uint8Array && evidenceRecord.length === 0),
    );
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
              // Later the source is asked again for other times.
              if (!firstLayer)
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
  // What the record proves at a knowledge time without the keys in doubt, and the bound of the first
  // timestamp, or the later one of the timestamp that proves it. Infinity when nothing does.
  const provenBy = (time, doubts) =>
      (record.evaluated ?? firstLayer).provenBy(time, doubts).existedBy,
    provenBound = (time, doubts) => Math.max(P, provenBy(time, doubts));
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
          { doubts: documentsAtK, registered: told },
        ),
      )
    : undefined;
  // The record of the status proof can tell something about a key of the record above.
  const toldByStatus = told.slice(ownRecord),
    sharesKey = ({ publicKey }) => sourcesOf(told.slice(0, ownRecord), publicKey).length > 0;
  if (toldByStatus.some(sharesKey)) preservation = preserve();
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
      toldAtH(),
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
    // The bound of the first timestamp is the time in it. When its key is known to be revoked at the
    // current knowledge time, and nothing proves the timestamp from before that, this is no time by
    // which the bytes existed, whatever was known earlier.
    // A record that is not preserved has no later layer that proves it.
    const revokedNow = (record.evaluated ?? firstLayer).firstRevoked(
      currentKnowledgeTime,
      toldAtK(),
    );
    if (revokedNow) throw revokedNow;
    // Something outside the record can put the key of every archive timestamp in doubt. A CRL in a later
    // archive timestamp does not speak against the first here.
    const outside = [...documentsAtH, ...toldByStatus].some(
      ({ from, against }) =>
        from?.(historicalKnowledgeTime) !== undefined ||
        against?.(historicalKnowledgeTime, historicalKnowledgeTime),
    );
    if (outside && provenBy(historicalKnowledgeTime, toldAtH()) === Infinity)
      throw new VerificationError('TSA_REVOKED_NO_POE', 'INDETERMINATE', 'time');
    return { overall: 'VALID', reason: 'HISTORICAL_BYTES_PROVEN' };
  });
  const historicalBytesVisibility = constrained(visibility, recordFaults);
  // The time by which the original bytes existed, as known at H. When nothing proves them the
  // visibility is not VALID.
  const originalBound =
    originalProof.overall === 'VALID' && provenBound(historicalKnowledgeTime, toldAtH()) < Infinity
      ? provenBound(historicalKnowledgeTime, toldAtH())
      : P;
  // The status authority has to hold at that time and at the bound of the first timestamp, so that a
  // later bound never admits what the first one refuses.
  const atBounds = (query, statusBound = Infinity) =>
    [...new Set([P, originalBound].map((bound) => Math.min(bound, statusBound)))].map(
      (stateTime) => ({ ...query, stateTime }),
    );
  // The record covers the document timestamp token inside the original bytes at P. It is offered only
  // when the evaluated package still carries that token, and P and the proven bound are before the
  // end of its TSA certificate. Otherwise the relying party's own proof is passed on unchanged, and
  // so is a malformed one, which is still refused. When the key of the document timestamp is in
  // doubt, only the archive timestamps that prove something without that key count.
  const withTimestampProof = (trust, raw, accepted, knowledgeTime, doubts) => {
    if (!accepted || !trust?.timestamp) return trust;
    const bound = provenBound(knowledgeTime, doubts);
    const token = evaluate(() => {
      documentTimestampProof(trust.timestamp);
      const original = timestampToken(originalBytes);
      return (
        original &&
        equal(original, timestampToken(raw)) &&
        bound < parseCertificate(trust.timestamp.certificate).notAfter &&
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
        // `doubts` has everything that is told about the key of this token.
        existedWithout: () =>
          [
            provenBy(knowledgeTime, doubts),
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
        ...withToldDoubts(
          withTimestampProof(
            withRecordCoverage(historicalTrust, historicalKnowledgeTime, toldAtH()),
            originalBytes,
            provenAtH,
            historicalKnowledgeTime,
            toldAtH(),
          ),
          toldAtH(),
          historicalKnowledgeTime,
        ),
        knowledgeTime: historicalKnowledgeTime,
        // The preserved original bytes, or a selected earlier status proof, bound the
        // original status statement's existence.
        ...(originalProof.overall === 'VALID' && originalBound <= historicalKnowledgeTime
          ? {
              statusExistenceUpperBound:
                statusProof?.overall === 'VALID'
                  ? Math.min(originalBound, statusProof.proofOfExistenceUpperBound)
                  : originalBound,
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
            if (originalProof.overall === 'VALID' && originalBound <= historicalKnowledgeTime) {
              if (query.stateTime > P)
                proofFailures.push(
                  new VerificationError('HISTORICAL_STATUS_PROOF_TIME', 'INVALID', 'status'),
                );
              else if (visibility.overall === 'VALID' && statusProof.overall === 'VALID')
                queries.push(...atBounds(query, statusProof.proofOfExistenceUpperBound));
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
              B: queries.length > 1 ? queries.at(-1).stateTime : null,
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
            originalBound > historicalKnowledgeTime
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
            [query, ...atBounds(query)],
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
              ...withToldDoubts(
                withTimestampProof(
                  withRecordCoverage(currentTrust, currentKnowledgeTime, toldAtK()),
                  currentBytes,
                  provenAtK,
                  currentKnowledgeTime,
                  toldAtK(),
                ),
                toldAtK(),
                currentKnowledgeTime,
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
