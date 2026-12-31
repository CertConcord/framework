import { createHash } from 'node:crypto';
import { requireThat } from './core.mjs';
import { OID, parseCertificate } from './pki.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { evaluateTimestampToken, timestampStatusQuery } from './timestamp.mjs';
import { evaluateERSPreservation } from './archive.mjs';
import { keyDoubt, keyDoubtedFrom, statusSource } from './status-result.mjs';
import { constraintsOnly, reportingFaults } from './no-revocation.mjs';
import { postQuantumSubsetKey } from './post-quantum-subset.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';
import {
  classicalDeadlinePolicy,
  coverageAskedOnce,
  classicalKeyAlgorithm,
  classicalAlgorithmFailure,
  classicalSignatureCounts,
  cmsSignatureValue,
  signatureValueHash,
  timestampUpperMicros,
} from './classical-deadline.mjs';

const imprintHashes = { [OID.sha256]: 'sha256', [OID.sha512]: 'sha512' };
const earlier = (a, b) => (a === undefined ? b : b === undefined || a < b ? a : b);

/**
 * Verify one RFC 5652 SignedData signature under a pinned signer certificate, with optional
 * post-quantum evidence over its signature value, and apply S2 at the validation time `at`.
 * This is the shape of a classical-signed document renewed under post-quantum evidence.
 *
 * - `signatureTimestamp`: { token, trust }, an RFC 3161 token whose message imprint is the
 *   hash (trust.hashOID, SHA-512 by default) of the signature value, the content of the
 *   SignerInfo.signature OCTET STRING, as for an RFC 5126 signature-time-stamp. `trust` is a
 *   timestamp trust entry: certificate, issuerKey, policy, status and signatureProfile.
 * - `evidenceRecord`: { record, policy }, an RFC 4998 record over the complete CMS bytes,
 *   evaluated by verifyERSPreservation at `at` under `policy`. Leave it out when the document has
 *   no record. With null, or without `record`, the result is not better than INDETERMINATE.
 *
 * Coverage of the signature is the earliest exact upper bound among a post-quantum signature
 * timestamp and every post-quantum layer of the record. A classical signature timestamp
 * is itself evaluated under S2 and is covered only by the relying party's source: the record
 * covers the CMS bytes, which do not contain the separately passed token. For the same reason
 * a signature timestamp no longer counts once `at` reaches notAfter of its TSA certificate.
 * The signer certificate is the caller's pin: its path and status are not evaluated here.
 *
 * Results are ranked INVALID, UNSUPPORTED, INDETERMINATE; the S2 result and then the end of
 * the TSA certificate come last.
 */
export function verifyClassicalCMS(cms, options) {
  return reportingFaults(undefined, (hold) => classicalCMSResult(cms, options, hold));
}
function classicalCMSResult(
  cms,
  {
    content,
    certificate,
    expectedContentType = OID.data,
    at,
    signatureTimestamp,
    evidenceRecord,
    classicalDeadlines,
    classicalCoverage,
  } = {},
  hold,
) {
  // The signature timestamp and the evidence record can carry the same CRL.
  const deadlinePolicy = coverageAskedOnce()({ classicalDeadlines, classicalCoverage }),
    s2 = classicalDeadlinePolicy(deadlinePolicy);
  requireThat(Number.isSafeInteger(at) && at >= 0, 'CLASSICAL_CMS_TIME');
  requireThat(Buffer.isBuffer(certificate), 'CLASSICAL_CMS_TRUST_REQUIRED');
  const verified = verifyExternalCMS(cms, {
    certificate,
    expectedContentType,
    content,
    deferUnsupported: true,
  });
  const failures = verified.unsupported
    ? [new VerificationError(verified.unsupported, 'UNSUPPORTED', 'integrity')]
    : [];
  const signature = Buffer.from(verified.signature),
    signerKey = parseCertificate(certificate, { deferUnsupported: true }).publicKey;
  // S2 coverage below, from a signature timestamp or the relying party's source, is keyed by
  // this signature value alone. It is sound only because verifyExternalCMS has already required
  // signing-certificate-v2 binding the signed attributes to `certificate`: without that, the
  // same RSA or ECDSA value would verify under a substituted key for other content.
  const signatures = [
    {
      algorithm: classicalKeyAlgorithm(signerKey),
      role: 'DOCUMENT_SIGNATURE',
      signature,
      certificate,
    },
  ];
  let cover, timestampInfo, timestampExpired, timestampKey;
  const collect = (check) => {
    try {
      return check();
    } catch (error) {
      failures.push(error);
      return undefined;
    }
  };
  if (signatureTimestamp !== undefined)
    collect(() => {
      const { token, trust } = signatureTimestamp;
      requireThat(
        Buffer.isBuffer(token) &&
          Buffer.isBuffer(trust?.certificate) &&
          trust.issuerKey &&
          typeof trust.policy === 'string' &&
          typeof trust.status === 'function',
        'SIGNATURE_TIMESTAMP_TRUST_REQUIRED',
      );
      const hashOID = trust.hashOID ?? OID.sha512;
      requireThat(imprintHashes[hashOID], 'SIGNATURE_TIMESTAMP_TRUST_REQUIRED');
      const { info, subsetFailure, revocation } = evaluateTimestampToken(
        token,
        {
          ...trust,
          hashOID,
          imprint: createHash(imprintHashes[hashOID]).update(signature).digest(),
          at,
          maxFutureSkew: 0,
        },
        { known: { policy: s2 } },
        hold,
      );
      if (subsetFailure) failures.push(subsetFailure);
      const tsa = parseCertificate(trust.certificate);
      // The record does not contain this token, so nothing here shows when the token existed.
      const { failure: revoked } = revocation();
      if (revoked) failures.push(revoked);
      if (info.accuracy === undefined)
        throw new VerificationError('SIGNATURE_TIMESTAMP_ACCURACY_REQUIRED', 'INDETERMINATE', 'time');
      requireThat(
        info.poeUpperBound <= at &&
          tsa.notBefore <= info.poeLowerBound &&
          tsa.notAfter > info.poeUpperBound,
        'SIGNATURE_TIMESTAMP_INTERVAL',
      );
      const query = timestampStatusQuery(trust.certificate, info, token, at),
        source = statusSource(trust.status, query, 'SIGNATURE_TIMESTAMP_STATUS', {
          notBefore: tsa.notBefore,
          postQuantumSubset: trust.postQuantumSubset,
        }),
        refused = source.atBound();
      // What its source knows about the key counts for the evidence record, also when it is refused.
      timestampKey = { publicKey: tsa.publicKey, ...source };
      if (refused) throw refused;
      const unproven = source.revokedBy(at);
      if (unproven) failures.push(unproven);
      // The record does not contain this token, so nothing here shows that the token existed
      // before its TSA certificate ended. Raised last; a caller that relies on the record alone
      // stops passing the token.
      if (at >= tsa.notAfter)
        timestampExpired = new VerificationError(
          'SIGNATURE_TIMESTAMP_TSA_EXPIRED_NO_POE',
          'INDETERMINATE',
          'time',
        );
      timestampInfo = info;
      const algorithm = classicalKeyAlgorithm(tsa.publicKey);
      if (algorithm)
        signatures.push({
          algorithm,
          role: 'SIGNATURE_TIMESTAMP',
          signature: () => cmsSignatureValue(token),
          certificate: trust.certificate,
        });
      else if (postQuantumSubsetKey(tsa.publicKey)) cover = timestampUpperMicros(info);
    });
  const registered = [];
  let preservation;
  if (evidenceRecord !== undefined)
    collect(() => {
      requireThat(
        evidenceRecord === null ||
          (typeof evidenceRecord === 'object' &&
            !Array.isArray(evidenceRecord) &&
            !ArrayBuffer.isView(evidenceRecord)),
        'CLASSICAL_CMS_RECORD_REQUIRED',
      );
      if (evidenceRecord?.record == null)
        throw new VerificationError('CLASSICAL_CMS_RECORD_REQUIRED', 'INDETERMINATE', 'time');
      requireThat(Buffer.isBuffer(evidenceRecord.record), 'CLASSICAL_CMS_RECORD_REQUIRED');
      const evaluated = evaluateERSPreservation(
        evidenceRecord.record,
        cms,
        { ...evidenceRecord.policy, ...deadlinePolicy, at },
        constraintsOnly(hold),
        timestampKey ? [timestampKey] : undefined,
        registered,
      );
      preservation = evaluated.result;
      cover = earlier(cover, evaluated.postQuantumCoverMicros);
    });
  // A revocation concerns the key, whichever source or CRL of the record knows it.
  if (timestampInfo) {
    const { publicKey } = timestampKey,
      later = keyDoubt(registered, publicKey, at, at),
      unproven = new VerificationError('TSA_REVOKED_NO_POE', 'INDETERMINATE', 'time');
    failures.push(
      ...[
        keyDoubt(registered, publicKey, timestampInfo.poeUpperBound, at),
        later?.overall === 'INVALID' ? unproven : later,
        at >= (keyDoubtedFrom(registered, publicKey, at) ?? Infinity) ? unproven : undefined,
      ].filter(Boolean),
    );
  }
  const unsupportedAlgorithm = classicalAlgorithmFailure(signatures);
  if (unsupportedAlgorithm) failures.push(unsupportedAlgorithm);
  for (const overall of ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']) {
    const failure = failures.find((error) => verificationOutcome(error).overall === overall);
    if (failure) throw failure;
  }
  // The post-quantum cover is evidence over the document signature only: the record covers the
  // CMS bytes and a signature timestamp covers the signature value, and neither contains the
  // separately passed signature timestamp token. A classical signature timestamp therefore
  // counts after its deadline only through the relying party's coverage source.
  if (
    !signatures.every((entry) =>
      classicalSignatureCounts(
        { ...entry, cover: entry.role === 'DOCUMENT_SIGNATURE' ? cover : undefined },
        { at, policy: s2 },
      ),
    )
  )
    throw new VerificationError('CLASSICAL_DEADLINE_NO_POE', 'INDETERMINATE', 'time');
  if (timestampExpired) throw timestampExpired;
  const algorithm = signatures[0].algorithm;
  return Object.freeze({
    overall: 'VALID',
    algorithm: algorithm ?? signerKey.asymmetricKeyType,
    algorithmAssurance: algorithm ? 'CLASSICAL' : 'POST_QUANTUM',
    signatureHash: signatureValueHash(signature),
    ...(algorithm
      ? {
          deadline: s2.deadline(algorithm),
          classicalDeadline: at < s2.deadline(algorithm) ? 'NOT_REACHED' : 'COVERED',
        }
      : {}),
    ...(cover !== undefined ? { postQuantumCoverMicros: cover.toString() } : {}),
    ...(timestampInfo ? { timestampGenerationTime: timestampInfo.genTime } : {}),
    ...(timestampInfo?.unevaluatedRevocation
      ? { timestampUnevaluatedRevocation: timestampInfo.unevaluatedRevocation }
      : {}),
    ...(preservation ? { preservation } : {}),
    validatedAt: at,
  });
}
