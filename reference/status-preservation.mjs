import { ALG, keyID } from './core.mjs';
import { parseCertificate } from './pki.mjs';
import { evaluateERSOriginalProof, evaluateERSPreservation } from './archive.mjs';
import { coverageAskedOnce } from './classical-deadline.mjs';
import { reportingConstraints } from './no-revocation.mjs';
import { failureMark, markingFailure } from './timestamp.mjs';
import { VerificationError } from './verification-result.mjs';

const SHA256 = '2.16.840.1.101.3.4.2.1',
  SHA512 = '2.16.840.1.101.3.4.2.3';
const integer = (value) => Number.isSafeInteger(value) && value >= 0;
const need = (ok, reason, overall = 'INVALID') => {
  if (!ok) throw new VerificationError(reason, overall);
};

// The caller authenticates the typed CMS and its exact embedded signer first.
// This proof protects the complete CMS independently of the original package. Returns the upper
// bound of the first timestamp and, when tokens of the record carry revocation records, the list that
// verifyERSPreservation reports. An error carries that list too. A path
// constraint of a TSA certificate is reported after every other check, or noted with `hold`, so that
// the caller still reads a revocation. A verification with more than one record passes
// `preservation.known`, with `doubts` and `registered` for evaluateERSPreservation: a revocation
// concerns the key of a TSA in every record.
export function verifyStatusPreservation(
  member,
  publishedAt,
  trust,
  K,
  preservation,
  prefix,
  hold,
) {
  need(
    Buffer.isBuffer(member.evidenceRecord) &&
      member.evidenceRecord.length > 0 &&
      member.evidenceRecord.length <= 16 * 1024 * 1024,
    prefix + '_PROOF',
  );
  need(
    preservation && typeof preservation.resolveTimestamp === 'function',
    prefix + '_PROOF_POLICY',
    'INDETERMINATE',
  );
  const signer = parseCertificate(member.issuerCertificate),
    algorithm = ALG[signer.publicKey.asymmetricKeyType],
    bounds = [signer.notAfter];
  for (const [map, id] of [
    [trust.keyDeadlines, keyID(signer.publicKey).toString('hex')],
    [trust.algorithmDeadlines, algorithm?.oid],
    [trust.algorithmDeadlines, signer.algorithm],
    [trust.hashDeadlines, signer.publicKey.asymmetricKeyType === 'ec' ? SHA256 : SHA512],
  ]) {
    need(integer(map?.[id]), 'ORG_PROTECTION_DEADLINE_MISSING', 'INDETERMINATE');
    bounds.push(map[id]);
  }
  const policy = {
    ...coverageAskedOnce()(preservation),
    dataValidUntil: Math.min(...bounds),
  };
  let first;
  return markingFailure(
    (error) => failureMark(error) ?? first?.unevaluatedRevocation,
    () =>
      reportingConstraints(hold, (hold) => {
        const { doubts = [], registered = [] } = preservation.known ?? {};
        first = evaluateERSOriginalProof(member.evidenceRecord, member.cms, policy, hold).result;
        const proofTime = first.proofOfExistenceUpperBound;
        need(
          integer(publishedAt) && publishedAt <= proofTime && proofTime <= K,
          prefix + '_PROOF_TIME',
        );
        const { result, ...judged } = evaluateERSPreservation(
            member.evidenceRecord,
            member.cms,
            { ...policy, at: K },
            hold,
            [...doubts, ...registered],
            registered,
          ),
          { unevaluatedRevocation } = result;
        // The bound of the first timestamp is the time in it.
        need(
          !judged.firstDoubted(K, [...doubts, ...registered]),
          'TSA_REVOKED_NO_POE',
          'INDETERMINATE',
        );
        return { proofTime, unevaluatedRevocation };
      }),
  );
}
