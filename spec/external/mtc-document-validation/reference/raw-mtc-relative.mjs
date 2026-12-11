import {reportClassical} from './cert-der.mjs';
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {assessRawMtcIssuance, parseRawMtcCertificateCandidate} from './raw-mtc-issuance.mjs';
import {parseMtcLandmarkPublication,
  selectMtcLandmarkSubtree} from './raw-mtc-landmark.mjs';
import {verifyMtcReferenceCheckpoint} from './raw-mtc-checkpoint.mjs';
import {verifyMtcSubtreeConsistencyProof} from './raw-mtc-consistency.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {MAX_MTC_LDP_RESPONSE_BYTES} from './raw-mtc-ldp.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';

const fail = code => { throw new DerError(code); };
const decimal = value => typeof value === 'string' && /^(?:0|[1-9][0-9]*)$/.test(value);
// Capture the caller's proof selection once. PAdES passes this captured input
// to CAdES, so both containers and the issuer verifier use the same bytes.
export function captureMtcSignerRelative(relative) {
  if (!relative || typeof relative !== 'object')
    return {relative, ldp: false, mixed: false};
  const suppliedResponse = relative.ldpResponseBytes;
  const response = suppliedResponse === undefined ? undefined :
    snapshotMtcBuffer(suppliedResponse, 'MTC_LDP_INPUT', MAX_MTC_LDP_RESPONSE_BYTES);
  let policy;
  try { policy = structuredClone(relative.policy); }
  catch { policy = null; }
  const direct = {landmarkPublication: relative.landmarkPublication,
    referenceCheckpoint: relative.referenceCheckpoint,
    checkpointSignatures: relative.checkpointSignatures,
    subtreeConsistencyProof: relative.subtreeConsistencyProof};
  const ldp = response !== undefined;
  const captured = {policy, ...direct, ...(ldp ? {ldpResponseBytes: response} : {})};
  return {relative: captured, ldp,
    mixed: ldp && Object.values(direct).some(value => value !== undefined)};
}

// This bounded path authenticates one relative certificate's selected
// landmark subtree against a directly cosigned reference checkpoint.
// The publication digest, admission time, and minimum tree-size watermark
// must come from independently admitted policy, never the archive package.
function assessRawMtcRelativeIssuance_unchecked({certificateDer, policy,
  landmarkPublication, referenceCheckpoint, checkpointSignatures,
  subtreeConsistencyProof}) {
  if (!Buffer.isBuffer(certificateDer)) fail('MTC_INPUT');
  const certificateSha256 = createHash('sha256').update(certificateDer)
    .digest('hex');
  try {
    if (!policy || !/^[a-f0-9]{64}$/.test(policy.landmarkPublicationSha256) ||
        !decimal(policy.landmarkAdmittedAt) ||
        !decimal(policy.minimumTrustedTreeSize) ||
        BigInt(policy.minimumTrustedTreeSize) >= (1n << 48n) ||
        typeof policy.landmarkLogOrigin !== 'string' ||
        !Buffer.isBuffer(landmarkPublication) ||
        !Buffer.isBuffer(subtreeConsistencyProof)) fail('MTC_RELATIVE_POLICY');
    const candidate = parseRawMtcCertificateCandidate({certificateDer, policy});
    if (candidate.logId.origin !== policy.landmarkLogOrigin)
      fail('MTC_LANDMARK_SCOPE');
    const publication = parseMtcLandmarkPublication(landmarkPublication,
      policy.landmarkAdmittedAt);
    if (publication.publicationSha256 !== policy.landmarkPublicationSha256)
      fail('MTC_LANDMARK_SOURCE');
    const selection = selectMtcLandmarkSubtree(publication,
      candidate.index);
    if (BigInt(selection.landmarkExpiration) <
        BigInt(candidate.certificateNotAfter)) fail('MTC_LANDMARK_EXPIRY');
    if (candidate.parsed.start !== selection.subtree.start ||
        candidate.parsed.end !== selection.subtree.end)
      fail('MTC_RELATIVE_SUBTREE');
    const checkpoint = verifyMtcReferenceCheckpoint({
      reference: referenceCheckpoint,
      signatures: checkpointSignatures,
      admitted: candidate.admitted,
      logOrigin: candidate.logId.origin,
      minimumTreeSize: Math.max(publication.rows[0].treeSize,
        Number(policy.minimumTrustedTreeSize))
    });
    verifyMtcSubtreeConsistencyProof({
      start: candidate.parsed.start, end: candidate.parsed.end,
      treeSize: checkpoint.treeSize, subtreeHash: candidate.root,
      rootHash: checkpoint.rootHash, proof: subtreeConsistencyProof
    });
    return {decision: 'RELATIVE_ISSUANCE_BOUND', reason: null,
      certificateSha256, mtcRevision: candidate.admitted.mtcRevision,
      landmarkPublicationFormat: candidate.admitted.landmarkPublicationFormat,
      logNumber: candidate.logNumber,
      index: candidate.index, landmarkNumber: selection.landmarkNumber,
      landmarkPublicationSha256: publication.publicationSha256,
      subtreeSha256: candidate.root.toString('hex'),
      referenceTreeSize: checkpoint.treeSize,
      referenceRootSha256: checkpoint.rootHash.toString('hex'),
      admittedRoles: checkpoint.admittedRoles,
      claimedTimestamps: checkpoint.claimedTimestamps,
      cosignatures: checkpoint.cosignatures};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, certificateSha256};
  }
}

// Section 6: the issuance of a document signing certificate, standalone under section 3.4
// (mtcPolicy) or landmark-relative under section 3.5 (relative: its policy and
// either the retained LDP response or the direct checkpoint proof inputs).
// Exactly one is given; otherwise null, which the container reports as its input error.
export function assessMtcSignerIssuance({certificateDer, mtcPolicy, relative}) {
  if ((mtcPolicy === undefined) === (relative === undefined)) return null;
  if (relative === undefined) {
    const result = assessRawMtcIssuance({certificateDer, policy: mtcPolicy});
    return {proven: result.decision === 'ISSUANCE_PROVEN', result, details: {issuance: 'STANDALONE'}};
  }
  if (!relative || typeof relative !== 'object') return null;
  const captured = captureMtcSignerRelative(relative);
  if (captured.mixed) return null;
  relative = captured.relative;
  const ldp = captured.ldp;
  const result = ldp
    ? assessRawMtcLdpResponse({certificateDer, policy: relative.policy,
      responseBytes: relative.ldpResponseBytes})
    : assessRawMtcRelativeIssuance({certificateDer, policy: relative.policy,
      landmarkPublication: relative.landmarkPublication, referenceCheckpoint: relative.referenceCheckpoint,
      checkpointSignatures: relative.checkpointSignatures,
      subtreeConsistencyProof: relative.subtreeConsistencyProof});
  const proven = result.decision === (ldp ? 'LDP_RELATIVE_ISSUANCE_BOUND' : 'RELATIVE_ISSUANCE_BOUND');
  return {proven, result, details: proven ? {issuance: 'RELATIVE', relativeIssuance: {
    landmarkNumber: result.landmarkNumber, landmarkPublicationSha256: result.landmarkPublicationSha256,
    referenceTreeSize: ldp ? result.checkpointTreeSize : result.referenceTreeSize,
    ...(ldp ? {proofSource: 'LDP_RESPONSE', responseSha256: result.responseSha256,
      checkpointTimestamp: result.checkpointTimestamp, proofCount: result.proofCount} : {}),
    admittedRoles: result.admittedRoles,
    cosignatures: result.cosignatures}} : {}};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawMtcRelativeIssuance(input) {
  return reportClassical(() => assessRawMtcRelativeIssuance_unchecked(input));
}
