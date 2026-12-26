import {reportClassical} from './cert-der.mjs';
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {MTC_ISSUANCE_OPEN, assessRawMtcIssuanceBeforeFormCheck, heldForm, parseRawMtcCertificateCandidate, withFormMark} from './raw-mtc-issuance.mjs';
import {parseMtcLandmarkPublication,
  selectMtcLandmarkSubtree} from './raw-mtc-landmark.mjs';
import {verifyMtcReferenceCheckpoint} from './raw-mtc-checkpoint.mjs';
import {verifyMtcSubtreeConsistencyProof} from './raw-mtc-consistency.mjs';
import {assessRawMtcLdpResponseBeforeFormCheck} from './raw-mtc-ldp.mjs';
import {MAX_MTC_LDP_RESPONSE_BYTES} from './raw-mtc-ldp.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';
import {assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck, MAX_MTC_TLOG_NOTE_BYTES} from './raw-mtc-tlog-note.mjs';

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
  const suppliedNote = relative.checkpointNoteBytes;
  const note = suppliedNote !== undefined;
  const noteBytes = note ? snapshotMtcBuffer(suppliedNote, 'MTC_NOTE_INPUT', MAX_MTC_TLOG_NOTE_BYTES) : undefined;
  const readDirect = () => ({landmarkPublication: relative.landmarkPublication,
    referenceCheckpoint: relative.referenceCheckpoint,
    checkpointSignatures: relative.checkpointSignatures,
    subtreeConsistencyProof: relative.subtreeConsistencyProof});
  // The note form copies its publication and proof before any policy getter can run.
  let direct = note ? readDirect() : undefined;
  if (direct?.landmarkPublication !== undefined)
    direct.landmarkPublication = snapshotMtcBuffer(direct.landmarkPublication, 'MTC_LANDMARK_FORMAT', 1048576);
  if (direct?.subtreeConsistencyProof !== undefined)
    direct.subtreeConsistencyProof = snapshotMtcBuffer(direct.subtreeConsistencyProof, 'MTC_CONSISTENCY', 49 * 32);
  let policy;
  try { policy = structuredClone(relative.policy); }
  catch { if (note) fail('MTC_NOTE_POLICY'); policy = null; }
  direct ??= readDirect();
  const ldp = response !== undefined;
  const captured = {policy, ...direct, ...(ldp ? {ldpResponseBytes: response} : {}),
    ...(note ? {checkpointNoteBytes: noteBytes} : {})};
  return {relative: captured, ldp, note,
    mixed: ldp ? note || Object.values(direct).some(value => value !== undefined)
      : note && (direct.referenceCheckpoint !== undefined || direct.checkpointSignatures !== undefined)};
}

// This bounded path authenticates one relative certificate's selected
// landmark subtree against a directly cosigned reference checkpoint.
// The publication digest, admission time, and minimum tree-size watermark
// must come from independently admitted policy, never the archive package.
function assessRawMtcRelativeIssuance_unchecked({certificateDer, policy,
  landmarkPublication, referenceCheckpoint, checkpointSignatures,
  subtreeConsistencyProof}, unavailableCosigners = []) {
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
        Number(policy.minimumTrustedTreeSize)),
      unavailableCosigners
    });
    verifyMtcSubtreeConsistencyProof({
      start: candidate.parsed.start, end: candidate.parsed.end,
      treeSize: checkpoint.treeSize, subtreeHash: candidate.root,
      rootHash: checkpoint.rootHash, proof: subtreeConsistencyProof
    });
    // Every check that needs no missing key has passed, so only the key or the failure bound is open.
    if (checkpoint.issuanceOpen) fail(checkpoint.issuanceOpen);
    return {decision: 'RELATIVE_ISSUANCE_BOUND', reason: null,
      certificateSha256, mtcRevision: candidate.admitted.mtcRevision,
      ...(candidate.admitted.keyStateTime === undefined ? {} : {keyStateTime: candidate.admitted.keyStateTime}),
      landmarkPublicationFormat: candidate.admitted.landmarkPublicationFormat,
      logNumber: candidate.logNumber,
      index: candidate.index, landmarkNumber: selection.landmarkNumber,
      landmarkPublicationSha256: publication.publicationSha256,
      subtreeSha256: candidate.root.toString('hex'),
      referenceTreeSize: checkpoint.treeSize,
      referenceRootSha256: checkpoint.rootHash.toString('hex'),
      admittedRoles: checkpoint.admittedRoles,
      claimedTimestamps: checkpoint.claimedTimestamps,
      cosignatures: checkpoint.cosignatures,
      ...checkpoint.operatorReport};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: MTC_ISSUANCE_OPEN.includes(error.code) ? 'INDETERMINATE' :
      error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, certificateSha256};
  }
}

// Section 6: the issuance of a document signing certificate, standalone under section 3.4
// (mtcPolicy) or landmark-relative under section 3.5 (relative: its policy and
// either the retained LDP response or the direct checkpoint proof inputs).
// Exactly one is given; otherwise null, which the container reports as its input error. proven judges the issuance only and
// is not a conclusion: formFault, the certificate's version fault or null, is reported by the caller before it relies on it.
export function assessMtcSignerIssuance({certificateDer, mtcPolicy, relative}) {
  if ((mtcPolicy === undefined) === (relative === undefined)) return null;
  if (relative === undefined) {
    const result = assessRawMtcIssuanceBeforeFormCheck({certificateDer, policy: mtcPolicy});
    return {proven: result.decision === 'ISSUANCE_PROVEN', formFault: result.formFault, result, details: {issuance: 'STANDALONE',
      ...(result.keyStateTime === undefined ? {} : {keyStateTime: result.keyStateTime})}};
  }
  if (!relative || typeof relative !== 'object') return null;
  const captured = captureMtcSignerRelative(relative);
  if (captured.mixed) return null;
  relative = captured.relative;
  const {ldp, note} = captured;
  const result = ldp
    ? assessRawMtcLdpResponseBeforeFormCheck({certificateDer, policy: relative.policy,
      responseBytes: relative.ldpResponseBytes})
    : note ? assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck({certificateDer, policy: relative.policy,
      landmarkPublication: relative.landmarkPublication, noteBytes: relative.checkpointNoteBytes,
      subtreeConsistencyProof: relative.subtreeConsistencyProof})
    : assessRawMtcRelativeIssuanceBeforeFormCheck({certificateDer, policy: relative.policy,
      landmarkPublication: relative.landmarkPublication, referenceCheckpoint: relative.referenceCheckpoint,
      checkpointSignatures: relative.checkpointSignatures,
      subtreeConsistencyProof: relative.subtreeConsistencyProof});
  const proven = result.decision === (ldp ? 'LDP_RELATIVE_ISSUANCE_BOUND' : 'RELATIVE_ISSUANCE_BOUND');
  return {proven, formFault: result.formFault, result, details: proven ? {issuance: 'RELATIVE',
    ...(result.keyStateTime === undefined ? {} : {keyStateTime: result.keyStateTime}), relativeIssuance: {
    landmarkNumber: result.landmarkNumber, landmarkPublicationSha256: result.landmarkPublicationSha256,
    referenceTreeSize: ldp ? result.checkpointTreeSize : result.referenceTreeSize,
    ...(ldp ? {proofSource: 'LDP_RESPONSE', responseSha256: result.responseSha256,
      checkpointTimestamp: result.checkpointTimestamp, proofCount: result.proofCount} : {}),
    ...(note ? {proofSource: 'C2SP_NOTE', noteSha256: result.noteSha256,
      referenceRootSha256: result.referenceRootSha256, claimedTimestamps: result.claimedTimestamps} : {}),
    admittedRoles: result.admittedRoles,
    cosignatures: result.cosignatures,
    ...(result.independentOperators ? {independentOperators: result.independentOperators} : {}),
    ...(result.failedOperators ? {failedOperators: result.failedOperators} : {})}} : {}};
}

// Internal to raw-mtc-tlog-note.mjs, whose entry reports the classical signatures. The unavailable cosigners
// come from the parsed note, so they are a separate argument that no caller input can supply. Its result carries
// formFault, which the caller reports before it uses the result (raw-mtc-issuance.mjs heldForm).
export function assessNoteRelativeIssuanceBeforeFormCheck(input, unavailableCosigners) {
  return heldForm(assessRawMtcRelativeIssuance_unchecked(input, unavailableCosigners), input?.certificateDer);
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawMtcRelativeIssuance(input) {
  return withFormMark(assessRawMtcRelativeIssuanceBeforeFormCheck(input));
}

// Its result carries formFault, which the caller reports before it uses the result (raw-mtc-issuance.mjs heldForm).
export function assessRawMtcRelativeIssuanceBeforeFormCheck(input) {
  return heldForm(reportClassical(() => assessRawMtcRelativeIssuance_unchecked(input)), input?.certificateDer);
}
