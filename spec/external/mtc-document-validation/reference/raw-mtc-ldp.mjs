import {classicalEntry} from './cert-der.mjs';
import {createHash} from 'node:crypto';
import {DerError} from './der.mjs';
import {MTC_ISSUANCE_OPEN, parseRawMtcCertificateCandidate, relativeOid, heldForm, withFormMark} from './raw-mtc-issuance.mjs';
import {parseMtcLandmarkPublication, selectMtcLandmarkSubtree} from './raw-mtc-landmark.mjs';
import {verifyMtcReferenceCheckpoint} from './raw-mtc-checkpoint.mjs';
import {verifyMtcSubtreeConsistencyProof} from './raw-mtc-consistency.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';

const fail = code => { throw new DerError(code); };
const decimal = value => typeof value === 'string' && /^(?:0|[1-9][0-9]*)$/.test(value);
const label = Buffer.from('subtree/v1\n\0', 'ascii');
export const MAX_MTC_LDP_RESPONSE_BYTES = 2 * (2 ** 24 - 1) + (2 ** 16 - 1) + 8;
const u64 = value => { const bytes = Buffer.alloc(8); bytes.writeBigUInt64BE(value); return bytes; };

function cursor(bytes) {
  let at = 0;
  const take = length => {
    if (!Number.isSafeInteger(length) || length < 0 || length > bytes.length - at)
      fail('MTC_LDP_FORMAT');
    const part = bytes.subarray(at, at + length);
    at += length;
    return part;
  };
  const number = width => width === 8 ? take(8).readBigUInt64BE() :
    take(width).readUIntBE(0, width);
  const vector = width => take(number(width));
  return {take, number, vector, finished: () => at === bytes.length};
}

// The retained response is untrusted TLS presentation-language input from
// draft-ietf-plants-mtc-ldp-00 sections 5.2 to 5.4. It carries no authority.
function parseResponse(bytes) {
  const input = cursor(bytes);
  const landmarks = input.vector(3), checkpointBytes = input.vector(3);
  const proofBytes = input.vector(2);
  if (!landmarks.length || !checkpointBytes.length || !proofBytes.length ||
      !input.finished()) fail('MTC_LDP_FORMAT');

  const check = cursor(checkpointBytes);
  const checkpoint = {treeSize: check.number(6), rootHash: check.take(32),
    timestamp: check.number(8)};
  const signatureBytes = check.vector(3);
  if (!checkpoint.treeSize || !checkpoint.timestamp || !signatureBytes.length ||
      !check.finished()) fail('MTC_LDP_FORMAT');
  const signatures = [];
  const signatureInput = cursor(signatureBytes);
  let previous = null;
  while (!signatureInput.finished()) {
    const id = signatureInput.vector(1), signature = signatureInput.vector(2);
    if (!id.length || id.length > 32 ||
        (previous && (id.length < previous.length ||
          (id.length === previous.length && Buffer.compare(id, previous) <= 0))))
      fail('MTC_LDP_FORMAT');
    relativeOid(id, 'MTC_LDP_FORMAT');
    signatures.push({idHex: id.toString('hex'), signature});
    previous = id;
  }

  const proofs = [];
  const proofInput = cursor(proofBytes);
  while (!proofInput.finished()) {
    const sourceStart = proofInput.number(6), sourceEnd = proofInput.number(6);
    const sourceRoot = proofInput.take(32), targetTreeSize = proofInput.number(6);
    const targetRoot = proofInput.take(32), consistencyProof = proofInput.vector(2);
    if (consistencyProof.length % 32) fail('MTC_LDP_FORMAT');
    if (sourceStart >= sourceEnd || sourceEnd > targetTreeSize)
      fail('MTC_LDP_CHAIN');
    proofs.push({sourceStart, sourceEnd, sourceRoot, targetTreeSize,
      targetRoot, consistencyProof});
  }
  if (!proofs.length) fail('MTC_LDP_FORMAT');
  return {landmarks, checkpoint, signatures, proofs};
}

function cosignedMessage(cosigner, origin, checkpoint) {
  const name = Buffer.from(`oid/1.3.6.1.4.1.${cosigner.name}`, 'ascii');
  const log = Buffer.from(`oid/1.3.6.1.4.1.${origin}`, 'ascii');
  if (!name.length || name.length > 255 || !log.length || log.length > 255)
    fail('MTC_LDP_POLICY');
  return Buffer.concat([label, Buffer.from([name.length]), name,
    u64(checkpoint.timestamp), Buffer.from([log.length]), log,
    u64(0n), u64(BigInt(checkpoint.treeSize)), checkpoint.rootHash]);
}

// An offline, bounded response check: the caller independently admits the
// MTC CA/cosigner policy and the exact landmark publication digest. The
// unassigned ldpBaseURIs extension OID and network retrieval are outside
// this entry; no URI or LDP server is treated as a trust anchor.
function assessRawMtcLdpResponse_unchecked(inputs) {
  let certificateSha256 = null;
  try {
    const certificate = snapshotMtcBuffer(inputs?.certificateDer, 'MTC_LDP_INPUT');
    // TLS 24/24/16-bit vectors plus their eight length-prefix bytes.
    const response = snapshotMtcBuffer(inputs?.responseBytes, 'MTC_LDP_INPUT',
      MAX_MTC_LDP_RESPONSE_BYTES);
    certificateSha256 = createHash('sha256').update(certificate).digest('hex');
    const responseSha256 = createHash('sha256').update(response).digest('hex');
    let admittedPolicy;
    try { admittedPolicy = structuredClone(inputs?.policy); }
    catch { fail('MTC_LDP_POLICY'); }
    if (!admittedPolicy || !decimal(admittedPolicy.landmarkAdmittedAt) ||
        !decimal(admittedPolicy.minimumTrustedTreeSize) ||
        !decimal(admittedPolicy.ldpEvaluatedAt) ||
        !decimal(admittedPolicy.ldpMaxAgeSeconds) ||
        !/^[a-f0-9]{64}$/.test(admittedPolicy.landmarkPublicationSha256) ||
        typeof admittedPolicy.landmarkLogOrigin !== 'string')
      fail('MTC_LDP_POLICY');
    const evaluated = BigInt(admittedPolicy.ldpEvaluatedAt);
    const admittedAt = BigInt(admittedPolicy.landmarkAdmittedAt);
    const maxAge = BigInt(admittedPolicy.ldpMaxAgeSeconds);
    if (evaluated === 0n || evaluated >= (1n << 64n) ||
        admittedAt === 0n || admittedAt > evaluated ||
        admittedAt >= (1n << 64n) || maxAge >= (1n << 64n))
      fail('MTC_LDP_POLICY');
    const candidate = parseRawMtcCertificateCandidate({certificateDer: certificate,
      policy: admittedPolicy});
    if (candidate.parsed.signatures.length ||
        candidate.logId.origin !== admittedPolicy.landmarkLogOrigin)
      fail('MTC_LDP_CERTIFICATE');
    const parsed = parseResponse(response);
    const publication = parseMtcLandmarkPublication(parsed.landmarks,
      admittedPolicy.landmarkAdmittedAt);
    if (publication.publicationSha256 !== admittedPolicy.landmarkPublicationSha256)
      fail('MTC_LDP_SOURCE');
    const selected = selectMtcLandmarkSubtree(publication, candidate.index);
    if (BigInt(selected.landmarkExpiration) < BigInt(candidate.certificateNotAfter))
      fail('MTC_LDP_EXPIRY');
    if (candidate.parsed.start !== selected.subtree.start ||
        candidate.parsed.end !== selected.subtree.end)
      fail('MTC_LDP_SUBTREE');
    const checkpoint = parsed.checkpoint;
    if (checkpoint.timestamp > evaluated ||
        evaluated - checkpoint.timestamp > maxAge) fail('MTC_LDP_FRESHNESS');
    const signatures = parsed.signatures.map(item => {
      const cosigner = candidate.admitted.cosigners.get(item.idHex);
      return cosigner ? {idHex: item.idHex,
        message: cosignedMessage(cosigner, candidate.logId.origin, checkpoint),
        signature: item.signature} : {idHex: item.idHex};
    });
    const authenticated = verifyMtcReferenceCheckpoint({
      reference: {treeSize: checkpoint.treeSize, rootHash: checkpoint.rootHash},
      signatures, admitted: candidate.admitted,
      logOrigin: candidate.logId.origin,
      minimumTreeSize: Math.max(publication.rows[0].treeSize,
        Number(admittedPolicy.minimumTrustedTreeSize))
    });
    let start = candidate.parsed.start, end = candidate.parsed.end;
    let root = candidate.root;
    for (const [index, proof] of parsed.proofs.entries()) {
      if (proof.sourceStart !== start || proof.sourceEnd !== end ||
          !proof.sourceRoot.equals(root) ||
          (index > 0 && proof.targetTreeSize <= end)) fail('MTC_LDP_CHAIN');
      verifyMtcSubtreeConsistencyProof({start, end, treeSize: proof.targetTreeSize,
        subtreeHash: root, rootHash: proof.targetRoot,
        proof: proof.consistencyProof});
      start = 0;
      end = proof.targetTreeSize;
      root = proof.targetRoot;
    }
    if (end !== authenticated.treeSize || !root.equals(authenticated.rootHash))
      fail('MTC_LDP_CHECKPOINT');
    if (authenticated.issuanceOpen) fail(authenticated.issuanceOpen);
    return {decision: 'LDP_RELATIVE_ISSUANCE_BOUND', reason: null,
      certificateSha256, responseSha256, mtcRevision: candidate.admitted.mtcRevision,
      ...(candidate.admitted.keyStateTime === undefined ? {} : {keyStateTime: candidate.admitted.keyStateTime}),
      landmarkPublicationFormat: candidate.admitted.landmarkPublicationFormat,
      logNumber: candidate.logNumber, index: candidate.index,
      landmarkNumber: selected.landmarkNumber,
      landmarkPublicationSha256: publication.publicationSha256,
      subtreeSha256: candidate.root.toString('hex'),
      checkpointTreeSize: authenticated.treeSize,
      checkpointRootSha256: authenticated.rootHash.toString('hex'),
      checkpointTimestamp: checkpoint.timestamp.toString(),
      proofCount: parsed.proofs.length,
      admittedRoles: authenticated.admittedRoles,
      cosignatures: authenticated.cosignatures,
      ...authenticated.operatorReport};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: MTC_ISSUANCE_OPEN.includes(error.code) ? 'INDETERMINATE' : error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, certificateSha256};
  }
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawMtcLdpResponse(input) {
  return withFormMark(assessRawMtcLdpResponseBeforeFormCheck(input));
}

// Its result carries formFault, which the caller reports before it uses the result (raw-mtc-issuance.mjs heldForm).
export function assessRawMtcLdpResponseBeforeFormCheck(input) {
  return heldForm(classicalEntry('MTC_LDP', (v => typeof v === 'string' && /^(0|[1-9][0-9]{0,15})$/.test(v) ? Number(v) : v)(input?.policy?.ldpEvaluatedAt), input, () => assessRawMtcLdpResponse_unchecked(input)), input?.certificateDer);
}
