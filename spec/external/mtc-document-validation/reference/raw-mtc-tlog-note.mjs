import {reportClassical} from './cert-der.mjs';
import {createHash} from 'node:crypto';
import {TextDecoder} from 'node:util';
import {DerError} from './der.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';
import {parseRawMtcCertificateCandidate, heldForm, withFormMark} from './raw-mtc-issuance.mjs';
import {assessNoteRelativeIssuanceBeforeFormCheck} from './raw-mtc-relative.mjs';

const label = Buffer.from('subtree/v1\n\0', 'ascii');
const spkiPrefix = Buffer.from('30820532300b06096086480165030403110382052100', 'hex');
export const MAX_MTC_TLOG_NOTE_BYTES = 200_000;
const maximumSignatures = 32;
const mldsa44PayloadBytes = 4 + 8 + 2420;
const fail = code => { throw new DerError(code); };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const decimal = value => /^(?:0|[1-9][0-9]*)$/.test(value);
const canonicalBase64 = value => {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    fail('MTC_NOTE_FORMAT');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value) fail('MTC_NOTE_FORMAT');
  return bytes;
};

function binaryCheckpoint(name, origin, timestamp, treeSize, root) {
  const signer = Buffer.from(name, 'utf8');
  const log = Buffer.from(origin, 'utf8');
  if (signer.length > 255 || log.length > 255) fail('MTC_NOTE_FORMAT');
  const size = Buffer.alloc(8);
  size.writeBigUInt64BE(BigInt(treeSize));
  return Buffer.concat([label, Buffer.from([signer.length]), signer,
    timestamp, Buffer.from([log.length]), log, Buffer.alloc(8), size, root]);
}

function admittedNoteKeys(admitted) {
  const keys = new Map(), names = new Map();
  const ca = admitted.cosigners.get(admitted.caId.toString('hex'));
  if (ca?.algorithm !== 'ml-dsa-44') fail('MTC_NOTE_POLICY');
  for (const [idHex, signer] of admitted.cosigners) {
    const name = `oid/1.3.6.1.4.1.${signer.name}`;
    // A member without a key has no key ID; every ML-DSA-44 line under its name is unavailable.
    if (!signer.key) names.set(name, idHex);
    if (signer.algorithm !== 'ml-dsa-44') continue;
    const spki = signer.key.export({format: 'der', type: 'spki'});
    if (spki.length !== spkiPrefix.length + 1312 ||
        !spki.subarray(0, spkiPrefix.length).equals(spkiPrefix))
      fail('MTC_NOTE_POLICY');
    const keyId = createHash('sha256').update(name, 'utf8')
      .update(Buffer.from([0x0a, 0x06])).update(spki.subarray(spkiPrefix.length))
      .digest().subarray(0, 4).toString('hex');
    const identity = `${name}\0${keyId}`;
    if (keys.has(identity)) fail('MTC_NOTE_POLICY');
    keys.set(identity, {idHex, name});
    names.set(name, idHex);
  }
  return {keys, names};
}

function parseNote(note, origin, admitted) {
  let text;
  try { text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(note); }
  catch { fail('MTC_NOTE_FORMAT'); }
  if (/[\x00-\x09\x0b-\x1f]/.test(text) || !text.endsWith('\n'))
    fail('MTC_NOTE_FORMAT');
  const separator = text.lastIndexOf('\n\n');
  if (separator < 0) fail('MTC_NOTE_FORMAT');
  const noteLines = text.slice(0, separator + 1).split('\n');
  // This application subset admits exactly the three authenticated fields.
  if (noteLines.length !== 4 || noteLines[3] !== '') fail('MTC_NOTE_FORMAT');
  const [actualOrigin, sizeText, rootText] = noteLines;
  if (actualOrigin !== origin) fail('MTC_NOTE_ORIGIN');
  if (!decimal(sizeText)) fail('MTC_NOTE_FORMAT');
  if (sizeText.length > 15) fail('MTC_NOTE_SIZE');
  const treeSize = BigInt(sizeText);
  if (treeSize < 1n || treeSize >= (1n << 48n)) fail('MTC_NOTE_SIZE');
  const root = canonicalBase64(rootText);
  if (root.length !== 32) fail('MTC_NOTE_FORMAT');
  const lines = text.slice(separator + 2, -1).split('\n');
  if (lines.length < 1 || lines.length > maximumSignatures)
    fail('MTC_NOTE_FORMAT');
  const admittedKeys = admittedNoteKeys(admitted);
  const seen = new Set(), signatures = [], unavailable = [];
  for (const line of lines) {
    const match = /^— ([^ ]+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (!match || match[1].includes('+') || /\p{White_Space}/u.test(match[1]))
      fail('MTC_NOTE_FORMAT');
    const payload = canonicalBase64(match[2]);
    if (payload.length < 4) fail('MTC_NOTE_FORMAT');
    const identity = `${match[1]}\0${payload.subarray(0, 4).toString('hex')}`;
    if (seen.has(identity)) fail('MTC_NOTE_FORMAT');
    seen.add(identity);
    const signer = admittedKeys.keys.get(identity);
    if (!signer) {
      // An admitted name with a key ID the policy states no key for: that member's
      // key is unavailable. A line of another length is another signature type, and one with timestamp zero is no
      // checkpoint cosignature under any key. Both are ignored, like every signature of an unknown key.
      const idHex = admittedKeys.names.get(match[1]);
      if (idHex !== undefined && payload.length === mldsa44PayloadBytes && payload.readBigUInt64BE(4) !== 0n)
        unavailable.push(idHex);
      continue;
    }
    if (payload.length !== mldsa44PayloadBytes) fail('MTC_NOTE_FORMAT');
    signatures.push({idHex: signer.idHex,
      message: binaryCheckpoint(signer.name, origin,
        payload.subarray(4, 12), treeSize, root),
      signature: Buffer.from(payload.subarray(12))});
  }
  return {treeSize: Number(treeSize), rootHash: root, signatures, unavailable};
}

// Offline input for a retained mtc-tlog@v0.1.0 checkpoint note. The source
// digest and all CA/cosigner keys come from an independently admitted policy.
function assessRawMtcTlogNoteRelativeIssuance_unchecked({certificateDer, policy,
  landmarkPublication, noteBytes, subtreeConsistencyProof}) {
  const certificate = snapshotMtcBuffer(certificateDer, 'MTC_INPUT');
  const certificateSha256 = sha256(certificate);
  let noteSha256;
  try {
    const note = snapshotMtcBuffer(noteBytes, 'MTC_NOTE_INPUT', MAX_MTC_TLOG_NOTE_BYTES);
    noteSha256 = sha256(note);
    let selectedPolicy;
    try { selectedPolicy = structuredClone(policy); }
    catch { fail('MTC_NOTE_POLICY'); }
    if (!selectedPolicy ||
        typeof selectedPolicy.checkpointNoteSha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(selectedPolicy.checkpointNoteSha256) ||
        selectedPolicy.checkpointNoteSha256 !== noteSha256)
      fail('MTC_NOTE_SOURCE');
    const candidate = parseRawMtcCertificateCandidate({certificateDer: certificate,
      policy: selectedPolicy});
    if (candidate.admitted.mtcRevision !== '09') fail('MTC_NOTE_POLICY');
    const origin = `oid/1.3.6.1.4.1.${candidate.logId.origin}`;
    const parsed = parseNote(note, origin, candidate.admitted);
    const result = assessNoteRelativeIssuanceBeforeFormCheck({certificateDer: certificate,
      policy: selectedPolicy, landmarkPublication,
      referenceCheckpoint: {treeSize: parsed.treeSize, rootHash: parsed.rootHash},
      checkpointSignatures: parsed.signatures, subtreeConsistencyProof},
    parsed.unavailable);
    return {...result, noteSha256};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, certificateSha256, ...(noteSha256 ? {noteSha256} : {})};
  }
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawMtcTlogNoteRelativeIssuance(input) {
  return withFormMark(assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck(input));
}

// Its result carries formFault, which the caller reports before it uses the result (raw-mtc-issuance.mjs heldForm).
export function assessRawMtcTlogNoteRelativeIssuanceBeforeFormCheck(input) {
  return heldForm(reportClassical(() => assessRawMtcTlogNoteRelativeIssuance_unchecked(input)), input?.certificateDer);
}
