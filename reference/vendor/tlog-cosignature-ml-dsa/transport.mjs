import { admitMlDsa44PublicKey, admitMlDsa87PublicKey, isMlDsa44Key, mlDsa87KeyID, subtreeInput, verifyCosignature, verifyMlDsa44Cosignature } from './extension.mjs';
import { mlDsa44C2spKeyID } from './c2sp-key-id.mjs';
import { c2spNameBytes } from './name.mjs';
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';

// This module selects one editor protocol. There is no legacy wire fallback.
export const SUBTREE_WIRE_PROFILE = 'C2SP-20261007-MLDSA87-v2';
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(typedArrayProto, 'buffer').get;
const NativeUint8Array = Uint8Array;
const nativeSet = Uint8Array.prototype.set;
const requireValue = (condition, code) => {
  if (!condition) { const error = new Error(code); error.code = code; throw error; }
};
function copyNativeSpan(value, length, code) {
  try {
    const backing = Reflect.apply(nativeBuffer, value, []);
    const offset = Reflect.apply(nativeByteOffset, value, []);
    const admitted = new NativeUint8Array(backing, offset, length);
    const copy = Buffer.alloc(length);
    Reflect.apply(nativeSet, copy, [admitted]);
    return copy;
  } catch { requireValue(false, code); }
}
const same = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b);
const nameOK = value => c2spNameBytes(value) !== null;
export const maxCheckpointSignatures = 64;
export const maxCheckpointBytes = 1048576;
// A successful 1 MiB add-checkpoint POST has at least seven prefix bytes.
// The retained note can add one 6,449-byte witness line: 4-byte line prefix,
// 255-byte name, one space, 6,188 base64 characters and one LF.
export const maxMonitorCheckpointBytes = maxCheckpointBytes - 7 + 6449;
export const maxMonitorSignatures = maxCheckpointSignatures + 1;
function signatureLineCount(text, limit) {
  let count = 1;
  for (let at = text.indexOf('\n'); at >= 0 && count <= limit; at = text.indexOf('\n', at + 1)) count++;
  return count;
}
function unbase64(text) {
  requireValue(typeof text === 'string' && /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text), 'SUBTREE_BASE64');
  const value = Buffer.from(text, 'base64');
  requireValue(value.toString('base64') === text, 'SUBTREE_BASE64');
  return value;
}
function decimal(text) {
  requireValue(typeof text === 'string' && text.length <= 20 && /^(0|[1-9][0-9]*)$/.test(text), 'SUBTREE_RANGE');
  const value = BigInt(text);
  requireValue(value <= 0xffffffffffffffffn, 'SUBTREE_RANGE');
  return value;
}
function requestDecimal(value) {
  requireValue(typeof value === 'bigint' || typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value)), 'SUBTREE_RANGE');
  return decimal(String(value));
}
function copiedHash(value) {
  requireValue(!utilTypes.isProxy(value) && Buffer.isBuffer(value) && utilTypes.isUint8Array(value) && Reflect.apply(nativeByteLength, value, []) === 32, 'SUBTREE_REQUEST');
  return copyNativeSpan(value, 32, 'SUBTREE_REQUEST');
}
function checkedProof(proof) {
  requireValue(!utilTypes.isProxy(proof) && Array.isArray(proof), 'SUBTREE_REQUEST');
  const count = proof.length;
  requireValue(count <= 63, 'SUBTREE_REQUEST');
  const hashes = [];
  for (let i = 0; i < count; i++) {
    const slot = Object.getOwnPropertyDescriptor(proof, i);
    requireValue(slot && Object.hasOwn(slot, 'value'), 'SUBTREE_REQUEST');
    hashes.push(copiedHash(slot.value));
  }
  return hashes;
}

// MTC draft-09 Section 4.4.3, using the SHA-256 Merkle tree fixed by this
// C2SP checkpoint profile. Inputs have already passed the wire parser.
const emptyHash = createHash('sha256').digest();
const joinedHash = (left, right) => createHash('sha256').update(Buffer.concat([Buffer.from([1]), left, right])).digest();
export function validSubtreeProof(request, checkpoint) {
  const { start, end, root: nodeHash, proof } = request;
  const { size: n, root: rootHash } = checkpoint;
  if (n === 0n && !same(rootHash, emptyHash)) return false;
  if (start === end) return proof.length === 0 && same(nodeHash, emptyHash);

  let fn = start, sn = end - 1n, tn = n - 1n;
  if (sn === tn) {
    while (fn !== sn) { fn >>= 1n; sn >>= 1n; tn >>= 1n; }
  } else {
    while (fn !== sn && (sn & 1n) !== 0n) { fn >>= 1n; sn >>= 1n; tn >>= 1n; }
  }

  let fr, sr, index = 0;
  if (fn === sn) fr = sr = nodeHash;
  else {
    if (proof.length === 0) return false;
    fr = sr = proof[index++];
  }
  for (; index < proof.length; index++) {
    if (tn === 0n) return false;
    const current = proof[index];
    if ((sn & 1n) !== 0n || sn === tn) {
      if (fn < sn) fr = joinedHash(current, fr);
      sr = joinedHash(current, sr);
      while ((sn & 1n) === 0n) { fn >>= 1n; sn >>= 1n; tn >>= 1n; }
    } else {
      sr = joinedHash(sr, current);
    }
    fn >>= 1n; sn >>= 1n; tn >>= 1n;
  }
  return tn === 0n && same(fr, nodeHash) && same(sr, rootHash);
}

function parseCheckpoint(note, oneSignature, maxSignatures = maxCheckpointSignatures,
                         maxBytes = maxCheckpointBytes) {
  requireValue(typeof note === 'string' && Buffer.byteLength(note) <= maxBytes && !note.includes('\r') && note.endsWith('\n'), 'CHECKPOINT_ENCODING');
  const cut = note.indexOf('\n\n');
  requireValue(cut > 0, 'CHECKPOINT_ENCODING');
  const body = note.slice(0, cut + 1), lines = body.slice(0, -1).split('\n');
  // The extension lines are checked as one text, so the number of checks does not grow with them.
  // None is empty, because the body ends at the first empty line.
  requireValue(lines.length >= 3, 'CHECKPOINT_ENCODING');
  const extension = body.slice(lines[0].length + lines[1].length + lines[2].length + 3);
  requireValue(!/[\u0000-\u0009\u000b-\u001f]/.test(extension) && extension.isWellFormed(), 'CHECKPOINT_ENCODING');
  requireValue(nameOK(lines[0]), 'SUBTREE_NAME');
  const size = decimal(lines[1]), root = unbase64(lines[2]);
  requireValue(root.length === 32, 'CHECKPOINT_ROOT');
  const seen = new Set();
  const signatureLines = note.slice(cut + 2, -1);
  if (oneSignature) requireValue(!signatureLines.includes('\n'), 'SUBTREE_ONE_WITNESS');
  else requireValue(signatureLineCount(signatureLines, maxSignatures) <= maxSignatures, 'CHECKPOINT_SIGNATURE_LIMIT');
  const signatures = signatureLines.split('\n').map(line => {
    const match = /^— (.+) ([A-Za-z0-9+/=]+)$/u.exec(line);
    requireValue(match && nameOK(match[1]), 'CHECKPOINT_SIGNATURE');
    const bytes = unbase64(match[2]);
    requireValue(bytes.length > 4, 'CHECKPOINT_SIGNATURE');
    const keyID = bytes.subarray(0, 4), id = match[1] + ':' + keyID.toString('hex');
    requireValue(!seen.has(id), 'CHECKPOINT_DUPLICATE_SIGNATURE');
    seen.add(id);
    return { name: match[1], keyID, signature: bytes.subarray(4) };
  });
  return { origin: lines[0], size, root, body, signatures, note };
}
export function parseCheckpointEnvelope(note) {
  return parseCheckpoint(note, false);
}

// A monitor record can add one witness signature to an admitted 64-line log
// checkpoint. Keep the generic checkpoint and request limit unchanged.
export function parseMonitorCheckpointEnvelope(note) {
  return parseCheckpoint(note, false, maxMonitorSignatures, maxMonitorCheckpointBytes);
}

// This is a structural gate. Applications MUST also verify the log signature
// cryptographically with their externally admitted log key before accepting it.
export function assertCheckpointLogSignature(checkpoint, { name, keyID }) {
  const cp = parseCheckpointEnvelope(checkpoint);
  requireValue(nameOK(name) && !utilTypes.isProxy(keyID) && Buffer.isBuffer(keyID) && utilTypes.isUint8Array(keyID) && Reflect.apply(nativeByteLength, keyID, []) === 4, 'CHECKPOINT_LOG_KEY');
  const admittedID = copyNativeSpan(keyID, 4, 'CHECKPOINT_LOG_KEY');
  requireValue(cp.signatures.some(signature => signature.name === name && same(signature.keyID, admittedID)), 'CHECKPOINT_LOG_SIGNATURE_REQUIRED');
  return cp;
}

function requestContext(value) {
  const checkpoint = value.checkpoint;
  if (typeof checkpoint === 'string') {
    const separator = checkpoint.indexOf('\n\n');
    if (separator > 0) {
      const firstEnd = checkpoint.indexOf('\n', separator + 2);
      if (firstEnd >= 0) {
        const secondEnd = checkpoint.indexOf('\n', firstEnd + 1);
        requireValue(secondEnd < 0 || secondEnd === checkpoint.length - 1, 'SUBTREE_ONE_WITNESS');
      }
    }
  }
  const cp = parseCheckpointEnvelope(checkpoint);
  requireValue(cp.signatures.length === 1, 'SUBTREE_ONE_WITNESS');
  const start = requestDecimal(value.start), end = requestDecimal(value.end);
  const root = copiedHash(value.root);
  const proof = checkedProof(value.proof);
  requireValue(end <= cp.size, 'SUBTREE_CHECKPOINT_RANGE');
  subtreeInput({ name: cp.signatures[0].name, origin: cp.origin, start, end, root, timestamp: 0 });
  return { checkpoint: cp.note, origin: cp.origin, start, end, root, proof };
}
export function encodeSubtreeRequest(value) {
  const q = requestContext(value);
  const text = `subtree ${q.start} ${q.end}\n${q.root.toString('base64')}\n${q.proof.map(hash => hash.toString('base64') + '\n').join('')}\n${q.checkpoint}`;
  requireValue(Buffer.byteLength(text) <= 1048576, 'SUBTREE_REQUEST');
  return text;
}
export function parseSubtreeRequest(text) {
  requireValue(typeof text === 'string' && Buffer.byteLength(text) <= 1048576 && !text.includes('\r'), 'SUBTREE_REQUEST');
  const cut = text.indexOf('\n\n');
  requireValue(cut > 0, 'SUBTREE_REQUEST');
  const rangeEnd = text.indexOf('\n');
  requireValue(rangeEnd > 0 && rangeEnd <= 49, 'SUBTREE_RANGE');
  requireValue(cut <= 2929, 'SUBTREE_REQUEST');
  const lines = text.slice(0, cut).split('\n'), rangeLine = lines.shift();
  requireValue(lines.length <= 64, 'SUBTREE_REQUEST');
  const range = /^subtree (0|[1-9][0-9]*) (0|[1-9][0-9]*)$/.exec(rangeLine);
  requireValue(range, 'SUBTREE_RANGE');
  return requestContext({ start: range[1], end: range[2], root: unbase64(lines.shift()), proof: lines.map(unbase64), checkpoint: text.slice(cut + 2) });
}

// Validates a complete request under the configured witness key. The caller
// still enforces durable witnessed-log state and origin authorization.
function checkedSubtreeRequest(text, witness, snapshotKey, verifyOnly) {
  const request = parseSubtreeRequest(text);
  const checked = checkedSubtreeCheckpoint(request.checkpoint, witness, snapshotKey, verifyOnly);
  requireValue(validSubtreeProof(request, checked.checkpoint), 'SUBTREE_PROOF');
  return { request, publicKey: checked.publicKey };
}
export function verifySubtreeRequest(text, witness) {
  return checkedSubtreeRequest(text, witness, false, true).request;
}
// HTTP captures a fixed native-key copy without delegating key selection to a caller.
// The stateless service signs with this key, so it admits ML-DSA-87 only. For the
// previous key of a witness it uses verifySubtreeRequestForClient.
export function verifySubtreeRequestForHttp(text, witness) {
  return checkedSubtreeRequest(text, witness, true, false);
}
// The HTTP client captures the same fixed key but only verifies, so it also
// admits an external ML-DSA-44 witness.
export function verifySubtreeRequestForClient(text, witness) {
  return checkedSubtreeRequest(text, witness, true, true);
}

// Callers verify subtree consistency separately before signing. This validates
// the request's one checkpoint signature under the same selected response key.
function checkedSubtreeCheckpoint(checkpoint, { name, publicKey, at, maxFutureSkew = 30 }, snapshotKey, verifyOnly) {
  requireValue(Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0, 'CHECKPOINT_TIME');
  const cp = parseCheckpoint(checkpoint, true);
  requireValue(cp.signatures.length === 1, 'SUBTREE_ONE_WITNESS');
  // The witness cosignature covers origin, size, root and timestamp only, so no
  // key would authenticate extension lines returned with this checkpoint.
  requireValue(cp.body.split('\n').length === 4, 'SUBTREE_CHECKPOINT_EXTENSIONS');
  const selected = cp.signatures[0];
  requireValue(selected.name === name, 'SUBTREE_WITNESS_KEY');
  if (snapshotKey) requireValue(c2spNameBytes(name) !== null, 'SUBTREE_NAME');
  // An external ML-DSA-44 witness is identified by its C2SP 0x06 key ID and its
  // 2,420-byte signature; the checks keep the ML-DSA-87 order below.
  if (verifyOnly && isMlDsa44Key(publicKey)) {
    const admitted = admitMlDsa44PublicKey(publicKey);
    requireValue(same(selected.keyID, mlDsa44C2spKeyID(name, admitted)), 'SUBTREE_WITNESS_KEY');
    requireValue(selected.signature.length === 8 + 2420, 'CHECKPOINT_SIGNATURE');
    const timestamp = selected.signature.readBigUInt64BE(0);
    requireValue(timestamp !== 0n, 'CHECKPOINT_TIMESTAMP_ZERO');
    requireValue(timestamp <= BigInt(at) + BigInt(maxFutureSkew), 'CHECKPOINT_FUTURE');
    requireValue(verifyMlDsa44Cosignature({ name, origin: cp.origin, start: 0n, end: cp.size, root: cp.root, timestamp }, selected.signature.subarray(8), admitted), 'CHECKPOINT_SIGNATURE');
    return { checkpoint: cp, publicKey: admitted };
  }
  const native = snapshotKey && utilTypes.isKeyObject(publicKey);
  let selectedKey = native ? admitMlDsa87PublicKey(publicKey) : publicKey;
  requireValue(same(selected.keyID, mlDsa87KeyID(name, selectedKey)), 'SUBTREE_WITNESS_KEY');
  requireValue(selected.signature.length === 8 + 4627, 'CHECKPOINT_SIGNATURE');
  const timestamp = selected.signature.readBigUInt64BE(0);
  // A zero timestamp makes the signed bytes those of a [0, size) subtree cosignature.
  requireValue(timestamp !== 0n, 'CHECKPOINT_TIMESTAMP_ZERO');
  requireValue(timestamp <= BigInt(at) + BigInt(maxFutureSkew), 'CHECKPOINT_FUTURE');
  if (snapshotKey && !native) selectedKey = admitMlDsa87PublicKey(publicKey);
  requireValue(verifyCosignature({ name, origin: cp.origin, start: 0n, end: cp.size, root: cp.root, timestamp }, selected.signature.subarray(8), selectedKey), 'CHECKPOINT_SIGNATURE');
  return { checkpoint: cp, publicKey: selectedKey };
}
export function verifySubtreeCheckpoint(checkpoint, witness) {
  return checkedSubtreeCheckpoint(checkpoint, witness, false, true).checkpoint;
}
export function encodeSubtreeResponse(signature) {
  return copiedSignature(signature, 4627).toString('base64') + '\n';
}
// Copies the bytes that a signer returned. Exported for http.mjs only; not a public entry point.
export function copiedSignature(signature, length) {
  requireValue(!utilTypes.isProxy(signature) && Buffer.isBuffer(signature) && utilTypes.isUint8Array(signature) && Reflect.apply(nativeByteLength, signature, []) === length, 'SUBTREE_SIGNATURE_LENGTH');
  return copyNativeSpan(signature, length, 'SUBTREE_SIGNATURE_LENGTH');
}
function responseSignature(text, length) {
  requireValue(typeof text === 'string' && text.length <= 8192 && /^[A-Za-z0-9+/]+={0,2}\n$/.test(text), 'SUBTREE_RESPONSE_ENCODING');
  const signature = unbase64(text.slice(0, -1));
  requireValue(signature.length === length, 'SUBTREE_SIGNATURE_LENGTH');
  return signature;
}
export function parseSubtreeResponse(text) {
  return responseSignature(text, 4627);
}

// The request and response share one captured admitted witness identity. A
// parsed response alone is only encoded bytes, not an authenticated result.
export function verifySubtreeResponse(requestText, responseText, witness) {
  const { name, publicKey, at, maxFutureSkew } = witness;
  const request = verifySubtreeRequest(requestText, { name, publicKey, at, maxFutureSkew });
  const mlDsa44 = isMlDsa44Key(publicKey);
  const signature = mlDsa44 ? responseSignature(responseText, 2420) : parseSubtreeResponse(responseText);
  const verifyWitness = mlDsa44 ? verifyMlDsa44Cosignature : verifyCosignature;
  requireValue(verifyWitness({ name, origin: request.origin, start: request.start,
    end: request.end, root: request.root, timestamp: 0n }, signature, publicKey), 'SUBTREE_SIGNATURE');
  return signature;
}
