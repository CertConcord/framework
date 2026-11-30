import { mlDsa87KeyID, subtreeInput, verifyCosignature } from './extension.mjs';
import { c2spNameBytes } from './name.mjs';
import { createHash } from 'node:crypto';
import { types as utilTypes } from 'node:util';

// This module selects one editor protocol. There is no legacy wire fallback.
export const SUBTREE_WIRE_PROFILE = 'C2SP-20261007-MLDSA87-v2';
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(typedArrayProto, 'byteLength').get;
const nativeSet = Uint8Array.prototype.set;
const requireValue = (condition, code) => {
  if (!condition) { const error = new Error(code); error.code = code; throw error; }
};
const same = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b);
const nameOK = value => c2spNameBytes(value) !== null;
const maxCheckpointSignatures = 64;
function signatureLineCount(text) {
  let count = 1;
  for (let at = text.indexOf('\n'); at >= 0 && count <= maxCheckpointSignatures; at = text.indexOf('\n', at + 1)) count++;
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
  const hash = Buffer.alloc(32);
  Reflect.apply(nativeSet, hash, [value]);
  return hash;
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

// MTC draft-07 Section 4.4.3, using the SHA-256 Merkle tree fixed by this
// C2SP checkpoint profile. Inputs have already passed the wire parser.
const emptyHash = createHash('sha256').digest();
const joinedHash = (left, right) => createHash('sha256').update(Buffer.concat([Buffer.from([1]), left, right])).digest();
function validSubtreeProof(request, checkpoint) {
  const { start, end, root: nodeHash, proof } = request;
  const { size: n, root: rootHash } = checkpoint;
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

function parseCheckpoint(note, oneSignature) {
  requireValue(typeof note === 'string' && Buffer.byteLength(note) <= 1048576 && !note.includes('\r') && note.endsWith('\n'), 'CHECKPOINT_ENCODING');
  const cut = note.indexOf('\n\n');
  requireValue(cut > 0, 'CHECKPOINT_ENCODING');
  const body = note.slice(0, cut + 1), lines = body.slice(0, -1).split('\n');
  requireValue(lines.length === 3, 'CHECKPOINT_EXTENSIONS_UNSUPPORTED');
  requireValue(nameOK(lines[0]), 'SUBTREE_NAME');
  const size = decimal(lines[1]), root = unbase64(lines[2]);
  requireValue(root.length === 32, 'CHECKPOINT_ROOT');
  const seen = new Set();
  const signatureLines = note.slice(cut + 2, -1);
  if (oneSignature) requireValue(!signatureLines.includes('\n'), 'SUBTREE_ONE_WITNESS');
  else requireValue(signatureLineCount(signatureLines) <= maxCheckpointSignatures, 'CHECKPOINT_SIGNATURE_LIMIT');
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

// This is a structural gate. Applications MUST also verify the log signature
// cryptographically with their externally admitted log key before accepting it.
export function assertCheckpointLogSignature(checkpoint, { name, keyID }) {
  const cp = parseCheckpointEnvelope(checkpoint);
  requireValue(nameOK(name) && !utilTypes.isProxy(keyID) && Buffer.isBuffer(keyID) && utilTypes.isUint8Array(keyID) && Reflect.apply(nativeByteLength, keyID, []) === 4, 'CHECKPOINT_LOG_KEY');
  const admittedID = Buffer.alloc(4);
  Reflect.apply(nativeSet, admittedID, [keyID]);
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
  return `subtree ${q.start} ${q.end}\n${q.root.toString('base64')}\n${q.proof.map(hash => hash.toString('base64') + '\n').join('')}\n${q.checkpoint}`;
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
export function verifySubtreeRequest(text, witness) {
  const request = parseSubtreeRequest(text);
  const checkpoint = verifySubtreeCheckpoint(request.checkpoint, witness);
  requireValue(validSubtreeProof(request, checkpoint), 'SUBTREE_PROOF');
  return request;
}

// Callers verify subtree consistency separately before signing. This validates
// the request's one checkpoint signature under the same selected response key.
export function verifySubtreeCheckpoint(checkpoint, { name, publicKey, at, maxFutureSkew = 30 }) {
  requireValue(Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(maxFutureSkew) && maxFutureSkew >= 0, 'CHECKPOINT_TIME');
  const cp = parseCheckpoint(checkpoint, true);
  requireValue(cp.signatures.length === 1, 'SUBTREE_ONE_WITNESS');
  const selected = cp.signatures[0];
  requireValue(selected.name === name && same(selected.keyID, mlDsa87KeyID(name, publicKey)), 'SUBTREE_WITNESS_KEY');
  requireValue(selected.signature.length === 8 + 4627, 'CHECKPOINT_SIGNATURE');
  const timestamp = selected.signature.readBigUInt64BE(0);
  requireValue(timestamp <= BigInt(at) + BigInt(maxFutureSkew), 'CHECKPOINT_FUTURE');
  requireValue(verifyCosignature({ name, origin: cp.origin, start: 0n, end: cp.size, root: cp.root, timestamp }, selected.signature.subarray(8), publicKey), 'CHECKPOINT_SIGNATURE');
  return cp;
}
export function encodeSubtreeResponse(signature) {
  requireValue(!utilTypes.isProxy(signature) && Buffer.isBuffer(signature) && utilTypes.isUint8Array(signature) && Reflect.apply(nativeByteLength, signature, []) === 4627, 'SUBTREE_SIGNATURE_LENGTH');
  const bytes = Buffer.alloc(4627);
  Reflect.apply(nativeSet, bytes, [signature]);
  return bytes.toString('base64') + '\n';
}
export function parseSubtreeResponse(text) {
  requireValue(typeof text === 'string' && text.length <= 8192 && /^[A-Za-z0-9+/]+={0,2}\n$/.test(text), 'SUBTREE_RESPONSE_ENCODING');
  const signature = unbase64(text.slice(0, -1));
  requireValue(signature.length === 4627, 'SUBTREE_SIGNATURE_LENGTH');
  return signature;
}

// The request and response share one captured admitted witness identity. A
// parsed response alone is only encoded bytes, not an authenticated result.
export function verifySubtreeResponse(requestText, responseText, witness) {
  const { name, publicKey, at, maxFutureSkew } = witness;
  const request = verifySubtreeRequest(requestText, { name, publicKey, at, maxFutureSkew });
  const signature = parseSubtreeResponse(responseText);
  requireValue(verifyCosignature({ name, origin: request.origin, start: request.start,
    end: request.end, root: request.root, timestamp: 0n }, signature, publicKey), 'SUBTREE_SIGNATURE');
  return signature;
}
