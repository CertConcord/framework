import * as crypto from 'node:crypto';
import { hasSmallOrderPoint } from './ed25519-order.mjs';
import {
  CLASSICAL_OUTPUT_UNSUPPORTED,
  CLASSICAL_EXCEPTION_UNKNOWN,
  classicalExceptionKnown,
  classicalExceptionCovers,
} from './classical-exceptions.mjs';

export class ProtocolError extends Error {
  constructor(code, detail = code) {
    super(detail);
    this.name = 'ProtocolError';
    this.code = code;
  }
}
export function requireThat(condition, code) {
  if (!condition) throw new ProtocolError(code);
}
/**
 * Runs `record`, which notes in the journal how a call failed, and returns `error`, the failure of
 * that call. When `record` fails as well, `error` stays the one to report: the reservation remains,
 * and an operation without a recorded outcome is never dispatched again.
 */
export function afterFailure(error, record) {
  try {
    record();
  } catch {
    /* The reservation of the operation remains. */
  }
  return error;
}
// CertConcord rule for its own signed status controls (authority, certificate and
// organization delegation status): nextUpdate - publishedAt is at most seven days.
export const STATUS_MAX_LIFETIME = 604800;
export const statusLifetimeAdmitted = (publishedAt, nextUpdate) =>
  nextUpdate - publishedAt <= STATUS_MAX_LIFETIME;
export const bytes = (value) => Buffer.from(value);
export const random = (size = 32) => crypto.randomBytes(size);
export const sha256 = (value) => crypto.createHash('sha256').update(value).digest();
export const sha512 = (value) => crypto.createHash('sha512').update(value).digest();
export const b64u = (value) => Buffer.from(value).toString('base64url');
export function unb64u(value) {
  requireThat(typeof value === 'string' && /^[A-Za-z0-9_-]*$/.test(value), 'BAD_BASE64URL');
  const result = Buffer.from(value, 'base64url');
  requireThat(b64u(result) === value, 'NONCANONICAL_BASE64URL');
  return result;
}
export const equal = (a, b) =>
  Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === b.length && crypto.timingSafeEqual(a, b);
export const now = () => Math.floor(Date.now() / 1000);
export function fields(value, required, optional = []) {
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value), 'EXPECTED_MAP');
  requireThat(
    required.every((k) => Object.hasOwn(value, k)),
    'MISSING_FIELD',
  );
  requireThat(
    Object.keys(value).every((k) => [...required, ...optional].includes(k)),
    'UNKNOWN_FIELD',
  );
  return value;
}

// RFC 8949 section 4.2.1: encoded-key bytewise order, NOT length-first order.
function head(major, n) {
  n = BigInt(n);
  requireThat(n >= 0n && n <= 0xffffffffffffffffn, 'INTEGER_RANGE');
  if (n < 24n) return Buffer.from([(major << 5) | Number(n)]);
  const len = n <= 255n ? 1 : n <= 65535n ? 2 : n <= 0xffffffffn ? 4 : 8;
  const out = Buffer.alloc(1 + len);
  out[0] = (major << 5) | { 1: 24, 2: 25, 4: 26, 8: 27 }[len];
  for (let i = len; i > 0; i--) {
    out[i] = Number(n & 255n);
    n >>= 8n;
  }
  return out;
}
const LONG_MARK_RUN = /\p{M}{31}/u;
// Two neighbours that normalization changes on their own are changed in the whole text too, so
// marks that are out of order are found pair by pair.
export function isNFC(text) {
  if (LONG_MARK_RUN.test(text)) {
    let before = '';
    for (const char of text) {
      const pair = before + char;
      if (before >= '\u0300' && char >= '\u0300' && pair !== pair.normalize('NFC')) return false;
      before = char;
    }
  }
  return text === text.normalize('NFC');
}
export function dcbor(value, depth = 0) {
  requireThat(depth <= 32, 'DEPTH_LIMIT');
  if (value === null) return Buffer.from([0xf6]);
  if (typeof value === 'boolean') return Buffer.from([value ? 0xf5 : 0xf4]);
  if (typeof value === 'number') requireThat(Number.isSafeInteger(value), 'NONINTEGER');
  if (typeof value === 'number' || typeof value === 'bigint') {
    const n = BigInt(value);
    return n >= 0n ? head(0, n) : head(1, -1n - n);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array)
    return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') {
    requireThat(
      isNFC(value) &&
        !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(value),
      'NONCANONICAL_TEXT',
    );
    const b = Buffer.from(value);
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Array.isArray(value))
    return Buffer.concat([head(4, value.length), ...value.map((v) => dcbor(v, depth + 1))]);
  requireThat(
    (value && Object.getPrototypeOf(value) === Object.prototype) ||
      (value && Object.getPrototypeOf(value) === null),
    'UNSUPPORTED_TYPE',
  );
  const entries = Object.entries(value)
    .map(([k, v]) => {
      requireThat(/^[\x20-\x7E]+$/.test(k), 'NONASCII_KEY');
      return [dcbor(k), dcbor(v, depth + 1)];
    })
    .sort((a, b) => Buffer.compare(a[0], b[0]));
  return Buffer.concat([head(5, entries.length), ...entries.flat()]);
}
export function decodeCBOR(input, { maxBytes = 16 * 1024 * 1024, maxItems = 100000 } = {}) {
  const b = bytes(input);
  requireThat(b.length <= maxBytes, 'SIZE_LIMIT');
  let p = 0,
    items = 0;
  function read(depth) {
    requireThat(depth <= 32 && ++items <= maxItems && p < b.length, 'CBOR_LIMIT_OR_TRUNCATION');
    const h = b[p++],
      major = h >> 5,
      ai = h & 31;
    if (major === 7) {
      requireThat([20, 21, 22].includes(ai), 'CBOR_SIMPLE');
      return ai === 22 ? null : ai === 21;
    }
    requireThat(major < 6 && ai < 28, 'CBOR_TAG_OR_INDEFINITE');
    let n = BigInt(ai);
    if (ai >= 24) {
      const width = [1, 2, 4, 8][ai - 24];
      requireThat(p + width <= b.length, 'CBOR_TRUNCATED');
      n = 0n;
      for (let i = 0; i < width; i++) n = (n << 8n) | BigInt(b[p++]);
      requireThat(n >= [24n, 256n, 65536n, 4294967296n][ai - 24], 'CBOR_NONMINIMAL');
    }
    if (major < 2) {
      const v = major === 0 ? n : -1n - n;
      return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(v)
        : v;
    }
    requireThat(n <= BigInt(maxBytes), 'CBOR_LENGTH_LIMIT');
    const size = Number(n);
    if (major === 2 || major === 3) {
      requireThat(p + size <= b.length, 'CBOR_TRUNCATED');
      const v = b.subarray(p, (p += size));
      if (major === 2) return Buffer.from(v);
      try {
        return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(v);
      } catch {
        requireThat(false, 'CBOR_TEXT');
      }
    }
    if (major === 4) {
      requireThat(size <= maxItems - items && size <= b.length - p, 'CBOR_ITEM_BUDGET');
      return Array.from({ length: size }, () => read(depth + 1));
    }
    requireThat(
      size <= Math.floor((maxItems - items) / 2) && size <= Math.floor((b.length - p) / 2),
      'CBOR_ITEM_BUDGET',
    );
    const out = Object.create(null);
    let previous;
    for (let i = 0; i < size; i++) {
      const start = p,
        key = read(depth + 1),
        encoded = b.subarray(start, p);
      requireThat(
        typeof key === 'string' &&
          !Object.hasOwn(out, key) &&
          (!previous || Buffer.compare(previous, encoded) < 0),
        'CBOR_MAP_ORDER_OR_DUPLICATE',
      );
      previous = encoded;
      out[key] = read(depth + 1);
    }
    return out;
  }
  const result = read(0);
  requireThat(p === b.length && equal(dcbor(result), b), 'NONCANONICAL_CBOR');
  return result;
}
/** Encode a record for storage. What decodeCBOR refuses to read back is refused here. */
export function storedCBOR(value, code = 'STATE_LIMIT') {
  const encoded = dcbor(value);
  try {
    decodeCBOR(encoded);
  } catch {
    throw new ProtocolError(code);
  }
  return encoded;
}
/** The size limit of decodeCBOR in bytes for the stored result of an operation. */
export const requireStoredResult = (result) =>
  requireThat(Buffer.byteLength(result) <= 16 * 1024 * 1024, 'STATE_LIMIT');
export const D = (label, value) => dcbor(['CertConcord', 3, label, value]);
export const H = (label, value) => sha512(D(label, value));

export const der = (tag, value) => {
  value = bytes(value);
  let length;
  if (value.length < 128) length = Buffer.from([value.length]);
  else {
    let hex = value.length.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    const l = Buffer.from(hex, 'hex');
    length = Buffer.concat([Buffer.from([128 | l.length]), l]);
  }
  return Buffer.concat([Buffer.from([tag]), length, value]);
};
export const seq = (...items) => der(0x30, Buffer.concat(items));
export const set = (...items) => der(0x31, Buffer.concat([...items].sort(Buffer.compare)));
export const octet = (value) => der(4, value);
export const bit = (value) => der(3, Buffer.concat([Buffer.from([0]), value]));
export function integer(value) {
  let n = BigInt(value);
  requireThat(n >= 0n, 'NEGATIVE_INTEGER');
  let h = n.toString(16);
  if (h.length % 2) h = '0' + h;
  let b = Buffer.from(h, 'hex');
  if (b[0] & 128) b = Buffer.concat([Buffer.from([0]), b]);
  return der(2, b);
}
export function base128(n) {
  n = BigInt(n);
  requireThat(n >= 0n, 'NEGATIVE_ARC');
  const a = [Number(n & 127n)];
  while ((n >>= 7n) > 0n) a.unshift(Number(n & 127n) | 128);
  return Buffer.from(a);
}
export function oid(value, relative = false) {
  const a = value.split('.').map(BigInt);
  requireThat(a.length >= (relative ? 1 : 2) && a.every((n) => n >= 0n), 'BAD_OID');
  if (!relative) {
    requireThat(a[0] <= 2n && (a[0] === 2n || a[1] < 40n), 'BAD_OID');
    a.splice(0, 2, a[0] * 40n + a[1]);
  }
  return der(relative ? 13 : 6, Buffer.concat(a.map(base128)));
}
// The content octets of an INTEGER or ENUMERATED under X.690 section 8.3.2.
const minimalInteger = (value) =>
  value.length > 0 &&
  !(
    value.length > 1 &&
    ((value[0] === 0 && !(value[1] & 128)) || (value[0] === 255 && value[1] & 128))
  );
export function parseDER(input) {
  const b = bytes(input);
  requireThat(b.length <= 16 * 1024 * 1024, 'SIZE_LIMIT');
  let p = 0,
    count = 0;
  function read(end, depth) {
    requireThat(depth <= 32 && ++count <= 100000 && p + 2 <= end, 'DER_LIMIT_OR_TRUNCATION');
    const start = p,
      tag = b[p++];
    requireThat((tag & 31) !== 31, 'DER_HIGH_TAG');
    let n = b[p++];
    if (n & 128) {
      const w = n & 127;
      requireThat(w > 0 && w <= 4 && p + w <= end && b[p] !== 0, 'DER_LENGTH');
      n = 0;
      for (let i = 0; i < w; i++) n = n * 256 + b[p++];
      requireThat(n >= 128, 'DER_NONMINIMAL');
    }
    const body = p,
      stop = p + n;
    requireThat(stop <= end, 'DER_TRUNCATED');
    let children;
    if (tag & 32) {
      children = [];
      while (p < stop) children.push(read(stop, depth + 1));
    } else p = stop;
    const value = b.subarray(body, stop);
    // ASN.1 time text is ASCII. Check the original bytes before any string
    // conversion, since Buffer's legacy ASCII decoder clears the high bit.
    if (tag === 23 || tag === 24)
      requireThat(
        value.every((byte) => byte < 128),
        'DER_TIME_CHARACTER',
      );
    if (tag === 2) {
      requireThat(minimalInteger(value), 'DER_INTEGER');
    }
    if (tag === 0x31)
      for (let i = 1; i < children.length; i++)
        requireThat(Buffer.compare(children[i - 1].raw, children[i].raw) <= 0, 'DER_SET_ORDER');
    return { tag, value, children, raw: b.subarray(start, stop) };
  }
  const out = read(b.length, 0);
  requireThat(p === b.length, 'DER_TRAILING');
  return out;
}
// OBJECT IDENTIFIER text. A RELATIVE-OID (tag 13) with the same arcs has a different type and is
// refused, so a dotted-text comparison cannot accept one in place of the other.
export function oidText(node) {
  requireThat(node?.tag === 6, 'EXPECTED_OID');
  return arcText(node);
}
// RELATIVE-OID text, only where a schema names that type (TrustAnchorID).
export function relativeOidText(node) {
  requireThat(node?.tag === 13, 'EXPECTED_RELATIVE_OID');
  return arcText(node);
}
// Decimal text of a number takes more than linear time, and an algorithm identifier is read before
// any signature. An arc of more than 256 bits is therefore written as 0x and hexadecimal digits. A
// TrustAnchorID has at most 32 octets and stays decimal: its text is a part of what a cosigner signs.
const arcDigits = (arc) => (arc >> 256n === 0n ? arc.toString(10) : `0x${arc.toString(16)}`);
function arcText(node) {
  const a = [],
    { value } = node;
  let start = 0;
  for (let i = 0; i < value.length; i++) {
    requireThat(i !== start || value[i] !== 128, 'OID_NONMINIMAL');
    if (value[i] & 128) continue;
    a.push(arcValue(value, start, i + 1));
    start = i + 1;
  }
  requireThat(start === value.length && a.length > 0, 'BAD_OID');
  if (node.tag === 6) {
    const first = a.shift();
    a.unshift(
      first < 40n ? 0n : first < 80n ? 1n : 2n,
      first < 40n ? first : first < 80n ? first - 40n : first - 80n,
    );
  }
  return a.map(arcDigits).join('.');
}
// The length of a number is the sender's choice, before any signature is checked. A BigInt that grows
// by one octet at a time takes quadratic time, and one conversion does not.
const unsigned = (bytes) => BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`);
// The seven low bits of each octet, the most significant first.
function arcValue(value, start, end) {
  if (end - start === 1) return BigInt(value[start]);
  const octets = Buffer.alloc(Math.ceil(((end - start) * 7) / 8));
  let at = octets.length,
    bits = 0,
    count = 0;
  for (let i = end - 1; i >= start; i--) {
    bits |= (value[i] & 127) << count;
    count += 7;
    if (count < 8) continue;
    octets[--at] = bits & 255;
    bits >>= 8;
    count -= 8;
  }
  if (count) octets[--at] = bits;
  return unsigned(octets);
}
export const intValue = (node) => {
  requireThat(node.tag === 2 && !(node.value[0] & 128), 'EXPECTED_UINT');
  return unsigned(node.value);
};
export const ALG = Object.freeze({
  'ml-dsa-65': { oid: '2.16.840.1.101.3.4.3.18', hash: null, signatureLength: 3309 },
  'ml-dsa-87': { oid: '2.16.840.1.101.3.4.3.19', hash: null, signatureLength: 4627 },
  ec: { oid: '1.2.840.10045.4.3.2', hash: 'sha256' },
  ed25519: { oid: '1.3.101.112', hash: null },
  'ml-kem-768': { oid: '2.16.840.1.101.3.4.4.2' },
  'ml-kem-1024': { oid: '2.16.840.1.101.3.4.4.3' },
});
// Classical output gate. A classical key is generated, or used to sign or encrypt, only under a
// named exception from classical-exceptions.mjs that covers the primitive; otherwise the call
// fails with CLASSICAL_OUTPUT_UNSUPPORTED. The exception is named when the key is generated or
// bound, or passed explicitly by the caller. Verification is never gated.
const classicalBindings = new WeakMap();
export const isClassicalKey = (key) =>
  typeof key?.asymmetricKeyType === 'string' &&
  !/^(ml-dsa-|ml-kem-|slh-dsa-)/.test(key.asymmetricKeyType);
function requireClassicalException(id) {
  requireThat(classicalExceptionKnown(id), CLASSICAL_EXCEPTION_UNKNOWN);
  return id;
}
/** Binds a classical key object to a named exception; a key is bound to at most one. */
export function bindClassicalException(key, id) {
  requireClassicalException(id);
  requireThat(isClassicalKey(key), 'CLASSICAL_KEY_REQUIRED');
  const bound = classicalBindings.get(key);
  requireThat(bound === undefined || bound === id, CLASSICAL_OUTPUT_UNSUPPORTED);
  classicalBindings.set(key, id);
  return key;
}
/** The named exception a classical key object is bound to, if any. */
export const classicalExceptionOf = (key) => classicalBindings.get(key);
/**
 * Refuses classical output through `primitive` unless the named exception given by the caller,
 * or the one the key is bound to, covers it. Returns the exception, or undefined for a
 * post-quantum key. A key that is not a key object is refused.
 */
export function requireClassicalOutput(key, primitive, exception) {
  requireThat(typeof key?.asymmetricKeyType === 'string', CLASSICAL_OUTPUT_UNSUPPORTED);
  if (!isClassicalKey(key)) return undefined;
  if (exception !== undefined) requireClassicalException(exception);
  const bound = classicalBindings.get(key),
    id = exception ?? bound;
  requireThat(
    id !== undefined &&
      (bound === undefined || bound === id) &&
      classicalExceptionCovers(id, primitive),
    CLASSICAL_OUTPUT_UNSUPPORTED,
  );
  return id;
}
/** Refuses a classical operation that has no key object of its own (for example an ephemeral key). */
export function requireClassicalPrimitive(primitive, exception) {
  if (exception !== undefined) requireClassicalException(exception);
  requireThat(classicalExceptionCovers(exception, primitive), CLASSICAL_OUTPUT_UNSUPPORTED);
  return exception;
}
export function generate(algorithm = 'ml-dsa-65', { classicalException } = {}) {
  requireThat(Object.hasOwn(ALG, algorithm), 'UNSUPPORTED_ALGORITHM');
  const classical = algorithm === 'ec' || algorithm === 'ed25519';
  if (classical) requireClassicalPrimitive('core.generate', classicalException);
  const pair = crypto.generateKeyPairSync(
    algorithm,
    algorithm === 'ec' ? { namedCurve: 'P-256' } : {},
  );
  if (classical) {
    classicalBindings.set(pair.privateKey, classicalException);
    classicalBindings.set(pair.publicKey, classicalException);
  }
  return pair;
}
export const spki = (publicKey) => publicKey.export({ type: 'spki', format: 'der' });
export const keyID = (publicKey) => sha512(spki(publicKey));
export function sign(data, key, { primitive = 'core.sign', classicalException } = {}) {
  const a = ALG[key?.asymmetricKeyType];
  requireThat(a && Object.hasOwn(a, 'hash'), 'NOT_SIGNING_KEY');
  requireClassicalOutput(key, primitive, classicalException);
  return crypto.sign(a.hash, data, key);
}
export function verify(data, signature, key) {
  const a = ALG[key.asymmetricKeyType];
  requireThat(a && Object.hasOwn(a, 'hash'), 'NOT_SIGNING_KEY');
  return !hasSmallOrderPoint(key, signature) && crypto.verify(a.hash, data, key, signature);
}
export const hkdf = (secret, salt, info, len = 32) =>
  Buffer.from(crypto.hkdfSync('sha256', secret, salt, info, len));
export const mac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
export function seal(key, plaintext, aad = Buffer.alloc(0), nonce = random(12)) {
  requireThat([16, 32].includes(key.length) && nonce.length === 12, 'AEAD_PARAMETERS');
  const c = crypto.createCipheriv(`aes-${key.length * 8}-gcm`, key, nonce);
  c.setAAD(aad);
  const ciphertext = Buffer.concat([c.update(plaintext), c.final()]);
  return { nonce, ciphertext, tag: c.getAuthTag() };
}
export function open(key, value, aad = Buffer.alloc(0)) {
  requireThat(
    [16, 32].includes(key.length) && value.nonce.length === 12 && value.tag.length === 16,
    'AEAD_PARAMETERS',
  );
  const c = crypto.createDecipheriv(`aes-${key.length * 8}-gcm`, key, value.nonce);
  c.setAAD(aad);
  c.setAuthTag(value.tag);
  let p;
  try {
    p = c.update(value.ciphertext);
    const tail = c.final();
    return Buffer.concat([p, tail]);
  } catch {
    p?.fill(0);
    throw new ProtocolError('AEAD_AUTHENTICATION');
  }
}
export function wrapAES(key, plaintext, padded = false) {
  requireThat(
    key.length === 32 &&
      plaintext.length > 0 &&
      (padded || (plaintext.length >= 16 && plaintext.length % 8 === 0)),
    'KW_PARAMETERS',
  );
  const iv = padded ? Buffer.from('a65959a6', 'hex') : Buffer.alloc(8, 0xa6);
  const c = crypto.createCipheriv(padded ? 'id-aes256-wrap-pad' : 'id-aes256-wrap', key, iv);
  return Buffer.concat([c.update(plaintext), c.final()]);
}
export function unwrapAES(key, ciphertext, padded = false) {
  requireThat(
    key.length === 32 && ciphertext.length >= 16 && ciphertext.length % 8 === 0,
    'KW_PARAMETERS',
  );
  try {
    const c = crypto.createDecipheriv(
      padded ? 'id-aes256-wrap-pad' : 'id-aes256-wrap',
      key,
      padded ? Buffer.from('a65959a6', 'hex') : Buffer.alloc(8, 0xa6),
    );
    return Buffer.concat([c.update(ciphertext), c.final()]);
  } catch {
    throw new ProtocolError('KW_AUTHENTICATION');
  }
}
export const encapsulate = (publicKey) => crypto.encapsulate(publicKey);
export const decapsulate = (privateKey, ciphertext) => crypto.decapsulate(privateKey, ciphertext);
// The octets of one coordinate on the curves P-256, P-384, P-521 and secp256k1.
const coordinateOctets = new Map([
  ['1.2.840.10045.3.1.7', 32],
  ['1.3.132.0.34', 48],
  ['1.3.132.0.35', 66],
  ['1.3.132.0.10', 32],
]);
// RFC 5480 section 2.2: the point of an EC key has the compressed or the uncompressed form. The point
// at infinity has neither, and native import accepts it, so the octets are checked here. So is the
// number of unused bits of the BIT STRING, which is zero. Native import checks the length on other
// curves and that the point is on the curve.
function requirePointForm(spki, code) {
  const [algorithm, key] = spki?.children ?? [],
    [id, curve] = algorithm?.children ?? [];
  if (id?.tag !== 6 || oidText(id) !== '1.2.840.10045.2.1') return;
  requireThat(key?.tag === 3 && key.value[0] === 0, code);
  const point = key.value.subarray(1),
    coordinates = { 2: 1, 3: 1, 4: 2 }[point[0]],
    octets = curve?.tag === 6 ? coordinateOctets.get(oidText(curve)) : undefined;
  requireThat(
    coordinates && (octets ? point.length === 1 + coordinates * octets : point.length > 1),
    code,
  );
}
// The algorithms whose key native import reads as an RSA key: rsaEncryption (RFC 3279 section 2.3.1),
// id-RSASSA-PSS (RFC 4055 section 3.1) and rsa of X.500.
const rsaEncryption = '1.2.840.113549.1.1.1',
  rsaAlgorithms = new Set([rsaEncryption, '1.2.840.113549.1.1.10', '2.5.8.1.1']);
// RFC 8017 appendix A.1.1: the key is one RSAPublicKey, the modulus and the public exponent. Native
// import accepts a modulus of zero, any exponent, unused bits and bytes after the key, so all of it
// is checked here. The exponent is odd, at least 3 and less than the modulus, as section 3.1 of
// RFC 8017 requires. Without `usable` only the encoding is checked. Returns whether this is an RSA key.
function requireRSAForm(spki, code, usable = true) {
  const [algorithm, key] = spki?.children ?? [],
    [id, parameters] = algorithm?.children ?? [],
    name = id?.tag === 6 ? oidText(id) : undefined;
  if (!rsaAlgorithms.has(name)) return false;
  requireThat(key?.tag === 3 && key.value[0] === 0, code);
  // Native import reads the parameters of an RSASSA-PSS key and ignores the others.
  requireThat(
    name !== rsaEncryption || !parameters || (parameters.tag === 5 && !parameters.value.length),
    code,
  );
  let modulus, exponent;
  try {
    const { tag, children } = parseDER(key.value.subarray(1));
    requireThat(tag === 0x30 && children.length === 2, code);
    [modulus, exponent] = children.map(intValue);
  } catch {
    throw new ProtocolError(code);
  }
  requireThat(!usable || (exponent >= 3n && exponent % 2n === 1n && exponent < modulus), code);
  return true;
}
/** Refuse a key that native import reads as an RSA key when requireRSAForm did not know its algorithm. */
function requireKnownRSA(key, checked, code) {
  requireThat(checked || !['rsa', 'rsa-pss'].includes(key.asymmetricKeyType), code);
  return key;
}
export const compositeSignatureAlgorithms = new Set(
  Array.from({ length: 18 }, (_, index) => `1.3.6.1.5.5.7.6.${37 + index}`),
);

export class PublicKeyAlgorithmError extends ProtocolError {
  constructor(certificate = false) {
    super(
      certificate ? 'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED' : 'PUBLIC_KEY_ALGORITHM_UNSUPPORTED',
    );
    this.overall = 'UNSUPPORTED';
    this.dimension = 'integrity';
  }
}

const ecPublicKey = '1.2.840.10045.2.1';
const namedCurves = new Set([
  ...Array.from({ length: 7 }, (_, i) => `1.2.840.10045.3.1.${i + 1}`),
  ...[1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 16, 17, 18, 19, 20].map((n) => `1.2.840.10045.3.0.${n}`),
  ...[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 16, 17, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 36, 37, 38, 39,
  ].map((n) => `1.3.132.0.${n}`),
  ...Array.from({ length: 14 }, (_, i) => `1.3.36.3.3.2.8.1.1.${i + 1}`),
  '1.2.156.10197.1.301',
  ...[1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].map((n) => `2.23.43.1.4.${n}`),
]);
const keyAlgorithms = new Set([
  ...rsaAlgorithms,
  ecPublicKey,
  '1.2.840.10040.4.1',
  '1.2.840.10046.2.1',
  '1.2.840.113549.1.3.1',
  '1.3.101.110',
  '1.3.101.111',
  '1.3.101.112',
  '1.3.101.113',
  ...Array.from({ length: 15 }, (_, i) => `2.16.840.1.101.3.4.3.${i + 17}`),
  ...Array.from({ length: 3 }, (_, i) => `2.16.840.1.101.3.4.4.${i + 1}`),
]);

// X.690 for the parameters of an unknown algorithm: every other reader of them stops at the identifier.
function wellFormedDER({ tag, value, children }) {
  if (tag < 0x40) {
    const number = tag & 31;
    // EXTERNAL, EMBEDDED PDV, SEQUENCE, SET and CHARACTER STRING are constructed, and no other type is.
    if (number === 0 || [8, 11, 16, 17, 29].includes(number) !== Boolean(children)) return false;
    if (tag === 1 && !(value.length === 1 && [0, 255].includes(value[0]))) return false;
    if (tag === 3 && !wellFormedBits(value)) return false;
    if (tag === 5 && value.length) return false;
    if (tag === 10 && !minimalInteger(value)) return false;
    if (tag === 6 || tag === 13)
      try {
        arcText({ tag, value });
      } catch {
        return false;
      }
  }
  return (children ?? []).every(wellFormedDER);
}
const wellFormedBits = (value) =>
  value.length > 0 &&
  value[0] <= 7 &&
  (value.length > 1 || value[0] === 0) &&
  (value.at(-1) & ((1 << value[0]) - 1)) === 0;

function keyAlgorithm(spki, code) {
  const [algorithm, key] = spki.children ?? [];
  requireThat(
    spki.tag === 0x30 &&
      spki.children.length === 2 &&
      algorithm.tag === 0x30 &&
      [1, 2].includes(algorithm.children.length) &&
      algorithm.children[0].tag === 6 &&
      key.tag === 3 &&
      key.value.length > 0,
    code,
  );
  const [identifier, parameters] = algorithm.children;
  let id, parameterOID;
  try {
    id = oidText(identifier);
    if (parameters?.tag === 6) parameterOID = oidText(parameters);
  } catch {
    throw new ProtocolError(code);
  }
  requireThat(parameters?.tag !== 5 || parameters.value.length === 0, code);
  if (id === ecPublicKey) requireThat(parameterOID !== undefined || parameters?.tag === 0x30, code);
  if (compositeSignatureAlgorithms.has(id))
    requireThat(!parameters && key.value.length > 1 && key.value[0] === 0, code);
  const known =
    keyAlgorithms.has(id) &&
    (id !== ecPublicKey || parameterOID === undefined || namedCurves.has(parameterOID));
  // The key of every known algorithm is a whole number of octets. For another one DER is all that is known.
  requireThat(
    known
      ? key.value[0] === 0
      : wellFormedBits(key.value) && (!parameters || wellFormedDER(parameters)),
    code,
  );
  return { composite: compositeSignatureAlgorithms.has(id), known };
}

function importSPKI(value, code, usable) {
  let spki;
  try {
    spki = parseDER(value);
  } catch {
    throw new ProtocolError(code);
  }
  const algorithm = keyAlgorithm(spki, code);
  const unsupported = () => new PublicKeyAlgorithmError(code === 'CERTIFICATE_SPKI');
  if (algorithm.composite) throw unsupported();
  requirePointForm(spki, code);
  const checked = requireRSAForm(spki, code, usable);
  let key;
  try {
    key = crypto.createPublicKey({ key: value, type: 'spki', format: 'der' });
  } catch {
    throw algorithm.known ? new ProtocolError(code) : unsupported();
  }
  return requireKnownRSA(key, checked, code);
}
/** Import exactly one DER SubjectPublicKeyInfo. Encoding errors use the supplied code. */
export const publicFromDER = (value, code = 'PUBLIC_KEY_ENCODING') => importSPKI(value, code, true);
/**
 * Import the key of a configured record that is only compared with a key that publicFromDER has read.
 * An RSA key with a modulus of zero or an unusable exponent equals none of those, so its record has no
 * effect and does not make the others unusable. Its encoding is checked, because native import would
 * read another encoding of a usable key as that key. A key that verifies a signature is read with
 * publicFromDER.
 */
export const publicForComparison = (value) => importSPKI(value, 'PUBLIC_KEY_ENCODING', false);
/** Import one public JWK. Its two coordinates cannot name the point at infinity. */
export const publicFromJWK = (key) => crypto.createPublicKey({ key, format: 'jwk' });
class Certificate extends crypto.X509Certificate {
  get publicKey() {
    const fields = parseDER(this.raw).children[0].children,
      spki = fields[fields[0].tag === 0xa0 ? 6 : 5];
    return importSPKI(spki.raw, 'CERTIFICATE_SPKI', true);
  }
  /** The key without the checks of its form, only to find the root whose key verifies a signature. */
  get uncheckedKey() {
    return super.publicKey;
  }
}
/**
 * An X509Certificate that checks the form of an EC or RSA key when the key is read, as publicFromDER does.
 * Refuses input beyond the one DER certificate. Other encoding checks run when its key is read.
 */
export const certificateFromDER = (raw) => {
  const certificate = new Certificate(raw);
  requireThat(equal(certificate.raw, Buffer.from(raw)), 'CERTIFICATE_STRUCTURE');
  return certificate;
};
