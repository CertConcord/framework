import { createPublicKey } from 'node:crypto';
import { types } from 'node:util';
import { requireThat } from './errors.mjs';
import { intrinsicUint8View, nativeUint8Copy } from './native-bytes.mjs';
const b64u = bytes => nativeUint8Copy(bytes).toString('base64url');
const unb64u = (value, expectedBytes, lengthCode) => {
  requireThat(typeof value === 'string', 'COSE_BASE64URL');
  requireThat(value.length === Math.ceil(expectedBytes * 4 / 3), lengthCode);
  requireThat(/^[A-Za-z0-9_-]*$/.test(value), 'COSE_BASE64URL');
  const bytes = Buffer.from(value, 'base64url');
  requireThat(bytes.length === expectedBytes, lengthCode);
  requireThat(b64u(bytes) === value, 'COSE_BASE64URL');
  return bytes;
};

// Bounded reference codec for the selected mdoc CBOR profile.
// Extracted from CertConcord; see NOTICE. No application runtime dependencies.
export class Tag {
  constructor(tag, value) {
    this.tag = tag;
    this.value = value;
  }
}
export const embedded = (value) => new Tag(24, encode(value));
export const DEFAULT_CBOR_MAX_BYTES = 8 * 1024 * 1024;
export const DEFAULT_CBOR_MAX_ITEMS = 100000;
export function boundedCborView(input, maxBytes = DEFAULT_CBOR_MAX_BYTES) {
  requireThat(types.isUint8Array(input), 'CBOR_TYPE');
  const view = intrinsicUint8View(input);
  requireThat(view.byteLength <= maxBytes, 'CBOR_SIZE');
  return view;
}
function head(m, v) {
  let n = BigInt(v);
  requireThat(n >= 0n && n <= 0xffffffffffffffffn, 'CBOR_RANGE');
  if (n < 24n) return Buffer.from([m * 32 + Number(n)]);
  const l = n <= 255n ? 1 : n <= 65535n ? 2 : n <= 0xffffffffn ? 4 : 8,
    b = Buffer.alloc(l + 1);
  b[0] = m * 32 + { 1: 24, 2: 25, 4: 26, 8: 27 }[l];
  for (let i = l; i; i--) {
    b[i] = Number(n & 255n);
    n >>= 8n;
  }
  return b;
}
function encodeValue(v, depth, maxBytes, budget) {
  requireThat(depth < 32, 'CBOR_DEPTH');
  if (budget) {
    requireThat(budget.items > 0, 'CBOR_LIMIT');
    budget.items--;
  }
  const within = length => requireThat(length <= maxBytes, 'CBOR_SIZE');
  if (v === null) { within(1); return Buffer.from([246]); }
  if (typeof v === 'boolean') { within(1); return Buffer.from([v ? 245 : 244]); }
  if (typeof v === 'number') requireThat(Number.isSafeInteger(v), 'CBOR_INTEGER');
  if (typeof v === 'number' || typeof v === 'bigint') {
    const bytes = BigInt(v) >= 0n ? head(0, v) : head(1, -1n - BigInt(v));
    within(bytes.length);
    return bytes;
  }
  if (v instanceof Tag) {
    const prefix = head(6, v.tag);
    within(prefix.length);
    const value = encodeValue(v.value, depth + 1, maxBytes - prefix.length, budget);
    return Buffer.concat([prefix, value], prefix.length + value.length);
  }
  if (types.isUint8Array(v)) {
    const view = intrinsicUint8View(v);
    const length = view.byteLength;
    const prefix = head(2, length);
    within(prefix.length + length);
    return Buffer.concat([prefix, view], prefix.length + length);
  }
  if (typeof v === 'string') {
    const length = Buffer.byteLength(v);
    const prefix = head(3, length);
    within(prefix.length + length);
    const b = Buffer.from(v);
    requireThat(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b) === v, 'CBOR_TEXT');
    return Buffer.concat([prefix, b], prefix.length + b.length);
  }
  if (Array.isArray(v)) {
    const count = v.length;
    requireThat(Number.isSafeInteger(count) && count >= 0, 'CBOR_ARRAY_LENGTH');
    if (budget) requireThat(count <= budget.items, 'CBOR_ITEM_BUDGET');
    const prefix = head(4, count);
    within(prefix.length);
    const parts = [prefix];
    let length = prefix.length;
    for (let i = 0; i < count; i++) {
      const item = encodeValue(v[i], depth + 1, maxBytes - length, budget);
      length += item.length;
      parts.push(item);
    }
    return Buffer.concat(parts, length);
  }
  const nativeMap = types.isMap(v);
  requireThat(nativeMap || (v && [Object.prototype, null].includes(Object.getPrototypeOf(v))), 'CBOR_TYPE');
  const entries = [];
  let keyBytes = 0;
  const entryLimit = budget ? Math.floor(budget.items / 2) : Infinity;
  // For plain records, check the key count before invoking any value getters.
  const keys = nativeMap ? undefined : Reflect.ownKeys(v).filter(key => typeof key === 'string');
  if (keys) {
    let initiallyEnumerable = 0;
    for (const key of keys)
      if (Object.prototype.propertyIsEnumerable.call(v, key)) initiallyEnumerable++;
    requireThat(initiallyEnumerable <= entryLimit, 'CBOR_ITEM_BUDGET');
  }
  const pairs = nativeMap ? v.entries() : (function* () {
    for (const key of keys) {
      if (!Object.prototype.propertyIsEnumerable.call(v, key)) continue;
      requireThat(entries.length < entryLimit, 'CBOR_ITEM_BUDGET');
      yield [key, v[key]];
    }
  })();
  // Capture each key and value before advancing an iterator that reuses its pair.
  for (const pair of pairs) {
    requireThat(entries.length < entryLimit, 'CBOR_ITEM_BUDGET');
    const [k, x] = pair;
    requireThat(typeof k === 'string' || Number.isSafeInteger(k) || typeof k === 'bigint', 'CBOR_MAP_KEY');
    const key = encodeValue(k, depth + 1, maxBytes - keyBytes, budget);
    keyBytes += key.length;
    entries.push([key, x]);
  }
  // RFC 8949 section 4.2.1 core deterministic order, not legacy length-first order.
  entries.sort((a, b) => Buffer.compare(a[0], b[0]));
  for (let i = 1; i < entries.length; i++)
    requireThat(!entries[i - 1][0].equals(entries[i][0]), 'CBOR_DUPLICATE');
  const prefix = head(5, entries.length);
  within(prefix.length + keyBytes);
  const parts = [prefix];
  let length = prefix.length;
  for (const [key, value] of entries) {
    parts.push(key);
    length += key.length;
    const item = encodeValue(value, depth + 1, maxBytes - length, budget);
    length += item.length;
    parts.push(item);
  }
  return Buffer.concat(parts, length);
}
export function encode(v, depth = 0) {
  requireThat(depth < 32, 'CBOR_DEPTH');
  const e = (x) => encode(x, depth + 1);
  if (v === null) return Buffer.from([246]);
  if (typeof v === 'boolean') return Buffer.from([v ? 245 : 244]);
  if (typeof v === 'number') requireThat(Number.isSafeInteger(v), 'CBOR_INTEGER');
  if (typeof v === 'number' || typeof v === 'bigint')
    return BigInt(v) >= 0n ? head(0, v) : head(1, -1n - BigInt(v));
  if (v instanceof Tag) return Buffer.concat([head(6, v.tag), e(v.value)]);
  if (types.isUint8Array(v)) {
    const bytes = intrinsicUint8View(v);
    return Buffer.concat([head(2, bytes.length), bytes]);
  }
  if (typeof v === 'string') {
    const b = Buffer.from(v);
    requireThat(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b) === v, 'CBOR_TEXT');
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(e)]);
  const nativeMap = types.isMap(v);
  requireThat(nativeMap || (v && [Object.prototype, null].includes(Object.getPrototypeOf(v))), 'CBOR_TYPE');
  const entries = [];
  // Capture each key and value before advancing an iterator that reuses its pair.
  for (const [k, x] of nativeMap ? v.entries() : Object.entries(v)) {
    requireThat(typeof k === 'string' || Number.isSafeInteger(k) || typeof k === 'bigint', 'CBOR_MAP_KEY');
    entries.push([e(k), x]);
  }
  // RFC 8949 section 4.2.1 core deterministic order, not legacy length-first order.
  entries.sort((a, b) => Buffer.compare(a[0], b[0]));
  for (let i = 1; i < entries.length; i++)
    requireThat(!entries[i - 1][0].equals(entries[i][0]), 'CBOR_DUPLICATE');
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, x]) => [k, e(x)])]);
}
export function encodeBounded(value, maxBytes = DEFAULT_CBOR_MAX_BYTES) {
  requireThat(Number.isSafeInteger(maxBytes) && maxBytes >= 0, 'CBOR_SIZE');
  return encodeValue(value, 0, maxBytes, { items: DEFAULT_CBOR_MAX_ITEMS });
}
// byteStringKeysAt names the one map, by its path of map keys from the root, that may have byte
// string keys. They stay refused in every other map.
export function decode(
  input,
  { maxBytes = DEFAULT_CBOR_MAX_BYTES, maxItems = 100000, allowTrailing = false, byteStringKeysAt } = {},
) {
  const b = nativeUint8Copy(boundedCborView(input, maxBytes));
  let p = 0,
    items = 0;
  // path is the rest of byteStringKeysAt below this item, or undefined outside it.
  function read(depth, path) {
    requireThat(depth < 32 && ++items <= maxItems && p < b.length, 'CBOR_LIMIT');
    const h = b[p++],
      m = h >> 5,
      ai = h & 31;
    requireThat(ai < 28, 'CBOR_INDEFINITE');
    if (m === 7) {
      requireThat([20, 21, 22].includes(ai), 'CBOR_SIMPLE');
      return ai === 22 ? null : ai === 21;
    }
    let n = BigInt(ai);
    if (ai >= 24) {
      const l = [1, 2, 4, 8][ai - 24];
      requireThat(p + l <= b.length, 'CBOR_TRUNCATED');
      n = 0n;
      for (let i = 0; i < l; i++) n = n * 256n + BigInt(b[p++]);
      requireThat(n >= [24n, 256n, 65536n, 4294967296n][ai - 24], 'CBOR_NONMINIMAL');
    }
    if (m < 2) {
      const v = m === 0 ? n : -1n - n;
      return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(v)
        : v;
    }
    if (m === 6) {
      requireThat(n === 0n || n === 18n || n === 24n, 'CBOR_TAG');
      return new Tag(Number(n), read(depth + 1));
    }
    requireThat(n <= BigInt(maxBytes), 'CBOR_LENGTH');
    const l = Number(n);
    if (m === 2 || m === 3) {
      requireThat(p + l <= b.length, 'CBOR_TRUNCATED');
      const v = b.subarray(p, (p += l));
      if (m === 2) return nativeUint8Copy(v);
      try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(v); }
      catch { requireThat(false, 'CBOR_TEXT'); }
    }
    if (m === 4) {
      requireThat(l <= maxItems - items && l <= b.length - p, 'CBOR_ITEM_BUDGET');
      return Array.from({ length: l }, () => read(depth + 1));
    }
    requireThat(m === 5, 'CBOR_MAJOR');
    requireThat(
      l <= Math.floor((maxItems - items) / 2) && l <= Math.floor((b.length - p) / 2),
      'CBOR_ITEM_BUDGET',
    );
    const map = new Map(),
      seen = new Set();
    for (let i = 0; i < l; i++) {
      const k = read(depth + 1);
      const byteKey = path?.length === 0 && Buffer.isBuffer(k);
      requireThat(byteKey || typeof k === 'string' || Number.isSafeInteger(k) || typeof k === 'bigint', 'CBOR_MAP_KEY');
      const id = byteKey ? 'bytes:' + k.toString('hex') : typeof k + ':' + k;
      requireThat(!seen.has(id), 'CBOR_DUPLICATE');
      seen.add(id);
      map.set(k, read(depth + 1, path?.length && path[0] === k ? path.slice(1) : undefined));
    }
    return map;
  }
  const result = read(0, byteStringKeysAt);
  requireThat(allowTrailing || p === b.length, 'CBOR_TRAILING');
  return allowTrailing ? { value: result, bytesRead: p } : result;
}
export function get(map, key) {
  requireThat(types.isMap(map) && map.has(key), 'CBOR_FIELD_' + key);
  return map.get(key);
}
export function unembed(value) {
  requireThat(
    value instanceof Tag && value.tag === 24 && Buffer.isBuffer(value.value),
    'CBOR_EMBEDDED',
  );
  return decode(value.value);
}
export function coseKey(jwk) {
  return coseKeyForType(jwk, jwk?.kty);
}

export function coseKeyForType(jwk, kty) {
  requireThat(jwk !== null && jwk !== undefined, 'COSE_KEY');
  if (kty === 'AKP') {
    const name = jwk.alg;
    const algorithm = name === 'ML-DSA-65' ? -49 : name === 'ML-DSA-87' ? -50 : undefined;
    requireThat(algorithm, 'COSE_KEY');
    const pub = unb64u(jwk.pub, algorithm === -49 ? 1952 : 2592, 'COSE_KEY');
    requireThat(!jwk.priv &&
      Object.keys(jwk).every(key => ['kty', 'alg', 'pub'].includes(key)), 'COSE_KEY');
    let publicKey;
    try { publicKey = createPublicKey({ key: { kty: 'AKP', alg: name, pub: b64u(pub) }, format: 'jwk' }); }
    catch { requireThat(false, 'COSE_KEY'); }
    requireThat(publicKey.asymmetricKeyType === name.toLowerCase(), 'COSE_KEY');
    return new Map([[1, 7], [3, algorithm], [-1, pub]]);
  }
  requireThat(kty === 'EC' && jwk.crv === 'P-256' && !jwk.d, 'COSE_KEY');
  const x = unb64u(jwk.x, 32, 'COSE_POINT'),
    y = unb64u(jwk.y, 32, 'COSE_POINT');
  // Validate the captured coordinates, not a second read of the caller's JWK.
  try { createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) }, format: 'jwk' }); }
  catch { requireThat(false, 'COSE_POINT'); }
  return new Map([
    [1, 2],
    [-1, 1],
    [-2, x],
    [-3, y],
  ]);
}
export function coseJWK(key) {
  if (get(key, 1) === 7) {
    const algorithm = get(key, 3);
    const name = algorithm === -49 ? 'ML-DSA-65' : algorithm === -50 ? 'ML-DSA-87' : undefined;
    const pub = get(key, -1);
    requireThat(name && key.size === 3 && types.isUint8Array(pub) && !key.has(-2), 'COSE_KEY');
    const jwk = { kty: 'AKP', alg: name, pub: nativeUint8Copy(pub).toString('base64url') };
    coseKey(jwk);
    return jwk;
  }
  requireThat(get(key, 1) === 2 && get(key, -1) === 1 && !key.has(-4), 'COSE_KEY');
  const x = get(key, -2), y = get(key, -3);
  requireThat(types.isUint8Array(x) && types.isUint8Array(y), 'COSE_KEY');
  const jwk = { kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) };
  coseKey(jwk);
  return jwk;
}
