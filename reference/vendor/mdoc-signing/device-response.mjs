import { refuseGrantSelection, SIGNING_DOCTYPE } from './base.mjs';
import { boundedCborView, DEFAULT_CBOR_MAX_ITEMS, encode } from './cbor.mjs';
import { requireThat } from './errors.mjs';
import { isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';

const FORM = 'MDOC_DEVICE_RESPONSE', TEXT = 3, ARRAY = 4, MAP = 5, BREAK = 0xff;

// Walks CBOR without building values. `skip` admits every well-formed item, also the tags, floats and indefinite
// lengths that the general decoder refuses. The readers of the outer layers take definite lengths and shortest
// forms only.
function walk(bytes) {
  let position = 0, items = 0;
  // With `expected`, the item has this major type, a definite length and the shortest form.
  function head(expected) {
    requireThat(++items <= DEFAULT_CBOR_MAX_ITEMS, 'CBOR_LIMIT');
    requireThat(position < bytes.length, 'CBOR_TRUNCATED');
    const first = bytes[position++], major = first >> 5, info = first & 31;
    requireThat(expected === undefined || major === expected, FORM);
    const indefinite = info === 31 && expected === undefined && major > 1 && major !== 6;
    requireThat(info < 28 || indefinite, 'CBOR_INDEFINITE');
    if (indefinite) return { major, indefinite };
    if (info < 24) return { major, value: BigInt(info) };
    const size = 1 << (info - 24);
    let value = 0n;
    for (const byte of take(BigInt(size))) value = value << 8n | BigInt(byte);
    requireThat(expected === undefined || value >= [24n, 1n << 8n, 1n << 16n, 1n << 32n][info - 24], 'CBOR_NONMINIMAL');
    // The one-byte form of a simple value starts at 32.
    requireThat(major !== 7 || size > 1 || value >= 32n, 'CBOR_SIMPLE');
    return { major, value };
  }
  function take(length) {
    requireThat(length <= BigInt(bytes.length - position), 'CBOR_TRUNCATED');
    return bytes.subarray(position, position += Number(length));
  }
  function atBreak() {
    requireThat(position < bytes.length, 'CBOR_TRUNCATED');
    if (bytes[position] !== BREAK) return false;
    position++;
    return true;
  }
  function skip(depth) {
    requireThat(depth < 32, 'CBOR_LIMIT');
    const { major, value, indefinite } = head();
    if (major === 6) return skip(depth + 1);
    if (major === 7) return requireThat(!indefinite, 'CBOR_INDEFINITE');
    if (major < 2) return;
    if (major <= TEXT) {
      if (!indefinite) return void take(value);
      while (!atBreak()) {
        const part = head();
        requireThat(part.major === major && !part.indefinite, 'CBOR_INDEFINITE');
        take(part.value);
      }
      return;
    }
    for (let left = value; indefinite ? !atBreak() : left > 0n; left--) {
      skip(depth + 1);
      if (major === MAP) skip(depth + 1);
    }
  }
  function text() {
    const value = take(head(TEXT).value);
    try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(value); }
    catch { requireThat(false, 'CBOR_TEXT'); }
  }
  // The received bytes of each member, by its key.
  function members(depth) {
    const found = new Map();
    for (let left = head(MAP).value; left > 0n; left--) {
      const key = text(), start = position;
      requireThat(!found.has(key), 'CBOR_DUPLICATE');
      skip(depth + 1);
      found.set(key, bytes.subarray(start, position));
    }
    return found;
  }
  const end = () => requireThat(position === bytes.length, 'CBOR_TRAILING');
  return { head, skip, text, members, end };
}
function member(map, key) {
  requireThat(map.has(key), FORM);
  return map.get(key);
}
function selectDocType({ docType = SIGNING_DOCTYPE }) {
  requireThat(typeof docType === 'string' && docType.length > 0, 'MDOC_DOCTYPE');
  return docType;
}
// A copy of one whole well-formed item within the limits.
function retainItem(bytes) {
  requireThat(isNativeBuffer(bytes), 'CBOR_TYPE');
  const copy = nativeUint8Copy(boundedCborView(bytes)), item = walk(copy);
  item.skip(0);
  item.end();
  return copy;
}

// Copies the credential and the holder proof out of a DeviceResponse, byte for byte. No signature is checked here,
// and nothing outside the two parts is signed. Only the complete entries give the parts a meaning.
export function readDeviceResponse(bytes, options = {}) {
  const docType = selectDocType(options), retained = retainItem(bytes);
  refuseGrantSelection(options.grantedElement);
  const outer = walk(retained).members(0);
  const version = walk(member(outer, 'version')).text();
  requireThat(/^1\.[0-9]+$/.test(version), 'MDOC_DEVICE_RESPONSE_VERSION', 'UNSUPPORTED');
  requireThat(walk(member(outer, 'status')).head(0).value === 0n, 'MDOC_DEVICE_RESPONSE_STATUS');
  const selected = [];
  if (outer.has('documents')) {
    const documents = walk(outer.get('documents')), count = documents.head(ARRAY).value;
    requireThat(count > 0n, FORM);
    for (let left = count; left > 0n; left--) {
      const document = documents.members(2);
      if (walk(member(document, 'docType')).text() === docType) selected.push(document);
    }
  }
  // The component cannot know which of two documents the application means.
  requireThat(selected.length === 1, 'MDOC_DEVICE_RESPONSE_DOCUMENT');
  return { credential: nativeUint8Copy(member(selected[0], 'issuerSigned')),
    deviceSigned: nativeUint8Copy(member(selected[0], 'deviceSigned')) };
}

// Puts the bytes of both parts, unchanged, into a DeviceResponse with one document.
export function makeDeviceResponse(options) {
  const docType = selectDocType(options), { credential, deviceSigned } = options;
  // Each part is one item. Otherwise its bytes could take the place of other members.
  const parts = [deviceSigned, credential].map(retainItem);
  refuseGrantSelection(options.grantedElement);
  const one = Buffer.from([0x81]), three = Buffer.from([0xa3]);
  const response = Buffer.concat([three, encode('status'), encode(0), encode('version'), encode('1.0'), encode('documents'), one,
    three, encode('docType'), encode(docType), encode('deviceSigned'), parts[0], encode('issuerSigned'), parts[1]]);
  // The limits apply to the whole response.
  readDeviceResponse(response, { docType });
  return response;
}
