import { X509Certificate } from 'node:crypto';

// X509Certificate exposes neither extension criticality, the keyUsage bits nor
// pathLenConstraint; its keyUsage property lists extendedKeyUsage OIDs. Read them from the DER.
const BASIC_CONSTRAINTS = '551d13', KEY_USAGE = '551d0f', EXTENDED_KEY_USAGE = '551d25';
const DIGITAL_SIGNATURE = 0, KEY_CERT_SIGN = 5;
// keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and decipherOnly. RFC 9881
// section 5 forbids them in the keyUsage of an ML-DSA certificate.
const ML_DSA_FORBIDDEN_USAGES = [2, 3, 4, 7, 8];
const malformed = () => { throw new Error('Malformed certificate extension'); };

function readElement(bytes, start) {
  if (start + 2 > bytes.length) malformed();
  let size = bytes[start + 1], offset = start + 2;
  if (size > 0x80) {
    const count = size - 0x80;
    if (count > 4 || offset + count > bytes.length || bytes[offset] === 0) malformed();
    size = 0;
    for (let i = 0; i < count; i++) size = size * 256 + bytes[offset++];
    if (size < 0x80) malformed();
  } else if (size === 0x80) malformed();
  if (offset + size > bytes.length) malformed();
  return { tag: bytes[start], value: bytes.subarray(offset, offset + size), end: offset + size };
}
function elements(bytes) {
  const result = [];
  for (let at = 0; at < bytes.length;) {
    const element = readElement(bytes, at);
    result.push(element);
    at = element.end;
  }
  return result;
}
function single(bytes, tag) {
  const element = readElement(bytes, 0);
  if (element.tag !== tag || element.end !== bytes.length) malformed();
  return element.value;
}
// An encoded FALSE is not DER for a DEFAULT FALSE field, but its meaning is unambiguous.
function boolean(element) {
  if (element.value.length !== 1 || ![0, 0xff].includes(element.value[0])) malformed();
  return element.value[0] === 0xff;
}
function basicConstraints(value) {
  const fields = elements(single(value, 0x30));
  const ca = fields[0]?.tag === 0x01 ? boolean(fields.shift()) : false;
  let pathLength;
  if (fields[0]?.tag === 0x02) {
    const number = fields.shift().value;
    if (!number.length || number[0] & 0x80 || (number.length > 1 && number[0] === 0 && !(number[1] & 0x80)))
      malformed();
    pathLength = number.reduce((total, byte) => total * 256 + byte, 0);
  }
  if (fields.length) malformed();
  return { ca, pathLength };
}
function keyUsage(value) {
  const bits = single(value, 0x03), unused = bits[0];
  if (bits.length < 2 || unused > 7 || bits.at(-1) & ((1 << unused) - 1)) malformed();
  return bit => ((bits[1 + (bit >> 3)] ?? 0) & (0x80 >> (bit & 7))) !== 0;
}
function certificateExtensions(der) {
  const found = new Map();
  const [tbs] = elements(single(der, 0x30));
  if (tbs?.tag !== 0x30) malformed();
  const wrappers = elements(tbs.value).filter(field => field.tag === 0xa3);
  if (wrappers.length > 1) malformed();
  if (!wrappers.length) return found;
  for (const extension of elements(single(wrappers[0].value, 0x30))) {
    if (extension.tag !== 0x30) malformed();
    const fields = elements(extension.value);
    const id = fields.shift();
    if (id?.tag !== 0x06 || !id.value.length) malformed();
    const critical = fields[0]?.tag === 0x01 ? boolean(fields.shift()) : false;
    if (fields.length !== 1 || fields[0].tag !== 0x04) malformed();
    const oid = Buffer.from(id.value).toString('hex');
    // RFC 5280 section 4.2 permits one instance of each extension.
    if (found.has(oid)) malformed();
    found.set(oid, { critical, value: fields[0].value });
  }
  return found;
}

const hasMlDsaKey = der =>
  new X509Certificate(der).publicKey.asymmetricKeyType?.startsWith('ml-dsa-') === true;

// Check the leaf-first path certificates below the trust anchor, which RFC 5280 section 6.1
// leaves outside the path. True when the roles hold; absent extensions leave the caller's
// other checks to decide.
export function certificateRolesHold(path) {
  try {
    let intermediates = 0;
    path.forEach((der, index) => {
      const extensions = certificateExtensions(der);
      const constraints = extensions.has(BASIC_CONSTRAINTS) ?
        basicConstraints(extensions.get(BASIC_CONSTRAINTS).value) : undefined;
      const usage = extensions.has(KEY_USAGE) ? keyUsage(extensions.get(KEY_USAGE).value) : undefined;
      // RFC 5280 section 4.2.1.9 forbids keyCertSign without cA, which no leaf may assert.
      const forbidden = index === 0 ? [...ML_DSA_FORBIDDEN_USAGES, KEY_CERT_SIGN] : ML_DSA_FORBIDDEN_USAGES;
      if (usage && forbidden.some(usage) && hasMlDsaKey(der)) malformed();
      if (index === 0) {
        if (constraints?.ca || constraints?.pathLength !== undefined) malformed();
        if (usage && !usage(DIGITAL_SIGNATURE)) malformed();
        return;
      }
      if (!constraints?.ca || (usage && !usage(KEY_CERT_SIGN))) malformed();
      if (constraints.pathLength !== undefined && intermediates > constraints.pathLength) malformed();
      const certificate = new X509Certificate(der);
      if (certificate.subject !== certificate.issuer) intermediates++;
    });
    return true;
  } catch { return false; }
}

// basicConstraints and keyUsage are checked above. A leaf extendedKeyUsage is checked by the
// external status mode or left to the issuer policy. No other critical extension is processed.
export function hasUnsupportedCriticalExtension(path) {
  return path.some((der, index) => [...certificateExtensions(der)].some(([oid, { critical }]) =>
    critical && ![BASIC_CONSTRAINTS, KEY_USAGE, ...(index === 0 ? [EXTENDED_KEY_USAGE] : [])].includes(oid)));
}