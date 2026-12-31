import { X509Certificate } from 'node:crypto';
import { hasPublicPoint, isP256 } from './key-relation.mjs';

// X509Certificate exposes neither extension criticality, the keyUsage bits nor
// pathLenConstraint; its keyUsage property lists extendedKeyUsage OIDs. Read them from the DER.
const BASIC_CONSTRAINTS = '551d13', KEY_USAGE = '551d0f', EXTENDED_KEY_USAGE = '551d25', SUBJECT_ALT_NAME = '551d11';
const NAME_CONSTRAINTS = '551d1e', POLICY_CONSTRAINTS = '551d24', INHIBIT_ANY_POLICY = '551d36';
const SUBJECT_KEY_ID = '551d0e', AUTHORITY_KEY_ID = '551d23';
const NO_REVOCATION = '551d38', CRL_POINTS = '551d1f', FRESHEST_CRL = '551d2e';
const AUTHORITY_ACCESS = '2b06010505070101', OCSP_ACCESS = '2b06010505073001';
const DIGITAL_SIGNATURE = 0, KEY_CERT_SIGN = 5;
// keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and decipherOnly. RFC 9881
// section 5 forbids them in the keyUsage of an ML-DSA certificate.
const ML_DSA_FORBIDDEN_USAGES = [2, 3, 4, 7, 8];
// The content of the OIDs id-ml-dsa-44, id-ml-dsa-65 and id-ml-dsa-87.
const ML_DSA = ['608648016503040311', '608648016503040312', '608648016503040313'];
// The OIDs of the two parameter sets that this component implements, of an elliptic curve key and of the curve P-256.
const IMPLEMENTED_ML_DSA = ['608648016503040312', '608648016503040313'], EC_KEY = '2a8648ce3d0201', P256 = '2a8648ce3d030107';
const malformed = () => { throw new Error('Malformed certificate extension'); };

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const TIME = /^([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{1,4}) GMT$/;
// The text is one of the X.509 library. For a time that it cannot read, validFromDate and validToDate are not a
// fixed value on every supported version of Node.js, and the text does not have this form.
function seconds(text) {
  const [, name, day, hour, minute, second, year] = TIME.exec(text) ?? [], month = MONTHS.indexOf(name);
  if (month < 0) return NaN;
  const date = new Date(0);
  date.setUTCFullYear(Number(year), month, Number(day));
  date.setUTCHours(Number(hour), Number(minute), Number(second));
  return date.getTime() / 1000;
}
// The validity in Unix seconds. A time that cannot be read is NaN, and `<`, `<=`, `>` and `>=` are
// false for it. A check has to state what holds, not refuse what does not: `notBefore > time` is false too.
export const certificateValidity = certificate => ({ notBefore: seconds(certificate.validFrom), notAfter: seconds(certificate.validTo) });
export function certificateActiveAt(certificate, time) {
  const { notBefore, notAfter } = certificateValidity(certificate);
  return notBefore <= time && time < notAfter;
}

function readElement(bytes, start) {
  if (start + 2 > bytes.length) malformed();
  // X.690 section 8.1.2.4: a tag octet with these five bits starts the long form. No certificate
  // field needs it, and a parser that accepts it would read a field that this reader does not see.
  if ((bytes[start] & 0x1f) === 0x1f) malformed();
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
// Both fields that use this are DEFAULT FALSE, and X.690 section 11.5 omits a default value.
function boolean(element) {
  if (element.value.length !== 1 || element.value[0] !== 0xff) malformed();
  return true;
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
  // RFC 5280 appendix B: the encoded value ends with the last named bit that is set to one.
  if (bits.length < 2 || unused > 7 || (bits.at(-1) & ((2 << unused) - 1)) !== 1 << unused) malformed();
  return bit => ((bits[1 + (bit >> 3)] ?? 0) & (0x80 >> (bit & 7))) !== 0;
}
// RFC 9881 section 3: the AlgorithmIdentifier of an ML-DSA signature is a SEQUENCE of the OID only.
// RFC 5280 section 4.1.1.2: the certificate and its signed part name the same algorithm.
function checkSignatureAlgorithms(...fields) {
  const [signed, outer] = fields.map(field => algorithmOf(field.value));
  if (![signed, outer].some(({ oid }) => ML_DSA.includes(oid))) return;
  if (signed.oid !== outer.oid || signed.parameters.length || outer.parameters.length) malformed();
}
// RFC 5280 section 4.1.2.5: a time is in GMT, with seconds and without a fraction. The X.509 library also reads other times,
// and the reader above drops the fraction. A time before 2050 may be a GeneralizedTime here. A value that is
// not made of digits, a fraction and a time zone cannot be read by the library and is left to the checks of the time.
function checkValidity(field) {
  const times = elements(field.value).map(({ tag, value }) => tag + ' ' + Buffer.from(value).toString('latin1'));
  // Tag 23 is UTCTime and tag 24 is GeneralizedTime. The library also reads the constructed form of both.
  if (times.some(time => !/^2[34] /.test(time) || /^\d+ \d+(\.\d+)?(Z|[+-]\d{4})$/.test(time) &&
    !/^(23 \d{12}|24 \d{14})Z$/.test(time))) malformed();
}
// One element of a certificate that the runtime has parsed. The parser accepts BER in a name and before the key, so this
// also reads a long tag, a length that is not minimal and an indefinite length, which ends with two zero octets.
function readParsedElement(bytes, start) {
  let at = start + 1;
  if ((bytes[start] & 0x1f) === 0x1f) while (bytes[at++] & 0x80);
  const first = bytes[at++], content = at;
  if (first === 0x80) {
    while (bytes[at] || bytes[at + 1]) at = readParsedElement(bytes, at).end;
    return { empty: at === content, content, end: at + 2 };
  }
  let size = first;
  if (first > 0x80) {
    size = 0;
    while (at < content + first - 0x80) size = size * 256 + bytes[at++];
  }
  return { empty: size === 0, content: at, end: at + size };
}
// True for a name with no RelativeDistinguishedName. RFC 5280 section 4.1.2.4: each one is a SET with at least one
// attribute. X509Certificate prints nothing for a SET without one, so a comparison of printed names does not see it.
function isEmptyName({ value }) {
  for (let at = 0; at < value.length;) {
    const part = readParsedElement(value, at);
    if (part.empty) malformed();
    at = part.end;
  }
  return value.length === 0;
}
// The fields of RFC 5280 section 4.1 in their order. The extensions come last.
function certificateFields(der) {
  const [tbs, signatureAlgorithm] = elements(single(der, 0x30));
  if (tbs?.tag !== 0x30) malformed();
  const fields = elements(tbs.value);
  const take = tag => fields[0]?.tag === tag ? fields.shift() : undefined;
  const version = take(0xa0);
  if (!take(0x02)) malformed(); // serialNumber
  const signature = take(0x30);
  const [issuer, validity, subject, key] = [0x30, 0x30, 0x30, 0x30].map(take);
  if (!key) malformed();
  checkSignatureAlgorithms(signature, signatureAlgorithm);
  checkValidity(validity);
  if (isEmptyName(issuer)) malformed();
  const emptySubject = isEmptyName(subject);
  take(0x81); // issuerUniqueID
  take(0x82); // subjectUniqueID
  const extensions = take(0xa3);
  if (fields.length) malformed();
  // RFC 5280 section 4.1.2.1: v1 is the default value, and a certificate with extensions is v3.
  const written = version && Buffer.from(version.value).toString('hex');
  if (![undefined, '020101', '020102'].includes(written) || (extensions && written !== '020102')) malformed();
  return { emptySubject, extensions, signatureAlgorithm };
}
function certificateExtensions(der) {
  const found = new Map(), { emptySubject, extensions: field } = certificateFields(der);
  for (const extension of field ? nonEmpty(elements(single(field.value, 0x30))) : []) {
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
  // RFC 5280 section 4.2.1.6: with an empty subject, a critical subjectAltName names the subject.
  // Section 4.1.2.6: the subject of a CA is not empty.
  if (emptySubject && (!found.get(SUBJECT_ALT_NAME)?.critical ||
    (found.has(BASIC_CONSTRAINTS) && basicConstraints(found.get(BASIC_CONSTRAINTS).value).ca))) malformed();
  return found;
}

// The accessMethod of each AccessDescription in RFC 5280 section 4.2.2.1, which has at least one.
function accessMethods(value) {
  const descriptions = elements(single(value, 0x30));
  if (!descriptions.length) malformed();
  return descriptions.map(description => {
    if (description.tag !== 0x30) malformed();
    const [method, location, ...more] = elements(description.value);
    if (!method || !location || more.length) malformed();
    checkObjectIdentifier(method);
    checkGeneralName(location);
    return Buffer.from(method.value).toString('hex');
  });
}
// The outer form of six extension values, by the syntax of RFC 5280 section 4.2.1. The X.509 library calls no certificate a CA
// in which it cannot read one of them, and ignores the same value in a leaf. It also accepts empty lists and octets after a value.
const nonEmpty = list => list.length ? list : malformed();
// GeneralName is a CHOICE of nine tags. The content of a name is not read.
const GENERAL_NAME_TAGS = [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88];
const checkGeneralName = ({ tag }) => { if (!GENERAL_NAME_TAGS.includes(tag)) malformed(); };
const checkGeneralNames = value => nonEmpty(elements(value)).forEach(checkGeneralName);
// Optional fields: each tag at most once, in the order of `tags`.
function optionalFields(value, tags) {
  const found = new Map();
  let last = -1;
  for (const field of elements(value)) {
    const index = tags.indexOf(field.tag);
    if (index <= last) malformed();
    last = index;
    found.set(field.tag, field.value);
  }
  return found;
}
function checkAuthorityKeyIdentifier(value) {
  const fields = optionalFields(single(value, 0x30), [0x80, 0xa1, 0x82]);
  // RFC 5280 appendix A.2: authorityCertIssuer and authorityCertSerialNumber are both present or both absent.
  if (fields.has(0xa1) !== fields.has(0x82)) malformed();
  if (fields.has(0xa1)) checkGeneralNames(fields.get(0xa1));
  if (fields.get(0x82)?.length === 0) malformed();
}
// Both lists are optional, so an empty nameConstraints is well formed.
function checkNameConstraints(value) {
  for (const subtrees of optionalFields(single(value, 0x30), [0xa0, 0xa1]).values()) {
    for (const subtree of nonEmpty(elements(subtrees))) {
      if (subtree.tag !== 0x30) malformed();
      const base = readElement(subtree.value, 0);
      checkGeneralName(base);
      for (const bound of optionalFields(subtree.value.subarray(base.end), [0x80, 0x81]).values()) if (!bound.length) malformed();
    }
  }
}
function checkDistributionPoints(value) {
  for (const point of nonEmpty(elements(single(value, 0x30)))) {
    if (point.tag !== 0x30) malformed();
    const fields = optionalFields(point.value, [0xa0, 0x81, 0xa2]), name = fields.get(0xa0), reasons = fields.get(0x81);
    // RFC 5280 section 4.2.1.13: a point does not consist of reasons only, and has distributionPoint or cRLIssuer.
    if (!name && !fields.has(0xa2)) malformed();
    if (name) {
      const [choice, ...more] = elements(name);
      if (![0xa0, 0xa1].includes(choice?.tag) || more.length) malformed();
      if (choice.tag === 0xa0) checkGeneralNames(choice.value);
      else nonEmpty(elements(choice.value)); // nameRelativeToCRLIssuer
    }
    // A BIT STRING starts with its number of unused bits.
    if (reasons && (!reasons.length || reasons[0] > 7 || (reasons.length === 1 && reasons[0]))) malformed();
    if (fields.has(0xa2)) checkGeneralNames(fields.get(0xa2));
  }
}
// X.690 section 8.19.2: a subidentifier does not start with 80, and its last octet has the high bit clear.
function checkObjectIdentifier({ tag, value }) {
  if (tag !== 0x06 || !value.length || value.at(-1) & 0x80 ||
    value.some((octet, at) => octet === 0x80 && !(at && value[at - 1] & 0x80))) malformed();
}
const EXTENSION_FORMS = new Map([
  [SUBJECT_KEY_ID, value => single(value, 0x04)],
  [AUTHORITY_KEY_ID, checkAuthorityKeyIdentifier],
  [SUBJECT_ALT_NAME, value => checkGeneralNames(single(value, 0x30))],
  [NAME_CONSTRAINTS, checkNameConstraints],
  [CRL_POINTS, checkDistributionPoints],
  [EXTENDED_KEY_USAGE, value => nonEmpty(elements(single(value, 0x30))).forEach(checkObjectIdentifier)]]);

// RFC 9608 section 3: a certificate with noRevAvail is not a CA certificate and names no source of
// revocation information. Its value is NULL. Authority information access is read only beside it.
function checkNoRevocation(extensions, constraints) {
  if (!extensions.has(NO_REVOCATION)) return;
  if (single(extensions.get(NO_REVOCATION).value, 0x05).length) malformed();
  if (constraints?.ca || extensions.has(CRL_POINTS) || extensions.has(FRESHEST_CRL)) malformed();
  if (extensions.has(AUTHORITY_ACCESS) &&
    accessMethods(extensions.get(AUTHORITY_ACCESS).value).includes(OCSP_ACCESS)) malformed();
}

// The two extensions that the path check processes. An error means a malformed certificate, one with a value that
// EXTENSION_FORMS refuses, or one that RFC 9608 makes invalid by its own extensions.
function roleExtensions(der) {
  const extensions = certificateExtensions(der);
  const constraints = extensions.has(BASIC_CONSTRAINTS) ? basicConstraints(extensions.get(BASIC_CONSTRAINTS).value) : undefined;
  for (const [oid, { value }] of extensions) EXTENSION_FORMS.get(oid)?.(value);
  checkNoRevocation(extensions, constraints);
  return {
    constraints,
    usage: extensions.has(KEY_USAGE) ? keyUsage(extensions.get(KEY_USAGE).value) : undefined };
}
// For issuance without a chain: the extensions can be read, also the six forms, and noRevAvail has no conflict.
// What the other extensions permit is not judged.
export function certificateExtensionsReadable(der) {
  try { roleExtensions(der); return true; } catch { return false; }
}

// The content of the subjectPublicKeyInfo. The fields before it are passed over and not checked, so that a key that the
// runtime cannot read has the result of one that it can read.
function publicKeyInfo(der) {
  let at = readParsedElement(der, readParsedElement(der, 0).content).content;
  // An optional version, then serialNumber, signature, issuer, validity and subject.
  for (let left = der[at] === 0xa0 ? 6 : 5; left; left--) at = readParsedElement(der, at).end;
  return readElement(der, at).value;
}
// The content of the AlgorithmIdentifier of the subject key.
const keyAlgorithm = der => elements(publicKeyInfo(der))[0].value;
const hasMlDsaKey = der => ML_DSA.some(oid => Buffer.from(keyAlgorithm(der)).toString('hex').startsWith('0609' + oid));
// The OID at the start of an AlgorithmIdentifier, and its parameters. A length that is not DER is an error.
function algorithmOf(content) {
  const { tag, value, end } = readElement(content, 0);
  if (tag !== 0x06) malformed();
  return { oid: Buffer.from(value).toString('hex'), parameters: content.subarray(end) };
}

// The key of a certificate if this component implements its algorithm: ML-DSA-65, ML-DSA-87, or P-256 for historical v2
// evidence. Undefined for every other algorithm, whether or not the runtime can read the key. An error means a malformed
// key of an implemented algorithm, or a certificate in which the algorithm cannot be read.
export function certificatePublicKey(certificate) {
  let key;
  try { key = certificate.publicKey; } catch { /* The algorithm decides below. */ }
  if (key) {
    if (!hasPublicPoint(key)) malformed();
    return ['ml-dsa-65', 'ml-dsa-87'].includes(key.asymmetricKeyType) || isP256(key) ? key : undefined;
  }
  const { oid, parameters } = algorithmOf(keyAlgorithm(certificate.raw));
  if (IMPLEMENTED_ML_DSA.includes(oid)) malformed();
  // id-ecPublicKey names its curve in the parameters. Without a named curve nothing shows that it is another one.
  if (oid === EC_KEY && Buffer.from(single(parameters, 0x06)).toString('hex') === P256) malformed();
  return undefined;
}
// The signature of `child` under the key of `parent`. With a key that is not implemented the signature is not verified. It
// is wrong all the same when the certificate names ML-DSA-65 or ML-DSA-87, which that key cannot have signed.
export function certificateSignatureHolds(child, parent) {
  const key = certificatePublicKey(parent);
  if (key) return child.verify(key);
  try { return !IMPLEMENTED_ML_DSA.includes(algorithmOf(certificateFields(child.raw).signatureAlgorithm.value).oid); }
  catch { return false; }
}
// For the comparison of two keys. A key that is not implemented is compared by the content of its subjectPublicKeyInfo field.
export const subjectPublicKeyInfo = certificate => {
  const key = certificatePublicKey(certificate);
  return key ? key.export({ type: 'spki', format: 'der' }) : Buffer.from(publicKeyInfo(certificate.raw));
};
export const certificateKeyIs = (certificate, keyType) => [undefined, keyType].includes(certificatePublicKey(certificate)?.asymmetricKeyType);

// Check the leaf-first path certificates below the trust anchor, which RFC 5280 section 6.1
// leaves outside the path. True when the roles hold; absent extensions leave the caller's
// other checks to decide.
export function certificateRolesHold(path) {
  try {
    let intermediates = 0;
    path.forEach((der, index) => {
      const { constraints, usage } = roleExtensions(der);
      if (usage && ML_DSA_FORBIDDEN_USAGES.some(usage) && hasMlDsaKey(der)) malformed();
      if (index === 0) {
        // RFC 5280 section 4.2.1.9 forbids keyCertSign without cA, for a key of any algorithm. No leaf may assert cA.
        if (usage?.(KEY_CERT_SIGN)) malformed();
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

// RFC 5280 section 6.1.4 (g), (i) and (j) applies these extensions of a CA whether they are critical or not, and section
// 6.1.5 (b) reads policyConstraints in the last certificate. They are not processed here: only the form of nameConstraints is checked above.
// The function above finds the critical ones.
export function hasUnprocessedConstraint(path) {
  return path.some((der, index) => [...certificateExtensions(der)].some(([oid, { critical }]) => !critical &&
    (oid === POLICY_CONSTRAINTS || (index > 0 && [NAME_CONSTRAINTS, INHIBIT_ANY_POLICY].includes(oid)))));
}
