import { createHash, createPublicKey, KeyObject, randomBytes, sign, verify, X509Certificate } from 'node:crypto';
import { types } from 'node:util';
import { Tag, DEFAULT_CBOR_MAX_ITEMS, boundedCborView, encode, encodeBounded, decode, get, embedded, unembed, coseKey, coseJWK } from './cbor.mjs';
import { documentKeyRelation } from './key-relation.mjs';
import { requireThat, validationFailure } from './errors.mjs';
import { isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { classicalTier, requireClassicalCoverage, selectClassicalException,
  selectClassicalOptions } from './classical-deadline.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';
import { certificateRolesHold, hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';

export const SIGNING_DOCTYPE = 'org.certconcord.signer.1';
export const SIGNING_NAMESPACE = SIGNING_DOCTYPE;
export const BASE_PROFILE = 'MDOC-SIGNING-PERSON-PQ-v3';
const legacyProfiles = new Set(['MDOC-SIGNING-PERSON-PQ-v2', 'MDOC-SIGNING-PERSON-DEVICE-v2',
  'MDOC-SIGNING-PERSON-ASSOCIATED-v2']);
export const isLegacyClassicalProfile = profileID => legacyProfiles.has(profileID);
export const CREDENTIAL_HEADER = 'urn:certconcord:credential:1';
const hash = (algorithm, bytes) => createHash(algorithm).update(bytes).digest();
const same = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b);
const ownedBytes = value => { const bytes = Buffer.alloc(value.length); value.copy(bytes); return bytes; };
const spki = key => key.export({ format: 'der', type: 'spki' });
const nativeKeyEquals = KeyObject.prototype.equals;
const copy = value => decode(encodeBounded(value));
const text = value => typeof value === 'string' && value.length > 0;
const integer = value => Number.isSafeInteger(value) && value >= 0;
const coseLabel = value => Number.isSafeInteger(value) || typeof value === 'bigint' || typeof value === 'string';
function issuerEntries(value, code) {
  if (types.isMap(value)) return value;
  let plain = false;
  try {
    const prototype = Object.getPrototypeOf(value);
    plain = value !== null && typeof value === 'object' &&
      (prototype === null || Object.getPrototypeOf(prototype) === null);
  } catch { /* Reject an unreadable object shape as issuer input. */ }
  requireThat(plain, code);
  return Object.entries(value);
}
const stamp = value => new Tag(0, new Date(value * 1000).toISOString().replace('.000Z', 'Z'));
// Finite key/suite incompatibility table, not an implementation of the COSE registry.
const knownIssuerAlgorithms = new Set([-7, -35, -36, -8, -19, -53, -48, -49, -50, -51, -52]);
const issuerAlgorithm = key => ({ ec: p256(key) ? -7 : undefined, 'ml-dsa-65': -49, 'ml-dsa-87': -50 })[key?.asymmetricKeyType];
const issuerSignatureLength = algorithm => ({ '-7': 64, '-49': 3309, '-50': 4627 })[algorithm];
const issuerSignatureOptions = (key, algorithm) => algorithm === -7 ? { key, dsaEncoding: 'ieee-p1363' } : key;
const issuerDigest = algorithm => algorithm === -7 ? 'sha256' : null;
// Issuance signs ML-DSA only; ES256 issuerAuth stays verifiable under the classical deadline.
const signingIssuerAlgorithm = key => ({ 'ml-dsa-65': -49, 'ml-dsa-87': -50 })[key?.asymmetricKeyType];
function time(value) {
  requireThat(value instanceof Tag && value.tag === 0 && typeof value.value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value.value), 'MDOC_TIME');
  const seconds = Date.parse(value.value) / 1000;
  requireThat(integer(seconds) && stamp(seconds).value === value.value, 'MDOC_TIME');
  return seconds;
}
function fields(value, required, optional = []) {
  requireThat(value instanceof Map && required.every(key => value.has(key)) && [...value.keys()].every(key => [...required, ...optional].includes(key)), 'MDOC_FIELDS');
}
// The ISO mdoc working text leaves the signed MSO maps and issuer items open to further text members.
// This profile selects none of them. True when one is present; its value is not checked.
function hasUnselectedMember(value, required, optional = []) {
  requireThat(value instanceof Map && required.every(key => value.has(key)) &&
    [...value.keys()].every(key => typeof key === 'string'), 'MDOC_FIELDS');
  return [...value.keys()].some(key => ![...required, ...optional].includes(key));
}
const textArray = value => Array.isArray(value) && value.length > 0 && value.every(item => typeof item === 'string');
// Only the shape is checked: neither member grants anything in this profile.
function requireDeviceKeyInfoShape(keyInfo) {
  if (keyInfo.has('keyAuthorizations')) {
    const authorizations = keyInfo.get('keyAuthorizations');
    hasUnselectedMember(authorizations, []);
    const namespaces = authorizations.get('nameSpaces'), elements = authorizations.get('dataElements');
    requireThat(authorizations.size > 0 && (!authorizations.has('nameSpaces') || textArray(namespaces)), 'MDOC_FIELDS');
    // A namespace is authorized as a whole or by element, not both.
    requireThat(!authorizations.has('dataElements') || (elements instanceof Map && elements.size > 0 &&
      [...elements].every(([namespace, names]) => typeof namespace === 'string' && textArray(names) &&
        !namespaces?.includes(namespace))), 'MDOC_FIELDS');
  }
  if (keyInfo.has('keyInfo')) {
    const labels = keyInfo.get('keyInfo');
    requireThat(labels instanceof Map && [...labels.keys()].every(label => typeof label !== 'string'), 'MDOC_FIELDS');
  }
}
// Classical key types that v2 does not admit (everything except P-256) are UNSUPPORTED.
// Malformed keys of an admitted type, and other algorithm families, stay INVALID.
const classicalKeyTypes = ['ec', 'rsa', 'rsa-pss', 'dsa', 'ed25519', 'ed448', 'x25519', 'x448', 'dh'];
function requireAdmittedIssuerKey(key) {
  requireThat(issuerAlgorithm(key) !== undefined || !classicalKeyTypes.includes(key?.asymmetricKeyType),
    'MDOC_ISSUER_KEY_UNSUPPORTED', 'UNSUPPORTED');
}
// COSE kty 1 (OKP), kty 3 (RSA) and an EC2 curve other than P-256 are classical keys outside
// the admitted set. Structural errors are left to coseJWK.
function requireAdmittedDeviceKey(key) {
  if (!(key instanceof Map)) return;
  const kty = key.get(1), crv = key.get(-1);
  const label = value => Number.isSafeInteger(value) || text(value);
  requireThat(!(kty === 1 || kty === 3 || (kty === 2 && label(crv) && crv !== 1)),
    'MDOC_DEVICE_KEY_UNSUPPORTED', 'UNSUPPORTED');
}
function p256(key) {
  return key?.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1';
}
function certificateDetails(bytes) {
  requireThat(isNativeBuffer(bytes) && bytes.length > 0, 'MDOC_CERTIFICATE');
  let certificate;
  try { certificate = new X509Certificate(bytes); }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  requireThat(same(certificate.raw, bytes), 'MDOC_CERTIFICATE_ENCODING');
  return { certificate, publicKey: certificate.publicKey, notBefore: certificate.validFromDate.getTime() / 1000, notAfter: certificate.validToDate.getTime() / 1000 };
}
function verifyPqcCertificatePath(chain, trustAnchorCertificate, at) {
  requireThat(Buffer.isBuffer(trustAnchorCertificate) || types.isUint8Array(trustAnchorCertificate),
    'MDOC_PQC_TRUST_ANCHOR_MISSING', 'INDETERMINATE');
  let anchor;
  try { anchor = nativeUint8Copy(trustAnchorCertificate); }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  const root = certificateDetails(anchor).certificate;
  requireThat(root.publicKey.asymmetricKeyType === 'ml-dsa-65' && root.ca && root.subject === root.issuer &&
    root.verify(root.publicKey) && root.validFromDate.getTime() / 1000 <= at &&
    at < root.validToDate.getTime() / 1000, 'MDOC_PQC_TRUST_PATH');
  const certificates = chain.map(bytes => certificateDetails(bytes).certificate);
  for (let i = 0; i < certificates.length; i++) {
    const child = certificates[i], parent = certificates[i + 1] ?? root;
    requireThat(!same(child.raw, root.raw) && child.publicKey.asymmetricKeyType === 'ml-dsa-65' &&
      parent.publicKey.asymmetricKeyType === 'ml-dsa-65' && child.issuer === parent.subject &&
      child.verify(parent.publicKey) && child.validFromDate.getTime() / 1000 <= at &&
      at < child.validToDate.getTime() / 1000 && (i === 0 ? !child.ca : child.ca), 'MDOC_PQC_TRUST_PATH');
  }
  requireThat(certificateRolesHold(certificates.map(value => value.raw)), 'MDOC_PQC_TRUST_PATH');
  const issuerKey = spki(certificates[0].publicKey);
  requireThat([root, ...certificates.slice(1)].every(ca =>
    !same(issuerKey, spki(ca.publicKey))), 'MDOC_KEY_ROLE_COLLISION');
  return { trustAnchorCertificate: ownedBytes(root.raw), path: certificates.map(value => ownedBytes(value.raw)) };
}
function issuerAuth(value, allowSingleCertificateArray) {
  requireThat(Array.isArray(value) && value.length === 4 && Buffer.isBuffer(value[0]) && value[1] instanceof Map && Buffer.isBuffer(value[2]) && Buffer.isBuffer(value[3]), 'MDOC_ISSUER_AUTH');
  const headers = value[0].length ? decode(value[0]) : new Map(), unprotected = value[1];
  requireThat(headers instanceof Map, 'COSE_HEADERS');
  requireThat(headers.has(1) && coseLabel(headers.get(1)), 'COSE_ALGORITHM_STRUCTURE');
  requireThat(!unprotected.has(1) && !unprotected.has(2), 'COSE_HEADERS');
  const critical = headers.get(2);
  if (headers.has(2)) requireThat(Array.isArray(critical) && critical.length > 0 &&
    critical.every(key => coseLabel(key) && headers.has(key)) &&
    new Set(critical).size === critical.length, 'COSE_CRITICAL_STRUCTURE');
  requireThat([...headers.keys()].every(key => [1, 2, 33, 34].includes(key) || critical?.includes(key)) && [...unprotected.keys()].every(key => key === 33), 'COSE_HEADERS');
  requireThat(!(headers.has(33) && unprotected.has(33)), 'MDOC_CERTIFICATE_LOCATION');
  const chain = headers.get(33) ?? unprotected.get(33);
  const certificates = Array.isArray(chain) ? chain : [chain];
  requireThat(certificates.length >= 1 && certificates.length <= 8 && certificates.every(item => Buffer.isBuffer(item) && item.length > 0) &&
    // RFC 9360 section 2: COSE_X509 = bstr / [ 2*certs: bstr ].
    (allowSingleCertificateArray || !Array.isArray(chain) || chain.length > 1), 'MDOC_CERTIFICATE_CHAIN');
  let unselectedThumbprint = false;
  if (headers.has(34)) {
    const thumbprint = headers.get(34);
    requireThat(Array.isArray(thumbprint) && thumbprint.length === 2 && coseLabel(thumbprint[0]) &&
      Buffer.isBuffer(thumbprint[1]), 'MDOC_CERTIFICATE_THUMBPRINT');
    // SHA-256 is the only selected thumbprint algorithm. No other value is computed or compared.
    unselectedThumbprint = thumbprint[0] !== -16;
    requireThat(unselectedThumbprint || same(thumbprint[1], hash('sha256', certificates[0])), 'MDOC_CERTIFICATE_THUMBPRINT');
  }
  // The signature binds the certificate through a protected x5t (34) over x5chain[0], or a
  // protected x5chain (33). Callers pin x5chain[0] to the configured certificate.
  return { value, headers, certificates, certificateBound: headers.has(34) || headers.has(33),
    critical: headers.has(2), unselectedThumbprint };
}

function selectedIssuerCredential(credential, boundedStructured = false) {
  if (isNativeBuffer(credential)) return nativeUint8Copy(boundedCborView(credential));
  return boundedStructured ? nativeUint8Copy(encodeBounded(credential)) : encode(credential);
}

function issuerSignedFacts(credential, { issuerKey, certificate, docType = SIGNING_DOCTYPE, allowPartial = false,
  allowSingleCertificateArray = true }, at, selectedBytes) {
  const bytes = selectedBytes ?? selectedIssuerCredential(credential);
  const is = decode(bytes);
  fields(is, ['nameSpaces', 'issuerAuth']);
  requireThat(types.isUint8Array(certificate), 'MDOC_CERTIFICATE');
  const ds = certificateDetails(nativeUint8Copy(certificate));
  requireAdmittedIssuerKey(ds.publicKey);
  const selectedAlgorithm = issuerAlgorithm(ds.publicKey);
  requireThat(selectedAlgorithm && selectedAlgorithm === issuerAlgorithm(issuerKey) && same(spki(ds.publicKey), spki(issuerKey)), 'MDOC_ISSUER_KEY');
  if (at !== undefined) requireThat(ds.notBefore <= at && at < ds.notAfter, 'MDOC_CERTIFICATE_VALIDITY');
  const auth = issuerAuth(get(is, 'issuerAuth'), allowSingleCertificateArray);
  requireThat(same(auth.certificates[0], ds.certificate.raw), 'MDOC_ISSUER_PIN');
  const algorithm = auth.headers.get(1);
  requireThat(!knownIssuerAlgorithms.has(algorithm) || algorithm === selectedAlgorithm, 'MDOC_ISSUER_ALGORITHM_MISMATCH');
  requireThat(algorithm === selectedAlgorithm, 'COSE_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED');
  // Evaluate the selected signature over retained bytes before unimplemented critical or MSO
  // semantics. Unknown algorithms do not authorize guessing another suite's mathematics.
  // Verify with the public key parsed from the pinned certificate. A caller-supplied
  // key-like object can claim that key through export() while crypto.verify uses its key field.
  requireThat(auth.value[3].length === issuerSignatureLength(algorithm) && verify(issuerDigest(algorithm), encode(['Signature1', auth.value[0], Buffer.alloc(0), auth.value[2]]), issuerSignatureOptions(ds.publicKey, algorithm), auth.value[3]), 'COSE_SIGNATURE');
  requireThat(!auth.critical, 'COSE_CRITICAL_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(!auth.unselectedThumbprint, 'MDOC_CERTIFICATE_THUMBPRINT_UNSUPPORTED', 'UNSUPPORTED');
  const mso = unembed(decode(auth.value[2]));
  requireThat(mso instanceof Map && text(mso.get('version')), 'MDOC_CAPABILITY_STRUCTURE');
  requireThat(mso.get('version') === '1.0', 'MDOC_VERSION_UNSUPPORTED', 'UNSUPPORTED');
  let extended = hasUnselectedMember(mso,
    ['version', 'digestAlgorithm', 'valueDigests', 'deviceKeyInfo', 'docType', 'validityInfo'], ['status']);
  requireThat(text(mso.get('digestAlgorithm')), 'MDOC_CAPABILITY_STRUCTURE');
  requireThat(mso.get('digestAlgorithm') === 'SHA-256', 'MDOC_DIGEST_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(text(docType) && mso.get('docType') === docType, 'MDOC_DOCTYPE');
  const validityInfo = get(mso, 'validityInfo');
  extended = hasUnselectedMember(validityInfo, ['signed', 'validFrom', 'validUntil'], ['expectedUpdate']) || extended;
  const validity = Object.fromEntries(['signed', 'validFrom', 'validUntil', 'expectedUpdate']
    .filter(name => validityInfo.has(name)).map(name => [name, time(validityInfo.get(name))]));
  requireThat(ds.notBefore <= validity.signed && validity.signed <= validity.validFrom && validity.validFrom < validity.validUntil && validity.validUntil <= ds.notAfter, 'MDOC_EXPIRED');
  if (at !== undefined) requireThat(validity.validFrom <= at && at < validity.validUntil, 'MDOC_EXPIRED');
  if (Object.hasOwn(validity, 'expectedUpdate')) requireThat(validity.signed <= validity.expectedUpdate && validity.expectedUpdate <= validity.validUntil, 'MDOC_UPDATE_TIME');
  const digests = get(mso, 'valueDigests'), namespaces = get(is, 'nameSpaces');
  requireThat(digests instanceof Map && digests.size > 0 && namespaces instanceof Map && namespaces.size > 0, 'MDOC_NAMESPACES');
  // The ISO mdoc working text limits a digestID to values below 2^31, whether or not an item is disclosed.
  for (const [namespace, values] of digests) {
    requireThat(text(namespace) && values instanceof Map && values.size > 0 && [...values].every(([id, digest]) => integer(id) && id < 2 ** 31 && Buffer.isBuffer(digest) && digest.length === 32), 'MDOC_DIGEST_TABLE');
  }
  const claims = new Map(), salts = new Set();
  let itemExtended = false;
  for (const [namespace, items] of namespaces) {
    requireThat(text(namespace) && Array.isArray(items) && items.length > 0 && digests.has(namespace), 'MDOC_NAMESPACE');
    const values = new Map(), ids = new Set();
    for (const item of items) {
      const data = unembed(item);
      itemExtended = hasUnselectedMember(data, ['digestID', 'random', 'elementIdentifier', 'elementValue']) || itemExtended;
      const id = data.get('digestID'), name = data.get('elementIdentifier'), salt = data.get('random');
      requireThat(integer(id) && text(name) && !ids.has(id) && !values.has(name) && Buffer.isBuffer(salt) && salt.length >= 16 && !salts.has(salt.toString('hex')), 'MDOC_ITEM');
      requireThat(same(digests.get(namespace).get(id), hash('sha256', encode(item))), 'MDOC_DIGEST');
      ids.add(id); salts.add(salt.toString('hex')); values.set(name, data.get('elementValue'));
    }
    if (!allowPartial) requireThat(ids.size === digests.get(namespace).size, 'MDOC_INCOMPLETE_ISSUANCE');
    claims.set(namespace, values);
  }
  if (!allowPartial) requireThat(claims.size === digests.size, 'MDOC_INCOMPLETE_ISSUANCE');
  const keyInfo = get(mso, 'deviceKeyInfo');
  extended = hasUnselectedMember(keyInfo, ['deviceKey']) || extended;
  requireDeviceKeyInfoShape(keyInfo);
  requireAdmittedDeviceKey(get(keyInfo, 'deviceKey'));
  const holderJWK = coseJWK(get(keyInfo, 'deviceKey'));
  requireThat(get(keyInfo, 'deviceKey').size === (holderJWK.kty === 'AKP' ? 3 : 4), 'MDOC_DEVICE_KEY_FIELDS');
  const holderPublicKey = createPublicKey({ key: holderJWK, format: 'jwk' });
  requireThat(!same(spki(ds.publicKey), spki(holderPublicKey)), 'MDOC_KEY_ROLE_COLLISION');
  // keyAuthorizations limits what the device key may sign, so an unselected member is not ignored.
  requireThat(!extended, 'MDOC_MSO_EXTENSION_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(!itemExtended, 'MDOC_ISSUER_ITEM_EXTENSION_UNSUPPORTED', 'UNSUPPORTED');
  return { mso, claims, holderJWK, holderPublicKey, issuerAlgorithm: selectedAlgorithm,
    issuerSigned: is, credential: bytes, issuerAuthBytes: encode(auth.value),
    certificateBytes: ownedBytes(ds.certificate.raw),
    certificateChain: auth.certificates.map(ownedBytes),
    certificateBound: auth.certificateBound, validity };
}

// Original-byte mathematics and structure only, with no evaluation time or admission verdict.
export function inspectIssuerSigned(credential, options = {}) {
  const selectedBytes = selectedIssuerCredential(credential, true);
  const { issuerKey, certificate, docType = SIGNING_DOCTYPE, allowPartial = false } = options;
  return issuerSignedFacts(credential, { issuerKey, certificate, docType, allowPartial }, undefined, selectedBytes);
}

function issuerSignedAt(credential, options, at, selectedBytes) {
  requireThat(integer(at), 'MDOC_STATE_TIME');
  return issuerSignedFacts(credential, options, at, selectedBytes);
}

// Cryptographic issuer authentication at an explicit time. This does not admit an issuer.
// An ES256 issuerAuth at or after its tier deadline also needs post-quantum coverage, except
// for the named ISO 18013 identity live-use exception, which skips the deadline. Every ES256
// result reports its classical tier.
export function verifyIssuerSigned(credential, options = {}) {
  const selectedBytes = selectedIssuerCredential(credential, true);
  const { issuerKey, certificate, docType = SIGNING_DOCTYPE, at,
    allowPartial = false, classicalDeadlines, classicalCoverage, classicalException } = options;
  const { classicalDeadlines: deadlines, classicalCoverage: coverage } =
    selectClassicalOptions({ classicalDeadlines, classicalCoverage });
  const exception = selectClassicalException(classicalException);
  const facts = issuerSignedAt(credential, { issuerKey, certificate, docType, allowPartial }, at, selectedBytes);
  if (facts.issuerAlgorithm !== -7) return facts;
  const classical = { ...facts, classicalTier: classicalTier('ecdsa-p256') };
  if (exception !== undefined) return { ...classical, classicalException: exception };
  // Without a certificate binding, coverage of the signature value cannot be attributed to
  // this certificate, so the callback is not consulted.
  const covered = requireClassicalCoverage({ deadlines, coverage: facts.certificateBound ? coverage : undefined, at,
    algorithm: 'ecdsa-p256', role: 'ISSUER_AUTH', signature: decode(facts.issuerAuthBytes)[3],
    certificate: facts.certificateBytes });
  return covered ? { ...classical, classicalCoverage: [covered] } : classical;
}

// Historical composition verifies the issuer signature and its H validity before the
// caller judges the exact signature's S2 deadline at K. This is not final admission.
export function verifyIssuerSignedDeferred(credential, options = {}) {
  const selectedBytes = selectedIssuerCredential(credential, true);
  const { issuerKey, certificate, docType = SIGNING_DOCTYPE, at, allowPartial = false } = options;
  const facts = issuerSignedAt(credential, { issuerKey, certificate, docType, allowPartial }, at, selectedBytes);
  requireThat(facts.issuerAlgorithm === -7 && facts.certificateBound,
    'MDOC_LEGACY_AUTHENTICATION_REQUIRED');
  return { ...facts, overall: 'INDETERMINATE', reason: 'MDOC_CLASSICAL_S2_PENDING' };
}

export function issueIssuerSigned({ namespaces, holderJWK, certificate, privateKey, docType = SIGNING_DOCTYPE, signed, validFrom, validUntil }) {
  requireThat(integer(signed) && integer(validFrom) && integer(validUntil) && signed <= validFrom && validFrom < validUntil && text(docType), 'MDOC_VALIDITY');
  requireThat(isNativeBuffer(certificate), 'MDOC_CERTIFICATE');
  let selectedCertificate;
  try { selectedCertificate = nativeUint8Copy(certificate); }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  requireThat(selectedCertificate.length > 0, 'MDOC_CERTIFICATE');
  const ds = certificateDetails(selectedCertificate);
  const issuerKey = createPublicKey(privateKey);
  requireThat(issuerAlgorithm(issuerKey) !== -7, 'MDOC_ISSUER_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED');
  // Refuse a classical device key before reading or encoding any of its coordinates.
  requireThat(holderJWK?.kty !== 'EC', 'MDOC_HOLDER_KEY_UNSUPPORTED', 'UNSUPPORTED');
  const algorithm = signingIssuerAlgorithm(issuerKey);
  requireThat(algorithm && same(spki(ds.publicKey), spki(issuerKey)), 'MDOC_ISSUER_KEY');
  const deviceKey = coseKey(holderJWK);
  const nameSpaces = new Map(), valueDigests = new Map();
  for (const [namespace, data] of issuerEntries(namespaces, 'MDOC_NAMESPACES')) {
    requireThat(!nameSpaces.has(namespace), 'MDOC_NAMESPACES');
    const values = types.isMap(data) ? data : new Map(issuerEntries(data, 'MDOC_DIGEST_TABLE'));
    const items = [], digests = new Map(); let id = 0;
    for (const [elementIdentifier, elementValue] of values) {
      const item = embedded({ digestID: id, random: randomBytes(32), elementIdentifier, elementValue });
      items.push(item); digests.set(id++, hash('sha256', encode(item)));
    }
    nameSpaces.set(namespace, items); valueDigests.set(namespace, digests);
  }
  const mso = { version: '1.0', digestAlgorithm: 'SHA-256', valueDigests, deviceKeyInfo: { deviceKey }, docType, validityInfo: { signed: stamp(signed), validFrom: stamp(validFrom), validUntil: stamp(validUntil) } };
  const protectedBytes = encode(new Map([[1, algorithm], [34, [-16, hash('sha256', selectedCertificate)]]])), payload = encode(embedded(mso));
  const signature = sign(issuerDigest(algorithm), encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]), issuerSignatureOptions(privateKey, algorithm));
  const credential = encode({ nameSpaces, issuerAuth: [protectedBytes, new Map([[33, selectedCertificate]]), payload, signature] });
  verifyIssuerSigned(credential, { issuerKey, certificate: selectedCertificate, docType, at: validFrom, allowPartial: false });
  return credential;
}

function externalDecision(callback, input, code) {
  requireThat(typeof callback === 'function', code + '_MISSING', 'INDETERMINATE');
  let snapshot;
  try {
    const value = callback(input);
    snapshot = value && typeof value.then !== 'function' ? { ...value } : undefined;
  } catch { requireThat(false, code + '_UNAVAILABLE', 'INDETERMINATE'); }
  requireThat(snapshot && ['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(snapshot.overall), code + '_RESULT');
  return snapshot;
}
const selectedMissingStatusFailures = new WeakSet();
export const isDeferredMissingStatusFailure = error => selectedMissingStatusFailures.has(error);
function throwSelectedMissingStatus() {
  try { requireThat(false, 'MDOC_STATUS_MISSING', 'INDETERMINATE'); }
  catch (error) { selectedMissingStatusFailures.add(error); throw error; }
}
function verifySigningCredentialInternal(credential, options = {}, deferMissingStatus = false, selectedBytes) {
  const {
  issuerKey, certificate, docType = SIGNING_DOCTYPE, namespace = SIGNING_NAMESPACE,
  profileID = BASE_PROFILE, documentKeyMode = 'INDEPENDENT_PQ', authorizeIssuer, resolveStatus,
  stateTime, knowledgeTime, statusEvidence, trustAnchorCertificate,
  allowLegacyClassical = false, classicalDeadlines, classicalCoverage,
  historicalS2,
  } = options;
  requireThat(integer(stateTime) && integer(knowledgeTime) && stateTime <= knowledgeTime, 'MDOC_VALIDATION_TIME');
  const { classicalDeadlines: deadlines, classicalCoverage: coverage } =
    selectClassicalOptions({ classicalDeadlines, classicalCoverage });
  const retainedStatusEvidence = statusEvidence === undefined ? undefined : copy(statusEvidence);
  // The ES256 issuerAuth deadline is judged once below, after the selected profile admits v2.
  // Only v3 refuses an x5chain array of one certificate; as a shape error it precedes every UNSUPPORTED result.
  const validated = issuerSignedAt(credential, { issuerKey, certificate, docType, allowPartial: false,
    allowSingleCertificateArray: profileID !== BASE_PROFILE }, stateTime, selectedBytes);
  requireThat(validated.certificateBound, 'MDOC_CERTIFICATE_BINDING_REQUIRED');
  requireThat(!validated.mso.has('status'), 'MDOC_MSO_STATUS_UNSUPPORTED', 'UNSUPPORTED');
  const claims = validated.claims.get(namespace);
  requireThat(claims instanceof Map, 'MDOC_SIGNING_NAMESPACE');
  for (const name of ['subject_id', 'credential_id']) requireThat(Buffer.isBuffer(claims.get(name)) && claims.get(name).length === 32, 'MDOC_IDENTIFIER');
  requireThat(!same(claims.get('subject_id'), claims.get('credential_id')), 'MDOC_IDENTIFIER_REUSED');
  requireThat(text(claims.get('issuer')) && text(profileID) && claims.get('profile_id') === profileID, 'MDOC_PROFILE');
  const pqProfile = profileID === BASE_PROFILE;
  requireThat(historicalS2 === undefined || historicalS2 === 'DEFERRED_V2',
    'MDOC_HISTORICAL_S2_MODE', 'UNSUPPORTED');
  const deferredV2 = historicalS2 === 'DEFERRED_V2';
  requireThat(!deferredV2 || !pqProfile, 'MDOC_HISTORICAL_S2_MODE', 'UNSUPPORTED');
  requireThat(!deferredV2 || resolveStatus === undefined,
    'MDOC_HISTORICAL_STATUS_RESOLVER');
  requireThat(pqProfile || (allowLegacyClassical === true && isLegacyClassicalProfile(profileID)), 'MDOC_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  const authorizeStatusIssuer = deferredV2 ? options.authorizeStatusIssuer : undefined;
  if (pqProfile) requireThat(validated.issuerAlgorithm === -49 &&
    validated.holderPublicKey.asymmetricKeyType === 'ml-dsa-65', 'MDOC_PQC_AUTHENTICATION_REQUIRED');
  else requireThat(validated.issuerAlgorithm === -7 && p256(validated.holderPublicKey),
    'MDOC_LEGACY_AUTHENTICATION_REQUIRED');
  // The deadline is judged when the evidence is known, not at the historical stateTime.
  const issuerCoverage = pqProfile || deferredV2 ? undefined : requireClassicalCoverage({ deadlines,
    coverage, at: knowledgeTime, algorithm: 'ecdsa-p256', role: 'ISSUER_AUTH',
    signature: decode(validated.issuerAuthBytes)[3], certificate: validated.certificateBytes });
  const pqPath = pqProfile ? verifyPqcCertificatePath(validated.certificateChain, trustAnchorCertificate, stateTime) : undefined;
  requireThat(Array.isArray(claims.get('allowed_purposes')) && claims.get('allowed_purposes').length === 1 && claims.get('allowed_purposes')[0] === 'DOCUMENT_SIGN', 'MDOC_PURPOSE');
  requireThat(['INDEPENDENT_PQ', 'DEVICE_KEY', 'PASSKEY_KEY'].includes(documentKeyMode) && claims.get('document_key_mode') === documentKeyMode, 'MDOC_KEY_MODE');
  if (pqProfile) requireThat(documentKeyMode === 'INDEPENDENT_PQ', 'MDOC_PQC_DOCUMENT_KEY_REQUIRED');
  const keyBytes = claims.get('signing_key');
  requireThat(Buffer.isBuffer(keyBytes), 'MDOC_DOCUMENT_KEY');
  let publicKey;
  try { publicKey = createPublicKey({ key: keyBytes, type: 'spki', format: 'der' }); }
  catch { requireThat(false, 'MDOC_DOCUMENT_KEY'); }
  requireThat(same(spki(publicKey), keyBytes) && same(claims.get('signing_key_id'), hash('sha512', keyBytes)), 'MDOC_DOCUMENT_KEY_ID');
  documentKeyRelation(documentKeyMode, keyBytes, spki(validated.holderPublicKey));
  if (deferredV2) requireThat(p256(publicKey),
    'MDOC_HISTORICAL_DOCUMENT_ALGORITHM', 'UNSUPPORTED');
  if (pqProfile) requireThat(['ml-dsa-65', 'ml-dsa-87'].includes(publicKey.asymmetricKeyType), 'MDOC_PQC_DOCUMENT_KEY_REQUIRED');
  const issuerPathCertificates = pqPath ? [pqPath.trustAnchorCertificate, ...pqPath.path] :
    [validated.certificateBytes];
  const issuerPathKeys = issuerPathCertificates.map(value => spki(certificateDetails(value).publicKey));
  const holderKeyBytes = spki(validated.holderPublicKey);
  if (deferredV2) {
    // A P-256 point has multiple legal SPKI encodings; compare the imported point.
    const documentPoint = publicKey.export({ format: 'jwk' });
    const holderPoint = validated.holderPublicKey.export({ format: 'jwk' });
    requireThat(documentPoint.x !== holderPoint.x || documentPoint.y !== holderPoint.y,
      'MDOC_KEY_ROLE_COLLISION');
  }
  requireThat(issuerPathKeys.every(value =>
    !same(keyBytes, value) && (!pqProfile || !same(holderKeyBytes, value))),
  'MDOC_KEY_ROLE_COLLISION');
  const status = claims.get('status');
  fields(status, ['status_list']);
  const reference = status.get('status_list');
  // Token Status List draft 22 section 6.3: StatusListInfo must contain at least uri and idx.
  requireThat(reference instanceof Map && reference.has('uri') && reference.has('idx'), 'MDOC_FIELDS');
  const referenceURI = reference.get('uri');
  let uri;
  try { uri = new URL(referenceURI); } catch { requireThat(false, 'MDOC_STATUS_REFERENCE'); }
  requireThat(typeof referenceURI === 'string' && uri.protocol === 'https:' &&
    !uri.username && !uri.password && !uri.hash && (!pqProfile || !referenceURI.includes('#')) &&
    uri.href === referenceURI && integer(reference.get('idx')), 'MDOC_STATUS_REFERENCE');
  const common = { issuer: claims.get('issuer'), docType, namespace, profileID, documentKeyMode, purpose: 'DOCUMENT_SIGN',
    statusAlgorithm: pqProfile ? 'ML-DSA-65' : 'ES256', stateTime, knowledgeTime };
  // Invalid evidence above takes precedence; no policy sees a path with unprocessed critical semantics.
  if (pqPath) requireThat(!hasUnsupportedCriticalExtension(pqPath.path),
    'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED', 'UNSUPPORTED');
  const authorization = externalDecision(authorizeIssuer, { ...common, certificate: ownedBytes(validated.certificateBytes),
    certificateChain: validated.certificateChain.map(ownedBytes),
    trustAnchorCertificate: pqPath && ownedBytes(pqPath.trustAnchorCertificate),
    ...(pqProfile ? { msoValidity: { signed: validated.validity.signed,
      validFrom: validated.validity.validFrom, validUntil: validated.validity.validUntil } } : {}),
    credentialID: ownedBytes(claims.get('credential_id')) }, 'MDOC_ISSUER_AUTHORIZATION');
  requireThat(authorization.overall === 'VALID', 'MDOC_ISSUER_AUTHORIZATION', authorization.overall);
  const statusRequest = { ...common, reference: { uri: reference.get('uri'), idx: reference.get('idx') }, credentialID: ownedBytes(claims.get('credential_id')), certificate: ownedBytes(validated.certificateBytes),
    ...(pqPath ? { documentPublicKey: ownedBytes(keyBytes),
      holderPublicKey: ownedBytes(holderKeyBytes) } : {}),
    ...(pqPath ? { certificateChain: pqPath.path.map(ownedBytes) } : {}),
    ...(pqPath ? { trustAnchorCertificate: ownedBytes(pqPath.trustAnchorCertificate) } : {}),
    evidence: retainedStatusEvidence };
  const decision = deferredV2 ? verifyLegacyStatusToken(statusRequest) :
    externalDecision(resolveStatus, statusRequest, 'MDOC_STATUS');
  const outcomes = { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID', STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE', CONFLICTING: 'INDETERMINATE', UNSUPPORTED: 'UNSUPPORTED' };
  requireThat(typeof decision.status === 'string' && Object.hasOwn(outcomes, decision.status) &&
    outcomes[decision.status] === decision.overall, 'MDOC_STATUS_RESULT');
  if (pqProfile && decision.status === 'GOOD') requireThat(decision.algorithm === 'ML-DSA-65', 'MDOC_PQC_STATUS_REQUIRED');
  if (deferredV2 && decision.verifiedSignature) {
    const statusAuthorization = externalDecision(authorizeStatusIssuer, {
      issuer: claims.get('issuer'), profileID, purpose: 'STATUS_SIGN',
      uri: reference.get('uri'), certificate: ownedBytes(validated.certificateBytes),
      signatureHash: decision.verifiedSignature.signatureHash,
      stateTime, knowledgeTime, tokenTimes: decision.tokenTimes,
    }, 'MDOC_STATUS_ISSUER_AUTHORIZATION');
    requireThat(statusAuthorization.overall === 'VALID', 'MDOC_STATUS_ISSUER_AUTHORIZATION',
      statusAuthorization.overall);
  }
  const pendingStatusMissing = deferMissingStatus && pqProfile && decision.status === 'MISSING';
  if (!pendingStatusMissing)
    requireThat(decision.overall === 'VALID', 'MDOC_STATUS_' + decision.status, decision.overall);
  const issuerSignature = decode(validated.issuerAuthBytes)[3];
  const issuerPending = deferredV2 ? Object.freeze({ role: 'ISSUER_AUTH',
    algorithm: 'ecdsa-p256', deadline: deadlines['ecdsa-p256'], tier: classicalTier('ecdsa-p256'),
    signatureHash: hash('sha256', issuerSignature).toString('hex'),
    certificateHash: hash('sha256', validated.certificateBytes).toString('hex') }) : undefined;
  const statusPending = deferredV2 ? Object.freeze({ ...decision.verifiedSignature,
    deadline: deadlines['ecdsa-p256'], tier: classicalTier('ecdsa-p256') }) : undefined;
  return { result: { ...validated,
    overall: deferredV2 ? 'INDETERMINATE' : decision.overall,
    ...(deferredV2 ? { reason: 'MDOC_CLASSICAL_S2_PENDING',
      s2Pending: Object.freeze([issuerPending, statusPending]) } : {}),
    signingClaims: claims, publicKey, documentKeyMode,
    status: decision, authorization, pqPath, representationHash: hash('sha512', validated.credential),
    ...(issuerCoverage ? { classicalCoverage: [issuerCoverage] } : {}) },
    pendingStatusMissing };
}

export function verifySigningCredential(credential, options) {
  const selectedBytes = selectedIssuerCredential(credential, true);
  return verifySigningCredentialInternal(credential, options, false, selectedBytes).result;
}

function signatureParameters(document, options, signing = false) {
  const { credential, publicKey } = options;
  const verificationHeaders = signing ? undefined : options.requiredProtectedHeaders;
  requireThat(isNativeBuffer(document) && isNativeBuffer(credential), 'MDOC_DOCUMENT_BYTES');
  // Signing produces ML-DSA only; ES256 remains a verification-only suite.
  const algorithm = (signing ? { 'ml-dsa-65': -49, 'ml-dsa-87': -50 } :
    { 'ml-dsa-65': -49, 'ml-dsa-87': -50, ec: -7 })[publicKey?.asymmetricKeyType];
  requireThat(algorithm && (algorithm !== -7 || p256(publicKey)), 'MDOC_DOCUMENT_ALGORITHM', 'UNSUPPORTED');
  // Signing retains both inputs before application headers can execute caller code.
  const signedDocument = signing ? nativeUint8Copy(document) : undefined;
  const signedCredential = signing ? nativeUint8Copy(credential) : undefined;
  const receivedHeaders = signing ? options.requiredProtectedHeaders : verificationHeaders;
  const requiredProtectedHeaders = receivedHeaders === undefined ? new Map() : receivedHeaders;
  requireThat(types.isMap(requiredProtectedHeaders), 'MDOC_REQUIRED_HEADERS');
  // Capture each pair before advancing an iterator that may reuse its entry array.
  const selectedEntries = [];
  const maxHeaderEntries = Math.floor((DEFAULT_CBOR_MAX_ITEMS - 1) / 2);
  for (const pair of requiredProtectedHeaders) {
    requireThat(selectedEntries.length < maxHeaderEntries, 'CBOR_ITEM_BUDGET');
    const [key, value] = pair;
    selectedEntries.push([key, value]);
  }
  const selectedHeaders = new Map(selectedEntries);
  requireThat(selectedHeaders.size === selectedEntries.length, 'MDOC_REQUIRED_HEADERS');
  const eligibleLabel = key => text(key) || Number.isSafeInteger(key) ||
    (typeof key === 'bigint' && key >= -0x10000000000000000n && key <= 0xffffffffffffffffn);
  requireThat([...selectedHeaders.keys()].every(key => eligibleLabel(key) &&
    ![1, 2, 3, 1n, 2n, 3n, CREDENTIAL_HEADER].includes(key)), 'MDOC_REQUIRED_HEADERS');
  const extensions = copy(selectedHeaders);
  const headers = new Map([[1, algorithm], [2, [CREDENTIAL_HEADER, ...extensions.keys()]], [3, 'application/certconcord-mdoc-document'], [CREDENTIAL_HEADER, hash('sha512', signing ? signedCredential : credential)], ...extensions]);
  const protectedBytes = encode(headers), payload = signing ? signedDocument : nativeUint8Copy(document);
  return { algorithm, protectedBytes, payload,
    tbs: encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]), publicKey };
}
function verifyDocumentValue(parameters, signature) {
  return isNativeBuffer(signature) && (parameters.algorithm === -7 ? signature.length === 64 : signature.length === (parameters.algorithm === -49 ? 3309 : 4627)) && verify(parameters.algorithm === -7 ? 'sha256' : null, parameters.tbs, parameters.algorithm === -7 ? { key: parameters.publicKey, dsaEncoding: 'ieee-p1363' } : parameters.publicKey, signature);
}
export function prepareDocumentSignature(document, options) {
  const { algorithm, protectedBytes, tbs, publicKey } = signatureParameters(document, options, true);
  return { tbs: nativeUint8Copy(tbs), algorithm, finish(signature) {
    requireThat(isNativeBuffer(signature), 'MDOC_DOCUMENT_SIGNATURE');
    const retainedSignature = nativeUint8Copy(signature);
    requireThat(verifyDocumentValue({ algorithm, tbs, publicKey }, retainedSignature),
      'MDOC_DOCUMENT_SIGNATURE');
    return encode([protectedBytes, new Map(), null, retainedSignature]);
  } };
}
export function verifyDocumentSignature(signature, document, options) {
  const value = decode(signature);
  requireThat(Array.isArray(value) && value.length === 4 && Buffer.isBuffer(value[0]) && value[1] instanceof Map && value[1].size === 0 && value[2] === null && Buffer.isBuffer(value[3]), 'MDOC_DOCUMENT_COSE');
  const headers = value[0].length ? decode(value[0]) : new Map();
  requireThat(headers instanceof Map, 'COSE_HEADERS');
  requireThat(headers.has(1) && coseLabel(headers.get(1)), 'COSE_ALGORITHM_STRUCTURE');
  const algorithm = headers.get(1);
  requireThat([-49, -50, -7].includes(algorithm), 'MDOC_DOCUMENT_ALGORITHM', 'UNSUPPORTED');
  const parameters = signatureParameters(document, options);
  requireThat(algorithm === parameters.algorithm, 'MDOC_DOCUMENT_ALGORITHM_MISMATCH');
  const received = { ...parameters,
    tbs: encode(['Signature1', value[0], Buffer.alloc(0), parameters.payload]) };
  requireThat(verifyDocumentValue(received, value[3]), 'MDOC_DOCUMENT_SIGNATURE');
  requireThat(same(value[0], parameters.protectedBytes), 'MDOC_DOCUMENT_PROTECTED_HEADERS');
  return { tbs: received.tbs, signature: nativeUint8Copy(value[3]) };
}
export function verifySignedDocument(document, signature, credential, options) {
  let byteInputs;
  try { byteInputs = isNativeBuffer(document) && isNativeBuffer(signature) && isNativeBuffer(credential); }
  catch { throw new Error('Untrusted document input type could not be checked'); }
  requireThat(byteInputs, 'MDOC_DOCUMENT_BYTES');
  const signatureView = boundedCborView(signature), credentialView = boundedCborView(credential);
  let retainedDocument, retainedSignature, retainedCredential, retainedOptions;
  try {
    retainedDocument = nativeUint8Copy(document);
    retainedSignature = nativeUint8Copy(signatureView);
    retainedCredential = nativeUint8Copy(credentialView);
    // Fix the selected header policy before reading another caller-defined property.
    const configuredHeaders = options.requiredProtectedHeaders;
    const retainedHeaders = copy(configuredHeaders ?? new Map());
    const configuredCertificate = options.certificate;
    if (!types.isUint8Array(configuredCertificate))
      throw new Error('Configured certificate bytes are not a native byte view');
    const retainedCertificate = nativeUint8Copy(configuredCertificate);
    const configuredAnchor = options.trustAnchorCertificate;
    if (configuredAnchor !== undefined && !types.isUint8Array(configuredAnchor))
      throw new Error('Configured trust anchor bytes are not a native byte view');
    const retainedAnchor = configuredAnchor === undefined ? undefined : nativeUint8Copy(configuredAnchor);
    // Fix each remaining mutable selection before reading another property.
    const configuredStatusEvidence = options.statusEvidence;
    const retainedStatus = configuredStatusEvidence === undefined ? undefined : copy(configuredStatusEvidence);
    // Caller contract: trusted configuration supplies a genuine native public KeyObject.
    const configuredIssuerKey = options.issuerKey;
    const issuerKey = configuredIssuerKey === undefined ? undefined : createPublicKey({
      key: configuredIssuerKey.export({ format: 'der', type: 'spki' }), type: 'spki', format: 'der',
    });
    if (issuerKey && !nativeKeyEquals.call(configuredIssuerKey, issuerKey))
      throw new Error('Configured issuer key differs from exported key');
    const { docType, namespace, profileID, documentKeyMode, authorizeIssuer,
      resolveStatus, stateTime, knowledgeTime, allowLegacyClassical,
      classicalDeadlines, classicalCoverage, historicalS2 } = options;
    const authorizeStatusIssuer = historicalS2 === 'DEFERRED_V2' && resolveStatus === undefined &&
      allowLegacyClassical === true && isLegacyClassicalProfile(profileID ?? BASE_PROFILE) ?
      options.authorizeStatusIssuer : undefined;
    retainedOptions = { certificate: retainedCertificate, issuerKey,
      trustAnchorCertificate: retainedAnchor, requiredProtectedHeaders: retainedHeaders,
      statusEvidence: retainedStatus, docType, namespace, profileID,
      documentKeyMode, authorizeIssuer, resolveStatus, stateTime,
      knowledgeTime, allowLegacyClassical, classicalDeadlines, classicalCoverage,
      historicalS2, authorizeStatusIssuer };
  } catch { throw new Error('Untrusted document inputs could not be copied'); }
  // Validate the S2 options and fix the deadline table before any callback can alter the caller's object.
  Object.assign(retainedOptions, selectClassicalOptions(retainedOptions));
  const { result: validated, pendingStatusMissing } =
    verifySigningCredentialInternal(retainedCredential, retainedOptions, true);
  let documentSignature;
  try {
    documentSignature = verifyDocumentSignature(retainedSignature, retainedDocument,
      { credential: validated.credential, publicKey: validated.publicKey,
        requiredProtectedHeaders: retainedOptions.requiredProtectedHeaders });
  } catch (error) {
    const failure = validationFailure(error);
    if (!pendingStatusMissing ||
      (failure?.overall === 'INVALID' && failure.reason === 'MDOC_DOCUMENT_SIGNATURE')) throw error;
    requireThat(false, 'MDOC_STATUS_MISSING', 'INDETERMINATE');
  }
  if (pendingStatusMissing) throwSelectedMissingStatus();
  if (retainedOptions.historicalS2 === 'DEFERRED_V2') {
    requireThat(documentSignature.signature.length === 64, 'MDOC_DOCUMENT_SIGNATURE');
    const documentPending = Object.freeze({ role: 'DOCUMENT_SIGNATURE',
      algorithm: 'ecdsa-p256', deadline: retainedOptions.classicalDeadlines['ecdsa-p256'],
      tier: classicalTier('ecdsa-p256'), signatureHash: hash('sha256', documentSignature.signature).toString('hex') });
    return { ...validated, documentSignature,
      s2Pending: Object.freeze([...validated.s2Pending, documentPending]) };
  }
  if (p256(validated.publicKey)) {
    const documentCoverage = requireClassicalCoverage({ deadlines: retainedOptions.classicalDeadlines,
      coverage: retainedOptions.classicalCoverage, at: retainedOptions.knowledgeTime, algorithm: 'ecdsa-p256',
      role: 'DOCUMENT_SIGNATURE', signature: documentSignature.signature });
    if (documentCoverage) return { ...validated, documentSignature,
      classicalCoverage: [...(validated.classicalCoverage ?? []), documentCoverage] };
  }
  return { ...validated, documentSignature };
}
export function evaluateSignedDocument(...arguments_) {
  try { return verifySignedDocument(...arguments_); }
  catch (error) { return validationFailure(error) ?? { overall: 'INVALID', reason: 'MDOC_MALFORMED' }; }
}
