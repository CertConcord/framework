import { createHash, createPublicKey, KeyObject, randomBytes, sign, verify, X509Certificate } from 'node:crypto';
import { types } from 'node:util';
import { Tag, DEFAULT_CBOR_MAX_ITEMS, boundedCborView, encode, encodeBounded, decode, get, embedded, unembed, coseKeyForType, coseJWK } from './cbor.mjs';
import { documentKeyRelation, hasPublicPoint, isP256 } from './key-relation.mjs';
import { requireThat, validationFailure } from './errors.mjs';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { bindCallback, classicalTier, requireClassicalCoverage, selectClassicalException,
  selectClassicalOptions } from './classical-deadline.mjs';
import { verifyLegacyStatusToken } from './legacy-status-token.mjs';
import { certificateActiveAt, certificateExtensionsReadable, certificateKeyIs, certificatePublicKey, certificateRolesHold,
  certificateSignatureHolds, certificateValidity, hasUnprocessedConstraint, hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';
import { BASE_PROFILE, PQ87_PROFILE, selectPqProfile } from './profiles.mjs';

export const SIGNING_DOCTYPE = 'org.certconcord.signer.1';
export const SIGNING_NAMESPACE = SIGNING_DOCTYPE;
export { BASE_PROFILE, PQ87_PROFILE };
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
// The last second that a Date can hold.
const LAST_SECOND = 8640000000000;
function stamp(value) {
  requireThat(value <= LAST_SECOND, 'MDOC_TIME');
  return new Tag(0, new Date(value * 1000).toISOString().replace('.000Z', 'Z'));
}
// Finite key/suite incompatibility table, not an implementation of the COSE registry.
const knownIssuerAlgorithms = new Set([-7, -35, -36, -8, -19, -53, -48, -49, -50, -51, -52]);
const issuerAlgorithm = key => ({ ec: isP256(key) ? -7 : undefined, 'ml-dsa-65': -49, 'ml-dsa-87': -50 })[key?.asymmetricKeyType];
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
function requireStatusURI(uri, refuseFragment = true) {
  let parsed;
  try { parsed = new URL(uri); } catch { requireThat(false, 'MDOC_STATUS_REFERENCE'); }
  requireThat(typeof uri === 'string' && parsed.protocol === 'https:' &&
    !parsed.username && !parsed.password && !parsed.hash && (!refuseFragment || !uri.includes('#')) &&
    parsed.href === uri, 'MDOC_STATUS_REFERENCE');
}
function statusListReference(uri, idx, refuseFragment = true) {
  requireStatusURI(uri, refuseFragment);
  requireThat(integer(idx), 'MDOC_STATUS_REFERENCE');
  return { uri, idx };
}
const MSO_MECHANISMS = new Map([['MSO', 'status_list'], ['MSO_IDENTIFIER_LIST', 'identifier_list']]);
// The caller selected one mechanism in the MSO as the only status reference. Shape errors come first, then
// the values of the reference, then members that this profile does not select. No signed reference is
// left unread. The caller selects separately whether a certificate may name the trust point of the list signer.
function msoStatusReference(status, namespaceStatus, mechanism, trustPoint) {
  let unselected = hasUnselectedMember(status, [], [mechanism]);
  requireThat(status.size > 0, 'MDOC_FIELDS');
  const requireCertificateShape = info =>
    requireThat(!info.has('certificate') || Buffer.isBuffer(info.get('certificate')), 'MDOC_FIELDS');
  const optional = trustPoint ? ['certificate'] : [];
  if (status.has('identifier_list')) {
    const info = status.get('identifier_list'), id = info instanceof Map ? info.get('id') : undefined;
    const others = hasUnselectedMember(info, ['id', 'uri'], optional), uri = info.get('uri');
    requireThat(Buffer.isBuffer(id) && (mechanism === 'identifier_list' || typeof uri === 'string'), 'MDOC_FIELDS');
    requireCertificateShape(info);
    if (mechanism === 'identifier_list') unselected = others || unselected;
  }
  if (status.has('status_list')) {
    const info = status.get('status_list');
    unselected = hasUnselectedMember(info, ['uri', 'idx'], optional) || unselected;
    requireCertificateShape(info);
    const uri = info.get('uri'), idx = info.get('idx');
    requireThat(mechanism === 'status_list' ||
      (typeof uri === 'string' && (Number.isInteger(idx) || typeof idx === 'bigint')), 'MDOC_FIELDS');
  }
  const selected = status.get(mechanism);
  let reference;
  if (selected && mechanism === 'status_list') reference = statusListReference(selected.get('uri'), selected.get('idx'));
  else if (selected) {
    reference = { uri: selected.get('uri'), id: selected.get('id') };
    requireStatusURI(reference.uri);
    requireThat(reference.id.length > 0, 'MDOC_STATUS_REFERENCE');
  }
  if (selected?.has('certificate')) reference.certificate = selected.get('certificate');
  requireThat(!unselected, 'MDOC_MSO_STATUS_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(!namespaceStatus, 'MDOC_STATUS_REFERENCE_DUPLICATE', 'UNSUPPORTED');
  return reference;
}
const textArray = value => Array.isArray(value) && value.length > 0 && value.every(item => typeof item === 'string');
// Only the shape is checked here. Which grant an entry admits is decided by the entry.
function requireDeviceKeyInfoShape(keyInfo) {
  if (keyInfo.has('keyAuthorizations')) {
    const authorizations = keyInfo.get('keyAuthorizations');
    hasUnselectedMember(authorizations, []);
    const namespaces = authorizations.get('nameSpaces'), elements = authorizations.get('dataElements');
    requireThat(authorizations.size > 0 && (!authorizations.has('nameSpaces') || textArray(namespaces)), 'MDOC_FIELDS');
    // A namespace is authorized as a whole or by element, not both. A set keeps the cost linear in the number of names.
    const whole = new Set(namespaces);
    requireThat(!authorizations.has('dataElements') || (elements instanceof Map && elements.size > 0 &&
      [...elements].every(([namespace, names]) => typeof namespace === 'string' && textArray(names) &&
        !whole.has(namespace))), 'MDOC_FIELDS');
  }
  if (keyInfo.has('keyInfo')) {
    const labels = keyInfo.get('keyInfo');
    requireThat(labels instanceof Map && [...labels.keys()].every(label => typeof label !== 'string'), 'MDOC_FIELDS');
  }
}
// The one device-signed element that a caller can select, and the only grant that admits it.
export const HOLDER_APPROVAL_NAMESPACE = 'org.certconcord.signer.1.device';
export const HOLDER_APPROVAL_ELEMENT = 'document_approval';
function grantsElement(authorizations, namespace, elementIdentifier) {
  const elements = authorizations.get('dataElements'), names = elements?.get(namespace);
  return authorizations.size === 1 && elements?.size === 1 &&
    names?.length === 1 && names[0] === elementIdentifier;
}
export function selectGrantedElement(value) {
  if (value === undefined) return undefined;
  const code = 'MDOC_GRANT_SELECTION';
  requireThat(value !== null && typeof value === 'object' && !types.isProxy(value), code);
  const prototype = Object.getPrototypeOf(value), keys = Reflect.ownKeys(value);
  requireThat((prototype === Object.prototype || prototype === null) && keys.length === 2 &&
    keys.includes('namespace') && keys.includes('elementIdentifier'), code);
  let namespace, elementIdentifier;
  try { ({ namespace, elementIdentifier } = value); }
  catch { requireThat(false, code); }
  requireThat(text(namespace) && text(elementIdentifier) && namespace !== HOLDER_APPROVAL_NAMESPACE, code);
  return { namespace, elementIdentifier };
}
export function refuseGrantSelection(grantedElement) {
  requireThat(grantedElement === undefined, 'MDOC_GRANT_SELECTION_MODE', 'UNSUPPORTED');
}
const HOLDER_APPROVAL_MODE = 'DOCUMENT_SIGNATURE_INPUT';
// An entry that does not see the holder proof refuses the option instead of ignoring it.
export function refuseHolderApproval(holderApproval) {
  requireThat(holderApproval === undefined, 'MDOC_HOLDER_APPROVAL_MODE', 'UNSUPPORTED');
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
// A post-quantum profile fixes the algorithm of the holder key, so for an entry that selects one such a key is INVALID.
// The path, the document signature, the authorization and the status are checked later, so nothing is known about them here.
export function requireProfileDeviceKey(pqProfile, code, read) {
  try { return read(); }
  catch (error) {
    if (pqProfile) requireThat(validationFailure(error)?.reason !== 'MDOC_DEVICE_KEY_UNSUPPORTED', code);
    throw error;
  }
}
// `publicKey` is undefined when this component does not implement the algorithm of the key.
function certificateDetails(bytes) {
  requireThat(isNativeBuffer(bytes) && bytes.length > 0, 'MDOC_CERTIFICATE');
  let certificate, publicKey;
  // The parser reads the key later than the certificate. An ML-DSA-65 or ML-DSA-87 key algorithm with parameters is refused there.
  try { certificate = new X509Certificate(bytes); publicKey = certificatePublicKey(certificate); }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  requireThat(same(certificate.raw, bytes), 'MDOC_CERTIFICATE_ENCODING');
  return { certificate, publicKey, ...certificateValidity(certificate) };
}
// The links of a leaf-first path at one time. `end` is the certificate above the last one, if the caller has it.
function certificateLinksHold(certificates, end, at, keyType) {
  return certificates.every((child, i) => {
    const parent = certificates[i + 1] ?? end;
    return certificateKeyIs(child, keyType) && certificateActiveAt(child, at) &&
      (i === 0 ? !child.ca : child.ca) &&
      (!parent || (child.issuer === parent.subject && certificateSignatureHolds(child, parent)));
  }) && certificateRolesHold(certificates.map(value => value.raw));
}
// The other key is always of an implemented algorithm, so a key of any other algorithm is not the same key.
const implementedKeys = certificates => certificates.map(certificatePublicKey).filter(Boolean).map(spki);
const requireImplementedKeys = certificates =>
  requireThat(certificates.every(certificatePublicKey), 'MDOC_CERTIFICATE_KEY_UNSUPPORTED', 'UNSUPPORTED');
function requireSeparateKey(key, authorities) {
  requireThat(implementedKeys(authorities).every(value => !same(spki(key), value)), 'MDOC_KEY_ROLE_COLLISION');
}
// Issuance has no `root`, so it cannot judge the signature and the issuer name of the last certificate.
function requirePathBelow(chain, root, at, keyType) {
  const certificates = chain.map(bytes => certificateDetails(bytes).certificate);
  requireThat((!root || certificates.every(value => !same(value.raw, root.raw))) &&
    certificateLinksHold(certificates, root, at, keyType), 'MDOC_PQC_TRUST_PATH');
  requireSeparateKey(certificates[0].publicKey, [...(root ? [root] : []), ...certificates.slice(1)]);
  return certificates;
}
function verifyPqcCertificatePath(chain, trustAnchorCertificate, at, keyType, retained = false) {
  requireThat(Buffer.isBuffer(trustAnchorCertificate) || types.isUint8Array(trustAnchorCertificate),
    'MDOC_PQC_TRUST_ANCHOR_MISSING', 'INDETERMINATE');
  let anchor;
  try { anchor = retained ? trustAnchorCertificate : nativeUint8Copy(trustAnchorCertificate); }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  const root = certificateDetails(anchor).certificate;
  requireThat(certificateKeyIs(root, keyType) && root.ca && root.subject === root.issuer &&
    certificateSignatureHolds(root, root) && certificateActiveAt(root, at), 'MDOC_PQC_TRUST_PATH');
  const certificates = requirePathBelow(chain, root, at, keyType);
  // `pqPath` is a part of the public result, so the function stays outside it.
  return { pqPath: { trustAnchorCertificate: ownedBytes(root.raw), path: certificates.map(value => ownedBytes(value.raw)) },
    requireKeys: () => requireImplementedKeys([root, ...certificates]) };
}
function issuerAuth(value) {
  requireThat(Array.isArray(value) && value.length === 4 && Buffer.isBuffer(value[0]) && value[1] instanceof Map && Buffer.isBuffer(value[2]) && Buffer.isBuffer(value[3]), 'MDOC_ISSUER_AUTH');
  const headers = value[0].length ? decode(value[0]) : new Map(), unprotected = value[1];
  requireThat(headers instanceof Map, 'COSE_HEADERS');
  requireThat(headers.has(1) && coseLabel(headers.get(1)), 'COSE_ALGORITHM_STRUCTURE');
  requireThat(!unprotected.has(1) && !unprotected.has(2), 'COSE_HEADERS');
  const critical = headers.get(2);
  if (headers.has(2)) requireThat(Array.isArray(critical) && critical.length > 0 &&
    critical.every(key => coseLabel(key) && headers.has(key)) &&
    new Set(critical).size === critical.length, 'COSE_CRITICAL_STRUCTURE');
  // Every protected label is looked up before the signature is verified, so a set keeps the cost linear in their number.
  const criticalLabels = new Set(critical);
  requireThat([...headers.keys()].every(key => [1, 2, 33, 34].includes(key) || criticalLabels.has(key)) && [...unprotected.keys()].every(key => key === 33), 'COSE_HEADERS');
  requireThat(!(headers.has(33) && unprotected.has(33)), 'MDOC_CERTIFICATE_LOCATION');
  const chain = headers.get(33) ?? unprotected.get(33);
  const certificates = Array.isArray(chain) ? chain : [chain];
  requireThat(certificates.length <= 8 && certificates.every(item => Buffer.isBuffer(item) && item.length > 0) &&
    // RFC 9360 section 2: COSE_X509 = bstr / [ 2*certs: bstr ]. An array also cannot be empty.
    (!Array.isArray(chain) || chain.length > 1), 'MDOC_CERTIFICATE_CHAIN');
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

function issuerSignedFacts(credential, { issuerKey, certificate, docType = SIGNING_DOCTYPE, allowPartial = false, grantedElement }, at,
  selectedBytes, admitApprovalGrant = false, unsigned = false, retainedCertificate = false) {
  requireThat(typeof allowPartial === 'boolean', 'MDOC_ALLOW_PARTIAL_OPTION');
  const bytes = selectedBytes ?? selectedIssuerCredential(credential);
  const is = decode(bytes);
  fields(is, ['nameSpaces', 'issuerAuth']);
  requireThat(types.isUint8Array(certificate), 'MDOC_CERTIFICATE');
  const ds = certificateDetails(retainedCertificate ? certificate : nativeUint8Copy(certificate));
  // A key of an algorithm that is not implemented is noted here, and reported where the signature would be verified.
  const selectedAlgorithm = issuerAlgorithm(ds.publicKey);
  requireThat(!ds.publicKey || (selectedAlgorithm === issuerAlgorithm(issuerKey) && same(spki(ds.publicKey), spki(issuerKey))), 'MDOC_ISSUER_KEY');
  if (at !== undefined) requireThat(ds.notBefore <= at && at < ds.notAfter, 'MDOC_CERTIFICATE_VALIDITY');
  const auth = issuerAuth(get(is, 'issuerAuth'));
  requireThat(same(auth.certificates[0], ds.certificate.raw), 'MDOC_ISSUER_PIN');
  const algorithm = auth.headers.get(1);
  // -49 and -50 name one ML-DSA parameter set each, so no key of another algorithm made the signature. The other labels,
  // ES256 (-7) included, are not compared with a key that is not implemented.
  const compared = ds.publicKey ? knownIssuerAlgorithms.has(algorithm) : algorithm === -49 || algorithm === -50;
  requireThat(!compared || algorithm === selectedAlgorithm, 'MDOC_ISSUER_ALGORITHM_MISMATCH');
  requireThat(ds.publicKey, 'MDOC_ISSUER_KEY_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(algorithm === selectedAlgorithm, 'COSE_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED');
  // Evaluate the selected signature over retained bytes before unimplemented critical or MSO
  // semantics. Unknown algorithms do not authorize guessing another suite's mathematics.
  // Verify with the public key parsed from the pinned certificate. A caller-supplied
  // key-like object can claim that key through export() while crypto.verify uses its key field.
  // Only issuance passes `unsigned`, for a credential that it has not signed yet.
  requireThat(unsigned || (auth.value[3].length === issuerSignatureLength(algorithm) && verify(issuerDigest(algorithm), encode(['Signature1', auth.value[0], Buffer.alloc(0), auth.value[2]]), issuerSignatureOptions(ds.publicKey, algorithm), auth.value[3])), 'COSE_SIGNATURE');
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
    if (allowPartial !== true) requireThat(ids.size === digests.get(namespace).size, 'MDOC_INCOMPLETE_ISSUANCE');
    claims.set(namespace, values);
  }
  if (allowPartial !== true) requireThat(claims.size === digests.size, 'MDOC_INCOMPLETE_ISSUANCE');
  const keyInfo = get(mso, 'deviceKeyInfo');
  extended = hasUnselectedMember(keyInfo, ['deviceKey'], admitApprovalGrant || grantedElement ? ['keyAuthorizations'] : []) || extended;
  requireDeviceKeyInfoShape(keyInfo);
  const approvalGranted = admitApprovalGrant && keyInfo.has('keyAuthorizations');
  if (approvalGranted) extended = !grantsElement(keyInfo.get('keyAuthorizations'),
    HOLDER_APPROVAL_NAMESPACE, HOLDER_APPROVAL_ELEMENT) || extended;
  const elementGranted = Boolean(grantedElement) && keyInfo.has('keyAuthorizations');
  if (elementGranted) extended = !grantsElement(keyInfo.get('keyAuthorizations'),
    grantedElement.namespace, grantedElement.elementIdentifier) || extended;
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
    certificateBound: auth.certificateBound, validity,
    ...(admitApprovalGrant ? { approvalGranted } : {}), ...(grantedElement ? { elementGranted } : {}) };
}

// Original-byte mathematics and structure only, with no evaluation time or admission verdict.
export function inspectIssuerSigned(credential, options = {}) {
  const selectedBytes = selectedIssuerCredential(credential, true);
  const grantedElement = selectGrantedElement(options.grantedElement);
  const { issuerKey, certificate, docType = SIGNING_DOCTYPE, allowPartial = false } = options;
  return issuerSignedFacts(credential, { issuerKey, certificate, docType, allowPartial, grantedElement }, undefined, selectedBytes);
}

function issuerSignedAt(credential, options, at, selectedBytes, admitApprovalGrant, retainedCertificate = false) {
  requireThat(integer(at), 'MDOC_STATE_TIME');
  return issuerSignedFacts(credential, options, at, selectedBytes, admitApprovalGrant, false, retainedCertificate);
}

// Cryptographic issuer authentication at an explicit time. This does not admit an issuer.
// An ES256 issuerAuth at or after its tier deadline also needs post-quantum coverage, except
// for the named ISO 18013 identity live-use exception, which skips the deadline. Every ES256
// result reports its classical tier.
export function verifyIssuerSigned(credential, options = {}) {
  const selectedBytes = selectedIssuerCredential(credential, true);
  const grantedElement = selectGrantedElement(options.grantedElement);
  return verifySelectedIssuerSigned(selectedBytes, options, grantedElement);
}

// For the holder entry, which has the selection already. A position in a call is checked like the option.
export function verifySelectedIssuerSigned(selectedBytes, options, selected) {
  const grantedElement = selectGrantedElement(selected);
  const { issuerKey, certificate, docType = SIGNING_DOCTYPE, at,
    allowPartial = false, classicalDeadlines, classicalCoverage, classicalException } = options;
  const { classicalDeadlines: deadlines, classicalCoverage: coverage } =
    selectClassicalOptions({ classicalDeadlines, classicalCoverage: bindCallback(classicalCoverage, options) });
  const exception = selectClassicalException(classicalException);
  const facts = issuerSignedAt(undefined, { issuerKey, certificate, docType, allowPartial, grantedElement }, at, selectedBytes);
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
  const grantedElement = selectGrantedElement(options.grantedElement);
  return verifySelectedIssuerSignedDeferred(selectedBytes, options, grantedElement);
}

export function verifySelectedIssuerSignedDeferred(selectedBytes, options, selected) {
  const grantedElement = selectGrantedElement(selected);
  const { issuerKey, certificate, docType = SIGNING_DOCTYPE, at, allowPartial = false } = options;
  const facts = issuerSignedAt(undefined, { issuerKey, certificate, docType, allowPartial, grantedElement }, at, selectedBytes);
  requireThat(facts.issuerAlgorithm === -7 && facts.certificateBound,
    'MDOC_LEGACY_AUTHENTICATION_REQUIRED');
  return { ...facts, overall: 'INDETERMINATE', reason: 'MDOC_CLASSICAL_S2_PENDING' };
}

// For the presentation entry only: admit the holder approval grant. The entry must still check
// the approval, so this is not final admission.
export function verifyIssuerSignedForApproval(credential, options) {
  const { issuerKey, certificate, docType, at } = options;
  const selectedBytes = selectedIssuerCredential(credential, true);
  refuseGrantSelection(options.grantedElement);
  const facts = issuerSignedAt(credential, { issuerKey, certificate, docType }, at, selectedBytes, true);
  return { ...facts, overall: 'INDETERMINATE', reason: 'MDOC_HOLDER_APPROVAL_PENDING' };
}

const PREPARATION_OPTIONS = ['namespaces', 'holderJWK', 'certificate', 'certificateChain', 'docType', 'signed',
  'validFrom', 'validUntil', 'statusList', 'identifierList', 'holderApproval', 'profileID', 'grantedElement'];
// A signed credential without a member that the caller asked for would be misleading, so no name is ignored.
function requireIssuerOptions(options, names) {
  // A Proxy runs caller code even when only its property names are listed.
  requireThat(options !== null && typeof options === 'object' && !types.isProxy(options), 'MDOC_ISSUER_OPTION');
  requireThat(Reflect.ownKeys(options).every(name => names.includes(name)), 'MDOC_ISSUER_OPTION');
}
// The certificates between the document signer and the trust anchor, checked with the path rules of the verifier.
function issuerChain(certificateChain) {
  if (certificateChain === undefined) return [];
  requireThat(Array.isArray(certificateChain), 'MDOC_CERTIFICATE_CHAIN');
  const { length } = certificateChain;
  requireThat(length >= 1 && length <= 7, 'MDOC_CERTIFICATE_CHAIN');
  return Array.from({ length }, (_, i) => {
    const bytes = certificateChain[i];
    requireThat(isNativeBuffer(bytes), 'MDOC_CERTIFICATE_CHAIN');
    return certificateDetails(nativeUint8Copy(bytes)).certificate;
  });
}
function requireIssuerChain(leaf, chain, at, holderPublicKey) {
  // The trust anchor is the choice of the verifier and does not travel with the credential.
  requireThat(chain.every(value => value.subject !== value.issuer), 'MDOC_CERTIFICATE_CHAIN');
  const path = [leaf, ...chain];
  requireThat(certificateLinksHold(path, undefined, at, leaf.publicKey.asymmetricKeyType), 'MDOC_CERTIFICATE_CHAIN');
  for (const key of [leaf.publicKey, holderPublicKey]) requireSeparateKey(key, chain);
  requireThat(!hasUnsupportedCriticalExtension(path.map(value => value.raw)),
    'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED', 'UNSUPPORTED');
  requireImplementedKeys(chain);
}
// A constraint on a path that this component does not process is noted while the other checks run, and reported last: it
// replaces a success and an INDETERMINATE result. A proved fault or revocation keeps its result. `check` fills the note.
export function reportConstraintLast(check) {
  const note = { document: false, status: false };
  const refuse = () => {
    requireThat(!note.document, 'MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED', 'UNSUPPORTED');
    requireThat(!note.status, 'MDOC_STATUS_UNSUPPORTED', 'UNSUPPORTED');
  };
  let result;
  try { result = check(note); }
  catch (error) {
    if (validationFailure(error)?.overall === 'INDETERMINATE') refuse();
    throw error;
  }
  refuse();
  return result;
}
// An optional revocation reference for the MSO, with the certificate of its trust point if the caller has one.
function issuerStatus(statusList, identifierList) {
  if (statusList === undefined && identifierList === undefined) return undefined;
  requireThat(statusList === undefined || identifierList === undefined, 'MDOC_STATUS_REFERENCE');
  const [value, member] = statusList === undefined ? [identifierList, 'id'] : [statusList, 'idx'];
  const info = new Map(issuerEntries(value, 'MDOC_STATUS_REFERENCE'));
  requireThat([...info.keys()].every(name => ['uri', member, 'certificate'].includes(name)), 'MDOC_STATUS_REFERENCE');
  const uri = info.get('uri'), id = info.get('id'), certificate = info.get('certificate');
  let reference;
  if (member === 'idx') reference = statusListReference(uri, info.get('idx'));
  else {
    requireStatusURI(uri);
    requireThat(isNativeBuffer(id), 'MDOC_STATUS_REFERENCE');
    reference = { uri, id: nativeUint8Copy(id) };
    requireThat(reference.id.length > 0, 'MDOC_STATUS_REFERENCE');
  }
  if (certificate !== undefined) {
    requireThat(isNativeBuffer(certificate), 'MDOC_CERTIFICATE');
    const point = certificateDetails(nativeUint8Copy(certificate)).certificate;
    reference.certificate = point.raw;
    // The status verifier refuses a trust point with malformed extensions.
    requireThat(certificateExtensionsReadable(reference.certificate), 'MDOC_CERTIFICATE_ENCODING');
    requireImplementedKeys([point]);
  }
  return { [member === 'idx' ? 'status_list' : 'identifier_list']: reference };
}

// Everything except the signature. `signingKey` gives the public key of the issuer from the certificate or
// from the private key of the caller.
function issuerPreparation(options, signingKey, note) {
  const { namespaces, holderJWK, certificate, certificateChain, docType = SIGNING_DOCTYPE, signed,
    validFrom, validUntil, statusList, identifierList, holderApproval, profileID } = options;
  requireThat(holderApproval === undefined || holderApproval === HOLDER_APPROVAL_MODE,
    'MDOC_HOLDER_APPROVAL_MODE', 'UNSUPPORTED');
  const grantedElement = selectGrantedElement(options.grantedElement);
  requireThat(grantedElement === undefined || holderApproval === undefined, 'MDOC_GRANT_SELECTION');
  const pqProfile = selectPqProfile(profileID);
  requireThat(profileID === undefined || pqProfile, 'MDOC_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(integer(signed) && integer(validFrom) && integer(validUntil) && signed <= validFrom && validFrom < validUntil && text(docType), 'MDOC_VALIDITY');
  requireThat(isNativeBuffer(certificate), 'MDOC_CERTIFICATE');
  let selectedCertificate;
  try { selectedCertificate = nativeUint8Copy(certificate); }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  requireThat(selectedCertificate.length > 0, 'MDOC_CERTIFICATE');
  const ds = certificateDetails(selectedCertificate);
  requireThat(ds.publicKey, 'MDOC_ISSUER_KEY_UNSUPPORTED', 'UNSUPPORTED');
  const issuerKey = signingKey(ds.publicKey);
  requireThat(issuerAlgorithm(issuerKey) !== -7, 'MDOC_ISSUER_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED');
  // Refuse a classical device key before reading or encoding any of its coordinates.
  const holderKeyType = holderJWK?.kty;
  requireThat(holderKeyType !== 'EC', 'MDOC_HOLDER_KEY_UNSUPPORTED', 'UNSUPPORTED');
  const algorithm = signingIssuerAlgorithm(issuerKey);
  requireThat(algorithm && same(spki(ds.publicKey), spki(issuerKey)), 'MDOC_ISSUER_KEY');
  const deviceKey = coseKeyForType(holderJWK, holderKeyType);
  const chain = issuerChain(certificateChain);
  if (chain.length) requireIssuerChain(ds.certificate, chain, validFrom,
    createPublicKey({ key: coseJWK(deviceKey), format: 'jwk' }));
  else requireThat(certificateExtensionsReadable(selectedCertificate), 'MDOC_CERTIFICATE_ENCODING');
  const nameSpaces = new Map(), valueDigests = new Map();
  let namespaceStatus = false;
  for (const [namespace, data] of issuerEntries(namespaces, 'MDOC_NAMESPACES')) {
    requireThat(!nameSpaces.has(namespace), 'MDOC_NAMESPACES');
    const values = types.isMap(data) ? data : new Map(issuerEntries(data, 'MDOC_DIGEST_TABLE'));
    const items = [], digests = new Map(); let id = 0;
    for (const [elementIdentifier, elementValue] of values) {
      const item = embedded({ digestID: id, random: randomBytes(32), elementIdentifier, elementValue });
      items.push(item); digests.set(id++, hash('sha256', encode(item)));
      namespaceStatus ||= namespace === SIGNING_NAMESPACE && elementIdentifier === 'status';
    }
    nameSpaces.set(namespace, items); valueDigests.set(namespace, digests);
  }
  const status = issuerStatus(statusList, identifierList);
  // The complete entries refuse a credential with both references.
  requireThat(!status || !namespaceStatus, 'MDOC_STATUS_REFERENCE_DUPLICATE', 'UNSUPPORTED');
  const grant = holderApproval ?
    { namespace: HOLDER_APPROVAL_NAMESPACE, elementIdentifier: HOLDER_APPROVAL_ELEMENT } : grantedElement;
  const deviceKeyInfo = { deviceKey, ...(grant ? { keyAuthorizations: {
    dataElements: { [grant.namespace]: [grant.elementIdentifier] } } } : {}) };
  const mso = { version: '1.0', digestAlgorithm: 'SHA-256', valueDigests, deviceKeyInfo, docType, validityInfo: { signed: stamp(signed), validFrom: stamp(validFrom), validUntil: stamp(validUntil) }, ...(status ? { status } : {}) };
  const protectedBytes = encode(new Map([[1, algorithm], [34, [-16, hash('sha256', selectedCertificate)]]])), payload = encode(embedded(mso));
  const x5chain = chain.length ? [selectedCertificate, ...chain.map(value => value.raw)] : selectedCertificate;
  const assemble = signature => encode({ nameSpaces, issuerAuth: [protectedBytes, new Map([[33, x5chain]]), payload, signature] });
  const selection = { issuerKey: ds.publicKey, certificate: selectedCertificate, docType, at: validFrom, grantedElement };
  // An external signer must not sign what the verifier refuses, so every other check comes before the signature.
  // The size limit counts the signature, so its place is held by as many octets.
  const facts = issuerSignedFacts(undefined, selection, validFrom,
    selectedIssuerCredential(assemble(Buffer.alloc(issuerSignatureLength(algorithm))), true),
    holderApproval !== undefined, true);
  if (pqProfile) requireSigningClaims(facts, { namespace: SIGNING_NAMESPACE, profileID, pqProfile, documentKeyMode: 'INDEPENDENT_PQ',
    msoMechanism: status && Object.keys(status)[0], msoTrustPoint: true }, {},
  () => ({ path: requirePathBelow(facts.certificateChain, undefined, validFrom, pqProfile.keyType).map(value => value.raw) }));
  // As for a critical extension, an issuer certificate without a chain and without a profile is left to the verifier.
  if (chain.length || pqProfile) note.document = hasUnprocessedConstraint([ds.certificate, ...chain].map(value => value.raw));
  return { algorithm, tbs: encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]), finish(signature) {
    requireThat(isNativeBuffer(signature), 'COSE_SIGNATURE');
    const view = intrinsicUint8View(signature);
    requireThat(view.byteLength === issuerSignatureLength(algorithm), 'COSE_SIGNATURE');
    const credential = assemble(view);
    // The plain entry does not admit the holder approval grant.
    if (holderApproval) verifyIssuerSignedForApproval(credential, selection);
    else verifyIssuerSigned(credential, selection);
    return credential;
  } };
}

// For an issuer key outside this process: the caller has `tbs` signed and passes the signature to finish.
export function prepareIssuerSigned(options) {
  requireIssuerOptions(options, PREPARATION_OPTIONS);
  return reportConstraintLast(note => issuerPreparation(options, certificateKey => certificateKey, note));
}

export function issueIssuerSigned(options) {
  requireIssuerOptions(options, [...PREPARATION_OPTIONS, 'privateKey']);
  const { privateKey } = options;
  const { tbs, finish } = reportConstraintLast(note => issuerPreparation(options, () => createPublicKey(privateKey), note));
  return finish(sign(null, tbs, privateKey));
}

function externalDecision(callback, input, code, receiver) {
  requireThat(typeof callback === 'function', code + '_MISSING', 'INDETERMINATE');
  let snapshot;
  try {
    const value = Reflect.apply(callback, receiver, [input]);
    // Asked before the copy, so that reading another member cannot remove the constraint.
    const constrained = code === 'MDOC_STATUS' && 'unprocessedConstraint' in Object(value);
    snapshot = value && typeof value.then !== 'function' ? { ...value } : undefined;
    if (constrained && snapshot && !Object.hasOwn(snapshot, 'unprocessedConstraint'))
      Object.defineProperty(snapshot, 'unprocessedConstraint', { value: value.unprocessedConstraint, enumerable: true });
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
// The claims of the signing namespace, the keys and the status reference, by the rules of the selected profile.
// The complete entries and issuance with `profileID` call this function, so there is one set of rules in one order.
// `issuerPath` checks the certificates of the issuer at its place in that order.
function requireSigningClaims(validated, { namespace, profileID, pqProfile, documentKeyMode, historicalS2, resolveStatus,
  allowLegacyClassical, msoMechanism, msoTrustPoint }, options, issuerPath) {
  const claims = validated.claims.get(namespace);
  requireThat(claims instanceof Map, 'MDOC_SIGNING_NAMESPACE');
  for (const name of ['subject_id', 'credential_id']) requireThat(Buffer.isBuffer(claims.get(name)) && claims.get(name).length === 32, 'MDOC_IDENTIFIER');
  requireThat(!same(claims.get('subject_id'), claims.get('credential_id')), 'MDOC_IDENTIFIER_REUSED');
  requireThat(text(claims.get('issuer')) && text(profileID) && claims.get('profile_id') === profileID, 'MDOC_PROFILE');
  requireThat(historicalS2 === undefined || historicalS2 === 'DEFERRED_V2',
    'MDOC_HISTORICAL_S2_MODE', 'UNSUPPORTED');
  const deferredV2 = historicalS2 === 'DEFERRED_V2';
  requireThat(!deferredV2 || !pqProfile, 'MDOC_HISTORICAL_S2_MODE', 'UNSUPPORTED');
  requireThat(!deferredV2 || resolveStatus === undefined,
    'MDOC_HISTORICAL_STATUS_RESOLVER');
  requireThat(pqProfile || (allowLegacyClassical === true && isLegacyClassicalProfile(profileID)), 'MDOC_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  const authorizeStatusIssuer = deferredV2 ? options.authorizeStatusIssuer : undefined;
  if (pqProfile) requireThat(validated.issuerAlgorithm === pqProfile.algorithm &&
    validated.holderPublicKey.asymmetricKeyType === pqProfile.keyType, 'MDOC_PQC_AUTHENTICATION_REQUIRED');
  else requireThat(validated.issuerAlgorithm === -7 && isP256(validated.holderPublicKey),
    'MDOC_LEGACY_AUTHENTICATION_REQUIRED');
  const { trustAnchorCertificate, path, requireKeys } = issuerPath(deferredV2);
  requireThat(Array.isArray(claims.get('allowed_purposes')) && claims.get('allowed_purposes').length === 1 && claims.get('allowed_purposes')[0] === 'DOCUMENT_SIGN', 'MDOC_PURPOSE');
  requireThat(['INDEPENDENT_PQ', 'DEVICE_KEY', 'PASSKEY_KEY'].includes(documentKeyMode) && claims.get('document_key_mode') === documentKeyMode, 'MDOC_KEY_MODE');
  if (pqProfile) requireThat(documentKeyMode === 'INDEPENDENT_PQ', 'MDOC_PQC_DOCUMENT_KEY_REQUIRED');
  const keyBytes = claims.get('signing_key');
  requireThat(Buffer.isBuffer(keyBytes), 'MDOC_DOCUMENT_KEY');
  let publicKey;
  try { publicKey = createPublicKey({ key: keyBytes, type: 'spki', format: 'der' }); }
  catch { requireThat(false, 'MDOC_DOCUMENT_KEY'); }
  requireThat(hasPublicPoint(publicKey), 'MDOC_DOCUMENT_KEY');
  requireThat(same(spki(publicKey), keyBytes) && same(claims.get('signing_key_id'), hash('sha512', keyBytes)), 'MDOC_DOCUMENT_KEY_ID');
  documentKeyRelation(documentKeyMode, keyBytes, spki(validated.holderPublicKey));
  if (deferredV2) requireThat(isP256(publicKey),
    'MDOC_HISTORICAL_DOCUMENT_ALGORITHM', 'UNSUPPORTED');
  if (pqProfile) requireThat(pqProfile.documentKeyTypes.includes(publicKey.asymmetricKeyType), 'MDOC_PQC_DOCUMENT_KEY_REQUIRED');
  const issuerPathCertificates = trustAnchorCertificate ? [trustAnchorCertificate, ...path] : path;
  const issuerPathKeys = implementedKeys(issuerPathCertificates.map(value => certificateDetails(value).certificate));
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
  let reference;
  if (msoMechanism) reference = msoStatusReference(validated.mso.get('status'), claims.has('status'), msoMechanism, msoTrustPoint);
  else {
    const status = claims.get('status');
    fields(status, ['status_list']);
    const info = status.get('status_list');
    // Token Status List draft 22 section 6.3: StatusListInfo must contain at least uri and idx.
    requireThat(info instanceof Map && info.has('uri') && info.has('idx'), 'MDOC_FIELDS');
    reference = statusListReference(info.get('uri'), info.get('idx'), pqProfile !== undefined);
  }
  // Invalid evidence above takes precedence; no policy sees a v3 path with unprocessed critical semantics.
  // The certificates of a v2 credential are not checked as a path, so authorizeIssuer has to look at their extensions.
  if (pqProfile) requireThat(!hasUnsupportedCriticalExtension(path),
    'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED', 'UNSUPPORTED');
  requireKeys?.();
  return { claims, deferredV2, authorizeStatusIssuer, publicKey, keyBytes, holderKeyBytes, reference };
}
// A status entry of this component gives UNSUPPORTED for a constraint that it did not process, with the status that it has
// without the constraint. The later checks go on with that status, and the note keeps it from becoming the result. The entry
// gives no other value, and with GOOD it gives the algorithm. Anything else from a callback proves nothing: the decision stays UNSUPPORTED.
function statusWithoutConstraint(decision, outcomes, note, algorithm) {
  if (!Object.hasOwn(decision, 'unprocessedConstraint')) return decision;
  const { unprocessedConstraint: status, ...rest } = decision;
  note.status = true;
  if (decision.overall !== 'UNSUPPORTED' || typeof status !== 'string' ||
    !['VALID', 'INDETERMINATE'].includes(outcomes[status]) || (status === 'GOOD' && decision.algorithm !== algorithm)) return decision;
  return { ...rest, status, overall: outcomes[status] };
}
function verifySigningCredentialInternal(credential, options = {}, note, deferMissingStatus = false, selectedBytes, admitApprovalGrant,
  beforePolicy = false, retainedCertificates = false, grantedElement) {
  const {
  issuerKey, certificate, docType = SIGNING_DOCTYPE, namespace = SIGNING_NAMESPACE,
  profileID = BASE_PROFILE, documentKeyMode = 'INDEPENDENT_PQ', authorizeIssuer, resolveStatus,
  stateTime, knowledgeTime, statusEvidence, trustAnchorCertificate,
  allowLegacyClassical = false, classicalDeadlines, classicalCoverage,
  historicalS2, statusReference, statusTrustPoint,
  } = options;
  requireThat(integer(stateTime) && integer(knowledgeTime) && stateTime <= knowledgeTime, 'MDOC_VALIDATION_TIME');
  const { classicalDeadlines: deadlines, classicalCoverage: coverage } =
    selectClassicalOptions({ classicalDeadlines, classicalCoverage: bindCallback(classicalCoverage, options) });
  const retainedStatusEvidence = statusEvidence === undefined ? undefined : copy(statusEvidence);
  // The ES256 issuerAuth deadline is judged once below, after the selected profile admits v2.
  const pqProfile = selectPqProfile(profileID);
  const validated = requireProfileDeviceKey(pqProfile, 'MDOC_PQC_AUTHENTICATION_REQUIRED', () =>
    issuerSignedAt(credential, { issuerKey, certificate, docType, allowPartial: false, grantedElement }, stateTime, selectedBytes, admitApprovalGrant, retainedCertificates));
  requireThat(validated.certificateBound, 'MDOC_CERTIFICATE_BINDING_REQUIRED');
  // Only the caller selects the MSO reference and its mechanism, and only for a post-quantum profile.
  const msoMechanism = pqProfile ? MSO_MECHANISMS.get(statusReference) : undefined;
  const msoReference = msoMechanism !== undefined;
  requireThat(statusReference === undefined || msoReference, 'MDOC_STATUS_REFERENCE_MODE', 'UNSUPPORTED');
  const msoTrustPoint = statusTrustPoint === 'MSO' && msoReference;
  requireThat(statusTrustPoint === undefined || msoTrustPoint, 'MDOC_STATUS_TRUST_POINT_MODE', 'UNSUPPORTED');
  requireThat(msoReference || !validated.mso.has('status'), 'MDOC_MSO_STATUS_UNSUPPORTED', 'UNSUPPORTED');
  let issuerCoverage, pqPath;
  const { claims, deferredV2, authorizeStatusIssuer, publicKey, keyBytes, holderKeyBytes, reference } = requireSigningClaims(validated,
    { namespace, profileID, pqProfile, documentKeyMode, historicalS2, resolveStatus, allowLegacyClassical, msoMechanism, msoTrustPoint },
    options, deferred => {
      // The deadline is judged when the evidence is known, not at the historical stateTime.
      issuerCoverage = pqProfile || deferred ? undefined : requireClassicalCoverage({ deadlines,
        coverage, at: knowledgeTime, algorithm: 'ecdsa-p256', role: 'ISSUER_AUTH',
        signature: decode(validated.issuerAuthBytes)[3], certificate: validated.certificateBytes });
      if (!pqProfile) return { path: [validated.certificateBytes] };
      const checked = verifyPqcCertificatePath(validated.certificateChain, trustAnchorCertificate, stateTime, pqProfile.keyType, retainedCertificates);
      pqPath = checked.pqPath;
      return { ...pqPath, requireKeys: checked.requireKeys };
    });
  if (pqPath) note.document = hasUnprocessedConstraint(pqPath.path);
  // Preparation of a signature ends here: only the relying party decides the authorization and the status.
  if (beforePolicy) return { publicKey, holderPublicKey: validated.holderPublicKey, approvalGranted: validated.approvalGranted,
    ...(grantedElement ? { elementGranted: validated.elementGranted } : {}) };
  const common = { issuer: claims.get('issuer'), docType, namespace, profileID, documentKeyMode, purpose: 'DOCUMENT_SIGN',
    statusAlgorithm: pqProfile ? pqProfile.name : 'ES256', stateTime, knowledgeTime };
  const authorization = externalDecision(authorizeIssuer, { ...common, certificate: ownedBytes(validated.certificateBytes),
    certificateChain: validated.certificateChain.map(ownedBytes),
    trustAnchorCertificate: pqPath && ownedBytes(pqPath.trustAnchorCertificate),
    ...(pqProfile ? { msoValidity: { signed: validated.validity.signed,
      validFrom: validated.validity.validFrom, validUntil: validated.validity.validUntil } } : {}),
    credentialID: ownedBytes(claims.get('credential_id')) }, 'MDOC_ISSUER_AUTHORIZATION', options);
  requireThat(authorization.overall === 'VALID', 'MDOC_ISSUER_AUTHORIZATION', authorization.overall);
  const statusRequest = { ...common, ...(msoMechanism === 'status_list' ? { statusReference } : {}), reference: { uri: reference.uri,
    ...(reference.id ? { id: ownedBytes(reference.id) } : { idx: reference.idx }),
    ...(reference.certificate ? { certificate: ownedBytes(reference.certificate) } : {}) }, credentialID: ownedBytes(claims.get('credential_id')), certificate: ownedBytes(validated.certificateBytes),
    ...(pqPath ? { documentPublicKey: ownedBytes(keyBytes),
      holderPublicKey: ownedBytes(holderKeyBytes) } : {}),
    ...(pqPath ? { certificateChain: pqPath.path.map(ownedBytes) } : {}),
    ...(pqPath ? { trustAnchorCertificate: ownedBytes(pqPath.trustAnchorCertificate) } : {}),
    evidence: retainedStatusEvidence };
  const received = deferredV2 ? verifyLegacyStatusToken(statusRequest) :
    externalDecision(resolveStatus, statusRequest, 'MDOC_STATUS', options);
  const outcomes = { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID', STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE', SUSPENDED: 'INDETERMINATE', CONFLICTING: 'INDETERMINATE', UNSUPPORTED: 'UNSUPPORTED' };
  requireThat(typeof received.status === 'string' && Object.hasOwn(outcomes, received.status) &&
    outcomes[received.status] === received.overall, 'MDOC_STATUS_RESULT');
  const decision = statusWithoutConstraint(received, outcomes, note, pqProfile?.name);
  if (pqProfile && decision.status === 'GOOD') requireThat(decision.algorithm === pqProfile.name, 'MDOC_PQC_STATUS_REQUIRED');
  if (deferredV2 && decision.verifiedSignature) {
    const statusAuthorization = externalDecision(authorizeStatusIssuer, {
      issuer: claims.get('issuer'), profileID, purpose: 'STATUS_SIGN',
      uri: reference.uri, certificate: ownedBytes(validated.certificateBytes),
      signatureHash: decision.verifiedSignature.signatureHash,
      stateTime, knowledgeTime, tokenTimes: decision.tokenTimes,
    }, 'MDOC_STATUS_ISSUER_AUTHORIZATION', options);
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
  refuseHolderApproval(options?.holderApproval);
  const grantedElement = selectGrantedElement(options?.grantedElement);
  return reportConstraintLast(note => verifySigningCredentialInternal(credential, options, note,
    false, selectedBytes, false, false, false, grantedElement).result);
}

const DOCUMENT_CONTENT_TYPE = 'application/certconcord-mdoc-document';
// RFC 9995 header labels: payload hash algorithm, content type of the hashed bytes, payload location.
const PAYLOAD_HASH_ALGORITHM = 258, PREIMAGE_CONTENT_TYPE = 259, PAYLOAD_LOCATION = 260;
const SHA_512 = -44;
// Only the caller selects the form of the payload. A received signature never does.
function isHashEnvelope(documentPayload) {
  requireThat(documentPayload === undefined || documentPayload === 'HASH_ENVELOPE',
    'MDOC_DOCUMENT_PAYLOAD_MODE', 'UNSUPPORTED');
  return documentPayload !== undefined;
}
function selectDocumentPayload(options) {
  const envelope = isHashEnvelope(options?.documentPayload), documentDigest = options?.documentDigest;
  requireThat(envelope || documentDigest === undefined, 'MDOC_DOCUMENT_INPUT');
  return { envelope, documentDigest };
}
// The document and its digest are separate inputs, so a document of 64 bytes is never read as a digest.
function envelopePayload(document, documentDigest) {
  requireThat((document === undefined) !== (documentDigest === undefined), 'MDOC_DOCUMENT_INPUT');
  if (documentDigest === undefined) {
    requireThat(isNativeBuffer(document), 'MDOC_DOCUMENT_BYTES');
    return { documentInput: 'DOCUMENT', payload: hash('sha512', document) };
  }
  requireThat(isNativeBuffer(documentDigest), 'MDOC_DOCUMENT_INPUT');
  const view = intrinsicUint8View(documentDigest);
  requireThat(view.byteLength === 64, 'MDOC_DOCUMENT_INPUT');
  const payload = nativeUint8Copy(view);
  return { documentInput: 'DIGEST', payload };
}

function signatureParameters(document, options, { envelope, documentDigest }, signing = false) {
  const { credential, publicKey } = options;
  const verificationHeaders = signing ? undefined : options.requiredProtectedHeaders;
  requireThat((envelope || isNativeBuffer(document)) && isNativeBuffer(credential), 'MDOC_DOCUMENT_BYTES');
  // Signing and hash envelopes are ML-DSA only; ES256 remains a verification-only suite of the default form.
  const algorithm = (signing || envelope ? { 'ml-dsa-65': -49, 'ml-dsa-87': -50 } :
    { 'ml-dsa-65': -49, 'ml-dsa-87': -50, ec: -7 })[publicKey?.asymmetricKeyType];
  requireThat(algorithm !== -7 || hasPublicPoint(publicKey), 'MDOC_DOCUMENT_KEY');
  requireThat(algorithm && (algorithm !== -7 || isP256(publicKey)), 'MDOC_DOCUMENT_ALGORITHM', 'UNSUPPORTED');
  // Signing retains both inputs before application headers can execute caller code.
  const selected = envelope ? envelopePayload(document, documentDigest) : undefined;
  const signedDocument = signing && !envelope ? nativeUint8Copy(document) : undefined;
  const signedCredential = signing ? nativeUint8Copy(boundedCborView(credential)) : undefined;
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
    ![1, 2, 3, 1n, 2n, 3n, CREDENTIAL_HEADER].includes(key) &&
    !(envelope && !text(key) && [PAYLOAD_HASH_ALGORITHM, PREIMAGE_CONTENT_TYPE, PAYLOAD_LOCATION].includes(Number(key)))), 'MDOC_REQUIRED_HEADERS');
  const extensions = copy(selectedHeaders);
  // Listing 258 in crit is a rule of this profile: a verifier that does not know it must refuse the digest.
  const form = envelope ? [[PAYLOAD_HASH_ALGORITHM, SHA_512], [PREIMAGE_CONTENT_TYPE, DOCUMENT_CONTENT_TYPE]] :
    [[3, DOCUMENT_CONTENT_TYPE]];
  const critical = [CREDENTIAL_HEADER, ...(envelope ? [PAYLOAD_HASH_ALGORITHM] : []), ...extensions.keys()];
  const headers = new Map([[1, algorithm], [2, critical], ...form,
    [CREDENTIAL_HEADER, hash('sha512', signing ? signedCredential : credential)], ...extensions]);
  const protectedBytes = encode(headers);
  const payload = envelope ? selected.payload : signing ? signedDocument : nativeUint8Copy(document);
  return { algorithm, protectedBytes, payload,
    ...(envelope ? { form: { documentPayload: 'HASH_ENVELOPE', documentInput: selected.documentInput } } : {}),
    ...(signing ? { credential: signedCredential } : {}),
    tbs: encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]), publicKey };
}
function verifyDocumentValue(parameters, signature) {
  return isNativeBuffer(signature) && (parameters.algorithm === -7 ? signature.length === 64 : signature.length === (parameters.algorithm === -49 ? 3309 : 4627)) && verify(parameters.algorithm === -7 ? 'sha256' : null, parameters.tbs, parameters.algorithm === -7 ? { key: parameters.publicKey, dsaEncoding: 'ieee-p1363' } : parameters.publicKey, signature);
}
const CHECK_MEMBERS = ['profileID', 'certificate', 'issuerKey', 'trustAnchorCertificate', 'at', 'docType', 'namespace', 'statusReference', 'statusTrustPoint'];
// A holder gives the credential here and the document type as an option of its own.
const HOLDER_CHECK_MEMBERS = ['credential', ...CHECK_MEMBERS.filter(name => name !== 'docType')];
// The caller gives the check or states that nothing is checked. An absent option is neither: it stays undefined here,
// and requireCheckStated refuses it after every other refusal.
export const NOT_CHECKED = 'NOT_CHECKED';
// Read each member once, before any other input can run caller code.
export function selectCredentialCheck(value, holder = false) {
  return value === undefined || value === NOT_CHECKED ? value : selectCheckMembers(value, holder ? HOLDER_CHECK_MEMBERS : CHECK_MEMBERS);
}
export function requireCheckStated(check) {
  requireThat(check !== undefined, 'MDOC_CREDENTIAL_CHECK_REQUIRED');
}
function selectCheckMembers(value, members) {
  const code = 'MDOC_CREDENTIAL_CHECK_OPTION', withCredential = members.includes('credential');
  requireThat(value !== null && typeof value === 'object' && !types.isProxy(value), code);
  requireThat(Reflect.ownKeys(value).every(name => name === 'grantedElement' || members.includes(name)), code);
  const grantedElement = selectGrantedElement(value.grantedElement);
  const selected = Object.fromEntries(members.map(name => [name, value[name]]));
  requireThat(selected.profileID !== undefined && selected.at !== undefined && types.isUint8Array(selected.certificate) &&
    types.isUint8Array(selected.trustAnchorCertificate) && types.isKeyObject(selected.issuerKey) && selected.issuerKey.type === 'public' &&
    (!withCredential || isNativeBuffer(selected.credential)), code);
  requireThat(selectPqProfile(selected.profileID), 'MDOC_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  const { at, ...rest } = selected;
  return { ...rest, ...(withCredential ? { credential: nativeUint8Copy(boundedCborView(selected.credential)) } : {}),
    certificate: nativeUint8Copy(selected.certificate),
    trustAnchorCertificate: nativeUint8Copy(selected.trustAnchorCertificate), stateTime: at, knowledgeTime: at,
    ...(grantedElement ? { grantedElement } : {}) };
}
// The keys of a credential that passes every check of the complete entry before the first policy call.
export function certifiedKeys(credential, check, note, selected) {
  refuseGrantSelection(check?.grantedElement);
  const grantedElement = selectGrantedElement(selected);
  return verifySigningCredentialInternal(credential, check, note, false, undefined, !grantedElement, true, false, grantedElement);
}
// For software that needs the keys before a signature exists. This is not an admission of the credential:
// it asks no policy, so the issuer can be unauthorized and the credential can be revoked.
export function readCertifiedKeys(value) {
  const { credential, grantedElement, ...check } = selectCheckMembers(value, ['credential', ...CHECK_MEMBERS]);
  const { publicKey, holderPublicKey, approvalGranted, elementGranted } =
    reportConstraintLast(note => certifiedKeys(credential, check, note, grantedElement));
  return { documentPublicKey: publicKey, holderPublicKey, holderApprovalGranted: approvalGranted ?? false,
    ...(grantedElement ? { elementGranted } : {}) };
}
// No signature exists yet. A wrong key has the result that the complete entry gives for the signature made with it.
function requireCertifiedKey(credential, publicKey, { grantedElement, ...check }, note) {
  const { publicKey: certified } = certifiedKeys(credential, check, note, grantedElement);
  requireThat(publicKey.asymmetricKeyType === certified.asymmetricKeyType, 'MDOC_DOCUMENT_ALGORITHM_MISMATCH');
  requireThat(same(spki(publicKey), spki(certified)), 'MDOC_DOCUMENT_SIGNATURE');
}
export function prepareDocumentSignature(document, options) {
  const selection = selectDocumentPayload(options), check = selectCredentialCheck(options.credentialCheck);
  refuseGrantSelection(options.grantedElement);
  const { algorithm, protectedBytes, payload, form, tbs, publicKey, credential } = signatureParameters(document, options, selection, true);
  const assemble = signature => encode(selection.envelope ? new Tag(18, [protectedBytes, new Map(), payload, signature]) :
    [protectedBytes, new Map(), null, signature]);
  // The verifier decodes the protected header and the whole signature within the CBOR limits. Refuse here what it would refuse.
  decode(protectedBytes);
  boundedCborView(assemble(Buffer.alloc(issuerSignatureLength(algorithm))));
  requireCheckStated(check);
  if (check !== NOT_CHECKED) reportConstraintLast(note => requireCertifiedKey(credential, publicKey, check, note));
  return { tbs: nativeUint8Copy(tbs), algorithm, ...form, finish(signature) {
    requireThat(isNativeBuffer(signature), 'MDOC_DOCUMENT_SIGNATURE');
    const retainedSignature = nativeUint8Copy(signature);
    requireThat(verifyDocumentValue({ algorithm, tbs, publicKey }, retainedSignature),
      'MDOC_DOCUMENT_SIGNATURE');
    return assemble(retainedSignature);
  } };
}
export function verifyDocumentSignature(signature, document, options) {
  // The option is judged before the received bytes.
  const selection = selectDocumentPayload(options);
  refuseGrantSelection(options?.grantedElement);
  const { envelope } = selection, received = decode(signature);
  // RFC 9995 section 4 requires tag 18. The tag is outside the signature input, so it only fixes the wire form.
  requireThat(!envelope || (received instanceof Tag && received.tag === 18), 'MDOC_DOCUMENT_COSE');
  const value = envelope ? received.value : received;
  requireThat(Array.isArray(value) && value.length === 4 && Buffer.isBuffer(value[0]) && value[1] instanceof Map && value[1].size === 0 && Buffer.isBuffer(value[3]) &&
    (envelope ? Buffer.isBuffer(value[2]) && value[2].length === 64 : value[2] === null), 'MDOC_DOCUMENT_COSE');
  const headers = value[0].length ? decode(value[0]) : new Map();
  requireThat(headers instanceof Map, 'COSE_HEADERS');
  requireThat(headers.has(1) && coseLabel(headers.get(1)), 'COSE_ALGORITHM_STRUCTURE');
  const algorithm = headers.get(1);
  requireThat((envelope ? [-49, -50] : [-49, -50, -7]).includes(algorithm), 'MDOC_DOCUMENT_ALGORITHM', 'UNSUPPORTED');
  const parameters = signatureParameters(document, options, selection);
  requireThat(algorithm === parameters.algorithm, 'MDOC_DOCUMENT_ALGORITHM_MISMATCH');
  const tbs = encode(['Signature1', value[0], Buffer.alloc(0), envelope ? value[2] : parameters.payload]);
  requireThat(verifyDocumentValue({ ...parameters, tbs }, value[3]), 'MDOC_DOCUMENT_SIGNATURE');
  requireThat(same(value[0], parameters.protectedBytes), 'MDOC_DOCUMENT_PROTECTED_HEADERS');
  // The signature covers the received digest; only this comparison binds it to the document.
  requireThat(!envelope || same(value[2], parameters.payload), 'MDOC_DOCUMENT_DIGEST');
  return { tbs, signature: nativeUint8Copy(value[3]), ...parameters.form };
}
export function verifySignedDocument(document, signature, credential, options) {
  return reportConstraintLast(note => signedDocument(document, signature, credential, options, false, note, true));
}
// Admit the holder approval grant. The caller must still check the approval, so this is not final admission.
export function verifySignedDocumentForApproval(document, signature, credential, options) {
  return reportConstraintLast(note => verifySignedDocumentPart(document, signature, credential, options, true, note));
}
// For the presentation entry only, which reports the note after its own checks and checks the approval that it admits.
export function verifySignedDocumentPart(document, signature, credential, options, admitApprovalGrant, note, selectedGrant) {
  const signed = signedDocument(document, signature, credential, options, admitApprovalGrant, note, false,
    selectGrantedElement(selectedGrant));
  return admitApprovalGrant ? { ...signed, overall: 'INDETERMINATE', reason: 'MDOC_HOLDER_APPROVAL_PENDING' } : signed;
}
function signedDocument(document, signature, credential, options, admitApprovalGrant, note, selectGrant, selectedGrant) {
  let byteInputs;
  try { byteInputs = isNativeBuffer(document) && isNativeBuffer(signature) && isNativeBuffer(credential); }
  catch { throw new Error('Untrusted document input type could not be checked'); }
  requireThat(byteInputs, 'MDOC_DOCUMENT_BYTES');
  const signatureView = boundedCborView(signature), credentialView = boundedCborView(credential);
  let retainedDocument, retainedSignature, retainedCredential, retainedOptions, holderApproval, grantedElement;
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
      classicalDeadlines, classicalCoverage, historicalS2, statusReference, statusTrustPoint, documentPayload } = options;
    const authorizeStatusIssuer = historicalS2 === 'DEFERRED_V2' && resolveStatus === undefined &&
      allowLegacyClassical === true && isLegacyClassicalProfile(profileID ?? BASE_PROFILE) ?
      options.authorizeStatusIssuer : undefined;
    retainedOptions = { certificate: retainedCertificate, issuerKey,
      trustAnchorCertificate: retainedAnchor, requiredProtectedHeaders: retainedHeaders,
      statusEvidence: retainedStatus, docType, namespace, profileID,
      documentKeyMode, authorizeIssuer: bindCallback(authorizeIssuer, options), resolveStatus: bindCallback(resolveStatus, options),
      stateTime, knowledgeTime, allowLegacyClassical, classicalDeadlines, classicalCoverage: bindCallback(classicalCoverage, options),
      historicalS2, authorizeStatusIssuer: bindCallback(authorizeStatusIssuer, options), statusReference, statusTrustPoint, documentPayload };
    ({ holderApproval, grantedElement } = options);
  } catch { throw new Error('Untrusted document inputs could not be copied'); }
  refuseHolderApproval(holderApproval);
  if (selectGrant) selectedGrant = selectGrantedElement(grantedElement);
  else refuseGrantSelection(grantedElement);
  requireThat(!isHashEnvelope(retainedOptions.documentPayload) ||
    selectPqProfile(retainedOptions.profileID ?? BASE_PROFILE), 'MDOC_DOCUMENT_PAYLOAD_MODE', 'UNSUPPORTED');
  // Validate the S2 options and fix the deadline table before any callback can alter the caller's object.
  Object.assign(retainedOptions, selectClassicalOptions(retainedOptions));
  const { result: validated, pendingStatusMissing } =
    verifySigningCredentialInternal(retainedCredential, retainedOptions, note, true, retainedCredential, admitApprovalGrant, false, true, selectedGrant);
  let documentSignature;
  try {
    documentSignature = verifyDocumentSignature(retainedSignature, retainedDocument,
      { credential: validated.credential, publicKey: validated.publicKey,
        documentPayload: retainedOptions.documentPayload,
        requiredProtectedHeaders: retainedOptions.requiredProtectedHeaders });
  } catch (error) {
    const failure = validationFailure(error);
    if (!pendingStatusMissing ||
      (failure?.overall === 'INVALID' &&
        ['MDOC_DOCUMENT_SIGNATURE', 'MDOC_DOCUMENT_DIGEST'].includes(failure.reason))) throw error;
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
  if (isP256(validated.publicKey)) {
    const documentCoverage = requireClassicalCoverage({ deadlines: retainedOptions.classicalDeadlines,
      coverage: retainedOptions.classicalCoverage, at: retainedOptions.knowledgeTime, algorithm: 'ecdsa-p256',
      role: 'DOCUMENT_SIGNATURE', signature: documentSignature.signature });
    if (documentCoverage) return { ...validated, documentSignature,
      classicalCoverage: [...(validated.classicalCoverage ?? []), documentCoverage] };
  }
  const { documentPayload } = documentSignature;
  return { ...validated, documentSignature, ...(documentPayload ? { documentPayload } : {}) };
}
export function evaluateSignedDocument(...arguments_) {
  try { return verifySignedDocument(...arguments_); }
  catch (error) { return validationFailure(error) ?? { overall: 'INVALID', reason: 'MDOC_MALFORMED' }; }
}
