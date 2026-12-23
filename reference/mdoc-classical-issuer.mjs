import { createHash, createPublicKey, randomBytes, sign, X509Certificate } from 'node:crypto';
import { types } from 'node:util';
import { Tag, coseKey, coseJWK, embedded, encode } from './vendor/mdoc-signing/cbor.mjs';
import { verifyIssuerSigned } from './vendor/mdoc-signing/base.mjs';
import { requireThat } from './vendor/mdoc-signing/errors.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { requireClassicalOutput } from './core.mjs';
import { identityProfiles } from './identity-profiles.mjs';

// The selected component owns PQ issuance. This Framework adapter retains the
// bounded ISO identity issuerAuth behavior from the previously selected base.
export const RETAINED_ISSUER_SOURCE_COMMIT = '085e5b96541bc16231537850a0f973f769dc3ba8';
export const RETAINED_ISSUER_SOURCE_BLOB = '7fd70dbd8784e614144ec575d87330582c06e8a0';

const integer = value => Number.isSafeInteger(value) && value >= 0 &&
  value <= 8_640_000_000_000;
const text = value => typeof value === 'string' && value.length > 0;
const stamp = value => new Tag(0, new Date(value * 1000).toISOString().replace('.000Z', 'Z'));
const spki = key => key.export({ format: 'der', type: 'spki' });
const p256 = key => key?.asymmetricKeyType === 'ec' &&
  key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
function issuerEntries(value, code) {
  if (types.isMap(value)) return value;
  let plain = false;
  try {
    const prototype = Object.getPrototypeOf(value);
    plain = value !== null && typeof value === 'object' &&
      (prototype === null || Object.getPrototypeOf(prototype) === null);
  } catch { /* Reject unreadable issuer input. */ }
  requireThat(plain, code);
  return Object.entries(value);
}

export function issueClassicalIdentityIssuerSigned({
  namespaces, holderJWK, certificate, privateKey, docType, signed,
  validFrom, validUntil, certificateProfile, classicalException,
}) {
  // The caller's string cannot release a differently bound or unbound private key.
  const boundException = requireClassicalOutput(privateKey, 'mdoc.issueMdoc');
  requireThat(classicalException === ISO_18013_IDENTITY &&
    boundException === ISO_18013_IDENTITY, 'CLASSICAL_OUTPUT_UNSUPPORTED');
  const identityProfile = Object.values(identityProfiles).find(profile => profile.docType === docType);
  requireThat(identityProfile !== undefined, 'MDOC_IDENTITY_PROFILE');
  requireThat(certificateProfile === (identityProfile.certificateProfile ?? 'ISO_MDOC'),
    'MDOC_CERTIFICATE_SUITE');
  const admittedNamespaces = new Set(Object.keys(identityProfile.namespaces));
  for (const [namespace, values] of issuerEntries(namespaces, 'MDOC_NAMESPACES')) {
    requireThat(admittedNamespaces.has(namespace), 'MDOC_IDENTITY_NAMESPACE');
    for (const [name] of issuerEntries(values, 'MDOC_DIGEST_TABLE'))
      requireThat(Object.hasOwn(identityProfile.namespaces[namespace], name), 'MDOC_IDENTITY_CLAIM');
  }
  requireThat(integer(signed) && integer(validFrom) && integer(validUntil) &&
    signed <= validFrom && validFrom < validUntil && text(docType), 'MDOC_VALIDITY');
  let certificateKey;
  try { certificateKey = new X509Certificate(certificate).publicKey; }
  catch { requireThat(false, 'MDOC_CERTIFICATE'); }
  const issuerKey = createPublicKey(privateKey);
  requireThat(p256(issuerKey) && p256(certificateKey) &&
    spki(certificateKey).equals(spki(issuerKey)), 'MDOC_ISSUER_KEY');
  const deviceKey = coseKey(holderJWK);
  const holderKey = createPublicKey({ key: coseJWK(deviceKey), format: 'jwk' });
  requireThat(p256(holderKey), 'MDOC_LEGACY_AUTHENTICATION_REQUIRED');

  const nameSpaces = new Map(), valueDigests = new Map();
  for (const [namespace, data] of issuerEntries(namespaces, 'MDOC_NAMESPACES')) {
    requireThat(!nameSpaces.has(namespace), 'MDOC_NAMESPACES');
    const values = types.isMap(data) ? data : new Map(issuerEntries(data, 'MDOC_DIGEST_TABLE'));
    const items = [], digests = new Map(); let id = 0;
    for (const [elementIdentifier, elementValue] of values) {
      const item = embedded({ digestID: id, random: randomBytes(32), elementIdentifier, elementValue });
      items.push(item); digests.set(id++, createHash('sha256').update(encode(item)).digest());
    }
    nameSpaces.set(namespace, items); valueDigests.set(namespace, digests);
  }
  const mso = { version: '1.0', digestAlgorithm: 'SHA-256', valueDigests,
    deviceKeyInfo: { deviceKey }, docType,
    validityInfo: { signed: stamp(signed), validFrom: stamp(validFrom), validUntil: stamp(validUntil) } };
  const protectedBytes = encode(new Map([[1, -7],
    [34, [-16, createHash('sha256').update(certificate).digest()]]]));
  const payload = encode(embedded(mso));
  const signature = sign('sha256', encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]),
    { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const credential = encode({ nameSpaces,
    issuerAuth: [protectedBytes, new Map([[33, certificate]]), payload, signature] });
  // Issuance is a live ISO 18013 flow: the named live-use exception, never preservation.
  verifyIssuerSigned(credential, { issuerKey, certificate, docType, at: validFrom, allowPartial: false,
    classicalException: ISO_18013_IDENTITY });
  return credential;
}
