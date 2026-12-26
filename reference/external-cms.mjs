import { X509Certificate, createHash, verify as cryptoVerify, constants } from 'node:crypto';
import {
  parseDER,
  oidText,
  intValue,
  seq,
  oid,
  integer,
  octet,
  der,
  equal,
  requireThat,
} from './core.mjs';
import { OID, compositeSignatureAlgorithms } from './pki.mjs';
import { SHAKE256, hashAlgorithm, signerDigestAlgorithm } from './cms-digest.mjs';
import { VerificationError } from './verification-result.mjs';

// Standardized signature algorithms that the external profile does not select: ML-DSA-44
// (2.16.840.1.101.3.4.3.17) and the SLH-DSA family (2.16.840.1.101.3.4.3.20 to .31). The
// composite ML-DSA algorithms of RFC 10073 are not selected either.
const unselectedSignatureAlgorithms = new Set([
  '2.16.840.1.101.3.4.3.17',
  ...Array.from({ length: 12 }, (_, index) => `2.16.840.1.101.3.4.3.${20 + index}`),
]);

// The key type of each SLH-DSA identifier, in the order of the identifiers (RFC 9814 section 3).
const slhDsaKeys = new Map(
  ['sha2', 'shake']
    .flatMap((hash) => ['128s', '128f', '192s', '192f', '256s', '256f'].map((set) => `${hash}-${set}`))
    .map((set, index) => [`2.16.840.1.101.3.4.3.${20 + index}`, `slh-dsa-${set}`]),
);

// Classical signature algorithms outside the external profile, with the key type and the
// digest each requires: Ed25519 (RFC 8419), Ed448 (RFC 8419) and DSA with SHA-2 (RFC 5758).
const classicalOutsideProfile = new Map([
  ['1.3.101.112', { key: 'ed25519', hash: null }],
  ['1.3.101.113', { key: 'ed448', hash: null }],
  ['2.16.840.1.101.3.4.3.2', { key: 'dsa', hash: 'sha256' }],
  ['2.16.840.1.101.3.4.3.3', { key: 'dsa', hash: 'sha384' }],
  ['2.16.840.1.101.3.4.3.4', { key: 'dsa', hash: 'sha512' }],
]);

// ML-DSA and SLH-DSA sign the message itself, not its digest.
const pureSignatureAlgorithms = new Set([
  ...unselectedSignatureAlgorithms,
  '2.16.840.1.101.3.4.3.18',
  '2.16.840.1.101.3.4.3.19',
]);

// PKCS #1 v1.5 signatures that name their digest (RFC 4055 section 5), verified only.
const rsaWithDigest = new Map([
  ['1.2.840.113549.1.1.11', 'sha256'],
  ['1.2.840.113549.1.1.12', 'sha384'],
  ['1.2.840.113549.1.1.13', 'sha512'],
]);

const digest = (a, b) => createHash(a).update(b).digest();

// The OCSP response format of RFC 5940 section 2.1 for OtherRevocationInfoFormat.
const OCSP_RESPONSE_FORMAT = '1.3.6.1.5.5.7.16.2';
function ocspResponse(node) {
  if (node.tag !== 0xa1 || node.children?.length !== 2 || node.children[0].tag !== 0x06) return undefined;
  try {
    return oidText(node.children[0]) === OCSP_RESPONSE_FORMAT ? node.children[1].raw : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Copies of the revocation records in SignedData.crls of a CMS object, or undefined when it has
 * none. They are sorted by their tag and format identifier
 * only: `crls` and `ocsp` hold the record itself, `other` the whole element. Nothing inside
 * them is read, and SignedData.crls is outside the signature, so the bytes prove nothing.
 */
export function carriedRevocationRecords(raw) {
  // parseDER copies its input, so nothing here shares memory with the token.
  const signedData = parseDER(raw).children?.[1]?.children?.[0]?.children,
    records = { crls: [], ocsp: [], other: [] };
  for (const node of signedData?.find((n) => n.tag === 0xa1)?.children ?? []) {
    const response = ocspResponse(node);
    if (node.tag === 0x30) records.crls.push(node.raw);
    else if (response) records.ocsp.push(response);
    else records.other.push(node.raw);
  }
  return records.crls.length + records.ocsp.length + records.other.length > 0 ? records : undefined;
}

function signedDataVersion(sd, contentType, signerVersion) {
  // RFC 5652 section 5.1 assigns the version from the actual certificate,
  // revocation and signer choices, not from the digest or signature result.
  const certificates = sd.find((n) => n.tag === 0xa0)?.children ?? [],
    crls = sd.find((n) => n.tag === 0xa1)?.children ?? [];
  if (certificates.some((n) => n.tag === 0xa3) || crls.some((n) => n.tag === 0xa1)) return 5n;
  if (certificates.some((n) => n.tag === 0xa2)) return 4n;
  if (certificates.some((n) => n.tag === 0xa1) || signerVersion === 3n || contentType !== OID.data)
    return 3n;
  return 1n;
}

/** Checks the signed attributes and returns the bytes that the signature covers. */
function signedAttributes(field, { certificate, content, expectedContentType, issuer, serial, signerDigest }) {
  requireThat(field.tag === 0xa0, 'CMS_SIGNED_ATTRS');
  const tbs = der(0x31, field.value);
  parseDER(tbs);
  const attrs = new Map();
  for (const a of field.children) {
    requireThat(
      a.tag === 0x30 &&
        a.children?.length === 2 &&
        a.children[0].tag === 0x06 &&
        a.children[1].tag === 0x31 &&
        a.children[1].children?.length === 1,
      'CMS_ATTRIBUTE_STRUCTURE',
    );
    const id = oidText(a.children[0]);
    requireThat(!attrs.has(id), 'CMS_DUPLICATE_ATTRIBUTE');
    attrs.set(id, a.children[1].children[0]);
  }
  const contentType = attrs.get(OID.contentType),
    messageDigest = attrs.get(OID.messageDigest);
  requireThat(contentType && messageDigest, 'CMS_CONTENT_DIGEST');
  requireThat(contentType.tag === 0x06 && messageDigest.tag === 0x04, 'CMS_ATTRIBUTE_STRUCTURE');
  // RFC 5652 section 11.1 and draft-housley-lamps-rfc3161-update-02 section 5: the
  // content-type attribute must name the eContentType, id-ct-TSTInfo for a timestamp token.
  requireThat(oidText(contentType) === expectedContentType, 'CMS_CONTENT_TYPE_ATTRIBUTE');
  if (signerDigest.compute)
    requireThat(equal(messageDigest.value, signerDigest.compute(content)), 'CMS_CONTENT_DIGEST');
  const ess = attrs.get(OID.ess);
  requireThat(ess?.children?.[0]?.children?.length >= 1, 'CMS_ESS_REQUIRED');
  const id = ess.children[0].children[0].children;
  requireThat(id?.length >= 1, 'CMS_ESS_CERTIFICATE');
  let at = 0,
    essHash = 'sha256';
  if (id[0].tag === 48) essHash = hashAlgorithm(id[at++]);
  requireThat(
    id[at]?.tag === 4 && equal(id[at++].value, digest(essHash, certificate)),
    'CMS_ESS_CERTIFICATE',
  );
  if (id[at]) {
    const serialBinding = id[at].children;
    // The names are read up to the issuer. An empty directoryName before it is malformed.
    const name = serialBinding?.[0]?.children?.find(
      (n) => n.tag === 0xa4 && (!n.children.length || equal(n.children[0].raw, issuer.raw)),
    );
    requireThat(
      name?.children.length && serialBinding[1] && equal(serialBinding[1].raw, serial.raw),
      'CMS_ESS_ISSUER_SERIAL',
    );
  }
  return tbs;
}

export function verifyExternalCMS(
  raw,
  { certificate, expectedContentType, content, deferUnsupported = false },
) {
  const root = parseDER(raw);
  requireThat(
    root.tag === 0x30 &&
      root.children?.length === 2 &&
      root.children[0].tag === 0x06 &&
      root.children[1].tag === 0xa0 &&
      root.children[1].children?.length === 1 &&
      root.children[1].children[0].tag === 0x30,
    'CMS_CONTENT_INFO_STRUCTURE',
  );
  requireThat(oidText(root.children[0]) === OID.signed, 'CMS_TYPE');
  const sd = root.children[1].children[0].children;
  let signerIndex = 3;
  if (sd[signerIndex]?.tag === 0xa0) signerIndex++;
  if (sd[signerIndex]?.tag === 0xa1) signerIndex++;
  requireThat(
    sd.length === signerIndex + 1 && sd[signerIndex].tag === 0x31,
    'CMS_SIGNED_DATA_STRUCTURE',
  );
  const encapContentInfo = sd[2];
  requireThat(
    encapContentInfo?.tag === 0x30 &&
      encapContentInfo.children?.length >= 1 &&
      encapContentInfo.children.length <= 2 &&
      encapContentInfo.children[0].tag === 0x06 &&
      (!encapContentInfo.children[1] ||
        (encapContentInfo.children[1].tag === 0xa0 &&
          encapContentInfo.children[1].children?.length === 1 &&
          encapContentInfo.children[1].children[0].tag === 0x04)),
    'CMS_ENCAP_CONTENT_INFO_STRUCTURE',
  );
  const eci = encapContentInfo.children;
  requireThat(oidText(eci[0]) === expectedContentType, 'CMS_TYPE');
  const embedded = eci[1]?.children[0].value;
  if (embedded && content) requireThat(equal(embedded, content), 'CMS_CONTENT_CONFLICT');
  content = embedded ?? content;
  requireThat(Buffer.isBuffer(content), 'CMS_CONTENT');
  const certSet = sd.find((n) => n.tag === 0xa0);
  requireThat(
    certSet && certSet.children.some((n) => equal(n.raw, certificate)),
    'CMS_CERTIFICATE_PIN',
  );
  const x509 = new X509Certificate(certificate),
    cert = parseDER(certificate).children[0].children,
    shift = cert[0].tag === 0xa0 ? 1 : 0,
    serial = cert[shift],
    issuer = cert[shift + 2],
    sis = sd[signerIndex].children;
  requireThat(sis.length === 1, 'CMS_SIGNER_COUNT');
  const si = sis[0].children;
  // RFC 5652 section 5.3: only id-data content can be signed without signed attributes.
  const bare = expectedContentType === OID.data && si?.length >= 5 && si[3].tag === 0x30,
    signatureAlgorithm = si?.[bare ? 3 : 4],
    signatureValue = si?.[bare ? 4 : 5],
    end = bare ? 5 : 6;
  requireThat(
    // Only the unsigned attributes, [1], can follow the signature value.
    (si?.length === end || (si?.length === end + 1 && si[end].tag === 0xa1)) &&
      intValue(si[0]) === 1n &&
      equal(si[1].raw, seq(issuer.raw, serial.raw)),
    'CMS_SIGNER',
  );
  requireThat(intValue(sd[0]) === signedDataVersion(sd, expectedContentType, 1n), 'CMS_VERSION');
  requireThat(
    signatureAlgorithm.tag === 0x30 && signatureAlgorithm.children?.[0]?.tag === 0x06,
    'CMS_SIGNATURE_ALGORITHM',
  );
  const algorithm = oidText(signatureAlgorithm.children[0]),
    params = signatureAlgorithm.children[1],
    // RFC 9882 section 3.3 and RFC 9814 section 4: these algorithms sign the content itself, and
    // without signed attributes the digest algorithm is ignored.
    ignoresDigest = bare && pureSignatureAlgorithms.has(algorithm),
    signerDigest = ignoresDigest ? {} : signerDigestAlgorithm(si[2]),
    { hash } = signerDigest;
  requireThat(
    ignoresDigest ||
    sd[1].tag === 0x31 && sd[1].children.some((n) => signerDigestAlgorithm(n).id === signerDigest.id),
    'CMS_DIGEST_SET',
  );
  const tbs = bare
    ? content
    : signedAttributes(si[3], {
        certificate,
        content,
        expectedContentType,
        issuer,
        serial,
        signerDigest,
      });
  const keyAlgorithm = oidText(cert[shift + 5].children[0].children[0]),
    // Node cannot import a composite key. It has no key type, so no other algorithm accepts it.
    key = compositeSignatureAlgorithms.has(keyAlgorithm) ? {} : x509.publicKey;
  let options = key,
    signatureHash = hash,
    selectedDigest = hash !== undefined,
    computable = true;
  if (algorithm === '1.2.840.113549.1.1.1' || rsaWithDigest.has(algorithm)) {
    // RFC 4055 section 5: the parameters are NULL, and absent parameters are accepted too.
    requireThat(
      key.asymmetricKeyType === 'rsa' && (!params || equal(params.raw, Buffer.from('0500', 'hex'))),
      'CMS_RSA_PARAMETERS',
    );
    requireThat(
      !rsaWithDigest.has(algorithm) || rsaWithDigest.get(algorithm) === hash,
      'CMS_RSA_HASH',
    );
    options = { key, padding: constants.RSA_PKCS1_PADDING };
    // PKCS #1 v1.5 has no DigestInfo for an extendable-output function.
    signatureHash = signerDigest.name;
    computable = signerDigest.name !== undefined && !signerDigest.name.startsWith('shake');
  } else if (algorithm === '1.2.840.113549.1.1.10') {
    requireThat(key.asymmetricKeyType === 'rsa' && params?.tag === 48, 'CMS_PSS_PARAMETERS');
    const p = new Map(params.children.map((n) => [n.tag, n]));
    requireThat(
      p.size === params.children.length && p.has(0xa0) && p.has(0xa1) && p.has(0xa2),
      'CMS_PSS_PARAMETERS',
    );
    const h = signerDigestAlgorithm(p.get(0xa0).children[0]),
      mgf = p.get(0xa1).children[0].children;
    requireThat(
      h.id === signerDigest.id &&
        oidText(mgf[0]) === '1.2.840.113549.1.1.8' &&
        signerDigestAlgorithm(mgf[1]).id === signerDigest.id &&
        (!p.has(0xa3) || intValue(p.get(0xa3).children[0]) === 1n),
      'CMS_PSS_HASH',
    );
    const saltLength = Number(intValue(p.get(0xa2).children[0]));
    requireThat(
      !signerDigest.compute || saltLength === signerDigest.compute(Buffer.alloc(0)).length,
      'CMS_PSS_SALT',
    );
    signatureHash = signerDigest.name;
    computable = signerDigest.name !== undefined && !signerDigest.name.startsWith('shake');
    options = { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength };
  } else if (
    ['1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4'].includes(algorithm)
  ) {
    requireThat(
      key.asymmetricKeyType === 'ec' &&
        !params &&
        {
          '1.2.840.10045.4.3.2': 'sha256',
          '1.2.840.10045.4.3.3': 'sha384',
          '1.2.840.10045.4.3.4': 'sha512',
        }[algorithm] === hash,
      'CMS_ECDSA_HASH',
    );
  } else if (['2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.19'].includes(algorithm)) {
    requireThat(
      key.asymmetricKeyType === (algorithm.endsWith('.18') ? 'ml-dsa-65' : 'ml-dsa-87') && !params,
      'CMS_MLDSA_PARAMETERS',
    );
    // RFC 9882 section 3.3. The signature covers the signed attributes whatever the digest is.
    signatureHash = null;
    selectedDigest = ignoresDigest || hash === 'sha512' || signerDigest.id === SHAKE256;
  } else if (unselectedSignatureAlgorithms.has(algorithm) || compositeSignatureAlgorithms.has(algorithm)) {
    // Every check above is independent of the signature algorithm. A caller with further
    // such checks (the timestamp imprint, policy, time and TSA certificate) defers this.
    requireThat(
      !params &&
        (compositeSignatureAlgorithms.has(algorithm)
          ? keyAlgorithm === algorithm
          : key.asymmetricKeyType === (slhDsaKeys.get(algorithm) ?? 'ml-dsa-44')),
      'CMS_SIGNATURE_PARAMETERS',
    );
    // A wrong signature is INVALID. A composite signature cannot be verified here.
    requireThat(
      signatureValue.tag === 4 &&
        (compositeSignatureAlgorithms.has(algorithm) ||
          cryptoVerify(null, tbs, key, signatureValue.value)),
      'CMS_SIGNATURE',
    );
    const unsupported = 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED';
    if (!deferUnsupported) throw new VerificationError(unsupported, 'UNSUPPORTED');
    return { content, certificate, x509, tbs, signature: signatureValue.value, unsupported };
  } else if (classicalOutsideProfile.has(algorithm)) {
    // Ed448 and DSA have no S2 identifier, and Ed25519 is not selected by this profile.
    // The signature mathematics is checked first, so a tampered signature stays INVALID.
    const expected = classicalOutsideProfile.get(algorithm);
    requireThat(
      !params &&
        key.asymmetricKeyType === expected.key &&
        (expected.hash === null || expected.hash === hash),
      'CMS_SIGNATURE_PARAMETERS',
    );
    requireThat(
      signatureValue.tag === 4 && cryptoVerify(expected.hash, tbs, key, signatureValue.value),
      'CMS_SIGNATURE',
    );
    const unsupported =
      expected.key === 'ed25519'
        ? 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED'
        : 'CLASSICAL_ALGORITHM_UNSUPPORTED';
    if (!deferUnsupported) throw new VerificationError(unsupported, 'UNSUPPORTED', 'integrity');
    return { content, certificate, x509, tbs, signature: signatureValue.value, unsupported };
  } else throw new VerificationError('CMS_SIGNATURE_ALGORITHM', 'INVALID');
  requireThat(
    signatureValue.tag === 4 && (!computable || cryptoVerify(signatureHash, tbs, options, signatureValue.value)),
    'CMS_SIGNATURE',
  );
  const verified = { content, certificate, x509, tbs, signature: signatureValue.value };
  if (selectedDigest && !bare) return verified;
  // The profile needs the signed certificate reference, which only signed attributes carry.
  const unsupported = selectedDigest
    ? 'CMS_SIGNED_ATTRIBUTES_UNSUPPORTED'
    : 'CMS_DIGEST_UNSUPPORTED';
  if (!deferUnsupported) throw new VerificationError(unsupported, 'UNSUPPORTED', 'integrity');
  return { ...verified, unsupported };
}
