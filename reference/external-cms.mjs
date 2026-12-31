import { createHash, verify as cryptoVerify } from 'node:crypto';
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
  certificateFromDER,
  PublicKeyAlgorithmError,
} from './core.mjs';
import { OID, compositeSignatureAlgorithms } from './pki.mjs';
import { SHAKE256, hashAlgorithm, signerDigestAlgorithm } from './cms-digest.mjs';
import { checkClassicalSignature } from './cms-signature.mjs';
import {
  checkAlgorithmProtection,
  checkAttributeRules,
  checkUnsignedAttributes,
} from './cms-signer-attributes.mjs';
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

// ML-DSA and SLH-DSA sign the message itself, not its digest.
const pureSignatureAlgorithms = new Set([
  ...unselectedSignatureAlgorithms,
  '2.16.840.1.101.3.4.3.18',
  '2.16.840.1.101.3.4.3.19',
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

const isAlgorithmIdentifier = (node) =>
  node.tag === 0x30 && [1, 2].includes(node.children.length) && node.children[0].tag === 0x06;
// PolicyInformation (RFC 5280 section 4.2.1.4).
const isPolicyInformation = (node) =>
  node.tag === 0x30 &&
  [1, 2].includes(node.children.length) &&
  node.children[0].tag === 0x06 &&
  (!node.children[1] ||
    (node.children[1].tag === 0x30 &&
      node.children[1].children.length > 0 &&
      node.children[1].children.every(
        (qualifier) =>
          qualifier.tag === 0x30 &&
          qualifier.children.length === 2 &&
          qualifier.children[0].tag === 0x06,
      )));

// The tags [0] to [8] of a GeneralName (RFC 5280 section 4.2.1.6).
const generalNameTags = new Set([0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88]);
const isIssuerSerial = (node) =>
  node.tag === 0x30 &&
  node.children.length === 2 &&
  node.children[0].tag === 0x30 &&
  node.children[0].children.length > 0 &&
  node.children[0].children.every((name) => generalNameTags.has(name.tag)) &&
  node.children[1].tag === 0x02;

/**
 * Reads the IssuerSerial of the signer's certificate. RFC 5035 section 4: for a certificate that is
 * not an attribute certificate it has only the issuer name, as a directoryName, and the serial
 * number. Returns undefined for another structure.
 */
function issuerSerial(node) {
  const [names, serial] = node.children ?? [],
    name = names?.children?.[0];
  return node.tag === 0x30 &&
    node.children.length === 2 &&
    names.tag === 0x30 &&
    names.children.length === 1 &&
    name.tag === 0xa4 &&
    name.children.length === 1 &&
    serial.tag === 0x02
    ? { issuer: name.children[0], serial }
    : undefined;
}

/**
 * Reads an ESSCertIDv2 (RFC 5035 section 4). A digest algorithm that is stated although it is the
 * default, SHA-256, is accepted. Returns undefined for another structure.
 */
function certificateReference(node) {
  if (node.tag !== 0x30) return undefined;
  const fields = [...node.children],
    hashAlgorithm = fields[0]?.tag === 0x30 ? fields.shift() : undefined,
    [certHash, serial] = fields;
  return (!hashAlgorithm || isAlgorithmIdentifier(hashAlgorithm)) &&
    certHash?.tag === 0x04 &&
    fields.length <= 2
    ? { hashAlgorithm, certHash, serial }
    : undefined;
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
  // SigningCertificateV2 (RFC 5035 section 3). The first reference is the signer's certificate. The
  // others can be attribute certificates, whose issuer has other names (section 4), so only their
  // structure is checked.
  const [list, policies] = ess.children,
    [first, ...others] = list.children.map(certificateReference);
  requireThat(
    ess.tag === 0x30 &&
      ess.children.length <= 2 &&
      list.tag === 0x30 &&
      (!policies || (policies.tag === 0x30 && policies.children.every(isPolicyInformation))) &&
      others.every((reference) => reference && (!reference.serial || isIssuerSerial(reference.serial))),
    'CMS_ESS_CERTIFICATE',
  );
  requireThat(
    first &&
      equal(
        first.certHash.value,
        digest(first.hashAlgorithm ? hashAlgorithm(first.hashAlgorithm) : 'sha256', certificate),
      ),
    'CMS_ESS_CERTIFICATE',
  );
  if (first.serial) {
    const binding = issuerSerial(first.serial);
    requireThat(
      binding && equal(binding.issuer.raw, issuer.raw) && equal(binding.serial.raw, serial.raw),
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
  const x509 = certificateFromDER(certificate),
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
    sis[0].tag === 0x30 &&
      // Only the unsigned attributes, [1], can follow the signature value.
      (si?.length === end || (si?.length === end + 1 && si[end].tag === 0xa1)) &&
      intValue(si[0]) === 1n &&
      equal(si[1].raw, seq(issuer.raw, serial.raw)),
    'CMS_SIGNER',
  );
  requireThat(intValue(sd[0]) === signedDataVersion(sd, expectedContentType, 1n), 'CMS_VERSION');
  requireThat(isAlgorithmIdentifier(signatureAlgorithm), 'CMS_SIGNATURE_ALGORITHM');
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
  // These checks do not depend on whether the profile selects the algorithms.
  checkUnsignedAttributes(si[end], { allowNoValues: true });
  checkAttributeRules({
    signed: bare ? undefined : si[3].children,
    unsigned: si[end]?.children,
    contentType: expectedContentType,
  });
  checkAlgorithmProtection({
    signed: bare ? undefined : si[3].children,
    unsigned: si[end]?.children,
    digestAlgorithm: si[2],
    signatureAlgorithm,
  });
  const keyAlgorithm = oidText(cert[shift + 5].children[0].children[0]);
  let key;
  try {
    key = x509.publicKey;
  } catch (error) {
    if (!(error instanceof PublicKeyAlgorithmError)) throw error;
    if (compositeSignatureAlgorithms.has(keyAlgorithm)) {
      key = {};
    } else {
      requireThat(signatureValue.tag === 4, 'CMS_SIGNATURE');
      if (!deferUnsupported) throw error;
      return { content, certificate, x509, tbs, signature: signatureValue.value, unsupported: error.code };
    }
  }
  let selectedDigest = hash !== undefined;
  const classical = checkClassicalSignature({
    algorithm,
    params,
    key,
    signerDigest,
    tbs,
    signatureValue,
  });
  if (['ed25519', 'ed448', 'dsa'].includes(classical?.keyType)) {
    // Ed448 and DSA have no S2 identifier, and Ed25519 is not selected by this profile.
    const unsupported =
      classical.keyType === 'ed25519'
        ? 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED'
        : 'CLASSICAL_ALGORITHM_UNSUPPORTED';
    if (!deferUnsupported) throw new VerificationError(unsupported, 'UNSUPPORTED', 'integrity');
    return { content, certificate, x509, tbs, signature: signatureValue.value, unsupported };
  } else if (['2.16.840.1.101.3.4.3.18', '2.16.840.1.101.3.4.3.19'].includes(algorithm)) {
    requireThat(
      key.asymmetricKeyType === (algorithm.endsWith('.18') ? 'ml-dsa-65' : 'ml-dsa-87') && !params,
      'CMS_MLDSA_PARAMETERS',
    );
    // RFC 9882 section 3.3. The signature covers the signed attributes whatever the digest is.
    requireThat(
      signatureValue.tag === 4 && cryptoVerify(null, tbs, key, signatureValue.value),
      'CMS_SIGNATURE',
    );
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
  } else if (!classical) throw new VerificationError('CMS_SIGNATURE_ALGORITHM', 'INVALID');
  const verified = { content, certificate, x509, tbs, signature: signatureValue.value };
  if (selectedDigest && !bare) return verified;
  // The profile needs the signed certificate reference, which only signed attributes carry.
  const unsupported = selectedDigest
    ? 'CMS_SIGNED_ATTRIBUTES_UNSUPPORTED'
    : 'CMS_DIGEST_UNSUPPORTED';
  if (!deferUnsupported) throw new VerificationError(unsupported, 'UNSUPPORTED', 'integrity');
  return { ...verified, unsupported };
}
