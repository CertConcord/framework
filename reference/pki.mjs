import { createPublicKey, verify as verifySignature } from 'node:crypto';
import registry from './registry.json' with { type: 'json' };
import { signerDigestAlgorithm } from './cms-digest.mjs';
import { checkClassicalSignature } from './cms-signature.mjs';
import {
  ALGORITHM_PROTECTION,
  LEGACY_ALGORITHM_PROTECTION,
  checkAlgorithmProtection,
  checkAttributeRules,
  checkUnsignedAttributes,
  protectionAttributes,
} from './cms-signer-attributes.mjs';
import { hasSmallOrderPoint } from './ed25519-order.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';
import { faultHold, firstFault, reportingFaults } from './no-revocation.mjs';
import { sameDistinguishedName } from './x509-name.mjs';
import { checkIssuedExtensions } from './certificate-extension-admission.mjs';
import { distinguishedName, generalNames } from './certificate-extension-syntax.mjs';
import { issuedConstraintFault } from './path-constraints.mjs';
import {
  ALG,
  requireThat,
  seq,
  set,
  oid,
  octet,
  bit,
  der,
  integer,
  parseDER,
  oidText,
  relativeOidText,
  intValue,
  spki,
  sha256,
  sha512,
  sign,
  verify,
  equal,
  publicFromDER,
  PublicKeyAlgorithmError,
  compositeSignatureAlgorithms,
  certificateFromDER,
  now,
  D,
  H,
  isClassicalKey,
  classicalExceptionOf,
  requireClassicalOutput,
  requireClassicalPrimitive,
} from './core.mjs';
import { WEBAUTHN_EXTERNAL_AUTHENTICATOR } from './classical-exceptions.mjs';

export const OID = {
  data: '1.2.840.113549.1.7.1',
  signed: '1.2.840.113549.1.7.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  sha256: '2.16.840.1.101.3.4.2.1',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  ess: '1.2.840.113549.1.9.16.2.47',
  timestamp: '1.2.840.113549.1.9.16.2.14',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  mtc: '1.3.6.1.5.5.7.6.67',
  trustAnchorID: '1.3.6.1.5.5.7.25.3',
  mtcCA: '1.3.6.1.5.5.7.1.38',
};
export const RRA = Object.fromEntries(registry.entries.map((e) => [e.name, e.oid]));
export const algID = (name) => seq(oid(ALG[name]?.oid ?? name));
export const name = (cn) => seq(set(seq(oid('2.5.4.3'), der(12, Buffer.from(cn)))));
// TrustAnchorID limits apply to RELATIVE-OID content, excluding tag and length.
export function trustAnchorID(id) {
  // The longest text of 32 octets is 32 arcs of three digits. A longer one is not encoded.
  requireThat(
    typeof id === 'string' && id.length <= 127 && /^[0-9]+(?:\.[0-9]+)*$/.test(id),
    'TRUST_ANCHOR_ID',
  );
  const encoded = parseDER(oid(id, true));
  requireThat(
    encoded.value.length >= 1 && encoded.value.length <= 32 && relativeOidText(encoded) === id,
    'TRUST_ANCHOR_ID',
  );
  return encoded.value;
}
export const anchorName = (caID) =>
  seq(set(seq(oid(OID.trustAnchorID), der(13, trustAnchorID(caID)))));
export const generalizedTime = (seconds) =>
  der(
    24,
    Buffer.from(
      new Date(seconds * 1000)
        .toISOString()
        .replace(/[-:T]/g, '')
        .replace(/\.\d{3}Z$/, 'Z'),
    ),
  );
function certificateTime(seconds) {
  const encoded = generalizedTime(seconds),
    value = parseDER(encoded).value,
    year = Number(value.subarray(0, 4).toString('ascii'));
  return value.length === 15 && year >= 1950 && year <= 2049 ? der(23, value.subarray(2)) : encoded;
}
export function extension(id, value, critical = false) {
  return seq(oid(id), ...(critical ? [der(1, Buffer.from([255]))] : []), octet(value));
}
export const profiles = Object.freeze({
  'CERTCONCORD-PERSON-PASSKEY-SIGN-v1': {
    ku: 128,
    eku: RRA['id-kp-certconcordDocumentSigning'],
    days: 90,
    kal: 2,
    sal: 1,
  },
  'CERTCONCORD-PERSON-SIGN-v1': {
    ku: 128,
    eku: RRA['id-kp-certconcordDocumentSigning'],
    days: 90,
    kal: 1,
    sal: 1,
  },
  'CERTCONCORD-PERSON-COMMIT-v1': {
    ku: 64,
    eku: RRA['id-kp-certconcordDocumentSigning'],
    days: 90,
    kal: 2,
    sal: 2,
  },
  'CERTCONCORD-ORG-SEAL-v1': {
    ku: 64,
    eku: RRA['id-kp-certconcordOrganizationSeal'],
    days: 90,
    kal: 2,
    sal: 1,
  },
  'CERTCONCORD-SERVICE-SIGN-v1': {
    ku: 128,
    eku: RRA['id-kp-certconcordServiceSigning'],
    days: 30,
    kal: 1,
    sal: 1,
  },
  'CERTCONCORD-EVIDENCE-SIGN-v1': {
    ku: 128,
    eku: RRA['id-kp-certconcordEvidenceSigning'],
    days: 30,
    kal: 1,
    sal: 1,
  },
  'CERTCONCORD-DOC-ENC-v1': {
    ku: 32,
    eku: RRA['id-kp-certconcordDocumentEncryption'],
    days: 90,
    kal: 1,
    sal: 0,
  },
  'CERTCONCORD-TSA-v1': { ku: 128, eku: '1.3.6.1.5.5.7.3.8', days: 30, kal: 1, sal: 0 },
  'CERTCONCORD-MDOC-DS-v1': { ku: 128, eku: '1.0.18013.5.1.2', days: 90, kal: 1, sal: 0 },
  'CERTCONCORD-MDOC-READER-v1': { ku: 128, eku: '1.0.18013.5.1.6', days: 90, kal: 1, sal: 0 },
  'CERTCONCORD-MDOC-PID-DS-ARF14': { ku: 128, eku: '1.3.130.2.0.0.1.2', days: 90, kal: 1, sal: 0 },
  'CERTCONCORD-MDOC-PID-READER-ARF14': {
    ku: 128,
    eku: '1.3.130.2.0.0.1.6',
    days: 90,
    kal: 1,
    sal: 0,
  },
});
export function tbsCertificate({
  publicKey,
  issuer,
  subject,
  serial,
  signatureAlgorithm,
  notBefore = now() - 60,
  notAfter = now() + 86400,
  profileID = 'CERTCONCORD-PERSON-SIGN-v1',
  extraExtensions = [],
  ca = false,
  subjectKeyIdentifier,
  classicalException,
}) {
  const p = profiles[profileID];
  requireThat(p || ca, 'UNKNOWN_PROFILE');
  const encodedSerial = integer(serial);
  const serialNode = parseDER(encodedSerial);
  requireThat(intValue(serialNode) > 0n, 'CERTIFICATE_SERIAL_POSITIVE');
  requireThat(serialNode.value.length <= 20, 'CERTIFICATE_SERIAL_LENGTH');
  requireThat(
    notAfter > notBefore && (ca || notAfter - notBefore <= p.days * 86400),
    'CERTIFICATE_LIFETIME',
  );
  if (!ca)
    requireThat(
      profileID === 'CERTCONCORD-DOC-ENC-v1'
        ? publicKey.asymmetricKeyType.startsWith('ml-kem-')
        : ['ml-dsa-65', 'ml-dsa-87', 'ec', 'ed25519'].includes(publicKey.asymmetricKeyType),
      'KEY_PURPOSE',
    );
  if (profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1')
    requireThat(
      publicKey.asymmetricKeyType === 'ec' &&
        publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1',
      'PASSKEY_CERTIFICATE_ALGORITHM',
    );
  // A classical subject key is certified only under a named exception: the passkey profile
  // binds a key held by an external WebAuthn authenticator; any other caller names one.
  if (isClassicalKey(publicKey))
    requireClassicalOutput(
      publicKey,
      'pki.classicalSubject',
      classicalException ??
        (profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1' && !classicalExceptionOf(publicKey)
          ? WEBAUTHN_EXTERNAL_AUTHENTICATOR
          : undefined),
    );
  const extensions = [
    extension('2.5.29.19', ca ? seq(der(1, Buffer.from([255])), integer(0)) : seq(), true),
    extension(
      '2.5.29.15',
      der(3, Buffer.from(ca ? [1, 6] : p.ku === 128 ? [7, 128] : p.ku === 64 ? [6, 64] : [5, 32])),
      true,
    ),
    extension('2.5.29.14', octet(subjectKeyIdentifier ?? sha256(spki(publicKey)))),
  ];
  if (!ca)
    extensions.push(
      extension(
        '2.5.29.37',
        seq(oid(p.eku)),
        profileID === 'CERTCONCORD-TSA-v1' || profileID.startsWith('CERTCONCORD-MDOC-'),
      ),
    );
  extensions.push(...extraExtensions);
  return seq(
    der(0xa0, integer(2)),
    encodedSerial,
    algID(signatureAlgorithm),
    issuer,
    seq(certificateTime(notBefore), certificateTime(notAfter)),
    subject,
    spki(publicKey),
    der(0xa3, seq(...extensions)),
  );
}
export function certificateFromTBS(tbs, signatureAlgorithm, signature) {
  return seq(tbs, algID(signatureAlgorithm), bit(signature));
}
// No verifier here accepts such a certificate, so none is signed.
function requireNoPathConstraint(tbs, algorithm) {
  const unsigned = certificateFromTBS(tbs, algorithm, Buffer.alloc(0)),
    { extensions } = parseCertificate(unsigned, { deferUnsupported: true }),
    fault = issuedConstraintFault(extensions);
  if (fault) throw fault;
}
// Returns the key identifier of the issuer and, when they are known, the issuer name and serial
// number of its certificate.
function issuerIdentifiers(options, issuerPublicKey, selfSigned) {
  let certificate = selfSigned ? { issuer: options.issuer, serial: BigInt(options.serial) } : undefined;
  if (options.issuerCertificate !== undefined) {
    let issuer;
    try {
      issuer = parseCertificate(options.issuerCertificate);
    } catch {
      requireThat(false, 'ISSUER_CERTIFICATE_BINDING');
    }
    requireThat(
      issuer.publicKey.equals(issuerPublicKey) && sameName(issuer.subject, options.issuer),
      'ISSUER_CERTIFICATE_BINDING',
    );
    certificate ??= issuer;
    const ski = issuer.extensions.get('2.5.29.14');
    if (!selfSigned && ski) {
      let identifier;
      try { identifier = parseDER(ski.value); } catch { /* checked below */ }
      requireThat(identifier?.tag === 4 && identifier.value.length > 0,
        'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER');
      return { key: identifier.value, certificate };
    }
  }
  return { certificate, key: selfSigned && options.subjectKeyIdentifier != null
    ? Buffer.from(options.subjectKeyIdentifier) : sha256(spki(issuerPublicKey)) };
}
function checkAuthorityIdentifier(extension, { key, certificate }) {
  const code = 'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER';
  requireThat(extension.tag === 0x30 && extension.children.length === 2 &&
    extension.children[1].tag === 4, code);
  try {
    const value = parseDER(extension.children[1].value), fields = value.children;
    requireThat(value.tag === 0x30 && [1, 3].includes(fields.length) && fields[0].tag === 0x80 &&
      fields[0].value.length > 0 && equal(fields[0].value, key), code);
    if (fields.length === 3) {
      const [, names, serial] = fields;
      requireThat(names.tag === 0xa1 && generalNames(names.children) &&
        serial.tag === 0x82 && serial.value.length <= 20, code);
      const number = intValue(parseDER(der(2, serial.value)));
      requireThat(number > 0n && (!certificate || (number === certificate.serial &&
        names.children.some((name) => name.tag === 0xa4) &&
        names.children.every((name) => name.tag !== 0xa4 ||
          sameName(name.children[0].raw, certificate.issuer)))), code);
    }
  } catch {
    requireThat(false, code);
  }
}
export function issueCertificate(options, issuerKey) {
  const algorithm = issuerKey.asymmetricKeyType;
  requireClassicalOutput(issuerKey, 'pki.issueCertificate');
  // Each own property is read once, so the check sees the value that the certificate is made with.
  const own = { ...options };
  if (own.ca) requireThat(!establishmentKeys.test(own.publicKey?.asymmetricKeyType), 'KEY_PURPOSE');
  const extraExtensions = own.extraExtensions === undefined ? [] : [...own.extraExtensions];
  let tbs = tbsCertificate({ ...own, extraExtensions, signatureAlgorithm: algorithm });
  const fields = parseDER(tbs).children,
    entries = fields.at(-1).children[0].children;
  if (own.ca) {
    requireThat(distinguishedName(fields[3]), 'CERTIFICATE_ISSUER_NAME');
    requireThat(distinguishedName(fields[5]), 'CERTIFICATE_CA_SUBJECT_NAME');
  } else {
    requireNoPathConstraint(tbs, algorithm);
    requireThat(distinguishedName(fields[3]), 'CERTIFICATE_ISSUER_NAME');
  }
  const ids = entries.map((entry) => {
    const id = entry.children?.[0];
    requireThat(id?.tag === 6, 'CERTIFICATE_EXTENSION_SYNTAX');
    return oidText(id);
  });
  if (own.ca) requireThat(new Set(ids).size === ids.length, 'DUPLICATE_EXTENSION');
  const issuerPublicKey = createPublicKey(issuerKey),
    selfSigned = own.publicKey.equals(issuerPublicKey) && sameName(own.subject, own.issuer),
    expected = issuerIdentifiers(own, issuerPublicKey, selfSigned),
    authority = ids.indexOf('2.5.29.35');
  if (authority !== -1) checkAuthorityIdentifier(entries[authority], expected);
  else if (!selfSigned)
    tbs = seq(...fields.slice(0, -1).map(({ raw }) => raw), der(0xa3, seq(
      ...entries.map(({ raw }) => raw), extension('2.5.29.35', seq(der(0x80, expected.key))),
    )));
  requireThat(own.subjectKeyIdentifier == null || own.subjectKeyIdentifier.length > 0,
    'CERTIFICATE_EXTENSION_SYNTAX');
  // One supplied element can hold several extensions, so the encoded ones are counted.
  checkIssuedExtensions(entries.slice(own.ca ? 3 : 4), own);
  return certificateFromTBS(tbs, algorithm, sign(tbs, issuerKey, { primitive: 'pki.issueCertificate' }));
}
/** The validity of a certificate as Unix seconds. Nothing else of the certificate is checked. */
export function certificateValidity(raw) {
  const fields = parseDER(raw).children?.[0]?.children,
    validity = fields?.[fields[0]?.tag === 0xa0 ? 4 : 3];
  requireThat(validity?.tag === 0x30 && validity.children.length === 2, 'CERTIFICATE_VALIDITY');
  const [notBefore, notAfter] = validity.children.map(parseCertificateTime);
  return { notBefore, notAfter };
}
/** An X.509 Time (UTCTime or GeneralizedTime, whole seconds, Z) as Unix seconds. */
export function parseCertificateTime(n) {
  let s = n.value.toString('latin1');
  if (n.tag === 23) {
    requireThat(/^\d{12}Z$/.test(s), 'CERTIFICATE_TIME');
    s = (Number(s.slice(0, 2)) >= 50 ? '19' : '20') + s;
  } else requireThat(n.tag === 24 && /^\d{14}Z$/.test(s), 'CERTIFICATE_TIME');
  const seconds =
    Date.parse(
      `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`,
    ) / 1000;
  requireThat(
    Number.isSafeInteger(seconds) && generalizedTime(seconds).equals(der(24, Buffer.from(s))),
    'CERTIFICATE_TIME',
  );
  return seconds;
}
/**
 * The composite ML-DSA algorithms of RFC 10073, id-MLDSA44-RSA2048-PSS-SHA256 (.37) to
 * id-MLDSA87-ECDSA-P521-SHA512 (.54). One identifier names both the key and the signature.
 * They are standardized and no profile here selects them.
 */
export { compositeSignatureAlgorithms };

// Public key octets of ML-DSA, FIPS 204 table 2, and of the 12 SLH-DSA sets, FIPS 205 table 2.
const signatureKeyLengths = new Map([
  ['2.16.840.1.101.3.4.3.17', 1312],
  ['2.16.840.1.101.3.4.3.18', 1952],
  ['2.16.840.1.101.3.4.3.19', 2592],
  ...[32, 32, 48, 48, 64, 64, 32, 32, 48, 48, 64, 64].map((length, index) => [
    `2.16.840.1.101.3.4.3.${20 + index}`,
    length,
  ]),
]);

/**
 * Parse one certificate. An unknown or composite subject key is UNSUPPORTED after the
 * structural checks. With `deferUnsupported` the certificate carries `keyFailure` instead
 * of `publicKey`, so that a caller can run its other checks.
 */
export function parseCertificate(raw, { deferUnsupported = false } = {}) {
  const root = parseDER(raw);
  requireThat(root.tag === 48 && root.children?.length === 3, 'CERTIFICATE_STRUCTURE');
  const [tbs, alg, sig] = root.children,
    t = tbs.children;
  requireThat(
    t?.length >= 7 && t[0].tag === 0xa0 && intValue(t[0].children[0]) === 2n,
    'CERTIFICATE_VERSION',
  );
  requireThat(
    equal(alg.raw, t[2].raw) && sig.tag === 3 && sig.value[0] === 0,
    'CERTIFICATE_ALGORITHM',
  );
  const extensions = new Map(),
    containers = t.filter((n) => n.tag === 0xa3);
  requireThat(containers.length <= 1, 'CERTIFICATE_EXTENSIONS');
  if (containers.length)
    requireThat(
      containers[0] === t.at(-1) &&
        containers[0].children?.length === 1 &&
        containers[0].children[0].tag === 0x30 &&
        containers[0].children[0].children?.length > 0,
      'CERTIFICATE_EXTENSIONS',
    );
  for (const e of containers[0]?.children[0].children ?? []) {
    requireThat(
      e.tag === 0x30 &&
        [2, 3].includes(e.children?.length) &&
        e.children[0].tag === 6 &&
        e.children.at(-1).tag === 4,
      'CERTIFICATE_EXTENSION',
    );
    const id = oidText(e.children[0]);
    requireThat(!extensions.has(id), 'DUPLICATE_EXTENSION');
    const critical = e.children.length === 3;
    requireThat(
      !critical || equal(e.children[1].raw, Buffer.from('0101ff', 'hex')),
      'BAD_CRITICAL',
    );
    extensions.set(id, { critical, value: e.children.at(-1).value });
  }
  // Keep extension error precedence when optional fields or SPKI are also invalid.
  let previousOptionalTag = 0;
  for (const field of t.slice(7)) {
    requireThat(
      [0x81, 0x82, 0xa3].includes(field.tag) && field.tag > previousOptionalTag,
      'CERTIFICATE_OPTIONAL_FIELDS',
    );
    previousOptionalTag = field.tag;
    if (field.tag !== 0xa3) {
      // UniqueIdentifier is an ordinary implicit BIT STRING, not a named bit list.
      const unused = field.value[0];
      requireThat(
        field.value.length > 0 &&
          unused <= 7 &&
          (field.value.length > 1 || unused === 0) &&
          (field.value.at(-1) & ((1 << unused) - 1)) === 0,
        'CERTIFICATE_OPTIONAL_FIELDS',
      );
    }
  }
  const keyFields = t[6].children;
  requireThat(
    t[6].tag === 0x30 &&
      keyFields?.length === 2 &&
      keyFields[0].tag === 0x30 &&
      [1, 2].includes(keyFields[0].children?.length) &&
      keyFields[0].children[0].tag === 6 &&
      keyFields[1].tag === 3,
    'CERTIFICATE_SPKI',
  );
  let keyAlgorithm;
  try {
    keyAlgorithm = oidText(keyFields[0].children[0]);
  } catch {
    requireThat(false, 'CERTIFICATE_SPKI');
  }
  const compositeKey = compositeSignatureAlgorithms.has(keyAlgorithm) ? keyAlgorithm : undefined;
  if (compositeKey)
    // RFC 10073: the identifier has no parameters and the key is a whole number of octets.
    requireThat(
      keyFields[0].children.length === 1 &&
        keyFields[1].value.length > 1 &&
        keyFields[1].value[0] === 0,
      'CERTIFICATE_SPKI',
    );
  if (keyAlgorithm === ALG.ed25519.oid)
    // Check the signed encoding before native import can normalize its bits.
    requireThat(
      keyFields[0].children.length === 1 &&
        keyFields[1].value.length === 33 &&
        keyFields[1].value[0] === 0,
      'CERTIFICATE_SPKI',
    );
  const signatureKeyLength = signatureKeyLengths.get(keyAlgorithm);
  if (signatureKeyLength)
    // The identifier has no parameters and the key is the whole BIT STRING.
    requireThat(
      keyFields[0].children.length === 1 &&
        keyFields[1].value.length === signatureKeyLength + 1 &&
        keyFields[1].value[0] === 0,
      'CERTIFICATE_SPKI',
    );
  if (keyAlgorithm === '1.2.840.10045.2.1')
    // RFC 5480 ECPoint is the signed BIT STRING payload, before native key import.
    requireThat(
      keyFields[0].children.length === 2 &&
        keyFields[0].children[1].tag === 6 &&
        keyFields[1].value.length > 1 &&
        keyFields[1].value[0] === 0 &&
        [0x02, 0x03, 0x04].includes(keyFields[1].value[1]),
      'CERTIFICATE_SPKI',
    );
  requireThat(t[3].tag === 0x30 && t[3].children?.length > 0, 'CERTIFICATE_ISSUER_NAME');
  const subjectName = t[5];
  requireThat(subjectName.tag === 0x30 && subjectName.children, 'CERTIFICATE_SUBJECT_NAME');
  requireThat(
    subjectName.children.length > 0 || extensions.get('2.5.29.17')?.critical,
    'CERTIFICATE_EMPTY_SUBJECT',
  );
  for (const rdn of subjectName.children) {
    requireThat(rdn.tag === 0x31 && rdn.children?.length > 0, 'CERTIFICATE_SUBJECT_NAME');
    for (const attribute of rdn.children) {
      requireThat(
        attribute.tag === 0x30 && attribute.children?.length === 2 &&
          attribute.children[0].tag === 6,
        'CERTIFICATE_SUBJECT_NAME',
      );
      if (oidText(attribute.children[0]) === '2.5.4.3')
        requireThat(
          [0x0c, 0x13, 0x14, 0x1c, 0x1e].includes(attribute.children[1].tag),
          'CERTIFICATE_COMMON_NAME_TYPE',
        );
    }
  }
  for (const distinguishedName of [t[3], subjectName])
    for (const rdn of distinguishedName.children)
      for (const attribute of rdn.children ?? []) {
        const tag = attribute.children?.[1]?.tag;
        requireThat(
          ![0x23, 0x24, 0x27, 0x2c].includes(tag) && !(tag >= 0x32 && tag <= 0x3e && tag !== 0x3d),
          'CERTIFICATE_NAME_STRING',
        );
      }
  requireThat(
    t[4].tag === 0x30 && t[4].children?.length === 2,
    'CERTIFICATE_VALIDITY',
  );
  const time = parseCertificateTime;
  let publicKey, keyFailure;
  try {
    publicKey = publicFromDER(t[6].raw, 'CERTIFICATE_SPKI');
  } catch (error) {
    if (!(error instanceof PublicKeyAlgorithmError)) throw error;
    keyFailure = error;
  }
  const parsed = {
    raw: Buffer.from(raw),
    tbs: tbs.raw,
    serial: intValue(t[1]),
    issuer: t[3].raw,
    subject: t[5].raw,
    spki: t[6].raw,
    publicKey,
    compositeKey,
    algorithm: oidText(alg.children[0]),
    algorithmRaw: alg.raw,
    signature: sig.value.subarray(1),
    notBefore: time(t[4].children[0]),
    notAfter: time(t[4].children[1]),
    extensions,
    certificateID: H('CertificateTBS', tbs.raw),
    representationHash: sha512(raw),
  };
  if (keyFailure) {
    if (!deferUnsupported) throw keyFailure;
    parsed.keyFailure = keyFailure;
  }
  return parsed;
}

/** RFC 5280 KeyUsage is a DER named BIT STRING with only bits zero through eight. */
export function validateKeyUsage(extension, expected, code = 'CERTIFICATE_KEY_USAGE') {
  requireThat(extension, code);
  const node = parseDER(extension.value),
    unused = node.value[0],
    last = node.value.at(-1);
  requireThat(
    node.tag === 3 &&
      (node.value.length === 2 || node.value.length === 3) &&
      unused <= 7 &&
      (last & ((1 << unused) - 1)) === 0 &&
      (last & (1 << unused)) !== 0 &&
      (node.value.length === 2 || (unused === 7 && last === 128)),
    code,
  );
  // DER omits trailing zero bits of a named BIT STRING. Checking the final set
  // bit also rejects empty, padded and overlong encodings before profile matching.
  requireThat(
    expected === undefined || (node.value.length === 2 && node.value[1] === expected),
    code,
  );
  return node.value.subarray(1);
}

/**
 * Whether a certificate can be the last one of a path. It cannot be a CA certificate: one with cA
 * TRUE and with no keyUsage or a keyUsage with keyCertSign. With cA TRUE and a keyUsage without
 * keyCertSign its key cannot sign certificates (RFC 5280 section 4.2.1.3). Any other octet than zero
 * is TRUE, and a basicConstraints or keyUsage value that cannot be read gives false.
 * X509Certificate.ca alone does not tell: it is false for a CA certificate that has another
 * extension with a malformed value.
 */
export function isEndEntity(extensions) {
  const read = (id, tag) => {
    try {
      const node = parseDER(extensions.get(id).value);
      return node.tag === tag ? node : undefined;
    } catch {
      return undefined;
    }
  };
  const hasUsage = extensions.has('2.5.29.15'),
    usage = hasUsage ? read('2.5.29.15', 3)?.value : undefined;
  if (hasUsage && !(usage?.length >= 2 && usage[0] <= 7)) return false;
  if (!extensions.has('2.5.29.19')) return true;
  const fields = [...(read('2.5.29.19', 0x30)?.children ?? [undefined])],
    ca = fields[0]?.tag === 1 ? fields.shift().value : Buffer.from([0]);
  if (fields[0]?.tag === 2) fields.shift();
  if (fields.length || ca.length !== 1) return false;
  return ca[0] === 0 || (hasUsage && (usage[1] & 4) === 0);
}

// Key types that cannot sign, and key types that can only sign. RSA can do both.
export const establishmentKeys = /^(?:ml-kem-.+|x25519|x448|dh)$/;
const signatureOnlyKeys = /^(?:ml-dsa-.+|slh-dsa-.+|ec|ed25519|ed448|dsa|rsa-pss)$/;
const selectedSubjectKeys = {
  signature: /^(?:ml-dsa-65|ml-dsa-87|ec|ed25519)$/,
  encryption: /^ml-kem-.+$/,
};
const narrowProfiles = new Set([
  'CERTCONCORD-PERSON-SIGN-v1',
  'CERTCONCORD-PERSON-PASSKEY-SIGN-v1',
]);
/** An ECDSA key on a curve that no profile, suite or classical deadline names. */
const otherCurve = (key) =>
  key?.asymmetricKeyType === 'ec' &&
  !['prime256v1', 'secp384r1', 'secp521r1'].includes(key.asymmetricKeyDetails.namedCurve);
/**
 * The subject key rule of a certificate profile: undefined for a key type that the profile
 * admits, INVALID for one that cannot serve the purpose of the profile, and UNSUPPORTED for
 * one that could but is not selected. A composite ML-DSA key is a signature key. Only the person
 * and passkey signature profiles look at the curve; the others admit an ECDSA key by its type.
 */
export function subjectKeyFailure(profileID, { compositeKey, publicKey }) {
  if (!publicKey && !compositeKey) return 'UNSUPPORTED';
  const type = compositeKey ? 'ml-dsa-composite' : publicKey.asymmetricKeyType,
    encryption = profileID === 'CERTCONCORD-DOC-ENC-v1';
  if (narrowProfiles.has(profileID) && otherCurve(publicKey)) return 'UNSUPPORTED';
  if (selectedSubjectKeys[encryption ? 'encryption' : 'signature'].test(type)) return undefined;
  return (encryption ? signatureOnlyKeys : establishmentKeys).test(type)
    ? 'INVALID'
    : 'UNSUPPORTED';
}

/**
 * Validate one certificate under its issuer key. A signature or subject key of a standardized
 * algorithm outside the profile is UNSUPPORTED after every check that can be made; with
 * `deferUnsupported` the result carries that code as `unsupported` instead. An ML-DSA-44 or
 * SLH-DSA signature is verified first, so a changed certificate is INVALID. A composite
 * signature cannot be verified here. A certificate that contradicts itself about revocation is
 * refused last, or noted with the `hold` of a caller that reports it (no-revocation.mjs).
 */
export function validateCertificate(raw, issuerKey, options, hold) {
  return reportingFaults(hold, (hold) => certificateFacts(raw, issuerKey, options, hold));
}
function certificateFacts(
  raw,
  issuerKey,
  { at = now(), profileID, allowCA = false, deferUnsupported = false } = {},
  hold,
) {
  const c = parseCertificate(raw, { deferUnsupported: true }),
    compositeSignature = compositeSignatureAlgorithms.has(c.algorithm),
    unselectedSignature = unselectedSignatureOID(issuerKey),
    unselectedKey = c.compositeKey ?? unselectedSignatureOID(c.publicKey);
  hold(c.extensions, profileID === 'CERTCONCORD-TSA-v1' ? 'TSA' : 'TARGET', { place: 'LEAF' });
  requireThat(
    compositeSignature
      ? equal(c.algorithmRaw, algID(c.algorithm))
      : c.algorithm === (unselectedSignature ?? ALG[issuerKey.asymmetricKeyType]?.oid) &&
          equal(c.algorithmRaw, algID(c.algorithm)),
    'CERTIFICATE_ALGORITHM',
  );
  requireThat(
    compositeSignature ||
      (unselectedSignature
        ? verifySignature(null, c.tbs, issuerKey, c.signature)
        : verify(c.tbs, c.signature, issuerKey)),
    'CERTIFICATE_SIGNATURE',
  );
  requireThat(at >= c.notBefore && at <= c.notAfter, 'CERTIFICATE_TIME');
  const known = new Set([
    '2.5.29.19',
    '2.5.29.15',
    '2.5.29.14',
    '2.5.29.35',
    '2.5.29.37',
    ...Object.values(RRA),
  ]);
  for (const [id, e] of c.extensions)
    requireThat(!e.critical || known.has(id), 'UNKNOWN_CRITICAL_EXTENSION');
  requireThat(
    allowCA || equal(c.extensions.get('2.5.29.19')?.value ?? Buffer.alloc(0), seq()),
    'CA_NOT_ALLOWED',
  );
  if (c.extensions.has('2.5.29.15')) validateKeyUsage(c.extensions.get('2.5.29.15'));
  let keyFailure;
  if (profileID) {
    const p = profiles[profileID];
    requireThat(p, 'UNKNOWN_PROFILE');
    // The narrower profiles refuse another selected key; an unselected one is reported below.
    keyFailure = subjectKeyFailure(profileID, c);
    if (profileID === 'CERTCONCORD-PERSON-SIGN-v1')
      requireThat(
        keyFailure === 'UNSUPPORTED' ||
          ['ml-dsa-65', 'ml-dsa-87'].includes(c.publicKey.asymmetricKeyType),
        'CERTIFICATE_DOCUMENT_KEY_ALGORITHM',
      );
    if (profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1')
      requireThat(
        (keyFailure === 'UNSUPPORTED' ||
          (c.publicKey.asymmetricKeyType === 'ec' &&
            c.publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1')) &&
          c.extensions.get(RRA['id-pe-certconcordPasskeyBinding'])?.critical,
        'PASSKEY_CERTIFICATE_BINDING',
      );
    requireThat(
      equal(c.extensions.get('2.5.29.37')?.value ?? Buffer.alloc(0), seq(oid(p.eku))),
      'CERTIFICATE_EKU',
    );
    validateKeyUsage(c.extensions.get('2.5.29.15'), p.ku);
    if (profileID === 'CERTCONCORD-TSA-v1')
      requireThat(c.extensions.get('2.5.29.37').critical, 'TSA_EKU_NOT_CRITICAL');
    requireThat(keyFailure !== 'INVALID', 'CERTIFICATE_PROFILE_KEY_ALGORITHM');
  }
  const unsupported =
    compositeSignature || unselectedSignature
      ? 'CERTIFICATE_SIGNATURE_ALGORITHM_UNSUPPORTED'
      : c.keyFailure || unselectedKey || keyFailure
        ? 'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED'
        : undefined;
  if (unsupported && !deferUnsupported)
    throw new VerificationError(unsupported, 'UNSUPPORTED', 'integrity');
  return { ...c, unsupported };
}
export function attribute(id, value) {
  return seq(oid(id), set(value));
}
// Standardized signature algorithms that no CertConcord CMS profile selects (FIPS 205
// SLH-DSA, FIPS 204 ML-DSA-44), keyed by key type with their CMS signature OIDs. A
// well-formed signer using one is an unsupported capability, not invalid evidence, and
// only after every check that does not need the signature algorithm has passed.
export const unselectedSignatureOIDs = Object.freeze({
  'ml-dsa-44': '2.16.840.1.101.3.4.3.17',
  ...Object.fromEntries(
    ['sha2-128s', 'sha2-128f', 'sha2-192s', 'sha2-192f', 'sha2-256s', 'sha2-256f',
      'shake-128s', 'shake-128f', 'shake-192s', 'shake-192f', 'shake-256s', 'shake-256f']
      .map((set, index) => [`slh-dsa-${set}`, `2.16.840.1.101.3.4.3.${20 + index}`]),
  ),
});
/**
 * Whether `key` signed the certificate. X509Certificate.verify accepts Ed25519 signatures with a
 * point of small order, so those are refused here.
 */
export const certificateSignedBy = (certificate, key) =>
  !(
    key?.asymmetricKeyType === 'ed25519' &&
    hasSmallOrderPoint(key, parseDER(certificate.raw).children[2].value.subarray(1))
  ) && certificate.verify(key);
/**
 * The trust roots that issued `certificate`, by their name, which `named` compares, and by its
 * signature. The point of their keys is not checked here, and such a key only verifies this signature.
 * The caller reads the root that it uses with every check. `unread` is the error of the first root
 * with this name whose key native import refuses. It is no issuer and hides no other root.
 */
export function issuingRoots(certificate, roots, named, verified = certificateSignedBy) {
  const issuers = [];
  let unread;
  for (const root of roots) {
    if (!named(root)) continue;
    try {
      if (verified(certificate, certificateFromDER(root.raw).uncheckedKey)) issuers.push(root);
    } catch (error) {
      unread ??= error;
    }
  }
  return { issuers, unread };
}
const hasReadableKey = (root) => {
  try {
    return Boolean(certificateFromDER(root.raw).publicKey);
  } catch {
    return false;
  }
};
/** The first of `issuingRoots` whose key can be read, or else the first one, which is then refused. */
export function issuingRoot(...search) {
  const { issuers, unread } = issuingRoots(...search);
  if (!issuers.length && unread) throw unread;
  return issuers.find(hasReadableKey) ?? issuers[0];
}
/**
 * The root for a path in which an unknown key is reported after the other checks. The roots that
 * issued `certificate` come first, and those with a key that can be read before the others. Without
 * any, `unreadable` gives the ones that can have issued it. Of several, the one is taken for which
 * `check(root, hold)` has the best result, so that the order of the roots does not decide.
 */
export function pathRoot(certificate, roots, named, unreadable, check) {
  const { issuers, unread } = issuingRoots(certificate, roots, named),
    readable = issuers.filter(hasReadableKey),
    candidates = [readable, issuers, unreadable()].find(({ length }) => length);
  if (!candidates) {
    if (unread) throw unread;
    return undefined;
  }
  if (candidates.length === 1) return candidates[0];
  const rank = (root) => {
      const { hold, faults } = faultHold();
      let failure;
      try {
        check(root, hold);
        failure = firstFault(faults);
      } catch (error) {
        failure = error;
      }
      return failure ? ['INDETERMINATE', 'UNSUPPORTED', 'INVALID'].indexOf(verificationOutcome(failure).overall) : -1;
    },
    ranks = candidates.map(rank);
  return candidates[ranks.indexOf(Math.min(...ranks))];
}
const certificateNames = (raw) => {
  const fields = parseDER(raw).children[0].children,
    serial = fields[0].tag === 0xa0 ? 1 : 0;
  return { issuer: fields[serial + 2].raw, subject: fields[serial + 4].raw };
};
/** Whether two names are the same under RFC 5280 section 7.1. One that cannot be compared is not. */
export function sameName(left, right) {
  if (equal(left, right)) return true;
  try {
    return sameDistinguishedName(left, right);
  } catch {
    return false;
  }
}
/** Whether the X509Certificate `certificate` names the subject of `issuer` as its issuer. */
export const namesIssuer = (certificate, issuer) =>
  certificate.issuer === issuer.subject ||
  sameName(certificateNames(certificate.raw).issuer, certificateNames(issuer.raw).subject);
/** The named candidates whose constraints can be checked without establishing a signature. */
export function unreadableIssuers(roots, named, matches = () => true) {
  return roots.filter((root) => {
    if (!named(root)) return false;
    let certificate;
    try {
      certificate = parseCertificate(root.raw, { deferUnsupported: true });
    } catch {
      return false;
    }
    return certificate.keyFailure && matches(certificate);
  });
}
const unselectedSignatureOID = (key) =>
  Object.hasOwn(unselectedSignatureOIDs, key?.asymmetricKeyType ?? '')
    ? unselectedSignatureOIDs[key.asymmetricKeyType]
    : undefined;
// A classical signer that no CMS profile selects. Its signature is checked before it is reported.
// Ed25519, P-384, P-521 and P-256 without the passkey binding are not among them: cmsSuite refuses
// them, whether or not the signature is correct.
const unselectedClassicalSigner = (key) =>
  ['rsa', 'dsa', 'ed448'].includes(key?.asymmetricKeyType) || otherCurve(key);
function cmsSuite(cert) {
  if (cert.publicKey.asymmetricKeyType === 'ec') {
    requireThat(
      cert.publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1' &&
        cert.extensions.get(RRA['id-pe-certconcordPasskeyBinding'])?.critical,
      'CMS_ALGORITHM',
    );
    return { digestOID: OID.sha256, digest: sha256 };
  }
  requireThat(
    ['ml-dsa-65', 'ml-dsa-87'].includes(cert.publicKey.asymmetricKeyType),
    'CMS_ALGORITHM',
  );
  return { digestOID: OID.sha512, digest: sha512 };
}
const knownSignatures = new Set([
  ...Object.values(ALG).map((algorithm) => algorithm.oid),
  '1.2.840.113549.1.1.1',
  '1.2.840.113549.1.1.10',
  '1.2.840.113549.1.1.11',
  '1.2.840.113549.1.1.12',
  '1.2.840.113549.1.1.13',
  '1.2.840.10045.4.3.3',
  '1.2.840.10045.4.3.4',
  '1.3.101.113',
]);
// Signature algorithms that a classical key cannot have made.
const postQuantumSignatures = new Set([
  ALG['ml-dsa-65'].oid,
  ALG['ml-dsa-87'].oid,
  ...Object.values(unselectedSignatureOIDs),
  ...compositeSignatureAlgorithms,
]);
function cmsAlgorithmOID(node) {
  requireThat(
    node?.tag === 0x30 && [1, 2].includes(node.children?.length) && node.children[0].tag === 6,
    'CMS_ALGORITHM_STRUCTURE',
  );
  return oidText(node.children[0]);
}
export function prepareCMS({
  content,
  certificate,
  contentType = OID.data,
  detached = false,
  includeCertificate = true,
  includeAlgorithmProtection = true,
  context,
  simHash,
  policyHash,
  additionalAttributes = [],
  classicalException,
}) {
  requireThat(typeof includeCertificate === 'boolean', 'CMS_CERTIFICATE_SELECTION');
  const cert = parseCertificate(certificate);
  const { digestOID, digest } = cmsSuite(cert);
  // The only classical CMS suite is the passkey container: the value comes from an external
  // WebAuthn authenticator and is admitted under that named exception.
  if (isClassicalKey(cert.publicKey)) requireClassicalPrimitive('pki.prepareCMS', classicalException);
  const attrs = [
    attribute(OID.contentType, oid(contentType)),
    attribute(OID.messageDigest, octet(digest(content))),
    attribute(OID.ess, seq(seq(seq(algID(OID.sha512), octet(sha512(certificate)))))),
  ];
  if (context)
    attrs.push(
      attribute(RRA['id-aa-certconcordSignatureContext'], octet(D('SignatureContext', context))),
    );
  if (simHash) attrs.push(attribute(RRA['id-aa-certconcordSigningIntent'], octet(simHash)));
  if (policyHash) attrs.push(attribute(RRA['id-aa-certconcordSignaturePolicy'], octet(policyHash)));
  const a = cert.publicKey.asymmetricKeyType,
    digestAlgorithm = algID(digestOID),
    signatureAlgorithm = algID(a),
    protection = [];
  for (const raw of additionalAttributes) {
    const node = parseDER(raw),
      id = node.children?.[0]?.tag === 6 && oidText(node.children[0]);
    if (id === ALGORITHM_PROTECTION || id === LEGACY_ALGORITHM_PROTECTION)
      protection.push(node);
    else attrs.push(raw);
  }
  requireThat(protection.length <= 1, 'CMS_DUPLICATE_ATTRIBUTE');
  if (protection.length) {
    const [node] = protection;
    requireThat(
      node.tag === 0x30 && node.children.length === 2 && node.children[1].tag === 0x31,
      'CMS_ALGORITHM_PROTECTION',
    );
    try {
      checkAlgorithmProtection({
        signed: protection,
        digestAlgorithm: parseDER(digestAlgorithm),
        signatureAlgorithm: parseDER(signatureAlgorithm),
      });
    } catch {
      requireThat(false, 'CMS_ALGORITHM_PROTECTION');
    }
    attrs.push(seq(oid(ALGORITHM_PROTECTION), node.children[1].raw));
  } else if (includeAlgorithmProtection !== false && a.startsWith('ml-dsa-')) {
    attrs.push(attribute(ALGORITHM_PROTECTION, seq(
      digestAlgorithm, der(0xa1, parseDER(signatureAlgorithm).value),
    )));
  }
  const tbs = set(...attrs);
  const encode = (signature, unsignedAttributes) => {
    const si = seq(
      integer(1),
      seq(cert.issuer, integer(cert.serial)),
      digestAlgorithm,
      der(0xa0, parseDER(tbs).value),
      signatureAlgorithm,
      octet(signature),
      ...(unsignedAttributes.length
        ? [der(0xa1, parseDER(set(...unsignedAttributes)).value)]
        : []),
    );
    return seq(
      oid(OID.signed),
      der(
        0xa0,
        seq(
          integer(contentType === OID.data ? 1 : 3),
          set(digestAlgorithm),
          seq(oid(contentType), ...(detached ? [] : [der(0xa0, octet(content))])),
          ...(includeCertificate ? [der(0xa0, certificate)] : []),
          set(si),
        ),
      ),
    );
  };
  return {
    tbs,
    certificateID: cert.certificateID,
    representationHash: cert.representationHash,
    encodedSize(signatureLength) {
      requireThat(
        Number.isInteger(signatureLength) && signatureLength > 0 && signatureLength <= 65536,
        'SIGNATURE_LENGTH',
      );
      return encode(Buffer.alloc(signatureLength), []).length;
    },
    finish(signature, unsignedAttributes = []) {
      // RFC 6211 section 2: the attribute is a signed one.
      requireThat(protectionAttributes(unsignedAttributes.map(parseDER)).length === 0,
        'CMS_ALGORITHM_PROTECTION');
      requireThat(verify(tbs, signature, cert.publicKey), 'PROVIDER_SIGNATURE');
      return encode(signature, unsignedAttributes);
    },
  };
}
export function signCMS(options, privateKey) {
  // The project never signs CMS with a classical key it holds (inventory P06).
  requireClassicalOutput(privateKey, 'pki.signCMS');
  const p = prepareCMS({ classicalException: classicalExceptionOf(privateKey), ...options });
  return p.finish(sign(p.tbs, privateKey, { primitive: 'pki.signCMS' }));
}
/** Reads the algorithms of a SignerInfo and checks that its certificate and the digest set agree. */
function signerAlgorithms(digestNode, si, cert, refuseClassicalSigner = false) {
  const keyType = cert.publicKey?.asymmetricKeyType,
    unselectedSignature = cert.compositeKey ?? unselectedSignatureOID(cert.publicKey),
    classicalSigner = !refuseClassicalSigner && unselectedClassicalSigner(cert.publicKey),
    unreadableKey = !keyType && !cert.compositeKey;
  cmsAlgorithmOID(digestNode);
  cmsAlgorithmOID(si[2]);
  const declaredSignature = cmsAlgorithmOID(si[4]),
    suite = unselectedSignature || classicalSigner || unreadableKey ? undefined : cmsSuite(cert),
    signerDigest = signerDigestAlgorithm(si[2]);
  requireThat(
    signerDigestAlgorithm(digestNode).id === signerDigest.id,
    'CMS_DIGEST_SET',
  );
  // digestAlgorithms and digestAlgorithm are not signed. The suite has one encoding of its
  // digest, without parameters; another digest or encoding is checked and then UNSUPPORTED.
  const unsupportedDigest =
      suite !== undefined &&
      [digestNode, si[2]].some((node) => !equal(node.raw, algID(suite.digestOID))),
    unsupportedSignature =
      unselectedSignature !== undefined ||
      classicalSigner ||
      unreadableKey ||
      (declaredSignature !== ALG[keyType].oid && !knownSignatures.has(declaredSignature));
  requireThat(
    unselectedSignature
      ? equal(si[4].raw, algID(unselectedSignature))
      : unsupportedSignature || equal(si[4].raw, algID(keyType)),
    'CMS_SIGNER_ID_OR_ALGORITHM',
  );
  return {
    signerDigest,
    declaredSignature,
    unselectedSignature,
    classicalSigner,
    unsupportedSignature,
    unsupportedDigest,
  };
}
/** Checks the signature where that is possible. Returns the reason of an UNSUPPORTED result. */
function checkSignerSignature(algorithms, si, tbs, cert) {
  const {
    signerDigest,
    declaredSignature,
    unselectedSignature,
    classicalSigner,
    unsupportedSignature,
    unsupportedDigest,
  } = algorithms;
  // A known signature suite can establish bad mathematics even when the content
  // digest capability is unavailable. No alternate suite or rewritten TBS is used.
  // ML-DSA-44, SLH-DSA and classical signers are checked too before they are reported as
  // unselected; a composite signature and an unknown algorithm cannot be.
  const classical =
    classicalSigner &&
    checkClassicalSignature({
      algorithm: declaredSignature,
      params: si[4].children[1],
      key: cert.publicKey,
      signerDigest,
      tbs,
      signatureValue: si[5],
    });
  if (classicalSigner)
    requireThat(
      classical || !postQuantumSignatures.has(declaredSignature),
      'CMS_SIGNER_ID_OR_ALGORITHM',
    );
  else if (unselectedSignature && !cert.compositeKey)
    requireThat(verifySignature(null, tbs, cert.publicKey, si[5].value), 'CMS_SIGNATURE');
  else if (!unsupportedSignature)
    requireThat(verify(tbs, si[5].value, cert.publicKey), 'CMS_SIGNATURE');
  if (cert.keyFailure && !cert.compositeKey) return cert.keyFailure.code;
  return unsupportedSignature
    ? classical && classical.keyType !== 'rsa'
      ? 'CLASSICAL_ALGORITHM_UNSUPPORTED'
      : 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED'
    : unsupportedDigest
      ? 'CMS_DIGEST_UNSUPPORTED'
      : cert.unsupported;
}
const checkSignerProtection = (si) =>
  checkAlgorithmProtection({
    signed: si[3].children,
    unsigned: si[6]?.children,
    digestAlgorithm: si[2],
    signatureAlgorithm: si[4],
  });
/**
 * Checks the algorithms, the unsigned attributes, the algorithm protection and the signature of a
 * SignerInfo whose content is not available, with the results that verifyCMS gives. It does not
 * compare the digest attribute with any content.
 */
export function checkSignerWithoutContent(digestNode, si, tbs, cert) {
  const algorithms = signerAlgorithms(digestNode, si, cert);
  checkUnsignedAttributes(si[6]);
  checkAttributeRules({ signed: si[3].children, unsigned: si[6]?.children });
  checkSignerProtection(si);
  return checkSignerSignature(algorithms, si, tbs, cert);
}
export function verifyCMS(raw, options, hold) {
  return reportingFaults(hold, (hold) => signedDataFacts(raw, options, hold));
}
function signedDataFacts(
  raw,
  {
    content: detachedContent,
    expectedCertificate,
    allowExternalCertificate = false,
    expectedContentType = OID.data,
    context,
    simHash,
    policyHash,
    issuerKey,
    at,
    profileID,
    deferUnsupported = false,
    // A timestamp token of a classical signer is outside the selected profile. Its caller has it
    // refused here, unchecked, and then checks it with the external verifier.
    refuseClassicalSigner = false,
  } = {},
  hold,
) {
  const root = parseDER(raw);
  requireThat(
    root.tag === 0x30 &&
      root.children?.length === 2 &&
      root.children[0].tag === 6 &&
      oidText(root.children[0]) === OID.signed &&
      root.children[1].tag === 0xa0 &&
      root.children[1].children?.length === 1 &&
      root.children[1].children[0].tag === 0x30,
    'CMS_CONTENT_TYPE',
  );
  const sd = root.children[1].children[0].children;
  requireThat(
    [4, 5].includes(sd?.length) &&
      sd[1].tag === 0x31 &&
      sd[1].children?.length === 1 &&
      sd[1].children[0].tag === 0x30,
    'CMS_DIGEST',
  );
  const enc = sd[2].children;
  requireThat(sd[2].tag === 0x30 && enc && [1, 2].includes(enc.length), 'CMS_ENCAP_STRUCTURE');
  requireThat(enc[0].tag === 6 && oidText(enc[0]) === expectedContentType, 'CMS_CONTENT_TYPE');
  // The supported profile uses X.509 certificates and issuer-and-serial SignerInfo.
  requireThat(intValue(sd[0]) === (expectedContentType === OID.data ? 1n : 3n), 'CMS_VERSION');
  if (enc[1])
    requireThat(
      enc[1].tag === 0xa0 && enc[1].children?.length === 1 && enc[1].children[0].tag === 4,
      'CMS_ENCAP_STRUCTURE',
    );
  const embedded = enc[1]?.children?.[0]?.value;
  requireThat(embedded !== undefined || detachedContent !== undefined, 'DETACHED_CONTENT_MISSING');
  if (embedded !== undefined && detachedContent !== undefined)
    requireThat(equal(embedded, detachedContent), 'CONTENT_CONFLICT');
  const content = embedded ?? detachedContent;
  const certificateField = sd[3]?.tag === 0xa0 ? sd[3] : undefined;
  const signerField = sd[certificateField ? 4 : 3];
  requireThat(
    ((certificateField &&
      sd.length === 5 &&
      certificateField.children?.length === 1 &&
      certificateField.children[0].tag === 0x30) ||
      (!certificateField &&
        sd.length === 4 &&
        allowExternalCertificate === true &&
        expectedCertificate)) &&
      signerField?.tag === 0x31 &&
      signerField.children?.length === 1 &&
      signerField.children[0].tag === 0x30,
    'CMS_SIGNERS',
  );
  const certificate = certificateField?.children[0].raw ?? expectedCertificate;
  if (certificateField && expectedCertificate)
    requireThat(equal(certificate, expectedCertificate), 'CERTIFICATE_REPRESENTATION');
  const cert = issuerKey
    ? validateCertificate(certificate, issuerKey, { at, profileID, deferUnsupported: true }, hold)
    : parseCertificate(certificate, { deferUnsupported: true });
  const si = signerField.children[0].children;
  requireThat(
    si && [6, 7].includes(si.length) && intValue(si[0]) === 1n && (!si[6] || si[6].tag === 0xa1),
    'CMS_SIGNER_STRUCTURE',
  );
  requireThat(
    equal(si[1].raw, seq(cert.issuer, integer(cert.serial))),
    'CMS_SIGNER_ID_OR_ALGORITHM',
  );
  const algorithms = signerAlgorithms(sd[1].children[0], si, cert, refuseClassicalSigner),
    { signerDigest } = algorithms;
  requireThat(si[3].tag === 0xa0 && si[5].tag === 4, 'CMS_ATTRS_OR_SIGNATURE');
  const tbs = der(0x31, si[3].value);
  parseDER(tbs);
  const attrs = new Map();
  for (const a of si[3].children) {
    requireThat(
      a.tag === 0x30 &&
        a.children?.length === 2 &&
        a.children[0].tag === 6 &&
        a.children[1].tag === 0x31 &&
        a.children[1].children?.length === 1,
      'CMS_ATTRIBUTE_STRUCTURE',
    );
    const id = oidText(a.children[0]);
    requireThat(!attrs.has(id) && a.children[1].children.length === 1, 'CMS_DUPLICATE_ATTRIBUTE');
    attrs.set(id, a.children[1].children[0]);
  }
  checkUnsignedAttributes(si[6]);
  checkAttributeRules({
    signed: si[3].children,
    unsigned: si[6]?.children,
    contentType: expectedContentType,
  });
  requireThat(
    attrs.get(OID.contentType)?.tag === 6 &&
      oidText(attrs.get(OID.contentType)) === expectedContentType,
    'CMS_CONTENT_TYPE_ATTRIBUTE',
  );
  requireThat(
    attrs.get(OID.messageDigest)?.tag === 4 &&
      (!signerDigest.compute ||
        equal(attrs.get(OID.messageDigest).value, signerDigest.compute(content))),
    'CMS_CONTENT_DIGEST',
  );
  requireThat(
    equal(
      attrs.get(OID.ess)?.raw ?? Buffer.alloc(0),
      seq(seq(seq(algID(OID.sha512), octet(sha512(certificate))))),
    ),
    'ESS_CERTIFICATE_BINDING',
  );
  checkSignerProtection(si);
  for (const [id, expected] of [
    [RRA['id-aa-certconcordSignatureContext'], context && D('SignatureContext', context)],
    [RRA['id-aa-certconcordSigningIntent'], simHash],
    [RRA['id-aa-certconcordSignaturePolicy'], policyHash],
  ])
    if (expected)
      requireThat(
        attrs.get(id)?.tag === 4 && equal(attrs.get(id).value, expected),
        'CERTCONCORD_SIGNED_BINDING',
      );
  const unsupported = checkSignerSignature(algorithms, si, tbs, cert);
  // A caller with its own algorithm-independent checks (a timestamp imprint, policy or
  // time) defers the UNSUPPORTED result until those checks have run.
  if (unsupported && !deferUnsupported) throw new VerificationError(unsupported, 'UNSUPPORTED');
  return {
    unsupported,
    content,
    certificate,
    certificateEmbedded: Boolean(certificateField),
    cert,
    tbs,
    signature: si[5].value,
    attributes: attrs,
    unsignedAttributes: si[6]?.children ?? [],
    cryptographicValidity: unsupported ? 'UNSUPPORTED' : 'VALID',
    trust: issuerKey ? 'ISSUER_SIGNATURE_CHECKED' : 'NOT_EVALUATED',
  };
}

export function nativeCertificate(raw) {
  return certificateFromDER(raw);
}
