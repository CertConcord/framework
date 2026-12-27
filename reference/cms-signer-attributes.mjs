import { equal, oidText, requireThat } from './core.mjs';
import { RSASSA_PSS, pssParameters } from './cms-signature.mjs';

// CMSAlgorithmProtection (RFC 6211) under the registered identifier and the one that RFC 6211
// prints. docs/cades-preservation.md describes the two; each attribute that occurs is checked.
export const ALGORITHM_PROTECTION = '1.2.840.113549.1.9.16.2.52';
export const LEGACY_ALGORITHM_PROTECTION = '1.2.840.113549.1.9.52';
const protectionTypes = new Set([ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION]);

const NULL = Buffer.from('0500', 'hex');
// Algorithms without parameters, for which NULL is not another form of the same identifier: DSA
// and ECDSA (RFC 5758), SHA-3 (RFC 9688 section 2), SHAKE128 and SHAKE256 and the signatures with
// them (RFC 8702), Ed25519 and Ed448 (RFC 8410), ML-DSA (RFC 9882), SLH-DSA (RFC 9814) and
// composite ML-DSA (RFC 10073).
const withoutParameters = [
  '1.2.840.10040.4.3',
  '1.2.840.10045.4.',
  '1.3.101.',
  '1.3.6.1.5.5.7.6.',
  '2.16.840.1.101.3.4.2.7',
  '2.16.840.1.101.3.4.2.8',
  '2.16.840.1.101.3.4.2.9',
  '2.16.840.1.101.3.4.2.10',
  '2.16.840.1.101.3.4.2.11',
  '2.16.840.1.101.3.4.2.12',
  '2.16.840.1.101.3.4.3.',
];
// RSASSA-PKCS1-v1_5 with SHA-3 shares the arc of the NIST signature algorithms and has NULL.
const rsaWithSHA3 = new Set([13, 14, 15, 16].map((arc) => `2.16.840.1.101.3.4.3.${arc}`));
const takesNull = (id) =>
  rsaWithSHA3.has(id) || !withoutParameters.some((prefix) => id.startsWith(prefix));

function samePSSParameters(left, right) {
  const [a, b] = [pssParameters(left), pssParameters(right)];
  return (
    a !== undefined &&
    b !== undefined &&
    sameOptional(a.hash, b.hash, sameAlgorithm) &&
    sameOptional(
      a.mgf,
      b.mgf,
      (x, y) =>
        equal(x.children[0].raw, y.children[0].raw) && sameAlgorithm(x.children[1], y.children[1]),
    ) &&
    sameOptional(a.saltLength, b.saltLength, (x, y) => x === y) &&
    a.trailerField === b.trailerField
  );
}
const sameOptional = (a, b, same) => (a === undefined || b === undefined ? a === b : same(a, b));

/**
 * Whether two AlgorithmIdentifier nodes, implicitly tagged or not, name the same algorithm. As
 * RFC 6211 section 3 requires, the values are compared and not only their encoding: NULL equals
 * absent parameters unless the algorithm has none, and RSASSA-PSS parameters are compared by
 * field. An algorithm that is unknown here is compared too.
 */
export function sameAlgorithm(left, right) {
  const [a, b] = [left.children, right.children];
  if (![a, b].every((fields) => [1, 2].includes(fields?.length) && fields[0].tag === 0x06))
    return false;
  const id = oidText(a[0]);
  if (oidText(b[0]) !== id) return false;
  if (a[1] && b[1] && equal(a[1].raw, b[1].raw)) return true;
  if (id === RSASSA_PSS) return samePSSParameters(a[1], b[1]);
  return [a[1], b[1]].every(
    (parameters) => !parameters || (takesNull(id) && equal(parameters.raw, NULL)),
  );
}

/**
 * Checks the structure of the unsigned attributes, `[1]`, of a SignerInfo (RFC 5652 section 5.3):
 * at least one attribute, each with an OBJECT IDENTIFIER and a SET of values. RFC 5652 gives that
 * SET no minimum, so `allowNoValues` admits an empty one.
 */
export function checkUnsignedAttributes(field, { allowNoValues = false } = {}) {
  if (field === undefined) return;
  requireThat(field.children?.length > 0, 'CMS_UNSIGNED_ATTRIBUTE_STRUCTURE');
  for (const attribute of field.children) {
    requireThat(
      attribute.tag === 0x30 &&
        attribute.children.length === 2 &&
        attribute.children[0].tag === 0x06 &&
        attribute.children[1].tag === 0x31 &&
        (allowNoValues || attribute.children[1].children.length > 0),
      'CMS_UNSIGNED_ATTRIBUTE_STRUCTURE',
    );
    oidText(attribute.children[0]);
  }
}

const protectionAttributes = (attributes = []) =>
  attributes.filter(
    (attribute) =>
      attribute.children?.[0]?.tag === 0x06 && protectionTypes.has(oidText(attribute.children[0])),
  );

/**
 * Checks the algorithm protection attributes of a SignerInfo against the digest and signature
 * algorithms that it names (RFC 6211 sections 2 and 3). The attribute is signed, names exactly a
 * digest and a signature algorithm and occurs at most once under each identifier. It says nothing
 * about whether a profile selects these algorithms.
 */
export function checkAlgorithmProtection({
  signed,
  unsigned,
  digestAlgorithm,
  signatureAlgorithm,
}) {
  requireThat(protectionAttributes(unsigned).length === 0, 'CMS_ALGORITHM_PROTECTION');
  const seen = new Set();
  for (const attribute of protectionAttributes(signed)) {
    const id = oidText(attribute.children[0]),
      values = attribute.children[1]?.children,
      fields = values?.[0]?.children;
    requireThat(
      !seen.has(id) &&
        values?.length === 1 &&
        values[0].tag === 0x30 &&
        fields.length === 2 &&
        fields[0].tag === 0x30 &&
        fields[1].tag === 0xa1 &&
        sameAlgorithm(fields[0], digestAlgorithm) &&
        sameAlgorithm(fields[1], signatureAlgorithm),
      'CMS_ALGORITHM_PROTECTION',
    );
    seen.add(id);
  }
}
