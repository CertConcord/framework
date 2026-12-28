import { constants, verify } from 'node:crypto';
import { equal, intValue, oidText, requireThat } from './core.mjs';
import { signerDigestAlgorithm } from './cms-digest.mjs';
import { hasSmallOrderPoint } from './ed25519-order.mjs';

// PKCS #1 v1.5 signatures that name their digest (RFC 4055 section 5), verified only.
const rsaWithDigest = new Map([
  ['1.2.840.113549.1.1.11', 'sha256'],
  ['1.2.840.113549.1.1.12', 'sha384'],
  ['1.2.840.113549.1.1.13', 'sha512'],
]);
const ecdsaWithDigest = new Map([
  ['1.2.840.10045.4.3.2', 'sha256'],
  ['1.2.840.10045.4.3.3', 'sha384'],
  ['1.2.840.10045.4.3.4', 'sha512'],
]);
// The key type and the digest that Ed25519 (RFC 8419), Ed448 (RFC 8419) and DSA with SHA-2
// (RFC 5758) require.
const keyedAlgorithms = new Map([
  ['1.3.101.112', { key: 'ed25519', hash: null }],
  ['1.3.101.113', { key: 'ed448', hash: null }],
  ['2.16.840.1.101.3.4.3.2', { key: 'dsa', hash: 'sha256' }],
  ['2.16.840.1.101.3.4.3.3', { key: 'dsa', hash: 'sha384' }],
  ['2.16.840.1.101.3.4.3.4', { key: 'dsa', hash: 'sha512' }],
]);
// RSA with MD2, MD4, MD5 or SHA-1, ECDSA with SHA-1 and DSA with SHA-1. These algorithms are known
// and refused, as their digests are.
const refusedAlgorithms = new Set([
  '1.2.840.113549.1.1.2',
  '1.2.840.113549.1.1.3',
  '1.2.840.113549.1.1.4',
  '1.2.840.113549.1.1.5',
  '1.2.840.10045.4.1',
  '1.2.840.10040.4.3',
]);

export const RSASSA_PSS = '1.2.840.113549.1.1.10';
/**
 * Reads RSASSA-PSS-params (RFC 4055 section 3.1): the fields [0] to [3] in this order, each with
 * one element, and a mask generation function with its digest. Returns undefined for another
 * structure. A field that is missing is undefined, except trailerField, whose default is 1.
 */
export function pssParameters(node) {
  if (node?.tag !== 0x30) return undefined;
  const fields = [];
  let last = 0x9f;
  for (const { tag, children } of node.children) {
    if (tag <= last || tag > 0xa3 || children?.length !== 1) return undefined;
    fields[tag - 0xa0] = children[0];
    last = tag;
  }
  const [hash, mgf, saltLength, trailerField] = fields;
  if (
    [hash, mgf].some((field) => field && field.tag !== 0x30) ||
    [saltLength, trailerField].some((field) => field && field.tag !== 0x02) ||
    (mgf && (mgf.children.length !== 2 || mgf.children[0].tag !== 0x06))
  )
    return undefined;
  return {
    hash,
    mgf,
    saltLength: saltLength && intValue(saltLength),
    trailerField: trailerField ? intValue(trailerField) : 1n,
  };
}

/** Reads the parameters and the digest pairing. Returns the arguments of the signature check. */
function classicalScheme(algorithm, params, key, signerDigest) {
  const { hash } = signerDigest,
    // PKCS #1 v1.5 has no DigestInfo for an extendable-output function.
    computable = signerDigest.name !== undefined && !signerDigest.name.startsWith('shake');
  requireThat(!refusedAlgorithms.has(algorithm), 'CMS_SIGNATURE_ALGORITHM');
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
    return {
      computable,
      hash: signerDigest.name,
      options: { key, padding: constants.RSA_PKCS1_PADDING },
    };
  }
  if (algorithm === RSASSA_PSS) {
    const p = key.asymmetricKeyType === 'rsa' ? pssParameters(params) : undefined;
    // The defaults are SHA-1 and its salt length, so these three fields must be present.
    requireThat(p?.hash && p.mgf && p.saltLength !== undefined, 'CMS_PSS_PARAMETERS');
    const h = signerDigestAlgorithm(p.hash),
      [mgf, mgfHash] = p.mgf.children;
    requireThat(
      h.id === signerDigest.id &&
        oidText(mgf) === '1.2.840.113549.1.1.8' &&
        signerDigestAlgorithm(mgfHash).id === signerDigest.id &&
        p.trailerField === 1n,
      'CMS_PSS_HASH',
    );
    const saltLength = Number(p.saltLength);
    requireThat(
      !signerDigest.compute || saltLength === signerDigest.compute(Buffer.alloc(0)).length,
      'CMS_PSS_SALT',
    );
    return {
      computable,
      hash: signerDigest.name,
      options: { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength },
    };
  }
  if (ecdsaWithDigest.has(algorithm)) {
    requireThat(
      key.asymmetricKeyType === 'ec' && !params && ecdsaWithDigest.get(algorithm) === hash,
      'CMS_ECDSA_HASH',
    );
    return { computable: true, hash, options: key };
  }
  const expected = keyedAlgorithms.get(algorithm);
  if (expected === undefined) return undefined;
  requireThat(
    !params &&
      key.asymmetricKeyType === expected.key &&
      (expected.hash === null || expected.hash === hash),
    'CMS_SIGNATURE_PARAMETERS',
  );
  return { computable: true, hash: expected.hash, options: key };
}

/**
 * Checks the algorithm identifier, the digest pairing and the signature value of a CMS signer
 * whose algorithm is RSA, DSA, ECDSA, Ed25519 or Ed448. A failure is INVALID. Returns undefined
 * for another algorithm. The result does not say that a profile selects the algorithm.
 * An RSA signature is not checked when the digest that the signer names cannot be computed or
 * has no PKCS #1 encoding.
 */
export function checkClassicalSignature({
  algorithm,
  params,
  key,
  signerDigest,
  tbs,
  signatureValue,
}) {
  const scheme = classicalScheme(algorithm, params, key, signerDigest);
  if (scheme === undefined) return undefined;
  requireThat(
    signatureValue.tag === 4 &&
      !hasSmallOrderPoint(key, signatureValue.value) &&
      (!scheme.computable || verify(scheme.hash, tbs, scheme.options, signatureValue.value)),
    'CMS_SIGNATURE',
  );
  return { keyType: key.asymmetricKeyType };
}
