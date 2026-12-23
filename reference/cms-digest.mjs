import { createHash } from 'node:crypto';
import { equal, oidText, requireThat } from './core.mjs';
import { VerificationError } from './verification-result.mjs';

const hashes = {
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
};
const digest = (a, b) => createHash(a).update(b).digest();

// SignerInfo digest algorithms beyond SHA-2. RFC 9882 section 3.3 and RFC 8702 section 3.1:
// SHAKE256 has 64 bytes of output and no parameters. It is selected for ML-DSA only. The others
// are computed so that a changed content stays INVALID, and are then UNSUPPORTED.
export const SHAKE256 = '2.16.840.1.101.3.4.2.12';
const furtherDigests = new Map([
  ['2.16.840.1.101.3.4.2.4', ['sha224']],
  ['2.16.840.1.101.3.4.2.5', ['sha512-224']],
  ['2.16.840.1.101.3.4.2.6', ['sha512-256']],
  ['2.16.840.1.101.3.4.2.7', ['sha3-224']],
  ['2.16.840.1.101.3.4.2.8', ['sha3-256']],
  ['2.16.840.1.101.3.4.2.9', ['sha3-384']],
  ['2.16.840.1.101.3.4.2.10', ['sha3-512']],
  ['2.16.840.1.101.3.4.2.11', ['shake128', 32]],
  [SHAKE256, ['shake256', 64]],
]);
// MD2, MD4, MD5 and SHA-1 are refused, not merely unselected.
const refusedDigests = new Set([
  '1.2.840.113549.2.2',
  '1.2.840.113549.2.4',
  '1.2.840.113549.2.5',
  '1.3.14.3.2.26',
]);

/**
 * Reads a SignerInfo digest algorithm. `hash` is the name of a selected SHA-2 digest, `compute`
 * calculates every digest the runtime has, and an unknown algorithm has neither.
 */
export function signerDigestAlgorithm(n) {
  const a = n.children;
  requireThat(
    n.tag === 0x30 && a?.length >= 1 && a.length <= 2 && a[0].tag === 0x06,
    'CMS_DIGEST_ALGORITHM',
  );
  const id = oidText(a[0]);
  if (hashes[id]) {
    const hash = hashAlgorithm(n);
    return { id, hash, name: hash, compute: (data) => digest(hash, data) };
  }
  requireThat(!refusedDigests.has(id), 'CMS_DIGEST_ALGORITHM');
  if (!furtherDigests.has(id)) return { id };
  const [name, outputLength] = furtherDigests.get(id);
  requireThat(
    !a[1] || (outputLength === undefined && equal(a[1].raw, Buffer.from('0500', 'hex'))),
    'CMS_DIGEST_ALGORITHM',
  );
  return { id, name, compute: (data) => createHash(name, { outputLength }).update(data).digest() };
}
/** The name of a selected SHA-2 digest, with NULL or absent parameters. */
export function hashAlgorithm(n) {
  const a = n.children;
  if (!(
    a?.length >= 1 &&
    a.length <= 2 &&
    (!a[1] || equal(a[1].raw, Buffer.from('0500', 'hex'))) &&
    hashes[oidText(a[0])]
  ))
    throw new VerificationError('CMS_DIGEST_ALGORITHM', 'INVALID');
  return hashes[oidText(a[0])];
}
