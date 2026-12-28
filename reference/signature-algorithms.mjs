import { constants, verify } from 'node:crypto';
import { oidText } from './core.mjs';
import { hasSmallOrderPoint } from './ed25519-order.mjs';
import { unselectedSignatureOIDs } from './pki.mjs';

// The closed list of signature algorithms that can be checked, with the key type and the digest
// of each. Being listed does not mean being selected: the caller decides that for a sound one.
const algorithms = new Map([
  ['2.16.840.1.101.3.4.3.18', ['ml-dsa-65', null]],
  ['2.16.840.1.101.3.4.3.19', ['ml-dsa-87', null]],
  ...Object.entries(unselectedSignatureOIDs).map(([type, id]) => [id, [type, null]]),
  ['1.3.101.112', ['ed25519', null]],
  ['1.3.101.113', ['ed448', null]],
  ['1.2.840.10045.4.3.2', ['ec', 'sha256']],
  ['1.2.840.10045.4.3.3', ['ec', 'sha384']],
  ['1.2.840.10045.4.3.4', ['ec', 'sha512']],
  ['1.2.840.113549.1.1.11', ['rsa', 'sha256']],
  ['1.2.840.113549.1.1.12', ['rsa', 'sha384']],
  ['1.2.840.113549.1.1.13', ['rsa', 'sha512']],
  ['2.16.840.1.101.3.4.3.2', ['dsa', 'sha256']],
  ['2.16.840.1.101.3.4.3.3', ['dsa', 'sha384']],
  ['2.16.840.1.101.3.4.3.4', ['dsa', 'sha512']],
]);

/**
 * Checks a signature under the AlgorithmIdentifier it names:
 * SOUND or WRONG when the key can decide, MISFIT when the algorithm is listed but belongs to
 * another key type or has other parameters, UNLISTED when nothing was checked. With
 * `anyParameters` the parameters do not count, so that the caller learns whether this key signed.
 */
export function checkSignature(algorithm, tbs, signature, key, { anyParameters = false } = {}) {
  const [id, parameters] = algorithm.children ?? [];
  if (algorithm.tag !== 0x30 || id?.tag !== 6) return 'MISFIT';
  if (algorithm.children.length > 2 && !anyParameters) return 'MISFIT';
  const listed = algorithms.get(oidText(id));
  if (!listed) return 'UNLISTED';
  const [type, hash] = listed,
    omitted = parameters === undefined,
    // RFC 4055 section 5: an RSA identifier has NULL parameters, and their absence is accepted.
    fits =
      anyParameters ||
      omitted ||
      (type === 'rsa' && parameters.tag === 5 && parameters.value.length === 0);
  if (!fits || key.asymmetricKeyType !== type) return 'MISFIT';
  const options = type === 'rsa' ? { key, padding: constants.RSA_PKCS1_PADDING } : key;
  return !hasSmallOrderPoint(key, signature) && verify(hash, tbs, options, signature)
    ? 'SOUND'
    : 'WRONG';
}
