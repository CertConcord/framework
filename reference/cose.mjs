import { sign, verify } from 'node:crypto';
import { requireThat, requireClassicalOutput } from './core.mjs';
import { Tag, encode, decode } from './vendor/mdoc-signing/cbor.mjs';
export {
  Tag,
  encode,
  decode,
  get,
  embedded,
  unembed,
  coseKey,
  coseJWK,
} from './vendor/mdoc-signing/cbor.mjs';

// ES256 (-7) for P-256 keys. ML-DSA-65 (-49, pure, empty context) is used only by
// the native signer mdoc v3 holder key; it is an experimental mdoc extension, not
// an ISO DeviceAuth suite.
const suites = new Map([
  [-7, { length: 64, digest: 'sha256', key: (key) => key?.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1' }],
  [-49, { length: 3309, digest: null, key: (key) => key?.asymmetricKeyType === 'ml-dsa-65' }],
]);
const keyAlgorithm = (key) => (key?.asymmetricKeyType === 'ml-dsa-65' ? -49 : -7);
const options = (algorithm, key) =>
  algorithm === -7 ? { key, dsaEncoding: 'ieee-p1363' } : key;
export function prepareSign1(payload, { certificate, detached = false, algorithm = -7 } = {}) {
  requireThat(suites.has(algorithm), 'COSE_ALGORITHM_OR_CRITICAL');
  const protectedBytes = encode(new Map([[1, algorithm]])),
    unprotected = new Map(certificate ? [[33, certificate]] : []);
  return {
    tbs: encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]),
    finish: (signature) => [
      protectedBytes,
      unprotected,
      detached ? null : payload,
      Buffer.from(signature),
    ],
  };
}
export function sign1(payload, key, settings = {}) {
  requireClassicalOutput(key, 'cose.sign1');
  const algorithm = keyAlgorithm(key),
    p = prepareSign1(payload, { ...settings, algorithm });
  return p.finish(sign(suites.get(algorithm).digest, p.tbs, options(algorithm, key)));
}
/**
 * The content of the signature bstr of a COSE_Sign1, given encoded or decoded, tagged or
 * untagged. Used for the S2 signatureHash; the message itself is verified elsewhere.
 */
export function sign1SignatureValue(message) {
  let value = message instanceof Uint8Array ? decode(message) : message;
  if (value instanceof Tag) value = value.value;
  requireThat(Array.isArray(value) && value[3] instanceof Uint8Array, 'COSE_SIGN1');
  return Buffer.from(value[3]);
}
export function verify1(value, key, { detached } = {}) {
  const c = value instanceof Tag && value.tag === 18 ? value.value : value;
  requireThat(
    Array.isArray(c) &&
      c.length === 4 &&
      Buffer.isBuffer(c[0]) &&
      c[1] instanceof Map &&
      Buffer.isBuffer(c[3]),
    'COSE_SIGN1',
  );
  const headers = decode(c[0]);
  requireThat(
    headers instanceof Map &&
      headers.size === 1 &&
      suites.has(headers.get(1)) &&
      !c[1].has(1) &&
      !c[1].has(2),
    'COSE_ALGORITHM_OR_CRITICAL',
  );
  const algorithm = headers.get(1),
    suite = suites.get(algorithm);
  requireThat(c[3].length === suite.length, 'COSE_SIGN1');
  requireThat(
    (detached !== undefined && c[2] === null) || (detached === undefined && Buffer.isBuffer(c[2])),
    'COSE_PAYLOAD_MODE',
  );
  const payload = detached ?? c[2];
  // The verifier's key selects the suite; the protected header cannot change it.
  requireThat(suite.key(key), 'COSE_KEY_ALGORITHM');
  requireThat(
    verify(
      suite.digest,
      encode(['Signature1', c[0], Buffer.alloc(0), payload]),
      options(algorithm, key),
      c[3],
    ),
    'COSE_SIGNATURE',
  );
  return { payload, certificate: c[1].get(33) };
}
