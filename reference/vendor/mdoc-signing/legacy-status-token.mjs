import { createHash, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { base64url, uniqueJson } from './pq-status-token.mjs';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';

const MAX_TOKEN_CHARS = 2 * 1024 * 1024;
const MAX_LIST_BYTES = 1024 * 1024;
const MAX_CERTIFICATE_BYTES = 8 * 1024 * 1024;
const safeTime = value => Number.isSafeInteger(value) && value >= 0;
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const insist = value => { if (!value) throw new Error('Invalid historical status JWS'); };
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const outcome = status => ({ status, overall: {
  GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID',
  STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE',
}[status] });

// This v2 selection pins the status signer to the same certificate as issuerAuth.
// Authorization for status signing is a separate application policy decision.
export function verifyLegacyStatusToken({ evidence, reference, certificate, stateTime, knowledgeTime }) {
  if (evidence === undefined || evidence === null) return outcome('MISSING');
  try {
    insist(typeof evidence === 'string' && evidence.length <= MAX_TOKEN_CHARS);
    insist(record(reference) && typeof reference.uri === 'string' &&
      safeTime(reference.idx) && safeTime(stateTime) && safeTime(knowledgeTime) &&
      stateTime <= knowledgeTime && isNativeBuffer(certificate));
    const certificateView = intrinsicUint8View(certificate);
    insist(certificateView.byteLength <= MAX_CERTIFICATE_BYTES);
    const certificateBytes = nativeUint8Copy(certificateView);
    const signer = new X509Certificate(certificateBytes);
    insist(signer.raw.equals(certificateBytes) &&
      signer.publicKey.asymmetricKeyType === 'ec' &&
      signer.publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1');
    const segments = evidence.split('.');
    insist(segments.length === 3);
    const header = uniqueJson(base64url(segments[0]));
    insist(record(header) && Object.keys(header).length === 2 &&
      header.alg === 'ES256' && header.typ === 'statuslist+jwt');
    const signature = base64url(segments[2]);
    insist(signature.length === 64 && verify('sha256',
      Buffer.from(segments[0] + '.' + segments[1]),
      { key: signer.publicKey, dsaEncoding: 'ieee-p1363' }, signature));
    const claims = uniqueJson(base64url(segments[1]));
    insist(record(claims) && claims.iss === reference.uri && claims.sub === reference.uri &&
      safeTime(claims.iat) && safeTime(claims.exp) && claims.iat < claims.exp &&
      claims.exp - claims.iat <= 300 && claims.iat <= knowledgeTime &&
      safeTime(claims.ttl) && claims.ttl > 0 && claims.ttl <= 300 &&
      !Object.hasOwn(claims, 'aud'));
    if (Object.hasOwn(claims, 'nbf'))
      insist(safeTime(claims.nbf) && claims.nbf < claims.exp && claims.nbf <= knowledgeTime);
    insist(signer.validFromDate.getTime() / 1000 <= claims.iat &&
      claims.iat < signer.validToDate.getTime() / 1000);
    insist(record(claims.status_list) && Object.keys(claims.status_list).length === 2 &&
      claims.status_list.bits === 1);
    const compressed = base64url(claims.status_list.lst);
    const inflated = inflateSync(compressed, { maxOutputLength: MAX_LIST_BYTES, windowBits: 15, info: true });
    insist(inflated.engine.bytesWritten === compressed.length);
    const list = inflated.buffer;
    insist(reference.idx < list.length * 8);
    const verifiedSignature = Object.freeze({ role: 'STATUS_JWS', algorithm: 'ecdsa-p256',
      signatureHash: sha256(signature), certificateHash: sha256(certificateBytes) });
    // After the first test stateTime <= knowledgeTime < exp, so only the start of the interval is left to compare.
    const result = knowledgeTime >= claims.exp || knowledgeTime - claims.iat >= claims.ttl ?
      outcome('STALE') : stateTime < claims.iat ?
        outcome('UNKNOWN') : outcome(list[reference.idx >> 3] &
          (1 << (reference.idx & 7)) ? 'REVOKED' : 'GOOD');
    return { ...result, algorithm: 'ES256', verifiedSignature,
      tokenTimes: Object.freeze({ iat: claims.iat, exp: claims.exp, ttl: claims.ttl }) };
  } catch { return outcome('INVALID'); }
}
