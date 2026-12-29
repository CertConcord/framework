import { types } from 'node:util';
import { decode, encode, Tag } from './cbor.mjs';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { evaluateStatusToken, insist, statusListIndex, statusListValue } from './pq-status-list.mjs';

const MAX_TOKEN_BYTES = 2 * 1024 * 1024;
const COSE_SIGN1 = 18;
const ALG = 1, CRIT = 2, TYP = 16, X5CHAIN = 33;
// The media type and its registered CoAP Content-Format number.
const STATUS_LIST_TYPES = ['application/statuslist+cwt', 279];
const CLAIMS = { iss: 1, sub: 2, aud: 3, exp: 4, nbf: 5, iat: 6, ttl: 65534 };
export const STATUS_LIST = 65533;

// Read the COSE_Sign1 message and check its headers. Nothing here is authenticated yet.
function readMessage(evidence, mediaTypes) {
  const token = decode(evidence);
  insist(token instanceof Tag && token.tag === COSE_SIGN1 &&
    Array.isArray(token.value) && token.value.length === 4);
  const [protectedBytes, unprotected, payload, signature] = token.value;
  insist(isNativeBuffer(protectedBytes) && types.isMap(unprotected) &&
    isNativeBuffer(payload) && isNativeBuffer(signature));
  const header = decode(protectedBytes);
  insist(types.isMap(header) && ['number', 'bigint', 'string'].includes(typeof header.get(ALG)) &&
    mediaTypes.includes(header.get(TYP)) &&
    !header.has(CRIT) && !unprotected.has(CRIT) &&
    ![...header.keys()].some(label => unprotected.has(label)));
  return { protectedBytes, header, payload, signature, algorithm: header.get(ALG) };
}

// Build a format for evaluateStatusToken from the parts that differ between the CWT lists:
// their media types, the decoder options, the check of the list claim, and the lookup.
export const cwtListFormat = ({ mediaTypes, decoding, list, entry, value, statusTypes }) => ({
  entry,
  value,
  statusTypes,
  referenceTrustPoint: true,
  admit(evidence) {
    const view = intrinsicUint8View(evidence);
    insist(view.byteLength <= MAX_TOKEN_BYTES);
    return nativeUint8Copy(view);
  },
  open(evidence, verified, selected) {
    const { protectedBytes, payload, signature, algorithm } = readMessage(evidence, mediaTypes);
    insist(algorithm === selected.algorithm);
    verified(encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]), signature);
    const set = decode(payload, decoding);
    insist(types.isMap(set));
    return { ...Object.fromEntries(Object.entries(CLAIMS)
      .filter(([, key]) => set.has(key)).map(([name, key]) => [name, set.get(key)])), list: list(set) };
  },
  algorithm: evidence => readMessage(evidence, mediaTypes).algorithm,
  // RFC 9360 section 2: one certificate is a byte string, two or more are an array, leaf first.
  certificateChain(evidence) {
    const chain = readMessage(evidence, mediaTypes).header.get(X5CHAIN);
    if (isNativeBuffer(chain)) return [chain];
    insist(Array.isArray(chain) && chain.length > 1);
    return chain;
  },
});
const statusListFormat = cwtListFormat({
  mediaTypes: STATUS_LIST_TYPES,
  list: set => set.get(STATUS_LIST),
  entry: statusListIndex,
  statusTypes: true,
  value({ list }, index, widths) {
    insist(types.isMap(list) && widths.includes(list.get('bits')) && isNativeBuffer(list.get('lst')));
    return statusListValue(list.get('lst'), index, list.get('bits'));
  },
});

// Verify one CWT status list token in a COSE_Sign1 message. The caller selects this
// format by calling this entry; it never falls back to the JWT entry or the reverse.
// The selected certificate supplies the key. A header parameter names a certificate only when
// externalStatusIssuer has certificateSource 'x5chain'; it never supplies trust or permission.
// With trustPoint 'reference', a certificate in the signed reference issues the status certificate.
export function verifyPqStatusCwt(request, options = {}) {
  return evaluateStatusToken(statusListFormat, request, options);
}
