import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { certificateRolesHold, hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';

const MAX_TOKEN_CHARS = 2 * 1024 * 1024;
const MAX_LIST_BYTES = 1024 * 1024;
const decision = (status, algorithm) => ({
  status,
  overall: { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID',
    STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE',
    UNSUPPORTED: 'UNSUPPORTED' }[status],
  ...(algorithm ? { algorithm } : {}),
});
const insist = condition => { if (!condition) throw new Error('Invalid selected status token'); };
const safeTime = value => Number.isSafeInteger(value) && value >= 0;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const STATUS_SIGNING_EKU = '1.3.6.1.5.5.7.3.45';
const DOCUMENT_SIGNING_EKU = '1.0.18013.5.1.2';
const MAX_CERTIFICATE_BYTES = 8 * 1024 * 1024;
const MAX_PUBLIC_KEY_BYTES = 4096;
const activeAt = (certificate, time) =>
  certificate.validFromDate.getTime() / 1000 <= time &&
  time < certificate.validToDate.getTime() / 1000;
function selectedCertificate(value) {
  insist(isNativeBuffer(value));
  const view = intrinsicUint8View(value);
  insist(view.byteLength <= MAX_CERTIFICATE_BYTES);
  const bytes = nativeUint8Copy(view);
  const certificate = new X509Certificate(bytes);
  insist(certificate.raw.equals(bytes));
  return { bytes, certificate };
}
function selectedPublicKey(value) {
  insist(isNativeBuffer(value));
  const view = intrinsicUint8View(value);
  insist(view.byteLength <= MAX_PUBLIC_KEY_BYTES);
  const bytes = nativeUint8Copy(view);
  const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
  insist(['ml-dsa-65', 'ml-dsa-87'].includes(key.asymmetricKeyType) &&
    key.export({ type: 'spki', format: 'der' }).equals(bytes));
  return bytes;
}

function base64url(value) {
  insist(typeof value === 'string' && /^[A-Za-z0-9_-]*$/.test(value));
  const bytes = Buffer.from(value, 'base64url');
  insist(bytes.toString('base64url') === value);
  return bytes;
}

// JSON.parse keeps the last duplicate member. A signed token must not let one
// participant interpret a different member from the one selected here.
function uniqueJson(bytes) {
  const source = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  let at = 0;
  const space = () => { while (/[\t\n\r ]/.test(source[at] ?? '')) at++; };
  function string() {
    insist(source[at] === '"');
    const start = at++;
    while (at < source.length) {
      const c = source[at++];
      if (c === '"') return JSON.parse(source.slice(start, at));
      if (c === '\\') {
        insist(at < source.length);
        const escape = source[at++];
        insist('"\\/bfnrtu'.includes(escape));
        if (escape === 'u') {
          insist(/^[0-9a-fA-F]{4}$/.test(source.slice(at, at + 4)));
          at += 4;
        }
      } else insist(c.charCodeAt(0) >= 0x20);
    }
    throw new Error('Unterminated JSON string');
  }
  function value(depth) {
    insist(depth < 32);
    space();
    if (source[at] === '{') {
      at++;
      const result = Object.create(null), seen = new Set();
      space();
      if (source[at] === '}') { at++; return result; }
      while (true) {
        space();
        const key = string();
        insist(!seen.has(key));
        seen.add(key);
        space(); insist(source[at++] === ':');
        result[key] = value(depth + 1);
        space();
        const separator = source[at++];
        if (separator === '}') return result;
        insist(separator === ',');
      }
    }
    if (source[at] === '[') {
      at++;
      const result = [];
      space();
      if (source[at] === ']') { at++; return result; }
      while (true) {
        result.push(value(depth + 1));
        space();
        const separator = source[at++];
        if (separator === ']') return result;
        insist(separator === ',');
      }
    }
    if (source[at] === '"') return string();
    const literal = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(source.slice(at));
    insist(literal);
    at += literal[0].length;
    return JSON.parse(literal[0]);
  }
  const result = value(0);
  space();
  insist(at === source.length);
  return result;
}

// Shared strict parsing for the explicitly selected historical status JWS verifier.
export { base64url, uniqueJson };

// This synchronous single-token verifier selects mathematics and historical
// coverage. A separate status signer requires an explicit external policy.
export function verifyPqStatusToken(request, options = {}) {
  try {
    const selectedURI = options.selectedURI;
    const { evidence, reference, stateTime, knowledgeTime, statusAlgorithm } = request;
    if (evidence !== undefined && evidence !== null)
      insist(typeof evidence === 'string' && evidence.length <= MAX_TOKEN_CHARS);
    insist(object(reference));
    const referenceURI = reference.uri, index = reference.idx;
    insist(typeof referenceURI === 'string' && referenceURI === selectedURI &&
      Number.isSafeInteger(index) && index >= 0);
    const uri = new URL(selectedURI);
    insist(uri.protocol === 'https:' && !uri.username && !uri.password &&
      !uri.hash && !selectedURI.includes('#') && uri.href === selectedURI);
    insist(safeTime(stateTime) && safeTime(knowledgeTime) && stateTime <= knowledgeTime &&
      statusAlgorithm === 'ML-DSA-65');
    if (evidence === undefined || evidence === null) return decision('MISSING');
    const { externalStatusIssuer } = options;
    const { certificate } = request;
    const documentLeaf = selectedCertificate(certificate);
    const selectedRoot = externalStatusIssuer !== undefined ?
      selectedCertificate(request.trustAnchorCertificate) : undefined;
    let statusLeaf = documentLeaf;
    let selectedIssuer = selectedURI;
    let external;
    if (externalStatusIssuer !== undefined) {
      insist(object(externalStatusIssuer));
      const { identity, documentIssuer, certificate: statusCertificate,
        trustAnchorCertificate, sharedIntermediateCertificate, authorize } = externalStatusIssuer;
      insist(typeof identity === 'string' && identity !== selectedURI &&
        identity !== documentIssuer && typeof documentIssuer === 'string' &&
        request.issuer === documentIssuer && typeof authorize === 'function');
      const issuerURI = new URL(identity);
      insist(issuerURI.protocol === 'https:' && !issuerURI.username &&
        !issuerURI.password && !issuerURI.hash && !identity.includes('#') &&
        issuerURI.href === identity);
      const root = selectedCertificate(trustAnchorCertificate);
      insist(root.bytes.equals(selectedRoot.bytes));
      statusLeaf = selectedCertificate(statusCertificate);
      const intermediate = sharedIntermediateCertificate === undefined ? undefined :
        selectedCertificate(sharedIntermediateCertificate);
      const { documentPublicKey, holderPublicKey } = request;
      const selectedDocumentKey = documentPublicKey === undefined ? undefined :
        selectedPublicKey(documentPublicKey);
      const selectedHolderKey = holderPublicKey === undefined ? undefined :
        selectedPublicKey(holderPublicKey);
      const rootCert = root.certificate;
      const documentCert = documentLeaf.certificate;
      const statusCert = statusLeaf.certificate;
      const issuerCert = intermediate?.certificate ?? rootCert;
      const rootKey = rootCert.publicKey.export({ type: 'spki', format: 'der' });
      const documentKey = documentCert.publicKey.export({ type: 'spki', format: 'der' });
      const statusKey = statusCert.publicKey.export({ type: 'spki', format: 'der' });
      insist(!rootKey.equals(documentKey) && !rootKey.equals(statusKey));
      if (intermediate) {
        insist(selectedDocumentKey && selectedHolderKey);
        const { certificateChain } = request;
        insist(Array.isArray(certificateChain) && certificateChain.length === 2);
        const selectedChain = [selectedCertificate(certificateChain[0]),
          selectedCertificate(certificateChain[1])];
        insist(selectedChain[0].bytes.equals(documentLeaf.bytes) &&
          selectedChain[1].bytes.equals(intermediate.bytes));
        insist(issuerCert.publicKey.asymmetricKeyType === 'ml-dsa-65' &&
          issuerCert.ca && issuerCert.issuer === rootCert.subject &&
          issuerCert.verify(rootCert.publicKey) && activeAt(issuerCert, stateTime));
        const intermediateKey = issuerCert.publicKey.export({ type: 'spki', format: 'der' });
        insist(!rootKey.equals(intermediateKey) && !intermediateKey.equals(documentKey) &&
          !intermediateKey.equals(statusKey));
      }
      insist(rootCert.publicKey.asymmetricKeyType === 'ml-dsa-65' && rootCert.ca &&
        rootCert.subject === rootCert.issuer && rootCert.verify(rootCert.publicKey) &&
        documentCert.publicKey.asymmetricKeyType === 'ml-dsa-65' && !documentCert.ca &&
        documentCert.issuer === issuerCert.subject && documentCert.verify(issuerCert.publicKey) &&
        activeAt(rootCert, stateTime) && activeAt(documentCert, stateTime) &&
        documentCert.keyUsage.includes(DOCUMENT_SIGNING_EKU) &&
        !documentCert.keyUsage.includes(STATUS_SIGNING_EKU) &&
        statusCert.publicKey.asymmetricKeyType === 'ml-dsa-65' && !statusCert.ca &&
        statusCert.issuer === issuerCert.subject && statusCert.verify(issuerCert.publicKey) &&
        statusCert.keyUsage.includes(STATUS_SIGNING_EKU) &&
        !statusCert.keyUsage.includes(DOCUMENT_SIGNING_EKU) &&
        !statusKey.equals(documentKey));
      if (selectedDocumentKey || selectedHolderKey) {
        insist((!selectedDocumentKey || !statusKey.equals(selectedDocumentKey)) &&
          (!selectedHolderKey || !statusKey.equals(selectedHolderKey)));
      }
      selectedIssuer = identity;
      external = { authorize, receiver: externalStatusIssuer,
        documentIssuer, statusIssuer: identity,
        statusURI: selectedURI, root, intermediate, documentLeaf, statusLeaf };
    }
    // The document leaf and the status leaf each head a path; a shared intermediate is on both.
    const paths = [documentLeaf, ...(external ? [statusLeaf] : [])].map(leaf =>
      [leaf, ...(external?.intermediate ? [external.intermediate] : [])].map(value => value.bytes));
    insist(paths.every(certificateRolesHold));
    const parts = evidence.split('.');
    insist(parts.length === 3);
    const header = uniqueJson(base64url(parts[0]));
    insist(object(header) && header.alg === 'ML-DSA-65' &&
      header.typ === 'statuslist+jwt' && !Object.hasOwn(header, 'crit') &&
      !Object.hasOwn(header, 'b64'));
    const signature = base64url(parts[2]);
    insist(signature.length === 3309);
    const key = statusLeaf.certificate.publicKey;
    insist(key.asymmetricKeyType === 'ml-dsa-65' &&
      verify(null, Buffer.from(parts[0] + '.' + parts[1]), key, signature));
    const claims = uniqueJson(base64url(parts[1]));
    insist(object(claims) && claims.iss === selectedIssuer && claims.sub === selectedURI &&
      safeTime(claims.iat) && safeTime(claims.exp) && claims.exp > claims.iat &&
      claims.exp - claims.iat <= 300 && claims.iat <= knowledgeTime &&
      safeTime(claims.ttl) && claims.ttl > 0 && claims.ttl <= 300);
    if (Object.hasOwn(claims, 'aud')) {
      const audience = claims.aud;
      const selectedAudience = options.selectedAudience;
      insist(typeof selectedAudience === 'string' && selectedAudience.length > 0 &&
        (typeof audience === 'string' ? audience === selectedAudience :
          Array.isArray(audience) && audience.length > 0 &&
          audience.every(value => typeof value === 'string') &&
          audience.includes(selectedAudience)));
    }
    if (Object.hasOwn(claims, 'nbf'))
      insist(safeTime(claims.nbf) && claims.nbf < claims.exp &&
        claims.nbf <= knowledgeTime);
    if (!external) insist(activeAt(statusLeaf.certificate, claims.iat));
    if (external) {
      insist(activeAt(external.root.certificate, claims.iat) &&
        activeAt(external.root.certificate, knowledgeTime) &&
        (!external.intermediate || (activeAt(external.intermediate.certificate, claims.iat) &&
          activeAt(external.intermediate.certificate, knowledgeTime))) &&
        activeAt(external.statusLeaf.certificate, claims.iat) &&
        activeAt(external.statusLeaf.certificate, knowledgeTime));
    }
    if (paths.some(hasUnsupportedCriticalExtension)) return decision('UNSUPPORTED');
    if (external) {
      insist(external.authorize.call(external.receiver, {
        documentIssuer: external.documentIssuer, statusIssuer: external.statusIssuer,
        statusURI: external.statusURI, stateTime, knowledgeTime,
        iat: claims.iat, exp: claims.exp, ttl: claims.ttl,
        ...(Object.hasOwn(claims, 'nbf') ? { nbf: claims.nbf } : {}),
        documentCertificate: nativeUint8Copy(intrinsicUint8View(external.documentLeaf.bytes)),
        statusCertificate: nativeUint8Copy(intrinsicUint8View(external.statusLeaf.bytes)),
        trustAnchorCertificate: nativeUint8Copy(intrinsicUint8View(external.root.bytes)),
        ...(external.intermediate ? {
          intermediateCertificate: nativeUint8Copy(intrinsicUint8View(external.intermediate.bytes)),
          documentCertificateChain: [external.documentLeaf.bytes,
            external.intermediate.bytes].map(value => nativeUint8Copy(intrinsicUint8View(value))),
          statusCertificateChain: [external.statusLeaf.bytes,
            external.intermediate.bytes].map(value => nativeUint8Copy(intrinsicUint8View(value))),
        } : {}),
      }) === true);
    }
    insist(object(claims.status_list) && claims.status_list.bits === 1);
    const compressed = base64url(claims.status_list.lst);
    const inflated = inflateSync(compressed,
      { maxOutputLength: MAX_LIST_BYTES, info: true });
    insist(inflated.engine.bytesWritten === compressed.length);
    const list = inflated.buffer;
    insist(index < list.length * 8);
    if (knowledgeTime >= claims.exp || knowledgeTime - claims.iat >= claims.ttl)
      return decision('STALE');
    if (stateTime < claims.iat || stateTime >= claims.exp) return decision('UNKNOWN');
    return decision(list[index >> 3] & (1 << (index & 7)) ?
      'REVOKED' : 'GOOD', 'ML-DSA-65');
  } catch { return decision('INVALID'); }
}
