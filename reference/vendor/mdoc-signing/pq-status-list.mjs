import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { certificateRolesHold, hasUnprocessedConstraint, hasUnsupportedCriticalExtension } from './certificate-extensions.mjs';
import { selectParameterSet } from './profiles.mjs';

// Rules shared by the selected status token formats. An entry module owns its encoding.
const MAX_LIST_BYTES = 1024 * 1024;
const decision = (status, algorithm) => ({
  status,
  overall: { GOOD: 'VALID', REVOKED: 'INVALID', INVALID: 'INVALID',
    STALE: 'INDETERMINATE', MISSING: 'INDETERMINATE', UNKNOWN: 'INDETERMINATE', SUSPENDED: 'INDETERMINATE',
    UNSUPPORTED: 'UNSUPPORTED' }[status],
  ...(algorithm ? { algorithm } : {}),
});
export const insist = condition => { if (!condition) throw new Error('Invalid selected status token'); };
const safeTime = value => Number.isSafeInteger(value) && value >= 0;
export const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
// Registered Status Types. Every other value is application-specific or reserved.
const STATUS_TYPES = ['GOOD', 'REVOKED', 'SUSPENDED'];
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
// The entry and lookup of a status list, shared by its JWT and CWT forms.
export function statusListIndex({ idx }) {
  insist(Number.isSafeInteger(idx) && idx >= 0);
  return idx;
}
export function statusListValue(compressed, index, bits) {
  // With the window of the header, the runtime refuses a longer distance only at some places of the output.
  const inflated = inflateSync(compressed,
    { maxOutputLength: MAX_LIST_BYTES, windowBits: 15, info: true });
  insist(inflated.engine.bytesWritten === compressed.length);
  const list = inflated.buffer;
  const perByte = 8 / bits;
  insist(index < list.length * perByte);
  return (list[Math.floor(index / perByte)] >> (index % perByte * bits)) & ((1 << bits) - 1);
}
const verifiedBy = (certificate, selected) => (signed, signature) => {
  insist(signature.length === selected.signatureLength);
  const key = certificate.publicKey;
  insist(key.asymmetricKeyType === selected.keyType && verify(null, signed, key, signature));
};

// This synchronous single-token evaluation selects mathematics and historical
// coverage. A separate status signer requires an explicit external policy.
// The caller's entry module supplies the token format:
//   admit(evidence)          bounds the evidence and returns the value to retain
//   open(evidence, verified, selected) checks the headers against the selected
//                            parameter set, passes the signed bytes and the signature
//                            to verified, then returns the claims under their JWT names
//   entry(reference)         returns the checked list entry that the reference names
//   value(claims, entry, widths) returns the Status Type value of that entry in the
//                            authenticated list; widths are the admitted bits values
//   statusTypes              true when the caller may select the registered Status Types
//   certificateChain(evidence, selected) optionally returns the certificates that the token names,
//                            leaf first; a format without it refuses certificateSource
//   referenceTrustPoint      true when a certificate in the reference may be the trust point
export function evaluateStatusToken(format, request, options) {
  const found = { documentUnsupported: false, constrained: false }, result = judgeStatusToken(format, request, options, found);
  // The authority of the token holds without the document certificates, so a proved revocation stands. Nothing else does.
  if (found.documentUnsupported && result.status !== 'REVOKED') return decision('UNSUPPORTED');
  // A constraint that is not critical does not replace a proved fault. The member keeps the status without the constraint,
  // so that a complete entry can still find a fault that it checks later. It is not a result.
  return found.constrained && ['VALID', 'INDETERMINATE'].includes(result.overall) ?
    { ...decision('UNSUPPORTED', result.algorithm), unprocessedConstraint: result.status } : result;
}
function judgeStatusToken(format, request, options, found) {
  try {
    const { selectedURI, statusTypes } = options;
    insist(statusTypes === undefined || (statusTypes === 'REGISTERED' && format.statusTypes === true));
    const { evidence: suppliedEvidence, reference, stateTime, knowledgeTime, statusAlgorithm, statusReference } = request;
    // The WG10 text fixes one bit for a list that the MSO names, whatever the caller selects.
    insist(statusReference === undefined || statusReference === 'MSO');
    const widths = statusTypes === undefined || statusReference === 'MSO' ? [1] : [1, 2, 4, 8];
    const missing = suppliedEvidence === undefined || suppliedEvidence === null;
    const evidence = missing ? undefined : format.admit(suppliedEvidence);
    // Only the request selects the parameter set, not the token, a certificate or an option.
    const selected = selectParameterSet(statusAlgorithm);
    insist(selected && object(reference));
    const referenceURI = reference.uri, entry = format.entry(reference), referenceCertificate = reference.certificate;
    insist(typeof referenceURI === 'string' && referenceURI === selectedURI);
    const uri = new URL(selectedURI);
    insist(uri.protocol === 'https:' && !uri.username && !uri.password &&
      !uri.hash && !selectedURI.includes('#') && uri.href === selectedURI);
    insist(safeTime(stateTime) && safeTime(knowledgeTime) && stateTime <= knowledgeTime);
    if (missing) return decision('MISSING');
    const { externalStatusIssuer } = options;
    const { certificate } = request;
    const documentLeaf = selectedCertificate(certificate);
    const selectedRoot = externalStatusIssuer !== undefined ?
      selectedCertificate(request.trustAnchorCertificate) : undefined;
    let statusLeaf = documentLeaf;
    let selectedIssuer = selectedURI;
    let external;
    // A signed trust point is used or refused; no mode ignores it.
    insist(referenceCertificate === undefined || externalStatusIssuer !== undefined);
    if (externalStatusIssuer !== undefined) {
      insist(object(externalStatusIssuer));
      const { identity, documentIssuer, certificate: statusCertificate, certificateSource,
        trustAnchorCertificate, sharedIntermediateCertificate, trustPoint, authorize } = externalStatusIssuer;
      insist(typeof identity === 'string' && identity !== selectedURI &&
        identity !== documentIssuer && typeof documentIssuer === 'string' &&
        request.issuer === documentIssuer && typeof authorize === 'function');
      const issuerURI = new URL(identity);
      insist(issuerURI.protocol === 'https:' && !issuerURI.username &&
        !issuerURI.password && !issuerURI.hash && !identity.includes('#') &&
        issuerURI.href === identity);
      insist(trustPoint === undefined ? referenceCertificate === undefined :
        trustPoint === 'reference' && format.referenceTrustPoint === true);
      const statusTrustPoint = referenceCertificate === undefined ? undefined :
        selectedCertificate(referenceCertificate);
      const root = selectedCertificate(trustAnchorCertificate);
      insist(root.bytes.equals(selectedRoot.bytes));
      // By selection the token names a candidate leaf. The root, the intermediate, the
      // identities and the authorization still come from the caller.
      if (certificateSource === undefined) statusLeaf = selectedCertificate(statusCertificate);
      else {
        insist(certificateSource === 'x5chain' && statusCertificate === undefined &&
          format.certificateChain !== undefined);
        const named = format.certificateChain(evidence, selected).map(selectedCertificate);
        statusLeaf = named[0];
        if (named.length > 1) {
          format.open(evidence, verifiedBy(statusLeaf.certificate, selected), selected);
          return decision('UNSUPPORTED');
        }
      }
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
      const statusIssuerCert = statusTrustPoint?.certificate ?? issuerCert;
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
        insist(issuerCert.publicKey.asymmetricKeyType === selected.keyType &&
          issuerCert.ca && issuerCert.issuer === rootCert.subject &&
          issuerCert.verify(rootCert.publicKey) && activeAt(issuerCert, stateTime));
        const intermediateKey = issuerCert.publicKey.export({ type: 'spki', format: 'der' });
        insist(!rootKey.equals(intermediateKey) && !intermediateKey.equals(documentKey) &&
          !intermediateKey.equals(statusKey));
      }
      if (statusTrustPoint) {
        // A trust point with the key of a selected CA must be that exact certificate.
        const trustPointKey = statusIssuerCert.publicKey.export({ type: 'spki', format: 'der' });
        insist([root, ...(intermediate ? [intermediate] : [])].every(ca =>
          !trustPointKey.equals(ca.certificate.publicKey.export({ type: 'spki', format: 'der' })) ||
          statusTrustPoint.bytes.equals(ca.bytes)));
        insist(statusIssuerCert.publicKey.asymmetricKeyType === selected.keyType && statusIssuerCert.ca &&
          ![documentKey, statusKey, selectedDocumentKey, selectedHolderKey].some(key =>
            key && trustPointKey.equals(key)));
      }
      insist(rootCert.publicKey.asymmetricKeyType === selected.keyType && rootCert.ca &&
        rootCert.subject === rootCert.issuer && rootCert.verify(rootCert.publicKey) &&
        documentCert.publicKey.asymmetricKeyType === selected.keyType && !documentCert.ca &&
        documentCert.issuer === issuerCert.subject && documentCert.verify(issuerCert.publicKey) &&
        activeAt(rootCert, stateTime) && activeAt(documentCert, stateTime) &&
        documentCert.keyUsage.includes(DOCUMENT_SIGNING_EKU) &&
        !documentCert.keyUsage.includes(STATUS_SIGNING_EKU) &&
        statusCert.publicKey.asymmetricKeyType === selected.keyType && !statusCert.ca &&
        statusCert.issuer === statusIssuerCert.subject && statusCert.verify(statusIssuerCert.publicKey) &&
        statusCert.keyUsage.includes(STATUS_SIGNING_EKU) &&
        !statusCert.keyUsage.includes(DOCUMENT_SIGNING_EKU) &&
        !statusKey.equals(documentKey));
      if (selectedDocumentKey || selectedHolderKey) {
        insist((!selectedDocumentKey || !statusKey.equals(selectedDocumentKey)) &&
          (!selectedHolderKey || !statusKey.equals(selectedHolderKey)));
      }
      selectedIssuer = identity;
      external = { authorize, receiver: externalStatusIssuer, certificateSource,
        documentIssuer, statusIssuer: identity,
        statusURI: selectedURI, root, intermediate, statusTrustPoint, documentLeaf, statusLeaf };
    }
    // The document leaf and the status leaf each head a path. A shared intermediate is on both,
    // unless the status path ends at its own trust point.
    const paths = [[documentLeaf, external?.intermediate],
      ...(external ? [[statusLeaf, external.statusTrustPoint ?? external.intermediate]] : [])]
      .map(path => path.filter(Boolean).map(value => value.bytes));
    insist(paths.every(certificateRolesHold));
    found.constrained = paths.some(hasUnprocessedConstraint);
    const claims = format.open(evidence, verifiedBy(statusLeaf.certificate, selected), selected);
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
        (!external.statusTrustPoint || (activeAt(external.statusTrustPoint.certificate, claims.iat) &&
          activeAt(external.statusTrustPoint.certificate, knowledgeTime))) &&
        activeAt(external.statusLeaf.certificate, claims.iat) &&
        activeAt(external.statusLeaf.certificate, knowledgeTime));
    }
    // The last path is the one of the status signer. In the default mode it is the only one.
    if (hasUnsupportedCriticalExtension(paths.at(-1))) return decision('UNSUPPORTED');
    found.documentUnsupported = paths.some(hasUnsupportedCriticalExtension);
    if (external) {
      insist(external.authorize.call(external.receiver, {
        documentIssuer: external.documentIssuer, statusIssuer: external.statusIssuer,
        statusURI: external.statusURI, stateTime, knowledgeTime,
        ...(external.certificateSource ? { certificateSource: external.certificateSource } : {}),
        iat: claims.iat, exp: claims.exp, ttl: claims.ttl,
        ...(Object.hasOwn(claims, 'nbf') ? { nbf: claims.nbf } : {}),
        documentCertificate: nativeUint8Copy(intrinsicUint8View(external.documentLeaf.bytes)),
        statusCertificate: nativeUint8Copy(intrinsicUint8View(external.statusLeaf.bytes)),
        trustAnchorCertificate: nativeUint8Copy(intrinsicUint8View(external.root.bytes)),
        ...(external.statusTrustPoint ? { statusTrustPointCertificate:
          nativeUint8Copy(intrinsicUint8View(external.statusTrustPoint.bytes)) } : {}),
        ...(external.intermediate ? {
          intermediateCertificate: nativeUint8Copy(intrinsicUint8View(external.intermediate.bytes)),
          documentCertificateChain: [external.documentLeaf.bytes,
            external.intermediate.bytes].map(value => nativeUint8Copy(intrinsicUint8View(value))),
          statusCertificateChain: [external.statusLeaf.bytes,
            (external.statusTrustPoint ?? external.intermediate).bytes].map(value => nativeUint8Copy(intrinsicUint8View(value))),
        } : {}),
      }) === true);
    }
    const status = STATUS_TYPES[format.value(claims, entry, widths)];
    if (knowledgeTime >= claims.exp || knowledgeTime - claims.iat >= claims.ttl)
      return decision('STALE');
    // Here stateTime <= knowledgeTime < exp, so only the start of the interval is left to compare.
    if (stateTime < claims.iat) return decision('UNKNOWN');
    return status === undefined ? decision('UNSUPPORTED') : decision(status, selected.name);
  } catch { return decision('INVALID'); }
}
