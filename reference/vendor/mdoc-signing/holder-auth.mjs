import { createHash, verify, X509Certificate } from 'node:crypto';
import { types } from 'node:util';
import { Tag, boundedCborView, decode, embedded, encode, encodeBounded, get } from './cbor.mjs';
import { BASE_PROFILE, HOLDER_APPROVAL_ELEMENT, HOLDER_APPROVAL_NAMESPACE, SIGNING_DOCTYPE,
  SIGNING_NAMESPACE, certifiedKeys, isLegacyClassicalProfile, isDeferredMissingStatusFailure, prepareDocumentSignature,
  NOT_CHECKED, refuseGrantSelection, refuseHolderApproval, requireCheckStated, selectCredentialCheck, selectGrantedElement,
  verifySelectedIssuerSigned, verifySelectedIssuerSignedDeferred, verifyIssuerSignedForApproval,
  reportConstraintLast, requireProfileDeviceKey, verifySignedDocumentPart } from './base.mjs';
import { requireThat, validationFailure } from './errors.mjs';
import { isP256 } from './key-relation.mjs';
import { intrinsicUint8View, isNativeBuffer, nativeUint8Copy } from './native-bytes.mjs';
import { bindCallback, requireClassicalCoverage, selectClassicalOptions } from './classical-deadline.mjs';
import { selectPqProfile } from './profiles.mjs';

const same = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b);
const HOLDER_APPROVAL = 'DOCUMENT_SIGNATURE_INPUT';
const approvalDigest = signatureInput => createHash('sha512').update(signatureInput).digest();
const approvalNameSpaces = signatureInput => new Map([[HOLDER_APPROVAL_NAMESPACE,
  new Map([[HOLDER_APPROVAL_ELEMENT, approvalDigest(signatureInput)]])]]);
// Only the approval element is selected. Its value is judged after the holder signature.
function hasUnselectedElement(deviceNameSpaces) {
  const items = deviceNameSpaces.get(HOLDER_APPROVAL_NAMESPACE);
  return [...deviceNameSpaces.keys()].some(name => name !== HOLDER_APPROVAL_NAMESPACE) ||
    (items instanceof Map && [...items.keys()].some(name => name !== HOLDER_APPROVAL_ELEMENT));
}
function requireApproval(deviceNameSpaces, granted, signatureInput) {
  const items = deviceNameSpaces.get(HOLDER_APPROVAL_NAMESPACE);
  requireThat(items instanceof Map && items.has(HOLDER_APPROVAL_ELEMENT), 'MDOC_HOLDER_APPROVAL');
  requireThat(granted, 'MDOC_HOLDER_APPROVAL_UNAUTHORIZED');
  requireThat(signatureInput !== undefined &&
    same(items.get(HOLDER_APPROVAL_ELEMENT), approvalDigest(signatureInput)), 'MDOC_HOLDER_APPROVAL');
}
const holderAlgorithm = key => ({ ec: isP256(key) ? -7 : undefined,
  'ml-dsa-65': -49, 'ml-dsa-87': -50 })[key?.asymmetricKeyType];
const signatureLength = algorithm => ({ '-7': 64, '-49': 3309, '-50': 4627 })[algorithm];
const protectedBytes = algorithm => encode(new Map([[1, algorithm]]));

function transcript(bytes) {
  requireThat(isNativeBuffer(bytes), 'MDOC_SESSION_TRANSCRIPT');
  const retained = nativeUint8Copy(boundedCborView(bytes)), value = decode(retained);
  requireThat(Array.isArray(value) && value.length === 3 && value[2] !== null && same(encode(value), retained), 'MDOC_SESSION_TRANSCRIPT');
  return value;
}

function deviceAuthenticationFromTranscript(selectedTranscript, docType, nameSpaces) {
  requireThat(typeof docType === 'string' && docType.length > 0, 'MDOC_HOLDER_DOCTYPE');
  return encode(embedded(['DeviceAuthentication', selectedTranscript, docType, nameSpaces]));
}

function deviceAuthentication(sessionTranscript, docType, nameSpaces) {
  requireThat(typeof docType === 'string' && docType.length > 0, 'MDOC_HOLDER_DOCTYPE');
  return deviceAuthenticationFromTranscript(transcript(sessionTranscript), docType, nameSpaces);
}

function signatureInput(sessionTranscript, docType, nameSpaces, receivedProtected) {
  const payload = deviceAuthentication(sessionTranscript, docType, nameSpaces);
  return encode(['Signature1', receivedProtected, Buffer.alloc(0), payload]);
}

const APPROVED_DOCUMENT_MEMBERS = ['document', 'documentDigest', 'documentPayload', 'requiredProtectedHeaders'];
function selectApprovedDocument(value) {
  if (value === undefined) return undefined;
  requireThat(value !== null && typeof value === 'object' && !types.isProxy(value) &&
    Reflect.ownKeys(value).every(name => APPROVED_DOCUMENT_MEMBERS.includes(name)), 'MDOC_APPROVED_DOCUMENT_OPTION');
  return Object.fromEntries(APPROVED_DOCUMENT_MEMBERS.map(name => [name, value[name]]));
}
// No signature exists yet. A refused input has the result that the presentation entry gives for the proof made with it.
function requirePresentable({ credential, grantedElement, ...check }, holderPublicKey, deviceNameSpaces, approvedDocument, note) {
  const { publicKey, holderPublicKey: certified, approvalGranted } = certifiedKeys(credential, check, note, grantedElement);
  const spki = key => key.export({ type: 'spki', format: 'der' });
  requireThat(same(spki(holderPublicKey), spki(certified)), 'MDOC_HOLDER_SIGNATURE');
  if (!approvedDocument && !approvalGranted) return;
  // The bytes to approve must be those of the document that the holder software has. certifiedKeys has checked this
  // credential above, so the preparation of the same bytes does not check it again.
  const signatureInput = approvedDocument && approvalGranted ?
    prepareDocumentSignature(approvedDocument.document, { ...approvedDocument, credential, publicKey, credentialCheck: NOT_CHECKED }).tbs : undefined;
  requireApproval(deviceNameSpaces, approvalGranted, signatureInput);
}

// The proof carries no device namespace claims, or with approvedSignatureInput only the approval
// of that document signature input. The caller supplies the exact session transcript and is
// responsible for its challenge and freshness.
// Preparation produces proofs for the post-quantum profiles only; v2 ES256 proofs are verification-only.
export function prepareHolderAuthentication(sessionTranscript, options = {}) {
  // Select and validate the session bytes before caller-defined option getters run.
  const selectedTranscript = transcript(sessionTranscript);
  const { holderPublicKey, docType = SIGNING_DOCTYPE, profileID = BASE_PROFILE, approvedSignatureInput,
    credentialCheck, approvedDocument } = options;
  const check = selectCredentialCheck(credentialCheck, true), approved = selectApprovedDocument(approvedDocument);
  refuseGrantSelection(options.grantedElement);
  // With the check, an approval and its document come together.
  requireThat((approved !== undefined) === (check !== undefined && check !== NOT_CHECKED && approvedSignatureInput !== undefined), 'MDOC_APPROVED_DOCUMENT_OPTION');
  const algorithm = holderAlgorithm(holderPublicKey);
  requireThat(algorithm, 'MDOC_HOLDER_KEY');
  const pqProfile = selectPqProfile(profileID);
  requireThat(pqProfile, 'MDOC_HOLDER_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(algorithm === pqProfile.algorithm, 'MDOC_HOLDER_PQC_REQUIRED');
  requireThat(approvedSignatureInput === undefined || (isNativeBuffer(approvedSignatureInput) &&
    intrinsicUint8View(approvedSignatureInput).byteLength > 0), 'MDOC_HOLDER_APPROVAL');
  const deviceNameSpaces = approvedSignatureInput === undefined ? new Map() : approvalNameSpaces(intrinsicUint8View(approvedSignatureInput));
  const nameSpaces = embedded(deviceNameSpaces), headers = protectedBytes(algorithm);
  const payload = deviceAuthenticationFromTranscript(selectedTranscript, docType, nameSpaces);
  const tbs = encode(['Signature1', headers, Buffer.alloc(0), payload]);
  requireCheckStated(check);
  if (check !== NOT_CHECKED) reportConstraintLast(note => requirePresentable({ ...check, docType }, holderPublicKey, deviceNameSpaces, approved, note));
  return { tbs: nativeUint8Copy(tbs), finish(signature) {
    requireThat(isNativeBuffer(signature), 'MDOC_HOLDER_SIGNATURE');
    const retainedSignature = nativeUint8Copy(signature);
    requireThat(retainedSignature.length === signatureLength(algorithm) &&
      verify(null, tbs, holderPublicKey, retainedSignature), 'MDOC_HOLDER_SIGNATURE');
    return encode({ nameSpaces, deviceAuth: { deviceSignature: [headers, new Map(), null, retainedSignature] } });
  } };
}

// Holder control at one session transcript is separate from issuer authorization,
// credential status and the document-signing key's detached COSE signature.
export function verifyHolderAuthentication(deviceSigned, credential, options = {}) {
  return holderAuthentication(deviceSigned, credential, options, undefined, undefined, undefined, true);
}

// The presentation entry judges the holder signature's deadline at its own knowledgeTime. With an
// approval it also requires the approval of approval.signatureInput.
function holderAuthentication(deviceSigned, credential, options, knowledgeTime, approval, selectedGrant, selectGrant = false) {
  requireThat(isNativeBuffer(deviceSigned) && isNativeBuffer(credential), 'MDOC_HOLDER_BYTES');
  // Select positional proof bytes before caller-defined option getters run.
  const retainedDeviceSigned = nativeUint8Copy(boundedCborView(deviceSigned));
  const retainedCredential = nativeUint8Copy(boundedCborView(credential));
  const sessionTranscript = options.sessionTranscript;
  requireThat(isNativeBuffer(sessionTranscript), 'MDOC_SESSION_TRANSCRIPT');
  const retainedTranscript = nativeUint8Copy(boundedCborView(sessionTranscript));
  const { issuerKey, certificate, at, docType = SIGNING_DOCTYPE, namespace = SIGNING_NAMESPACE,
    profileID = BASE_PROFILE, allowLegacyClassical = false, classicalDeadlines, classicalCoverage,
    historicalS2, holderApproval } = options;
  refuseHolderApproval(holderApproval);
  if (selectGrant) selectedGrant = selectGrantedElement(options.grantedElement);
  const { classicalDeadlines: deadlines, classicalCoverage: coverage } =
    selectClassicalOptions({ classicalDeadlines, classicalCoverage: bindCallback(classicalCoverage, options) });
  requireThat(historicalS2 === undefined || historicalS2 === 'DEFERRED_V2',
    'MDOC_HISTORICAL_S2_MODE', 'UNSUPPORTED');
  const pqProfile = selectPqProfile(profileID);
  requireThat(historicalS2 !== 'DEFERRED_V2' || !pqProfile,
    'MDOC_HISTORICAL_S2_MODE', 'UNSUPPORTED');
  const facts = approval ?
    verifyIssuerSignedForApproval(retainedCredential, { issuerKey, certificate, at, docType }) :
    historicalS2 === 'DEFERRED_V2' ?
    verifySelectedIssuerSignedDeferred(retainedCredential, { issuerKey, certificate, at, docType }, selectedGrant) :
    requireProfileDeviceKey(pqProfile, 'MDOC_HOLDER_PQC_REQUIRED', () => verifySelectedIssuerSigned(retainedCredential,
      { issuerKey, certificate, at, docType, classicalDeadlines: deadlines, classicalCoverage: coverage }, selectedGrant));
  const claims = facts.claims.get(namespace);
  requireThat(claims instanceof Map, namespace === SIGNING_NAMESPACE ? 'MDOC_HOLDER_PROFILE' : 'MDOC_SIGNING_NAMESPACE');
  requireThat(claims.get('profile_id') === profileID, 'MDOC_HOLDER_PROFILE');
  requireThat(pqProfile || (allowLegacyClassical === true && isLegacyClassicalProfile(profileID)),
    'MDOC_HOLDER_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  if (pqProfile) requireThat(facts.issuerAlgorithm === pqProfile.algorithm &&
    facts.holderPublicKey.asymmetricKeyType === pqProfile.keyType, 'MDOC_HOLDER_PQC_REQUIRED');
  else requireThat(facts.issuerAlgorithm === -7 && isP256(facts.holderPublicKey),
    'MDOC_LEGACY_AUTHENTICATION_REQUIRED');
  const value = decode(retainedDeviceSigned);
  requireThat(value instanceof Map && value.size === 2 && value.has('nameSpaces') && value.has('deviceAuth'), 'MDOC_DEVICE_SIGNED');
  const nameSpaces = get(value, 'nameSpaces'), auth = get(value, 'deviceAuth');
  requireThat(nameSpaces instanceof Tag && nameSpaces.tag === 24 && Buffer.isBuffer(nameSpaces.value), 'MDOC_DEVICE_NAMESPACES');
  const deviceNameSpaces = decode(nameSpaces.value);
  requireThat(deviceNameSpaces instanceof Map && same(nameSpaces.value, encode(deviceNameSpaces)), 'MDOC_DEVICE_NAMESPACES');
  requireThat(approval ? !hasUnselectedElement(deviceNameSpaces) : deviceNameSpaces.size === 0,
    'MDOC_DEVICE_NAMESPACES_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(auth instanceof Map, 'MDOC_HOLDER_AUTH');
  requireThat(auth.size === 1, 'MDOC_HOLDER_AUTH');
  requireThat(!auth.has('deviceMac'), 'MDOC_HOLDER_MAC_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(auth.has('deviceSignature'), 'MDOC_HOLDER_AUTH');
  const cose = auth.get('deviceSignature');
  requireThat(Array.isArray(cose) && cose.length === 4 && Buffer.isBuffer(cose[0]) && cose[1] instanceof Map && cose[1].size === 0 && cose[2] === null && Buffer.isBuffer(cose[3]), 'MDOC_HOLDER_COSE');
  const headers = decode(cose[0]);
  const algorithm = holderAlgorithm(facts.holderPublicKey);
  requireThat(headers instanceof Map && headers.get(1) === algorithm, 'MDOC_HOLDER_ALGORITHM');
  const tbs = signatureInput(retainedTranscript, docType, nameSpaces, cose[0]);
  requireThat(cose[3].length === signatureLength(algorithm) &&
    verify(algorithm === -7 ? 'sha256' : null, tbs,
      algorithm === -7 ? { key: facts.holderPublicKey, dsaEncoding: 'ieee-p1363' } : facts.holderPublicKey, cose[3]), 'MDOC_HOLDER_SIGNATURE');
  requireThat(same(cose[0], protectedBytes(algorithm)), 'MDOC_HOLDER_HEADERS');
  if (approval) requireApproval(deviceNameSpaces, facts.approvalGranted, approval.signatureInput);
  const holderCoverage = algorithm === -7 && historicalS2 !== 'DEFERRED_V2' ?
    requireClassicalCoverage({ deadlines,
    coverage, at: knowledgeTime ?? at, algorithm: 'ecdsa-p256', role: 'HOLDER_SIGNATURE', signature: cose[3] }) : undefined;
  return { issuerFacts: facts, holderProof: { tbs, signature: nativeUint8Copy(cose[3]),
    ...(holderCoverage ? { classicalCoverage: holderCoverage } : {}) } };
}

// Compose document admission and a presentation proof over the same retained
// credential. The caller selects and checks the live session transcript.
export function verifyPresentedSignedDocument(document, signature, credential,
  deviceSigned, sessionTranscript, options = {}) {
  return reportConstraintLast(note =>
    presentedSignedDocument(document, signature, credential, deviceSigned, sessionTranscript, options, note));
}
function presentedSignedDocument(document, signature, credential, deviceSigned, sessionTranscript, options, note) {
  let byteInputs;
  try { byteInputs = [document, signature, credential, deviceSigned, sessionTranscript].every(isNativeBuffer); }
  catch { throw new Error('Untrusted presentation input type could not be checked'); }
  requireThat(byteInputs, 'MDOC_PRESENTATION_BYTES');
  const signatureView = boundedCborView(signature), credentialView = boundedCborView(credential);
  const deviceView = boundedCborView(deviceSigned), transcriptView = boundedCborView(sessionTranscript);
  let retainedDocument, retainedSignature, retainedCredential, retainedDevice, retainedTranscript, selectedOptions,
    holderApproval, grantedElement;
  try {
    retainedDocument = nativeUint8Copy(document);
    retainedSignature = nativeUint8Copy(signatureView);
    retainedCredential = nativeUint8Copy(credentialView);
    retainedDevice = nativeUint8Copy(deviceView);
    retainedTranscript = nativeUint8Copy(transcriptView);
    // Retain mutable policy inputs before any later caller-defined getter can alter them.
    const requiredProtectedHeaders = decode(encodeBounded(options.requiredProtectedHeaders ?? new Map()));
    const certificate = nativeUint8Copy(options.certificate);
    const configuredAnchor = options.trustAnchorCertificate;
    const trustAnchorCertificate = configuredAnchor === undefined ? undefined : nativeUint8Copy(configuredAnchor);
    const configuredStatus = options.statusEvidence;
    const statusEvidence = configuredStatus === undefined ? undefined : decode(encodeBounded(configuredStatus));
    const { issuerKey, docType, namespace, profileID, documentKeyMode,
      authorizeIssuer, resolveStatus, stateTime, knowledgeTime, allowLegacyClassical,
      classicalDeadlines, classicalCoverage, historicalS2, statusReference, statusTrustPoint, documentPayload } = options;
    const authorizeStatusIssuer = historicalS2 === 'DEFERRED_V2' && resolveStatus === undefined &&
      allowLegacyClassical === true && isLegacyClassicalProfile(profileID ?? BASE_PROFILE) ?
      options.authorizeStatusIssuer : undefined;
    selectedOptions = { issuerKey, certificate, docType, namespace, profileID,
      documentKeyMode, authorizeIssuer: bindCallback(authorizeIssuer, options), resolveStatus: bindCallback(resolveStatus, options),
      stateTime, knowledgeTime, statusEvidence, trustAnchorCertificate, requiredProtectedHeaders, allowLegacyClassical,
      classicalDeadlines, classicalCoverage: bindCallback(classicalCoverage, options), historicalS2,
      authorizeStatusIssuer: bindCallback(authorizeStatusIssuer, options), statusReference, statusTrustPoint, documentPayload };
    ({ holderApproval, grantedElement } = options);
  } catch { throw new Error('Untrusted presentation inputs could not be copied'); }
  const approved = holderApproval === HOLDER_APPROVAL && selectPqProfile(selectedOptions.profileID ?? BASE_PROFILE) !== undefined;
  if (!approved) refuseHolderApproval(holderApproval);
  if (approved) refuseGrantSelection(grantedElement);
  const selectedGrant = selectGrantedElement(grantedElement);
  // Validate the S2 options and fix the deadline table before any callback can alter the caller's object.
  Object.assign(selectedOptions, selectClassicalOptions(selectedOptions));
  let signed;
  try {
    signed = verifySignedDocumentPart(
      retainedDocument, retainedSignature, retainedCredential, selectedOptions, approved, note, selectedGrant);
  } catch (error) {
    if (!isDeferredMissingStatusFailure(error)) throw error;
    try {
      // Only a wrong holder signature counts here, so no approved input is needed.
      holderAuthentication(retainedDevice, retainedCredential, {
        issuerKey: new X509Certificate(selectedOptions.certificate).publicKey,
        certificate: selectedOptions.certificate,
        at: selectedOptions.stateTime, sessionTranscript: retainedTranscript,
        docType: selectedOptions.docType ?? SIGNING_DOCTYPE,
        namespace: selectedOptions.namespace,
        profileID: selectedOptions.profileID ?? BASE_PROFILE,
      }, undefined, approved ? {} : undefined, selectedGrant);
    } catch (holderError) {
      const failure = validationFailure(holderError);
      if (failure?.overall === 'INVALID' && failure.reason === 'MDOC_HOLDER_SIGNATURE')
        throw holderError;
    }
    throw error;
  }
  // The document entry already judged the ES256 issuerAuth deadline; reuse that coverage
  // so the caller's callback runs once per signature.
  const issuerCoverage = signed.classicalCoverage?.find(item => item.role === 'ISSUER_AUTH');
  const callerCoverage = selectedOptions.classicalCoverage;
  const holder = holderAuthentication(retainedDevice, signed.credential, {
    issuerKey: new X509Certificate(signed.certificateBytes).publicKey,
    certificate: signed.certificateBytes,
    at: selectedOptions.stateTime, sessionTranscript: retainedTranscript,
    docType: selectedOptions.docType ?? SIGNING_DOCTYPE,
    namespace: selectedOptions.namespace,
    profileID: selectedOptions.profileID ?? BASE_PROFILE,
    allowLegacyClassical: selectedOptions.allowLegacyClassical,
    classicalDeadlines: selectedOptions.classicalDeadlines,
    historicalS2: selectedOptions.historicalS2,
    classicalCoverage: input => input.role === 'ISSUER_AUTH' ?
      issuerCoverage && { coverUpperBound: issuerCoverage.coverUpperBound } :
      callerCoverage === undefined ? undefined : callerCoverage(input),
  }, selectedOptions.knowledgeTime, approved ? { signatureInput: signed.documentSignature.tbs } : undefined, selectedGrant);
  if (!approved) return { ...signed, holderProof: holder.holderProof };
  // Every check has passed, so the pending result of the document part becomes final.
  const { reason, approvalGranted, ...facts } = signed;
  return { ...facts, overall: 'VALID', holderProof: holder.holderProof, holderApproval: HOLDER_APPROVAL };
}

export function evaluatePresentedSignedDocument(...arguments_) {
  try { return verifyPresentedSignedDocument(...arguments_); }
  catch (error) { return validationFailure(error) ?? { overall: 'INVALID', reason: 'MDOC_MALFORMED' }; }
}
