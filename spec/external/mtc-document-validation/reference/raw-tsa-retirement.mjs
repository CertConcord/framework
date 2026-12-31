import {certificate, certificateKey, classicalEntry, digest, formFault, noRevocationAvailable, OID, slhDsaForbiddenUsage, slhDsaKeySet, x509Verified}
  from './cert-der.mjs';
import {parseCrl, combineBaseAndDelta, freshestUris, admitCrlSigner, assertCrlSignerAki, crlReadKey, assertRolloverOrder, assertSameCrlIssuer} from './crl-der.mjs';
import {carriedDelegates, parseOcsp, ocspSignedBy, admitOcspSigner, assertOcspSigningUsage, responderStatusByCrl, laterRevocation, mayBeBackdated,
  ocspCertificates, RESPONDER_KEY_CERTIFICATES} from './ocsp-der.mjs';
import {DerError, bitString, one} from './der.mjs';
import {compositePublicKey} from './composite-mldsa.mjs';
import {assessRawTimestampHeld} from './raw-timestamp.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';

const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value >= 0;
const fail = code => { const error = new Error(code); error.code = code; throw error; };
const result = (decision, reason, details = {}) => ({decision,
  reasons: reason ? [reason] : [], ...details});
// Profile section P4.3, a rule of this component (ETSI TS 119 312 sets none): with the SLH-DSA option, when the admitted
// TSA CA key is one of the eight SLH-DSA sets, the admitted key-rollover signer may hold a key of one of those sets too,
// not necessarily the CA's. It is that signer object, or null. Every other rule of the signer is unchanged. Its keyUsage
// holds none of the bits of RFC 9909 section 6, as for the CA (ISSUER_USAGE_UNPROVEN), whatever key then signs.
function slhDsaRollover(slhDsaCa, issuer, signer) {
  if (slhDsaCa === null || signer === null || slhDsaKeySet(issuer) === null || slhDsaKeySet(signer) === null) return null;
  const usage = signer.extensions.get('2.5.29.15');
  if (usage && slhDsaForbiddenUsage(bitString(one(usage.value, 0x03)).bytes)) throw new DerError('ISSUER_USAGE_UNPROVEN');
  return signer;
}

// This is one source-signed revocation observation about a verified token.
// Source admission, trusted receipt time, status-stream completeness and
// clock reliability remain external to this bounded application profile.
// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs at
// knownAt (TSA_RETIREMENT).
export function assessRawTsaRetirement(input) {
  return classicalEntry('TSA_RETIREMENT', input?.knownAt, input, () => assessRawTsaRetirement_unchecked(input));
}

// A form fault of the TSA certificate (its versionFault, a cA that cannot be read at the token
// step, a noRevAvail beside such a cA, or a CRL whose scope form is DER_MALFORMED) is held through the token and revocation
// steps. A result that refuses for the revocation stands; every other result is then REJECTED DER_MALFORMED. A name constraints
// fault of the TSA's link is held the same way (tsaAuthority hold.link), in hold.linkForm: an octet above 0x7f as DER_MALFORMED,
// any other fault as TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED, which is UNSUPPORTED; every mark in hold.form comes before it.
// hold.delegate: the result is that of a delegate with a name constraints fault of its link, or of a choice with one. A result
// that refuses for the revocation stands, and so do RESPONDER_REVOKED and the delegate's own DER_MALFORMED without a
// DER_MALFORMED mark; every other result is REJECTED TSA_OCSP_RESPONDER, after such a mark and before
// TIMESTAMP_TSA_NAME_FORM_UNSUPPORTED. Two different reasons in the response come before that code too.
const HELD_FORM_STANDS = ['TSA_KEY_COMPROMISE', 'TSA_TOKEN_NOT_BEFORE_REVOCATION', 'TSA_CRL_REASON_MISSING'];
function assessRawTsaRetirement_unchecked(input) {
  const hold = {form: null, link: true, linkForm: null, delegate: null};
  const outcome = retirement(input, hold);
  if (HELD_FORM_STANDS.includes(outcome.reasons[0])) return outcome;
  const form = hold.form ?? hold.linkForm;
  if (hold.delegate && form !== 'DER_MALFORMED')
    return ['RESPONDER_REVOKED', ...(hold.delegate === 'DER_MALFORMED' ? ['DER_MALFORMED'] : [])].includes(outcome.reasons[0]) ? outcome
      : {...outcome, decision: 'REJECTED', reasons: ['TSA_OCSP_RESPONDER']};
  // Two different reasons in the response refuse it before a name form fault.
  if (form === null || (form.endsWith('_UNSUPPORTED') && outcome.reasons[0] === 'OCSP_REASON_CONFLICT')) return outcome;
  return {...outcome, decision: form.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED', reasons: [form]};
}

function retirement(input, hold) {
  if (!input || typeof input !== 'object') fail('TSA_RETIREMENT_INPUT');
  const responseDer = snapshotMtcBuffer(input.responseDer, 'TSA_RETIREMENT_INPUT');
  const coveredDer = snapshotMtcBuffer(input.coveredDer, 'TSA_RETIREMENT_INPUT');
  const tsaDer = snapshotMtcBuffer(input.tsaDer, 'TSA_RETIREMENT_INPUT');
  const issuerDer = snapshotMtcBuffer(input.issuerDer, 'TSA_RETIREMENT_INPUT');
  // Exactly one source record: a CRL (scope DIRECT_ISSUER_COMPLETE_NO_CDP) or an OCSP
  // response (scope DIRECT_ISSUER_OCSP) signed by the issuer or its authorized delegate.
  if ((input.crlDer === undefined) === (input.ocspDer === undefined)) fail('TSA_RETIREMENT_INPUT');
  const ocspDer = input.ocspDer === undefined ? null : snapshotMtcBuffer(input.ocspDer, 'TSA_RETIREMENT_INPUT');
  const crlDer = ocspDer ? null : snapshotMtcBuffer(input.crlDer, 'TSA_RETIREMENT_INPUT');
  const suppliedRequest = input.requestDer;
  const requestDer = suppliedRequest === undefined ? undefined
    : snapshotMtcBuffer(suppliedRequest, 'TSA_RETIREMENT_INPUT');
  const tp = input.timestampPolicy;
  const sp = input.sourcePolicy;
  const receipt = input.admittedReceipt;
  const timestampPolicy = tp && {tsaSha256: tp.tsaSha256,
    issuerSha256: tp.issuerSha256, policyOid: tp.policyOid,
    maxAccuracyMicros: tp.maxAccuracyMicros,
    ...(tp.signatureDigest === undefined ? {} : {signatureDigest: tp.signatureDigest}),
    ...(tp.legacyEssCertId === undefined ? {} : {legacyEssCertId: tp.legacyEssCertId}),
    ...(tp.admitSlhDsa === undefined ? {} : {admitSlhDsa: tp.admitSlhDsa}),
    ...(tp.declaredAccuracyMicros === undefined ? {} : {declaredAccuracyMicros: tp.declaredAccuracyMicros})};
  const sourcePolicy = sp && {issuerSha256: sp.issuerSha256,
    sourceId: sp.sourceId, scope: sp.scope, crlDistributionPoint: sp.crlDistributionPoint,
    deltaDistributionPoint: sp.deltaDistributionPoint, crlSignerSha256: sp.crlSignerSha256, ocspSignerSha256: sp.ocspSignerSha256,
    responderCrlSha256: sp.responderCrlSha256, responderCrlDistributionPoint: sp.responderCrlDistributionPoint};
  // crlSignerDer: the certificate of the issuer's new key after a rollover, admitted by
  // sourcePolicy.crlSignerSha256 under the new-key signer rules.
  const crlSignerDer = input.crlSignerDer === undefined ? undefined
    : snapshotMtcBuffer(input.crlSignerDer, 'TSA_RETIREMENT_INPUT');
  // ocspSignerDer: likewise for an OCSP source, admitted by sourcePolicy.ocspSignerSha256 under the
  // new-key signer rules for OCSP.
  const ocspSignerDer = input.ocspSignerDer === undefined ? undefined
    : snapshotMtcBuffer(input.ocspSignerDer, 'TSA_RETIREMENT_INPUT');
  // responderCrlDer: the CA's complete CRL that shows the status of the delegate that signed the OCSP source, admitted by
  // sourcePolicy.responderCrlSha256 and responderCrlDistributionPoint (section P1.2.7).
  const responderCrlDer = input.responderCrlDer === undefined ? undefined
    : snapshotMtcBuffer(input.responderCrlDer, 'TSA_RETIREMENT_INPUT');
  // responderKeyCertificates: certificates that may show the delegate's key under other certificates, read beside
  // responderCrlDer before those the response carries (section P1.2.7), at most RESPONDER_KEY_CERTIFICATES.
  const keyInput = input.responderKeyCertificates;
  if (keyInput !== undefined && (!Array.isArray(keyInput) || keyInput.length > RESPONDER_KEY_CERTIFICATES)) fail('TSA_RETIREMENT_INPUT');
  const responderKeyCertificates = keyInput?.map(der => snapshotMtcBuffer(der, 'TSA_RETIREMENT_INPUT'));
  // deltaCrlDer: a delta CRL for crlDer from the TSA certificate's freshestCRL URI that
  // sourcePolicy.deltaDistributionPoint admits, with its own admittedDeltaReceipt.
  const deltaCrlDer = input.deltaCrlDer === undefined ? undefined
    : snapshotMtcBuffer(input.deltaCrlDer, 'TSA_RETIREMENT_INPUT');
  const deltaReceipt = input.admittedDeltaReceipt == null ? null : {recordSha256: input.admittedDeltaReceipt.recordSha256,
    sourceId: input.admittedDeltaReceipt.sourceId, observedAt: input.admittedDeltaReceipt.observedAt};
  const admittedReceipt = receipt == null ? null : {
    recordSha256: receipt.recordSha256, sourceId: receipt.sourceId,
    observedAt: receipt.observedAt};
  const knownAt = input.knownAt;
  if (!timestampPolicy || !hash(timestampPolicy.tsaSha256) ||
      !hash(timestampPolicy.issuerSha256) ||
      typeof timestampPolicy.policyOid !== 'string' ||
      !Number.isSafeInteger(timestampPolicy.maxAccuracyMicros) ||
      timestampPolicy.maxAccuracyMicros < 0 ||
      !sourcePolicy || !hash(sourcePolicy.issuerSha256) ||
      typeof sourcePolicy.sourceId !== 'string' || !sourcePolicy.sourceId ||
      !(ocspDer ? ['DIRECT_ISSUER_OCSP'] : ['DIRECT_ISSUER_COMPLETE_NO_CDP', 'DIRECT_ISSUER_COMPLETE_CDP'])
        .includes(sourcePolicy.scope) ||
      (sourcePolicy.scope === 'DIRECT_ISSUER_COMPLETE_CDP') !==
        (typeof sourcePolicy.crlDistributionPoint === 'string') ||
      !time(knownAt) ||
      (deltaCrlDer !== undefined && (ocspDer || (sourcePolicy.deltaDistributionPoint !== undefined &&
        typeof sourcePolicy.deltaDistributionPoint !== 'string'))) ||
      (crlSignerDer !== undefined && (input.crlDer === undefined || !hash(sourcePolicy.crlSignerSha256))) ||
      (ocspSignerDer !== undefined && (input.ocspDer === undefined || !hash(sourcePolicy.ocspSignerSha256))) ||
      (responderCrlDer !== undefined && (input.ocspDer === undefined || !hash(sourcePolicy.responderCrlSha256) ||
        typeof sourcePolicy.responderCrlDistributionPoint !== 'string' || !sourcePolicy.responderCrlDistributionPoint)) ||
      (responderKeyCertificates !== undefined && responderCrlDer === undefined) ||
      (deltaReceipt && (!hash(deltaReceipt.recordSha256) || typeof deltaReceipt.sourceId !== 'string' ||
        !deltaReceipt.sourceId || !time(deltaReceipt.observedAt))) ||
      (admittedReceipt && (!hash(admittedReceipt.recordSha256) ||
        typeof admittedReceipt.sourceId !== 'string' ||
        !admittedReceipt.sourceId || !time(admittedReceipt.observedAt))))
    fail('TSA_RETIREMENT_INPUT');
  if (ocspDer) return ocspObservation({responseDer, requestDer, coveredDer, tsaDer, issuerDer, ocspDer,
    timestampPolicy, sourcePolicy, admittedReceipt, knownAt, ocspSignerDer, responderCrlDer, responderKeyCertificates}, hold);
  const crlSha256 = digest(crlDer);
  const timestamp = assessRawTimestampHeld({responseDer, requestDer, coveredDer,
    tsaDer, issuerDer, policy: timestampPolicy}, hold);
  const base = {timestampSha256: timestamp.recordSha256, crlSha256, knownAt};
  if (timestamp.decision !== 'SIGNED_CLAIM')
    return result(timestamp.decision, timestamp.reasons[0], base);
  const token = {tsaSha256: timestamp.tsaSha256,
    genTimeMicros: timestamp.genTimeMicros,
    claimedUpperBoundMicros: timestamp.claimedUpperBoundMicros, accuracySource: timestamp.accuracySource};
  if (sourcePolicy.issuerSha256 !== timestamp.issuerSha256)
    return result('INDETERMINATE', 'TSA_CRL_ISSUER_NOT_ADMITTED', {...base, ...token});
  let crl, freshest = null, baseThisUpdate = null, noRevocation = false, baseEntries = [];
  try {
    const target = certificate(tsaDer);
    noRevocation = noRevocationAvailable(target, 'TSA');
    if (noRevocation?.form) hold.form ??= noRevocation.form;
    const issuer = certificate(issuerDer);
    // A TSA certificate with one cRLDistributionPoints URI is in scope only when the
    // source policy admits that URI; a complete CRL without an issuing distribution
    // point covers every certificate of its issuer (RFC 5280 section 5.2.5).
    const hasCdp = target.extensions.has(OID.crlDistributionPoints);
    if (sourcePolicy.scope === 'DIRECT_ISSUER_COMPLETE_CDP' && !hasCdp) fail('TSA_RETIREMENT_INPUT');
    if (sourcePolicy.scope === 'DIRECT_ISSUER_COMPLETE_NO_CDP' && hasCdp)
      throw new DerError('TSA_CRL_SCOPE_UNSUPPORTED');
    // With the SLH-DSA option of the timestamp policy (profile section P4.1) the TSA CA key may be one of the eight
    // SLH-DSA sets: its TSA certificate verifies as for the token, and a CRL is read under that key only when the CA
    // certificate itself signed it, or, under an SLH-DSA CA key, its admitted SLH-DSA rollover signer (slhDsaRollover).
    const slhDsaCa = timestampPolicy.admitSlhDsa === true ? issuer : null;
    if (!target.issuer.equals(issuer.subject) ||
        !x509Verified('tsa-certificate', target, issuer, {admitSlhDsa: slhDsaCa !== null}))
      throw new DerError('TSA_CRL_ISSUER_MISMATCH');
    const signer = crlSignerDer === undefined ? null
      : admitCrlSigner(certificate(crlSignerDer), issuer, sourcePolicy.crlSignerSha256);
    // Each CRL is read under the key that signed it, selected with the TSA path's profile.
    const path = {mlDsaIssuer: true, slhDsaCa};
    const slhDsaSigner = slhDsaRollover(slhDsaCa, issuer, signer);
    const slhDsaFor = key => (key === issuer ? slhDsaCa : key === slhDsaSigner ? slhDsaSigner : null);
    const baseKey = crlReadKey(crlDer, issuer, signer, path);
    crl = parseCrl({recordDer: crlDer, target, issuer: baseKey,
      allowNoDistributionPoint: true, mlDsaIssuer: true, slhDsaCa: slhDsaFor(baseKey)});
    if (crl.scopeForm) hold.form ??= crl.scopeForm;
    if (deltaCrlDer !== undefined) {
      freshest = freshestUris(target);
      baseThisUpdate = crl.thisUpdate;
      const deltaKey = crlReadKey(deltaCrlDer, issuer, signer, path);
      assertRolloverOrder(baseKey, deltaKey, issuer, signer);
      const delta = parseCrl({recordDer: deltaCrlDer, target, issuer: deltaKey,
        allowNoDistributionPoint: true, mlDsaIssuer: true, allowDelta: true,
        slhDsaCa: slhDsaFor(deltaKey)});
      if (delta.scopeForm) hold.form ??= delta.scopeForm;
      assertSameCrlIssuer(baseKey, deltaKey);
      baseEntries = crl.targetEntries;
      crl = combineBaseAndDelta(crl, delta, signer ? [issuer.sha256, signer.sha256] : []);
    }
  } catch (caught) {
    if (!(caught instanceof DerError)) throw caught;
    // A distribution point in any other form than one http(s) URI is out of scope.
    const error = caught.code === 'CRL_DISTRIBUTION_SCOPE_UNSUPPORTED'
      ? new DerError('TSA_CRL_SCOPE_UNSUPPORTED') : caught;
    const decision = error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' :
      error.code === 'CRL_TARGET_SCOPE_UNPROVEN' ? 'INDETERMINATE' : 'REJECTED';
    return result(decision, error.code, {...base, ...token});
  }
  const observed = {...base, ...token, sourceId: sourcePolicy.sourceId,
    crlThisUpdate: crl.thisUpdate, crlNextUpdate: crl.nextUpdate,
    revocationTime: crl.revocationTime, reasonCode: crl.reason,
    invalidityDate: crl.invalidityDate, targetSerial: crl.targetSerial,
    ...(deltaCrlDer === undefined ? {} : {deltaSha256: crl.deltaSha256, crlNumber: crl.crlNumber, deltaCrlNumber: crl.deltaCrlNumber,
      baseCrlNumber: crl.baseCrlNumber, deltaDistributionPoint: sourcePolicy.deltaDistributionPoint}),
    ...(crl.distributionPoint === null ? {} : {distributionPoint: crl.distributionPoints.includes(sourcePolicy.crlDistributionPoint)
      ? sourcePolicy.crlDistributionPoint : crl.distributionPoint})};
  if (crl.distributionPoint !== null && (!crl.distributionPoints.includes(sourcePolicy.crlDistributionPoint) ||
      (crl.partitionDistributionPoints && !crl.partitionDistributionPoints.includes(sourcePolicy.crlDistributionPoint))))
    return result('INDETERMINATE', 'TSA_CRL_DISTRIBUTION_POINT_MISMATCH', observed);
  if (freshest && !freshest.includes(sourcePolicy.deltaDistributionPoint))
    return result('INDETERMINATE', 'TSA_CRL_DISTRIBUTION_POINT_MISMATCH', observed);
  if (crl.hasFutureRevocation)
    return result('REJECTED', 'TSA_CRL_REVOCATION_AFTER_ISSUE', observed);
  if (!admittedReceipt)
    return result('INDETERMINATE', 'TSA_CRL_RECEIPT_MISSING', observed);
  if (admittedReceipt.recordSha256 !== crlSha256)
    return result('REJECTED', 'TSA_CRL_RECEIPT_RECORD_MISMATCH', observed);
  if (admittedReceipt.sourceId !== sourcePolicy.sourceId)
    return result('INDETERMINATE', 'TSA_CRL_SOURCE_NOT_ADMITTED', observed);
  if (admittedReceipt.observedAt < (baseThisUpdate ?? crl.thisUpdate))
    return result('REJECTED', 'TSA_CRL_RECEIPT_BEFORE_RECORD', observed);
  if (admittedReceipt.observedAt > knownAt || crl.thisUpdate > knownAt)
    return result('INDETERMINATE', 'TSA_CRL_NOT_YET_KNOWN', observed);
  if (deltaCrlDer !== undefined) {
    if (!deltaReceipt) return result('INDETERMINATE', 'TSA_CRL_RECEIPT_MISSING', observed);
    if (deltaReceipt.recordSha256 !== crl.deltaSha256) return result('REJECTED', 'TSA_CRL_RECEIPT_RECORD_MISMATCH', observed);
    if (deltaReceipt.sourceId !== sourcePolicy.sourceId) return result('INDETERMINATE', 'TSA_CRL_SOURCE_NOT_ADMITTED', observed);
    if (deltaReceipt.observedAt < crl.thisUpdate) return result('REJECTED', 'TSA_CRL_RECEIPT_BEFORE_RECORD', observed);
    if (deltaReceipt.observedAt > knownAt) return result('INDETERMINATE', 'TSA_CRL_NOT_YET_KNOWN', observed);
  }
  if (crl.status !== 'REVOKED')
    return result('INDETERMINATE', noRevocation ? 'TSA_NO_REVOCATION_AVAILABLE' : 'TSA_CRL_NO_TARGET_REVOCATION', observed);
  // A CRL can state the revocation of the TSA more than once: an entry, revokedGroups and toBeRevoked groups. When a
  // delta lists the TSA too, the entry of the base counts beside the delta's, whose date may be later than that of a hold or a
  // revocation in the base. Each statement is judged alone and the least favourable result stands; of equal results, that of the earliest statement.
  return [...crl.targetEntries, ...baseEntries].map(entry => statementResult(entry, timestamp, observed, crl.nameFormNeighbour === true))
    .sort((a, b) => severity(a) - severity(b) || a.revocationTime - b.revocationTime || (a.reasonCode ?? -1) - (b.reasonCode ?? -1))[0];
}

// The marks of a carried certificate, from one parse: form, a version or cA form fault; unreadable, a certificate that
// certificate() cannot read, or whose key certificateKey refuses as CERT_MALFORMED (a key that certificate() marks, or one of an
// implemented algorithm that cannot be decoded, such as a point off its curve), or whose composite key of a supported
// combination does not decode (compositePublicKey refuses it with any code but the unsupported one): its key can show nothing
// about the response.
const marksOf = der => {
  let cert;
  try { cert = certificate(der); } catch (error) { if (error instanceof DerError) return {form: false, unreadable: true}; throw error; }
  let unreadable = false;
  try { certificateKey(cert, 'UNSUPPORTED'); }
  catch (error) {
    if (!(error instanceof DerError)) throw error;
    unreadable = error.code === 'CERT_MALFORMED';
    if (!unreadable) {
      try { compositePublicKey(cert.spkiDer, 'UNSUPPORTED'); }
      catch (failure) { if (!(failure instanceof DerError)) throw failure; unreadable = failure.code !== 'UNSUPPORTED'; }
    }
  }
  return {form: formFault(cert) !== null, unreadable};
};

const SEVERITY = ['REJECTED', 'UNSUPPORTED', 'INDETERMINATE', 'BOUNDED_PRE_REVOCATION_CLAIM'];
const severity = ({decision, reasons}) => reasons[0] === 'TSA_KEY_COMPROMISE' ? -1 : SEVERITY.indexOf(decision);

// What one statement that the TSA is revoked allows for the token (section P4.3).
// nameFormNeighbour: the CRL holds a statement beside the TSA's listing whose issuer cannot be compared; whatever its time it may
// be an earlier revocation, so the token cannot be shown to precede the revocation.
function statementResult({revocationTime, reason, invalidityDate, timeBound}, timestamp, observed, nameFormNeighbour) {
  const shown = {...observed, revocationTime, reasonCode: reason, invalidityDate};
  if (reason === null)
    return result('REJECTED', 'TSA_CRL_REASON_MISSING', shown);
  if (reason === 1)
    return result('REJECTED', 'TSA_KEY_COMPROMISE', shown);
  // A hold is a suspension with no terminal meaning, not a revocation (RFC 3161 section 4).
  if (reason === 6)
    return result('INDETERMINATE', 'TSA_CRL_CERTIFICATE_ON_HOLD', {...shown, holdTime: revocationTime});
  if (![0, 3, 4, 5].includes(reason))
    return result('UNSUPPORTED', 'TSA_CRL_REASON_UNSUPPORTED', shown);
  const revocationMicros = BigInt(revocationTime) * 1_000_000n;
  if (BigInt(timestamp.genTimeMicros) >= revocationMicros)
    return result('REJECTED', 'TSA_TOKEN_NOT_BEFORE_REVOCATION', shown);
  if (BigInt(timestamp.claimedUpperBoundMicros) >= revocationMicros)
    return result('INDETERMINATE', 'TSA_TOKEN_INTERVAL_OVERLAPS_REVOCATION', shown);
  if (invalidityDate !== null &&
      BigInt(timestamp.claimedUpperBoundMicros) >= BigInt(invalidityDate) * 1_000_000n)
    return result('INDETERMINATE', 'TSA_TOKEN_AFTER_SIGNED_INVALIDITY', shown);
  // An upper-bound revokedGroups time cannot show the token preceded the revocation.
  if (timeBound) return result('INDETERMINATE', 'CRL_REVOKED_GROUP_TIME_UNKNOWN', shown);
  if (nameFormNeighbour) return result('UNSUPPORTED', 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', shown);
  return result('BOUNDED_PRE_REVOCATION_CLAIM', null, shown);
}

// Errors that only say this signer did not sign the response, or is not an authorized
// delegate; any other error is about the response itself.
const SIGNER_ERRORS = new Set(['OCSP_RESPONDER_ID_MISMATCH', 'OCSP_SIGNER_CERT_TIME', 'OCSP_SIGNER_PRIVATE_KEY_USAGE',
  'OCSP_SIGNATURE_INVALID', 'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED']);
const signerError = code => SIGNER_ERRORS.has(code) || code.startsWith('RESPONDER_');
const OCSP_CODES = {OCSP_TARGET_NOT_FOUND: 'TSA_OCSP_TARGET_NOT_FOUND',
  OCSP_DUPLICATE_TARGET: 'TSA_OCSP_DUPLICATE_TARGET'};

// The response is signed by the issuer itself or by exactly one carried certificate that
// the issuer authorized as its responder (the archive TSA rule). When no signer can be
// selected the response is TSA_OCSP_RESPONDER; an error found after a signer verified, such
// as a CertID for another certificate, is reported as it is.
// After a rollover the issuer's admitted new key is tried after the old key and before any carried
// delegate, selected with the TSA path's profile; when it signed the response its own result stands. A delegate may
// have been issued by either key, and neither CA key is a delegate.
// A response that the issuer or its new key signs itself needs digitalSignature in the keyUsage of that certificate
// (OCSP_SIGNING_KEY_USAGE), checked when the signature verified and before the content is read. RFC 5280 section 4.2.1.3 gives
// the bit its meaning; that a response is refused without it is a rule of this component.
// responderCrl {der, distributionPoint, knownAt}: the admitted CRL that shows the delegate's own status, checked once the
// delegate's signature verified, with or without id-pkix-ocsp-nocheck; its fault is then the result, and a second carried
// certificate for the same key does not get around it. The positive result rests on the response, so a CRL issued after
// knownAt does not count yet. later of the returned response is what laterRevocation reads from that CRL.
// slhDsaCa: the issuer object when the policy admits an SLH-DSA TSA CA key; parseOcsp applies it to that object only.
// slhDsaSigner: the admitted rollover signer when slhDsaRollover admits its SLH-DSA key, else null.
// hold.delegate is set when the result, a response or a refusal, is that of a delegate with a name constraints fault of its link, or
// of a choice that has one.
function selectOcsp(ocspDer, target, issuer, ocspSigner = null, ocspSignerDer = undefined, slhDsaCa = null,
  slhDsaSigner = null, responderCrl = null, hold = {}) {
  // Every delegate this call tries reads the same responder CRL: crlReading keeps the part of that reading which does not
  // depend on the delegate (crl-der.mjs parseCrl), and keyMemo the judgement of each same-key certificate
  // (ocsp-der.mjs sameKeyCertificates), for this call only. Each delegate still gets its own distribution point, its own
  // serial and its own errors in their order. The certificates of the response are read once, by the first delegate, and
  // given to every delegate as the same buffers, so that keyMemo keeps the parse of each.
  const crlReading = new Map(), keyMemo = new Map();
  let keyCertificates = null;
  const statusOfDelegate = (responder, delegateIssuer, producedAt, admitted) => {
    if (delegateIssuer === ocspSigner) assertCrlSignerAki(responderCrl.der, ocspSigner);
    const crl = responderStatusByCrl({crl: {der: responderCrl.der, distributionPoint: responderCrl.distributionPoint,
      compromiseMode: 'use-invalidity-date'}, responder, issuer: delegateIssuer, producedAt, tsaPath: {slhDsaCa: admitted},
      keyCertificates: keyCertificates ??= [...responderCrl.keyCertificates, ...ocspCertificates(ocspDer)], crlReading, keyMemo});
    if (crl.thisUpdate > responderCrl.knownAt) throw new DerError('TSA_CRL_NOT_YET_KNOWN');
    return laterRevocation(crl);
  };
  const attempt = (responderDer, direct = false) => {
    // link: the code of a name constraints fault of the delegate's link (RESPONDER). A name form is held, so that the response is
    // read; an octet above 0x7f is refused at once.
    let delegate = null, verified = false, later = null, link = null;
    try {
      const response = parseOcsp({recordDer: ocspDer, target, issuer, responderDer, mlDsaIssuer: true, slhDsaCa, slhDsaSigner,
        onVerified: () => {
          if (responderDer === undefined && !direct) assertOcspSigningUsage(issuer);
          if (delegate) { verified = true; later = statusOfDelegate(...delegate); }
        },
        holdResponderNameForm: form => { link = form; if (form === 'DER_MALFORMED') throw new DerError(form); },
        ...(responderCrl ? {responderStatus: (...parts) => { delegate = parts; }} : {}),
        ...(ocspSigner && (direct || responderDer !== undefined) ? {ocspSigner} : {})});
      return {response: {...response, later}, link};
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      // A carried certificate refused for its form (DER_MALFORMED at its role check, before the signature is read) is a
      // signer of the response only when its key verifies it.
      if (error.code === 'DER_MALFORMED' && responderDer !== undefined) {
        if (!ocspSignedBy(ocspDer, responderDer, {mlDsaIssuer: true, slhDsaSigner: slhDsaSigner?.sha256,
          slhDsaDelegate: {issuer, ocspSigner, slhDsaCa, slhDsaSigner}}))
          return {error: 'OCSP_SIGNATURE_INVALID', verified};
        // Its proven revocation still decides (profile section P1.2.19): the responder CRL is read for it as for a delegate
        // whose signature verified, and only RESPONDER_REVOKED takes the place of DER_MALFORMED. Such a certificate gives no
        // response and is never selected; verified: true only puts this refusal in the list of verified results of the
        // choice below, which throws it.
        if (delegate) {
          try { statusOfDelegate(...delegate); }
          catch (status) {
            if (!(status instanceof DerError)) throw status;
            if (status.code === 'RESPONDER_REVOKED') return {error: 'RESPONDER_REVOKED', verified: true, link};
          }
        }
      }
      return {error: error.code, verified, link};
    }
  };
  const direct = attempt(undefined);
  if (direct.response) return direct.response;
  if (!signerError(direct.error)) throw new DerError(OCSP_CODES[direct.error] ?? direct.error);
  if (ocspSigner && ocspSignedBy(ocspDer, ocspSignerDer, {mlDsaIssuer: true, slhDsaSigner: slhDsaSigner?.sha256})) {
    assertOcspSigningUsage(ocspSigner);
    const own = attempt(undefined, true);
    if (own.response) return own.response;
    throw new DerError(OCSP_CODES[own.error] ?? own.error);
  }
  const caKeys = [issuer.spkiDer, ...(ocspSigner ? [ocspSigner.spkiDer] : [])];
  const caKey = der => { try { return caKeys.some(k => certificate(der).spkiDer.equals(k)); } catch { return false; } };
  const carried = carriedDelegates(ocspDer, der => caKey(der) ? {error: 'RESPONDER_CA_KEY'} :
    {...attempt(der), ...marksOf(der)}, x => x.response);
  // The certificates of a response are outside its signature. A carried certificate whose key cannot be read takes no part in
  // the choice when another carried certificate gave a response or a verified result, so that it neither stands beside that
  // result nor hides its RESPONDER_REVOKED or RESPONDER_HELD; alone, its own refusal stands.
  const readable = carried.outcomes.filter(x => !x.unreadable);
  const outcomes = readable.some(x => x.response || x.verified) ? readable : carried.outcomes;
  // A carried certificate with a version or cA form fault takes no part in the choice when
  // another carried certificate that signs the response is there; its listing still counts through the others' responder CRL.
  const counts = x => x.response || x.verified || !signerError(x.error);
  const right = outcomes.filter(x => !x.form && counts(x));
  const formed = right.length ? outcomes.filter(x => !x.form) : outcomes;
  // Then, as a second and separate step, one with a name form fault of its link takes no part when one without a name constraints
  // fault that signs the response is left. One with an octet above 0x7f does not step aside: beside another signer the
  // response has no single delegate. The responder CRL above was read with every carried certificate.
  const sevenBit = x => x.link === 'DER_MALFORMED';
  const delegated = formed.some(x => !x.link && counts(x)) ? formed.filter(x => !x.link || sevenBit(x)) : formed;
  const selected = delegated.filter(x => x.response);
  // The refusal of a delegate with a fault of its link, or of a choice that has one, comes before a name form fault of the TSA.
  const chosen = x => { if (x.link) hold.delegate = x.link; return x; };
  const noDelegate = () => { delegated.filter(counts).forEach(chosen); throw new DerError('TSA_OCSP_RESPONDER'); };
  if (selected.length && delegated.some(x => sevenBit(x) && x.error === 'DER_MALFORMED')) noDelegate();
  if (selected.length === 1 && !delegated.some(x => x.verified)) return chosen(selected[0]).response;
  const verified = delegated.filter(x => x.error && (x.verified || !signerError(x.error)));
  if (selected.length <= (responderCrl ? 1 : 0) && verified.length === 1)
    throw new DerError(OCSP_CODES[chosen(verified[0]).error] ?? verified[0].error);
  // Certificates of one delegate key that the responder CRL shows revoked or held for the key fail alike (section P1.2.7). Only a
  // responder CRL gives these codes, and only after the response verifies under the certificate, so they are of one key.
  if (!selected.length && verified.length > 1 && verified.every(x => x.error === verified[0].error &&
      ['RESPONDER_REVOKED', 'RESPONDER_HELD'].includes(x.error))) {
    verified.forEach(chosen);
    throw new DerError(verified[0].error);
  }
  // A delegate the reference cannot interpret (RFC 5280 section 4.2) makes the response
  // unsupported rather than unauthorized.
  const critical = delegated.filter(x => x.error === 'RESPONDER_CRITICAL_EXTENSION_UNSUPPORTED');
  if (!selected.length && critical.length === 1) throw new DerError(chosen(critical[0]).error);
  noDelegate();
}

// Section 4.3 with an OCSP response. The SingleResponse thisUpdate is the time the status is
// known correct and takes the place of the CRL thisUpdate; it may not follow producedAt. The
// response exists only from producedAt, so the receipt and knownAt steps use producedAt.
function ocspObservation({responseDer, requestDer, coveredDer, tsaDer, issuerDer, ocspDer,
  timestampPolicy, sourcePolicy, admittedReceipt, knownAt, ocspSignerDer, responderCrlDer, responderKeyCertificates = []}, hold) {
  const ocspSha256 = digest(ocspDer);
  const timestamp = assessRawTimestampHeld({responseDer, requestDer, coveredDer,
    tsaDer, issuerDer, policy: timestampPolicy}, hold);
  const base = {timestampSha256: timestamp.recordSha256, ocspSha256, knownAt};
  if (timestamp.decision !== 'SIGNED_CLAIM')
    return result(timestamp.decision, timestamp.reasons[0], base);
  const token = {tsaSha256: timestamp.tsaSha256,
    genTimeMicros: timestamp.genTimeMicros,
    claimedUpperBoundMicros: timestamp.claimedUpperBoundMicros, accuracySource: timestamp.accuracySource};
  if (sourcePolicy.issuerSha256 !== timestamp.issuerSha256)
    return result('INDETERMINATE', 'TSA_CRL_ISSUER_NOT_ADMITTED', {...base, ...token});
  let response, noRevocation = false;
  try {
    const target = certificate(tsaDer);
    noRevocation = noRevocationAvailable(target, 'TSA');
    if (noRevocation?.form) hold.form ??= noRevocation.form;
    const issuer = certificate(issuerDer);
    const slhDsaCa = timestampPolicy.admitSlhDsa === true ? issuer : null;
    if (!target.issuer.equals(issuer.subject) ||
        !x509Verified('tsa-certificate', target, issuer, {admitSlhDsa: slhDsaCa !== null}))
      throw new DerError('TSA_CRL_ISSUER_MISMATCH');
    if (responderCrlDer !== undefined && digest(responderCrlDer) !== sourcePolicy.responderCrlSha256)
      throw new DerError('RESPONDER_CRL_NOT_ADMITTED');
    const ocspSigner = ocspSignerDer === undefined ? null
      : admitOcspSigner(certificate(ocspSignerDer), issuer, sourcePolicy.ocspSignerSha256);
    response = selectOcsp(ocspDer, target, issuer, ocspSigner, ocspSignerDer, slhDsaCa,
      slhDsaRollover(slhDsaCa, issuer, ocspSigner), responderCrlDer === undefined ? null
        : {der: responderCrlDer, distributionPoint: sourcePolicy.responderCrlDistributionPoint, knownAt,
          keyCertificates: responderKeyCertificates}, hold);
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const decision = ['RESPONDER_HELD', 'RESPONDER_NO_REVOCATION_AVAILABLE', 'TSA_CRL_NOT_YET_KNOWN'].includes(error.code) ? 'INDETERMINATE'
      : error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED';
    return result(decision, error.code, {...base, ...token});
  }
  const reason = !response.conflictingReasons ? response.reason : response.conflictingReasons.includes(1) ? 1 : undefined;
  const observed = {...base, ...token, sourceId: sourcePolicy.sourceId,
    ocspProducedAt: response.producedAt, ocspThisUpdate: response.thisUpdate,
    ocspNextUpdate: response.nextUpdate, ocspStatus: response.status,
    revocationTime: response.revocationTime, reasonCode: reason ?? null,
    invalidityDate: response.invalidityDate, targetSerial: response.targetSerial};
  if (response.thisUpdate > response.producedAt)
    return result('REJECTED', 'TSA_OCSP_THIS_UPDATE_AFTER_PRODUCED', observed);
  if (response.status === 'REVOKED' && response.revocationTime > response.thisUpdate)
    return result('REJECTED', 'TSA_OCSP_REVOCATION_AFTER_THIS_UPDATE', observed);
  if (!admittedReceipt)
    return result('INDETERMINATE', 'TSA_CRL_RECEIPT_MISSING', observed);
  if (admittedReceipt.recordSha256 !== ocspSha256)
    return result('REJECTED', 'TSA_CRL_RECEIPT_RECORD_MISMATCH', observed);
  if (admittedReceipt.sourceId !== sourcePolicy.sourceId)
    return result('INDETERMINATE', 'TSA_CRL_SOURCE_NOT_ADMITTED', observed);
  if (admittedReceipt.observedAt < response.producedAt)
    return result('REJECTED', 'TSA_CRL_RECEIPT_BEFORE_RECORD', observed);
  if (admittedReceipt.observedAt > knownAt || response.producedAt > knownAt)
    return result('INDETERMINATE', 'TSA_CRL_NOT_YET_KNOWN', observed);
  if (response.status === 'GOOD')
    return result('INDETERMINATE', noRevocation ? 'TSA_NO_REVOCATION_AVAILABLE' : 'TSA_CRL_NO_TARGET_REVOCATION', observed);
  if (response.status === 'UNKNOWN')
    return result('INDETERMINATE', 'TSA_OCSP_STATUS_UNKNOWN', observed);
  // Two different reasons contradict each other; keyCompromise in either place is judged as keyCompromise.
  if (reason === undefined)
    return result('REJECTED', 'OCSP_REASON_CONFLICT', observed);
  if (reason === null)
    return result('REJECTED', 'TSA_CRL_REASON_MISSING', observed);
  if (reason === 1)
    return result('REJECTED', 'TSA_KEY_COMPROMISE', observed);
  // A hold is a suspension with no terminal meaning, not a revocation (RFC 3161 section 4).
  if (reason === 6)
    return result('INDETERMINATE', 'TSA_CRL_CERTIFICATE_ON_HOLD', {...observed, holdTime: response.revocationTime});
  if (![0, 3, 4, 5].includes(reason))
    return result('UNSUPPORTED', 'TSA_CRL_REASON_UNSUPPORTED', observed);
  const revocationMicros = BigInt(response.revocationTime) * 1_000_000n;
  if (BigInt(timestamp.genTimeMicros) >= revocationMicros)
    return result('REJECTED', 'TSA_TOKEN_NOT_BEFORE_REVOCATION', observed);
  if (BigInt(timestamp.claimedUpperBoundMicros) >= revocationMicros)
    return result('INDETERMINATE', 'TSA_TOKEN_INTERVAL_OVERLAPS_REVOCATION', observed);
  if (response.invalidityDate !== null &&
      BigInt(timestamp.claimedUpperBoundMicros) >= BigInt(response.invalidityDate) * 1_000_000n)
    return result('INDETERMINATE', 'TSA_TOKEN_AFTER_SIGNED_INVALIDITY', observed);
  // The responder writes producedAt itself. Only the receipt shows that the response existed before its key was revoked
  // or lost.
  if (mayBeBackdated(response.later, admittedReceipt))
    return result('INDETERMINATE', 'RESPONDER_REVOKED_AFTER_RESPONSE', {...observed, responderRevokedAt: response.later.revokedAt});
  return result('BOUNDED_PRE_REVOCATION_CLAIM', null, observed);
}
