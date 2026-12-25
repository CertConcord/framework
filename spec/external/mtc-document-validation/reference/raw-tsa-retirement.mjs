import {certificate, classicalEntry, digest, noRevocationAvailable, OID, slhDsaForbiddenUsage, slhDsaKeySet, x509Verified}
  from './cert-der.mjs';
import {parseCrl, combineBaseAndDelta, freshestUris, admitCrlSigner, crlReadKey, assertRolloverOrder, assertSameCrlIssuer} from './crl-der.mjs';
import {carriedDelegates, parseOcsp, ocspSignedBy, admitOcspSigner, assertOcspSigningUsage} from './ocsp-der.mjs';
import {DerError, bitString, one} from './der.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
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

function assessRawTsaRetirement_unchecked(input) {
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
    deltaDistributionPoint: sp.deltaDistributionPoint, crlSignerSha256: sp.crlSignerSha256, ocspSignerSha256: sp.ocspSignerSha256};
  // crlSignerDer: the certificate of the issuer's new key after a rollover, admitted by
  // sourcePolicy.crlSignerSha256 under the new-key signer rules.
  const crlSignerDer = input.crlSignerDer === undefined ? undefined
    : snapshotMtcBuffer(input.crlSignerDer, 'TSA_RETIREMENT_INPUT');
  // ocspSignerDer: likewise for an OCSP source, admitted by sourcePolicy.ocspSignerSha256 under the
  // new-key signer rules for OCSP.
  const ocspSignerDer = input.ocspSignerDer === undefined ? undefined
    : snapshotMtcBuffer(input.ocspSignerDer, 'TSA_RETIREMENT_INPUT');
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
      (deltaReceipt && (!hash(deltaReceipt.recordSha256) || typeof deltaReceipt.sourceId !== 'string' ||
        !deltaReceipt.sourceId || !time(deltaReceipt.observedAt))) ||
      (admittedReceipt && (!hash(admittedReceipt.recordSha256) ||
        typeof admittedReceipt.sourceId !== 'string' ||
        !admittedReceipt.sourceId || !time(admittedReceipt.observedAt))))
    fail('TSA_RETIREMENT_INPUT');
  if (ocspDer) return ocspObservation({responseDer, requestDer, coveredDer, tsaDer, issuerDer, ocspDer,
    timestampPolicy, sourcePolicy, admittedReceipt, knownAt, ocspSignerDer});
  const crlSha256 = digest(crlDer);
  const timestamp = assessRawTimestamp({responseDer, requestDer, coveredDer,
    tsaDer, issuerDer, policy: timestampPolicy});
  const base = {timestampSha256: timestamp.recordSha256, crlSha256, knownAt};
  if (timestamp.decision !== 'SIGNED_CLAIM')
    return result(timestamp.decision, timestamp.reasons[0], base);
  const token = {tsaSha256: timestamp.tsaSha256,
    genTimeMicros: timestamp.genTimeMicros,
    claimedUpperBoundMicros: timestamp.claimedUpperBoundMicros, accuracySource: timestamp.accuracySource};
  if (sourcePolicy.issuerSha256 !== timestamp.issuerSha256)
    return result('INDETERMINATE', 'TSA_CRL_ISSUER_NOT_ADMITTED', {...base, ...token});
  let crl, freshest = null, baseThisUpdate = null, noRevocation = false;
  try {
    const target = certificate(tsaDer);
    noRevocation = noRevocationAvailable(target, 'TSA');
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
    if (deltaCrlDer !== undefined) {
      freshest = freshestUris(target);
      baseThisUpdate = crl.thisUpdate;
      const deltaKey = crlReadKey(deltaCrlDer, issuer, signer, path);
      assertRolloverOrder(baseKey, deltaKey, issuer, signer);
      const delta = parseCrl({recordDer: deltaCrlDer, target, issuer: deltaKey,
        allowNoDistributionPoint: true, mlDsaIssuer: true, allowDelta: true,
        slhDsaCa: slhDsaFor(deltaKey)});
      assertSameCrlIssuer(baseKey, deltaKey);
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
  if (crl.reason === null)
    return result('REJECTED', 'TSA_CRL_REASON_MISSING', observed);
  if (crl.reason === 1)
    return result('REJECTED', 'TSA_KEY_COMPROMISE', observed);
  // A hold is a suspension with no terminal meaning, not a revocation (RFC 3161 section 4).
  if (crl.reason === 6)
    return result('INDETERMINATE', 'TSA_CRL_CERTIFICATE_ON_HOLD', {...observed, holdTime: crl.revocationTime});
  if (![0, 3, 4, 5].includes(crl.reason))
    return result('UNSUPPORTED', 'TSA_CRL_REASON_UNSUPPORTED', observed);
  const revocationMicros = BigInt(crl.revocationTime) * 1_000_000n;
  if (BigInt(timestamp.genTimeMicros) >= revocationMicros)
    return result('REJECTED', 'TSA_TOKEN_NOT_BEFORE_REVOCATION', observed);
  if (BigInt(timestamp.claimedUpperBoundMicros) >= revocationMicros)
    return result('INDETERMINATE', 'TSA_TOKEN_INTERVAL_OVERLAPS_REVOCATION', observed);
  if (crl.invalidityDate !== null &&
      BigInt(timestamp.claimedUpperBoundMicros) >= BigInt(crl.invalidityDate) * 1_000_000n)
    return result('INDETERMINATE', 'TSA_TOKEN_AFTER_SIGNED_INVALIDITY', observed);
  // An upper-bound revokedGroups time cannot show the token preceded the revocation.
  if (crl.revocationTimeBound) return result('INDETERMINATE', 'CRL_REVOKED_GROUP_TIME_UNKNOWN', observed);
  return result('BOUNDED_PRE_REVOCATION_CLAIM', null, observed);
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
// slhDsaCa: the issuer object when the policy admits an SLH-DSA TSA CA key; parseOcsp applies it to that object only.
// slhDsaSigner: the admitted rollover signer when slhDsaRollover admits its SLH-DSA key, else null.
function selectOcsp(ocspDer, target, issuer, ocspSigner = null, ocspSignerDer = undefined, slhDsaCa = null,
  slhDsaSigner = null) {
  const attempt = (responderDer, direct = false) => {
    try {
      return {response: parseOcsp({recordDer: ocspDer, target, issuer, responderDer, mlDsaIssuer: true, slhDsaCa, slhDsaSigner,
        ...(ocspSigner && (direct || responderDer !== undefined) ? {ocspSigner} : {})})};
    } catch (error) {
      if (error instanceof DerError) return {error: error.code};
      throw error;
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
  const {outcomes: delegated, signers: selected} = carriedDelegates(ocspDer,
    der => caKey(der) ? {error: 'RESPONDER_CA_KEY'} : attempt(der), x => x.response);
  if (selected.length === 1) return selected[0].response;
  const verified = delegated.filter(x => x.error && !signerError(x.error));
  if (!selected.length && verified.length === 1)
    throw new DerError(OCSP_CODES[verified[0].error] ?? verified[0].error);
  // A delegate the reference cannot interpret (RFC 5280 section 4.2) makes the response
  // unsupported rather than unauthorized.
  const critical = delegated.filter(x => x.error === 'RESPONDER_CRITICAL_EXTENSION_UNSUPPORTED');
  if (!selected.length && critical.length === 1) throw new DerError(critical[0].error);
  throw new DerError('TSA_OCSP_RESPONDER');
}

// Section 4.3 with an OCSP response. The SingleResponse thisUpdate is the time the status is
// known correct and takes the place of the CRL thisUpdate; it may not follow producedAt. The
// response exists only from producedAt, so the receipt and knownAt steps use producedAt.
function ocspObservation({responseDer, requestDer, coveredDer, tsaDer, issuerDer, ocspDer,
  timestampPolicy, sourcePolicy, admittedReceipt, knownAt, ocspSignerDer}) {
  const ocspSha256 = digest(ocspDer);
  const timestamp = assessRawTimestamp({responseDer, requestDer, coveredDer,
    tsaDer, issuerDer, policy: timestampPolicy});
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
    const issuer = certificate(issuerDer);
    const slhDsaCa = timestampPolicy.admitSlhDsa === true ? issuer : null;
    if (!target.issuer.equals(issuer.subject) ||
        !x509Verified('tsa-certificate', target, issuer, {admitSlhDsa: slhDsaCa !== null}))
      throw new DerError('TSA_CRL_ISSUER_MISMATCH');
    const ocspSigner = ocspSignerDer === undefined ? null
      : admitOcspSigner(certificate(ocspSignerDer), issuer, sourcePolicy.ocspSignerSha256);
    response = selectOcsp(ocspDer, target, issuer, ocspSigner, ocspSignerDer, slhDsaCa,
      slhDsaRollover(slhDsaCa, issuer, ocspSigner));
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const decision = error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED';
    return result(decision, error.code, {...base, ...token});
  }
  const observed = {...base, ...token, sourceId: sourcePolicy.sourceId,
    ocspProducedAt: response.producedAt, ocspThisUpdate: response.thisUpdate,
    ocspNextUpdate: response.nextUpdate, ocspStatus: response.status,
    revocationTime: response.revocationTime, reasonCode: response.reason,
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
  if (response.reason === null)
    return result('REJECTED', 'TSA_CRL_REASON_MISSING', observed);
  if (response.reason === 1)
    return result('REJECTED', 'TSA_KEY_COMPROMISE', observed);
  // A hold is a suspension with no terminal meaning, not a revocation (RFC 3161 section 4).
  if (response.reason === 6)
    return result('INDETERMINATE', 'TSA_CRL_CERTIFICATE_ON_HOLD', {...observed, holdTime: response.revocationTime});
  if (![0, 3, 4, 5].includes(response.reason))
    return result('UNSUPPORTED', 'TSA_CRL_REASON_UNSUPPORTED', observed);
  const revocationMicros = BigInt(response.revocationTime) * 1_000_000n;
  if (BigInt(timestamp.genTimeMicros) >= revocationMicros)
    return result('REJECTED', 'TSA_TOKEN_NOT_BEFORE_REVOCATION', observed);
  if (BigInt(timestamp.claimedUpperBoundMicros) >= revocationMicros)
    return result('INDETERMINATE', 'TSA_TOKEN_INTERVAL_OVERLAPS_REVOCATION', observed);
  if (response.invalidityDate !== null &&
      BigInt(timestamp.claimedUpperBoundMicros) >= BigInt(response.invalidityDate) * 1_000_000n)
    return result('INDETERMINATE', 'TSA_TOKEN_AFTER_SIGNED_INVALIDITY', observed);
  return result('BOUNDED_PRE_REVOCATION_CLAIM', null, observed);
}
