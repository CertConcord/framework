import {certificate, admittedIssuer, admittedMtcIssuer, digest, noRevocationAvailable, outerSignatureAlgorithm, rejectUnprocessedCritical, basicConstraintsCa, x509Verified, classicalEntry, CLASSICAL_ALGORITHM_UNSUPPORTED} from './cert-der.mjs';
import {DerError} from './der.mjs';
import {sameDirectoryName} from './pinned-constraints.mjs';
import {parseOcsp, admitOcspSigner, assertOcspSigningUsage, ocspCoversExpired} from './ocsp-der.mjs';
import {parseCrl, combineBaseAndDelta, freshestUris, admitCrlSigner, crlReadKey, assertRolloverOrder, assertSameCrlIssuer,
  ALL_REASON_FLAGS, distributionReasons, crlCoversExpired} from './crl-der.mjs';
import {MTC_ISSUANCE_OPEN, admittedPolicy, assessRawMtcIssuance, mtcCaName, mtcProofForm} from './raw-mtc-issuance.mjs';
import {assessMtcSignerIssuance, assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {assessRawMtcLdpResponse, MAX_MTC_LDP_RESPONSE_BYTES} from './raw-mtc-ldp.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';

const time = value => Number.isSafeInteger(value) && value >= 0;
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const name = value => typeof value === 'string' && value.length > 0;
const fail = code => { const error = new Error(code); error.code = code; throw error; };
const decision = (status, reason, observation = {}) => ({decision: status,
  reasons: reason ? [reason] : [], ...observation});

// Admitted policy, issuer and receipt are caller-supplied trust inputs. This
// function verifies their binding to original DER, never their provenance or
// the completeness of all status changes through knownAt.
// negativeEvidence (section 6.2 conflict records only): the parsers read the record as a
// revocation statement, without the rules that protect only a positive conclusion
// (distribution-point scope, partitions, duplicates, nextUpdate, an unmatched nonce).
// deltaDer: a delta CRL for the base recordDer, from the target's freshestCRL URI that
// policy.deltaDistributionPoint admits, with its own admittedDeltaReceipt.
function assessStatus({kind, recordDer, targetDer, issuerDer, responderDer,
  requestDer, stateAt, knownAt, policy, admittedReceipt, deltaDer, admittedDeltaReceipt, crlIssuerDer, responderCrlDer, crlSignerDer, ocspSignerDer, crlIssuerSignerDer,
  reasonCrlDers, admittedReasonReceipts}, admitTarget, directMtcCa, negativeEvidence = false) {
  if (!['OCSP', 'CRL'].includes(kind) || ![recordDer, targetDer, issuerDer].every(Buffer.isBuffer) ||
      (responderDer !== undefined && !Buffer.isBuffer(responderDer)) ||
      (requestDer !== undefined && !Buffer.isBuffer(requestDer)) ||
      (crlIssuerDer !== undefined && (!Buffer.isBuffer(crlIssuerDer) || kind !== 'CRL' || !hash(policy?.crlIssuerSha256))) ||
      (ocspSignerDer !== undefined && (!Buffer.isBuffer(ocspSignerDer) || kind !== 'OCSP' || !hash(policy?.ocspSignerSha256))) ||
      (crlSignerDer !== undefined && (!Buffer.isBuffer(crlSignerDer) || kind !== 'CRL' || !hash(policy?.crlSignerSha256))) ||
      (reasonCrlDers !== undefined && (!Array.isArray(reasonCrlDers) || !reasonCrlDers.length || !reasonCrlDers.every(Buffer.isBuffer) ||
        kind !== 'CRL' || negativeEvidence || (admittedReasonReceipts !== undefined && (!Array.isArray(admittedReasonReceipts) ||
        admittedReasonReceipts.length !== reasonCrlDers.length)))) ||
      (crlIssuerSignerDer !== undefined && (!Buffer.isBuffer(crlIssuerSignerDer) || kind !== 'CRL' || crlIssuerDer === undefined ||
        !hash(policy?.crlIssuerSignerSha256))) ||
      (responderCrlDer !== undefined && (!Buffer.isBuffer(responderCrlDer) || kind !== 'OCSP' || responderDer === undefined ||
        !hash(policy?.responderCrlSha256) || !name(policy?.responderCrlDistributionPoint))) ||
      (deltaDer !== undefined && (!Buffer.isBuffer(deltaDer) || kind !== 'CRL' || negativeEvidence ||
        (policy?.deltaDistributionPoint !== undefined && !name(policy.deltaDistributionPoint)))) ||
      !time(stateAt) || !time(knownAt) || knownAt < stateAt ||
      !policy || !hash(policy.issuerSha256) || !name(policy.sourceId) ||
      (kind === 'CRL' && !name(policy.crlDistributionPoint)) ||
      !['use-invalidity-date', 'revocation-time-only'].includes(policy.compromiseMode))
    fail('RAW_STATUS_INPUT');

  const recordSha256 = digest(recordDer);
  let observation, baseThisUpdate = null, reasonParts = [], targetNotAfter = null, targetSerial = null, targetIssuerName = null;
  let noRevocation = false, freshestRequired = false;
  try {
    const target = certificate(targetDer);
    noRevocation = noRevocationAvailable(target, 'TARGET');
    // A critical freshestCRL: the certificate is not used "without first retrieving and checking the freshest CRL"
    // (X.509 (10/2019) section 9.6.2.6), so only a base CRL with its delta can show it is not revoked; an OCSP response
    // is not that CRL.
    freshestRequired = target.extensions.get('2.5.29.46')?.critical === true && (kind === 'OCSP' || deltaDer === undefined);
    targetNotAfter = target.validUntil;
    const issuer = certificate(issuerDer);
    targetSerial = BigInt('0x' + target.serial);
    targetIssuerName = issuer.subject;
    const admission = admitTarget(target, issuer, policy, stateAt, kind);
    // An indirect CRL issuer for an ordinary target (RFC 5280 sections 5.2.5 and 6.3.3).
    // Its certificate is admitted by crlIssuerSha256 and is issued one level below the target's issuer;
    // its own status is not checked, as that admission is the premise that covers it.
    let crlIssuer = null;
    if (crlIssuerDer !== undefined) {
      if ((directMtcCa && admission?.mtcCrlIssuer !== true) || negativeEvidence)
        throw new DerError('CRL_INDIRECT_UNSUPPORTED');
      crlIssuer = certificate(crlIssuerDer);
      if (crlIssuer.sha256 !== policy.crlIssuerSha256) throw new DerError('CRL_ISSUER_NOT_ADMITTED');
      // Its key signs the CRL, which reads keyUsage (cRLSign); basicConstraints is read here and its cA decides nothing for a
      // key that only signs CRLs. Any other critical extension is unsupported (section 2.2), for an ordinary issuer and an
      // MTC delegate in the CRL-issuer role alike.
      rejectUnprocessedCritical(crlIssuer, ['2.5.29.19', '2.5.29.15'], 'CRL_ISSUER_CRITICAL_EXTENSION_UNSUPPORTED');
      basicConstraintsCa(crlIssuer);
      // A CRL issuer's certificate never carries noRevAvail (RFC 9608 section 3).
      if (crlIssuer.extensions.has('2.5.29.56')) throw new DerError('CRL_ISSUER_NO_REVOCATION_CONFLICT');
      // An ordinary target's CRL issuer is issued one level below its issuer; an MTC target's was proven
      // as a delegate of the CA above.
      if (!directMtcCa) {
        let signed = false;
        try { signed = x509Verified('crl-issuer-certificate', crlIssuer, issuer); }
        catch (error) { if (error?.code === CLASSICAL_ALGORITHM_UNSUPPORTED) throw error; signed = false; }
        if (!crlIssuer.issuer.equals(issuer.subject) || !signed) throw new DerError('CRL_ISSUER_NOT_AUTHORIZED');
      }
    }
    // A complete CRL signed by the CA's new key after a key rollover (RFC 5280 sections 5.1.2.3 and
    // 6.3.3(f)): the signer certificate is admitted by crlSignerSha256, names the target's issuer under the RFC 4518
    // comparison, holds another key, and is used in place of the target's issuer to verify the CRL.
    let crlSigner = null;
    if (crlSignerDer !== undefined) {
      if (directMtcCa || crlIssuerDer !== undefined || negativeEvidence) throw new DerError('CRL_SIGNER_UNSUPPORTED');
      crlSigner = admitCrlSigner(certificate(crlSignerDer), issuer, policy.crlSignerSha256);
    }
    // Each CRL, base and delta, is read under the old key when that key's signature verifies and otherwise under the
    // new one; a CRL read under the new key that names its key by authorityKeyIdentifier must name the
    // signer's (subjectKeyIdentifier), so a CRL of one key is never read as the other's.
    // An indirect CRL issuer's new key after its own rollover: crlIssuerSignerDer, admitted by
    // crlIssuerSignerSha256 under the new-key signer rules applied to that issuer (its name, another key); the issuer's own
    // one-level authorization is unchanged, and admission is the premise for the link to its old key.
    let crlIssuerSigner = null;
    if (crlIssuerSignerDer !== undefined) {
      // For an MTC target the new key was proven as a delegate of the CA in the CRL-issuer role.
      if ((directMtcCa && admission?.mtcCrlIssuerSigner !== true) || negativeEvidence) throw new DerError('CRL_SIGNER_UNSUPPORTED');
      crlIssuerSigner = admitCrlSigner(certificate(crlIssuerSignerDer), crlIssuer, policy.crlIssuerSignerSha256, 'CRL_ISSUER_SIGNER');
    }
    const crlKey = der => crlIssuer ? crlReadKey(der, crlIssuer, crlIssuerSigner, {directMtcCa}) : crlReadKey(der, issuer, crlSigner, {directMtcCa});
    const baseKey = kind === 'CRL' && !negativeEvidence ? crlKey(recordDer) : issuer;
    // Reason partitions are read for ordinary direct targets only.
    const reasonsPath = kind === 'CRL' && !negativeEvidence && !directMtcCa && !crlIssuer;
    if (reasonCrlDers !== undefined && (!reasonsPath || deltaDer !== undefined)) throw new DerError('CRL_PARTITION_UNSUPPORTED');
    // An OCSP response the CA signs directly with its new key after a key rollover: the signer
    // certificate is admitted by ocspSignerSha256, names the target's issuer under the RFC 4518 comparison, holds
    // another key and allows digitalSignature; the CertID still names the target's issuer and its key.
    let ocspSigner = null;
    if (ocspSignerDer !== undefined) {
      if (directMtcCa || negativeEvidence) throw new DerError('OCSP_SIGNER_UNSUPPORTED');
      ocspSigner = admitOcspSigner(certificate(ocspSignerDer), issuer, policy.ocspSignerSha256);
      if (responderDer === undefined) assertOcspSigningUsage(ocspSigner);
    }
    // The responder's own status through an admitted complete CA CRL.
    if (responderCrlDer !== undefined && digest(responderCrlDer) !== policy.responderCrlSha256)
      throw new DerError('RESPONDER_CRL_NOT_ADMITTED');
    observation = kind === 'OCSP'
      ? parseOcsp({recordDer, target, issuer, responderDer, requestDer, directMtcCa, negativeEvidence,
        mtcResponder: admission?.mtcResponder === true, ...(ocspSigner ? {ocspSigner} : {}),
        responderCrl: responderCrlDer === undefined ? null : {der: responderCrlDer,
          distributionPoint: policy.responderCrlDistributionPoint, compromiseMode: policy.compromiseMode}})
      : parseCrl({recordDer, target, issuer: crlIssuer ? issuer : baseKey, directMtcCa, ...(crlIssuer ? {crlIssuer: baseKey} : {}),
        ...(reasonsPath ? {pointReasons: true} : {}), ...(negativeEvidence
        ? {negativeEvidence, allowNoDistributionPoint: true, ignoreTargetDistributionPoint: true} : {})});
    if (negativeEvidence) observation = earliestRevocation(observation, policy.compromiseMode);
    // The admitted URI must be one the certificate lists, mirrors included; it is the one reported.
    if (kind === 'CRL' && !negativeEvidence) {
      if (!observation.distributionPoints.includes(policy.crlDistributionPoint) ||
          (observation.partitionDistributionPoints && !observation.partitionDistributionPoints.includes(policy.crlDistributionPoint)))
        throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
      observation = {...observation, distributionPoint: policy.crlDistributionPoint};
      if (deltaDer !== undefined) {
        const deltaKey = crlKey(deltaDer);
        // A rollover does not go backwards: an old-key delta would let the retired key extend a new-key base.
        // For an indirect CRL issuer the old and new keys are that issuer's, and both CRLs follow the
        // indirect CRL rules.
        const [oldKey, newKey] = crlIssuer ? [crlIssuer, crlIssuerSigner] : [issuer, crlSigner];
        assertRolloverOrder(baseKey, deltaKey, oldKey, newKey);
        const delta = parseCrl({recordDer: deltaDer, target, issuer: crlIssuer ? issuer : deltaKey, directMtcCa, allowDelta: true,
          ...(crlIssuer ? {crlIssuer: deltaKey} : {})});
        // One CRL issuer (RFC 5280 section 5.2.4): each issuer field equals its key's certificate subject, and the two
        // are compared under the RFC 4518 rule.
        assertSameCrlIssuer(baseKey, deltaKey);
        baseThisUpdate = observation.thisUpdate;
        const combined = combineBaseAndDelta(observation, delta, newKey ? [oldKey.sha256, newKey.sha256] : []);
        // The pair is checked first; the delta then needs an admitted freshestCRL URI of the target.
        if (!freshestUris(target, crlIssuer?.subject ?? null).includes(policy.deltaDistributionPoint))
          throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
        observation = {...combined, distributionPoint: policy.crlDistributionPoint,
          deltaDistributionPoint: policy.deltaDistributionPoint};
      }
      // RFC 5280 section 6.3.3: further CRLs of the same issuer and point, each limited to some reasons; a
      // listing in any of them decides, and otherwise the union of their reasons, within the reasons the target's
      // distribution point admits the URI for, must cover every reason. Their window is the intersection.
      if (reasonCrlDers !== undefined) {
        reasonParts = reasonCrlDers.map(der => {
          const part = parseCrl({recordDer: der, target, issuer: crlKey(der), directMtcCa, pointReasons: true});
          if (!part.distributionPoints.includes(policy.crlDistributionPoint) ||
              (part.partitionDistributionPoints && !part.partitionDistributionPoints.includes(policy.crlDistributionPoint)))
            throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
          return part;
        });
        if ([observation, ...reasonParts].some(o => o.toBeRevoked?.length)) throw new DerError('CRL_TO_BE_REVOKED_UNSUPPORTED');
        if ([observation, ...reasonParts].some(o => o.revokedGroups?.length)) throw new DerError('CRL_REVOKED_GROUPS_UNSUPPORTED');
        const all = [observation, ...reasonParts];
        const union = new Set(all.flatMap(o => o.reasonsMask ?? ALL_REASON_FLAGS));
        const listed = all.find(o => o.status === 'REVOKED');
        baseThisUpdate = observation.thisUpdate;
        observation = {...(listed ?? observation), recordSha256: observation.recordSha256, distributionPoint: policy.crlDistributionPoint,
          distributionPoints: observation.distributionPoints, reasonCrlSha256s: reasonParts.map(p => p.recordSha256),
          reasonsMask: [...union].sort((a, b) => a - b),
          thisUpdate: Math.max(...all.map(o => o.thisUpdate)), nextUpdate: Math.min(...all.map(o => o.nextUpdate)),
          hasFutureRevocation: all.some(o => o.hasFutureRevocation)};
      }
      // A distribution point limited by reasons admits its URI for those reasons only.
      if (reasonsPath) {
        const pointMask = distributionReasons(target, policy.crlDistributionPoint);
        if (pointMask) observation = {...observation,
          reasonsMask: (observation.reasonsMask ?? ALL_REASON_FLAGS).filter(f => pointMask.includes(f))};
      }
    }
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    const unresolved = ['OCSP_TARGET_NOT_FOUND', 'OCSP_NONCE_REQUEST_MISSING',
      'OCSP_RESPONSE_UNAVAILABLE',
      'RESPONDER_REVOCATION_UNRESOLVED', 'RESPONDER_HELD', 'RESPONDER_NO_REVOCATION_AVAILABLE', 'CRL_TARGET_SCOPE_UNPROVEN',
      'CRL_DISTRIBUTION_NOT_ADMITTED'].includes(error.code);
    // A noRevAvail target names no distribution point, so no CRL is in scope for it.
    if (noRevocation && error.code === 'CRL_TARGET_SCOPE_UNPROVEN' && !negativeEvidence)
      return {kind, recordSha256, stateAt, knownAt, ...decision('INDETERMINATE', 'TARGET_NO_REVOCATION_AVAILABLE')};
    const unsupported = error.code.endsWith('_UNSUPPORTED') || error.code === 'DER_UNSUPPORTED';
    return {kind, recordSha256, stateAt, knownAt,
      ...decision(unresolved ? 'INDETERMINATE' : unsupported ? 'UNSUPPORTED' : 'REJECTED', error.code)};
  }
  let observed = {kind, stateAt, knownAt, ...observation};
  // A signed CRL cannot list any revocation processed after its issue date,
  // including an entry for a certificate other than the selected target.
  if (kind === 'CRL' && observation.hasFutureRevocation)
    return decision('REJECTED', 'CRL_REVOCATION_AFTER_ISSUE', observed);
  if (admittedReceipt === undefined || admittedReceipt === null)
    return decision('INDETERMINATE', 'RECEIPT_MISSING', observed);
  if (!hash(admittedReceipt.recordSha256) || !time(admittedReceipt.observedAt) ||
      !name(admittedReceipt.sourceId)) fail('RAW_STATUS_RECEIPT');
  if (admittedReceipt.recordSha256 !== recordSha256)
    return decision('REJECTED', 'RECEIPT_RECORD_MISMATCH', observed);
  if (admittedReceipt.sourceId !== policy.sourceId)
    return decision('INDETERMINATE', 'SOURCE_NOT_ADMITTED', observed);
  const recordIssuedAt = kind === 'OCSP' ? observation.producedAt : baseThisUpdate ?? observation.thisUpdate;
  if (admittedReceipt.observedAt < recordIssuedAt)
    return decision('REJECTED', 'RECEIPT_BEFORE_RECORD', observed);
  if (admittedReceipt.observedAt > knownAt)
    return decision('INDETERMINATE', 'RECORD_NOT_YET_KNOWN', observed);
  if (kind === 'OCSP' && observation.producedAt > knownAt)
    return decision('INDETERMINATE', 'RESPONSE_AFTER_KNOWLEDGE_CUTOFF', observed);
  // The delta's own receipt, under the same rules as the base's.
  if (deltaDer !== undefined) {
    if (admittedDeltaReceipt === undefined || admittedDeltaReceipt === null)
      return decision('INDETERMINATE', 'RECEIPT_MISSING', observed);
    if (!hash(admittedDeltaReceipt.recordSha256) || !time(admittedDeltaReceipt.observedAt) ||
        !name(admittedDeltaReceipt.sourceId)) fail('RAW_STATUS_RECEIPT');
    if (admittedDeltaReceipt.recordSha256 !== observation.deltaSha256)
      return decision('REJECTED', 'RECEIPT_RECORD_MISMATCH', observed);
    if (admittedDeltaReceipt.sourceId !== policy.sourceId)
      return decision('INDETERMINATE', 'SOURCE_NOT_ADMITTED', observed);
    if (admittedDeltaReceipt.observedAt < observation.thisUpdate)
      return decision('REJECTED', 'RECEIPT_BEFORE_RECORD', observed);
    if (admittedDeltaReceipt.observedAt > knownAt)
      return decision('INDETERMINATE', 'RECORD_NOT_YET_KNOWN', observed);
  }
  // Each reason partition's own receipt, under the same rules.
  for (let i = 0; i < reasonParts.length; i++) {
    const receipt = admittedReasonReceipts?.[i];
    if (receipt === undefined || receipt === null) return decision('INDETERMINATE', 'RECEIPT_MISSING', observed);
    if (!hash(receipt.recordSha256) || !time(receipt.observedAt) || !name(receipt.sourceId)) fail('RAW_STATUS_RECEIPT');
    if (receipt.recordSha256 !== reasonParts[i].recordSha256) return decision('REJECTED', 'RECEIPT_RECORD_MISMATCH', observed);
    if (receipt.sourceId !== policy.sourceId) return decision('INDETERMINATE', 'SOURCE_NOT_ADMITTED', observed);
    if (receipt.observedAt < reasonParts[i].thisUpdate) return decision('REJECTED', 'RECEIPT_BEFORE_RECORD', observed);
    if (receipt.observedAt > knownAt) return decision('INDETERMINATE', 'RECORD_NOT_YET_KNOWN', observed);
  }

  // toBeRevoked: a group in force at the state time (R <= stateAt <= nextUpdate) that names the target
  // revokes it at R; one this reference cannot evaluate (a name subtree, or an issuer that is not a directoryName) blocks
  // any conclusion other than a listing; before R a group is a notice only. Negative evidence reads it in parseCrl.
  if (kind === 'CRL' && !negativeEvidence && observation.status !== 'REVOKED' && observation.toBeRevoked?.length) {
    const inForce = observation.toBeRevoked.filter(g => g.time <= stateAt && (observation.nextUpdate === null || stateAt <= observation.nextUpdate));
    if (inForce.some(g => g.subtree || g.issuer === 'other')) return decision('UNSUPPORTED', 'CRL_TO_BE_REVOKED_UNSUPPORTED', observed);
    const hit = inForce.find(g => (g.issuer === null || sameDirectoryName(g.issuer, targetIssuerName, 'CRL_ISSUER_NAME_FORM_UNSUPPORTED')) &&
      (g.serials ? g.serials.includes(targetSerial) : g.start <= targetSerial && targetSerial <= g.end));
    if (hit) {
      observation = {...observation, status: 'REVOKED', revocationTime: hit.time, reason: hit.reason, invalidityDate: null};
      observed = {...observed, status: 'REVOKED', revocationTime: hit.time, reason: hit.reason, invalidityDate: null};
    }
  }
  if (observation.status === 'REVOKED') {
    const effective = policy.compromiseMode === 'use-invalidity-date' &&
      observation.invalidityDate !== null
      ? Math.min(observation.revocationTime, observation.invalidityDate)
      : observation.revocationTime;
    // certificateHold (RFC 5280 section 5.3.1) suspends the certificate and may be released.
    if (observation.reason === 6 && stateAt >= effective)
      return decision('INDETERMINATE', kind === 'OCSP' ? 'OCSP_CERTIFICATE_ON_HOLD' : 'CRL_CERTIFICATE_ON_HOLD',
        {...observed, holdTime: effective});
    // A revokedGroups time without invalidityDate is an upper bound: it cannot show the state time before it.
    if (observation.revocationTimeBound && stateAt < effective)
      return decision('INDETERMINATE', 'CRL_REVOKED_GROUP_TIME_UNKNOWN', observed);
    return stateAt >= effective
      ? decision('REVOKED', null, {...observed, effectiveRevocationAt: effective})
      : decision('INDETERMINATE', 'REVOCATION_AFTER_STATE_TIME', observed);
  }
  // A record issued after the target's notAfter speaks for it only when it keeps expired certificates from a time at or
  // before that notAfter: expiredCertsOnCRL for a CRL, archiveCutoff for OCSP, on the ordinary
  // and MTC paths alike.
  if (kind === 'CRL' && !negativeEvidence && !crlCoversExpired(observation, targetNotAfter))
    return decision('INDETERMINATE', 'CRL_TARGET_EXPIRED_BEFORE_CRL', observed);
  if (kind === 'OCSP' && !negativeEvidence && !ocspCoversExpired(observation, targetNotAfter))
    return decision('INDETERMINATE', 'OCSP_TARGET_EXPIRED_BEFORE_RESPONSE', observed);
  // A listed entry decides whatever its reason (RFC 5280 section 6.3.3); the absence of one shows no revocation only
  // when the reasons covered reach every reason (interim_reasons_mask).
  if (kind === 'CRL' && observation.reasonsMask && !ALL_REASON_FLAGS.every(f => observation.reasonsMask.includes(f)))
    return decision('INDETERMINATE', 'CRL_REASONS_NOT_COVERED', observed);
  if (observation.nextUpdate === null || stateAt < observation.thisUpdate ||
      stateAt > observation.nextUpdate)
    return decision('INDETERMINATE', 'STATUS_INTERVAL_NOT_COVERED', observed);
  if (observation.status === 'UNKNOWN') return decision('UNKNOWN', null, observed);
  // A record cannot show that a noRevAvail target is not revoked; a listed revocation still decides.
  if (noRevocation && !negativeEvidence) return decision('INDETERMINATE', 'TARGET_NO_REVOCATION_AVAILABLE', observed);
  if (freshestRequired && !negativeEvidence) return decision('INDETERMINATE', 'CRL_FRESHEST_REQUIRED', observed);
  return decision('GOOD', null, observed);
}

// Under negative evidence a record may name the target more than once; the entry with the
// earliest effective revocation under the policy's compromiseMode (revocation time, or the
// earlier invalidityDate) stands for it, so a later entry's compromise is never lost. An OCSP
// SingleResponse counts only if its revocation is not after its own thisUpdate.
function earliestRevocation(observation, mode) {
  const effective = x => mode === 'use-invalidity-date' && x.invalidityDate !== null
    ? Math.min(x.revocationTime, x.invalidityDate) : x.revocationTime;
  const revoked = (observation.targetEntries ?? observation.targetResponses ?? [])
    .filter(x => (x.status ?? 'REVOKED') === 'REVOKED' && (x.thisUpdate === undefined || x.revocationTime <= x.thisUpdate))
    .sort((a, b) => effective(a) - effective(b));
  return revoked.length ? {...observation, status: 'REVOKED', revocationTime: revoked[0].revocationTime,
    reason: revoked[0].reason, invalidityDate: revoked[0].invalidityDate,
    revocationTimeBound: revoked.some(x => x.timeBound === true)} : observation;
}

function assessRawStatus_unchecked(input) {
  return assessStatus(input, (target, issuer, policy, stateAt) =>
    admittedIssuer(target, issuer, policy.issuerSha256, stateAt), false);
}

function captureMtcPolicy(value) {
  if (!value || !Array.isArray(value.cosigners) ||
      !Array.isArray(value.requiredRoles) || !Array.isArray(value.revokedRanges))
    fail('MTC_POLICY');
  const cosigners = [];
  for (let i = 0, n = value.cosigners.length; i < n; i++) {
    const x = value.cosigners[i];
    cosigners.push(x && {idHex: x.idHex, role: x.role,
      publicKeySpkiBase64: x.publicKeySpkiBase64, operatorId: x.operatorId,
      keyNotBefore: x.keyNotBefore, keyNotAfter: x.keyNotAfter, compromisedAt: x.compromisedAt});
  }
  const requiredRoles = [];
  for (let i = 0, n = value.requiredRoles.length; i < n; i++)
    requiredRoles.push(value.requiredRoles[i]);
  const revokedRanges = [];
  for (let i = 0, n = value.revokedRanges.length; i < n; i++) {
    const x = value.revokedRanges[i];
    revokedRanges.push(x && {start: x.start, end: x.end});
  }
  const mtcRevision = value.mtcRevision;
  const representation = value.representation;
  return {mtcRevision, logHash: value.logHash,
    representation, minSerial: value.minSerial,
    maxSerial: value.maxSerial, caIdHex: value.caIdHex,
    cosigners, requiredRoles, revokedRanges,
    independentThreshold: value.independentThreshold, failureBound: value.failureBound,
    keyStateTime: value.keyStateTime,
    cosignatureTimeEvidence: Array.isArray(value.cosignatureTimeEvidence)
      ? Array.from(value.cosignatureTimeEvidence, x => x && {signatureHash: x.signatureHash, upperBound: x.upperBound})
      : value.cosignatureTimeEvidence,
    ...(mtcRevision === '09' && representation === 'relative'
      ? {landmarkPublicationFormat: value.landmarkPublicationFormat} : {})};
}

// The direct MTC status path checks the original certificate's MTCProof before
// consulting OCSP/CRL. Trust in the CA representation and receipt is supplied
// independently; no certificate path or complete history is inferred here.
// A landmark-relative target (relative: the section 3.5 inputs) has its issuance proven under
// section 3.5; the CA name, representation key and serial space then come from that
// relative policy, and the status record is still signed by the CA's X.509 representation.
const MTC_PROOF_ALGORITHM = Buffer.from('300a06082b06010505070643', 'hex');

// Section 3.2 delegated MTC signers, a delegated OCSP responder or an indirect CRL issuer. The certificate is an
// MTC certificate of the same CA in either form, independent of the target's form since a CA may issue both,
// proven by the input for its form (a standalone policy, or section 3.5 relative inputs), with a key distinct
// from every admitted cosigner key (MTC -08 section 5.4: role.cosignerKey). A form without a supplied input is
// role.unsupported; an input that does not prove the certificate fails with the issuance reason. A
// conventionally signed certificate whose signature verifies under an admitted cosigner key is evidence that
// the CA broke section 5.4 (MTC_STATUS_DELEGATION_DIRECT_SIGNATURE); any other is role.unsupported. Only the
// role checks differ: EKU and nocheck for a responder (cert-der.mjs), cRLSign for a CRL issuer (crl-der.mjs).
const RESPONDER_ROLE = {unsupported: 'OCSP_RESPONDER_CERT_UNSUPPORTED', cosignerKey: 'MTC_STATUS_RESPONDER_COSIGNER_KEY'};
const CRL_ISSUER_ROLE = {unsupported: 'CRL_INDIRECT_UNSUPPORTED', cosignerKey: 'MTC_STATUS_CRL_ISSUER_COSIGNER_KEY'};
function admitMtcDelegate(der, proofs, admitted, role) {
  const delegate = certificate(der);
  // A key outside its validity period is still a cosigner key; a member without a key has none to compare.
  const cosignerKeys = [...admitted.cosigners.values()].map(x => x.key).filter(Boolean);
  if (!outerSignatureAlgorithm(der).equals(MTC_PROOF_ALGORITHM)) {
    const direct = cosignerKeys.some(k => { try { return delegate.x509.verify(k); } catch { return false; } });
    throw new DerError(direct ? 'MTC_STATUS_DELEGATION_DIRECT_SIGNATURE' : role.unsupported);
  }
  const form = mtcProofForm(der);
  const proof = form === 'standalone' ? proofs.mtcPolicy : form === 'relative' ? proofs.relative : undefined;
  if (proof === undefined) throw new DerError(role.unsupported);
  const issuance = assessMtcSignerIssuance({certificateDer: der,
    ...(form === 'standalone' ? {mtcPolicy: proof} : {relative: proof})});
  const unavailable = MTC_ISSUANCE_OPEN.includes(issuance?.result.reason) ? issuance.result.reason : null;
  if (!issuance?.proven && !unavailable) throw new DerError(issuance?.result.reason ?? role.unsupported);
  if (cosignerKeys.some(k => k.export({format: 'der', type: 'spki'}).equals(delegate.spkiDer)))
    throw new DerError(role.cosignerKey);
  return unavailable;
}

// The captured relative proof input of a delegated signer (responderRelative or crlIssuerRelative).
function captureDelegateRelative(rr, copy) {
  if (rr === undefined) return undefined;
  if (!rr || typeof rr !== 'object' || !Array.isArray(rr.checkpointSignatures)) fail('RAW_STATUS_INPUT');
  return {
    ...(rr.policy === undefined ? {} : {policy: {...captureMtcPolicy(rr.policy),
      landmarkPublicationSha256: rr.policy.landmarkPublicationSha256, landmarkAdmittedAt: rr.policy.landmarkAdmittedAt,
      minimumTrustedTreeSize: rr.policy.minimumTrustedTreeSize, landmarkLogOrigin: rr.policy.landmarkLogOrigin}}),
    ...(rr.landmarkPublication === undefined ? {} : {landmarkPublication: copy(rr.landmarkPublication)}),
    referenceCheckpoint: rr.referenceCheckpoint,
    checkpointSignatures: rr.checkpointSignatures.map(x => x && {idHex: x.idHex, message: copy(x.message), signature: copy(x.signature)}),
    subtreeConsistencyProof: copy(rr.subtreeConsistencyProof)};
}

// A target proven through LDP carries no direct landmark bytes for a relative
// responder to inherit. Capture the responder's independent direct proof once.
function captureLdpResponderRelative(rr, copy) {
  if (!rr || typeof rr !== 'object') fail('RAW_STATUS_INPUT');
  let policyInput;
  try { policyInput = structuredClone(rr.policy); }
  catch { fail('MTC_POLICY'); }
  // Freeze policy before any optional proof getter, and reject a second LDP
  // selector before projecting the caller's fields into the private snapshot.
  const suppliedResponse = rr.ldpResponseBytes;
  if (suppliedResponse !== undefined) fail('RAW_STATUS_INPUT');
  if (!policyInput || typeof policyInput !== 'object') fail('MTC_POLICY');
  const policy = {...captureMtcPolicy(policyInput),
    landmarkPublicationSha256: policyInput.landmarkPublicationSha256,
    landmarkAdmittedAt: policyInput.landmarkAdmittedAt,
    minimumTrustedTreeSize: policyInput.minimumTrustedTreeSize,
    landmarkLogOrigin: policyInput.landmarkLogOrigin};
  const publicationInput = rr.landmarkPublication;
  const referenceInput = rr.referenceCheckpoint;
  const signaturesInput = rr.checkpointSignatures;
  const proofInput = rr.subtreeConsistencyProof;
  if (publicationInput === undefined || !referenceInput ||
      typeof referenceInput !== 'object' || !Array.isArray(signaturesInput) ||
      proofInput === undefined) fail('RAW_STATUS_INPUT');
  const landmarkPublication = copy(publicationInput);
  const referenceCheckpoint = {treeSize: referenceInput.treeSize,
    rootHash: copy(referenceInput.rootHash)};
  const checkpointSignatures = [];
  for (let i = 0, count = signaturesInput.length; i < count; i++) {
    const item = signaturesInput[i];
    if (!item || typeof item !== 'object') fail('RAW_STATUS_INPUT');
    const consistencyProof = item.consistencyProof;
    checkpointSignatures.push({idHex: item.idHex, message: copy(item.message),
      signature: copy(item.signature),
      ...(consistencyProof === undefined ? {} : {consistencyProof: copy(consistencyProof)})});
  }
  return {policy, landmarkPublication, referenceCheckpoint,
    checkpointSignatures, subtreeConsistencyProof: copy(proofInput)};
}

function sameRelativePolicy(a, b) {
  const fields = ['keyStateTime', 'independentThreshold', 'failureBound', 'mtcRevision', 'logHash', 'minSerial', 'maxSerial', 'representation',
    'landmarkPublicationSha256', 'landmarkAdmittedAt', 'minimumTrustedTreeSize',
    'landmarkLogOrigin', 'landmarkPublicationFormat'];
  const roles = value => {
    if (!Array.isArray(value) || !value.every(role => typeof role === 'string')) return null;
    const unique = new Set(value);
    return unique.size === value.length ? [...unique].sort() : null;
  };
  // Revocation ranges are half-open; their union is the policy's effective
  // excluded serial set, independent of row order or adjacent partitions.
  const ranges = value => {
    if (!Array.isArray(value)) return null;
    const parsed = [];
    for (const range of value) {
      if (!range || typeof range.start !== 'string' || typeof range.end !== 'string' ||
          !/^(?:0|[1-9][0-9]*)$/.test(range.start) ||
          !/^(?:0|[1-9][0-9]*)$/.test(range.end)) return null;
      const start = BigInt(range.start), end = BigInt(range.end);
      if (start >= end || end > (1n << 64n)) return null;
      parsed.push({start, end});
    }
    parsed.sort((x, y) => x.start < y.start ? -1 : x.start > y.start ? 1 : 0);
    const merged = [];
    for (const range of parsed) {
      const last = merged.at(-1);
      if (last && range.start <= last.end) last.end = range.end > last.end ? range.end : last.end;
      else merged.push({...range});
    }
    return merged.map(({start, end}) => `${start}:${end}`);
  };
  const aRoles = roles(a.requiredRoles), bRoles = roles(b.requiredRoles);
  const aRanges = ranges(a.revokedRanges), bRanges = ranges(b.revokedRanges);
  return sameCa(a, b) && fields.every(field => a[field] === b[field]) &&
    aRoles !== null && bRoles !== null && JSON.stringify(aRoles) === JSON.stringify(bRoles) &&
    aRanges !== null && bRanges !== null && JSON.stringify(aRanges) === JSON.stringify(bRanges);
}

// The proof inputs of a delegated signer: its standalone policy (by default a standalone target's own) and its
// relative inputs, which for a relative target use the target's relative policy and landmark publication.
// Every input names the target's CA (MTC_POLICY).
function delegateProofs(delegateMtcPolicy, delegateRelative, mtcPolicy, relative) {
  const standalone = delegateMtcPolicy ?? (relative ? undefined : mtcPolicy);
  if (standalone !== undefined && !sameCa(standalone, mtcPolicy)) throw new DerError('MTC_POLICY');
  let relativeProof;
  if (delegateRelative !== undefined) {
    const ldpTarget = relative?.ldpResponseBytes !== undefined;
    if (ldpTarget) {
      if (!delegateRelative.policy || !sameRelativePolicy(delegateRelative.policy, relative.policy))
        throw new DerError('MTC_POLICY');
      relativeProof = delegateRelative;
    } else {
      if (relative && ((delegateRelative.policy !== undefined &&
        withoutEvidence(delegateRelative.policy) !== withoutEvidence(relative.policy)) ||
        (delegateRelative.landmarkPublication !== undefined &&
        !delegateRelative.landmarkPublication.equals(relative.landmarkPublication))))
        throw new DerError('MTC_POLICY');
      relativeProof = relative ? {...relative, policy: delegateRelative.policy ?? relative.policy,
        referenceCheckpoint: delegateRelative.referenceCheckpoint,
        checkpointSignatures: delegateRelative.checkpointSignatures,
        subtreeConsistencyProof: delegateRelative.subtreeConsistencyProof} : delegateRelative;
    }
    if (!sameCa(relativeProof.policy, mtcPolicy)) throw new DerError('MTC_POLICY');
  }
  return {mtcPolicy: standalone, relative: relativeProof};
}

const withoutEvidence = policy => JSON.stringify({...policy, cosignatureTimeEvidence: undefined});

// Two MTC policies name the same CA: the same CA ID and the same cosigner IDs, roles, keys, operators, key
// validity periods and compromise times. Time evidence is not compared: each proof has its own cosignatures.
function sameCa(a, b) {
  const rows = p => JSON.stringify((Array.isArray(p?.cosigners) ? p.cosigners : [])
    .map(c => [c?.idHex, c?.role, c?.publicKeySpkiBase64, c?.operatorId, c?.keyNotBefore, c?.keyNotAfter, c?.compromisedAt]).sort());
  return a?.caIdHex === b?.caIdHex && rows(a) === rows(b);
}

function assessRawMtcStatus_unchecked(input) {
  if (!input || typeof input !== 'object') fail('RAW_STATUS_INPUT');
  const mtcPolicyInput = input.mtcPolicy;
  const rel = input.relative;
  if ((mtcPolicyInput === undefined) === (rel === undefined)) fail('RAW_STATUS_INPUT');
  const copy = (value, code = 'RAW_STATUS_INPUT', maximumLength) =>
    value === undefined ? undefined : snapshotMtcBuffer(value, code, maximumLength);
  if (rel !== undefined && (!rel || typeof rel !== 'object')) fail('RAW_STATUS_INPUT');
  const ldpResponseBytes = rel?.ldpResponseBytes;
  const ldp = ldpResponseBytes !== undefined;
  const capturedLdpResponse = ldp ? copy(ldpResponseBytes, 'RAW_STATUS_INPUT', MAX_MTC_LDP_RESPONSE_BYTES) : undefined;
  let relPolicy = rel?.policy;
  if (ldp) {
    try { relPolicy = structuredClone(relPolicy); }
    catch { fail('MTC_LDP_POLICY'); }
  }
  if (rel && (!relPolicy || typeof relPolicy !== 'object')) fail('RAW_STATUS_INPUT');
  const kind = input.kind;
  const landmarkPublication = rel?.landmarkPublication;
  const referenceCheckpoint = rel?.referenceCheckpoint;
  const checkpointSignatures = rel?.checkpointSignatures;
  const subtreeConsistencyProof = rel?.subtreeConsistencyProof;
  if (rel && (ldp
    ? [landmarkPublication, referenceCheckpoint, checkpointSignatures, subtreeConsistencyProof]
      .some(value => value !== undefined)
    : !Array.isArray(checkpointSignatures))) fail('RAW_STATUS_INPUT');
  const delegateInputs = {
    responderDer: input.responderDer, responderCrlDer: input.responderCrlDer,
    crlIssuerDer: input.crlIssuerDer, crlIssuerSignerDer: input.crlIssuerSignerDer,
    crlSignerDer: input.crlSignerDer, ocspSignerDer: input.ocspSignerDer,
    responderRelative: input.responderRelative, crlIssuerRelative: input.crlIssuerRelative,
    crlIssuerSignerRelative: input.crlIssuerSignerRelative,
    responderMtcPolicy: input.responderMtcPolicy, crlIssuerMtcPolicy: input.crlIssuerMtcPolicy,
    crlIssuerSignerMtcPolicy: input.crlIssuerSignerMtcPolicy
  };
  const ldpResponderProofCount = Number(delegateInputs.responderMtcPolicy !== undefined) +
    Number(delegateInputs.responderRelative !== undefined);
  if (ldp && (Object.entries(delegateInputs).some(([name, value]) =>
    value !== undefined && name !== 'responderDer' && name !== 'responderMtcPolicy' &&
      name !== 'responderRelative') ||
    (delegateInputs.responderDer === undefined ? ldpResponderProofCount !== 0 :
      ldpResponderProofCount !== 1 || kind !== 'OCSP'))) fail('RAW_STATUS_INPUT');
  const mtcPolicy = captureMtcPolicy(rel === undefined ? mtcPolicyInput : relPolicy);
  const relativePolicy = rel && {...mtcPolicy,
    landmarkPublicationSha256: relPolicy.landmarkPublicationSha256,
    landmarkAdmittedAt: relPolicy.landmarkAdmittedAt,
    minimumTrustedTreeSize: relPolicy.minimumTrustedTreeSize,
    landmarkLogOrigin: relPolicy.landmarkLogOrigin,
    ...(ldp ? {ldpEvaluatedAt: relPolicy.ldpEvaluatedAt,
      ldpMaxAgeSeconds: relPolicy.ldpMaxAgeSeconds} : {})};
  const relative = rel && (ldp ? {policy: relativePolicy,
    ldpResponseBytes: capturedLdpResponse}
    : {policy: relativePolicy, landmarkPublication: copy(landmarkPublication),
      referenceCheckpoint,
      checkpointSignatures: checkpointSignatures.map(x => x && {idHex: x.idHex,
        message: copy(x.message), signature: copy(x.signature)}),
      subtreeConsistencyProof: copy(subtreeConsistencyProof)});
  // Section 3.2 delegated responder proof inputs (see admitMtcResponder).
  let responderPolicyInput = delegateInputs.responderMtcPolicy;
  if (ldp && responderPolicyInput !== undefined) {
    try { responderPolicyInput = structuredClone(responderPolicyInput); }
    catch { fail('MTC_POLICY'); }
  }
  const responderMtcPolicy = responderPolicyInput === undefined ? undefined : captureMtcPolicy(responderPolicyInput);
  const responderRelative = ldp && delegateInputs.responderRelative !== undefined
    ? captureLdpResponderRelative(delegateInputs.responderRelative, copy)
    : captureDelegateRelative(delegateInputs.responderRelative, copy);
  // Section 3.2 indirect CRL issuer proof inputs.
  const crlIssuerMtcPolicy = delegateInputs.crlIssuerMtcPolicy === undefined ? undefined : captureMtcPolicy(delegateInputs.crlIssuerMtcPolicy);
  const crlIssuerRelative = captureDelegateRelative(delegateInputs.crlIssuerRelative, copy);
  // The indirect CRL issuer's new key and its own proof inputs.
  const crlIssuerSignerMtcPolicy = delegateInputs.crlIssuerSignerMtcPolicy === undefined ? undefined : captureMtcPolicy(delegateInputs.crlIssuerSignerMtcPolicy);
  const crlIssuerSignerRelative = captureDelegateRelative(delegateInputs.crlIssuerSignerRelative, copy);
  const statusPolicy = input.policy;
  const receipt = input.admittedReceipt;
  const captured = {
    kind,
    recordDer: copy(input.recordDer), targetDer: copy(input.targetDer),
    issuerDer: copy(input.issuerDer), responderDer: copy(delegateInputs.responderDer),
    crlIssuerDer: copy(delegateInputs.crlIssuerDer), responderCrlDer: copy(delegateInputs.responderCrlDer),
    crlIssuerSignerDer: copy(delegateInputs.crlIssuerSignerDer), crlSignerDer: copy(delegateInputs.crlSignerDer), ocspSignerDer: copy(delegateInputs.ocspSignerDer),
    reasonCrlDers: Array.isArray(input.reasonCrlDers) ? input.reasonCrlDers.map(x => copy(x)) : input.reasonCrlDers,
    requestDer: copy(input.requestDer), stateAt: input.stateAt,
    knownAt: input.knownAt,
    policy: statusPolicy && {issuerSha256: statusPolicy.issuerSha256,
      sourceId: statusPolicy.sourceId,
      crlDistributionPoint: statusPolicy.crlDistributionPoint,
      deltaDistributionPoint: statusPolicy.deltaDistributionPoint,
      compromiseMode: statusPolicy.compromiseMode, crlIssuerSha256: statusPolicy.crlIssuerSha256,
      crlIssuerSignerSha256: statusPolicy.crlIssuerSignerSha256, crlSignerSha256: statusPolicy.crlSignerSha256,
      ocspSignerSha256: statusPolicy.ocspSignerSha256,
      responderCrlSha256: statusPolicy.responderCrlSha256, responderCrlDistributionPoint: statusPolicy.responderCrlDistributionPoint},
    admittedReceipt: receipt && {recordSha256: receipt.recordSha256,
      observedAt: receipt.observedAt, sourceId: receipt.sourceId},
    deltaDer: copy(input.deltaDer),
    admittedDeltaReceipt: input.admittedDeltaReceipt && {recordSha256: input.admittedDeltaReceipt.recordSha256,
      observedAt: input.admittedDeltaReceipt.observedAt, sourceId: input.admittedDeltaReceipt.sourceId}
  };
  // An issuance that lacks only a cosigner key leaves the result open. The record is still read, so
  // a definite failure comes first.
  let mtcRevision, open = null;
  const admitDelegate = (...args) => {
    const code = admitMtcDelegate(...args);
    if (code) open = {code, issuanceOpenFor: 'DELEGATE'};
  };
  const result = assessStatus(captured, (target, issuer, policy, stateAt, kind) => {
    // Every key state time given to this entry is its own state time.
    for (const p of [mtcPolicy, responderMtcPolicy, responderRelative?.policy, crlIssuerMtcPolicy, crlIssuerRelative?.policy,
      crlIssuerSignerMtcPolicy, crlIssuerSignerRelative?.policy])
      if (p?.keyStateTime !== undefined && p.keyStateTime !== String(stateAt)) throw new DerError('MTC_POLICY');
    const issuance = ldp
      ? assessRawMtcLdpResponse({certificateDer: target.encoded, policy: relative.policy,
        responseBytes: relative.ldpResponseBytes})
      : relative ? assessRawMtcRelativeIssuance({certificateDer: target.encoded, ...relative})
        : assessRawMtcIssuance({certificateDer: target.encoded, policy: mtcPolicy});
    if (issuance.decision !== (ldp ? 'LDP_RELATIVE_ISSUANCE_BOUND'
      : relative ? 'RELATIVE_ISSUANCE_BOUND' : 'ISSUANCE_PROVEN')) {
      if (!MTC_ISSUANCE_OPEN.includes(issuance.reason)) throw new DerError(issuance.reason);
      open = {code: issuance.reason, issuanceOpenFor: 'TARGET'};
    }
    mtcRevision = issuance.mtcRevision;
    const admitted = admittedPolicy(mtcPolicy, relative ? 'relative' : 'standalone');
    // The policy admits exactly one ca-role key, the cosigner named by caIdHex (a policy with
    // another ca-role cosigner is MTC_POLICY), for a relative policy as for a standalone one.
    const caKey = admitted.cosigners.get(mtcPolicy.caIdHex).key;
    const usage = admittedMtcIssuer(target, issuer, policy.issuerSha256,
      stateAt, {caName: mtcCaName(admitted.caId),
        caSpki: caKey.export({format: 'der', type: 'spki'}),
        minSerial: admitted.minSerial, maxSerial: admitted.maxSerial});
    // A delegated responder signs the OCSP record instead of the CA; an indirect CRL issuer signs the CRL
    // (MTC -08 section 5.4 rules out the ordinary one-level issuance by the CA, so it is proven as a delegate).
    if (kind === 'OCSP' && captured.responderDer !== undefined) {
      admitDelegate(captured.responderDer, delegateProofs(responderMtcPolicy, responderRelative, mtcPolicy, relative),
        admitted, RESPONDER_ROLE);
      return {mtcResponder: true};
    }
    if (kind === 'CRL' && captured.crlIssuerDer !== undefined) {
      admitDelegate(captured.crlIssuerDer, delegateProofs(crlIssuerMtcPolicy, crlIssuerRelative, mtcPolicy, relative),
        admitted, CRL_ISSUER_ROLE);
      if (captured.crlIssuerSignerDer === undefined) return {mtcCrlIssuer: true};
      admitDelegate(captured.crlIssuerSignerDer, delegateProofs(crlIssuerSignerMtcPolicy, crlIssuerSignerRelative, mtcPolicy, relative),
        admitted, CRL_ISSUER_ROLE);
      return {mtcCrlIssuer: true, mtcCrlIssuerSigner: true};
    }
    // Explicit application restriction for direct OCSP ResponseData signing.
    if (kind === 'OCSP' && !(usage & 0x80)) throw new DerError('OCSP_SIGNING_KEY_USAGE');
  }, true, input.negativeEvidence === true);
  if (open && !['REJECTED', 'UNSUPPORTED'].includes(result.decision))
    return {...result, decision: 'INDETERMINATE', reasons: [open.code, ...result.reasons], issuanceOpenFor: open.issuanceOpenFor};
  return mtcRevision === undefined ? result : {...result, mtcRevision};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawStatus(input) {
  return classicalEntry('STATUS', input?.stateAt, input, () => assessRawStatus_unchecked(input));
}

export function assessRawMtcStatus(input) {
  return classicalEntry('STATUS', input?.stateAt, input, () => assessRawMtcStatus_unchecked(input));
}
