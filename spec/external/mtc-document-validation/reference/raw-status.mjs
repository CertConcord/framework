import {certificate, admittedIssuer, admittedMtcIssuer, digest, noRevocationAvailable, outerSignatureAlgorithm, rejectUnprocessedCritical, basicConstraintsValue, assertVersionForm, x509Verified, classicalEntry, CLASSICAL_ALGORITHM_UNSUPPORTED} from './cert-der.mjs';
import {DerError, greatest, least} from './der.mjs';
import {parseOcsp, admitOcspSigner, assertOcspSigningUsage, ocspCoversExpired, laterRevocation, mayBeBackdated, RESPONDER_KEY_CERTIFICATES,
  ocspCertificates, sameKeyCertificates} from './ocsp-der.mjs';
import {parseCrl, combineBaseAndDelta, freshestUris, admitCrlSigner, crlReadKey, assertRolloverOrder, assertSameCrlIssuer,
  ALL_REASON_FLAGS, distributionReasons, crlCoversExpired, groupNaming, unreadableGroup} from './crl-der.mjs';
import {MTC_ISSUANCE_OPEN, admittedPolicy, assessRawMtcIssuanceBeforeFormCheck, mtcCaName, mtcProofForm} from './raw-mtc-issuance.mjs';
import {assessMtcSignerIssuance, assessRawMtcRelativeIssuanceBeforeFormCheck} from './raw-mtc-relative.mjs';
import {assessRawMtcLdpResponseBeforeFormCheck, MAX_MTC_LDP_RESPONSE_BYTES} from './raw-mtc-ldp.mjs';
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
// A form fault of the target that this entry holds back (its versionFault, a noRevAvail beside a cA that cannot be read, or a
// CRL whose scope form is DER_MALFORMED: an IDP flag written 00, or a partition whose scope needs the target's unreadable cA)
// is the mark. The record is read as for any target and its revocation decides first: a REVOKED result, or a refusal for a
// proven revocation of the responder's key (RESPONDER_REVOKED), stands; every other result is REJECTED DER_MALFORMED, so
// nothing a marked target yields is a positive result.
// The status history (history.carryHeld) reads on instead: when every mark is the target's own (its version, time or cA
// fault), the result of the record as for the same target without the fault is returned with heldForm, and the history
// decides (profile section P1.2.19). A mark of the record, or of a noRevAvail beside an unreadable cA, is not carried.
// A name constraints fault of the target's link (RFC 5280 section 4.2.1.10) is a mark of the target too: an octet above 0x7f
// as DER_MALFORMED, any other fault as the link's name form code, after which the result is UNSUPPORTED; DER_MALFORMED comes
// before a name form code. In the status history the name form fault of a delegated responder's link is carried the same way;
// an octet above 0x7f in it still refuses the record. Two different reasons in one OCSP response of a proven signer come before a
// name form code.
// The document entries (history.targetHold, profile section P6.2) carry the target's marks too: the held code goes to targetHold.form and
// the result is the one for the same target without the fault. A mark of the record keeps the handling above.
const HELD_FORM_STANDS = ['RESPONDER_REVOKED'];
function assessStatus(input, admitTarget, directMtcCa, negativeEvidence, history = {}) {
  const mark = {form: null, targetOnly: true, target: null, record: null};
  const result = assessMarkedStatus(input, mark, admitTarget, directMtcCa, negativeEvidence, history);
  if (mark.form !== null && history.carryHeld === true && mark.targetOnly) return {...result, heldForm: mark.form};
  const {targetHold} = history, form = targetHold ? mark.record : mark.form;
  if (targetHold && ((targetHold.form ?? null) === null || mark.target === 'DER_MALFORMED')) targetHold.form = mark.target;
  if (form === null || result.decision === 'REVOKED' || HELD_FORM_STANDS.includes(result.reasons?.[0])) return result;
  // Two different reasons in the response refuse it before a name form fault, unless its signer is not proven to be a delegate.
  if (form.endsWith('_UNSUPPORTED') && result.reasons?.[0] === 'OCSP_REASON_CONFLICT' && !history.unprovenDelegate?.()) return result;
  return {kind: result.kind ?? input.kind, recordSha256: result.recordSha256 ?? digest(input.recordDer),
    stateAt: input.stateAt, knownAt: input.knownAt, ...decision(form.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED', form)};
}

function assessMarkedStatus({kind, recordDer, targetDer, issuerDer, responderDer,
  requestDer, stateAt, knownAt, policy, admittedReceipt, deltaDer, admittedDeltaReceipt, crlIssuerDer, responderCrlDer, crlSignerDer, ocspSignerDer, crlIssuerSignerDer,
  reasonCrlDers, admittedReasonReceipts, responderKeyCertificates}, mark, admitTarget, directMtcCa, negativeEvidence = false, history = {}) {
  const held = (form, target = false) => {
    if (!form) return;
    for (const of of ['form', target ? 'target' : 'record'])
      if (mark[of] === null || form === 'DER_MALFORMED') mark[of] = form;
    if (!target) mark.targetOnly = false;
  };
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
      // Same-key certificates of the responder (profile section P1.2.7), read beside its CRL; for an MTC delegate, whose revoked
      // ranges are a source of its status too, without a CRL as well. Entries other than certificates come from the MTC entry only.
      (responderKeyCertificates !== undefined && (responderDer === undefined || (responderCrlDer === undefined && !directMtcCa) ||
        !Array.isArray(responderKeyCertificates) || responderKeyCertificates.length > RESPONDER_KEY_CERTIFICATES ||
        !responderKeyCertificates.every(x => Buffer.isBuffer(x) || (directMtcCa && Buffer.isBuffer(x?.certificateDer))))) ||
      (deltaDer !== undefined && (!Buffer.isBuffer(deltaDer) || kind !== 'CRL' || negativeEvidence ||
        (policy?.deltaDistributionPoint !== undefined && !name(policy.deltaDistributionPoint)))) ||
      !time(stateAt) || !time(knownAt) || knownAt < stateAt ||
      !policy || !hash(policy.issuerSha256) || !name(policy.sourceId) ||
      (kind === 'CRL' && !name(policy.crlDistributionPoint)) ||
      !['use-invalidity-date', 'revocation-time-only'].includes(policy.compromiseMode))
    fail('RAW_STATUS_INPUT');

  const recordSha256 = digest(recordDer);
  let observation, baseThisUpdate = null, reasonParts = [], targetNotAfter = null, targetSerial = null, targetIssuerName = null;
  let noRevocation = false, freshestRequired = false, laterOfResponder = null, statements = null;
  try {
    const target = certificate(targetDer);
    // An MTC target's version fault comes with its issuance (admitTarget below); an ordinary target's is read here.
    if (!directMtcCa && target.versionFault) held('DER_MALFORMED', true);
    noRevocation = noRevocationAvailable(target, 'TARGET');
    held(noRevocation?.form);
    // The target's basicConstraints, when present, is read in full whatever else reads it (profile section P1.2.19): a
    // value that cannot be read is held, so a listed revocation stands and every other result is DER_MALFORMED.
    if (!noRevocation && target.extensions.has('2.5.29.19')) {
      try { basicConstraintsValue(target); }
      catch (error) { if (!(error instanceof DerError)) throw error; held('DER_MALFORMED', true); }
    }
    // A critical freshestCRL: the certificate is not used "without first retrieving and checking the freshest CRL"
    // (X.509 (10/2019) section 9.6.2.6), so only a base CRL with its delta can show it is not revoked; an OCSP response
    // is not that CRL.
    freshestRequired = target.extensions.get('2.5.29.46')?.critical === true && (kind === 'OCSP' || deltaDer === undefined);
    targetNotAfter = target.validUntil;
    const issuer = certificate(issuerDer);
    targetSerial = BigInt('0x' + target.serial);
    targetIssuerName = issuer.subject;
    const admission = admitTarget(target, issuer, policy, stateAt, kind, held);
    // An indirect CRL issuer for an ordinary target (RFC 5280 sections 5.2.5 and 6.3.3).
    // Its certificate is admitted by crlIssuerSha256 and is issued one level below the target's issuer;
    // its own status is not checked, as that admission is the premise that covers it.
    let crlIssuer = null;
    if (crlIssuerDer !== undefined) {
      if ((directMtcCa && admission?.mtcCrlIssuer !== true) || negativeEvidence)
        throw new DerError('CRL_INDIRECT_UNSUPPORTED');
      crlIssuer = certificate(crlIssuerDer);
      assertVersionForm(crlIssuer);
      if (crlIssuer.sha256 !== policy.crlIssuerSha256) throw new DerError('CRL_ISSUER_NOT_ADMITTED');
      // Its key signs the CRL, which reads keyUsage (cRLSign); basicConstraints is read here and its cA decides nothing for a
      // key that only signs CRLs. Any other critical extension is unsupported (section 2.2), for an ordinary issuer and an
      // MTC delegate in the CRL-issuer role alike.
      rejectUnprocessedCritical(crlIssuer, ['2.5.29.19', '2.5.29.15'], 'CRL_ISSUER_CRITICAL_EXTENSION_UNSUPPORTED');
      basicConstraintsValue(crlIssuer);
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
    // The responder's own status through an admitted complete CA CRL, which does not count before it was issued.
    if (responderCrlDer !== undefined && digest(responderCrlDer) !== policy.responderCrlSha256)
      throw new DerError('RESPONDER_CRL_NOT_ADMITTED');
    observation = kind === 'OCSP'
      ? parseOcsp({recordDer, target, issuer, responderDer, requestDer, directMtcCa, negativeEvidence, holdTimes: negativeEvidence,
        uncheckedThisUpdate: history.conflictOnly === true || history.unprovenDelegate?.() === true,
        attributeOnly: history.attributeOnly === true,
        holdResponderNameForm: form => {
          // An octet above 0x7f refuses the record, before a name form fault of the target too.
          if (form === 'DER_MALFORMED') { held(form); throw new DerError(form); }
          held(form, true);
        },
        mtcResponder: admission?.mtcResponder === true, ...(ocspSigner ? {ocspSigner} : {}),
        responderCrl: responderCrlDer === undefined ? null : {der: responderCrlDer,
          distributionPoint: policy.responderCrlDistributionPoint, compromiseMode: policy.compromiseMode,
          keyCertificates: responderKeyCertificates ?? [],
          carriedCertificates: [...(admission?.carriedKeyCertificates ?? []), ...(history.carried ?? [])],
          keyMemo: admission?.keyMemo ?? history.keyMemo,
          proveMtc: admission?.proveMtc, onStatus: crl => {
            if (crl.thisUpdate > knownAt) throw new DerError('RESPONDER_CRL_NOT_YET_KNOWN');
            laterOfResponder = laterRevocation(crl);
            admission?.onUndecidedKeyCertificates?.(crl.undecidedKeyCertificates ?? []);
          }}})
      : parseCrl({recordDer, target, issuer: crlIssuer ? issuer : baseKey, directMtcCa, ...(crlIssuer ? {crlIssuer: baseKey} : {}),
        ...(reasonsPath ? {pointReasons: true} : {}), ...(negativeEvidence
        ? {negativeEvidence, allowNoDistributionPoint: true, ignoreTargetDistributionPoint: true, holdTimes: true} : {})});
    held(observation.scopeForm);
    // On the negative reading a time with an octet above 0x7f outside what lists the target is held as the scope form is
    // (timeForm, profile section P1.2.20): REVOKED stands and every other result is REJECTED DER_MALFORMED.
    held(observation.timeForm);
    if (negativeEvidence) statements = negativeStatements(observation);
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
        held(delta.scopeForm);
        // One CRL issuer (RFC 5280 section 5.2.4): each issuer field equals its key's certificate subject, and the two
        // are compared under the RFC 4518 rule.
        assertSameCrlIssuer(baseKey, deltaKey);
        baseThisUpdate = observation.thisUpdate;
        // The delta's entry decides the state; what the base stated of the target goes to the document path beside it.
        const ofBase = delta.status === 'REVOKED' ? observation.targetEntries : [], heldAt = statementTime(observation, policy.compromiseMode);
        const combined = combineBaseAndDelta(observation, delta, newKey ? [oldKey.sha256, newKey.sha256] : []);
        // The pair is checked first; the delta then needs an admitted freshestCRL URI of the target.
        if (!freshestUris(target, crlIssuer?.subject ?? null).includes(policy.deltaDistributionPoint))
          throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
        observation = {...combined, ...(ofBase.length ? {baseStatements: ofBase} : {}),
          ...(combined.releasedHold ? {releasedHold: {...combined.releasedHold, holdTime: heldAt}} : {}), distributionPoint: policy.crlDistributionPoint,
          deltaDistributionPoint: policy.deltaDistributionPoint};
      }
      // RFC 5280 section 6.3.3: further CRLs of the same issuer and point, each limited to some reasons; a
      // listing in any of them decides, and otherwise the union of their reasons, within the reasons the target's
      // distribution point admits the URI for, must cover every reason. Their window is the intersection.
      if (reasonCrlDers !== undefined) {
        reasonParts = reasonCrlDers.map(der => {
          const part = parseCrl({recordDer: der, target, issuer: crlKey(der), directMtcCa, pointReasons: true});
          held(part.scopeForm);
          if (!part.distributionPoints.includes(policy.crlDistributionPoint) ||
              (part.partitionDistributionPoints && !part.partitionDistributionPoints.includes(policy.crlDistributionPoint)))
            throw new DerError('CRL_DISTRIBUTION_NOT_ADMITTED');
          return part;
        });
        if ([observation, ...reasonParts].some(o => o.toBeRevoked?.length)) throw new DerError('CRL_TO_BE_REVOKED_UNSUPPORTED');
        if ([observation, ...reasonParts].some(o => o.revokedGroups?.length)) throw new DerError('CRL_REVOKED_GROUPS_UNSUPPORTED');
        baseThisUpdate = observation.thisUpdate;
        ({observation, statements} = unionOfReasonParts(observation, reasonParts, policy, stateAt));
      }
      // A distribution point limited by reasons admits its URI for those reasons only.
      if (reasonsPath) {
        const pointMask = distributionReasons(target, policy.crlDistributionPoint);
        if (pointMask) observation = {...observation,
          reasonsMask: (observation.reasonsMask ?? ALL_REASON_FLAGS).filter(f => pointMask.includes(f))};
      }
    }
  } catch (error) {
    if (error.recordAttribution && history.onAttribution) history.onAttribution(error.recordAttribution);
    if (!(error instanceof DerError)) throw error;
    const unresolved = ['OCSP_TARGET_NOT_FOUND', 'OCSP_NONCE_REQUEST_MISSING',
      'OCSP_RESPONSE_UNAVAILABLE',
      'RESPONDER_REVOCATION_UNRESOLVED', 'RESPONDER_CRL_NOT_YET_KNOWN', 'RESPONDER_HELD', 'RESPONDER_NO_REVOCATION_AVAILABLE', 'CRL_TARGET_SCOPE_UNPROVEN',
      'CRL_DISTRIBUTION_NOT_ADMITTED'].includes(error.code);
    // A noRevAvail target names no distribution point, so no CRL is in scope for it.
    if (noRevocation && error.code === 'CRL_TARGET_SCOPE_UNPROVEN' && !negativeEvidence)
      return {kind, recordSha256, stateAt, knownAt, ...decision('INDETERMINATE', 'TARGET_NO_REVOCATION_AVAILABLE')};
    const unsupported = error.code.endsWith('_UNSUPPORTED') || error.code === 'DER_UNSUPPORTED';
    return {kind, recordSha256, stateAt, knownAt,
      ...decision(unresolved ? 'INDETERMINATE' : unsupported ? 'UNSUPPORTED' : 'REJECTED', error.code)};
  }
  statements ??= kind === 'CRL' ? listedStatements(observation) : [];
  observation = withStatements(observation, statements, policy.compromiseMode, stateAt);
  let observed = withoutNeighbours({kind, stateAt, knownAt, ...observation});
  // A SingleResponse for the target with two different reasons contradicts itself. Such a response makes no statement, so a
  // receipt fault of it does not show one either.
  const conflict = kind === 'OCSP' && (observation.targetResponses ?? [observation]).some(single => single.conflictingReasons);
  if (conflict) delete observed.statements;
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

  function goodRecordCode(good) {
    // A record issued after expiry must still cover the certificate.
    if (!negativeEvidence) {
      if (kind === 'CRL' && !crlCoversExpired(observation, targetNotAfter)) return 'CRL_TARGET_EXPIRED_BEFORE_CRL';
      if (kind === 'OCSP' && !ocspCoversExpired(observation, targetNotAfter)) return 'OCSP_TARGET_EXPIRED_BEFORE_RESPONSE';
    }
    if (kind === 'CRL' && observation.reasonsMask && !ALL_REASON_FLAGS.every(f => observation.reasonsMask.includes(f)))
      return 'CRL_REASONS_NOT_COVERED';
    if (!good) return null;
    // The history keeps a good record outside its interval. These refusals precede the interval check.
    if (mayBeBackdated(laterOfResponder, admittedReceipt)) return 'RESPONDER_REVOKED_AFTER_RESPONSE';
    if (!negativeEvidence && history.conflictOnly !== true) {
      if (noRevocation) return 'TARGET_NO_REVOCATION_AVAILABLE';
      if (freshestRequired) return 'CRL_FRESHEST_REQUIRED';
    }
    return null;
  }

  // The receipt rules come before the conflict.
  if (conflict) return decision('REJECTED', 'OCSP_REASON_CONFLICT', observed);
  // An announced group takes effect at R if R is at or before the state time and within the CRL's interval.
  // The public single-status entries also require the state time to be within the interval's end. An unreadable
  // group follows the same bounds, and every applicable group is considered beside listed entries.
  // Negative evidence reads the groups in parseCrl.
  if (kind === 'CRL' && !negativeEvidence && observation.toBeRevoked?.length) {
    const inForce = observation.toBeRevoked.filter(g => g.time <= stateAt &&
      (observation.nextUpdate === null || (history.announcedWithinInterval ? stateAt : g.time) <= observation.nextUpdate));
    // Only a listed revocation decides beside a group that cannot be read. A hold may be released and is no such revocation.
    const listedRevocation = statements.some(s => !isHold(s));
    if (!listedRevocation && inForce.some(unreadableGroup)) return decision('UNSUPPORTED', 'CRL_TO_BE_REVOKED_UNSUPPORTED', observed);
    // A group whose issuer cannot be compared under RFC 4518 (whatever its range) is a statement beside the target: it blocks
    // the result only when nothing lists the target with a revocation; a hold alone is not one.
    const naming = inForce.map(g => groupNaming(g, targetSerial, targetIssuerName)), saying = what => inForce.filter((g, i) => naming[i] === what);
    const beside = saying('INCOMPARABLE').map(g => ({revocationTime: g.time, invalidityDate: null, timeBound: false}));
    const hits = saying('NAMED');
    if (beside.length && !listedRevocation && !hits.some(h => !isHold(h)))
      return decision('UNSUPPORTED', 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', observed);
    if (beside.length) {
      observation = {...observation, nameFormNeighbour: true, nameFormNeighbours: [...(observation.nameFormNeighbours ?? []), ...beside]};
      observed = {...observed, ...observation};
    }
    if (hits.length) {
      if (history.announcedGoodRecord && statements.every(isHold)) {
        // A held form fault of the record refuses a good record first. A hold in an entry is read before the other rules of a good
        // record; one in a group is not, since a range of serial numbers does not show that the CRL still keeps the certificate.
        const code = mark.record ?? (observation.entryListed ? null : goodRecordCode(true));
        if (code !== null) observed.goodRecordCode = code;
        if (statements.length && !observation.entryListed) observed.heldInGroup = true;
        observed.announcedOnly = true;
      }
      statements = [...statements, ...hits.map(g => ({revocationTime: g.time, reason: g.reason, invalidityDate: null, timeBound: false}))];
      observation = withStatements(observation, statements, policy.compromiseMode, stateAt);
      observed = {...observed, ...observation};
    }
  }
  // Without an announcement the same holds for a record whose only statements are holds in revokedGroups groups.
  if (kind === 'CRL' && !negativeEvidence && history.announcedGoodRecord && !observed.announcedOnly && !observation.entryListed &&
      statements.length && statements.every(isHold)) {
    const code = goodRecordCode(true);
    if (code !== null) observed.goodRecordCode = code;
    observed.heldInGroup = true;
  }
  // Statements beside the target whose issuer cannot be compared (nameFormNeighbours, from any CRL read here, whatever their
  // time): without a listed revocation of the target they refuse the result. Beside one, nameFormNeighbour stays on the result, and a
  // neighbour earlier than the listing, or one whose time is only an upper bound, makes the listing's time an upper bound
  // (revocationTimeBound): the revocation it may state could be earlier.
  const neighbours = observation.nameFormNeighbours ?? [];
  const groupTimeBound = observation.revocationTimeBound === true;
  if (neighbours.length) {
    if (!statements.some(s => !isHold(s))) return decision('UNSUPPORTED', 'CRL_ISSUER_NAME_FORM_UNSUPPORTED', withoutNeighbours(observed));
    const listedAt = least((statements.length ? statements : [observation]).map(s => statementTime(s, policy.compromiseMode)));
    const earlier = neighbours.some(n => n.timeBound || statementTime(n, policy.compromiseMode) < listedAt);
    observation = {...observation, nameFormNeighbour: true, revocationTimeBound: groupTimeBound || earlier};
    observed = {...observed, ...observation};
  }
  observed = withoutNeighbours(observed);
  if (observation.status === 'REVOKED') {
    const effective = policy.compromiseMode === 'use-invalidity-date' &&
      observation.invalidityDate !== null
      ? Math.min(observation.revocationTime, observation.invalidityDate)
      : observation.revocationTime;
    // What a revocation that is not in force at the state time leaves open about it. A neighbour that may hold at the state time (its
    // time not after it, or only an upper bound) refuses the result; when every neighbour's time is known and after the state time
    // the state is read as without them. A revokedGroups time without invalidityDate (timeBound) is an upper bound: it cannot show
    // the state time before it.
    const openBefore = timeBound => neighbours.some(n => n.timeBound || statementTime(n, policy.compromiseMode) <= stateAt)
      ? 'CRL_ISSUER_NAME_FORM_UNSUPPORTED' : timeBound ? 'CRL_REVOKED_GROUP_TIME_UNKNOWN' : null;
    // certificateHold (RFC 5280 section 5.3.1) suspends the certificate and may be released.
    if (observation.reason === 6 && stateAt >= effective) {
      // The status history reads on behind the hold: openBehindHold is the code of a revocation of the record that stays open.
      const revocations = history.carryHeld === true ? statements.filter(s => !isHold(s)) : [];
      const open = revocations.length ? openBefore(revocations.some(s => s.timeBound)) : null;
      return decision('INDETERMINATE', kind === 'OCSP' ? 'OCSP_CERTIFICATE_ON_HOLD' : 'CRL_CERTIFICATE_ON_HOLD',
        {...observed, holdTime: effective, ...(open === null ? {} : {openBehindHold: open})});
    }
    const open = stateAt < effective ? openBefore(groupTimeBound) : null;
    if (open !== null) return decision(open === 'CRL_ISSUER_NAME_FORM_UNSUPPORTED' ? 'UNSUPPORTED' : 'INDETERMINATE', open, observed);
    return stateAt >= effective
      ? decision('REVOKED', null, {...observed, effectiveRevocationAt: effective})
      : decision('INDETERMINATE', 'REVOCATION_AFTER_STATE_TIME', observed);
  }
  const goodCode = goodRecordCode(observation.status === 'GOOD');
  if (goodCode !== null) return decision('INDETERMINATE', goodCode, observed);
  if (observation.nextUpdate === null || stateAt < observation.thisUpdate ||
      stateAt > observation.nextUpdate)
    return decision('INDETERMINATE', 'STATUS_INTERVAL_NOT_COVERED', observed);
  if (observation.status === 'UNKNOWN') return decision('UNKNOWN', null, observed);
  return decision('GOOD', null, observed);
}

// A record can state the revocation of the target more than once: by an entry, by revokedGroups and toBeRevoked groups, and by
// the CRLs of a reason-partitioned set. The time of a statement is its revocation time or, under use-invalidity-date, its
// earlier invalidityDate.
export function statementTime({revocationTime, invalidityDate}, mode) {
  return mode === 'use-invalidity-date' && invalidityDate !== null ? Math.min(revocationTime, invalidityDate) : revocationTime;
}
export const isHold = ({reason}) => reason === 6;

// By time; at equal times a revocation before a hold, then no reason, then the lower reason code, then the earlier
// revocation time, then no invalidityDate or the earlier one, so the order of the statements never shows.
const statementOrder = mode => (a, b) => statementTime(a, mode) - statementTime(b, mode) || isHold(a) - isHold(b) ||
  (a.reason ?? -1) - (b.reason ?? -1) || a.revocationTime - b.revocationTime || (a.invalidityDate ?? -1) - (b.invalidityDate ?? -1);

// The statement whose time and reason the result reports: the first revocation in force at the state time, else the first
// hold in force, else the first statement.
function decidingStatement(statements, mode, stateAt) {
  const sorted = [...statements].sort(statementOrder(mode)), inForce = sorted.filter(s => statementTime(s, mode) <= stateAt);
  return inForce.find(s => !isHold(s)) ?? inForce[0] ?? sorted[0];
}

const listedStatements = observation => observation.status !== 'REVOKED' ? [] :
  (observation.targetEntries ?? []).filter(({reason}) => reason !== 8);

// Under negative evidence a record may name the target in several entries or SingleResponses. An OCSP SingleResponse counts
// only if its revocation is not after its own thisUpdate.
const negativeStatements = observation => (observation.targetEntries ?? observation.targetResponses ?? [])
  .filter(x => (x.status ?? 'REVOKED') === 'REVOKED' && (x.thisUpdate === undefined || x.revocationTime <= x.thisUpdate))
  .map(({revocationTime, reason, invalidityDate, timeBound}) => ({revocationTime, reason, invalidityDate, timeBound: timeBound === true}));

// The CRLs of a reason-partitioned set read as one (RFC 5280 section 6.3.3): every part's listing counts, whatever the order of
// the parts; the reasons are their union and the window their intersection. A statement beside the target whose issuer cannot
// be compared, in any part, stays with the result (nameFormNeighbours).
// entryListed is for the reading here only.
const withoutNeighbours = ({nameFormNeighbours, entryListed, ...rest}) => rest;

export function unionOfReasonParts(observation, reasonParts, policy, stateAt) {
  const all = [observation, ...reasonParts];
  const union = new Set(all.flatMap(o => o.reasonsMask ?? ALL_REASON_FLAGS));
  const statements = all.flatMap(part => listedStatements(part).map(s => ({...s, part})));
  const listed = decidingStatement(statements, policy.compromiseMode, stateAt)?.part;
  const nameFormNeighbours = all.flatMap(o => o.nameFormNeighbours ?? []);
  return {statements: statements.map(({part, ...s}) => s),
    observation: {...(listed ?? observation), recordSha256: observation.recordSha256, distributionPoint: policy.crlDistributionPoint,
      distributionPoints: observation.distributionPoints, reasonCrlSha256s: reasonParts.map(p => p.recordSha256),
      reasonsMask: [...union].sort((a, b) => a - b),
      thisUpdate: greatest(all.map(o => o.thisUpdate)), nextUpdate: least(all.map(o => o.nextUpdate)),
      hasFutureRevocation: all.some(o => o.hasFutureRevocation), ...(nameFormNeighbours.length ? {nameFormNeighbour: true, nameFormNeighbours} : {})}};
}

// The observation with the statement that decides. With several, statements lists every one, for the callers that compare each
// with a time of their own.
function withStatements(observation, statements, mode, stateAt) {
  if (!statements.length) return observation;
  const {revocationTime, reason, invalidityDate} = decidingStatement(statements, mode, stateAt);
  return {...observation, status: 'REVOKED', revocationTime, reason, invalidityDate,
    revocationTimeBound: statements.some(s => s.timeBound),
    ...(statements.length > 1 ? {statements: [...statements].sort(statementOrder(mode))} : {})};
}

// history (the status history only): {carried, keyMemo}, the certificates of the stream's other records, read as carried by the
// response, and the judgements of the same-key certificates for one call.
// A same-key certificate of an X.509 responder is proven or fails, except one the issuer's key proves whose issuer name cannot be
// compared under RFC 4518 (nameForm): it is undecided, as on the MTC path.
function assessRawStatus_unchecked(input, history) {
  const undecided = [];
  const result = assessStatus(input, (target, issuer, policy, stateAt, kind, held) => {
    admittedIssuer(target, issuer, policy.issuerSha256, stateAt, undefined, undefined, {holdForm: form => held(form, true)});
    return {onUndecidedKeyCertificates: list => list.forEach(x => undecided.push(x))};
  }, false, false, history);
  const distinct = undecided.filter((u, i) => undecided.findIndex(v => v.certificate.sha256 === u.certificate.sha256) === i);
  return distinct.length ? withUndecidedKeyCertificates(result, distinct) : result;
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
  // The delegate's version fault (issuance.formFault) is not refused here: a proven revocation of its key still decides
  // (responderStatusByCrl), and its role check refuses it: cert-der.mjs admittedMtcResponder for a responder, the
  // assertVersionForm(crlIssuer) of assessStatus for a CRL issuer, and crl-der.mjs admitCrlSigner for its new-key signer.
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

const inRanges = (serial, ranges) => ranges.some(r => BigInt(r.start) <= serial && serial < BigInt(r.end));
const KEY_ENTRY_INPUT = ['MTC_POLICY', 'RAW_STATUS_INPUT'];

// responderKeyCertificates of the MTC entry (profile section P1.2.7): at most RESPONDER_KEY_CERTIFICATES entries, each a
// certificate, {certificateDer, mtcPolicy} or {certificateDer, relative}. An entry of another form, with other members, or whose
// policy or relative inputs cannot be read is RAW_STATUS_INPUT for the whole call, before any record is read; a certificate
// that does not decode is passed on and skipped where the candidates are read, an entry's policy with it. A policy and relative
// inputs belong to an MTC certificate only: an entry whose certificate decodes with an outer signature algorithm other than
// the MTC proof is RAW_STATUS_INPUT. The outer algorithm decides; one that names the MTC proof but holds none is an MTC
// certificate whose issuance cannot be decided (UNSUPPORTED).
function captureKeyEntries(value, copy) {
  if (value === undefined) return undefined;
  // The input check of the entry has refused a value that is not an array of at most RESPONDER_KEY_CERTIFICATES entries.
  const entries = [];
  for (let i = 0, n = value.length; i < n; i++) {
    const x = value[i];
    if (Buffer.isBuffer(x)) { entries.push(copy(x)); continue; }
    if (!x || typeof x !== 'object' || Array.isArray(x)) fail('RAW_STATUS_INPUT');
    const names = Object.keys(x), proof = names.find(name => name !== 'certificateDer');
    if (names.length !== 2 || !names.includes('certificateDer') || !['mtcPolicy', 'relative'].includes(proof) ||
        !Buffer.isBuffer(x.certificateDer)) fail('RAW_STATUS_INPUT');
    const certificateDer = copy(x.certificateDer);
    let decoded = true;
    try { certificate(certificateDer); } catch (error) { if (!(error instanceof DerError)) throw error; decoded = false; }
    if (decoded && !outerSignatureAlgorithm(certificateDer).equals(MTC_PROOF_ALGORITHM)) fail('RAW_STATUS_INPUT');
    try {
      if (proof === 'mtcPolicy') {
        const mtcPolicy = captureMtcPolicy(structuredClone(x.mtcPolicy));
        admittedPolicy(mtcPolicy, 'standalone');
        entries.push({certificateDer, mtcPolicy});
      } else {
        // As for the delegate's own relative inputs: captureDelegateRelative copies each member it reads.
        const relative = captureDelegateRelative(x.relative, copy);
        if (!relative || !relative.referenceCheckpoint || typeof relative.referenceCheckpoint !== 'object' ||
            !Buffer.isBuffer(relative.subtreeConsistencyProof)) fail('RAW_STATUS_INPUT');
        if (relative.policy !== undefined) admittedPolicy(relative.policy, 'relative');
        entries.push({certificateDer, relative});
      }
    } catch (error) {
      if (error?.name === 'DataCloneError' || KEY_ENTRY_INPUT.includes(error?.code)) fail('RAW_STATUS_INPUT');
      throw error;
    }
  }
  return entries;
}

// Judges another MTC certificate of the delegate's key by its issuance by the CA and its key, as admitMtcDelegate proves the
// delegate but without regard to the revoked ranges, whose serial check follows; no responder use is required. A certificate
// alone is judged under the delegate's standalone policy; an entry under its own policy or its own relative inputs,
// combined with the target's as for the delegate. Three classes, by the issuance decision and never by single codes:
// - 'proven': the issuance is proven and the key is no cosigner key;
// - 'failed': the issuance is REJECTED (any reason that is neither open nor unsupported), the entry's policy names another CA
//   (sameCa, which compares the CA and its cosigners, not requiredRoles: the entry's own requiredRoles apply to it), or the key
//   is a cosigner key;
// - {decision, reason}, cannot be decided: INDETERMINATE when the issuance is open (the MTC_ISSUANCE_OPEN class), UNSUPPORTED
//   when its reason is an unsupported one (ending in _UNSUPPORTED), which includes a form for which no proof input is given
//   and a relative entry under an LDP target, which this entry cannot prove (a stated limit).
// ranges receives, for each certificate proven or undecided, the ranges of the policy it was judged under.
// The memo key of the MTC judgements of one record: a digest of the delegate's policy, the target's policy, the form and ldp.
// A policy that cannot be written out as plain values (a Map, a BigInt, any object that is not plain) gets no key, and nothing
// is kept for it; two equal policies written in another order only miss.
export function mtcMemoKey(delegatePolicy, targetPolicy, form, ldp) {
  try {
    return digest(Buffer.from(JSON.stringify({delegate: delegatePolicy ?? null, target: targetPolicy, form, ldp: Boolean(ldp)},
      (key, value) => {
        // Another object would be written as {} and could make two policies one key.
        if (value && typeof value === 'object' && !Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype)
          throw new TypeError('policy value');
        return value;
      })));
  } catch (error) {
    if (!(error instanceof TypeError)) throw error;
    return undefined;
  }
}

function keyCertificateProver({proofs, mtcPolicy, relative, ldp, admitted, ranges}) {
  const open = policy => policy && {...policy, revokedRanges: []};
  const unsupported = reason => ({decision: 'UNSUPPORTED', reason});
  // The policy a certificate is judged under, or undefined when the entry names another CA or its relative inputs do not
  // combine with the target's (it then fails). Its ranges are known from the serial before any proof, so the candidates that
  // could not count are never proven (profile section P1.2.7).
  const ownOf = item => Buffer.isBuffer(item) ? {mtcPolicy: proofs.mtcPolicy}
    : item.mtcPolicy !== undefined ? (sameCa(item.mtcPolicy, mtcPolicy) ? {mtcPolicy: item.mtcPolicy} : undefined)
    : ldp ? {ldpRanges: item.relative.policy?.revokedRanges ?? relative.policy.revokedRanges}
    : {relative: delegateProofs(undefined, item.relative, mtcPolicy, relative).relative};
  const policyRanges = (own, cert) => own.ldpRanges ??
    ((mtcProofForm(cert.encoded) === 'relative' ? own.relative?.policy : own.mtcPolicy)?.revokedRanges ?? []);
  const prove = (item, cert) => {
    let own;
    try {
      own = ownOf(item);
      if (own === undefined) return 'failed';
      ranges.set(cert.sha256, [...policyRanges(own, cert)]);
      if (own.ldpRanges) return unsupported(RESPONDER_ROLE.unsupported);
      const unavailable = admitMtcDelegate(cert.encoded, {mtcPolicy: open(own.mtcPolicy),
        relative: own.relative && {...own.relative, policy: open(own.relative.policy)}}, admitted, RESPONDER_ROLE);
      return unavailable ? {decision: 'INDETERMINATE', reason: unavailable} : 'proven';
    } catch (error) {
      if (error instanceof DerError && error.code.endsWith('_UNSUPPORTED')) return unsupported(error.code);
      if (error instanceof DerError || KEY_ENTRY_INPUT.includes(error?.code)) return 'failed';
      throw error;
    }
  };
  // The judgement of a certificate given as bytes depends on those bytes, the delegate's policy and the admitted policy of the
  // target (its form included) alone: memoKey names them, so the status history keeps it for its call (sameKeyCertificates).
  prove.memoKey = mtcMemoKey(proofs.mtcPolicy, mtcPolicy, relative ? 'relative' : 'standalone', ldp);
  // The ranges a candidate would be judged under, from its entry alone; none when the entry cannot be read for a proof.
  prove.rangesOf = (item, cert) => {
    try {
      const own = ownOf(item);
      return own ? policyRanges(own, cert) : [];
    } catch (error) {
      if (error instanceof DerError || KEY_ENTRY_INPUT.includes(error?.code)) return [];
      throw error;
    }
  };
  return prove;
}

// The candidates that cannot be decided and would count for the key if proven (by a range here, by the responder CRL there):
// one the caller gave turns a GOOD result into INDETERMINATE with RESPONDER_KEY_CERTIFICATE_UNDECIDED, through the open channel
// (issuanceOpenFor 'RESPONDER_KEY'); one only carried, which anyone can add, changes nothing and is counted, except one
// that the issuer's key proves and whose issuer name cannot be compared under RFC 4518 (nameForm), which no one else could sign.
// A proven revocation is REJECTED before this point, and a result that is not GOOD is not changed.
// The document entries list it with the codes that leave a result open.
export const RESPONDER_KEY_CERTIFICATE_UNDECIDED = 'RESPONDER_KEY_CERTIFICATE_UNDECIDED';
function withUndecidedKeyCertificates(result, undecided) {
  const given = undecided.find(u => u.given || u.nameForm);
  const carried = new Set(undecided.filter(u => !u.given).map(u => u.certificate.sha256)).size;
  const counted = carried ? {...result, undecidedCarriedKeyCertificates: carried} : result;
  if (!given || result.decision !== 'GOOD') return counted;
  return {...counted, decision: 'INDETERMINATE', reasons: [RESPONDER_KEY_CERTIFICATE_UNDECIDED, ...result.reasons],
    issuanceOpenFor: 'RESPONDER_KEY', undecidedKeyCertificate: {certificateSha256: given.certificate.sha256,
      issuanceDecision: given.decision, issuanceReason: given.reason}};
}

// carried (the status history only): certificates of the stream's other records, read as carried by the response.
// onCarried receives the SHA-256 of each undecided carried certificate that is counted.
// keyMemo (the status history only): its judgements of the same-key certificates for one call (sameKeyCertificates).
function assessRawMtcStatus_unchecked(input, {afterExpiry = false, carried = [], onCarried, keyMemo, carryHeld = false, targetHold, conflictOnly = false, announcedWithinInterval = false, onAttribution} = {}) {
  if (!input || typeof input !== 'object') fail('RAW_STATUS_INPUT');
  // A copy of each; with the history's memo, one copy per certificate for the whole call, so that its parse is kept too.
  const copies = keyMemo ? (keyMemo.copies ??= new WeakMap()) : undefined;
  const carriedKeyCertificates = carried.map(der => {
    let copy = copies?.get(der);
    if (copy === undefined) { copy = Buffer.from(der); copies?.set(der, copy); }
    return copy;
  });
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
    responderKeyCertificates: captureKeyEntries(input.responderKeyCertificates, copy),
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
  const undecidedKeys = [];
  const admitDelegate = (...args) => {
    const code = admitMtcDelegate(...args);
    if (code) open = {code, issuanceOpenFor: 'DELEGATE'};
  };
  const result = assessStatus(captured, (target, issuer, policy, stateAt, kind, held) => {
    // Every key state time given to this entry is its own state time.
    for (const p of [mtcPolicy, responderMtcPolicy, responderRelative?.policy, crlIssuerMtcPolicy, crlIssuerRelative?.policy,
      crlIssuerSignerMtcPolicy, crlIssuerSignerRelative?.policy])
      if (p?.keyStateTime !== undefined && p.keyStateTime !== String(stateAt)) throw new DerError('MTC_POLICY');
    const issuance = ldp
      ? assessRawMtcLdpResponseBeforeFormCheck({certificateDer: target.encoded, policy: relative.policy,
        responseBytes: relative.ldpResponseBytes})
      : relative ? assessRawMtcRelativeIssuanceBeforeFormCheck({certificateDer: target.encoded, ...relative})
        : assessRawMtcIssuanceBeforeFormCheck({certificateDer: target.encoded, policy: mtcPolicy});
    // The target's version fault is held until its revocation has decided.
    if (issuance.formFault) held('DER_MALFORMED', true);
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
        minSerial: admitted.minSerial, maxSerial: admitted.maxSerial, afterExpiry, holdForm: form => held(form, true)});
    // A delegated responder signs the OCSP record instead of the CA; an indirect CRL issuer signs the CRL
    // (MTC -08 section 5.4 rules out the ordinary one-level issuance by the CA, so it is proven as a delegate).
    if (kind === 'OCSP' && captured.responderDer !== undefined) {
      const proofs = delegateProofs(responderMtcPolicy, responderRelative, mtcPolicy, relative);
      admitDelegate(captured.responderDer, proofs, admitted, RESPONDER_ROLE);
      // An entry policy with the CA ID of the target's policy but other cosigner rows contradicts it about one CA: the call is
      // refused, as for the delegate's own inputs above, before any candidate is read. The delegate's policies are sameCa with
      // the target's once delegateProofs returns, so the comparison is the same against either. Another CA ID changes nothing.
      for (const entry of captured.responderKeyCertificates ?? []) {
        const stated = Buffer.isBuffer(entry) ? undefined : entry.mtcPolicy ?? entry.relative?.policy;
        if (stated !== undefined && stated.caIdHex === mtcPolicy.caIdHex && !sameCa(stated, mtcPolicy))
          throw new DerError('MTC_POLICY');
      }
      // The other certificates of the delegate's key (profile section P1.2.7): a revoked range of the delegate's policy or of
      // the entry's own policy that holds the serial of one revokes the key, at any time, since a range has neither a reason
      // nor a date. The given entries are read before those carried from other records and then those the response carries.
      const own = mtcProofForm(captured.responderDer) === 'relative' ? proofs.relative?.policy : proofs.mtcPolicy;
      const ranges = new Map(), proveMtc = keyCertificateProver({proofs, mtcPolicy, relative, ldp, admitted, ranges});
      let carried = [];
      try { carried = ocspCertificates(captured.recordDer); } catch (error) { if (!(error instanceof DerError)) throw error; }
      // Only a candidate whose serial is in such a range is proven; the ranges are those of the policy it is judged under.
      const inRange = c => inRanges(BigInt(`0x${c.serial}`), [...(own?.revokedRanges ?? []), ...(ranges.get(c.sha256) ?? [])]);
      const matters = (cert, item) => { ranges.set(cert.sha256, [...proveMtc.rangesOf(item, cert)]); return inRange(cert); };
      const {found, undecided} = sameKeyCertificates(certificate(captured.responderDer), issuer,
        captured.responderKeyCertificates ?? [], [...carriedKeyCertificates, ...carried], false, proveMtc, matters, keyMemo);
      // matters let only candidates in range be judged, so every one found or undecided here is in range.
      if (found.length) throw new DerError('RESPONDER_REVOKED');
      undecided.forEach(x => undecidedKeys.push(x));
      return {mtcResponder: true, proveMtc, carriedKeyCertificates, keyMemo,
        onUndecidedKeyCertificates: list => list.forEach(x => undecidedKeys.push(x))};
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
  }, true, input.negativeEvidence === true, {carryHeld, targetHold, conflictOnly, announcedWithinInterval, announcedGoodRecord: afterExpiry, attributeOnly: onAttribution !== undefined,
    onAttribution,
    unprovenDelegate: () => open?.issuanceOpenFor === 'DELEGATE'});
  // Of a candidate seen by the ranges and by the CRL the first entry stands; the given are read first on both. An open issuance
  // already leaves no GOOD result, so only the count can change it.
  const distinct = undecidedKeys.filter((u, i) => undecidedKeys.findIndex(v => v.certificate.sha256 === u.certificate.sha256) === i);
  onCarried?.(distinct.filter(u => !u.given).map(u => u.certificate.sha256));
  const keyed = withUndecidedKeyCertificates(result, distinct);
  // A conflict of reasons in a response whose signer is not proven to be a delegate is no definite failure.
  if (open && (!['REJECTED', 'UNSUPPORTED'].includes(result.decision) ||
      (open.issuanceOpenFor === 'DELEGATE' && result.reasons[0] === 'OCSP_REASON_CONFLICT')))
    return {...result, decision: 'INDETERMINATE', reasons: [open.code, ...result.reasons], issuanceOpenFor: open.issuanceOpenFor,
      ...(keyed.undecidedCarriedKeyCertificates ? {undecidedCarriedKeyCertificates: keyed.undecidedCarriedKeyCertificates} : {})};
  return mtcRevision === undefined ? keyed : {...keyed, mtcRevision};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawStatus(input) {
  return classicalEntry('STATUS', input?.stateAt, input, () => assessRawStatus_unchecked(input, {announcedWithinInterval: true}));
}

export function assessRawMtcStatus(input) {
  return classicalEntry('STATUS', input?.stateAt, input, () => assessRawMtcStatus_unchecked(input, {announcedWithinInterval: true}));
}

// For the status history: the same entry, with the certificates that the stream's other records carry, which count as carried.
// onCarried receives the SHA-256 of each undecided carried certificate the record counts, so the history counts each once.
// carryHeld: a held fault of the target alone is returned with heldForm on the result of the record (assessStatus).
export function mtcStatusForHistory(input, carried, onCarried, keyMemo, {carryHeld = false} = {}) {
  return classicalEntry('STATUS', input?.stateAt, input, () => assessRawMtcStatus_unchecked(input, {carried, onCarried, keyMemo, carryHeld}));
}

// For the status history of an ordinary target: the certificates of the stream's other records count as carried.
export function statusForHistory(input, carried, keyMemo, {carryHeld = false} = {}) {
  return classicalEntry('STATUS', input?.stateAt, input, () => assessRawStatus_unchecked(input, {carried, keyMemo, carryHeld}));
}

// For the document entries (section 6.2). They decide the end of the target and of the MTC CA themselves, and their own
// classicalEntry applies the deadlines and the caller's coverage once to every signature, those of the records included.
// hold: receives the held code of the target in hold.form; without it such a target is refused as by the other entries.
// conflictOnly: the record is carried after an archive timestamp; its thisUpdate is not compared
// with its producedAt (profile section P1.2.16), and a good one is read as for a target without noRevAvail or a critical
// freshestCRL (profile section P1.2.11).
export function mtcStatusForDocument(input, hold, {conflictOnly = false, onAttribution} = {}) {
  return assessRawMtcStatus_unchecked(input, {afterExpiry: true, targetHold: hold, conflictOnly, onAttribution});
}
