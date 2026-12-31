import {X509Certificate, createHash} from 'node:crypto';
import {capturePremises, captureHead, headObservation, laterHeadEntries, witnessHead, capturePublicationPolicy} from './history-resolution.mjs';
import {isHold, mtcStatusForHistory, statementTime, statusForHistory} from './raw-status.mjs';
import {carriedDelegates, ocspCertificates, ocspSignedBy} from './ocsp-der.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';
import {certificate, checkClassicalCoverage, checkClassicalDeadlines, classicalEntry, formFault, spkiKeyFault, validityTimes} from './cert-der.mjs';
import {DerError, greatest, least} from './der.mjs';
import {crlIssuerField, issuerNaming} from './crl-der.mjs';

const fail = code => { const e = new Error(code); e.code = code; throw e; };
const instant = value => Number.isSafeInteger(value) && value >= 0;
const printable = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const FOREVER = Number.MAX_SAFE_INTEGER;
const OTHER_TARGET = ['OCSP_TARGET_NOT_FOUND', 'CRL_ISSUER_MISMATCH'];
// Only these depend on the query time raw-status is called with; every other
// reason is a defect or an unadmitted input for this stream.
const TIME_ONLY = ['STATUS_INTERVAL_NOT_COVERED', 'REVOCATION_AFTER_STATE_TIME'];

function captureStream(value) {
  if (!value || typeof value !== 'object') fail('HISTORY_INPUT');
  const stream = {profileId: value.profileId, role: value.role, subjectId: value.subjectId,
    scope: value.scope, sourceId: value.sourceId, kind: value.kind,
    issuerSha256: value.issuerSha256, crlDistributionPoint: value.crlDistributionPoint,
    compromiseMode: value.compromiseMode,
    ...(value.targetSha256 === undefined ? {} : {targetSha256: value.targetSha256}),
    // An indirect CRL stream names its admitted CRL issuer certificate.
    ...(value.crlIssuerSha256 === undefined ? {} : {crlIssuerSha256: value.crlIssuerSha256}),
    // An indirect CRL stream may name that issuer's new key after its own rollover.
    ...(value.crlIssuerSignerSha256 === undefined ? {} : {crlIssuerSignerSha256: value.crlIssuerSignerSha256}),
    // A stream may name the CA's new-key CRL signer after a key rollover.
    ...(value.ocspSignerSha256 === undefined ? {} : {ocspSignerSha256: value.ocspSignerSha256}),
    ...(value.crlSignerSha256 === undefined ? {} : {crlSignerSha256: value.crlSignerSha256}),
    // A stream may name the CA CRL that shows its delegated responder's own status.
    ...(value.responderCrlSha256 === undefined ? {} : {responderCrlSha256: value.responderCrlSha256,
      responderCrlDistributionPoint: value.responderCrlDistributionPoint})};
  if (![stream.profileId, stream.subjectId, stream.scope, stream.sourceId].every(printable) ||
      stream.role !== 'certificate-status' || !['OCSP', 'CRL'].includes(stream.kind) ||
      !['use-invalidity-date', 'revocation-time-only'].includes(stream.compromiseMode) ||
      (stream.crlIssuerSignerSha256 !== undefined && (stream.crlIssuerSha256 === undefined || stream.kind !== 'CRL')) ||
      (stream.targetSha256 !== undefined && (typeof stream.targetSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(stream.targetSha256))))
    fail('HISTORY_INPUT');
  return stream;
}

// The SubjectPublicKeyInfo of a certificate, or null when it does not parse.
const faultyForm = der => { try { return formFault(certificate(der)) !== null; } catch (error) { if (error instanceof DerError) return false; throw error; } };
// A key that certificate() would mark (keyFault), and a certificate whose outer DER or SubjectPublicKeyInfo cannot be read
// strictly, give null too, before any key object exists.
const spkiOf = der => {
  if (spkiKeyFault(der)) return null;
  try { return new X509Certificate(der).publicKey.export({format: 'der', type: 'spki'}); } catch { return null; }
};

// Reasons of a CA attempt that say only that the CA did not sign the record, or may not sign OCSP.
const SIGNER_REASONS = new Set(['OCSP_RESPONDER_ID_MISMATCH', 'OCSP_SIGNER_CERT_TIME', 'OCSP_SIGNER_PRIVATE_KEY_USAGE', 'OCSP_SIGNATURE_INVALID',
  'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED', 'OCSP_SIGNING_KEY_USAGE']);
const signerFailure = reason => SIGNER_REASONS.has(reason);

// An MTC stream binds each selected responder certificate to its own issuance
// proof. An ordinary stream uses the optional digest list only as an allowlist;
// legacy proof fields on an ordinary row do not establish authorization.
function captureResponderProofs(value, mtc) {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) fail('HISTORY_INPUT');
  const proofs = new Map();
  for (let i = 0, n = value.length; i < n; i++) {
    const row = value[i];
    if (!row || typeof row !== 'object') fail('HISTORY_INPUT');
    let digest, standalone, relative;
    try {
      digest = row.certificateSha256;
      standalone = row.mtcPolicy;
      relative = row.relative;
    } catch { fail('HISTORY_INPUT'); }
    const hasStandalone = standalone !== undefined;
    const hasRelative = relative !== undefined;
    if (typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest) ||
        proofs.has(digest) || (mtc ? hasStandalone === hasRelative : hasStandalone && hasRelative))
      fail('HISTORY_INPUT');
    proofs.set(digest, mtc ? hasStandalone ? {mtcPolicy: standalone} : {relative} : {});
  }
  return proofs;
}

// Retained responder certificates need not be carried inside BasicOCSPResponse.
// Capture each caller-supplied original once; an exact duplicate in the response
// is handled at signer selection rather than counted as a second signer.
function captureResponderCertificates(value, kind) {
  if (value === undefined) return [];
  if (kind !== 'OCSP') fail('HISTORY_INPUT');
  let count;
  try {
    if (!Array.isArray(value)) fail('HISTORY_INPUT');
    count = value.length;
  } catch { fail('HISTORY_INPUT'); }
  if (!Number.isSafeInteger(count) || count < 0) fail('HISTORY_INPUT');
  const certificates = [];
  for (let i = 0; i < count; i++) {
    let candidate;
    try { candidate = value[i]; } catch { fail('HISTORY_INPUT'); }
    const certificate = snapshotMtcBuffer(candidate, 'HISTORY_INPUT');
    if (certificates.some(previous => previous.equals(certificate))) fail('HISTORY_INPUT');
    certificates.push(certificate);
  }
  return certificates;
}

const issuerIncomparable = (recordDer, issuerDer) => {
  const field = crlIssuerField(recordDer);
  if (field === null) return false;
  try {
    return issuerNaming(field, certificate(issuerDer).subject) === 'INCOMPARABLE';
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
};

// Each logged entry is one original DER record of the stream's admitted kind.
function observe(entry, context) {
  const {stream, targetDer, issuerDer, crlIssuerDer, crlIssuerProof, crlIssuerSignerDer, crlIssuerSignerProof, responderCrlDer, crlSignerDer, ocspSignerDer, mtcPolicy, relative, responderProofs, responderCertificates, evaluatedAt, classical} = context;
  // The monitored head is the receipt; evaluatedAt bounds every record time.
  const input = {kind: stream.kind, recordDer: entry, targetDer, issuerDer,
    ...(crlIssuerDer === undefined ? {} : {crlIssuerDer}),
    // Each indirect CRL is read under the issuer's old or new key by raw-status.
    ...(crlIssuerSignerDer === undefined ? {} : {crlIssuerSignerDer}),
    // An MTC stream's CRL issuer is proven as a delegate of the CA.
    ...(crlIssuerProof?.mtcPolicy === undefined ? {} : {crlIssuerMtcPolicy: crlIssuerProof.mtcPolicy}),
    ...(crlIssuerProof?.relative === undefined ? {} : {crlIssuerRelative: crlIssuerProof.relative}),
    ...(crlIssuerSignerProof?.mtcPolicy === undefined ? {} : {crlIssuerSignerMtcPolicy: crlIssuerSignerProof.mtcPolicy}),
    ...(crlIssuerSignerProof?.relative === undefined ? {} : {crlIssuerSignerRelative: crlIssuerSignerProof.relative}),
    stateAt: Math.min(evaluatedAt, context.targetNotAfter), knownAt: evaluatedAt,
    policy: {issuerSha256: stream.issuerSha256, sourceId: stream.sourceId,
      crlDistributionPoint: stream.crlDistributionPoint, compromiseMode: stream.compromiseMode,
      ...(stream.crlIssuerSha256 === undefined ? {} : {crlIssuerSha256: stream.crlIssuerSha256}),
      ...(stream.crlIssuerSignerSha256 === undefined ? {} : {crlIssuerSignerSha256: stream.crlIssuerSignerSha256}),
      ...(stream.crlSignerSha256 === undefined ? {} : {crlSignerSha256: stream.crlSignerSha256}),
      ...(stream.ocspSignerSha256 === undefined ? {} : {ocspSignerSha256: stream.ocspSignerSha256}),
      ...(stream.responderCrlSha256 === undefined ? {} : {responderCrlSha256: stream.responderCrlSha256,
        responderCrlDistributionPoint: stream.responderCrlDistributionPoint})},
    admittedReceipt: {recordSha256: createHash('sha256').update(entry).digest('hex'),
      observedAt: evaluatedAt, sourceId: stream.sourceId}, ...classical};
  // An MTC target is standalone (mtcPolicy) or landmark-relative (relative, the section 3.5
  // inputs); without either the target is an ordinary certificate.
  // keyCertificates: other certificates of the delegate's key from the stream's other records. For an MTC target they are read
  // as carried by the response (an undecided one is counted, not given), for an ordinary target beside the responder CRL as well.
  const assess = (responderDer, proof = {}, signerDer, keyCertificates = []) => {
    const mtc = relative !== undefined || mtcPolicy !== undefined;
    const base = signerDer === undefined ? input : {...input, [stream.kind === 'CRL' ? 'crlSignerDer' : 'ocspSignerDer']: signerDer};
    // A carried delegate on a stream that names the CA's new key may have been issued by it.
    const one = responderDer === undefined ? base : {...base, responderDer,
      ...(stream.kind === 'OCSP' && ocspSignerDer !== undefined ? {ocspSignerDer} : {}),
      ...(responderCrlDer === undefined ? {} : {responderCrlDer}),

      ...(proof.mtcPolicy === undefined ? {} : {responderMtcPolicy: proof.mtcPolicy}),
      ...(proof.relative === undefined ? {} : {responderRelative: proof.relative})};
    // Each record reads the stream certificates of its own delegate's key, so records of two keys read disjoint sets: the
    // history counts the distinct certificates over all records.
    const counted = shas => { for (const s of shas) (context.undecidedCarried ??= new Set()).add(s); };
    // One record of each same-key judgement per call (context is made once per call, for its head and later heads), so a
    // certificate many records carry is verified once.
    const memo = context.keyMemo ??= new Map();
    // A held fault of the target is carried on the result of the record (heldForm), which the history decides.
    const carry = {carryHeld: true};
    return relative !== undefined ? mtcStatusForHistory({...one, relative}, keyCertificates, counted, memo, carry)
      : mtcPolicy === undefined ? statusForHistory(one, keyCertificates, memo, carry)
      : mtcStatusForHistory({...one, mtcPolicy}, keyCertificates, counted, memo, carry);
  };
  let result = assess(undefined);
  // A stream that names a rolled-over CA key reads each CRL under the target's issuer first and, when
  // that key did not sign it, under the new-key signer, so CRLs of both keys in one stream each resolve.
  // A CRL whose issuer field cannot be compared and that the old key did not sign (CRL_ISSUER_MISMATCH) is tried
  // under the new key too: it is another issuer's CRL only when neither key signed it.
  if (stream.kind === 'CRL' && crlSignerDer !== undefined && (result.reasons[0] === 'CRL_SIGNATURE_INVALID' ||
      (result.reasons[0] === 'CRL_ISSUER_MISMATCH' && issuerIncomparable(entry, issuerDer))))
    result = assess(undefined, {}, crlSignerDer);
  // Likewise an OCSP stream that names a rolled-over CA key tries that key after the old one and before
  // any carried delegate; when the new key signed the record, its own result stands, whatever rule it fails.
  let newKeySigned = false;
  if (stream.kind === 'OCSP' && ocspSignerDer !== undefined && signerFailure(result.reasons[0]) &&
      ocspSignedBy(entry, ocspSignerDer, {directMtcCa: false})) {
    newKeySigned = true;
    result = assess(undefined, {}, ocspSignerDer);
  }
  // Try the CA before any delegate. Then select one signing certificate from
  // the response's certs and independently retained responder originals. The
  // selected delegate still passes every section 3.2 check, including its
  // certificate-specific issuance proof when the stream lists such proofs.
  if (stream.kind === 'OCSP' && !newKeySigned && signerFailure(result.reasons[0])) {
    // A certificate of the CA's own key is the CA, not a delegate: its attempt already decided it.
    // Both CA keys, the target issuer's and a rolled-over one the stream names, are the CA, not delegates.
    const caKeys = [spkiOf(issuerDer), ...(ocspSignerDer === undefined ? [] : [spkiOf(ocspSignerDer)])].filter(Boolean);
    const carried = carriedDelegates(entry, der => ({der, signs: ocspSignedBy(entry, der,
      {directMtcCa: relative !== undefined || mtcPolicy !== undefined})}),
      x => x.signs && !caKeys.some(k => spkiOf(x.der)?.equals(k)));
    const external = responderCertificates.filter(der =>
      !carried.outcomes.some(row => row.der.equals(der))).map(der => ({der,
        signs: ocspSignedBy(entry, der,
          {directMtcCa: relative !== undefined || mtcPolicy !== undefined})})).filter(x =>
      x.signs && !caKeys.some(k => spkiOf(x.der)?.equals(k)));
    // A carried certificate with a version or cA form fault takes no part in the choice
    // when another certificate that signs the record is there; alone it is the delegate and its role check refuses its form.
    const all = [...carried.signers, ...external];
    const right = carried.signers.filter(x => !faultyForm(x.der));
    const signers = all.length > 1 && right.length + external.length ? [...right, ...external] : all;
    if (signers.length > 1) fail('OCSP_RESPONDER_AMBIGUOUS');
    const selected = signers[0];
    if (selected) {
      let proof = {};
      if (responderProofs !== undefined) {
        proof = responderProofs.get(createHash('sha256').update(selected.der).digest('hex'));
        if (proof === undefined) fail('OCSP_RESPONDER_CERT_UNSUPPORTED');
      }
      // Other certificates of the selected delegate's key that the logged responses of the stream carry show its key's revocation
      // in the responder CRL and, for an MTC delegate, in the revoked ranges of its policy (profile section P1.2.7). One among
      // responderCertificates or carried with the delegate could sign the record too, so the record is ambiguous before this point.
      // Every one is read, with no limit: only those whose serial matters are verified, and one that does not verify takes no
      // place (sameKeyCertificates).
      // The stream is indexed once per call, by key, each certificate once in stream order, so a record costs only the
      // certificates of its own key.
      const key = spkiOf(selected.der), self = selected.der.toString('base64');
      const mtcTarget = relative !== undefined || mtcPolicy !== undefined;
      if (key && !context.streamByKey) {
        context.streamByKey = new Map();
        const held = new Set();
        for (const der of context.streamCertificates) {
          const id = der.toString('base64'), spki = spkiOf(der)?.toString('hex');
          if (held.has(id) || spki === undefined) continue;
          held.add(id);
          if (!context.streamByKey.has(spki)) context.streamByKey.set(spki, []);
          context.streamByKey.get(spki).push({id, der});
        }
      }
      const others = (responderCrlDer !== undefined || mtcTarget) && key
        ? (context.streamByKey.get(key.toString('hex')) ?? []).filter(x => x.id !== self).map(x => x.der) : [];
      result = assess(selected.der, proof, undefined, others);
    }
  }
  // A held fault of the target does not stop the reading (profile section P1.2.19): the record is read as for the same target
  // without the fault, and the history decides once every head is read.
  if (result.heldForm !== undefined) {
    context.heldForm ??= result.heldForm;
    if (result.decision !== 'REVOKED') context.heldUnrevoked = true;
  }
  // An issuance that lacks only a cosigner key leaves the history open; the caller reports it after every failure.
  if (result.issuanceOpenFor) {
    context.issuanceOpen ??= result.reasons[0];
    result = {...result, reasons: result.reasons.slice(1)};
    // Two reasons in a response whose signer is not proven to be a delegate are no failure (profile section P1.2.8).
    if (result.issuanceOpenFor === 'DELEGATE' && result.reasons[0] === 'OCSP_REASON_CONFLICT') result.reasons = [];
  }
  if (OTHER_TARGET.includes(result.reasons[0])) return null;
  // A record about a noRevAvail target, or a good one about a target that needs its freshest CRL, shows no state unless it revokes
  // the target. It keeps its issue time, and the second is a failure unless a revocation gives a DENY fact.
  if (['TARGET_NO_REVOCATION_AVAILABLE', 'CRL_FRESHEST_REQUIRED'].includes(result.reasons[0])) {
    if (result.reasons[0] === 'CRL_FRESHEST_REQUIRED') context.freshestRequired = true;
    return {status: 'NO_STATE', reason: result.reasons[0], issuedAt: stream.kind === 'OCSP' ? result.producedAt : result.thisUpdate, holdTime: null};
  }
  // A CRL issued after the target expired that may have dropped it shows nothing about the target.
  if (['CRL_TARGET_EXPIRED_BEFORE_CRL', 'OCSP_TARGET_EXPIRED_BEFORE_RESPONSE'].includes(result.reasons[0]))
    return {status: 'EXPIRED_BEFORE_RECORD', reason: result.reasons[0], issuedAt: stream.kind === 'OCSP' ? result.producedAt : result.thisUpdate, thisUpdate: result.thisUpdate,
      nextUpdate: result.nextUpdate, recordSha256: result.recordSha256};
  // A held certificate is suspended from holdTime (RFC 5280 section 5.3.1).
  const held = ['CRL_CERTIFICATE_ON_HOLD', 'OCSP_CERTIFICATE_ON_HOLD'].includes(result.reasons[0]);
  // A hold does not hide what the record leaves open about a revocation.
  if (held && result.openBehindHold !== undefined) fail(result.openBehindHold);
  if (!held && result.reasons.length && !TIME_ONLY.includes(result.reasons[0])) fail(result.reasons[0]);
  if (!['GOOD', 'REVOKED', 'UNKNOWN'].includes(result.status)) fail('HISTORY_STATUS_RECORD');
  const issuedAt = stream.kind === 'OCSP' ? result.producedAt : result.thisUpdate;
  // A revocation does not hide an earlier hold of the same record, or one that may have begun earlier (timeBound).
  // timeBound: the time of the hold is only the latest at which it can have begun (a revokedGroups group without invalidityDate).
  const stated = (result.statements ?? []).filter(isHold).map(s => ({from: statementTime(s, stream.compromiseMode), timeBound: s.timeBound === true}));
  const holds = held ? (result.statements ? stated : [{from: result.holdTime, timeBound: result.revocationTimeBound === true}]) :
    result.status !== 'REVOKED' ? [] : stated.filter(h => h.timeBound || h.from < statementTime(result, stream.compromiseMode));
  // A hold dated after the end of the certificate is read as REVOKED, since it is not in force at the time of reading.
  const onlyHeld = (result.statements ?? [result]).every(isHold);
  return {status: held ? 'HELD' : result.status, onlyHeld, holds, holdTime: holds.length ? least(holds.map(h => h.from)) : null, issuedAt, thisUpdate: result.thisUpdate,
    nextUpdate: result.nextUpdate, revocationTime: result.revocationTime, expiredCertsOnCrl: result.expiredCertsOnCrl ?? null,
    archiveCutoff: result.archiveCutoff ?? null,
    invalidityDate: result.invalidityDate, recordSha256: result.recordSha256};
}

// Each hold that a record states, with its beginning and the times of the record. unknownFrom: the time from which the hold leaves
// the state unknown. A hold whose time is only an upper bound may have begun at any time after the latest good record with an
// earlier thisUpdate, or from the target's notBefore if there is none. Its release is judged by its stated time (releases).
function holdsOf(records, targetNotBefore) {
  const good = records.filter(r => r.status === 'GOOD').map(r => r.thisUpdate).sort((a, b) => a - b);
  const afterGood = time => {
    let from = 0, until = good.length;
    while (from < until) {
      const middle = (from + until) >> 1;
      if (good[middle] < time) from = middle + 1;
      else until = middle;
    }
    return from === 0 ? targetNotBefore : Math.max(targetNotBefore, good[from - 1] + 1);
  };
  return records.flatMap(r => (r.holds ?? []).map(({from, timeBound}) =>
    ({record: r, from, unknownFrom: timeBound ? Math.min(from, afterGood(r.thisUpdate)) : from, issuedAt: r.issuedAt, thisUpdate: r.thisUpdate})));
}

// A complete good record issued after the target expired (expiredCertsOnCRL or archiveCutoff at or before its notAfter)
// shows no revocation over the target's validity, but not that a hold which an earlier record states never was: the
// state is unknown from each hold to its release. No state after expiry is claimed, and the facts do not overlap.
function expiredFacts(stated, releasedAt, {targetNotBefore, targetNotAfter}, fact) {
  const facts = [];
  let from = targetNotBefore;
  const allow = until => { if (from < until) facts.push(fact(from, until, 'ALLOW')); };
  const holds = stated.filter(h => h.unknownFrom < targetNotAfter)
    .map(h => ({stateFrom: h.unknownFrom, stateUntil: Math.min(releasedAt(h), targetNotAfter)})).sort((a, b) => a.stateFrom - b.stateFrom);
  let last = null;
  for (const hold of holds) {
    if (last && hold.stateFrom <= last.stateUntil) last.stateUntil = Math.max(last.stateUntil, hold.stateUntil);
    else {
      allow(hold.stateFrom);
      facts.push(last = fact(hold.stateFrom, hold.stateUntil, 'UNKNOWN'));
    }
    from = Math.max(from, last.stateUntil);
  }
  allow(targetNotAfter);
  return facts;
}

// Converts original status records from one monitored head into history.mjs
// certificate-status facts only under the independently admitted premises of
// section 3.3.2. Without them the publication result is returned unchanged.
// PQ-first S2: the entry is gated at evaluatedAt (HISTORY). The S2 configuration is read once, before the entry
// runs, and the same frozen copy decides both this gate and each raw status reading inside it.
export function resolveStatusHistory(input) {
  const classical = Object.freeze({classicalDeadlines: checkClassicalDeadlines(input?.classicalDeadlines),
    classicalCoverage: checkClassicalCoverage(input?.classicalCoverage)});
  return classicalEntry('HISTORY', input?.evaluatedAt, classical, () => resolveStatusHistory_unchecked(input, classical));
}

function resolveStatusHistory_unchecked(input, classical) {
  if (!input || typeof input !== 'object') fail('HISTORY_INPUT');
  const suppliedResponderCertificates = input.responderCertificates;
  const suppliedResponderProofs = input.responderProofs;
  const mtcPolicy = input.mtcPolicy;
  const relative = input.relative;
  const {evaluatedAt} = input;
  const stream = captureStream(input.statusPolicy);
  const responderCertificates = captureResponderCertificates(suppliedResponderCertificates, stream.kind);
  const premises = capturePremises(input.premises);
  const resolutionHead = captureHead(input.resolutionHead);
  const laterInput = input.laterHeads === undefined ? [] : input.laterHeads;
  const publicationPolicy = capturePublicationPolicy(input.publicationPolicy);
  // The target is read from the input once: every later use is of this copy.
  const suppliedTarget = input.targetDer;
  const targetDer = Buffer.isBuffer(suppliedTarget) ? Buffer.from(suppliedTarget) : suppliedTarget;
  if (!Buffer.isBuffer(targetDer) || !Buffer.isBuffer(input.issuerDer) ||
      !Array.isArray(laterInput) || !instant(evaluatedAt) || !publicationPolicy ||
      (mtcPolicy !== undefined && relative !== undefined) ||
      (input.crlIssuerDer !== undefined && (stream.crlIssuerSha256 === undefined || !Buffer.isBuffer(input.crlIssuerDer))) ||
      (input.crlIssuerProof !== undefined && (input.crlIssuerDer === undefined || !input.crlIssuerProof || typeof input.crlIssuerProof !== 'object')) ||
      (input.crlIssuerSignerProof !== undefined && (input.crlIssuerSignerDer === undefined || stream.crlIssuerSignerSha256 === undefined ||
        !input.crlIssuerSignerProof ||
        typeof input.crlIssuerSignerProof !== 'object')))
    fail('HISTORY_INPUT');
  const laterHeads = [];
  for (let i = 0, n = laterInput.length; i < n; i++) laterHeads.push(captureHead(laterInput[i]));
  // The platform still reads the target first, as before; its times come from this component (cert-der.mjs validityTimes),
  // since a platform date of a time it cannot read is not the same on every version.
  const targetTimes = validityTimes(targetDer, new X509Certificate(targetDer));
  const context = {stream, targetDer,
    targetNotBefore: targetTimes.notBefore,
    targetNotAfter: targetTimes.notAfter,
    issuerDer: Buffer.from(input.issuerDer), mtcPolicy, relative, classical,
    ...(stream.crlIssuerSha256 === undefined || !Buffer.isBuffer(input.crlIssuerDer) ? {} : {crlIssuerDer: Buffer.from(input.crlIssuerDer)}),
    ...(input.crlIssuerProof === undefined ? {} : {crlIssuerProof: {mtcPolicy: input.crlIssuerProof?.mtcPolicy,
      relative: input.crlIssuerProof?.relative}}),
    ...(input.crlIssuerSignerProof === undefined ? {} : {crlIssuerSignerProof: {mtcPolicy: input.crlIssuerSignerProof?.mtcPolicy,
      relative: input.crlIssuerSignerProof?.relative}}),
    responderProofs: captureResponderProofs(suppliedResponderProofs,
      mtcPolicy !== undefined || relative !== undefined),
    responderCertificates,
    ...(stream.crlSignerSha256 === undefined || !Buffer.isBuffer(input.crlSignerDer) ? {} : {crlSignerDer: Buffer.from(input.crlSignerDer)}),
    ...(stream.crlIssuerSignerSha256 === undefined || !Buffer.isBuffer(input.crlIssuerSignerDer) || !Buffer.isBuffer(input.crlIssuerDer) ? {}
      : {crlIssuerSignerDer: Buffer.from(input.crlIssuerSignerDer)}),
    ...(stream.ocspSignerSha256 === undefined || !Buffer.isBuffer(input.ocspSignerDer) ? {} : {ocspSignerDer: Buffer.from(input.ocspSignerDer)}),
    ...(stream.responderCrlSha256 === undefined || !Buffer.isBuffer(input.responderCrlDer) ? {} : {responderCrlDer: Buffer.from(input.responderCrlDer)}),
    evaluatedAt};
  const targetSha256 = createHash('sha256').update(context.targetDer).digest('hex');
  if (stream.targetSha256 !== undefined && stream.targetSha256 !== targetSha256) fail('HISTORY_INPUT');

  const logged = witnessHead(publicationPolicy, resolutionHead, evaluatedAt);
  // The certificates every logged OCSP response of the head carries, in log order.
  context.streamCertificates = stream.kind !== 'OCSP' ? [] : logged.entries.flatMap(entry => {
    try { return ocspCertificates(entry); } catch { return []; }
  });
  // A held target whose records do not all state a revocation is not BOUNDED: where the same certificate without the fault is,
  // the held code is the result, as before (profile section P1.2.19).
  const bounded = reason => {
    if (context.heldUnrevoked) fail(context.heldForm);
    return {decision: 'BOUNDED', reason, publication: logged.result};
  };
  if (!premises) return bounded('HISTORY_PREMISES_NOT_ADMITTED');
  if (!premises.sourceRoster.includes(stream.sourceId)) return bounded('HISTORY_ROSTER_INCOMPLETE');
  if (premises.sourceRoster.length !== 1) return bounded('HISTORY_ROSTER_MISMATCH');
  const observedAt = headObservation(premises, logged, evaluatedAt, input.headTimestamp,
    resolutionHead.head.raw);

  const observed = logged.entries.map(entry => observe(entry, context)).filter(Boolean);
  // A CRL issued after the target expired that may have dropped it is not evidence and displaces no earlier record.
  const records = observed.filter(r => !['EXPIRED_BEFORE_RECORD', 'NO_STATE'].includes(r.status));
  if (context.freshestRequired && !records.some(r => r.status === 'REVOKED')) fail('CRL_FRESHEST_REQUIRED');
  if (!records.length) return bounded(observed.length ? observed[0].reason : 'HISTORY_STATUS_NOT_LOGGED');
  const latestTime = greatest(records.map(r => r.issuedAt));
  const latest = records.filter(r => r.issuedAt === latestTime);
  if (new Set(latest.map(r => r.status)).size > 1) fail('HISTORY_STATUS_CONFLICT');
  // Only a hold can be released (RFC 5280 section 5.3.1), and a revoked certificate stays on the CRLs of its validity
  // (section 3.3): a latest record without the revocation that an earlier one states contradicts it.
  const effective = r => statementTime(r, stream.compromiseMode), revoked = records.filter(r => r.status === 'REVOKED' &&
    (!r.onlyHeld || r.issuedAt === latestTime));
  if (revoked.length && latest[0].status !== 'REVOKED') fail('HISTORY_STATUS_CONFLICT');
  // Several latest records of one status count together, whatever their order in the log: the earliest revocation or
  // hold decides, and the state is known only while all of them are current. A revocation does not end, so it is known
  // while any of them is current.
  const ends = latest.map(r => r.nextUpdate).filter(end => end !== null), denied = latest[0].status === 'REVOKED';
  if (denied ? !ends.length : ends.length < latest.length) return bounded('HISTORY_STATUS_NO_NEXT_UPDATE');
  const start = r => r.status === 'REVOKED' ? effective(r) : r.holdTime ?? 0;
  const selected = [...latest].sort((a, b) => start(a) - start(b) || a.nextUpdate - b.nextUpdate || (a.recordSha256 < b.recordSha256 ? -1 : 1))[0];
  const thisUpdate = greatest(latest.map(r => r.thisUpdate)), lastEnd = greatest(ends), nextUpdate = denied ? lastEnd : least(ends);
  const publishedThrough = observedAt - premises.publicationDeadlineSeconds;
  const knowledgeThrough = Math.min(nextUpdate, publishedThrough);
  if (knowledgeThrough < selected.issuedAt || thisUpdate >= nextUpdate) return bounded('HISTORY_CUTOFF_BEFORE_RECORD');

  const base = {profileId: stream.profileId, role: stream.role, subjectId: stream.subjectId,
    scope: stream.scope, sourceId: stream.sourceId, targetSha256};
  // The earliest revocation of all records of the head decides.
  const revokedFrom = least(revoked.map(effective));
  // The first good record issued after the record of a hold shows its release when it states the status at a time after the
  // hold began and after the time for which that record states the hold.
  const releases = h => records.filter(good => good.status === 'GOOD' && good.issuedAt > h.issuedAt &&
    good.thisUpdate > Math.max(h.from, h.thisUpdate));
  const releasedAt = h => least(releases(h).map(good => good.issuedAt));
  const fact = (stateFrom, stateUntil, decision) => ({...base, stateFrom, stateUntil,
    knowledgeFrom: selected.issuedAt, knowledgeThrough, decision});
  const stated = holdsOf(records, context.targetNotBefore);
  // An announced hold that begins after the latest good record was issued is not released by it.
  const goodFacts = () => {
    const hold = least(stated.filter(h => h.unknownFrom < nextUpdate && releasedAt(h) === Infinity).map(h => h.unknownFrom));
    // A released hold is shown to have ended from the earliest thisUpdate of the good records that release it; the latest record may
    // state an earlier time.
    const from = Math.max(thisUpdate, ...stated.filter(h => releasedAt(h) !== Infinity).map(h => least(releases(h).map(good => good.thisUpdate))));
    return [...(from < Math.min(hold, nextUpdate) ? [fact(from, Math.min(hold, nextUpdate), 'ALLOW')] : []),
      ...(hold < nextUpdate ? [fact(hold, nextUpdate, 'UNKNOWN')] : [])];
  };
  // A hold leaves the state unknown from its date through the record's nextUpdate.
  const latestSet = new Set(latest);
  const heldFrom = selected.status === 'HELD' ? least(stated.filter(h => latestSet.has(h.record)).map(h => h.unknownFrom)) : null;
  const facts = selected.status === 'HELD' ? (heldFrom < nextUpdate ? [fact(heldFrom, nextUpdate, 'UNKNOWN')] : [])
    : selected.status === 'REVOKED' ? [fact(revokedFrom, FOREVER, 'DENY')]
    : selected.status === 'GOOD' && selected.issuedAt > context.targetNotAfter ? expiredFacts(stated, releasedAt, context, fact)
    : selected.status === 'GOOD' ? goodFacts() : [fact(thisUpdate, nextUpdate, 'UNKNOWN')];
  // A hold before the revocation leaves the state unknown from its date to the revocation, unless a good record
  // releases it (releases above).
  const holds = selected.status !== 'REVOKED' ? [] : stated.filter(h => h.unknownFrom < revokedFrom && releasedAt(h) === Infinity).map(h => h.unknownFrom);
  if (holds.length)
    facts.push(fact(least(holds), revokedFrom, 'UNKNOWN'));

  // A later record must follow the time through which any of the latest records is known.
  const sealedThrough = Math.min(lastEnd, publishedThrough);
  for (const {entry, notAfter} of laterHeadEntries(publicationPolicy, logged, laterHeads, evaluatedAt,
      premises.publicationDeadlineSeconds)) {
    const record = observe(entry, context);
    if (!record) continue;
    if (record.issuedAt <= sealedThrough || (notAfter !== null && record.issuedAt <= notAfter))
      fail('HISTORY_BACKDATED_RECORD');
    if (record.holdTime !== null && record.holdTime <= sealedThrough) fail('HISTORY_BACKDATED_RECORD');
    if (record.status !== 'REVOKED') continue;
    if (record.revocationTime <= sealedThrough) fail('HISTORY_BACKDATED_RECORD');
    if (stream.compromiseMode === 'use-invalidity-date' && record.invalidityDate !== null &&
        record.invalidityDate <= sealedThrough)
      facts.push({...base, stateFrom: record.invalidityDate, stateUntil: FOREVER,
        knowledgeFrom: record.issuedAt, knowledgeThrough: FOREVER, decision: 'DENY'});
  }
  if (context.freshestRequired && !facts.some(f => f.decision === 'DENY')) fail('CRL_FRESHEST_REQUIRED');
  if (context.issuanceOpen) return bounded(context.issuanceOpen);
  // A held target never gives ALLOW: unless a revocation is selected, only the DENY facts of later revocations are kept, and
  // without a DENY fact the held code is the result, after the last head.
  const kept = context.heldForm === undefined || selected.status === 'REVOKED' ? facts : facts.filter(f => f.decision === 'DENY');
  if (context.heldForm !== undefined && !kept.some(f => f.decision === 'DENY')) fail(context.heldForm);
  return {decision: 'HISTORY_FACTS_RESOLVED', reason: null, premises,
    stream: {...base, kind: stream.kind, recordSha256: selected.recordSha256,
      nextUpdate, knowledgeThrough},
    facts: kept, publication: logged.result,
    // An undecided same-key certificate from another record is carried: it changes no fact and is counted once. The bounded and
    // failed returns above carry no count.
    ...(context.undecidedCarried?.size ? {undecidedCarriedKeyCertificates: context.undecidedCarried.size} : {})};
}
