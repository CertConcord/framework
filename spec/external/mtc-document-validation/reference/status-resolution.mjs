import {X509Certificate, createHash} from 'node:crypto';
import {capturePremises, captureHead, headObservation, laterHeadEntries, witnessHead, capturePublicationPolicy} from './history-resolution.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {carriedDelegates, ocspSignedBy} from './ocsp-der.mjs';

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
    // An indirect CRL stream names its admitted CRL issuer certificate.
    ...(value.crlIssuerSha256 === undefined ? {} : {crlIssuerSha256: value.crlIssuerSha256}),
    // An indirect CRL stream may name that issuer's new key after its own rollover (draft-95).
    ...(value.crlIssuerSignerSha256 === undefined ? {} : {crlIssuerSignerSha256: value.crlIssuerSignerSha256}),
    // A stream may name the CA's new-key CRL signer after a key rollover (draft-88).
    ...(value.ocspSignerSha256 === undefined ? {} : {ocspSignerSha256: value.ocspSignerSha256}),
    ...(value.crlSignerSha256 === undefined ? {} : {crlSignerSha256: value.crlSignerSha256}),
    // A stream may name the CA CRL that shows its delegated responder's own status (draft-86).
    ...(value.responderCrlSha256 === undefined ? {} : {responderCrlSha256: value.responderCrlSha256,
      responderCrlDistributionPoint: value.responderCrlDistributionPoint})};
  if (![stream.profileId, stream.subjectId, stream.scope, stream.sourceId].every(printable) ||
      stream.role !== 'certificate-status' || !['OCSP', 'CRL'].includes(stream.kind) ||
      !['use-invalidity-date', 'revocation-time-only'].includes(stream.compromiseMode) ||
      (stream.crlIssuerSignerSha256 !== undefined && (stream.crlIssuerSha256 === undefined || stream.kind !== 'CRL')))
    fail('HISTORY_INPUT');
  return stream;
}

// The SubjectPublicKeyInfo of a certificate, or null when it does not parse.
const spkiOf = der => { try { return new X509Certificate(der).publicKey.export({format: 'der', type: 'spki'}); } catch { return null; } };

// Reasons of a CA attempt that say only that the CA did not sign the record, or may not sign OCSP.
const SIGNER_REASONS = new Set(['OCSP_RESPONDER_ID_MISMATCH', 'OCSP_SIGNER_CERT_TIME', 'OCSP_SIGNATURE_INVALID',
  'OCSP_SIGNATURE_ALGORITHM_UNSUPPORTED', 'OCSP_SIGNING_KEY_USAGE']);
const signerFailure = reason => SIGNER_REASONS.has(reason);

// A stream's section 3.2 responder proofs: each a certificate SHA-256 with a standalone mtcPolicy or the
// relative checkpoint inputs, so that a renewed responder certificate has its own proof.
function captureResponderProofs(value) {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) fail('HISTORY_INPUT');
  const proofs = new Map();
  for (let i = 0, n = value.length; i < n; i++) {
    const row = value[i];
    if (!row || typeof row !== 'object' || typeof row.certificateSha256 !== 'string' ||
        !/^[a-f0-9]{64}$/.test(row.certificateSha256) || proofs.has(row.certificateSha256) ||
        (row.mtcPolicy === undefined) === (row.relative === undefined)) fail('HISTORY_INPUT');
    proofs.set(row.certificateSha256, row.mtcPolicy === undefined ? {relative: row.relative} : {mtcPolicy: row.mtcPolicy});
  }
  return proofs;
}

// Each logged entry is one original DER record of the stream's admitted kind.
function observe(entry, context) {
  const {stream, targetDer, issuerDer, crlIssuerDer, crlIssuerProof, crlIssuerSignerDer, crlIssuerSignerProof, responderCrlDer, crlSignerDer, ocspSignerDer, mtcPolicy, relative, responderProofs, evaluatedAt} = context;
  // The monitored head is the receipt; evaluatedAt bounds every record time.
  const input = {kind: stream.kind, recordDer: entry, targetDer, issuerDer,
    ...(crlIssuerDer === undefined ? {} : {crlIssuerDer}),
    // Each indirect CRL is read under the issuer's old or new key by raw-status (draft-94).
    ...(crlIssuerSignerDer === undefined ? {} : {crlIssuerSignerDer}),
    // An MTC stream's CRL issuer is proven as a delegate of the CA (draft-85).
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
      observedAt: evaluatedAt, sourceId: stream.sourceId}};
  // An MTC target is standalone (mtcPolicy) or landmark-relative (relative, the section 3.5
  // inputs); without either the target is an ordinary certificate.
  const assess = (responderDer, proof = {}, signerDer) => {
    const base = signerDer === undefined ? input : {...input, [stream.kind === 'CRL' ? 'crlSignerDer' : 'ocspSignerDer']: signerDer};
    // A carried delegate on a stream that names the CA's new key may have been issued by it (draft-90).
    const one = responderDer === undefined ? base : {...base, responderDer,
      ...(stream.kind === 'OCSP' && ocspSignerDer !== undefined ? {ocspSignerDer} : {}),
      ...(responderCrlDer === undefined ? {} : {responderCrlDer}),
      ...(proof.mtcPolicy === undefined ? {} : {responderMtcPolicy: proof.mtcPolicy}),
      ...(proof.relative === undefined ? {} : {responderRelative: proof.relative})};
    return relative !== undefined ? assessRawMtcStatus({...one, relative})
      : mtcPolicy === undefined ? assessRawStatus(one) : assessRawMtcStatus({...one, mtcPolicy});
  };
  let result = assess(undefined);
  // A stream that names a rolled-over CA key (draft-88) reads each CRL under the target's issuer first and, when
  // that key did not sign it, under the new-key signer, so CRLs of both keys in one stream each resolve.
  if (stream.kind === 'CRL' && crlSignerDer !== undefined && result.reasons[0] === 'CRL_SIGNATURE_INVALID')
    result = assess(undefined, {}, crlSignerDer);
  // Likewise an OCSP stream that names a rolled-over CA key (draft-89) tries that key after the old one and before
  // any carried delegate; when the new key signed the record, its own result stands, whatever rule it fails.
  let newKeySigned = false;
  if (stream.kind === 'OCSP' && ocspSignerDer !== undefined && signerFailure(result.reasons[0]) &&
      ocspSignedBy(entry, ocspSignerDer, {directMtcCa: false})) {
    newKeySigned = true;
    result = assess(undefined, {}, ocspSignerDer);
  }
  // An MTC OCSP record is tried as signed by the CA first. Only when the CA did not sign it, or may not sign
  // OCSP, is each certificate the record carries tried as its section 3.2 delegated responder: exactly one
  // whose key verifies the record's signature is selected (as on the section 4.3 TSA paths), two are
  // ambiguous, and the selected one is then checked under every section 3.2 rule. When the stream lists
  // responder proofs, keyed by certificate SHA-256, the selected certificate must be listed.
  // Ordinary streams select a carried delegate by the same rule (draft-87).
  if (stream.kind === 'OCSP' && !newKeySigned && signerFailure(result.reasons[0])) {
    // A carried certificate of the CA's own key is the CA, not a delegate: the CA attempt already decided it.
    // Both CA keys, the target issuer's and a rolled-over one the stream names, are the CA, not delegates.
    const caKeys = [spkiOf(issuerDer), ...(ocspSignerDer === undefined ? [] : [spkiOf(ocspSignerDer)])].filter(Boolean);
    const {signers, selected} = carriedDelegates(entry, der => ({der, signs: ocspSignedBy(entry, der,
      {directMtcCa: relative !== undefined || mtcPolicy !== undefined})}),
      x => x.signs && !caKeys.some(k => spkiOf(x.der)?.equals(k)));
    if (signers.length > 1) fail('OCSP_RESPONDER_AMBIGUOUS');
    if (selected) {
      let proof = {};
      if (responderProofs !== undefined) {
        proof = responderProofs.get(createHash('sha256').update(selected.der).digest('hex'));
        if (proof === undefined) fail('OCSP_RESPONDER_CERT_UNSUPPORTED');
      }
      result = assess(selected.der, proof);
    }
  }
  if (OTHER_TARGET.includes(result.reasons[0])) return null;
  // A CRL issued after the target expired that may have dropped it shows nothing about the target (draft-99).
  if (['CRL_TARGET_EXPIRED_BEFORE_CRL', 'OCSP_TARGET_EXPIRED_BEFORE_RESPONSE'].includes(result.reasons[0]))
    return {status: 'EXPIRED_BEFORE_RECORD', reason: result.reasons[0], issuedAt: stream.kind === 'OCSP' ? result.producedAt : result.thisUpdate, thisUpdate: result.thisUpdate,
      nextUpdate: result.nextUpdate, recordSha256: result.recordSha256};
  // A held certificate is suspended from holdTime (RFC 5280 section 5.3.1).
  const held = ['CRL_CERTIFICATE_ON_HOLD', 'OCSP_CERTIFICATE_ON_HOLD'].includes(result.reasons[0]);
  if (!held && result.reasons.length && !TIME_ONLY.includes(result.reasons[0])) fail(result.reasons[0]);
  if (!['GOOD', 'REVOKED', 'UNKNOWN'].includes(result.status)) fail('HISTORY_STATUS_RECORD');
  const issuedAt = stream.kind === 'OCSP' ? result.producedAt : result.thisUpdate;
  return {status: held ? 'HELD' : result.status, holdTime: held ? result.holdTime : null, issuedAt, thisUpdate: result.thisUpdate,
    nextUpdate: result.nextUpdate, revocationTime: result.revocationTime, expiredCertsOnCrl: result.expiredCertsOnCrl ?? null,
    archiveCutoff: result.archiveCutoff ?? null,
    invalidityDate: result.invalidityDate, recordSha256: result.recordSha256};
}

function effectiveRevocation(record, mode) {
  return mode === 'use-invalidity-date' && record.invalidityDate !== null
    ? Math.min(record.revocationTime, record.invalidityDate) : record.revocationTime;
}

// Converts original status records from one monitored head into history.mjs
// certificate-status facts only under the independently admitted premises of
// section 3.3.2. Without them the publication result is returned unchanged.
export function resolveStatusHistory(input) {
  if (!input || typeof input !== 'object') fail('HISTORY_INPUT');
  const {evaluatedAt} = input;
  const stream = captureStream(input.statusPolicy);
  const premises = capturePremises(input.premises);
  const resolutionHead = captureHead(input.resolutionHead);
  const laterInput = input.laterHeads === undefined ? [] : input.laterHeads;
  const publicationPolicy = capturePublicationPolicy(input.publicationPolicy);
  if (!Buffer.isBuffer(input.targetDer) || !Buffer.isBuffer(input.issuerDer) ||
      !Array.isArray(laterInput) || !instant(evaluatedAt) || !publicationPolicy ||
      (input.mtcPolicy !== undefined && input.relative !== undefined) ||
      (input.crlIssuerDer !== undefined && (stream.crlIssuerSha256 === undefined || !Buffer.isBuffer(input.crlIssuerDer))) ||
      (input.crlIssuerProof !== undefined && (input.crlIssuerDer === undefined || !input.crlIssuerProof || typeof input.crlIssuerProof !== 'object')) ||
      (input.crlIssuerSignerProof !== undefined && (input.crlIssuerSignerDer === undefined || stream.crlIssuerSignerSha256 === undefined ||
        !input.crlIssuerSignerProof ||
        typeof input.crlIssuerSignerProof !== 'object')))
    fail('HISTORY_INPUT');
  const laterHeads = [];
  for (let i = 0, n = laterInput.length; i < n; i++) laterHeads.push(captureHead(laterInput[i]));
  const targetCert = new X509Certificate(input.targetDer);
  const context = {stream, targetDer: Buffer.from(input.targetDer),
    targetNotBefore: Math.floor(targetCert.validFromDate.getTime() / 1000),
    targetNotAfter: Math.floor(targetCert.validToDate.getTime() / 1000),
    issuerDer: Buffer.from(input.issuerDer), mtcPolicy: input.mtcPolicy, relative: input.relative,
    ...(stream.crlIssuerSha256 === undefined || !Buffer.isBuffer(input.crlIssuerDer) ? {} : {crlIssuerDer: Buffer.from(input.crlIssuerDer)}),
    ...(input.crlIssuerProof === undefined ? {} : {crlIssuerProof: {mtcPolicy: input.crlIssuerProof?.mtcPolicy,
      relative: input.crlIssuerProof?.relative}}),
    ...(input.crlIssuerSignerProof === undefined ? {} : {crlIssuerSignerProof: {mtcPolicy: input.crlIssuerSignerProof?.mtcPolicy,
      relative: input.crlIssuerSignerProof?.relative}}),
    responderProofs: captureResponderProofs(input.responderProofs),
    ...(stream.crlSignerSha256 === undefined || !Buffer.isBuffer(input.crlSignerDer) ? {} : {crlSignerDer: Buffer.from(input.crlSignerDer)}),
    ...(stream.crlIssuerSignerSha256 === undefined || !Buffer.isBuffer(input.crlIssuerSignerDer) || !Buffer.isBuffer(input.crlIssuerDer) ? {}
      : {crlIssuerSignerDer: Buffer.from(input.crlIssuerSignerDer)}),
    ...(stream.ocspSignerSha256 === undefined || !Buffer.isBuffer(input.ocspSignerDer) ? {} : {ocspSignerDer: Buffer.from(input.ocspSignerDer)}),
    ...(stream.responderCrlSha256 === undefined || !Buffer.isBuffer(input.responderCrlDer) ? {} : {responderCrlDer: Buffer.from(input.responderCrlDer)}),
    evaluatedAt};

  const logged = witnessHead(publicationPolicy, resolutionHead, evaluatedAt);
  const bounded = reason => ({decision: 'BOUNDED', reason, publication: logged.result});
  if (!premises) return bounded('HISTORY_PREMISES_NOT_ADMITTED');
  if (!premises.sourceRoster.includes(stream.sourceId)) return bounded('HISTORY_ROSTER_INCOMPLETE');
  if (premises.sourceRoster.length !== 1) return bounded('HISTORY_ROSTER_MISMATCH');
  const observedAt = headObservation(premises, logged, evaluatedAt, input.headTimestamp,
    resolutionHead.head.raw);

  const observed = logged.entries.map(entry => observe(entry, context)).filter(Boolean);
  // A CRL issued after the target expired that may have dropped it is not evidence and displaces no earlier record.
  const records = observed.filter(r => r.status !== 'EXPIRED_BEFORE_RECORD');
  if (!records.length) return bounded(observed.length ? observed[0].reason : 'HISTORY_STATUS_NOT_LOGGED');
  const latestTime = Math.max(...records.map(r => r.issuedAt));
  const latest = records.filter(r => r.issuedAt === latestTime);
  if (new Set(latest.map(r => r.status)).size > 1) fail('HISTORY_STATUS_CONFLICT');
  const selected = latest[0];
  if (selected.nextUpdate === null) return bounded('HISTORY_STATUS_NO_NEXT_UPDATE');
  const knowledgeThrough = Math.min(selected.nextUpdate,
    observedAt - premises.publicationDeadlineSeconds);
  if (knowledgeThrough < selected.issuedAt) return bounded('HISTORY_CUTOFF_BEFORE_RECORD');

  const base = {profileId: stream.profileId, role: stream.role, subjectId: stream.subjectId,
    scope: stream.scope, sourceId: stream.sourceId};
  // A hold leaves the state unknown from its date through the record's nextUpdate.
  const facts = [selected.status === 'HELD'
    ? {...base, stateFrom: selected.holdTime, stateUntil: selected.nextUpdate,
      knowledgeFrom: selected.issuedAt, knowledgeThrough, decision: 'UNKNOWN'}
    : selected.status === 'REVOKED'
    ? {...base, stateFrom: effectiveRevocation(selected, stream.compromiseMode), stateUntil: FOREVER,
      knowledgeFrom: selected.issuedAt, knowledgeThrough, decision: 'DENY'}
    // A CRL issued after the target expired that keeps it complete (expiredCertsOnCRL at or before its notAfter) shows
    // no revocation over the target's validity; no state after expiry is claimed (draft-99).
    : selected.status === 'GOOD' && selected.issuedAt > context.targetNotAfter
    ? {...base, stateFrom: context.targetNotBefore, stateUntil: context.targetNotAfter,
      knowledgeFrom: selected.issuedAt, knowledgeThrough, decision: 'ALLOW'}
    : {...base, stateFrom: selected.thisUpdate, stateUntil: selected.nextUpdate,
      knowledgeFrom: selected.issuedAt, knowledgeThrough,
      decision: selected.status === 'GOOD' ? 'ALLOW' : 'UNKNOWN'}];

  for (const {entry, notAfter} of laterHeadEntries(publicationPolicy, logged, laterHeads, evaluatedAt,
      premises.publicationDeadlineSeconds)) {
    const record = observe(entry, context);
    if (!record) continue;
    if (record.issuedAt <= knowledgeThrough || (notAfter !== null && record.issuedAt <= notAfter))
      fail('HISTORY_BACKDATED_RECORD');
    if (record.status === 'HELD' && record.holdTime <= knowledgeThrough) fail('HISTORY_BACKDATED_RECORD');
    if (record.status !== 'REVOKED') continue;
    if (record.revocationTime <= knowledgeThrough) fail('HISTORY_BACKDATED_RECORD');
    if (stream.compromiseMode === 'use-invalidity-date' && record.invalidityDate !== null &&
        record.invalidityDate <= knowledgeThrough)
      facts.push({...base, stateFrom: record.invalidityDate, stateUntil: FOREVER,
        knowledgeFrom: record.issuedAt, knowledgeThrough: FOREVER, decision: 'DENY'});
  }
  return {decision: 'HISTORY_FACTS_RESOLVED', reason: null, premises,
    stream: {...base, kind: stream.kind, recordSha256: selected.recordSha256,
      nextUpdate: selected.nextUpdate, knowledgeThrough},
    facts, publication: logged.result};
}
