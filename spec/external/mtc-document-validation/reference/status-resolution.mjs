import {createHash} from 'node:crypto';
import {capturePremises, captureHead, witnessHead} from './history-resolution.mjs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';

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
    compromiseMode: value.compromiseMode};
  if (![stream.profileId, stream.subjectId, stream.scope, stream.sourceId].every(printable) ||
      stream.role !== 'certificate-status' || !['OCSP', 'CRL'].includes(stream.kind) ||
      !['use-invalidity-date', 'revocation-time-only'].includes(stream.compromiseMode))
    fail('HISTORY_INPUT');
  return stream;
}

// Each logged entry is one original DER record of the stream's admitted kind.
function observe(entry, context) {
  const {stream, targetDer, issuerDer, mtcPolicy, evaluatedAt} = context;
  // The monitored head is the receipt; evaluatedAt bounds every record time.
  const input = {kind: stream.kind, recordDer: entry, targetDer, issuerDer,
    stateAt: evaluatedAt, knownAt: evaluatedAt,
    policy: {issuerSha256: stream.issuerSha256, sourceId: stream.sourceId,
      crlDistributionPoint: stream.crlDistributionPoint, compromiseMode: stream.compromiseMode},
    admittedReceipt: {recordSha256: createHash('sha256').update(entry).digest('hex'),
      observedAt: evaluatedAt, sourceId: stream.sourceId}};
  const result = mtcPolicy === undefined
    ? assessRawStatus(input) : assessRawMtcStatus({...input, mtcPolicy});
  if (OTHER_TARGET.includes(result.reasons[0])) return null;
  if (result.reasons.length && !TIME_ONLY.includes(result.reasons[0])) fail(result.reasons[0]);
  if (!['GOOD', 'REVOKED', 'UNKNOWN'].includes(result.status)) fail('HISTORY_STATUS_RECORD');
  const issuedAt = stream.kind === 'OCSP' ? result.producedAt : result.thisUpdate;
  return {status: result.status, issuedAt, thisUpdate: result.thisUpdate,
    nextUpdate: result.nextUpdate, revocationTime: result.revocationTime,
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
  const publicationPolicy = input.publicationPolicy && {
    logId: input.publicationPolicy.logId, monitorId: input.publicationPolicy.monitorId,
    logPublicKeySpkiBase64: input.publicationPolicy.logPublicKeySpkiBase64,
    monitorPublicKeySpkiBase64: input.publicationPolicy.monitorPublicKeySpkiBase64};
  if (!Buffer.isBuffer(input.targetDer) || !Buffer.isBuffer(input.issuerDer) ||
      !Array.isArray(laterInput) || !instant(evaluatedAt) || !publicationPolicy)
    fail('HISTORY_INPUT');
  const laterHeads = [];
  for (let i = 0, n = laterInput.length; i < n; i++) laterHeads.push(captureHead(laterInput[i]));
  const context = {stream, targetDer: Buffer.from(input.targetDer),
    issuerDer: Buffer.from(input.issuerDer), mtcPolicy: input.mtcPolicy, evaluatedAt};

  const logged = witnessHead(publicationPolicy, resolutionHead, evaluatedAt);
  const bounded = reason => ({decision: 'BOUNDED', reason, publication: logged.result});
  if (!premises) return bounded('HISTORY_PREMISES_NOT_ADMITTED');
  if (!premises.sourceRoster.includes(stream.sourceId)) return bounded('HISTORY_ROSTER_INCOMPLETE');
  if (premises.sourceRoster.length !== 1) return bounded('HISTORY_ROSTER_MISMATCH');
  if (premises.headObservedAt < logged.issuedAt || premises.headObservedAt > evaluatedAt)
    fail('HISTORY_OBSERVATION_CLOCK');

  const records = logged.entries.map(entry => observe(entry, context)).filter(Boolean);
  if (!records.length) return bounded('HISTORY_STATUS_NOT_LOGGED');
  const latestTime = Math.max(...records.map(r => r.issuedAt));
  const latest = records.filter(r => r.issuedAt === latestTime);
  if (new Set(latest.map(r => r.status)).size > 1) fail('HISTORY_STATUS_CONFLICT');
  const selected = latest[0];
  if (selected.nextUpdate === null) return bounded('HISTORY_STATUS_NO_NEXT_UPDATE');
  const knowledgeThrough = Math.min(selected.nextUpdate,
    premises.headObservedAt - premises.publicationDeadlineSeconds);
  if (knowledgeThrough < selected.issuedAt) return bounded('HISTORY_CUTOFF_BEFORE_RECORD');

  const base = {profileId: stream.profileId, role: stream.role, subjectId: stream.subjectId,
    scope: stream.scope, sourceId: stream.sourceId};
  const facts = [selected.status === 'REVOKED'
    ? {...base, stateFrom: effectiveRevocation(selected, stream.compromiseMode), stateUntil: FOREVER,
      knowledgeFrom: selected.issuedAt, knowledgeThrough, decision: 'DENY'}
    : {...base, stateFrom: selected.thisUpdate, stateUntil: selected.nextUpdate,
      knowledgeFrom: selected.issuedAt, knowledgeThrough,
      decision: selected.status === 'GOOD' ? 'ALLOW' : 'UNKNOWN'}];

  for (const later of laterHeads) {
    if (!later.anchor || later.anchor.treeSize !== logged.result.treeSize ||
        later.anchor.rootSha256 !== logged.result.rootSha256)
      fail('HISTORY_LATER_HEAD_NOT_EXTENDING');
    const next = witnessHead(publicationPolicy, later, evaluatedAt);
    for (const entry of next.entries.slice(logged.result.treeSize)) {
      const record = observe(entry, context);
      if (!record) continue;
      if (record.issuedAt <= knowledgeThrough) fail('HISTORY_BACKDATED_RECORD');
      if (record.status !== 'REVOKED') continue;
      if (record.revocationTime <= knowledgeThrough) fail('HISTORY_BACKDATED_RECORD');
      if (stream.compromiseMode === 'use-invalidity-date' && record.invalidityDate !== null &&
          record.invalidityDate <= knowledgeThrough)
        facts.push({...base, stateFrom: record.invalidityDate, stateUntil: FOREVER,
          knowledgeFrom: record.issuedAt, knowledgeThrough: FOREVER, decision: 'DENY'});
    }
  }
  return {decision: 'HISTORY_FACTS_RESOLVED', reason: null, premises,
    stream: {...base, kind: stream.kind, recordSha256: selected.recordSha256,
      nextUpdate: selected.nextUpdate, knowledgeThrough},
    facts, publication: logged.result};
}
