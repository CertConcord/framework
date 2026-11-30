import {createHash} from 'node:crypto';
import {capturePremises, captureHead, witnessHead} from './history-resolution.mjs';
import {assessRawTransferClaims, parseTransferEntry, verifyTransferEntry} from './raw-transfer-claims.mjs';

const fail = code => { const e = new Error(code); e.code = code; throw e; };
const instant = value => Number.isSafeInteger(value) && value >= 0;
const printable = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function capturePolicy(value) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.custodianKeys)) fail('HISTORY_INPUT');
  const custodianKeys = [];
  for (let i = 0, n = value.custodianKeys.length; i < n; i++) {
    const row = value.custodianKeys[i];
    custodianKeys.push(row && {id: row.id, publicKeySpkiBase64: row.publicKeySpkiBase64});
  }
  return {initialCustodianId: value.initialCustodianId, observerId: value.observerId,
    selectedAt: value.selectedAt, retiredAt: value.retiredAt, documentThrough: value.documentThrough,
    requiredSetSha256: value.requiredSetSha256, custodianKeys,
    observerPublicKeySpkiBase64: value.observerPublicKeySpkiBase64,
    admitsSuccessorSet: value.successorSet !== undefined};
}

// Converts the section 5.3 custody chain logged under one monitored head into
// history.mjs archive-custody facts only under the admitted premises of
// section 3.3.2. Without them the publication result is returned unchanged.
export function resolveCustodyHistory(input) {
  if (!input || typeof input !== 'object') fail('HISTORY_INPUT');
  const {evaluatedAt, profileId} = input;
  const policy = capturePolicy(input.transferPolicy);
  const premises = capturePremises(input.premises);
  const resolutionHead = captureHead(input.resolutionHead);
  const laterInput = input.laterHeads === undefined ? [] : input.laterHeads;
  const publicationPolicy = input.publicationPolicy && {
    logId: input.publicationPolicy.logId, monitorId: input.publicationPolicy.monitorId,
    logPublicKeySpkiBase64: input.publicationPolicy.logPublicKeySpkiBase64,
    monitorPublicKeySpkiBase64: input.publicationPolicy.monitorPublicKeySpkiBase64};
  if (!printable(profileId) || !Array.isArray(laterInput) || !instant(evaluatedAt) ||
      !publicationPolicy || !Array.isArray(input.supplied)) fail('HISTORY_INPUT');
  const laterHeads = [];
  for (let i = 0, n = laterInput.length; i < n; i++) laterHeads.push(captureHead(laterInput[i]));
  const keys = new Map(policy.custodianKeys.map(row => [row.id, row.publicKeySpkiBase64]));

  const logged = witnessHead(publicationPolicy, resolutionHead, evaluatedAt);
  const bounded = reason => ({decision: 'BOUNDED', reason, publication: logged.result});
  // Records of an admitted section 5.4 successor set carry its digest; this
  // resolver covers one required set and does not drop them as foreign.
  if (policy.admitsSuccessorSet) return bounded('HISTORY_SUCCESSOR_SET_UNSUPPORTED');
  const ours = item => item.row.requiredSetSha256 === policy.requiredSetSha256;
  const entries = logged.entries.map(parseTransferEntry).filter(ours);
  const handoffs = entries.filter(x => x.kind === 'handoff');
  const observations = entries.filter(x => x.kind === 'observation');
  if (!premises) return bounded('HISTORY_PREMISES_NOT_ADMITTED');
  const custodians = [...keys.keys()];
  if (!custodians.every(id => premises.sourceRoster.includes(id)))
    return bounded('HISTORY_ROSTER_INCOMPLETE');
  if (premises.sourceRoster.length !== custodians.length) return bounded('HISTORY_ROSTER_MISMATCH');
  if (handoffs.some(x => !keys.has(x.row.toId))) fail('HISTORY_ROSTER_MISMATCH');
  if (premises.headObservedAt < logged.issuedAt || premises.headObservedAt > evaluatedAt)
    fail('HISTORY_OBSERVATION_CLOCK');

  const transfer = assessRawTransferClaims({policy, requiredSetRaw: input.requiredSetRaw,
    handoffs: handoffs.map(x => ({raw: x.raw, predecessorSignature: x.predecessorSignature,
      successorSignature: x.successorSignature})),
    observations: observations.map(x => ({raw: x.raw, signature: x.signature})),
    supplied: input.supplied});
  if (transfer.decision === 'REJECTED')
    fail(transfer.observationClaims.reasons.find(r => r.code === 'TRANSFER_BYTES_MISMATCH')
      ? 'TRANSFER_BYTES_MISMATCH' : 'HISTORY_CLAIMS_REJECTED');
  // A horizon that ends before the document horizon leaves the uncovered
  // period without a fact; every other unresolved reason withholds all facts.
  const responsibilityOpen = transfer.responsibility.reasons
    .filter(r => r.code !== 'TRANSFER_HORIZON_SHORT');
  if (!handoffs.length || responsibilityOpen.length ||
      transfer.observationClaims.decision !== 'BOUND_CLAIMS')
    return bounded('HISTORY_CLAIMS_NOT_BOUND');

  const last = handoffs.at(-1).row;
  const knowledgeThrough = Math.min(last.responsibleThrough,
    premises.headObservedAt - premises.publicationDeadlineSeconds);
  if (knowledgeThrough < last.acceptedAt) return bounded('HISTORY_CUTOFF_BEFORE_RECORD');

  let lastRaw = handoffs.at(-1).raw;
  const previousValues = new Set(handoffs.map(x => x.row.previousSha256));
  const observedItems = new Map(observations.map(x => [x.row.handoffId, JSON.stringify(x.row.items)]));
  for (const later of laterHeads) {
    if (!later.anchor || later.anchor.treeSize !== logged.result.treeSize ||
        later.anchor.rootSha256 !== logged.result.rootSha256)
      fail('HISTORY_LATER_HEAD_NOT_EXTENDING');
    const next = witnessHead(publicationPolicy, later, evaluatedAt);
    for (const entry of next.entries.slice(logged.result.treeSize)) {
      const item = parseTransferEntry(entry);
      if (!ours(item)) continue;
      if (item.kind === 'observation') {
        verifyTransferEntry(item, policy.observerPublicKeySpkiBase64);
        const prior = observedItems.get(item.row.handoffId);
        if (prior !== undefined && prior !== JSON.stringify(item.row.items))
          fail('TRANSFER_BYTES_MISMATCH');
        continue;
      }
      if (!keys.has(item.row.toId) || !keys.has(item.row.fromId)) fail('HISTORY_ROSTER_MISMATCH');
      verifyTransferEntry(item, keys.get(item.row.fromId), keys.get(item.row.toId));
      if (previousValues.has(item.row.previousSha256)) fail('HISTORY_FORK');
      if (item.row.previousSha256 !== sha(lastRaw)) fail('HISTORY_SEQUENCE_GAP');
      if (item.row.acceptedAt <= knowledgeThrough) fail('HISTORY_BACKDATED_RECORD');
      previousValues.add(item.row.previousSha256);
      lastRaw = item.raw;
    }
  }

  const observedAt = new Map(observations.map(x => [x.row.handoffId, x.row.observedAt]));
  const base = {profileId, role: 'archive-custody', subjectId: `set:${policy.requiredSetSha256}`,
    scope: profileId, sourceId: publicationPolicy.logId};
  const facts = handoffs.map((x, i) => ({...base, stateFrom: x.row.acceptedAt,
    stateUntil: i + 1 < handoffs.length ? handoffs[i + 1].row.acceptedAt : x.row.responsibleThrough + 1,
    knowledgeFrom: observedAt.get(x.row.id), knowledgeThrough, decision: 'ALLOW'}))
    .filter(f => f.knowledgeFrom <= knowledgeThrough);
  return {decision: 'HISTORY_FACTS_RESOLVED', reason: null, premises,
    custody: {...base, handoffCount: handoffs.length, lastCustodianId: last.toId,
      lastResponsibleThrough: last.responsibleThrough, knowledgeThrough},
    facts, transfer, publication: logged.result};
}
