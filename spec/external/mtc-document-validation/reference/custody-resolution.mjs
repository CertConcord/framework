import {classicalEntry} from './cert-der.mjs';
import {createHash} from 'node:crypto';
import {capturePremises, captureHead, headObservation, witnessHead, laterHeadEntries, capturePublicationPolicy} from './history-resolution.mjs';
import {assertSuccessorSwitch, assessRawTransferClaims, parseTransferEntry, selectedTransferSet, splitTransferEntry,
  verifyTransferEntry} from './raw-transfer-claims.mjs';

const fail = code => { const e = new Error(code); e.code = code; throw e; };
const instant = value => Number.isSafeInteger(value) && value >= 0;
const printable = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function captureSuccessor(value) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.admittedNewItems)) fail('HISTORY_INPUT');
  const admittedNewItems = [];
  for (let i = 0, n = value.admittedNewItems.length; i < n; i++) {
    const row = value.admittedNewItems[i];
    admittedNewItems.push(row && {id: row.id, sha256: row.sha256, admittedAt: row.admittedAt});
  }
  return {selectedAt: value.selectedAt, requiredSetSha256: value.requiredSetSha256, admittedNewItems};
}

function capturePolicy(value) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.custodianKeys)) fail('HISTORY_INPUT');
  const custodianKeys = [];
  for (let i = 0, n = value.custodianKeys.length; i < n; i++) {
    const row = value.custodianKeys[i];
    custodianKeys.push(row && {id: row.id, publicKeySpkiBase64: row.publicKeySpkiBase64});
  }
  const singular = value.successorSet;
  const plural = value.successorSets;
  if (singular !== undefined && plural !== undefined) fail('HISTORY_INPUT');
  if (plural !== undefined && !Array.isArray(plural)) fail('HISTORY_INPUT');
  const successorSets = plural === undefined ? undefined : [];
  if (successorSets)
    for (let i = 0, n = plural.length; i < n; i++)
      successorSets.push(captureSuccessor(plural[i]));
  return {initialCustodianId: value.initialCustodianId, observerId: value.observerId,
    selectedAt: value.selectedAt, retiredAt: value.retiredAt, documentThrough: value.documentThrough,
    requiredSetSha256: value.requiredSetSha256, custodianKeys,
    observerPublicKeySpkiBase64: value.observerPublicKeySpkiBase64,
    successorSet: singular === undefined ? undefined : captureSuccessor(singular),
    successorSets};
}

const transferPolicy = policy => {
  const {successorSet, successorSets, ...rest} = policy;
  return successorSets !== undefined ? {...rest, successorSets} :
    successorSet === undefined ? rest : {...rest, successorSet};
};

// Converts the section 5.3 custody chain logged under one monitored head into
// history.mjs archive-custody facts only under the admitted premises of
// section 3.3.2. Without them the publication result is returned unchanged.
function resolveCustodyHistory_unchecked(input) {
  if (!input || typeof input !== 'object') fail('HISTORY_INPUT');
  const {evaluatedAt, profileId} = input;
  const policy = capturePolicy(input.transferPolicy);
  const successorSetRaw = input.successorSetRaw;
  const successorSetRaws = input.successorSetRaws;
  if (policy.successorSet !== undefined ?
      successorSetRaws !== undefined :
      policy.successorSets !== undefined ?
        successorSetRaw !== undefined || successorSetRaws === undefined :
        successorSetRaw !== undefined || successorSetRaws !== undefined)
    fail('HISTORY_INPUT');
  const premises = capturePremises(input.premises);
  const resolutionHead = captureHead(input.resolutionHead);
  const laterInput = input.laterHeads === undefined ? [] : input.laterHeads;
  const publicationPolicy = capturePublicationPolicy(input.publicationPolicy);
  if (!printable(profileId) || !Array.isArray(laterInput) || !instant(evaluatedAt) ||
      !publicationPolicy || !Array.isArray(input.supplied)) fail('HISTORY_INPUT');
  const laterHeads = [];
  for (let i = 0, n = laterInput.length; i < n; i++) laterHeads.push(captureHead(laterInput[i]));
  const keys = new Map(policy.custodianKeys.map(row => [row.id, row.publicKeySpkiBase64]));

  const logged = witnessHead(publicationPolicy, resolutionHead, evaluatedAt);
  const bounded = reason => ({decision: 'BOUNDED', reason, publication: logged.result});
  // Records of an admitted section 5.4 successor set belong to the same chain.
  const setDigests = new Set([policy.requiredSetSha256,
    ...(policy.successorSet ? [policy.successorSet.requiredSetSha256] : []),
    ...(policy.successorSets ?? []).map(row => row.requiredSetSha256)]);
  const ours = item => setDigests.has(item.row.requiredSetSha256);
  const entries = logged.entries.map(parseTransferEntry).filter(ours);
  const parsedHandoffs = entries.filter(x => x.kind === 'handoff');
  const parsedObservations = entries.filter(x => x.kind === 'observation');
  if (!premises) return bounded('HISTORY_PREMISES_NOT_ADMITTED');
  const custodians = [...keys.keys()];
  if (!custodians.every(id => premises.sourceRoster.includes(id)))
    return bounded('HISTORY_ROSTER_INCOMPLETE');
  if (premises.sourceRoster.length !== custodians.length) return bounded('HISTORY_ROSTER_MISMATCH');
  if (parsedHandoffs.some(x => !keys.has(x.row.toId) || !keys.has(x.row.fromId))) fail('HISTORY_ROSTER_MISMATCH');
  // The signature bytes split by the admitted keys of the named signers.
  const handoffs = parsedHandoffs.map(x => splitTransferEntry(x, keys.get(x.row.fromId), keys.get(x.row.toId)));
  const observations = parsedObservations.map(x => splitTransferEntry(x, policy.observerPublicKeySpkiBase64));
  const headObservedAt = headObservation(premises, logged, evaluatedAt, input.headTimestamp,
    resolutionHead.head.raw);

  const transfer = assessRawTransferClaims({policy: transferPolicy(policy),
    requiredSetRaw: input.requiredSetRaw,
    ...(policy.successorSet ? {successorSetRaw} : {}),
    ...(policy.successorSets ? {successorSetRaws} : {}),
    handoffs: handoffs.map(x => ({raw: x.raw, predecessorSignature: x.predecessorSignature,
      successorSignature: x.successorSignature})),
    observations: observations.map(x => ({raw: x.raw, signature: x.signature})),
    supplied: input.supplied,
    // A head observed before an admitted successor's selection may still end on
    // the required set; the switch then has to appear in a later head.
    ...(policy.successorSet || policy.successorSets ? {pendingObservedAt: headObservedAt} : {})});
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
    headObservedAt - premises.publicationDeadlineSeconds);
  if (knowledgeThrough < last.acceptedAt) return bounded('HISTORY_CUTOFF_BEFORE_RECORD');

  let lastRaw = handoffs.at(-1).raw;
  let lastRow = handoffs.at(-1).row;
  // Each later head carries the selected set in the same ordered chain.
  const successors = transfer.successorStates ??
    (transfer.successorState ? [transfer.successorState] : []);
  const setOrder = [policy.requiredSetSha256, ...successors.map(x => x.sha256)];
  const setStates = new Map([transfer.requiredState, ...successors]
    .map(x => [x.sha256, x]));
  const plural = policy.successorSets !== undefined;
  const orderedStates = [transfer.requiredState, ...successors];
  let currentSet = lastRow.requiredSetSha256;
  const laterSets = new Map();
  const laterHandoffs = new Map();
  const resolutionHandoffs = new Map(handoffs.map(x => [x.row.id, x.row]));
  const knownHandoffIds = new Set(resolutionHandoffs.keys());
  const previousValues = new Set(handoffs.map(x => x.row.previousSha256));
  const observedItems = new Map(observations.map(x => [x.row.handoffId, JSON.stringify(x.row.items)]));
  const laterObservations = [];
  const laterObservedIds = new Set();
  // Later heads chain under the shared section 3.3.2 rule; only the entries each adds are read.
  for (const {entry, notAfter} of laterHeadEntries(publicationPolicy, logged, laterHeads, evaluatedAt,
      premises.publicationDeadlineSeconds)) {
    const item = parseTransferEntry(entry);
    if (!ours(item)) continue;
    if (item.kind === 'observation') {
      verifyTransferEntry(item, policy.observerPublicKeySpkiBase64);
      if (plural && (item.row.version !== 1 || item.row.observerId !== policy.observerId))
        fail('TRANSFER_OBSERVATION');
      const prior = observedItems.get(item.row.handoffId);
      if (prior !== undefined && prior !== JSON.stringify(item.row.items))
        fail('TRANSFER_BYTES_MISMATCH');
      if (plural) {
        if (laterObservedIds.has(item.row.handoffId)) fail('TRANSFER_OBSERVATION');
        laterObservedIds.add(item.row.handoffId);
        laterObservations.push(item.row);
        observedItems.set(item.row.handoffId, JSON.stringify(item.row.items));
        continue;
      }
      const successor = transfer.successorState;
      if (laterSets.get(item.row.handoffId) === successor?.sha256 &&
          (item.row.requiredSetSha256 !== successor.sha256 || item.row.items.some(x =>
            !successor.items.some(y => y.id === x.id && y.sha256 === x.sha256))))
        fail('TRANSFER_OBSERVATION');
      continue;
    }
    if (!keys.has(item.row.toId) || !keys.has(item.row.fromId)) fail('HISTORY_ROSTER_MISMATCH');
    verifyTransferEntry(item, keys.get(item.row.fromId), keys.get(item.row.toId));
    if (plural && (item.row.version !== 1 || !printable(item.row.id) ||
        item.row.fromId === item.row.toId || !instant(item.row.acceptedAt) ||
        !instant(item.row.responsibleThrough) ||
        item.row.responsibleThrough < item.row.acceptedAt)) fail('TRANSFER_HANDOFF');
    if (plural && knownHandoffIds.has(item.row.id)) fail('TRANSFER_HANDOFF');
    if (previousValues.has(item.row.previousSha256)) fail('HISTORY_FORK');
    if (item.row.previousSha256 !== sha(lastRaw)) fail('HISTORY_SEQUENCE_GAP');
    // A handoff first included after another later head is accepted after that head's issuedAt less
    // the deadline; an observation's time is its handoff's, so it needs no separate bound.
    if (item.row.acceptedAt <= knowledgeThrough || (notAfter !== null && item.row.acceptedAt <= notAfter))
      fail('HISTORY_BACKDATED_RECORD');
    if (plural && item.row.acceptedAt <= lastRow.acceptedAt)
      fail('TRANSFER_HANDOFF');
    if (plural) {
      const selected = selectedTransferSet(orderedStates, item.row.acceptedAt);
      if (item.row.requiredSetSha256 !== selected.sha256)
        fail(item.row.requiredSetSha256 === currentSet ? 'TRANSFER_SET_TIME' : 'TRANSFER_SET_GAP');
      if (JSON.stringify(item.row.itemIds) !==
          JSON.stringify(selected.items.map(x => x.id))) fail('TRANSFER_HANDOFF');
    }
    if (item.row.requiredSetSha256 !== currentSet) {
      const next = successors[setOrder.indexOf(currentSet)];
      if (!next || item.row.requiredSetSha256 !== next.sha256)
        fail('TRANSFER_SET_GAP');
      assertSuccessorSwitch({successor: next, before: lastRow, switching: item.row});
      if (!plural && item.row.itemIds.some(id => !next.items.some(x => x.id === id)))
        fail('TRANSFER_HANDOFF');
      currentSet = next.sha256;
    } else if (!plural && successors[setOrder.indexOf(currentSet)] &&
        item.row.acceptedAt >= successors[setOrder.indexOf(currentSet)].selectedAt)
      fail('TRANSFER_SET_TIME');
    laterSets.set(item.row.id, currentSet);
    laterHandoffs.set(item.row.id, item.row);
    if (plural) knownHandoffIds.add(item.row.id);
    previousValues.add(item.row.previousSha256);
    lastRaw = item.raw;
    lastRow = item.row;
  }
  if (plural) for (const row of laterObservations) {
    const handoff = laterHandoffs.get(row.handoffId) ?? resolutionHandoffs.get(row.handoffId);
    const state = handoff && setStates.get(handoff.requiredSetSha256);
    if (!state || row.requiredSetSha256 !== state.sha256 ||
        row.observedAt !== handoff.acceptedAt ||
        JSON.stringify(row.items) !== JSON.stringify(state.items.map(
          ({id, sha256}) => ({id, sha256})))) fail('TRANSFER_OBSERVATION');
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

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function resolveCustodyHistory(input) {
  return classicalEntry('CUSTODY', input?.evaluatedAt, input, () => resolveCustodyHistory_unchecked(input));
}
