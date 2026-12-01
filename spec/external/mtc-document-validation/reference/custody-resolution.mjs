import {createHash} from 'node:crypto';
import {capturePremises, captureHead, headObservation, witnessHead, laterHeadEntries, capturePublicationPolicy} from './history-resolution.mjs';
import {assertSuccessorSwitch, assessRawTransferClaims, parseTransferEntry, splitTransferEntry,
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
  return {initialCustodianId: value.initialCustodianId, observerId: value.observerId,
    selectedAt: value.selectedAt, retiredAt: value.retiredAt, documentThrough: value.documentThrough,
    requiredSetSha256: value.requiredSetSha256, custodianKeys,
    observerPublicKeySpkiBase64: value.observerPublicKeySpkiBase64,
    successorSet: value.successorSet === undefined ? undefined : captureSuccessor(value.successorSet)};
}

const transferPolicy = policy => {
  const {successorSet, ...rest} = policy;
  return successorSet === undefined ? rest : {...rest, successorSet};
};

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
    ...(policy.successorSet ? [policy.successorSet.requiredSetSha256] : [])]);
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
    ...(policy.successorSet ? {successorSetRaw: input.successorSetRaw} : {}),
    handoffs: handoffs.map(x => ({raw: x.raw, predecessorSignature: x.predecessorSignature,
      successorSignature: x.successorSignature})),
    observations: observations.map(x => ({raw: x.raw, signature: x.signature})),
    supplied: input.supplied,
    // A head observed before an admitted successor's selection may still end on
    // the required set; the switch then has to appear in a later head.
    ...(policy.successorSet ? {pendingObservedAt: headObservedAt} : {})});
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
  // A later handoff keeps the set its chain uses. Once, while the chain still uses
  // the required set, it may switch to the admitted successor set under the
  // section 5.4 checks; the set state carries across later heads.
  const successor = transfer.successorState;
  let currentSet = lastRow.requiredSetSha256;
  const laterSets = new Map();
  const previousValues = new Set(handoffs.map(x => x.row.previousSha256));
  const observedItems = new Map(observations.map(x => [x.row.handoffId, JSON.stringify(x.row.items)]));
  // Later heads chain under the shared section 3.3.2 rule; only the entries each adds are read.
  for (const {entry, notAfter} of laterHeadEntries(publicationPolicy, logged, laterHeads, evaluatedAt,
      premises.publicationDeadlineSeconds)) {
    const item = parseTransferEntry(entry);
    if (!ours(item)) continue;
    if (item.kind === 'observation') {
      verifyTransferEntry(item, policy.observerPublicKeySpkiBase64);
      const prior = observedItems.get(item.row.handoffId);
      if (prior !== undefined && prior !== JSON.stringify(item.row.items))
        fail('TRANSFER_BYTES_MISMATCH');
      // An observation of a switching handoff lists the successor set's items.
      if (laterSets.get(item.row.handoffId) === successor?.sha256 &&
          (item.row.requiredSetSha256 !== successor.sha256 || item.row.items.some(x =>
            !successor.items.some(y => y.id === x.id && y.sha256 === x.sha256)))) fail('TRANSFER_OBSERVATION');
      continue;
    }
    if (!keys.has(item.row.toId) || !keys.has(item.row.fromId)) fail('HISTORY_ROSTER_MISMATCH');
    verifyTransferEntry(item, keys.get(item.row.fromId), keys.get(item.row.toId));
    if (previousValues.has(item.row.previousSha256)) fail('HISTORY_FORK');
    if (item.row.previousSha256 !== sha(lastRaw)) fail('HISTORY_SEQUENCE_GAP');
    // A handoff first included after another later head is accepted after that head's issuedAt less
    // the deadline; an observation's time is its handoff's, so it needs no separate bound.
    if (item.row.acceptedAt <= knowledgeThrough || (notAfter !== null && item.row.acceptedAt <= notAfter))
      fail('HISTORY_BACKDATED_RECORD');
    if (item.row.requiredSetSha256 !== currentSet) {
      if (!successor || currentSet !== policy.requiredSetSha256 || item.row.requiredSetSha256 !== successor.sha256)
        fail('TRANSFER_SET_GAP');
      assertSuccessorSwitch({successor, before: lastRow, switching: item.row});
      if (item.row.itemIds.some(id => !successor.items.some(x => x.id === id))) fail('TRANSFER_HANDOFF');
      currentSet = successor.sha256;
    } else if (successor && currentSet === policy.requiredSetSha256 && item.row.acceptedAt >= successor.selectedAt)
      fail('TRANSFER_SET_TIME');
    laterSets.set(item.row.id, currentSet);
    previousValues.add(item.row.previousSha256);
    lastRaw = item.raw;
    lastRow = item.row;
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
