import {classicalEntry, subjectPublicKey} from './cert-der.mjs';
import {TextDecoder} from 'node:util';
import {applyAuthorityRecord, assessRawAuthorityHistory, parseAuthorityEntry,
  rotationKeyMap} from './raw-authority-history.mjs';
import {assessPublishedHead} from './raw-publication-witness.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';

const fail = code => { const e = new Error(code); e.code = code; throw e; };
const instant = value => Number.isSafeInteger(value) && value >= 0;
const printable = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const streamKey = r => JSON.stringify([r.profileId, r.role, r.subjectId, r.scope, r.sourceId]);

export function capturePremises(value) {
  if (!value || typeof value !== 'object') return null;
  if (value.logClock !== undefined && value.headObservedAt !== undefined) fail('HISTORY_INPUT');
  const roster = value.sourceRoster;
  const premises = {rosterComplete: value.rosterComplete, noBypass: value.noBypass,
    publicationDeadlineSeconds: value.publicationDeadlineSeconds,
    headObservedAt: value.headObservedAt, logClock: value.logClock, sourceRoster: []};
  if (!Array.isArray(roster)) return null;
  const count = roster.length;
  if (!Number.isSafeInteger(count) || count < 1) return null;
  for (let i = 0; i < count; i++) {
    const id = roster[i];
    if (!printable(id) || premises.sourceRoster.includes(id)) return null;
    premises.sourceRoster.push(id);
  }
  const clock = premises.logClock === true ||
    (premises.logClock === undefined && instant(premises.headObservedAt));
  if (premises.rosterComplete !== true || premises.noBypass !== true ||
      !instant(premises.publicationDeadlineSeconds) || !clock) return null;
  if (premises.logClock === undefined) delete premises.logClock;
  else delete premises.headObservedAt;
  return premises;
}

// The observation time of the resolution head: an admitted observation, or
// the head's own signed issuedAt under an admitted log clock. An RFC 3161
// timestamp over the head record only checks that issuedAt is not later than
// its claimed upper bound; it never moves the observation time.
export function headObservation(premises, logged, evaluatedAt, headTimestamp, headRaw) {
  const at = premises.logClock ? logged.issuedAt : premises.headObservedAt;
  if (at < logged.issuedAt || at > evaluatedAt) fail('HISTORY_OBSERVATION_CLOCK');
  if (headTimestamp === undefined) return at;
  if (!premises.logClock || !headTimestamp || typeof headTimestamp !== 'object') fail('HISTORY_INPUT');
  const stamp = assessRawTimestamp({responseDer: headTimestamp.responseDer,
    requestDer: headTimestamp.requestDer, coveredDer: headRaw, tsaDer: headTimestamp.tsaDer,
    issuerDer: headTimestamp.issuerDer, policy: headTimestamp.policy});
  if (stamp.decision !== 'SIGNED_CLAIM') fail(stamp.reasons[0] ?? 'HISTORY_LOG_CLOCK_TIMESTAMP');
  if (BigInt(logged.issuedAt) * 1000000n > BigInt(stamp.claimedUpperBoundMicros))
    fail('HISTORY_LOG_CLOCK_CONTRADICTED');
  return at;
}

// The section 3.3.1 policy; a monitorSuccession or logKeySuccession is copied as given and checked by
// assessPublishedHead.
export function capturePublicationPolicy(value) {
  if (!value || typeof value !== 'object') return undefined;
  const policy = {logId: value.logId, monitorId: value.monitorId,
    logPublicKeySpkiBase64: value.logPublicKeySpkiBase64,
    monitorPublicKeySpkiBase64: value.monitorPublicKeySpkiBase64};
  const copyList = (list, fields) => {
    if (!Array.isArray(list) || !Number.isSafeInteger(list.length)) fail('HISTORY_INPUT');
    const out = [];
    for (let i = 0, n = list.length; i < n; i++) {
      const row = list[i];
      if (!row || typeof row !== 'object') fail('HISTORY_INPUT');
      const copy = {};
      for (const f of fields) copy[f] = row[f];
      if (row.until !== undefined) copy.until = row.until;
      out.push(copy);
    }
    return out;
  };
  if (value.monitorSuccession !== undefined)
    policy.monitorSuccession = copyList(value.monitorSuccession, ['monitorId', 'monitorPublicKeySpkiBase64']);
  if (value.logKeySuccession !== undefined)
    policy.logKeySuccession = copyList(value.logKeySuccession, ['logPublicKeySpkiBase64']);
  return policy;
}

export function captureHead(value) {
  if (!value || typeof value !== 'object' || !Array.isArray(value.entries)) fail('HISTORY_INPUT');
  const entries = [];
  const count = value.entries.length;
  if (!Number.isSafeInteger(count)) fail('HISTORY_INPUT');
  const copy = item => {
    if (!(item instanceof Uint8Array)) fail('HISTORY_INPUT');
    return Buffer.from(item);
  };
  const signed = item => {
    if (!item || typeof item !== 'object') fail('HISTORY_INPUT');
    return {raw: copy(item.raw), signature: copy(item.signature)};
  };
  for (let i = 0; i < count; i++) entries.push(copy(value.entries[i]));
  const head = signed(value.head);
  if (value.head.transitionSignature !== undefined) head.transitionSignature = copy(value.head.transitionSignature);
  return {entries, head, monitor: signed(value.monitor),
    anchor: value.anchor && {treeSize: value.anchor.treeSize, rootSha256: value.anchor.rootSha256},
    proof: copy(value.proof)};
}

// Every head of sections 3.3.2 to 3.3.4 is checked by assessPublishedHead from the log key and monitor
// positions `from` reached by the previous head (null for the resolution head); the result carries the
// positions this head reaches.
export function witnessHead(publicationPolicy, input, evaluatedAt, from = null) {
  const result = assessPublishedHead({policy: publicationPolicy, ...input, knownAt: evaluatedAt, from});
  const issuedAt = JSON.parse(new TextDecoder('utf-8', {fatal: true})
    .decode(input.head.raw)).issuedAt;
  return {result, issuedAt, entries: input.entries,
    position: {logKey: result.logKeyPosition, monitor: result.monitorPosition}};
}

// The entries the later heads add, in order, shared by sections 3.3.2 to 3.3.4.
// Later heads chain: the first has the resolution head as its section 3.3.1 anchor and each next one the
// previous later head, so consecutive heads are proven consistent (section 3.3.1 already requires a larger
// tree than the anchor); issuedAt strictly increases. Each added entry carries notAfter: for an entry first included after another later head,
// that head's issuedAt less the publication deadline, by which the entry would have been published had it
// been announced then (null for the first later head, where knowledgeThrough already applies).
// Under a monitorSuccession, each later head is observed by the monitor of the previous head or a later
// listed one, never an earlier one (HISTORY_MONITOR_ORDER); under a logKeySuccession, it is signed by the key
// the previous head reached (HISTORY_LOG_KEY_ORDER). A change of monitor or log key changes no time.
export function laterHeadEntries(publicationPolicy, logged, laterHeads, evaluatedAt, deadlineSeconds) {
  let previous = {treeSize: logged.result.treeSize, rootSha256: logged.result.rootSha256, issuedAt: logged.issuedAt};
  let notAfter = null;
  const added = [];
  let position = logged.position;
  for (const later of laterHeads) {
    const anchor = later.anchor;
    if (!anchor || anchor.treeSize !== previous.treeSize || anchor.rootSha256 !== previous.rootSha256)
      fail('HISTORY_LATER_HEAD_NOT_EXTENDING');
    const next = witnessHead(publicationPolicy, later, evaluatedAt, position);
    position = next.position;
    if (next.issuedAt <= previous.issuedAt) fail('HISTORY_LATER_HEAD_ORDER');
    for (const entry of next.entries.slice(previous.treeSize)) added.push({entry, notAfter});
    notAfter = next.issuedAt - deadlineSeconds;
    previous = {treeSize: next.result.treeSize, rootSha256: next.result.rootSha256, issuedAt: next.issuedAt};
  }
  return added;
}

// Converts source-signed authority claims into history.mjs facts only under
// independently admitted source-fidelity premises. Without them the bounded
// authority and publication results are returned unchanged.
function resolveAuthorityHistory_unchecked(input) {
  if (!input || typeof input !== 'object') fail('HISTORY_INPUT');
  const {document, stateAt, knownAt, evaluatedAt} = input;
  const authorityPolicy = input.authorityPolicy;
  const publicationPolicy = capturePublicationPolicy(input.publicationPolicy);
  const premises = capturePremises(input.premises);
  const resolutionHead = captureHead(input.resolutionHead);
  const laterInput = input.laterHeads === undefined ? [] : input.laterHeads;
  if (!Array.isArray(laterInput) || !instant(evaluatedAt) || !publicationPolicy)
    fail('HISTORY_INPUT');
  const laterHeads = [];
  for (let i = 0, n = laterInput.length; i < n; i++) laterHeads.push(captureHead(laterInput[i]));

  const logged = witnessHead(publicationPolicy, resolutionHead, evaluatedAt);
  const parsed = logged.entries.map(parseAuthorityEntry);
  const authority = assessRawAuthorityHistory({document, stateAt, knownAt,
    policy: authorityPolicy, records: parsed.map(x => ({
      rawBase64: x.raw.toString('base64'), signatureBase64: x.signature.toString('base64')}))});
  const bounded = reason => ({decision: 'BOUNDED', reason, authority,
    publication: logged.result});
  if (!premises) return bounded('HISTORY_PREMISES_NOT_ADMITTED');
  const requirements = authorityPolicy.requirements.map(r => ({profileId: authorityPolicy.profileId,
    role: r.role, subjectId: r.subjectId, scope: r.scope, sourceId: r.sourceId,
    publicKeySpkiBase64: r.publicKeySpkiBase64}));
  const requiredSources = new Set(requirements.map(r => r.sourceId));
  if (![...requiredSources].every(id => premises.sourceRoster.includes(id)))
    return bounded('HISTORY_ROSTER_INCOMPLETE');
  if (premises.sourceRoster.length !== requiredSources.size)
    return bounded('HISTORY_ROSTER_MISMATCH');
  if (authority.decision !== 'BOUND_CLAIMS') return bounded('HISTORY_CLAIMS_NOT_BOUND');
  const observedAt = headObservation(premises, logged, evaluatedAt, input.headTimestamp,
    resolutionHead.head.raw);
  const observedLimit = observedAt - premises.publicationDeadlineSeconds;
  const streams = new Map();
  for (const r of requirements) streams.set(streamKey(r), {...r, chain: []});
  for (const item of parsed) {
    const stream = streams.get(streamKey(item.record));
    if (stream) stream.chain.push(item);
  }
  for (const stream of streams.values()) {
    const claim = authority.claims.find(c => streamKey(c) === streamKey(stream));
    const seal = stream.chain.find(x => x.digest === claim.sealSha256);
    stream.sealThrough = seal.record.through;
    stream.knowledgeThrough = Math.min(seal.record.through, observedLimit);
    stream.lastSequence = stream.chain.at(-1).record.sequence;
    stream.lastDigest = stream.chain.at(-1).digest;
    // A stream that rotated in the resolution head continues under its current key.
    // A stream continues under its key state at the end of the resolution head, and later heads
    // follow rotations under the same rule as section 3.3.
    const requirement = authorityPolicy.requirements.find(r => streamKey({profileId: authorityPolicy.profileId, ...r}) === streamKey(stream));
    const spki = value => subjectPublicKey(Buffer.from(value, 'base64'));
    stream.state = {key: spki(claim.currentKeySpkiBase64), retired: claim.retiredKeySpkiBase64s.map(spki),
      effectiveFrom: claim.effectiveFrom, rotationAllowed: requirement.rotationAllowed,
      rotationKeySha256s: requirement.rotationKeySha256s, allowedAlgorithms: requirement.allowedAlgorithms};
  }

  const rotationKeys = rotationKeyMap(authorityPolicy);
  for (const {entry, notAfter} of laterHeadEntries(publicationPolicy, logged, laterHeads, evaluatedAt,
      premises.publicationDeadlineSeconds)) {
    const item = parseAuthorityEntry(entry);
    const stream = streams.get(streamKey(item.record));
    if (!stream) continue;
    applyAuthorityRecord(stream.state, item, rotationKeys);
    if (item.record.sequence <= stream.lastSequence) fail('HISTORY_FORK');
    if (item.record.sequence !== stream.lastSequence + 1) fail('HISTORY_SEQUENCE_GAP');
    // The next number on another predecessor: the source signed two different records under one number.
    if (item.record.previousSha256 !== stream.lastDigest) fail('HISTORY_FORK');
    if (item.record.announcedAt <= stream.knowledgeThrough ||
        (notAfter !== null && item.record.announcedAt <= notAfter)) fail('HISTORY_BACKDATED_RECORD');
    stream.lastSequence = item.record.sequence;
    stream.lastDigest = item.digest;
  }

  const facts = [];
  for (const stream of streams.values())
    for (const {record} of stream.chain)
      if (record.kind === 'event' && record.announcedAt <= stream.knowledgeThrough)
        facts.push({profileId: record.profileId, role: record.role,
          subjectId: record.subjectId, scope: record.scope, sourceId: record.sourceId,
          stateFrom: record.stateFrom, stateUntil: record.stateUntil,
          knowledgeFrom: record.announcedAt, knowledgeThrough: stream.knowledgeThrough,
          decision: record.decision});
  return {decision: 'HISTORY_FACTS_RESOLVED', reason: null, premises,
    streams: [...streams.values()].map(s => ({profileId: s.profileId, role: s.role,
      subjectId: s.subjectId, scope: s.scope, sourceId: s.sourceId,
      sealThrough: s.sealThrough, knowledgeThrough: s.knowledgeThrough})),
    facts, authority, publication: logged.result};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function resolveAuthorityHistory(input) {
  return classicalEntry('HISTORY', input?.evaluatedAt, input, () => resolveAuthorityHistory_unchecked(input));
}
