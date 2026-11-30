import {TextDecoder} from 'node:util';
import {assessRawAuthorityHistory, parseAuthorityEntry,
  verifyAuthorityEntry} from './raw-authority-history.mjs';
import {assessRawPublicationWitness} from './raw-publication-witness.mjs';

const fail = code => { const e = new Error(code); e.code = code; throw e; };
const instant = value => Number.isSafeInteger(value) && value >= 0;
const printable = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const streamKey = r => JSON.stringify([r.profileId, r.role, r.subjectId, r.scope, r.sourceId]);

export function capturePremises(value) {
  if (!value || typeof value !== 'object') return null;
  const roster = value.sourceRoster;
  const premises = {rosterComplete: value.rosterComplete, noBypass: value.noBypass,
    publicationDeadlineSeconds: value.publicationDeadlineSeconds,
    headObservedAt: value.headObservedAt, sourceRoster: []};
  if (!Array.isArray(roster)) return null;
  const count = roster.length;
  if (!Number.isSafeInteger(count) || count < 1) return null;
  for (let i = 0; i < count; i++) {
    const id = roster[i];
    if (!printable(id) || premises.sourceRoster.includes(id)) return null;
    premises.sourceRoster.push(id);
  }
  if (premises.rosterComplete !== true || premises.noBypass !== true ||
      !instant(premises.publicationDeadlineSeconds) || !instant(premises.headObservedAt))
    return null;
  return premises;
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
  return {entries, head: signed(value.head), monitor: signed(value.monitor),
    anchor: value.anchor && {treeSize: value.anchor.treeSize, rootSha256: value.anchor.rootSha256},
    proof: copy(value.proof)};
}

export function witnessHead(publicationPolicy, input, evaluatedAt) {
  const result = assessRawPublicationWitness({policy: publicationPolicy, ...input,
    knownAt: evaluatedAt});
  const issuedAt = JSON.parse(new TextDecoder('utf-8', {fatal: true})
    .decode(input.head.raw)).issuedAt;
  return {result, issuedAt, entries: input.entries};
}

// Converts source-signed authority claims into history.mjs facts only under
// independently admitted source-fidelity premises. Without them the bounded
// authority and publication results are returned unchanged.
export function resolveAuthorityHistory(input) {
  if (!input || typeof input !== 'object') fail('HISTORY_INPUT');
  const {document, stateAt, knownAt, evaluatedAt} = input;
  const authorityPolicy = input.authorityPolicy;
  const publicationPolicy = input.publicationPolicy && {
    logId: input.publicationPolicy.logId, monitorId: input.publicationPolicy.monitorId,
    logPublicKeySpkiBase64: input.publicationPolicy.logPublicKeySpkiBase64,
    monitorPublicKeySpkiBase64: input.publicationPolicy.monitorPublicKeySpkiBase64};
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
  if (premises.headObservedAt < logged.issuedAt || premises.headObservedAt > evaluatedAt)
    fail('HISTORY_OBSERVATION_CLOCK');

  const observedLimit = premises.headObservedAt - premises.publicationDeadlineSeconds;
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
  }

  for (const later of laterHeads) {
    if (!later.anchor || later.anchor.treeSize !== logged.result.treeSize ||
        later.anchor.rootSha256 !== logged.result.rootSha256)
      fail('HISTORY_LATER_HEAD_NOT_EXTENDING');
    const next = witnessHead(publicationPolicy, later, evaluatedAt);
    for (const entry of next.entries.slice(logged.result.treeSize)) {
      const item = parseAuthorityEntry(entry);
      const stream = streams.get(streamKey(item.record));
      if (!stream) continue;
      verifyAuthorityEntry(item, stream.publicKeySpkiBase64);
      if (item.record.sequence <= stream.lastSequence) fail('HISTORY_FORK');
      if (item.record.sequence !== stream.lastSequence + 1) fail('HISTORY_SEQUENCE_GAP');
      if (item.record.announcedAt <= stream.knowledgeThrough) fail('HISTORY_BACKDATED_RECORD');
      stream.lastSequence = item.record.sequence;
    }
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
