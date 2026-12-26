// Profile section P5.5: what a holder who kept an entry, its proof and checkpoint, and possibly the document and
// blinding value the entry commits to, can still conclude at an evaluation time, and which renewal evidence that
// needs. Three results: the entry layer (the entry is in the log as of the kept checkpoint), the document layer
// (the document and blinding value give the commitment in the entry bytes) and succession (the archive that
// answers is the holder's first admitted archive or its proved successor). A failure of one leaves the others
// unchanged, and a positive result is a precondition, never a document VALID.
//
// The proof and checkpoint are opaque here. Their verification belongs to the transparency-log component, which
// supplies entryFacts: whether the proof verifies under the verifier's policy, the SHA-256 of the entry it
// authenticates, the hashes it relies on and the classical signatures it verified. Renewal evidence is RFC 4998
// records checked by assessRawErs, each with the timestamp evidence the verifier admitted for it, and their
// timestamps by the P4 lifetime check; who delivered a record does not matter.
import {createHash, createHmac} from 'node:crypto';
import {certificate, classicalAdmitted} from './cert-der.mjs';
import {assertPreservationLifetimesMicros} from './lifetimes.mjs';
import {assessRawErs, evidenceChains} from './raw-ers.mjs';
import {assessRawTransferClaims} from './raw-transfer-claims.mjs';

const fail = code => { throw Object.assign(new Error(code), {code}); };
const HASHES = ['sha256', 'sha384', 'sha512'];
const INITIAL = ['sha256', 'sha512'];
const seconds = value => Number.isSafeInteger(value) && value >= 0;
const MICROS = 1_000_000n;
const ceilSeconds = micros => Number((micros + MICROS - 1n) / MICROS);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// Commitment schemes relating the document, the blinding value and the entry. The rule does not depend on one
// scheme; the reference implements one as a test interface: HMAC-SHA-384 keyed with a 32-byte blinding value
// over the SHA-256 digest of the document. Every hash between the document and the entry is listed.
const SCHEMES = Object.freeze({
  'hmac-sha384-sha256': Object.freeze({
    blindingBytes: 32, commitmentBytes: 48, hashes: Object.freeze(['sha256', 'sha384']),
    commit: (document, blinding) => createHmac('sha384', blinding)
      .update(createHash('sha256').update(document).digest()).digest(),
  }),
});
// The rebinding object: one object whose digest depends on both the blinding value and the document bytes, so that
// the old hashes leave the path and a guessed document cannot be tested against the record's sibling hashes. Test
// layout, not a format: the blinding value followed by the document bytes.
export const rebindingObject = (blinding, document) => Buffer.concat([blinding, document]);

function readPolicy(policy) {
  if (!policy || typeof policy !== 'object') fail('HOLDER_INPUT');
  const {at, retainThrough, hashValidUntil, commitment} = policy;
  if (!seconds(at) || !seconds(retainThrough)) fail('HOLDER_INPUT');
  if (!hashValidUntil || typeof hashValidUntil !== 'object' ||
      !HASHES.every(name => seconds(hashValidUntil[name]) && hashValidUntil[name] > 0)) fail('HOLDER_INPUT');
  const scheme = commitment && Object.hasOwn(SCHEMES, commitment.scheme) ? SCHEMES[commitment.scheme] : null;
  if (!scheme || !seconds(commitment.offset) || commitment.length !== scheme.commitmentBytes) fail('HOLDER_INPUT');
  return {at, retainThrough, hashValidUntil, scheme, offset: commitment.offset,
    classicalDeadlines: policy.classicalDeadlines};
}

const optionalBuffer = value => {
  if (value !== undefined && value !== null && !Buffer.isBuffer(value)) fail('HOLDER_INPUT');
  return value ?? null;
};

// A record comes with its own timestamp evidence, the assessRawErs shape timestampEvidence[chain][stamp]: the TSA
// and issuer certificates and TSA policy the verifier admitted for that timestamp, and protectedUntil, the Unix
// second until which the verifier's policy holds that timestamp protected; it can only shorten the protection that the
// two certificates give. The record itself admits no TSA.
function readRecord(record) {
  if (!record || typeof record !== 'object' || !Buffer.isBuffer(record.evidenceDer) ||
      !Array.isArray(record.timestampEvidence) || !record.timestampEvidence.every(chain => Array.isArray(chain) &&
        chain.every(stamp => stamp && Buffer.isBuffer(stamp.tsaDer) && Buffer.isBuffer(stamp.issuerDer) &&
          stamp.policy && seconds(stamp.protectedUntil) && stamp.protectedUntil > 0)))
    fail('HOLDER_INPUT');
  return record;
}

// The first microsecond at which a timestamp is no longer protected: the time the policy gives, or the first one after the end of
// the TSA certificate or of its CA certificate, whichever is earliest. A certificate is valid through its notAfter second.
function protectedEnd({tsaDer, issuerDer, protectedUntil}) {
  const given = BigInt(protectedUntil) * MICROS;
  const ended = BigInt(Math.min(certificate(tsaDer).validUntil, certificate(issuerDer).validUntil)) * MICROS + 1n;
  return given < ended ? given : ended;
}

// One record checked for one binding: objectDer, with the further members of its first data group. The first chain
// may be SHA-256 or SHA-512. A bound record carries the P4 lifetime facts of each timestamp.
function bind({evidenceDer, timestampEvidence}, objectDer, alsoBoundDer) {
  const chains = evidenceChains(evidenceDer, INITIAL) ?? [];
  const result = assessRawErs({evidenceDer, objectDer, alsoBoundDer, initialChainAlgorithms: INITIAL,
    timestampEvidence: timestampEvidence.map(chain => chain.map(({tsaDer, issuerDer, policy}) => ({tsaDer, issuerDer, policy})))});
  if (result.decision !== 'BOUND_CLAIMS') return {decision: result.decision, reasons: result.reasons};
  const lifetimes = result.observations.map(o => ({chain: o.chain, genTimeMicros: o.genTimeMicros,
    accuracyMicros: (BigInt(o.claimedUpperBoundMicros) - BigInt(o.genTimeMicros)).toString(),
    poeUpperBoundMicros: o.claimedUpperBoundMicros, hashOID: chains[o.chain].algorithm,
    validUntilMicros: protectedEnd(timestampEvidence[o.chain][o.index]).toString()}));
  return {decision: 'BOUND_CLAIMS', reasons: [], classicalSignatures: result.classicalSignatures ?? [], lifetimes,
    lastAlgorithm: chains.at(-1).algorithm};
}

// Lifetime failures of P4 that mean the record came too late for what it replaced; the others mean it does not hold
// at at (a timestamp after at, a final timestamp or hash no longer protected) and so is missing.
const LATE = new Set(['ERS_INITIAL_PROTECTION_LATE', 'ERS_RENEWAL_LATE', 'ERS_INTERVAL_ORDER', 'ERS_CHAIN_HASH_MISMATCH',
  'HOLDER_CLASSICAL_COVER_LATE']);
const micros = value => (BigInt(value) * MICROS).toString();

// Whether a bound record supports a layer whose bytes rely on layerHashes and the covered classical signatures, at
// time at, and the lifetime reason when it does not:
// - a classical signature the record itself contains past its deadline: it supports nothing, even renewed later;
// - the P4 lifetime check of its timestamps: each not after at, its first before the earliest layer hash ends, each
//   renewal before the protection of the one before ends, each chain before its previous hash ends, and the last
//   timestamp and hash protected at at;
// - the first timestamp strictly before the deadline of every covered classical signature.
function judge(bound, {at, hashValidUntil, classicalDeadlines}, layerHashes, covered) {
  const no = reason => ({supports: false, reasons: [reason], late: LATE.has(reason)});
  if (bound.classicalSignatures.some(signature =>
    !classicalAdmitted({...signature, stateTime: at, policy: {classicalDeadlines}}).admitted))
    return no('HOLDER_RECORD_CLASSICAL_DEADLINE');
  try {
    assertPreservationLifetimesMicros(bound.lifetimes, {atMicros: micros(at),
      dataValidUntilMicros: micros(Math.min(...layerHashes.map(name => hashValidUntil[name]))),
      hashValidUntilMicros: Object.fromEntries(HASHES.map(name => [name, micros(hashValidUntil[name])]))});
  } catch (error) {
    if (typeof error.code !== 'string' || !error.code.startsWith('ERS_')) throw error;
    // A hash renewal is late only while the last chain's own hash still holds at at; otherwise nothing holds.
    if (error.code === 'ERS_HASH_RENEWAL_LATE' && hashValidUntil[bound.lastAlgorithm] > at)
      return {...no(error.code), late: true};
    return no(error.code);
  }
  const coverUpperBound = ceilSeconds(BigInt(bound.lifetimes[0].poeUpperBoundMicros));
  for (const signature of covered)
    if (!classicalAdmitted({...signature, stateTime: at,
      policy: {classicalDeadlines, classicalCoverage: () => ({coverUpperBound})}}).admitted)
      return no('HOLDER_CLASSICAL_COVER_LATE');
  return {supports: true, reasons: [], late: false};
}

const supported = (judgments, positive, missing, late) =>
  judgments.some(j => j.supports) ? {decision: positive, reasons: []}
    : {decision: 'INDETERMINATE', reasons: [judgments.some(j => j.late) ? late : missing]};
const use = ({supports, reasons}) => ({supports, reasons});

function entryLayer(policy, kept, facts, attempts) {
  const {entry, proof, checkpoint} = kept;
  if (!entry || !proof || !checkpoint || facts === undefined || facts === null)
    return {decision: 'INDETERMINATE', reasons: ['HOLDER_ENTRY_UNAVAILABLE']};
  if (typeof facts !== 'object' || typeof facts.proofVerified !== 'boolean' ||
      typeof facts.entrySha256 !== 'string' || !Array.isArray(facts.hashes) || !facts.hashes.length ||
      !facts.hashes.every(name => HASHES.includes(name)) || !Array.isArray(facts.classicalSignatures))
    fail('HOLDER_INPUT');
  if (!facts.proofVerified) return {decision: 'REJECTED', reasons: ['HOLDER_ENTRY_PROOF_INVALID']};
  if (facts.entrySha256 !== sha256(entry)) return {decision: 'REJECTED', reasons: ['HOLDER_BYTES_MISMATCH']};
  const {at, hashValidUntil, classicalDeadlines} = policy;
  for (const attempt of attempts) if (attempt.entryBound)
    attempt.uses.entry = judge(attempt.entryBound, policy, facts.hashes, facts.classicalSignatures);
  const ended = facts.hashes.filter(name => !(hashValidUntil[name] > at));
  const refused = facts.classicalSignatures.filter(signature =>
    !classicalAdmitted({...signature, stateTime: at, policy: {classicalDeadlines}}).admitted);
  if (!ended.length && !refused.length) return {decision: 'ORIGINAL_SUFFICIENT', reasons: []};
  // Every item needs a record that supports it: one group record over all three, or one record per item.
  const judgments = ['entry', 'proof', 'checkpoint'].map(item =>
    attempts.filter(attempt => attempt.entryItems.includes(item)).map(attempt => attempt.uses.entry));
  if (judgments.every(list => list.some(j => j.supports))) return {decision: 'RENEWAL_BOUND', reasons: []};
  return {decision: 'INDETERMINATE', reasons: [judgments.some(list => !list.some(j => j.supports) && list.some(j => j.late))
    ? 'HOLDER_ENTRY_RENEWAL_LATE' : 'HOLDER_ENTRY_RENEWAL_MISSING']};
}

function documentLayer(policy, kept, document, blinding, attempts) {
  if (!kept.entry) return {decision: 'INDETERMINATE', reasons: ['HOLDER_ENTRY_UNAVAILABLE']};
  if (!document || !blinding) return {decision: 'INDETERMINATE', reasons: ['HOLDER_DOCUMENT_UNAVAILABLE']};
  const {scheme, offset, at, hashValidUntil} = policy;
  if (offset + scheme.commitmentBytes > kept.entry.length) fail('HOLDER_INPUT');
  const committed = kept.entry.subarray(offset, offset + scheme.commitmentBytes);
  if (!scheme.commit(document, blinding).equals(committed))
    return {decision: 'REJECTED', reasons: ['HOLDER_COMMITMENT_MISMATCH']};
  // The layer ends with the earliest hash between the document and the entry; an outer hash does not extend an
  // inner one.
  for (const attempt of attempts) if (attempt.rebinding)
    attempt.uses.document = judge(attempt.rebinding, policy, scheme.hashes, []);
  const deadline = Math.min(...scheme.hashes.map(name => hashValidUntil[name]));
  if (at < deadline) return {decision: 'ORIGINAL_BINDING', reasons: []};
  return supported(attempts.flatMap(attempt => attempt.uses.document ?? []),
    'REBOUND', 'HOLDER_REBINDING_MISSING', 'HOLDER_REBINDING_LATE');
}

// Succession, from the archive the holder first admitted to the archive that answers. Each successor key comes from
// the holder's policy through the P5.3 transfer claims; the answering archive's own statement never admits it.
// The classical handoff and observer signatures of a positive result pass the deadline decision at at.
function successionResult(policy, succession) {
  if (succession === undefined || succession === null) return null;
  const {initialArchiveId, answeringArchiveId, transfer} = succession;
  if (typeof initialArchiveId !== 'string' || typeof answeringArchiveId !== 'string') fail('HOLDER_INPUT');
  if (!transfer) return answeringArchiveId === initialArchiveId ? {decision: 'BOUND_CLAIMS', reasons: []}
    : {decision: 'INDETERMINATE', reasons: ['HOLDER_SUCCESSOR_UNPROVED']};
  if (transfer.policy?.initialCustodianId !== initialArchiveId || !Array.isArray(transfer.handoffs))
    fail('HOLDER_INPUT');
  let result;
  try { result = assessRawTransferClaims(transfer); }
  catch (error) {
    if (typeof error.code === 'string' && error.code.startsWith('TRANSFER_') && error.code !== 'TRANSFER_INPUT')
      return {decision: 'REJECTED', reasons: [error.code]};
    throw error;
  }
  const responsibility = result.responsibility;
  if (responsibility.decision !== 'BOUND_CLAIMS')
    return {decision: responsibility.decision, reasons: responsibility.reasons.map(reason => reason.code ?? reason)};
  const {at, classicalDeadlines} = policy;
  if ((result.classicalSignatures ?? []).some(signature =>
    !classicalAdmitted({...signature, stateTime: at, policy: {classicalDeadlines}}).admitted))
    return {decision: 'INDETERMINATE', reasons: ['HOLDER_SUCCESSION_CLASSICAL_DEADLINE_NO_POE']};
  // Only handoffs accepted at or before at count. The archive responsible at at is the successor of the last of
  // them, or the first archive, and its proved responsibility ends with that handoff's term or the retirement time.
  const counted = transfer.handoffs.map(handoff => JSON.parse(handoff.raw.toString('utf8')))
    .filter(row => row.acceptedAt <= at);
  const responsible = counted.at(-1)?.toId ?? initialArchiveId;
  const through = counted.at(-1)?.responsibleThrough ?? transfer.policy.retiredAt;
  return responsible === answeringArchiveId && at <= through ? {decision: 'BOUND_CLAIMS', reasons: []}
    : {decision: 'INDETERMINATE', reasons: ['HOLDER_SUCCESSOR_UNPROVED']};
}

// Each record is tried as an entry-layer group (entry with proof and checkpoint), then as a record of one entry-layer
// item, and as a rebinding (the rebinding object with the entry; further members are allowed and count only for
// the entry layer). A record that binds nothing is reported with its own decision and supports no layer; a bound
// record is reported per use with whether it supports that layer and the lifetime reason when it does not.
function tryRecord(record, kept, document, blinding) {
  const {entry, proof, checkpoint} = kept, tries = [];
  const attempt = {entryBound: null, entryItems: [], rebinding: null, uses: {}};
  const keep = result => { tries.push(result); return result.decision === 'BOUND_CLAIMS' ? result : null; };
  if (entry && proof && checkpoint) {
    attempt.entryBound = keep(bind(record, entry, [proof, checkpoint]));
    if (attempt.entryBound) attempt.entryItems = ['entry', 'proof', 'checkpoint'];
  }
  for (const [item, bytes] of Object.entries({entry, proof, checkpoint})) {
    if (!bytes || attempt.entryBound) continue;
    attempt.entryBound = keep(bind(record, bytes, []));
    if (attempt.entryBound) attempt.entryItems = [item];
  }
  if (entry && document && blinding) attempt.rebinding = keep(bind(record, rebindingObject(blinding, document), [entry]));
  attempt.report = () => {
    const binds = [...attempt.entryItems, ...(attempt.rebinding ? ['document'] : [])];
    if (binds.length) return {decision: 'BOUND_CLAIMS', reasons: [], binds,
      ...(attempt.uses.entry ? {entry: use(attempt.uses.entry)} : {}),
      ...(attempt.uses.document ? {document: use(attempt.uses.document)} : {})};
    const failed = tries.find(t => t.decision === 'REJECTED') ?? tries.find(t => t.decision === 'UNSUPPORTED') ?? tries[0];
    return {decision: failed?.decision ?? 'INDETERMINATE', reasons: failed?.reasons ?? ['HOLDER_RECORD_UNUSED'], binds};
  };
  return attempt;
}

export function assessHolderEvidence(input) {
  if (!input || typeof input !== 'object') fail('HOLDER_INPUT');
  const policy = readPolicy(input.policy);
  const kept = {entry: optionalBuffer(input.entry), proof: optionalBuffer(input.proof),
    checkpoint: optionalBuffer(input.checkpoint)};
  const document = optionalBuffer(input.document), blinding = optionalBuffer(input.blinding);
  if (blinding && blinding.length !== policy.scheme.blindingBytes) fail('HOLDER_INPUT');
  const records = input.records ?? [];
  if (!Array.isArray(records)) fail('HOLDER_INPUT');
  records.forEach(readRecord);
  if (policy.at > policy.retainThrough) {
    const out = () => ({decision: 'OUT_OF_SCOPE', reasons: ['HOLDER_RETENTION_ENDED']});
    return {entry: out(), document: out(), succession: out(), records: []};
  }
  const attempts = records.map(record => tryRecord(record, kept, document, blinding));
  const entryResult = entryLayer(policy, kept, input.entryFacts, attempts);
  const documentResult = documentLayer(policy, kept, document, blinding, attempts);
  return {
    entry: entryResult,
    document: documentResult,
    succession: successionResult(policy, input.succession),
    records: attempts.map(attempt => attempt.report()),
  };
}
