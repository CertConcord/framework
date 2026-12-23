import {createHash, createPublicKey, verify} from 'node:crypto';
import {TextDecoder, types} from 'node:util';
import {MTC_ALGORITHMS, verifyNoted, classicalEntry} from './cert-der.mjs';
import {jsonObjectEnd} from './record-entry.mjs';

const DOMAIN = Buffer.from('MTC-DV-AUTHORITY-HISTORY-v1\0', 'ascii');
const LINK = Buffer.from('MTC-DV-AUTHORITY-LINK-v1\0', 'ascii');
const eventKeys = ['version','kind','sourceId','sequence','previousSha256','profileId',
  'role','subjectId','scope','announcedAt','stateFrom','stateUntil','decision'];
const sealKeys = ['version','kind','sourceId','sequence','previousSha256','profileId',
  'role','subjectId','scope','announcedAt','through'];
// A rotate record, signed by the current source key, names the SHA-256 of the
// next key's canonical SubjectPublicKeyInfo; later records of the stream are signed by that key.
const rotateKeys = ['version','kind','sourceId','sequence','previousSha256','profileId',
  'role','subjectId','scope','announcedAt','nextKeySpkiSha256','effectiveFrom'];
const printable = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const instant = value => Number.isSafeInteger(value) && value >= 0;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const error = code => {const e = new Error(code); e.code = code; throw e;};
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const same = (a,b) => JSON.stringify(a) === JSON.stringify(b);
const nativeArray = Object.getPrototypeOf(Uint8Array.prototype);
const getBuffer = Object.getOwnPropertyDescriptor(nativeArray, 'buffer').get;
const getByteOffset = Object.getOwnPropertyDescriptor(nativeArray, 'byteOffset').get;
const getByteLength = Object.getOwnPropertyDescriptor(nativeArray, 'byteLength').get;

function originalDocument(value) {
  if (!Buffer.isBuffer(value) || !types.isUint8Array(value))
    error('AUTHORITY_INPUT');
  try {
    const backing = getBuffer.call(value);
    if (types.isSharedArrayBuffer(backing)) error('AUTHORITY_INPUT');
    const offset = getByteOffset.call(value);
    const length = getByteLength.call(value);
    const owned = Buffer.alloc(length);
    Uint8Array.prototype.set.call(owned,
      new Uint8Array(backing, offset, length));
    return owned;
  } catch { error('AUTHORITY_INPUT'); }
}

function strictBase64(value) {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    error('AUTHORITY_ENCODING');
  return Buffer.from(value, 'base64');
}

function parseRecord(raw) {
  let record;
  try {record = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(raw));}
  catch {error('AUTHORITY_ENCODING');}
  if (!record || typeof record !== 'object' || Array.isArray(record)) error('AUTHORITY_ENCODING');
  const keys = record.kind === 'event' ? eventKeys : record.kind === 'seal' ? sealKeys :
    record.kind === 'rotate' ? rotateKeys : null;
  if (!keys || !same(Object.keys(record), keys) ||
      !raw.equals(Buffer.from(JSON.stringify(record), 'utf8')))
    error('AUTHORITY_ENCODING');
  if (record.version !== 1 ||
      ![record.sourceId,record.profileId,record.role,record.subjectId,record.scope].every(printable) ||
      !Number.isSafeInteger(record.sequence) || record.sequence < 1 ||
      !(record.previousSha256 === null || hex(record.previousSha256)) ||
      !instant(record.announcedAt)) error('AUTHORITY_RECORD');
  if (record.kind === 'event' &&
      (!instant(record.stateFrom) || !instant(record.stateUntil) ||
       record.stateFrom >= record.stateUntil ||
       !['ALLOW','DENY','UNKNOWN'].includes(record.decision))) error('AUTHORITY_RECORD');
  if (record.kind === 'seal' &&
      (!instant(record.through) || record.through > record.announcedAt)) error('AUTHORITY_RECORD');
  if (record.kind === 'rotate' &&
      (!hex(record.nextKeySpkiSha256) || !instant(record.effectiveFrom) ||
       record.effectiveFrom < record.announcedAt)) error('AUTHORITY_RECORD');
  return record;
}

function admittedKey(derBase64) {
  const der = strictBase64(derBase64);
  let key;
  try {key = createPublicKey({key:der, format:'der', type:'spki'});}
  catch {error('AUTHORITY_KEY');}
  // Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87 in canonical DER (section 4 table).
  if (!Object.hasOwn(MTC_ALGORITHMS, key.asymmetricKeyType) ||
      !key.export({format:'der', type:'spki'}).equals(der)) error('AUTHORITY_KEY');
  return key;
}

function link(raw, signature) {
  return createHash('sha256').update(LINK).update(raw).update(signature).digest('hex');
}

// One logged entry is an original record followed by its source signature; the
// record ends where the JSON tokenizer says, and the rest is the signature, whose
// length the source key fixes when the entry is verified.
export function parseAuthorityEntry(entry) {
  if (!Buffer.isBuffer(entry)) error('AUTHORITY_ENCODING');
  const end = jsonObjectEnd(entry);
  if (end < 0 || end === entry.length) error('AUTHORITY_ENCODING');
  const raw = Buffer.from(entry.subarray(0, end));
  const signature = Buffer.from(entry.subarray(end));
  return {raw, signature, record: parseRecord(raw), digest: link(raw, signature)};
}

export function verifyAuthorityEntry({raw, signature}, publicKeySpkiBase64) {
  const key = admittedKey(publicKeySpkiBase64);
  if (signature.length !== MTC_ALGORITHMS[key.asymmetricKeyType].signatureLength) error('AUTHORITY_ENCODING');
  if (!verifyNoted('authority-record', null, Buffer.concat([DOMAIN, raw]), key, signature))
    error('AUTHORITY_SIGNATURE');
}

// The next-key map of a policy's rotationKeys, by SHA-256 of the canonical SubjectPublicKeyInfo.
export function rotationKeyMap(policy) {
  const rotationKeys = new Map();
  if (policy.rotationKeys !== undefined) {
    if (!Array.isArray(policy.rotationKeys)) error('AUTHORITY_INPUT');
    for (let index = 0, count = policy.rotationKeys.length; index < count; index++) {
      const key = admittedKey(policy.rotationKeys[index]);
      rotationKeys.set(sha(key.export({format:'der', type:'spki'})), key);
    }
  }
  return rotationKeys;
}

// One record of a stream under its current key state {key, retired, effectiveFrom, rotationAllowed,
// rotationKeySha256s, allowedAlgorithms}; a rotate record moves the state to the next key. Shared by
// section 3.3 and the section 3.3.2 later heads, so both apply one rule.
export function applyAuthorityRecord(stream, {raw, signature, record}, rotationKeys) {
  const der = key => key.export({format:'der', type:'spki'});
  const signedBy = key => signature.length === MTC_ALGORITHMS[key.asymmetricKeyType].signatureLength &&
    verifyNoted('authority-record', null, Buffer.concat([DOMAIN,raw]), key, signature);
  if (!signedBy(stream.key)) {
    // A rotation signed by a key the stream has already retired breaks the chain.
    if (record.kind === 'rotate' && stream.retired.some(signedBy)) error('AUTHORITY_CHAIN');
    error('AUTHORITY_SIGNATURE');
  }
  // A record signed with the next key is announced no earlier than the rotation takes effect.
  if (stream.effectiveFrom != null && record.announcedAt < stream.effectiveFrom) error('AUTHORITY_SIGNATURE');
  if (record.kind !== 'rotate') return;
  if (stream.rotationAllowed !== true) error('AUTHORITY_ROTATION_UNSUPPORTED');
  const next = rotationKeys.get(record.nextKeySpkiSha256);
  // Without a pinned list, any supplied key the current key names is admitted; a retired key never is.
  if (!next || (stream.rotationKeySha256s !== undefined &&
      !stream.rotationKeySha256s.includes(record.nextKeySpkiSha256)) ||
      stream.retired.some(old => der(old).equals(der(next)))) error('AUTHORITY_ROTATION_KEY_UNKNOWN');
  if (stream.allowedAlgorithms !== undefined && !stream.allowedAlgorithms.includes(next.asymmetricKeyType))
    error('AUTHORITY_ROTATION_ALGORITHM');
  if (der(next).equals(der(stream.key))) error('AUTHORITY_RECORD');
  stream.retired.push(stream.key);
  stream.key = next;
  stream.effectiveFrom = record.effectiveFrom;
}

// Authenticity and internal continuity of source claims only. External source
// admission, clock evidence, actual completeness and document coverage remain separate.
function assessRawAuthorityHistory_unchecked(input) {
  if (!input || typeof input !== 'object') error('AUTHORITY_INPUT');
  const documentBytes = originalDocument(input.document);
  const {stateAt, knownAt, policy, records} = input;
  if (!instant(stateAt) || !instant(knownAt) || knownAt < stateAt ||
      !policy || !Array.isArray(records))
    error('AUTHORITY_INPUT');
  const documentScope = `sha256:${sha(documentBytes)}`;
  const profileId = policy.profileId;
  const sourceRequirements = policy.requirements;
  if (!printable(profileId) || !Array.isArray(sourceRequirements))
    error('AUTHORITY_INPUT');
  const requirements = new Map();
  const roles = new Set();
  const requirementCount = sourceRequirements.length;
  if (!Number.isSafeInteger(requirementCount) || requirementCount === 0)
    error('AUTHORITY_INPUT');
  for (let index = 0; index < requirementCount; index++) {
    const source = sourceRequirements[index];
    if (!source) error('AUTHORITY_INPUT');
    const requirement = {role: source.role, subjectId: source.subjectId,
      scope: source.scope, sourceId: source.sourceId,
      publicKeySpkiBase64: source.publicKeySpkiBase64, rotationAllowed: source.rotationAllowed,
      allowedAlgorithms: source.allowedAlgorithms, rotationKeySha256s: source.rotationKeySha256s};
    if (![requirement.role,requirement.subjectId,requirement.scope,requirement.sourceId].every(printable) ||
        !['issuer-authorization','document-action'].includes(requirement.role) ||
        ![undefined, true, false].includes(requirement.rotationAllowed) ||
        (requirement.allowedAlgorithms !== undefined && (!Array.isArray(requirement.allowedAlgorithms) ||
          !requirement.allowedAlgorithms.every(a => Object.hasOwn(MTC_ALGORITHMS, a)))) ||
        (requirement.rotationKeySha256s !== undefined && (!Array.isArray(requirement.rotationKeySha256s) ||
          !requirement.rotationKeySha256s.every(hex)))) error('AUTHORITY_INPUT');
    if (requirement.role === 'document-action' &&
        requirement.scope !== documentScope) error('AUTHORITY_DOCUMENT');
    const id = JSON.stringify([profileId,requirement.role,requirement.subjectId,
      requirement.scope,requirement.sourceId]);
    if (requirements.has(id)) error('AUTHORITY_INPUT');
    requirements.set(id, {...requirement, key:admittedKey(requirement.publicKeySpkiBase64), retired:[], chain:[]});
    roles.add(requirement.role);
  }
  if (!['issuer-authorization','document-action'].every(role =>
    roles.has(role))) error('AUTHORITY_INPUT');
  // Next keys are supplied by the caller and matched only by digest; none appoints itself.
  const rotationKeys = rotationKeyMap(policy);
  for (const envelope of records) {
    if (!envelope || typeof envelope !== 'object') error('AUTHORITY_INPUT');
    const raw = strictBase64(envelope.rawBase64);
    const signature = strictBase64(envelope.signatureBase64);
    const record = parseRecord(raw);
    const id = JSON.stringify([record.profileId,record.role,record.subjectId,
      record.scope,record.sourceId]);
    const stream = requirements.get(id);
    if (!stream) continue;
    applyAuthorityRecord(stream, {raw, signature, record}, rotationKeys);
    stream.chain.push({record, digest:link(raw,signature)});
  }
  const claims = [], reasons = [];
  for (const stream of requirements.values()) {
    const context = {profileId,role:stream.role,
      subjectId:stream.subjectId,scope:stream.scope,sourceId:stream.sourceId};
    const missing = code => reasons.push({...context,code});
    const chain = stream.chain;
    if (!chain.length) {
      missing('AUTHORITY_SOURCE_MISSING');
      continue;
    }
    let previous = null, previousTime = 0;
    for (const [index,item] of chain.entries()) {
      const r = item.record;
      if (r.sequence !== index + 1 || r.previousSha256 !== previous ||
          r.announcedAt < previousTime) error('AUTHORITY_CHAIN');
      previous = item.digest;
      previousTime = r.announcedAt;
    }
    const sealing = chain.filter(x => x.record.kind === 'seal' &&
      x.record.announcedAt <= knownAt && x.record.through >= knownAt).at(-1);
    if (!sealing) {
      missing('AUTHORITY_COVERAGE_MISSING');
      continue;
    }
    const byCutoff = chain.filter(x => x.record.kind === 'event' &&
      x.record.announcedAt <= knownAt);
    const applicable = byCutoff.filter(x =>
      x.record.stateFrom <= stateAt && stateAt < x.record.stateUntil);
    const decisions = new Set(applicable.map(x => x.record.decision));
    if (!decisions.size) missing('AUTHORITY_DECISION_MISSING');
    else if (decisions.has('DENY')) missing('AUTHORITY_DENIED');
    else if (decisions.has('UNKNOWN'))
      missing(decisions.has('ALLOW') ? 'AUTHORITY_CONFLICT' : 'AUTHORITY_UNKNOWN');
    else if (byCutoff.some(x => x.record.sequence > sealing.record.sequence))
      missing('AUTHORITY_UNSEALED_SUFFIX');
    else {
      // The key current at the end of the chain, and the effective time of its rotation, for a
      // consumer that extends the stream (section 3.3.2 later heads).
      claims.push({...context,decision:'ALLOW',sealSha256:sealing.digest,
        currentKeySpkiBase64:stream.key.export({format:'der', type:'spki'}).toString('base64'),
        effectiveFrom:stream.effectiveFrom ?? null,
        retiredKeySpkiBase64s:stream.retired.map(k => k.export({format:'der', type:'spki'}).toString('base64'))});
    }
  }
  return {decision:reasons.some(x => ['AUTHORITY_DENIED','AUTHORITY_CONFLICT'].includes(x.code))
    ? 'REJECTED' : reasons.length ? 'INDETERMINATE' : 'BOUND_CLAIMS',
  stateAt, knownAt, claims, reasons};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawAuthorityHistory(input) {
  return classicalEntry('AUTHORITY', input?.stateAt, input, () => assessRawAuthorityHistory_unchecked(input), {reasonObjects: true});
}
