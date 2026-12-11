// CertConcord application-profile claims over a selected original-byte set.
// This does not prove physical custody, clock truth or source completeness.
import {createHash, createPublicKey, verify} from 'node:crypto';
import {TextDecoder, types} from 'node:util';
import {MTC_ALGORITHMS, verifyNoted, reportClassical} from './cert-der.mjs';
import {jsonObjectEnd} from './record-entry.mjs';

const HANDOFF_DOMAIN = Buffer.from('MTC-DV-TRANSFER-HANDOFF-v1\0', 'ascii');
const OBSERVATION_DOMAIN = Buffer.from('MTC-DV-TRANSFER-OBSERVATION-v1\0', 'ascii');
const SET_KEYS = ['version', 'selectedAt', 'items'];
const SUCCESSOR_SET_KEYS = ['version', 'selectedAt', 'previousSetSha256', 'items'];
const ITEM_KEYS = ['id', 'role', 'sha256', 'retainThrough'];
const HANDOFF_KEYS = ['version', 'id', 'fromId', 'toId', 'acceptedAt',
  'responsibleThrough', 'requiredSetSha256', 'previousSha256', 'itemIds'];
const OBSERVATION_KEYS = ['version', 'observerId', 'handoffId',
  'requiredSetSha256', 'observedAt', 'items'];
const OBSERVED_ITEM_KEYS = ['id', 'sha256'];
const nativeArray = Object.getPrototypeOf(Uint8Array.prototype);
const getBuffer = Object.getOwnPropertyDescriptor(nativeArray, 'buffer').get;
const getByteOffset = Object.getOwnPropertyDescriptor(nativeArray, 'byteOffset').get;
const getByteLength = Object.getOwnPropertyDescriptor(nativeArray, 'byteLength').get;
const fail = code => {const error = new Error(code); error.code = code; throw error;};
const sha = value => createHash('sha256').update(value).digest('hex');
const label = value => typeof value === 'string' && /^[\x21-\x7e]+$/.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value >= 0;
const keysEqual = (value, keys) => JSON.stringify(Object.keys(value)) ===
  JSON.stringify(keys);

function bytes(value, code) {
  if (!types.isUint8Array(value)) fail(code);
  try {
    const backing = getBuffer.call(value);
    if (types.isSharedArrayBuffer(backing)) fail(code);
    const offset = getByteOffset.call(value);
    const length = getByteLength.call(value);
    const owned = Buffer.alloc(length);
    Uint8Array.prototype.set.call(owned,
      new Uint8Array(backing, offset, length));
    return owned;
  } catch { fail(code); }
}
function publicKey(value) {
  if (typeof value !== 'string' ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    fail('TRANSFER_POLICY');
  const der = Buffer.from(value, 'base64');
  let parsed;
  try { parsed = createPublicKey({key: der, format: 'der', type: 'spki'}); }
  catch { fail('TRANSFER_POLICY'); }
  // A participant key is Ed25519, ML-DSA-44 or ML-DSA-87 in canonical DER (section 4).
  if (!Object.hasOwn(MTC_ALGORITHMS, parsed.asymmetricKeyType) ||
      !parsed.export({format: 'der', type: 'spki'}).equals(der))
    fail('TRANSFER_POLICY');
  return {parsed, der};
}
function record(raw, expectedKeys, code) {
  let parsed, text;
  try {
    text = new TextDecoder('utf-8', {fatal: true}).decode(raw);
    parsed = JSON.parse(text);
  } catch { fail(code); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      !keysEqual(parsed, expectedKeys) ||
      !raw.equals(Buffer.from(JSON.stringify(parsed), 'utf8')))
    fail(code);
  return parsed;
}
function verified(raw, signature, domain, key, code) {
  // The key fixes the signature length; ML-DSA is pure with the empty context.
  if (signature.length !== MTC_ALGORITHMS[key.asymmetricKeyType].signatureLength || !verifyNoted('transfer-claim', null,
    Buffer.concat([domain, raw]), key, signature)) fail(code);
}
function sortedUnique(items, getId) {
  for (let i = 0; i < items.length; i++) {
    const id = getId(items[i]);
    if (!label(id) || (i && getId(items[i - 1]) >= id)) return false;
  }
  return true;
}
// A logged handoff entry is its original JSON followed by the predecessor and
// successor signatures; a logged observation is its JSON and the observer's
// signature. The JSON ends where the tokenizer says and must be canonical; the
// signature bytes are split by the named signers' key lengths when they are known.
export function parseTransferEntry(entry) {
  if (!Buffer.isBuffer(entry)) fail('TRANSFER_ENTRY');
  const end = jsonObjectEnd(entry);
  if (end < 0) fail('TRANSFER_ENTRY');
  const raw = Buffer.from(entry.subarray(0, end)), tail = Buffer.from(entry.subarray(end));
  const attempt = (keys, code) => { try { return record(raw, keys, code); } catch { return null; } };
  const handoff = attempt(HANDOFF_KEYS, 'TRANSFER_HANDOFF');
  if (handoff) return {kind: 'handoff', row: handoff, raw, tail};
  const observation = attempt(OBSERVATION_KEYS, 'TRANSFER_OBSERVATION');
  if (observation) return {kind: 'observation', row: observation, raw, tail};
  fail('TRANSFER_ENTRY');
}

// Splits the signature bytes by the signers' key lengths (section 4 table): the
// predecessor's then the successor's for a handoff, the observer's for an
// observation. Any other length rejects.
export function splitTransferEntry(item, firstSpki, secondSpki) {
  const length = spki => MTC_ALGORITHMS[publicKey(spki).parsed.asymmetricKeyType].signatureLength;
  if (item.kind === 'handoff') {
    const p = length(firstSpki), s = length(secondSpki);
    if (item.tail.length !== p + s) fail('TRANSFER_ENTRY');
    return {...item, predecessorSignature: item.tail.subarray(0, p), successorSignature: item.tail.subarray(p)};
  }
  if (item.tail.length !== length(firstSpki)) fail('TRANSFER_ENTRY');
  return {...item, signature: item.tail};
}

export function verifyTransferEntry(entry, fromSpki, toSpki) {
  const item = splitTransferEntry(entry, fromSpki, toSpki);
  if (item.kind === 'handoff') {
    verified(item.raw, item.predecessorSignature, HANDOFF_DOMAIN,
      publicKey(fromSpki).parsed, 'TRANSFER_SIGNATURE');
    verified(item.raw, item.successorSignature, HANDOFF_DOMAIN,
      publicKey(toSpki).parsed, 'TRANSFER_SIGNATURE');
  } else verified(item.raw, item.signature, OBSERVATION_DOMAIN,
    publicKey(fromSpki).parsed, 'TRANSFER_SIGNATURE');
}

function copyList(value, code) {
  if (!Array.isArray(value)) fail(code);
  const count = value.length;
  const copy = [];
  for (let i = 0; i < count; i++) copy.push(value[i]);
  return copy;
}
function outcome(reasons) {
  return {decision: reasons.some(item => item.code === 'TRANSFER_BYTES_MISMATCH') ?
    'REJECTED' :
    reasons.length ? 'INDETERMINATE' : 'BOUND_CLAIMS', reasons};
}
function overall(responsibility, observationClaims) {
  return [responsibility, observationClaims].some(x => x.decision === 'REJECTED') ?
    'REJECTED' : [responsibility, observationClaims].some(x =>
      x.decision === 'INDETERMINATE') ? 'INDETERMINATE' : 'BOUND_CLAIMS';
}

// The section 5.4 switch: the switching handoff is accepted after the successor
// selection and every admitted new item after the handoff before the switch. That
// handoff precedes the selection by the per-handoff rule (resolved chain) or the
// later required-set rule (later heads). Shared by both paths.
export function assertSuccessorSwitch({successor, before, switching}) {
  if (switching.acceptedAt <= successor.selectedAt ||
      successor.admissions.some(item => item.admittedAt <= before.acceptedAt)) fail('TRANSFER_SET_TIME');
}

// One accepted second selects exactly one set. Selection itself is excluded.
export function selectedTransferSet(states, acceptedAt) {
  if (states.some(state => state.selectedAt === acceptedAt)) fail('TRANSFER_SET_TIME');
  let selected = states[0];
  for (let i = 1; i < states.length; i++)
    if (states[i].selectedAt < acceptedAt) selected = states[i];
  return selected;
}

// Policy must come from outside the archive and fixes the selected-set digest,
// claimed selection time, participant keys, retirement and document horizon.
// pendingObservedAt (custody resolution only): with an admitted successor, a
// chain observed before the selection may end with one required-set handoff
// that precedes the selection; the switch is then still pending.
function assessRawTransferClaims_unchecked({policy, requiredSetRaw, handoffs,
  observations, supplied, successorSetRaw, successorSetRaws, pendingObservedAt}) {
  const successorPolicies = policy?.successorSets;
  if (successorSetRaws !== undefined || successorPolicies !== undefined)
    return assessMultipleSuccessorClaims({policy, requiredSetRaw, handoffs,
      observations, supplied, successorSetRaw, successorSetRaws,
      successorPolicies, pendingObservedAt});
  if (!policy) fail('TRANSFER_INPUT');
  const handoffInputs = copyList(handoffs, 'TRANSFER_INPUT');
  const observationInputs = copyList(observations, 'TRANSFER_INPUT');
  const suppliedInputs = copyList(supplied, 'TRANSFER_INPUT');
  const initialCustodianId = policy.initialCustodianId;
  const observerId = policy.observerId;
  const selectedAt = policy.selectedAt;
  const retiredAt = policy.retiredAt;
  const documentThrough = policy.documentThrough;
  const requiredSetSha256 = policy.requiredSetSha256;
  const sourceKeys = policy.custodianKeys;
  const sourceObserverKey = policy.observerPublicKeySpkiBase64;
  const successorPolicy = policy.successorSet;
  const hasSuccessor = successorSetRaw !== undefined;
  if (hasSuccessor !== (successorPolicy !== undefined))
    fail('TRANSFER_POLICY');
  if (![initialCustodianId, observerId].every(label) ||
      ![selectedAt, retiredAt, documentThrough].every(time) ||
      selectedAt > retiredAt || retiredAt > documentThrough ||
      !digest(requiredSetSha256)) fail('TRANSFER_POLICY');
  const sourceKeyRows = copyList(sourceKeys, 'TRANSFER_POLICY');
  if (sourceKeyRows.length < 2) fail('TRANSFER_POLICY');
  const keys = new Map();
  const keyBytes = [];
  for (let i = 0; i < sourceKeyRows.length; i++) {
    const row = sourceKeyRows[i];
    if (!row) fail('TRANSFER_POLICY');
    const id = row.id;
    const spki = row.publicKeySpkiBase64;
    if (!label(id) || keys.has(id)) fail('TRANSFER_POLICY');
    const key = publicKey(spki);
    keys.set(id, key.parsed);
    keyBytes.push(key.der.toString('hex'));
  }
  if (!keys.has(initialCustodianId)) fail('TRANSFER_POLICY');
  const observerKey = publicKey(sourceObserverKey);
  keyBytes.push(observerKey.der.toString('hex'));
  if (new Set(keyBytes).size !== keyBytes.length) fail('TRANSFER_POLICY');
  const setBytes = bytes(requiredSetRaw, 'TRANSFER_SET');
  if (sha(setBytes) !== requiredSetSha256) fail('TRANSFER_SET_ANCHOR');
  const set = record(setBytes, SET_KEYS, 'TRANSFER_SET');
  if (set.version !== 1 || set.selectedAt !== selectedAt ||
      !Array.isArray(set.items) || !set.items.length ||
      !sortedUnique(set.items, item => item?.id)) fail('TRANSFER_SET');
  const required = [];
  const requiredById = new Map();
  for (const item of set.items) {
    if (!item || typeof item !== 'object' || Array.isArray(item) ||
        !keysEqual(item, ITEM_KEYS) || !label(item.role) ||
        !digest(item.sha256) || !time(item.retainThrough) ||
        item.retainThrough < documentThrough) fail('TRANSFER_SET');
    requiredById.set(item.id, item);
    required.push(item);
  }
  if (!required.some(item => item.role === 'original-document') ||
      !required.some(item => item.role === 'preservation-evidence'))
    fail('TRANSFER_SET');
  let successor = null;
  let successorSha256 = null;
  const successorAdmissions = [];
  const allRequiredById = new Map(requiredById);
  if (hasSuccessor) {
    if (!successorPolicy || typeof successorPolicy !== 'object')
      fail('TRANSFER_POLICY');
    const successorSelectedAt = successorPolicy.selectedAt;
    successorSha256 = successorPolicy.requiredSetSha256;
    const admitted = copyList(successorPolicy.admittedNewItems,
      'TRANSFER_POLICY').map(item => {
      if (!item) fail('TRANSFER_POLICY');
      return {id: item.id, sha256: item.sha256,
        admittedAt: item.admittedAt};
    });
    if (!time(successorSelectedAt) || !digest(successorSha256) ||
        successorSelectedAt <= selectedAt || !admitted.length ||
        !sortedUnique(admitted, item => item?.id))
      fail('TRANSFER_POLICY');
    const admittedById = new Map();
    for (const item of admitted) {
      if (!digest(item.sha256) || !time(item.admittedAt) ||
          requiredById.has(item.id)) fail('TRANSFER_POLICY');
      if (item.admittedAt >= successorSelectedAt)
        fail('TRANSFER_SET_TIME');
      admittedById.set(item.id, {sha256: item.sha256,
        admittedAt: item.admittedAt});
      successorAdmissions.push({id: item.id, admittedAt: item.admittedAt});
    }
    const successorBytes = bytes(successorSetRaw, 'TRANSFER_SET_STRUCTURE');
    if (sha(successorBytes) !== successorSha256)
      fail('TRANSFER_SET_ANCHOR');
    successor = record(successorBytes, SUCCESSOR_SET_KEYS,
      'TRANSFER_SET_STRUCTURE');
    if (successor.version !== 2 ||
        successor.selectedAt !== successorSelectedAt ||
        !Array.isArray(successor.items) ||
        !sortedUnique(successor.items, item => item?.id))
      fail('TRANSFER_SET_STRUCTURE');
    if (successor.previousSetSha256 !== requiredSetSha256)
      fail('TRANSFER_SET_LINK');
    for (const item of successor.items) {
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          !keysEqual(item, ITEM_KEYS) || !label(item.role) ||
          !digest(item.sha256) || !time(item.retainThrough) ||
          item.retainThrough < documentThrough)
        fail('TRANSFER_SET_STRUCTURE');
      const prior = requiredById.get(item.id);
      if (prior && JSON.stringify(prior) !== JSON.stringify(item))
        fail('TRANSFER_SET_MONOTONIC');
      if (!prior) {
        const admission = admittedById.get(item.id);
        if (!admission || admission.sha256 !== item.sha256)
          fail('TRANSFER_SET_MONOTONIC');
      }
      allRequiredById.set(item.id, item);
    }
    if (successor.items.length !== required.length + admitted.length ||
        [...requiredById.keys()].some(id =>
          !successor.items.some(item => item.id === id)) ||
        [...admittedById.keys()].some(id => !allRequiredById.has(id)))
      fail('TRANSFER_SET_MONOTONIC');
  }
  const handoffRows = [];
  const handoffById = new Map();
  const rawHashes = [];
  for (let index = 0; index < handoffInputs.length; index++) {
    const envelope = handoffInputs[index];
    if (!envelope || typeof envelope !== 'object') fail('TRANSFER_HANDOFF');
    const raw = bytes(envelope.raw, 'TRANSFER_HANDOFF');
    const predecessorSignature = bytes(envelope.predecessorSignature,
      'TRANSFER_HANDOFF');
    const successorSignature = bytes(envelope.successorSignature,
      'TRANSFER_HANDOFF');
    const row = record(raw, HANDOFF_KEYS, 'TRANSFER_HANDOFF');
    if (row.version !== 1 || !label(row.id) || !label(row.fromId) ||
        !label(row.toId) || row.fromId === row.toId ||
        !time(row.acceptedAt) || !time(row.responsibleThrough) ||
        row.acceptedAt <= selectedAt ||
        !Array.isArray(row.itemIds) ||
        !sortedUnique(row.itemIds, id => id) ||
        handoffById.has(row.id) ||
        (index === 0 ? row.previousSha256 !== null :
          row.previousSha256 !== rawHashes[index - 1]))
      fail('TRANSFER_HANDOFF');
    if (!keys.has(row.fromId) || !keys.has(row.toId))
      fail('TRANSFER_HANDOFF_SCOPE');
    verified(raw, predecessorSignature, HANDOFF_DOMAIN,
      keys.get(row.fromId), 'TRANSFER_HANDOFF_SIGNATURE');
    verified(raw, successorSignature, HANDOFF_DOMAIN,
      keys.get(row.toId), 'TRANSFER_HANDOFF_SIGNATURE');
    if (hasSuccessor && ((index === 0 &&
        row.acceptedAt >= successor.selectedAt) || (index === 1 &&
        row.acceptedAt <= successor.selectedAt)))
      fail('TRANSFER_SET_TIME');
    if (!digest(row.requiredSetSha256) ||
        (row.requiredSetSha256 !== requiredSetSha256 &&
          (!hasSuccessor || row.requiredSetSha256 !== successorSha256)) ||
        row.itemIds.some(id => !(row.requiredSetSha256 ===
          requiredSetSha256 ? requiredById : allRequiredById).has(id)))
      fail('TRANSFER_HANDOFF');
    handoffById.set(row.id, row);
    handoffRows.push(row);
    rawHashes.push(sha(raw));
  }
  const observationsById = new Map();
  for (let index = 0; index < observationInputs.length; index++) {
    const envelope = observationInputs[index];
    if (!envelope || typeof envelope !== 'object') fail('TRANSFER_OBSERVATION');
    const raw = bytes(envelope.raw, 'TRANSFER_OBSERVATION');
    const signature = bytes(envelope.signature, 'TRANSFER_OBSERVATION');
    verified(raw, signature, OBSERVATION_DOMAIN, observerKey.parsed,
      'TRANSFER_OBSERVATION_SIGNATURE');
    const row = record(raw, OBSERVATION_KEYS, 'TRANSFER_OBSERVATION');
    if (row.version !== 1 || row.observerId !== observerId ||
        !label(row.handoffId) ||
        row.requiredSetSha256 !==
          handoffById.get(row.handoffId)?.requiredSetSha256 ||
        !time(row.observedAt) || !Array.isArray(row.items) ||
        !sortedUnique(row.items, item => item?.id) ||
        observationsById.has(row.handoffId) ||
        !handoffById.has(row.handoffId)) fail('TRANSFER_OBSERVATION');
    for (const item of row.items)
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          !keysEqual(item, OBSERVED_ITEM_KEYS) ||
          !(row.requiredSetSha256 === requiredSetSha256 ?
            requiredById : allRequiredById).has(item.id) ||
          !digest(item.sha256))
        fail('TRANSFER_OBSERVATION');
    observationsById.set(row.handoffId, row);
  }
  const suppliedById = new Map();
  const handoffIndexById = new Map(handoffRows.map((row, index) =>
    [row.id, index]));
  for (let index = 0; index < suppliedInputs.length; index++) {
    const value = suppliedInputs[index];
    if (!value) fail('TRANSFER_INPUT');
    const handoffId = value.handoffId;
    const itemId = value.itemId;
    const original = bytes(value.bytes, 'TRANSFER_INPUT');
    const handoffIndex = handoffIndexById.get(handoffId);
    const applicableById = hasSuccessor && handoffIndex === 1 ?
      allRequiredById : requiredById;
    if (!label(handoffId) || !label(itemId) ||
        handoffIndex === undefined ||
        !applicableById.has(itemId)) fail('TRANSFER_INPUT');
    const key = `${handoffId}\0${itemId}`;
    if (suppliedById.has(key)) fail('TRANSFER_INPUT');
    suppliedById.set(key, original);
  }
  const responsibilityReasons = [];
  const byteReasons = [];
  if (!handoffRows.length) {
    responsibilityReasons.push({code: 'TRANSFER_NOT_RECORDED'});
    byteReasons.push({code: 'TRANSFER_NOT_RECORDED'});
  }
  let predecessor = initialCustodianId;
  let coveredThrough = retiredAt;
  let previousAt = -1;
  const successorState = hasSuccessor ? {selectedAt: successor.selectedAt, sha256: successorSha256,
    items: successor.items, admissions: successorAdmissions} : null;
  const pending = hasSuccessor && time(pendingObservedAt) && pendingObservedAt < successor.selectedAt &&
    handoffRows.length === 1;
  if (pending) {
    // The single handoff precedes the selection by the per-handoff rule above.
    if (successorAdmissions.some(item => item.admittedAt <= handoffRows[0].acceptedAt)) fail('TRANSFER_SET_TIME');
  } else if (hasSuccessor) {
    if (handoffRows.length !== 2) fail('TRANSFER_SET_TIME');
    assertSuccessorSwitch({successor: successorState, before: handoffRows[0], switching: handoffRows[1]});
  }
  for (const [index, row] of handoffRows.entries()) {
    const applicable = hasSuccessor && index === 1 ?
      successor.items : required;
    const applicableSha256 = hasSuccessor && index === 1 ?
      successorSha256 : requiredSetSha256;
    if (row.acceptedAt <= previousAt) fail('TRANSFER_HANDOFF');
    if (row.requiredSetSha256 !== applicableSha256) {
      responsibilityReasons.push({handoffId: row.id,
        code: 'TRANSFER_SET_GAP'});
      byteReasons.push({handoffId: row.id, code: 'TRANSFER_SET_GAP'});
    }
    if (row.fromId !== predecessor)
      responsibilityReasons.push({handoffId: row.id,
        code: 'TRANSFER_PREDECESSOR_MISMATCH'});
    if (row.acceptedAt > coveredThrough)
      responsibilityReasons.push({handoffId: row.id,
        code: 'TRANSFER_RESPONSIBILITY_GAP'});
    if (row.responsibleThrough < row.acceptedAt)
      responsibilityReasons.push({handoffId: row.id, code: 'TRANSFER_TERM_SHORT'});
    for (const item of applicable) {
      if (!row.itemIds.includes(item.id))
        responsibilityReasons.push({handoffId: row.id, itemId: item.id,
          code: 'TRANSFER_SCOPE_MISSING'});
      const observed = observationsById.get(row.id);
      const observationItem = observed?.items.find(x => x.id === item.id);
      const original = suppliedById.get(`${row.id}\0${item.id}`);
      const originalDigest = original ? sha(original) : null;
      const applicableObservation = observed?.observedAt === row.acceptedAt ?
        observationItem : null;
      if ((originalDigest && originalDigest !== item.sha256) ||
          (applicableObservation &&
            applicableObservation.sha256 !== item.sha256))
        byteReasons.push({handoffId: row.id, itemId: item.id,
          code: 'TRANSFER_BYTES_MISMATCH'});
      else if (!applicableObservation || !original)
        byteReasons.push({handoffId: row.id, itemId: item.id,
          code: 'TRANSFER_ITEM_MISSING'});
    }
    predecessor = row.toId;
    coveredThrough = row.responsibleThrough;
    previousAt = row.acceptedAt;
  }
  if (handoffRows.length && coveredThrough < documentThrough)
    responsibilityReasons.push({handoffId: handoffRows.at(-1).id,
      code: 'TRANSFER_HORIZON_SHORT'});
  const responsibility = outcome(responsibilityReasons);
  const observationClaims = outcome(byteReasons);
  const result = {decision: overall(responsibility, observationClaims),
    responsibility, observationClaims, requiredSetSha256,
    ...(successor ? {successorSetSha256: successorSha256} : {}),
    ...(pending ? {successorPending: true} : {}),
    handoffCount: handoffRows.length,
    requiredItemCount: successor ? successor.items.length : required.length};
  // The validated successor set, for the later-head switch in custody resolution.
  Object.defineProperty(result, 'successorState', {value: successorState, enumerable: false});
  Object.defineProperty(result, 'requiredState', {value: {sha256: requiredSetSha256,
    selectedAt, items: required}, enumerable: false});
  return result;
}

// A separately selected finite chain of two or more successor sets. Each
// handoff uses the set selected before its acceptance, while the signed row's
// declared digest remains visible so a stale set produces an axis-specific gap.
function assessMultipleSuccessorClaims({policy, requiredSetRaw, handoffs,
  observations, supplied, successorSetRaw, successorSetRaws,
  successorPolicies, pendingObservedAt}) {
  if (!policy || policy.successorSet !== undefined || successorSetRaw !== undefined)
    fail('TRANSFER_POLICY');
  const specs = copyList(successorPolicies, 'TRANSFER_POLICY');
  const raws = copyList(successorSetRaws, 'TRANSFER_POLICY');
  if (!specs.length || specs.length !== raws.length)
    fail('TRANSFER_POLICY');
  const handoffInputs = copyList(handoffs, 'TRANSFER_INPUT');
  const observationInputs = copyList(observations, 'TRANSFER_INPUT');
  const suppliedInputs = copyList(supplied, 'TRANSFER_INPUT');
  const initialCustodianId = policy.initialCustodianId;
  const observerId = policy.observerId;
  const selectedAt = policy.selectedAt;
  const retiredAt = policy.retiredAt;
  const documentThrough = policy.documentThrough;
  const requiredSetSha256 = policy.requiredSetSha256;
  const sourceKeys = copyList(policy.custodianKeys, 'TRANSFER_POLICY');
  const sourceObserverKey = policy.observerPublicKeySpkiBase64;
  if (![initialCustodianId, observerId].every(label) ||
      ![selectedAt, retiredAt, documentThrough].every(time) ||
      selectedAt > retiredAt || retiredAt > documentThrough ||
      !digest(requiredSetSha256) || sourceKeys.length < 2)
    fail('TRANSFER_POLICY');
  const keys = new Map();
  const keyBytes = [];
  for (const source of sourceKeys) {
    if (!source) fail('TRANSFER_POLICY');
    const id = source.id;
    const spki = source.publicKeySpkiBase64;
    if (!label(id) || keys.has(id)) fail('TRANSFER_POLICY');
    const key = publicKey(spki);
    keys.set(id, key.parsed);
    keyBytes.push(key.der.toString('hex'));
  }
  if (!keys.has(initialCustodianId)) fail('TRANSFER_POLICY');
  const observerKey = publicKey(sourceObserverKey);
  keyBytes.push(observerKey.der.toString('hex'));
  if (new Set(keyBytes).size !== keyBytes.length) fail('TRANSFER_POLICY');
  const firstRaw = bytes(requiredSetRaw, 'TRANSFER_SET');
  if (sha(firstRaw) !== requiredSetSha256) fail('TRANSFER_SET_ANCHOR');
  const first = record(firstRaw, SET_KEYS, 'TRANSFER_SET');
  if (first.version !== 1 || first.selectedAt !== selectedAt ||
      !Array.isArray(first.items) || !first.items.length ||
      !sortedUnique(first.items, item => item?.id)) fail('TRANSFER_SET');
  const firstById = new Map();
  for (const item of first.items) {
    if (!item || typeof item !== 'object' || Array.isArray(item) ||
        !keysEqual(item, ITEM_KEYS) || !label(item.role) ||
        !digest(item.sha256) || !time(item.retainThrough) ||
        item.retainThrough < documentThrough) fail('TRANSFER_SET');
    firstById.set(item.id, item);
  }
  if (!first.items.some(item => item.role === 'original-document') ||
      !first.items.some(item => item.role === 'preservation-evidence'))
    fail('TRANSFER_SET');
  const states = [{selectedAt, sha256: requiredSetSha256, raw: firstRaw,
    items: first.items, byId: firstById, admissions: []}];
  const byDigest = new Map([[requiredSetSha256, states[0]]]);
  for (let index = 0; index < specs.length; index++) {
    const spec = specs[index];
    const prior = states.at(-1);
    if (!spec || typeof spec !== 'object') fail('TRANSFER_POLICY');
    const nextSelectedAt = spec.selectedAt;
    const nextSha256 = spec.requiredSetSha256;
    const admissionInputs = copyList(spec.admittedNewItems, 'TRANSFER_POLICY');
    const admissions = admissionInputs.map(item => {
      if (!item) fail('TRANSFER_POLICY');
      return {id: item.id, sha256: item.sha256, admittedAt: item.admittedAt};
    });
    if (!time(nextSelectedAt) || nextSelectedAt <= prior.selectedAt ||
        !digest(nextSha256) || !admissions.length ||
        !sortedUnique(admissions, item => item?.id)) fail('TRANSFER_POLICY');
    const admittedById = new Map();
    for (const item of admissions) {
      if (!digest(item.sha256) || !time(item.admittedAt) ||
          item.admittedAt >= nextSelectedAt || prior.byId.has(item.id))
        fail('TRANSFER_POLICY');
      admittedById.set(item.id, item);
    }
    const raw = bytes(raws[index], 'TRANSFER_SET_STRUCTURE');
    if (sha(raw) !== nextSha256) fail('TRANSFER_SET_ANCHOR');
    const next = record(raw, SUCCESSOR_SET_KEYS, 'TRANSFER_SET_STRUCTURE');
    if (next.version !== index + 2 || next.selectedAt !== nextSelectedAt ||
        next.previousSetSha256 !== prior.sha256 ||
        !Array.isArray(next.items) ||
        !sortedUnique(next.items, item => item?.id))
      fail(next.previousSetSha256 !== prior.sha256 ?
        'TRANSFER_SET_LINK' : 'TRANSFER_SET_STRUCTURE');
    const byId = new Map();
    for (const item of next.items) {
      if (!item || typeof item !== 'object' || Array.isArray(item) ||
          !keysEqual(item, ITEM_KEYS) || !label(item.role) ||
          !digest(item.sha256) || !time(item.retainThrough) ||
          item.retainThrough < documentThrough)
        fail('TRANSFER_SET_STRUCTURE');
      const old = prior.byId.get(item.id);
      if (old ? JSON.stringify(old) !== JSON.stringify(item) :
          admittedById.get(item.id)?.sha256 !== item.sha256)
        fail('TRANSFER_SET_MONOTONIC');
      byId.set(item.id, item);
    }
    if (next.items.length !== prior.items.length + admissions.length ||
        [...prior.byId.keys()].some(id => !byId.has(id)) ||
        [...admittedById.keys()].some(id => !byId.has(id)))
      fail('TRANSFER_SET_MONOTONIC');
    const state = {selectedAt: nextSelectedAt, sha256: nextSha256,
      raw, items: next.items, byId, admissions};
    states.push(state);
    byDigest.set(nextSha256, state);
  }
  const handoffRows = [];
  const handoffById = new Map();
  const rawHashes = [];
  for (const [index, envelope] of handoffInputs.entries()) {
    if (!envelope || typeof envelope !== 'object') fail('TRANSFER_HANDOFF');
    const raw = bytes(envelope.raw, 'TRANSFER_HANDOFF');
    const predecessorSignature = bytes(envelope.predecessorSignature,
      'TRANSFER_HANDOFF');
    const successorSignature = bytes(envelope.successorSignature,
      'TRANSFER_HANDOFF');
    const row = record(raw, HANDOFF_KEYS, 'TRANSFER_HANDOFF');
    if (row.version !== 1 || !label(row.id) || !label(row.fromId) ||
        !label(row.toId) || row.fromId === row.toId ||
        !time(row.acceptedAt) || !time(row.responsibleThrough) ||
        row.acceptedAt <= selectedAt ||
        !Array.isArray(row.itemIds) ||
        !sortedUnique(row.itemIds, id => id) ||
        handoffById.has(row.id) ||
        (index === 0 ? row.previousSha256 !== null :
          row.previousSha256 !== rawHashes[index - 1]))
      fail('TRANSFER_HANDOFF');
    if (!keys.has(row.fromId) || !keys.has(row.toId))
      fail('TRANSFER_HANDOFF_SCOPE');
    verified(raw, predecessorSignature, HANDOFF_DOMAIN,
      keys.get(row.fromId), 'TRANSFER_HANDOFF_SIGNATURE');
    verified(raw, successorSignature, HANDOFF_DOMAIN,
      keys.get(row.toId), 'TRANSFER_HANDOFF_SIGNATURE');
    selectedTransferSet(states, row.acceptedAt);
    const claimed = byDigest.get(row.requiredSetSha256);
    if (!claimed || row.itemIds.some(id => !claimed.byId.has(id)))
      fail('TRANSFER_HANDOFF');
    handoffRows.push(row);
    handoffById.set(row.id, row);
    rawHashes.push(sha(raw));
  }
  const observationsById = new Map();
  for (const envelope of observationInputs) {
    if (!envelope || typeof envelope !== 'object') fail('TRANSFER_OBSERVATION');
    const raw = bytes(envelope.raw, 'TRANSFER_OBSERVATION');
    const signature = bytes(envelope.signature, 'TRANSFER_OBSERVATION');
    verified(raw, signature, OBSERVATION_DOMAIN, observerKey.parsed,
      'TRANSFER_OBSERVATION_SIGNATURE');
    const row = record(raw, OBSERVATION_KEYS, 'TRANSFER_OBSERVATION');
    const handoff = handoffById.get(row.handoffId);
    const claimed = byDigest.get(row.requiredSetSha256);
    if (row.version !== 1 || row.observerId !== observerId ||
        !label(row.handoffId) || !handoff ||
        row.requiredSetSha256 !== handoff.requiredSetSha256 ||
        !time(row.observedAt) || !Array.isArray(row.items) ||
        !sortedUnique(row.items, item => item?.id) ||
        observationsById.has(row.handoffId) ||
        row.items.some(item => !item || typeof item !== 'object' ||
          Array.isArray(item) || !keysEqual(item, OBSERVED_ITEM_KEYS) ||
          !claimed?.byId.has(item.id) || !digest(item.sha256)))
      fail('TRANSFER_OBSERVATION');
    observationsById.set(row.handoffId, row);
  }
  const applicable = acceptedAt => selectedTransferSet(states, acceptedAt);
  const handoffIndexById = new Map(handoffRows.map((row, index) =>
    [row.id, index]));
  const suppliedById = new Map();
  for (const value of suppliedInputs) {
    if (!value) fail('TRANSFER_INPUT');
    const handoffId = value.handoffId;
    const itemId = value.itemId;
    const original = bytes(value.bytes, 'TRANSFER_INPUT');
    const index = handoffIndexById.get(handoffId);
    if (!label(handoffId) || !label(itemId) || index === undefined ||
        !applicable(handoffRows[index].acceptedAt).byId.has(itemId))
      fail('TRANSFER_INPUT');
    const key = `${handoffId}\0${itemId}`;
    if (suppliedById.has(key)) fail('TRANSFER_INPUT');
    suppliedById.set(key, original);
  }
  const pending = time(pendingObservedAt) && states.slice(1).some(state =>
    state.selectedAt > pendingObservedAt);
  for (const state of states.slice(1)) {
    const before = handoffRows.filter(row => row.acceptedAt < state.selectedAt).at(-1);
    const switching = handoffRows.find(row => row.acceptedAt > state.selectedAt);
    if (!before || (!switching && !(pending && pendingObservedAt < state.selectedAt)))
      fail('TRANSFER_SET_TIME');
    if (switching && applicable(switching.acceptedAt) !== state)
      fail('TRANSFER_SET_TIME');
    if (switching) assertSuccessorSwitch({successor: state, before, switching});
    else if (state.admissions.some(item => item.admittedAt <= before.acceptedAt))
      fail('TRANSFER_SET_TIME');
  }
  const responsibilityReasons = [];
  const byteReasons = [];
  if (!handoffRows.length) {
    responsibilityReasons.push({code: 'TRANSFER_NOT_RECORDED'});
    byteReasons.push({code: 'TRANSFER_NOT_RECORDED'});
  }
  let predecessor = initialCustodianId;
  let coveredThrough = retiredAt;
  let previousAt = -1;
  for (const row of handoffRows) {
    const state = applicable(row.acceptedAt);
    if (row.acceptedAt <= previousAt) fail('TRANSFER_HANDOFF');
    if (row.requiredSetSha256 !== state.sha256) {
      responsibilityReasons.push({handoffId: row.id,
        code: 'TRANSFER_SET_GAP'});
      byteReasons.push({handoffId: row.id, code: 'TRANSFER_SET_GAP'});
    }
    if (row.fromId !== predecessor)
      responsibilityReasons.push({handoffId: row.id,
        code: 'TRANSFER_PREDECESSOR_MISMATCH'});
    if (row.acceptedAt > coveredThrough)
      responsibilityReasons.push({handoffId: row.id,
        code: 'TRANSFER_RESPONSIBILITY_GAP'});
    if (row.responsibleThrough < row.acceptedAt)
      responsibilityReasons.push({handoffId: row.id, code: 'TRANSFER_TERM_SHORT'});
    for (const item of state.items) {
      if (!row.itemIds.includes(item.id))
        responsibilityReasons.push({handoffId: row.id, itemId: item.id,
          code: 'TRANSFER_SCOPE_MISSING'});
      const observed = observationsById.get(row.id);
      const observationItem = observed?.items.find(x => x.id === item.id);
      const original = suppliedById.get(`${row.id}\0${item.id}`);
      const originalDigest = original ? sha(original) : null;
      const applicableObservation = observed?.observedAt === row.acceptedAt ?
        observationItem : null;
      if ((originalDigest && originalDigest !== item.sha256) ||
          (applicableObservation &&
            applicableObservation.sha256 !== item.sha256))
        byteReasons.push({handoffId: row.id, itemId: item.id,
          code: 'TRANSFER_BYTES_MISMATCH'});
      else if (!applicableObservation || !original)
        byteReasons.push({handoffId: row.id, itemId: item.id,
          code: 'TRANSFER_ITEM_MISSING'});
    }
    predecessor = row.toId;
    coveredThrough = row.responsibleThrough;
    previousAt = row.acceptedAt;
  }
  if (handoffRows.length && coveredThrough < documentThrough)
    responsibilityReasons.push({handoffId: handoffRows.at(-1).id,
      code: 'TRANSFER_HORIZON_SHORT'});
  const responsibility = outcome(responsibilityReasons);
  const observationClaims = outcome(byteReasons);
  const active = handoffRows.length ? applicable(handoffRows.at(-1).acceptedAt) : states[0];
  const result = {decision: overall(responsibility, observationClaims),
    responsibility, observationClaims, requiredSetSha256,
    successorSetSha256s: states.slice(1).map(state => state.sha256),
    activeSetSha256: active.sha256,
    ...(pending ? {successorPending: true} : {}),
    handoffCount: handoffRows.length, requiredItemCount: active.items.length};
  Object.defineProperty(result, 'successorStates',
    {value: states.slice(1), enumerable: false});
  Object.defineProperty(result, 'requiredState',
    {value: states[0], enumerable: false});
  return result;
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawTransferClaims(input) {
  return reportClassical(() => assessRawTransferClaims_unchecked(input));
}
