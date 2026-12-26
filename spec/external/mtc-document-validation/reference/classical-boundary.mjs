// Test support for the PQ-first S2 classical deadline gate (cert-der.mjs). Each gated entry runs one positive
// vector with the deadline moved around the vector's own state time, so no other time check changes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {observeClassical} from './cert-der.mjs';

const ALGORITHMS = ['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa'];
const deadlines = at => Object.fromEntries(ALGORITHMS.map(a => [a, at]));
const cover = upper => () => ({coverUpperBound: upper});

// Runs fn and returns its result with the classical events it caused.
export function observed(fn) {
  const events = [];
  observeClassical(event => events.push(event));
  try { return {result: fn(), events}; }
  finally { observeClassical(null); }
}

// run(extra) evaluates the entry with extra input fields; stateTime is the vector's state time in seconds;
// roles are role prefixes the entry must pass through classicalAdmitted.
export function classicalBoundaries(name, {run, stateTime, prefix, positive, roles}) {
  const code = `${prefix}_CLASSICAL_DEADLINE_NO_POE`;
  const check = (extra, admitted) => {
    const {result, events} = observed(() => run(extra));
    assert.deepEqual(events.filter(e => e.event === 'note' && !e.gated), [], 'every classical signature is gated');
    const decided = events.filter(e => e.event === 'decide').map(e => e.role);
    for (const role of roles) assert.ok(decided.some(r => r.startsWith(role)), `classicalAdmitted saw ${role}`);
    if (admitted) assert.ok(positive(result), JSON.stringify(result.reason ?? result.decision));
    else {
      assert.equal(result.decision, 'INDETERMINATE');
      assert.equal(result.reason, code);
    }
  };
  test(`${name}: state time one second before the deadline counts`, () =>
    check({classicalDeadlines: deadlines(stateTime + 1)}, true));
  test(`${name}: state time equal to the deadline needs coverage`, () =>
    check({classicalDeadlines: deadlines(stateTime)}, false));
  test(`${name}: coverage bound equal to the deadline does not cover`, () =>
    check({classicalDeadlines: deadlines(stateTime), classicalCoverage: cover(stateTime)}, false));
  test(`${name}: coverage bound one second before the deadline covers`, () =>
    check({classicalDeadlines: deadlines(stateTime), classicalCoverage: cover(stateTime - 1)}, true));
  classicalCallbackFailures(name, {run, stateTime, prefix});
}

// The S2 error cases of an entry. A callback that throws, or returns undefined, gives no coverage
// (INDETERMINATE). Any other malformed answer is INVALID, thrown as MTC_CLASSICAL_COVERAGE_DECISION. A
// malformed classicalDeadlines or a classicalCoverage that is not a function is INVALID, thrown as
// MTC_CLASSICAL_DEADLINE_CONFIG, before any evidence is read.
export function classicalCallbackFailures(name, {run, stateTime, prefix}) {
  const code = `${prefix}_CLASSICAL_DEADLINE_NO_POE`;
  const at = deadlines(stateTime);
  test(`${name}: a throwing coverage callback is no coverage`, () => {
    const result = run({classicalDeadlines: at,
      classicalCoverage: () => { throw new Error('coverage source unavailable'); }});
    assert.equal(result.decision, 'INDETERMINATE');
    assert.equal(result.reason, code);
  });
  test(`${name}: a callback without coverage returns undefined`, () => {
    const result = run({classicalDeadlines: at, classicalCoverage: () => undefined});
    assert.equal(result.decision, 'INDETERMINATE');
    assert.equal(result.reason, code);
  });
  test(`${name}: a malformed coverage answer is MTC_CLASSICAL_COVERAGE_DECISION`, () => {
    for (const answer of [null, stateTime - 1, {coverUpperBound: String(stateTime - 1)},
      {coverUpperBound: stateTime - 1, source: 'pq'}, {coverUpperBound: -1}])
      assert.throws(() => run({classicalDeadlines: at, classicalCoverage: () => answer}),
        {code: 'MTC_CLASSICAL_COVERAGE_DECISION'}, JSON.stringify(answer));
    assert.throws(() => run({classicalDeadlines: at,
      classicalCoverage: () => ({coverUpperBound: stateTime - 1, [Symbol('x')]: 2})}),
    {code: 'MTC_CLASSICAL_COVERAGE_DECISION'}, 'symbol key');
    let calls = 0;
    assert.throws(() => run({classicalDeadlines: at,
      classicalCoverage: () => ({get coverUpperBound() { calls++; return stateTime - 1; }})}),
    {code: 'MTC_CLASSICAL_COVERAGE_DECISION'}, 'getter');
    assert.equal(calls, 0);
  });
  test(`${name}: a malformed S2 configuration is MTC_CLASSICAL_DEADLINE_CONFIG`, () => {
    let read = 0;
    const counted = () => { read++; return undefined; };
    for (const extra of [{classicalDeadlines: {...at, 'ecdsa-p224': stateTime}}, {classicalDeadlines: {rsa: -1}},
      {classicalDeadlines: {rsa: 0.5}}, {classicalDeadlines: {rsa: 2 ** 53}},
      {classicalDeadlines: {[Symbol('rsa')]: stateTime}}, {classicalDeadlines: at, classicalCoverage: 'covered'},
      {classicalDeadlines: {rsa: -1}, classicalCoverage: counted}])
      assert.throws(() => run(extra), {code: 'MTC_CLASSICAL_DEADLINE_CONFIG'});
    assert.equal(read, 0);
  });
}

// Runs the entry at its deadline with covering callbacks and returns the SHA-256 hex signature hashes the
// callback received for each role.
export function receivedHashes(run, stateTime) {
  const received = new Map();
  const result = run({classicalDeadlines: deadlines(stateTime), classicalCoverage: ({role, signatureHash}) => {
    received.set(role, [...(received.get(role) ?? []), signatureHash]);
    return {coverUpperBound: stateTime - 1};
  }});
  return {result, received};
}

// A minimal DER reader, independent of the reference parsers, for computing expected signature bytes.
export function derItems(bytes) {
  const items = [];
  for (let at = 0; at < bytes.length;) {
    const tag = bytes[at];
    let length = bytes[at + 1], header = 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let i = 0; i < count; i++) length = length * 256 + bytes[at + 2 + i];
      header += count;
    }
    items.push({tag, content: bytes.subarray(at + header, at + header + length)});
    at += header + length;
  }
  return items;
}
export const derContent = bytes => derItems(bytes)[0].content;
// signatureValue of a certificate, CRL or OCSP BasicResponse: the BIT STRING content after the unused-bits byte.
export const signedBitString = bytes => {
  const bit = derItems(derContent(bytes))[2];
  assert.equal(bit.tag, 0x03);
  assert.equal(bit.content[0], 0);
  return bit.content.subarray(1);
};

// One digest over every expectation in the top-level case lists of cases.json and vectors/*.json: the case ID
// with each field whose name starts with "expected", and "reason". A test compares it with the digest of the
// base branch after undoing the expectation changes it names, so no other expectation can change unnoticed.
// A change is {from, to}, or a list of them when the decision and its reason both change. from is the old
// value, or an object with the old value for each file name; a file it leaves out did not have the field.
export function expectationDigest(files, {changed = {}, added = []} = {}) {
  const rows = [];
  for (const [name, text] of files) {
    let parsed;
    try { parsed = JSON.parse(text); } catch { continue; }
    if (!Array.isArray(parsed?.cases)) continue;
    for (const item of parsed.cases) {
      if (!item || typeof item.id !== 'string' || added.includes(item.id)) continue;
      const undo = [changed[item.id] ?? []].flat();
      const fields = Object.keys(item).filter(k => k.startsWith('expected') || k === 'reason').sort()
        .map(k => [k, undo.find(u => (k === 'expected' || (k === 'reason' && undo.length > 1)) && item[k] === u.to)])
        .map(([k, u]) => [k, !u ? item[k] : typeof u.from === 'object' ? u.from[name] : u.from]).filter(([, value]) => value !== undefined);
      rows.push(JSON.stringify([name, item.id, fields]));
    }
  }
  return createHash('sha256').update(rows.sort().join('\n')).digest('hex');
}
