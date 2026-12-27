import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync, readFileSync} from 'node:fs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vectors = load('status-target-binding.json');
const sources = [load('raw-status-der.json'), load('raw-mtc-status-der.json')];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = v => v === null || typeof v !== 'object' ? v : Array.isArray(v) ? v.map(decode)
  : '$b64' in v ? Buffer.from(v.$b64, 'base64') : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, decode(x)]));

// The history result in the form the corpus records: decision, reason codes and the hashes of the targets rows (null
// when the result has no targets member), or the code thrown.
function history(args) {
  let result;
  try { result = assessHistory(args); } catch (error) { return {throws: error.code ?? error.message}; }
  return {history: {decision: result.decision, codes: result.reasons.map(r => r.code),
    targets: Object.hasOwn(result, 'targets') ? result.targets.map(t => t.targetSha256) : null}};
}

function run(row) {
  if (row.entry === 'facts') return history({stateAt: row.stateAt, knownAt: row.knownAt, policy: row.policy, facts: row.facts});
  const input = decode(row.input), actual = {};
  let result;
  try {
    result = resolveStatusHistory(input);
    actual.resolve = result.decision;
  } catch (error) {
    actual.resolve = `throws ${error.code}`;
    return actual;
  }
  if (!result.facts) return actual;
  const hashes = [...new Set(result.facts.map(f => f.targetSha256 ?? 'none'))];
  actual.factTarget = hashes.length === 1 ? (hashes[0] === 'none' ? null : hashes[0]) : hashes.join('/');
  if (row.expected.streamTarget !== undefined) actual.streamTarget = result.stream?.targetSha256 ?? null;
  if (row.question) {
    // A question time named after the DENY fact is read from the resolved facts.
    const deny = result.facts.find(f => f.decision === 'DENY');
    const at = v => v === 'DENY.stateFrom' ? deny?.stateFrom : v === 'DENY.knowledgeFrom' ? deny?.knowledgeFrom : v;
    const q = row.question, p = input.statusPolicy;
    const asked = history({stateAt: at(q.stateAt), knownAt: at(q.knownAt), facts: result.facts,
      policy: {profileId: p.profileId, requirements: [{role: p.role, subjectId: p.subjectId, scope: p.scope,
        sourceId: p.sourceId, ...(q.targetSha256 ? {targetSha256: q.targetSha256} : {})}]}});
    actual.history = asked.throws ? {throws: asked.throws} : asked.history;
  }
  return actual;
}

test('the status target binding corpus records its rows and exact bytes', () => {
  assert.equal(vectors.format, 'status-target-binding-v1');
  const ids = vectors.rows.map(r => r.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(ids.length, 58);
  for (const id of ids) assert.match(id, /^[a-z0-9]+(?:-[a-z0-9]+)*$/);
  assert.deepEqual(Object.fromEntries(['status', 'facts'].map(entry => [entry, vectors.rows.filter(r => r.entry === entry).length])),
    {status: 23, facts: 35});
  const known = new Set(sources.flatMap(s => Object.values(s.objects).map(o => o.sha256)));
  for (const row of vectors.rows.filter(r => r.entry === 'status')) {
    const input = decode(row.input), target = sha(input.targetDer);
    // A row whose target bytes are not a certificate carries exactly 30 00 there, and nothing else differs.
    if (row.unreadTarget) {
      assert.deepEqual(input.targetDer, Buffer.from('3000', 'hex'), row.id);
      assert.equal(row.expected.resolve, 'throws HISTORY_INPUT', row.id);
      continue;
    }
    // A resolved row names the hash of the very certificate it carries.
    if (row.expected.factTarget !== undefined) assert.equal(row.expected.factTarget, target, row.id);
    if (row.source === undefined) {
      // Rows taken from the status corpora carry target and issuer bytes of those corpora unchanged.
      assert.ok(known.has(target), `${row.id} target`);
      assert.ok(known.has(sha(input.issuerDer)), `${row.id} issuer`);
      assert.equal(input.statusPolicy.issuerSha256, sha(input.issuerDer), row.id);
    } else {
      // Rows captured from a test name that test, its record kind and whether the target is an MTC certificate.
      const [file, kind, mtc] = row.source.split('|');
      assert.ok(existsSync(new URL(file, import.meta.url)), row.id);
      assert.equal(input.statusPolicy.kind, kind, row.id);
      assert.equal(input.mtcPolicy !== undefined || input.relative !== undefined, mtc === 'true', row.id);
    }
  }
});

for (const row of vectors.rows) test(row.id, () => {
  const actual = run(row);
  for (const key of Object.keys(row.expected)) assert.deepEqual(actual[key] ?? null, row.expected[key] ?? null, key);
});
