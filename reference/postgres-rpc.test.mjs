import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { serialize } from 'node:v8';
import { Worker } from 'node:worker_threads';
import { PostgresJournal } from './storage/postgres.mjs';

function publish(memory, value, ready = 1) {
  const bytes = serialize({ ok: true, value }), header = new Int32Array(memory, 0, 2);
  new Uint8Array(memory, 8, bytes.length).set(bytes);
  Atomics.store(header, 1, bytes.length);
  Atomics.store(header, 0, ready);
}
function transport(worker) {
  const memory = new SharedArrayBuffer(4096);
  // A completed BEGIN or SAVEPOINT leaves this response until the next RPC publishes.
  publish(memory, true);
  return Object.assign(Object.create(PostgresJournal.prototype), { memory, worker, timeoutMs: 100 });
}
async function nativeTransport(t, reply) {
  const worker = new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    const { serialize } = require('node:v8');
    parentPort.on('message', ({ memory }) => {
      const header = new Int32Array(memory, 0, 2);
      if (workerData) {
        const bytes = serialize({ ok: true, value: { rows: [], changes: 1 } });
        new Uint8Array(memory, 8, bytes.length).set(bytes);
        Atomics.store(header, 1, bytes.length);
        Atomics.store(header, 0, 1);
        Atomics.notify(header, 0);
      } else {
        const deadline = performance.now() + 5000;
        // Release one notification only after a waiter exists, without publishing a response.
        while (Atomics.notify(header, 0) === 0 && performance.now() < deadline) {}
      }
    });
    parentPort.postMessage('ready');
  `, { eval: true, workerData: reply });
  t.after(() => worker.terminate());
  await once(worker, 'message');
  return transport(worker);
}

test('PostgreSQL RPC reads the current response after native publication', async (t) => {
  const journal = await nativeTransport(t, true);
  assert.deepEqual(journal.rpc('consumeNonce'), { rows: [], changes: 1 });
  assert.equal(journal.poisoned, undefined);
});

test('PostgreSQL RPC cannot accept a native notification without a current response', async (t) => {
  const journal = await nativeTransport(t, false);
  assert.throws(() => journal.rpc('consumeNonce'), { code: 'JOURNAL_OUTCOME_UNKNOWN' });
  assert.equal(journal.poisoned, true);
  assert.equal(Atomics.load(new Int32Array(journal.memory, 0, 2), 0), 0);
  assert.throws(() => journal.rpc('consumeNonce'), { code: 'JOURNAL_UNAVAILABLE' });
});

test('PostgreSQL RPC waits for publication after a stale wake without redispatch', (t) => {
  let dispatches = 0, waits = 0;
  const journal = transport({ postMessage() { dispatches++; } });
  t.mock.method(Atomics, 'wait', () => {
    if (++waits === 2) publish(journal.memory, { rows: [], changes: 1 });
    return 'ok';
  });
  assert.deepEqual(journal.rpc('consumeNonce'), { rows: [], changes: 1 });
  assert.equal(dispatches, 1);
  assert.equal(waits, 2);
  assert.equal(journal.poisoned, undefined);
});

test('PostgreSQL RPC stale wakes share one monotonic timeout budget', (t) => {
  let elapsed = 0, dispatches = 0, terminations = 0;
  const budgets = [];
  const journal = transport({
    postMessage() { dispatches++; },
    terminate() { terminations++; },
  });
  t.mock.method(performance, 'now', () => elapsed);
  t.mock.method(Atomics, 'wait', (_header, _index, _value, timeout) => {
    budgets.push(timeout);
    elapsed += 400;
    return 'ok';
  });
  assert.throws(() => journal.rpc('consumeNonce'), { code: 'JOURNAL_OUTCOME_UNKNOWN' });
  assert.deepEqual(budgets, [1100, 700, 300]);
  assert.equal(dispatches, 1);
  assert.equal(terminations, 1);
  assert.equal(journal.poisoned, true);
  assert.throws(() => journal.rpc('consumeNonce'), { code: 'JOURNAL_UNAVAILABLE' });
  assert.equal(dispatches, 1);
});

// The worker returns at most one page, or RESPONSE_LIMIT when the page is larger than its memory.
function listing(ids, limit) {
  const calls = [];
  const journal = Object.assign(Object.create(PostgresJournal.prototype), {
    depth: 0,
    rpc(op, args) {
      calls.push(op === 'list' ? args[2] : op);
      if (op !== 'list') return true;
      const rows = ids.filter((id) => args[1] === null || id > args[1]).slice(0, args[2]);
      if (rows.reduce((size, id) => size + id.length, 0) > limit)
        throw Object.assign(Error('POSTGRES_RESPONSE_LIMIT'), { code: 'POSTGRES_RESPONSE_LIMIT' });
      return { rows: rows.map((id) => ({ id })) };
    },
  });
  return { journal, calls };
}
const identifiers = (count, length = 8) =>
  Array.from({ length: count }, (_, n) => String(n).padStart(length, '0'));

test('PostgreSQL list returns every identifier in pages', () => {
  for (const [count, limit, expected] of [
    [0, Infinity, [10000]],
    [9999, Infinity, [10000]],
    [10000, Infinity, [10000, 'begin', 10000, 10000, 'commit']],
    [25000, Infinity, [10000, 'begin', 10000, 10000, 10000, 'commit']],
    // One response holds 6000 identifiers.
    [9000, 48000, [10000, 'begin', 10000, 5000, 5000, 'commit']],
  ]) {
    const ids = identifiers(count), { journal, calls } = listing(ids, limit);
    assert.deepEqual(journal.list('pages').map(({ id }) => id), ids);
    assert.deepEqual(calls, expected);
  }
  const { journal } = listing(['', ...identifiers(10000)], Infinity);
  assert.equal(journal.list('pages')[0].id, '');
});

test('PostgreSQL list reports an identifier that is larger than a response', () => {
  const { journal, calls } = listing(identifiers(2), 7);
  assert.throws(() => journal.list('pages'), { code: 'POSTGRES_RESPONSE_LIMIT' });
  assert.deepEqual(calls.slice(-3), [2, 1, 'rollback']);
  // Another error is no reason to ask for less.
  let reads = 0;
  journal.rpc = () => { reads++; throw Object.assign(Error(), { code: 'POSTGRES_57014' }); };
  assert.throws(() => journal.list('pages'), { code: 'POSTGRES_57014' });
  assert.equal(reads, 1);
});

test('PostgreSQL list reads its pages in the transaction of the caller', () => {
  const ids = identifiers(25000), { journal, calls } = listing(ids, Infinity);
  assert.deepEqual(journal.transaction(() => journal.list('pages')).map(({ id }) => id), ids);
  assert.deepEqual(calls, ['begin', 10000, 10000, 10000, 10000, 'commit']);
  // As in PostgreSQL, a failed statement makes the server answer COMMIT with a rollback.
  const failing = listing(ids, Infinity), { rpc } = failing.journal;
  let failed = false;
  failing.journal.rpc = function (op, args) {
    if (op === 'list' && args[1] !== null) {
      failed = true;
      throw Object.assign(Error(), { code: 'POSTGRES_57014' });
    }
    if (op === 'commit' && failed) throw Object.assign(Error(), { code: 'POSTGRES_ROLLED_BACK' });
    return rpc.call(this, op, args);
  };
  assert.throws(() => failing.journal.transaction(() => {
    assert.throws(() => failing.journal.list('pages'), { code: 'POSTGRES_57014' });
    return 'stored';
  }), { code: 'POSTGRES_ROLLED_BACK' });
  assert.equal(failing.calls.includes('savepoint'), false);
});
