import assert from 'node:assert/strict';
import { generate } from './core.mjs';
import { CredentialLog } from './credential-log.mjs';
import { TlogMirror } from './transparency.mjs';

// A mirror that uses the journal of the issuer gives no receipt when its state cannot be read. The
// entry and what the caller stores in the same transaction stay.
export function checkMirrorReadFailures({ journal, fail }) {
  const key = (name, scheme) => ({ name, scheme, ...generate('ml-dsa-87') }),
    log = key('example.org/mirror-read', 'mldsa87-log'),
    signer = key('example.org/mirror', 'CERTCONCORD-MLDSA87-SUBTREE-v1'),
    service = new TlogMirror({ journal, signer, logs: new Map([[log.name, log]]) }),
    failing =
      (name) =>
      (...args) => {
        failed.push(name);
        return fail(journal, ...args);
      },
    failed = [];
  const append = (mirror, id) =>
    journal.transaction(() => {
      const { index, receipts } = new CredentialLog({
        journal,
        log,
        mirrors: [{ operatorID: 'mirror', service: mirror }],
      }).append({ id });
      journal.put('mirror-read', id, 1);
      return { index, receipts: receipts.length };
    });
  assert.deepEqual(append(service, 'first'), { index: 0, receipts: 1 });
  const state = { transaction: (fn) => journal.transaction(fn), get: failing('get') };
  for (const [at, member] of [
    ['get', { journal: { value: state } }],
    ['storedSize', { storedSize: { value: failing('storedSize') } }],
    ['checkpoint', { checkpoint: { value: failing('checkpoint') } }],
  ]) {
    assert.deepEqual(append(Object.create(service, member), at), {
      index: failed.length,
      receipts: 0,
    });
    assert.equal(failed.at(-1), at);
    assert.equal(journal.get('mirror-read', at).value, 1);
  }
  assert.deepEqual(append(service, 'last'), { index: 4, receipts: 1 });
}

// What a caller gets when a statement fails in a transaction, for Journal and PostgresJournal alike.
// `fail` makes a read of the journal fail in the database and `refuse` a write. `open` returns the
// journal to go on with, after an error that ends the connection.
export function checkStatementFailures({ journal, fail, refuse, open, atCommit }) {
  let j = journal;
  const caught = (call) => {
      try {
        call();
      } catch (error) {
        return error;
      }
      assert.fail('The statement did not fail');
    },
    stored = (id) => j.get('failure', id)?.value,
    put = (id) => j.put('failure', id, 1);

  // Not caught: the error of the statement, and nothing is stored.
  let failure;
  assert.throws(
    () =>
      j.transaction(() => {
        put('a');
        failure = caught(() => fail(j));
        throw failure;
      }),
    (error) => error === failure,
  );
  assert.equal(stored('a'), undefined);
  put('after');

  // Caught in the nested transaction: that one fails, and the outer one can still be stored.
  j.transaction(() => {
    put('b');
    caught(() =>
      j.transaction(() => {
        put('c');
        caught(() => fail(j));
        return 'stored';
      }),
    );
    put('d');
  });
  assert.deepEqual(['b', 'c', 'd'].map(stored), [1, undefined, 1]);

  // A write that failed or was refused is a transaction of its own.
  j.transaction(() => {
    assert.throws(() => j.put('failure', 'b', 2), { code: 'CAS_CONFLICT' });
    assert.throws(() => j.consumeNonce('failure', 'none'), { code: 'NONCE_EXPIRED_OR_REPLAY' });
    caught(() => refuse(j));
    put('e');
  });
  assert.equal(stored('e'), 1);

  // After a failure no statement and no nested transaction runs in that transaction. Each call here
  // would succeed otherwise, and all get the same error.
  const nonce = j.issueNonce('failure'),
    codes = new Set();
  let refused = 0;
  j.reserve('failure', Buffer.alloc(64));
  assert.throws(
    () =>
      j.transaction(() => {
        caught(() => fail(j));
        for (const call of [
          () => put('f'),
          () => stored('b'),
          () => j.list('failure'),
          () => j.issueNonce('failure'),
          () => j.reserve('other', Buffer.alloc(64)),
          () => j.result('failure'),
          () => j.delete('failure', 'b', 0),
          () => j.consumeNonce('failure', nonce),
          () => j.purgeNonces(),
          () => j.complete('failure', Buffer.alloc(1)),
          () => j.reconcile('failure', Buffer.alloc(1)),
          () => j.uncertain('failure'),
          () => j.transaction(() => 'stored'),
        ])
          try {
            call();
          } catch (error) {
            refused++;
            codes.add(error.code + ' ' + error.message);
          }
        throw Error('ends the transaction');
      }),
    { message: 'ends the transaction' },
  );
  assert.deepEqual([refused, codes.size], [13, 1]);
  assert.deepEqual([stored('f'), j.result('other')], [undefined, undefined]);
  assert.equal(j.result('failure').status, 'UNKNOWN_EXECUTION');
  j.consumeNonce('failure', nonce);

  // Caught in the outermost transaction: its result is not returned.
  assert.throws(
    () =>
      j.transaction(() => {
        put('g');
        caught(() => fail(j));
        return 'stored';
      }),
    atCommit,
  );
  j = open(j);
  assert.equal(stored('g'), undefined);
  put('g');
  return j;
}
