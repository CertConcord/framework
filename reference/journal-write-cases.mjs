import assert from 'node:assert/strict';
import { dcbor, sha512 } from './core.mjs';

// Every method that writes to a journal, for Journal and PostgresJournal alike. `prepare` returns
// what `write` needs, and `written` says whether the write is stored; it may change the journal.
const END = Number.MAX_SAFE_INTEGER,
  digest = sha512(Buffer.from('synthetic operation')),
  outcome = dcbor({ synthetic: true }),
  fails = (call, code) => {
    try {
      call();
      return false;
    } catch (error) {
      assert.equal(error.code, code);
      return true;
    }
  },
  completed = (j) => j.result('op')?.status === 'COMPLETED';
const writes = [
  {
    name: 'transaction',
    write: (j) => j.transaction(() => j.put('write', 'row', 1)),
    written: (j) => j.get('write', 'row') !== undefined,
  },
  {
    name: 'put',
    write: (j) => j.put('write', 'row', 1),
    written: (j) => j.get('write', 'row') !== undefined,
  },
  {
    name: 'delete',
    prepare: (j) => j.put('write', 'row', 1),
    write: (j) => j.delete('write', 'row', 0),
    written: (j) => j.get('write', 'row') === undefined,
    outside: 'TRANSACTION_REQUIRED',
  },
  {
    name: 'issueNonce',
    write: (j) => j.issueNonce('write'),
    written: (j) => j.purgeNonces(END) === 1,
  },
  {
    name: 'consumeNonce',
    prepare: (j) => j.issueNonce('write'),
    write: (j, nonce) => j.consumeNonce('write', nonce),
    written: (j, nonce) => fails(() => j.consumeNonce('write', nonce), 'NONCE_EXPIRED_OR_REPLAY'),
  },
  {
    name: 'purgeNonces',
    prepare: (j) => j.issueNonce('write'),
    write: (j) => j.purgeNonces(END),
    written: (j) => j.purgeNonces(END) === 0,
  },
  {
    name: 'reserve',
    write: (j) => j.reserve('op', digest),
    written: (j) => j.result('op') !== undefined,
  },
  {
    name: 'complete',
    prepare: (j) => j.reserve('op', digest),
    write: (j) => j.complete('op', outcome),
    written: completed,
  },
  {
    name: 'uncertain',
    prepare: (j) => j.reserve('op', digest),
    write: (j) => j.uncertain('op'),
    written: (j) => fails(() => j.complete('op', outcome), 'OPERATION_STATE'),
  },
  {
    name: 'reconcile',
    prepare: (j) => {
      j.reserve('op', digest);
      j.uncertain('op');
    },
    write: (j) => j.reconcile('op', outcome),
    written: completed,
  },
];

/**
 * Checks for each method that a refused transaction function cannot use it after its first await,
 * and that it writes as before in a transaction and outside one. `open` returns an empty journal.
 */
export async function checkJournalWrites(open) {
  const refused = 'ASYNC_SQL_TRANSACTION';
  for (const { name, prepare = () => {}, write, written, outside } of writes)
    for (const nested of [false, true]) {
      const run = (j, fn) => (nested ? j.transaction(() => j.transaction(fn)) : j.transaction(fn)),
        label = `${name}${nested ? ', nested' : ''}`,
        use = async (check) => {
          const j = open(`${name}-${nested}-${check.name}`);
          try {
            await check(j, prepare(j));
          } finally {
            j.close();
          }
        };
      await use(async function late(j, held) {
        let work;
        const later = async () => {
          await null;
          write(j, held);
        };
        assert.throws(() => run(j, () => (work = later())), { code: refused }, label);
        await assert.rejects(work, { code: outside ?? refused }, label);
        assert.equal(written(j, held), false, label);
      });
      await use(function inside(j, held) {
        run(j, () => {
          write(j, held);
        });
        assert.equal(written(j, held), true, label);
      });
      if (!nested)
        await use(function alone(j, held) {
          if (outside) assert.throws(() => write(j, held), { code: outside }, label);
          else write(j, held);
          assert.equal(written(j, held), !outside, label);
        });
    }
  return writes.map(({ name }) => name);
}
