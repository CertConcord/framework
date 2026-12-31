import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { spawn } from 'node:child_process';
import { DatabaseSync, constants } from 'node:sqlite';
import { Journal } from './state.mjs';
import { checkMirrorReadFailures, checkStatementFailures } from './journal-failure-cases.mjs';
import { bindJournal } from './organization-delegation-state.mjs';
import { IndexedMerkleLog, migrateArrayLog, migrateMirrorLog } from './storage/merkle.mjs';
import { treeHash, inclusionProof, consistencyProof, verifyConsistency } from './mtc.mjs';

test(
  'journal initialization waits for a transient lock before configuring WAL',
  { timeout: 15000 },
  async (t) => {
    const artifactRoot = process.env.CERTCONCORD_STORAGE_ARTIFACT_DIR;
    const parent = resolve(artifactRoot ?? tmpdir());
    const directory = fs.mkdtempSync(join(parent, 'certconcord-journal-open-'));
    const databasePath = join(directory, 'journal.sqlite');
    const initial = new Journal(databasePath);
    initial.put('startup', 'row', { retained: 'exact' });
    initial.close();
    const holder = spawn(
      process.execPath,
      [
        '-e',
        `
    const { DatabaseSync } = require('node:sqlite');
    const db = new DatabaseSync(process.argv[1]);
    db.exec("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; UPDATE state SET revision=revision+1 WHERE namespace='startup' AND id='row';");
    process.on('message', (message) => {
      if (message !== 'open-attempt') throw Error('Unexpected lock release signal');
      setTimeout(() => {
        db.exec('COMMIT');
        db.close();
        process.disconnect();
      }, 500);
    });
    process.send({ locked: true });
  `,
        databasePath,
      ],
      { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe', 'ipc'] },
    );
    let diagnostics = '';
    holder.stderr.on('data', (chunk) => {
      diagnostics += chunk;
    });
    const exited = new Promise((resolveExit, rejectExit) => {
      holder.once('error', rejectExit);
      holder.once('close', (code, signal) => resolveExit({ code, signal }));
    });
    t.after(async () => {
      if (holder.exitCode === null && holder.signalCode === null) holder.kill('SIGKILL');
      await exited;
      assert.equal(dirname(resolve(directory)), parent);
      assert(basename(directory).startsWith('certconcord-journal-open-'));
      if (!artifactRoot) fs.rmSync(directory, { recursive: true, force: true });
    });
    const marker = await Promise.race([
      new Promise((resolveMarker) => holder.once('message', resolveMarker)),
      exited.then((exit) => assert.fail(JSON.stringify({ exit, diagnostics }))),
    ]);
    assert.deepEqual(marker, { locked: true });
    holder.send('open-attempt');
    const opened = new Journal(databasePath);
    try {
      const retained = opened.get('startup', 'row');
      assert.equal(retained.revision, 1);
      assert.deepEqual({ ...retained.value }, { retained: 'exact' });
      assert.equal(opened.db.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
      assert.equal(opened.db.prepare('PRAGMA synchronous').get().synchronous, 2);
      assert.equal(opened.db.prepare('PRAGMA busy_timeout').get().timeout, 5000);
      assert.deepEqual(await exited, { code: 0, signal: null }, diagnostics);
    } finally {
      opened.close();
    }
  },
);

test('journal initialization closes its connection after a native database error', (t) => {
  const artifactRoot = process.env.CERTCONCORD_STORAGE_ARTIFACT_DIR;
  const parent = resolve(artifactRoot ?? tmpdir());
  const directory = fs.mkdtempSync(join(parent, 'certconcord-journal-failure-'));
  const databasePath = join(directory, 'invalid.sqlite');
  fs.writeFileSync(databasePath, Buffer.alloc(4096, 0x61));
  const originalExec = DatabaseSync.prototype.exec;
  let connection;
  t.mock.method(DatabaseSync.prototype, 'exec', function (...args) {
    connection = this;
    return originalExec.apply(this, args);
  });
  try {
    assert.throws(
      () => new Journal(databasePath),
      (error) => error.code === 'ERR_SQLITE_ERROR' && error.errcode === 26,
    );
    assert(connection instanceof DatabaseSync);
    assert.equal(connection.isOpen, false);
  } finally {
    if (connection?.isOpen) connection.close();
    assert.equal(dirname(resolve(directory)), parent);
    assert(basename(directory).startsWith('certconcord-journal-failure-'));
    if (!artifactRoot) fs.rmSync(directory, { recursive: true, force: true });
  }
});

test('indexed Merkle storage matches independent recursive proofs at power and tile boundaries', () => {
  const journal = new Journal(),
    log = new IndexedMerkleLog(journal, 'test');
  const entries = Array.from({ length: 513 }, (_, i) => Buffer.from('synthetic-' + i));
  try {
    for (const [i, e] of entries.entries()) assert.equal(log.append(e, String(i)), i);
    for (const size of [0, 1, 2, 3, 7, 8, 9, 255, 256, 257, 512, 513]) {
      const prefix = entries.slice(0, size);
      assert.deepEqual(log.root(size), treeHash(prefix));
      for (const index of new Set([0, Math.floor(size / 2), size - 1]))
        if (index >= 0 && index < size) {
          assert.deepEqual(log.inclusion(index, size), inclusionProof(prefix, index));
        }
      for (const end of [0, 1, 3, 128, 256, size].filter((x) => x <= size)) {
        const proof = log.consistency(0, end, size);
        assert.deepEqual(proof, consistencyProof(prefix, 0, end));
        verifyConsistency({
          start: 0,
          end,
          size,
          node: log.root(end),
          root: log.root(size),
          proof,
        });
      }
    }
    for (const [start, end] of [
      [0, 256],
      [256, 512],
      [512, 513],
    ]) {
      assert.deepEqual(log.consistency(start, end, 513), consistencyProof(entries, start, end));
    }
    assert.equal(log.append(entries[0], '0'), 0);
    assert.throws(() => log.append(Buffer.from('changed'), '0'), /LOG_ID_CONFLICT/);
    assert.throws(() => log.entries(0, 513), /LOG_RANGE/);
    assert(!journal.list(log.ns).some((row) => row.id === 'entries'));
  } finally {
    journal.close();
  }
});

test('legacy log migration is explicit, repeatable and rejects divergent prefixes', () => {
  const j = new Journal();
  try {
    j.put('legacy', 'log', { entries: [Buffer.from('a'), Buffer.from('b')], ids: ['a', 'b'] });
    const options = { namespace: 'legacy', id: 'log', origin: 'test' };
    assert.equal(migrateArrayLog(j, options).size, 2);
    assert.equal(migrateArrayLog(j, options).size, 2);
    assert.equal(j.get('legacy', 'log').value.entries.length, 2);
    j.put('legacy', 'log', { entries: [Buffer.from('changed')] }, 0);
    assert.throws(() => migrateArrayLog(j, options), /MIGRATION_CONFLICT/);
  } finally {
    j.close();
  }
});

test('log migration leads every source ID to its index, also for entries the log holds', () => {
  const j = new Journal(),
    a = Buffer.from('a'),
    b = Buffer.from('b');
  try {
    const log = new IndexedMerkleLog(j, 'test');
    log.append(a, 'other');
    log.append(b, 'b');
    j.put('legacy', 'log', { entries: [a, b], ids: ['a', 'b'] });
    const options = { namespace: 'legacy', id: 'log', origin: 'test' };
    assert.equal(migrateArrayLog(j, options).size, 2);
    assert.equal(migrateArrayLog(j, options).size, 2);
    assert.equal(log.append(b, 'b'), 1);
    assert.equal(log.append(a, 'a'), 0);
    assert.equal(log.append(a, 'other'), 0);
    assert.equal(log.head().size, 2);
  } finally {
    j.close();
  }
});

test('log migration refuses a source ID that leads to another index', () => {
  const j = new Journal(),
    a = Buffer.from('a');
  try {
    const log = new IndexedMerkleLog(j, 'test');
    log.append(a, 'first');
    log.append(Buffer.from('b'), 'taken');
    j.put('legacy', 'log', { entries: [a], ids: ['taken'] });
    const options = { namespace: 'legacy', id: 'log', origin: 'test' };
    assert.throws(() => migrateArrayLog(j, options), { code: 'LOG_MIGRATION_CONFLICT' });
    for (const id of [7, 'x'.repeat(1025)])
      assert.throws(() => migrateArrayLog(j, { ...options, ids: [id] }), { code: 'LOG_ENTRY' });
    assert.equal(j.get('log-migration', 'test'), undefined);
    assert.equal(migrateArrayLog(j, { ...options, ids: ['x'.repeat(1024)] }).size, 2);
    assert.equal(migrateArrayLog(j, { ...options, ids: ['first'] }).size, 2);
  } finally {
    j.close();
  }
});

test('mirror migration preserves authenticated roots, archives source rows and rolls back divergence', () => {
  const j = new Journal(),
    entries = [Buffer.from('one'), Buffer.from('two')];
  try {
    j.put('mirror-data', 'example/log', {
      entries,
      size: 2n,
      note: 'example/log\n2\n' + treeHash(entries).toString('base64') + '\n\nsignature',
    });
    assert.equal(migrateMirrorLog(j, { kind: 'tlog', origin: 'example/log' }).size, 2);
    assert.equal(migrateMirrorLog(j, { kind: 'tlog', origin: 'example/log' }).size, 2);
    assert.equal(j.get('mirror-data', 'example/log').value.entries, undefined);
    assert.deepEqual(j.get('log-migration-archive', 'tlog:example/log').value.entries, entries);
    const log = new IndexedMerkleLog(j, 'tlog:example/log');
    assert.equal(log.append(entries[1], '1'), 1);
    j.put('mirror', 'bad/log', { entries, size: 2, root: Buffer.alloc(32) });
    assert.throws(
      () => migrateMirrorLog(j, { kind: 'mtc-mirror', origin: 'bad/log' }),
      /LOG_MIGRATION_ROOT/,
    );
    assert.equal(new IndexedMerkleLog(j, 'mtc-mirror:bad/log').head().size, 0);
    assert.deepEqual(j.get('mirror', 'bad/log').value.entries, entries);
  } finally {
    j.close();
  }
});

// The error needs no damaged file: the authorizer refuses every read.
const failRead = (j) => {
  j.db.setAuthorizer(() => constants.SQLITE_DENY);
  try {
    return j.get('failure', 'b');
  } finally {
    j.db.setAuthorizer(null);
  }
};

test('a mirror that cannot be read does not undo what the issuer stores', () => {
  const journal = new Journal();
  try {
    checkMirrorReadFailures({ journal, fail: failRead });
  } finally {
    journal.close();
  }
});

test('a transaction in which a statement failed is not stored', () => {
  const journal = new Journal();
  // The error needs no damaged file: the trigger refuses one row.
  journal.db.exec(
    "CREATE TRIGGER refuse BEFORE INSERT ON nonce WHEN NEW.scope='refused' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END",
  );
  checkStatementFailures({
    journal,
    fail: failRead,
    refuse: (j) => j.issueNonce('refused'),
    open: (j) => j,
    atCommit: { code: 'ERR_SQLITE_ERROR', message: 'not authorized' },
  });
  // Outside a transaction a failed statement concerns nothing else.
  assert.throws(() => journal.issueNonce('refused'), { message: 'synthetic failure' });
  journal.put('failure', 'outside', 1);
  assert.equal(journal.get('failure', 'outside').value, 1);
  journal.close();
});

test('a transaction that SQLite ended itself keeps its error and stores nothing', () => {
  const journal = new Journal();
  journal.db.exec(
    "CREATE TRIGGER refuse BEFORE INSERT ON nonce WHEN NEW.scope='refused' BEGIN SELECT RAISE(ROLLBACK, 'synthetic failure'); END",
  );
  const expected = { code: 'ERR_SQLITE_ERROR', message: 'synthetic failure' },
    fail = () => assert.throws(() => journal.issueNonce('refused'), expected);
  for (const nested of [false, true])
    assert.throws(
      () =>
        journal.transaction(() => {
          journal.put('failure', 'before', 1);
          if (nested) assert.throws(() => journal.transaction(fail), expected);
          else fail();
          // Without the transaction this row would be stored at once.
          assert.throws(() => journal.put('failure', 'after', 1), expected);
          return 'stored';
        }),
      expected,
    );
  assert.deepEqual(journal.list('failure'), []);
  journal.put('failure', 'after', 1);
  assert.equal(journal.get('failure', 'after').value, 1);
  journal.close();
});

for (const step of ['SAVEPOINT', 'ROLLBACK TO', 'RELEASE'])
  test(`a nested transaction whose ${step} fails ends the outer one`, () => {
    const journal = new Journal(),
      { exec } = journal.db,
      conflict = Object.assign(Error('nested failure'), { code: 'IDEMPOTENCY_CONFLICT' }),
      expected = { message: `synthetic ${step} failure` };
    let nested = false;
    journal.db.exec = function (sql) {
      if (nested && sql.startsWith(step)) throw Error(expected.message);
      return exec.call(this, sql);
    };
    assert.throws(
      () =>
        journal.transaction(() => {
          journal.put('failure', 'outer', 1);
          nested = true;
          assert.throws(
            () =>
              journal.transaction(() => {
                throw conflict;
              }),
            step === 'SAVEPOINT' ? expected : (error) => error === conflict,
          );
          nested = false;
          // Not the conflict: that concerns only the call that caused it.
          assert.throws(() => journal.get('failure', 'outer'), expected);
          return 'stored';
        }),
      expected,
    );
    assert.deepEqual(journal.list('failure'), []);
    journal.put('failure', 'after', 1);
    journal.close();
  });

test('a failed read ends the transaction of bound journal methods too', () => {
  const journal = new Journal(),
    bound = bindJournal(journal),
    unavailable = { code: 'ORG_PERSISTENCE_UNAVAILABLE', overall: 'INDETERMINATE' };
  assert.throws(
    () =>
      bound.transaction(() => {
        bound.put('failure', 'a', 1);
        journal.db.setAuthorizer(() => constants.SQLITE_DENY);
        assert.throws(() => bound.get('failure', 'a'), unavailable);
        journal.db.setAuthorizer(null);
        return 'stored';
      }),
    unavailable,
  );
  assert.equal(journal.get('failure', 'a'), undefined);
  bound.transaction(() => bound.put('failure', 'a', 1));
  assert.equal(journal.get('failure', 'a').value, 1);
  journal.close();
});

test('a transaction that cannot be rolled back ends the use of the journal', () => {
  const journal = new Journal(),
    { exec } = journal.db,
    expected = { message: 'synthetic rollback failure' };
  journal.db.exec = function (sql) {
    if (sql === 'COMMIT') throw Error('synthetic commit failure');
    if (sql === 'ROLLBACK') throw Error('synthetic rollback failure');
    return exec.call(this, sql);
  };
  assert.throws(() => journal.transaction(() => journal.put('failure', 'a', 1)), {
    message: 'synthetic commit failure',
  });
  // The row is in the open transaction, so a read must not return it as stored.
  assert.equal(journal.db.isTransaction, true);
  for (const call of [
    () => journal.get('failure', 'a'),
    () => journal.list('failure'),
    () => journal.result('failure'),
    () => journal.issueNonce('failure'),
    () => journal.put('failure', 'b', 1),
    () => journal.transaction(() => 'stored'),
  ])
    assert.throws(call, expected);
  journal.close();
});

test('a failed read ends the transaction that another object on the connection opened', () => {
  const journal = new Journal(),
    bound = bindJournal(journal);
  journal.db.exec(
    "CREATE TRIGGER refuse BEFORE INSERT ON nonce WHEN NEW.scope='refused' BEGIN SELECT RAISE(ROLLBACK, 'synthetic failure'); END",
  );
  const denied = (call) => {
    journal.db.setAuthorizer(() => constants.SQLITE_DENY);
    try {
      assert.throws(call);
    } finally {
      journal.db.setAuthorizer(null);
    }
  };
  for (const [outer, inner] of [
    [bound, journal],
    [journal, bound],
  ]) {
    assert.throws(() =>
      outer.transaction(() => {
        outer.put('failure', 'a', 1);
        denied(() => inner.get('failure', 'a'));
        return 'stored';
      }),
    );
    // SQLite has ended the transaction, so another write would be stored at once.
    assert.throws(() =>
      outer.transaction(() => {
        assert.throws(() => journal.issueNonce('refused'), { message: 'synthetic failure' });
        assert.throws(() => journal.issueNonce('after'), { message: 'synthetic failure' });
        assert.throws(() => outer.put('failure', 'a', 1));
        return 'stored';
      }),
    );
    assert.deepEqual(journal.list('failure'), []);
    assert.equal(journal.db.prepare('SELECT count(*) AS n FROM nonce').get().n, 0);
  }
  journal.put('failure', 'a', 1);
  assert.equal(journal.get('failure', 'a').value, 1);
  journal.close();
});
test('a savepoint that ends the transaction leaves nothing stored', () => {
  const journal = new Journal(),
    { exec } = journal.db,
    expected = { message: 'synthetic savepoint failure' };
  journal.db.exec = function (sql) {
    if (sql === 'SAVEPOINT certconcord_1') {
      exec.call(this, 'ROLLBACK');
      throw Error('synthetic savepoint failure');
    }
    return exec.call(this, sql);
  };
  assert.throws(
    () =>
      journal.transaction(() => {
        assert.throws(() => journal.transaction(() => 'nested'), expected);
        assert.throws(() => journal.issueNonce('after'), expected);
        return 'stored';
      }),
    expected,
  );
  delete journal.db.exec;
  assert.equal(journal.db.prepare('SELECT count(*) AS n FROM nonce').get().n, 0);
  journal.put('failure', 'a', 1);
  assert.equal(journal.get('failure', 'a').value, 1);
  journal.close();
});

test('a transaction that cannot begin concerns no other one', () => {
  const journal = new Journal(),
    other = bindJournal(journal),
    { exec } = journal.db;
  journal.db.exec = function (sql) {
    if (sql === 'BEGIN IMMEDIATE') throw Error('synthetic busy database');
    return exec.call(this, sql);
  };
  assert.throws(() => journal.transaction(() => 'stored'), { message: 'synthetic busy database' });
  delete journal.db.exec;
  journal.put('failure', 'a', 1);
  // SQLite has one transaction for a connection. It refuses the second BEGIN and goes on.
  journal.transaction(() => {
    assert.throws(() => other.transaction(() => 'stored'), { code: 'ORG_PERSISTENCE_UNAVAILABLE' });
    journal.put('failure', 'b', 1);
  });
  assert.deepEqual(
    ['a', 'b'].map((id) => journal.get('failure', id).value),
    [1, 1],
  );
  journal.close();
});
