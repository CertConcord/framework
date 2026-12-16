import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import { PostgresJournal } from './postgres.mjs';
import { IndexedMerkleLog, migrateArrayLog, requireLogMigration } from './merkle.mjs';
import { runDemo } from '../demo.mjs';
import { runFoundationDemo } from '../foundation-demo.mjs';
import { OpenIDWallet } from '../wallet.mjs';
import { TlogMirror } from '../transparency.mjs';

// The dedicated CI job must provide a reachable PostgreSQL database; no skip or emulation path.
assert(process.env.CERTCONCORD_PG_HOST, 'CERTCONCORD_PG_HOST is required');
const connection = {
  host: process.env.CERTCONCORD_PG_HOST,
  port: Number(process.env.CERTCONCORD_PG_PORT ?? 5432),
  user: process.env.CERTCONCORD_PG_USER ?? 'certconcord_test',
  password: process.env.CERTCONCORD_PG_PASSWORD,
  database: process.env.CERTCONCORD_PG_DATABASE ?? 'postgres',
};
const tenant = 'test-' + randomUUID();
const config = { connection, tenant, allowLoopback: true };
const child = (mode, arg) =>
  new Promise((resolve, reject) => {
    const p = spawn(
      process.execPath,
      ['storage/concurrency-worker.mjs', mode, ...(arg ? [arg] : [])],
      {
        env: { ...process.env, CERTCONCORD_TEST_DB: JSON.stringify(config) },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      },
    );
    let out = '',
      err = '';
    p.stdout.on('data', (x) => (out += x));
    p.stderr.on('data', (x) => (err += x));
    p.on('error', reject);
    p.on('close', (code) =>
      code === 0 ? resolve(out) : reject(Error('Test child failed: ' + err)),
    );
  });
test('PostgreSQL atomicity, competing processes, crash rollback and immutable outcomes', async () => {
  const a = new PostgresJournal(config),
    b = new PostgresJournal(config);
  try {
    a.put('state', 'key', { n: 1 });
    assert.equal(b.get('state', 'key').value.n, 1);
    assert.throws(() => b.put('state', 'key', { n: 2 }), /CAS_CONFLICT/);
    assert.throws(
      () =>
        a.transaction(() => {
          a.put('state', 'key', { n: 3 }, 0);
          throw Error('rollback');
        }),
      /rollback/,
    );
    assert.equal(b.get('state', 'key').value.n, 1);
    a.transaction(() => {
      assert.throws(
        () =>
          a.transaction(() => {
            a.put('state', 'nested', { n: 4 });
            throw Error('nested');
          }),
        /nested/,
      );
      a.put('state', 'outer', { n: 5 });
    });
    assert.equal(b.get('state', 'nested'), undefined);
    assert.equal(b.get('state', 'outer').value.n, 5);
    const nonce = a.issueNonce('test');
    assert.deepEqual((await Promise.all([child('nonce', nonce), child('nonce', nonce)])).sort(), [
      'CONSUMED',
      'REPLAY',
    ]);
    await Promise.all([child('append', 'a'), child('append', 'b')]);
    assert.equal(new IndexedMerkleLog(a, 'race').head().size, 24);
    await child('crash');
    assert.equal(b.get('crash', 'uncommitted'), undefined);
    a.reserve('operation', Buffer.from('digest'));
    a.uncertain('operation');
    assert.equal(b.reserve('operation', Buffer.from('digest')).status, 'UNKNOWN_EXECUTION');
    assert.throws(() => b.complete('operation', Buffer.from('retry')), /OPERATION_STATE/);
    a.reserve('complete', Buffer.from('digest'));
    a.complete('complete', Buffer.from('result'));
    assert.deepEqual(b.result('complete'), { status: 'COMPLETED', result: Buffer.from('result') });
    assert.throws(() => b.complete('complete', Buffer.from('changed')), /OPERATION_STATE/);
  } finally {
    a.close();
    b.close();
  }
  const reopened = new PostgresJournal(config);
  assert.equal(reopened.result('operation').status, 'UNKNOWN_EXECUTION');
  reopened.close();
});
test('PostgreSQL keeps a migrated log behind a rolled-back source row until migrated again', () => {
  const j = new PostgresJournal({ ...config, tenant: tenant + ':migration' }),
    entry = Buffer.from('00000000', 'hex'),
    options = { namespace: 'mtc-log', id: '32473.10.0.1', origin: 'mtc:32473.10.0.1' };
  try {
    j.put('mtc-log', options.id, { entries: [entry], ids: ['legacy:0'] });
    assert.equal(migrateArrayLog(j, options).size, 1);
    requireLogMigration(j, options);
    // The old release appends to the array row after a rollback.
    j.put('mtc-log', options.id, { entries: [entry, entry], ids: ['legacy:0', 'legacy:1'] }, 0);
    assert.throws(() => requireLogMigration(j, options), /LOG_MIGRATION_REQUIRED/);
    assert.equal(migrateArrayLog(j, options).size, 2);
    requireLogMigration(j, options);
    assert.equal(j.get('log-migration', options.origin).value.sourceRevision, 1);
    assert.equal(new IndexedMerkleLog(j, options.origin).append(Buffer.from('new'), 'new'), 2);
  } finally {
    j.close();
  }
});
test('PostgreSQL backs complete MTC and signer-mdoc issuance, activation and verification', async () => {
  const factory = (prefix) => (role) =>
    new PostgresJournal({ ...config, tenant: tenant + ':' + prefix + ':' + role });
  assert.equal(
    (await runDemo({ journalFactory: factory('mtc') })).verification.overall,
    'VALID_UNDER_POLICY',
  );
  assert.equal(
    (await runFoundationDemo({ journalFactory: factory('mdoc'), identityType: 'photoid' }))
      .verification.overall,
    'VALID_UNDER_POLICY',
  );
  // A passkey activates an independent ML-DSA document key; a raw passkey document key
  // (PASSKEY_KEY) is refused: it would need classical output.
  assert.equal(
    (
      await runFoundationDemo({
        journalFactory: factory('passkey'),
        identityType: 'custom',
        activationMode: 'HUMAN_WEBAUTHN',
      })
    ).verification.overall,
    'VALID_UNDER_POLICY',
  );
  await assert.rejects(
    runFoundationDemo({
      journalFactory: factory('raw-passkey'),
      identityType: 'custom',
      documentKeyMode: 'PASSKEY_KEY',
      activationMode: 'HUMAN_WEBAUTHN',
    }),
    { code: 'CLASSICAL_OUTPUT_UNSUPPORTED' },
  );
  for (const format of ['CMS', 'MDOC']) {
    const options = {
      executionBinding: true,
      activationMode: 'HUMAN_WEBAUTHN',
      journalFactory: factory('execution-' + format),
    };
    const result = format === 'CMS' ? await runDemo(options) : await runFoundationDemo(options);
    assert.equal(result.verification.overall, 'VALID_UNDER_POLICY');
    assert.equal(result.verification.execution.enforcement, 'BROKER_ENFORCED');
  }
});
test('PostgreSQL credential log keeps one entry per offer across quorum failures', async () => {
  const journals = {},
    receive = OpenIDWallet.prototype.receive,
    addCheckpoint = TlogMirror.prototype.addCheckpoint,
    head = () =>
      new IndexedMerkleLog(journals.log, 'credential:synthetic.example/personal-mdoc').head().size,
    heads = [];
  let retried = false;
  // Before the demo's own request, the mirrors are unavailable for three identical attempts.
  OpenIDWallet.prototype.receive = async function (options) {
    if (!retried && !options.transactionID) {
      retried = true;
      TlogMirror.prototype.addCheckpoint = () => {
        throw new Error('mirror unavailable');
      };
      try {
        for (let i = 0; i < 3; i++) {
          await assert.rejects(receive.call(this, options), /CREDENTIAL_LOG_QUORUM/);
          heads.push(head());
        }
      } finally {
        TlogMirror.prototype.addCheckpoint = addCheckpoint;
      }
    }
    const received = await receive.call(this, options);
    if (heads.length === 3) heads.push(head());
    return received;
  };
  try {
    const result = await runFoundationDemo({
      journalFactory: (role) =>
        (journals[role] = new PostgresJournal({ ...config, tenant: tenant + ':retry:' + role })),
    });
    assert.equal(result.verification.overall, 'VALID_UNDER_POLICY');
  } finally {
    OpenIDWallet.prototype.receive = receive;
    TlogMirror.prototype.addCheckpoint = addCheckpoint;
  }
  // Each failed attempt and the delivered credential share the offer's single entry.
  assert.deepEqual(heads, [1, 1, 1, 1]);
});
test('PostgreSQL lock timeout fails closed without leaving an idle transaction', async () => {
  const lock = new pg.Client(connection);
  await lock.connect();
  await lock.query('BEGIN');
  await lock.query('SELECT pg_advisory_xact_lock(hashtextextended($1,771927))', [tenant]);
  const blocked = new PostgresJournal({ ...config, timeoutMs: 200 });
  try {
    assert.throws(() => blocked.put('timeout', 'key', { n: 1 }), /POSTGRES_55P03|POSTGRES_57014/);
  } finally {
    await lock.query('ROLLBACK');
    await lock.end();
  }
  blocked.put('timeout', 'key', { n: 2 });
  assert.equal(blocked.get('timeout', 'key').value.n, 2);
  blocked.close();
});
