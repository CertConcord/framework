import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import * as c from '../core.mjs';
import { executionResolutionFixture } from '../execution-resolution-fixtures.mjs';
import * as pki from '../pki.mjs';
import { EpochTransition, wrapperHeader, wrapRoot } from '../protection.mjs';
import { CapabilityRegistry } from '../lifecycle.mjs';
import { exampleAuthorityResolver } from '../example-authorities.mjs';
import pg from 'pg';
import { checkJournalWrites } from '../journal-write-cases.mjs';
import { checkMirrorReadFailures, checkStatementFailures } from '../journal-failure-cases.mjs';
import { PostgresJournal } from './postgres.mjs';
import { IndexedMerkleLog, migrateArrayLog, requireLogMigration } from './merkle.mjs';
import { mtcLogRotationFixture } from '../mtc-log-rotation-fixtures.mjs';
import { runDemo } from '../demo.mjs';
import { runFoundationDemo } from '../foundation-demo.mjs';
import { DEMONSTRATION_TIME } from '../demonstration-clock.mjs';
import { OpenIDWallet } from '../wallet.mjs';
import { TlogMirror } from '../transparency.mjs';
import * as p from '../pki.mjs';
import * as jose from '../jose.mjs';
import { CredentialIssuer, CONFIG_ID } from '../openid.mjs';
import { fillList, personalMdocFixture } from '../status-list-fixtures.mjs';
import { mirrorRace, witnessRace } from '../witness-race-fixtures.mjs';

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
const child = (mode, arg, database = config) =>
  new Promise((resolve, reject) => {
    const p = spawn(
      process.execPath,
      ['storage/concurrency-worker.mjs', mode, ...(arg ? [arg] : [])],
      {
        env: { ...process.env, CERTCONCORD_TEST_DB: JSON.stringify(database) },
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
test('PostgreSQL witness signs one of two competing checkpoints and answers 409 to the other', async () => {
  const database = { ...config, tenant: 'test-' + randomUUID() },
    journal = new PostgresJournal(database);
  try {
    await witnessRace(journal, (mode, argument) => child(mode, argument, database));
  } finally {
    journal.close();
  }
});
for (const sizes of [[2, 2], [2, 3]])
  test('PostgreSQL mirror processes upload targets ' + sizes.join(' and '), async () => {
    const database = { ...config, tenant: 'test-' + randomUUID() },
      journal = new PostgresJournal(database);
    try {
      await mirrorRace(journal, (mode, argument) => child(mode, argument, database), sizes);
    } finally {
      journal.close();
    }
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
test('PostgreSQL keeps the active MTC log across reopening and rotates it atomically', async () => {
  const options = { ...config, tenant: tenant + ':rotation' };
  let j = new PostgresJournal(options);
  const f = mtcLogRotationFixture({ journal: j });
  try {
    // The active log persists: after reopening, another log number allocates only by rotation.
    await f.issuer(1).issue(await f.request());
    j.close();
    j = new PostgresJournal(options);
    f.useJournal(j);
    let opened = 'ISSUED';
    await f
      .issuer(2)
      .issue(await f.request())
      .catch((error) => {
        opened = error.code;
      });
    assert.equal(f.logSize(2), 0, 'log 2 allocated beside the active log 1');
    assert.equal(opened, 'MTC_LOG_ROTATION');
    // A rotation whose second write fails leaves neither record behind.
    const failing = new Proxy(j, {
      get(target, key) {
        if (key === 'put')
          return (namespace, ...rest) => {
            if (namespace === 'mtc-log-rotation') throw Error('injected rotation failure');
            return target.put(namespace, ...rest);
          };
        const value = target[key];
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    assert.throws(() => f.issuer(1, { journal: failing }).rotate({ logNumber: 2 }), /injected/);
    assert.equal(j.get('mtc-log-terminal', '32473.10.0.1'), undefined);
    assert.equal(j.get('mtc-log-rotation', '32473.10').value.logNumber, 1);
    assert.equal(j.get('mtc-log-rotation', '32473.10').value.predecessor, undefined);
    assert.equal(f.issuer(1).rotate({ logNumber: 2 }).size, 1);
    j.close();
    j = new PostgresJournal(options);
    f.useJournal(j);
    await assert.rejects(f.issuer(1).issue(await f.request()), { code: 'MTC_LOG_CLOSED' });
    assert.equal(f.logSize(1), 1);
    await f.issuer(2).issue(await f.request());
    assert.equal(f.logSize(2), 1);
  } finally {
    f.close();
    j.close();
  }
});
test('PostgreSQL backs complete MTC and signer-mdoc issuance, activation and verification', async (t) => {
  // The ES256 WebAuthn activations are retained evidence without post-quantum cover.
  t.mock.timers.enable({ apis: ['Date'], now: DEMONSTRATION_TIME * 1000 });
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
test('PostgreSQL credential log keeps one entry per offer across quorum failures', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: DEMONSTRATION_TIME * 1000 });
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
test('PostgreSQL issuers open one next status list and never share an index', async () => {
  const options = { ...config, tenant: tenant + ':status-race' },
    journal = new PostgresJournal(options),
    base = 'https://issuer.example/status/';
  try {
    fillList(journal, base + 1, { size: 1024, free: [1, 2, 3] });
    const argument = JSON.stringify({ base, count: 15, start: Date.now() + 2000 }),
      all = (await Promise.all([0, 1, 2].map(() => child('allocate', argument, options)))).flatMap(
        (output) => JSON.parse(output),
      );
    assert.equal(new Set(all.map(({ uri, idx }) => uri + '#' + idx)).size, 45);
    assert.equal(all.filter(({ uri }) => uri === base + 1).length, 3);
    assert.equal(all.filter(({ uri }) => uri === base + 2).length, 42);
    const rotation = journal.get('status-list-rotation', base + 1);
    assert.equal(rotation.revision, 0);
    assert.deepEqual(rotation.value.uris, [base + 1, base + 2]);
    assert.equal(journal.get('status-list', base + 2).value.used.length, 42);
  } finally {
    journal.close();
  }
});
test('PostgreSQL keeps a reserved status index from another issuer instance across rotation', () => {
  const open = (role) => new PostgresJournal({ ...config, tenant: tenant + ':status-held:' + role }),
    list = (n) => 'https://issuer.example/status/' + n,
    connections = [open('authority'), open('log')],
    f = personalMdocFixture({ journal: open('authority'), logJournal: open('log') }),
    other = f.instance(...connections),
    reserved = (request) => ({
      ...f.issuer.credentialLog.reservation(request.reservationKey).status.status_list,
    });
  try {
    for (const issuer of [f.issuer, other]) issuer.status.size = 1024;
    fillList(f.journal, list(1), { size: 1024, free: [4711] });
    const a = f.grant(),
      b = f.grant();
    f.network.available = false;
    assert.throws(() => a(), { code: 'CREDENTIAL_LOG_QUORUM' });
    f.network.available = true;
    // Index 4711 is free in the issuer journal, and only the log reservation still holds it.
    assert(!f.journal.get('status-list', list(1)).value.used.includes(4711));
    b(other);
    assert.equal(reserved(b).uri, list(2));
    a(other);
    assert.deepEqual(reserved(a), { idx: 4711, uri: list(1) });
    assert.equal(f.issuer.credentialLog.store.head().size, 2);
  } finally {
    for (const connection of connections) connection.close();
    f.close();
  }
});
test('PostgreSQL lock timeout fails closed without leaving an idle transaction', async () => {
  const lock = new pg.Client(connection);
  await lock.connect();
  // The limit also covers the connection itself. An open client or journal keeps the process alive,
  // so both end here whatever fails.
  let blocked;
  try {
    try {
      await lock.query('BEGIN');
      await lock.query('SELECT pg_advisory_xact_lock(hashtextextended($1,771927))', [tenant]);
      blocked = new PostgresJournal({ ...config, timeoutMs: 3000 });
      assert.throws(() => blocked.put('timeout', 'key', { n: 1 }), /POSTGRES_55P03|POSTGRES_57014/);
    } finally {
      await lock.end();
    }
    blocked.put('timeout', 'key', { n: 2 });
    assert.equal(blocked.get('timeout', 'key').value.n, 2);
  } finally {
    blocked?.close();
  }
});
test('PostgreSQL dispatch lease holds an in-flight call across gateway hosts', async () => {
  const pending = [],
    tick = () => new Promise((resolve) => setImmediate(resolve)),
    a = new PostgresJournal({ ...config, tenant: tenant + ':lease' }),
    b = new PostgresJournal({ ...config, tenant: tenant + ':lease' });
  try {
    const f = executionResolutionFixture(
      (x) => new Promise((resolve) => pending.push({ x, resolve })),
      { journal: a },
    );
    const sign = (n) => pending[n].resolve(c.sign(pending[n].x.tbs, f.document.privateKey));
    const hostA = f.another({ instanceID: 'host-a', dispatchLeaseSeconds: 20 }),
      hostB = f.another({ journal: b, instanceID: 'host-b' });
    const first = f.request('first document');
    const running = hostA.execute(first.input);
    while (!pending.length) await tick();
    await assert.rejects(
      hostB.reconcile({ operationID: first.operationID, signature: c.random(64) }),
      /EXECUTION_SIGNATURE/,
    );
    await assert.rejects(
      hostB.abandon(f.resolution(first.operationID)),
      /EXECUTION_RESOLUTION_IN_FLIGHT/,
    );
    await assert.rejects(hostB.execute(f.request('blocked').input), /EXECUTION_KEY_PENDING/);
    assert.equal(f.state.calls, 1);
    sign(0);
    await running;
    assert.equal(hostB.getOperationResult(first.operationID).status, 'COMPLETED');
    // Host A stops during its next call; host B abandons only after the lease expires.
    const lost = f.request('lost document');
    hostA.execute(lost.input).catch(() => {});
    while (pending.length < 2) await tick();
    f.advance(19);
    await assert.rejects(
      hostB.abandon(f.resolution(lost.operationID)),
      /EXECUTION_RESOLUTION_IN_FLIGHT/,
    );
    f.advance(1);
    assert.equal((await hostB.abandon(f.resolution(lost.operationID))).outcome, 'ABANDONED');
    const next = f.request('next document');
    const resumed = hostB.execute(next.input);
    while (pending.length < 3) await tick();
    sign(2);
    assert.ok(c.verify(next.input.tbs, (await resumed).signature, f.document.publicKey));
    assert.equal(f.state.calls, 3);
  } finally {
    a.close();
    b.close();
  }
});
test('PostgreSQL rolls back an epoch watermark with its commit and keeps revoked capability keys', () => {
  const scope = tenant + ':custody',
    a = new PostgresJournal({ ...config, tenant: scope }),
    b = new PostgresJournal({ ...config, tenant: scope }),
    root = c.random(),
    h0 = wrapperHeader({
      trustDomainID: c.random(),
      subjectID: c.random(),
      credentialIDHash: c.random(),
      contextID: c.random(),
      rpID: 'example.org',
      purpose: 'ACCOUNT_WRAP',
    }),
    next = (header) => ({
      ...header,
      epoch: header.epoch + 1,
      prfSalt: c.random(),
      kdfSalt: c.random(),
      wrapperID: c.random(),
    }),
    watermarkID = [h0.trustDomainID, h0.subjectID, h0.contextID]
      .map((value) => c.b64u(value))
      .concat(h0.purpose)
      .join(':');
  // The epoch record write fails inside the commit transaction, after the watermark write.
  const seen = [],
    failing = {
      get: (...x) => a.get(...x),
      transaction: (fn) => a.transaction(fn),
      put(namespace, id, value, expectedRevision) {
        if (namespace === 'epoch' && value.state === 'COMMITTED') {
          seen.push(a.get('epoch-watermark', watermarkID)?.value.epoch);
          throw Error('SYNTHETIC_EPOCH_WRITE');
        }
        return a.put(namespace, id, value, expectedRevision);
      },
    };
  try {
    const p0 = c.random(),
      p1 = c.random(),
      p2 = c.random(),
      h1 = next(h0),
      h2 = next(h1),
      w0 = wrapRoot(p0, root, h0),
      w1 = wrapRoot(p1, root, h1);
    const transition = new EpochTransition(a);
    transition.prepare('first', { oldWrapper: w0, newWrapper: w1 });
    transition.commit('first', p1, p0);
    assert.equal(b.get('epoch-watermark', watermarkID).value.epoch, 1);
    transition.prepare('second', { oldWrapper: w1, newWrapper: wrapRoot(p2, root, h2) });
    assert.throws(
      () => new EpochTransition(failing).commit('second', p2, p1),
      /SYNTHETIC_EPOCH_WRITE/,
    );
    // The watermark was written in the transaction before the failure.
    assert.deepEqual(seen, [2]);
    for (const j of [a, b]) {
      assert.equal(j.get('epoch', 'second').value.state, 'PREPARED');
      assert.equal(j.get('epoch-watermark', watermarkID).value.epoch, 1);
    }
    // A later prepare on the same key sees the old watermark: epoch 1 stays refused and
    // epoch 2 is still open.
    const later = new EpochTransition(b);
    assert.throws(
      () =>
        later.prepare('replay', {
          oldWrapper: w0,
          newWrapper: wrapRoot(c.random(), root, next(h0)),
        }),
      { code: 'EPOCH_WATERMARK' },
    );
    later.prepare('retry', { oldWrapper: w1, newWrapper: wrapRoot(p2, root, next(h1)) });
    later.commit('retry', p2, p1);
    assert.equal(a.get('epoch-watermark', watermarkID).value.epoch, 2);
  } finally {
    a.close();
    b.close();
  }

  // A revoked capability public key stays refused after the journal is reopened, also when a
  // later key replaced the revoked record.
  const control = (() => {
      const key = c.generate('ml-dsa-87'),
        name = pki.name('Synthetic custody authority');
      return {
        ...key,
        certificate: pki.issueCertificate(
          {
            publicKey: key.publicKey,
            issuer: name,
            subject: name,
            serial: 1,
            profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
          },
          key.privateKey,
        ),
      };
    })(),
    credential = c.generate('ml-dsa-65'),
    registration = {
      active: true,
      credentialID: c.random(),
      publicKey: credential.publicKey,
      subjectID: c.random(),
      keyID: c.random(64),
      rpID: 'example.org',
      origin: 'https://example.org',
      counter: 0,
      backupEligible: false,
    },
    trustDomainID = c.random(),
    registry = (journal) =>
      new CapabilityRegistry({
        journal,
        certificate: control.certificate,
        trustDomainID,
        authorityResolver: exampleAuthorityResolver({
          trustDomainID,
          authorities: [{ certificate: control.certificate, roles: ['REGISTRATION_AUTHORITY'] }],
        }),
      }),
    assertion = (challenge) => {
      const cd = Buffer.from(
          JSON.stringify({
            type: 'webauthn.get',
            challenge: c.b64u(challenge),
            origin: registration.origin,
            crossOrigin: false,
          }),
        ),
        ad = Buffer.concat([
          c.sha256(Buffer.from(registration.rpID)),
          Buffer.from([5]),
          Buffer.alloc(4),
        ]),
        id = c.b64u(registration.credentialID);
      return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: c.b64u(cd),
          authenticatorData: c.b64u(ad),
          signature: c.b64u(c.sign(Buffer.concat([ad, c.sha256(cd)]), credential.privateKey)),
        },
      };
    },
    enroll = (r, key) => {
      const context = r.challenge({
        registration,
        publicKey: key.publicKey,
        expiresAt: c.now() + 3600,
      });
      return r.enroll(context, assertion(c.H('CapabilityEnrollment', context)), registration);
    },
    revoke = (r, record) =>
      r.revoke(registration, {
        authorization: pki.signCMS(
          {
            content: c.D('CapabilityRevocation', {
              credentialIDHash: record.credentialIDHash,
              epoch: record.epoch,
              expiresAt: c.now() + 60,
            }),
            certificate: control.certificate,
          },
          control.privateKey,
        ),
      }),
    k1 = c.generate(),
    k2 = c.generate(),
    capabilities = { ...config, tenant: tenant + ':capability' };
  const first = new PostgresJournal(capabilities);
  try {
    const r = registry(first);
    revoke(r, enroll(r, k1));
    revoke(r, enroll(r, k2));
  } finally {
    first.close();
  }
  const reopened = new PostgresJournal(capabilities);
  try {
    const r = registry(reopened);
    assert.throws(() => r.active(registration), /CAPABILITY_INACTIVE/);
    for (const key of [k1, k2])
      assert.throws(() => enroll(r, key), { code: 'CAPABILITY_KEY_REVOKED' });
    assert.equal(enroll(r, c.generate()).epoch, 2);
  } finally {
    reopened.close();
  }
});
test('PostgreSQL stores nothing that it cannot read back', () => {
  const j = new PostgresJournal({ ...config, tenant: tenant + ':limits' }),
    limit = 16 * 1024 * 1024;
  try {
    j.put('limits', 'items', Array(99999).fill(0));
    assert.throws(() => j.put('limits', 'items', Array(100000).fill(0), 0), { code: 'STATE_LIMIT' });
    assert.throws(() => j.put('limits', 'bytes', Buffer.alloc(limit - 4)), { code: 'STATE_LIMIT' });
    assert.equal(j.get('limits', 'items').revision, 0);
    assert.equal(j.get('limits', 'bytes'), undefined);
    for (const write of ['complete', 'reconcile']) {
      j.reserve(write, Buffer.alloc(64));
      assert.throws(() => j[write](write, Buffer.alloc(limit + 1)), { code: 'STATE_LIMIT' });
      assert.equal(j.result(write).status, 'UNKNOWN_EXECUTION');
      j[write](write, Buffer.from('result'));
      assert.equal(j.result(write).status, 'COMPLETED');
    }
  } finally {
    j.close();
  }
});

test('PostgreSQL: no method writes for a transaction function that was refused', async () => {
  const names = await checkJournalWrites(
    (name) => new PostgresJournal({ ...config, tenant: `${tenant}:write-${name}` }),
  );
  const reads = ['constructor', 'close', 'get', 'list', 'result', 'rpc'];
  assert.deepEqual(
    Object.getOwnPropertyNames(PostgresJournal.prototype)
      .filter((name) => !reads.includes(name))
      .sort(),
    names.sort(),
  );
});

test('PostgreSQL transactions refuse asynchronous work and keep nothing of it', async () => {
  const j = new PostgresJournal({ ...config, tenant: tenant + ':async' }),
    refused = { code: 'ASYNC_SQL_TRANSACTION' };
  let late;
  try {
    assert.throws(() => j.transaction(async () => j.put('async', 'first', 1)), refused);
    const later = async () => { j.put('async', 'first', 1); await null; j.put('async', 'second', 2); };
    assert.throws(() => j.transaction(() => (late = later())), refused);
    await assert.rejects(late, refused);
    assert.deepEqual(j.list('async'), []);
    j.put('async', 'first', 1);
    assert.equal(j.get('async', 'first').value, 1);
  } finally {
    j.close();
  }
});

test('PostgreSQL retention deletes by revision and purges only expired nonces', () => {
  const j = new PostgresJournal({ ...config, tenant: tenant + ':retention' });
  try {
    j.put('retention', 'row', { n: 1 });
    const remove = (revision) => j.transaction(() => j.delete('retention', 'row', revision));
    assert.throws(() => remove(1), /CAS_CONFLICT/);
    assert.throws(() => j.delete('retention', 'row', 0), /TRANSACTION_REQUIRED/);
    remove(0);
    assert.equal(j.get('retention', 'row'), undefined);
    assert.throws(() => remove(0), /CAS_CONFLICT/);
    const at = c.now(),
      live = j.issueNonce('retention', 120),
      expired = j.issueNonce('retention', 120),
      expires = at + 120 + (c.now() - at);
    // A nonce is valid only while at < expires.
    assert.throws(
      () => j.consumeNonce('retention', expired, expires + 1),
      /NONCE_EXPIRED_OR_REPLAY/,
    );
    assert.equal(j.purgeNonces(at + 119), 0);
    j.consumeNonce('retention', live, at + 119);
    assert.equal(j.purgeNonces(expires + 1), 2);
    assert.throws(() => j.consumeNonce('retention', expired, at), /NONCE_EXPIRED_OR_REPLAY/);
    for (let i = 0; i < 3; i++) j.issueNonce('retention', -1);
    assert.equal(j.purgeNonces(c.now(), 2), 2);
    assert.equal(j.purgeNonces(c.now()), 1);
  } finally {
    j.close();
  }
});

test('PostgreSQL deferred row keeps holder keys and a refused delivery leaves it usable', () => {
  const scope = { ...config, tenant: tenant + ':deferred' },
    journal = new PostgresJournal(scope),
    reader = new PostgresJournal(scope);
  try {
    const url = 'https://issuer.example',
      clientID = 'https://wallet.example',
      PRE_AUTH = 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      key = () => c.generate('ml-dsa-65'),
      rootKey = key(),
      leafKey = key(),
      client = key(),
      dpop = key(),
      holder = key(),
      rootName = p.name('Synthetic deferred root'),
      leaf = p.issueCertificate(
        {
          publicKey: leafKey.publicKey,
          issuer: rootName,
          subject: p.name('Synthetic deferred leaf'),
          serial: 2,
        },
        rootKey.privateKey,
      ),
      allowed = { value: true };
    const issuer = new CredentialIssuer({
      issuer: url,
      journal,
      privateKey: leafKey.privateKey,
      certificate: leaf,
      clients: new Map([
        [clientID, { publicKey: client.publicKey, redirectURIs: ['https://wallet.example/cb'] }],
      ]),
      authorizeCredential: () => allowed.value,
    });
    const code = issuer.offer({
        configurationID: CONFIG_ID,
        claims: { qualification: 'L1' },
        subjectID: 'subject-1',
        preAuthorized: true,
      }).grants[PRE_AUTH]['pre-authorized_code'],
      token = issuer.token(
        {
          client_id: clientID,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: jose.signJWS(
            {
              iss: clientID,
              sub: clientID,
              aud: url,
              iat: c.now(),
              exp: c.now() + 60,
              jti: c.b64u(c.random()),
            },
            client.privateKey,
            { typ: 'JWT' },
          ),
          grant_type: PRE_AUTH,
          'pre-authorized_code': code,
        },
        { dpop: jose.dpopProof(dpop.privateKey, { method: 'POST', url: url + '/token' }) },
      ).access_token,
      headers = (path) => ({
        authorization: 'DPoP ' + token,
        dpop: jose.dpopProof(dpop.privateKey, {
          method: 'POST',
          url: url + path,
          accessToken: token,
        }),
      });
    const id = issuer.credential(
      {
        credential_configuration_id: CONFIG_ID,
        proofs: {
          jwt: [
            jose.signJWS(
              { iss: clientID, aud: url, iat: c.now(), nonce: issuer.nonce().c_nonce },
              holder.privateKey,
              { typ: 'openid4vci-proof+jwt', jwk: jose.publicJWK(holder.publicKey) },
            ),
          ],
        },
      },
      headers('/credential'),
      { defer: true },
    ).transaction_id;
    // A second connection reads the row PostgreSQL stored.
    const stored = reader.get('deferred', id).value;
    assert.deepEqual(
      stored.holders?.map((jwk) => jose.thumbprint(jwk)),
      [jose.thumbprint(jose.publicJWK(holder.publicKey))],
    );
    allowed.value = false;
    assert.throws(() => issuer.deferred({ transaction_id: id }, headers('/deferred')), {
      code: 'credential_request_denied',
    });
    assert.equal(reader.get('deferred', id).value.used, false);
    allowed.value = true;
    assert.equal(
      issuer.deferred({ transaction_id: id }, headers('/deferred')).credentials.length,
      1,
    );
    assert.equal(reader.get('deferred', id).value.used, true);
  } finally {
    reader.close();
    journal.close();
  }
});

test('PostgreSQL: a transaction in which a statement failed is not stored', (t) => {
  const open = () => {
    const journal = new PostgresJournal({ ...config, tenant: tenant + ':failure' });
    t.after(() => journal.close());
    return journal;
  };
  checkStatementFailures({
    journal: open(),
    // The server refuses a character that its text cannot hold.
    fail: (journal) => journal.get('failure', '\0'),
    refuse: (journal) => journal.issueNonce('\0'),
    open: (ended) => {
      assert.throws(() => ended.get('failure', 'b'), { code: 'JOURNAL_UNAVAILABLE' });
      return open();
    },
    atCommit: { code: 'POSTGRES_ROLLED_BACK' },
  });
});

test('a mirror that PostgreSQL cannot read does not undo what the issuer stores', () => {
  const journal = new PostgresJournal({ ...config, tenant: tenant + ':mirror-read' });
  try {
    checkMirrorReadFailures({ journal, fail: (j) => j.get('failure', '\0') });
  } finally {
    journal.close();
  }
});

test('PostgreSQL lists more identifiers than one response holds', async () => {
  const scope = tenant + ':list', client = new pg.Client(connection);
  await client.connect();
  const j = new PostgresJournal({ ...config, tenant: scope });
  try {
    // The key of the table holds long identifiers only when they compress well.
    await client.query(
      `INSERT INTO certconcord_storage.state SELECT $1, name, lpad(n::text, size, '0'), 0, '\\x00'
       FROM (VALUES ('short', 8, 10000), ('long', 4000, 6000)) AS t(name, size, count),
       generate_series(1, count) AS n`,
      [scope],
    );
    for (const [name, size, count] of [['short', 8, 10000], ['long', 4000, 6000]]) {
      const ids = Array.from({ length: count }, (_, n) => String(n + 1).padStart(size, '0'));
      assert.deepEqual(j.list(name).map(({ id }) => id), ids);
      assert.equal(j.transaction(() => j.list(name).length), count);
    }
    assert.deepEqual(j.list('none'), []);
  } finally {
    j.close();
    await client.end();
  }
});
