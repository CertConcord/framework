import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import * as c from '../core.mjs';
import { executionResolutionFixture } from '../execution-resolution-fixtures.mjs';
import pg from 'pg';
import { PostgresJournal } from './postgres.mjs';
import { IndexedMerkleLog, migrateArrayLog, requireLogMigration } from './merkle.mjs';
import { runDemo } from '../demo.mjs';
import { runFoundationDemo } from '../foundation-demo.mjs';
import { OpenIDWallet } from '../wallet.mjs';
import { TlogMirror } from '../transparency.mjs';
import * as p from '../pki.mjs';
import * as jose from '../jose.mjs';
import { CredentialIssuer, CONFIG_ID } from '../openid.mjs';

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
test('PostgreSQL retention deletes by revision and purges only expired nonces', () => {
  const j = new PostgresJournal({ ...config, tenant: tenant + ':retention' });
  try {
    j.put('retention', 'row', { n: 1 });
    assert.throws(() => j.delete('retention', 'row', 1), /CAS_CONFLICT/);
    j.delete('retention', 'row', 0);
    assert.equal(j.get('retention', 'row'), undefined);
    assert.throws(() => j.delete('retention', 'row', 0), /CAS_CONFLICT/);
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
