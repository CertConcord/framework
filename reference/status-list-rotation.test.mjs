import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as c from './core.mjs';
import { Journal } from './state.mjs';
import { CredentialIssuer, StatusList, verifyStatusList, CONFIG_ID } from './openid.mjs';
import { createProtocolHandler } from './http.mjs';
import { listenLoopback } from './example-network.mjs';
import { verifyPersonalMdoc } from './signer-mdoc.mjs';
import { verifySDJWT } from './jose.mjs';
import {
  fillList,
  issuerIdentity,
  openIDIssuerFixture,
  personalMdocFixture,
  presentationFixture,
} from './status-list-fixtures.mjs';

const ISSUER = 'https://issuer.example',
  LIST = (n) => ISSUER + '/status/' + n,
  SIZE = 1024,
  RESERVATIONS = 'credential-reservation:synthetic.example/status-list-log',
  outcome = (action) => {
    try {
      action();
      return 'ISSUED';
    } catch (error) {
      return error.code ?? error.message;
    }
  };
const mdocFixture = (options) => {
  const f = personalMdocFixture({ issuer: ISSUER, ...options });
  f.issuer.status.size = SIZE;
  return f;
};
const reference = (f, request) => {
  const reserved = f.issuer.credentialLog.reservation(request.reservationKey);
  return reserved && { ...reserved.status.status_list };
};
const used = (journal, uri) => journal.get('status-list', uri)?.value.used;

test('issuance continues on the next list when one is full and earlier credentials keep theirs', async () => {
  const f = openIDIssuerFixture({ issuer: ISSUER }),
    { journal, issuer, identity } = f;
  issuer.status.size = SIZE;
  const named = (issued) =>
    verifySDJWT(issued.credential, identity.publicKey).claims.status.status_list;
  let server;
  try {
    fillList(journal, LIST(1), { size: SIZE, free: [5] });
    const first = f.issue(CONFIG_ID);
    assert.deepEqual({ ...named(first) }, { idx: 5, uri: LIST(1) });
    // The first list is stored as before; nothing about rotation exists until a list is full.
    assert.equal(journal.get('status-list-rotation', LIST(1)), undefined);
    const firstRow = journal.get('status-list', LIST(1)),
      second = f.issue(CONFIG_ID);
    assert.equal(named(second).uri, LIST(2));
    assert.deepEqual(issuer.status.uris(), [LIST(1), LIST(2)]);
    assert.deepEqual(journal.get('status-list', LIST(1)), firstRow);
    // An index that becomes free on an earlier list is not used again.
    fillList(journal, LIST(1), { size: SIZE, free: [6] });
    assert.equal(named(f.issue(CONFIG_ID)).uri, LIST(2));
    fillList(journal, LIST(2), { size: SIZE });
    assert.equal(named(f.issue(CONFIG_ID)).uri, LIST(3));

    // Credentials of every list verify, and a revocation on one list stays on that list.
    // Each presentation requests a new status token.
    const v = presentationFixture(f),
      present = (issued) =>
        v.present['dc+sd-jwt'](issued, { refreshStatus: true }).then(
          () => 'PRESENTED',
          (error) => error.code ?? error.message,
        );
    assert.equal(await present(first), 'PRESENTED');
    assert.equal(await present(second), 'PRESENTED');
    issuer.status.revoke(5, LIST(2));
    assert.equal(await present(first), 'PRESENTED');
    issuer.status.revoke(5);
    assert.equal(await present(first), 'STATUS_LIST_REVOKED');
    assert.equal(await present(second), named(second).idx === 5 ? 'STATUS_LIST_REVOKED' : 'PRESENTED');

    // The HTTP handler delivers the lists that exist.
    const handler = createProtocolHandler({ issuer });
    server = createServer(handler);
    await listenLoopback(server);
    const get = (path) => fetch('http://127.0.0.1:' + server.address().port + path);
    for (const n of [1, 2, 3]) {
      const response = await get('/status/' + n);
      assert.equal(response.status, 200);
      assert.equal(
        verifyStatusList(await response.text(), {
          publicKey: identity.publicKey,
          uri: LIST(n),
          index: 0,
        }).overall,
        'VALID',
      );
    }
    for (const n of ['4', '0', '01', '-1', '1.0', '', '9007199254740993', '1/', 'uris'])
      assert.equal((await get('/status/' + n)).status, 404, n);
    assert.equal(issuer.status.uris().length, 3);
  } finally {
    if (server) await new Promise((resolve) => server.close(resolve));
    journal.close();
  }
});

test('lists that share an index are revoked separately, also by publishPasskeyStatus', () => {
  const keyJournal = new Journal(),
    f = mdocFixture({ keyBindings: { journal: keyJournal } }),
    { issuer, journal, identity } = f,
    status = (n, index) =>
      verifyStatusList(issuer.status.token(LIST(n)), {
        publicKey: identity.publicKey,
        uri: LIST(n),
        index,
      }).status;
  try {
    // Two credentials with index 9, one on each list.
    fillList(journal, LIST(1), { size: SIZE, free: [9] });
    const first = f.grant();
    first();
    assert.deepEqual(reference(f, first), { idx: 9, uri: LIST(1) });
    issuer.status.open();
    fillList(journal, LIST(2), { size: SIZE, free: [9] });
    const second = f.grant();
    second();
    assert.deepEqual(reference(f, second), { idx: 9, uri: LIST(2) });
    // Only the holder of the second credential has a Passkey binding, and it is revoked.
    const credentialID = c.random(),
      bindingID = c.random();
    keyJournal.put('passkey-enrollment', c.b64u(bindingID), {
      state: 'REVOKED',
      parent: { credentialID },
    });
    for (const { id } of journal.list('personal-mdoc')) {
      const row = journal.get('personal-mdoc', id);
      if (row.value.status.status_list.uri === LIST(2))
        journal.put('personal-mdoc', id, { ...row.value, passkeyBindingID: bindingID }, row.revision);
    }
    const returned = issuer.publishPasskeyStatus();
    assert.equal(status(2, 9), 'REVOKED');
    assert.equal(status(1, 9), 'GOOD');
    // The returned token is the first list's and carries nothing about the second list.
    assert.equal(
      verifyStatusList(returned, { publicKey: identity.publicKey, uri: LIST(1), index: 9 }).status,
      'GOOD',
    );
    // An index allocated on one list only cannot be revoked on the other.
    const only = issuer.status.allocate().status_list;
    assert.equal(only.uri, LIST(3));
    issuer.status.revoke(only.idx, LIST(3));
    assert.throws(() => issuer.status.revoke(SIZE * 8, LIST(2)), { code: 'STATUS_INDEX' });
  } finally {
    f.close();
    keyJournal.close();
  }
});

test('an index in a log reservation is not given to another credential on a single list', () => {
  const f = mdocFixture({ statusURI: 'https://status.example/one-list' }),
    uri = f.issuer.status.uri;
  try {
    fillList(f.journal, uri, { size: SIZE, free: [4711] });
    const a = f.grant(),
      b = f.grant();
    f.network.available = false;
    assert.equal(outcome(a), 'CREDENTIAL_LOG_QUORUM');
    // The rollback released the index, and the log reservation still names it.
    assert(!used(f.journal, uri).includes(4711));
    assert.deepEqual(reference(f, a), { idx: 4711, uri });
    f.network.available = true;
    assert.equal(outcome(b), 'STATUS_LIST_FULL');
    assert.equal(reference(f, b), undefined);
    assert.equal(outcome(a), 'ISSUED');
    assert(used(f.journal, uri).includes(4711));
    assert.equal(f.issuer.credentialLog.store.head().size, 1);
  } finally {
    f.close();
  }
});

test('a reservation survives a full first list and its retry keeps the log entry and reference', () => {
  const f = mdocFixture();
  try {
    fillList(f.journal, LIST(1), { size: SIZE, free: [11, 12, 13] });
    const a = f.grant();
    f.network.available = false;
    for (let i = 0; i < 2; i++) assert.equal(outcome(a), 'CREDENTIAL_LOG_QUORUM');
    const reserved = reference(f, a),
      entry = f.issuer.credentialLog.reservation(a.reservationKey).entryID;
    assert.equal(reserved.uri, LIST(1));
    f.network.available = true;
    // Other requests fill what is left of list 1 and continue on list 2.
    const others = Array.from({ length: 5 }, () => {
      const request = f.grant();
      assert.equal(outcome(request), 'ISSUED');
      return reference(f, request);
    });
    assert.deepEqual(
      others.map(({ uri }) => uri),
      [LIST(1), LIST(1), LIST(2), LIST(2), LIST(2)],
    );
    assert(!others.some(({ uri, idx }) => uri === LIST(1) && idx === reserved.idx));
    const before = used(f.journal, LIST(2)),
      issued = a();
    assert.deepEqual(reference(f, a), reserved);
    assert.equal(f.issuer.credentialLog.reservation(a.reservationKey).entryID, entry);
    assert.equal(f.issuer.credentialLog.store.head().size, 6);
    // The retry leaves no allocation behind on the current list.
    assert.deepEqual(used(f.journal, LIST(2)), before);
    assert.deepEqual(f.issuer.status.uris(), [LIST(1), LIST(2)]);
    assert.equal(
      verifyPersonalMdoc(c.unb64u(issued.credential), {
        ...f.trust(issued),
        statusURI: LIST(1),
        statusToken: f.issuer.status.token(LIST(1)),
        knowledgeTime: c.now(),
      }).statusAssessment.overall,
      'VALID',
    );
  } finally {
    f.close();
  }
});

test('a reservation on a list whose opening was rolled back stays exclusive', () => {
  const f = mdocFixture();
  try {
    fillList(f.journal, LIST(1), { size: SIZE });
    const a = f.grant(),
      b = f.grant();
    f.network.available = false;
    assert.equal(outcome(a), 'CREDENTIAL_LOG_QUORUM');
    // The failed request opened list 2 and the rollback closed it again.
    assert.deepEqual(f.issuer.status.uris(), [LIST(1)]);
    assert.equal(f.journal.get('status-list', LIST(2)), undefined);
    const reserved = reference(f, a);
    assert.equal(reserved.uri, LIST(2));
    f.network.available = true;
    // List 1 has room again, so only the retry itself still needs list 2.
    fillList(f.journal, LIST(1), { size: SIZE, free: [3] });
    assert.equal(outcome(a), 'ISSUED');
    assert.deepEqual(used(f.journal, LIST(2)), [reserved.idx]);
    assert.equal(outcome(b), 'ISSUED');

    // The same, with another request opening the list first and leaving one free index in it.
    const x = f.grant(),
      y = f.grant();
    fillList(f.journal, LIST(2), { size: SIZE });
    f.network.available = false;
    assert.equal(outcome(x), 'CREDENTIAL_LOG_QUORUM');
    const third = reference(f, x);
    assert.equal(third.uri, LIST(3));
    f.issuer.status.open();
    const spare = (third.idx + 1) % (SIZE * 8);
    fillList(f.journal, LIST(3), { size: SIZE, free: [third.idx, spare] });
    f.network.available = true;
    assert.equal(outcome(y), 'ISSUED');
    assert.deepEqual(reference(f, y), { idx: spare, uri: LIST(3) });
    assert.equal(outcome(x), 'ISSUED');
  } finally {
    f.close();
  }
});

test('retention releases a reserved index only when no retry can use it', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = mdocFixture({ statusURI: 'https://status.example/one-list' }),
    uri = f.issuer.status.uri;
  try {
    fillList(f.journal, uri, { size: SIZE, free: [77] });
    const a = f.grant();
    f.network.available = false;
    assert.equal(outcome(a), 'CREDENTIAL_LOG_QUORUM');
    f.network.available = true;
    f.issuer.purge();
    assert.equal(outcome(f.grant()), 'STATUS_LIST_FULL');
    // The offer has expired, but until retention deletes the reservation the index stays held.
    t.mock.timers.tick(301_000);
    assert.equal(outcome(f.grant()), 'STATUS_LIST_FULL');
    assert.equal(f.issuer.purge().reservations, 1);
    assert.deepEqual(f.issuer.credentialLog.reservedStatus(), []);
    assert.deepEqual(f.logJournal.list(RESERVATIONS + ':status'), []);
    const b = f.grant();
    assert.equal(outcome(b), 'ISSUED');
    assert.deepEqual(reference(f, b), { idx: 77, uri });
    assert.notEqual(outcome(a), 'ISSUED');
  } finally {
    f.close();
  }
});

test('reservations of an earlier release, and those it deleted, are read correctly', () => {
  const f = mdocFixture({ statusURI: 'https://status.example/one-list' }),
    uri = f.issuer.status.uri,
    log = f.issuer.credentialLog,
    references = () => log.reservedStatus().map(({ idx }) => idx).sort((a, b) => a - b);
  try {
    fillList(f.journal, uri, { size: SIZE, free: [20, 21, 22] });
    const requests = [f.grant(), f.grant()];
    f.network.available = false;
    for (const request of requests) assert.equal(outcome(request), 'CREDENTIAL_LOG_QUORUM');
    const expected = requests.map((request) => reference(f, request).idx).sort((a, b) => a - b);
    assert.equal(new Set(expected).size, 2);
    assert.deepEqual(references(), expected);
    // An earlier release writes a reservation without its reference row.
    for (const { id } of f.logJournal.list(RESERVATIONS + ':status'))
      f.logJournal.transaction(() => f.logJournal.delete(RESERVATIONS + ':status', id, 0));
    assert.deepEqual(references(), expected);
    const [a, b] = requests;
    f.network.available = true;
    assert.equal(outcome(f.grant()), 'ISSUED');
    assert.equal(outcome(f.grant()), 'STATUS_LIST_FULL');
    // It also deletes a reservation and leaves the reference row; that row then holds nothing.
    const held = reference(f, a).idx;
    f.logJournal.put(RESERVATIONS + ':status', JSON.stringify([a.reservationKey, held, uri]), {});
    f.logJournal.transaction(() => f.logJournal.delete(RESERVATIONS, a.reservationKey, 0));
    assert(!references().includes(held));
    assert.equal(outcome(b), 'ISSUED');
  } finally {
    f.close();
  }
});

test('a custom first list continues only by a supplied rule', () => {
  const identity = issuerIdentity(),
    create = (options) =>
      new CredentialIssuer({
        issuer: ISSUER,
        journal,
        clients: new Map(),
        privateKey: identity.privateKey,
        certificate: identity.certificate,
        ...options,
      }),
    custom = (n) => 'https://status.example/lists/' + n,
    journal = new Journal();
  try {
    fillList(journal, custom(1), { size: SIZE });
    const fixed = create({ statusURI: custom(1) });
    assert.throws(() => fixed.status.allocate(), { code: 'STATUS_LIST_FULL' });
    assert.equal(journal.get('status-list-rotation', custom(1)), undefined);
    const ruled = create({ statusURIFor: (n) => (n <= 2 ? custom(n) : undefined) });
    assert.equal(ruled.statusURI, custom(1));
    ruled.status.size = SIZE;
    assert.equal(ruled.status.allocate().status_list.uri, custom(2));
    fillList(journal, custom(2), { size: SIZE });
    assert.throws(() => ruled.status.allocate(), { code: 'STATUS_LIST_FULL' });
    assert.deepEqual(ruled.status.uris(), [custom(1), custom(2)]);
    // The rule must name the configured first list and may not repeat a list or take over a row.
    for (const options of [
      { statusURI: custom(1), statusURIFor: (n) => custom(n + 1) },
      { statusURIFor: () => undefined },
    ])
      assert.throws(() => create(options), { code: 'STATUS_LIST_URI' });
    fillList(journal, custom('other'), { size: SIZE });
    for (const next of [custom(1), custom('other'), 7])
      assert.throws(
        () => create({ statusURIFor: (n) => (n === 1 ? custom(1) : next) }).status.allocate(),
        { code: 'STATUS_LIST_URI' },
      );
    // A personal mdoc issuer names every list by a canonical HTTPS URI.
    const f = mdocFixture({
      statusURIFor: (n) => (n === 1 ? custom(1) : 'http://status.example/lists/' + n),
    });
    try {
      fillList(f.journal, custom(1), { size: SIZE });
      assert.equal(outcome(f.grant()), 'MDOC_STATUS_REFERENCE');
      assert.deepEqual(f.issuer.status.uris(), [custom(1)]);
    } finally {
      f.close();
    }
  } finally {
    journal.close();
  }
});

test('a rolled-back transaction opens no list', () => {
  const journal = new Journal(),
    list = new StatusList({ journal, uri: LIST(1), size: SIZE, uriFor: LIST });
  try {
    fillList(journal, LIST(1), { size: SIZE });
    assert.throws(
      () =>
        journal.transaction(() => {
          assert.equal(list.allocate().status_list.uri, LIST(2));
          throw Error('rollback');
        }),
      /rollback/,
    );
    assert.deepEqual(list.uris(), [LIST(1)]);
    assert.deepEqual(journal.list('status-list-rotation'), []);
    assert.equal(list.allocate().status_list.uri, LIST(2));
    assert.deepEqual(list.uris(), [LIST(1), LIST(2)]);
  } finally {
    journal.close();
  }
});

test('processes that share a SQLite journal open one next list and never share an index', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-status-')),
    path = join(directory, 'issuer.sqlite'),
    journal = new Journal(path);
  try {
    fillList(journal, LIST(1), { size: SIZE, free: [1, 2, 3] });
    const argument = JSON.stringify({ base: ISSUER + '/status/', count: 15, start: Date.now() + 1500 }),
      results = await Promise.all(
        [0, 1, 2].map(
          () =>
            new Promise((resolve, reject) => {
              const child = spawn(
                process.execPath,
                ['storage/concurrency-worker.mjs', 'allocate', argument],
                {
                  cwd: import.meta.dirname,
                  env: { ...process.env, CERTCONCORD_TEST_DB: JSON.stringify({ path }) },
                  stdio: ['ignore', 'pipe', 'pipe'],
                  windowsHide: true,
                },
              );
              let out = '',
                err = '';
              child.stdout.on('data', (x) => (out += x));
              child.stderr.on('data', (x) => (err += x));
              child.on('error', reject);
              child.on('close', (code) => (code === 0 ? resolve(JSON.parse(out)) : reject(Error(err))));
            }),
        ),
      ),
      all = results.flat();
    assert.equal(new Set(all.map(({ uri, idx }) => uri + '#' + idx)).size, 45);
    assert.equal(all.filter(({ uri }) => uri === LIST(1)).length, 3);
    assert.equal(all.filter(({ uri }) => uri === LIST(2)).length, 42);
    const rotation = journal.get('status-list-rotation', LIST(1));
    assert.equal(rotation.revision, 0);
    assert.deepEqual(rotation.value.uris, [LIST(1), LIST(2)]);
    assert.equal(used(journal, LIST(1)).length, SIZE * 8);
    assert.equal(used(journal, LIST(2)).length, 42);
  } finally {
    journal.close();
    rmSync(directory, { recursive: true, force: true });
  }
});

test('list URI settings are checked before allocating or signing', (t) => {
  const journal = new Journal(),
    identity = issuerIdentity(),
    create = (options) => new StatusList({ journal, ...identity, size: SIZE, ...options }),
    sign = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => {
    journal.close();
    sign.mock.restore();
    syncBuiltinESMExports();
  });
  const wrong = '/status/1', first = 'https://[::1]/status#first', second = 'urn:example:second';
  assert.throws(() => create({ uri: wrong }), { code: 'STATUS_LIST_URI', message: /statusURI/ });
  assert.throws(() => new CredentialIssuer({
    issuer: ISSUER, journal, ...identity, clients: new Map(), statusURIFor: () => wrong,
  }), { code: 'STATUS_LIST_URI', message: /statusURIFor\(1\)/ });
  assert.equal(journal.get('status-list', wrong), undefined);
  const list = create({ uri: first, uriFor: () => 'https://example.test/%Q' });
  assert.equal(list.allocate().status_list.uri, first);
  fillList(journal, first, { size: SIZE });
  assert.throws(() => list.allocate(), { code: 'STATUS_LIST_URI', message: /statusURIFor\(2\)/ });
  assert.equal(journal.get('status-list-rotation', first), undefined);
  assert.throws(() => list.sign(wrong, Buffer.alloc(SIZE)), { code: 'STATUS_LIST_URI' });
  assert.equal(sign.mock.callCount(), 0);
  assert.equal(create({ uri: first, uriFor: () => second }).allocate().status_list.uri, second);
});

test('a legacy relative list is published but receives no fresh or reserved index', (t) => {
  const journal = new Journal(),
    { privateKey, publicKey, certificate } = issuerIdentity(),
    uri = '/retained-list';
  t.after(() => journal.close());
  journal.put('status-list', uri, { bytes: Buffer.alloc(SIZE), used: [1] });
  const list = new StatusList({ journal, uri, privateKey, certificate, size: SIZE });
  list.revoke(1);
  const token = list.published().token;
  assert.equal(verifyStatusList(token, { publicKey, uri, index: 1 }).status, 'REVOKED');
  const before = journal.get('status-list', uri);
  for (const attempt of [() => list.allocate(), () => list.allocate({ reserved: { uri, idx: 0 } })]) {
    assert.throws(attempt, { code: 'STATUS_LIST_URI' });
    assert.deepEqual(journal.get('status-list', uri), before);
    assert.equal(list.published().token, token);
  }
  // An issuer that starts again with this list still publishes it.
  const issuer = new CredentialIssuer({
    issuer: ISSUER, journal, privateKey, certificate, clients: new Map(), statusURIFor: () => uri,
  });
  assert.equal(verifyStatusList(issuer.status.published().token, { publicKey, uri, index: 1 }).status, 'REVOKED');
  // Once it is full, the next list follows it.
  fillList(journal, uri, { size: SIZE });
  const next = 'urn:example:next';
  assert.throws(() => list.allocate(), { code: 'STATUS_LIST_FULL' });
  list.uriFor = () => next;
  assert.equal(list.allocate().status_list.uri, next);
});
