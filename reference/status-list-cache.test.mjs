import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as c from './core.mjs';
import { Journal } from './state.mjs';
import { CredentialIssuer, StatusList, verifyStatusList, CONFIG_ID } from './openid.mjs';
import { createProtocolHandler } from './http.mjs';
import { listenLoopback } from './example-network.mjs';
import { decodeJWS, signJWS, verifySDJWT } from './jose.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import { StatusTokenCache } from './status-cache.mjs';
import {
  issuerIdentity,
  openIDIssuerFixture,
  presentationFixture,
} from './status-list-fixtures.mjs';

const ISSUER = 'https://issuer.example',
  FIRST = ISSUER + '/status/1',
  TRANSPORTS = ['dc+sd-jwt', 'mso_mdoc', 'annex-c'];
const claimsOf = (token) => JSON.parse(decodeJWS(token).payload.toString('utf8'));
const outcomeOf = (promise) =>
  promise.then(
    () => 'PRESENTED',
    (error) => error.code ?? error.message,
  );
// A clock the test moves. It starts at a whole second of the current time.
const clock = (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Math.floor(Date.now() / 1000) * 1000 });
  return {
    forward: (seconds) => t.mock.timers.setTime(Date.now() + seconds * 1000),
    back: (seconds) => t.mock.timers.setTime(Date.now() - seconds * 1000),
  };
};
const statusList = (journal, identity = issuerIdentity()) =>
  new StatusList({
    journal,
    uri: FIRST,
    privateKey: identity.privateKey,
    certificate: identity.certificate,
    size: 1024,
  });
const serve = async (handler) => {
  const server = createServer(handler);
  await listenLoopback(server);
  return {
    url: 'http://127.0.0.1:' + server.address().port,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
};

test('a published token is signed once per status and window, and token() signs on every call', (t) => {
  const time = clock(t),
    journal = new Journal(),
    list = statusList(journal);
  try {
    const { idx } = list.allocate().status_list,
      first = list.published();
    assert.equal(first.maxAge, 300);
    time.forward(2);
    assert.deepEqual(list.published(), { token: first.token, maxAge: 298 });
    assert.equal(claimsOf(list.token()).iat, claimsOf(first.token).iat + 2);
    // An allocation changes the journal row but no status.
    list.allocate();
    assert.equal(list.published().token, first.token);
    // At least half of the validity remains in every delivery.
    time.forward(148);
    assert.deepEqual(list.published(), { token: first.token, maxAge: 150 });
    time.forward(1);
    const second = list.published();
    assert.notEqual(second.token, first.token);
    assert.equal(second.maxAge, 300);
    // A revocation is in the next delivery, inside the window.
    list.revoke(idx);
    const revoked = list.published();
    assert.notEqual(revoked.token, second.token);
    assert.notEqual(claimsOf(revoked.token).status_list.lst, claimsOf(second.token).status_list.lst);
    assert.equal(list.published().token, revoked.token);
    // After the clock is set back, the held token is not yet valid and is not delivered.
    time.back(10);
    const earlier = list.published();
    assert.equal(claimsOf(earlier.token).iat, claimsOf(revoked.token).iat - 10);
    // A refresh signs again, and later deliveries use that token.
    time.forward(1);
    const refreshed = list.published(undefined, { refresh: true });
    assert.equal(claimsOf(refreshed.token).iat, claimsOf(earlier.token).iat + 1);
    assert.equal(list.published().token, refreshed.token);
    assert.throws(() => list.published(ISSUER + '/status/2'), { code: 'STATUS_LIST_UNKNOWN' });
  } finally {
    journal.close();
  }
});

test('a revocation by one instance is in the next delivery of another', async (t) => {
  const time = clock(t),
    directory = mkdtempSync(join(tmpdir(), 'status-list-cache-')),
    identity = issuerIdentity(),
    instance = () => {
      const journal = new Journal(join(directory, 'journal.sqlite'));
      return new CredentialIssuer({
        issuer: ISSUER,
        journal,
        privateKey: identity.privateKey,
        certificate: identity.certificate,
        clients: new Map(),
      });
    },
    issuers = [instance(), instance()],
    servers = [];
  try {
    for (const issuer of issuers) servers.push(await serve(createProtocolHandler({ issuer })));
    const get = async (server, headers) => {
        const response = await fetch(server.url + '/status/1', { headers });
        assert.equal(response.status, 200);
        assert.equal(response.headers.get('content-type'), 'application/statuslist+jwt');
        return {
          token: await response.text(),
          cacheControl: response.headers.get('cache-control'),
        };
      },
      { idx } = issuers[0].status.allocate().status_list,
      status = ({ token }) =>
        verifyStatusList(token, { publicKey: identity.publicKey, uri: FIRST, index: idx }).status,
      before = await get(servers[1]);
    assert.equal(status(before), 'GOOD');
    assert.equal(before.cacheControl, 'public, max-age=300');
    time.forward(10);
    assert.deepEqual(await get(servers[1]), {
      token: before.token,
      cacheControl: 'public, max-age=290',
    });
    issuers[0].status.revoke(idx);
    const after = await get(servers[1]);
    assert.equal(status(after), 'REVOKED');
    assert.equal(after.cacheControl, 'public, max-age=300');
    // A request that refuses held responses gets a newly signed token.
    time.forward(5);
    assert.equal((await get(servers[1])).token, after.token);
    const refreshed = await get(servers[1], { 'cache-control': 'no-cache' });
    assert.equal(claimsOf(refreshed.token).iat, claimsOf(after.token).iat + 5);
    // Only a delivered list may be stored by an HTTP cache.
    const missing = await fetch(servers[1].url + '/status/2');
    assert.equal(missing.status, 404);
    assert.equal(missing.headers.get('cache-control'), 'no-store');
  } finally {
    for (const server of servers) await server.close();
    for (const issuer of issuers) issuer.journal.close();
    rmSync(directory, { recursive: true });
  }
});

for (const transport of TRANSPORTS)
  test(`${transport}: a held token serves until it expires and a refresh replaces it`, async (t) => {
    const time = clock(t),
      f = openIDIssuerFixture({ issuer: ISSUER }),
      requests = [];
    let available = true;
    const v = presentationFixture(f, {
        fetchStatus: async (uri, options) => {
          requests.push({ uri, ...options });
          if (!available) throw new Error('connection refused');
          return f.issuer.status.token(uri);
        },
      }),
      verifier = transport === 'annex-c' ? v.annexC : v.openid4vp,
      issued = f.issue(v.configuration[transport]),
      other = f.issue(v.configuration[transport]),
      present = (options, credential = issued) =>
        outcomeOf(v.present[transport](credential, { refreshStatus: false, ...options })),
      requested = () => requests.splice(0),
      index = f.journal.get('status-list', FIRST).value.used[0];
    try {
      assert.equal(await present(), 'PRESENTED');
      assert.deepEqual(requested(), [{ uri: FIRST, refresh: false }]);
      // Within the window another credential of the list needs no request, even in an outage.
      time.forward(100);
      available = false;
      assert.equal(await present({}, other), 'PRESENTED');
      assert.deepEqual(requested(), []);
      // A refresh does not fall back to the held token.
      assert.equal(await present({ refreshStatus: true }), 'STATUS_LIST_MISSING');
      assert.deepEqual(requested(), [{ uri: FIRST, refresh: true }]);
      available = true;
      // A revocation is visible to a refresh at once, and to a held token when it expires.
      f.issuer.status.revoke(index);
      time.forward(199);
      assert.equal(await present(), 'PRESENTED');
      assert.deepEqual(requested(), []);
      time.forward(1);
      assert.equal(await present(), 'STATUS_LIST_REVOKED');
      assert.deepEqual(requested(), [{ uri: FIRST, refresh: false }]);
      // The authenticated token is held although this credential is revoked.
      assert.equal(await present({}, other), 'PRESENTED');
      assert.deepEqual(requested(), []);
      // Expired and unavailable is indeterminate, never the last known status.
      time.forward(300);
      available = false;
      assert.equal(await present({}, other), 'STATUS_LIST_MISSING');
      available = true;
      assert.equal(await present({}, other), 'PRESENTED');
      requested();

      // A held token is verified on each use. A changed one fails that use and is dropped.
      const key = JSON.stringify([ISSUER, FIRST]),
        entry = verifier.statusCache.entries.get(key),
        parts = entry.token.split('.');
      parts[1] = c.b64u(
        Buffer.from(JSON.stringify({ ...claimsOf(entry.token), exp: c.now() + 299 })),
      );
      entry.token = parts.join('.');
      assert.notEqual(await present({}, other), 'PRESENTED');
      assert.deepEqual(requested(), []);
      assert.equal(await present({}, other), 'PRESENTED');
      assert.equal(requested().length, 1);
    } finally {
      f.journal.close();
    }
  });

for (const transport of TRANSPORTS)
  test(`${transport}: an activation uses a new status token by default`, async (t) => {
    clock(t);
    const f = openIDIssuerFixture({ issuer: ISSUER }),
      requests = [],
      v = presentationFixture(f, {
        fetchStatus: async (uri, options) => {
          requests.push(options);
          return f.issuer.status.token(uri);
        },
      }),
      issued = f.issue(v.configuration[transport]),
      activate = (options) =>
        outcomeOf(v.present[transport](issued, { activationHash: c.random(64), ...options }));
    try {
      assert.equal(await activate(), 'PRESENTED');
      assert.equal(await activate(), 'PRESENTED');
      assert.deepEqual(requests, [{ refresh: true }, { refresh: true }]);
      // The deployment can select the held token, and the revocation delay with it.
      assert.equal(await activate({ refreshStatus: false }), 'PRESENTED');
      assert.equal(requests.length, 2);
      f.issuer.status.revoke(f.journal.get('status-list', FIRST).value.used[0]);
      assert.equal(await activate({ refreshStatus: false }), 'PRESENTED');
      assert.equal(await activate(), 'STATUS_LIST_REVOKED');
    } finally {
      f.journal.close();
    }
  });

test('a token that does not authenticate is not held', async (t) => {
  clock(t);
  const f = openIDIssuerFixture({ issuer: ISSUER }),
    foreign = new Journal(),
    answers = [];
  try {
    const v = presentationFixture(f, { fetchStatus: async () => answers.shift() }),
      issued = f.issue(CONFIG_ID),
      present = () => outcomeOf(v.present['dc+sd-jwt'](issued));
    for (const answer of [statusList(foreign).token(), undefined, 'a.b.c']) {
      answers.push(answer);
      assert.notEqual(await present(), 'PRESENTED');
      assert.equal(v.openid4vp.statusCache.entries.size, 0);
    }
    answers.push(f.issuer.status.token());
    assert.equal(await present(), 'PRESENTED');
    assert.equal(v.openid4vp.statusCache.entries.size, 1);
  } finally {
    f.journal.close();
    foreign.close();
  }
});

test('the token cache binds issuer and list and never extends ttl or exp', () => {
  const { privateKey } = c.generate('ml-dsa-65'),
    at = 1_800_000_000,
    token = (claims) =>
      signJWS({ iat: at, exp: at + 300, ...claims }, privateKey, { typ: 'statuslist+jwt' }),
    heldUntil = (claims, storedAt = at) => {
      const cache = new StatusTokenCache();
      cache.put('a', 'u', token(claims), storedAt);
      return [...cache.entries.values()][0]?.until;
    };
  assert.equal(heldUntil({ ttl: 60 }), at + 60);
  assert.equal(heldUntil({ ttl: 300 }, at + 100), at + 300);
  assert.equal(heldUntil({ ttl: 86400 }), at + 300);
  assert.equal(heldUntil({}), at + 300);
  assert.equal(heldUntil({ ttl: 300 }, at + 300), undefined);
  assert.equal(heldUntil({ ttl: 1.5 }), at + 1.5);
  for (const ttl of [0, -1, '300', null, true]) assert.equal(heldUntil({ ttl }), undefined);

  const cache = new StatusTokenCache({ maxEntries: 2 }),
    older = token({}),
    newer = token({ iat: at + 10, exp: at + 310 });
  cache.put('a', 'u', newer, at + 10);
  cache.put('a', 'u', older, at + 11);
  assert.equal(cache.get('a', 'u', at + 12), newer);
  // The same list URI under another issuer, and another list, are separate entries.
  assert.equal(cache.get('b', 'u', at + 12), undefined);
  assert.equal(cache.get('a', 'v', at + 12), undefined);
  assert.equal(cache.get('a', 'u', at + 310), undefined);
  assert.equal(cache.entries.size, 0);
  // A clock set back makes the age of an entry unknown.
  cache.put('a', 'u', older, at + 20);
  assert.equal(cache.get('a', 'u', at + 19), undefined);
  for (const uri of ['1', '2', '3']) cache.put('a', uri, older, at);
  assert.deepEqual(
    ['1', '2', '3'].map((uri) => cache.get('a', uri, at) !== undefined),
    [false, true, true],
  );
});

test('the wallet requests a list once per window and passes a refresh through an HTTP cache', async (t) => {
  const time = clock(t),
    origin = [],
    stored = new Map();
  let handler,
    available = true;
  // A shared HTTP cache in front of the issuer's status route.
  const front = await serve(async (req, res) => {
      if (!req.url.startsWith('/status/')) return handler(req, res);
      const deliver = ({ status, headers, body }) => res.writeHead(status, headers).end(body);
      if (!available) return deliver({ status: 503 });
      const refresh = req.headers['cache-control'] === 'no-cache',
        hit = stored.get(req.url);
      if (!refresh && hit && c.now() < hit.until) return deliver(hit);
      origin.push(refresh);
      const answer = await fetch(back.url + req.url, {
          headers: refresh ? { 'cache-control': 'no-cache' } : {},
        }),
        entry = {
          status: answer.status,
          headers: { 'content-type': answer.headers.get('content-type') },
          body: await answer.text(),
          until: c.now() + Number(/max-age=(\d+)/.exec(answer.headers.get('cache-control'))[1]),
        };
      stored.set(req.url, entry);
      return deliver(entry);
    }),
    back = await serve((req, res) => handler(req, res)),
    f = openIDIssuerFixture({ issuer: front.url });
  handler = createProtocolHandler({ issuer: f.issuer });
  const holder = c.generate('ml-dsa-65'),
    createWallet = () =>
      new OpenIDWallet({
        issuer: front.url,
        clientID: 'https://wallet.example',
        clientKey: f.wallet.client.privateKey,
        dpopKey: f.wallet.dpop.privateKey,
        holderKey: holder.privateKey,
        issuerCertificate: f.identity.certificate,
        issuerRoots: f.identity.roots,
        mdocCertificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
        allowLoopback: true,
      }),
    receive = (wallet, options) =>
      wallet
        .preAuthorized(
          f.issuer.offer({
            configurationID: CONFIG_ID,
            claims: { qualification: 'SYNTHETIC' },
            subjectID: 'synthetic-subject',
            preAuthorized: true,
          }),
          { configurationID: CONFIG_ID, ...options },
        )
        .then(
          ({ credential }) =>
            verifySDJWT(credential, f.identity.publicKey).claims.status.status_list.uri,
          (error) => error.code ?? error.message,
        ),
    uri = front.url + '/status/1';
  try {
    const wallet = createWallet();
    assert.equal(await receive(wallet), uri);
    assert.equal(await receive(wallet), uri);
    assert.deepEqual(origin, [false]);
    // Another wallet is answered by the HTTP cache; a refresh reaches the issuer.
    assert.equal(await receive(createWallet()), uri);
    assert.deepEqual(origin, [false]);
    assert.equal(await receive(createWallet(), { refreshStatus: true }), uri);
    assert.equal(await receive(wallet, { refreshStatus: true }), uri);
    assert.deepEqual(origin, [false, true, true]);
    available = false;
    assert.equal(await receive(wallet), uri);
    time.forward(300);
    assert.equal(await receive(wallet), 'STATUS_LIST_MISSING');
    available = true;
    assert.equal(await receive(wallet), uri);
    assert.deepEqual(origin, [false, true, true, false]);
  } finally {
    await front.close();
    await back.close();
    f.journal.close();
  }
});

test('a revocation is visible to every consumer at most 300 seconds after it', async (t) => {
  const time = clock(t),
    f = openIDIssuerFixture({ issuer: ISSUER }),
    // The issuer's route and the verifier each hold the token for as long as they may.
    v = presentationFixture(f, {
      fetchStatus: async (uri, options) => f.issuer.status.published(uri, options).token,
    }),
    issued = f.issue(CONFIG_ID),
    present = () => outcomeOf(v.present['dc+sd-jwt'](issued));
  try {
    f.issuer.status.published();
    time.forward(150);
    assert.equal(await present(), 'PRESENTED');
    f.issuer.status.revoke(f.journal.get('status-list', FIRST).value.used[0]);
    time.forward(149);
    assert.equal(await present(), 'PRESENTED');
    time.forward(1);
    assert.equal(await present(), 'STATUS_LIST_REVOKED');
  } finally {
    f.journal.close();
  }
});