import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { deflateSync } from 'node:zlib';
import * as c from './core.mjs';
import { CONFIG_ID } from './openid.mjs';
import { createProtocolHandler } from './http.mjs';
import { listenLoopback } from './example-network.mjs';
import { signJWS, verifySDJWT } from './jose.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import {
  fillList,
  issuerIdentity,
  openIDIssuerFixture,
  presentationFixture,
} from './status-list-fixtures.mjs';

const ISSUER = 'https://issuer.example',
  LIST = (n) => ISSUER + '/status/' + n,
  SIZE = 1024,
  TRANSPORTS = ['dc+sd-jwt', 'mso_mdoc', 'annex-c'];
const outcomeOf = (promise) =>
  promise.then(
    () => 'PRESENTED',
    (error) => error.code ?? error.message,
  );
const clock = (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Math.floor(Date.now() / 1000) * 1000 });
  return (seconds) => t.mock.timers.setTime(Date.now() + seconds * 1000);
};
/** A status token of list `uri` for now, with `claims` changed and the indexes in `revoked` set. */
const statusToken = (
  identity,
  { uri = LIST(1), revoked = [], certificate = identity.certificate, ...claims } = {},
) => {
  const bits = Buffer.alloc(SIZE, revoked === 'all' ? 0xff : 0);
  if (revoked !== 'all') for (const index of revoked) bits[index >> 3] |= 1 << (index & 7);
  const iat = claims.iat ?? c.now();
  return signJWS(
    {
      iss: uri,
      sub: uri,
      iat,
      exp: iat + 300,
      ttl: 300,
      status_list: { bits: 1, lst: c.b64u(deflateSync(bits)) },
      ...claims,
    },
    identity.privateKey,
    { typ: 'statuslist+jwt', x5c: [certificate.toString('base64')] },
  );
};
// Credentials 3 and 4 are on the first list and another credential is on the second. `answer` is what
// the status route of the issuer returns.
const setup = (t, transport = 'dc+sd-jwt') => {
  const forward = clock(t),
    f = openIDIssuerFixture({ issuer: ISSUER }),
    route = { answer: () => undefined, requests: 0 };
  t.after(() => f.journal.close());
  const v = presentationFixture(f, {
      fetchStatus: async (uri) => {
        route.requests++;
        return route.answer(uri);
      },
    }),
    issue = () => f.issue(v.configuration[transport]);
  f.issuer.status.size = SIZE;
  fillList(f.journal, LIST(1), { size: SIZE, free: [3] });
  const issued = issue();
  fillList(f.journal, LIST(1), { size: SIZE, free: [4] });
  const other = issue();
  fillList(f.journal, LIST(1), { size: SIZE });
  const onSecondList = issue(),
    present = (options, credential = issued) =>
      outcomeOf(v.present[transport](credential, { refreshStatus: false, ...options })),
    token = (options) => statusToken(f.identity, options);
  return {
    forward,
    identity: f.identity,
    cache: (transport === 'annex-c' ? v.annexC : v.openid4vp).statusCache,
    issued,
    other,
    onSecondList,
    token,
    /** Uses `credential` with a held token, or with the token given here. */
    async use(credential, answer) {
      route.answer = () => answer;
      return present({}, credential);
    },
    /** Requests a new token, whatever is held, and gets `answer`. */
    async refresh(credential, answer) {
      route.answer = () => answer;
      return present({ refreshStatus: true }, credential);
    },
    /** Starts a request and returns, once it waits for its answer, the function that answers it. */
    async begin(credential, refreshStatus = true) {
      let reply;
      const asked = new Promise((resolve) => {
          route.answer = () => {
            resolve();
            return new Promise((answer) => {
              reply = answer;
            });
          };
        }),
        outcome = present({ refreshStatus }, credential);
      await asked;
      return (answer) => {
        reply(answer);
        return outcome;
      };
    },
    /** A removal on the second list. */
    async removeOnSecondList() {
      assert.equal(
        await this.refresh(onSecondList, token({ uri: LIST(2), status_list: { bits: 2 } })),
        'STATUS_LIST_CONTEXT',
      );
    },
    /** Uses `credential` without any answer: the outcome of the held token, if there is one. */
    async held(credential) {
      const before = route.requests,
        outcome = await this.use(credential, undefined);
      assert.equal(route.requests - before, outcome === 'STATUS_LIST_MISSING' ? 1 : 0);
      return outcome;
    },
  };
};

// The held token states GOOD for both credentials and is ten seconds old. A request for a new one
// gets a token that no cache may hold, or one that says nothing about the list. `at` is now.
const REVOKED = { revoked: [3, 4] },
  refused = {
    'a ttl of zero': [() => ({ ...REVOKED, ttl: 0 }), 'STATUS_LIST_TTL'],
    'a negative ttl': [() => ({ ...REVOKED, ttl: -1 }), 'STATUS_LIST_TTL'],
    'a ttl that is a string': [() => ({ ...REVOKED, ttl: '300' }), 'STATUS_LIST_TTL'],
    'a ttl of null': [() => ({ ...REVOKED, ttl: null }), 'STATUS_LIST_TTL'],
    'a ttl of zero, only the other credential revoked': [
      () => ({ revoked: [4], ttl: 0 }),
      'STATUS_LIST_TTL',
    ],
    'an exp in the past': [
      (at) => ({ ...REVOKED, iat: at - 5, exp: at - 1 }),
      'STATUS_LIST_REVOKED',
    ],
    'an exp in the past, only the other credential revoked': [
      (at) => ({ revoked: [4], iat: at - 5, exp: at - 1 }),
      'STATUS_LIST_STALE',
    ],
    'an iat a few seconds ahead': [
      (at) => ({ ...REVOKED, iat: at + 3 }),
      'STATUS_LIST_NOT_YET_KNOWN',
    ],
    'an nbf a few seconds ahead': [
      (at) => ({ ...REVOKED, nbf: at + 3 }),
      'STATUS_LIST_NOT_YET_KNOWN',
    ],
    'a validity over 300 seconds': [(at) => ({ ...REVOKED, exp: at + 301 }), 'STATUS_LIST_CONTEXT'],
    'two bits for each status': [
      () => ({ status_list: { bits: 2, lst: 'eA' } }),
      'STATUS_LIST_CONTEXT',
    ],
    'a list that is not compressed': [
      () => ({ status_list: { bits: 1, lst: c.b64u(Buffer.alloc(SIZE, 0xff)) } }),
      undefined,
    ],
    'the iat of the held token': [
      (at) => ({ ...REVOKED, iat: at - 10, exp: at - 1 }),
      'STATUS_LIST_REVOKED',
    ],
    'no iat': [() => ({ ...REVOKED, iat: undefined, exp: 1 }), 'STATUS_LIST_CONTEXT'],
    'an iat that is a string, earlier than the held one': [
      (at) => ({ ...REVOKED, iat: String(at - 20), exp: at + 200 }),
      'STATUS_LIST_CONTEXT',
    ],
    'no iss': [() => ({ ...REVOKED, iss: undefined }), 'STATUS_LIST_CONTEXT'],
    'a sub that is not a string': [() => ({ ...REVOKED, sub: 1 }), 'STATUS_LIST_CONTEXT'],
  },
  unrelated = {
    'an iat one second before the held one': [
      (at) => ({ ...REVOKED, iat: at - 11, exp: at - 1 }),
      'STATUS_LIST_REVOKED',
    ],
    'the sub of another list': [() => ({ ...REVOKED, sub: LIST(2) }), 'STATUS_LIST_CONTEXT'],
    'the iss of another list': [() => ({ ...REVOKED, iss: LIST(2) }), 'STATUS_LIST_CONTEXT'],
  };

for (const transport of TRANSPORTS) {
  test(`${transport}: a token that no cache may hold removes the held one`, async (t) => {
    const s = setup(t, transport);
    for (const [name, [change, expected]] of Object.entries(refused)) {
      assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
      assert.equal(await s.held(s.other), 'PRESENTED');
      s.forward(10);
      const outcome = await s.refresh(s.issued, s.token(change(c.now())));
      if (expected) assert.equal(outcome, expected, name);
      else assert.notEqual(outcome, 'PRESENTED', name);
      assert.equal(await s.held(s.issued), 'STATUS_LIST_MISSING', name);
      assert.equal(await s.held(s.other), 'STATUS_LIST_MISSING', name);
      assert.equal(await s.use(s.other, s.token(REVOKED)), 'STATUS_LIST_REVOKED', name);
      s.forward(1);
    }
  });

  test(`${transport}: a token that says nothing newer about the list leaves the held one`, async (t) => {
    const s = setup(t, transport),
      foreign = issuerIdentity();
    assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
    s.forward(10);
    const at = c.now();
    for (const [name, [change, expected]] of Object.entries(unrelated)) {
      assert.equal(await s.refresh(s.issued, s.token(change(at))), expected, name);
      assert.equal(await s.held(s.issued), 'PRESENTED', name);
    }
    for (const answer of [
      statusToken({ ...s.identity, privateKey: foreign.privateKey }, REVOKED),
      'a.b.c',
      undefined,
    ]) {
      assert.notEqual(await s.refresh(s.issued, answer), 'PRESENTED');
      assert.equal(await s.held(s.issued), 'PRESENTED');
    }
  });
}

test('OpenID4VP: a token with the certificate of another issuer leaves the held one', async (t) => {
  const s = setup(t);
  assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
  s.forward(10);
  const { certificate } = issuerIdentity();
  assert.notEqual(await s.refresh(s.issued, s.token({ ...REVOKED, certificate })), 'PRESENTED');
  assert.equal(await s.held(s.issued), 'PRESENTED');
});

// Requests that overlap. Only the retrieval is asynchronous, so another use can run between the
// start of a request and its answer and nowhere else.
for (const [name, first] of [
  ['nothing held', false],
  ['a token held', true],
])
  test(`a request that began before a removal does not bring its token back, ${name}`, async (t) => {
    const s = setup(t);
    if (first) assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
    s.forward(10);
    const slow = await s.begin(s.other),
      before = s.token();
    s.forward(1);
    assert.equal(await s.refresh(s.issued, s.token({ ...REVOKED, ttl: 0 })), 'STATUS_LIST_TTL');
    // The result of the slow request is unchanged. Only its token is not held.
    assert.equal(await slow(before), 'PRESENTED');
    assert.equal(await s.held(s.other), 'STATUS_LIST_MISSING');
  });

test('a held token that no longer verifies is removed for the requests under way as well', async (t) => {
  const s = setup(t);
  assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
  const slow = await s.begin(s.other),
    [entry] = s.cache.entries.values();
  entry.token = entry.token.slice(0, -8) + 'AAAAAAAA';
  assert.notEqual(await s.held(s.issued), 'PRESENTED');
  assert.equal(await slow(s.token()), 'PRESENTED');
  assert.equal(await s.held(s.other), 'STATUS_LIST_MISSING');
});

test('a slow older token does not replace the revocation that was held after a removal', async (t) => {
  const s = setup(t);
  assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
  s.forward(10);
  const slow = await s.begin(s.other),
    before = s.token();
  s.forward(1);
  await s.refresh(s.issued, s.token({ ...REVOKED, ttl: 0 }));
  assert.equal(await s.use(s.issued, s.token(REVOKED)), 'STATUS_LIST_REVOKED');
  assert.equal(await slow(before), 'PRESENTED');
  assert.equal(await s.held(s.other), 'STATUS_LIST_REVOKED');
});

test('of two tokens requested together the newer one is held, in either order', async (t) => {
  for (const newerFirst of [true, false]) {
    const s = setup(t);
    const one = await s.begin(s.issued),
      two = await s.begin(s.other),
      older = s.token();
    s.forward(5);
    const newer = s.token(REVOKED);
    if (newerFirst) {
      assert.equal(await one(newer), 'STATUS_LIST_REVOKED');
      assert.equal(await two(older), 'PRESENTED');
    } else {
      assert.equal(await two(older), 'PRESENTED');
      assert.equal(await one(newer), 'STATUS_LIST_REVOKED');
    }
    assert.equal(await s.held(s.other), 'STATUS_LIST_REVOKED');
    t.mock.timers.reset();
  }
});

test('a removal on another list does not keep a revocation out', async (t) => {
  const s = setup(t);
  assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
  s.forward(10);
  const slow = await s.begin(s.issued);
  await s.removeOnSecondList();
  assert.equal(await slow(s.token(REVOKED)), 'STATUS_LIST_REVOKED');
  assert.equal(await s.held(s.issued), 'STATUS_LIST_REVOKED');
  assert.equal(await s.held(s.other), 'STATUS_LIST_REVOKED');
});

test('an older copy held after a removal does not keep a revocation out', async (t) => {
  const s = setup(t),
    older = s.token();
  s.forward(10);
  const slow = await s.begin(s.issued);
  await s.refresh(s.issued, s.token({ ...REVOKED, ttl: 0 }));
  assert.equal(await s.use(s.other, older), 'PRESENTED');
  assert.equal(await s.held(s.other), 'PRESENTED');
  assert.equal(await slow(s.token(REVOKED)), 'STATUS_LIST_REVOKED');
  assert.equal(await s.held(s.other), 'STATUS_LIST_REVOKED');
});

test('after a removal on another list a token that no cache may hold still removes', async (t) => {
  const s = setup(t);
  assert.equal(await s.refresh(s.issued, s.token()), 'PRESENTED');
  s.forward(10);
  const slow = await s.begin(s.issued);
  await s.removeOnSecondList();
  assert.equal(await slow(s.token({ ...REVOKED, ttl: 0 })), 'STATUS_LIST_TTL');
  assert.equal(await s.held(s.other), 'STATUS_LIST_MISSING');
});

test('after a removal on another list a token of the same second is compared', async (t) => {
  const s = setup(t),
    held = s.token();
  assert.equal(await s.refresh(s.issued, held), 'PRESENTED');
  // The same token again.
  let slow = await s.begin(s.issued);
  await s.removeOnSecondList();
  assert.equal(await slow(held), 'PRESENTED');
  assert.equal(await s.held(s.other), 'PRESENTED');
  // Another token with the same iat: which of the two is newer is not known.
  slow = await s.begin(s.issued);
  await s.removeOnSecondList();
  assert.equal(await slow(s.token({ revoked: [4] })), 'PRESENTED');
  assert.equal(await s.held(s.other), 'STATUS_LIST_MISSING');
});

test('after a removal on another list an older token does not replace the held one', async (t) => {
  const s = setup(t),
    older = s.token();
  s.forward(5);
  assert.equal(await s.refresh(s.issued, s.token({ revoked: [4] })), 'PRESENTED');
  const slow = await s.begin(s.issued);
  await s.removeOnSecondList();
  assert.equal(await slow(older), 'PRESENTED');
  assert.equal(await s.held(s.other), 'STATUS_LIST_REVOKED');
});

test('wallet: a token that no cache may hold removes the held one', async (t) => {
  const forward = clock(t);
  let handler, answer;
  const server = createServer((req, res) => {
    if (!req.url.startsWith('/status/')) return handler(req, res);
    res.writeHead(answer === undefined ? 503 : 200, {
      'content-type': 'application/statuslist+jwt',
    });
    res.end(answer);
  });
  await listenLoopback(server);
  const url = 'http://127.0.0.1:' + server.address().port,
    f = openIDIssuerFixture({ issuer: url });
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    f.journal.close();
  });
  handler = createProtocolHandler({ issuer: f.issuer });
  const uri = url + '/status/1',
    foreign = issuerIdentity(),
    wallet = new OpenIDWallet({
      issuer: url,
      clientID: 'https://wallet.example',
      clientKey: f.wallet.client.privateKey,
      dpopKey: f.wallet.dpop.privateKey,
      holderKey: c.generate('ml-dsa-65').privateKey,
      issuerCertificate: f.identity.certificate,
      issuerRoots: f.identity.roots,
      mdocCertificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
      allowLoopback: true,
    }),
    token = (options) => statusToken(f.identity, { uri, ...options }),
    // The index of a new credential is random, so a list revokes all of them or none.
    receive = (next, refreshStatus = false) => {
      answer = next;
      return wallet
        .preAuthorized(
          f.issuer.offer({
            configurationID: CONFIG_ID,
            claims: { qualification: 'SYNTHETIC' },
            subjectID: 'synthetic-subject',
            preAuthorized: true,
          }),
          { configurationID: CONFIG_ID, refreshStatus },
        )
        .then(
          ({ credential }) =>
            verifySDJWT(credential, f.identity.publicKey).claims.status.status_list.uri,
          (error) => error.code ?? error.message,
        );
    };
  f.issuer.status.size = SIZE;
  for (const [change, expected] of [
    [() => ({ revoked: 'all', ttl: 0 }), 'STATUS_LIST_TTL'],
    [(at) => ({ revoked: 'all', iat: at - 5, exp: at - 1 }), 'STATUS_LIST_REVOKED'],
    [(at) => ({ revoked: 'all', iat: at + 3 }), 'STATUS_LIST_NOT_YET_KNOWN'],
    [() => ({ status_list: { bits: 2, lst: 'eA' } }), 'STATUS_LIST_CONTEXT'],
  ]) {
    assert.equal(await receive(token(), true), uri);
    forward(10);
    assert.equal(await receive(undefined), uri);
    assert.equal(await receive(token(change(c.now())), true), expected);
    assert.equal(await receive(undefined), 'STATUS_LIST_MISSING');
  }
  assert.equal(await receive(token(), true), uri);
  for (const refusedToken of [
    token({ revoked: 'all', sub: url + '/status/2' }),
    statusToken({ ...f.identity, privateKey: foreign.privateKey }, { uri, revoked: 'all' }),
  ]) {
    assert.notEqual(await receive(refusedToken, true), uri);
    assert.equal(await receive(undefined), uri);
  }
});
