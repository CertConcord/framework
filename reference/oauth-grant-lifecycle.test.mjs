import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { Readable } from 'node:stream';
import { X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as j from './jose.mjs';
import { Journal } from './state.mjs';
import { CredentialIssuer, PresentationVerifier, CONFIG_ID } from './openid.mjs';
import { createProtocolHandler, requestParameters } from './http.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { PersonalMdocCA } from './signer-mdoc.mjs';
import { CredentialLog } from './credential-log.mjs';

// OpenID4VCI and OAuth code, token and retention lifecycle (Labs A10, A18, F14, M20, the client
// authentication method binding and research screens ae, ag, am, aq and as).
const issuerURL = 'https://issuer.example',
  clientID = 'https://wallet.example',
  redirectURI = 'https://wallet.example/cb',
  subjectID = 'subject-1',
  PRE_AUTH = 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
  T0 = 1_900_000_000;
// The journal key of a bearer code, computed independently of openid.mjs.
const grantKey = (value) => c.b64u(c.sha256(Buffer.from(value)));

function chain() {
  const rootKey = c.generate('ml-dsa-65'),
    leafKey = c.generate('ml-dsa-65'),
    rootName = p.name('Synthetic lifecycle root'),
    root = p.issueCertificate(
      { publicKey: rootKey.publicKey, issuer: rootName, subject: rootName, serial: 1, ca: true },
      rootKey.privateKey,
    ),
    leaf = p.issueCertificate(
      {
        publicKey: leafKey.publicKey,
        issuer: rootName,
        subject: p.name('Synthetic lifecycle leaf'),
        serial: 2,
      },
      rootKey.privateKey,
    );
  return { root, leaf, leafKey };
}

function fixture(t, { issuer: url = issuerURL, clients = [], ...options } = {}) {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  const journal = new Journal(),
    key = () => c.generate('ml-dsa-65'),
    issuerChain = chain(),
    wallet = chain(),
    client = key(),
    dpop = key(),
    holder = key(),
    state = { refreshAllowed: true };
  t.after(() => journal.close());
  const issuer = new CredentialIssuer({
    issuer: url,
    journal,
    privateKey: issuerChain.leafKey.privateKey,
    certificate: issuerChain.leaf,
    clients: new Map([
      [clientID, { publicKey: client.publicKey, redirectURIs: [redirectURI] }],
      ...clients,
    ]),
    authorizeRefresh: () => state.refreshAllowed,
    walletRoots: [new X509Certificate(wallet.root)],
    ...options,
  });
  const clientAuth = () => ({
    client_id: clientID,
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: j.signJWS(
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
  });
  const proof = (path, accessToken) =>
    j.dpopProof(dpop.privateKey, { method: 'POST', url: url + path, accessToken });
  const offer = (o = {}) =>
    issuer.offer({ configurationID: CONFIG_ID, claims: { qualification: 'L1' }, subjectID, ...o });
  const authorizationCode = () => {
    const issuerState = offer().grants.authorization_code.issuer_state,
      verifier = c.b64u(c.random(48)),
      par = issuer.par({
        ...clientAuth(),
        response_type: 'code',
        scope: CONFIG_ID,
        code_challenge: c.b64u(c.sha256(Buffer.from(verifier))),
        code_challenge_method: 'S256',
        redirect_uri: redirectURI,
        state: c.b64u(c.random()),
        issuer_state: issuerState,
      }),
      code = issuer.authorize(
        { request_uri: par.request_uri, client_id: clientID },
        { approved: true, subjectID },
      ).code;
    return { code, verifier, issuerState };
  };
  const redeem = ({ code, verifier }) =>
    issuer.token(
      {
        ...clientAuth(),
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectURI,
        code_verifier: verifier,
      },
      { dpop: proof('/token') },
    );
  const preAuthorized = (code, txCode) =>
    issuer.token(
      {
        ...clientAuth(),
        grant_type: PRE_AUTH,
        'pre-authorized_code': code,
        ...(txCode ? { tx_code: txCode } : {}),
      },
      { dpop: proof('/token') },
    );
  const refresh = (refreshToken) =>
    issuer.token(
      { ...clientAuth(), grant_type: 'refresh_token', refresh_token: refreshToken },
      { dpop: proof('/token') },
    );
  const credential = (accessToken, options, scheme = 'DPoP ') =>
    issuer.credential(
      {
        credential_configuration_id: CONFIG_ID,
        proofs: {
          jwt: [
            j.signJWS(
              { iss: clientID, aud: url, iat: c.now(), nonce: issuer.nonce().c_nonce },
              holder.privateKey,
              { typ: 'openid4vci-proof+jwt', jwk: j.publicJWK(holder.publicKey) },
            ),
          ],
        },
      },
      { authorization: scheme + accessToken, dpop: proof('/credential', accessToken) },
      options,
    );
  const deferred = (accessToken, transactionID) =>
    issuer.deferred(
      { transaction_id: transactionID },
      { authorization: 'DPoP ' + accessToken, dpop: proof('/deferred', accessToken) },
    );
  const advance = (seconds) => t.mock.timers.tick(seconds * 1000);
  return {
    journal,
    issuer,
    issuerChain,
    wallet,
    state,
    clientAuth,
    offer,
    authorizationCode,
    redeem,
    preAuthorized,
    refresh,
    credential,
    deferred,
    holder,
    advance,
    proof,
  };
}

test('A18: a replayed authorization code revokes the tokens issued from it', (t) => {
  const f = fixture(t),
    grant = f.authorizationCode(),
    first = f.redeem(grant);
  assert.throws(() => f.redeem(grant), { code: 'invalid_grant' });
  assert.throws(() => f.credential(first.access_token), { code: 'invalid_token' });
  assert.throws(() => f.refresh(first.refresh_token), { code: 'invalid_grant' });
  // Control: an unreplayed code still issues.
  assert.equal(f.credential(f.redeem(f.authorizationCode()).access_token).credentials.length, 1);
});

test('aq: a remembered credential result is returned only while its authorization holds', async (t) => {
  await t.test('callback returns false', (st) => {
    const allowed = { value: true },
      f = fixture(st, { authorizeCredential: () => allowed.value }),
      first = f.redeem(f.authorizationCode()),
      issued = JSON.stringify(f.credential(first.access_token));
    // Control: an identical retry returns the stored result.
    assert.equal(JSON.stringify(f.credential(first.access_token)), issued);
    allowed.value = false;
    assert.throws(() => f.credential(first.access_token), { code: 'credential_request_denied' });
    allowed.value = true;
    assert.equal(JSON.stringify(f.credential(first.access_token)), issued);
  });
  await t.test('callback throws', (st) => {
    const allowed = { value: true },
      f = fixture(st, {
        authorizeCredential: () => {
          c.requireThat(allowed.value, 'CREDENTIAL_DEVICE_BINDING');
          return true;
        },
      }),
      first = f.redeem(f.authorizationCode());
    f.credential(first.access_token);
    allowed.value = false;
    assert.throws(() => f.credential(first.access_token), { code: 'CREDENTIAL_DEVICE_BINDING' });
  });
});

test('a deferral keeps the token of a request with another spelling of the scheme', (t) => {
  const f = fixture(t),
    token = f.redeem(f.authorizationCode()).access_token,
    ack = f.credential(token, { defer: true }, 'dpop   ');
  assert.equal(typeof f.journal.get('access', grantKey(token)).value.deferredExpiresAt, 'number');
  assert.equal(f.deferred(token, ack.transaction_id).credentials.length, 1);
});

test('deferred collection keeps its DPoP token past ordinary expiry and retention', (t) => {
  const f = fixture(t),
    grant = f.redeem(f.authorizationCode()),
    token = grant.access_token,
    tokenID = grantKey(token);
  f.advance(grant.expires_in - 1);
  const ack = f.credential(token, { defer: true });
  assert.equal(f.credential(token, { defer: true }).transaction_id, ack.transaction_id);
  assert.throws(() => f.refresh(grant.refresh_token), { code: 'invalid_grant' });
  f.advance(1);
  assert.throws(() => f.credential(token, { defer: true }), { code: 'invalid_token' });
  f.issuer.purge();
  assert.ok(f.journal.get('access', tokenID));
  assert.throws(() => f.issuer.deferred({ transaction_id: ack.transaction_id }, {
    authorization: 'DPoP ' + token,
    dpop: j.dpopProof(f.holder.privateKey, {
      method: 'POST', url: issuerURL + '/deferred', accessToken: token,
    }),
  }), /DPOP/);
  const { credentials, notification_id } = f.deferred(token, ack.transaction_id),
    acknowledge = () => f.issuer.notification({ notification_id, event: 'credential_accepted' }, {
      authorization: 'DPoP ' + token, dpop: f.proof('/notification', token),
    });
  assert.equal(credentials.length, 1);
  assert.throws(() => f.issuer.notification({}, {
    authorization: 'DPoP ' + token, dpop: f.proof('/notification', token),
  }), { code: 'invalid_notification_id' });
  assert.deepEqual(acknowledge(), {});
  assert.equal(f.journal.get('notifications', notification_id).value.received, true);
  assert.throws(() => f.credential(token, { defer: true }), { code: 'invalid_token' });
  f.advance(299);
  assert.throws(acknowledge, { code: 'invalid_token' });
  assert.throws(() => f.deferred(token, ack.transaction_id), { code: 'invalid_token' });
  f.issuer.purge();
  assert.equal(f.journal.get('access', tokenID), undefined);
});

test('a wallet collects and acknowledges a deferred credential after its token expired', async (t) => {
  const f = fixture(t),
    grant = f.redeem(f.authorizationCode()),
    token = grant.access_token;
  f.advance(grant.expires_in - 1);
  const ack = f.credential(token, { defer: true });
  f.advance(1);
  const wallet = new OpenIDWallet({
      issuer: issuerURL, clientID, clientKey: c.generate('ml-dsa-65').privateKey,
      holderKey: f.holder.privateKey, issuerCertificate: f.issuerChain.leaf,
      issuerRoots: [new X509Certificate(f.issuerChain.root)],
    }),
    sent = [];
  wallet.metadata = {};
  wallet.issuerPublicKey = f.issuerChain.leafKey.publicKey;
  t.mock.method(globalThis, 'fetch', async () => new Response(f.issuer.status.token()));
  wallet.post = async (path, parameters, { accessToken }) => {
    sent.push(path);
    return f.issuer[path.slice(1)](parameters, {
      authorization: 'DPoP ' + accessToken, dpop: f.proof(path, accessToken),
    });
  };
  const received = await wallet.receive({
    accessToken: token, transactionID: ack.transaction_id, configurationID: CONFIG_ID,
  });
  assert.deepEqual(sent, ['/deferred', '/notification']);
  assert.equal(received.credential.split('~').length > 1, true);
});

test('aq: a deferred credential is delivered only while its authorization holds', async (t) => {
  const setup = (st, authorizeCredential) => {
    const f = fixture(st, { authorizeCredential }),
      token = f.redeem(f.authorizationCode()).access_token,
      ack = f.credential(token, { defer: true });
    return { f, token, id: ack.transaction_id };
  };
  await t.test('the row keeps the holder keys', (st) => {
    const { f, id } = setup(st, () => true),
      holders = f.journal.get('deferred', id).value.holders;
    assert.deepEqual(
      holders.map((jwk) => j.thumbprint(jwk)),
      [j.thumbprint(j.publicJWK(f.holder.publicKey))],
    );
  });
  await t.test('callback returns false', (st) => {
    const allowed = { value: true },
      { f, token, id } = setup(st, () => allowed.value);
    allowed.value = false;
    assert.throws(() => f.deferred(token, id), { code: 'credential_request_denied' });
    // The refusal does not consume the transaction.
    allowed.value = true;
    assert.equal(f.deferred(token, id).credentials.length, 1);
  });
  await t.test('callback throws', (st) => {
    const allowed = { value: true },
      { f, token, id } = setup(st, () => {
        c.requireThat(allowed.value, 'CREDENTIAL_DEVICE_BINDING');
        return true;
      });
    allowed.value = false;
    assert.throws(() => f.deferred(token, id), { code: 'CREDENTIAL_DEVICE_BINDING' });
  });
  await t.test('a row without holder keys from an earlier release is refused', (st) => {
    const { f, token, id } = setup(st, () => true),
      row = f.journal.get('deferred', id),
      { holders, ...earlier } = row.value;
    assert.ok(holders);
    f.journal.put('deferred', id, earlier, row.revision);
    assert.throws(() => f.deferred(token, id), { code: 'DEFERRED_TRANSACTION_FORMAT' });
  });
});

test('F14: a refresh token ends with the offer, at issuance and with the subject binding', async (t) => {
  await t.test('offer expiry', (st) => {
    const f = fixture(st),
      code = f.offer({ preAuthorized: true }).grants[PRE_AUTH]['pre-authorized_code'],
      first = f.preAuthorized(code);
    f.advance(299);
    const second = f.refresh(first.refresh_token);
    f.advance(2);
    assert.throws(() => f.refresh(second.refresh_token), { code: 'invalid_grant' });
  });
  await t.test('after issuance', (st) => {
    const f = fixture(st),
      first = f.redeem(f.authorizationCode());
    f.credential(first.access_token);
    assert.throws(() => f.refresh(first.refresh_token), { code: 'invalid_grant' });
  });
  await t.test('after the binding is revoked', (st) => {
    const f = fixture(st),
      first = f.redeem(f.authorizationCode());
    f.state.refreshAllowed = false;
    assert.throws(() => f.refresh(first.refresh_token), { code: 'invalid_grant' });
    f.state.refreshAllowed = true;
    assert.ok(f.refresh(first.refresh_token).access_token);
  });
});

test('ae: codes are stored under a hash and the tx_code hash is salted per offer', (t) => {
  const f = fixture(t),
    a = f.offer({ preAuthorized: true, txCode: '123456' }).grants[PRE_AUTH]['pre-authorized_code'],
    b = f.offer({ preAuthorized: true, txCode: '123456' }).grants[PRE_AUTH]['pre-authorized_code'];
  assert.equal(f.journal.get('offers', a), undefined);
  const rowA = f.journal.get('offers', grantKey(a)).value,
    rowB = f.journal.get('offers', grantKey(b)).value;
  assert.notDeepEqual(rowA.txCodeHash, rowB.txCodeHash);
  assert.notDeepEqual(rowA.txCodeHash, c.sha256(Buffer.from('123456')));
  assert.throws(() => f.preAuthorized(a, '654321'), { code: 'invalid_grant' });
  assert.ok(f.preAuthorized(a, '123456').access_token);
  const grant = f.authorizationCode();
  assert.equal(f.journal.get('offers', grant.issuerState), undefined);
  assert.equal(f.journal.get('codes', grant.code), undefined);
  assert.ok(f.journal.get('codes', grantKey(grant.code)));
  assert.ok(f.redeem(grant).access_token);
});

test('A10: an authorization request without issuer_state is refused at PAR', (t) => {
  const f = fixture(t),
    verifier = c.b64u(c.random(48));
  assert.throws(
    () =>
      f.issuer.par({
        ...f.clientAuth(),
        response_type: 'code',
        scope: CONFIG_ID,
        code_challenge: c.b64u(c.sha256(Buffer.from(verifier))),
        code_challenge_method: 'S256',
        redirect_uri: redirectURI,
        state: c.b64u(c.random()),
      }),
    { code: 'invalid_request' },
  );
});

test('deferred and notification requests without an identifier are refused with a code', (t) => {
  const f = fixture(t),
    access = f.redeem(f.authorizationCode()).access_token,
    headers = (path) => ({ authorization: 'DPoP ' + access, dpop: f.proof(path, access) });
  assert.throws(() => f.issuer.deferred({}, headers('/deferred')), {
    code: 'invalid_transaction_id',
  });
  assert.throws(
    () => f.issuer.notification({ event: 'credential_accepted' }, headers('/notification')),
    {
      code: 'invalid_notification_id',
    },
  );
});

test('metadata lists every DPoP algorithm the token endpoint verifies', (t) => {
  const f = fixture(t);
  assert.deepEqual(f.issuer.authorizationMetadata().dpop_signing_alg_values_supported, [
    'ES256',
    'Ed25519',
    'ML-DSA-65',
    'ML-DSA-87',
  ]);
});

test('client registration fixes the token endpoint authentication method', (t) => {
  const attested = 'https://attested.example',
    popKey = c.generate('ml-dsa-65'),
    f = fixture(t, {
      clients: [
        [attested, { tokenEndpointAuthMethod: 'attest_jwt_client_auth', redirectURIs: [] }],
      ],
    }),
    wallet = f.wallet;
  const attestation = (sub) => ({
    'oauth-client-attestation': j.signJWS(
      {
        iss: 'https://wallet-provider.example',
        sub,
        iat: c.now(),
        exp: c.now() + 300,
        cnf: { jwk: j.publicJWK(popKey.publicKey) },
      },
      wallet.leafKey.privateKey,
      { typ: 'oauth-client-attestation+jwt', x5c: [wallet.leaf.toString('base64')] },
    ),
    'oauth-client-attestation-pop': j.signJWS(
      { iss: sub, aud: issuerURL, jti: c.b64u(c.random()), iat: c.now(), exp: c.now() + 60 },
      popKey.privateKey,
      { typ: 'oauth-client-attestation-pop+jwt' },
    ),
  });
  const authenticate = (params, headers) => f.issuer.authenticate(params, headers);
  // Labs P1: an attestation naming a private_key_jwt client does not authenticate it.
  assert.throws(() => authenticate({ client_id: clientID }, attestation(clientID)), {
    code: 'invalid_client',
  });
  // Labs P2: a request presenting two methods is refused, whichever would verify.
  assert.throws(() => authenticate(f.clientAuth(), attestation(clientID)), {
    code: 'invalid_client',
  });
  assert.throws(
    () =>
      authenticate(
        {
          client_id: attested,
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: 'garbage',
        },
        attestation(attested),
      ),
    { code: 'invalid_client' },
  );
  // Controls: each registered method still authenticates its own client.
  assert.equal(authenticate({ client_id: attested }, attestation(attested)).redirectURIs.length, 0);
  assert.equal(authenticate(f.clientAuth(), {}).redirectURIs[0], redirectURI);
  assert.throws(() => authenticate({ client_id: attested }, {}), { code: 'invalid_client' });
});

function call(handler, { method = 'POST', path, type, body }) {
  const req = Readable.from(body === undefined ? [] : [Buffer.from(body)]);
  Object.assign(req, { method, url: path, headers: type ? { 'content-type': type } : {} });
  return new Promise((resolve) => {
    let status;
    handler(req, {
      writeHead: (s) => {
        status = s;
      },
      end: (bytes) => resolve({ status, body: bytes ? JSON.parse(bytes.toString('utf8')) : {} }),
    });
  });
}

test('authorization rejects repeated query parameters before approval', async (t) => {
  const f = fixture(t),
    issuerState = f.offer().grants.authorization_code.issuer_state,
    par = f.issuer.par({
      ...f.clientAuth(),
      response_type: 'code',
      scope: CONFIG_ID,
      code_challenge: c.b64u(c.sha256(Buffer.from(c.random()))),
      code_challenge_method: 'S256',
      redirect_uri: redirectURI,
      state: c.b64u(c.random()),
      issuer_state: issuerState,
    }),
    query = new URLSearchParams({ request_uri: par.request_uri, client_id: clientID });
  let approvals = 0;
  const handler = createProtocolHandler({
    issuer: f.issuer,
    approveAuthorization: () => {
      approvals++;
      return { approved: true, subjectID };
    },
  });
  assert.deepEqual(await call(handler, {
    method: 'GET', path: '/authorize?client%5fid=unexpected&' + query,
  }), { status: 400, body: { error: 'HTTP_DUPLICATE_PARAMETER' } });
  assert.deepEqual(await call(handler, {
    method: 'GET', path: '/authorize?' + query + '&note=%FF',
  }), { status: 400, body: { error: 'HTTP_FORM_ENCODING' } });
  assert.equal(approvals, 0);
  assert.equal((await call(handler, { method: 'GET', path: '/authorize?' + query })).status, 302);
  assert.equal(approvals, 1);
});

test('as: the token and PAR endpoints take form encoding only', async (t) => {
  const f = fixture(t),
    handler = createProtocolHandler({ issuer: f.issuer }),
    issuerState = f.offer().grants.authorization_code.issuer_state,
    par = () => ({
      ...f.clientAuth(),
      response_type: 'code',
      scope: CONFIG_ID,
      code_challenge: c.b64u(c.sha256(Buffer.from(c.b64u(c.random(48))))),
      code_challenge_method: 'S256',
      redirect_uri: redirectURI,
      state: c.b64u(c.random()),
      issuer_state: issuerState,
    });
  for (const path of ['/par', '/token'])
    assert.deepEqual(
      await call(handler, { path, type: 'application/json', body: JSON.stringify(par()) }),
      { status: 400, body: { error: 'HTTP_MEDIA_TYPE' } },
    );
  // Media types compare case-insensitively and ignore surrounding whitespace.
  const accepted = await call(handler, {
    path: '/par',
    type: ' Application/X-WWW-Form-Urlencoded ; charset=UTF-8',
    body: new URLSearchParams(par()).toString(),
  });
  assert.equal(accepted.status, 201);
  assert.match(accepted.body.request_uri, /^urn:ietf:params:oauth:request_uri:/);
  // Other endpoints keep JSON.
  const credential = await call(handler, {
    path: '/credential',
    type: 'application/json',
    body: '{}',
  });
  assert.equal(credential.status, 400);
  assert.notEqual(credential.body.error, 'HTTP_MEDIA_TYPE');
});

test('am: retention deletes expired grants, tokens, replay records and nonces only', async (t) => {
  const f = fixture(t),
    namespaces = [
      'dpop',
      'client-assertion',
      'par',
      'codes',
      'access',
      'refresh',
      'offers',
      'credential-results',
      'notifications',
    ],
    rows = () => Object.fromEntries(namespaces.map((n) => [n, f.journal.list(n).length]));
  const grant = f.authorizationCode(),
    first = f.redeem(grant);
  f.credential(first.access_token);
  const pending = f.offer({ expiresIn: 3600 });
  const nonce = f.journal.issueNonce('oid4vci', 120);
  f.advance(120);
  // A nonce is valid only while now < expires.
  assert.throws(() => f.journal.consumeNonce('oid4vci', nonce), {
    code: 'NONCE_EXPIRED_OR_REPLAY',
  });
  const before = rows();
  f.advance(20);
  const early = f.issuer.purge();
  // The PAR request and the client assertions have expired; replay records outlive their
  // proofs, and the used code stays while the tokens issued from it live.
  assert.deepEqual(early.deleted, { 'client-assertion': 2, par: 1 });
  assert.equal(early.nonces, 2);
  assert.equal(rows().dpop, before.dpop);
  assert.equal(rows().codes, 1);
  // A replay at this point still revokes.
  assert.throws(() => f.redeem(grant), { code: 'invalid_grant' });
  f.advance(1000);
  const late = f.issuer.purge();
  assert.deepEqual(
    { ...rows(), offers: f.journal.list('offers').map((r) => r.id) },
    {
      dpop: 0,
      'client-assertion': 0,
      par: 0,
      codes: 0,
      access: 0,
      refresh: 0,
      offers: [grantKey(pending.grants.authorization_code.issuer_state)],
      'credential-results': 0,
      notifications: 0,
    },
  );
  assert.equal(late.deleted.offers, 1);
  // Bounded work per call.
  f.offer({ expiresIn: 1 });
  f.offer({ expiresIn: 1 });
  f.advance(1000);
  assert.deepEqual(f.issuer.purge({ limit: 1 }).deleted, { offers: 1 });
  assert.throws(() => f.issuer.purge({ limit: 0 }), { code: 'RETENTION_PARAMETERS' });
});

test('am: one retention limit covers journal rows and then nonces', (t) => {
  const f = fixture(t),
    nonces = () => {
      for (let i = 0; i < 3; i++) f.journal.issueNonce('oid4vci', -1);
    };
  f.offer({ expiresIn: 1 });
  f.advance(1000);
  nonces();
  assert.deepEqual(f.issuer.purge({ limit: 1 }), { deleted: { offers: 1 }, nonces: 0 });
  assert.deepEqual(f.issuer.purge({ limit: 2 }), { deleted: {}, nonces: 2 });
  assert.deepEqual(f.issuer.purge(), { deleted: {}, nonces: 1 });
  f.offer({ expiresIn: 1 });
  f.advance(1000);
  nonces();
  assert.deepEqual(f.issuer.purge({ limit: 3 }), { deleted: { offers: 1 }, nonces: 2 });
  assert.equal(f.journal.purgeNonces(), 1);
});

test('am, ag: an expired OpenID4VP row and its result are deleted', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  const journal = new Journal(),
    reader = chain();
  t.after(() => journal.close());
  const verifier = new PresentationVerifier({
    baseURL: 'https://verifier.example',
    journal,
    privateKey: reader.leafKey.privateKey,
    certificate: reader.leaf,
    issuerRegistry: new Map(),
    trustRoots: [new X509Certificate(reader.root)],
  });
  const request = verifier.request({ sessionID: 'session', format: 'dc+sd-jwt' });
  assert.deepEqual(verifier.purge().deleted, {});
  t.mock.timers.tick(120 * 1000);
  assert.deepEqual(verifier.purge().deleted, { vp: 1 });
  assert.equal(journal.get('vp', request.id), undefined);
});

test('M20: a wallet skips omitted optional metadata endpoints and classifies bad ones', async (t) => {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const url = 'http://127.0.0.1:' + server.address().port,
    f = fixture(t, { issuer: url });
  let change = (m) => m;
  f.issuer.metadata = (
    (metadata) => () =>
      change(metadata())
  )(f.issuer.metadata.bind(f.issuer));
  server.on('request', createProtocolHandler({ issuer: f.issuer }));
  const wallet = () =>
    new OpenIDWallet({
      issuer: url,
      clientID,
      clientKey: c.generate('ml-dsa-65').privateKey,
      holderKey: c.generate('ml-dsa-65').privateKey,
      issuerCertificate: f.issuerChain.leaf,
      issuerRoots: [new X509Certificate(f.issuerChain.root)],
      allowLoopback: true,
    });
  change = (m) => {
    delete m.notification_endpoint;
    delete m.deferred_credential_endpoint;
    return m;
  };
  const discovered = await wallet().discover();
  assert.equal(discovered.notification_endpoint, undefined);
  assert.equal(discovered.credential_endpoint, url + '/credential');
  for (const [field, value] of [
    ['notification_endpoint', 7],
    ['nonce_endpoint', 'not a url'],
    ['credential_endpoint', undefined],
  ]) {
    change = (m) => ({ ...m, [field]: value });
    await assert.rejects(wallet().discover(), { code: 'ISSUER_METADATA_ENDPOINT' });
  }
});

test('am: reservations get only what is left of the retention limit', (t) => {
  const f = fixture(t),
    log = { scheme: 'mldsa87-log', name: 'example.org/credentials', ...c.generate('ml-dsa-87') },
    ledger = new CredentialLog({ journal: f.journal, log, mirrors: [] });
  // PersonalMdocCA.purge on this issuer: it uses the journal and the credential log only.
  f.issuer.credentialLog = ledger;
  const purge = (options) => PersonalMdocCA.prototype.purge.call(f.issuer, options);
  for (const key of ['first', 'second'])
    ledger.append({ subject: key }, { reservation: { key, value: { expiresAt: 0 } } });
  const reservations = t.mock.method(ledger, 'purgeReservations');
  f.journal.issueNonce('oid4vci', -1);
  assert.deepEqual(purge({ limit: 1 }), { deleted: {}, nonces: 1, reservations: 0 });
  assert.equal(reservations.mock.callCount(), 0);
  f.journal.issueNonce('oid4vci', -1);
  assert.deepEqual(purge({ limit: 2 }), { deleted: {}, nonces: 1, reservations: 1 });
  assert.deepEqual(purge(), { deleted: {}, nonces: 0, reservations: 1 });
});

test('am: a credential-log reservation is released after delivery', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await runFoundationDemo({
    activationMode: 'HUMAN_WEBAUTHN',
    onComplete: async (r) => {
      const ns = 'credential-reservation:' + r.issuer.credentialLog.log.name,
        logJournal = r.issuer.credentialLog.journal;
      const reserved = logJournal.list(ns);
      assert.ok(reserved.length > 0);
      for (const { id } of reserved) {
        const reservation = logJournal.get(ns, id).value;
        assert.ok(reservation.expiresAt > 0 && typeof reservation.offerID === 'string');
      }
      assert.equal(r.issuer.purge().reservations, reserved.length);
      assert.deepEqual(logJournal.list(ns), []);
    },
  });
});

test('the completion page of a presentation rejects a repeated response code', async (t) => {
  const f = fixture(t), completed = [];
  const handler = createProtocolHandler({
    issuer: f.issuer,
    verifier: { baseURL: 'https://verifier.example/vp', complete: (id, options) => completed.push([id, options]) },
    sessionForRequest: () => 'session',
  });
  const path = '/vp/complete/one?response_code=first';
  assert.deepEqual(await call(handler, { method: 'GET', path: path + '&response%5fcode=second' }),
    { status: 400, body: { error: 'HTTP_DUPLICATE_PARAMETER' } });
  assert.deepEqual(completed, []);
  assert.equal((await call(handler, { method: 'GET', path })).status, 200);
  assert.deepEqual(completed, [['one', { sessionID: 'session', responseCode: 'first' }]]);
});

test('repeated form parameters are refused after form decoding', async () => {
  const parse = (body) => requestParameters(Object.assign(Readable.from([Buffer.from(body)]), {
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  }));
  assert.deepEqual(await parse('client_id=synthetic'), { client_id: 'synthetic' });
  await assert.rejects(parse('client_id=synthetic&client%5fid=synthetic'),
    { code: 'HTTP_DUPLICATE_PARAMETER' });
});

test('the completion handler passes an explicit null for an omitted code', async (t) => {
  const f = fixture(t), observed = [];
  const handler = createProtocolHandler({
    issuer: f.issuer,
    verifier: { baseURL: 'https://verifier.example/vp', complete: (id, options) => observed.push([id, options]) },
    sessionForRequest: () => 'session',
  });
  const path = '/vp/complete/one';
  assert.equal((await call(handler, { method: 'GET', path: path + '?response_code=x' })).status, 200);
  assert.equal((await call(handler, { method: 'GET', path })).status, 200);
  assert.deepEqual(observed, [
    ['one', { sessionID: 'session', responseCode: 'x' }],
    ['one', { sessionID: 'session', responseCode: null }],
  ]);
});
