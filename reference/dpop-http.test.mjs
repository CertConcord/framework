import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { generate, now, random, b64u } from './core.mjs';
import { isDPoPProofError, isDPoPStorageError, requestsDPoPNonce } from './dpop.mjs';
import { createProtocolHandler } from './http.mjs';
import { decodeJWS, dpopProof, publicJWK, signJWS, thumbprint, verifyDPoP } from './jose.mjs';
import { CONFIG_ID, grantKey } from './openid.mjs';
import { openIDIssuerFixture } from './status-list-fixtures.mjs';
import { OpenIDWallet } from './wallet.mjs';

const issuerURL = 'https://issuer.example';
const token = 'synthetic-access-token';
const challenge = (error) => `DPoP error="${error}", algs="ES256 Ed25519 ML-DSA-65 ML-DSA-87"`;
const proof = (key, path, nonce) =>
  dpopProof(key, { method: 'POST', url: issuerURL + path, accessToken: token, nonce });

function fixture(t, enforceDPoPNonce = true) {
  const f = openIDIssuerFixture({ issuer: issuerURL, enforceDPoPNonce });
  t.after(() => f.journal.close());
  const key = f.wallet.dpop;
  f.journal.put('access', grantKey(token), {
    offerID: 'test-offer', clientID: 'test-client', jkt: thumbprint(publicJWK(key.publicKey)),
    expiresAt: now() + 100,
  });
  f.journal.put('offers', 'test-offer', {});
  f.journal.put('deferred', 'test-deferred', {
    clientID: 'test-client', offerID: 'test-offer', response: { credentials: [] },
    holders: [publicJWK(key.publicKey)], expiresAt: now() + 100, used: false,
  });
  const nonce = f.issuer.dpopNonce();
  const handler = createProtocolHandler({ issuer: f.issuer });
  const post = (path, headers = {}, params = {}) => new Promise((resolve, reject) => {
    const form = path === '/token';
    const req = Object.assign(Readable.from([Buffer.from(form ? new URLSearchParams(params).toString() :
      JSON.stringify({ transaction_id: 'test-deferred' }))]), {
      method: 'POST', url: path,
      headers: { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json', ...headers },
    });
    let status, fields;
    handler(req, {
      writeHead(code, headers) { status = code; fields = headers; },
      end(body) { resolve({ status, fields, body: /^[{[]/.test(body) ? JSON.parse(body) : body }); },
    }).catch(reject);
  });
  return { ...f, key, nonce, post };
}

test('DPoP HTTP challenges distinguish authorization and resource endpoints', async (t) => {
  const { key, nonce, post, journal } = fixture(t);
  const as = await post('/token');
  assert.equal(as.status, 400);
  assert.equal(as.body.error, 'use_dpop_nonce');
  assert.equal(as.fields['www-authenticate'], undefined);
  for (const path of ['/credential', '/deferred', '/notification']) {
    const rs = await post(path);
    assert.equal(rs.status, 401);
    assert.equal(rs.body.error, 'use_dpop_nonce');
    assert.equal(rs.fields['dpop-nonce'], nonce);
    assert.equal(rs.fields['www-authenticate'], challenge('use_dpop_nonce'));
  }
  const refused = await post('/deferred', {
    authorization: 'Bearer ' + token, dpop: proof(key.privateKey, '/deferred', nonce),
  });
  assert.equal(refused.status, 401);
  assert.equal(refused.fields['www-authenticate'], challenge('invalid_token'));
  const noProof = await post('/deferred', { authorization: 'Bearer ' + token });
  assert.equal(noProof.fields['www-authenticate'], challenge('invalid_token'));
  const stale = await post('/deferred', {
    authorization: 'DPoP ' + token, dpop: proof(key.privateKey, '/deferred', 'stale'),
  });
  assert.deepEqual([stale.status, stale.body.error, stale.fields['dpop-nonce']], [401, 'use_dpop_nonce', nonce]);
  assert.deepEqual(journal.list('dpop'), []);
  assert.equal(journal.get('deferred', 'test-deferred').value.used, false);
  const headers = {
    authorization: 'dpop  ' + token, dpop: proof(key.privateKey, '/deferred', nonce),
  };
  assert.equal((await post('/deferred', headers)).status, 200);
  const repeated = await post('/deferred', headers);
  assert.equal(repeated.status, 401);
  assert.equal(repeated.body.error, 'invalid_dpop_proof');
  assert.equal(journal.list('dpop').length, 1);
});

test('missing authorization keeps the bad request response without a nonce challenge', async (t) => {
  const { post, journal } = fixture(t, false);
  const refused = await post('/credential');
  assert.equal(refused.status, 400);
  assert.deepEqual(refused.body, { error: 'invalid_token' });
  assert.equal(refused.fields['www-authenticate'], undefined);
  const invalidToken = await post('/credential', { authorization: 'DPoP unknown-token' });
  assert.equal(invalidToken.status, 401);
  assert.deepEqual(invalidToken.body, refused.body);
  assert.equal(invalidToken.fields['www-authenticate'], challenge('invalid_token'));
  assert.deepEqual(journal.list('dpop'), []);
  assert.deepEqual(journal.list('credential-results'), []);
});

test('an invalid token-endpoint proof has an OAuth error and consumes no grant', async (t) => {
  const { issuer, wallet, key, nonce, post, journal } = fixture(t);
  const grant = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
  const offer = issuer.offer({
    configurationID: CONFIG_ID, claims: { name: 'Test' }, subjectID: 'test-subject', preAuthorized: true,
  });
  const code = offer.grants[grant]['pre-authorized_code'];
  const client = 'https://wallet.example';
  const request = () => ({
    grant_type: grant,
    'pre-authorized_code': code,
    client_id: client,
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: signJWS({ iss: client, sub: client, aud: issuerURL,
      iat: now(), exp: now() + 60, jti: b64u(random()) }, wallet.client.privateKey, { typ: 'JWT' }),
  });
  const wrong = proof(key.privateKey, '/deferred', nonce);
  const refused = await post('/token', { dpop: wrong }, request());
  assert.equal(refused.status, 400);
  assert.deepEqual(refused.body, { error: 'invalid_dpop_proof' });
  assert.deepEqual(journal.list('dpop'), []);
  assert.equal(journal.list('access').length, 1);
  assert.equal((await post('/token', { dpop: proof(key.privateKey, '/token', nonce) }, request())).status, 200);
});

test('a DPoP storage failure is a server error', async (t) => {
  const { post, journal, key, nonce } = fixture(t);
  t.mock.method(journal, 'put', (...args) => {
    if (args[0] === 'dpop') throw Error('storage_fault');
    throw Error('unexpected_write');
  });
  const result = await post('/deferred', {
    authorization: 'DPoP ' + token, dpop: proof(key.privateKey, '/deferred', nonce),
  });
  assert.equal(result.status, 500);
  assert.equal(result.fields['www-authenticate'], undefined);
  assert.deepEqual(journal.list('dpop'), []);
  assert.equal(journal.get('deferred', 'test-deferred').value.used, false);
});

test('a completed request is delivered when no further nonce can be stored', async (t) => {
  const { post, journal, key, nonce } = fixture(t);
  const used = () => journal.get('deferred', 'test-deferred').value.used;
  const get = journal.get.bind(journal);
  t.mock.method(journal, 'get', (...args) => {
    if (args[0] === 'dpop-nonce' && used()) throw Error('storage_fault');
    return get(...args);
  });
  const result = await post('/deferred', {
    authorization: 'DPoP ' + token, dpop: proof(key.privateKey, '/deferred', nonce),
  });
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { credentials: [] });
  assert.equal(result.fields['dpop-nonce'], undefined);
  assert.equal(used(), true);
  // A challenge without a nonce would be of no use.
  assert.equal((await post('/deferred')).status, 500);
});

test('an unavailable journal is a server error and a refused value is not', async (t) => {
  const { issuer, post, journal, key, nonce } = fixture(t);
  const headers = () => ({ authorization: 'DPoP ' + token, dpop: proof(key.privateKey, '/deferred', nonce) });
  const get = journal.get.bind(journal);
  for (const [namespace, code, status] of [
    ['access', undefined, 500], ['offers', undefined, 500], ['dpop', undefined, 500],
    ['deferred', 'JOURNAL_UNAVAILABLE', 500], ['deferred', 'JOURNAL_OUTCOME_UNKNOWN', 500],
    ['deferred', 'POSTGRES_57P01', 500], ['deferred', 'ERR_SQLITE_ERROR', 500],
    ['deferred', 'ERR_INVALID_STATE', 500], ['deferred', 'POSTGRES_22021', 400],
    ['dpop', 'POSTGRES_22021', 400], ['dpop', 'POSTGRES_54000', 400], ['dpop', 'POSTGRES_53300', 500],
  ]) {
    const mock = t.mock.method(journal, 'get', (...args) => {
      if (args[0] === namespace) throw Object.assign(Error('storage_fault'), code && { code });
      return get(...args);
    });
    assert.equal((await post('/deferred', headers())).status, status, namespace + ' ' + code);
    mock.mock.restore();
  }
  assert.deepEqual(journal.list('dpop'), []);
  t.mock.method(issuer, 'deferred', () => 'a.b.c.d.e');
  const encrypted = await post('/deferred', headers());
  assert.deepEqual([encrypted.fields['content-type'], encrypted.fields['dpop-nonce']], ['application/jwt', nonce]);
  issuer.deferred.mock.restore();
  let reads = 0;
  const second = t.mock.method(journal, 'get', (...args) => {
    if (args[0] === 'dpop-nonce' && ++reads === 2) throw Error('storage_fault');
    return get(...args);
  });
  const unanswered = await post('/deferred');
  assert.deepEqual([reads, unanswered.status, unanswered.body], [2, 500, { error: 'server_error' }]);
  second.mock.restore();
  const malformed = await post('/deferred', { ...headers(), dpop: 'a.b.c' });
  assert.equal(malformed.status, 401);
  assert.equal(malformed.body.error, 'invalid_dpop_proof');
});

test('processes that write the next nonce at the same time use the same one', (t) => {
  const { issuer, journal, nonce } = fixture(t);
  const { value, revision } = journal.get('dpop-nonce', issuerURL);
  journal.put('dpop-nonce', issuerURL, { ...value, expiresAt: now() }, revision);
  const put = journal.put.bind(journal);
  const mock = t.mock.method(journal, 'put', (...args) => {
    mock.mock.restore();
    put(args[0], args[1], { nonce: 'winner', expiresAt: now() + 100 }, args[3]);
    return put(...args);
  });
  assert.notEqual(nonce, 'winner');
  assert.equal(issuer.dpopNonce(), 'winner');
  put('dpop-nonce', issuerURL, { nonce, expiresAt: now() }, journal.get('dpop-nonce', issuerURL).revision);
  let writes = 0;
  t.mock.method(journal, 'put', () => { writes++; throw Object.assign(Error('x'), { code: 'CAS_CONFLICT' }); });
  assert.throws(() => issuer.dpopNonce(), (error) => error.code === 'CAS_CONFLICT' && isDPoPStorageError(error));
  assert.equal(writes, 2);
});

test('a DPoP challenge is read among other challenges', () => {
  for (const [field, expected] of [
    ['DPoP error=use_dpop_nonce', true], ['DPoP error="use\\_dpop_nonce"', true],
    ['DPoP realm=a, error="use_dpop_nonce", Basic realm=b', true],
    ['Basic realm=b, DPoP realm=a, error="use_dpop_nonce"', true],
    ['DPoP error=invalid_token, DPoP error=use_dpop_nonce', true],
    ['DPoP realm=a, DPoP error=use_dpop_nonce', true],
    ['DPoP realm=a, realm=b, DPoP error=use_dpop_nonce', true],
    ['', false], ['DPoP', false], ['DPoP error=invalid_token', false], ['Basic error=use_dpop_nonce', false],
    ['DPoP realm=a, Basic error=use_dpop_nonce', false], ['error=use_dpop_nonce', false],
    ['DPoP error=use_dpop_nonce, @', false], ['DPoP @, error=use_dpop_nonce', false],
    ['DPoP error=use_dpop_nonce, @, DPoP realm=a', false],
    ['DPoP error=use_dpop_nonce, error=use_dpop_nonce', false], ['DPoP error="use_dpop_nonce', false],
  ]) assert.equal(requestsDPoPNonce(field), expected, field);
});

test('the wallet sends the nonce of the nonce endpoint to the credential endpoint only', async (t) => {
  const key = generate().privateKey, sent = [];
  const wallet = new OpenIDWallet({ issuer: issuerURL, clientKey: key, dpopKey: key, holderKey: key });
  t.mock.method(globalThis, 'fetch', async (url, { headers }) => {
    const path = new URL(url).pathname;
    sent.push([path, JSON.parse(decodeJWS(headers.dpop).payload).nonce]);
    return Response.json({}, { headers: path === '/nonce' ? { 'dpop-nonce': 'RS' } : {} });
  });
  await wallet.post('/nonce', {});
  await wallet.post('/token', {});
  await wallet.post('/credential', {}, { accessToken: token });
  assert.deepEqual(sent, [['/nonce', undefined], ['/token', undefined], ['/credential', 'RS']]);
});

test('the wallet keeps the nonce of every response and accepts an empty acknowledgment', async (t) => {
  const key = generate().privateKey, sent = [];
  const wallet = new OpenIDWallet({ issuer: issuerURL, clientKey: key, dpopKey: key, holderKey: key });
  const answers = [];
  t.mock.method(globalThis, 'fetch', async (url, { headers }) => {
    sent.push(JSON.parse(decodeJWS(headers.dpop).payload).nonce);
    return answers.shift();
  });
  const challenge = (nonce) => new Response(null, { status: 401, headers: {
    'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': nonce } });
  const resource = (path) => wallet.post(path, {}, { accessToken: token });
  answers.push(challenge('n,1'), challenge('n2'));
  await assert.rejects(resource('/credential'), { message: 'use_dpop_nonce' });
  answers.push(new Response(null, { status: 204, headers: { 'dpop-nonce': 'n3' } }));
  assert.equal(await resource('/notification'), undefined);
  answers.push(Response.json({ error: 'invalid_request' }, { status: 400, headers: { 'dpop-nonce': 'n4' } }));
  await assert.rejects(resource('/credential'), { message: 'invalid_request' });
  answers.push(new Response(null, { status: 204 }));
  await assert.rejects(resource('/credential'), { message: 'JSON_VALUE' });
  assert.deepEqual(sent, [undefined, 'n,1', 'n2', 'n3', 'n4']);
  answers.push(Response.json({ error: 'use_dpop_nonce' }, { status: 403, headers: { 'dpop-nonce': 'n5' } }));
  const before = sent.length;
  await assert.rejects(resource('/credential'), { message: 'use_dpop_nonce' });
  assert.equal(sent.length, before + 1);
  answers.push(new Response(null, { status: 500 }));
  await assert.rejects(resource('/notification'), { message: 'JSON_VALUE' });
  answers.push(new Response('OK', { headers: { 'content-type': 'text/plain' } }));
  assert.equal(await resource('/notification'), undefined);
  answers.push(Response.json(null, { status: 400 }));
  await assert.rejects(resource('/credential'), { message: 'WALLET_HTTP' });
  answers.push(new Response('a.b.c', { headers: { 'content-type': 'Application/JWT ; a=b' } }));
  assert.equal(await resource('/credential'), 'a.b.c');
  // The authorization server names the nonce in a JSON error with status 400, a resource with 401.
  sent.length = 0;
  answers.push(Response.json({ error: 'use_dpop_nonce' }, { status: 400, headers: { 'dpop-nonce': 'as' } }),
    Response.json({}));
  await wallet.post('/token', {});
  assert.deepEqual(sent, [undefined, 'as']);
  // An answer without a new nonce is not repeated.
  answers.push(Response.json({ error: 'use_dpop_nonce' }, { status: 400 }));
  await assert.rejects(wallet.post('/token', {}), { message: 'use_dpop_nonce' });
  for (const [path, status] of [['/token', 401], ['/credential', 400]]) {
    answers.push(new Response(null, { status, headers: { 'www-authenticate': 'DPoP error=use_dpop_nonce', 'dpop-nonce': 'b' } }));
    await assert.rejects(wallet.post(path, {}, { accessToken: token }), { message: 'JSON_VALUE' });
  }
  assert.equal(sent.length, 5);
  wallet.issuer = 'https://other.example';
  answers.push(Response.json({}));
  await resource('/credential');
  assert.equal(sent.at(-1), undefined);
});

test('DPoP binds the normalized URI without decoding reserved separators', (t) => {
  const { key, journal } = fixture(t);
  const url = issuerURL + '/token/a';
  for (const [htu, good] of [
    ['HTTPS://ISSUER.EXAMPLE:443/d/../%74oken/a?ignored=1#fragment', true],
    ['https://issuer.example/token%2fa', false],
    ['https://issuer.example:444/token/a', false],
    ['https://other.example/token/a', false],
    ['https://user@issuer.example/token/a', false],
    ['https://issuer.example:x@issuer.example/token/a', false],
    ['https://issuer.example/token/%XX', false],
  ]) {
    const signed = signJWS({ htm: 'POST', htu, iat: now(), jti: b64u(random()) }, key.privateKey,
      { typ: 'dpop+jwt', jwk: publicJWK(key.publicKey) });
    const verify = () => verifyDPoP(signed, { method: 'POST', url, journal });
    const before = journal.list('dpop').length;
    if (good) assert.equal(verify(), thumbprint(publicJWK(key.publicKey)));
    else assert.throws(verify, { code: 'DPOP_BINDING' });
    assert.equal(journal.list('dpop').length, before + Number(good));
  }
  // Only the forms of RFC 3986 are compared: another spelling of an IPv4 address is another host.
  for (const [target, htu, good] of [
    ['https://127.0.0.1/a', 'https://127.0.0.1/a', true],
    ['https://127.0.0.1/a', 'https://127.1/a', false],
    ['https://[::1]/a', 'https://[0:0:0:0:0:0:0:1]/a', true],
    // A configured address can be written with other characters, a claim cannot.
    ['https://b\u00fccher.example/a', 'https://xn--bcher-kva.example/a', true],
    [new URL('https://b\u00fccher.example/a'), 'https://xn--bcher-kva.example/a', true],
    ['https://b\u00fccher.example/a', 'https://b\u00fccher.example/a', false],
  ]) {
    const signed = signJWS({ htm: 'POST', htu, iat: now(), jti: b64u(random()), nonce: 'first' },
      key.privateKey, { typ: 'dpop+jwt', jwk: publicJWK(key.publicKey) });
    const verify = (nonce) => verifyDPoP(signed, { method: 'POST', url: target, journal, nonce });
    assert.throws(() => verify('second'), { code: 'DPOP_BINDING' });
    if (good) assert.equal(verify('first'), thumbprint(publicJWK(key.publicKey)));
    else assert.throws(() => verify('first'), { code: 'DPOP_BINDING' });
  }
  const configured = dpopProof(key.privateKey, { method: 'POST', url: 'https://b\u00fccher.example/a' });
  assert.equal(JSON.parse(decodeJWS(configured).payload).htu, 'https://xn--bcher-kva.example/a');
  const outgoing = proof(key.privateKey, '/%74oken/a?ignored=1#fragment');
  assert.equal(JSON.parse(decodeJWS(outgoing).payload).htu, url);
  assert.throws(() => dpopProof(key.privateKey, { method: 'POST', url: 'https://issuer.example:x@issuer.example/a' }),
    { code: 'DPOP_BINDING' });
  assert.throws(() => verifyDPoP(outgoing, { method: 'POST', url: 'https://user@issuer.example/a', journal }),
    (error) => error.code === 'DPOP_BINDING' && !isDPoPProofError(error));
});

test('the wallet reads a DPoP challenge before its body and separates nonce roles', async (t) => {
  const key = generate().privateKey;
  const sent = [];
  let challenge = 'Bearer realm="a,b", dPoP ReAlM="a\\"b,c", ErRoR="use_dpop_nonce", Basic realm="x"';
  let nonce = 'RS-first';
  const wallet = new OpenIDWallet({ issuer: issuerURL, clientKey: key, dpopKey: key, holderKey: key });
  t.mock.method(globalThis, 'fetch', async (url, { headers }) => {
    const path = new URL(url).pathname;
    sent.push([path, JSON.parse(decodeJWS(headers.dpop).payload).nonce]);
    if (path === '/token') return Response.json({}, { headers: { 'dpop-nonce': 'AS' } });
    if (sent.at(-1)[1] === 'RS-first') return Response.json({}, { headers: { 'dpop-nonce': 'RS-next' } });
    return new Response(null, { status: 401, headers: {
      'WWW-Authenticate': challenge, 'DPoP-Nonce': nonce,
    } });
  });
  await wallet.post('/token', {});
  await wallet.post('/credential', {}, { accessToken: token });
  await wallet.post('/token', {});
  assert.deepEqual(sent, [
    ['/token', undefined], ['/credential', undefined], ['/credential', 'RS-first'], ['/token', 'AS'],
  ]);
  for (const [field, value, calls] of [
    ['Bearer realm="DPoP, error=use_dpop_nonce"', 'unused', 1],
    ['DPoP error=use_dpop_nonce, realm=a, realm=b', 'unused', 1],
    ['DPoP error=use_dpop_nonce, Basic realm="x', 'unused', 1],
    [challenge, 'one, two', 1],
    [challenge, 'another', 2],
  ]) {
    const before = sent.length;
    challenge = field;
    nonce = value;
    await assert.rejects(wallet.post('/credential', {}, { accessToken: token }),
      { message: value === 'unused' ? 'JSON_VALUE' : 'use_dpop_nonce' });
    assert.equal(sent.length - before, calls);
  }
});
