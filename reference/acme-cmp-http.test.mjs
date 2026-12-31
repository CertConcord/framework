import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { ACMEClient, ACMEService } from './acme.mjs';
import { CMPClient, CMPService, protectCMP, verifyCMP } from './cmp.mjs';
import { createCSR, verifyCSR } from './enrollment.mjs';
import { issueUncheckedCertificateForTest } from './unchecked-certificate-fixtures.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { decodeJWS, publicJWK, signJWS } from './jose.mjs';
import { sendJSON } from './transport.mjs';

const base = 'https://acme.example';
const profile = 'CERTCONCORD-PERSON-SIGN-v1';
const dns = [{ type: 'dns', value: 'document.example' }];

async function fixture(t, contact) {
  const journal = new Journal(), key = classicalFixtureKey('ec');
  t.after(() => journal.close());
  let checks = 0;
  const service = new ACMEService({
    baseURL: base, journal, profiles: [profile],
    verifyChallenge: () => { checks++; return true; },
    authorizeFinalize: () => true, issue: () => {}, revoke: () => {},
  });
  let account;
  const sign = (path, payload, header) => {
    const [protectedHeader, encoded, signature] = signJWS(payload, key.privateKey, {
      url: base + path, nonce: service.nonce(), ...header,
      ...(account && path !== '/new-account' ? { kid: account } : { jwk: publicJWK(key.publicKey) }),
    }).split('.');
    return { protected: protectedHeader, payload: encoded, signature };
  };
  const post = (path, payload) => service.handle(path, sign(path, payload));
  account = (await post('/new-account', contact ? { contact } : {})).headers.location;
  return { service, journal, sign, post, account, checks: () => checks };
}

test('ACME refuses requested dates and incompatible profiles before creating resources', async (t) => {
  const { service, post, journal } = await fixture(t);
  const order = { profile, identifiers: dns };
  const device = [{ type: 'permanent-identifier', value: 'device-1' }],
    malformed = { code: 'ACME_ORDER_VALIDITY', type: 'urn:ietf:params:acme:error:malformed' },
    mismatch = { code: 'ACME_ORDER_PROFILE', type: 'urn:ietf:params:acme:error:invalidProfile' };
  for (const [changes, expected] of [
    [{ notBefore: 'malformed' }, malformed],
    [{ notAfter: null }, malformed],
    [{ notAfter: '2030-01-01T00:00:00Z' }, malformed],
    [{ profile: 'other' }, mismatch],
    [{ profile: null }, mismatch],
    [{ identifiers: device }, mismatch],
    [{ identifiers: [] }, { code: 'ACME_ORDER' }],
    [{ identifiers: ['document.example'] }, { code: 'ACME_ORDER' }],
    [{ identifiers: [{ type: 'dns' }] }, { code: 'ACME_ORDER' }],
    [{ identifiers: [{ value: 'document.example' }] }, { code: 'ACME_ORDER' }],
    [{ identifiers: [{ type: 'dns', value: 'NOT LOWER' }] }, { code: 'ACME_ORDER' }],
  ])
    await assert.rejects(post('/new-order', { ...order, ...changes }), expected);
  await assert.rejects(post('/new-order', [order]), { code: 'ACME_ORDER' });
  assert.deepEqual(journal.list('acme-order'), []);
  assert.deepEqual(journal.list('acme-authorization'), []);
  await assert.rejects(post('/new-order', { identifiers: dns }), { code: 'ACME_ORDER' });
  service.defaultProfile = profile;
  await assert.rejects(post('/new-order', { identifiers: device }), { code: 'ACME_ORDER' });
  assert.deepEqual(journal.list('acme-order'), []);
  assert.equal((await post('/new-order', order)).status, 201);
  assert.equal((await post('/new-order', { identifiers: dns })).status, 201);
});

test('ACME authenticates empty POST-as-GETs and keeps DNS reads separate from acknowledgments', async (t) => {
  const { service, post, sign, journal, checks } = await fixture(t);
  const { json: order } = await post('/new-order', { identifiers: dns, profile });
  const auth = new URL(order.authorizations[0]).pathname;
  const challenge = auth.replace('/authorization/', '/challenge/');
  for (const path of ['/directory', '/new-nonce'])
    for (const nonempty of [{}, Buffer.from('null')])
      await assert.rejects(post(path, nonempty));
  for (const [path, status] of [['/directory', 200], ['/new-nonce', 204], [challenge, 200]]) {
    const request = sign(path, Buffer.alloc(0));
    const response = await service.handle(path, request);
    assert.equal(response.status, status);
    assert(response.headers['replay-nonce']);
    if (status === 204) {
      assert.equal(response.headers['cache-control'], 'no-store');
      assert.equal(response.json, undefined);
      const written = [];
      sendJSON({ writeHead: (...head) => written.push(head), end: (body) => written.push(body) },
        status, response.json, response.headers);
      assert.deepEqual(written, [[204, response.headers], undefined]);
    }
    await assert.rejects(service.handle(path, request), /badNonce/);
  }
  const id = auth.split('/').at(-1);
  const row = journal.get('acme-authorization', id);
  for (const payload of [[], Buffer.from('null'), Buffer.from('\"a string\"')]) {
    await assert.rejects(post(challenge, payload));
    assert.deepEqual(journal.get('acme-authorization', id), row);
    assert.equal(checks(), 0);
  }
  assert.equal((await post(challenge, { token: 'ignored', extension: true })).json.status, 'valid');
  assert.equal(checks(), 1);
});

test('ACME account updates ignore other fields and listing hides effective invalid orders', async (t) => {
  const { service, sign, post, account, journal } = await fixture(t);
  const path = new URL(account).pathname;
  const contacts = ['mailto:valid@example.test'];
  const old = journal.get('acme-account', account);
  for (const payload of [{ contact: 'invalid' }, { contact: [5] }, { contact: null }, []])
    await assert.rejects(post(path, payload), { code: 'ACME_ACCOUNT_UPDATE' });
  await assert.rejects(service.handle(path, { ...sign(path, {}), signature: 5 }), { code: 'ACME_JWS_STRUCTURE' });
  const several = ['mailto:a@example.test,b@example.test'],
    invalidContact = { code: 'ACME_CONTACT', type: 'urn:ietf:params:acme:error:invalidContact' };
  await assert.rejects(post(path, { contact: several }), invalidContact);
  await post(path, { orders: 'ignored' });
  assert.deepEqual(journal.get('acme-account', account), old);
  const updated = await post(path, { contact: contacts, orders: 'ignored', status: 'invalid', jwk: {} });
  assert.deepEqual(updated.json.contact, contacts);
  assert.deepEqual(journal.get('acme-account', account).value.jwk, old.value.jwk);
  assert.equal(updated.json.status, 'valid');

  const { json: order, headers } = await post('/new-order', { identifiers: dns, profile });
  const saved = journal.get('acme-order', headers.location.split('/').at(-1)).value;
  journal.put('acme-order', 'invalid', { ...saved, status: 'invalid' });
  journal.put('acme-order', 'other', { ...saved, account: base + '/account/other' });
  const expired = await post('/new-order', { identifiers: dns, profile });
  const id = expired.json.authorizations[0].split('/').at(-1);
  const row = journal.get('acme-authorization', id);
  journal.put('acme-authorization', id, { ...row.value, expiresAt: c.now() }, row.revision);
  // An issued order stays listed after its expiry.
  journal.put('acme-order', 'issued', { ...saved, status: 'valid', expires: '2020-01-01T00:00:00Z' });
  // An order in issuance does not depend on its authorizations any more.
  const issuing = journal.get('acme-order', expired.headers.location.split('/').at(-1)).value;
  journal.put('acme-order', 'processing', { ...issuing, status: 'processing' });
  journal.put('acme-order', 'late', { ...saved, status: 'processing', expires: '2020-01-01T00:00:00Z' });
  assert.equal((await post('/order/processing', Buffer.alloc(0))).json.status, 'processing');
  await assert.rejects(post('/order/late', Buffer.alloc(0)), { code: 'ACME_ORDER_STATE' });
  assert.deepEqual(
    (await post(new URL(updated.json.orders).pathname, Buffer.alloc(0))).json.orders.toSorted(),
    [headers.location, base + '/order/issued', base + '/order/processing'].toSorted());
  assert.equal(journal.list('acme-order').length, 7);
  assert.equal(order.status, 'pending');
});

test('ACME reports a refused nonce as badNonce and a journal fault as its own error', async (t) => {
  const { service, journal, sign } = await fixture(t);
  const refused = (nonce, error) => assert.rejects(
    async () => service.handle('/directory', sign('/directory', Buffer.alloc(0), { nonce })), error, String(nonce));
  for (const nonce of [undefined, 'unknown'])
    await refused(nonce, { message: 'urn:ietf:params:acme:error:badNonce' });
  for (const nonce of [5, '', 'a\u0000b', 'a+b'])
    await refused(nonce, { code: 'ACME_PROTECTED_HEADER', type: 'urn:ietf:params:acme:error:malformed' });
  t.mock.method(journal, 'consumeNonce', () => { throw Object.assign(Error('fault'), { code: 'ERR_SQLITE_ERROR' }); });
  await assert.rejects(async () => service.handle('/directory', sign('/directory', Buffer.alloc(0))),
    { code: 'ERR_SQLITE_ERROR' });
});

test('ACMEService refuses a new account with an unusable contact', async (t) => {
  const { post } = await fixture(t);
  for (const payload of [[], 'x']) await assert.rejects(post('/new-account', payload), { code: 'ACME_ACCOUNT_POLICY' });
  for (const contact of [['mailto:a@example.test?subject=x'], ['mailto:a@example.test', 5]])
    await assert.rejects(fixture(t, contact), { code: 'ACME_CONTACT' });
  const contact = ['mailto:a@example.test', 'tel:+15555550100'];
  const { journal, account, post: again } = await fixture(t, contact);
  assert.deepEqual(journal.get('acme-account', account).value.contact, contact);
  // RFC 8555 section 7.3.1: a request for an existing account returns it and changes nothing.
  const repeated = await again('/new-account', { contact: ['mailto:unusable'] });
  assert.deepEqual([repeated.status, repeated.headers.location, repeated.json.contact], [200, account, contact]);
});

test('ACME preserves peer detail, forwards dates and refuses multiple mailboxes before sending', async (t) => {
  const key = classicalFixtureKey('ec');
  const client = new ACMEClient({ directoryURL: base + '/directory', privateKey: key.privateKey });
  client.directory = { newAccount: base + '/new-account', newOrder: base + '/new-order',
    meta: { profiles: { [profile]: 'selected' } } };
  let sent = [], problem, detail = 'Later';
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const body = JSON.parse(init.body);
    sent.push(JSON.parse(decodeJWS([body.protected, body.payload, body.signature].join('.')).payload));
    return Response.json(problem ? { type: 'urn:ietf:params:acme:error:rateLimited', detail } : {},
      { status: problem ? 429 : 201, headers: { 'replay-nonce': 'next', location: base + '/account/1',
        'content-type': problem || 'application/json' } });
  });
  client.nextNonce = 'first';
  for (const contact of ['MAILTO:a@example.test?subject=hello', 'mailto:a@example.test,b@example.test',
    'mailto:a@example.test%2Cb@example.test', 'mailto:a?b@example.test', 'mailto:"a"@example.test',
    'mailto:a@caf%C3%A9..example', 'mailto:a@caf%C3.example', 'mailto:a@caf\u00e9.example',
    'mailto:a%0Db@example.test', 'mailto:a@example%20.test',
    'mailto:a|b@example.test', 'mailto:{a}@example.test', 'mailto:a%40example.test']) {
    await assert.rejects(client.createAccount({ contact: [contact] }), /ACME_CONTACT/);
    client.accountURL = base + '/account/1';
    await assert.rejects(client.post(client.accountURL, { contact: [contact] }), /ACME_CONTACT/);
    const undiscovered = new ACMEClient({ directoryURL: base + '/directory', privateKey: key.privateKey });
    await assert.rejects(undiscovered.createAccount({ contact: [contact] }), /ACME_CONTACT/);
    assert.deepEqual(sent, []);
  }
  const international = ['mailto:a@caf%C3%A9.example', 'mailto:caf%C3%A9@example.test',
    'mailto:a%7Cb@[192.0.2.1]', 'mailto:%22a%5C%22b%22@example.test'];
  await client.createAccount({ contact: international });
  assert.deepEqual(sent.at(-1).contact, international);
  await client.createAccount({ contact: ['mailto:%22a%2Cb%22@example.test'] });
  const dates = { notBefore: '2030-01-01T00:00:00Z', notAfter: '2030-01-02T00:00:00Z' };
  await client.newOrder({ identifiers: dns, profile, ...dates });
  assert.deepEqual(sent.at(-1), { identifiers: dns, profile, ...dates });
  for (problem of ['application/problem+json', 'Application/Problem+JSON; charset=utf-8'])
    await assert.rejects(client.newOrder({ identifiers: dns, profile }), {
      message: 'urn:ietf:params:acme:error:rateLimited', detail: 'Later',
    });
  detail = { text: 'Later' };
  await assert.rejects(client.newOrder({ identifiers: dns, profile }),
    (error) => /rateLimited/.test(error.message) && !Object.hasOwn(error, 'detail'));
});

test('CMP protects senderKID from the protection certificate or the public key', () => {
  const key = c.generate(), sender = p.name('Sender'), recipient = p.name('Recipient');
  const ski = Buffer.from('configured key identifier');
  const certificate = p.issueCertificate({ issuer: sender, subject: sender, serial: 7,
    publicKey: key.publicKey, subjectKeyIdentifier: ski }, key.privateKey);
  for (const [senderCertificate, expected] of [[certificate, ski], [undefined, c.sha256(c.spki(key.publicKey))]]) {
    const opts = { sender, recipient, privateKey: key.privateKey, senderCertificate,
      bodyTag: 19, body: c.der(5, Buffer.alloc(0)) };
    const raw = protectCMP(opts);
    const kid = c.parseDER(raw).children[0].children.find((n) => n.tag === 0xa2);
    assert.deepEqual(kid?.children[0].value, expected);
    const changed = Buffer.from(raw);
    changed[changed.indexOf(expected)] ^= 1;
    const verify = (value) => verifyCMP(value, { sender, recipient, publicKey: key.publicKey });
    assert.equal(verify(raw).bodyTag, 19);
    assert.throws(() => verify(changed), { code: 'CMP_SIGNATURE' });
  }
});

test('CMP refuses a protection certificate with another key or without a usable identifier', () => {
  const key = c.generate(), sender = p.name('Sender');
  const options = { issuer: sender, subject: sender, serial: 7, publicKey: key.publicKey };
  // The identifier has another type than OCTET STRING.
  const ski = Buffer.from('configured key identifier');
  const otherType = Buffer.from(p.issueCertificate({ ...options, subjectKeyIdentifier: ski }, key.privateKey));
  otherType[otherType.indexOf(ski) - 2] = 0x13;
  for (const [senderCertificate, code] of [
    [otherType, 'CMP_SENDER_KID'],
    [p.issueCertificate({ ...options, publicKey: c.generate().publicKey }, key.privateKey),
      'CMP_SENDER_CERTIFICATE'],
    [issueUncheckedCertificateForTest({ ...options, subjectKeyIdentifier: Buffer.alloc(0) },
      key.privateKey), 'CMP_SENDER_KID'],
  ])
    for (const run of [
      () => protectCMP({ sender, recipient: sender, privateKey: key.privateKey,
        senderCertificate, bodyTag: 19, body: c.der(5, Buffer.alloc(0)) }),
      () => new CMPService({ privateKey: key.privateKey, senderCertificate, sender,
        authorize: () => true, issue: () => {} }),
    ]) assert.throws(run, { code });
});

test('CMP client and service identify the certificates of their own keys', async (t) => {
  const journal = new Journal(), sender = p.name('Client'), recipient = p.name('Service');
  t.after(() => journal.close());
  const [client, server] = [sender, recipient].map((subject, i) => {
    const key = c.generate('ml-dsa-87'), ski = Buffer.from('identifier ' + i);
    return { ...key, ski, senderCertificate: p.issueCertificate({ issuer: subject, subject, serial: 1,
      publicKey: key.publicKey, subjectKeyIdentifier: ski }, key.privateKey) };
  });
  const issuer = c.generate('ml-dsa-87'), holder = c.generate(), messages = [];
  const service = new CMPService({ journal, privateKey: server.privateKey,
    senderCertificate: server.senderCertificate, sender: recipient, clientName: sender,
    clientPublicKey: client.publicKey, profiles: [profile], authorize: async () => ({ approved: true }),
    issue: ({ csr }) => p.issueCertificate({ ...verifyCSR(csr), issuer: p.name('CA'), serial: 1,
      profileID: profile }, issuer.privateKey) });
  const requester = new CMPClient({ privateKey: client.privateKey,
    senderCertificate: client.senderCertificate, sender, recipient,
    serverPublicKey: server.publicKey, issuerPublicKey: issuer.publicKey });
  requester.post = async (bytes) => {
    const answer = await service.handle(bytes);
    messages.push([bytes, client.ski], [answer, server.ski]);
    return answer;
  };
  await requester.enroll({ csr: createCSR({ subject: p.name('Holder'), ...holder }), profile });
  assert(messages.length >= 2);
  for (const [raw, ski] of messages)
    assert.deepEqual(c.parseDER(raw).children[0].children.find((n) => n.tag === 0xa2).children[0].value, ski);
});
