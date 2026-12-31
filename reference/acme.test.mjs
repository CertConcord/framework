import test from 'node:test';
import assert from 'node:assert/strict';
import { generate, b64u, seq, der, sha512 } from './core.mjs';
import { name, extension, attribute, issueCertificate } from './pki.mjs';
import { createCSR } from './enrollment.mjs';
import { Journal } from './state.mjs';
import { ACMEClient, ACMEService } from './acme.mjs';
import { signJWS, publicJWK, thumbprint } from './jose.mjs';
import { createHash } from 'node:crypto';
import { classicalFixtureKey } from './classical-fixtures.mjs';

function flat(token) {
  const [protectedHeader, payload, signature] = token.split('.');
  return { protected: protectedHeader, payload, signature };
}

function fixture(t, options = {}) {
  const journal = new Journal(),
    old = classicalFixtureKey('ec'),
    next = classicalFixtureKey('ec'),
    baseURL = 'https://ca.example',
    kid = baseURL + '/account/one';
  t.after(() => journal.close());
  const forbidden = () => assert.fail('Account operations cannot authorize certificate issuance');
  const service = new ACMEService({
    baseURL,
    journal,
    profiles: ['synthetic-document'],
    authorizeFinalize: forbidden,
    issue: forbidden,
    revoke: forbidden,
    ...options,
  });
  journal.put('acme-account', kid, {
    status: 'valid',
    contact: ['mailto:synthetic@example.org'],
    jwk: publicJWK(old.publicKey),
  });
  const signed = (path, payload, key = old.privateKey) =>
    flat(
      signJWS(payload === null ? Buffer.alloc(0) : payload, key, {
        url: baseURL + path,
        kid,
        nonce: service.nonce(),
      }),
    );
  const post = (path, payload, key) => service.handle(path, signed(path, payload, key));
  const rollover = (key = next, headers = {}) =>
    flat(
      signJWS({ account: kid, oldKey: publicJWK(old.publicKey) }, key.privateKey, {
        url: baseURL + '/key-change',
        jwk: publicJWK(key.publicKey),
        ...headers,
      }),
    );
  return { journal, old, next, baseURL, kid, service, signed, post, rollover };
}

test('ACME revocation accepts an absent reason without losing its omission semantics', async (t) => {
  const calls = [],
    f = fixture(t, { revoke: async (request) => calls.push(request) }),
    certificate = Buffer.from('synthetic issued certificate'),
    encoded = b64u(certificate),
    certificateHash = createHash('sha512').update(certificate).digest();
  f.journal.put('acme-order', 'issued', {
    status: 'valid',
    account: f.kid,
    certificateHash,
  });

  for (const payload of [
    { certificate: encoded },
    { certificate: encoded, reason: 0 },
    { certificate: encoded, reason: 1 },
  ]) {
    const response = await f.post('/revoke-cert', payload);
    assert.equal(response.status, 200);
  }
  assert.deepEqual(
    calls.map(({ reason }) => reason),
    [undefined, 0, 1],
  );
  assert.deepEqual(
    calls.map((call) => Object.hasOwn(call, 'reason')),
    [false, true, true],
  );
  assert(calls.every(({ accountID }) => accountID === f.kid));

  for (const reason of [null, -1, 7, 8, 11, 1.5, '0']) {
    await assert.rejects(
      f.post('/revoke-cert', { certificate: encoded, reason }),
      /ACME_REVOCATION/,
    );
  }
  assert.equal(calls.length, 3);

  const other = f.baseURL + '/account/two';
  f.journal.put('acme-account', other, {
    status: 'valid',
    jwk: publicJWK(f.next.publicKey),
  });
  const otherRequest = flat(
    signJWS({ certificate: encoded }, f.next.privateKey, {
      url: f.baseURL + '/revoke-cert',
      kid: other,
      nonce: f.service.nonce(),
    }),
  );
  await assert.rejects(f.service.handle('/revoke-cert', otherRequest), /ACME_REVOCATION_AUTHORITY/);
  assert.equal(calls.length, 3);
});

test('ACME rollover rejects registered replacement keys and preserves both accounts', async (t) => {
  const f = fixture(t),
    other = f.baseURL + '/account/two',
    before = f.journal.get('acme-account', f.kid);
  f.journal.put('acme-account', other, { status: 'valid', jwk: publicJWK(f.next.publicKey) });
  for (const status of ['valid', 'deactivated']) {
    const row = f.journal.get('acme-account', other);
    f.journal.put('acme-account', other, { ...row.value, status }, row.revision);
    const existing = f.journal.get('acme-account', other),
      request = f.signed('/key-change', f.rollover()),
      result = await f.service.handle('/key-change', request);
    assert.equal(result.status, 409);
    assert.equal(result.headers.location, other);
    assert.equal(result.headers['content-type'], 'application/problem+json');
    assert.equal(result.json.type, 'urn:ietf:params:acme:error:malformed');
    assert(result.headers['replay-nonce']);
    assert.deepEqual(f.journal.get('acme-account', f.kid), before);
    assert.deepEqual(f.journal.get('acme-account', other), existing);
    await assert.rejects(f.service.handle('/key-change', request), /badNonce/);
  }
});

test('ACME rollover enforces the account algorithm and protected-header profile', async (t) => {
  const f = fixture(t),
    before = f.journal.get('acme-account', f.kid);
  for (const payload of [
    f.rollover(classicalFixtureKey('ed25519')),
    f.rollover(f.next, { crit: ['b64'], b64: true }),
    f.rollover(f.next, { kid: '' }),
    f.rollover(f.next, { nonce: '' }),
    f.rollover(f.next, { url: f.baseURL + '/new-account' }),
  ]) {
    await assert.rejects(f.post('/key-change', payload), /ACME_KEY_CHANGE_HEADER/);
    assert.deepEqual(f.journal.get('acme-account', f.kid), before);
  }
  await assert.rejects(f.post('/key-change', f.rollover(f.old)), /ACME_KEY_CHANGE/);
});

test('ACME rollover preserves orders, rejects old-key requests and consumes each nonce once', async (t) => {
  const f = fixture(t, { verifyChallenge: async () => true }),
    orders = [];
  for (const domain of ['pending.example', 'ready.example']) {
    const order = await f.post('/new-order', {
      identifiers: [{ type: 'dns', value: domain }],
      profile: 'synthetic-document',
    });
    orders.push(order);
  }
  const readyAuthorization = (
    await f.post(new URL(orders[1].json.authorizations[0]).pathname, null)
  ).json;
  await f.post(new URL(readyAuthorization.challenges[0].url).pathname, {});
  const snapshots = ['acme-order', 'acme-authorization'].map((namespace) =>
    f.journal.list(namespace).map(({ id }) => ({ id, ...f.journal.get(namespace, id) })),
  );
  const request = f.signed('/key-change', f.rollover());
  await assert.rejects(f.service.handle('/new-order', request), /ACME_PROTECTED_HEADER/);
  const rotated = await f.service.handle('/key-change', request);
  assert.equal(rotated.status, 200);
  assert.equal(
    thumbprint(f.journal.get('acme-account', f.kid).value.jwk),
    thumbprint(publicJWK(f.next.publicKey)),
  );
  await assert.rejects(f.service.handle('/key-change', request), /badNonce/);
  await assert.rejects(f.post('/account/one', null), /JWS_SIGNATURE/);
  assert.deepEqual((await f.post('/account/one', null, f.next.privateKey)).json.contact, [
    'mailto:synthetic@example.org',
  ]);
  for (const [index, namespace] of ['acme-order', 'acme-authorization'].entries()) {
    assert.deepEqual(
      f.journal.list(namespace).map(({ id }) => ({ id, ...f.journal.get(namespace, id) })),
      snapshots[index],
    );
  }
  for (const [index, order] of orders.entries()) {
    const result = await f.post(new URL(order.headers.location).pathname, null, f.next.privateKey);
    assert.equal(result.json.status, index === 0 ? 'pending' : 'ready');
  }
  await f.post('/account/one', { status: 'deactivated' }, f.next.privateKey);
  await assert.rejects(f.post('/key-change', f.rollover(), f.next.privateKey), /ACME_ACCOUNT/);
});

test('ACME finalization rejects any registered account key before invoking the RA', async (t) => {
  const f = fixture(t, { verifyChallenge: async () => true }),
    other = classicalFixtureKey('ec');
  f.journal.put('acme-account', f.baseURL + '/account/two', {
    status: 'deactivated',
    jwk: publicJWK(other.publicKey),
  });
  const order = await f.post('/new-order', {
    identifiers: [{ type: 'dns', value: 'document.example' }],
    profile: 'synthetic-document',
  });
  const authorization = (await f.post(new URL(order.json.authorizations[0]).pathname, null)).json;
  await f.post(new URL(authorization.challenges[0].url).pathname, {});
  const orderID = new URL(order.headers.location).pathname.split('/').at(-1),
    before = f.journal.get('acme-order', orderID);
  for (const key of [f.old, other]) {
    const csr = createCSR({
      subject: name('Synthetic Subject'),
      publicKey: key.publicKey,
      privateKey: key.privateKey,
      attributes: [
        attribute(
          '1.2.840.113549.1.9.14',
          seq(extension('2.5.29.17', seq(der(0x82, Buffer.from('document.example'))))),
        ),
      ],
    });
    await assert.rejects(
      f.post(new URL(order.json.finalize).pathname, { csr: b64u(csr) }),
      /badCSR/,
    );
    assert.deepEqual(f.journal.get('acme-order', orderID), before);
  }
});

test('ACME finalization needs an extension request with one instance of each extension', async (t) => {
  const denied = [],
    f = fixture(t, {
      verifyChallenge: async () => true,
      authorizeFinalize: async ({ order }) => {
        denied.push(order.identifiers);
        return false;
      },
    }),
    order = await f.post('/new-order', {
      identifiers: [{ type: 'dns', value: 'document.example' }],
      profile: 'synthetic-document',
    }),
    authorization = (await f.post(new URL(order.json.authorizations[0]).pathname, null)).json,
    holder = generate(),
    san = (host) => extension('2.5.29.17', seq(der(0x82, Buffer.from(host)))),
    finalize = (list) =>
      f.post(new URL(order.json.finalize).pathname, {
        csr: b64u(
          createCSR({
            subject: name('Synthetic Subject'),
            publicKey: holder.publicKey,
            privateKey: holder.privateKey,
            attributes: [attribute('1.2.840.113549.1.9.14', list)],
          }),
        ),
      });
  await f.post(new URL(authorization.challenges[0].url).pathname, {});
  for (const list of [
    seq(san('document.example'), san('other.example')),
    seq(san('other.example'), san('document.example')),
    der(4, seq(san('document.example'))),
    der(5, Buffer.alloc(0)),
    seq(der(5, Buffer.alloc(0))),
  ])
    await assert.rejects(finalize(list), { code: 'CSR_EXTENSION_REQUEST' });
  assert.deepEqual(denied, []);
  await assert.rejects(finalize(seq(san('document.example'))), { code: 'ACME_RA_DENIED' });
  assert.equal(denied.length, 1);
});
test('ACME client rejects its account key before submitting a CSR', async () => {
  const account = classicalFixtureKey('ec'),
    client = new ACMEClient({
      directoryURL: 'https://ca.example/directory',
      privateKey: account.privateKey,
    }),
    csr = createCSR({
      subject: name('Synthetic Subject'),
      publicKey: account.publicKey,
      privateKey: account.privateKey,
    });
  client.post = async () => assert.fail('An account-key CSR cannot be submitted for issuance');
  await assert.rejects(
    client.complete({ authorizations: [], finalize: 'https://ca.example/finalize/one' }, { csr }),
    /badCSR/,
  );
});

async function readyOrder(f) {
  const order = await f.post('/new-order', {
    identifiers: [{ type: 'dns', value: 'document.example' }],
    profile: 'synthetic-document',
  });
  const authorization = (await f.post(new URL(order.json.authorizations[0]).pathname, null)).json;
  await f.post(new URL(authorization.challenges[0].url).pathname, {});
  return {
    order,
    id: new URL(order.headers.location).pathname.split('/').at(-1),
    finalize: new URL(order.json.finalize).pathname,
  };
}
const documentSAN = (value = 'document.example') =>
  extension('2.5.29.17', seq(der(0x82, Buffer.from(value))));

test('ACME finalization failure makes the order invalid and revokes a produced certificate', async (t) => {
  const holder = generate('ml-dsa-65'),
    ca = generate('ml-dsa-87'),
    csr = createCSR({
      subject: name('Synthetic Subject'),
      publicKey: holder.publicKey,
      privateKey: holder.privateKey,
      attributes: [attribute('1.2.840.113549.1.9.14', seq(documentSAN()))],
    }),
    certify = (subject, san) =>
      issueCertificate(
        {
          publicKey: holder.publicKey,
          subject,
          issuer: name('Synthetic CA'),
          serial: 1,
          extraExtensions: [san],
        },
        ca.privateKey,
      );
  for (const [label, certificate, code] of [
    ['issued subject', certify(name('Other Subject'), documentSAN()), 'ACME_CERTIFICATE_SUBJECT'],
    [
      'issued SAN',
      certify(name('Synthetic Subject'), documentSAN('other.example')),
      'ACME_CERTIFICATE_IDENTIFIERS',
    ],
    ['issuer failure', undefined, 'SYNTHETIC_ISSUER_FAILURE'],
  ]) {
    const revoked = [],
      f = fixture(t, {
        verifyChallenge: async () => true,
        authorizeFinalize: async () => ({ approved: true }),
        issue: async () => certificate ?? assert.fail('SYNTHETIC_ISSUER_FAILURE'),
        revoke: async (request) => revoked.push(request),
      }),
      o = await readyOrder(f);
    await assert.rejects(f.post(o.finalize, { csr: b64u(csr) }), new RegExp(code), label);
    const row = f.journal.get('acme-order', o.id).value;
    assert.equal(row.status, 'invalid', label);
    assert.equal(row.certificatePEM, undefined, label);
    assert.equal(
      (await f.post(new URL(o.order.headers.location).pathname, null)).json.status,
      'invalid',
    );
    await assert.rejects(f.post(o.finalize, { csr: b64u(csr) }), /ACME_FINALIZE_STATE/, label);
    if (!certificate) {
      assert.deepEqual(revoked, [], label);
      assert.equal(row.certificateHash, undefined, label);
      continue;
    }
    assert.deepEqual(revoked, [{ certificate, accountID: f.kid }], label);
    assert.deepEqual(row.certificateHash, sha512(certificate), label);
    assert.equal(row.certificateRevoked, true, label);
  }
});

test('ACME dns-01 validation failure makes the authorization invalid', async (t) => {
  for (const verifyChallenge of [
    async () => false,
    async () => assert.fail('SYNTHETIC_DNS_FAILURE'),
  ]) {
    const f = fixture(t, { verifyChallenge }),
      order = await f.post('/new-order', {
        identifiers: [{ type: 'dns', value: 'document.example' }],
        profile: 'synthetic-document',
      }),
      authPath = new URL(order.json.authorizations[0]).pathname,
      authorization = (await f.post(authPath, null)).json,
      challengePath = new URL(authorization.challenges[0].url).pathname;
    await assert.rejects(f.post(challengePath, {}), /ACME_DNS_VALIDATION/);
    const after = (await f.post(authPath, null)).json;
    assert.equal(after.status, 'invalid');
    assert.equal(after.challenges[0].status, 'invalid');
    assert.equal(after.challenges[0].error.type, 'urn:ietf:params:acme:error:incorrectResponse');
    assert.equal(
      (await f.post(new URL(order.headers.location).pathname, null)).json.status,
      'invalid',
    );
    await assert.rejects(f.post(challengePath, {}), /ACME_CHALLENGE_STATE/);
  }
});

test('ACME client provisions DNS only for an identifier of the order', async () => {
  const account = classicalFixtureKey('ec'),
    client = new ACMEClient({
      directoryURL: 'https://ca.example/directory',
      privateKey: account.privateKey,
    });
  const provisioned = [];
  client.post = async () => ({
    json: {
      status: 'pending',
      identifier: { type: 'dns', value: 'other.example' },
      challenges: [{ type: 'dns-01', url: 'https://ca.example/challenge/one', token: 'token' }],
    },
  });
  await assert.rejects(
    client.complete(
      {
        identifiers: [{ type: 'dns', value: 'document.example' }],
        authorizations: ['https://ca.example/authorization/one'],
        finalize: 'https://ca.example/finalize/one',
      },
      { csr: Buffer.alloc(0), provisionDNS01: async (context) => provisioned.push(context) },
    ),
    /ACME_AUTHORIZATION_IDENTIFIER/,
  );
  assert.deepEqual(provisioned, []);
});

test('ACME valid authorizations and challenges expose UTC validation timing', async (t) => {
  const at = 1_796_083_200;
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  const f = fixture(t, { verifyChallenge: async () => true }),
    order = await f.post('/new-order', {
      identifiers: [{ type: 'dns', value: 'document.example' }],
      profile: 'synthetic-document',
    }),
    authPath = new URL(order.json.authorizations[0]).pathname,
    id = authPath.split('/').at(-1),
    pending = (await f.post(authPath, null)).json;
  assert.equal(pending.status, 'pending');
  assert.equal(pending.expires, undefined);
  assert.equal(pending.challenges[0].validated, undefined);
  t.mock.timers.tick(5000);
  const challenge = (await f.post(new URL(pending.challenges[0].url).pathname, {})).json,
    validated = new Date((at + 5) * 1000).toISOString(),
    saved = f.journal.get('acme-authorization', id);
  assert.equal(challenge.validated, validated);
  const valid = (await f.post(authPath, null)).json;
  assert.equal(valid.expires, new Date(saved.value.expiresAt * 1000).toISOString());
  assert.equal(valid.challenges[0].validated, validated);
  const { validatedAt, ...oldChallenge } = saved.value.challenges[0];
  assert.equal(validatedAt, at + 5);
  f.journal.put('acme-authorization', id, { ...saved.value, challenges: [oldChallenge] }, saved.revision);
  assert.equal((await f.post(authPath, null)).json.challenges[0].validated, undefined);
});
