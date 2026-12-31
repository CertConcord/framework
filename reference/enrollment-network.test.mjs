import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { createCSR, verifyCSR, KEMPossessionService } from './enrollment.mjs';
import { answerKEMChallenge } from './protection.mjs';
import { ACMEClient, ACMEService } from './acme.mjs';
import { CMPClient, CMPService, protectCMP, verifyCMP } from './cmp.mjs';
import { readBody, sendJSON } from './transport.mjs';
import { parseJSON } from './json.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { publicJWK, signJWS } from './jose.mjs';

test('ACME HTTP account, DNS-01, profile, CSR, issuance, key rollover and revocation', async () => {
  const journal = new Journal(),
    account = classicalFixtureKey('ec'),
    replacement = classicalFixtureKey('ec'),
    occupied = classicalFixtureKey('ec'),
    holder = c.generate(),
    ca = c.generate('ml-dsa-87'),
    dns = new Map(),
    revocations = [];
  let service;
  const server = createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/directory')
        return sendJSON(res, 200, service.directory());
      if (['GET', 'HEAD'].includes(req.method) && req.url === '/new-nonce')
        return sendJSON(res, req.method === 'GET' ? 204 : 200, undefined, {
          'replay-nonce': service.nonce(),
        });
      const r = await service.handle(req.url, parseJSON((await readBody(req)).toString('utf8')));
      if (r.body) {
        res.writeHead(r.status, r.headers);
        res.end(r.body);
      } else sendJSON(res, r.status, r.json, r.headers);
    } catch (e) {
      sendJSON(res, 400, { type: e.message }, { 'replay-nonce': service.nonce() });
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseURL = 'http://127.0.0.1:' + server.address().port;
  const profile = 'CERTCONCORD-PERSON-SIGN-v1';
  service = new ACMEService({
    baseURL,
    journal,
    profiles: [profile],
    verifyChallenge: async ({ identifier, keyAuthorization }) =>
      dns.get(identifier.value) === c.b64u(c.sha256(Buffer.from(keyAuthorization))),
    authorizeFinalize: async ({ csr, order }) => {
      assert.equal(verifyCSR(csr).possessionMode, 'DIRECT_SIGNATURE');
      assert.equal(order.profile, profile);
      return { approved: true };
    },
    issue: async ({ csr, approval }) => {
      assert(approval.approved);
      const q = verifyCSR(csr);
      return p.issueCertificate(
        {
          publicKey: q.publicKey,
          subject: q.subject,
          issuer: p.name('Synthetic ACME CA'),
          serial: 1,
          profileID: profile,
          extraExtensions: q.attributes.get('1.2.840.113549.1.9.14').children.map((e) => e.raw),
        },
        ca.privateKey,
      );
    },
    revoke: async (r) => revocations.push(r),
  });
  try {
    const client = new ACMEClient({
      directoryURL: baseURL + '/directory',
      privateKey: account.privateKey,
      allowLoopback: true,
    });
    await client.createAccount({ termsOfServiceAgreed: true });
    const originalURL = client.accountURL;
    const other = new ACMEClient({
      directoryURL: baseURL + '/directory',
      privateKey: occupied.privateKey,
      allowLoopback: true,
    });
    await other.createAccount({ termsOfServiceAgreed: true });
    await assert.rejects(client.changeAccountKey(occupied.privateKey), /acme:error:malformed/);
    assert.equal(client.privateKey, account.privateKey);
    assert.equal((await client.post(originalURL, null)).json.status, 'valid');
    const order = await client.newOrder({
        identifiers: [{ type: 'dns', value: 'document.example' }],
        profile,
      }),
      san = p.extension('2.5.29.17', c.seq(c.der(0x82, Buffer.from('document.example')))),
      csr = createCSR({
        subject: p.name('Synthetic Subject'),
        publicKey: holder.publicKey,
        privateKey: holder.privateKey,
        attributes: [p.attribute('1.2.840.113549.1.9.14', c.seq(san))],
      });
    const pem = await client.complete(order, {
      csr,
      provisionDNS01: async (x) => dns.set(x.identifier.value, x.recordValue),
      cleanupDNS01: async (x) => dns.delete(x.identifier.value),
      pollMilliseconds: 1,
    });
    const cert = new X509Certificate(pem);
    assert(cert.verify(ca.publicKey));
    assert.equal(dns.size, 0);
    assert.equal(
      (await client.post(originalURL, { contact: ['mailto:synthetic@example.org'] })).json
        .contact[0],
      'mailto:synthetic@example.org',
    );
    await client.changeAccountKey(replacement.privateKey);
    await assert.rejects(
      client.post(originalURL, null, { key: account.privateKey }),
      /JWS_SIGNATURE/,
    );
    await client.createAccount({ termsOfServiceAgreed: true });
    assert.equal(client.accountURL, originalURL);
    await client.revoke(cert.raw, 1);
    assert.equal(revocations.length, 1);
    await assert.rejects(
      client.revoke(
        p.issueCertificate(
          {
            publicKey: holder.publicKey,
            subject: p.name('Other'),
            issuer: p.name('Other'),
            serial: 9,
          },
          ca.privateKey,
        ),
      ),
      /REVOCATION_AUTHORITY/,
    );
    await client.post(originalURL, { status: 'deactivated' });
    await assert.rejects(
      client.newOrder({ identifiers: [{ type: 'dns', value: 'document.example' }], profile }),
      /ACCOUNT/,
    );
  } finally {
    await new Promise((r) => server.close(r));
    journal.close();
  }
});

test('CMP protected p10cr, explicit certificate confirmation, nonce and message substitution over HTTP', async () => {
  const journal = new Journal(),
    clientKey = c.generate(),
    serverKey = c.generate('ml-dsa-87'),
    holder = c.generate(),
    issuerKey = c.generate('ml-dsa-87'),
    sender = p.name('Synthetic CMP Client'),
    recipient = p.name('Synthetic CMP RA'),
    profile = 'CERTCONCORD-PERSON-SIGN-v1';
  let count = 0;
  const service = new CMPService({
    journal,
    privateKey: serverKey.privateKey,
    sender: recipient,
    clientName: sender,
    clientPublicKey: clientKey.publicKey,
    profiles: [profile],
    authorize: async () => ({ approved: true }),
    issue: async ({ csr }) => {
      count++;
      const q = verifyCSR(csr);
      return p.issueCertificate(
        {
          publicKey: q.publicKey,
          subject: q.subject,
          issuer: p.name('Synthetic CMP CA'),
          serial: count,
          profileID: profile,
        },
        issuerKey.privateKey,
      );
    },
    rejectCertificate: async () => {},
  });
  const server = createServer(async (req, res) => {
    try {
      const out = await service.handle(await readBody(req));
      res.writeHead(200, { 'content-type': 'application/pkixcmp' });
      res.end(out);
    } catch {
      res.writeHead(400);
      res.end();
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const client = new CMPClient({
        url: 'http://127.0.0.1:' + server.address().port,
        privateKey: clientKey.privateKey,
        sender,
        recipient,
        serverPublicKey: serverKey.publicKey,
        issuerPublicKey: issuerKey.publicKey,
        allowLoopback: true,
      }),
      csr = createCSR({
        subject: p.name('Synthetic Document Subject'),
        publicKey: holder.publicKey,
        privateKey: holder.privateKey,
      }),
      cert = await client.enroll({ csr, profile });
    assert(new X509Certificate(cert).verify(issuerKey.publicKey));
    assert.equal(count, 1);
    const request = protectCMP({
        sender,
        recipient,
        privateKey: clientKey.privateKey,
        bodyTag: 4,
        body: csr,
        profile,
      }),
      reply = await service.handle(request);
    assert(c.equal(reply, await service.handle(request)));
    assert.equal(count, 2);
    const changed = Buffer.from(request);
    changed[changed.length - 1] ^= 1;
    await assert.rejects(service.handle(changed), /SIGNATURE/);
    assert.throws(
      () =>
        verifyCMP(request, {
          sender,
          recipient,
          publicKey: clientKey.publicKey,
          transactionID: c.random(),
        }),
      /TRANSACTION/,
    );
  } finally {
    await new Promise((r) => server.close(r));
    journal.close();
  }
});

function cmpFixture({ mode = 'normal', rejectFails = false, onIssued, onRejected } = {}) {
  const journal = new Journal(),
    clientKey = c.generate(),
    serverKey = c.generate('ml-dsa-87'),
    holder = c.generate(),
    issuerKey = c.generate('ml-dsa-87'),
    sender = p.name('Synthetic CMP Client'),
    recipient = p.name('Synthetic CMP RA'),
    profile = 'CERTCONCORD-PERSON-SIGN-v1',
    issued = [],
    rejected = [];
  const service = new CMPService({
    journal,
    privateKey: serverKey.privateKey,
    sender: recipient,
    clientName: sender,
    clientPublicKey: clientKey.publicKey,
    profiles: [profile],
    authorize: async () => ({ approved: true }),
    issue: async ({ csr }) => {
      const q = verifyCSR(csr),
        certificate = p.issueCertificate(
          {
            publicKey: q.publicKey,
            subject: mode === 'mismatch' ? p.name('Different Subject') : q.subject,
            issuer: p.name('Synthetic CMP CA'),
            serial: issued.length + 1,
            profileID: profile,
          },
          issuerKey.privateKey,
        );
      issued.push(certificate);
      if (mode === 'crash') throw Error('SYNTHETIC_ISSUER_FAILURE');
      await onIssued?.();
      return certificate;
    },
    rejectCertificate: async (certificate, context) => {
      rejected.push({ certificate, context });
      await onRejected?.(rejected.length);
      if (rejectFails) throw Error('SYNTHETIC_REJECTION_FAILURE');
    },
  });
  const csr = createCSR({
    subject: p.name('Synthetic CMP Subject'),
    publicKey: holder.publicKey,
    privateKey: holder.privateKey,
  });
  const rows = () => journal.list('cmp').map((r) => journal.get('cmp', r.id).value);
  return {
    journal,
    service,
    csr,
    issued,
    rejected,
    rows,
    clientKey,
    serverKey,
    issuerKey,
    sender,
    recipient,
    profile,
    request: (transactionID = c.random(), senderNonce = c.random()) =>
      protectCMP({
        sender,
        recipient,
        privateKey: clientKey.privateKey,
        transactionID,
        senderNonce,
        bodyTag: 4,
        body: csr,
        profile,
      }),
  };
}
async function later(seconds, f) {
  const original = Date.now;
  Date.now = () => original() + seconds * 1000;
  try {
    return await f();
  } finally {
    Date.now = original;
  }
}

test('CMP hands an issuance attempt to the rejection handler at expiry when the issuer fails', async () => {
  const f = cmpFixture({ mode: 'crash' });
  try {
    await assert.rejects(f.service.handle(f.request()), /SYNTHETIC_ISSUER_FAILURE/);
    assert.equal(f.issued.length, 1);
    const [pending] = f.rows();
    assert.equal(pending.state, 'PENDING_ISSUE');
    assert(c.equal(pending.csr, f.csr));
    assert.equal(Object.hasOwn(pending, 'certificate'), false);
    await later(301, () => f.service.expire());
    assert.equal(f.rejected.length, 1);
    assert.equal(f.rejected[0].certificate, undefined);
    assert(c.equal(f.rejected[0].context.csr, f.csr));
    assert.deepEqual(
      f.rows().map((r) => r.state),
      ['EXPIRED'],
    );
  } finally {
    f.journal.close();
  }
});

test('CMP records and revokes a returned certificate whose binding does not match the request', async () => {
  const f = cmpFixture({ mode: 'mismatch' });
  try {
    await assert.rejects(f.service.handle(f.request()), /CMP_ISSUED_BINDING/);
    assert.equal(f.rejected.length, 1);
    assert(c.equal(f.rejected[0].certificate, f.issued[0]));
    const [row] = f.rows();
    assert.equal(row.state, 'REJECTED');
    assert(c.equal(row.certificate, f.issued[0]));
    await later(301, () => f.service.expire());
    assert.equal(f.rejected.length, 1);
  } finally {
    f.journal.close();
  }
  const g = cmpFixture({ mode: 'mismatch', rejectFails: true });
  try {
    await assert.rejects(g.service.handle(g.request()), /CMP_ISSUED_BINDING/);
    assert.deepEqual(
      g.rows().map((r) => [r.state, c.equal(r.certificate, g.issued[0])]),
      [['REVOKING', true]],
    );
    await assert.rejects(
      later(301, () => g.service.expire()),
      /SYNTHETIC_REJECTION_FAILURE/,
    );
    assert.equal(g.rejected.length, 2);
    assert(c.equal(g.rejected[1].certificate, g.issued[0]));
  } finally {
    g.journal.close();
  }
});

// Makes the writes of a journal fail that match(namespace, id, value) selects. A write that is
// stored first stands for a commit whose confirmation is lost.
function failWrites(journal, match, { stored = false } = {}) {
  const put = journal.put.bind(journal);
  journal.put = (namespace, id, value, ...rest) => {
    const fails = match(value);
    if (fails && !stored) throw Error('SYNTHETIC_WRITE_FAILURE');
    const result = put(namespace, id, value, ...rest);
    if (fails) throw Error('SYNTHETIC_WRITE_FAILURE');
    return result;
  };
}

test('CMP revokes a certificate that the issuer returns after its transaction expired', async () => {
  for (const rejectFails of [false, true]) {
    const f = cmpFixture({
      onIssued: () => later(301, () => f.service.expire()),
      onRejected: (count) => {
        if (rejectFails && count === 2) throw Error('SYNTHETIC_REJECTION_FAILURE');
      },
    });
    try {
      await assert.rejects(f.service.handle(f.request()), /CAS_CONFLICT/);
      assert.equal(f.issued.length, 1);
      // The expiry knew the request only. The certificate follows when it is there.
      assert.deepEqual(
        f.rejected.map((r) => r.certificate),
        [undefined, f.issued[0]],
      );
      for (const { context } of f.rejected) assert(c.equal(context.csr, f.csr));
      const [row] = f.rows();
      assert.equal(row.state, rejectFails ? 'REVOKING' : 'REJECTED');
      assert(c.equal(row.certificate, f.issued[0]));
      await later(602, () => f.service.expire());
      assert.equal(f.rejected.length, rejectFails ? 3 : 2);
      assert.equal(f.rows()[0].state, rejectFails ? 'EXPIRED' : 'REJECTED');
      if (rejectFails) assert(c.equal(f.rejected[2].certificate, f.issued[0]));
    } finally {
      f.journal.close();
    }
  }
});

test('CMP keeps a certificate that the issuer returns while the expiry is being handled', async () => {
  let release, reached, handled;
  const returned = new Promise((r) => (release = r)),
    issuing = new Promise((r) => (reached = r)),
    f = cmpFixture({
      onIssued: () => (reached(), returned),
      onRejected: async (count) => {
        if (count > 1) return;
        release();
        await assert.rejects(handled, /CAS_CONFLICT/);
      },
    });
  try {
    handled = f.service.handle(f.request());
    await issuing;
    await later(301, () => f.service.expire());
    assert.deepEqual(
      f.rejected.map((r) => r.certificate),
      [undefined, f.issued[0]],
    );
    const [row] = f.rows();
    assert.equal(row.state, 'REJECTED');
    assert(c.equal(row.certificate, f.issued[0]));
  } finally {
    f.journal.close();
  }
});

test('CMP hands over a certificate whose record cannot be written', async () => {
  const awaiting = (value) => value.state === 'AWAITING_CONFIRMATION';
  const once = cmpFixture();
  failWrites(once.journal, awaiting);
  try {
    await assert.rejects(once.service.handle(once.request()), /SYNTHETIC_WRITE_FAILURE/);
    assert.deepEqual(
      once.rejected.map((r) => r.certificate),
      once.issued,
    );
    assert.equal(once.rows()[0].state, 'REJECTED');
    assert(c.equal(once.rows()[0].certificate, once.issued[0]));
  } finally {
    once.journal.close();
  }
  let down = false;
  const f = cmpFixture({
    onIssued: () => {
      down = true;
    },
  });
  failWrites(f.journal, () => down);
  try {
    await assert.rejects(f.service.handle(f.request()), /SYNTHETIC_WRITE_FAILURE/);
    assert.deepEqual(
      f.rejected.map((r) => r.certificate),
      f.issued,
    );
    assert.equal(f.rows()[0].state, 'PENDING_ISSUE');
    down = false;
    await later(301, () => f.service.expire());
    assert.equal(f.rejected.length, 2);
    assert.equal(f.rows()[0].state, 'EXPIRED');
  } finally {
    f.journal.close();
  }
  // The record was written and only its confirmation was lost: the transaction goes on.
  const g = cmpFixture(),
    request = g.request();
  failWrites(g.journal, awaiting, { stored: true });
  try {
    const response = await g.service.handle(request);
    assert.equal(g.rows()[0].state, 'AWAITING_CONFIRMATION');
    assert(c.equal(g.rows()[0].response, response));
    assert(c.equal(await g.service.handle(request), response));
    assert.deepEqual(g.rejected, []);
  } finally {
    g.journal.close();
  }
});

test('CMP certConf statusInfo is parsed: rejection revokes, accepted confirms, others are refused', async () => {
  for (const [statusInfo, expected] of [
    [undefined, 'CONFIRMED'],
    [c.seq(c.integer(0)), 'CONFIRMED'],
    [c.seq(c.integer(2)), 'REJECTED'],
    [
      c.seq(
        c.integer(2),
        c.seq(c.der(12, Buffer.from('wrong subject'))),
        c.bit(Buffer.from([0x40])),
      ),
      'REJECTED',
    ],
    [c.seq(c.integer(1)), 'CMP_CONFIRM_STATUS'],
    [
      c.seq(c.integer(2), c.bit(Buffer.from([0x40])), c.seq(c.der(12, Buffer.from('x')))),
      'CMP_CONFIRM_STATUS',
    ],
    [c.octet(Buffer.from([0])), 'CMP_CONFIRM_STATUS'],
  ]) {
    const f = cmpFixture();
    try {
      const transactionID = c.random(),
        senderNonce = c.random(),
        response = verifyCMP(await f.service.handle(f.request(transactionID, senderNonce)), {
          sender: f.recipient,
          recipient: f.sender,
          publicKey: f.serverKey.publicKey,
          transactionID,
          recipNonce: senderNonce,
        }),
        certificate = response.body.children[0].children[0].children[2].children[0].children[0].raw,
        confirmation = protectCMP({
          sender: f.sender,
          recipient: f.recipient,
          privateKey: f.clientKey.privateKey,
          transactionID,
          recipNonce: response.senderNonce,
          bodyTag: 24,
          body: c.seq(
            c.seq(
              c.octet(c.sha512(certificate)),
              c.der(2, Buffer.from([255])),
              ...(statusInfo ? [statusInfo] : []),
              c.der(0xa0, p.algID(p.OID.sha512)),
            ),
          ),
        });
      if (expected.startsWith('CMP_')) {
        await assert.rejects(f.service.handle(confirmation), new RegExp(expected));
        assert.equal(f.rows()[0].state, 'AWAITING_CONFIRMATION');
        assert.equal(f.rejected.length, 0);
        continue;
      }
      await f.service.handle(confirmation);
      assert.equal(f.rows()[0].state, expected);
      assert.equal(f.rejected.length, expected === 'REJECTED' ? 1 : 0);
      if (expected === 'REJECTED') assert(c.equal(f.rejected[0].certificate, certificate));
    } finally {
      f.journal.close();
    }
  }
});

test('CMP client rejects a certificate it cannot accept so the RA revokes it', async () => {
  const f = cmpFixture(),
    wrongIssuer = c.generate('ml-dsa-87');
  try {
    const client = new CMPClient({
      privateKey: f.clientKey.privateKey,
      sender: f.sender,
      recipient: f.recipient,
      serverPublicKey: f.serverKey.publicKey,
      issuerPublicKey: wrongIssuer.publicKey,
    });
    client.post = (bytes) => f.service.handle(bytes);
    await assert.rejects(client.enroll({ csr: f.csr, profile: f.profile }));
    assert.equal(f.rows()[0].state, 'REJECTED');
    assert.equal(f.rejected.length, 1);
    assert(c.equal(f.rejected[0].certificate, f.issued[0]));
  } finally {
    f.journal.close();
  }
});

const cmpNull = c.der(5, Buffer.alloc(0));
for (const [name, bodyTag, accepted, ...refused] of [
  ['cp', 3, c.seq(), cmpNull, c.octet(c.seq()), c.set()],
  ['p10cr', 4, c.seq(), cmpNull, c.octet(c.seq()), c.set()],
  ['pkiconf', 19, cmpNull, c.seq(), c.octet(Buffer.alloc(0)), c.der(5, Buffer.from([0]))],
  ['certConf', 24, c.seq(), cmpNull, c.octet(c.seq()), c.set()],
])
  test(`CMP reads the content of a ${name} body only in its own type`, () => {
    const key = c.generate(),
      sender = p.name('Synthetic CMP Client'),
      recipient = p.name('Synthetic CMP RA'),
      read = (body) =>
        verifyCMP(protectCMP({ sender, recipient, privateKey: key.privateKey, bodyTag, body }), {
          sender,
          recipient,
          publicKey: key.publicKey,
        });
    assert.deepEqual(read(accepted).body.raw, accepted);
    for (const body of refused) assert.throws(() => read(body), { code: 'CMP_BODY' });
  });

test('CMP service and client refuse a body of another type without a change of state', async () => {
  const f = cmpFixture();
  try {
    const transactionID = c.random(),
      senderNonce = c.random(),
      initial = { sender: f.sender, recipient: f.recipient, privateKey: f.clientKey.privateKey },
      response = verifyCMP(await f.service.handle(f.request(transactionID, senderNonce)), {
        sender: f.recipient,
        recipient: f.sender,
        publicKey: f.serverKey.publicKey,
        transactionID,
        recipNonce: senderNonce,
      }),
      before = f.rows();
    await assert.rejects(
      f.service.handle(protectCMP({ ...initial, bodyTag: 4, body: cmpNull, profile: f.profile })),
      { code: 'CMP_BODY' },
    );
    await assert.rejects(
      f.service.handle(
        protectCMP({
          ...initial,
          transactionID,
          recipNonce: response.senderNonce,
          bodyTag: 24,
          body: cmpNull,
        }),
      ),
      { code: 'CMP_BODY' },
    );
    assert.deepEqual(f.rows(), before);

    // What a server with the right key answers to the request of a client.
    const answer = async (body) => {
        const client = new CMPClient({
          privateKey: f.clientKey.privateKey,
          sender: f.sender,
          recipient: f.recipient,
          serverPublicKey: f.serverKey.publicKey,
          issuerPublicKey: f.issuerKey.publicKey,
        });
        client.post = async (bytes) => {
          const request = verifyCMP(bytes, {
            sender: f.sender,
            recipient: f.recipient,
            publicKey: f.clientKey.publicKey,
          });
          return protectCMP({
            sender: f.recipient,
            recipient: f.sender,
            privateKey: f.serverKey.privateKey,
            transactionID: request.transactionID,
            recipNonce: request.senderNonce,
            bodyTag: request.bodyTag === 4 ? 3 : 19,
            body: request.bodyTag === 4 ? body : cmpNull,
          });
        };
        return client.enroll({ csr: f.csr, profile: f.profile });
      },
      minusOne = c.der(2, Buffer.from([255])),
      certified = c.seq(c.der(0xa0, f.issued[0])),
      entry = (...parts) => c.seq(c.seq(c.seq(...parts)));
    assert(c.equal(await answer(entry(minusOne, c.seq(c.integer(0)), certified)), f.issued[0]));
    for (const [body, code] of [
      [cmpNull, 'CMP_BODY'],
      [c.seq(c.integer(0)), 'CMP_RESPONSE_COUNT'],
      [c.seq(c.seq(c.integer(0))), 'CMP_CERTIFICATE_RESPONSE'],
      [entry(minusOne, c.integer(0), certified), 'CMP_CERTIFICATE_RESPONSE'],
      [entry(minusOne, c.seq(), certified), 'CMP_CERTIFICATE_RESPONSE'],
      [entry(minusOne, c.seq(c.integer(0)), c.integer(0)), 'CMP_CERTIFICATE_RESPONSE'],
      [
        entry(minusOne, c.seq(c.integer(0)), c.seq(c.der(0xa0, Buffer.alloc(0)))),
        'CMP_CERTIFICATE_RESPONSE',
      ],
    ])
      await assert.rejects(answer(body), { code });
  } finally {
    f.journal.close();
  }
});

test('CMP names the header field that is missing', () => {
  const f = cmpFixture();
  try {
    const [header, body] = c.parseDER(f.request()).children,
      without = (tag) => {
        const changed = c.seq(
          ...header.children
            .filter((field, index) => index < 3 || field.tag !== tag)
            .map((field) => field.raw),
        );
        return c.seq(
          changed,
          body.raw,
          c.der(
            0xa0,
            c.bit(
              c.sign(c.seq(changed, body.raw), f.clientKey.privateKey, {
                primitive: 'cmp.protect',
              }),
            ),
          ),
        );
      },
      read = (raw) =>
        verifyCMP(raw, {
          sender: f.sender,
          recipient: f.recipient,
          publicKey: f.clientKey.publicKey,
        });
    assert.equal(read(without(undefined)).bodyTag, 4);
    for (const [tag, code] of [
      [0xa0, 'CMP_TIME'],
      [0xa1, 'CMP_PROTECTION_ALGORITHM'],
      [0xa4, 'CMP_NONCES'],
      [0xa5, 'CMP_NONCES'],
    ])
      assert.throws(() => read(without(tag)), { code });
  } finally {
    f.journal.close();
  }
});

test('KEM possession journal row holds only a hash of the expected answer', () => {
  const journal = new Journal(),
    audience = 'https://ra.example',
    service = new KEMPossessionService({ journal, audience }),
    { publicKey, privateKey } = c.generate('ml-kem-768'),
    subjectID = c.random();
  try {
    const challenge = service.challenge(publicKey, { subjectID }),
      id = c.b64u(challenge.context.requestID),
      row = journal.get('kem-pop', id).value,
      answer = answerKEMChallenge(privateKey, challenge, { audience });
    assert.equal(Object.hasOwn(row, 'expected'), false);
    assert.equal(row.expectedHash.length, 64);
    const contains = (value) =>
      Buffer.isBuffer(value)
        ? value.includes(answer)
        : value && typeof value === 'object' && Object.values(value).some(contains);
    assert.equal(contains(row), false);
    // The stored value does not answer the challenge.
    assert.throws(
      () =>
        service.verify(challenge.context.requestID, Buffer.from(row.expectedHash), {
          subjectID,
          publicKey,
        }),
      /KEM_POP_INVALID_OR_REPLAY/,
    );
    const result = service.verify(challenge.context.requestID, answer, { subjectID, publicKey });
    assert.equal(result.possessionMode, 'DIRECT_PROOF');
    assert.throws(
      () => service.verify(challenge.context.requestID, answer, { subjectID, publicKey }),
      /KEM_POP_INVALID_OR_REPLAY/,
    );
  } finally {
    journal.close();
  }
});

function issuanceJournal(namespace, id) {
  const journal = new Journal();
  const faults = { reads: 0, writes: 0 };
  const wrap = new Proxy(journal, {
    get(target, member) {
      if (member === 'get')
        return (space, key) => {
          if (space === namespace && key === id) faults.read?.(++faults.reads);
          return journal.get(space, key);
        };
      if (member === 'put')
        return (space, key, value, revision) => {
          const put = () => journal.put(space, key, value, revision);
          if (space === namespace && key === id && faults.write)
            return faults.write(++faults.writes, value, put);
          return put();
        };
      const value = target[member];
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  return { journal, wrap, faults, close: () => journal.close(), row: () => journal.get(namespace, id) };
}

const issuanceProfile = 'CERTCONCORD-PERSON-SIGN-v1';
function issuanceFixture(protocol, callbacks = {}) {
  const acme = protocol === 'ACME',
    namespace = acme ? 'acme-order' : 'cmp',
    transactionID = c.random(),
    id = c.b64u(transactionID),
    storage = issuanceJournal(namespace, id),
    holder = c.generate(),
    issuer = c.generate('ml-dsa-87'),
    subject = p.name('Synthetic issuance subject'),
    san = p.extension('2.5.29.17', c.seq(c.der(0x82, Buffer.from('document.example')))),
    csr = createCSR({
      subject, publicKey: holder.publicKey, privateKey: holder.privateKey,
      attributes: acme ? [p.attribute('1.2.840.113549.1.9.14', c.seq(san))] : [],
    }),
    certificate = p.issueCertificate({
      publicKey: holder.publicKey, subject, issuer: p.name('Synthetic issuance root'),
      serial: 1, profileID: issuanceProfile, extraExtensions: acme ? [san] : [],
    }, issuer.privateKey),
    issue = async () => {
      await callbacks.issuing?.();
      return certificate;
    },
    callbacksSeen = [],
    reject = (bytes, context) => {
      callbacksSeen.push({ bytes, context });
      return callbacks.rejected?.(bytes, context);
    };
  const { journal, wrap } = storage;
  let service, submit, fetch, confirm, accountID;
  if (acme) {
    const baseURL = 'https://ra.example',
      account = classicalFixtureKey('ec'),
      auth = baseURL + '/authz/' + id;
    accountID = baseURL + '/account/synthetic';
    service = new ACMEService({
      baseURL, journal: wrap, profiles: [issuanceProfile], authorizeFinalize: async () => true, issue,
      revoke: ({ certificate, ...context }) => reject(certificate, context),
      rejectIssuance: callbacks.noCleanup ? undefined : (context) => reject(undefined, context),
    });
    journal.put('acme-account', accountID, { status: 'valid', jwk: publicJWK(account.publicKey) });
    journal.put('acme-authorization', id, { status: 'valid', expiresAt: c.now() + 300 });
    journal.put(namespace, id, {
      account: accountID, status: 'ready', expires: new Date((c.now() + 300) * 1000).toISOString(),
      authorizations: [auth], identifiers: [{ type: 'dns', value: 'document.example' }],
      profile: issuanceProfile,
    });
    const post = (path, payload) => {
      const [header, body, signature] = signJWS(
        payload === null ? Buffer.alloc(0) : payload, account.privateKey,
        { alg: 'ES256', kid: accountID, nonce: service.nonce(), url: baseURL + path },
      ).split('.');
      return service.handle(path, { protected: header, payload: body, signature });
    };
    submit = () => post('/finalize/' + id, { csr: c.b64u(csr) });
    fetch = (kind = 'certificate') => post('/' + kind + '/' + id, null);
  } else {
    const client = c.generate(),
      server = c.generate('ml-dsa-87'),
      clientName = p.name('Synthetic CMP client'),
      sender = p.name('Synthetic CMP RA'),
      protect = (bodyTag, body, extra) => protectCMP({
        sender: clientName, recipient: sender, privateKey: client.privateKey,
        transactionID, senderNonce: c.random(), bodyTag, body, ...extra,
      }),
      request = protect(4, csr, { profile: issuanceProfile });
    const options = {
      journal: wrap, privateKey: server.privateKey, sender, clientName,
      clientPublicKey: client.publicKey, profiles: [issuanceProfile],
      authorize: async () => true, issue, rejectCertificate: reject,
    };
    service = new CMPService(options);
    const peer = new CMPService({ ...options, journal });
    submit = () => service.handle(request);
    fetch = () => peer.handle(request);
    confirm = (nonce) => peer.handle(protect(24, c.seq(c.seq(
      c.octet(c.sha512(certificate)), c.der(2, Buffer.from([255])),
      c.der(0xa0, p.algID(p.OID.sha512)),
    )), { recipNonce: nonce }));
  }
  return {
    ...storage, namespace, id, csr, service, submit, fetch, confirm, certificate, callbacksSeen,
    accountID, acme,
  };
}

function deferred() {
  let resolve;
  const promise = new Promise((finish) => (resolve = finish));
  return { promise, resolve };
}
const completedWrite = (value) => value.status === 'valid' || value.state === 'AWAITING_CONFIRMATION';
const failureWrite = (value) => value.status === 'invalid' || ['REVOKING', 'REJECTED'].includes(value.state);

async function issuanceCase(protocol, commit, readMode, save, callback, expiry) {
  const issuing = deferred(), deliver = deferred(), cleaning = deferred(), finish = deferred();
  const f = issuanceFixture(protocol, {
    issuing: () => (issuing.resolve(), deliver.promise),
    async rejected(bytes) {
      if (!bytes && expiry === 'during' && f.callbacksSeen.length === 1) {
        cleaning.resolve();
        await finish.promise;
      }
      if (bytes && callback === 'fails') throw Error('rejection failed');
    },
  });
  const writeError = Error('completing write failed'), readError = Error('read failed');
  const label = [protocol, commit, readMode, save, callback, expiry].join(', ');
  let original, attempted = false, failureWrites = 0, readAttempts = 0;
  const arm = () => {
    f.faults.read = () => {
      if (!attempted) return;
      readAttempts++;
      if (readMode === 'all fail' || (readMode === 'first fails' && readAttempts === 1))
        throw readError;
    };
    f.faults.write = (_, value, put) => {
      if (completedWrite(value)) {
        attempted = true;
        try {
          if (commit === 'not stored') throw writeError;
          const result = put();
          if (commit === 'lost confirmation') throw writeError;
          return result;
        } catch (error) {
          original = error;
          throw error;
        }
      }
      if (attempted && failureWrite(value)) {
        failureWrites++;
        if (save === 'fails') throw Error('failure record failed');
      }
      return put();
    };
  };
  try {
    const submission = f.submit().then((value) => ({ value }), (error) => ({ error }));
    await issuing.promise;
    let outcome;
    if (expiry === 'none') {
      arm();
      deliver.resolve();
      outcome = await submission;
    } else {
      await later(301, async () => {
        const expiring = f.service.expire();
        if (expiry === 'before') await expiring;
        else await cleaning.promise;
        arm();
        deliver.resolve();
        try {
          outcome = await submission;
        } finally {
          f.faults.read = f.faults.write = undefined;
          finish.resolve();
          await expiring;
        }
      });
    }
    f.faults.read = f.faults.write = undefined;
    assert(attempted, label);
    const shouldStore = expiry === 'none' && commit !== 'not stored',
      shouldReturn = shouldStore && (commit === 'stored' || readMode === 'work'),
      unknown = Boolean(original) && readMode !== 'work',
      row = f.row().value;
    assert.equal(Object.hasOwn(outcome, 'value'), shouldReturn, label);
    const recorded = f.acme
      ? c.equal(row.certificateHash, c.sha512(f.certificate))
      : c.equal(row.certificate, f.certificate);
    const delivered = recorded && (f.acme ? row.status === 'valid' : Boolean(row.response));
    assert.equal(delivered, shouldStore, label);
    if (delivered) {
      const fetched = await f.fetch();
      if (f.acme) assert(c.equal(new X509Certificate(fetched.body).raw, f.certificate), label);
      else assert(c.equal(fetched, row.response), label);
      assert(!f.callbacksSeen.some(({ bytes }) => c.equal(bytes, f.certificate)), label);
    }
    if (unknown) {
      assert.equal(outcome.error, original, label);
      assert.equal(readAttempts, 1, label);
      assert.equal(failureWrites, 0, label);
      assert(!f.callbacksSeen.some(({ bytes }) => bytes), label);
    } else if (!shouldReturn) {
      const unrecorded = callback === 'fails' && save === 'fails';
      if (unrecorded) {
        assert.equal(outcome.error.code, protocol + '_ISSUANCE_UNRECORDED', label);
        assert.equal(outcome.error.cause, original, label);
      } else assert.equal(outcome.error, original, label);
    }
    await later(602, () => f.service.expire()).catch((error) => {
      assert.equal(error.message, 'rejection failed', label);
      assert.equal(callback, 'fails', label);
    });
    if (!delivered) {
      const retained = f.acme
        ? c.equal(f.row().value.certificateHash, c.sha512(f.certificate))
        : c.equal(f.row().value.certificate, f.certificate);
      assert(retained || f.callbacksSeen.some(({ bytes, context }) =>
        c.equal(bytes, f.certificate) || c.equal(context?.csr, f.csr)), label);
    }
    return shouldReturn ? 'returned' : unknown ? 'unknown'
      : outcome.error === original ? 'original error' : 'unrecorded';
  } finally {
    finish.resolve();
    f.close();
  }
}

for (const protocol of ['ACME', 'CMP']) {
  test(protocol + ' completion and cleanup fault table', async () => {
    const counts = { returned: 0, unknown: 0, 'original error': 0, unrecorded: 0 };
    for (const commit of ['stored', 'not stored', 'lost confirmation'])
      for (const readMode of ['work', 'first fails', 'all fail'])
        for (const save of ['work', 'fails'])
          for (const callback of ['works', 'fails'])
            for (const expiry of ['none', 'before', 'during'])
              counts[await issuanceCase(protocol, commit, readMode, save, callback, expiry)]++;
    assert.deepEqual({ combinations: Object.values(counts).reduce((sum, n) => sum + n), ...counts },
      { combinations: 108, returned: 16, unknown: 64, 'original error': 21, unrecorded: 7 });
  });
}

for (const protocol of ['ACME', 'CMP']) {
  test(protocol + ' failure does not replace a foreign row', async () => {
    for (const replacement of protocol === 'ACME'
      ? [{ status: 'valid', certificateHash: c.random(64) }, { status: 'processing', csrHash: c.random(64) },
          { status: 'invalid', csrHash: c.random(64) }]
      : [
          { state: 'PENDING_ISSUE', csr: c.random() },
          { state: 'CONFIRMED', certificate: c.random(), response: c.random() },
        ]) {
      const f = issuanceFixture(protocol);
      try {
        let before;
        f.faults.write = (_, value, put) => {
          if (completedWrite(value)) {
            const row = f.row();
            f.journal.put(f.namespace, f.id, { ...row.value, ...replacement }, row.revision);
            before = c.dcbor(f.row());
          }
          return put();
        };
        await assert.rejects(f.submit(), { code: 'CAS_CONFLICT' });
        assert.deepEqual(c.dcbor(f.row()), before);
        assert.deepEqual(f.callbacksSeen.map(({ bytes }) => bytes), [f.certificate]);
      } finally {
        f.close();
      }
    }
  });

  test(protocol + ' reports an unrecorded issuance with the completion error as its cause', async () => {
    for (const retryWorks of [false, true]) {
      const original = Error('completing write failed');
      const f = issuanceFixture(protocol, { rejected: () => { throw Error('callback failed'); } });
      let attempts = 0;
      try {
        f.faults.write = (_, value, put) => {
          if (completedWrite(value)) throw original;
          if (failureWrite(value) && (++attempts === 1 || !retryWorks))
            throw Error('failure record failed');
          return put();
        };
        await assert.rejects(f.submit(), (error) => retryWorks ? error === original
          : error instanceof c.ProtocolError && error.code === protocol + '_ISSUANCE_UNRECORDED' &&
            error.cause === original);
        assert.equal(attempts, 2);
      } finally {
        f.close();
      }
    }
  });

  test(protocol + ' expiry continues past a failed take or callback', async () => {
    for (const failure of ['take', 'callback']) {
      const error = Error(failure);
      const f = issuanceFixture(protocol, {
        rejected(_, context) {
          if (failure === 'callback' && (context.orderID ?? context.transactionID) === f.id)
            throw error;
        },
      });
      const ids = [f.id, f.id + '-b', f.id + '-c'];
      try {
        for (const id of ids) {
          const revision = f.journal.get(f.namespace, id)?.revision ?? -1;
          f.journal.put(f.namespace, id, f.acme ? {
            status: 'processing', csr: f.csr, csrHash: c.sha512(f.csr),
            expires: new Date(0).toISOString(), account: f.accountID,
          } : { state: 'PENDING_ISSUE', csr: f.csr, expiresAt: 0 }, revision);
        }
        if (failure === 'take') f.faults.write = () => { throw error; };
        await assert.rejects(f.service.expire(), (caught) => caught === error);
        assert.deepEqual(f.callbacksSeen.map(({ context }) => context.orderID ?? context.transactionID),
          failure === 'take' ? ids.slice(1) : ids);
        for (const id of ids.slice(1)) {
          const { value } = f.journal.get(f.namespace, id);
          assert.equal(value.status ?? value.state, f.acme ? 'invalid' : 'EXPIRED');
        }
      } finally {
        f.close();
      }
    }
  });
}

test('CMP recognizes a lost completion reply after a peer has confirmed the certificate', async () => {
  const f = issuanceFixture('CMP');
  let repeated, confirmation, enrolled;
  try {
    f.faults.write = (_, value, put) => {
      const revision = put();
      if (completedWrite(value)) {
        enrolled = value.response;
        repeated = f.fetch();
        confirmation = f.confirm(value.nonce);
        throw Error('lost completion reply');
      }
      return revision;
    };
    assert.deepEqual(await f.submit(), enrolled);
    assert.deepEqual(await repeated, enrolled);
    assert.deepEqual(await confirmation, f.row().value.response);
    assert.equal(f.row().value.state, 'CONFIRMED');
    assert.deepEqual(f.callbacksSeen, []);
  } finally {
    f.close();
  }
});

test('ACME and CMP cleanup report the first error and leave requests that have not expired', async () => {
  for (const protocol of ['ACME', 'CMP']) {
    const f = issuanceFixture(protocol, {
      rejected: (_, context) => { throw Error(context.orderID ?? context.transactionID); },
    });
    try {
      const put = (id, seconds) => f.journal.put(f.namespace, id, f.acme ? {
        status: 'processing', csr: f.csr, csrHash: c.sha512(f.csr), account: f.accountID,
        expires: new Date((c.now() + seconds) * 1000).toISOString(),
      } : { state: 'PENDING_ISSUE', csr: f.csr, expiresAt: c.now() + seconds });
      put('later', 300);
      const before = c.dcbor(f.journal.get(f.namespace, 'later'));
      await f.service.expire();
      put('a', -1);
      put('b', -1);
      const ids = f.journal.list(f.namespace).map(({ id }) => id).filter((id) => ['a', 'b'].includes(id));
      await assert.rejects(f.service.expire(), { message: ids[0] });
      assert.deepEqual(f.callbacksSeen.map(({ context }) => context.orderID ?? context.transactionID), ids);
      assert.deepEqual(c.dcbor(f.journal.get(f.namespace, 'later')), before);
    } finally {
      f.close();
    }
  }
});

test('CMP cleanup by state of the row', async () => {
  const f = issuanceFixture('CMP', {
    rejected: (_, { transactionID }) => { if (transactionID === 'failing') throw Error('callback failed'); },
  });
  try {
    const at = c.now(), base = { csr: f.csr, expiresAt: at }, { certificate } = f;
    const rows = {
      pending: { state: 'PENDING_ISSUE' },
      unconfirmed: { state: 'AWAITING_CONFIRMATION', certificate, response: c.random() },
      failing: { state: 'AWAITING_CONFIRMATION', certificate, response: c.random() },
      requested: { state: 'PROCESSING' },
      confirmed: { state: 'CONFIRMED', certificate },
      later: { state: 'AWAITING_CONFIRMATION', certificate, expiresAt: at + 1 },
    };
    for (const [id, row] of Object.entries(rows)) f.journal.put('cmp', id, { ...base, ...row });
    // A row that is deleted after the list was read is not an error.
    const list = f.journal.list;
    f.journal.list = function (...args) { return [{ id: 'deleted' }, ...list.apply(this, args)]; };
    const original = Date.now;
    Date.now = () => at * 1000;
    try {
      await assert.rejects(f.service.expire(), { message: 'callback failed' });
    } finally {
      Date.now = original;
    }
    assert.deepEqual(Object.fromEntries(f.callbacksSeen.map(({ bytes, context }) =>
      [context.transactionID, bytes])), { failing: certificate, pending: undefined, unconfirmed: certificate });
    assert(f.callbacksSeen.every(({ context }) => c.equal(context.csr, f.csr)));
    assert.deepEqual(Object.fromEntries(Object.keys(rows).map((id) => [id, f.journal.get('cmp', id).value.state])), {
      pending: 'EXPIRED', unconfirmed: 'EXPIRED', failing: 'REVOKING', requested: 'EXPIRED',
      confirmed: 'CONFIRMED', later: 'AWAITING_CONFIRMATION',
    });
  } finally {
    f.close();
  }
});

test('ACME serves an expired order to its account only when it is completed', async () => {
  for (const status of ['valid', 'ready', 'processing', 'pending', 'invalid'])
    for (const [expired, foreign] of [[false, false], [true, false], [true, true], [false, true]]) {
      const f = issuanceFixture('ACME'), label = [status, expired, foreign].join(', ');
      try {
        const { value, revision } = f.row();
        f.journal.put(f.namespace, f.id, { ...value, status, certificatePEM: 'synthetic certificate',
          expires: new Date((c.now() + (expired ? -1 : 300)) * 1000).toISOString(),
          ...(foreign ? { account: f.accountID + '-other' } : {}) }, revision);
        const served = !foreign && (!expired || status === 'valid');
        // Its authorizations are valid, so a pending order is ready.
        if (served) assert.equal((await f.fetch('order')).json.status, status === 'pending' ? 'ready' : status, label);
        else await assert.rejects(f.fetch('order'), { message: 'ACME_ORDER_STATE' }, label);
        if (served && status === 'valid') assert.equal((await f.fetch()).status, 200, label);
        else await assert.rejects(f.fetch(),
          { message: served ? 'ACME_CERTIFICATE_STATE' : 'ACME_ORDER_STATE' }, label);
      } finally {
        f.close();
      }
    }
});

test('ACME cleanup takes an order at the second of its expiry', async () => {
  const f = issuanceFixture('ACME');
  try {
    const at = c.now(), original = Date.now;
    for (const [id, expires] of [['due', at], ['later', at + 1]])
      f.journal.put(f.namespace, id, { status: 'processing', csr: f.csr, csrHash: c.sha512(f.csr),
        account: f.accountID, expires: new Date(expires * 1000).toISOString() });
    Date.now = () => at * 1000;
    try {
      await f.service.expire();
    } finally {
      Date.now = original;
    }
    assert.deepEqual(['due', 'later'].map((id) => f.journal.get(f.namespace, id).value.status),
      ['invalid', 'processing']);
  } finally {
    f.close();
  }
});

test('ACME does not take a failed order with this certificate for a completed one', async () => {
  const f = issuanceFixture('ACME'), original = Error('completing write failed');
  try {
    f.faults.write = (_, value, put) => {
      if (!completedWrite(value)) return put();
      f.journal.put(f.namespace, f.id, { ...value, csrHash: c.sha512(f.csr), status: 'invalid' }, f.row().revision);
      throw original;
    };
    await assert.rejects(f.submit(), (error) => error === original);
    assert.deepEqual(f.callbacksSeen.map(({ bytes }) => bytes), [f.certificate]);
    assert.equal(f.row().value.certificateRevoked, true);
  } finally {
    f.close();
  }
});

test('a failed issuance without a certificate reports its own error when nothing can be recorded', async () => {
  for (const protocol of ['ACME', 'CMP']) {
    const f = issuanceFixture(protocol, { rejected: () => { throw Error('callback failed'); } });
    try {
      f.faults.write = (_, value, put) => {
        if (failureWrite(value)) throw Error('failure record failed');
        return put();
      };
      f.service.issue = async () => ({ value: 'not a certificate' });
      await assert.rejects(f.submit(), (error) => /^ERR_INVALID_ARG/.test(error.code));
    } finally {
      f.close();
    }
  }
});

test('CMP does not return a response that its row does not have', async () => {
  const f = issuanceFixture('CMP'), original = Error('completing write failed');
  try {
    f.faults.write = (_, value, put) => {
      if (!completedWrite(value)) return put();
      const { response, ...rest } = value;
      f.journal.put(f.namespace, f.id, { ...rest, state: 'REVOKING' }, f.row().revision);
      throw original;
    };
    await assert.rejects(f.submit(), (error) => error === original);
    assert.deepEqual(f.callbacksSeen.map(({ bytes }) => bytes), [f.certificate]);
  } finally {
    f.close();
  }
});

test('ACME and CMP return a completed issuance whose row was changed since then', async () => {
  for (const [protocol, changes] of [
    ['CMP', { state: 'CONFIRMED' }],
    ['CMP', { state: 'REJECTED' }],
    ['CMP', { state: 'EXPIRED' }],
    ['CMP', { state: 'REVOKING' }],
    ['ACME', { certificateRevoked: true }],
  ]) {
    const f = issuanceFixture(protocol), label = protocol + JSON.stringify(changes);
    try {
      let changed;
      f.faults.write = (_, value, put) => {
        if (!completedWrite(value)) return put();
        put();
        f.journal.put(f.namespace, f.id, { ...value, ...changes }, f.row().revision);
        changed = c.dcbor(f.row());
        throw Error('lost completion reply');
      };
      await f.submit();
      assert.deepEqual(c.dcbor(f.row()), changed, label);
      assert.deepEqual(f.callbacksSeen, [], label);
    } finally {
      f.close();
    }
  }
});

test('ACME and CMP recognize a failure record that was stored without a confirmation', async () => {
  for (const protocol of ['ACME', 'CMP']) {
    const original = Error('completing write failed');
    const f = issuanceFixture(protocol, { rejected: () => { throw Error('callback failed'); } });
    let lost = false;
    try {
      f.faults.write = (_, value, put) => {
        if (completedWrite(value)) throw original;
        const revision = put();
        if (failureWrite(value) && !lost) {
          lost = true;
          throw Error('lost reply of the failure record');
        }
        return revision;
      };
      await assert.rejects(f.submit(), (error) => error === original);
      const { value } = f.row();
      assert.equal(value.status ?? value.state, f.acme ? 'invalid' : 'REVOKING');
    } finally {
      f.close();
    }
  }
});

test('ACME keeps the CSR private and cannot finalize an order after cleanup takes it', async () => {
  const issuing = deferred(), deliver = deferred(), cleaning = deferred(), finish = deferred();
  const f = issuanceFixture('ACME', {
    issuing: () => (issuing.resolve(), deliver.promise),
    rejected: (bytes) => bytes ? undefined : (cleaning.resolve(), finish.promise),
  });
  try {
    const submission = assert.rejects(f.submit(), { code: 'CAS_CONFLICT' });
    await issuing.promise;
    const processing = f.row();
    assert.deepEqual(processing.value.csr, f.csr);
    const { json } = await f.fetch('order');
    assert.equal(json.status, 'processing');
    assert.equal(Object.hasOwn(json, 'csr'), false);
    await later(301, async () => {
      const expiring = f.service.expire();
      try {
        await cleaning.promise;
        assert.deepEqual(f.row(), { ...processing, revision: processing.revision + 1 });
        deliver.resolve();
        await submission;
        assert.equal(f.row().value.status, 'invalid');
        assert.equal(Object.hasOwn(f.row().value, 'csr'), false);
        assert.deepEqual(f.callbacksSeen[0].context,
          { csr: f.csr, accountID: f.accountID, orderID: f.id });
        assert.deepEqual(f.callbacksSeen[1].bytes, f.certificate);
      } finally {
        finish.resolve();
        await expiring;
      }
    });
    assert.equal(f.row().value.certificateRevoked, true);
  } finally {
    f.close();
  }
});

test('ACME expiry leaves legacy orders without a CSR and deployments without cleanup alone', async () => {
  for (const noCleanup of [false, true]) {
    const f = issuanceFixture('ACME', { noCleanup });
    try {
      const ready = f.row();
      f.journal.put(f.namespace, f.id, {
        ...ready.value, status: 'processing', expires: new Date(0).toISOString(),
        ...(noCleanup ? { csr: f.csr } : {}),
      }, ready.revision);
      const before = f.row();
      await f.service.expire();
      assert.deepEqual(f.row(), before);
      assert.deepEqual(f.callbacksSeen, []);
    } finally {
      f.close();
    }
  }
  assert.throws(() => new ACMEService({
    authorizeFinalize() {}, issue() {}, revoke() {}, rejectIssuance: null,
  }), { code: 'ACME_RA_CALLBACKS_REQUIRED' });
});

test('ACME and CMP accept an issuance that arrives late before cleanup', async () => {
  for (const protocol of ['ACME', 'CMP']) {
    const issuing = deferred(), deliver = deferred();
    const f = issuanceFixture(protocol, { issuing: () => (issuing.resolve(), deliver.promise) });
    try {
      const submission = f.submit();
      await issuing.promise;
      await later(301, async () => {
        deliver.resolve();
        await submission;
      });
      const { value } = f.row();
      assert.equal(value.status ?? value.state, f.acme ? 'valid' : 'AWAITING_CONFIRMATION');
      assert.deepEqual(f.callbacksSeen, []);
      if (f.acme) await later(301, async () => {
        const { body } = await f.fetch();
        assert(c.equal(new X509Certificate(body).raw, f.certificate));
        assert.equal((await f.fetch('order')).json.status, 'valid');
        await f.service.expire();
        assert.deepEqual(f.row().value, value);
      });
      else {
        // The time of the client starts when the certificate is there.
        assert(value.expiresAt >= c.now() + 301 + 299);
      }
    } finally {
      f.close();
    }
  }
});

test('ACME and CMP handle binding failures without reading whether the write completed', async () => {
  const wrong = c.generate(), ca = c.generate('ml-dsa-87');
  const wrongCertificate = p.issueCertificate({
    publicKey: wrong.publicKey, subject: p.name('Wrong synthetic subject'),
    issuer: p.name('Synthetic issuance root'), serial: 2, profileID: issuanceProfile,
  }, ca.privateKey);
  for (const protocol of ['ACME', 'CMP']) {
    const f = issuanceFixture(protocol);
    try {
      f.service.issue = async () => {
        f.faults.read = (n) => {
          if (n === 1) throw Error('failure record read failed');
        };
        return wrongCertificate;
      };
      await assert.rejects(f.submit(), {
        code: f.acme ? 'ACME_CERTIFICATE_KEY' : 'CMP_ISSUED_BINDING',
      });
      assert.deepEqual(f.callbacksSeen.map(({ bytes }) => bytes), [wrongCertificate]);
      assert.equal(f.row().value.status ?? f.row().value.state, f.acme ? 'invalid' : 'REJECTED');
    } finally {
      f.close();
    }
  }
});

test('ACME and CMP do not record a certificate when the issuer returns a non-byte value', async () => {
  for (const protocol of ['ACME', 'CMP']) {
    const f = issuanceFixture(protocol);
    try {
      f.service.issue = async () => ({ value: 'not a certificate' });
      await assert.rejects(f.submit(), { code: 'ERR_INVALID_ARG_TYPE' });
      const { value } = f.row();
      assert.equal(Object.hasOwn(value, 'certificate'), false);
      assert.equal(Object.hasOwn(value, 'certificateHash'), false);
      assert.equal(f.callbacksSeen.some(({ bytes }) => bytes !== undefined), false);
    } finally {
      f.close();
    }
  }
});
