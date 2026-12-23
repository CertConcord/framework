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
      if (req.method === 'HEAD' && req.url === '/new-nonce') {
        res.writeHead(200, { 'replay-nonce': service.nonce() });
        return res.end();
      }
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

function cmpFixture({ mode = 'normal', rejectFails = false } = {}) {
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
      return certificate;
    },
    rejectCertificate: async (certificate, context) => {
      rejected.push({ certificate, context });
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
