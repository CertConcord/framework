import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { issueCRL, issueOCSP, ocspRequest, verifyCRL, verifyOCSP } from './revocation.mjs';
import { protectCMP, verifyCMP } from './cmp.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { bindClassicalFixture, classicalFixtureKey } from './classical-fixtures.mjs';
import {
  O,
  absentCapability,
  attr,
  cmsView,
  decision,
  epoch,
  fixture,
  loadCAdES,
  opensslAvailable,
} from './cades-fixtures.mjs';
import { independentDSS, plainPDF } from './pades-fixtures.mjs';
import { inspectPAdESContainer } from './pades-structure.mjs';

// ASN.1 time text is ASCII. An octet above 0x7F whose low seven bits are a digit or Z is not the
// character those bits spell. Every object here is signed over the changed octets, so only the
// character can be at fault, and each reader gets a legal control first.
const CODE = 'INVALID/DER_TIME_CHARACTER';
const outcome = (check) => {
  let result;
  try {
    result = check();
  } catch (error) {
    result = verificationOutcome(error);
  }
  return result?.overall && result.overall !== 'VALID'
    ? `${result.overall}/${result.reason}`
    : 'VALID';
};
/** The time element with the high bit set in its first, a middle or its last octet. */
const high = (raw, place) => {
  const { tag, value } = c.parseDER(raw),
    changed = Buffer.from(value);
  changed[{ first: 0, middle: 6, last: changed.length - 1 }[place]] |= 0x80;
  return c.der(tag, changed);
};
const places = ['first', 'middle', 'last'];
/** Replace one element, found by its path of child positions, and return the new encoding. */
const replaceAt = (node, [index, ...rest], change) =>
  c.der(
    node.tag,
    Buffer.concat(
      node.children.map((child, i) =>
        i !== index ? child.raw : rest.length ? replaceAt(child, rest, change) : change(child.raw),
      ),
    ),
  );
const issuer = p.name('Time characters'),
  key = bindClassicalFixture(classicalFixtureKey('ec')),
  at = epoch;

test('the validity period of an X.509 certificate', () => {
  const root = c.generate('ml-dsa-87'),
    tbs = p.tbsCertificate({
      publicKey: c.generate('ml-dsa-65').publicKey,
      subject: p.name('Subject'),
      issuer,
      serial: 5,
      notBefore: at - 100,
      notAfter: at + 100,
      signatureAlgorithm: 'ml-dsa-87',
      profileID: 'CERTCONCORD-PERSON-SIGN-v1',
    }),
    check = (changed) =>
      outcome(() =>
        p.validateCertificate(
          p.certificateFromTBS(changed, 'ml-dsa-87', c.sign(changed, root.privateKey)),
          root.publicKey,
          { at, profileID: 'CERTCONCORD-PERSON-SIGN-v1' },
        ),
      );
  assert.equal(check(tbs), 'VALID');
  for (const field of [0, 1])
    for (const place of places)
      assert.equal(
        check(replaceAt(c.parseDER(tbs), [4, field], (raw) => high(raw, place))),
        CODE,
        `${field} ${place}`,
      );
});

test('the times of a CRL', () => {
  const raw = issueCRL({
      issuer,
      privateKey: key.privateKey,
      number: 1n,
      thisUpdate: at,
      nextUpdate: at + 100,
      entries: [{ serial: 7, reason: 1, revokedAt: at - 50, invalidityDate: at - 60 }],
    }),
    [tbs, algorithm] = c.parseDER(raw).children,
    check = (changed, serial) =>
      outcome(() =>
        verifyCRL(c.seq(changed, algorithm.raw, c.bit(c.sign(changed, key.privateKey))), {
          issuer,
          publicKey: key.publicKey,
          serial,
          at: at + 1,
          knowledgeTime: at + 1,
        }),
      ),
    entry = tbs.children[5].children[0],
    dated = entry.children[2].children.findIndex(
      (extension) => c.oidText(extension.children[0]) === '2.5.29.24',
    );
  assert.equal(check(tbs.raw, 8n), 'VALID');
  assert.equal(check(tbs.raw, 7n), 'INVALID/CRL_REVOKED');
  for (const [path, inner] of [[[3]], [[4]], [[5, 0, 1]], [[5, 0, 2, dated, 1], true]])
    for (const place of places)
      for (const serial of [7n, 8n])
        assert.equal(
          check(
            replaceAt(tbs, path, (value) =>
              inner ? c.octet(high(c.parseDER(value).value, place)) : high(value, place),
            ),
            serial,
          ),
          CODE,
          `${path} ${place} ${serial}`,
        );
});

test('the times of an OCSP response', () => {
  const request = ocspRequest({ issuer, issuerPublicKey: key.publicKey, serial: 7 }),
    raw = issueOCSP(request.raw, {
      issuer,
      issuerPublicKey: key.publicKey,
      privateKey: key.privateKey,
      records: new Map([['7', { status: 'REVOKED', revokedAt: at - 50, reason: 1 }]]),
      thisUpdate: at,
      clock: { read: () => ({ genTime: at }) },
      nextUpdate: at + 100,
    }),
    outer = c.parseDER(raw).children,
    response = outer[1].children[0].children,
    [tbs, algorithm] = c.parseDER(response[1].value).children,
    check = (changed) =>
      outcome(() =>
        verifyOCSP(
          c.seq(
            outer[0].raw,
            c.der(
              0xa0,
              c.seq(
                response[0].raw,
                c.octet(c.seq(changed, algorithm.raw, c.bit(c.sign(changed, key.privateKey)))),
              ),
            ),
          ),
          {
            request: request.raw,
            issuerPublicKey: key.publicKey,
            at: at + 1,
            knowledgeTime: at + 1,
          },
        ),
      );
  assert.equal(check(tbs.raw), 'INVALID/OCSP_REVOKED');
  for (const path of [[1], [2, 0, 1, 0], [2, 0, 2], [2, 0, 3, 0]])
    for (const place of places)
      assert.equal(
        check(replaceAt(tbs, path, (value) => high(value, place))),
        CODE,
        `${path} ${place}`,
      );
});

test('the message time of a CMP message', () => {
  const sender = p.name('Sender'),
    recipient = p.name('Recipient'),
    pair = c.generate('ml-dsa-65'),
    transactionID = Buffer.alloc(32, 1),
    raw = protectCMP({
      sender,
      recipient,
      privateKey: pair.privateKey,
      transactionID,
      bodyTag: 19,
      body: c.der(5, Buffer.alloc(0)),
      messageTime: at,
    }),
    [header, body] = c.parseDER(raw).children,
    check = (changed) =>
      outcome(() => {
        verifyCMP(
          c.seq(
            changed,
            body.raw,
            c.der(0xa0, c.bit(c.sign(c.seq(changed, body.raw), pair.privateKey))),
          ),
          { sender, recipient, publicKey: pair.publicKey, transactionID, at },
        );
        return { overall: 'VALID' };
      });
  assert.equal(check(header.raw), 'VALID');
  for (const place of places)
    assert.equal(check(replaceAt(header, [3, 0], (value) => high(value, place))), CODE, place);
});

const api = await loadCAdES(),
  selected = { skip: !opensslAvailable || (!api && absentCapability) };
test('the signing time of a CAdES signature and the CRLs of CAdES and PAdES', selected, (t) => {
  const f = fixture();
  t.after(() => f.close());
  const { b, t: timestamped } = f.lifecycle(api),
    result = (cms, level, changes) => {
      const { overall, reason } = decision(api, f, cms, level, changes);
      return overall === 'VALID' ? 'VALID' : `${overall}/${reason}`;
    };
  assert.equal(result(b, 'B'), 'VALID');
  for (const place of places) {
    const signed = Buffer.concat(
        cmsView(b).signed.map((a) =>
          c.oidText(a.children[0]) === O.signingTime
            ? attr(O.signingTime, high(a.children[1].children[0].raw, place))
            : a.raw,
        ),
      ),
      signature = c.octet(c.sign(c.der(0x31, signed), f.signer.privateKey)),
      root = c.parseDER(b),
      signers = root.children[1].children[0].children.length - 1,
      changed = replaceAt(root, [1, 0, signers, 0], (raw) =>
        c.seq(
          ...c
            .parseDER(raw)
            .children.map((field, i) =>
              i === 3 ? c.der(0xa0, signed) : i === 5 ? signature : field.raw,
            ),
        ),
      );
    assert.equal(result(changed, 'B'), CODE, place);
  }
  assert.equal(result(timestamped, 'T'), 'VALID');
  const status = f.crl({ entries: [{ serial: 999, revokedAt: epoch, invalidityDate: epoch }] }),
    [tbs, algorithm] = c.parseDER(status).children,
    dated = tbs.children[5].children[0].children[2].children.findIndex(
      (extension) => c.oidText(extension.children[0]) === '2.5.29.24',
    ),
    current = (changed) =>
      result(timestamped, 'T', {
        policy: f.policy({
          currentMaterial: f.material(
            c.seq(changed, algorithm.raw, c.bit(c.sign(changed, f.root.privateKey))),
          ),
        }),
      });
  assert.equal(current(tbs.raw), 'VALID');
  const contained = (changed) =>
    outcome(() => {
      const crl = c.seq(changed, algorithm.raw, c.bit(c.sign(changed, f.root.privateKey)));
      inspectPAdESContainer(independentDSS(plainPDF(), { crls: [crl] }));
    });
  assert.equal(contained(tbs.raw), 'VALID');
  const seen = new Set();
  for (const [path, inner] of [[[3]], [[4]], [[5, 0, 1]], [[5, 0, 2, dated, 1], true]])
    for (const place of places) {
      const changed = replaceAt(tbs, path, (value) =>
        inner ? c.octet(high(c.parseDER(value).value, place)) : high(value, place),
      );
      seen.add(current(changed));
      // PAdES reads the extensions of a DSS CRL only when the CRL is used.
      if (!inner) seen.add(contained(changed));
    }
  assert.deepEqual([...seen], [CODE]);
});

test('CMP validates the selected body wrapper types', () => {
  const sender = p.name('Sender'),
    recipient = p.name('Recipient'),
    pair = c.generate('ml-dsa-65'),
    read = (bodyTag, body) =>
      verifyCMP(
        protectCMP({
          sender,
          recipient,
          privateKey: pair.privateKey,
          transactionID: Buffer.alloc(32, 1),
          bodyTag,
          body,
          messageTime: at,
        }),
        { sender, recipient, publicKey: pair.publicKey, at },
      );
  for (const tag of [3, 4, 24]) {
    assert.equal(read(tag, c.seq()).body.tag, 48);
    assert.throws(() => read(tag, c.octet(Buffer.alloc(0))), { code: 'CMP_BODY' });
  }
  assert.equal(read(19, c.der(5, Buffer.alloc(0))).body.tag, 5);
  assert.throws(() => read(19, c.der(5, Buffer.alloc(1))), { code: 'CMP_BODY' });
  assert.throws(() => read(19, c.seq()), { code: 'CMP_BODY' });
  assert.equal(read(20, c.octet(Buffer.alloc(0))).body.tag, 4);
});

test('CMP gives a context error for a header without a recipient', () => {
  const sender = p.name('Sender'),
    recipient = p.name('Recipient'),
    pair = c.generate('ml-dsa-65'),
    raw = protectCMP({
      sender,
      recipient,
      privateKey: pair.privateKey,
      transactionID: Buffer.alloc(32, 1),
      bodyTag: 19,
      body: c.der(5, Buffer.alloc(0)),
      messageTime: at,
    }),
    [header, body] = c.parseDER(raw).children,
    changed = c.seq(...header.children.slice(0, 2).map((field) => field.raw)),
    read = (bytes) => verifyCMP(bytes, { sender, recipient, publicKey: pair.publicKey, at });
  assert.equal(read(raw).bodyTag, 19);
  assert.throws(
    () =>
      read(
        c.seq(
          changed,
          body.raw,
          c.der(0xa0, c.bit(c.sign(c.seq(changed, body.raw), pair.privateKey))),
        ),
      ),
    { code: 'CMP_ADDRESS_OR_VERSION' },
  );
  const addressed = c.seq(...header.children.slice(0, 3).map((field) => field.raw));
  assert.throws(
    () =>
      read(
        c.seq(
          addressed,
          body.raw,
          c.der(0xa0, c.bit(c.sign(c.seq(addressed, body.raw), pair.privateKey))),
        ),
      ),
    { code: 'CMP_PROTECTION_ALGORITHM' },
  );
});

test('CMP checks the UTF-8 bytes of the signed certificate profile', () => {
  const sender = p.name('Sender'),
    recipient = p.name('Recipient'),
    pair = c.generate('ml-dsa-65');
  const raw = protectCMP({
    sender,
    recipient,
    privateKey: pair.privateKey,
    bodyTag: 19,
    body: c.der(5, Buffer.alloc(0)),
    messageTime: at,
    profile: 'x',
  });
  const [header, body] = c.parseDER(raw).children;
  const info = header.children.at(-1).children[0].children[0];
  const changed = c.seq(
    ...header.children.slice(0, -1).map((field) => field.raw),
    c.der(0xa8, c.seq(c.seq(info.children[0].raw, c.seq(c.der(12, Buffer.from([0xff])))))),
  );
  const check = (message) =>
    verifyCMP(message, { sender, recipient, publicKey: pair.publicKey, at });
  assert.equal(check(raw).profile, 'x');
  assert.throws(
    () =>
      check(
        c.seq(
          changed,
          body.raw,
          c.der(0xa0, c.bit(c.sign(c.seq(changed, body.raw), pair.privateKey))),
        ),
      ),
    { code: 'CMP_PROFILE' },
  );
});

test('a certificate time node cannot mask the high bit of a digit', () => {
  const node = c.parseDER(p.generalizedTime(at));
  assert.equal(p.parseCertificateTime(node), at);
  const value = Buffer.from(node.value);
  value[0] |= 0x80;
  assert.throws(() => p.parseCertificateTime({ ...node, value }), { code: 'CERTIFICATE_TIME' });
});

test('certificate names require primitive attribute strings', () => {
  const pair = c.generate('ml-dsa-65'),
    plain = p.name('Primitive');
  const cert = p.issueCertificate(
    {
      publicKey: pair.publicKey,
      subject: plain,
      issuer: plain,
      serial: 1,
      ca: true,
    },
    pair.privateKey,
  );
  const [tbs, algorithm] = c.parseDER(cert).children;
  const name = (id, constructed) =>
    c.seq(
      c.set(
        c.seq(
          c.oid(id),
          constructed ? c.der(0x2c, c.der(12, Buffer.from('x'))) : c.der(12, Buffer.from('x')),
        ),
      ),
    );
  const reasons = [];
  for (const [index, id] of [
    [3, '2.5.4.3'],
    [5, '2.5.4.10'],
    [5, '2.5.4.3'],
  ]) {
    const certificate = (constructed) => {
      const fields = tbs.children.map(({ raw }) => raw);
      fields[index] = name(id, constructed);
      const body = c.seq(...fields);
      return c.seq(body, algorithm.raw, c.bit(c.sign(body, pair.privateKey)));
    };
    assert.equal(p.parseCertificate(certificate(false)).serial, 1n);
    reasons.push(outcome(() => p.parseCertificate(certificate(true))));
  }
  assert.deepEqual(reasons, [
    'INVALID/CERTIFICATE_NAME_STRING',
    'INVALID/CERTIFICATE_NAME_STRING',
    'INVALID/CERTIFICATE_COMMON_NAME_TYPE',
  ]);
});

test('CMP gives its own reason for a header or general information in another form', () => {
  const sender = p.name('Sender'),
    recipient = p.name('Recipient'),
    pair = c.generate('ml-dsa-65'),
    [header, body] = c.parseDER(
      protectCMP({
        sender,
        recipient,
        privateKey: pair.privateKey,
        transactionID: Buffer.alloc(32, 1),
        bodyTag: 19,
        body: c.der(5, Buffer.alloc(0)),
        messageTime: at,
        profile: 'example',
      }),
    ).children,
    read = (changed) =>
      verifyCMP(
        c.seq(
          changed,
          body.raw,
          c.der(0xa0, c.bit(c.sign(c.seq(changed, body.raw), pair.privateKey))),
        ),
        { sender, recipient, publicKey: pair.publicKey, at },
      ),
    fields = header.children.map((field) => field.raw),
    information = (value) => read(c.seq(...fields.slice(0, -1), c.der(0xa8, value))),
    [type, names] = header.children.at(-1).children[0].children[0].children.map((node) => node.raw);
  assert.equal(header.children.at(-1).tag, 0xa8);
  assert.equal(read(header.raw).profile, 'example');
  assert.equal(information(c.seq(c.seq(type, names))).profile, 'example');
  assert.throws(() => read(c.integer(1)), { code: 'CMP_MESSAGE' });
  for (const value of [
    c.integer(1),
    c.seq(),
    c.seq(c.integer(1)),
    c.seq(c.seq()),
    c.seq(c.seq(type)),
    c.seq(c.seq(c.integer(1), names)),
    c.seq(...Array(2).fill(c.seq(type, names))),
  ])
    assert.throws(() => information(value), { code: 'CMP_GENERAL_INFO' }, value.toString('hex'));
  assert.throws(() => information(c.seq(c.seq(type, c.integer(1)))), { code: 'CMP_PROFILE' });
});
