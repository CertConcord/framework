import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { verify as verifySignature } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { carry, crlAuthority } from './embedded-crl-fixtures.mjs';
import { issueCRL, verifyCRL } from './revocation.mjs';
import { verifyExternalTimestampToken } from './timestamp.mjs';
import { prepareCAdESSignature, verifyCAdES } from './cades.mjs';
import { fixture, epoch, opensslAvailable } from './cades-fixtures.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

const cases = JSON.parse(readFileSync(new URL('./vectors/crl-issuer-entry-admission.json', import.meta.url)));

test('a list answers for a time before its issue while it is current at the knowledge time', (t) => {
  // A default of the machine clock would answer GOOD here.
  t.mock.method(Date, 'now', () => (epoch + 1) * 1000);
  const key = classicalFixtureKey('ec'), issuer = p.name('Synthetic complete CRL issuer');
  const raw = issueCRL({ issuer, privateKey: key.privateKey, number: 3, thisUpdate: epoch,
    nextUpdate: epoch + 100, entries: [{ serial: 9, revokedAt: epoch - 5 }] });
  const answer = (at, knowledgeTime, serial = 7) => {
    const { status, reason } = verifyCRL(raw, { issuer, publicKey: key.publicKey, serial, at,
      ...(knowledgeTime === undefined ? {} : { knowledgeTime }) });
    return reason ? status + '/' + reason : status;
  };
  assert.equal(answer(epoch - 1), 'UNKNOWN/CRL_NOT_YET_KNOWN');
  assert.equal(answer(epoch - 1, epoch - 1), 'UNKNOWN/CRL_NOT_YET_KNOWN');
  for (const known of [epoch, epoch + 99]) assert.equal(answer(epoch - 1, known), 'GOOD');
  assert.equal(answer(epoch - 1, epoch + 100), 'STALE/CRL_STALE');
  assert.equal(answer(epoch - 6, epoch, 9), 'GOOD');
  for (const known of [epoch, epoch + 100])
    assert.equal(answer(epoch - 5, known, 9), 'REVOKED/CRL_REVOKED');
});

test('CRL issuance compares whole seconds and requires an issuer name', (t) => {
  const key = classicalFixtureKey('ec'), issuer = p.name('Synthetic complete CRL issuer');
  const settings = { issuer, privateKey: key.privateKey, number: 3 };
  const last = 253402300799, day = 86400;
  for (const changes of [{ thisUpdate: epoch + 0.1, nextUpdate: epoch + day + 0.9 },
    { thisUpdate: last - 1, nextUpdate: last }, { thisUpdate: -1, nextUpdate: 0 }])
    assert.equal(verifyCRL(issueCRL({ ...settings, ...changes }), { issuer, publicKey: key.publicKey,
      serial: 17, at: Math.floor(changes.thisUpdate), knowledgeTime: Math.floor(changes.thisUpdate) }).status, 'GOOD');
  const entries = (changes) => ({ thisUpdate: epoch, nextUpdate: epoch + 100,
    entries: [{ serial: 1, revokedAt: epoch, ...changes }] });
  assert(Buffer.isBuffer(issueCRL({ ...settings, ...entries({ invalidityDate: epoch - 1 }) })));
  const good = issueCRL({ ...settings, thisUpdate: epoch + 0.8, nextUpdate: epoch + 1 });
  assert.equal(verifyCRL(good, { issuer, publicKey: key.publicKey, serial: 17, at: epoch,
    knowledgeTime: epoch }).status, 'GOOD');
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => { signing.mock.restore(); syncBuiltinESMExports(); });
  for (const [changes, code] of [
    [{ thisUpdate: epoch, nextUpdate: epoch + 0.2 }, 'CRL_INTERVAL'],
    [{ thisUpdate: epoch, nextUpdate: epoch + day + 1 }, 'CRL_INTERVAL'],
    [{ thisUpdate: last, nextUpdate: last + 1 }, 'CRL_INTERVAL'],
    [{ thisUpdate: null, nextUpdate: 1 }, 'CRL_INTERVAL'],
    ...[{ revokedAt: null }, { revokedAt: undefined }, { revokedAt: last + 1 }, { invalidityDate: null }]
      .map((changes) => [entries(changes), 'CRL_ENTRY']),
    [{ thisUpdate: epoch, nextUpdate: epoch + 100, issuer: c.seq() }, 'CRL_ISSUER_NAME'],
    [{ thisUpdate: epoch, nextUpdate: epoch + 100, issuer: c.seq(c.set()) }, 'CRL_ISSUER_NAME'],
  ]) assert.throws(() => issueCRL({ ...settings, ...changes }), { code });
  assert.equal(signing.mock.callCount(), 0);
});

test('complete CRL issuer rejects removeFromCRL before signing and retains certificateHold', () => {
  const key = classicalFixtureKey('ec');
  const issuer = p.name('Synthetic complete CRL issuer');
  const settings = { issuer, privateKey: key.privateKey, number: 3,
    thisUpdate: epoch, nextUpdate: epoch + 100 };
  const entry = { serial: 17, revokedAt: epoch - 1 };
  assert.throws(() => issueCRL({ ...settings, entries: [{ ...entry, reason: 8 }] }),
    { code: cases.issuer.removeFromCRL });
  const hold = issueCRL({ ...settings, entries: [{ ...entry, reason: 6 }] });
  const holdNode = c.parseDER(hold);
  assert(verifySignature('sha256', holdNode.children[0].raw, key.publicKey,
    holdNode.children[2].value.subarray(1)));
  const options = { issuer, publicKey: key.publicKey, serial: 17, at: epoch,
    knowledgeTime: epoch };
  assert.equal(verifyCRL(hold, options).reason, cases.verifier.certificateHold);

  // Independently encode and sign an out-of-profile complete CRL, bypassing issueCRL.
  const fields = holdNode.children[0].children;
  const revoked = fields[5].children[0].children;
  const reason8Entry = c.seq(revoked[0].raw, revoked[1].raw,
    c.seq(p.extension('2.5.29.21', c.der(10, Buffer.from([8])))));
  const reason8TBS = c.seq(...fields.map((field, i) =>
    i === 5 ? c.seq(reason8Entry) : field.raw));
  const reason8 = c.seq(reason8TBS, holdNode.children[1].raw,
    c.bit(c.sign(reason8TBS, key.privateKey)));
  assert(verifySignature('sha256', reason8TBS, key.publicKey,
    c.parseDER(reason8).children[2].value.subarray(1)));
  assert.equal(verifyCRL(reason8, { ...options, serial: 99 }).reason,
    cases.verifier.removeFromCRL);
  reason8[reason8.length - 1] ^= 1;
  assert.equal(verifyCRL(reason8, options).reason, cases.verifier.badSignature);
});

test('CAdES complete CRL entry admits noncritical invalidity dates on either side of revocation',
  { skip: !opensslAvailable }, () => {
    const f = fixture();
    try {
      const cms = f.baseCMS({ prepareCAdESSignature }, { detached: false });
      const verify = (crl, at = epoch + 40) => verifyCAdES(cms, { content: f.content,
        minimumLevel: 'B', validationTime: at, knowledgeTime: epoch + 40,
        policy: f.policy({ currentMaterial: {
          certificates: [f.root.der, f.signer.der], crls: [crl],
        } }) });
      const entry = { serial: 77, reason: 1, revokedAt: epoch + 10 };
      const earlier = f.crl({ utcTime: true, entries: [
        { ...entry, invalidityDate: epoch + 5 },
      ] });
      const later = f.crl({ utcTime: true, entries: [
        { ...entry, invalidityDate: epoch + 20 },
      ] });
      for (const raw of [earlier, later]) {
        const node = c.parseDER(raw);
        assert(verifySignature('sha256', node.children[0].raw, f.root.publicKey,
          node.children[2].value.subarray(1)));
      }
      assert.equal(verify(earlier).reason, cases.cades.noncriticalEarlier);
      assert.equal(verify(later).reason, cases.cades.noncriticalLater);

      // The same dates on the signer serial must retain the earlier effective time.
      const matchedLater = f.crl({ utcTime: true, entries: [
        { serial: f.signer.cert.serial, reason: 1,
          revokedAt: epoch + 30, invalidityDate: epoch + 50 },
      ] });
      const matchedEarlier = f.crl({ utcTime: true, entries: [
        { serial: f.signer.cert.serial, reason: 1,
          revokedAt: epoch + 50, invalidityDate: epoch + 30 },
      ] });
      for (const raw of [matchedLater, matchedEarlier]) {
        const node = c.parseDER(raw);
        assert(verifySignature('sha256', node.children[0].raw, f.root.publicKey,
          node.children[2].value.subarray(1)));
        assert.equal(verify(raw, epoch + 20).overall, cases.cades.matchingBeforeEffective);
        assert.equal(verify(raw, epoch + 40).overall, cases.cades.matchingAfterEffective);
      }

      const original = c.parseDER(earlier);
      const tbsFields = original.children[0].children;
      const originalEntry = tbsFields[5].children[0].children;
      const criticalEntry = c.seq(originalEntry[0].raw, originalEntry[1].raw,
        c.seq(originalEntry[2].children[0].raw,
          p.extension('2.5.29.24', p.generalizedTime(epoch + 5), true)));
      const criticalTBS = c.seq(...tbsFields.map((field, i) =>
        i === 5 ? c.seq(criticalEntry) : field.raw));
      const critical = c.seq(criticalTBS, original.children[1].raw,
        c.bit(c.sign(criticalTBS, f.root.privateKey)));
      assert(verifySignature('sha256', criticalTBS, f.root.publicKey,
        c.parseDER(critical).children[2].value.subarray(1)));
      const criticalResult = verify(critical);
      assert.equal(criticalResult.overall, 'UNSUPPORTED');
      assert.equal(criticalResult.reason, cases.cades.criticalEarlier);
      assert.notEqual(criticalResult.verifiedLevel, 'B');
    } finally { f.close(); }
  });

test('CRL issuance preserves explicit zero and omits an absent reason', (t) => {
  const key = c.generate('ml-dsa-65'), issuer = p.name('Synthetic TSA issuer');
  const settings = { issuer, privateKey: key.privateKey, number: 3, thisUpdate: epoch + 30 };
  const entry = { serial: 17, revokedAt: epoch + 20 };
  const algorithm = p.algID('ml-dsa-65');
  const tsa = crlAuthority({
    issuer: { name: issuer, publicKey: key.publicKey, algorithm,
      signed: (tbs) => c.seq(tbs, algorithm, c.bit(c.sign(tbs, key.privateKey))) },
    serial: entry.serial, notBefore: epoch - 100, notAfter: epoch + 100,
  });
  const imprint = c.sha512(Buffer.from('Timestamped document'));
  const token = tsa.issue(imprint, { at: epoch, accuracy: 1 });
  const verify = (value) => verifyExternalTimestampToken(value, { ...tsa.trust, imprint, at: epoch + 40 });
  assert.equal(verify(token).poeUpperBound, epoch + 1);
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => {
    signing.mock.restore();
    syncBuiltinESMExports();
  });
  assert.throws(() => issueCRL({ ...settings, entries: [{ ...entry, reason: null }] }), {
    code: 'CRL_ENTRY',
  });
  assert.equal(signing.mock.callCount(), 0);
  for (const [item, extensions, failure] of [
    [{ ...entry, reason: 0 }, ['2.5.29.21'], undefined],
    [entry, [], 'TSA_REVOKED_NO_POE'],
    [{ ...entry, reason: undefined }, [], 'TSA_REVOKED_NO_POE'],
    [{ ...entry, invalidityDate: epoch + 15 }, ['2.5.29.24'], 'TSA_REVOKED_NO_POE'],
  ]) {
    const raw = issueCRL({ ...settings, entries: [item] });
    const fields = c.parseDER(raw).children[0].children[5].children[0].children;
    assert.deepEqual(fields[2]?.children.map((e) => c.oidText(e.children[0])) ?? [], extensions);
    assert.equal(fields.length, extensions.length ? 3 : 2);
    const withCRL = carry(token, [raw]);
    if (failure) assert.throws(() => verify(withCRL), { code: failure });
    else assert.equal(verify(withCRL).poeUpperBound, epoch + 1);
  }
  assert.equal(signing.mock.callCount(), 4);
});

test('CRL number limit counts the DER sign octet before signing', (t) => {
  const key = c.generate('ml-dsa-65'), issuer = p.name('Synthetic CRL issuer');
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => {
    signing.mock.restore();
    syncBuiltinESMExports();
  });
  const issue = (number) => issueCRL({ issuer, privateKey: key.privateKey, number, thisUpdate: epoch });
  const boundary = 1n << 159n;
  for (const number of [boundary - 1n, 1n << 151n]) {
    const raw = issue(number), tbs = c.parseDER(raw).children[0];
    const value = c.parseDER(tbs.children.at(-1).children[0].children[0].children[1].value);
    assert.equal(value.value.length, 20);
    assert.equal(c.intValue(value), number);
    assert.equal(verifyCRL(raw, { issuer, publicKey: key.publicKey, at: epoch }).number, number);
  }
  for (const number of [boundary, 1n << 160n]) {
    assert.throws(() => issue(number), { code: 'CRL_NUMBER' });
    assert.equal(signing.mock.callCount(), 2);
  }
});
