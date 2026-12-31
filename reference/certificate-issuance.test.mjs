import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import * as c from './core.mjs';
import { algID, certificateFromTBS, extension, issueCertificate, name, parseCertificate, RRA } from './pki.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

const AKI = '2.5.29.35';

test('certificate issuance binds the authority identifier before signing', (t) => {
  const issuer = c.generate('ml-dsa-65'), holder = c.generate('ml-dsa-65');
  const subject = name('Issuer'), custom = Buffer.from('custom identifier');
  const root = issueCertificate({ publicKey: issuer.publicKey, serial: 1, issuer: subject,
    subject, ca: true, subjectKeyIdentifier: custom }, issuer.privateKey);
  const otherRoot = issueCertificate({ publicKey: holder.publicKey, serial: 1, issuer: subject,
    subject, ca: true }, holder.privateKey);
  const fields = c.parseDER(root).children[0].children;
  const rootWithSKI = (ski) => {
    const tbs = c.seq(...fields.slice(0, -1).map(({ raw }) => raw), c.der(0xa3,
      c.seq(...fields.at(-1).children[0].children.flatMap((entry) =>
        c.oidText(entry.children[0]) !== '2.5.29.14' ? [entry.raw] :
          ski ? [extension('2.5.29.14', ski)] : []))));
    return certificateFromTBS(tbs, 'ml-dsa-65', c.sign(tbs, issuer.privateKey));
  };
  const rootWithoutSKI = rootWithSKI();
  const opts = { publicKey: holder.publicKey, serial: 2, issuer: name('issuer '), subject };
  const issue = (changes = {}) => issueCertificate({ ...opts, ...changes }, issuer.privateKey);
  const output = (changes) => parseCertificate(issue(changes)).extensions.get(AKI);
  const aki = (key, critical = false, fields = []) => extension(AKI,
    c.seq(c.der(0x80, key), ...fields), critical);
  const value = (key) => ({ critical: false, value: c.seq(c.der(0x80, key)) });
  const fallback = c.sha256(c.spki(issuer.publicKey));
  assert.deepEqual(output(), value(fallback));
  assert.deepEqual(output({ issuerCertificate: root }), value(custom));
  assert.deepEqual(output({ issuerCertificate: rootWithoutSKI }), value(fallback));
  const pair = [c.der(0xa1, c.der(0xa4, subject)), c.der(0x82, Buffer.from([1]))];
  assert.deepEqual(output({ issuerCertificate: root, extraExtensions: [aki(custom, false, pair)] }),
    { critical: false, value: c.seq(c.der(0x80, custom), ...pair) });
  assert.deepEqual(output({ extraExtensions: [aki(fallback, false, pair)] }),
    { critical: false, value: c.seq(c.der(0x80, fallback), ...pair) });
  const self = { issuer: subject, publicKey: issuer.publicKey, subjectKeyIdentifier: custom };
  assert.equal(output(self), undefined);
  assert.deepEqual(output({ ...self, extraExtensions: [aki(custom)] }), value(custom));

  const wrongSKI = [Buffer.from([4, 0]), c.integer(1)].map(rootWithSKI);
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => { signing.mock.restore(); syncBuiltinESMExports(); });
  for (const [changes, code] of [
    [{ issuer: name('Other'), issuerCertificate: root }, 'ISSUER_CERTIFICATE_BINDING'],
    [{ issuerCertificate: otherRoot }, 'ISSUER_CERTIFICATE_BINDING'],
    [{ issuerCertificate: root, extraExtensions: [aki(fallback)] }, 'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ issuerCertificate: root, extraExtensions: [aki(custom, true)] }, 'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ issuerCertificate: root, extraExtensions: [aki(custom, false, pair.slice(0, 1))] },
      'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ ...self, extraExtensions: [aki(fallback)] }, 'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    ...[[pair[0], c.der(0x82, Buffer.from([3]))],
      [c.der(0xa1, c.der(0xa4, name('Another issuer'))), pair[1]]].map((other) =>
      [{ issuerCertificate: root, extraExtensions: [aki(custom, false, other)] },
        'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER']),
    [{ ...self, extraExtensions: [aki(custom, false, [pair[0], c.der(0x82, Buffer.from([3]))])] },
      'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ issuerCertificate: wrongSKI[0] }, 'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ issuerCertificate: wrongSKI[1] }, 'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ issuerCertificate: root, extraExtensions: [aki(custom, false,
      [c.der(0xa1, c.der(0x82, Buffer.from('other.example'))), pair[1]])] },
      'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ extraExtensions: [aki(fallback, false, [pair[0], c.der(0x82, Buffer.alloc(21, 1))])] },
      'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ extraExtensions: [aki(fallback, false, [pair[0], c.der(0x82, Buffer.of(0))])] },
      'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ extraExtensions: [aki(fallback, false, [c.der(0xa1, c.integer(1)), pair[1]])] },
      'CERTIFICATE_AUTHORITY_KEY_IDENTIFIER'],
    [{ subjectKeyIdentifier: Buffer.alloc(0) }, 'CERTIFICATE_EXTENSION_SYNTAX'],
    [{ issuer: c.seq(c.set()) }, 'CERTIFICATE_ISSUER_NAME'],
    [{ ca: true, subject: c.seq(c.set()) }, 'CERTIFICATE_CA_SUBJECT_NAME'],
    [{ ca: true, issuer: c.seq(c.set()) }, 'CERTIFICATE_ISSUER_NAME'],
  ]) assert.throws(() => issue(changes), { code });
  assert.equal(signing.mock.callCount(), 0);
});

test('certificate issuance checks known caller extensions before signing', (t) => {
  const key = c.generate('ml-dsa-65'), subject = name('Extension issuer');
  const issue = (extraExtensions, ca = false) => issueCertificate({ publicKey: key.publicKey,
    serial: 1, issuer: subject, subject, ca, extraExtensions }, key.privateKey);
  const ia = '2.5.29.18', san = '2.5.29.17', aia = '1.3.6.1.5.5.7.1.1';
  const uri = c.der(0x86, Buffer.from('https://example.test/issuer'));
  const names = c.seq(uri), ocsp = c.seq(c.seq(c.oid('1.3.6.1.5.5.7.48.1'), uri));
  const noRev = extension('2.5.29.56', c.der(5, Buffer.alloc(0)));
  const policy = c.oid('1.2.3'), policies = c.seq(c.seq(policy));
  const crlDP = c.seq(c.seq(c.der(0xa0, c.der(0xa0, uri))));
  const subtrees = c.seq(c.der(0xa0, c.seq(c.der(0x82, Buffer.from('example.test')))));
  const constraints = c.seq(c.der(0x80, Buffer.of(0)));
  const mtc = c.seq(algID('ml-dsa-65'), c.integer(1n << 48n), c.integer(1n << 48n));
  const appleNonce = '1.2.840.113635.100.8.11.1';
  const android = c.seq(c.integer(4), c.der(10, Buffer.of(1)), c.integer(4), c.der(10, Buffer.of(1)),
    c.octet(Buffer.from('challenge')), c.octet(Buffer.alloc(0)), c.seq(), c.seq());
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => { signing.mock.restore(); syncBuiltinESMExports(); });
  const malformed = (id, correct, ca = false, critical = false) =>
    [[extension(id, c.octet(Buffer.of(1)), critical)], [extension(id, correct, critical)], ca, 'SYNTAX'];
  for (const [wrong, correct, ca, code] of [
    [[extension(aia, ocsp, true)], [extension(aia, ocsp)], true, 'CRITICAL'],
    malformed(ia, names, true, true),
    [[extension(san, c.seq(c.der(0x87, Buffer.alloc(3))))],
      [extension(san, c.seq(c.der(0x87, Buffer.alloc(4))))], false, 'SYNTAX'],
    [[extension(san, c.seq(c.der(0x86, Buffer.from('/issuer'))))],
      [extension(san, names)], false, 'SYNTAX'],
    [[extension(aia, c.seq(c.seq(c.oid('1.3.6.1.5.5.7.48.1'), c.octet(uri))))],
      [extension(aia, ocsp)], false, 'SYNTAX'],
    [[noRev, extension(aia, ocsp)], [noRev], false, 'ROLE'],
    [[noRev], [], true, 'ROLE'],
    [[extension('2.5.29.20', c.integer(1))], [], false, 'ROLE'],
    [[extension('2.5.29.54', c.integer(0))], [extension('2.5.29.54', c.integer(0), true)],
      true, 'CRITICAL'],
    malformed('2.5.29.30', subtrees, true, true),
    malformed('2.5.29.31', crlDP),
    malformed('2.5.29.32', policies),
    malformed('2.5.29.33', c.seq(c.seq(policy, c.oid('1.2.4'))), true),
    malformed('2.5.29.36', constraints, true, true),
    malformed('2.5.29.37', c.seq(policy), true),
    malformed('2.5.29.46', crlDP),
    malformed('2.5.29.54', c.integer(0), true, true),
    malformed('2.5.29.56', c.der(5, Buffer.alloc(0))),
    malformed('1.3.6.1.5.5.7.1.11', c.seq(c.seq(policy, uri))),
    malformed('1.3.6.1.5.5.7.1.38', mtc, true, true),
    malformed('1.3.6.1.4.1.45724.1.1.4', c.octet(Buffer.alloc(16))),
    malformed('1.3.6.1.4.1.11129.2.1.17', android),
    [[extension(appleNonce, Buffer.alloc(31))], [extension(appleNonce, Buffer.alloc(32))], false, 'SYNTAX'],
    malformed(RRA['id-pe-certconcordAuthorizationID'], c.octet(Buffer.alloc(64))),
    malformed(RRA['id-pe-certconcordKeyAssurance'],
      c.octet(c.D('KeyAssurance', { level: 'KAL1', custody: 'SOFTWARE' }))),
  ]) {
    const before = signing.mock.callCount();
    assert.throws(() => issue(wrong, ca), { code: 'CERTIFICATE_EXTENSION_' + code });
    assert.equal(signing.mock.callCount(), before);
    assert(Buffer.isBuffer(issue(correct, ca)));
    assert.equal(signing.mock.callCount(), before + 1);
  }
  // One element that holds several extensions is checked like separate elements.
  const unlisted = extension('1.3.6.1.4.1.32473.998', c.integer(1));
  for (const [entries, ca, code] of [
    [[unlisted, extension('2.5.29.30', c.seq())], false, 'ROLE'],
    [[unlisted, extension('2.5.29.30', c.seq())], true, 'CRITICAL'],
    [[unlisted, extension(san, c.octet(Buffer.of(1)))], false, 'SYNTAX'],
    [[unlisted, noRev, extension('2.5.29.31', crlDP)], false, 'ROLE'],
  ]) {
    const before = signing.mock.callCount();
    for (const given of [entries, [Buffer.concat(entries)]])
      assert.throws(() => issue(given, ca), { code: 'CERTIFICATE_EXTENSION_' + code });
    assert.equal(signing.mock.callCount(), before);
  }
  const joined = [unlisted, extension(san, names)];
  assert.deepEqual([...parseCertificate(issue([Buffer.concat(joined)])).extensions],
    [...parseCertificate(issue(joined)).extensions]);
  const unknown = '1.3.6.1.4.1.32473.999';
  const raw = Buffer.from([0xff]);
  assert.deepEqual(parseCertificate(issue([extension(unknown, raw, true)])).extensions.get(unknown),
    { critical: true, value: raw });
});

test('certificate issuance follows the rules for names, points and policies', (t) => {
  const key = c.generate('ml-dsa-65'), subject = name('Extension issuer'), other = name('CRL issuer');
  const issue = (entry, ca = false, critical = ca, changes = {}) => issueCertificate({
    publicKey: key.publicKey, serial: 1, issuer: subject, subject, ca, ...changes,
    extraExtensions: [extension(entry[0], entry[1], critical)] }, key.privateKey);
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => { signing.mock.restore(); syncBuiltinESMExports(); });
  const refused = (code, ...args) => {
    const before = signing.mock.callCount();
    assert.throws(() => issue(...args), { code: 'CERTIFICATE_EXTENSION_' + code }, String(args[0][1]));
    assert.equal(signing.mock.callCount(), before);
  };
  const ia5 = (tag, text) => c.der(tag, Buffer.from(text));
  const san = (tag, text) => ['2.5.29.17', c.seq(ia5(tag, text))];
  for (const [tag, good, bad] of [
    [0x82, ['a.example', '*.a.example', 'localhost'],
      ['a..b', ' ', '.a.example', 'a_b.example', '-a.example', 'a'.repeat(64) + '.example', 'a.*.example']],
    [0x81, ['a.b+c@a.example', '"a b"@a.example', '""@a.example', 'a@[192.0.2.1]', 'a@[IPv6:2001:db8::1]'],
      ['a@[bad]', 'a@[2001:db8::1]', 'a@[192.0.2.256]',
        'nobody', 'a@b..com', '@a.example', 'a b@a.example', 'a..b@a.example']],
    [0x86, ['https://a.example/x', 'https://[2001:db8::1]:443', 'https://192.0.2.1/x', 'urn:example:x'],
      ['ldap:///CN=x?y', 'https://a_b.example/x', 'https://a..example/x', 'https://192.0.2.256/x',
        'https:///x', 'https://user@/x', 'https://:443/x', 'https:', 'a.example']],
  ]) {
    for (const text of good) assert(Buffer.isBuffer(issue(san(tag, text))), text);
    for (const text of bad) refused('SYNTAX', san(tag, text));
  }
  const long = (last) => [63, 63, 63, last].map((length) => 'a'.repeat(length)).join('.');
  assert(Buffer.isBuffer(issue(san(0x82, long(61)))));
  refused('SYNTAX', san(0x82, long(62)));
  refused('SYNTAX', san(0x82, ''));
  refused('SYNTAX', ['2.5.29.17', c.seq(c.der(0xa4, c.seq()))]);
  const text = (value) => c.der(12, Buffer.from(value)), type = c.oid('1.2.3');
  const country = c.der(0x61, c.der(19, Buffer.from('CA')));
  const domain = c.der(0xa2, c.der(19, Buffer.from('PRMD')));
  for (const [tag, good, bad] of [
    [0xa0, [[type, c.der(0xa0, text('a'))]],
      [[type, text('a')], [type, c.der(0xa0, Buffer.concat([text('a'), text('b')]))], [type]]],
    [0xa3, [[c.seq(country, domain)]],
      [[c.seq(domain, country)], [c.seq(c.der(0x61, c.der(19, Buffer.from('CAN'))))], [country]]],
    [0xa5, [[c.der(0xa1, text('a'))], [c.der(0xa0, text('a')), c.der(0xa1, text('b'))]],
      [[c.der(0xa0, text('a'))], [c.der(0xa1, text(''))], [c.der(0xa1, c.integer(1))]]],
  ]) {
    const entry = (fields) => ['2.5.29.17', c.seq(c.der(tag, Buffer.concat(fields)))];
    for (const fields of good) assert(Buffer.isBuffer(issue(entry(fields))));
    for (const fields of bad) refused('SYNTAX', entry(fields));
  }
  assert(Buffer.isBuffer(issue(['2.5.29.17', c.seq(c.der(0xa4, other))])));

  const subtree = (tag, text) => ['2.5.29.30', c.seq(c.der(0xa0, c.seq(ia5(tag, text))))];
  for (const args of [[0x86, 'a.example'], [0x86, '.a.example'], [0x81, 'a@a.example'],
    [0x81, 'a.example'], [0x82, 'a.example']]) assert(Buffer.isBuffer(issue(subtree(...args), true)));
  for (const field of [0xa0, 0xa1])
    assert(Buffer.isBuffer(issue(['2.5.29.30', c.seq(c.der(field, c.seq(ia5(0x82, ''))))], true)));
  for (const args of [[0x86, ''], [0x81, ''], [0x86, 'https://a.example'], [0x86, 'a@a.example'], [0x82, 'a..example'],
    [0x82, '*.a.example']]) refused('SYNTAX', subtree(...args), true);
  assert(Buffer.isBuffer(issue(['2.5.29.30', c.seq(c.der(0xa0, c.seq(c.der(0xa4, c.seq()))))], true)));

  const mask = (...octets) => ['2.5.29.30', c.seq(c.der(0xa0, c.seq(c.der(0x87, Buffer.from(octets)))))];
  for (const good of [mask(192, 0, 2, 0, 255, 255, 255, 128), mask(0, 0, 0, 0, 0, 0, 0, 0)])
    assert(Buffer.isBuffer(issue(good, true)));
  for (const bad of [mask(10, 0, 255, 0), mask(192, 0, 2, 0, 255, 0, 255, 0), mask(192, 0, 2, 0, 255, 255, 255, 1)])
    refused('SYNTAX', bad, true);

  const uri = ia5(0x86, 'https://a.example/x'), location = c.der(0xa0, c.der(0xa0, uri));
  const everyReason = c.seq(location);
  const point = (...fields) => ['2.5.29.31', c.seq(everyReason, c.seq(location, ...fields))];
  const reasons = (...bytes) => point(c.der(0x81, Buffer.from(bytes)));
  for (const good of [reasons(6, 0x40), reasons(7, 0, 0x80), point(c.der(0xa2, c.der(0xa4, other)))])
    assert(Buffer.isBuffer(issue(good)));
  for (const bad of [reasons(0, 0x40, 0), reasons(5, 0x40), reasons(7, 0), reasons(6, 0, 0x40),
    point(c.der(0xa2, uri)), point(c.der(0xa2, c.der(0xa4, subject))),
    point(c.der(0xa2, c.der(0xa4, c.seq())))]) refused('SYNTAX', bad);
  const alone = (...fields) => ['2.5.29.31', c.seq(c.seq(...fields))];
  assert(Buffer.isBuffer(issue(alone(location, c.der(0x81, Buffer.from([7, 0x7f, 0x80]))))));
  refused('SYNTAX', alone(location, c.der(0x81, Buffer.from([6, 0x40]))));
  refused('SYNTAX', alone(location, c.der(0x81, Buffer.from([0, 0x7f]))));
  refused('SYNTAX', alone(location, c.der(0x81, Buffer.from([7, 0x3f, 0x80]))));
  const relative = c.der(0xa0, c.der(0xa1, c.seq(c.oid('2.5.4.3'), c.der(12, Buffer.from('CRL')))));
  const names = [other, name('Second CRL issuer')].map((entry) => c.der(0xa4, entry));
  assert(Buffer.isBuffer(issue(alone(relative, c.der(0xa2, names[0])))));
  assert(Buffer.isBuffer(issue(alone(location, c.der(0xa2, Buffer.concat(names))))));
  refused('SYNTAX', alone(relative, c.der(0xa2, Buffer.concat(names))));
  // An ldap location names an entry and one attribute; the host can be absent.
  const caIssuers = c.oid('1.3.6.1.5.5.7.48.2');
  for (const [text, valid] of [['ldap:///CN=x?certificateRevocationList;binary', true],
    ['ldap://a.example/CN=x?cACertificate?base', true], ['ldap://a.example', false],
    ['ldap:///CN=x', false], ['ldap:///?cACertificate', false], ['ldap:///CN=x?a,b', false],
    ['ldap://a_b.example/CN=x?cACertificate', false]])
    for (const entry of [alone(c.der(0xa0, c.der(0xa0, ia5(0x86, text)))),
      ['1.3.6.1.5.5.7.1.1', c.seq(c.seq(caIssuers, ia5(0x86, text)))]])
      if (valid) assert(Buffer.isBuffer(issue(entry)), text);
      else refused('SYNTAX', entry);

  const anyPolicy = c.oid('2.5.29.32.0'), cps = c.oid('1.3.6.1.5.5.7.2.1'), notice = c.oid('1.3.6.1.5.5.7.2.2');
  const policy = (id, qualifier, value) => ['2.5.29.32', c.seq(c.seq(id, c.seq(c.seq(qualifier, value))))];
  const link = ia5(0x16, 'https://a.example/cps'), own = c.oid('1.2.3');
  const organization = c.seq(ia5(0x16, 'Organization'), c.seq(c.integer(1)));
  for (const good of [policy(anyPolicy, cps, link), policy(own, own, c.integer(1)),
    policy(anyPolicy, notice, c.seq(organization, ia5(0x0c, 'text'))),
    policy(own, notice, c.seq(ia5(0x1a, 'text')))]) assert(Buffer.isBuffer(issue(good)));
  for (const bad of [policy(anyPolicy, own, c.integer(1)), policy(own, cps, ia5(0x0c, 'https://a.example')),
    policy(own, cps, ia5(0x16, 'text')), policy(own, notice, c.seq(ia5(0x16, 'text'))),
    policy(own, notice, c.seq(organization, ia5(0x16, 'text'))),
    policy(own, notice, c.seq(ia5(0x0c, 'x'.repeat(201)))),
    policy(own, notice, c.seq(c.seq(ia5(0x16, 'Organization')))),
  ]) refused('SYNTAX', bad);

  refused('SYNTAX', ['1.3.6.1.5.5.7.1.1', c.seq(c.seq(c.der(6, Buffer.alloc(0)), uri))]);
  const directory = ['2.5.29.9', c.seq(c.seq(own, c.set(c.integer(1))))];
  assert(Buffer.isBuffer(issue(directory)));
  refused('CRITICAL', directory, false, true);
  refused('SYNTAX', ['2.5.29.9', c.seq(c.seq(own, c.set()))]);

  for (const [entry, ca] of [
    [['1.3.6.1.5.5.7.1.11', c.seq(c.seq(own, uri))]], [['2.5.29.46', point()[1]]],
    [['2.5.29.56', c.der(5, Buffer.alloc(0))]], [['1.3.6.1.4.1.45724.1.1.4', c.octet(Buffer.alloc(16))]],
    [[RRA['id-pe-certconcordAuthorizationID'], c.octet(Buffer.alloc(64))]],
    [[RRA['id-pe-certconcordKeyAssurance'],
      c.octet(c.D('KeyAssurance', { level: 'KAL1', custody: 'SOFTWARE' }))]],
  ]) {
    assert(Buffer.isBuffer(issue(entry, ca)));
    refused('CRITICAL', entry, ca, true);
  }
  for (const [entry, ca, critical] of [
    [['2.5.29.33', c.seq(c.seq(own, c.oid('1.2.4')))], false, false],
    ...['1.3.6.1.4.1.45724.1.1.4', RRA['id-pe-certconcordAuthorizationID'],
      RRA['id-pe-certconcordKeyAssurance'], '1.2.840.113635.100.8.11.1', '1.3.6.1.4.1.11129.2.1.17']
      .map((id) => [[id, c.octet(Buffer.alloc(16))], true, false]),
    ...[21, 23, 24, 27, 28, 29, 44, 45, 58, 59, 63].map((n) => [['2.5.29.' + n, c.integer(1)], false, false]),
  ]) refused('ROLE', entry, ca, critical);

  for (const field of [0x04, 0x24]) {
    const value = c.seq(c.integer(4), c.der(10, Buffer.of(1)), c.integer(4), c.der(10, Buffer.of(1)),
      c.der(field, c.octet(Buffer.from('challenge'))), c.octet(Buffer.alloc(0)), c.seq(), c.seq());
    if (field === 0x04) assert(Buffer.isBuffer(issue(['1.3.6.1.4.1.11129.2.1.17', value])));
    else refused('SYNTAX', ['1.3.6.1.4.1.11129.2.1.17', value]);
  }
  const range = (algorithm, lower, upper) =>
    ['1.3.6.1.5.5.7.1.38', c.seq(algID(algorithm), c.integer(lower), c.integer(upper))];
  const low = 1n << 48n;
  assert(Buffer.isBuffer(issue(range('ml-dsa-65', low, (1n << 64n) - 1n), true)));
  for (const bad of [range('ml-dsa-65', low + 1n, low), range('ml-dsa-65', low - 1n, low),
    range('ml-dsa-65', low, 1n << 64n), range('ml-dsa-87', low, low)]) refused('SYNTAX', bad, true);
  const classicalCA = { publicKey: classicalFixtureKey('ed25519').publicKey };
  assert(Buffer.isBuffer(issue(['2.5.29.54', c.integer(0)], true, true, classicalCA)));
  refused('SYNTAX', range('ed25519', low, low), true, true, classicalCA);
  const binding = [RRA['id-pe-certconcordPasskeyBinding'], c.octet(Buffer.alloc(64))];
  const profile = { profileID: 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1',
    publicKey: classicalFixtureKey('ec').publicKey };
  assert(Buffer.isBuffer(issue(binding, false, true, profile)));
  refused('ROLE', binding, false, true);
  refused('CRITICAL', binding, false, false, profile);
  refused('SYNTAX', [binding[0], c.octet(Buffer.alloc(63))], false, true, profile);
  for (const id of ['1.2.840.113635.100.8.9.1', '1.2.840.113635.100.8.9.2']) {
    assert(Buffer.isBuffer(issue([id, Buffer.from('text')])));
    refused('SYNTAX', [id, Buffer.from([0xff])]);
  }
  const wrongFlag = c.seq(own, c.der(1, Buffer.from([0])), c.octet(Buffer.alloc(1)));
  for (const [ca, code] of [[false, 'BAD_CRITICAL'], [true, 'CERTIFICATE_EXTENSION_CRITICAL']])
    assert.throws(() => issueCertificate({ publicKey: key.publicKey, serial: 1, issuer: subject, subject,
      ca, extraExtensions: [wrongFlag] }, key.privateKey), { code });
});
