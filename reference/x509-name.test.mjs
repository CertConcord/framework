import assert from 'node:assert/strict';
import test from 'node:test';
import { der, oid, seq, set } from './core.mjs';
import { sameDistinguishedName } from './x509-name.mjs';
import { cmsView, decision, fixture, rewriteCMS } from './cades-fixtures.mjs';
import { prepareCAdESSignature, verifyCAdES } from './cades.mjs';

const attr = (id, tag, value) => seq(oid(id), der(tag, Buffer.from(value)));
const name = (...rdns) => seq(...rdns.map((attributes) => set(...attributes)));
const cn = (tag, value) => attr('2.5.4.3', tag, value);
const org = (value) => attr('2.5.4.10', 0x0c, value);

test('RFC 5280 issuer equality handles case, UTF8/Printable and LDAP insignificant spaces', () => {
  const left = name([cn(0x13, '  Labs   Signer  ')]);
  const right = name([cn(0x0c, 'labs signer')]);
  assert.equal(sameDistinguishedName(left, right), true);
  assert.equal(sameDistinguishedName(name([cn(0x0c, 'Straße')]), name([cn(0x0c, 'STRASSE')])), true);
  assert.equal(sameDistinguishedName(name([cn(0x0c, 'A\u00a0B')]), name([cn(0x0c, 'a b')])), true);
});

test('issuer equality preserves RDN order and all naming attributes', () => {
  const a = name([cn(0x0c, 'Labs'), org('Example')], [cn(0x0c, 'Signer')]);
  const b = name([org('example'), cn(0x13, 'labs')], [cn(0x0c, 'signer')]);
  assert.equal(sameDistinguishedName(a, b), true);
  assert.equal(sameDistinguishedName(a, name([cn(0x0c, 'Signer')], [org('Example'), cn(0x0c, 'Labs')])), false);
  assert.equal(sameDistinguishedName(a, name([cn(0x0c, 'Labs')], [cn(0x0c, 'Signer')])), false);
  assert.equal(sameDistinguishedName(a, name([cn(0x0c, 'Mabs'), org('Example')], [cn(0x0c, 'Signer')])), false);
});

test('domainComponent uses case-insensitive exact IA5 label matching', () => {
  const dc = (value) => attr('0.9.2342.19200300.100.1.25', 0x16, value);
  assert.equal(sameDistinguishedName(name([dc('EXAMPLE')]), name([dc('example')])), true);
  assert.equal(sameDistinguishedName(name([dc('example')]), name([dc('example.com')])), false);
});

test('unknown matching rules stay exact and malformed text cannot be equated', () => {
  const unknown = (value) => attr('1.3.6.1.4.1.55555.9.99', 0x0c, value);
  assert.equal(sameDistinguishedName(name([unknown('Labs')]), name([unknown('labs')])), false);
  assert.throws(() => sameDistinguishedName(name([cn(0x0c, Buffer.from([0xff]))]), name([cn(0x0c, 'x')])),
    { code: 'CADES_ISSUER_NAME_ENCODING' });
  assert.throws(() => sameDistinguishedName(name([cn(0x0c, '\u0221')]), name([cn(0x0c, '\u0221')])),
    { code: 'CADES_ISSUER_NAME_ENCODING' });
  assert.throws(() => sameDistinguishedName(name([cn(0x0c, '\ue000')]), name([cn(0x0c, '\ue000')])),
    { code: 'CADES_ISSUER_NAME_ENCODING' });
});

const MARKS = '\u0301\u0323';
const marks = (count) => MARKS.repeat(count).slice(0, count);
const compare = (left, right = left) =>
  sameDistinguishedName(name([cn(0x0c, left)]), name([cn(0x0c, right)]));

test('a value with more than 30 successive combining characters cannot be compared', () => {
  const refused = { code: 'CADES_ISSUER_NAME_ENCODING' };
  for (const place of [(run) => run + 'signer', (run) => 'sig' + run + 'ner', (run) => 'signer' + run]) {
    assert.equal(compare(place(marks(30))), true);
    assert.throws(() => compare(place(marks(31))), refused);
    assert.throws(() => compare('signer', place(marks(31))), refused);
  }
  // Characters that the preparation removes do not end a run, and a letter or a space does.
  for (const [between, ends] of [['\u200d', false], ['\ufe0f', false], ['\u00ad', false], ['a', true], [' ', true]]) {
    const value = 'a' + marks(30) + between + marks(30);
    if (ends) assert.equal(compare(value), true);
    else assert.throws(() => compare(value), refused);
    assert.equal(compare('a' + marks(15) + between + marks(15)), true);
  }
  // Every spelling of a text has the count of its decomposed form.
  for (const [one, two, accepted] of [
    ['\u0344'.repeat(15), '\u0308\u0301'.repeat(15), true],
    ['\u0344'.repeat(16), '\u0308\u0301'.repeat(16), false],
    ['\u0344'.repeat(20), '\u0308\u0301'.repeat(20), false],
    ['\u1ea5' + marks(28), 'a\u0302\u0301' + marks(28), true],
    ['\u1ea5' + marks(29), 'a\u0302\u0301' + marks(29), false],
  ])
    for (const [left, right] of [[one, two], [two, one], [one, one], [two, two]]) {
      if (accepted) assert.equal(compare('a' + left, 'a' + right), true);
      else assert.throws(() => compare('a' + left, 'a' + right), refused);
    }
  // The compatibility forms of the halfwidth sound marks are combining characters.
  for (const sound of ['\uff9e', '\uff9f']) {
    assert.equal(compare('\uff76' + sound + marks(29)), true);
    assert.throws(() => compare('\uff76' + sound + marks(30)), refused);
  }
  // U+302E is a spacing mark with a combining class.
  assert.equal(compare('a\u302e' + marks(29)), true);
  assert.throws(() => compare('a\u302e' + marks(30)), refused);
  const alternate = ('a' + marks(30)).repeat(1000);
  assert.equal(compare(alternate, alternate.normalize('NFC')), true);
  assert.equal(compare('A'.repeat(200000), 'a'.repeat(200000)), true);
  // Another attribute type is still compared by its bytes.
  const unknown = name([attr('1.3.6.1.4.1.55555.9.99', 0x0c, 'a' + marks(31))]);
  assert.equal(sameDistinguishedName(unknown, unknown), true);
});

test('the count does not depend on the spelling of a value', () => {
  const pool = ['a', 'A', '\u0344', '\u0308', '\u0301', '\u0316', '\u0903', '\u20dd', '\u1ea5', '\u01d5',
      '\uff9e', '\uff76', '\ufb2c', '\u05bc', '\u1100', '\u1161', '\u0f73', '\u{1d165}'],
    comparable = (text) => {
      try { return compare(text); } catch { return false; }
    },
    seen = { true: 0, false: 0 };
  let state = 11;
  const next = (limit) => (state = (state * 48271) % 2147483647) % limit;
  for (let i = 0; i < 3000; i++) {
    // Mostly marks, so that both answers are frequent.
    const text = 'x' + Array.from({ length: 1 + next(60) }, () => pool[next(20) ? 2 + next(5) : next(pool.length)]).join(''),
      expected = comparable(text);
    seen[expected]++;
    for (const form of ['NFC', 'NFD', 'NFKC', 'NFKD']) {
      const other = text.normalize(form);
      assert.equal(comparable(other), expected, JSON.stringify([text, form]));
      if (expected) assert.equal(compare(text, other), true, JSON.stringify([text, form]));
    }
  }
  assert(seen.true > 300 && seen.false > 300, JSON.stringify(seen));
});

test('values without a long run compare as their normalized forms do', () => {
  const letters = ['a', 'E', '\u0344', '\u1ea5', '\uff76', '\uff9e', '\u0e33', '\u00e9', '\u01c4', '\ufb01', '\u1100', '\u1161', '\u0915', ' ', ...MARKS, '\u0327', '\u3099', '\u093c'];
  let state = 7;
  const next = (limit) => (state = (state * 48271) % 2147483647) % limit;
  for (let i = 0; i < 2000; i++) {
    const text = 'x' + Array.from({ length: 1 + next(24) }, () => letters[next(letters.length)]).join('');
    for (const form of ['NFC', 'NFD', 'NFKC', 'NFKD'])
      assert.equal(compare(text, text.normalize(form)), true, JSON.stringify([text, form]));
    assert.equal(compare(text, text + 'z'), false);
  }
});

test('the issuer name of a signature is not normalized with a long run', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const cms = f.baseCMS({ prepareCAdESSignature }),
    view = cmsView(cms),
    signerID = view.fields[1],
    [issuer] = signerID.children[0].children,
    { value } = issuer.children[0].children[1],
    read = (suffix) => {
      const fields = view.fields.map((node) => node.raw);
      fields[1] = seq(name([cn(0x0c, value.toString('latin1') + suffix)]), signerID.children[1].raw);
      const changed = rewriteCMS(cms, { signers: [seq(...fields)] }),
        { overall, reason } = decision({ verifyCAdES }, f, changed);
      return [overall, reason];
    };
  const normalized = [],
    { normalize } = String.prototype;
  t.mock.method(String.prototype, 'normalize', function (...form) {
    normalized.push(String(this));
    return normalize.apply(this, form);
  });
  assert.deepEqual(read(''), ['VALID', 'CADES_VALID']);
  const other = read(marks(30));
  assert(normalized.some((text) => text.includes(marks(30))));
  normalized.length = 0;
  // The result is the one of a name with a prohibited character.
  const refused = read(marks(31));
  assert.deepEqual(refused, read('\ue000'));
  assert.deepEqual([other, refused], [
    ['INVALID', 'CADES_SIGNING_CERTIFICATE_BINDING'],
    ['INVALID', 'CADES_SIGNING_CERTIFICATE_BINDING'],
  ]);
  assert(!normalized.some((text) => text.includes(marks(31))));
});
