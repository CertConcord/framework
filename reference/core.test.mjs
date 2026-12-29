import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import { trustAnchorID } from './pki.mjs';
import { fixtureKey } from './classical-fixtures.mjs';

test('draft 03 domain has fixed bytes and rejects another domain revision', () => {
  const value = { test: true }, input = c.D('example', value);
  assert.equal(input.toString('hex'), '846b43657274436f6e636f726403676578616d706c65a16474657374f5');
  const key = c.generate('ml-dsa-87'), signature = c.sign(input, key.privateKey);
  assert(c.verify(input, signature, key.publicKey));
  assert(!c.verify(c.dcbor(['CertConcord', 2, 'example', value]), signature, key.publicKey));
});

test('DCBOR fixed bytes and integer boundaries', () => {
  assert.equal(c.dcbor({ a: 1, b: Buffer.from([1, 2]) }).toString('hex'), 'a26161016162420102');
  for (const n of [0, 23, 24, 255, 256, 65535, 65536, 4294967296n, 0xffffffffffffffffn, -1, -24])
    assert.equal(
      c.decodeCBOR(c.dcbor(n)),
      typeof n === 'bigint' && n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n,
    );
  assert.throws(() => c.dcbor(Number.MAX_SAFE_INTEGER + 1));
  assert.throws(() => c.dcbor(1.5));
  assert.throws(() => c.dcbor('e\u0301'));
});
test('DCBOR rejects malformed, duplicate, unsorted, nonminimal and trailing bytes', () => {
  for (const hex of [
    '1817',
    '9fff',
    'c001',
    'fa00000000',
    'a2616101616102',
    'a2616201616102',
    '0000',
    '61ff',
    '59000100',
  ])
    assert.throws(() => c.decodeCBOR(Buffer.from(hex, 'hex')), hex);
});
test('DER UUID arcs are exact beyond uint64', () => {
  const text = '2.25.43665819381632101883451524414537163796';
  assert.equal(c.oidText(c.parseDER(c.oid(text))), text);
  assert.equal(c.intValue(c.parseDER(c.integer(0xffffffffffffffffn))), 0xffffffffffffffffn);
  for (const hex of ['02810101', '02020001', '30800000'])
    assert.throws(() => c.parseDER(Buffer.from(hex, 'hex')));
});
test('OBJECT IDENTIFIER text refuses a RELATIVE-OID with the same arcs, and the reverse', () => {
  const text = '1.2.840.113549.1.7.1',
    relative = c.parseDER(c.oid(text, true));
  assert.equal(relative.tag, 13);
  assert.throws(() => c.oidText(relative), { code: 'EXPECTED_OID' });
  assert.equal(c.relativeOidText(relative), text);
  assert.throws(() => c.relativeOidText(c.parseDER(c.oid(text))), { code: 'EXPECTED_RELATIVE_OID' });
  for (const node of [undefined, null, { tag: 4, value: Buffer.from([1]) }])
    assert.throws(() => c.oidText(node), { code: 'EXPECTED_OID' });
});
test('RFC 5869 test case 1', () => {
  const actual = c.hkdf(
    Buffer.alloc(22, 0x0b),
    Buffer.from('000102030405060708090a0b0c', 'hex'),
    Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex'),
    42,
  );
  assert.equal(
    actual.toString('hex'),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
  );
});
for (const algorithm of ['ml-dsa-65', 'ml-dsa-87', 'ec', 'ed25519'])
  test(`${algorithm}: actual signature and substitution rejection`, () => {
    const k = fixtureKey(algorithm),
      message = Buffer.from('VeriCommons public test');
    const s = c.sign(message, k.privateKey);
    assert(c.verify(message, s, k.publicKey));
    assert(!c.verify(Buffer.from('changed'), s, k.publicKey));
    if (c.ALG[algorithm].signatureLength) assert.equal(s.length, c.ALG[algorithm].signatureLength);
  });
for (const algorithm of ['ml-kem-768', 'ml-kem-1024'])
  test(`${algorithm}: real encapsulation and implicit rejection`, () => {
    const k = c.generate(algorithm),
      e = c.encapsulate(k.publicKey);
    assert(c.equal(e.sharedKey, c.decapsulate(k.privateKey, e.ciphertext)));
    e.ciphertext[20] ^= 1;
    assert(!c.equal(e.sharedKey, c.decapsulate(k.privateKey, e.ciphertext)));
  });
test('GCM releases plaintext only after tag verification', () => {
  const k = c.random(),
    p = c.random(100),
    a = c.random(32),
    e = c.seal(k, p, a);
  assert(c.equal(c.open(k, e, a), p));
  e.tag[0] ^= 1;
  assert.throws(() => c.open(k, e, a), /AEAD_AUTHENTICATION/);
});
test('RFC3394 AES256KW known answer and KWP round trip', () => {
  const k = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
  const p = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  assert.equal(c.wrapAES(k, p).toString('hex'), '64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7');
  for (const padded of [false, true]) {
    const data = c.random(padded ? 21 : 32),
      w = c.wrapAES(k, data, padded);
    assert(c.equal(c.unwrapAES(k, w, padded), data));
    w[0] ^= 1;
    assert.throws(() => c.unwrapAES(k, w, padded));
  }
});

test('long integers and OID arcs have the value of an octet by octet conversion', () => {
  const fold = (bytes, bits) =>
      bytes.reduce((n, v) => (n << BigInt(bits)) | BigInt(v & (2 ** bits - 1)), 0n),
    integerOf = (value) => c.intValue({ tag: 2, value });
  for (const value of [[], [0], [1], [127], [0, 128], [0, 255, 255], [1, 0], [0, 0, 1]])
    assert.equal(integerOf(Buffer.from(value)), fold(value, 8), String(value));
  assert.throws(() => integerOf(Buffer.from([128])), { code: 'EXPECTED_UINT' });
  for (let length = 1; length <= 40; length++)
    for (const first of [0, 1, 127]) {
      const value = Buffer.concat([Buffer.from([first]), c.random(length)]);
      assert.equal(integerOf(value), fold([...value], 8));
      assert.equal(integerOf(new Uint8Array(value)), fold([...value], 8));
    }
  const arc = (length, first, fill = () => c.random(1)[0]) =>
    Array.from({ length }, (_, i) => {
      const octet = i === 0 ? first : fill();
      return i === length - 1 ? octet & 127 : octet | 128;
    });
  for (let length = 1; length <= 40; length++)
    for (const first of [1, 64, 127, 129, 255])
      for (const fill of [undefined, () => 0, () => 127]) {
        const arcs = [arc(length, first, fill), arc(1, 5), arc(length, first, fill)],
          value = Buffer.from(arcs.flat());
        assert.equal(
          c.relativeOidText({ tag: 13, value }),
          arcs.map((octets) => fold(octets, 7)).join('.'),
        );
      }
  assert.equal(c.oidText({ tag: 6, value: Buffer.from([0x88, 0x37]) }), '2.999');
  for (const [value, code] of [
    [[], 'BAD_OID'],
    [[42, 129], 'BAD_OID'],
    [[42, 129, 129], 'BAD_OID'],
    [[128], 'OID_NONMINIMAL'],
    [[42, 128, 1], 'OID_NONMINIMAL'],
    [[128, 129], 'OID_NONMINIMAL'],
  ])
    assert.throws(() => c.relativeOidText({ tag: 13, value: Buffer.from(value) }), { code });
  assert.equal(c.relativeOidText({ tag: 13, value: Buffer.from([129, 128, 0]) }), '16384');
});

test('the time to read a long OID arc does not grow with the square of its length', () => {
  const value = Buffer.alloc(1024 * 1024, 0xff),
    started = performance.now();
  value[value.length - 1] = 0x7f;
  assert.equal(c.relativeOidText({ tag: 13, value }).length, 2_209_570);
  assert(performance.now() - started < 20_000);
});

test('the text of a trust anchor ID is limited before it is encoded', () => {
  const longest = Array(32).fill('127').join('.');
  assert.equal(longest.length, 127);
  assert.deepEqual(trustAnchorID(longest), Buffer.alloc(32, 127));
  assert.equal(trustAnchorID(String(2n ** 224n - 1n)).length, 32);
  const started = performance.now();
  for (const id of [longest + '.1', longest + '7', String(2n ** 224n), '0'.repeat(127), '9'.repeat(2_000_000)])
    assert.throws(() => trustAnchorID(id), { code: 'TRUST_ANCHOR_ID' });
  assert(performance.now() - started < 10_000);
});
