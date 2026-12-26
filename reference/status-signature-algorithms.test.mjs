import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { identityCRLValidator } from './identity.mjs';
import { verifyCRL, verifyOCSP } from './revocation.mjs';
import { checkSignature } from './signature-algorithms.mjs';
import { Journal } from './state.mjs';

const raw = readFileSync(new URL('./vectors/status-signature-algorithms.json', import.meta.url));
assert.equal(
  createHash('sha256').update(raw).digest('hex'),
  '7a82ee040e47cb025f5c5847103f4eaa786af0140b4222563ea6850d8f5b752c',
);
const corpus = JSON.parse(raw);
const bytes = (value) => Buffer.from(value, 'base64');
const keys = Object.fromEntries(
  Object.entries(corpus.keys).map(([name, value]) => [
    name,
    createPublicKey({ key: bytes(value), format: 'der', type: 'spki' }),
  ]),
);

test('CRLs and OCSP responses under selected and other signature algorithms', async (t) => {
  assert.equal(corpus.cases.length, 176);
  for (const entry of corpus.cases)
    await t.test(entry.name, () => {
      const publicKey = keys[entry.key];
      const result =
        entry.kind === 'CRL'
          ? verifyCRL(bytes(entry.status), {
              issuer: bytes(corpus.issuer),
              publicKey,
              serial: BigInt(corpus.serial),
              at: corpus.at,
              minNumber: BigInt(entry.minNumber ?? 0),
            })
          : verifyOCSP(bytes(entry.status), {
              request: bytes(entry.request),
              issuerPublicKey: publicKey,
              at: corpus.at,
            });
      assert.equal([result.overall, result.reason].filter(Boolean).join('/'), entry.expected);
      if (result.overall === 'UNSUPPORTED')
        assert.deepEqual(Object.keys(result).sort(), ['overall', 'reason', 'status']);
    });
});

test('recorded status evidence is signed under the algorithm in its name, unless a case says otherwise', () => {
  const sizes = { 'SHA-256': 'sha256', 'SHA-384': 'sha384', 'SHA-512': 'sha512' };
  for (const entry of corpus.cases) {
    let signed = c.parseDER(bytes(entry.status));
    if (entry.kind === 'OCSP') {
      const basic = signed.children[1].children[0].children[1];
      signed = c.parseDER(basic.value);
    }
    const [tbs, , signature] = signed.children,
      size = Object.keys(sizes).find((name) => entry.name.includes(`with ${name}:`)),
      hash = entry.name.includes('not listed') ? 'sha512' : (sizes[size] ?? null);
    assert.equal(
      verify(hash, tbs.raw, keys[entry.key], signature.value.subarray(1)),
      !entry.name.includes('changed'),
      entry.name,
    );
  }
});

test('every algorithm of the closed list is checked under its key type and parameters', () => {
  const sha2 = '2.16.840.1.101.3.4.3.',
    ecdsa = '1.2.840.10045.4.3.',
    rsa = '1.2.840.113549.1.1.',
    hashes = ['sha256', 'sha384', 'sha512'],
    slhDSA = ['sha2', 'shake'].flatMap((family) =>
      ['128s', '128f', '192s', '192f', '256s', '256f'].map((size) => `slh-dsa-${family}-${size}`),
    );
  const list = [
    ...['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', ...slhDSA].map((type, i) => [type, sha2 + (17 + i)]),
    ['ed25519', '1.3.101.112'],
    ['ed448', '1.3.101.113'],
    ...hashes.map((hash, i) => ['ec', ecdsa + (2 + i), hash, { namedCurve: 'P-256' }]),
    ...hashes.map((hash, i) => ['rsa', rsa + (11 + i), hash, { modulusLength: 2048 }]),
    ...hashes.map((hash, i) => [
      'dsa',
      sha2 + (2 + i),
      hash,
      { modulusLength: 2048, divisorLength: 256 },
    ]),
  ];
  assert.equal(list.length, 26);
  const message = Buffer.from('synthetic status evidence'),
    pairs = {},
    identifier = (id, ...parameters) => c.parseDER(c.seq(c.oid(id), ...parameters)),
    NULL = c.der(5, Buffer.alloc(0));
  for (const [type, id, hash = null, options] of list) {
    const { privateKey, publicKey } = (pairs[type] ??= generateKeyPairSync(type, options)),
      signature = sign(hash, message, privateKey),
      check = (algorithm, value = signature, key = publicKey) =>
        checkSignature(algorithm, message, value, key),
      ignoring = (algorithm, value = signature, key = publicKey) =>
        checkSignature(algorithm, message, value, key, { anyParameters: true }),
      label = `${type} ${hash ?? ''}`;
    assert.equal(check(identifier(id)), 'SOUND', label);
    const changed = Buffer.from(signature);
    changed[changed.length >> 1] ^= 1;
    assert.equal(check(identifier(id), changed), 'WRONG', label);
    assert.equal(check(identifier(id, NULL)), type === 'rsa' ? 'SOUND' : 'MISFIT', label);
    assert.equal(check(identifier(id, c.integer(1))), 'MISFIT', label);
    assert.equal(check(identifier(id, NULL, NULL)), 'MISFIT', label);
    const other = type === 'ed448' ? pairs.ed25519 : (pairs.ed448 ??= generateKeyPairSync('ed448'));
    assert.equal(check(identifier(id), signature, other.publicKey), 'MISFIT', label);
    // A caller that only asks whether this key signed gets an answer whatever the parameters are.
    for (const parameters of [[], [NULL], [c.integer(1)], [NULL, NULL]]) {
      const named = identifier(id, ...parameters);
      assert.equal(ignoring(named), 'SOUND', label);
      assert.equal(ignoring(named, changed), 'WRONG', label);
      assert.equal(ignoring(named, signature, other.publicKey), 'MISFIT', label);
    }
    assert.equal(check(identifier('1.3.6.1.4.1.99999.1')), 'UNLISTED', label);
  }
});

const at = 1_800_000_000,
  issuer = p.name('Synthetic identity issuer'),
  ES384 = '1.2.840.10045.4.3.3';
const statusKey = generateKeyPairSync('ec', { namedCurve: 'P-384' });
// The validator only parses these certificates, so any issuer key may sign them.
const certificate = (publicKey, subject, usage) => {
  const signer = c.generate('ml-dsa-87');
  const template = p.issueCertificate(
    {
      publicKey: c.generate('ml-dsa-65').publicKey,
      serial: 41,
      issuer,
      subject,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      notBefore: at - 3600,
      notAfter: at + 3600,
    },
    signer.privateKey,
  );
  const fields = c.parseDER(template).children[0].children.map((field) => field.raw);
  fields[6] = c.spki(publicKey);
  fields[7] = c.der(0xa3, c.seq(p.extension('2.5.29.15', c.der(3, Buffer.from(usage)), true)));
  const tbs = c.seq(...fields);
  return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, signer.privateKey));
};
const crl = (algorithm, hash, { number = 7n, revoked = false, damage = false } = {}) => {
  const tbs = c.seq(
      c.integer(1n),
      p.algID(algorithm),
      issuer,
      p.generalizedTime(at - 30),
      p.generalizedTime(at + 300),
      ...(revoked ? [c.seq(c.seq(c.integer(41n), p.generalizedTime(at - 60)))] : []),
      c.der(0xa0, c.seq(p.extension('2.5.29.20', c.integer(number)))),
    ),
    value = sign(hash, tbs, statusKey.privateKey);
  if (damage) value[value.length - 3] ^= 1;
  return c.seq(tbs, p.algID(algorithm), c.bit(value));
};

for (const revoked of [false, true])
  test(`an identity CRL under another algorithm that states ${revoked ? 'REVOKED' : 'GOOD'} moves no watermark`, async (t) => {
    const journal = new Journal();
    t.after(() => journal.close());
    const issuerCertificate = certificate(statusKey.publicKey, issuer, [1, 0x02]),
      leaf = certificate(c.generate('ml-dsa-65').publicKey, p.name('Holder'), [7, 0x80]),
      watermark = () => journal.get('identity-crl-watermark', c.b64u(c.sha512(issuerCertificate)));
    let current;
    const admit = identityCRLValidator({
        issuerCertificate,
        journal,
        fetchCRL: async () => current,
      }),
      refused = { code: 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED', overall: 'UNSUPPORTED' };
    current = crl(ES384, 'sha384', { revoked, number: 9n });
    await assert.rejects(admit({ certificate: leaf, at }), refused);
    assert.equal(watermark(), undefined);
    // A lower number under the selected algorithm is still admitted, so 9 was not stored.
    current = crl('ec', 'sha256');
    assert.equal((await admit({ certificate: leaf, at })).status, 'GOOD');
    const before = watermark();
    assert.notEqual(before, undefined);
    current = crl(ES384, 'sha384', { revoked, number: 9n });
    await assert.rejects(admit({ certificate: leaf, at }), refused);
    assert.deepEqual(watermark(), before);
    current = crl(ES384, 'sha384', { revoked, number: 9n, damage: true });
    await assert.rejects(admit({ certificate: leaf, at }), {
      code: 'CRL_SIGNATURE',
      overall: 'INVALID',
    });
    assert.deepEqual(watermark(), before);
  });
