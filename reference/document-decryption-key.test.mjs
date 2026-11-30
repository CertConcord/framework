import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { der, equal, keyID, octet, parseDER, seq } from './core.mjs';
import { documentDecryptionKey } from './document-encryption.mjs';

// Build the three RFC 9935 private key forms from one generated key.
function forms(type) {
  const { privateKey, publicKey } = generateKeyPairSync(type);
  const info = parseDER(privateKey.export({ type: 'pkcs8', format: 'der' }));
  const inner = parseDER(info.children[2].value);
  assert.equal(inner.tag, 0x30);
  const [seed, expanded] = inner.children.map((node) => node.value);
  const wrap = (form) => seq(info.children[0].raw, info.children[1].raw, octet(form));
  return {
    publicKey,
    seed: wrap(der(0x80, seed)),
    both: wrap(seq(octet(seed), octet(expanded))),
    expandedKey: wrap(octet(expanded)),
  };
}

for (const type of ['ml-kem-768', 'ml-kem-1024']) {
  test(`${type} decryption key accepts seed and both and rejects expandedKey alone`, () => {
    const f = forms(type);
    for (const name of ['seed', 'both']) {
      const key = documentDecryptionKey(f[name]);
      assert.ok(equal(keyID(createPublicKey(key)), keyID(f.publicKey)), name);
      const object = createPrivateKey({ key: f[name], format: 'der', type: 'pkcs8' });
      assert.equal(documentDecryptionKey(object), object, `${name} KeyObject`);
    }
    assert.throws(() => documentDecryptionKey(f.expandedKey), { code: 'DOCUMENT_DECRYPTION_KEY_FORM' });
    const expanded = createPrivateKey({ key: f.expandedKey, format: 'der', type: 'pkcs8' });
    assert.throws(() => documentDecryptionKey(expanded), { code: 'DOCUMENT_DECRYPTION_KEY_FORM' });
  });
}

test('decryption key rejects malformed and non-KEM private keys', () => {
  const f = forms('ml-kem-768');
  const info = parseDER(f.seed);
  const wrap = (form) => seq(info.children[0].raw, info.children[1].raw, octet(form));
  const seed = parseDER(info.children[2].value).value;
  for (const bad of [
    wrap(der(0x80, seed.subarray(0, 63))),
    wrap(seq(octet(seed), octet(Buffer.alloc(2399)))),
    Buffer.from('not a key'),
    'seed',
  ])
    assert.throws(() => documentDecryptionKey(bad), { code: /^DOCUMENT_DECRYPTION_KEY/ });
  const signing = generateKeyPairSync('ml-dsa-65').privateKey;
  assert.throws(() => documentDecryptionKey(signing), { code: 'DOCUMENT_DECRYPTION_KEY' });
  assert.throws(() => documentDecryptionKey(createPublicKey(signing)), { code: 'DOCUMENT_DECRYPTION_KEY' });
});
