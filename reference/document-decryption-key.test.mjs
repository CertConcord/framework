import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { D, H, der, equal, hkdf, integer, keyID, octet, oid, random, seal, seq, sha256 } from './core.mjs';
import { documentDecryptionKey } from './document-encryption.mjs';
import { decryptVault, encryptVault } from './protection.mjs';

// The three RFC 9935 private key forms are built from one fixed seed and its expanded key,
// so the result does not depend on the PKCS#8 form the host OpenSSL exports (both on some
// 3.5 releases, seed on others).
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/ml-kem-private-key-forms.json', import.meta.url)),
);
const bytes = (item) => {
  const value = Buffer.from(item.der, 'base64');
  assert.equal(value.length, item.bytes);
  assert.equal(sha256(value).toString('hex'), item.sha256);
  return value;
};
const oids = { 'ml-kem-768': '2.16.840.1.101.3.4.4.2', 'ml-kem-1024': '2.16.840.1.101.3.4.4.3' };
const seed = Buffer.from(vectors.seed, 'hex');
function forms(type) {
  const expanded = bytes(vectors.keys[type].expandedKey);
  const wrap = (form) => seq(integer(0), seq(oid(oids[type])), octet(form));
  const result = {
    publicKeyDER: bytes(vectors.keys[type].publicKey),
    seed: wrap(der(0x80, seed)),
    both: wrap(seq(octet(seed), octet(expanded))),
    expandedKey: wrap(octet(expanded)),
  };
  // The fixed expanded key belongs to the fixed seed on this host as well.
  const fromSeed = createPrivateKey({ key: result.seed, format: 'der', type: 'pkcs8' });
  assert.ok(equal(createPublicKey(fromSeed).export({ type: 'spki', format: 'der' }), result.publicKeyDER));
  return result;
}

assert.equal(seed.length, 64);
for (const type of ['ml-kem-768', 'ml-kem-1024']) {
  test(`${type} decryption key accepts seed and both and rejects expandedKey alone`, () => {
    const f = forms(type);
    const publicKeyID = keyID(createPublicKey({ key: f.publicKeyDER, format: 'der', type: 'spki' }));
    for (const name of ['seed', 'both']) {
      const key = documentDecryptionKey(f[name]);
      assert.ok(equal(keyID(createPublicKey(key)), publicKeyID), name);
      // A KeyObject made from a seed-bearing form exports seed or both, never expandedKey alone.
      const object = createPrivateKey({ key: f[name], format: 'der', type: 'pkcs8' });
      assert.equal(documentDecryptionKey(object), object, `${name} KeyObject`);
    }
    assert.throws(() => documentDecryptionKey(f.expandedKey), { code: 'DOCUMENT_DECRYPTION_KEY_FORM' });
    const expanded = createPrivateKey({ key: f.expandedKey, format: 'der', type: 'pkcs8' });
    assert.ok(equal(keyID(createPublicKey(expanded)), publicKeyID));
    assert.throws(() => documentDecryptionKey(expanded), { code: 'DOCUMENT_DECRYPTION_KEY_FORM' });
  });
}

test('decryption key rejects malformed and non-KEM private keys', () => {
  const wrap = (form) => seq(integer(0), seq(oid(oids['ml-kem-768'])), octet(form));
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

test('an encryption key vault object accepts seed and both and rejects expandedKey alone', () => {
  const f = forms('ml-kem-768'), root = random(), purpose = 'ENCRYPTION_PRIVATE_KEY';
  for (const name of ['seed', 'both']) {
    const vault = encryptVault(root, f[name], { purpose });
    assert.ok(equal(decryptVault(root, vault), f[name]), name);
  }
  assert.throws(() => encryptVault(root, f.expandedKey, { purpose }), { code: 'DOCUMENT_DECRYPTION_KEY_FORM' });
  // Other vault purposes hold arbitrary bytes.
  assert.ok(equal(decryptVault(root, encryptVault(root, f.expandedKey)), f.expandedKey));
  // A vault object written without the store check is refused on restore.
  const header = { schemaVersion: 1, objectID: random(), objectVersion: 1, rootID: random(), rootVersion: 1,
    purpose, mediaType: 'application/octet-stream', length: f.expandedKey.length, chunkSize: 1024 * 1024,
    chunkCount: 1, salt: random() };
  const dek = random();
  const vault = { header,
    wrapped: seal(hkdf(root, header.salt, D('VaultDEK', header)), dek, D('VaultHeader', header)),
    chunks: [seal(dek, f.expandedKey, D('VaultChunk', { headerHash: H('VaultHeader', header), index: 0, total: 1 }))] };
  assert.throws(() => decryptVault(root, vault), { code: 'DOCUMENT_DECRYPTION_KEY_FORM' });
});
