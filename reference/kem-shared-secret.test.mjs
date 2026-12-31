import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { answerKEMChallenge, decryptCMS, encryptCMS, kemChallenge } from './protection.mjs';

const replaced = [
    'encapsulate',
    'decapsulate',
    'hkdfSync',
    'createHmac',
    'createCipheriv',
    'createDecipheriv',
  ],
  original = Object.fromEntries(replaced.map((name) => [name, crypto[name]]));

/** Runs `work` and records whether each shared secret is erased when the key derived from it is used. */
function watch(t, { failDerivation = false } = {}) {
  const secrets = [],
    derived = [],
    derivedUses = [],
    uses = [],
    keep = (secret) => {
      assert.ok(secret.some((byte) => byte));
      secrets.push(secret);
      return secret;
    };
  crypto.encapsulate = (...args) => {
    const result = original.encapsulate(...args);
    keep(result.sharedKey);
    return result;
  };
  crypto.decapsulate = (...args) => keep(original.decapsulate(...args));
  crypto.hkdfSync = (...args) => {
    if (failDerivation) throw Error('synthetic derivation failure');
    const key = original.hkdfSync(...args);
    derived.push(new Uint8Array(key));
    return key;
  };
  for (const name of ['createHmac', 'createCipheriv', 'createDecipheriv'])
    crypto[name] = (...args) => {
      if (secrets.length) {
        uses.push(erased());
        derivedUses.push(derived.every((key) => key.every((byte) => byte === 0)));
      }
      return original[name](...args);
    };
  const derivedErased = () =>
    derived.length > 0 && derived.every((key) => key.every((byte) => byte === 0));
  const erased = () => secrets.every((secret) => secret.every((byte) => byte === 0));
  syncBuiltinESMExports();
  t.after(restore);
  return { secrets, uses, derivedUses, erased, derivedErased };
}
function restore() {
  Object.assign(crypto, original);
  syncBuiltinESMExports();
}

const recipient = crypto.generateKeyPairSync('ml-kem-768'),
  subjectKeyIdentifier = Buffer.alloc(32, 1),
  context = { subjectID: 'synthetic-subject', audience: 'synthetic-audience' },
  envelope = encryptCMS(Buffer.from('content'), [
    { publicKey: recipient.publicKey, subjectKeyIdentifier },
  ]),
  { challenge } = kemChallenge(recipient.publicKey, context),
  operations = {
    'encryption for a recipient': () =>
      encryptCMS(Buffer.from('content'), [
        { publicKey: recipient.publicKey, subjectKeyIdentifier },
      ]),
    'decryption of a CMS envelope': () =>
      decryptCMS(envelope, { privateKey: recipient.privateKey, subjectKeyIdentifier }),
    'a possession challenge': () => kemChallenge(recipient.publicKey, context),
    'the answer to a possession challenge': () =>
      answerKEMChallenge(recipient.privateKey, challenge, { audience: context.audience }),
  };

for (const [name, run] of Object.entries(operations)) {
  test(`the shared secret is erased before the derived key is used: ${name}`, (t) => {
    const seen = watch(t);
    run();
    assert.equal(seen.secrets.length, 1);
    assert.ok(seen.uses.length);
    assert.ok(seen.uses.every(Boolean));
    assert.ok(seen.derivedErased());
  });
  test(`the shared secret is erased when no key can be derived: ${name}`, (t) => {
    const seen = watch(t, { failDerivation: true });
    assert.throws(run, { message: 'synthetic derivation failure' });
    assert.equal(seen.secrets.length, 1);
    assert.ok(seen.erased());
  });
}

test('the shared secret is erased when the context of a possession proof cannot be encoded', (t) => {
  for (const run of [
    () => kemChallenge(recipient.publicKey, { ...context, subjectID: () => 1 }),
    () =>
      answerKEMChallenge(
        recipient.privateKey,
        { ...challenge, context: { ...challenge.context, extra: 1.5 } },
        { audience: context.audience },
      ),
    () => kemChallenge(recipient.publicKey, { ...context, requestID: 1.5 }),
  ]) {
    const seen = watch(t);
    assert.throws(run, { name: 'ProtocolError' });
    assert.equal(seen.secrets.length, 1);
    assert.ok(seen.erased());
    restore();
  }
});

test('the key that unwraps the content key is erased before the content is decrypted', (t) => {
  const seen = watch(t);
  operations['decryption of a CMS envelope']();
  assert.deepEqual(seen.derivedUses, [false, true]);
});
