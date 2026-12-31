import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import { GoogleKMSProvider } from './providers.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { GOOGLE_CLOUD_KMS } from './classical-exceptions.mjs';

// Fixed Google REST endpoint; synthetic responses exercise validation without cloud keys.
test('Google KMS binds the immutable version, HSM mode, SPKI, SHA-256 input and integrity checks', async (t) => {
  const key = classicalFixtureKey('ec'),
    other = classicalFixtureKey('ec'),
    keyRef =
      'projects/synthetic/locations/global/keyRings/test/cryptoKeys/holder/cryptoKeyVersions/1',
    pem = key.publicKey.export({ type: 'spki', format: 'pem' }),
    tbs = Buffer.from('Exact synthetic document input');
  const crc = (bytes) => {
    let v = 0xffffffff;
    for (const b of bytes) {
      v ^= b;
      for (let n = 0; n < 8; n++) v = (v >>> 1) ^ (v & 1 ? 0x82f63b78 : 0);
    }
    return String((v ^ 0xffffffff) >>> 0);
  };
  let mode = 'valid',
    calls = 0;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(options.headers.authorization, 'Bearer synthetic-access');
    assert.equal(options.redirect, 'error');
    calls++;
    if (String(url).endsWith('/publicKey'))
      return new Response(
        JSON.stringify({
          algorithm: 'EC_SIGN_P256_SHA256',
          protectionLevel: mode === 'software' ? 'SOFTWARE' : 'HSM',
          pem:
            mode === 'changed-key' ? other.publicKey.export({ type: 'spki', format: 'pem' }) : pem,
          pemCrc32c: mode === 'bad-pem-crc' ? '0' : crc(Buffer.from(pem)),
        }),
        { headers: { 'content-type': 'application/json' } },
      );
    assert.equal(url, 'https://cloudkms.googleapis.com/v1/' + keyRef + ':asymmetricSign');
    const body = JSON.parse(options.body),
      signature = c.sign(tbs, key.privateKey);
    assert.deepEqual(Buffer.from(body.digest.sha256, 'base64'), c.sha256(tbs));
    assert.equal(body.digestCrc32c, crc(c.sha256(tbs)));
    return new Response(
      JSON.stringify({
        name: mode === 'changed-version' ? keyRef + '2' : keyRef,
        signature: signature.toString('base64'),
        verifiedDigestCrc32c: mode !== 'unverified-digest',
        signatureCrc32c: mode === 'bad-signature-crc' ? '0' : crc(signature),
      }),
      { headers: { 'content-type': 'application/json' } },
    );
  });
  const provider = new GoogleKMSProvider({
    classicalException: GOOGLE_CLOUD_KMS,
    credentials: new Map([[keyRef, { publicKey: key.publicKey }]]),
    accessToken: async () => 'synthetic-access',
  });
  assert(c.verify(tbs, await provider.sign({ keyRef, tbs }), key.publicKey));
  assert.equal(calls, 2);
  for (const value of [
    'software',
    'changed-key',
    'bad-pem-crc',
    'changed-version',
    'unverified-digest',
    'bad-signature-crc',
  ]) {
    mode = value;
    await assert.rejects(provider.sign({ keyRef, tbs }), /KMS_/);
  }
  await assert.rejects(
    provider.sign({ keyRef: keyRef.replace('/1', '/latest'), tbs }),
    /KEY_VERSION/,
  );
});

test('KMS checks the unused bits of the received PEM key', async (t) => {
  let key, algorithm, bits;
  do {
    key = classicalFixtureKey('ec');
    [algorithm, bits] = c.parseDER(c.spki(key.publicKey)).children;
  } while (bits.value.at(-1) & 1);
  const keyRef = 'projects/test/locations/global/keyRings/test/cryptoKeys/test/cryptoKeyVersions/1';
  let unused = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    const body = Buffer.from(bits.value);
    body[0] = unused;
    const base64 = c.seq(algorithm.raw, c.der(3, body)).toString('base64');
    const pem =
      '-----BEGIN PUBLIC KEY-----\n' +
      base64.match(/.{1,64}/g).join('\n') +
      '\n-----END PUBLIC KEY-----\n';
    let crc = 0xffffffff;
    for (const byte of Buffer.from(pem)) {
      crc ^= byte;
      for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (crc & 1 ? 0x82f63b78 : 0);
    }
    return Response.json({
      algorithm: 'EC_SIGN_P256_SHA256',
      protectionLevel: 'HSM',
      pem,
      pemCrc32c: String((crc ^ 0xffffffff) >>> 0),
    });
  });
  const provider = new GoogleKMSProvider({
    classicalException: GOOGLE_CLOUD_KMS,
    accessToken: async () => 'synthetic-access',
    credentials: new Map([[keyRef, { publicKey: key.publicKey }]]),
  });
  assert((await provider.capabilities(keyRef)).publicKey.equals(key.publicKey));
  unused = 1;
  await assert.rejects(provider.capabilities(keyRef), { code: 'KMS_KEY_PIN_OR_CRC' });
});

test('KMS requires the public-key PEM label and canonical base64', async (t) => {
  const pair = classicalFixtureKey('ec'),
    keyRef = 'projects/test/locations/global/keyRings/test/cryptoKeys/test/cryptoKeyVersions/1',
    encoded = c.spki(pair.publicKey).toString('base64');
  assert(encoded.endsWith('='));
  let label = 'PUBLIC KEY',
    data = encoded,
    line = '\n';
  t.mock.method(globalThis, 'fetch', async () => {
    const pem =
      '-----BEGIN ' +
      label +
      '-----' +
      line +
      data.match(/.{1,64}/g).join(line) +
      line +
      '-----END ' +
      label +
      '-----' +
      line;
    let crc = 0xffffffff;
    for (const byte of Buffer.from(pem)) {
      crc ^= byte;
      for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (crc & 1 ? 0x82f63b78 : 0);
    }
    return Response.json({
      algorithm: 'EC_SIGN_P256_SHA256',
      protectionLevel: 'HSM',
      pem,
      pemCrc32c: String((crc ^ 0xffffffff) >>> 0),
    });
  });
  const provider = new GoogleKMSProvider({
    classicalException: GOOGLE_CLOUD_KMS,
    accessToken: async () => 'synthetic-access',
    credentials: new Map([[keyRef, { publicKey: pair.publicKey }]]),
  });
  assert((await provider.capabilities(keyRef)).publicKey.equals(pair.publicKey));
  // RFC 7468 section 2: parsers handle other white space and blank lines.
  for (line of ['\r\n', '\r', ' \n', '\n\n', '\t\n'])
    assert(
      (await provider.capabilities(keyRef)).publicKey.equals(pair.publicKey),
      JSON.stringify(line),
    );
  line = '\u00a0\n';
  await assert.rejects(provider.capabilities(keyRef), { code: 'KMS_KEY_PIN_OR_CRC' });
  line = '\n';
  label = 'EC PUBLIC KEY';
  await assert.rejects(provider.capabilities(keyRef), { code: 'KMS_KEY_PIN_OR_CRC' });
  label = 'PUBLIC KEY';
  data = encoded.replace(/=+$/, '');
  await assert.rejects(provider.capabilities(keyRef), { code: 'KMS_KEY_PIN_OR_CRC' });
});
