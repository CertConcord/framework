import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { b64u, generate, now } from './core.mjs';
import { signJWS, verifyJWT } from './jose.mjs';
import { verifyStatusList } from './openid.mjs';
import { verifyMdocStatusList } from './mdoc.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

function fixture(key = classicalFixtureKey('ec')) {
  const at = now(),
    uri = 'https://synthetic.example/status/1',
    options = { publicKey: key.publicKey, uri, index: 0, at },
    claims = {
      iss: uri,
      sub: uri,
      iat: at,
      exp: at + 300,
      status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(1024))) },
    },
    token = (changes = {}, signer = key.privateKey) =>
      signJWS({ ...claims, ...changes }, signer, { typ: 'statuslist+jwt' });
  return { key, options, claims, token };
}

test('Status List distinguishes authenticated status, missing evidence and stale evidence', () => {
  const { options, claims, token } = fixture();
  assert.deepEqual(verifyStatusList(token(), options), { status: 'GOOD', overall: 'VALID' });
  assert.deepEqual(verifyStatusList(token(), { ...options, at: claims.exp }), {
    status: 'STALE',
    overall: 'INDETERMINATE',
    reason: 'STATUS_LIST_STALE',
  });
  assert.deepEqual(verifyStatusList(undefined, options), {
    status: 'UNKNOWN',
    overall: 'INDETERMINATE',
    reason: 'STATUS_LIST_MISSING',
  });
  assert.deepEqual(verifyStatusList(token(), { ...options, at: claims.iat - 1 }), {
    status: 'UNKNOWN',
    overall: 'INDETERMINATE',
    reason: 'STATUS_LIST_NOT_YET_KNOWN',
  });
  assert.deepEqual(verifyStatusList(token({ nbf: claims.iat + 1 }), options), {
    status: 'UNKNOWN',
    overall: 'INDETERMINATE',
    reason: 'STATUS_LIST_NOT_YET_KNOWN',
  });
  assert.ok(Object.isFrozen(verifyStatusList(token(), options)));
});

test('Status List preserves an established revocation even after the evidence refresh boundary', () => {
  const { options, claims, token } = fixture(),
    bytes = Buffer.alloc(1024);
  bytes[0] = 1;
  const revoked = token({ status_list: { bits: 1, lst: b64u(deflateSync(bytes)) } });
  for (const at of [claims.iat, claims.exp])
    assert.deepEqual(verifyStatusList(revoked, { ...options, at }), {
      status: 'REVOKED',
      overall: 'INVALID',
      reason: 'STATUS_LIST_REVOKED',
    });
});

test('Staleness cannot hide invalid signatures, bindings, encodings or status indices', () => {
  const { options, claims, token } = fixture(),
    stale = { ...options, at: claims.exp + 1 };
  assert.equal(verifyStatusList(token({}, classicalFixtureKey('ec').privateKey), stale).reason, 'JWS_SIGNATURE');
  for (const changes of [
    { sub: 'https://other.example/status/1' },
    { iat: '0' },
    { exp: '1' },
    { exp: claims.iat },
    { nbf: '0' },
  ]) {
    const { overall, reason } = verifyStatusList(token(changes), stale);
    assert.deepEqual([overall, reason], ['INVALID', 'STATUS_LIST_CONTEXT']);
  }
  // A form that is not selected is no better: the list says nothing about the credential.
  for (const [changes, reason] of [
    [{ exp: claims.iat + 301 }, 'STATUS_LIST_WINDOW_UNSUPPORTED'],
    [{ status_list: { ...claims.status_list, bits: 2 } }, 'STATUS_LIST_BITS_UNSUPPORTED'],
  ])
    assert.deepEqual(verifyStatusList(token(changes), stale), {
      status: 'UNSUPPORTED',
      overall: 'UNSUPPORTED',
      reason,
    });
  assert.equal(verifyStatusList(token(), { ...stale, index: 8192 }).reason, 'STATUS_INDEX');
  assert.equal(verifyStatusList(token({ status_list: { bits: 1, lst: '?' } }), stale).reason, 'BAD_BASE64URL');
});

test('Expired authorization JWTs retain JWT_EXPIRED semantics', () => {
  const { key, options } = fixture(),
    authorization = signJWS(
      { iat: options.at - 60, exp: options.at, aud: 'synthetic' },
      key.privateKey,
    );
  assert.throws(
    () => verifyJWT(authorization, key.publicKey, { audience: 'synthetic', at: options.at }),
    { code: 'JWT_EXPIRED' },
  );
});

for (const type of ['ES256', 'ML-DSA-65']) {
  test(`status list forms and fault precedence under ${type}`, () => {
    const f = fixture(type === 'ES256' ? classicalFixtureKey('ec') : generate('ml-dsa-65')),
      at = f.options.at,
      uri = f.options.uri,
      entries = [
        (token, options) => verifyStatusList(token, options),
        (token, options) => verifyMdocStatusList(token, {
          ...options, evaluateStatusList: verifyStatusList, allowLegacyClassical: type === 'ES256',
        }),
      ],
      good = { iat: at - 10, exp: at + 200, nbf: at - 5, ttl: 300 },
      cases = [
        [{ iss: undefined }, 'STATUS_LIST_ISS_MISSING'],
        [{ iss: uri + '/other' }, 'STATUS_LIST_ISS_MISMATCH'],
        [{ exp: undefined }, 'STATUS_LIST_EXP_MISSING'],
        [{ exp: good.iat + 301 }, 'STATUS_LIST_WINDOW_UNSUPPORTED'],
        [{ iat: good.iat + 0.5 }, 'STATUS_LIST_IAT_FRACTION'],
        [{ exp: good.exp + 0.5 }, 'STATUS_LIST_EXP_FRACTION'],
        [{ nbf: good.nbf + 0.5 }, 'STATUS_LIST_NBF_FRACTION'],
        [{ iat: -1 }, 'STATUS_LIST_IAT_NEGATIVE'],
        ...[2, 4, 8].map((bits) => [
          { status_list: { ...f.claims.status_list, bits } }, 'STATUS_LIST_BITS_UNSUPPORTED',
        ]),
      ];
    for (const read of entries) {
      const verify = (changes = {}, options = f.options) => read(f.token({ ...good, ...changes }), options);
      assert.equal(verify().status, 'GOOD');
      for (const [changes, reason] of cases) {
        assert.deepEqual(verify(changes), { status: 'UNSUPPORTED', overall: 'UNSUPPORTED', reason });
        const wrong = verify({ ...changes, sub: uri + '/other' });
        assert.deepEqual([wrong.overall, wrong.reason], ['INVALID', 'STATUS_LIST_CONTEXT'], reason);
      }
      const badSignature = read(f.token({ ...good, exp: undefined },
        (type === 'ES256' ? classicalFixtureKey('ec') : generate('ml-dsa-65')).privateKey), f.options);
      assert.deepEqual([badSignature.overall, badSignature.reason], ['INVALID', 'JWS_SIGNATURE']);
      for (const changes of [
        { iss: false }, { iat: '0' }, { nbf: null }, { exp: null }, { exp: good.iat },
        { status_list: { ...f.claims.status_list, bits: 3 } },
      ]) assert.deepEqual([verify(changes).overall, verify(changes).reason], ['INVALID', 'STATUS_LIST_CONTEXT']);
      assert.equal(verify({ exp: undefined, status_list: { bits: 1, lst: '?' } }).reason, 'BAD_BASE64URL');
      assert.equal(verify({ status_list: { ...f.claims.status_list, bits: 2 } },
        { ...f.options, index: 4096 }).reason, 'STATUS_INDEX');
      assert.equal(verify({ iat: at + 1 }).reason, 'STATUS_LIST_NOT_YET_KNOWN');
      assert.equal(verify({}, { ...f.options, at: good.exp }).status, 'STALE');
      assert.equal(verify({ status_list: { bits: 1, lst: b64u(deflateSync(Buffer.from([1]))) } },
        { ...f.options, at: good.exp }).status, 'REVOKED');
    }
  });
}

test('status list checks NumericDate, index and decompressed size boundaries', () => {
  const f = fixture(), read = (claims, options) =>
    verifyStatusList(f.token(claims), { ...f.options, ...options });
  assert.equal(read().overall, 'VALID');
  for (const index of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1])
    assert.equal(read({}, { index }).reason, 'STATUS_LIST_CONTEXT', String(index));
  assert.equal(read({ iat: 0, exp: 300 }, { at: 0 }).overall, 'VALID');
  assert.equal(read({ nbf: 0 }).overall, 'VALID');
  assert.equal(read({ nbf: -1 }).reason, 'STATUS_LIST_CONTEXT');
  assert.equal(read({ nbf: f.claims.exp - 1 }, { at: f.claims.exp - 1 }).overall, 'VALID');
  assert.equal(read({ nbf: f.claims.exp }).reason, 'STATUS_LIST_CONTEXT');
  assert.equal(read({ sub: 9 }, { uri: 9 }).reason, 'STATUS_LIST_CONTEXT');
  const max = Number.MAX_SAFE_INTEGER;
  assert.equal(read({ iat: max - 1, exp: max }, { at: max - 1 }).overall, 'VALID');
  assert.equal(read({ iat: max - 1, exp: max + 1 }, { at: max - 1 }).reason,
    'STATUS_LIST_CONTEXT');
  assert.equal(read({ iat: max, exp: undefined }, { at: max }).reason, 'STATUS_LIST_EXP_MISSING');
  assert.equal(read({ iat: max + 1, exp: undefined }, { at: max }).reason, 'STATUS_LIST_CONTEXT');
  const sized = (size, changes = {}) => read({
    status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(size))) },
    ...changes,
  });
  assert.equal(sized(1048576).overall, 'VALID');
  const wider = { ...f.claims.status_list, bits: 2 };
  assert.equal(read({ status_list: wider, ttl: 1 }).reason, 'STATUS_LIST_BITS_UNSUPPORTED');
  assert.equal(read({ status_list: wider, ttl: 0 }).reason, 'STATUS_LIST_TTL');
  assert.equal(sized(1048577).reason, 'STATUS_LIST_SIZE_UNSUPPORTED');
  assert.equal(sized(1048577, { exp: undefined }).reason, 'STATUS_LIST_EXP_MISSING');
  assert.equal(sized(1048577, { ttl: 0 }).reason, 'STATUS_LIST_TTL');
});
