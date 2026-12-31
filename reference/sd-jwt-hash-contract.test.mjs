import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import crypto, { createHash, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import {
  decodeJWS, issueSDJWT, presentSDJWT, selectSDJWT, signJWS, verifyJWS, verifySDJWT,
} from './jose.mjs';
import { decodeJSON } from './json.mjs';
import { bindClassicalFixture } from './classical-fixtures.mjs';

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/sd-jwt-hash-claims.json', import.meta.url), 'utf8'),
);
const issuerKey = createPublicKey({ key: vectors.issuerPublicJWK, format: 'jwk' });
const holderKey = createPublicKey({ key: vectors.holderPublicJWK, format: 'jwk' });
const hash = (bytes) => createHash('sha256').update(bytes).digest('base64url');
function signedClaims(compact, key, typ) {
  const parts = compact.split('.');
  assert.equal(parts.length, 3);
  const [header, payload, signature] = parts;
  assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url')), { alg: 'ES256', typ });
  const input = Buffer.from(header + '.' + payload, 'ascii');
  const bytes = Buffer.from(signature, 'base64url');
  assert.equal(bytes.length, 64);
  const options = { key, dsaEncoding: 'ieee-p1363' };
  assert.equal(verify('sha256', input, options, bytes), true);
  const altered = Buffer.from(bytes);
  altered[0] ^= 1;
  assert.equal(verify('sha256', input, options, altered), false);
  assert.equal(verify('sha256', input.subarray(0, -1), options, bytes), false);
  return JSON.parse(Buffer.from(payload, 'base64url'));
}

test('SD-JWT hash corpus pins default, explicit, nested and key-binding boundaries', () => {
  assert.equal(vectors.cases.length, 39);
  assert.equal(new Set(vectors.cases.map((c) => c.id)).size, 39);
  assert.equal(vectors.cases.filter((c) => c.expectedAcceptance).length, 10);
  for (const jwk of [vectors.issuerPublicJWK, vectors.holderPublicJWK])
    assert.equal(
      ['d', 'p', 'q', 'k', 'priv'].some((name) => Object.hasOwn(jwk, name)),
      false,
    );
});

for (const vector of vectors.cases) {
  test('SD-JWT signed hash vector: ' + vector.id, () => {
    assert.equal(
      createHash('sha256').update(vector.credential, 'ascii').digest('hex'),
      vector.sha256,
    );
    const parts = vector.credential.split('~');
    const issuerJWT = parts.shift(),
      bindingJWT = parts.pop();
    const claims = signedClaims(issuerJWT, issuerKey, 'dc+sd-jwt');
    const binding = signedClaims(bindingJWT, holderKey, 'kb+jwt');
    assert.deepEqual(claims, vector.issuerPayload);
    assert.deepEqual(claims.cnf.jwk, vectors.holderPublicJWK);
    assert.deepEqual(binding, vector.keyBindingClaims);
    assert.equal(vector.policy.requireKeyBinding, true);
    if (vector.id !== 'default-hash-still-binds-hash')
      assert.equal(
        binding.sd_hash,
        hash(Buffer.from([issuerJWT, ...parts, ''].join('~'), 'ascii')),
      );
    assert.deepEqual(
      parts,
      vector.disclosures.map((d) => d.raw),
    );
    for (const d of vector.disclosures) {
      assert.equal(d.digest, hash(Buffer.from(d.raw, 'ascii')));
      assert.deepEqual(JSON.parse(Buffer.from(d.raw, 'base64url')), d.decoded);
    }
    const check = () => verifySDJWT(vector.credential, issuerKey, vector.policy);
    if (vector.expectedAcceptance)
      assert.deepEqual(JSON.parse(JSON.stringify(check().claims)), vector.expectedClaims);
    else assert.throws(check, { code: vector.expectedError });
  });
}

const freshIssuer = bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
const freshHolder = bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
const holderJWK = freshHolder.publicKey.export({ format: 'jwk' });
const at = Math.floor(Date.now() / 1000);
const issuerID = 'https://issuer.example.invalid';
const type = 'urn:example:sd-jwt-hash-issuer';
function issue(overrides = {}) {
  return issueSDJWT(
    {
      claims: { qualification: 'synthetic' },
      disclose: [],
      issuer: issuerID,
      holderJWK,
      vct: type,
      expiresAt: at + 3600,
      ...overrides,
    },
    freshIssuer.privateKey,
  );
}
function readIssued(issued) {
  return verifySDJWT(issued.credential, freshIssuer.publicKey, { issuer: issuerID, vct: type, at })
    .claims;
}

const recipient = 'https://recipient.example.invalid',
  otherRecipient = 'https://other.example.invalid';
const disclosure = (values) => Buffer.from(JSON.stringify(values)).toString('base64url');
const audienceDisclosure = (aud) => {
  const part = disclosure(['test-salt', 'aud', aud]);
  return { claims: { _sd: [hash(part)] }, disclosures: [part] };
};
const audienceElements = (value) => {
  const part = disclosure(['test-salt', value]);
  return { claims: { aud: [otherRecipient, { '...': hash(part) }] }, disclosures: [part] };
};
const audienceCases = [
  { name: 'omitted', claims: {}, accepted: true },
  { name: 'matching string', claims: { aud: recipient }, accepted: true },
  { name: 'matching array', claims: { aud: [otherRecipient, recipient] }, accepted: true },
  { name: 'different string', claims: { aud: otherRecipient } },
  { name: 'different array', claims: { aud: [otherRecipient] } },
  { name: 'empty array', claims: { aud: [] } },
  { name: 'empty string', claims: { aud: '' } },
  { name: 'number', claims: { aud: 1 } },
  { name: 'mixed array with a match', claims: { aud: [recipient, 1] } },
  { name: 'empty name beside a match', claims: { aud: [recipient, ''] } },
  { name: 'null', claims: { aud: null } },
  { name: 'matching disclosed claim', ...audienceDisclosure(recipient), code: 'SD_DISCLOSURE_NAMES' },
  { name: 'different disclosed claim', ...audienceDisclosure(otherRecipient), code: 'SD_DISCLOSURE_NAMES' },
  { name: 'matching disclosed array element', ...audienceElements(recipient), accepted: true },
  { name: 'different disclosed array element', ...audienceElements(otherRecipient) },
  { name: 'withheld name after a match', claims: { aud: [recipient, { '...': hash('withheld') }] },
    accepted: true },
  { name: 'withheld name before a match', claims: { aud: [{ '...': hash('withheld') }, recipient] },
    accepted: true },
  { name: 'only a withheld name', claims: { aud: [{ '...': hash('withheld') }] } },
  { name: 'withheld name beside another', claims: { aud: [otherRecipient, { '...': hash('withheld') }] } },
  { name: 'nested member', claims: { profile: { aud: otherRecipient } }, accepted: true },
  { name: 'case mismatch', claims: { aud: recipient.toUpperCase() } },
  { name: 'no configured recipient', claims: { aud: recipient }, recipients: null },
];
function checkAudience(testCase, fault) {
  const { claims, disclosures = [], recipients = recipient } = testCase,
    issuerJWT = signJWS({
      iss: issuerID, vct: type, iat: at, exp: fault === 'expired' ? at : at + 3600,
      cnf: { jwk: holderJWK }, ...claims,
    }, fault === 'signature' ? freshHolder.privateKey : freshIssuer.privateKey, { typ: 'dc+sd-jwt' }),
    base = [issuerJWT, ...disclosures, ''].join('~'),
    audience = 'https://holder-binding.example.invalid',
    nonce = 'synthetic-nonce',
    kb = signJWS({
      iat: at, aud: audience, nonce: fault === 'nonce' ? 'different-nonce' : nonce,
      sd_hash: hash(base),
    }, freshHolder.privateKey, { typ: 'kb+jwt' });
  return verifySDJWT(base + kb, freshIssuer.publicKey, {
    issuer: issuerID, vct: type, at, requireKeyBinding: true, audience, nonce,
    ...(recipients === null ? {} : { recipient: recipients }),
  }).claims;
}

for (const testCase of audienceCases) {
  test('SD-JWT issuer audience: ' + testCase.name, () => {
    if (testCase.accepted) assert.equal(checkAudience(testCase).vct, type);
    else assert.throws(() => checkAudience(testCase), { code: testCase.code ?? 'SD_AUDIENCE_RECIPIENT' });
  });
}

test('SD-JWT issuer audience: caller names are independent of the holder-binding audience', () => {
  assert.equal(checkAudience({
    claims: { aud: [otherRecipient, recipient] }, recipients: ['urn:example:other', recipient],
  }).vct, type);
  assert.equal(checkAudience({ claims: { aud: 'urn:example:recipient' },
    recipients: 'urn:example:recipient' }).vct, type);
  assert.equal(checkAudience({ claims: { aud: 'recipient-name' }, recipients: 'recipient-name' }).vct, type);
  assert.throws(() => checkAudience({
    claims: { aud: 'https://holder-binding.example.invalid' },
  }), { code: 'SD_AUDIENCE_RECIPIENT' });
  assert.equal(checkAudience({ claims: {}, recipients: null }).vct, type);
  assert.equal(checkAudience({ claims: { nested: { aud: 1 } }, recipients: null }).vct, type);
});

test('SD-JWT issuer audience: existing verification faults retain precedence', () => {
  for (const testCase of audienceCases)
    for (const [fault, code] of [
      ['expired', 'JWT_EXPIRED'],
      ['signature', 'JWS_SIGNATURE'],
      ['nonce', testCase.code ?? 'SD_KEY_BINDING'],
    ]) assert.throws(() => checkAudience(testCase, fault), { code }, `${testCase.name}, ${fault}`);
});

const namedDisclosure = (name, value) => Buffer.from(JSON.stringify(['synthetic-salt', name, value]))
  .toString('base64url');
const signed = (claims) => signJWS({
  iss: issuerID, vct: type, iat: at, exp: at + 3600, cnf: { jwk: holderJWK }, ...claims,
}, freshIssuer.privateKey, { typ: 'dc+sd-jwt' });

test('SD-JWT selection follows references and gates nested claims on their ancestors', () => {
  const top = namedDisclosure('name', 'top'),
    nested = namedDisclosure('name', 'nested'),
    parent = namedDisclosure('profile', { _sd: [hash(nested)] }),
    orphan = namedDisclosure('name', 'unreferenced'),
    jwt = signed({ _sd: [hash(top)], detail: { _sd: [hash(parent)] } }),
    credential = [jwt, top, nested, parent, orphan, ''].join('~');
  const simple = issue({ claims: { name: 'top', other: 'hidden' }, disclose: ['name', 'other'] });
  assert.equal(readIssued({ credential: selectSDJWT(simple.credential, ['name']) }).name, 'top');
  for (const [names, expected] of [
    [['name'], [top]],
    [['detail', 'name'], [top]],
    [['detail', 'profile'], [parent]],
    [['detail', 'profile', 'name'], [top, nested, parent]],
    [undefined, [top, nested, parent]],
  ]) {
    const selected = selectSDJWT(credential, names);
    assert.equal(selected, [jwt, ...expected, ''].join('~'));
    readIssued({ credential: selected });
  }
  assert.throws(() => readIssued({ credential }), { code: 'SD_UNREFERENCED_DISCLOSURE' });
  // A signed claim that is not named gates its nested claims too.
  const direct = signed({ detail: { _sd: [hash(nested)] } });
  for (const [names, expected] of [[['name'], []], [['detail', 'name'], [nested]]])
    assert.equal(selectSDJWT([direct, nested, ''].join('~'), names), [direct, ...expected, ''].join('~'));
});

test('SD-JWT verification requires an array for every present digest member', () => {
  for (const value of [[], null, false, 0, '']) {
    for (const claims of [{ _sd: value }, { detail: { _sd: value } }]) {
      const read = () => readIssued({ credential: signed(claims) + '~' });
      if (Array.isArray(value)) assert.equal(read().vct, type);
      else assert.throws(read, { code: 'SD_DIGESTS' });
    }
  }
});

test('SD-JWT reserves the ellipsis member for array placeholders', () => {
  const read = (claims, parts = []) => readIssued({ credential: [signed(claims), ...parts, ''].join('~') });
  const entry = Buffer.from(JSON.stringify(['salt', 'value'])).toString('base64url');
  assert.deepEqual(read({ list: [{ '...': hash(entry) }, { '...': 'short-decoy' }] }, [entry]).list, ['value']);
  assert.deepEqual(readIssued(issue({ claims: { list: [{ '...': 'decoy' }] } })).list, []);
  const nested = namedDisclosure('profile', { '...': 'outside an array' });
  for (const [claims, parts] of [
    [{ '...': 'reserved' }, []],
    [{ profile: { address: { '...': 'reserved' } } }, []],
    [{ _sd: [hash(nested)] }, [nested]],
  ]) assert.throws(() => read(claims, parts), { code: 'SD_ARRAY_PLACEHOLDER' });
  for (const disclose of [[], ['profile']])
    assert.throws(() => issue({ claims: { profile: { '...': 'reserved' } }, disclose }),
      { code: 'SD_ARRAY_PLACEHOLDER' });
});

function binding(base, changes = {}, typ = 'kb+jwt') {
  return base + signJWS({
    iat: at, aud: issuerID, nonce: 'nonce', sd_hash: hash(base), ...changes,
  }, freshHolder.privateKey, { typ });
}
const bindingOptions = { at, audience: issuerID, nonce: 'nonce', requireKeyBinding: true };
const readBinding = (value, options) =>
  verifySDJWT(value, freshIssuer.publicKey, { ...bindingOptions, ...options });

test('SD-JWT key binding requires a string audience and nonce', () => {
  const base = issue().credential;
  assert.equal(readBinding(binding(base)).claims.qualification, 'synthetic');
  assert.throws(() => readBinding(binding(base, { aud: [issuerID] })), { code: 'SD_KEY_BINDING' });
  assert.throws(() => readBinding(binding(base, { nonce: 7 }), { nonce: 7 }), { code: 'SD_KEY_BINDING' });
});

test('SD-JWT serialization requires the final separator without key binding', () => {
  const issued = issue();
  assert.equal(readIssued(issued).qualification, 'synthetic');
  assert.throws(() => readIssued({ credential: issued.credential.slice(0, -1) }),
    { code: 'SD_SERIALIZATION' });
});

test('SD-JWT issuer sorts disclosure digests independently of claim order', () => {
  const claims = Object.fromEntries(Array.from({ length: 10 }, (_, i) => ['claim' + i, i])),
    issued = issue({ claims, disclose: Object.keys(claims) }),
    payload = JSON.parse(decodeJWS(issued.credential.split('~')[0]).payload);
  assert.deepEqual(payload._sd, issued.disclosures.map(hash).sort());
  assert.equal(readIssued(issued).claim9, 9);
});

const rawDisclosure = (values) => Buffer.from(JSON.stringify(values)).toString('base64url');
const normalDisclosure = rawDisclosure(['salt', 'detail', 'value']);
for (const [label, make, code] of [
  ['salt type', () => {
    const item = rawDisclosure([7, 'detail', 'value']);
    return [{ _sd: [hash(item)] }, [item]];
  }, 'SD_DISCLOSURE'],
  ['disclosure member count', () => {
    const item = rawDisclosure(['salt', 'detail', 'value', 1]);
    return [{ _sd: [hash(item)] }, [item]];
  }, 'SD_DISCLOSURE'],
  ['repeated disclosure', () => [{ _sd: [hash(normalDisclosure)] }, [normalDisclosure, normalDisclosure]],
    'SD_DISCLOSURE'],
  ['extra array placeholder member', () => {
    const item = rawDisclosure(['salt', 'value']);
    return [{ list: [{ '...': hash(item), other: 1 }] }, [item]];
  }, 'SD_ARRAY_PLACEHOLDER'],
  ...['_sd', '...'].map((name) => ['disclosed name ' + name, () => {
    const item = rawDisclosure(['salt', name, 'value']);
    return [{ profile: { _sd: [hash(item)] } }, [item]];
  }, 'SD_OVERWRITE']),
  ['disclosure overwriting a clear claim', () => [
    { detail: 'clear', _sd: [hash(normalDisclosure)] }, [normalDisclosure],
  ], 'SD_OVERWRITE'],
  ['repeated digest reference', () => [{ _sd: ['decoy', 'decoy'] }, []], 'SD_DUPLICATE_DIGEST'],
]) test('SD-JWT rejects ' + label, () => {
  const read = (claims, parts) => readIssued({ credential: [signed(claims), ...parts, ''].join('~') });
  assert.equal(read({ _sd: [hash(normalDisclosure)] }, [normalDisclosure]).detail, 'value');
  assert.throws(() => read(...make()), { code });
});

test('SD-JWT requires the issuer JWT type', () => {
  const issued = issue(),
    claims = JSON.parse(decodeJWS(issued.credential.split('~')[0]).payload);
  assert.equal(readIssued(issued).qualification, 'synthetic');
  assert.throws(() => readIssued({ credential: signJWS(claims, freshIssuer.privateKey,
    { typ: 'JWT' }) + '~' }), { code: 'JWS_TYPE' });
});

test('SD-JWT requires the key-binding JWT type', () => {
  const base = issue().credential;
  readBinding(binding(base));
  assert.throws(() => readBinding(binding(base, {}, 'JWT')), { code: 'JWS_TYPE' });
});

test('SD-JWT enforces the key-binding JWT time window', () => {
  const base = issue().credential;
  readBinding(binding(base, { iat: at - 120 }));
  assert.throws(() => readBinding(binding(base, { iat: at - 121 })), { code: 'JWT_AGE' });
  assert.throws(() => readBinding(binding(base, { iat: at + 31 })), { code: 'JWT_AGE' });
});

test('SD-JWT issuer retains an explicit SHA-256 hash claim', () => {
  const issued = issue();
  assert.equal(JSON.parse(decodeJWS(issued.credential.split('~')[0]).payload)._sd_alg, 'sha-256');
  assert.equal(readIssued(issued).qualification, 'synthetic');
});

for (const [label, options] of [
  ['visible object', { claims: { profile: { _sd_alg: 'sha-256' } } }],
  ['visible array object', { claims: { profiles: [{ _sd_alg: null }] } }],
  ['disclosed object', { claims: { profile: { _sd_alg: 'sha-256' } }, disclose: ['profile'] }],
  [
    'disclosed array object',
    { claims: { profiles: [{ _sd_alg: 'sha-512' }] }, disclose: ['profiles'] },
  ],
  ['status object', { status: { token_status_list: { _sd_alg: 'sha-256' } } }],
  ['holder JWK extension', { holderJWK: { ...holderJWK, extension: { _sd_alg: 'sha-256' } } }],
]) {
  test('SD-JWT issuer rejects nested hash metadata in ' + label, () => {
    assert.throws(() => issue(options), { code: 'SD_FORMAT' });
  });
}

for (const disclosed of [false, true]) {
  const label = disclosed ? 'disclosed' : 'visible';
  test('SD-JWT issuer checks the serialized ' + label + ' claim value', () => {
    let calls = 0;
    const profile = {
      toJSON() {
        calls++;
        return { _sd_alg: 'sha-256' };
      },
    };
    assert.throws(() => issue({ claims: { profile }, disclose: disclosed ? ['profile'] : [] }), {
      code: 'SD_FORMAT',
    });
    assert.equal(calls, 1);
  });
  test('SD-JWT issuer signs the same serialized ' + label + ' claim value it checked', () => {
    let calls = 0;
    const profile = {
      toJSON() {
        calls++;
        return calls === 1 ? { qualification: 'synthetic' } : { _sd_alg: 'sha-256' };
      },
    };
    const issued = issue({ claims: { profile }, disclose: disclosed ? ['profile'] : [] });
    assert.equal(calls, 1);
    assert.equal(readIssued(issued).profile.qualification, 'synthetic');
  });
}

test('SD-JWT issuer preserves omitted and overwritten caller hash metadata', () => {
  for (const disclosed of [false, true]) {
    const issued = issue({
      claims: {
        profile: { _sd_alg: undefined, qualification: 'synthetic' },
        _sd_alg: { unused: { _sd_alg: null } },
        _sd: [{ _sd_alg: null }],
        cnf: { _sd_alg: null },
      },
      disclose: disclosed ? ['profile'] : [],
    });
    const claims = readIssued(issued);
    assert.equal(claims.profile.qualification, 'synthetic');
    assert.equal(Object.hasOwn(claims.profile, '_sd_alg'), false);
    assert.deepEqual(JSON.parse(JSON.stringify(claims.cnf.jwk)), holderJWK);
  }
});

test('SD-JWT issuer preserves the existing depth boundary for unprovided digests', () => {
  let detail = { _sd: [hash(Buffer.from('unprovided synthetic disclosure'))] };
  let expected = {};
  for (let i = 0; i < 29; i++) {
    detail = { child: detail };
    expected = { child: expected };
  }
  const issued = issue({ claims: { detail } });
  assert.deepEqual(JSON.parse(JSON.stringify(readIssued(issued).detail)), expected);
});

for (const [label, value] of [
  ['null', null],
  ['unsupported', 'sha-384'],
]) {
  test('SD-JWT issuer rejects a serialized top-level ' + label + ' hash claim', () => {
    const claims = {
      qualification: 'synthetic',
      toJSON() {
        return { ...this, _sd_alg: value };
      },
    };
    assert.throws(() => issue({ claims }), { code: 'SD_FORMAT' });
  });
}

for (const [label, fields] of [
  ['vct type', { vct: 17 }],
  ['aka_vcts type', { aka_vcts: [17] }],
]) {
  test('SD-JWT issuer rejects an invalid serialized ' + label, () => {
    const claims = {
      qualification: 'synthetic',
      toJSON() {
        return { ...this, ...fields };
      },
    };
    assert.throws(() => issue({ claims }), { code: 'SD_FORMAT' });
  });
}

test('SD-JWT issuer permits the default hash in the actual serialized payload', () => {
  let calls = 0;
  const claims = {
    qualification: 'synthetic',
    toJSON() {
      calls++;
      const value = { ...this };
      delete value._sd_alg;
      return value;
    },
  };
  const issued = issue({ claims });
  assert.equal(calls, 1);
  assert.equal(
    Object.hasOwn(JSON.parse(decodeJWS(issued.credential.split('~')[0]).payload), '_sd_alg'),
    false,
  );
  assert.equal(readIssued(issued).qualification, 'synthetic');
});

test('SD-JWT default hash does not weaken required key binding or signatures', () => {
  const vector = vectors.cases.find((c) => c.id === 'default-sha256-object-disclosure');
  const parts = vector.credential.split('~');
  assert.throws(() => verifySDJWT(parts.slice(0, -1).join('~') + '~', issuerKey, vector.policy), {
    code: 'KEY_BINDING_REQUIRED',
  });
  for (const index of [0, parts.length - 1]) {
    const changed = [...parts],
      token = changed[index].split('.');
    const signature = Buffer.from(token[2], 'base64url');
    signature[0] ^= 1;
    token[2] = signature.toString('base64url');
    changed[index] = token.join('.');
    assert.throws(() => verifySDJWT(changed.join('~'), issuerKey, vector.policy), {
      code: 'JWS_SIGNATURE',
    });
  }
});

test('SD-JWT issuance keeps the audience visible', () => {
  const claims = { aud: recipient };
  const issued = issue({ claims });
  assert.equal(verifySDJWT(issued.credential, freshIssuer.publicKey, {
    issuer: issuerID, vct: type, at, recipient,
  }).claims.aud, recipient);
  assert.throws(() => issue({ claims, disclose: ['aud'] }), { code: 'SD_DISCLOSURE_NAMES' });
  // Without a choice of the caller aud stays visible and the other claim is disclosable.
  const { credential, disclosures } = issue({ claims: { ...claims, name: 'x' }, disclose: undefined });
  assert.equal(disclosures.length, 1);
  assert.equal(JSON.parse(decodeJWS(credential.split('~')[0]).payload).aud, recipient);
  for (const aud of [[otherRecipient, recipient], [recipient]])
    assert.equal(issue({ claims: { aud } }).disclosures.length, 0);
  // The last three leave no aud in the signed payload.
  for (const aud of [1, null, '', [], [recipient, ''], [recipient, 1], { name: recipient },
    undefined, () => recipient, { toJSON() {} }])
    for (const disclose of [[], undefined])
      assert.throws(() => issue({ claims: { aud }, disclose }), { code: 'SD_FORMAT' }, JSON.stringify(aud));
});

test('SD-JWT issuance refuses what the verifier refuses', () => {
  assert.throws(() => issue({ claims: { '...': 'value' }, disclose: ['...'] }), {
    code: 'SD_DISCLOSURE_NAMES',
  });
  const claim = 'x'.repeat(700_000),
    { credential } = issue({ claims: { a: claim, b: claim }, disclose: ['a', 'b'] });
  assert.equal(readIssued({ credential }).b, claim);
  assert.throws(
    () => issue({ claims: { a: claim, b: claim, c: claim }, disclose: ['a', 'b', 'c'] }),
    { code: 'SD_SIZE' },
  );
});

const fixedClaims = {
  cnf: { jwk: holderJWK },
  status: { status_list: { uri: issuerID + '/status/1', idx: 3 } },
};
for (const [label, item, claims] of [
  ['in status', rawDisclosure(['salt', 'status_list', fixedClaims.status.status_list]),
    (digest) => ({ status: { _sd: [digest] } })],
  ['deeper in status', rawDisclosure(['salt', 'idx', 3]),
    (digest) => ({ status: { status_list: { uri: issuerID + '/status/1', _sd: [digest] } } })],
  ['in a list in status', rawDisclosure(['salt', 3]),
    (digest) => ({ status: { ...fixedClaims.status, other: [{ '...': digest }] } })],
  ['in an object in a list in status', rawDisclosure(['salt', 'kind', 3]),
    (digest) => ({ status: { ...fixedClaims.status, other: [{ _sd: [digest] }] } })],
  ['in cnf', rawDisclosure(['salt', 'kid', 'key']),
    (digest) => ({ cnf: { ...fixedClaims.cnf, _sd: [digest] } })],
]) test('SD-JWT refuses a disclosure ' + label + ', given or withheld', () => {
  const read = (value, parts) => readIssued({ credential: [signed(value), ...parts, ''].join('~') });
  assert.equal(read(fixedClaims, []).status.status_list.idx, 3);
  for (const parts of [[item], []])
    assert.throws(() => read(claims(hash(item)), parts), { code: 'SD_DISCLOSURE_NAMES' });
  // The same disclosure in another claim is accepted, also when a nested claim has that name.
  const inner = { profile: claims(hash(item)) };
  assert.notDeepEqual(read(inner, [item]).profile, read(inner, []).profile);
  const other = { profile: claims(hash(item)).status ?? claims(hash(item)).cnf };
  assert.notDeepEqual(read(other, [item]).profile, read(other, []).profile);
});

test('SD-JWT accepts iat and sub from a disclosure', () => {
  const read = (names, unsigned = names) => {
    const items = names.map((name) => rawDisclosure(['salt', name, name === 'iat' ? at : 'subject']));
    return readIssued({ credential: [
      signed({ ...Object.fromEntries(unsigned.map((name) => [name, undefined])), _sd: items.map(hash) }),
      ...items, '',
    ].join('~') });
  };
  assert.equal(read(['iat']).iat, at);
  assert.equal(read(['sub']).sub, 'subject');
  // A signed claim with the same name is found first.
  const signedToo = decodeJSON(decodeJWS(signed({})).payload);
  for (const name of ['iss', 'nbf', 'exp', 'cnf', 'vct', 'vct#integrity', 'status']) {
    const code = Object.hasOwn(signedToo, name) ? 'SD_OVERWRITE' : 'SD_DISCLOSURE_NAMES';
    assert.throws(() => read([name], []), { code }, name);
  }
  // The issuer writes iat itself.
  assert.throws(() => issue({ claims: { iat: at }, disclose: ['iat'] }), { code: 'SD_DISCLOSURE_NAMES' });
});

test('SD-JWT and JWT return the large numbers that were signed', () => {
  for (const value of [2 ** 53, 2 ** 60, 2 ** 63, -(2 ** 64)]) {
    for (const disclose of [[], ['amount']])
      assert.equal(readIssued(issue({ claims: { amount: value }, disclose })).amount, value);
    const jwt = signJWS({ amount: value }, freshIssuer.privateKey, { typ: 'test+jwt' });
    assert.equal(
      decodeJSON(verifyJWS(jwt, freshIssuer.publicKey, { typ: 'test+jwt' }).payload).amount,
      value,
    );
  }
});

test('SD-JWT refuses a signed or disclosed integer that would change', () => {
  const read = (text, disclosed) => {
    const item = Buffer.from(`["salt","amount",${text}]`).toString('base64url'),
      claims = signed(disclosed ? { _sd: [hash(item)] } : { amount: 'AMOUNT' }).split('.'),
      payload = Buffer.from(claims[1], 'base64url').toString().replace('"AMOUNT"', text);
    return readIssued({ credential: [
      signJWS(Buffer.from(payload), freshIssuer.privateKey, { typ: 'dc+sd-jwt' }),
      ...(disclosed ? [item] : []), '',
    ].join('~') }).amount;
  };
  for (const disclosed of [false, true]) {
    assert.equal(read('9007199254740992', disclosed), 9007199254740992);
    assert.throws(() => read('9007199254740993', disclosed), { message: 'JSON_NUMBER' });
  }
});

test('SD-JWT issuance and verification meet at the credential size limit', () => {
  const limit = 2 * 1024 * 1024,
    mint = (a, b) => issue({ claims: { a: 'x'.repeat(a), b: 'x'.repeat(b) }, disclose: ['a', 'b'] }),
    [jwt, left, right] = mint(0, 0).credential.split('~'),
    leftBytes = Buffer.from(left, 'base64url').length,
    rightBytes = Buffer.from(right, 'base64url').length,
    encoded = (n) => Math.ceil(n * 4 / 3);
  const lengths = (total) => {
    for (const a of [750000, 750001, 750002]) {
      const remainder = total - jwt.length - 3 - encoded(a + leftBytes),
        b = Math.floor(remainder * 3 / 4) - rightBytes;
      if (encoded(b + rightBytes) === remainder) return [a, b];
    }
    assert.fail('The two disclosures can fill the requested length');
  };
  const atLimit = mint(...lengths(limit));
  assert.equal(atLimit.credential.length, limit);
  assert.equal(readIssued(atLimit).a.length, lengths(limit)[0]);
  assert.throws(() => mint(...lengths(limit + 1)), { code: 'SD_SIZE' });
  assert.throws(() => readIssued({ credential: atLimit.credential + 'x' }), { code: 'SD_SIZE' });
});

test('SD-JWT selection ignores malformed references without following their values', () => {
  const good = rawDisclosure(['salt', 'name', 'value']),
    short = rawDisclosure(['salt', 'name']),
    object = rawDisclosure({ 0: 'salt', 1: 'name', 2: 'value', length: 3 }),
    array = rawDisclosure(['salt', 'value']),
    read = (claims, disclosure, names) => {
      const jwt = signed(claims);
      return selectSDJWT([jwt, disclosure, ''].join('~'), names).split('~').slice(1, -1);
    };
  assert.deepEqual(read({ profile: null, _sd: [hash(good)] }, good, ['name']), [good]);
  for (const item of [short, object])
    assert.deepEqual(read({ profile: null, _sd: [hash(item)] }, item, ['name']), []);
  assert.deepEqual(read({ list: [null, { '...': hash(array) }] }, array), [array]);
  assert.deepEqual(read({ list: [{ _sd: [hash(good)] }] }, good), [good]);
  assert.deepEqual(read({ list: [null, { '...': hash(array), extra: true }] }, array), []);
  assert.deepEqual(read({ list: [null, { '...': hash(array) }] }, array, ['list']), []);
  assert.deepEqual(read({ _sd: hash(good) }, good, ['name']), []);
});

test('SD-JWT selection enforces its own depth across disclosures', () => {
  const read = (depth) => {
    const parts = [];
    let value = 'leaf';
    for (let i = 0; i < depth; i++) {
      const disclosure = rawDisclosure(['salt', 'node', value]);
      parts.unshift(disclosure);
      value = { _sd: [hash(disclosure)] };
    }
    const jwt = signed(value);
    return selectSDJWT([jwt, ...parts, ''].join('~'));
  };
  assert.equal(read(31).split('~').length, 33);
  assert.throws(() => read(32), { code: 'SD_DEPTH' });
});

test('SD-JWT issuance rejects malformed array placeholders', () => {
  assert.deepEqual(readIssued(issue({ claims: { list: [null, { '...': 'decoy' }] } })).list,
    [null]);
  for (const member of [{ '...': 8 }, { '...': 'decoy', extra: true }])
    assert.throws(() => issue({ claims: { list: [null, member] } }),
      { code: 'SD_ARRAY_PLACEHOLDER' });
});

test('SD-JWT requires application claims and string binding parameters', () => {
  const base = issue({ claims: { qualification: 'synthetic' }, disclose: ['qualification'] }).credential,
    present = (options) => presentSDJWT(base, freshHolder.privateKey, {
      audience: issuerID, nonce: 'nonce', claimNames: ['qualification'], requireClaims: true, ...options,
    });
  assert.equal(readBinding(present()).claims.qualification, 'synthetic');
  for (const name of ['_sd', '_sd_alg'])
    assert.throws(() => present({ claimNames: [name] }), { code: 'DCQL_CLAIM_MISSING' });
  for (const changes of [{ audience: 4 }, { nonce: 4 }])
    assert.throws(() => present(changes), { code: 'SD_KEY_BINDING' });
});

test('SD-JWT selection visits a repeated disclosure once', () => {
  const leaf = rawDisclosure(['salt', 'leaf', 'value']),
    parts = [leaf];
  let digest = hash(leaf);
  for (let i = 0; i < 31; i++) {
    const item = rawDisclosure(['salt', 'node', { _sd: [digest] }]);
    parts.push(item);
    digest = hash(item);
  }
  const jwt = signed({ _sd: [hash(leaf), digest] }),
    credential = [jwt, ...parts, ''].join('~');
  assert.equal(selectSDJWT(credential), credential);
});

test('SD-JWT issuance checks status, time and integrity inputs before signing', (t) => {
  const sign = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => {
    sign.mock.restore();
    syncBuiltinESMExports();
  });
  const uri = 'urn:example:status#list', status = (idx, uriValue = uri) =>
    ({ status: { status_list: { idx, uri: uriValue } } });
  const integrity = (value) => ({ claims: { 'vct#integrity': value } });
  const hash256 = 'sha256-' + Buffer.alloc(32, 0xfa).toString('base64');
  const hashes = [
    hash256,
    'sha384-' + Buffer.alloc(48).toString('base64'),
    'sha512-' + Buffer.alloc(64).toString('base64url'),
  ].join(' 	');
  for (const [wrong, correct, code] of [
    [status(-1), status(0), 'SD_STATUS_LIST'],
    [status(0.5), status(0), 'SD_STATUS_LIST'],
    [status(2 ** 53), status(Number.MAX_SAFE_INTEGER), 'SD_STATUS_LIST'],
    [status(undefined), status(0), 'SD_STATUS_LIST'],
    [status(0, '/list'), status(0), 'SD_STATUS_LIST'],
    [status(0, 'https://[:::]/status'), status(0, 'https://[::1]/status'), 'SD_STATUS_LIST'],
    [{ claims: status(-1) }, { claims: status(0) }, 'SD_STATUS_LIST'],
    [{ status: { status_list: null } }, { status: null }, 'SD_STATUS_LIST'],
    [{ status: { status_list: {} } }, { status: { other: {} } }, 'SD_STATUS_LIST'],
    [{ expiresAt: at + 0.5 }, { expiresAt: at + 1 }, 'SD_TIME'],
    [{ claims: { nbf: at + 0.5 } }, { claims: { nbf: at } }, 'SD_TIME'],
    [{ claims: { nbf: null } }, { claims: { nbf: at } }, 'SD_TIME'],
    [integrity('sha256-' + Buffer.alloc(31).toString('base64')), integrity(hash256), 'SD_VCT_INTEGRITY'],
    [integrity(hash256.replace('sha256', 'sha1')), integrity(hash256), 'SD_VCT_INTEGRITY'],
    [integrity(hash256 + ' malformed'), integrity(hashes), 'SD_VCT_INTEGRITY'],
  ]) {
    const count = sign.mock.callCount();
    assert.throws(() => issue(wrong), { code });
    assert.equal(sign.mock.callCount(), count);
    assert.equal(typeof issue(correct).credential, 'string');
    assert.equal(sign.mock.callCount(), count + 1);
  }
});
