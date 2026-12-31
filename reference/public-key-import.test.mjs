import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as nativeSign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createAuthorityResolver } from './authority-history.mjs';
import { requireAuthorityQuorum } from './control-authority.mjs';
import * as c from './core.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { createProtocolHandler } from './http.mjs';
import { dpopProof, importPublicJWK, publicJWK, signJWS, thumbprint } from './jose.mjs';
import { CONFIG_ID, CredentialIssuer } from './openid.mjs';
import * as p from './pki.mjs';
import { attestationPathReason, verifiedChain } from './key-attestation.mjs';
import { RemoteCryptoKey } from './providers.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { createOrganizationHistorySource } from './sdk/index.mjs';
import { Journal } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';

const at = c.now();
const domain = Buffer.alloc(32, 7);
const scope = { trustDomainID: domain };
const keyPair = (type) =>
  generateKeyPairSync(
    type,
    type === 'rsa' ? { modulusLength: 2048 } : type === 'ec' ? { namedCurve: 'prime256v1' } : {},
  );
const longer = (der) => Buffer.concat([der, Buffer.alloc(1)]);
const code = (expected) => (error) => error instanceof c.ProtocolError && error.code === expected;

/* ---- one key has one vote ---- */

const resolverFor = (...keys) =>
  createAuthorityResolver({
    trustDomainID: domain,
    authorities: keys.map((der) => ({
      mode: 'RAW_KEY',
      publicKeyDER: der,
      roles: ['COSIGNER'],
      scopes: [scope],
      knownAt: at - 10,
      validFrom: at - 10,
      validUntil: at + 1000,
      status: {
        authorityID: c.keyID(c.publicFromDER(der)),
        trustDomainID: domain,
        scope: 'AUTHORITY',
        status: 'GOOD',
        publishedAt: at - 5,
        nextUpdate: at + 500,
      },
    })),
  });
const quorum = (keys, admitted = keys) =>
  requireAuthorityQuorum(resolverFor(...admitted), {
    members: keys.map((publicKeyDER, index) => ({ operatorID: 'operator-' + index, publicKeyDER })),
    threshold: 2,
    role: 'COSIGNER',
    scope,
    stateTime: at,
    knowledgeTime: at,
  });

test('two encodings of one key do not give two operators a vote each', () => {
  // The rsaEncryption parameters are NULL or, in some encoders, absent; both import as one key.
  const der = c.spki(keyPair('rsa').publicKey),
    [algorithm, key] = c.parseDER(der).children,
    absent = c.seq(c.seq(algorithm.children[0].raw), key.raw);
  assert.notDeepEqual(absent, der);
  assert.deepEqual(c.keyID(c.publicFromDER(absent)), c.keyID(c.publicFromDER(der)));
  for (const keys of [
    [der, der],
    [der, absent],
    [absent, der],
  ])
    assert.throws(() => quorum(keys, [der]), code('AUTHORITY_QUORUM_DUPLICATE_KEY'));
});

for (const type of ['ml-dsa-65', 'ml-dsa-87'])
  test(`${type}: a trailing byte does not give one key a second vote`, () => {
    const der = c.spki(keyPair(type).publicKey);
    for (const keys of [
      [der, longer(der)],
      [longer(der), der],
    ])
      assert.throws(() => quorum(keys, [der]), code('AUTHORITY_QUORUM_MEMBER'));
  });

test('two operators with two keys still reach a threshold of two', () => {
  const keys = [keyPair('ml-dsa-87'), keyPair('ml-dsa-65')].map((pair) => c.spki(pair.publicKey));
  assert.deepEqual(quorum(keys), { admittedOperatorCount: 2 });
});

test('a quorum member whose key cannot be imported is a member error', () => {
  const der = c.spki(keyPair('ml-dsa-87').publicKey);
  assert.throws(() => quorum([der, der.subarray(0, 40)], [der]), code('AUTHORITY_QUORUM_MEMBER'));
});

/* ---- one encoding is one DER item ---- */

const refused = code('PUBLIC_KEY_ENCODING');
const types = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'ed25519', 'ec', 'rsa'];

test('a public key is exactly one DER item', () => {
  for (const type of types) {
    const der = c.spki(keyPair(type).publicKey);
    assert.deepEqual(c.spki(c.publicFromDER(der)), der, type);
    const [algorithm, key] = c.parseDER(der).children;
    for (const [label, bytes] of [
      ['one trailing byte', longer(der)],
      ['a second key', Buffer.concat([der, der])],
      ['a missing byte', der.subarray(0, -1)],
      [
        'an indefinite length',
        Buffer.concat([Buffer.from([0x30, 0x80]), algorithm.raw, key.raw, Buffer.alloc(2)]),
      ],
      ['no bytes', Buffer.alloc(0)],
    ])
      assert.throws(() => c.publicFromDER(bytes), refused, `${type}: ${label}`);
  }
});

test('an authority key with a trailing byte is refused in the configuration and in a query', () => {
  const der = c.spki(keyPair('ml-dsa-87').publicKey),
    query = { role: 'COSIGNER', scope, stateTime: at, knowledgeTime: at },
    resolve = resolverFor(der);
  assert.equal(resolve({ ...query, publicKeyDER: der }).overall, 'VALID');
  assert.deepEqual(
    [resolve({ ...query, publicKeyDER: longer(der) })].map((r) => [r.overall, r.reason]),
    [['INVALID', 'AUTHORITY_IDENTITY']],
  );
  assert.throws(
    () =>
      createAuthorityResolver({
        trustDomainID: domain,
        authorities: [
          {
            mode: 'RAW_KEY',
            publicKeyDER: longer(der),
            roles: ['COSIGNER'],
            scopes: [scope],
            knownAt: at - 10,
            validFrom: at - 10,
            validUntil: at + 1000,
          },
        ],
      }),
    refused,
  );
});

test('the in-memory and the SQLite history refuse a root key with a trailing byte', async (t) => {
  const f = await createIndependentOrganizationHistoryFixture();
  t.after(() => f.close());
  const directory = mkdtempSync(join(tmpdir(), 'public-key-import-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const governance = f.publicSourceConfiguration.retainedAuthorities.governance,
    changed = {
      ...governance,
      roots: governance.roots.map((r) => ({ ...r, publicKeyDER: longer(r.publicKeyDER) })),
    };
  const resolver = (value) =>
    createRetainedAuthorityResolver({
      trustDomainID: f.trust.trustDomainID,
      governance: value,
      history: [],
      algorithmDeadlines: f.publicSourceConfiguration.retainedAuthorities.algorithmDeadlines,
      verifyPublication: () => assert.fail('no entry is read'),
      validationTime: f.K,
    });
  const source = (value, databasePath) =>
    createOrganizationHistorySource({
      configuration: {
        ...f.publicSourceConfiguration,
        retainedAuthorities: {
          ...f.publicSourceConfiguration.retainedAuthorities,
          governance: value,
        },
      },
      publicationAuthority: f.publicationAppointment,
      readKnowledge: () => f.knowledge,
      ...(databasePath ? { databasePath } : {}),
    });
  const file = (name) => join(directory, name + '.sqlite');
  assert.equal(typeof resolver(governance), 'function');
  source(governance).close();
  source(governance, file('exact')).close();
  assert.throws(() => resolver(changed), refused);
  for (const path of [undefined, file('changed')])
    assert.throws(() => source(changed, path), { code: 'ORG_HISTORY_SOURCE_PUBLIC_KEY' });
});

test('a remote provider that returns a key with a trailing byte is refused', async (t) => {
  const der = c.spki(keyPair('ml-dsa-65').publicKey);
  let answer;
  const server = http.createServer((request, response) => {
    request.resume().on('end', () => {
      response.setHeader('content-type', 'application/json');
      response.end(JSON.stringify({ version: 1, input: 'MESSAGE', spki: c.b64u(answer) }));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const remote = new RemoteCryptoKey({
    url: 'http://127.0.0.1:' + server.address().port,
    token: 'token',
    allowLoopback: true,
  });
  answer = der;
  assert.deepEqual(c.spki((await remote.capabilities('key')).publicKey), der);
  answer = longer(der);
  await assert.rejects(remote.capabilities('key'), refused);
});

/* ---- one key has one JWK ---- */

const jwkTypes = ['ml-dsa-65', 'ml-dsa-87', 'ed25519', 'ec'];
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const nextPadBit = (v) => v.slice(0, -1) + alphabet[alphabet.indexOf(v.at(-1)) + 1];
/** An Ed25519 key whose x has a character that the standard base64 alphabet writes differently. */
function ed25519Pair() {
  for (;;) {
    const pair = keyPair('ed25519');
    if (/[-_]/.test(publicJWK(pair.publicKey).x)) return pair;
  }
}
// Spellings of x that Node decodes to the same 32 bytes, with the refusal each one gets.
const spellings = {
  padding: [(v) => v + '=', 'BAD_BASE64URL'],
  'a trailing newline': [(v) => v + '\n', 'BAD_BASE64URL'],
  'the standard alphabet': [(v) => v.replaceAll('-', '+').replaceAll('_', '/'), 'BAD_BASE64URL'],
  'nonzero pad bits': [nextPadBit, 'NONCANONICAL_BASE64URL'],
};

test('a canonical JWK keeps the RFC 7638 thumbprint of its own members', () => {
  for (const type of jwkTypes) {
    const { publicKey } = keyPair(type),
      jwk = publicJWK(publicKey),
      members = {
        AKP: ['alg', 'kty', 'pub'],
        EC: ['crv', 'kty', 'x', 'y'],
        OKP: ['crv', 'kty', 'x'],
      };
    const expected = createHash('sha256')
      .update(JSON.stringify(Object.fromEntries(members[jwk.kty].map((k) => [k, jwk[k]]))))
      .digest('base64url');
    assert.equal(thumbprint(jwk), expected, type);
    assert.equal(thumbprint({ kid: 'other', use: 'sig', ...jwk }), expected, type);
    assert.equal(thumbprint(publicJWK(importPublicJWK(jwk))), expected, type);
  }
});

test('the AKP alg is matched exactly', () => {
  for (const type of ['ml-dsa-65', 'ml-dsa-87']) {
    const jwk = publicJWK(keyPair(type).publicKey);
    for (const alg of [
      type,
      'Ml-Dsa-' + type.slice(-2),
      jwk.alg + ' ',
      65,
      null,
      undefined,
      [jwk.alg],
    ])
      for (const use of [importPublicJWK, thumbprint])
        assert.throws(() => use({ ...jwk, alg }), code('AKP_PARAMETERS'), String(alg));
  }
});

test('the Ed25519 x is strict base64url of 32 bytes', () => {
  const jwk = publicJWK(ed25519Pair().publicKey);
  for (const [label, [spell, reason]] of Object.entries(spellings))
    for (const use of [importPublicJWK, thumbprint])
      assert.throws(() => use({ ...jwk, x: spell(jwk.x) }), code(reason), label);
  for (const length of [31, 33])
    assert.throws(
      () => importPublicJWK({ ...jwk, x: c.b64u(Buffer.alloc(length, 1)) }),
      code('JWK_COORDINATES'),
    );
});

async function credentialEndpoint(t) {
  const url = 'https://issuer.example',
    clientID = 'https://wallet.example',
    grant = 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
    [issuerKey, ca, client, dpop] = Array.from({ length: 4 }, () => keyPair('ml-dsa-65')),
    journal = new Journal(),
    issuer = new CredentialIssuer({
      issuer: url,
      journal,
      privateKey: issuerKey.privateKey,
      certificate: p.issueCertificate(
        {
          publicKey: issuerKey.publicKey,
          issuer: p.name('Root'),
          subject: p.name('Issuer'),
          serial: 2,
        },
        ca.privateKey,
      ),
      clients: new Map([[clientID, { publicKey: client.publicKey, redirectURIs: [] }]]),
    }),
    server = http.createServer(createProtocolHandler({ issuer }));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => {
    server.close();
    journal.close();
  });
  const access = () => {
    const offer = issuer.offer({
      configurationID: CONFIG_ID,
      claims: { qualification: 'CERTCONCORD-IAL2' },
      subjectID: 'subject-' + c.b64u(c.random(6)),
      preAuthorized: true,
    });
    return issuer.token(
      {
        client_id: clientID,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: signJWS(
          {
            iss: clientID,
            sub: clientID,
            aud: url,
            iat: c.now(),
            exp: c.now() + 60,
            jti: c.b64u(c.random()),
          },
          client.privateKey,
          { typ: 'JWT' },
        ),
        grant_type: grant,
        'pre-authorized_code': offer.grants[grant]['pre-authorized_code'],
      },
      { dpop: dpopProof(dpop.privateKey, { method: 'POST', url: url + '/token' }) },
    ).access_token;
  };
  // Signed here and not with signJWS, which does not produce Ed25519 signatures.
  const proof = (pair, jwk, nonce) => {
    const alg = pair.publicKey.asymmetricKeyType === 'ed25519' ? 'Ed25519' : 'ML-DSA-65',
      encode = (value) => c.b64u(Buffer.from(JSON.stringify(value))),
      input =
        encode({ typ: 'openid4vci-proof+jwt', alg, jwk }) +
        '.' +
        encode({ iss: clientID, aud: url, iat: c.now(), nonce });
    return input + '.' + c.b64u(nativeSign(null, Buffer.from(input), pair.privateKey));
  };
  return async (pair, jwks) => {
    const token = access(),
      nonce = issuer.nonce().c_nonce,
      response = await fetch(`http://127.0.0.1:${server.address().port}/credential`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'DPoP ' + token,
          dpop: dpopProof(dpop.privateKey, {
            method: 'POST',
            url: url + '/credential',
            accessToken: token,
          }),
        },
        body: JSON.stringify({
          credential_configuration_id: CONFIG_ID,
          proofs: { jwt: jwks.map((jwk) => proof(pair, jwk, nonce)) },
        }),
      }),
      body = await response.json();
    return {
      status: response.status,
      error: body.error,
      bound: (body.credentials ?? []).map(
        ({ credential }) =>
          JSON.parse(Buffer.from(credential.split('~')[0].split('.')[1], 'base64url')).cnf.jwk,
      ),
    };
  };
}

test('one wallet key binds at most one credential, whatever its JWK spelling', async (t) => {
  const request = await credentialEndpoint(t),
    mldsa = keyPair('ml-dsa-65'),
    ed = ed25519Pair(),
    refusal = async (pair, jwks, error) =>
      assert.deepEqual(await request(pair, jwks), { status: 400, error, bound: [] });
  for (const [pair, alg] of [
    [mldsa, 'ML-DSA-65'],
    [ed, undefined],
  ]) {
    const jwk = publicJWK(pair.publicKey),
      result = await request(pair, [jwk]);
    assert.equal(result.status, 200);
    assert.deepEqual(result.bound, [jwk]);
    assert.equal(result.bound[0].alg, alg);
    await refusal(pair, [jwk, jwk], 'invalid_proof');
  }
  const jwk = publicJWK(mldsa.publicKey);
  for (const alg of ['ml-dsa-65', 'Ml-Dsa-65', 65]) {
    await refusal(mldsa, [{ ...jwk, alg }], 'invalid_proof');
    await refusal(mldsa, [jwk, { ...jwk, alg }], 'invalid_proof');
    // The response names the fault for the wallet. The reason of the key stays in the error.
    assert.throws(() => importPublicJWK({ ...jwk, alg }), { code: 'AKP_PARAMETERS' });
  }
  const okp = publicJWK(ed.publicKey);
  for (const [spell, reason] of Object.values(spellings)) {
    const other = { ...okp, x: spell(okp.x) };
    await refusal(ed, [okp, other], 'invalid_proof');
    assert.throws(() => importPublicJWK(other), { code: reason });
  }
});

/* ---- the certificate key is checked as it was signed ---- */

const replaceKey = (raw, change) => {
  const certificate = c.parseDER(raw),
    fields = certificate.children[0].children.map((field) => field.raw),
    spki = certificate.children[0].children[6];
  fields[6] = change(...spki.children);
  return c.seq(c.seq(...fields), ...certificate.children.slice(1).map((field) => field.raw));
};
const outcome = (check) => {
  try {
    check();
    return 'accepted';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return overall + ' ' + reason;
  }
};

for (const type of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'])
  test(`${type}: a malformed certificate key is a key error`, () => {
    // Certificates are issued here for ML-DSA-65 only, so the key of the type is put in afterwards.
    const issued = p.issueCertificate(
        {
          publicKey: keyPair('ml-dsa-65').publicKey,
          issuer: p.name('Root'),
          subject: p.name('Subject'),
          serial: 2,
        },
        keyPair('ml-dsa-87').privateKey,
      ),
      raw = replaceKey(issued, () =>
        keyPair(type).publicKey.export({ type: 'spki', format: 'der' }),
      ),
      bits = (unused, value) => c.der(3, Buffer.concat([Buffer.from([unused]), value]));
    assert.deepEqual(
      replaceKey(raw, (algorithm, key) => c.seq(algorithm.raw, key.raw)),
      raw,
    );
    assert.equal(
      outcome(() => p.parseCertificate(raw)),
      'accepted',
    );
    for (const [label, change] of [
      [
        'NULL parameters',
        (a, k) => c.seq(c.seq(a.children[0].raw, Buffer.from('0500', 'hex')), k.raw),
      ],
      [
        'other parameters',
        (a, k) => c.seq(c.seq(a.children[0].raw, Buffer.from('020100', 'hex')), k.raw),
      ],
      ['one unused bit', (a, k) => c.seq(a.raw, bits(1, k.value.subarray(1)))],
      ['eight unused bits', (a, k) => c.seq(a.raw, bits(8, k.value.subarray(1)))],
      ['a short key', (a, k) => c.seq(a.raw, bits(0, k.value.subarray(1, -1)))],
      [
        'a long key',
        (a, k) => c.seq(a.raw, bits(0, Buffer.concat([k.value.subarray(1), Buffer.alloc(1)]))),
      ],
      ['no key', (a) => c.seq(a.raw, bits(0, Buffer.alloc(0)))],
    ])
      assert.equal(
        outcome(() => p.parseCertificate(replaceKey(raw, change))),
        'INVALID CERTIFICATE_SPKI',
        label,
      );
  });

test('a certificate is exactly one DER item', () => {
  const key = keyPair('ml-dsa-65');
  const subject = p.name('Exact certificate');
  const raw = p.issueCertificate(
    {
      publicKey: key.publicKey,
      subject,
      issuer: subject,
      serial: 1,
      ca: true,
    },
    key.privateKey,
  );
  assert.deepEqual(c.certificateFromDER(raw).raw, raw);
  assert.throws(() => c.certificateFromDER(longer(raw)), code('CERTIFICATE_STRUCTURE'));
});

test('publicFromDER uses the requested code for a trailing byte', () => {
  const raw = c.spki(keyPair('ml-dsa-65').publicKey);
  assert.deepEqual(c.spki(c.publicFromDER(raw, 'CERTIFICATE_SPKI')), raw);
  assert.throws(() => c.publicFromDER(longer(raw), 'CERTIFICATE_SPKI'), code('CERTIFICATE_SPKI'));
});

test('attestation reports a readable expired anchor before an unreadable anchor', () => {
  const key = keyPair('ml-dsa-65');
  const subject = p.name('Attestation anchor');
  const anchor = (notAfter) =>
    p.issueCertificate(
      {
        publicKey: key.publicKey,
        subject,
        issuer: subject,
        serial: 1,
        ca: true,
        notBefore: at - 100,
        notAfter,
      },
      key.privateKey,
    );
  const leaf = p.issueCertificate(
    {
      publicKey: keyPair('ml-dsa-65').publicKey,
      subject: p.name('Attestation leaf'),
      issuer: subject,
      serial: 2,
      notBefore: at - 100,
      notAfter: at + 100,
    },
    key.privateKey,
  );
  const good = anchor(at + 100);
  const [tbs, algorithm] = c.parseDER(good).children;
  const fields = tbs.children.map(({ raw }) => raw);
  const validity = tbs.children[4].children;
  fields[4] = c.seq(
    Buffer.concat([
      Buffer.from([validity[0].tag, 0x81, validity[0].value.length]),
      validity[0].value,
    ]),
    validity[1].raw,
  );
  const changed = c.seq(...fields);
  const unreadable = c.seq(changed, algorithm.raw, c.bit(c.sign(changed, key.privateKey)));
  const status = () => ({
    status: 'GOOD',
    checkedAt: at,
    nextUpdate: at + 10,
    evidenceHash: Buffer.alloc(64),
  });
  const check = (roots) => attestationPathReason([leaf], { roots, status }, at);
  assert.equal(check([unreadable, good]), null);
  assert.throws(
    () => check([unreadable, anchor(at - 1)]),
    code('KEY_ATTESTATION_CERTIFICATE_TIME'),
  );
});

test('certificate validity requires both signed times', () => {
  const key = c.generate('ml-dsa-65'),
    name = p.name('Synthetic validity subject');
  const certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      subject: name,
      issuer: name,
      serial: 1,
      notBefore: at - 10,
      notAfter: at + 10,
    },
    key.privateKey,
  );
  const [tbs, algorithm] = c.parseDER(certificate).children;
  const fields = tbs.children.map((entry) => entry.raw);
  fields[4] = c.seq(tbs.children[4].children[0].raw);
  const body = c.seq(...fields);
  const truncated = c.seq(body, algorithm.raw, c.bit(c.sign(body, key.privateKey)));
  assert.deepEqual(p.certificateValidity(certificate), { notBefore: at - 10, notAfter: at + 10 });
  assert.throws(() => p.certificateValidity(truncated), { code: 'CERTIFICATE_VALIDITY' });
});

test('an attestation chain maps a trailing certificate byte to chain encoding', () => {
  const root = c.generate('ml-dsa-87'),
    holder = c.generate('ml-dsa-65');
  const issuer = p.name('Attestation root');
  const anchor = p.issueCertificate(
    {
      publicKey: root.publicKey,
      subject: issuer,
      issuer,
      serial: 1,
      ca: true,
    },
    root.privateKey,
  );
  const leaf = p.issueCertificate(
    {
      publicKey: holder.publicKey,
      subject: p.name('Attested key'),
      issuer,
      serial: 2,
    },
    root.privateKey,
  );
  const policy = {
    roots: [anchor],
    status: () => ({
      status: 'GOOD',
      checkedAt: at,
      nextUpdate: at + 30,
      evidenceHash: Buffer.alloc(64),
    }),
  };
  assert.equal(verifiedChain([leaf], policy, at).leaf.serial, 2n);
  assert.throws(() => verifiedChain([longer(leaf)], policy, at), {
    code: 'KEY_ATTESTATION_CHAIN_ENCODING',
  });
});

test('certificate names require primitive PrintableString in non-CN attributes', () => {
  const key = c.generate('ml-dsa-65'),
    issuer = p.name('Synthetic name root');
  const issue = (value) =>
    p.issueCertificate(
      {
        publicKey: key.publicKey,
        issuer,
        serial: 1,
        subject: c.seq(c.set(c.seq(c.oid('2.5.4.10'), value))),
      },
      key.privateKey,
    );
  const primitive = c.der(0x13, Buffer.from('Example'));
  assert(p.parseCertificate(issue(primitive)).publicKey.equals(key.publicKey));
  assert.throws(() => p.parseCertificate(issue(c.der(0x33, primitive))), {
    code: 'CERTIFICATE_NAME_STRING',
  });
});
