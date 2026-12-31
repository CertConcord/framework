import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as j from './jose.mjs';
import { Journal } from './state.mjs';
import { CredentialIssuer, CONFIG_ID } from './openid.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// OpenID4VCI 1.0 credential_response_encryption: the JWK carries alg (sections 8.2 and 10),
// bad parameters are invalid_encryption_parameters (8.3.1.2), and a deferred request's
// own parameters decide its encryption (9.1, 9.2). E7, E13 and E14 follow the Labs run.
function fixture() {
  const journal = new Journal(),
    key = () => c.generate('ml-dsa-65'),
    issuerKey = key(),
    ca = key(),
    client = key(),
    dpop = key(),
    holder = key();
  const issuerURL = 'https://issuer.example',
    clientID = 'https://wallet.example',
    grant = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
  const issuer = new CredentialIssuer({
    issuer: issuerURL,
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
  });
  const headers = (access, path) => ({
    authorization: 'DPoP ' + access,
    dpop: j.dpopProof(dpop.privateKey, {
      method: 'POST',
      url: issuerURL + path,
      accessToken: access,
    }),
  });
  const session = () => {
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
        client_assertion: j.signJWS(
          {
            iss: clientID,
            sub: clientID,
            aud: issuerURL,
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
      { dpop: j.dpopProof(dpop.privateKey, { method: 'POST', url: issuerURL + '/token' }) },
    ).access_token;
  };
  const credential = (access, encryption, defer = false, exact) =>
    issuer.credential(
      {
        credential_configuration_id: CONFIG_ID,
        proofs: {
          jwt: [
            j.signJWS(
              { iss: clientID, aud: issuerURL, iat: c.now(), nonce: issuer.nonce().c_nonce },
              holder.privateKey,
              { typ: 'openid4vci-proof+jwt', jwk: j.publicJWK(holder.publicKey) },
            ),
          ],
        },
        ...(encryption ? { credential_response_encryption: encryption } : {}),
        ...(exact === undefined ? {} : { credential_response_encryption: exact }),
      },
      headers(access, '/credential'),
      { defer },
    );
  const deferred = (access, transactionID, encryption, exact) =>
    issuer.deferred(
      {
        transaction_id: transactionID,
        ...(encryption ? { credential_response_encryption: encryption } : {}),
        ...(exact === undefined ? {} : { credential_response_encryption: exact }),
      },
      headers(access, '/deferred'),
    );
  const holderThumbprint = j.thumbprint(j.publicJWK(holder.publicKey));
  return { journal, session, credential, deferred, holderThumbprint };
}
const W1 = classicalFixtureKey('ec'),
  W2 = classicalFixtureKey('ec');
const ecJWK = (k, kid) => ({ ...j.publicJWK(k.publicKey), kid });
// Earlier-draft form with a top-level alg, and the 1.0 form with alg inside the JWK.
const legacy = (k, kid, extra = {}) => ({
  alg: 'ECDH-ES',
  enc: 'A256GCM',
  jwk: ecJWK(k, kid),
  ...extra,
});
const final = (k, kid) => ({ enc: 'A256GCM', jwk: { ...ecJWK(k, kid), alg: 'ECDH-ES' } });
// The transaction ID of a deferred acknowledgment, which may itself be encrypted to key.
const ackTransactionID = (value, key) =>
  (typeof value === 'string' ? j.decryptJWE(value, key.privateKey) : value).transaction_id;

test('OID4VCI declares the deferred polling interval', (t) => {
  const f = fixture();
  t.after(() => f.journal.close());
  const access = f.session(), deferred = f.credential(access, null, true);
  assert.equal(deferred.interval, 1);
  assert.equal(f.deferred(access, deferred.transaction_id).credentials.length, 1);
});

test('OID4VCI encrypted credentials carry and bind the response key ID', (t) => {
  const f = fixture();
  t.after(() => f.journal.close());
  const token = f.credential(f.session(), final(W1, 'w1'));
  assert.equal(j.decryptJWE(token, W1.privateKey, { kid: 'w1' }).credentials.length, 1);
  assert.throws(() => j.decryptJWE(token, W1.privateKey, { kid: 'other' }),
    { code: 'JWE_HEADER' });
});

// Classifies a response by who can read it.
function readers(f, value) {
  if (typeof value !== 'string')
    return { shape: 'plaintext', credentials: value?.credentials?.length ?? 0 };
  const read = (k) => {
    try {
      const v = j.decryptJWE(value, k.privateKey);
      const cnf = JSON.parse(
        Buffer.from(
          v.credentials[0].credential.split('~')[0].split('.')[1],
          'base64url',
        ).toString(),
      ).cnf.jwk;
      return j.thumbprint(cnf) === f.holderThumbprint;
    } catch {
      return false;
    }
  };
  return { shape: 'JWE', W1: read(W1), W2: read(W2) };
}
const attempt = (f, run) => {
  try {
    return { outcome: 'OK', ...readers(f, run()) };
  } catch (error) {
    return { outcome: 'REJECTED', code: error.code ?? error.message };
  }
};
const record = (name, fields) => console.log('oid4vci-enc ' + JSON.stringify({ name, ...fields }));
function check(name, run, expected) {
  test('OID4VCI response encryption: ' + name, () => {
    const f = fixture();
    try {
      const actual = run(f);
      record(name, { expected, actual });
      assert.deepEqual(actual, expected);
    } finally {
      f.journal.close();
    }
  });
}

check(
  'E0 control: top-level alg form encrypts to W1',
  (f) => attempt(f, () => f.credential(f.session(), legacy(W1, 'w1'))),
  { outcome: 'OK', shape: 'JWE', W1: true, W2: false },
);
check(
  'E7: 1.0 form with alg inside the JWK encrypts to W1',
  (f) => attempt(f, () => f.credential(f.session(), final(W1, 'w1'))),
  { outcome: 'OK', shape: 'JWE', W1: true, W2: false },
);
for (const [name, encryption] of [
  [
    'E8 private JWK',
    () => ({
      ...legacy(W1, 'w1'),
      jwk: { ...ecJWK(W1, 'w1'), d: W1.privateKey.export({ format: 'jwk' }).d },
    }),
  ],
  ['E9 zip', () => legacy(W1, 'w1', { zip: 'DEF' })],
  ['E10 enc A192GCM', () => legacy(W1, 'w1', { enc: 'A192GCM' })],
  [
    'top-level alg disagrees with the JWK alg',
    () => ({ ...final(W1, 'w1'), alg: 'ECDH-ES+A128KW' }),
  ],
  ['no alg in either place', () => ({ enc: 'A256GCM', jwk: ecJWK(W1, 'w1') })],
])
  check(
    name + ' is invalid_encryption_parameters',
    (f) => attempt(f, () => f.credential(f.session(), encryption())),
    { outcome: 'REJECTED', code: 'invalid_encryption_parameters' },
  );
check(
  'the deferred acknowledgment of an encrypted request is encrypted to its key',
  (f) => {
    const value = f.credential(f.session(), final(W1, 'w1'), true);
    if (typeof value !== 'string') return { shape: 'plaintext' };
    return { shape: 'JWE', transactionID: typeof ackTransactionID(value, W1) === 'string' };
  },
  { shape: 'JWE', transactionID: true },
);
check(
  'E13: a deferred response is encrypted to the deferred request key',
  (f) => {
    const access = f.session(),
      t = ackTransactionID(f.credential(access, legacy(W1, 'w1'), true), W1);
    return attempt(f, () => f.deferred(access, t, legacy(W2, 'w2')));
  },
  { outcome: 'OK', shape: 'JWE', W1: false, W2: true },
);
check(
  'E14: a deferred request that asks for encryption never receives plaintext',
  (f) => {
    const access = f.session(),
      t = f.credential(access, null, true).transaction_id;
    return attempt(f, () => f.deferred(access, t, legacy(W1, 'w1')));
  },
  { outcome: 'OK', shape: 'JWE', W1: true, W2: false },
);
check(
  'a deferred request without parameters is answered in plaintext',
  (f) => {
    const access = f.session(),
      t = ackTransactionID(f.credential(access, legacy(W1, 'w1'), true), W1);
    return attempt(f, () => f.deferred(access, t, null));
  },
  { outcome: 'OK', shape: 'plaintext', credentials: 1 },
);
check(
  'invalid deferred parameters are rejected without consuming the transaction',
  (f) => {
    const access = f.session(),
      t = ackTransactionID(f.credential(access, legacy(W1, 'w1'), true), W1);
    return {
      first: attempt(f, () => f.deferred(access, t, legacy(W2, 'w2', { enc: 'A192GCM' }))),
      retry: attempt(f, () => f.deferred(access, t, final(W2, 'w2'))),
    };
  },
  {
    first: { outcome: 'REJECTED', code: 'invalid_encryption_parameters' },
    retry: { outcome: 'OK', shape: 'JWE', W1: false, W2: true },
  },
);

test('OID4VCI answers in plaintext only when the encryption member is absent', (t) => {
  const f = fixture();
  t.after(() => f.journal.close());
  const refused = [null, false, 0, ''],
    code = { code: 'invalid_encryption_parameters' };
  for (const value of refused) {
    assert.throws(() => f.credential(f.session(), undefined, false, value), code, JSON.stringify(value));
    assert.throws(() => f.credential(f.session(), undefined, true, value), code, JSON.stringify(value));
  }
  // A retry reads the member too, before the stored answer is returned.
  const issued = f.session();
  assert.equal(f.credential(issued).credentials.length, 1);
  assert.equal(f.credential(issued).credentials.length, 1);
  assert.throws(() => f.credential(issued, undefined, false, null), code);
  const access = f.session(), { transaction_id } = f.credential(access, undefined, true);
  for (const value of refused)
    assert.throws(() => f.deferred(access, transaction_id, undefined, value), code, JSON.stringify(value));
  // The refusals left the transaction as it was.
  assert.equal(f.deferred(access, transaction_id).credentials.length, 1);
  for (const alg of [null, ''])
    assert.throws(() => f.credential(f.session(), { ...legacy(W1, 'w1'), jwk: { ...ecJWK(W1, 'w1'), alg } }), code);
});
