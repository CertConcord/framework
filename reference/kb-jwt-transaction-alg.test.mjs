import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as c from './core.mjs';
import { issueSDJWT, verifySDJWT, signJWS, publicJWK } from './jose.mjs';
import { VC_TYPE } from './openid.mjs';

// OpenID4VP 1.0 B.3.3.1: a KB-JWT may omit transaction_data_hashes_alg, which then means
// sha-256, only when the request lists no algorithms. When it does, the hash function must be one of
// them and the KB-JWT must name it.
const issuerKey = c.generate('ml-dsa-65'),
  holder = c.generate('ml-dsa-65'),
  issuer = 'https://issuer.example.invalid',
  audience = 'https://verifier.example.invalid',
  nonce = c.b64u(c.random());
const credential = issueSDJWT(
  {
    claims: { qualification: 'SYNTHETIC' },
    issuer,
    holderJWK: publicJWK(holder.publicKey),
    vct: VC_TYPE,
  },
  issuerKey.privateKey,
).credential;
const transaction = (list) =>
  c.b64u(
    Buffer.from(
      JSON.stringify({
        type: 'urn:certconcord:activation:1',
        credential_ids: ['qualification'],
        activation_hash: c.b64u(c.random(64)),
        display_text: 'Synthetic activation',
        ...(list ? { transaction_data_hashes_alg: list } : {}),
      }),
    ),
  );
const hash = (alg, value) => c.b64u(createHash(alg).update(Buffer.from(value)).digest());
function present(transactionData, tx) {
  const kb = signJWS(
    {
      iat: c.now(),
      aud: audience,
      nonce,
      sd_hash: hash('sha256', credential),
      ...tx(transactionData),
    },
    holder.privateKey,
    { typ: 'kb+jwt' },
  );
  try {
    verifySDJWT(credential + kb, issuerKey.publicKey, {
      issuer,
      vct: VC_TYPE,
      primaryVctOnly: true,
      requireKeyBinding: true,
      audience,
      nonce,
      transactionData,
    });
    return 'ACCEPTED';
  } catch (error) {
    return error.code ?? error.message;
  }
}
const sha256Hashes = (data) => data.map((t) => hash('sha256', t));
const cases = [
  // T2 from the Labs transaction-binding run: no list in the request, alg omitted.
  [
    'T2 request lists none, alg omitted',
    undefined,
    (d) => ({ transaction_data_hashes: sha256Hashes(d) }),
    'ACCEPTED',
  ],
  [
    'T1 request lists none, alg sha-256',
    undefined,
    (d) => ({ transaction_data_hashes_alg: 'sha-256', transaction_data_hashes: sha256Hashes(d) }),
    'ACCEPTED',
  ],
  [
    'request lists sha-256, alg omitted',
    ['sha-256'],
    (d) => ({ transaction_data_hashes: sha256Hashes(d) }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'request lists sha-384 and sha-256, alg omitted',
    ['sha-384', 'sha-256'],
    (d) => ({ transaction_data_hashes: sha256Hashes(d) }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'request lists only sha-384, alg omitted',
    ['sha-384'],
    (d) => ({ transaction_data_hashes: sha256Hashes(d) }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'request lists only sha-384, alg sha-256',
    ['sha-384'],
    (d) => ({ transaction_data_hashes_alg: 'sha-256', transaction_data_hashes: sha256Hashes(d) }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'T6 request lists none, alg sha-384',
    undefined,
    (d) => ({
      transaction_data_hashes_alg: 'sha-384',
      transaction_data_hashes: d.map((t) => hash('sha384', t)),
    }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'request lists none, alg null',
    undefined,
    (d) => ({ transaction_data_hashes_alg: null, transaction_data_hashes: sha256Hashes(d) }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'request lists none, alg omitted, sha-384 hash',
    undefined,
    (d) => ({ transaction_data_hashes: d.map((t) => hash('sha384', t)) }),
    'SD_TRANSACTION_BINDING',
  ],
  [
    'request lists none, alg omitted, hashes missing',
    undefined,
    () => ({}),
    'SD_TRANSACTION_BINDING',
  ],
];
for (const [name, list, tx, expected] of cases)
  test('KB-JWT transaction_data_hashes_alg: ' + name, () => {
    const actual = present([transaction(list)], tx);
    console.log('kb-jwt-alg ' + JSON.stringify({ name, expected, actual }));
    assert.equal(actual, expected);
  });

test('one transaction data object that lists algorithms requires the KB-JWT to name one', () => {
  const omitted = (d) => ({ transaction_data_hashes: sha256Hashes(d) }),
    named = (d) => ({ transaction_data_hashes_alg: 'sha-256', ...omitted(d) });
  for (const lists of [
    [undefined, ['sha-256']],
    [['sha-256'], undefined],
  ]) {
    assert.equal(present(lists.map(transaction), omitted), 'SD_TRANSACTION_BINDING');
    assert.equal(present(lists.map(transaction), named), 'ACCEPTED');
  }
  assert.equal(present([undefined, undefined].map(transaction), omitted), 'ACCEPTED');
});

test('the transaction algorithms of a request are a non-empty array of strings', () => {
  const response = (d) => ({
    transaction_data_hashes_alg: 'sha-256', transaction_data_hashes: sha256Hashes(d),
  });
  assert.equal(present([transaction(['sha-256'])], response), 'ACCEPTED');
  for (const list of [[], ['sha-256', 1], { 0: 'sha-256', length: 1 }])
    assert.equal(present([transaction(list)], response), 'SD_TRANSACTION_BINDING');
  assert.equal(present([transaction(['sha-256', 1])],
    (d) => ({ ...response(d), nonce: 'wrong-nonce' })), 'SD_KEY_BINDING');
});
