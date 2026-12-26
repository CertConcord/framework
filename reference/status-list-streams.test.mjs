import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { b64u, generate, now, unb64u } from './core.mjs';
import { decodeJWS, signJWS } from './jose.mjs';
import { MDOC_CONFIG, verifyMdocStatusList } from './mdoc.mjs';
import { verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { CONFIG_ID, verifyStatusList } from './openid.mjs';
import {
  openIDIssuerFixture,
  presentationFixture,
  receiveWithWallet,
} from './status-list-fixtures.mjs';

// The component's signed status lists in hand-written zlib streams. Framework reads lists with
// its own function, so each of its entries is compared with the component's result.
const corpus = JSON.parse(
  readFileSync(
    new URL('../spec/external/mdoc-signing/vectors/pqc-status-list-streams.json', import.meta.url),
  ),
);
const { base } = corpus,
  certificate = Buffer.from(base.certificate, 'hex'),
  at = base.knowledgeTime,
  uri = base.statusURI;
const corpusKey = new X509Certificate(certificate).publicKey;
const entries = {
  'PQ mdoc': (token, index, publicKey) =>
    verifyPqMdocStatusList(token, { publicKey, uri, index, at, stateTime: base.stateTime }),
  OpenID: (token, index, publicKey) => verifyStatusList(token, { publicKey, uri, index, at }),
  'personal mdoc': (token, index, publicKey) =>
    verifyMdocStatusList(token, {
      publicKey,
      uri,
      index,
      at,
      evaluateStatusList: verifyStatusList,
    }),
};
const tokens = corpus.cases.filter((entry) => entry.format === 'jwt');
// Only the PQ mdoc entry refuses bytes after the stream. The others keep their input policy.
const TRAILING = 'pqc-status-list-streams-trailing-octet';
const trailing = { 800: 'GOOD', 801: 'REVOKED' };

for (const [name, read] of Object.entries(entries)) {
  for (const entry of tokens)
    test(`${name} status list agrees with the component: ${entry.id}`, () => {
      for (const [index, status] of entry.entries) {
        const expected = name !== 'PQ mdoc' && entry.id === TRAILING ? trailing[index] : status;
        assert.equal(read(entry.evidence, index, corpusKey).status, expected, String(index));
      }
    });

  test(`${name} status list refuses each stream that no window setting repairs`, () => {
    for (const [id, reason] of [
      ['before-first-octet', 'Z_DATA_ERROR'],
      ['cinfo-8', 'Z_DATA_ERROR'],
      ['dictionary', 'Z_NEED_DICT'],
    ]) {
      const entry = tokens.find((value) => value.id === 'pqc-status-list-streams-' + id);
      for (const [index] of entry.entries) {
        const result = read(entry.evidence, index, corpusKey);
        assert.deepEqual([result.overall, result.reason], ['INVALID', reason], id);
      }
    }
  });

  test(`${name} status list refuses a wrong checksum and more than one MiB of output`, () => {
    const { privateKey, publicKey } = generate('ml-dsa-65');
    const result = (compressed) =>
      read(
        signJWS(
          {
            iss: uri,
            sub: uri,
            iat: at - 5,
            exp: at + 100,
            ttl: 60,
            status_list: { bits: 1, lst: b64u(compressed) },
          },
          privateKey,
          { typ: 'statuslist+jwt' },
        ),
        0,
        publicKey,
      );
    const list = deflateSync(Buffer.alloc(1048576)),
      changed = Buffer.from(list);
    changed[changed.length - 1] ^= 1;
    assert.equal(result(list).status, 'GOOD');
    assert.deepEqual(
      [result(changed).overall, result(changed).reason],
      ['INVALID', 'Z_DATA_ERROR'],
    );
    const longer = result(deflateSync(Buffer.alloc(1048577)));
    assert.deepEqual([longer.overall, longer.reason], ['INVALID', 'ERR_BUFFER_TOO_LARGE']);
  });
}

test('the stream corpus is replayed as counted', () => {
  assert.equal(tokens.length, 34);
  const statuses = tokens.flatMap((entry) => entry.entries.map(([, status]) => status));
  assert.deepEqual(
    ['GOOD', 'REVOKED', 'INVALID'].map((value) => statuses.filter((s) => s === value).length),
    [28, 28, 12],
  );
});

// One credential whose status list the issuer delivers in the given stream, read by the wallet
// at issuance and by each verifier at presentation.
const ISSUER = 'https://issuer.example';
const outcomeOf = (promise) =>
  promise.then(
    () => 'ACCEPTED',
    (error) => error.code ?? error.message,
  );
function deliver(f, url, index, stream) {
  f.issuer.status.allocate = () => ({ status_list: { idx: index, uri: url + '/status/1' } });
  f.issuer.status.sign = (uri) => {
    const iat = now(),
      exp = iat + 300,
      claims = { iss: uri, sub: uri, iat, exp, ttl: 300, status_list: { bits: 1, lst: stream } },
      header = { typ: 'statuslist+jwt', x5c: [f.identity.certificate.toString('base64')] };
    return { iat, exp, token: signJWS(claims, f.identity.privateKey, header) };
  };
}
async function presented(format, index, stream) {
  const f = openIDIssuerFixture({ issuer: ISSUER });
  try {
    deliver(f, ISSUER, index, stream);
    const { present, configuration } = presentationFixture(f);
    return await outcomeOf(present[format](f.issue(configuration[format])));
  } finally {
    f.journal.close();
  }
}
const received = (configurationID, index, stream) =>
  outcomeOf(receiveWithWallet(configurationID, (f) => deliver(f, f.issuer.issuer, index, stream)));

const smallWindow = tokens.find(
    (entry) => entry.id === 'pqc-status-list-streams-window-256-after-16383',
  ),
  stream = JSON.parse(decodeJWS(smallWindow.evidence).payload).status_list.lst,
  damaged = unb64u(stream);
damaged[damaged.length - 1] ^= 1;
for (const [name, read] of Object.entries({
  'an OpenID4VP verifier of SD-JWT': (...input) => presented('dc+sd-jwt', ...input),
  'an OpenID4VP verifier of mdoc': (...input) => presented('mso_mdoc', ...input),
  'the Annex C verifier': (...input) => presented('annex-c', ...input),
  'the wallet with SD-JWT': (...input) => received(CONFIG_ID, ...input),
  'the wallet with mdoc': (...input) => received(MDOC_CONFIG, ...input),
}))
  test(name + ' reads a list whose header states a smaller window than its data uses', async () => {
    const [[good], [revoked]] = smallWindow.entries;
    assert.deepEqual(smallWindow.entries, [
      [good, 'GOOD'],
      [revoked, 'REVOKED'],
    ]);
    assert.equal(await read(good, stream), 'ACCEPTED');
    assert.equal(await read(revoked, stream), 'STATUS_LIST_REVOKED');
    assert.equal(await read(good, b64u(damaged)), 'Z_DATA_ERROR');
  });
