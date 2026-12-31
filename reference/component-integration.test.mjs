import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { b64u, generate, now, sha256 } from './core.mjs';
import { signJWS } from './jose.mjs';
import { verifyStatusList } from './openid.mjs';
import { verifyMdocStatusList } from './mdoc.mjs';
import { evaluateSignedDocument } from './vendor/mdoc-signing/base.mjs';
import { classicalFixtureKey, fixtureKey } from './classical-fixtures.mjs';

const read = (path) => readFileSync(new URL('../' + path, import.meta.url));
const vectors = JSON.parse(read('spec/external/mdoc-signing/vectors/base.json'));
// Test configuration supplies this root; neither the credential nor a token can
// replace it. Production issuer authorization additionally evaluates lifecycle.
const trustedRoot = new X509Certificate(Buffer.from(vectors.trust.rootCertificate, 'hex'));

test('locked component snapshots retain the exact reviewed bytes', () => {
  const lock = JSON.parse(read('components.lock.json'));
  for (const component of lock.components)
    for (const file of component.files)
      assert.equal(sha256(read(file.path)).toString('hex'), file.sha256, file.path);
});

test('product modules load component code from the vendored copies only', () => {
  const base = new URL('./', import.meta.url);
  const product = readdirSync(base, { recursive: true })
    .map((name) => name.replaceAll('\\', '/'))
    .filter(
      (name) =>
        name.endsWith('.mjs') &&
        !name.includes('node_modules/') &&
        !name.endsWith('.test.mjs') &&
        // The packaged consumer reads one mirrored vector; it is a test script.
        name !== 'sdk/consumer-test.mjs',
    );
  for (const name of ['pki.mjs', 'sdk/index.mjs', 'vendor/mdoc-signing/base.mjs'])
    assert.ok(product.includes(name), name);
  const relative = /(?:\bfrom|\bimport)\s*\(?\s*['"](\.[^'"]*)['"]/g;
  for (const name of product) {
    const url = new URL(name, base),
      source = readFileSync(url, 'utf8');
    assert.equal(source.includes('spec/external'), false, name + ' names the mirrored components');
    // SLH-DSA in timestamps and certificate status is a selection of the MTC component alone.
    assert.equal(source.includes('admitSlhDsa'), false, name + ' selects SLH-DSA');
    for (const [, specifier] of source.matchAll(relative))
      assert.ok(new URL(specifier, url).href.startsWith(base.href), name + ' loads ' + specifier);
  }
});

for (const id of [
  'independent-ml-dsa-65',
  'independent-ml-dsa-87',
  'explicit-device-document-key',
  'explicit-associated-document-key',
  'protected-x5chain',
  'invalid-issuer-signature',
  'same-key-certificate-substitution',
  'invalid-document-signature',
  'legacy-missing-certificate-binding',
  'status-stale',
  'status-revoked',
  'status-missing',
  'status-wrong-uri',
  'status-bad-signature',
])
  test('component credential with framework status verification: ' + id, () => {
    const vector = vectors.cases.find((item) => item.id === id),
      certificate = Buffer.from(vector.certificate, 'hex'),
      issuerKey = new X509Certificate(certificate).publicKey;
    const actual = evaluateSignedDocument(
      Buffer.from(vector.document, 'hex'),
      Buffer.from(vector.signature, 'hex'),
      Buffer.from(vector.credential, 'hex'),
      {
        certificate,
        issuerKey,
        profileID: vector.profileID,
        documentKeyMode: vector.documentKeyMode,
        stateTime: vector.stateTime,
        knowledgeTime: vector.knowledgeTime,
        statusEvidence: vector.statusEvidence,
        allowLegacyClassical: true,
        authorizeIssuer: (context) => {
          const leaf = new X509Certificate(context.certificate),
            admitted =
              context.issuer === vectors.trust.issuer &&
              context.purpose === 'DOCUMENT_SIGN' &&
              leaf.issuer === trustedRoot.subject &&
              leaf.verify(trustedRoot.publicKey) &&
              leaf.keyUsage.includes('1.0.18013.5.1.2');
          return { overall: admitted ? 'VALID' : 'INVALID' };
        },
        resolveStatus: (context) => {
          assert.equal(context.reference.uri, vectors.trust.statusURI);
          return verifyMdocStatusList(context.evidence, {
            publicKey: issuerKey,
            uri: vectors.trust.statusURI,
            index: context.reference.idx,
            at: context.knowledgeTime,
            evaluateStatusList: verifyStatusList,
            // These are the component's historical v2 fixtures with ES256 status.
            allowLegacyClassical: true,
          });
        },
      },
    );
    assert.equal(actual.overall, vector.expected.overall);
    if (vector.expected.reason && id !== 'status-missing')
      assert.equal(actual.reason, vector.expected.reason);
  });

test('candidate component requires explicit selection for historical v2 credentials', () => {
  const vector = vectors.cases.find((item) => item.id === 'independent-ml-dsa-65');
  const certificate = Buffer.from(vector.certificate, 'hex');
  const actual = evaluateSignedDocument(
    Buffer.from(vector.document, 'hex'),
    Buffer.from(vector.signature, 'hex'),
    Buffer.from(vector.credential, 'hex'),
    {
      certificate,
      issuerKey: new X509Certificate(certificate).publicKey,
      profileID: vector.profileID,
      documentKeyMode: vector.documentKeyMode,
      stateTime: vector.stateTime,
      knowledgeTime: vector.knowledgeTime,
    },
  );
  assert.deepEqual(actual, { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' });
});

test('mdoc status token is ML-DSA-65; ES256 is reachable only by explicit legacy selection', () => {
  const at = now(),
    uri = 'https://issuer.example/status/1',
    token = (privateKey, alg) =>
      signJWS(
        {
          iss: uri,
          sub: uri,
          iat: at,
          exp: at + 300,
          ttl: 30,
          status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(8))) },
        },
        privateKey,
        { typ: 'statuslist+jwt' },
      ),
    pq = generate('ml-dsa-65'),
    classical = classicalFixtureKey('ec'),
    options = { uri, index: 0, at, evaluateStatusList: verifyStatusList };
  assert.deepEqual(verifyMdocStatusList(token(pq.privateKey), { ...options, publicKey: pq.publicKey }), {
    status: 'GOOD',
    overall: 'VALID',
    algorithm: 'ML-DSA-65',
  });
  for (const allowLegacyClassical of [undefined, false, 'true', 1])
    assert.deepEqual(
      verifyMdocStatusList(token(classical.privateKey), {
        ...options,
        publicKey: classical.publicKey,
        ...(allowLegacyClassical === undefined ? {} : { allowLegacyClassical }),
      }),
      { status: 'UNSUPPORTED', overall: 'UNSUPPORTED', reason: 'MDOC_LEGACY_STATUS_UNSUPPORTED' },
    );
  assert.deepEqual(
    verifyMdocStatusList(token(classical.privateKey), {
      ...options,
      publicKey: classical.publicKey,
      allowLegacyClassical: true,
    }),
    { status: 'GOOD', overall: 'VALID', algorithm: 'ES256' },
  );
  // A classical token never authenticates under the selected ML-DSA-65 issuer key.
  assert.equal(
    verifyMdocStatusList(token(classical.privateKey), {
      ...options,
      publicKey: pq.publicKey,
      allowLegacyClassical: true,
    }).overall,
    'INVALID',
  );
  for (const key of [generate('ml-dsa-87'), classicalFixtureKey('ed25519')])
    assert.deepEqual(
      verifyMdocStatusList(token(key.privateKey), { ...options, publicKey: key.publicKey }),
      { status: 'INVALID', overall: 'INVALID', reason: 'MDOC_STATUS_KEY' },
    );
});

for (const suite of ['ml-dsa-65', 'ec'])
test('mdoc status TTL is authenticated and cannot erase invalid or revoked evidence: ' + suite, () => {
  const key = fixtureKey(suite),
    at = now(),
    uri = 'https://issuer.example/status/1',
    options = {
      publicKey: key.publicKey,
      uri,
      index: 0,
      at,
      evaluateStatusList: verifyStatusList,
      ...(suite === 'ec' ? { allowLegacyClassical: true } : {}),
    },
    claims = {
      iss: uri,
      sub: uri,
      iat: at,
      exp: at + 300,
      ttl: 30,
      status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(8))) },
    },
    token = (changes = {}, privateKey = key.privateKey) =>
      signJWS({ ...claims, ...changes }, privateKey, { typ: 'statuslist+jwt' });
  assert.deepEqual(verifyMdocStatusList(token(), options), {
    status: 'GOOD',
    overall: 'VALID',
    algorithm: suite === 'ec' ? 'ES256' : 'ML-DSA-65',
  });
  assert.deepEqual(verifyMdocStatusList(token(), { ...options, at: at + 30 }), {
    status: 'STALE',
    overall: 'INDETERMINATE',
    reason: 'MDOC_STATUS_TTL_EXPIRED',
  });
  for (const [ttl, overall, reason] of [
    [undefined, 'UNSUPPORTED', 'MDOC_STATUS_TTL_MISSING'],
    [0.5, 'UNSUPPORTED', 'MDOC_STATUS_TTL_FRACTION'],
    [301, 'UNSUPPORTED', 'MDOC_STATUS_TTL_LIMIT'],
    [0, 'INVALID', 'MDOC_STATUS_TTL'],
    [-1, 'INVALID', 'MDOC_STATUS_TTL'],
    ['30', 'INVALID', 'MDOC_STATUS_TTL'],
  ])
    assert.deepEqual(verifyMdocStatusList(token({ ttl }), { ...options, at: at + 400 }), {
      status: overall,
      overall,
      reason,
    });
  assert.equal(
    verifyMdocStatusList(token({}, fixtureKey(suite).privateKey), {
      ...options,
      at: at + 400,
    }).status,
    'INVALID',
  );
  const revoked = token({ status_list: { bits: 1, lst: b64u(deflateSync(Buffer.from([1]))) } });
  for (const time of [at, at + 30, at + 400])
    assert.equal(verifyMdocStatusList(revoked, { ...options, at: time }).status, 'REVOKED');
});
