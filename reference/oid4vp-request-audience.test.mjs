import { issueUncheckedCertificateForTest } from './unchecked-certificate-fixtures.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  verify,
  X509Certificate,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Encoder } from 'cbor-x';
import {
  CONFIG_ID,
  PresentationVerifier,
  StatusList,
  parseVPRequest,
  walletPresentation,
  walletMdocPresentation,
  verifyX5C,
  VC_TYPE,
} from './openid.mjs';
import { issueCertificate, name, extension, certificateFromTBS, parseCertificate } from './pki.mjs';
import { Journal } from './state.mjs';
import { signJWS, verifyJWT, publicJWK, issueSDJWT, decryptJWE, encryptJWE, decodeJWS, importPublicJWK, verifyJWS, matchesJOSEType, decodeX5CCertificate } from './jose.mjs';
import { b64u, seq, der, integer, parseDER, sign } from './core.mjs';
import { OPENID_TRANSPORT } from './classical-exceptions.mjs';
import { MDOC_CONFIG, openidTranscript } from './mdoc.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import { decode as decodeMdoc, encode as encodeMdoc } from './cose.mjs';
import { openIDIssuerFixture } from './status-list-fixtures.mjs';
import { bindClassicalFixture } from './classical-fixtures.mjs';
import { OpenIDWallet } from './wallet.mjs';

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/oid4vp-request-audience.json', import.meta.url)),
);
const A = 'https://self-issued.me/v2';
const origin = 'https://reader.example.invalid';
const authorityKey = Buffer.from('synthetic authority key');
const key = () => bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
// Compare JSON claim values independently of the safe parser's null prototypes.
const jsonClaims = (value) => JSON.parse(JSON.stringify(value));
const certificates = Object.fromEntries(
  Object.entries(vectors.certificates).map(([id, value]) => [
    id,
    new X509Certificate(Buffer.from(value, 'base64')),
  ]),
);
const roots = [certificates.root];
function independentlyVerify(token, publicKey, valid = true) {
  const [header, payload, signature] = token.split('.');
  assert.equal(
    verify(
      'sha256',
      Buffer.from(header + '.' + payload, 'ascii'),
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url'),
    ),
    valid,
  );
  return {
    header: JSON.parse(Buffer.from(header, 'base64url')),
    claims: JSON.parse(Buffer.from(payload, 'base64url')),
  };
}
function fixture(t) {
  t.mock.timers.enable({ apis: ['Date'], now: vectors.at * 1000 });
  const ca = key(),
    reader = key(),
    rootName = name('Synthetic audience test root');
  const root = issueCertificate(
    {
      publicKey: ca.publicKey,
      issuer: rootName,
      subject: rootName,
      serial: 11,
      ca: true,
      subjectKeyIdentifier: authorityKey,
      notBefore: vectors.at - 3600,
      notAfter: vectors.at + 86400,
    },
    ca.privateKey,
  );
  const certificate = issueCertificate(
    {
      publicKey: reader.publicKey,
      issuer: rootName,
      issuerCertificate: root,
      subject: name('Synthetic audience test reader'),
      serial: 12,
      notBefore: vectors.at - 1800,
      notAfter: vectors.at + 3600,
      extraExtensions: [extension('2.5.29.35', seq(der(0x80, authorityKey)))],
    },
    ca.privateKey,
  );
  const journal = new Journal();
  t.after(() => journal.close());
  const verifier = new PresentationVerifier({
    baseURL: origin,
    journal,
    privateKey: reader.privateKey,
    certificate,
    issuerRegistry: new Map(),
    trustRoots: [new X509Certificate(root)],
  });
  return { ca, reader, certificate, journal, verifier, roots: [new X509Certificate(root)] };
}
function signedPayload(f, payload) {
  return signJWS(payload, f.reader.privateKey, {
    typ: 'oauth-authz-req+jwt',
    x5c: [f.certificate.toString('base64')],
  });
}
function replaceSaved(f, id, request, extra = {}) {
  const row = f.journal.get('vp', id);
  f.journal.put('vp', id, { ...row.value, request, ...extra }, row.revision);
}

function credentialFixture(f) {
  const issuer = 'https://issuer.example.invalid',
    holder = key(),
    uri = issuer + '/status/1',
    statusList = new StatusList({
      journal: f.journal, uri, privateKey: f.reader.privateKey, certificate: f.certificate,
    }),
    status = statusList.allocate();
  return {
    issuer, holder, uri,
    statusToken: () => statusList.token(),
    credential: (aud, { privateKey = f.reader.privateKey, x5c = [f.certificate.toString('base64')] } = {}) => issueSDJWT({
      claims: { qualification: 'synthetic', ...(aud === undefined ? {} : { aud }) },
      disclose: ['qualification'],
      issuer, holderJWK: publicJWK(holder.publicKey), vct: VC_TYPE, status,
    }, privateKey, { x5c }).credential,
  };
}

for (const mode of ['direct_post.jwt', 'dc_api.jwt'])
  for (const kind of ['omitted', 'matching', 'wrong']) {
    test(`OID4VP credential audience: ${mode}, ${kind}`, async (t) => {
      const f = fixture(t), issued = credentialFixture(f),
        sessionID = 'synthetic-session';
      f.verifier.issuerRegistry.set(issued.issuer, {
        certificate: f.certificate,
        publicKey: f.reader.publicKey,
        statusURI: issued.uri,
        fetchStatus: issued.statusToken,
      });
      const r = f.verifier.request({ sessionID, mode, origin, format: 'dc+sd-jwt' }),
        aud = kind === 'omitted' ? undefined :
          kind === 'matching' ? f.verifier.clientID :
          mode === 'dc_api.jwt' ? 'origin:' + origin : A,
        { response } = walletPresentation(r.signed, {
          credential: issued.credential(aud), holderKey: issued.holder.privateKey,
          verifierRoots: f.roots, expectedResponseOrigin: origin, origin,
        }),
        verify = () => f.verifier.response(r.id, response, { sessionID, mode });
      if (kind === 'wrong')
        await assert.rejects(verify, { code: 'SD_AUDIENCE_RECIPIENT' });
      else {
        await verify();
        assert.equal(f.journal.get('vp', r.id).value.result.claims.qualification, 'synthetic');
      }
    });
  }

for (const kind of ['omitted', 'wallet identifier', 'wrong']) {
  test(`OpenID4VCI wallet credential audience: ${kind}`, async (t) => {
    const f = fixture(t), issued = credentialFixture(f),
      clientID = 'https://wallet.example.invalid',
      wallet = new OpenIDWallet({
        issuer: issued.issuer,
        clientID,
        clientKey: f.reader.privateKey,
        dpopKey: key().privateKey,
        holderKey: issued.holder.privateKey,
        issuerCertificate: f.certificate,
        issuerRoots: f.roots,
      }),
      credential = issued.credential(kind === 'omitted' ? undefined :
        kind === 'wallet identifier' ? clientID : 'https://other.example.invalid');
    wallet.metadata = {};
    wallet.issuerPublicKey = f.reader.publicKey;
    wallet.post = async (path) => {
      assert.equal(path, '/deferred');
      return { credentials: [{ credential }] };
    };
    t.mock.method(globalThis, 'fetch', async (url) => {
      assert.equal(String(url), issued.uri);
      return new Response(issued.statusToken());
    });
    const receive = () => wallet.receive({ transactionID: 'synthetic', configurationID: CONFIG_ID });
    if (kind === 'omitted') assert.equal((await receive()).credential, credential);
    else await assert.rejects(receive, { code: 'SD_AUDIENCE_RECIPIENT' });
  });
}

function presentation(t, options = {}) {
  const f = fixture(t),
    issuer = 'https://issuer.example',
    uri = issuer + '/status/1',
    holder = key(),
    status = new StatusList({
      journal: f.journal, uri, privateKey: f.reader.privateKey, certificate: f.certificate,
    }),
    { credential } = issueSDJWT({
      claims: { qualification: 'synthetic qualification', other: 'private' },
      issuer, holderJWK: publicJWK(holder.publicKey), vct: VC_TYPE, status: status.allocate(),
    }, f.reader.privateKey, { x5c: [f.certificate.toString('base64')] }),
    request = f.verifier.request({ sessionID: 'synthetic-session', format: 'dc+sd-jwt', ...options }),
    walletOptions = {
      credential, holderKey: holder.privateKey, verifierRoots: f.roots,
      expectedResponseOrigin: origin, origin, approveTransaction: () => true,
    },
    send = (r = request.request) => walletPresentation(signedPayload(f, r), walletOptions).response,
    saved = f.journal.get('vp', request.id).value,
    recipient = request.request.client_metadata.jwks.keys[0],
    decrypt = (jwe) => decryptJWE(jwe,
      createPrivateKey({ key: saved.privateKey, format: 'der', type: 'pkcs8' })),
    encrypt = (value) => encryptJWE(value, recipient, {
      kid: recipient.kid, classicalException: OPENID_TRANSPORT,
    });
  f.verifier.issuerRegistry.set(issuer, {
    certificate: f.certificate, publicKey: f.reader.publicKey, statusURI: uri,
    fetchStatus: () => status.token(uri),
  });
  return { ...f, ...request, walletOptions, send, encrypt, decrypt };
}
function queryWith(request, update) {
  const dcql = request.dcql_query;
  return { ...request, dcql_query: { ...dcql, credentials: [{ ...dcql.credentials[0], ...update }] } };
}

test('OID4VP requests check URL-safe parameters and conflicting members', (t) => {
  const f = fixture(t),
    { request } = f.verifier.request({ sessionID: 'synthetic-session' }),
    parse = (r) => parseVPRequest(signedPayload(f, r), {
      verifierRoots: f.roots, expectedResponseOrigin: origin,
    });
  assert.equal(parse({ ...request, state: 'AZ.az_09-~' }).state, 'AZ.az_09-~');
  for (const changes of [
    { nonce: 'synthetic-nonce+/123' }, { state: 'spaces here' }, { state: 'newline\n' }, { scope: 'example' },
    { redirect_uri: origin + '/redirect' },
  ]) assert.throws(() => parse({ ...request, ...changes }), { code: 'VP_REQUEST' });
  const { dcql_query, ...withoutQuery } = request;
  assert.throws(() => parse(withoutQuery), { code: 'VP_REQUEST' });
  assert.equal(parse({ ...withoutQuery, scope: 'example' }).scope, 'example');
});

test('OID4VP response encryption checks key IDs and negotiates supported algorithms', (t) => {
  const f = presentation(t), metadata = f.request.client_metadata,
    [recipient] = metadata.jwks.keys,
    send = (extra) => f.send({ ...f.request, client_metadata: { ...metadata, ...extra } }),
    enc = (value) => JSON.parse(Buffer.from(value.split('.')[0], 'base64url')).enc;
  assert.equal(enc(send({ encrypted_response_enc_values_supported: ['A128GCM'] })), 'A128GCM');
  const { encrypted_response_enc_values_supported, ...rest } = metadata;
  assert.equal(enc(f.send({ ...f.request, client_metadata: rest })), 'A128GCM');
  assert.equal(enc(send({ encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'] })), 'A256GCM');
  assert.throws(() => send({ encrypted_response_enc_values_supported: ['A192GCM'] }),
    { code: 'JWE_ALGORITHM' });
  for (const keys of [[recipient, { ...recipient, kid: undefined }], [recipient, recipient]])
    assert.throws(() => send({ jwks: { keys } }), { code: 'VP_ENCRYPTION_KEY' });
  const { use, ...open } = recipient;
  assert.equal(enc(send({ jwks: { keys: [open] } })), 'A256GCM');
  for (const refused of [
    { use: 'sig' }, { alg: 'ES256' }, { key_ops: ['verify'] }, { key_ops: ['encrypt', 'wrapKey'] },
    { key_ops: [] }, { key_ops: null }, { key_ops: 'deriveKey' },
  ])
    assert.throws(() => send({ jwks: { keys: [{ ...open, ...refused }] } }), { code: 'VP_ENCRYPTION_KEY' });
  for (const op of ['deriveKey', 'deriveBits'])
    assert.equal(enc(send({ jwks: { keys: [{ ...open, key_ops: [op] }] } })), 'A256GCM');
});

test('OID4VP response encryption takes the key that names its use, in any order', (t) => {
  const f = presentation(t), metadata = f.request.client_metadata,
    [recipient] = metadata.jwks.keys, { use, ...open } = recipient,
    chosen = (keys) => {
      const sent = f.send({ ...f.request, client_metadata: { ...metadata, jwks: { keys } } });
      return JSON.parse(Buffer.from(sent.split('.')[0], 'base64url')).kid;
    },
    named = { ...recipient, kid: 'named' }, other = { ...open, kid: 'open' },
    signing = { ...open, kid: 'signing', alg: 'ES256' };
  assert.equal(use, 'enc');
  assert.equal(chosen([named, other]), 'named');
  assert.equal(chosen([other, named]), 'named');
  assert.equal(chosen([signing, other]), 'open');
  assert.equal(chosen([other, signing]), 'open');
});

test('OID4VP wallet discloses only requested claims and refuses unsupported DCQL constraints', (t) => {
  const f = presentation(t),
    send = (q) => f.decrypt(f.send(queryWith(f.request, q))).vp_token.qualification[0];
  assert.equal(send({}).split('~').length, 3);
  assert.equal(send({ claims: undefined }).split('~').length, 2);
  for (const update of [{ claim_sets: [] }, { claims: [{ path: ['qualification'], values: ['other'] }] },
    { multiple: true }])
    assert.throws(() => send(update), { code: 'DCQL_QUERY' });
  assert.throws(() => f.send({ ...f.request, dcql_query: {
    ...f.request.dcql_query, credential_sets: [],
  } }), { code: 'DCQL_QUERY' });
  assert.throws(() => walletPresentation(signedPayload(f,
    queryWith(f.request, { claims: [{ path: ['missing'] }] })), {
    ...f.walletOptions, holderKey: new Proxy({}, { get: () => assert.fail('holder key accessed') }),
  }), { code: 'DCQL_CLAIM_MISSING' });
});

test('OID4VP SD-JWT wallet applies a trusted authority key identifier', (t) => {
  const f = presentation(t),
    send = (value) => f.send(queryWith(f.request, {
      trusted_authorities: [{ type: 'aki', values: [value] }],
    }));
  assert.equal(f.decrypt(send(b64u(authorityKey))).vp_token.qualification.length, 1);
  assert.throws(() => send(b64u(Buffer.from('wrong authority'))), { code: 'DCQL_TRUSTED_AUTHORITY' });
});

test('OID4VP signed DC requests require an array of string origins', (t) => {
  const f = fixture(t),
    { request } = f.verifier.request({ sessionID: 'synthetic-session', mode: 'dc_api.jwt', origin }),
    parse = (expected_origins) => parseVPRequest(signedPayload(f, { ...request, expected_origins }),
      { verifierRoots: f.roots, origin });
  assert.deepEqual(parse([origin]).expected_origins, [origin]);
  for (const origins of [origin, [], [origin, 7]])
    assert.throws(() => parse(origins), { code: 'VP_DC_ORIGIN' });
});

test('OID4VP SD-JWT transaction data requires holder binding', (t) => {
  const f = presentation(t, { activationHash: Buffer.alloc(64, 1) }),
    send = (value) => f.send(queryWith(f.request, { require_cryptographic_holder_binding: value }));
  assert.ok(send(true));
  assert.throws(() => send(false), { code: 'TRANSACTION_DATA' });
});

test('OID4VP verifier requires an array containing one presentation', async (t) => {
  const f = presentation(t), value = f.decrypt(f.send()), [token] = value.vp_token.qualification;
  for (const qualification of [token, { 0: token, length: 1 }])
    await assert.rejects(f.verifier.response(f.id, f.encrypt({ ...value, vp_token: { qualification } })),
      { code: 'VP_RESPONSE' });
  assert.match((await f.verifier.response(f.id, f.encrypt(value))).redirect_uri, /response_code=/);
});

test('OID4VP verifier compares the encrypted response state', async (t) => {
  const f = presentation(t), value = f.decrypt(f.send());
  await assert.rejects(f.verifier.response(f.id, f.encrypt({ ...value, state: 'wrong' })),
    { code: 'VP_RESPONSE' });
  assert.match((await f.verifier.response(f.id, f.encrypt(value))).redirect_uri, /response_code=/);
});

test('OID4VP completion compares the response code', async (t) => {
  const f = presentation(t), result = await f.verifier.response(f.id, f.send()),
    responseCode = new URL(result.redirect_uri).searchParams.get('response_code');
  assert.throws(() => f.verifier.complete(f.id, { sessionID: 'synthetic-session', responseCode: 'wrong' }),
    { code: 'VP_SESSION_BINDING' });
  f.verifier.complete(f.id, { sessionID: 'synthetic-session', responseCode });
});

test('OID4VP verifier rejects an absent required SD-JWT claim', async (t) => {
  const f = presentation(t), selective = f.send(queryWith(f.request, { claims: [] }));
  await assert.rejects(f.verifier.response(f.id, selective), { code: 'DCQL_CLAIM_MISSING' });
  assert.match((await f.verifier.response(f.id, f.send())).redirect_uri, /response_code=/);
});

test('OID4VP advertises both response ciphers and prefers A256GCM', (t) => {
  const f = presentation(t);
  assert.deepEqual(f.request.client_metadata.encrypted_response_enc_values_supported, ['A128GCM', 'A256GCM']);
  assert.equal(JSON.parse(Buffer.from(f.send().split('.')[0], 'base64url')).enc, 'A256GCM');
});

test('OID4VP certificate path requires a trust anchor and refuses a self-signed leaf', (t) => {
  const f = fixture(t), x5c = (cert) => ({ x5c: [cert.toString('base64')] });
  assert.ok(verifyX5C(x5c(f.certificate), f.roots));
  assert.throws(() => verifyX5C(x5c(f.certificate), []), { code: 'X5C_TRUST' });
  const fields = parseDER(f.roots[0].raw).children[0].children,
    extensions = fields.at(-1).children[0].children.map((node) => node.raw),
    constraints = extension('2.5.29.19', seq(der(1, Buffer.from([255])), integer(1)), true),
    tbs = seq(...fields.slice(0, -1).map((node) => node.raw),
      der(0xa3, seq(...extensions.with(0, constraints)))),
    anchor = certificateFromTBS(tbs, 'ec', sign(tbs, f.ca.privateKey));
  assert.throws(() => verifyX5C({ x5c: [...x5c(f.certificate).x5c, anchor.toString('base64')] },
    [new X509Certificate(anchor)]), { code: 'X5C_ROOT_INCLUDED' });
  const subject = name('Self-signed synthetic leaf'), self = issueCertificate({
    publicKey: f.reader.publicKey, issuer: subject, subject, serial: 21,
  }, f.reader.privateKey);
  assert.throws(() => verifyX5C(x5c(self), f.roots), { code: 'X5C_SELF_SIGNED_LEAF' });
});

for (const mode of ['direct_post.jwt', 'dc_api.jwt']) {
  test('OID4VP request audience: request emits and stores static audience for ' + mode, (t) => {
    const f = fixture(t),
      r = f.verifier.request({
        sessionID: 'synthetic-session',
        mode,
        origin,
        aud: 'urn:untrusted:override',
      });
    assert.equal(r.request.aud, A);
    const decoded = independentlyVerify(r.signed, f.reader.publicKey).claims;
    assert.deepEqual(decoded, r.request);
    assert.deepEqual(jsonClaims(f.journal.get('vp', r.id).value.request), r.request);
    assert.deepEqual(
      independentlyVerify(f.verifier.signedRequest(r.id), f.reader.publicKey).claims,
      decoded,
    );
    if (mode === 'dc_api.jwt') {
      assert(!Object.hasOwn(decoded, 'state'));
      assert(!Object.hasOwn(decoded, 'response_uri'));
      assert.deepEqual(decoded.expected_origins, [origin]);
    } else {
      assert.equal(decoded.state, r.request.state);
      assert.equal(decoded.response_uri, origin + '/response/' + r.id);
    }
  });
}
for (const [id, aud] of [
  ['static-string', A],
  ['static-array', [A]],
  ['static-plus-other-array', [A, 'urn:example:other']],
]) {
  test('OID4VP request audience: signedRequest preserves ' + id, (t) => {
    const f = fixture(t),
      r = f.verifier.request({ sessionID: 'synthetic-session' });
    replaceSaved(f, r.id, { ...r.request, aud });
    const before = f.journal.get('vp', r.id);
    assert.deepEqual(
      independentlyVerify(f.verifier.signedRequest(r.id), f.reader.publicKey).claims,
      jsonClaims(before.value.request),
    );
    assert.deepEqual(f.journal.get('vp', r.id), before);
  });
}
for (const [id, aud] of [
  ['missing', undefined],
  ['foreign', 'urn:example:other'],
  ['non-string', 7],
  ['foreign-array', ['urn:example:other']],
  ['mixed-type-array', [A, 7]],
]) {
  test(
    'OID4VP request audience: signedRequest rejects ' + id + ' before key access and writes',
    (t) => {
      const f = fixture(t),
        r = f.verifier.request({ sessionID: 'synthetic-session' });
      assert.equal(
        independentlyVerify(f.verifier.signedRequest(r.id), f.reader.publicKey).claims.aud,
        A,
      );
      const request = { ...r.request, aud };
      if (aud === undefined) delete request.aud;
      replaceSaved(f, r.id, request);
      const before = f.journal.get('vp', r.id);
      let keyReads = 0;
      Object.defineProperty(f.verifier, 'privateKey', {
        get() {
          keyReads++;
          throw new Error('unexpected private key access');
        },
      });
      const writes = ['put', 'reserve', 'complete']
        .filter((name) => typeof f.journal[name] === 'function')
        .map((name) => t.mock.method(f.journal, name));
      assert.throws(() => f.verifier.signedRequest(r.id), { code: 'VP_REQUEST_AUDIENCE' });
      assert.equal(keyReads, 0);
      for (const write of writes) assert.equal(write.mock.callCount(), 0);
      assert.deepEqual(f.journal.get('vp', r.id), before);
    },
  );
}
test('OID4VP request audience: signedRequest retains state and expiry guards', (t) => {
  const f = fixture(t),
    r = f.verifier.request({ sessionID: 'synthetic-session' });
  let keyReads = 0;
  Object.defineProperty(f.verifier, 'privateKey', {
    get() {
      keyReads++;
      throw new Error('unexpected private key access');
    },
  });
  replaceSaved(f, r.id, { ...r.request, exp: vectors.at });
  const expired = f.journal.get('vp', r.id);
  assert.throws(() => f.verifier.signedRequest(r.id), { code: 'VP_STATE' });
  assert.deepEqual(f.journal.get('vp', r.id), expired);
  replaceSaved(f, r.id, r.request, { status: 'COMPLETED' });
  const completed = f.journal.get('vp', r.id);
  assert.throws(() => f.verifier.signedRequest(r.id), { code: 'VP_STATE' });
  assert.equal(keyReads, 0);
  assert.deepEqual(f.journal.get('vp', r.id), completed);
});

const shapeIDs = [
  'static',
  'static-array',
  'static-plus-other',
  'other-plus-static',
  'duplicate-static',
  'static-plus-empty-string',
  'missing',
  'foreign',
  'empty-string',
  'case-variant',
  'trailing-slash',
  'null',
  'number',
  'boolean',
  'object',
  'empty-array',
  'foreign-array',
  'mixed-type-array',
  'nested-array',
];
test('OID4VP request audience: raw vectors have independent signatures and isolated claim differences', () => {
  assert.equal(vectors.synthetic, true);
  assert.equal(vectors.privateKeysRetained, false);
  assert.equal(vectors.audience, A);
  assert(certificates.root.verify(certificates.root.publicKey));
  assert(certificates.reader.verify(certificates.root.publicKey));
  assert(certificates.otherReader.verify(certificates.otherRoot.publicKey));
  assert(!certificates.otherReader.verify(certificates.root.publicKey));
  assert.equal(new Set(vectors.cases.map((row) => row.id)).size, vectors.cases.length);
  const { aud: ignored, ...base } = vectors.claims;
  for (const [index, id] of shapeIDs.entries()) {
    const row = vectors.cases.find((row) => row.id === 'compact-' + id);
    assert(row, id);
    assert.equal(row.expectedAcceptance, index < 6);
    const token = Buffer.from(row.wireBase64, 'base64').toString('utf8');
    const { aud, ...other } = independentlyVerify(token, certificates.reader.publicKey).claims;
    assert.deepEqual(other, base, id);
    if (index >= 6) assert.equal(row.expectedError, 'VP_REQUEST_AUDIENCE');
  }
});
for (const row of vectors.cases) {
  test('OID4VP request audience raw: ' + row.id, (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: row.at * 1000 });
    const bytes = Buffer.from(row.wireBase64, 'base64');
    assert.equal(bytes.length, row.bytes);
    assert.equal(digest(bytes), row.sha256);
    const wire = bytes.toString('utf8'),
      input = row.mode === 'compact' ? wire : JSON.parse(wire);
    const tokens =
      row.mode === 'multi'
        ? input.data.request.signatures.map(
            (s) => s.protected + '.' + input.data.request.payload + '.' + s.signature,
          )
        : [row.mode === 'compact' ? wire : input.data.request];
    assert.deepEqual(
      tokens,
      row.oracleTokens.map((entry) => entry.token),
    );
    for (const entry of row.oracleTokens) {
      const decoded = independentlyVerify(
        entry.token,
        certificates[entry.certificate].publicKey,
        entry.valid,
      );
      assert.deepEqual(decoded.header.x5c, [vectors.certificates[entry.certificate]]);
    }
    const parse = () => parseVPRequest(input, { verifierRoots: roots, ...row.options });
    if (row.expectedAcceptance) assert.deepEqual(jsonClaims(parse()), row.expectedClaims);
    else assert.throws(parse, { code: row.expectedError });
  });
}

for (const kind of ['unsigned', 'multisigned']) {
  test(
    'OID4VP request audience: signed wrapper rejects nested ' +
      kind +
      ' request before consent and holder use',
    (t) => {
      const f = fixture(t);
      let inner;
      if (kind === 'unsigned') {
        const r = f.verifier.request({
          sessionID: 'synthetic-session',
          mode: 'dc_api.jwt',
          origin,
          format: 'dc+sd-jwt',
          activationHash: Buffer.alloc(64, 3),
        });
        const data = { ...r.request };
        delete data.aud;
        inner = { protocol: 'openid4vp-v1-unsigned', data };
      } else {
        const row = vectors.cases.find((row) => row.id === 'multi-static-first-untrusted');
        inner = JSON.parse(Buffer.from(row.wireBase64, 'base64'));
      }
      const verifierRoots = kind === 'unsigned' ? f.roots : roots;
      const options = { verifierRoots, origin, expectedResponseOrigin: origin };
      assert.equal(parseVPRequest(inner, options).response_mode, 'dc_api.jwt');
      const wrapped = { protocol: 'openid4vp-v1-signed', data: { request: inner } };
      assert.throws(() => parseVPRequest(wrapped, options), { code: 'VP_REQUEST_PROTOCOL' });
      let approvals = 0,
        keyUses = 0;
      const holderKey = new Proxy(
        {},
        {
          get() {
            keyUses++;
            throw new Error('unexpected holder key use');
          },
        },
      );
      assert.throws(
        () =>
          walletPresentation(wrapped, {
            ...options,
            credential: 'unused before request validation',
            holderKey,
            approveTransaction: () => {
              approvals++;
              return false;
            },
          }),
        { code: 'VP_REQUEST_PROTOCOL' },
      );
      assert.equal(approvals, 0);
      assert.equal(keyUses, 0);
    },
  );
}

for (const [id, embedded] of [
  ['same-host-different-value', A + '?unexpected=1'],
  ['foreign-host-with-audience-in-query', 'https://attacker.example.invalid/?next=' + A],
]) {
  for (const array of [false, true]) {
    test('OID4VP request audience: rejects ' + id + ' as ' + (array ? 'array' : 'string'), (t) => {
      const f = fixture(t),
        r = f.verifier.request({ sessionID: 'synthetic-session' }),
        options = { verifierRoots: f.roots, expectedResponseOrigin: origin };
      assert.equal(parseVPRequest(r.signed, options).aud, A);
      const input = signedPayload(f, { ...r.request, aud: array ? [embedded] : embedded });
      assert.throws(() => parseVPRequest(input, options), { code: 'VP_REQUEST_AUDIENCE' });
    });
  }
}

test('OID4VP request audience: generic JWT audience membership remains unchanged', (t) => {
  const f = fixture(t),
    payload = { aud: ['urn:example:first', 'urn:example:second'], iat: vectors.at };
  const token = signJWS(payload, f.reader.privateKey);
  assert.deepEqual(
    jsonClaims(verifyJWT(token, f.reader.publicKey, { audience: 'urn:example:second' }).claims),
    payload,
  );
  assert.throws(() => verifyJWT(token, f.reader.publicKey, { audience: 'urn:example:third' }), {
    code: 'JWT_AUDIENCE',
  });
});
test('OID4VP request audience: unsigned DC ignores audience and client identity fields', (t) => {
  const f = fixture(t),
    r = f.verifier.request({ sessionID: 'synthetic-session', mode: 'dc_api.jwt', origin });
  const allowed = ['response_type', 'response_mode', 'nonce', 'client_metadata', 'dcql_query'];
  const expected = Object.fromEntries(allowed.map((name) => [name, r.request[name]]));
  expected.exp = vectors.at + 120;
  for (const aud of [undefined, A, [A], { arbitrary: true }]) {
    const input = {
      protocol: 'openid4vp-v1-unsigned',
      data: {
        ...r.request,
        aud,
        client_id: 'untrusted',
        state: 'untrusted',
        expected_origins: ['https://other.example.invalid'],
      },
    };
    const parsed = parseVPRequest(input, { verifierRoots: f.roots, origin });
    assert.deepEqual(parsed, expected);
    for (const name of ['aud', 'client_id', 'state', 'expected_origins'])
      assert(!Object.hasOwn(parsed, name));
  }
});
test('OID4VP request audience: unsigned DC still rejects an invalid platform origin', (t) => {
  const f = fixture(t),
    r = f.verifier.request({ sessionID: 'synthetic-session', mode: 'dc_api.jwt', origin });
  for (const badOrigin of ['http://reader.example.invalid', origin + '/path', undefined]) {
    assert.throws(
      () =>
        parseVPRequest(
          { protocol: 'openid4vp-v1-unsigned', data: { ...r.request, aud: A } },
          { verifierRoots: f.roots, origin: badOrigin },
        ),
      { code: 'VP_DC_ORIGIN' },
    );
  }
});
test('OID4VP request audience: SD-JWT rejects before consent and holder key use', (t) => {
  const f = fixture(t),
    r = f.verifier.request({
      sessionID: 'synthetic-session',
      format: 'dc+sd-jwt',
      activationHash: Buffer.alloc(64, 1),
      displayText: 'Synthetic consent',
    });
  let approvals = 0,
    keyUses = 0;
  const holderKey = new Proxy(
    {},
    {
      get() {
        keyUses++;
        throw new Error('unexpected holder key use');
      },
    },
  );
  const options = {
    credential: 'unused before consent',
    holderKey,
    verifierRoots: f.roots,
    expectedResponseOrigin: origin,
    approveTransaction: () => {
      approvals++;
      return false;
    },
  };
  const bad = signedPayload(f, { ...r.request, aud: 'urn:example:foreign-wallet' });
  assert.throws(() => walletPresentation(bad, options), { code: 'VP_REQUEST_AUDIENCE' });
  assert.equal(approvals, 0);
  assert.equal(keyUses, 0);
  assert.throws(() => walletPresentation(r.signed, options), { code: 'TRANSACTION_DECLINED' });
  assert.equal(approvals, 1);
  assert.equal(keyUses, 0);
});
test('OID4VP request audience: mdoc rejects before consent and device signer', async (t) => {
  const f = fixture(t),
    r = f.verifier.request({
      sessionID: 'synthetic-session',
      format: 'mso_mdoc',
      activationHash: Buffer.alloc(64, 2),
      displayText: 'Synthetic consent',
    });
  let approvals = 0,
    signatures = 0;
  const options = {
    credential: 'unused before consent',
    verifierRoots: f.roots,
    expectedResponseOrigin: origin,
    approveTransaction: async () => {
      approvals++;
      return false;
    },
    signer: async () => {
      signatures++;
      throw new Error('unexpected device signing');
    },
  };
  await assert.rejects(
    walletMdocPresentation(
      signedPayload(f, { ...r.request, aud: 'urn:example:foreign-wallet' }),
      options,
    ),
    { code: 'VP_REQUEST_AUDIENCE' },
  );
  assert.equal(approvals, 0);
  assert.equal(signatures, 0);
  await assert.rejects(walletMdocPresentation(r.signed, options), { code: 'TRANSACTION_DECLINED' });
  assert.equal(approvals, 1);
  assert.equal(signatures, 0);
});
for (const mode of ['direct_post.jwt', 'dc_api.jwt']) {
  test(
    'OID4VP request audience: ' +
      (mode === 'dc_api.jwt' ? 'DC' : 'direct') +
      ' SD-JWT response retains ' +
      (mode === 'dc_api.jwt' ? 'origin' : 'verifier') +
      ' audience',
    (t) => {
      const f = fixture(t),
        holder = key(),
        issuer = key();
      const credential = issueSDJWT(
        {
          claims: { qualification: 'SYNTHETIC' },
          issuer: 'https://issuer.example.invalid',
          holderJWK: publicJWK(holder.publicKey),
          vct: VC_TYPE,
        },
        issuer.privateKey,
      ).credential;
      const r = f.verifier.request({
        sessionID: 'synthetic-session',
        format: 'dc+sd-jwt',
        mode,
        origin,
      });
      const input =
        mode === 'dc_api.jwt'
          ? { protocol: 'openid4vp-v1-signed', data: { request: r.signed } }
          : r.signed;
      const response = walletPresentation(input, {
        credential,
        holderKey: holder.privateKey,
        verifierRoots: f.roots,
        expectedResponseOrigin: origin,
        origin,
      });
      const row = f.journal.get('vp', r.id);
      const privateKey = bindClassicalFixture(
        createPrivateKey({
          key: Buffer.from(row.value.privateKey),
          format: 'der',
          type: 'pkcs8',
        }),
      );
      const decoded = decryptJWE(response.response, privateKey);
      assert.equal(decoded.state, r.request.state);
      const token = decoded.vp_token.qualification[0].split('~').at(-1);
      const kb = independentlyVerify(token, holder.publicKey).claims;
      const expected = mode === 'dc_api.jwt' ? 'origin:' + origin : f.verifier.clientID;
      assert.equal(kb.aud, expected);
      assert.notEqual(kb.aud, A);
      assert.equal(kb.nonce, r.request.nonce);
      assert.throws(() => verifyJWT(token, holder.publicKey, { audience: A }), {
        code: 'JWT_AUDIENCE',
      });
      assert.deepEqual(f.journal.get('vp', r.id), row);
    },
  );
  test('OID4VP request audience: mdoc keeps ' + mode + ' transcript bindings', (t) => {
    const f = fixture(t),
      r = f.verifier.request({ sessionID: 'synthetic-session', mode, origin });
    const parsed = parseVPRequest(r.signed, {
      verifierRoots: f.roots,
      expectedResponseOrigin: origin,
      origin,
    });
    const jwk = parsed.client_metadata.jwks.keys[0];
    const th = createHash('sha256')
      .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
      .digest();
    const dc = mode === 'dc_api.jwt';
    const input = {
      clientID: parsed.client_id,
      nonce: parsed.nonce,
      responseURI: parsed.response_uri,
      encryptionJWK: jwk,
      ...(dc ? { origin } : {}),
    };
    const bytes = new Encoder({ useRecords: false, mapsAsObjects: false }).encode(
      dc ? [origin, parsed.nonce, th] : [parsed.client_id, parsed.nonce, th, parsed.response_uri],
    );
    const expected = [
      null,
      null,
      [
        dc ? 'OpenID4VPDCAPIHandover' : 'OpenID4VPHandover',
        createHash('sha256').update(bytes).digest(),
      ],
    ];
    assert.deepEqual(openidTranscript(input), expected);
    assert.notDeepEqual(openidTranscript({ ...input, nonce: parsed.nonce + 'changed' }), expected);
    assert.throws(
      () =>
        parseVPRequest(r.signed, {
          verifierRoots: f.roots,
          expectedResponseOrigin: dc ? origin : 'https://other.example.invalid',
          origin: dc ? 'https://other.example.invalid' : origin,
        }),
      { code: dc ? 'VP_DC_ORIGIN' : 'VP_RESPONSE_ORIGIN' },
    );
  });
}

test('OID4VP wallet reads optional request members by presence', (t) => {
  const f = presentation(t);
  assert.ok(f.send());
  for (const value of [null, false, 0, ''])
    assert.throws(() => f.send(queryWith(f.request, { trusted_authorities: value })),
      { code: 'DCQL_TRUSTED_AUTHORITY' }, JSON.stringify(value));
  for (const value of [null, false, 0, '', 'text', {}, [], [7]])
    assert.throws(() => f.send({ ...f.request, transaction_data: value }),
      { code: 'TRANSACTION_DATA' }, JSON.stringify(value));
});

test('OID4VP wallet reads the hash algorithms of transaction data by presence', (t) => {
  const g = presentation(t, { activationHash: Buffer.alloc(64, 1) }),
    [encoded] = g.request.transaction_data,
    transaction = JSON.parse(Buffer.from(encoded, 'base64url')),
    send = (value) => g.send({ ...g.request, transaction_data: [
      Buffer.from(JSON.stringify({ ...transaction, transaction_data_hashes_alg: value })).toString('base64url'),
    ] });
  assert.ok(send(undefined));
  assert.ok(send(['sha-256']));
  for (const value of [null, false, 0, '', 'sha-256', [], ['sha-512']])
    assert.throws(() => send(value), { code: 'TRANSACTION_DECLINED' }, JSON.stringify(value));
});

test('OID4VP issuer registry pins the certificate key', async (t) => {
  for (const mismatch of [false, true]) {
    t.mock.timers.reset();
    const f = fixture(t), issued = credentialFixture(f), signer = mismatch ? key() : f.reader;
    f.verifier.issuerRegistry.set(issued.issuer, {
      certificate: f.certificate, publicKey: signer.publicKey,
      statusURI: issued.uri, fetchStatus: () => signJWS(
        decodeJWS(issued.statusToken()).payload, signer.privateKey, {
          typ: 'statuslist+jwt', x5c: [f.certificate.toString('base64')],
        }),
    });
    const sessionID = 'synthetic-session',
      r = f.verifier.request({ sessionID, format: 'dc+sd-jwt' }),
      response = walletPresentation(r.signed, {
        credential: issued.credential(undefined, { privateKey: signer.privateKey }),
        holderKey: issued.holder.privateKey, verifierRoots: f.roots,
        expectedResponseOrigin: origin, origin,
      }).response,
      verify = () => f.verifier.response(r.id, response, { sessionID });
    if (mismatch) await assert.rejects(verify, { code: 'ISSUER_CERTIFICATE_KEY' });
    else assert.match((await verify()).redirect_uri, /response_code=/);
  }
});

test('OID4VP checks the presented AKI independently of the issuer registry', async (t) => {
  const f = presentation(t), row = f.verifier.issuerRegistry.values().next().value,
    value = f.decrypt(f.send()),
    foreign = b64u(Buffer.alloc(authorityKey.length, 42)),
    set = (aki) => replaceSaved(f, f.id, queryWith(f.request, {
      trusted_authorities: [{ type: 'aki', values: [aki] }],
    })),
    verify = () => f.verifier.response(f.id, f.encrypt(value));
  row.authorityKeyIdentifiers = [foreign];
  set(foreign);
  await assert.rejects(verify, { code: 'DCQL_TRUSTED_AUTHORITY' });
  set(b64u(authorityKey));
  assert.match((await verify()).redirect_uri, /response_code=/);
});

test('wallet receipt pins the key and trust path of a credential x5c', async (t) => {
  const f = fixture(t), issued = credentialFixture(f),
    wallet = new OpenIDWallet({
      issuer: issued.issuer, clientID: 'synthetic-wallet', clientKey: f.reader.privateKey,
      dpopKey: key().privateKey, holderKey: issued.holder.privateKey,
      issuerCertificate: f.certificate, issuerRoots: f.roots,
    });
  wallet.metadata = {};
  wallet.issuerPublicKey = f.reader.publicKey;
  t.mock.method(globalThis, 'fetch', async () => new Response(issued.statusToken()));
  let credential;
  wallet.post = async () => ({ credentials: [{ credential }] });
  const receive = () => wallet.receive({ transactionID: 'synthetic', configurationID: CONFIG_ID });
  credential = issued.credential(undefined);
  assert.equal((await receive()).credential, credential);
  const other = key(), subject = name('Synthetic other signer'),
    otherCertificate = issueCertificate({
      publicKey: other.publicKey, issuer: name('Synthetic audience test root'),
      subject, serial: 31, notBefore: vectors.at - 1800, notAfter: vectors.at + 3600,
    }, f.ca.privateKey);
  credential = issued.credential(undefined, { x5c: [otherCertificate.toString('base64')] });
  await assert.rejects(receive, { code: 'ISSUER_CERTIFICATE_KEY' });
  const untrusted = issueCertificate({
    publicKey: f.reader.publicKey, issuer: subject, subject: name('Synthetic untrusted leaf'),
    serial: 32, notBefore: vectors.at - 1800, notAfter: vectors.at + 3600,
  }, other.privateKey);
  credential = issued.credential(undefined, { x5c: [untrusted.toString('base64')] });
  await assert.rejects(receive, { code: 'X5C_TRUST' });
  const bare = issued.credential(undefined, { x5c: null }), [token, ...rest] = bare.split('~'),
    { header, payload } = decodeJWS(token);
  assert.equal(Object.hasOwn(header, 'x5c'), false);
  credential = bare;
  assert.equal((await receive()).credential, credential);
  for (const x5c of [null, []]) {
    credential = [signJWS(payload, f.reader.privateKey, { ...header, x5c }), ...rest].join('~');
    assert.deepEqual(decodeJWS(credential.split('~')[0]).header.x5c, x5c);
    await assert.rejects(receive, { code: 'X5C_REQUIRED' });
  }
});

test('JOSE x5c uses canonical padded base64', (t) => {
  const f = fixture(t), canonical = f.certificate.toString('base64'),
    check = (value, roots = f.roots) => verifyX5C({ x5c: [value] }, roots),
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  assert.deepEqual(check(canonical).raw, f.certificate);
  const changed = [canonical + '=', canonical.slice(0, 4) + ' ' + canonical.slice(4)];
  if (canonical.endsWith('=')) {
    const index = canonical.indexOf('=') - 1;
    changed.push(canonical.replace(/=+$/, ''));
    changed.push(canonical.slice(0, index) + alphabet[alphabet.indexOf(canonical[index]) + 1] +
      canonical.slice(index + 1));
  }
  for (const value of changed) {
    assert.deepEqual(Buffer.from(value, 'base64'), f.certificate);
    assert.throws(() => check(value, []), { code: 'X5C_TRUST' });
    assert.throws(() => check(value), { code: 'X5C_BASE64' });
  }
});

test('JWK import checks operations and certificate key consistency', (t) => {
  const f = fixture(t), jwk = publicJWK(f.reader.publicKey),
    valid = { ...jwk, use: 'sig', key_ops: ['verify'], x5c: [f.certificate.toString('base64')] };
  assert(importPublicJWK(valid).equals(f.reader.publicKey));
  for (const [members, code] of [
    [{ key_ops: ['verify', 'verify'] }, 'JWK_KEY_OPS'],
    [{ key_ops: ['encrypt'] }, 'JWK_KEY_OPS'],
    [{ ...publicJWK(key().publicKey) }, 'X5C_KEY'],
    [{ x5c: [valid.x5c[0] + '='] }, 'X5C_BASE64'],
    [{ x5c: ['AAAA'] }, 'X5C_KEY'],
  ]) {
    assert.throws(() => importPublicJWK({ ...valid, ...members, kty: 'unsupported' }),
      { code: 'JWK_ALGORITHM' });
    assert.throws(() => importPublicJWK({ ...valid, ...members }), { code });
  }
});

test('wallet validates the issuer batch size before retaining metadata', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    wallet = new OpenIDWallet({
      issuer, clientID: 'synthetic-wallet', clientKey: f.reader.privateKey,
      dpopKey: key().privateKey, holderKey: key().privateKey,
      issuerCertificate: f.certificate, issuerRoots: f.roots,
    });
  let batch, exp;
  t.mock.method(globalThis, 'fetch', async () => new Response(signJWS({
    iss: issuer, sub: issuer, credential_issuer: issuer,
    credential_endpoint: issuer + '/credential', iat: vectors.at, exp,
    ...(batch === undefined ? {} : { batch_credential_issuance: batch }),
  }, f.reader.privateKey, {
    typ: 'openidvci-issuer-metadata+jwt', x5c: [f.certificate.toString('base64')],
  }), { headers: { 'content-type': 'application/jwt' } }));
  exp = vectors.at + 60;
  assert.equal((await wallet.discover()).batch_credential_issuance, undefined);
  batch = { batch_size: 2 };
  const good = await wallet.discover();
  assert.equal(good.batch_credential_issuance.batch_size, 2);
  for (const invalid of [{ batch_size: 1 }, { batch_size: 2.5 }, { batch_size: '2' }, {}, null]) {
    batch = invalid;
    exp = vectors.at;
    await assert.rejects(wallet.discover(), { code: 'JWT_EXPIRED' });
    exp = vectors.at + 60;
    await assert.rejects(wallet.discover(), { code: 'ISSUER_METADATA_BATCH' });
    assert.equal(wallet.metadata, good);
  }
});

test('wallet sends an algorithm on the credential encryption JWK', async (t) => {
  const f = fixture(t), issued = credentialFixture(f),
    wallet = new OpenIDWallet({
      issuer: issued.issuer, clientID: 'synthetic-wallet', clientKey: f.reader.privateKey,
      dpopKey: key().privateKey, holderKey: issued.holder.privateKey,
      issuerCertificate: f.certificate, issuerRoots: f.roots,
    }),
    encryptionKey = key(), credential = issued.credential(undefined);
  wallet.metadata = {};
  wallet.issuerPublicKey = f.reader.publicKey;
  t.mock.method(globalThis, 'fetch', async () => new Response(issued.statusToken()));
  wallet.post = async (path, parameters) => {
    assert.equal(path, '/deferred');
    const encryption = parameters.credential_response_encryption;
    assert.equal(encryption.jwk.alg, encryption.alg);
    return encryptJWE({ credentials: [{ credential }] }, encryption.jwk, {
      enc: encryption.enc, classicalException: OPENID_TRANSPORT,
    });
  };
  assert.equal((await wallet.receive({
    transactionID: 'synthetic', configurationID: CONFIG_ID, encryptionKey: encryptionKey.privateKey,
  })).credential, credential);
});

for (const signed of [true, false])
  test('DC API ignores unrecognized request parameters, ' + (signed ? 'signed' : 'unsigned'), (t) => {
    const f = presentation(t, { mode: 'dc_api.jwt', origin }),
      input = (changes) => signed ? signedPayload(f, { ...f.request, ...changes }) : {
        protocol: 'openid4vp-v1-unsigned', data: { ...f.request, ...changes },
      };
    for (const changes of [{}, { state: 'good' }, { state: { odd: true } }]) {
      const request = input({ unfamiliar: [], ...changes });
      const parsed = parseVPRequest(request, f.walletOptions);
      assert(!Object.hasOwn(parsed, 'state'));
      assert(!Object.hasOwn(parsed, 'unfamiliar'));
      assert(!Object.hasOwn(f.decrypt(walletPresentation(request, f.walletOptions).response), 'state'));
    }
    assert.throws(() => parseVPRequest(input({ state: {}, nonce: 1 }), f.walletOptions),
      { code: 'VP_REQUEST' });
    if (signed)
      assert.throws(() => parseVPRequest(input({ state: {}, exp: vectors.at }), f.walletOptions),
        { code: 'JWT_EXPIRED' });
  });

test('DC API verifier still rejects an unexpected response state', async (t) => {
  const f = presentation(t, { mode: 'dc_api.jwt', origin }), value = f.decrypt(f.send()),
    verify = (response) => f.verifier.response(f.id, response, {
      mode: 'dc_api.jwt', sessionID: 'synthetic-session',
    });
  await assert.rejects(verify(f.encrypt({ ...value, state: 'unexpected' })), { code: 'VP_RESPONSE' });
  await verify(f.encrypt(value));
});

for (const typ of [
  'JOSE', 'JWT', 'client-authentication+jwt', 'dc+sd-jwt', 'kb+jwt', 'dpop+jwt',
  'statuslist+jwt', 'openid4vci-proof+jwt', 'openidvci-issuer-metadata+jwt',
  'oauth-authz-req+jwt', 'oauth-client-attestation+jwt', 'oauth-client-attestation-pop+jwt',
  'key-attestation+jwt',
]) test('JOSE media type spellings: ' + typ, (t) => {
  const f = fixture(t);
  for (const spelling of [typ, 'application/' + typ, typ.toUpperCase(), 'Application/' + typ.toUpperCase()]) {
    const token = signJWS({}, f.reader.privateKey, { typ: spelling });
    assert.throws(() => verifyJWS(token, f.ca.publicKey, { typ }), { code: 'JWS_SIGNATURE' });
    assert.equal(verifyJWS(token, f.reader.publicKey, { typ }).header.typ, spelling);
  }
  for (const spelling of ['text/' + typ, typ + ';charset=utf-8'])
    assert.throws(() => verifyJWS(signJWS({}, f.reader.privateKey, { typ: spelling }),
      f.reader.publicKey, { typ }), { code: 'JWS_TYPE' });
});

test('OID4VP accepts an AKI of a carried SD-JWT intermediate', async (t) => {
  const f = fixture(t), issued = credentialFixture(f),
    intermediate = key(), intermediateName = name('Synthetic intermediate'),
    interAKI = Buffer.alloc(authorityKey.length, 13),
    intermediateCertificate = issueUncheckedCertificateForTest({
      publicKey: intermediate.publicKey, issuer: name('Synthetic audience test root'),
      subject: intermediateName, serial: 51, ca: true,
      notBefore: vectors.at - 3600, notAfter: vectors.at + 3600,
      extraExtensions: [extension('2.5.29.35', seq(der(0x80, interAKI)))],
    }, f.ca.privateKey),
    certificate = issueUncheckedCertificateForTest({
      publicKey: f.reader.publicKey, issuer: intermediateName, subject: name('Synthetic leaf'),
      serial: 52, notBefore: vectors.at - 1800, notAfter: vectors.at + 3600,
      extraExtensions: [extension('2.5.29.35', seq(der(0x80, authorityKey)))],
    }, intermediate.privateKey),
    x5c = [certificate, intermediateCertificate].map((value) => value.toString('base64')),
    sessionID = 'synthetic-session',
    r = f.verifier.request({ sessionID, format: 'dc+sd-jwt' });
  const fields = parseDER(f.roots[0].raw).children[0].children,
    extensions = fields.at(-1).children[0].children.map((node) => node.raw),
    constraints = extension('2.5.29.19', seq(der(1, Buffer.from([255])), integer(1)), true),
    tbs = seq(...fields.slice(0, -1).map((node) => node.raw),
      der(0xa3, seq(...extensions.with(0, constraints))));
  f.verifier.trustRoots = [new X509Certificate(certificateFromTBS(tbs, 'ec', sign(tbs, f.ca.privateKey)))];
  f.verifier.issuerRegistry.set(issued.issuer, {
    certificate, publicKey: f.reader.publicKey, statusURI: issued.uri,
    fetchStatus: () => signJWS(decodeJWS(issued.statusToken()).payload, f.reader.privateKey,
      { typ: 'statuslist+jwt', x5c }),
  });
  const response = walletPresentation(r.signed, {
    credential: issued.credential(undefined, { x5c }), holderKey: issued.holder.privateKey,
    verifierRoots: f.roots, expectedResponseOrigin: origin,
  }).response;
  const setting = (aki) => replaceSaved(f, r.id, queryWith(r.request, {
    trusted_authorities: [{ type: 'aki', values: [b64u(aki)] }],
  }));
  setting(Buffer.alloc(authorityKey.length, 55));
  await assert.rejects(f.verifier.response(r.id, response, { sessionID }), { code: 'DCQL_TRUSTED_AUTHORITY' });
  setting(interAKI);
  assert.match((await f.verifier.response(r.id, response, { sessionID })).redirect_uri, /response_code=/);
});

test('OID4VP uses the presented mdoc certificate AKI', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    issued = openIDIssuerFixture({ issuer, journal: f.journal }),
    credential = issued.issue(MDOC_CONFIG),
    { identity } = issued,
    aki = parseDER(parseCertificate(identity.certificate).extensions.get('2.5.29.35').value)
      .children.find((node) => node.tag === 0x80).value,
    foreign = b64u(Buffer.alloc(aki.length, 42)),
    sessionID = 'synthetic-session',
    r = f.verifier.request({ sessionID, format: 'mso_mdoc' });
  f.verifier.trustRoots = identity.roots;
  f.verifier.issuerRegistry.set(issuer, {
    certificate: identity.certificate, publicKey: identity.publicKey,
    authorityKeyIdentifiers: [foreign], statusURI: issuer + '/status/1',
    fetchStatus: (uri) => issued.issuer.status.token(uri),
  });
  const { response } = await walletMdocPresentation(r.signed, {
    credential: credential.credential, holderKey: credential.holder.privateKey,
    verifierRoots: f.roots, expectedResponseOrigin: origin,
  });
  const setting = (value) => replaceSaved(f, r.id, queryWith(r.request, {
    trusted_authorities: [{ type: 'aki', values: [value] }],
  }));
  setting(foreign);
  await assert.rejects(f.verifier.response(r.id, response, { sessionID }), { code: 'DCQL_TRUSTED_AUTHORITY' });
  setting(b64u(aki));
  assert.match((await f.verifier.response(r.id, response, { sessionID })).redirect_uri, /response_code=/);
});

test('signed request verification keeps a signature fault beside noncanonical x5c', (t) => {
  const f = fixture(t), { request } = f.verifier.request({ sessionID: 'synthetic-session' }),
    parse = (x5c, signer) => parseVPRequest(signJWS(request, signer, {
      typ: 'oauth-authz-req+jwt', x5c: [x5c],
    }), { verifierRoots: f.roots, expectedResponseOrigin: origin }),
    x5c = f.certificate.toString('base64');
  assert.equal(parse(x5c, f.reader.privateKey).nonce, request.nonce);
  assert.throws(() => parse(x5c + '=', f.ca.privateKey), { code: 'JWS_SIGNATURE' });
  assert.throws(() => parse(x5c + '=', f.reader.privateKey), { code: 'X5C_BASE64' });
});

test('OID4VP DCQL checks the credential count, paths and type', (t) => {
  const f = presentation(t), q = f.request.dcql_query.credentials[0],
    requested = (credentials) => f.send({ ...f.request, dcql_query: { credentials } }),
    send = (extra) => requested([{ ...q, ...extra }]);
  assert.ok(requested([q]));
  for (const credentials of [null, {}, [], [q, q], [null]]) {
    assert.throws(() => requested(credentials), { code: 'DCQL_QUERY' });
  }
  for (const claims of [null, {}, [null]])
    assert.throws(() => send({ claims }), { code: 'DCQL_QUERY' });
  for (const meta of [{}, { vct_values: VC_TYPE }, { vct_values: ['urn:example:other'] }])
    assert.throws(() => send({ meta }), { code: 'DCQL_QUERY' });
  assert.throws(() => send({ format: 'mso_mdoc' }), { code: 'DCQL_QUERY' });
  for (const path of [null, 'qualification', ['qualification', 'detail'], [7]])
    assert.throws(() => send({ claims: [{ path }] }), { code: 'DCQL_CLAIM_PATH' });
});

test('OID4VP response key and algorithm metadata admit only their selected forms', (t) => {
  const f = presentation(t), metadata = f.request.client_metadata,
    [recipient] = metadata.jwks.keys,
    send = (extra) => f.send({ ...f.request, client_metadata: { ...metadata, ...extra } });
  assert.ok(send({ jwks: { keys: [recipient] } }));
  for (const keys of [{}, null, [], [null], [{ ...recipient, kid: '' }], [{ ...recipient, kid: 4 }],
    [{ ...recipient, alg: 'ES256' }], [{ ...recipient, crv: 'P-384' }]])
    assert.throws(() => send({ jwks: { keys } }), { code: 'VP_ENCRYPTION_KEY' });
  for (const supported of [null, 'A128GCM', []])
    assert.throws(() => send({ encrypted_response_enc_values_supported: supported }),
      { code: 'JWE_ALGORITHM' });
  assert.ok(send({ encrypted_response_enc_values_supported: ['A256GCM'] }));
});

test('signed and unsigned DC API credential queries cannot be replaced by a scope', (t) => {
  const f = presentation(t, { mode: 'dc_api.jwt', origin }),
    { dcql_query, ...without } = f.request;
  for (const wrap of [(data) => signedPayload(f, data),
    (data) => ({ protocol: 'openid4vp-v1-unsigned', data })]) {
    const parse = (data) => parseVPRequest(wrap(data), f.walletOptions);
    assert.deepEqual(JSON.parse(JSON.stringify(parse({ ...without, dcql_query }).dcql_query)), dcql_query);
    assert.throws(() => parse({ ...without, scope: 'qualification' }), { code: 'VP_REQUEST' });
    assert.throws(() => parse({ ...without, dcql_query, scope: 'qualification' }), { code: 'VP_REQUEST' });
  }
});

test('JOSE type comparison requires two valid media type names', () => {
  assert.equal(matchesJOSEType('JWT', 'application/jwt'), true);
  for (const type of [null, 7, '', 'JWT\n', 'application/jwt;', 'text/jwt'])
    assert.equal(matchesJOSEType(type, 'JWT'), false, JSON.stringify(type));
  assert.equal(matchesJOSEType('JWT;', 'JWT;'), false);
});

test('the x5c reader enforces the text length and canonical padding', () => {
  const atLimit = Buffer.alloc(49152).toString('base64');
  assert.equal(decodeX5CCertificate(atLimit).length, 49152);
  assert.deepEqual(decodeX5CCertificate('AA=='), Buffer.from([0]));
  for (const value of [null, 7, '', 'AA', 'AB==', 'AA==\n', atLimit + 'AAAA'])
    assert.throws(() => decodeX5CCertificate(value), { code: 'X5C_BASE64' });
});

test('OpenID4VP carries the status result class and reason into presentation refusal', async (t) => {
  const f = presentation(t),
    entry = f.verifier.issuerRegistry.values().next().value, status = await entry.fetchStatus(),
    data = verifyJWT(status, entry.publicKey).claims,
    header = decodeJWS(status).header,
    response = f.send();
  entry.fetchStatus = () => signJWS({ ...data, exp: undefined }, f.reader.privateKey, header);
  await assert.rejects(f.verifier.response(f.id, response),
    { code: 'STATUS_LIST_EXP_MISSING', overall: 'UNSUPPORTED' });
  entry.fetchStatus = () => status;
  assert.match((await f.verifier.response(f.id, response)).redirect_uri, /response_code=/);
});

test('mdoc wallet validates DCQL claim paths before making the response', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    issued = openIDIssuerFixture({ issuer, journal: f.journal }).issue(MDOC_CONFIG),
    r = f.verifier.request({ sessionID: 'synthetic-session', format: 'mso_mdoc' }),
    options = {
      credential: issued.credential, holderKey: issued.holder.privateKey,
      verifierRoots: f.roots, expectedResponseOrigin: origin,
    },
    send = (request) => walletMdocPresentation(signedPayload(f, request), options),
    query = (claims) => queryWith(r.request, { claims });
  assert.ok((await send(r.request)).response);
  assert.ok((await send(query(undefined))).response);
  for (const path of [null, 'qualification', ['qualification'], ['other.example', 'issuer']])
    await assert.rejects(send(query([{ path }])), { code: 'DCQL_QUERY' });
});

test('VP request rejects empty state or an empty platform origin', (t) => {
  const f = fixture(t), sessionID = 'synthetic-session',
    direct = f.verifier.request({ sessionID }).request,
    dc = f.verifier.request({ sessionID, mode: 'dc_api.jwt', origin }).request,
    parse = (request, platformOrigin = origin) =>
      parseVPRequest(signedPayload(f, request), {
        verifierRoots: f.roots, origin: platformOrigin, expectedResponseOrigin: origin,
      });
  assert.equal(parse({ ...direct, state: 'x' }).state, 'x');
  const { response_uri, ...withoutResponseURI } = direct;
  assert.throws(() => parse({ ...withoutResponseURI, redirect_uri: response_uri }),
    { code: 'ERR_INVALID_URL' });
  assert.throws(() => parse({ ...direct, redirect_uri: response_uri }), { code: 'VP_REQUEST' });
  assert.throws(() => parse({ ...direct, state: '' }), { code: 'VP_REQUEST' });
  assert.equal(parse(dc).response_mode, 'dc_api.jwt');
  assert.throws(() => parse({ ...dc, expected_origins: [''] }, ''), { code: 'VP_DC_ORIGIN' });
  assert.throws(() => parseVPRequest({ protocol: 'openid4vp-v1-unsigned', data: direct }, {
    verifierRoots: f.roots, origin, expectedResponseOrigin: origin,
  }), { code: 'VP_RESPONSE_ORIGIN' });
});

test('JWK import validates encryption metadata and the certificate array itself', (t) => {
  const f = fixture(t), jwk = publicJWK(f.reader.publicKey),
    good = { ...jwk, use: 'enc', key_ops: ['deriveKey'], x5c: [f.certificate.toString('base64')] };
  assert(importPublicJWK(good).equals(f.reader.publicKey));
  for (const key_ops of ['deriveKey', [1], ['verify']])
    assert.throws(() => importPublicJWK({ ...good, key_ops }), { code: 'JWK_KEY_OPS' });
  assert(importPublicJWK({ ...good, use: undefined }).equals(f.reader.publicKey));
  assert.throws(() => importPublicJWK({ ...good, use: undefined, key_ops: [1] }),
    { code: 'JWK_KEY_OPS' });
  for (const x5c of [null, good.x5c[0], []])
    assert.throws(() => importPublicJWK({ ...good, x5c }), { code: 'X5C_REQUIRED' });
});

test('OID4VP checks the shape of each trusted authority alternative', (t) => {
  const f = presentation(t), values = [b64u(authorityKey)],
    send = (authorities) => f.send(queryWith(f.request, { trusted_authorities: authorities }));
  assert.ok(send([null, { type: 'aki', values }]));
  for (const list of [[null], [{ type: 'other', values }], [{ type: 'aki', values: values[0] }]])
    assert.throws(() => send(list), { code: 'DCQL_TRUSTED_AUTHORITY' });
});

test('the wallet reads the Boolean members of a credential query as Booleans', (t) => {
  const f = presentation(t),
    send = (members) => f.send(queryWith(f.request, members));
  for (const members of [
    { multiple: false },
    { require_cryptographic_holder_binding: true },
    { require_cryptographic_holder_binding: false },
  ])
    assert.ok(send(members));
  for (const members of [
    ...[true, 'true', 'false', null, 0].map((multiple) => ({ multiple })),
    ...['true', 'false', null, 0].map((value) => ({ require_cryptographic_holder_binding: value })),
  ])
    assert.throws(() => send(members), { code: 'DCQL_QUERY' }, JSON.stringify(members));
});

test('mdoc wallet refuses malformed transaction algorithm lists', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    issued = openIDIssuerFixture({ issuer, journal: f.journal }).issue(MDOC_CONFIG),
    { request } = f.verifier.request({ sessionID: 'synthetic-session', format: 'mso_mdoc',
      activationHash: Buffer.alloc(64, 7) }),
    [encoded] = request.transaction_data,
    transaction = JSON.parse(Buffer.from(encoded, 'base64url')),
    send = (list) => walletMdocPresentation(signedPayload(f, { ...request, transaction_data: [
      b64u(Buffer.from(JSON.stringify({ ...transaction, transaction_data_hashes_alg: list }))),
    ] }), {
      credential: issued.credential, holderKey: issued.holder.privateKey,
      verifierRoots: f.roots, expectedResponseOrigin: origin, approveTransaction: async () => true,
    });
  assert.ok((await send(['sha-256'])).response);
  for (const list of [[], ['sha-256', 4], 'sha-256'])
    await assert.rejects(send(list), { code: 'TRANSACTION_DATA' });
});

test('the verifier checks the whole carried mdoc path for an AKI query', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    issued = openIDIssuerFixture({ issuer, journal: f.journal }),
    credential = issued.issue(MDOC_CONFIG),
    { identity } = issued,
    aki = parseDER(parseCertificate(identity.certificate).extensions.get('2.5.29.35').value)
      .children.find((node) => node.tag === 0x80).value,
    sessionID = 'synthetic-session',
    r = f.verifier.request({ sessionID, format: 'mso_mdoc' }),
    keyRow = f.journal.get('vp', r.id).value,
    recipientJWK = r.request.client_metadata.jwks.keys[0],
    decrypt = (value) => decryptJWE(value,
      createPrivateKey({ key: keyRow.privateKey, format: 'der', type: 'pkcs8' })),
    encrypt = (value) => encryptJWE(value, recipientJWK,
      { kid: recipientJWK.kid, classicalException: OPENID_TRANSPORT });
  f.verifier.trustRoots = identity.roots;
  f.verifier.issuerRegistry.set(issuer, {
    certificate: identity.certificate, publicKey: identity.publicKey, statusURI: issuer + '/status/1',
    fetchStatus: (uri) => issued.issuer.status.token(uri),
  });
  const { response } = await walletMdocPresentation(r.signed, {
    credential: credential.credential, holderKey: credential.holder.privateKey,
    verifierRoots: f.roots, expectedResponseOrigin: origin,
  });
  const query = queryWith(r.request, { trusted_authorities: [{ type: 'aki', values: [b64u(aki)] }] });
  replaceSaved(f, r.id, query);
  const value = decrypt(response),
    [token] = value.vp_token.qualification;
  for (const [extra, code] of [[f.certificate, 'X5C_TRUST'], ['bad', 'MDOC_CERTIFICATE_CHAIN']]) {
    const doc = decodeMdoc(Buffer.from(token, 'base64url')),
      auth = doc.get('documents')[0].get('issuerSigned').get('issuerAuth');
    auth[1].set(33, [identity.certificate, extra]);
    const encrypted = encrypt({ ...value, vp_token: { qualification: [b64u(encodeMdoc(doc))] } });
    await assert.rejects(f.verifier.response(r.id, encrypted, { sessionID }), { code });
  }
  assert.match((await f.verifier.response(r.id, response, { sessionID })).redirect_uri, /response_code=/);
});

test('wallet receives an mdoc without a JOSE credential header', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    issued = openIDIssuerFixture({ issuer, journal: f.journal }),
    credential = issued.issue(MDOC_CONFIG),
    wallet = new OpenIDWallet({
      issuer, clientID: 'synthetic-wallet', clientKey: f.reader.privateKey,
      dpopKey: key().privateKey, holderKey: credential.holder.privateKey,
      issuerCertificate: issued.identity.certificate, issuerRoots: issued.identity.roots,
      mdocCertificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    });
  wallet.metadata = {};
  wallet.issuerPublicKey = issued.identity.publicKey;
  wallet.post = async () => ({ credentials: [{ credential: credential.credential }] });
  t.mock.method(globalThis, 'fetch', async () => new Response(issued.issuer.status.token()));
  assert.equal((await wallet.receive({ transactionID: 'synthetic', configurationID: MDOC_CONFIG }))
    .credential, credential.credential);
});

test('OpenID path reports noncanonical base64 as invalid certificate evidence', (t) => {
  const f = fixture(t), x5c = f.certificate.toString('base64');
  assert.deepEqual(verifyX5C({ x5c: [x5c] }, f.roots).raw, f.certificate);
  assert.throws(() => verifyX5C({ x5c: [x5c + '='] }, f.roots),
    { code: 'X5C_BASE64', overall: 'INVALID', dimension: 'issuerTrust' });
});

test('OID4VP wallet AKI selection refuses a missing certificate or identifier', (t) => {
  const f = presentation(t), issued = credentialFixture(f),
    leaf = issueUncheckedCertificateForTest({
      publicKey: f.reader.publicKey, issuer: name('Synthetic audience test root'),
      subject: name('Synthetic issuer without AKI'), serial: 63,
      notBefore: vectors.at - 1800, notAfter: vectors.at + 3600,
    }, f.ca.privateKey),
    query = queryWith(f.request, { trusted_authorities: [{ type: 'aki', values: [b64u(authorityKey)] }] }),
    send = (options) => walletPresentation(signedPayload(f, query), {
      ...f.walletOptions, holderKey: issued.holder.privateKey, credential: issued.credential(undefined, options),
    });
  assert.ok(send().response);
  for (const x5c of [null, [leaf.toString('base64')]])
    assert.throws(() => send({ x5c }), { code: 'DCQL_TRUSTED_AUTHORITY' });
});

test('the verifier accepts an mdoc presentation without an AKI query', async (t) => {
  const f = fixture(t), issuer = 'https://issuer.example.invalid',
    issued = openIDIssuerFixture({ issuer, journal: f.journal }),
    credential = issued.issue(MDOC_CONFIG),
    { identity } = issued,
    sessionID = 'synthetic-session',
    r = f.verifier.request({ sessionID, format: 'mso_mdoc' });
  f.verifier.trustRoots = identity.roots;
  f.verifier.issuerRegistry.set(issuer, {
    certificate: identity.certificate, publicKey: identity.publicKey, statusURI: issuer + '/status/1',
    fetchStatus: (uri) => issued.issuer.status.token(uri),
  });
  const { response } = await walletMdocPresentation(r.signed, {
    credential: credential.credential, holderKey: credential.holder.privateKey,
    verifierRoots: f.roots, expectedResponseOrigin: origin,
  });
  assert.match((await f.verifier.response(r.id, response, { sessionID })).redirect_uri, /response_code=/);
});
