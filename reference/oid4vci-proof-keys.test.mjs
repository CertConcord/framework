import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as j from './jose.mjs';
import { Journal } from './state.mjs';
import { fillList } from './status-list-fixtures.mjs';
import { CredentialIssuer, CONFIG_ID, verifyKeyAttestation } from './openid.mjs';
import { MDOC_CONFIG } from './mdoc.mjs';
import { createProtocolHandler } from './http.mjs';
import { Readable } from 'node:stream';
import { ISO_18013_IDENTITY, OPENID_TRANSPORT } from './classical-exceptions.mjs';

// OpenID4VCI 1.0 section 8.3: each key provided by the Wallet binds at most one Credential.
// P20 from the Labs proof-binding run sends two valid proofs for the same holder key.
function fixture({ configurationID = CONFIG_ID, ...options } = {}) {
  const journal = new Journal(),
    key = () => c.generate('ml-dsa-65'),
    issuerKey = key(),
    ca = key(),
    client = key(),
    dpop = key();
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
    ...options,
  });
  const session = (claims = {}, typ = 'JWT') => {
    const offer = issuer.offer({
      configurationID,
      claims: { qualification: 'CERTCONCORD-IAL2', ...claims },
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
          { typ },
        ),
        grant_type: grant,
        'pre-authorized_code': offer.grants[grant]['pre-authorized_code'],
      },
      { dpop: j.dpopProof(dpop.privateKey, { method: 'POST', url: issuerURL + '/token' }) },
    ).access_token;
  };
  const proof = (holder, nonce, claims = {}, header = {}) =>
    j.signJWS({ iss: clientID, aud: issuerURL, iat: c.now(), nonce, ...claims }, holder.privateKey, {
      typ: 'openid4vci-proof+jwt',
      jwk: j.publicJWK(holder.publicKey),
      ...header,
    });
  const headers = (access) => ({
    authorization: 'DPoP ' + access,
    dpop: j.dpopProof(dpop.privateKey, {
      method: 'POST', url: issuerURL + '/credential', accessToken: access,
    }),
  });
  const request = (access, proofs, changes = {}) => {
    try {
      const issued = issuer.credential(
        { credential_configuration_id: configurationID, proofs: { jwt: proofs }, ...changes },
        headers(access),
      );
      return {
        outcome: 'ISSUED',
        issued: issued.credentials.map((x) => x.credential),
        cnf: issued.credentials.map((x) => {
          const payload = JSON.parse(
            Buffer.from(x.credential.split('~')[0].split('.')[1], 'base64url').toString('utf8'),
          );
          return j.thumbprint(payload.cnf.jwk);
        }),
      };
    } catch (error) {
      return { outcome: 'REJECTED', code: error.code ?? error.message };
    }
  };
  return { journal, issuer, issuerURL, session, proof, request, headers, nonce: () => issuer.nonce().c_nonce, key };
}
const record = (name, { issued, ...fields }) =>
  console.log('oid4vci-proof-keys ' + JSON.stringify({ name, ...fields }));

test('OID4VCI proofs require a single string audience', (t) => {
  const f = fixture(), access = f.session(), holder = f.key(), nonce = f.nonce();
  t.after(() => f.journal.close());
  assert.deepEqual(f.request(access, [f.proof(holder, nonce, { aud: [f.issuerURL] })]),
    { outcome: 'REJECTED', code: 'JWT_AUDIENCE' });
  assert.equal(f.request(access, [f.proof(holder, nonce)]).outcome, 'ISSUED');
});

test('OID4VCI credential identifiers are exclusive by member presence', (t) => {
  const f = fixture(), access = f.session(), proof = f.proof(f.key(), f.nonce());
  t.after(() => f.journal.close());
  for (const credential_identifier of ['', null, false, 0])
    assert.deepEqual(f.request(access, [proof], { credential_identifier }),
      { outcome: 'REJECTED', code: 'unknown_credential_configuration' });
  assert.equal(f.request(access, [proof]).outcome, 'ISSUED');
});

test('OID4VCI proof header has one key reference and a present issuer must match', (t) => {
  const f = fixture(), access = f.session(), holder = f.key(), nonce = f.nonce();
  t.after(() => f.journal.close());
  for (const proof of [
    f.proof(holder, nonce, {}, { kid: '' }),
    f.proof(holder, nonce, {}, { x5c: [] }),
    f.proof(holder, nonce, { iss: '' }),
    f.proof(holder, nonce, { iss: null }),
  ]) assert.deepEqual(f.request(access, [proof]), { outcome: 'REJECTED', code: 'invalid_proof' });
  assert.equal(f.request(access, [f.proof(holder, nonce, { iss: undefined })]).outcome, 'ISSUED');
});

function attestationFixture(t) {
  const rootKey = c.generate('ml-dsa-65'), rootName = p.name('Synthetic attestation root'),
    root = p.issueCertificate({
      publicKey: rootKey.publicKey, subject: rootName, issuer: rootName, serial: 50, ca: true,
    }, rootKey.privateKey),
    f = fixture({ configurationID: MDOC_CONFIG, keyAttestationRoots: [c.certificateFromDER(root)],
      mintCredential: () => ({ credential: 'synthetic mdoc' }) }),
    holder = f.key(), nonce = f.nonce();
  t.after(() => f.journal.close());
  const attest = (keys, algorithm = 'ml-dsa-65') => {
    const signer = c.generate(algorithm),
      leaf = p.issueCertificate({
        publicKey: signer.publicKey, subject: p.name('Synthetic attester'), issuer: rootName, serial: 51,
      }, rootKey.privateKey);
    return j.signJWS({ iat: c.now(), exp: c.now() + 60, nonce, attested_keys: keys }, signer.privateKey,
      { typ: 'key-attestation+jwt', x5c: [leaf.toString('base64')] });
  };
  const request = (access, keys, algorithm) => f.issuer.credential({
    credential_configuration_id: MDOC_CONFIG,
    proofs: { jwt: [f.proof(holder, nonce, {}, { key_attestation: attest(keys, algorithm) })] },
  }, f.headers(access));
  const requestWith = (access, extra) => f.issuer.credential({
    credential_configuration_id: MDOC_CONFIG,
    proofs: { jwt: [f.proof(holder, nonce, {}, extra)] },
  }, f.headers(access));
  return { ...f, request, requestWith, attest, attestationNonce: nonce, jwk: j.publicJWK(holder.publicKey) };
}

test('OID4VCI reads a key attestation that the proof has, whatever its value', (t) => {
  const f = attestationFixture(t), access = f.session();
  for (const value of [null, false, 0, ''])
    assert.throws(() => f.requestWith(access, { key_attestation: value }),
      { oauthError: 'invalid_proof' }, JSON.stringify(value));
  assert.equal(f.requestWith(access, {}).credentials.length, 1);
});

test('OID4VCI checks every attested public key and the advertised attestation algorithm', (t) => {
  const f = attestationFixture(t), access = f.session();
  for (const bad of [null, { kty: 'AKP', alg: 'invalid' }, { ...f.jwk, d: 'private' }])
    assert.throws(() => f.request(access, [f.jwk, bad]), { code: 'KEY_ATTESTATION' });
  assert.throws(() => f.request(access, [f.jwk], 'ml-dsa-87'), { code: 'KEY_ATTESTATION' });
  assert.equal(f.request(access, [f.jwk]).credentials.length, 1);
});

test('OID4VCI attestation must cover the holder key', (t) => {
  const f = attestationFixture(t), access = f.session();
  assert.throws(() => f.request(access, [j.publicJWK(f.key().publicKey)]), { code: 'KEY_ATTESTATION' });
  assert.equal(f.request(access, [f.jwk]).credentials.length, 1);
});

for (const [label, params] of [
  ['more than one proof type', (proofs) => ({ jwt: proofs, attestation: proofs })],
  ['an empty proof array', () => ({ jwt: [] })],
  ['too many proofs', (proofs) => ({ jwt: proofs })],
]) test('OID4VCI rejects ' + label, (t) => {
  const f = fixture(), access = f.session(), nonce = f.nonce(),
    proofs = Array.from({ length: label === 'too many proofs' ? 11 : 1 }, () => f.proof(f.key(), nonce));
  t.after(() => f.journal.close());
  assert.deepEqual(f.request(access, proofs, { proofs: params(proofs) }),
    { outcome: 'REJECTED', code: 'invalid_proof' });
  assert.equal(f.request(access, proofs.slice(0, 1)).outcome, 'ISSUED');
});

test('OID4VCI enforces the proof time window', (t) => {
  const f = fixture(), access = f.session(), nonce = f.nonce(), key = f.key();
  t.after(() => f.journal.close());
  assert.deepEqual(f.request(access, [f.proof(key, nonce, { iat: c.now() - 121 })]),
    { outcome: 'REJECTED', code: 'JWT_AGE' });
  assert.equal(f.request(access, [f.proof(key, nonce, { iat: c.now() - 120 })]).outcome, 'ISSUED');
});

test('OID4VCI metadata advertises the supported batch size', (t) => {
  const f = fixture(), access = f.session(), nonce = f.nonce(), batch = f.issuer.metadata().batch_credential_issuance;
  t.after(() => f.journal.close());
  assert.equal(batch.batch_size, 10);
  assert.equal(f.request(access, Array.from({ length: batch.batch_size }, () => f.proof(f.key(), nonce)))
    .cnf.length, batch.batch_size);
});

test('OID4VCI HTTP classifies deferred acknowledgments and proof faults', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const f = fixture(), mint = f.issuer.credential, handler = createProtocolHandler({ issuer: f.issuer }),
    holder = f.key(), access = f.session(), expired = f.nonce(), used = f.nonce();
  t.after(() => f.journal.close());
  f.journal.consumeNonce('oid4vci', used);
  t.mock.timers.tick(120_000);
  const post = (proof, accessToken = access, extras = {}) => {
    const req = Object.assign(Readable.from([Buffer.from(JSON.stringify({
      credential_configuration_id: CONFIG_ID, proofs: { jwt: [proof] }, ...extras,
    }))]), { url: '/credential', method: 'POST',
      headers: { ...f.headers(accessToken), 'content-type': 'application/json' } });
    return new Promise((resolve) => {
      let status, headers;
      handler(req, {
        writeHead: (value, fields) => { status = value; headers = fields; },
        end: (body) => resolve({ status, body: headers['content-type'] === 'application/jwt'
          ? body.toString('utf8') : JSON.parse(body) }),
      });
    });
  };
  for (const nonce of [undefined, 'unknown', used, expired])
    assert.deepEqual(await post(f.proof(holder, nonce)), { status: 400, body: { error: 'invalid_nonce' } });
  assert.deepEqual(await post(f.proof(holder, f.nonce(), { aud: 'incorrect' })),
    { status: 400, body: { error: 'invalid_proof' } });
  assert.equal((await post(f.proof(holder, f.nonce()))).status, 200);
  f.issuer.credential = (params, headers, options) => mint(params, headers, { ...options, defer: true });
  const deferred = await post(f.proof(holder, f.nonce()), f.session());
  assert.equal(deferred.status, 202);
  assert.equal(typeof deferred.body.transaction_id, 'string');
  const receiver = c.generate('ec', { classicalException: OPENID_TRANSPORT });
  const encrypted = await post(f.proof(holder, f.nonce()), f.session(), {
    credential_response_encryption: { enc: 'A256GCM', jwk: { ...j.publicJWK(receiver.publicKey),
      alg: 'ECDH-ES' } },
  });
  assert.equal(encrypted.status, 202);
  assert.equal(typeof j.decryptJWE(encrypted.body, receiver.privateKey).transaction_id, 'string');
});

test('OID4VCI P20: two proofs for one holder key are rejected', () => {
  const f = fixture();
  try {
    const holder = f.key(),
      n = f.nonce();
    const r = f.request(f.session(), [f.proof(holder, n), f.proof(holder, n)]);
    record('P20 same key same nonce', r);
    assert.deepEqual(r, { outcome: 'REJECTED', code: 'invalid_proof' });
  } finally {
    f.journal.close();
  }
});

test('OID4VCI: one holder key under two different nonces is rejected', () => {
  const f = fixture();
  try {
    const holder = f.key();
    const r = f.request(f.session(), [f.proof(holder, f.nonce()), f.proof(holder, f.nonce())]);
    record('same key two nonces', r);
    assert.deepEqual(r, { outcome: 'REJECTED', code: 'invalid_proof' });
  } finally {
    f.journal.close();
  }
});

test('OID4VCI: a rejected duplicate-key request leaves the grant and nonce unused', () => {
  const f = fixture();
  try {
    const a = f.key(),
      b = f.key(),
      n = f.nonce(),
      access = f.session();
    const rejected = f.request(access, [f.proof(a, n), f.proof(a, n)]);
    const issued = f.request(access, [f.proof(a, n), f.proof(b, n)]);
    record('retry after duplicate', {
      rejected,
      issued: issued.outcome,
      credentials: issued.cnf?.length,
    });
    assert.deepEqual(rejected, { outcome: 'REJECTED', code: 'invalid_proof' });
    assert.equal(issued.outcome, 'ISSUED');
    assert.deepEqual(
      issued.cnf,
      [a, b].map((k) => j.thumbprint(j.publicJWK(k.publicKey))),
    );
  } finally {
    f.journal.close();
  }
});

test('OID4VCI P19 control: distinct holder keys each receive one credential', () => {
  const f = fixture();
  try {
    const a = f.key(),
      b = f.key(),
      n = f.nonce();
    const r = f.request(f.session(), [f.proof(a, n), f.proof(b, n)]);
    record('P19 distinct keys', { outcome: r.outcome, credentials: r.cnf?.length });
    assert.equal(r.outcome, 'ISSUED');
    assert.deepEqual(
      r.cnf,
      [a, b].map((k) => j.thumbprint(j.publicJWK(k.publicKey))),
    );
  } finally {
    f.journal.close();
  }
});

test('OID4VCI issues a credential for one recipient with a visible audience', () => {
  const f = fixture();
  try {
    const aud = 'https://verifier.example';
    const { outcome, issued } = f.request(f.session({ aud }), [f.proof(f.key(), f.nonce())]);
    assert.equal(outcome, 'ISSUED');
    const [jwt, ...disclosures] = issued[0].split('~').slice(0, -1);
    assert.equal(JSON.parse(j.decodeJWS(jwt).payload).aud, aud);
    assert.deepEqual(
      disclosures.map((d) => JSON.parse(Buffer.from(d, 'base64url'))[1]),
      ['qualification'],
    );
  } finally {
    f.journal.close();
  }
});

test('OID4VCI client assertion types compare equivalent JOSE media types', (t) => {
  const f = fixture();
  t.after(() => f.journal.close());
  for (const typ of ['JWT', 'client-authentication+jwt'])
    for (const spelling of [typ, 'application/' + typ, 'Application/' + typ.toUpperCase()]) {
      assert.equal(typeof f.session({}, spelling), 'string');
    }
  for (const typ of ['text/JWT', 'JWT;charset=utf-8'])
    assert.throws(() => f.session({}, typ), (error) =>
      error.code === 'invalid_client' && error.cause?.code === 'JWS_TYPE');
});

test('HTTP deferred acknowledgments, headers and error fallbacks work without a callback', async () => {
  let error;
  const output = { transaction_id: 'synthetic' },
    issuer = {
      issuer: 'https://issuer.example',
      enforceDPoPNonce: true,
      dpopNonce: () => 'synthetic-nonce',
      credential: () => { if (error) throw error; return output; },
      deferred: () => output,
    },
    verifier = {
      baseURL: 'https://verifier.example/vp',
      journal: { get: () => ({ value: { status: 'REQUESTED' } }) },
      signedRequest: () => 'synthetic-request',
    },
    handler = createProtocolHandler({ issuer, verifier }),
    call = (method, url) => {
      const req = Object.assign(Readable.from([Buffer.from('{}')]), {
        method, url, headers: { 'content-type': 'application/json' },
      });
      return new Promise((resolve) => {
        let status, headers;
        handler(req, {
          writeHead: (code, fields) => { status = code; headers = fields; },
          end: (body) => resolve({ status, headers, body: body.toString() }),
        });
      });
    };
  const credential = await call('POST', '/credential');
  assert.equal(credential.status, 202);
  assert.equal(credential.headers['dpop-nonce'], 'synthetic-nonce');
  assert.equal((await call('POST', '/deferred')).status, 200);
  issuer.enforceDPoPNonce = false;
  assert.equal((await call('POST', '/credential')).headers['dpop-nonce'], undefined);
  const request = await call('GET', '/vp/request/synthetic');
  assert.equal(request.status, 200);
  assert.equal(request.headers['cache-control'], 'no-store');
  for (const fault of [Error('message_only'), Object.assign(Error('message_only'), { code: 'coded' }),
    Object.assign(Error('message_only'), { code: 'coded', oauthError: 'oauth' })]) {
    error = fault;
    const response = await call('POST', '/credential');
    assert.equal(response.status, 400);
    assert.equal(JSON.parse(response.body).error, error.oauthError ?? error.code ?? error.message);
  }
});

test('standalone key attestation may omit the application algorithm allow-list', (t) => {
  const f = attestationFixture(t), token = f.attest([f.jwk]),
    policy = { roots: f.issuer.keyAttestationRoots, holderJWK: f.jwk, nonce: f.attestationNonce };
  assert.ok(verifyKeyAttestation(token, policy));
  assert.ok(verifyKeyAttestation(token, { ...policy, allowedAlgorithms: ['ML-DSA-65'] }));
  assert.throws(() => verifyKeyAttestation(token, { ...policy, allowedAlgorithms: ['ML-DSA-87'] }),
    { code: 'KEY_ATTESTATION' });
  assert.throws(() => verifyKeyAttestation(token, { ...policy, nonce: 'different' }),
    { code: 'KEY_ATTESTATION' });
});

test('OID4VCI verifies the selected mdoc proof algorithm before minting', (t) => {
  for (const [algorithm, holder] of [
    ['ML-DSA-65', c.generate('ml-dsa-65')],
    ['ES256', c.generate('ec', { classicalException: ISO_18013_IDENTITY })],
  ]) {
    const f = fixture({
      configurationID: MDOC_CONFIG,
      mdocProofAlgorithms: [algorithm],
      classicalException: ISO_18013_IDENTITY,
      mintCredential: () => ({ credential: 'synthetic mdoc' }),
    }), access = f.session(), nonce = f.nonce();
    t.after(() => f.journal.close());
    const params = (proof) => ({ credential_configuration_id: MDOC_CONFIG, proofs: { jwt: [proof] } }),
      mint = (proof) => f.issuer.credential(params(proof), f.headers(access));
    assert.throws(() => mint(f.proof(holder, nonce, {}, { jwk: undefined })),
      { code: 'invalid_proof' });
    assert.throws(() => mint(f.proof(c.generate('ml-dsa-87'), nonce)),
      { code: 'invalid_proof' });
    const other = algorithm === 'ES256' ? c.generate('ml-dsa-65') :
      c.generate('ec', { classicalException: ISO_18013_IDENTITY });
    assert.throws(() => mint(f.proof(other, nonce)), { code: 'invalid_proof' });
    const candidate = params(f.proof(holder, nonce));
    const inherited = Object.assign(Object.create({ credential_configuration_id: MDOC_CONFIG }),
      { proofs: candidate.proofs });
    assert.throws(() => f.issuer.credential(inherited, f.headers(access)),
      { code: 'unknown_credential_configuration' });
    assert.equal(mint(candidate.proofs.jwt[0]).credentials.length, 1);
  }
});

test('OID4VCI requires an attestation when the issuer policy does', (t) => {
  const f = attestationFixture(t), access = f.session();
  f.issuer.requireKeyAttestation = true;
  assert.throws(() => f.requestWith(access, {}), { oauthError: 'invalid_proof' });
  assert.equal(f.request(access, [f.jwk]).credentials.length, 1);
});

test('a key attestation that expires while it is checked is refused', (t) => {
  const f = attestationFixture(t), token = f.attest([f.jwk]),
    expiration = Number(JSON.parse(Buffer.from(token.split('.')[1], 'base64url')).exp),
    policy = { roots: f.issuer.keyAttestationRoots, holderJWK: f.jwk, nonce: f.attestationNonce };
  assert.ok(verifyKeyAttestation(token, policy));
  let reads = 0;
  t.mock.method(Date, 'now', () => (reads++ < 2 ? expiration - 1 : expiration) * 1000);
  assert.throws(() => verifyKeyAttestation(token, policy), { code: 'KEY_ATTESTATION' });
});

test('issuer metadata lists all selected SD-JWT proof algorithms', (t) => {
  const f = fixture(), configurations = f.issuer.metadata().credential_configurations_supported;
  t.after(() => f.journal.close());
  assert.deepEqual(configurations[CONFIG_ID].proof_types_supported.jwt.proof_signing_alg_values_supported,
    ['ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87']);
  assert.deepEqual(configurations[MDOC_CONFIG].proof_types_supported.jwt.proof_signing_alg_values_supported,
    ['ML-DSA-65']);
});

test('OID4VCI allocates every status index of a batch before it mints', (t) => {
  let next = '/next';
  const minted = [],
    f = fixture({
      mintCredential: ({ status }) => {
        minted.push(status.status_list.uri);
        return { credential: 'synthetic' };
      },
      statusURIFor: (n) => (n === 1 ? 'urn:example:first' : next),
    }),
    access = f.session(),
    nonce = f.nonce(),
    proofs = [0, 1].map(() => f.proof(c.generate('ml-dsa-65'), nonce)),
    issue = () => f.issuer.credential(
      { credential_configuration_id: CONFIG_ID, proofs: { jwt: proofs } }, f.headers(access));
  t.after(() => f.journal.close());
  fillList(f.journal, 'urn:example:first', { size: 1024, free: [5] });
  assert.throws(issue, { code: 'STATUS_LIST_URI' });
  assert.deepEqual(minted, []);
  next = 'urn:example:next';
  assert.equal(issue().credentials.length, 2);
  assert.deepEqual(minted, ['urn:example:first', next]);
});
