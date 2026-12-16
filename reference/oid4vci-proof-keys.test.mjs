import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as j from './jose.mjs';
import { Journal } from './state.mjs';
import { CredentialIssuer, CONFIG_ID } from './openid.mjs';

// OpenID4VCI 1.0 section 8.3: each key provided by the Wallet binds at most one Credential.
// P20 from the Labs proof-binding run sends two valid proofs for the same holder key.
function fixture() {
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
  const proof = (holder, nonce) =>
    j.signJWS({ iss: clientID, aud: issuerURL, iat: c.now(), nonce }, holder.privateKey, {
      typ: 'openid4vci-proof+jwt',
      jwk: j.publicJWK(holder.publicKey),
    });
  const request = (access, proofs) => {
    try {
      const issued = issuer.credential(
        { credential_configuration_id: CONFIG_ID, proofs: { jwt: proofs } },
        {
          authorization: 'DPoP ' + access,
          dpop: j.dpopProof(dpop.privateKey, {
            method: 'POST',
            url: issuerURL + '/credential',
            accessToken: access,
          }),
        },
      );
      return {
        outcome: 'ISSUED',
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
  return { journal, issuer, session, proof, request, nonce: () => issuer.nonce().c_nonce, key };
}
const record = (name, fields) =>
  console.log('oid4vci-proof-keys ' + JSON.stringify({ name, ...fields }));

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
