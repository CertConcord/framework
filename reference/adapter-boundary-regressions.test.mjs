import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as j from './jose.mjs';
import { ACMEService } from './acme.mjs';
import { Journal, activationContext } from './state.mjs';
import { makeBatch, authorizeWebAuthnBatch } from './lifecycle.mjs';
import { CredentialIssuer, CONFIG_ID, TX_CODE_MAX_ATTEMPTS } from './openid.mjs';
import * as browser from './browser.mjs';
import * as protection from './protection.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { authorizeHumanActivation } from './webauthn.mjs';
import { exampleAssertion } from './example-authenticator.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

test('ACME finalize rejects a CSR whose extensionRequest repeats subjectAltName', async () => {
  const ec = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const holder = ec(), account = ec();
  const san = (names) => c.seq(c.oid('2.5.29.17'), c.octet(c.seq(...names.map((n) => c.der(0x82, Buffer.from(n))))));
  const csr = (extensions) => {
    const info = c.seq(c.integer(0), p.name('ACME duplicate SAN'), holder.publicKey.export({ type: 'spki', format: 'der' }),
      c.der(0xa0, c.seq(c.oid('1.2.840.113549.1.9.14'), c.set(c.seq(...extensions)))));
    return c.seq(info, p.algID('ec'), c.bit(sign('sha256', info, holder.privateKey)));
  };
  const run = async (request) => {
    const journal = new Journal(), baseURL = 'https://acme.example.invalid', calls = { authorize: 0, issue: 0 };
    let kid;
    const service = new ACMEService({ baseURL, journal, profiles: ['synthetic-dns'], verifyChallenge: async () => true,
      authorizeFinalize: async () => (calls.authorize++, { approved: true }),
      issue: async () => { calls.issue++; throw Error('STOP_BEFORE_SIGNING'); }, revoke: async () => {} });
    const signed = (path, payload) => {
      const prot = Buffer.from(JSON.stringify({ alg: 'ES256', url: baseURL + path, nonce: service.nonce(),
        ...(kid ? { kid } : { jwk: account.publicKey.export({ format: 'jwk' }) }) })).toString('base64url');
      const body = (payload === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload))).toString('base64url');
      return { protected: prot, payload: body, signature: sign('sha256', Buffer.from(prot + '.' + body),
        { key: account.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url') };
    };
    const post = (path, payload) => service.handle(path, signed(path, payload));
    try {
      kid = (await post('/new-account', {})).headers.location;
      const order = await post('/new-order', { profile: 'synthetic-dns',
        identifiers: [{ type: 'dns', value: 'authorized.example.test' }] });
      for (const url of order.json.authorizations) {
        const a = await post(new URL(url).pathname, null);
        await post(new URL(a.json.challenges[0].url).pathname, {});
      }
      let code;
      try { await post(new URL(order.json.finalize).pathname, { csr: request.toString('base64url') }); }
      catch (error) { code = error.code ?? error.message; }
      return { code, ...calls };
    } finally { journal.close(); }
  };
  assert.deepEqual(await run(csr([san(['authorized.example.test'])])),
    { code: 'STOP_BEFORE_SIGNING', authorize: 1, issue: 1 });
  assert.deepEqual(await run(csr([san(['authorized.example.test']), san(['victim.example.test'])])),
    { code: 'CSR_EXTENSION_REQUEST', authorize: 0, issue: 0 });
});

test('WebAuthn batch activation refuses policies that require endorsement or capability proofs', () => {
  const key = c.generate('ml-dsa-87'), subject = p.name('Synthetic Authority');
  const permit = { ...key, certificate: p.issueCertificate({ publicKey: key.publicKey, subject, issuer: subject,
    serial: 1, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, key.privateKey) };
  for (const flags of [{ orpRequired: true }, { capabilityRequired: true }]) {
    const journal = new Journal(), docKey = c.generate(), origin = 'https://example.org';
    try {
      const registration = { active: true, credentialID: c.random(), publicKey: classicalFixtureKey('ec').publicKey,
        subjectID: c.random(), keyID: c.keyID(docKey.publicKey), rpID: 'example.org', origin, counter: 0 };
      const policy = { activationMode: 'HUMAN_WEBAUTHN', allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
        allowedOrigins: [origin], rpID: 'example.org', audience: 'gateway', maxActivationLifetime: 120,
        batchEnabled: true, maxBatchSize: 3, ...flags };
      const at = c.now(), tbs = Buffer.from('message');
      const sim = { schemaVersion: 1, trustDomainID: c.random(), transactionID: c.random(),
        subjectID: registration.subjectID, profileID: 'CERTCONCORD-PERSON-SIGN-v1', keyID: registration.keyID,
        certificateID: c.random(64), certificateRepresentationHash: c.random(64),
        policyHash: c.H('SignaturePolicy', policy), origin, issuedAt: at, expiresAt: at + 120 };
      const activation = activationContext({ ...sim, tbs, publicKey: docKey.publicKey, simHash: c.H('SIM', sim),
        rpID: policy.rpID, audience: policy.audience, issuedAt: at, expiresAt: at + 120 });
      const batch = makeBatch([activation]);
      assert.throws(() => authorizeWebAuthnBatch({ manifest: batch.manifest,
        items: [{ tbs, sim, activation: batch.contexts[0], publicKey: docKey.publicKey }], registration, policy,
        journal, assertion: {}, permitCertificate: permit.certificate, permitKey: permit.privateKey,
        authorizeItem: () => true }), { code: 'BATCH_ENDORSEMENT_UNSUPPORTED' });
    } finally { journal.close(); }
  }
});

function humanActivationFixture({ audience = 'gateway', orpRequired = false, capabilityRequired = false } = {}) {
  const control = (name) => {
    const key = c.generate('ml-dsa-87'), subject = p.name('Synthetic ' + name);
    return { ...key, certificate: p.issueCertificate({ publicKey: key.publicKey, subject, issuer: subject,
      serial: 1, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, key.privateKey) };
  };
  const permit = control('permit authority'), endorser = control('endorsement authority');
  const journal = new Journal(), docKey = c.generate(), origin = 'https://example.org', at = c.now();
  const policy = { schemaVersion: 1, activationMode: 'HUMAN_WEBAUTHN', allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
    allowedOrigins: [origin], rpID: 'example.org', audience: 'gateway', maxActivationLifetime: 120, orpRequired,
    ...(capabilityRequired ? { capabilityRequired } : {}) };
  const sim = { schemaVersion: 1, trustDomainID: c.random(), transactionID: c.random(), subjectID: c.random(),
    profileID: 'CERTCONCORD-PERSON-SIGN-v1', keyID: c.keyID(docKey.publicKey), certificateID: c.random(64),
    certificateRepresentationHash: c.random(64), policyHash: c.H('SignaturePolicy', policy), origin,
    organizationID: c.random(), issuedAt: at, expiresAt: at + 120 };
  const activation = activationContext({ ...sim, tbs: Buffer.from('message'), publicKey: docKey.publicKey,
    simHash: c.H('SIM', sim), rpID: policy.rpID, audience, issuedAt: at, expiresAt: at + 120,
    serverNonce: c.unb64u(journal.issueNonce('activation')) });
  const proof = exampleAssertion({ challenge: c.H('ActivationContext', activation), origin, rpID: policy.rpID,
    keyID: sim.keyID, subjectID: sim.subjectID });
  const orp = p.signCMS({ content: c.D('OrganizationalEndorsement', { simHash: activation.simHash,
    organizationID: sim.organizationID, profileID: sim.profileID, issuedAt: at, expiresAt: at + 120 }),
  certificate: endorser.certificate }, endorser.privateKey);
  const resolver = (roles) => exampleAuthorityResolver({ trustDomainID: sim.trustDomainID, at: at - 60,
    authorities: [{ certificate: endorser.certificate, roles }] });
  const authorize = (extra = {}) => authorizeHumanActivation({ ...proof, activation, policy, sim, journal,
    permitCertificate: permit.certificate, permitKey: permit.privateKey, ...extra });
  return { journal, orp, endorser, resolver, authorize, activation };
}

test('a capability proof has a signature of bytes', () => {
  const key = c.generate(), run = (change) => {
    const f = humanActivationFixture({ capabilityRequired: true });
    try {
      const context = { activationHash: c.H('ActivationContext', f.activation), audience: f.activation.audience,
        operationID: f.activation.operationID, expiresAt: f.activation.expiresAt };
      return f.authorize({ capabilityRegistry: { active: () => ({ publicKey: key.publicKey }) },
        capability: { context, signature: change(c.sign(c.D('CapabilityActivation', context), key.privateKey)) } });
    } finally { f.journal.close(); }
  };
  assert.ok(Buffer.isBuffer(run((signature) => signature).permit));
  for (const change of [(s) => s.toString('base64'), (s) => s.toString('latin1'), () => undefined, () => null,
    () => 7, (s) => Buffer.concat([s.subarray(0, -1), Buffer.from([s.at(-1) ^ 1])])])
    assert.throws(() => run(change), { code: 'CAPABILITY_ACTIVATION' });
});

test('WebAuthn activation refuses a context for another audience before issuing a permit', () => {
  const other = humanActivationFixture({ audience: 'another-gateway' });
  try {
    // Research BJ: the activation names an audience the signing policy does not serve.
    assert.throws(() => other.authorize(), { code: 'ACTIVATION_TIME_OR_AUDIENCE' });
  } finally { other.journal.close(); }
  const same = humanActivationFixture();
  try {
    assert.ok(Buffer.isBuffer(same.authorize().permit));
  } finally { same.journal.close(); }
});

test('a required organizational endorsement needs its pinned certificate and an admitted authority', () => {
  const run = (extra) => {
    const f = humanActivationFixture({ orpRequired: true });
    try { return f.authorize(extra(f)); } finally { f.journal.close(); }
  };
  // DSCP section 15: the pin alone does not authorize the endorsement certificate.
  assert.throws(() => run((f) => ({ orp: f.orp })), { code: 'CONTROL_TRUST_REQUIRED' });
  assert.throws(() => run((f) => ({ orp: f.orp, orpCertificate: f.endorser.certificate })),
    { overall: 'INDETERMINATE', code: 'AUTHORITY_RESOLVER_REQUIRED' });
  assert.throws(() => run((f) => ({ orp: f.orp, orpCertificate: f.endorser.certificate,
    authorityResolver: f.resolver(['PERMIT_AUTHORITY']) })), { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  assert.ok(Buffer.isBuffer(run((f) => ({ orp: f.orp, orpCertificate: f.endorser.certificate,
    authorityResolver: f.resolver(['ORGANIZATION_AUTHORITY']) })).permit));
});

test('pre-authorized transaction codes stop after the attempt limit', () => {
  const journal = new Journal();
  try {
    const issuerKey = classicalFixtureKey('ec'), client = classicalFixtureKey('ec'), dpop = classicalFixtureKey('ec'), ca = classicalFixtureKey('ec');
    const issuerURL = 'https://issuer.example', clientID = 'https://wallet.example';
    const issuer = new CredentialIssuer({ issuer: issuerURL, journal, privateKey: issuerKey.privateKey,
      certificate: p.issueCertificate({ publicKey: issuerKey.publicKey, issuer: p.name('Root'),
        subject: p.name('Issuer'), serial: 2 }, ca.privateKey),
      clients: new Map([[clientID, { publicKey: client.publicKey, redirectURIs: [] }]]) });
    const offer = issuer.offer({ configurationID: CONFIG_ID, claims: { qualification: 'CERTCONCORD-IAL2' },
      subjectID: 'subject', preAuthorized: true, txCode: '4321' });
    const grant = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
    const attempt = (txCode) => issuer.token({ client_id: clientID,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: j.signJWS({ iss: clientID, sub: clientID, aud: issuerURL, iat: c.now(), exp: c.now() + 60,
        jti: c.b64u(c.random()) }, client.privateKey, { typ: 'JWT' }),
      grant_type: grant, 'pre-authorized_code': offer.grants[grant]['pre-authorized_code'], tx_code: txCode },
    { dpop: j.dpopProof(dpop.privateKey, { method: 'POST', url: issuerURL + '/token' }) });
    for (let i = 0; i < TX_CODE_MAX_ATTEMPTS; i++)
      assert.throws(() => attempt(String(i).padStart(4, '0')), { code: 'invalid_grant' });
    // The limit consumed the grant: the correct code no longer yields a token.
    assert.throws(() => attempt('4321'), { code: 'invalid_grant' });
  } finally { journal.close(); }
});

test('browser root unwrapping admits only a registered header and a 32-byte root', async () => {
  const prf = c.random(), root = c.random();
  const header = protection.wrapperHeader({ trustDomainID: c.random(), subjectID: c.random(),
    credentialIDHash: c.sha256(c.random()), rpID: 'example.org', purpose: 'SIGNING_VAULT_WRAP', contextID: c.random() });
  assert.equal((await browser.unwrapRoot(prf, protection.wrapRoot(prf, root, header))).length, 32);
  const subtle = globalThis.crypto.subtle;
  const material = await subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
  const kek = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: header.kdfSalt,
    info: c.D('WrapperKDF', header) }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const nonce = c.random(12);
  const sealed = Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv: nonce,
    additionalData: c.D('WrapperAAD', header), tagLength: 128 }, kek, c.random(16)));
  await assert.rejects(browser.unwrapRoot(prf, { schemaVersion: 1, header, nonce,
    ciphertext: sealed.subarray(0, -16), tag: sealed.subarray(-16) }), /ROOT_LENGTH/);
  const odd = { ...header, purpose: 'NOT_A_REGISTERED_PURPOSE', kdf: 'SOMETHING-ELSE' };
  await assert.rejects(async () => browser.unwrapRoot(prf, await browser.wrapRoot(prf, root, odd)),
    /WRAPPER_PARAMETERS/);
});

test('CMS decryption requires a 32-byte CEK for the selected aes256-GCM content algorithm', () => {
  const recipient = c.generate('ml-kem-768'), ski = c.keyID(recipient.publicKey);
  const kw = '2.16.840.1.101.3.4.1.45', gcm = '2.16.840.1.101.3.4.1.46', hk = '1.2.840.113549.1.9.16.3.28';
  const envelope = (cek) => {
    const e = c.encapsulate(recipient.publicKey), ukm = c.random(), wrap = p.algID(kw),
      k = c.hkdf(e.sharedKey, Buffer.alloc(0), c.seq(wrap, c.integer(32), c.der(0xa0, c.octet(ukm))));
    const kri = c.seq(c.integer(0), c.der(0x80, ski), p.algID(recipient.publicKey.asymmetricKeyType),
      c.octet(e.ciphertext), p.algID(hk), c.integer(32), c.der(0xa0, c.octet(ukm)), wrap, c.octet(c.wrapAES(k, cek)));
    const s = c.seal(cek, Buffer.from('plaintext'));
    return c.seq(c.oid('1.2.840.113549.1.9.16.1.23'), c.der(0xa0, c.seq(c.integer(0),
      c.set(c.der(0xa4, Buffer.concat([c.oid('1.2.840.113549.1.9.16.13.3'), kri]))),
      c.seq(c.oid(p.OID.data), c.seq(c.oid(gcm), c.seq(c.octet(s.nonce), c.integer(16))), c.der(0x80, s.ciphertext)),
      c.octet(s.tag))));
  };
  const open = (cek) => protection.decryptCMS(envelope(cek), { privateKey: recipient.privateKey, subjectKeyIdentifier: ski });
  assert.equal(open(c.random(32)).toString(), 'plaintext');
  assert.throws(() => open(c.random(16)), { code: 'CEK_LENGTH' });
});

test('SD-JWT VC registered claims are neither issued nor accepted as selective disclosures', () => {
  const issuerKey = classicalFixtureKey('ec'), holder = classicalFixtureKey('ec'), at = c.now();
  const claims = { given_name: 'Synthetic', nbf: at + 3600 };
  assert.throws(() => j.issueSDJWT({ claims, disclose: ['given_name', 'nbf'], issuer: 'https://issuer.example',
    holderJWK: j.publicJWK(holder.publicKey), vct: 'https://example.org/vct' }, issuerKey.privateKey),
  { code: 'SD_DISCLOSURE_NAMES' });
  const valid = j.issueSDJWT({ claims: { given_name: 'Synthetic' }, issuer: 'https://issuer.example',
    holderJWK: j.publicJWK(holder.publicKey), vct: 'https://example.org/vct' }, issuerKey.privateKey);
  const issuerJWT = (typeof valid === 'string' ? valid : valid.credential).split('~')[0];
  const signed = JSON.parse(Buffer.from(issuerJWT.split('.')[1], 'base64url'));
  // An issuer-signed digest of a disclosed nbf would otherwise bypass the signed-claim nbf check.
  const disclosure = c.b64u(Buffer.from(JSON.stringify([c.b64u(c.random(16)), 'nbf', at + 3600])));
  const payload = { ...signed, _sd: [...(signed._sd ?? []), c.b64u(c.sha256(Buffer.from(disclosure)))].sort() };
  const forged = j.signJWS(payload, issuerKey.privateKey, { typ: 'dc+sd-jwt' }) + '~' + disclosure + '~';
  assert.throws(() => j.verifySDJWT(forged, issuerKey.publicKey, { at }), { code: 'SD_DISCLOSURE_NAMES' });
});
