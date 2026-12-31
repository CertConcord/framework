import { issueIACA, issueMdocCertificate, MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { Encoder, decode as externalDecode } from 'cbor-x';
import { generate, random, sha256, equal, b64u, unb64u } from './core.mjs';
import { decryptJWE, publicJWK } from './jose.mjs';
import { encode, decode, Tag, get, unembed, sign1 } from './cose.mjs';
import { issueCertificate, name } from './pki.mjs';
import * as baseM from './mdoc.mjs';
import { identityProfiles } from './identity-profiles.mjs';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { Journal } from './state.mjs';
import { CredentialIssuer, PresentationVerifier, walletMdocPresentation } from './openid.mjs';
import { signJWS, dpopProof } from './jose.mjs';
import { now } from './core.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { issuerIdentity } from './status-list-fixtures.mjs';
const profile = identityProfiles.mdl;
const IDENTITY_NAMESPACE = profile.namespace;
// Bind every direct fixture operation to the named ISO identity profile. Its verifications are
// live ISO 18013 uses, so they pass the ISO-18013-IDENTITY exception.
const m = {
  ...baseM,
  issueMdoc: options => baseM.issueMdoc({ ...options,
    docType: profile.docType, namespace: IDENTITY_NAMESPACE }),
  verifyIssuerSigned: (credential, options) => baseM.verifyIssuerSigned(credential,
    { ...options, docType: profile.docType, classicalException: ISO_18013_IDENTITY }),
  presentMdoc: (credential, options) => baseM.presentMdoc(credential,
    { ...options, docType: profile.docType }),
  verifyMdoc: (response, options) => baseM.verifyMdoc(response,
    { ...options, docType: profile.docType, classicalException: ISO_18013_IDENTITY }),
  annexCRequest: options => baseM.annexCRequest({ ...options, docType: profile.docType }),
};
function fixture() {
  const ca = classicalFixtureKey('ec'),
    root = issueIACA({
      publicKey: ca.publicKey,
      privateKey: ca.privateKey,
      subject: name('Synthetic IACA'),
      serial: 99,
      issuerAltName: 'https://issuer.example',
      crlURL: 'https://issuer.example/iaca.crl',
    }),
    issuer = generate('ec', { classicalException: ISO_18013_IDENTITY }),
    holder = classicalFixtureKey('ec'),
    reader = classicalFixtureKey('ec'),
    cert = issueMdocCertificate({
      publicKey: issuer.publicKey,
      subject: name('Synthetic Document Signer'),
      serial: 1,
      issuerCertificate: root,
      issuerKey: ca.privateKey,
    }),
    readerCert = issueMdocCertificate({
      publicKey: reader.publicKey,
      subject: name('Synthetic Reader'),
      serial: 2,
      issuerCertificate: root,
      issuerKey: ca.privateKey,
      reader: true,
    }),
    credential = m.issueMdoc({
      claims: { family_name: 'Example', given_name: 'Synthetic Holder' },
      holderJWK: publicJWK(holder.publicKey),
      certificate: cert,
      privateKey: issuer.privateKey,
    });
  return {
    ca,
    root,
    issuer,
    holder,
    reader,
    cert,
    readerCert,
    credential,
    requested: new Map([[IDENTITY_NAMESPACE, ['family_name']]]),
  };
}
test('ISO CBOR agrees with external CBOR and rejects ambiguous duplicate labels', () => {
  const value = new Map([
      [1, -7],
      ['tag', new Tag(24, Buffer.from('a0', 'hex'))],
    ]),
    b = encode(value);
  assert.equal(externalDecode(b)[1], -7);
  const external = new Encoder({ useRecords: false, mapsAsObjects: false }).encode(
    new Map([
      [1, -7],
      [2, Buffer.from('00', 'hex')],
    ]),
  );
  assert.equal(get(decode(external), 1), -7);
  assert.throws(() => decode(Buffer.from('a201010102', 'hex')), /DUPLICATE/);
  assert.throws(() => decode(Buffer.from('9fff', 'hex')), /INDEFINITE/);
});
test('framework issuance binds the exact DS certificate through the component protected thumbprint', () => {
  const f = fixture(),
    auth = get(decode(f.credential), 'issuerAuth'),
    headers = decode(auth[0]);
  assert.deepEqual(headers.get(34), [-16, sha256(f.cert)]);
  const replacement = issueMdocCertificate({
    publicKey: f.issuer.publicKey,
    subject: name('Reissued Synthetic Document Signer'),
    serial: 9,
    issuerCertificate: f.root,
    issuerKey: f.ca.privateKey,
  });
  const changed = decode(f.credential);
  get(changed, 'issuerAuth')[1].set(33, replacement);
  assert.throws(
    () =>
      m.verifyIssuerSigned(encode(changed), {
        issuerKey: f.issuer.publicKey,
        certificate: replacement,
      }),
    { code: 'MDOC_CERTIFICATE_THUMBPRINT' },
  );
  const verified = m.verifyIssuerSigned(f.credential, {
    issuerKey: f.issuer.publicKey,
    certificate: f.cert,
  });
  assert(verified.validity.validUntil <= new X509Certificate(f.cert).validToDate.getTime() / 1000);
  assert.throws(
    () =>
      m.issueMdoc({
        claims: { family_name: 'Example' },
        holderJWK: publicJWK(f.holder.publicKey),
        certificate: f.cert,
        privateKey: f.issuer.privateKey,
        validFrom: now() - 10,
      }),
    { code: 'MDOC_VALIDITY' },
  );
});
test('shortened mdoc credential validity excludes its endpoint before certificate expiry', () => {
  const f = fixture();
  const validUntil = now() + 600;
  const credential = m.issueMdoc({
    claims: { family_name: 'Example' },
    holderJWK: publicJWK(f.holder.publicKey),
    certificate: f.cert,
    privateKey: f.issuer.privateKey,
    validUntil,
  });
  assert.equal(m.verifyIssuerSigned(credential, {
    issuerKey: f.issuer.publicKey, certificate: f.cert, at: validUntil - 1,
  }).validity.validUntil, validUntil);
  assert.throws(() => m.verifyIssuerSigned(credential, {
    issuerKey: f.issuer.publicKey, certificate: f.cert, at: validUntil,
  }), { code: 'MDOC_EXPIRED' });
});
test('mdoc presentation defaults to the certificate profile of the issuer key', async () => {
  const issuer = issuerIdentity(),
    holder = generate('ml-dsa-65'),
    credential = m.issueMdoc({
      claims: { family_name: 'Example' },
      holderJWK: publicJWK(holder.publicKey),
      certificate: issuer.certificate,
      privateKey: issuer.privateKey,
    }),
    requested = new Map([[IDENTITY_NAMESPACE, ['family_name']]]),
    sessionTranscript = [null, null, ['Synthetic', random()]],
    response = await m.presentMdoc(credential, {
      holderKey: holder.privateKey, sessionTranscript, requested,
    }),
    options = { issuerKey: issuer.publicKey, certificate: issuer.certificate, sessionTranscript, requested };
  assert.equal(m.verifyMdoc(response, {
    ...options, certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
  }).claims.get(IDENTITY_NAMESPACE).get('family_name'), 'Example');
  assert.equal(m.verifyMdoc(response, options).claims.get(IDENTITY_NAMESPACE).get('family_name'), 'Example');
});

test('OpenID4VP mdoc omits unrequested data and checks claims before device signing', async (t) => {
  const f = fixture(), journal = new Journal(),
    origin = 'https://reader.example',
    roots = [new X509Certificate(f.root)],
    verifier = new PresentationVerifier({
      baseURL: origin, journal, privateKey: f.reader.privateKey, certificate: f.readerCert,
      issuerRegistry: new Map(), trustRoots: roots,
    }),
    { id, request } = verifier.request({ sessionID: 'synthetic', docType: profile.docType,
      namespace: IDENTITY_NAMESPACE }),
    stored = journal.get('vp', id).value,
    decryptionKey = createPrivateKey({ key: stored.privateKey, format: 'der', type: 'pkcs8' }),
    send = async (claims, signer, extra) => {
      const [query] = request.dcql_query.credentials,
        signed = signJWS({ ...request, dcql_query: { credentials: [{ ...query, claims, ...extra }] } },
          f.reader.privateKey, { typ: 'oauth-authz-req+jwt', x5c: [f.readerCert.toString('base64')] }),
        { response } = await walletMdocPresentation(signed, {
          credential: b64u(f.credential), holderKey: f.holder.privateKey, signer,
          verifierRoots: roots, expectedResponseOrigin: origin,
          docType: profile.docType, namespace: IDENTITY_NAMESPACE,
        }),
        [presentation] = decryptJWE(response, decryptionKey).vp_token.qualification,
        [document] = get(decode(unb64u(presentation)), 'documents');
      return get(get(document, 'issuerSigned'), 'nameSpaces');
    };
  t.after(() => journal.close());
  assert.equal((await send([{ path: [IDENTITY_NAMESPACE, 'family_name'] }])).size, 1);
  assert.equal((await send(undefined)).size, 0);
  await assert.rejects(send([{ path: [IDENTITY_NAMESPACE, 'missing'] }],
    () => assert.fail('device signer called')), { code: 'MDOC_REQUESTED_CLAIM' });
  for (const value of [null, false, 0, ''])
    await assert.rejects(send(undefined, () => assert.fail('device signer called'),
      { trusted_authorities: value }), { code: 'DCQL_TRUSTED_AUTHORITY' }, JSON.stringify(value));
});

test('mdoc issuer digest, selective disclosure and OpenID4VP device binding', async () => {
  const f = fixture(),
    recipient = classicalFixtureKey('ec'),
    transcript = m.openidTranscript({
      clientID: 'x509_hash:synthetic',
      nonce: b64u(random()),
      responseURI: 'https://verifier.example/response',
      encryptionJWK: publicJWK(recipient.publicKey),
    }),
    r = m.verifyIssuerSigned(f.credential, {
      issuerKey: f.issuer.publicKey,
      certificate: f.cert,
      allowPartial: false,
    });
  assert.equal(r.claims.get(IDENTITY_NAMESPACE).get('family_name'), 'Example');
  const response = await m.presentMdoc(f.credential, {
      holderKey: f.holder.privateKey,
      sessionTranscript: transcript,
      requested: f.requested,
    }),
    options = {
      issuerKey: f.issuer.publicKey,
      certificate: f.cert,
      sessionTranscript: transcript,
      requested: f.requested,
    };
  const verified = m.verifyMdoc(response, options);
  assert(!verified.claims.get(IDENTITY_NAMESPACE).has('given_name'));
  assert.throws(
    () =>
      m.verifyMdoc(response, {
        ...options,
        sessionTranscript: [null, null, ['OpenID4VPHandover', random()]],
      }),
    /SIGNATURE/,
  );
  const bad = decode(response),
    doc = get(bad, 'documents')[0],
    item = get(get(doc, 'issuerSigned'), 'nameSpaces').get(IDENTITY_NAMESPACE)[0],
    data = unembed(item);
  data.set('elementValue', 'forged');
  item.value = encode(data);
  assert.throws(() => m.verifyMdoc(encode(bad), options), /DIGEST/);
  const wrong = await m.presentMdoc(f.credential, {
    holderKey: f.reader.privateKey,
    sessionTranscript: transcript,
    requested: f.requested,
  });
  assert.throws(() => m.verifyMdoc(wrong, options), /SIGNATURE/);
});

test('mdoc public keys are bound to their certificate and holder roles', async () => {
  const f = fixture(),
    stranger = generate('ec', { classicalException: ISO_18013_IDENTITY }),
    issue = {
      claims: { family_name: 'Example' },
      holderJWK: publicJWK(f.holder.publicKey),
      certificate: f.cert,
      privateKey: f.issuer.privateKey,
    };
  assert.throws(() => m.issueMdoc({ ...issue, privateKey: stranger.privateKey }), /ISSUER_KEY/);
  assert.throws(
    () => m.issueMdoc({ ...issue, holderJWK: publicJWK(f.issuer.publicKey) }),
    /KEY_ROLE_COLLISION/,
  );
  assert.throws(
    () => m.issueMdoc({ ...issue, holderJWK: f.holder.privateKey.export({ format: 'jwk' }) }),
    /COSE_KEY/,
  );
  const forged = decode(f.credential),
    original = get(forged, 'issuerAuth');
  forged.set('issuerAuth', sign1(original[2], stranger.privateKey, { certificate: f.cert }));
  assert.throws(
    () =>
      m.verifyIssuerSigned(encode(forged), { issuerKey: stranger.publicKey, certificate: f.cert }),
    /ISSUER_KEY/,
  );
  const swapped = decode(f.credential),
    auth = get(swapped, 'issuerAuth'),
    mso = unembed(decode(auth[2]));
  get(mso, 'deviceKeyInfo').set(
    'deviceKey',
    get(unembed(decode(original[2])), 'deviceKeyInfo').get('deviceKey'),
  );
  get(get(mso, 'deviceKeyInfo'), 'deviceKey').set(-2, unb64u(publicJWK(stranger.publicKey).x));
  auth[2] = encode(new Tag(24, encode(mso)));
  assert.throws(
    () =>
      m.verifyIssuerSigned(encode(swapped), { issuerKey: f.issuer.publicKey, certificate: f.cert }),
    /SIGNATURE/,
  );
  const transcript = m.openidTranscript({
    clientID: 'x509_hash:synthetic',
    nonce: b64u(random()),
    responseURI: 'https://verifier.example/response',
  });
  const wrongRole = await m.presentMdoc(f.credential, {
    holderKey: f.issuer.privateKey,
    sessionTranscript: transcript,
    requested: f.requested,
  });
  assert.throws(
    () =>
      m.verifyMdoc(wrongRole, {
        issuerKey: f.issuer.publicKey,
        certificate: f.cert,
        sessionTranscript: transcript,
        requested: f.requested,
      }),
    /SIGNATURE/,
  );
});
test('Annex C reader authentication and HPKE binds exact origin and encryptionInfo', async () => {
  const f = fixture(),
    session = m.annexCRequest({
      origin: 'https://verifier.example',
      requested: f.requested,
      readerKey: f.reader.privateKey,
      readerCertificate: f.readerCert,
    }),
    options = {
      origin: session.origin,
      credential: f.credential,
      holderKey: f.holder.privateKey,
      readerPublicKey: f.reader.publicKey,
      readerCertificate: f.readerCert,
    };
  const response = await m.annexCPresent(session.request, options),
    result = await m.annexCVerify(response, session, {
      issuerKey: f.issuer.publicKey,
      certificate: f.cert,
    });
  assert.equal(result.claims.get(IDENTITY_NAMESPACE).get('family_name'), 'Example');
  await assert.rejects(
    m.annexCPresent(session.request, { ...options, origin: 'https://other.example' }),
    /SIGNATURE/,
  );
  await assert.rejects(
    m.annexCVerify(
      response,
      {
        ...session,
        sessionTranscript: m.annexCTranscript(
          session.request.encryptionInfo,
          'https://other.example',
        ),
      },
      { issuerKey: f.issuer.publicKey, certificate: f.cert },
    ),
  );
  const data = decode(unb64u(response.response));
  get(data[1], 'cipherText')[0] ^= 1;
  await assert.rejects(
    m.annexCVerify({ response: b64u(encode(data)) }, session, {
      issuerKey: f.issuer.publicKey,
      certificate: f.cert,
    }),
  );
});
test('OpenID signer v2 issuance is refused after authorization', async () => {
  const journal = new Journal(),
    ca = classicalFixtureKey('ec'),
    issuerKey = classicalFixtureKey('ec'),
    reader = classicalFixtureKey('ec'),
    wallet = classicalFixtureKey('ec'),
    holder = classicalFixtureKey('ec'),
    dp = classicalFixtureKey('ec');
  const root = issueIACA({
      publicKey: ca.publicKey,
      privateKey: ca.privateKey,
      subject: name('Test IACA'),
      serial: 1,
      issuerAltName: 'https://issuer.example',
      crlURL: 'https://issuer.example/iaca.crl',
    }),
    cert = (key, serial) =>
      issueMdocCertificate({
        publicKey: key,
        subject: name('Test Leaf'),
        serial,
        issuerCertificate: root,
        issuerKey: ca.privateKey,
        reader: serial === 3,
      }),
    issuerCert = cert(issuerKey.publicKey, 2),
    readerCert = cert(reader.publicKey, 3),
    roots = [new X509Certificate(root)],
    issuerURL = 'https://issuer.example',
    clientID = 'https://wallet.example';
  const issuer = new CredentialIssuer({
    issuer: issuerURL,
    journal,
    privateKey: issuerKey.privateKey,
    certificate: issuerCert,
    // An ISO mdoc identity credential with a P-256 holder: ES256 proofs by explicit selection.
    mdocProofAlgorithms: ['ES256'],
    classicalException: ISO_18013_IDENTITY,
    clients: new Map([
      [clientID, { publicKey: wallet.publicKey, redirectURIs: ['https://wallet.example/return'] }],
    ]),
  });
  const auth = () => ({
    client_id: clientID,
    client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: signJWS(
      {
        iss: clientID,
        sub: clientID,
        aud: issuerURL,
        iat: now(),
        exp: now() + 60,
        jti: b64u(random()),
      },
      wallet.privateKey,
      { typ: 'JWT' },
    ),
  });
  try {
    const bypass = issuer.offer({
      claims: { qualification: 'CERTCONCORD-IAL2' },
      subjectID: 'synthetic',
    });
    assert.throws(
      () =>
        issuer.token(
          {
            ...auth(),
            grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
            'pre-authorized_code': bypass.grants.authorization_code.issuer_state,
          },
          { dpop: dpopProof(dp.privateKey, { method: 'POST', url: issuerURL + '/token' }) },
        ),
      /invalid_grant/,
    );
    const offer = issuer.offer({
        claims: { qualification: 'CERTCONCORD-IAL2', privateName: 'Synthetic Holder' },
        subjectID: 'synthetic',
        preAuthorized: true,
        txCode: '123456',
      }),
      code =
        offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
    const token = issuer.token(
      {
        ...auth(),
        grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
        'pre-authorized_code': code,
        tx_code: '123456',
      },
      { dpop: dpopProof(dp.privateKey, { method: 'POST', url: issuerURL + '/token' }) },
    );
    const nonce = issuer.nonce().c_nonce;
    const proof = signJWS({ iss: clientID, aud: issuerURL, iat: now(), nonce },
      holder.privateKey, { typ: 'openid4vci-proof+jwt',
        jwk: publicJWK(holder.publicKey) });
    assert.throws(() => issuer.credential(
      { credential_configuration_id: m.MDOC_CONFIG, proofs: { jwt: [proof] } },
      { authorization: 'DPoP ' + token.access_token,
        dpop: dpopProof(dp.privateKey, { method: 'POST',
          url: issuerURL + '/credential', accessToken: token.access_token }) },
    ), { code: 'CLASSICAL_OUTPUT_UNSUPPORTED' });
  } finally {
    journal.close();
  }
});
