import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { generate, parseDER, der, seq, octet, oid, sign, spki } from './core.mjs';
import { certificateFromTBS, extension, issueCertificate, name } from './pki.mjs';
import { issueCRL, issueOCSP, ocspRequest, verifyCRL, verifyOCSP } from './revocation.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

function fixture() {
  const issuer = name('Synthetic OCSP Issuer');
  const key = classicalFixtureKey('ec');
  const at = 1_800_000_000;
  const request = ocspRequest(
    { issuer, issuerPublicKey: key.publicKey, serial: 41n },
    { nonce: Buffer.alloc(32, 0x41) },
  );
  const response = issueOCSP(request.raw, {
    issuer,
    issuerPublicKey: key.publicKey,
    privateKey: key.privateKey,
    records: new Map([['41', { status: 'GOOD' }]]),
    thisUpdate: at - 30,
    clock: { read: () => ({ genTime: at - 30 }) },
    nextUpdate: at + 300,
  });
  const options = { request: request.raw, issuerPublicKey: key.publicKey, at, knowledgeTime: at };
  return { response, options };
}

test('OCSP admits only a complete successful status', () => {
  const { response, options } = fixture();
  const [, wrapper] = parseDER(response).children;

  const withStatus = (value) => seq(der(10, value), wrapper.raw);

  assert.equal(verifyOCSP(response, options).status, 'GOOD');
  assert.deepEqual(verifyOCSP(withStatus(Buffer.from([0, 0])), options), {
    status: 'INVALID',
    overall: 'INVALID',
    reason: 'OCSP_STATUS',
  });
  assert.deepEqual(verifyOCSP(withStatus(Buffer.from([0, 1])), options), {
    status: 'INVALID',
    overall: 'INVALID',
    reason: 'OCSP_STATUS',
  });
  assert.deepEqual(verifyOCSP(withStatus(Buffer.from([1])), options), {
    status: 'INVALID',
    overall: 'INVALID',
    reason: 'OCSP_STATUS',
  });
});

test('OCSP admits only a BIT STRING Basic signature', () => {
  const { response, options } = fixture();
  const [status, wrapper] = parseDER(response).children;
  const [responseType, basicOctets] = wrapper.children[0].children;
  const [tbs, algorithm, signature] = parseDER(basicOctets.value).children;
  const wrongTag = seq(
    status.raw,
    der(0xa0, seq(responseType.raw, octet(seq(tbs.raw, algorithm.raw, der(4, signature.value))))),
  );

  assert.equal(verifyOCSP(response, options).status, 'GOOD');
  assert.deepEqual(verifyOCSP(wrongTag, options), {
    status: 'INVALID',
    overall: 'INVALID',
    reason: 'OCSP_SIGNATURE',
  });
});

test('OCSP admits the signature of the issuer only, not of a delegated responder', () => {
  const issuer = name('Synthetic OCSP Issuer'),
    [key, delegate] = [generate('ml-dsa-87'), generate('ml-dsa-87')],
    at = 1_800_000_000,
    request = ocspRequest({ issuer, issuerPublicKey: key.publicKey, serial: 41n }).raw,
    response = issueOCSP(request, {
      issuer,
      issuerPublicKey: key.publicKey,
      privateKey: key.privateKey,
      records: new Map([['41', { status: 'GOOD' }]]),
      thisUpdate: at - 30,
      clock: { read: () => ({ genTime: at - 30 }) },
      nextUpdate: at + 300,
    }),
    options = { request, issuerPublicKey: key.publicKey, at, knowledgeTime: at };
  // A delegate certificate from the issuer with the id-kp-OCSPSigning extended key usage.
  const fields = parseDER(
    issueCertificate(
      {
        publicKey: delegate.publicKey,
        serial: 42,
        issuer,
        subject: name('Delegated responder'),
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
        notBefore: at - 100,
        notAfter: at + 1000,
      },
      key.privateKey,
    ),
  ).children[0].children.map((node) => node.raw);
  fields[7] = der(0xa3, seq(extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')))));
  const tbsCertificate = seq(...fields),
    certificate = certificateFromTBS(
      tbsCertificate,
      'ml-dsa-87',
      sign(tbsCertificate, key.privateKey),
    ),
    [status, wrapper] = parseDER(response).children,
    [responseType, payload] = wrapper.children[0].children,
    [responseData, algorithm] = parseDER(payload.value).children,
    signedBy = (signer) => {
      const keyBits = parseDER(spki(signer.publicKey)).children[1].value.subarray(1),
        responderID = der(0xa2, octet(createHash('sha1').update(keyBits).digest())),
        tbs = seq(responderID, ...responseData.children.slice(1).map((node) => node.raw)),
        signature = der(3, Buffer.concat([Buffer.alloc(1), sign(tbs, signer.privateKey)])),
        basic = seq(tbs, algorithm.raw, signature, der(0xa0, seq(certificate)));
      return seq(status.raw, der(0xa0, seq(responseType.raw, octet(basic))));
    };
  assert.equal(verifyOCSP(signedBy(key), options).status, 'GOOD');
  assert.deepEqual(verifyOCSP(signedBy(delegate), options), {
    status: 'INVALID',
    overall: 'INVALID',
    reason: 'OCSP_SIGNATURE',
  });
});

test('verifyCRL and verifyOCSP apply no classical signature deadline', () => {
  // One second after the default tier A deadline, 2026-12-02.
  const at = 1_796_169_601,
    { privateKey, publicKey } = classicalFixtureKey('ec'),
    issuer = name('Synthetic status issuer'),
    interval = { thisUpdate: at - 30, nextUpdate: at + 300 },
    request = ocspRequest({ issuer, issuerPublicKey: publicKey, serial: 41n }).raw,
    records = new Map([['41', { status: 'GOOD' }]]),
    ocsp = issueOCSP(request, {
      issuer,
      issuerPublicKey: publicKey,
      privateKey,
      records,
      ...interval,
      clock: { read: () => ({ genTime: interval.thisUpdate }) },
    }),
    crl = issueCRL({ issuer, privateKey, number: 1n, ...interval });
  assert.equal(verifyOCSP(ocsp, { request, issuerPublicKey: publicKey, at }).status, 'GOOD');
  assert.equal(verifyCRL(crl, { issuer, publicKey, serial: 41n, at }).status, 'GOOD');
});

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/ocsp-structural-admission.json', import.meta.url)),
);
test('OCSP structural raw corpus retains original synthetic bytes and decisions', () => {
  assert.equal(vectors.schemaVersion, 1);
  assert.equal(vectors.profile, 'ocsp-structural-admission');
  assert.deepEqual(
    vectors.cases.map((row) => row.id),
    [
      'valid-successful',
      'redundant-zero-status',
      'leading-zero-nonzero-status',
      'non-success-status',
      'octet-string-signature',
    ],
  );
  const publicKey = createPublicKey({
    key: Buffer.from(vectors.publicKeySPKI, 'base64'),
    type: 'spki',
    format: 'der',
  });
  const request = Buffer.from(vectors.request, 'base64');
  for (const row of vectors.cases) {
    const raw = Buffer.from(row.raw, 'base64');
    assert.equal(createHash('sha256').update(raw).digest('hex'), row.sha256);
    assert.deepEqual(
      verifyOCSP(raw, {
        request,
        issuerPublicKey: publicKey,
        ...vectors.query,
      }),
      row.expected,
      row.id,
    );
  }
});
