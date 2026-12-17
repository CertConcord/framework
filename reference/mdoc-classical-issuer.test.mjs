import test from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { bindClassicalException, generate, now } from './core.mjs';
import { ISO_18013_IDENTITY, OPENID_TRANSPORT } from './classical-exceptions.mjs';
import { issueIACA, issueMdocCertificate } from './mdoc-pki.mjs';
import { issueMdoc, verifyIssuerSigned } from './mdoc.mjs';
import { issueClassicalIdentityIssuerSigned } from './mdoc-classical-issuer.mjs';
import { publicJWK } from './jose.mjs';
import { name } from './pki.mjs';
import { SIGNING_DOCTYPE } from './vendor/mdoc-signing/base.mjs';

function context(certificateProfile = 'ISO_MDOC', issuerException = ISO_18013_IDENTITY) {
  const root = generate('ec', { classicalException: ISO_18013_IDENTITY });
  const anchor = issueIACA({ publicKey: root.publicKey, privateKey: root.privateKey,
    subject: name('Identity root'), serial: 801,
    issuerAltName: 'https://example.test/issuer', crlURL: 'https://example.test/crl' });
  const issuer = generate('ec', { classicalException: issuerException });
  const certificate = issueMdocCertificate({ publicKey: issuer.publicKey,
    subject: name('Identity document signer'), serial: 802,
    issuerCertificate: anchor, issuerKey: root.privateKey, certificateProfile });
  const holder = generate('ec', { classicalException: ISO_18013_IDENTITY });
  return { issuer, holder, certificate };
}
function input({ issuer, holder, certificate }) {
  return { claims: { family_name: 'Example', given_name: 'Alice', age_over_18: true },
    holderJWK: publicJWK(holder.publicKey), certificate, privateKey: issuer.privateKey,
    docType: 'org.iso.18013.5.1.mDL', namespace: 'org.iso.18013.5.1' };
}
const code = (action, expected) => assert.throws(action, error => error.code === expected);
const directInput = actors => {
  const signed = now();
  return { namespaces: { 'org.iso.18013.5.1': { family_name: 'Example' } },
    holderJWK: publicJWK(actors.holder.publicKey), certificate: actors.certificate,
    privateKey: actors.issuer.privateKey, docType: 'org.iso.18013.5.1.mDL',
    signed, validFrom: signed, validUntil: signed + 3600,
    certificateProfile: 'ISO_MDOC', classicalException: ISO_18013_IDENTITY };
};

test('bounded ISO identity issuance survives the component relock', () => {
  const actors = context();
  const credential = issueMdoc(input(actors));
  // The issuer checks its own new credential: a live ISO 18013 use.
  const facts = verifyIssuerSigned(credential, { issuerKey: actors.issuer.publicKey,
    certificate: actors.certificate, docType: 'org.iso.18013.5.1.mDL', at: now(),
    classicalException: ISO_18013_IDENTITY });
  assert.equal(facts.issuerAlgorithm, -7);
  assert.equal(facts.holderPublicKey.asymmetricKeyType, 'ec');
});

test('bounded PID identity issuance retains its distinct certificate profile', () => {
  const actors = context('EUDI_PID_ARF_1_4');
  const credential = issueMdoc({ ...input(actors),
    claims: { family_name: 'Example', given_name: 'Alice', age_over_18: true },
    docType: 'eu.europa.ec.eudi.pid.1', namespace: 'eu.europa.ec.eudi.pid.1',
    certificateProfile: 'EUDI_PID_ARF_1_4' });
  const facts = verifyIssuerSigned(credential, { issuerKey: actors.issuer.publicKey,
    certificate: actors.certificate, docType: 'eu.europa.ec.eudi.pid.1',
    certificateProfile: 'EUDI_PID_ARF_1_4', at: now(), classicalException: ISO_18013_IDENTITY });
  assert.equal(facts.issuerAlgorithm, -7);
});

test('classical identity issuance requires the named exception', () => {
  const actors = context();
  const wrong = generate('ec', { classicalException: OPENID_TRANSPORT });
  code(() => issueMdoc({ ...input(actors), privateKey: wrong.privateKey }),
    'CLASSICAL_OUTPUT_UNSUPPORTED');
});

test('direct classical identity helper checks the original key binding and date range', () => {
  const iso = context();
  const credential = issueClassicalIdentityIssuerSigned(directInput(iso));
  const facts = verifyIssuerSigned(credential, { issuerKey: iso.issuer.publicKey,
    certificate: iso.certificate, docType: 'org.iso.18013.5.1.mDL', at: now(),
    classicalException: ISO_18013_IDENTITY });
  assert.equal(facts.issuerAlgorithm, -7);
  const copiedKey = createPrivateKey({
    key: iso.issuer.privateKey.export({ format: 'der', type: 'pkcs8' }),
    format: 'der', type: 'pkcs8',
  });
  const wrong = { ...iso, issuer: { ...iso.issuer,
    privateKey: bindClassicalException(copiedKey, OPENID_TRANSPORT) } };
  const certificateKey = new X509Certificate(wrong.certificate).publicKey;
  assert.deepEqual(certificateKey.export({ format: 'der', type: 'spki' }),
    wrong.issuer.publicKey.export({ format: 'der', type: 'spki' }));
  code(() => issueClassicalIdentityIssuerSigned(directInput(wrong)),
    'CLASSICAL_OUTPUT_UNSUPPORTED');
  code(() => issueClassicalIdentityIssuerSigned({ ...directInput(iso),
    validUntil: Number.MAX_SAFE_INTEGER }), 'MDOC_VALIDITY');
});

test('classical identity issuance refuses non ISO and signing profiles', () => {
  const actors = context();
  code(() => issueMdoc({ ...input(actors), certificateProfile: 'EUDI_PID_ARF_1_4' }),
    'MDOC_CERTIFICATE_EKU');
  code(() => issueMdoc({ ...input(actors), docType: SIGNING_DOCTYPE,
    namespace: SIGNING_DOCTYPE }), 'MDOC_IDENTITY_PROFILE');
});

test('classical identity issuance binds the selected key and holder role', () => {
  const actors = context();
  const other = generate('ec', { classicalException: ISO_18013_IDENTITY });
  code(() => issueMdoc({ ...input(actors), privateKey: other.privateKey }),
    'MDOC_ISSUER_KEY');
  const pqHolder = generate('ml-dsa-65');
  code(() => issueMdoc({ ...input(actors), holderJWK: publicJWK(pqHolder.publicKey) }),
    'MDOC_LEGACY_AUTHENTICATION_REQUIRED');
});
