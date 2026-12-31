import test from 'node:test';
import assert from 'node:assert/strict';
import { generate, now } from './core.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import { issueIACA, issueMdocCertificate } from './mdoc-pki.mjs';
import { inspectIssuerSigned, issueMdoc, verifyIssuerSigned } from './mdoc.mjs';
import { publicJWK } from './jose.mjs';
import { name } from './pki.mjs';

// The ES256 issuerAuth of an ISO 18013 identity credential is tier A. A live ISO flow passes
// ISO-18013-IDENTITY and is evaluated without the deadline; the same credential verified as
// retained evidence has no exception and follows the tier A default.
const A = CLASSICAL_TIER_DEADLINES.A;

function identity() {
  const root = generate('ec', { classicalException: ISO_18013_IDENTITY });
  const anchor = issueIACA({
    publicKey: root.publicKey,
    privateKey: root.privateKey,
    subject: name('Identity root'),
    serial: 901,
    issuerAltName: 'https://example.test/issuer',
    crlURL: 'https://example.test/crl',
  });
  const issuer = generate('ec', { classicalException: ISO_18013_IDENTITY });
  const certificate = issueMdocCertificate({
    publicKey: issuer.publicKey,
    subject: name('Identity document signer'),
    serial: 902,
    issuerCertificate: anchor,
    issuerKey: root.privateKey,
    certificateProfile: 'ISO_MDOC',
  });
  const holder = generate('ec', { classicalException: ISO_18013_IDENTITY });
  const credential = issueMdoc({
    claims: { family_name: 'Example', age_over_18: true },
    holderJWK: publicJWK(holder.publicKey),
    certificate,
    privateKey: issuer.privateKey,
    docType: 'org.iso.18013.5.1.mDL',
    namespace: 'org.iso.18013.5.1',
  });
  return { credential, issuerKey: issuer.publicKey, certificate, docType: 'org.iso.18013.5.1.mDL' };
}

for (const [label, offset] of [
  ['after the tier A deadline', 3600],
  ['exactly at the tier A deadline', 0],
])
  test(`live ISO identity verification ${label} is exempt and reports tier A`, (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: (A + offset) * 1000 });
    const { credential, ...options } = identity();
    const live = verifyIssuerSigned(credential, {
      ...options,
      at: now(),
      classicalException: ISO_18013_IDENTITY,
    });
    assert.equal(live.classicalTier, 'A');
    assert.equal(live.classicalException, ISO_18013_IDENTITY);
    assert.equal(live.issuerAlgorithm, -7);
    // The same credential on the preservation path has no exception and no post-quantum cover.
    assert.throws(
      () => verifyIssuerSigned(credential, { ...options, at: now() }),
      (error) => error.code === 'MDOC_CLASSICAL_DEADLINE_NO_POE',
    );
  });

test('partial disclosure is chosen with a Boolean', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (A - 3600) * 1000 });
  const { credential, ...options } = identity();
  for (const read of [inspectIssuerSigned, verifyIssuerSigned]) {
    for (const allowPartial of [true, false, undefined])
      assert.equal(read(credential, { ...options, allowPartial }).issuerAlgorithm, -7);
    for (const allowPartial of [1, 0, null, 'true'])
      assert.throws(
        () => read(credential, { ...options, allowPartial }),
        (error) => error.code === 'MDOC_ALLOW_PARTIAL_OPTION' && error.overall === 'INVALID',
      );
  }
});

test('retained ISO identity verification before the tier A deadline needs no exception', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (A - 3600) * 1000 });
  const { credential, ...options } = identity();
  const retained = verifyIssuerSigned(credential, { ...options, at: now() });
  assert.equal(retained.classicalTier, 'A');
  assert.equal(retained.classicalException, undefined);
});
