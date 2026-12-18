import test from 'node:test';
import assert from 'node:assert/strict';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { random } from './core.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { frozenLegacyCase } from './mdoc-legacy-composed-fixtures.mjs';
for (const identityTransport of ['openid4vp', 'annex-c'])
  test(
    identityTransport +
      ': government mDL -> RA -> CA personal mdoc -> ML-DSA document, no personal X.509 certificate',
    async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
      const { bundle, trust, verification } = await runFoundationDemo({
        identityTransport,
        identityType: 'mdl',
      });
      assert.equal(verification.overall, 'VALID_UNDER_POLICY');
      assert.equal(verification.signerCredential, 'MDOC');
      assert.equal(
        bundle.objects.some((o) => o.type === 'Certificate'),
        false,
      );
      assert.throws(
        () => verifyMdocSignaturePackage(bundle, { ...trust, trustDomainID: random() }),
        /PURPOSE/,
      );
      assert.throws(
        () =>
          verifyMdocSignaturePackage(bundle, {
            ...trust,
            knowledgeTime: Math.floor(Date.now() / 1000) + 3600,
          }),
        /STALE|EXPIRED|TIME/,
      );
      const objects = bundle.objects.map((o) =>
        o.type === 'Document' ? { ...o, payload: Buffer.from('changed document') } : o,
      );
      assert.throws(() => verifyMdocSignaturePackage({ ...bundle, objects }, trust), /HASH/);
    },
  );
// The saved packages are judged at their capture time, after the tier A deadline of their ES256
// signatures, with no post-quantum time evidence before it: the current verdict is expected,
// the verdict published before the tier deadlines is historicalExpected (S2).
const noPoE = (expected) => (error) =>
  error.code === expected.reason && error.overall === expected.overall;
test('a retained direct mDL and signer package verifies without new v2 issuance', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const { bundle, trust, expected, historicalExpected } = frozenLegacyCase('direct-mdl');
  assert.throws(() => verifyMdocSignaturePackage(bundle, trust), noPoE(expected));
  assert.equal(historicalExpected.overall, 'VALID_UNDER_POLICY');
  assert.equal(trust.docType, 'org.iso.18013.5.1.mDL');
  assert.throws(
    () => verifyMdocSignaturePackage(bundle, { ...trust, docType: 'org.certconcord.signer.1' }),
    { code: 'MDOC_DOCTYPE' },
  );
});

test('DeviceKey and independent ML-DSA profiles preserve distinct key and algorithm semantics', async () => {
  const { documentKeyMode, DEVICE_SIGN_PROFILE } = await import('./signer-mdoc.mjs');
  const { generate } = await import('./core.mjs');
  const key = classicalFixtureKey('ec'),
    other = classicalFixtureKey('ec'),
    pq = generate();
  assert.equal(documentKeyMode(DEVICE_SIGN_PROFILE, key.publicKey, key.publicKey), 'DEVICE_KEY');
  assert.throws(
    () => documentKeyMode(DEVICE_SIGN_PROFILE, other.publicKey, key.publicKey),
    /DEVICE_KEY_BINDING/,
  );
  assert.throws(
    () => documentKeyMode('CERTCONCORD-PERSON-SIGN-v1', key.publicKey, key.publicKey),
    /INDEPENDENT_PQ/,
  );
  assert.throws(
    () => documentKeyMode(DEVICE_SIGN_PROFILE, pq.publicKey, key.publicKey),
    /DEVICE_KEY_BINDING/,
  );
  assert.throws(
    () => documentKeyMode('ordinary-mDL', key.publicKey, key.publicKey),
    /INDEPENDENT_PQ/,
  );
});
for (const issuerModel of ['delegated', 'direct'])
  test(
    issuerModel +
      ': a retained DeviceKey signing mdoc has a distinct ES256 document signature',
    (t) => {
      t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
      const { bundle, trust, expected, historicalExpected } = frozenLegacyCase(issuerModel + '-device');
      assert.throws(() => verifyMdocSignaturePackage(bundle, trust), noPoE(expected));
      assert.equal(historicalExpected.documentAlgorithm, 'ES256');
      assert.equal(historicalExpected.documentAlgorithmAssurance, 'CLASSICAL');
      assert.equal(historicalExpected.holderKeyAssurance, 'UNATTESTED');
      assert.equal(historicalExpected.custody, 'SYNTHETIC_SOFTWARE');
    },
  );
test('retained hardware admission remains bound through the signed package', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  for (const documentKeyMode of ['DEVICE_KEY', 'INDEPENDENT_PQ']) {
    const { bundle, trust, expected, historicalExpected } = frozenLegacyCase(
      documentKeyMode === 'DEVICE_KEY' ? 'hardware-device' : 'hardware-independent');
    assert.throws(() => verifyMdocSignaturePackage(bundle, trust), noPoE(expected));
    assert.equal(historicalExpected.holderKeyAssurance, 'HARDWARE_KEY_VERIFIED');
    assert.equal(
      historicalExpected.documentKeyAssurance,
      documentKeyMode === 'DEVICE_KEY' ? 'KAL2' : 'KAL1',
    );
    assert.equal(historicalExpected.custody, 'SYNTHETIC_ATTESTATION_FIXTURE');
    assert.throws(
      () =>
        verifyMdocSignaturePackage(bundle, {
          ...trust,
          expectedPolicy: {
            ...trust.expectedPolicy,
            requirePostQuantumDocument: true,
            changedPolicy: true,
          },
        }),
      /POLICY/,
    );
  }
});
