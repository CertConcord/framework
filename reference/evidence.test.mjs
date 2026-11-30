import test from 'node:test';
import assert from 'node:assert/strict';
import { runDemo } from './demo.mjs';
import { createSignaturePackage, verifySignaturePackage } from './evidence.mjs';
import { decodeCBOR, random } from './core.mjs';
test('PAR/PKCE VCI HTTP -> Annex C activation -> package without a retained presentation body', async () => {
  const { bundle, verification } = await runDemo({
    presentationTransport: 'annex-c',
    grantType: 'authorization-code',
    activationMode: 'HUMAN_MDOC',
  });
  // HUMAN_MDOC presentation bodies are not retained in draft 03 packages yet.
  assert.equal(bundle.objects.some((o) => o.type === 'ActivationEvidence'), false);
  assert.equal(verification.overall, 'INDETERMINATE');
  assert.equal(verification.reason, 'ECP_MISSING_OBJECT');
  assert.deepEqual(verification.dimensions.authorization, {
    overall: 'INDETERMINATE',
    reason: 'ECP_MISSING_OBJECT',
  });
});
test('RA -> native-holder contract -> VCI HTTP -> WebAuthn permit -> CMS -> semantic ECP', async () => {
  const { bundle, trust, verification } = await runDemo();
  assert.equal(verification.overall, 'VALID_UNDER_POLICY');
  assert.equal(verification.activation, 'EVIDENCE_VERIFIED');
  assert.equal(verification.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
  const data = Object.fromEntries(bundle.objects.map((o) => [o.type, o.payload])),
    sim = decodeCBOR(data.SIM);
  sim.documents[0].digest = random(64);
  const forged = createSignaturePackage({
    document: data.Document,
    certificate: data.Certificate,
    sim,
    policy: decodeCBOR(data.SignaturePolicy),
    permit: data.OperationPermit,
    receipt: data.ExecutionReceipt,
    status: data.CertificateStatus,
    cms: data.CMS,
    registrationAuthorization: data.RegistrationAuthorization,
    activationEvidence: data.ActivationEvidence,
  });
  assert.throws(() => verifySignaturePackage(forged, trust), /SIGNED_BINDING/);
  assert.throws(
    () => verifySignaturePackage(bundle, { ...trust, trustDomainID: random() }),
    /POLICY_AUTHORITY/,
  );
  assert.throws(
    () =>
      verifySignaturePackage(bundle, {
        ...trust,
        knowledgeTime: Math.floor(Date.now() / 1000) + 3600,
      }),
    /STALE/,
  );
  assert.throws(
    () => verifySignaturePackage({ ...bundle, objects: bundle.objects.slice(1) }, trust),
    /MISSING/,
  );
});
