import test from 'node:test';
import assert from 'node:assert/strict';
import { runFoundationDemo } from './foundation-demo.mjs';
import {
  verifyMdocSignaturePackage,
  verifyPersonalMdoc,
  PersonalMdocCA,
  MDOC_SUITE_V3,
} from './signer-mdoc.mjs';
import { createVerifier } from './sdk/index.mjs';
import { dcbor } from './core.mjs';
import { decode, get } from './cose.mjs';
import { decodeJWS as decodeJOSE } from './jose.mjs';
import { verificationOutcome } from './verification-result.mjs';

const issuerAlgorithm = (credential) => decode(get(decode(credential), 'issuerAuth')[0]).get(1);
const statusHeader = (bundle) =>
  decodeJOSE(
    bundle.objects.find((object) => object.type === 'CredentialStatusList').payload.toString('utf8'),
  ).header;

test('the default native signer mdoc flow issues and verifies the selected v3 suite', async () => {
  let complete, signer;
  const { bundle, trust, verification } = await runFoundationDemo({
    onComplete: (value) => {
      complete = value;
      signer = verifyPersonalMdoc(value.credential, {
        ...value.credentialTrust,
        seal: value.seal,
        statusToken: value.issuer.status.token(),
        knowledgeTime: Math.floor(Date.now() / 1000),
      });
    },
  });
  assert.equal(verification.overall, 'VALID_UNDER_POLICY');
  assert.equal(verification.mdocProfile, MDOC_SUITE_V3);
  assert.equal(verification.mdocProfileClass, 'SELECTED_V3');
  assert.equal(verification.satisfiesSelectedPolicy, true);
  assert.equal(verification.legacyClassical, false);
  assert.equal(verification.credentialAlgorithmAssurance, 'POST_QUANTUM');
  assert.equal(verification.documentKeyMode, 'INDEPENDENT_PQ');
  // The v3 holder key is a software key; no hardware custody is claimed.
  assert.equal(verification.holderKeyCustody, 'SOFTWARE');
  assert.equal(verification.holderKeyAssurance, 'UNATTESTED');
  assert.equal(trust.expectedPolicy.requirePostQuantumDocument, true);
  assert.equal(Object.hasOwn(trust, 'allowLegacyClassical'), false);
  // ML-DSA-65 issuerAuth, holder key and status JWS.
  assert.equal(issuerAlgorithm(complete.credential), -49);
  assert.equal(statusHeader(bundle).alg, 'ML-DSA-65');
  assert.equal(signer.mdocProfile, MDOC_SUITE_V3);
  assert.equal(signer.holderPublicKey.asymmetricKeyType, 'ml-dsa-65');
  assert.equal(signer.statusAssessment.algorithm, 'ML-DSA-65');
  assert(['ml-dsa-65', 'ml-dsa-87'].includes(signer.publicKey.asymmetricKeyType));
  const sdk = createVerifier({ format: 'MDOC', trust }).verify(dcbor(bundle));
  assert.equal(sdk.overall, 'VALID');
  assert.equal(sdk.mdocProfile, MDOC_SUITE_V3);
});

test('historical v2 native mdoc is reachable only with explicit Boolean allowLegacyClassical', async () => {
  let complete;
  const { bundle, trust, verification } = await runFoundationDemo({
    nativeMdocSuite: 'legacy-v2',
    onComplete: (value) => {
      complete = value;
    },
  });
  assert.equal(verification.overall, 'VALID_UNDER_POLICY');
  assert.equal(trust.allowLegacyClassical, true);
  assert.equal(issuerAlgorithm(complete.credential), -7);
  assert.equal(statusHeader(bundle).alg, 'ES256');
  for (const allowLegacyClassical of [undefined, false, 'true', 1]) {
    const selected = { ...trust };
    if (allowLegacyClassical === undefined) delete selected.allowLegacyClassical;
    else selected.allowLegacyClassical = allowLegacyClassical;
    let thrown;
    try {
      verifyMdocSignaturePackage(bundle, selected);
    } catch (error) {
      thrown = error;
    }
    assert.deepEqual(verificationOutcome(thrown), {
      overall: 'UNSUPPORTED',
      reason: 'MDOC_PROFILE_UNSUPPORTED',
    });
    const sdk = createVerifier({ format: 'MDOC', trust: selected }).verify(dcbor(bundle));
    assert.equal(sdk.overall, 'UNSUPPORTED', String(allowLegacyClassical));
    assert.equal(sdk.reason, 'MDOC_PROFILE_UNSUPPORTED');
  }
  // Issuance with a classical issuer also needs the explicit selection.
  assert.throws(
    () =>
      new PersonalMdocCA({
        ...complete.issuer,
        certificate: complete.issuer.certificate,
        privateKey: complete.issuer.privateKey,
        allowLegacyClassical: undefined,
      }),
    { code: 'MDOC_PROFILE_UNSUPPORTED' },
  );
});

test('an explicitly selected v2 result is labelled legacy and never satisfies the v3 policy', async () => {
  const { bundle, trust, verification } = await runFoundationDemo({ nativeMdocSuite: 'legacy-v2' });
  assert.equal(verification.mdocProfile, 'MDOC-SIGNING-PERSON-PQ-v2');
  assert.equal(verification.mdocProfileClass, 'LEGACY_CLASSICAL');
  assert.equal(verification.legacyClassical, true);
  assert.equal(verification.satisfiesSelectedPolicy, false);
  assert.equal(verification.credentialAlgorithmAssurance, 'CLASSICAL');
  assert.equal(verification.holderKeyCustody, 'NOT_ASSESSED');
  // Its document key is ML-DSA, but its issuer and holder paths are classical.
  assert.equal(verification.documentAlgorithmAssurance, 'POST_QUANTUM');
  assert.equal(trust.expectedPolicy.requirePostQuantumDocument, false);
  assert.equal(createVerifier({ format: 'MDOC', trust }).verify(dcbor(bundle)).overall, 'VALID');
  // A policy signed with requirePostQuantumDocument is not satisfied by v2, even
  // though its document key is ML-DSA and the legacy selection is explicit.
  await assert.rejects(
    runFoundationDemo({ nativeMdocSuite: 'legacy-v2', requirePostQuantumDocument: true }),
    { code: 'MDOC_ECP_ASSURANCE' },
  );
  const device = await runFoundationDemo({ documentKeyMode: 'DEVICE_KEY' });
  assert.equal(device.verification.mdocProfile, 'MDOC-SIGNING-PERSON-DEVICE-v2');
  assert.equal(device.verification.satisfiesSelectedPolicy, false);
});

test('v3 issuance refuses classical holder keys, DEVICE_KEY profiles and ISO certificate profiles', async () => {
  let complete;
  await runFoundationDemo({
    onComplete: (value) => {
      complete = value;
    },
  });
  const issuer = complete.issuer;
  const options = {
    issuer: issuer.issuer,
    statusURI: issuer.status.uri,
    journal: issuer.journal,
    privateKey: issuer.privateKey,
    certificate: issuer.certificate,
    clients: issuer.clients,
    bindings: issuer.bindings,
    raCertificate: issuer.raCertificate,
    sealCertificate: issuer.sealCertificate,
    sealKey: issuer.sealKey,
    credentialLog: issuer.credentialLog,
    credentialLogTrust: issuer.credentialLogTrust,
    issuanceScope: issuer.issuanceScope,
    authorityResolver: issuer.authorityResolver,
  };
  const v3 = new PersonalMdocCA(options);
  assert.deepEqual(v3.metadata().credential_configurations_supported.certconcord_mdoc
    .proof_types_supported.jwt.proof_signing_alg_values_supported, ['ML-DSA-65']);
  assert.throws(
    () => new PersonalMdocCA({ ...options, allowedProfiles: ['CERTCONCORD-PERSON-DEVICE-SIGN-v1'] }),
    { code: 'PERSONAL_MDOC_SUITE' },
  );
  assert.throws(() => new PersonalMdocCA({ ...options, certificateProfile: 'ISO_MDOC' }), {
    code: 'PERSONAL_MDOC_SUITE',
  });
});
