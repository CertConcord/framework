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
import { sign as nativeSign } from 'node:crypto';
import * as c from './core.mjs';
import { dcbor } from './core.mjs';
import { decode, encode, embedded, get, unembed } from './cose.mjs';
import { issueMdoc, verifyIssuerSigned } from './mdoc.mjs';
import { publicJWK } from './jose.mjs';
import { signCMS } from './pki.mjs';
import { readControl } from './state.mjs';
import { SIGNER_NAMESPACE } from './signer-mdoc.mjs';
import { decodeJWS as decodeJOSE } from './jose.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { classicalFixtureKey, CLASSICAL_VERIFICATION_FIXTURE } from './classical-fixtures.mjs';

const outcomeOf = (action) => {
  try {
    action();
    return { overall: 'VALID' };
  } catch (error) {
    return verificationOutcome(error);
  }
};
const issuerAlgorithm = (credential) => decode(get(decode(credential), 'issuerAuth')[0]).get(1);
const statusHeader = (bundle) =>
  decodeJOSE(
    bundle.objects.find((object) => object.type === 'CredentialStatusList').payload.toString('utf8'),
  ).header;

test('the default native signer mdoc flow issues and verifies the selected v3 suite', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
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

test('v3 issuance refuses classical holder keys, DEVICE_KEY profiles and ISO certificate profiles', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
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

test('personal mdoc metadata omits batch issuance', () => {
  const metadata = PersonalMdocCA.prototype.metadata.call({
    issuer: 'https://issuer.example.invalid', mdocProofAlgorithms: ['ML-DSA-65'],
  });
  assert.equal(Object.hasOwn(metadata, 'batch_credential_issuance'), false);
});
