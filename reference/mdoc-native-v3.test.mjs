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
// Reissue a complete native credential under the fixture's real issuer, seal and log
// keys, so only the selected change differs. `resign` may alter the MSO before signing.
function reissue(r, { holderJWK, resign } = {}) {
  const trust = {
    ...r.credentialTrust,
    seal: r.seal,
    statusToken: r.issuer.status.token(),
    knowledgeTime: c.now(),
  };
  const original = readControl(r.seal, 'MdocCredentialSeal', trust.sealCertificate);
  const claims = verifyIssuerSigned(r.credential, {
    issuerKey: trust.issuerPublicKey,
    certificate: trust.issuerCertificate,
    docType: trust.docType,
    allowPartial: false,
  }).claims.get(SIGNER_NAMESPACE);
  let credential = issueMdoc({
    claims: Object.fromEntries(claims),
    holderJWK: holderJWK ?? publicJWK(c.publicFromDER(r.binding.holderSPKI)),
    certificate: r.issuer.certificate,
    privateKey: r.issuer.privateKey,
    docType: r.issuer.mdocDocType,
    namespace: SIGNER_NAMESPACE,
    certificateProfile: r.issuer.certificateProfile,
    validUntil: original.expiresAt,
  });
  if (resign) {
    const issuerSigned = decode(credential), auth = issuerSigned.get('issuerAuth');
    const mso = unembed(decode(auth[2]));
    resign(mso);
    auth[2] = encode(embedded(mso));
    const tbs = encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]);
    auth[3] = r.issuer.privateKey.asymmetricKeyType === 'ec'
      ? nativeSign('sha256', tbs, { key: r.issuer.privateKey, dsaEncoding: 'ieee-p1363' })
      : nativeSign(null, tbs, r.issuer.privateKey);
    credential = encode(issuerSigned);
  }
  const issuerAuth = encode(get(decode(credential), 'issuerAuth'));
  const credentialID = c.H('MdocIssuerAuth', issuerAuth);
  const logProof = r.issuer.credentialLog.append({
    schemaVersion: 1,
    trustDomainID: claims.get('trust_domain_id'),
    credentialID,
    raAuthorizationHash: claims.get('ra_authorization_hash'),
    documentKeyID: claims.get('signing_key_id'),
    policyHash: claims.get('policy_hash'),
  });
  const seal = signCMS(
    {
      certificate: r.issuer.sealCertificate,
      content: c.D('MdocCredentialSeal', {
        ...original,
        credentialID,
        issuerAuthHash: c.sha512(issuerAuth),
        logProof,
      }),
    },
    r.issuer.sealKey,
  );
  return { credential, trust: { ...trust, seal } };
}

test('signer mdoc: an established INVALID outranks the unselected v2 profile', async (t) => {
  // A fixed clock before the classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE,
    nativeMdocSuite: 'legacy-v2',
    activationMode: 'HUMAN_WEBAUTHN',
    onComplete: (r) => {
      const { allowLegacyClassical, legacyProfileID, ...unselected } = r.credentialTrust;
      assert.equal(allowLegacyClassical, true);
      const current = { ...unselected, seal: r.seal, statusToken: r.issuer.status.token(),
        knowledgeTime: c.now() };
      // Clean v2 credential without the selection: the profile is the only failure.
      assert.deepEqual(outcomeOf(() => verifyPersonalMdoc(r.credential, current)), {
        overall: 'UNSUPPORTED',
        reason: 'MDOC_PROFILE_UNSUPPORTED',
      });
      // (a) A tampered valueDigest re-signed by the issuer is INVALID first.
      const tampered = reissue(r, {
        resign: (mso) => mso.get('valueDigests').get(SIGNER_NAMESPACE).set(0, Buffer.alloc(32, 9)),
      });
      const { allowLegacyClassical: _a, legacyProfileID: _b, ...tamperedTrust } = tampered.trust;
      assert.deepEqual(outcomeOf(() => verifyPersonalMdoc(tampered.credential, tamperedTrust)), {
        overall: 'INVALID',
        reason: 'MDOC_DIGEST',
      });
      // (b) A wrong-role or revoked issuer authority is INVALID first.
      for (const reason of ['AUTHORITY_ROLE', 'AUTHORITY_REVOKED'])
        assert.deepEqual(
          outcomeOf(() =>
            verifyPersonalMdoc(r.credential, {
              ...current,
              authorityResolver: (query) =>
                query.role === 'ISSUER'
                  ? { overall: 'INVALID', reason }
                  : current.authorityResolver(query),
            }),
          ),
          { overall: 'INVALID', reason },
          reason,
        );
      // Inherited selection fields select nothing.
      const inherited = Object.assign(
        Object.create({ allowLegacyClassical: true, legacyProfileID }),
        current,
      );
      assert.deepEqual(outcomeOf(() => verifyPersonalMdoc(r.credential, inherited)), {
        overall: 'UNSUPPORTED',
        reason: 'MDOC_PROFILE_UNSUPPORTED',
      });
      assert.equal(
        verifyPersonalMdoc(r.credential, { ...current, allowLegacyClassical, legacyProfileID })
          .mdocProfile,
        legacyProfileID,
      );
    },
  });
});

test('signer mdoc: a v3 issuer with a classical holder key is INVALID', async () => {
  await runFoundationDemo({
    activationMode: 'HUMAN_WEBAUTHN',
    onComplete: (r) => {
      const classical = reissue(r, { holderJWK: publicJWK(classicalFixtureKey('ec').publicKey) });
      for (const allowLegacyClassical of [false, true])
        assert.deepEqual(
          outcomeOf(() =>
            verifyPersonalMdoc(classical.credential, { ...classical.trust, allowLegacyClassical }),
          ),
          { overall: 'INVALID', reason: 'MDOC_PQC_AUTHENTICATION_REQUIRED' },
        );
    },
  });
});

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

test('historical v2 native mdoc is reachable only with explicit Boolean allowLegacyClassical', async (t) => {
  // A fixed clock before the classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  let complete;
  const { bundle, trust, verification } = await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE,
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

test('an explicitly selected v2 result is labelled legacy and never satisfies the v3 policy', async (t) => {
  // A fixed clock before the classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const { bundle, trust, verification } = await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE, nativeMdocSuite: 'legacy-v2' });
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
    runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE, nativeMdocSuite: 'legacy-v2', requirePostQuantumDocument: true }),
    { code: 'MDOC_ECP_ASSURANCE' },
  );
  const device = await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE, documentKeyMode: 'DEVICE_KEY' });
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
