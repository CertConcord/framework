import { KeyObject } from 'node:crypto';
import { decode } from './cose.mjs';
import {
  requireThat,
  unb64u,
  b64u,
  sha256,
  equal,
  verify,
  spki,
  H,
  D,
  now,
  keyID,
} from './core.mjs';
import { issuePermit, readControl } from './state.mjs';
import { requireAuthority } from './authority-history.mjs';
import { classicalKeyTier } from './classical-deadline.mjs';
import { attestationPathReason } from './key-attestation.mjs';
import { establishmentKeys } from './pki.mjs';
import {
  cosePublicKey,
  clientData,
  authenticatorData,
  authenticatorExtensions,
  isSupportedKey,
  readRegistration,
  requirePackedCertificate,
  unsupportedCredential,
} from './webauthn-registration.mjs';
export { cosePublicKey, clientData, authenticatorData };
/**
 * Verifies a registration. `attestationVerified` is true only when the attestation statement, its
 * certificate, the path to one of `attestationRoots` and a current GOOD status of every
 * certificate below the root have been checked. What is wrong or revoked is refused. When an input
 * is missing the registration is returned with `attestationVerified` false and `attestationReason`.
 * `attestationStatus(certificate, { at, issuer })` is the trusted status adapter of the server.
 */
export function verifyRegistration(
  response,
  {
    challenge,
    origin,
    rpID,
    uv = true,
    attestationRoots = [],
    attestationStatus,
    at = now(),
    pubKeyCredParams,
  },
) {
  const pathReason = ({ chain, certificate, registration }) => {
    if (!chain) return undefined;
    requirePackedCertificate(certificate, registration.aaguid);
    return attestationPathReason(chain, { roots: attestationRoots, status: attestationStatus }, at);
  };
  const read = readRegistration(
      response,
      { challenge, origin, rpID, uv, pubKeyCredParams },
      pathReason,
    ),
    { registration, chain } = read;
  if (!chain) return registration;
  const attestationReason = pathReason(read);
  return { ...registration, attestationVerified: attestationReason === null, attestationReason };
}
/** The exact bytes committed by H("WebAuthnAssertion", ...) and retained as activation evidence. */
export function webauthnAssertionBody(response, credentialID) {
  return {
    credentialID: Buffer.from(credentialID),
    clientDataJSON: unb64u(response.response.clientDataJSON),
    authenticatorData: unb64u(response.response.authenticatorData),
    signature: unb64u(response.response.signature),
  };
}
/**
 * Verify retained assertion bytes against a credential key. It reads no server state,
 * so it applies no signature-counter rule; the stateful wrapper below applies that rule. A key
 * whose signature algorithm is not supported gives UNSUPPORTED after the other checks.
 */
export function verifyAssertionBytes(
  { credentialID, clientDataJSON, authenticatorData: auth, signature },
  { publicKey, backupEligible },
  { challenge, origin, rpID, uv = true },
) {
  clientData(clientDataJSON, { type: 'webauthn.get', challenge, origin });
  const data = authenticatorData(auth, { rpID, uv });
  requireThat(
    !(data.flags & 64) && (data.flags & 128 || auth.length === 37),
    'ASSERTION_AUTH_DATA',
  );
  if (data.flags & 128) authenticatorExtensions(decode(auth.subarray(37)));
  requireThat(
    publicKey instanceof KeyObject && ['public', 'private'].includes(publicKey.type),
    'NOT_SIGNING_KEY',
  );
  requireThat(signature instanceof Uint8Array && signature.length > 0, 'ASSERTION_SIGNATURE');
  const supported = isSupportedKey(publicKey);
  requireThat(
    // A key that cannot sign is wrong, not unsupported: verify() refuses it.
    !(supported || establishmentKeys.test(publicKey.asymmetricKeyType)) ||
      verify(Buffer.concat([auth, sha256(clientDataJSON)]), signature, publicKey),
    'ASSERTION_SIGNATURE',
  );
  requireThat(data.backupEligible === backupEligible, 'BACKUP_ELIGIBILITY_CHANGED');
  if (!supported) throw unsupportedCredential();
  // WebAuthn authentication is a named live use: no classical deadline applies, and the
  // result reports the tier of a classical credential key.
  const tier = classicalKeyTier(publicKey);
  return {
    ...data,
    ...(tier === undefined ? {} : { classicalTier: tier }),
    assertionHash: H('WebAuthnAssertion', {
      credentialID,
      clientDataJSON,
      authenticatorData: auth,
      signature,
    }),
  };
}
/**
 * Retained activation body for one assertion, or for a batch when its manifest is given.
 * The credential carries the registered public key and backup eligibility the verifier uses.
 */
export function webauthnActivationEvidence({ assertion, registration, manifest }) {
  return {
    schemaVersion: 1,
    kind: manifest ? 'WEBAUTHN_BATCH_ASSERTION' : 'WEBAUTHN_ASSERTION',
    ...(manifest ? { manifest: { schemaVersion: 1, contexts: manifest.contexts } } : {}),
    assertion: webauthnAssertionBody(assertion, registration.credentialID),
    credential: {
      publicKeyDER: spki(registration.publicKey),
      backupEligible: registration.backupEligible,
    },
  };
}
/**
 * The OperationPermit commitment to a WebAuthn activation body. It binds the assertion and
 * the credential the verifier uses for it, so another public key that verifies the same
 * assertion does not satisfy the permit. A batch commitment also binds the batch hash.
 */
export function webauthnActivationCommitment({ assertionHash, credential, batchHash }) {
  const credentialHash = H('WebAuthnActivationCredential', {
    publicKeyDER: credential.publicKeyDER,
    backupEligible: credential.backupEligible,
  });
  return batchHash
    ? H('BatchActivationEvidence', { batchHash, assertionHash, credentialHash })
    : H('WebAuthnActivationEvidence', { assertionHash, credentialHash });
}
export function verifyAssertion(
  response,
  registration,
  { challenge, origin = registration.origin, rpID = registration.rpID, uv = true },
) {
  requireThat(
    response.type === 'public-key' &&
      response.id === response.rawId &&
      equal(unb64u(response.rawId), registration.credentialID),
    'CREDENTIAL_BINDING',
  );
  const proof = verifyAssertionBytes(
    webauthnAssertionBody(response, registration.credentialID),
    registration,
    { challenge, origin, rpID, uv },
  );
  if (proof.counter !== 0 || registration.counter !== 0)
    requireThat(proof.counter > registration.counter, 'SIGN_COUNT_ROLLBACK');
  return proof;
}
export function authorizeHumanActivation({
  activation,
  assertion,
  registration,
  policy,
  sim,
  orp,
  orpCertificate,
  authorityResolver,
  journal,
  permitCertificate,
  permitKey,
  capability,
  capabilityRegistry,
}) {
  requireThat(
    activation.expiresAt > now() &&
      activation.issuedAt <= now() &&
      activation.expiresAt - activation.issuedAt <= policy.maxActivationLifetime,
    'ACTIVATION_TIME',
  );
  requireThat(
    equal(activation.simHash, H('SIM', sim)) &&
      equal(activation.policyHash, H('SignaturePolicy', policy)) &&
      equal(sim.policyHash, activation.policyHash),
    'AUTHORIZATION_POLICY_BINDING',
  );
  for (const field of [
    'trustDomainID',
    'transactionID',
    'keyID',
    'certificateID',
    'certificateRepresentationHash',
    'policyHash',
  ])
    requireThat(equal(activation[field], sim[field]), 'SIM_ACTIVATION_BINDING');
  requireThat(
    sim.origin === activation.origin &&
      sim.issuedAt <= now() &&
      sim.expiresAt >= activation.expiresAt &&
      policy.allowedProfiles.includes(sim.profileID),
    'SIM_PROFILE_OR_TIME',
  );
  requireThat(
    registration.active &&
      equal(registration.keyID, activation.keyID) &&
      equal(registration.subjectID, sim.subjectID) &&
      sim.expiresAt > now(),
    'CREDENTIAL_AUTHORIZATION',
  );
  requireThat(
    policy.allowedOrigins.includes(activation.origin) &&
      policy.rpID === activation.rpID &&
      policy.activationMode === 'HUMAN_WEBAUTHN',
    'ACTIVATION_POLICY',
  );
  // The authority validates the context's audience (COMMON section 6), as the bridge does
  // through validateActivation, so a permit is never issued for another audience.
  requireThat(
    typeof policy.audience === 'string' && activation.audience === policy.audience,
    'ACTIVATION_TIME_OR_AUDIENCE',
  );
  const hash = H('ActivationContext', activation),
    proof = verifyAssertion(assertion, registration, {
      challenge: hash,
      origin: activation.origin,
      rpID: activation.rpID,
      uv: true,
    });
  if (policy.orpRequired) {
    const o = readControl(orp, 'OrganizationalEndorsement', orpCertificate);
    requireThat(
      equal(o.simHash, activation.simHash) &&
        equal(o.organizationID, sim.organizationID) &&
        o.expiresAt > now() &&
        o.issuedAt <= now() &&
        o.profileID === sim.profileID,
      'ORGANIZATIONAL_AUTHORITY',
    );
    // DSCP section 15: the endorsement certificate must be authorized. The pin only selects
    // it; the relying-party resolver admits it as ORGANIZATION_AUTHORITY for the profile.
    requireAuthority(authorityResolver, {
      certificate: orpCertificate,
      role: 'ORGANIZATION_AUTHORITY',
      scope: { trustDomainID: activation.trustDomainID, profileID: sim.profileID },
      stateTime: o.issuedAt,
      knowledgeTime: now(),
    });
  }
  if (policy.capabilityRequired) {
    requireThat(capability && capabilityRegistry, 'CAPABILITY_REQUIRED');
    const registered = capabilityRegistry.active(registration),
      x = capability.context;
    requireThat(
      equal(x.activationHash, hash) &&
        equal(x.operationID, activation.operationID) &&
        x.audience === activation.audience &&
        x.expiresAt > now() &&
        x.expiresAt <= activation.expiresAt &&
        capability.signature instanceof Uint8Array &&
        verify(D('CapabilityActivation', x), capability.signature, registered.publicKey),
      'CAPABILITY_ACTIVATION',
    );
  }
  return journal.transaction(() => {
    journal.consumeNonce('activation', b64u(activation.serverNonce));
    const id = b64u(registration.credentialID),
      old = journal.get('credential-counter', id);
    requireThat(
      !old || (proof.counter === 0 && old.value.counter === 0) || proof.counter > old.value.counter,
      'SIGN_COUNT_CONCURRENT_REPLAY',
    );
    journal.put('credential-counter', id, { counter: proof.counter }, old?.revision ?? -1);
    const activationEvidence = webauthnActivationEvidence({ assertion, registration });
    return {
      permit: issuePermit(activation, {
        certificate: permitCertificate,
        privateKey: permitKey,
        activationEvidenceHash: webauthnActivationCommitment({
          assertionHash: proof.assertionHash,
          credential: activationEvidence.credential,
        }),
        proofMode: 'HUMAN_WEBAUTHN',
      }),
      activationEvidence,
    };
  });
}
