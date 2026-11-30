import {
  H,
  dcbor,
  decodeCBOR,
  equal,
  fields,
  publicFromDER,
  requireThat,
  sha512,
  spki,
} from './core.mjs';
import { verifyAssertionBytes, webauthnActivationCommitment } from './webauthn.mjs';
import { makeBatch } from './lifecycle.mjs';
import { VerificationError } from './verification-result.mjs';
import { evidenceLeaf } from './evidence-plan.mjs';

// The retained activation evidence body of a selected CMS or mdoc plan. The commitment
// in OperationPermit.activationEvidenceHash is recomputed from this leaf, and for a PSCP
// package from the retained parent registration that the leaf names.
export const ACTIVATION_EVIDENCE = 'ActivationEvidence';
const maxBytes = 2 * 1024 * 1024;
const kinds = Object.freeze(['WEBAUTHN_ASSERTION', 'WEBAUTHN_BATCH_ASSERTION']);

const authorization = (code, overall = 'INVALID') =>
  new VerificationError(code, overall, 'authorization');

/**
 * True when the selected policy makes a retained OrganizationAuthorization the activation
 * body. Such plans carry no ActivationEvidence leaf.
 */
export function organizationActivationBody(policy) {
  return (
    !!policy &&
    (Object.hasOwn(policy, 'organizationDelegation') ||
      policy.documentEvidence?.organizationAuthorization === true)
  );
}
export function activationEvidenceTypes(policy) {
  return organizationActivationBody(policy) ? [] : [ACTIVATION_EVIDENCE];
}

const size = (value, min, max) =>
  Buffer.isBuffer(value) && value.length >= min && value.length <= max;

function shape(payload) {
  requireThat(Buffer.isBuffer(payload) && payload.length <= maxBytes, 'SHAPE');
  const value = decodeCBOR(payload, { maxBytes, maxItems: 20000 });
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value), 'SHAPE');
  requireThat(kinds.includes(value.kind), 'SHAPE');
  const batch = value.kind === 'WEBAUTHN_BATCH_ASSERTION';
  fields(value, ['schemaVersion', 'kind', 'assertion', 'credential', ...(batch ? ['manifest'] : [])]);
  requireThat(value.schemaVersion === 1, 'SHAPE');
  const a = value.assertion;
  fields(a, ['credentialID', 'clientDataJSON', 'authenticatorData', 'signature']);
  requireThat(
    size(a.credentialID, 1, 1023) &&
      size(a.clientDataJSON, 1, 8192) &&
      size(a.authenticatorData, 37, 65536) &&
      size(a.signature, 1, 1024),
    'SHAPE',
  );
  if (value.credential !== 'PASSKEY_PARENT') {
    fields(value.credential, ['publicKeyDER', 'backupEligible']);
    requireThat(
      size(value.credential.publicKeyDER, 1, 1024) &&
        typeof value.credential.backupEligible === 'boolean',
      'SHAPE',
    );
    publicFromDER(value.credential.publicKeyDER);
  }
  if (batch) {
    fields(value.manifest, ['schemaVersion', 'contexts']);
    requireThat(
      value.manifest.schemaVersion === 1 &&
        Array.isArray(value.manifest.contexts) &&
        value.manifest.contexts.length >= 1 &&
        value.manifest.contexts.length <= 100 &&
        value.manifest.contexts.every(
          (context) => context !== null && typeof context === 'object' && !Array.isArray(context),
        ),
      'SHAPE',
    );
  }
  return value;
}

/** Decode one leaf under the exact activation-evidence grammar. */
export function decodeActivationEvidence(payload) {
  try {
    return shape(payload);
  } catch {
    throw authorization('ACTIVATION_EVIDENCE_SHAPE');
  }
}

/**
 * Package builder input. A PSCP package names its parent credential by reference, because
 * the parent registration is already retained in PasskeyRawEvidence. An organization
 * plan retains OrganizationAuthorization as the body and admits no ActivationEvidence.
 * Without a body the package is incomplete and verifiers report the missing leaf.
 */
export function activationEvidenceLeaves(evidence, { policy, passkeyRegistration }) {
  if (organizationActivationBody(policy)) {
    if (evidence !== undefined) throw authorization('ACTIVATION_EVIDENCE_DUPLICATE');
    return [];
  }
  if (evidence === undefined) return [];
  let body = evidence;
  if (passkeyRegistration && evidence?.credential !== 'PASSKEY_PARENT') {
    requireThat(
      equal(evidence?.credential?.publicKeyDER, passkeyRegistration.publicKeyDER) &&
        evidence.credential.backupEligible === passkeyRegistration.backupEligible,
      'ACTIVATION_EVIDENCE_KIND',
    );
    body = { ...evidence, credential: 'PASSKEY_PARENT' };
  }
  const payload = Buffer.isBuffer(body) ? body : dcbor(body);
  decodeActivationEvidence(payload);
  return [evidenceLeaf(ACTIVATION_EVIDENCE, payload)];
}

/**
 * The OperationPermit commitment for a decoded body. It binds the assertion and the
 * credential that verifies it: the body's own credential, or for a PASSKEY_PARENT body the
 * retained parent registration given as `credential` ({publicKeyDER, backupEligible}).
 */
export function activationEvidenceCommitment(evidence, credential = evidence.credential) {
  requireThat(credential !== null && typeof credential === 'object', 'ACTIVATION_EVIDENCE_KIND');
  return webauthnActivationCommitment({
    assertionHash: H('WebAuthnAssertion', evidence.assertion),
    credential,
    ...(evidence.kind === 'WEBAUTHN_BATCH_ASSERTION'
      ? {
          batchHash: H('ActivationBatch', {
            schemaVersion: 1,
            contexts: evidence.manifest.contexts,
          }),
        }
      : {}),
  });
}

function verifyBody(evidence, activation, parent) {
  let challenge = H('ActivationContext', activation),
    origin = activation.origin,
    rpID = activation.rpID;
  if (evidence.kind === 'WEBAUTHN_BATCH_ASSERTION') {
    const batch = makeBatch(evidence.manifest.contexts);
    requireThat(
      equal(batch.hash, activation.batchHash) &&
        batch.contexts.some((context) => equal(dcbor(context), dcbor(activation))),
      'BATCH_MEMBERSHIP',
    );
    challenge = batch.hash;
    origin = batch.contexts[0].origin;
    rpID = batch.contexts[0].rpID;
  }
  let credential;
  if (parent) {
    requireThat(
      equal(evidence.assertion.credentialID, parent.registration.credentialID) &&
        equal(sha512(evidence.assertion.credentialID), parent.binding.parentCredentialIDHash),
      'CREDENTIAL_BINDING',
    );
    credential = parent.registration;
  } else
    credential = {
      publicKey: publicFromDER(evidence.credential.publicKeyDER),
      backupEligible: evidence.credential.backupEligible,
    };
  return verifyAssertionBytes(evidence.assertion, credential, {
    challenge,
    origin,
    rpID,
    uv: true,
  });
}

/**
 * Verify a retained activation body against its authenticated permit.
 * `parent` is the PSCP parent credential ({registration, binding}); it is required for
 * the passkey plans and forbidden elsewhere. A failed commitment and a failed body are
 * both evaluated; the error names the first and lists every failure in `failures`.
 */
export function verifyActivationEvidence(payload, { permit, parent }) {
  if (permit.proofMode !== 'HUMAN_WEBAUTHN')
    throw authorization('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED');
  if (payload === undefined)
    throw authorization('ECP_MISSING_OBJECT', 'INDETERMINATE');
  const evidence = decodeActivationEvidence(payload);
  const activation = permit.activation;
  if (
    (evidence.credential === 'PASSKEY_PARENT') !== !!parent ||
    (evidence.kind === 'WEBAUTHN_BATCH_ASSERTION') !== Object.hasOwn(activation, 'batchHash')
  )
    throw authorization('ACTIVATION_EVIDENCE_KIND');
  const failures = [];
  const credential = parent
    ? {
        publicKeyDER: spki(parent.registration.publicKey),
        backupEligible: parent.registration.backupEligible,
      }
    : evidence.credential;
  if (!equal(activationEvidenceCommitment(evidence, credential), permit.activationEvidenceHash))
    failures.push(authorization('ACTIVATION_EVIDENCE_HASH'));
  let proof;
  try {
    proof = verifyBody(evidence, activation, parent);
  } catch (error) {
    failures.push(error);
  }
  if (failures.length) {
    const error = failures[0];
    error.failures = failures.map((failure) => failure.code);
    throw error;
  }
  return {
    kind: evidence.kind,
    activation: 'EVIDENCE_VERIFIED',
    activationCredential: parent ? 'CERTIFIED_BINDING' : 'PERMIT_AUTHORITY_ATTESTED',
    counter: proof.counter,
  };
}

/**
 * The outcome of a selected plan whose package lacks its ActivationEvidence leaf. A
 * proofMode without a defined body is unsupported; otherwise the evidence is missing.
 * By the result contract, package verifiers raise it after every other selected check, so
 * an established failure elsewhere keeps its outcome.
 */
export function missingActivationEvidence(permit) {
  return ['HUMAN_SESSION', 'WORKLOAD'].includes(permit.proofMode)
    ? authorization('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED')
    : authorization('ECP_MISSING_OBJECT', 'INDETERMINATE');
}

/**
 * The deferred outcome of a selected plan's activation body: the missing-body outcome when
 * the leaf is absent, UNSUPPORTED when a leaf is present under a proofMode without a defined
 * body, and undefined when the body is verified in place. Anyone can attach a well-formed
 * leaf, so an undefined body is raised with the other UNSUPPORTED outcomes, after every
 * established INVALID, and never before the other selected checks.
 */
export function deferredActivationOutcome(permit, { present }) {
  if (!present) return missingActivationEvidence(permit);
  return permit.proofMode === 'HUMAN_WEBAUTHN'
    ? undefined
    : authorization('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED');
}

/**
 * The PSCP rule for the two assertions of one parent credential: when either signature
 * counter is non-zero, the raw-signing counter is greater than the activation counter.
 */
export function requireParentCounterOrder(activationCounter, rawCounter) {
  if (activationCounter !== 0 || rawCounter !== 0)
    requireThat(rawCounter > activationCounter, 'SIGN_COUNT_ROLLBACK');
}
