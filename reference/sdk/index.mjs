import { types } from 'node:util';
import { decodeCBOR, requireThat } from '../core.mjs';
import { verifySignaturePackage } from '../evidence.mjs';
import { verifyMdocSignaturePackage } from '../signer-mdoc.mjs';
import { executionRequirement } from '../execution-binding.mjs';
import { inspectEvidencePackage } from '../evidence-plan.mjs';
import { documentPlans, documentEvidenceTypes } from '../document-evidence.mjs';
import { availableChecks, protectedAuthorityResolver } from '../available-checks.mjs';
import { postQuantumSubsetSelected } from '../post-quantum-subset.mjs';
import { mlDsa44Counted } from '../credential-log.mjs';
import {
  classicalDeadlinePolicy,
  coverageAskedOnce,
  documentTimestampProof,
} from '../classical-deadline.mjs';
import { nativeUint8Copy } from '../vendor/mdoc-signing/native-bytes.mjs';
import {
  VerificationEvaluation,
  verificationOutcome,
  verificationResult,
} from '../verification-result.mjs';

import { snapshotTrust, requireEnumerableTrust } from './trust-snapshot.mjs';

// The intrinsic length of a genuine Uint8Array, read without its replaceable properties.
const uint8Length = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  'byteLength',
).get;

export const profiles = Object.freeze(['CMS', 'MDOC']);
export { createOrganizationHistoryVerifier } from '../organization-history.mjs';
export { createOrganizationHistorySource } from '../organization-history-source.mjs';
// Native mdoc document verification through the mdoc-signing component's complete
// entry, selected at MDOC-SIGNING-PERSON-PQ-v3; v2 needs explicit allowLegacyClassical.
export { evaluateMdocSigningDocument } from '../mdoc-signing-pq.mjs';
const plans = Object.freeze({
  CMS: [
    'certconcord-ecp-cms-attested-draft-03',
    'certconcord-ecp-cms-passkey-draft-03',
    'certconcord-ecp-cms-execution-draft-03',
    ...Object.keys(documentPlans).filter((p) => p.includes('-cms-')),
  ],
  MDOC: [
    'certconcord-ecp-mdoc-attested-draft-03',
    'certconcord-ecp-mdoc-passkey-draft-03',
    'certconcord-ecp-mdoc-execution-draft-03',
    ...Object.keys(documentPlans).filter((p) => p.includes('-mdoc-')),
  ],
});

const completedReasons = Object.freeze({
  integrity: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID',
  issuerTrust: 'SELECTED_ISSUER_AUTHORITIES_VALID',
  qualification: 'REGISTRATION_AUTHORIZATION_VALID',
  keyBinding: 'DOCUMENT_KEY_BINDING_VALID',
  authorization: 'SELECTED_OPERATION_AUTHORIZATION_VALID',
  status: 'SELECTED_STATUS_VALID',
});

/** Construct a verifier from relying-party authority and policy. Evidence cannot supply these inputs. */
function createVerifierInternal(
  { format, trust: suppliedTrust, maxBytes = 16 * 1024 * 1024 },
  { currentStatusAtKnowledgeTime = false } = {},
) {
  requireThat(profiles.includes(format), 'SDK_FORMAT');
  // A non-enumerable trust field would be dropped by the copies below, so it is refused.
  requireEnumerableTrust(suppliedTrust);
  const trust = snapshotTrust(suppliedTrust);
  requireThat(
    trust &&
      Buffer.isBuffer(trust.trustDomainID) &&
      trust.trustDomainID.length === 32 &&
      trust.expectedPolicy &&
      Buffer.isBuffer(trust.permitCertificate) &&
      Buffer.isBuffer(trust.receiptCertificate) &&
      Buffer.isBuffer(trust.raCertificate),
    'SDK_TRUST_REQUIRED',
  );
  requireThat(
    format === 'CMS'
      ? (trust.mtc || trust.issuerPublicKey) && trust.statusCertificate
      : trust.issuerRoots?.length &&
          trust.issuerCertificate &&
          trust.issuerPublicKey &&
          trust.sealCertificate &&
          trust.credentialLogTrust &&
          trust.statusURI,
    'SDK_AUTHORITY_REQUIRED',
  );
  requireThat(
    Number.isInteger(maxBytes) && maxBytes > 0 && maxBytes <= 64 * 1024 * 1024,
    'SDK_LIMIT',
  );
  if (executionRequirement(trust.expectedPolicy))
    requireThat(
      Buffer.isBuffer(trust.executionBindingCertificate) &&
        typeof trust.executionStatus === 'function',
      'SDK_EXECUTION_TRUST_REQUIRED',
    );
  if (trust.expectedPolicy.documentEvidence) {
    documentEvidenceTypes(trust.expectedPolicy, format);
    if (trust.expectedPolicy.requireTrustedTime)
      requireThat(
        trust.timestamp?.certificate &&
          trust.timestamp.issuerKey &&
          typeof trust.timestamp.policy === 'string' &&
          typeof trust.timestamp.status === 'function',
        'SDK_TIMESTAMP_TRUST_REQUIRED',
      );
  }
  // Relying-party selections are configuration: an unknown value throws here, before any
  // input is evaluated. The top-level post-quantum subset selects the CMS X.509 issuer key;
  // a native mdoc plan selects it on its credential-log and timestamp entries only.
  if (format === 'CMS') postQuantumSubsetSelected(trust.postQuantumSubset, 'ECP_POST_QUANTUM_SUBSET');
  else requireThat(trust.postQuantumSubset === undefined, 'SDK_POST_QUANTUM_SUBSET_SCOPE');
  postQuantumSubsetSelected(
    trust.credentialLogTrust?.postQuantumSubset,
    'CREDENTIAL_LOG_POST_QUANTUM_SUBSET',
  );
  mlDsa44Counted(trust.credentialLogTrust?.countMlDsa44);
  postQuantumSubsetSelected(trust.timestamp?.postQuantumSubset, 'TSA_POST_QUANTUM_SUBSET');
  classicalDeadlinePolicy(trust);
  documentTimestampProof(trust.timestamp);
  requireThat(
    trust.knowledgeTime === undefined ||
      (Number.isSafeInteger(trust.knowledgeTime) && trust.knowledgeTime >= 0),
    'SDK_KNOWLEDGE_TIME',
  );
  const verify = format === 'CMS' ? verifySignaturePackage : verifyMdocSignaturePackage;
  const selectedTrust = trust;
  return Object.freeze({
    verify(bytes) {
      // The available checks below can read the CRLs of the document timestamp again.
      const trust = coverageAskedOnce()(snapshotTrust(selectedTrust));
      const evaluation = new VerificationEvaluation();
      let inspected,
        profile = null;
      try {
        evaluation.phase('integrity');
        // The input is read by its intrinsic byte range: an overridden valueOf, length or
        // subarray on a caller object is never consulted, and the size is checked first.
        requireThat(types.isUint8Array(bytes), 'SDK_BINARY_INPUT');
        requireThat(uint8Length.call(bytes) <= maxBytes, 'SIZE_LIMIT');
        const bundle = decodeCBOR(nativeUint8Copy(bytes), { maxBytes, maxItems: 100000 });
        if (
          typeof bundle?.plan?.profile === 'string' &&
          bundle.plan.profile.length > 0 &&
          bundle.plan.profile.length <= 256
        )
          profile = bundle.plan.profile;
        // Check available commitments before reporting missing or unsupported semantics.
        inspected = inspectEvidencePackage(bundle, { maxBytes });
        evaluation.phase(undefined);
        requireThat(inspected.supportedSchema, 'ECP_UNSUPPORTED_SCHEMA');
        if (inspected.plan)
          requireThat(plans[format].includes(inspected.plan.profile), 'SDK_UNSUPPORTED_PROFILE');
        evaluation.missing(inspected.missingTypes);
        requireThat(inspected.missingTypes.length === 0, 'ECP_MISSING_OBJECT');
        const result = verify(
          bundle,
          {
            ...trust,
            authorityResolver: evaluation.authority(
              protectedAuthorityResolver(trust.authorityResolver),
            ),
          },
          evaluation,
          // The catch below runs the available checks once for this entry.
          {
            reportAvailableChecks: false,
            ...(format === 'MDOC' ? { currentStatusAtKnowledgeTime } : {}),
          },
        );
        for (const [dimension, reason] of Object.entries(completedReasons))
          evaluation.observe(dimension, 'VALID', reason);
        evaluation.observe(
          'time',
          result.reason === 'TRUSTED_TIME_EVIDENCE_REQUIRED' ? 'INDETERMINATE' : 'VALID',
          result.reason === 'TRUSTED_TIME_EVIDENCE_REQUIRED' ? result.reason : result.time,
        );
        // A completed path without a transparency credential (an X.509 certificate)
        // does not produce that dimension; it is reported as not applicable.
        evaluation.notApplicable('transparency', 'TRANSPARENCY_NOT_SELECTED');
        return verificationResult({
          ...result,
          overall: result.overall === 'VALID_UNDER_POLICY' ? 'VALID' : result.overall,
          profile,
          dimensions: evaluation.result(),
        });
      } catch (error) {
        evaluation.failure(error);
        let failure = error;
        if (verificationOutcome(error).overall !== 'INVALID' && inspected) {
          // Established failures in the available commitments enter their dimensions and
          // the overall result even when the plan or its unsigned schema version is not
          // supported.
          const selectedPlan = plans[format].includes(profile);
          const failures = availableChecks(
            format,
            inspected.values,
            trust,
            evaluation,
            error?.code !== 'ECP_MISSING_OBJECT' && inspected.missingTypes.length === 0,
            inspected.missingTypes,
          );
          failure =
            failures.find((value) => verificationOutcome(value).overall === 'INVALID') ??
            (verificationOutcome(error).overall === 'UNSUPPORTED' || !selectedPlan
              ? error
              : failures.find((value) => verificationOutcome(value).overall === 'UNSUPPORTED')) ??
            error;
        }
        const { overall, reason } = verificationOutcome(failure),
          { timestampUnevaluatedRevocation } = evaluation;
        return verificationResult({
          ...(timestampUnevaluatedRevocation ? { timestampUnevaluatedRevocation } : {}),
          overall,
          reason,
          profile,
          dimensions: evaluation.result(),
        });
      }
    },
  });
}

export function createVerifier(options) {
  return createVerifierInternal(options);
}

// Used only for the current K assessment in a preserved document. The original
// historical authorization is evaluated separately with the public verifier.
// The status list of an mdoc credential is then judged at K. A CMS status statement says itself from
// when a revocation holds, so it is judged for the time of the signature with what is known at K.
export function createPreservedCurrentVerifier(options) {
  return createVerifierInternal(options, { currentStatusAtKnowledgeTime: true });
}
