import {
  dcbor,
  decodeCBOR,
  H,
  sha512,
  equal,
  requireThat,
  keyID,
  now,
  fields,
  publicFromDER,
  spki,
} from './core.mjs';
import { verifyCMS, parseCertificate, validateCertificate, OID, RRA } from './pki.mjs';
import { PASSKEY_SIGN_PROFILE } from './raw-signing.mjs';
import { verifyPasskeyOperation } from './passkey-credentials.mjs';
import { readControl, validateActivation, evaluateStatus } from './state.mjs';
import {
  evidenceLeaf,
  createEvidencePackage,
  verifyEvidencePackage,
  inspectEvidencePackage,
} from './evidence-plan.mjs';
import { availableChecks } from './available-checks.mjs';
import { verifyMTC } from './mtc.mjs';
import { reportingFaults } from './no-revocation.mjs';
import { snapshotIssuanceScope } from './enrollment-scope.mjs';
import { AuthorityError, statusAuthorityQueries } from './authority-history.mjs';
import {
  operationAuthorityQueries,
  requireAuthorities,
  collectAuthorityFailure,
  collectComponentFailure,
  rankedFailure,
  requireOperationControlPins,
} from './control-authority.mjs';
import { executionRequirement, verifyExecutionEvidence } from './execution-binding.mjs';
import {
  appendDocumentEvidence,
  selectDocumentPlan,
  documentPlans,
  documentEvidenceTypes,
  verifyDocumentEvidence,
  organizationEvidenceTypes,
} from './document-evidence.mjs';
import { ORGANIZATION_PLAN, orgError } from './organization-delegation-state.mjs';
import {
  ACTIVATION_EVIDENCE,
  activationEvidenceLeaves,
  activationEvidenceTypes,
  activationClassicalSignatures,
  activationResultFields,
  organizationActivationBody,
  packageActivationOutcome,
} from './activation-evidence.mjs';
import {
  VerificationError,
  evaluationPhase,
  evaluationMissing,
  evaluated,
  evaluatedCheck,
  verificationOutcome,
} from './verification-result.mjs';
import {
  collectPostQuantumSubsetFailure,
  postQuantumSubsetKey,
  postQuantumSubsetSelected,
} from './post-quantum-subset.mjs';
import {
  classicalDeadlineFailure,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  documentTimestampProof,
} from './classical-deadline.mjs';

const types = [
  'Document',
  'Certificate',
  'RegistrationAuthorization',
  'SIM',
  'SignaturePolicy',
  'OperationPermit',
  'ExecutionReceipt',
  'CertificateStatus',
  'CMS',
];
export function createSignaturePackage({
  document,
  certificate,
  registrationAuthorization,
  sim,
  policy,
  permit,
  receipt,
  status,
  cms,
  passkeyEvidence,
  executionEvidence,
  documentEvidence,
  organizationEvidence,
  activationEvidence,
  ...unknown
}) {
  requireThat(!Object.hasOwn(unknown, 'activation'), 'ECP_DUPLICATE_ACTIVATION');
  fields(unknown, []);
  const organizationTypes = organizationEvidenceTypes(policy, 'CMS');
  requireThat(!!organizationTypes.length === !!organizationEvidence, 'ORG_EVIDENCE_REQUIRED');
  requireThat(
    !!executionRequirement(policy) === !!executionEvidence &&
      !(passkeyEvidence && executionEvidence),
    'ECP_EXECUTION_PROFILE',
  );
  const payloads = [
      document,
      certificate,
      registrationAuthorization,
      dcbor(sim),
      dcbor(policy),
      permit,
      receipt,
      status,
      cms,
    ],
    objects = types.map((type, i) => evidenceLeaf(type, payloads[i]));
  if (passkeyEvidence) {
    const { binding, ...raw } = passkeyEvidence;
    objects.push(
      evidenceLeaf('PasskeySigningBinding', dcbor(binding)),
      evidenceLeaf('PasskeyRawEvidence', dcbor(raw)),
    );
  }
  if (executionEvidence)
    objects.push(evidenceLeaf('ExecutionBindingEvidence', dcbor(executionEvidence)));
  objects.push(
    ...activationEvidenceLeaves(activationEvidence, {
      policy,
      passkeyRegistration: passkeyEvidence?.registration,
    }),
  );
  if (organizationTypes.length) {
    requireThat(executionEvidence && !passkeyEvidence && !documentEvidence, 'ORG_PLAN_DOWNGRADE');
    fields(organizationEvidence, organizationTypes);
    for (const type of organizationTypes)
      objects.push(evidenceLeaf(type, organizationEvidence[type]));
    return createEvidencePackage(ORGANIZATION_PLAN, objects);
  }
  appendDocumentEvidence(objects, { policy, format: 'CMS', evidence: documentEvidence });
  return createEvidencePackage(
    selectDocumentPlan(
      executionEvidence
        ? 'certconcord-ecp-cms-execution-draft-03'
        : passkeyEvidence
          ? 'certconcord-ecp-cms-passkey-draft-03'
          : 'certconcord-ecp-cms-attested-draft-03',
      policy,
    ),
    objects,
  );
}

// A package that cannot complete (a missing selected leaf or an unsupported schema version)
// first runs the checks its available leaves support, as the SDK entry does: an established
// INVALID result wins, then an UNSUPPORTED result, then the incompleteness itself.
function incompletePackage(error, bundle, trust, evaluation) {
  if (verificationOutcome(error).overall === 'INVALID') return error;
  let values, missingTypes;
  try {
    ({ values, missingTypes } = inspectEvidencePackage(bundle));
  } catch {
    return error;
  }
  const failures = availableChecks('CMS', values, trust, evaluation, false, missingTypes);
  return (
    failures.find((value) => verificationOutcome(value).overall === 'INVALID') ??
    (verificationOutcome(error).overall === 'UNSUPPORTED'
      ? error
      : failures.find((value) => verificationOutcome(value).overall === 'UNSUPPORTED')) ??
    error
  );
}

// Trust inputs are provided by the relying party, never taken as authority from the package itself.
export function verifySignaturePackage(bundle, trust, evaluation, { reportAvailableChecks = true } = {}) {
  const complete = (options) => {
    try {
      return verifyEvidencePackage(bundle, options);
    } catch (error) {
      throw reportAvailableChecks ? incompletePackage(error, bundle, trust, evaluation) : error;
    }
  };
  // The state is verified at more than one time. A certificate that contradicts itself about
  // revocation is reported after all of them, so a revocation found at any time comes first.
  return reportingFaults(
    undefined,
    (hold) => verifyCompletePackage(bundle, trust, evaluation, complete, hold),
    evaluation,
  );
}

function verifyCompletePackage(
  bundle,
  {
    issuerPublicKey,
    issuerCertificate,
    issuanceScope,
    authorityResolver,
    mtc,
    permitCertificate,
    receiptCertificate,
    statusCertificate,
    expectedPolicy,
    trustDomainID,
    knowledgeTime = now(),
    statusExistenceUpperBound = knowledgeTime,
    passkeyStatus,
    executionBindingCertificate,
    executionStatus,
    qualificationIssuers,
    postQuantumSubset,
    classicalDeadlines,
    classicalCoverage,
    ...documentTrust
  },
  evaluation,
  complete,
  hold,
) {
  // The permit and receipt control certificates are mandatory relying-party pins.
  requireOperationControlPins({ permitCertificate, receiptCertificate });
  // Relying-party selection of the post-quantum subset for the X.509 issuer key below.
  const subset = postQuantumSubsetSelected(postQuantumSubset, 'ECP_POST_QUANTUM_SUBSET');
  // Relying-party S2 configuration: per-algorithm deadlines of classical signatures.
  const s2 = classicalDeadlinePolicy({ classicalDeadlines, classicalCoverage }),
    classical = {
      signatures: [],
      cover: undefined,
      policy: s2,
      timestampProof: documentTimestampProof(documentTrust.timestamp),
    };
  evaluationPhase(evaluation, 'integrity');
  const { plan, values: preliminaryValues } = complete();
  if (plan.profile === ORGANIZATION_PLAN)
    throw orgError('ORG_CURRENT_VERIFIER_REQUIRED', 'UNSUPPORTED');
  if (
    preliminaryValues.SignaturePolicy &&
    Object.hasOwn(decodeCBOR(preliminaryValues.SignaturePolicy), 'organizationDelegation')
  )
    throw orgError('ORG_PLAN_DOWNGRADE');
  const document = Object.hasOwn(documentPlans, plan.profile);
  const passkey = plan.profile === 'certconcord-ecp-cms-passkey-draft-03';
  const execution = plan.profile === 'certconcord-ecp-cms-execution-draft-03';
  const selectedTypes = [
    ...(execution
      ? [...types, 'ExecutionBindingEvidence']
      : passkey
        ? [...types, 'PasskeySigningBinding', 'PasskeyRawEvidence']
        : types),
    ...(document ? documentEvidenceTypes(expectedPolicy, 'CMS') : []),
    ...activationEvidenceTypes(document ? expectedPolicy : undefined),
  ];
  // An OrganizationAuthorization leaf is the activation body; a second body is refused.
  if (
    !selectedTypes.includes(ACTIVATION_EVIDENCE) &&
    Object.hasOwn(preliminaryValues, ACTIVATION_EVIDENCE)
  )
    throw new VerificationError('ACTIVATION_EVIDENCE_DUPLICATE', 'INVALID', 'authorization');
  const missingTypes = selectedTypes.filter((type) => !Object.hasOwn(preliminaryValues, type));
  // Result contract: a package that lacks only its activation body runs every other selected
  // check first. The missing body (or an undefined body for the proofMode) is reported last,
  // so an established INVALID or UNSUPPORTED result keeps its outcome.
  const activationMissing = missingTypes.length === 1 && missingTypes[0] === ACTIVATION_EVIDENCE;
  if (!activationMissing) evaluationMissing(evaluation, missingTypes);
  const { values } = complete({
    requiredTypes: activationMissing
      ? selectedTypes.filter((type) => type !== ACTIVATION_EVIDENCE)
      : selectedTypes,
  });
  requireThat(
    execution ||
      passkey ||
      plan.profile === 'certconcord-ecp-cms-attested-draft-03' ||
      documentPlans[plan.profile] === 'certconcord-ecp-cms-attested-draft-03',
    'ECP_PLAN_PROFILE',
  );
  const sim = decodeCBOR(values.SIM),
    policy = decodeCBOR(values.SignaturePolicy),
    cert = parseCertificate(values.Certificate),
    permit = readControl(values.OperationPermit, 'OperationPermit', permitCertificate),
    activation = permit.activation,
    receipt = readControl(values.ExecutionReceipt, 'ExecutionReceipt', receiptCertificate),
    status = evaluatedCheck(evaluation, 'status', () =>
      readControl(values.CertificateStatus, 'CertificateStatus', statusCertificate),
    );
  evaluationPhase(evaluation, 'authorization');
  requireThat(!!executionRequirement(policy) === execution, 'ECP_EXECUTION_DOWNGRADE');
  requireThat(!!policy.documentEvidence === document, 'DOCUMENT_EVIDENCE_DOWNGRADE');
  requireThat(
    passkey === (sim.profileID === PASSKEY_SIGN_PROFILE) &&
      passkey === cert.extensions.has(RRA['id-pe-certconcordPasskeyBinding']),
    'ECP_PASSKEY_PROFILE',
  );
  requireThat(
    expectedPolicy &&
      equal(H('SignaturePolicy', policy), H('SignaturePolicy', expectedPolicy)) &&
      equal(sim.policyHash, H('SignaturePolicy', policy)) &&
      equal(activation.trustDomainID, trustDomainID) &&
      equal(sim.trustDomainID, trustDomainID),
    'ECP_POLICY_AUTHORITY',
  );
  requireThat(
    Array.isArray(policy.allowedProfiles) &&
      policy.allowedProfiles.every((value) => typeof value === 'string') &&
      Array.isArray(policy.allowedOrigins) &&
      policy.allowedOrigins.every((value) => typeof value === 'string') &&
      typeof policy.audience === 'string' &&
      ['HUMAN_WEBAUTHN', 'HUMAN_MDOC', 'HUMAN_SESSION', 'WORKLOAD'].includes(policy.activationMode) &&
      Number.isSafeInteger(policy.maxActivationLifetime) &&
      policy.maxActivationLifetime >= 0,
    'ECP_POLICY_SCHEMA',
  );
  requireThat(
    policy.allowedProfiles.includes(sim.profileID) &&
      policy.allowedOrigins.includes(sim.origin) &&
      sim.container === 'CMS' &&
      sim.adapterID === (passkey ? 'certconcord-cms-passkey-v1' : 'certconcord-cms-v1') &&
      sim.documents?.length === 1,
    'ECP_SIGNATURE_PROFILE',
  );
  evaluationPhase(evaluation, 'integrity');
  const context = {
      schemaVersion: 1,
      trustDomainID,
      profileID: sim.profileID,
      container: sim.container,
      adapterID: sim.adapterID,
    },
    v = verifyCMS(values.CMS, {
      content: values.Document,
      expectedCertificate: values.Certificate,
      context,
      simHash: H('SIM', sim),
      policyHash: H('SignaturePolicy', policy),
    });
  evaluationPhase(evaluation, 'keyBinding');
  const doc = sim.documents[0];
  requireThat(
    doc.scope === 'CMS_CONTENT' &&
      doc.digestAlgorithm === 'SHA-512' &&
      equal(doc.digest, sha512(values.Document)),
    'ECP_DOCUMENT_SCOPE',
  );
  requireThat(
    equal(cert.certificateID, sim.certificateID) &&
      equal(cert.representationHash, sim.certificateRepresentationHash) &&
      equal(keyID(cert.publicKey), sim.keyID),
    'ECP_CERTIFICATE_BINDING',
  );
  for (const field of [
    'trustDomainID',
    'transactionID',
    'keyID',
    'certificateID',
    'certificateRepresentationHash',
    'policyHash',
  ])
    requireThat(equal(sim[field], activation[field]), 'ECP_SIM_ACTIVATION');
  evaluationPhase(evaluation, 'authorization');
  const at = receipt.executedAt;
  requireThat(
    Number.isSafeInteger(at) &&
      at <= knowledgeTime &&
      sim.issuedAt <= at &&
      sim.expiresAt > at &&
      sim.origin === activation.origin &&
      activation.tbsKind === 'CMS_SIGNED_ATTRS_DER' &&
      equal(activation.simHash, H('SIM', sim)),
    'ECP_ACTIVATION_CONTEXT',
  );
  const activationHash = validateActivation(activation, {
    tbs: v.tbs,
    publicKey: cert.publicKey,
    audience: policy.audience,
    at,
    maxLifetime: policy.maxActivationLifetime,
  });
  requireThat(
    permit.proofMode === policy.activationMode &&
      permit.issuedAt <= at &&
      permit.expiresAt > at &&
      permit.expiresAt <= activation.expiresAt &&
      permit.activationEvidenceHash.length === 64,
    'ECP_PERMIT',
  );
  // The PSCP parent credential is anchored by the certified binding; verifyPasskeyOperation
  // verifies that body below together with the raw-signing assertion of the same credential.
  // A missing body, a body under a proofMode without a defined body of its kind, a body whose
  // credential algorithm is not supported, and an INDETERMINATE body result (missing verifier
  // configuration) are deferred and raised after every other selected check. A retained assertion has no live counter state: the result
  // reports the asserted signature counters so a stateful caller can apply its counter rule.
  const { activated, deferred: activationGap } =
    activationMissing || !(organizationActivationBody(policy) || passkey)
      ? packageActivationOutcome(activationMissing ? undefined : values.ActivationEvidence, {
          permit,
          policy,
          format: 'CMS',
          qualificationIssuers,
          classicalDeadlines,
          classicalCoverage,
        }, hold)
      : {};
  if (activationGap) evaluated(evaluation, 'authorization', activationGap.overall, activationGap.code);
  let signatureCounters = activated?.counter !== undefined && { activation: activated.counter },
    activationSignatures = activationClassicalSignatures(activated);
  const activationCredential = organizationActivationBody(policy)
    ? 'ORGANIZATION_AUTHORIZATION'
    : passkey
      ? 'CERTIFIED_BINDING'
      : activated?.activationCredential;
  requireThat(
    equal(receipt.operationID, activation.operationID) &&
      equal(receipt.activationHash, activationHash) &&
      equal(receipt.permitHash, sha512(values.OperationPermit)) &&
      equal(receipt.keyID, sim.keyID) &&
      equal(receipt.tbsHash, sha512(v.tbs)) &&
      equal(receipt.signatureHash, sha512(v.signature)) &&
      typeof receipt.provider === 'string',
    'ECP_EXECUTION_RECEIPT',
  );
  evaluationPhase(evaluation, 'issuerTrust');
  const selectedScope = snapshotIssuanceScope(issuanceScope),
    scope = {
      trustDomainID,
      issuerID: selectedScope.issuerID,
      representation: cert.algorithm === OID.mtc ? 'MTC' : 'X509',
      profileID: sim.profileID,
    },
    issuerKey = cert.algorithm === OID.mtc ? mtc?.caPublicKey : issuerPublicKey,
    issuedAt = evaluatedCheck(evaluation, 'integrity', () =>
      readControl(
        values.RegistrationAuthorization,
        'RegistrationAuthorization',
        documentTrust.raCertificate,
      ),
    ).issuedAt,
    authorityQueries = [],
    authorityQuorums = [],
    unavailable = [],
    authorityFailures = [];
  requireThat(
    equal(selectedScope.trustDomainID, trustDomainID) &&
      selectedScope.representation === scope.representation &&
      issuerKey &&
      equal(selectedScope.issuerKeyID, keyID(issuerKey)),
    'ISSUANCE_SCOPE',
  );
  if (issuerCertificate)
    requireThat(
      equal(keyID(parseCertificate(issuerCertificate).publicKey), keyID(issuerKey)),
      'ISSUER_KEY_BINDING',
    );
  const verifyState = (stateTime, { proofOfExistenceUpperBound } = {}) => {
    evaluationPhase(evaluation, 'issuerTrust');
    if (cert.algorithm === OID.mtc) {
      requireThat(mtc, 'ECP_MTC_TRUST_REQUIRED');
      const proof = evaluatedCheck(evaluation, 'transparency', () =>
        verifyMTC(
          values.Certificate,
          { ...mtc, at: stateTime, profileID: sim.profileID, trustedSubtrees: [] },
          hold,
        ),
      );
      authorityQuorums.push({
        members: proof.verifiedCosigners,
        threshold: mtc.threshold,
        role: 'COSIGNER',
        scope,
        stateTimes:
          proofOfExistenceUpperBound === undefined
            ? [issuedAt]
            : [issuedAt, proofOfExistenceUpperBound],
        knowledgeTime,
      });
    } else {
      requireThat(issuerPublicKey, 'ECP_ISSUER_REQUIRED');
      validateCertificate(
        values.Certificate,
        issuerPublicKey,
        { at: stateTime, profileID: sim.profileID },
        hold,
      );
    }
    evaluationPhase(evaluation, 'status');
    requireThat(
      equal(status.certificateID, cert.certificateID) && equal(status.trustDomainID, trustDomainID),
      'ECP_STATUS_BINDING',
    );
    const statusResult = evaluateStatus(status, {
      stateTime,
      knowledgeTime,
      scope: 'CERTIFICATE',
    });
    if (statusResult.overall !== 'VALID')
      evaluated(evaluation, 'status', statusResult.overall, 'ECP_' + statusResult.reason);
    if (statusResult.overall === 'INDETERMINATE') unavailable.push('ECP_' + statusResult.reason);
    else if (statusResult.overall !== 'VALID')
      authorityFailures.push(
        new AuthorityError({ ...statusResult, reason: 'ECP_' + statusResult.reason }),
      );
    authorityQueries.push(
      ...operationAuthorityQueries(
        { permitCertificate, receiptCertificate },
        scope,
        stateTime,
        knowledgeTime,
      ),
      {
        ...(issuerCertificate
          ? { certificate: issuerCertificate }
          : { publicKeyDER: spki(issuerKey) }),
        role: 'ISSUER',
        scope,
        stateTime: issuedAt,
        knowledgeTime,
      },
      ...statusAuthorityQueries(statusCertificate, scope, status.publishedAt, knowledgeTime,
        statusExistenceUpperBound),
    );
  };
  verifyState(at);
  // Under the post-quantum subset, an X.509 document certificate issued under a key other than
  // ML-DSA-65 or ML-DSA-87 is reported after every algorithm-independent check: an INVALID
  // result still wins, and the subset result outranks INDETERMINATE. Subset results of the
  // nested checks below are ranked with this function's own failures.
  const issuerSubsetFailure =
    subset && cert.algorithm !== OID.mtc && !postQuantumSubsetKey(issuerPublicKey)
      ? new VerificationError('PQ_SUBSET_CLASSICAL_ISSUER', 'UNSUPPORTED', 'issuerTrust')
      : undefined;
  const subsetPrecedence = (check) => {
    try {
      return check();
    } catch (error) {
      throw issuerSubsetFailure && verificationOutcome(error).overall === 'INDETERMINATE'
        ? issuerSubsetFailure
        : error;
    }
  };
  // A nested component that ends INDETERMINATE or UNSUPPORTED is held, so an INVALID result
  // of another component, an authority or a classical deadline is still established.
  const componentFailures = [];
  const nested = (check) =>
    collectComponentFailure(
      () =>
        subsetPrecedence(() =>
          collectPostQuantumSubsetFailure(
            () => collectAuthorityFailure(check, authorityFailures),
            authorityFailures,
          ),
        ),
      componentFailures,
    );
  evaluationPhase(evaluation, 'authorization');
  if (passkey) {
    const binding = decodeCBOR(values.PasskeySigningBinding),
      raw = decodeCBOR(values.PasskeyRawEvidence);
    requireThat(equal(sim.subjectID, binding.subjectID), 'ECP_PASSKEY_SUBJECT');
    const operation = nested(
      () =>
        verifyPasskeyOperation(
          {
            permit: values.OperationPermit,
            tbs: v.tbs,
            signature: v.signature,
            assertion: raw.assertion,
            activationEvidence: values.ActivationEvidence,
            receipt: values.ExecutionReceipt,
            binding,
            registration: {
              ...raw.registration,
              publicKey: publicFromDER(raw.registration.publicKeyDER),
            },
            certificate: values.Certificate,
          },
          {
            authorityResolver,
            knowledgeTime,
            permitCertificate,
            receiptCertificate,
            certificateVerifier: () => true,
            deferMissingActivation: activationMissing,
            deferClassicalDeadline: true,
            audience: policy.audience,
            at,
            status:
              typeof passkeyStatus === 'function'
                ? ({ binding: b }) => passkeyStatus(b, { at, knowledgeTime })
                : undefined,
          },
        ),
    );
    signatureCounters = operation?.signatureCounters;
    activationSignatures = activationClassicalSignatures(operation);
  }
  const executionResult = execution
    ? nested(
        () =>
          verifyExecutionEvidence(
            {
              policy,
              sim,
              permit: values.OperationPermit,
              tbs: v.tbs,
              signature: v.signature,
              publicKey: cert.publicKey,
              receipt: values.ExecutionReceipt,
              evidence: decodeCBOR(values.ExecutionBindingEvidence),
            },
            {
              authorityResolver,
              bindingCertificate: executionBindingCertificate,
              permitCertificate,
              receiptCertificate,
              trustDomainID,
              at,
              knowledgeTime,
              status: executionStatus,
            },
          ),
      )
    : undefined;
  const documentResult = nested(
    () =>
      verifyDocumentEvidence(
        {
          format: 'CMS',
          values,
          sim,
          policy,
          activation,
          permit,
          receipt,
          knowledgeTime,
          verifyState,
          classical,
          hold,
        },
        { ...documentTrust, issuanceScope, authorityResolver, statusExistenceUpperBound },
        evaluation,
      ),
  );
  // Timestamp/status/log proofs have their own dimensions. Every selected
  // document, credential and control signature/binding above has completed.
  evaluated(evaluation, 'integrity', 'VALID', 'SELECTED_SIGNATURES_AND_BINDINGS_VALID');
  evaluationPhase(evaluation, undefined);
  // An undefined body for the proofMode ranks with the other UNSUPPORTED outcomes: after every
  // INVALID and before INDETERMINATE. A missing body is INDETERMINATE and is raised last.
  if (activationGap?.overall === 'UNSUPPORTED') authorityFailures.push(activationGap);
  if (issuerSubsetFailure) {
    evaluated(evaluation, 'issuerTrust', issuerSubsetFailure.overall, issuerSubsetFailure.code);
    authorityFailures.push(issuerSubsetFailure);
  }
  let authorityFailure;
  try {
    subsetPrecedence(() =>
      requireAuthorities(
        authorityResolver,
        authorityQueries,
        unavailable,
        authorityFailures,
        authorityQuorums,
        evaluation,
      ),
    );
  } catch (error) {
    if (verificationOutcome(error).overall === 'INVALID') throw error;
    authorityFailure = error;
  }
  if (cert.algorithm === OID.mtc && !authorityFailure)
    evaluated(evaluation, 'transparency', 'VALID', 'SELECTED_TRANSPARENCY_VALID');
  // S2 at the validation time knowledgeTime. An UNSUPPORTED deadline result outranks an
  // INDETERMINATE authority result; otherwise the authority result comes first. The document
  // signature, an X.509 issuer signature and the retained activation signatures are covered
  // by a post-quantum DOCUMENT timestamp; a classical DOCUMENT timestamp only by the relying
  // party's source.
  const classicalFailure = classicalDeadlineFailure(
    [
      {
        algorithm: classicalKeyAlgorithm(cert.publicKey),
        role: 'DOCUMENT_SIGNATURE',
        signature: v.signature,
        certificate: values.Certificate,
        cover: classical.cover,
      },
      ...(cert.algorithm === OID.mtc
        ? []
        : [
            {
              algorithm: classicalKeyAlgorithm(issuerPublicKey),
              role: 'CERTIFICATE_ISSUER',
              signature: cert.signature,
              cover: classical.cover,
            },
          ]),
      ...activationSignatures.map((entry) => ({ ...entry, cover: classical.cover })),
      ...classical.signatures,
    ],
    { at: knowledgeTime, policy: s2 },
  );
  if (classicalFailure)
    evaluated(evaluation, classicalFailure.dimension ?? 'time', classicalFailure.overall, classicalFailure.code);
  const packageFailure =
    authorityFailure &&
    !(
      classicalFailure?.overall === 'UNSUPPORTED' &&
      verificationOutcome(authorityFailure).overall === 'INDETERMINATE'
    )
      ? authorityFailure
      : classicalFailure;
  // A held component result ranks with the package result: INVALID, then UNSUPPORTED, then
  // the earlier result.
  const failure = rankedFailure([...componentFailures, ...(packageFailure ? [packageFailure] : [])]);
  if (failure) throw failure;
  if (activationGap) throw activationGap;
  if (classical.timestampExpired) throw classical.timestampExpired;
  const missingTime = policy.requireTrustedTime && !policy.documentEvidence;
  return {
    ...(executionResult ? { execution: executionResult } : {}),
    profile: plan.profile,
    closure: 'COMPLETE',
    semanticValidation: 'PLAN_VALIDATED',
    cryptographicValidity: 'VALID',
    certificateTrust: 'VALID',
    activation: 'EVIDENCE_VERIFIED',
    activationCredential,
    ...activationResultFields(activated),
    ...(signatureCounters ? { signatureCounters } : {}),
    status: 'GOOD',
    time: 'DECLARED_EXECUTION_TIME',
    coverage: 'CMS_CONTENT',
    ...(passkey
      ? {
          documentAlgorithm: 'ES256',
          documentKeyMode: 'PASSKEY_KEY',
          documentAlgorithmAssurance: 'CLASSICAL',
        }
      : {}),
    overall: missingTime ? 'INDETERMINATE' : 'VALID_UNDER_POLICY',
    reason: missingTime
      ? 'TRUSTED_TIME_EVIDENCE_REQUIRED'
      : 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
    stateTime: at,
    knowledgeTime,
    ...documentResult,
  };
}
