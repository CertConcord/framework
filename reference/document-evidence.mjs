import { H, sha512, spki, parseDER, equal, requireThat, fields, dcbor } from './core.mjs';
import { snapshotIssuanceScope, issuanceAuthorityScope } from './enrollment-scope.mjs';
import { requireAuthorities } from './control-authority.mjs';
import {
  AuthorityError,
  existenceProbe,
  lowerBoundQuery,
  statusAuthorityQueries,
} from './authority-history.mjs';
import { parseCertificate, RRA } from './pki.mjs';
import { readControl, evaluateStatus } from './state.mjs';
import { evidenceLeaf } from './evidence-plan.mjs';
import {
  evaluateTimestampToken,
  notingRevocation,
  timestampStatusQuery,
} from './timestamp.mjs';
import {
  evaluationPhase,
  evaluated,
  evaluatedCheck,
  evaluatedTimestampMark,
  verificationOutcome,
  VerificationError,
} from './verification-result.mjs';
import { statusSource } from './status-result.mjs';
import { reportingFaults } from './no-revocation.mjs';
import { postQuantumSubsetKey } from './post-quantum-subset.mjs';
import {
  classicalKeyAlgorithm,
  cmsSignatureValue,
  documentTimestampProof,
  timestampUpperMicros,
} from './classical-deadline.mjs';
import {
  ORGANIZATION_PROFILE,
  ORGANIZATION_PLAN,
  orgError,
} from './organization-delegation-state.mjs';

export function organizationEvidenceTypes(policy, format = 'CMS') {
  if (!Object.hasOwn(policy, 'organizationDelegation')) return [];
  const selected = policy.organizationDelegation;
  fields(selected, ['profile', 'mode', 'identityNamespace', 'minimumApprovers']);
  if (selected.profile !== ORGANIZATION_PROFILE || selected.mode !== 'CURRENT_STATE_ONLY')
    throw orgError('ORG_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  if (format !== 'CMS') throw orgError('ORG_REPRESENTATION_UNSUPPORTED', 'UNSUPPORTED');
  requireThat(
    !Object.hasOwn(policy, 'documentEvidence') &&
      policy.requireTrustedTime === false &&
      policy.activationMode === 'WORKLOAD' &&
      policy.executionBinding &&
      policy.allowedProfiles?.includes('CERTCONCORD-ORG-SEAL-v1') &&
      Number.isSafeInteger(policy.maxActivationLifetime) &&
      policy.maxActivationLifetime > 0 &&
      policy.maxActivationLifetime <= 120 &&
      Number.isSafeInteger(selected.minimumApprovers) &&
      selected.minimumApprovers >= 2 &&
      selected.minimumApprovers <= 16 &&
      typeof selected.identityNamespace === 'string' &&
      /^[\x21-\x7e]{1,128}$/.test(selected.identityNamespace),
    'ORG_POLICY',
  );
  return [
    'OrganizationAuthorization',
    'OrganizationDelegationPath',
    'OrganizationApprovalSet',
    'OrganizationDelegationStatus',
  ];
}

export const DOCUMENT_EVIDENCE_PROFILE = 'certconcord-document-evidence-draft-03';
export const documentPlans = Object.freeze({
  'certconcord-ecp-cms-document-draft-03': 'certconcord-ecp-cms-attested-draft-03',
  'certconcord-ecp-mdoc-document-draft-03': 'certconcord-ecp-mdoc-attested-draft-03',
});

export function documentEvidenceTypes(policy, format) {
  organizationEvidenceTypes(policy, format);
  if (!policy.documentEvidence) return [];
  fields(policy.documentEvidence, ['profile', 'organizationAuthorization']);
  requireThat(
    policy.documentEvidence.profile === DOCUMENT_EVIDENCE_PROFILE &&
      typeof policy.documentEvidence.organizationAuthorization === 'boolean' &&
      typeof policy.requireTrustedTime === 'boolean' &&
      ['CMS', 'MDOC'].includes(format),
    'DOCUMENT_EVIDENCE_POLICY',
  );
  requireThat(
    !policy.documentEvidence.organizationAuthorization || format === 'CMS',
    'DOCUMENT_ORGANIZATION_REPRESENTATION',
  );
  return [
    ...(policy.documentEvidence.organizationAuthorization
      ? ['OrganizationAuthorization', 'OrganizationAuthorizationStatus']
      : []),
    ...(policy.requireTrustedTime ? ['DocumentTimestamp'] : []),
  ];
}

// Status can be refreshed without changing the proof of existence of the signed operation.
const mutableTypes = new Set([
  'CertificateStatus',
  'CredentialStatusList',
  'OrganizationAuthorizationStatus',
  'DocumentTimestamp',
]);
export function documentTimestampImprint(format, objects) {
  const selected = objects.filter((o) => !mutableTypes.has(o.type));
  requireThat(
    new Set(selected.map((o) => o.type)).size === selected.length,
    'DOCUMENT_TIMESTAMP_DUPLICATE',
  );
  return H('DocumentTimeProof', {
    schemaVersion: 1,
    format,
    objects: selected
      .map((o) => ({ type: o.type, payloadHash: sha512(o.payload) }))
      .sort((a, b) => (a.type < b.type ? -1 : a.type > b.type ? 1 : 0)),
  });
}

export function appendDocumentEvidence(objects, { policy, format, evidence }) {
  organizationEvidenceTypes(policy, format);
  requireThat(!!policy.documentEvidence === !!evidence, 'DOCUMENT_EVIDENCE_REQUIRED');
  if (!evidence) return;
  const types = documentEvidenceTypes(policy, format);
  fields(evidence, types);
  for (const type of types.filter((t) => t !== 'DocumentTimestamp')) {
    requireThat(Buffer.isBuffer(evidence[type]), 'DOCUMENT_EVIDENCE_BINARY');
    objects.push(evidenceLeaf(type, evidence[type]));
  }
  if (types.includes('DocumentTimestamp')) {
    const source = evidence.DocumentTimestamp;
    const token =
      typeof source === 'function' ? source(documentTimestampImprint(format, objects)) : source;
    requireThat(Buffer.isBuffer(token), 'DOCUMENT_EVIDENCE_BINARY');
    objects.push(evidenceLeaf('DocumentTimestamp', token));
  }
}

export function selectDocumentPlan(base, policy) {
  if (Object.hasOwn(policy, 'organizationDelegation')) {
    organizationEvidenceTypes(policy, 'CMS');
    requireThat(base === ORGANIZATION_PLAN, 'ORG_PLAN_DOWNGRADE');
    return base;
  }
  if (!policy.documentEvidence) return base;
  const selected = Object.entries(documentPlans).find(([, value]) => value === base);
  requireThat(selected, 'DOCUMENT_EVIDENCE_PLAN');
  return selected[0];
}

export function verifyRegistrationBinding(
  raw,
  certificate,
  { raCertificate, subjectID, profileID, policyHash, at, issuanceScope },
) {
  requireThat(Buffer.isBuffer(raCertificate), 'DOCUMENT_RA_TRUST_REQUIRED');
  const r = readControl(raw, 'RegistrationAuthorization', raCertificate);
  const cert = parseCertificate(certificate);
  const extension = cert.extensions.get(RRA['id-pe-certconcordAuthorizationID']);
  const commitment = extension && parseDER(extension.value);
  requireThat(
    r.schemaVersion === 2 &&
      commitment?.tag === 4 &&
      equal(commitment.value, H('RegistrationAuthorization', r)) &&
      Buffer.isBuffer(r.subjectID) &&
      r.subjectID.length === 32 &&
      equal(r.subjectID, subjectID) &&
      r.profileID === profileID &&
      equal(r.policyHash, policyHash) &&
      equal(r.spkiHash, sha512(spki(cert.publicKey))) &&
      Number.isSafeInteger(r.issuedAt) &&
      Number.isSafeInteger(r.expiresAt) &&
      r.issuedAt <= at &&
      r.expiresAt > r.issuedAt &&
      r.expiresAt - r.issuedAt <= 300,
    'DOCUMENT_REGISTRATION_BINDING',
  );
  requireThat(
    equal(
      dcbor(snapshotIssuanceScope(r.issuanceScope)),
      dcbor(snapshotIssuanceScope(issuanceScope)),
    ),
    'ISSUANCE_SCOPE',
  );
  return r;
}

export function verifyOrganizationAuthorizationBinding(
  authorization,
  { raw, sim, activation, permit, receipt },
) {
  fields(authorization, [
    'schemaVersion',
    'authorizationID',
    'trustDomainID',
    'organizationID',
    'actorID',
    'actorType',
    'keyID',
    'certificateID',
    'purpose',
    'activationHash',
    'policyHash',
    'issuedAt',
    'expiresAt',
  ]);
  requireThat(
    authorization.schemaVersion === 1 &&
      Buffer.isBuffer(authorization.authorizationID) &&
      authorization.authorizationID.length === 32 &&
      equal(authorization.authorizationID, sim.organizationAuthorizationID) &&
      equal(authorization.trustDomainID, sim.trustDomainID) &&
      equal(authorization.organizationID, sim.subjectID) &&
      Buffer.isBuffer(authorization.actorID) &&
      authorization.actorID.length === 32 &&
      ['PERSON', 'WORKLOAD'].includes(authorization.actorType) &&
      (authorization.actorType === 'WORKLOAD'
        ? permit.proofMode === 'WORKLOAD'
        : ['HUMAN_WEBAUTHN', 'HUMAN_MDOC', 'HUMAN_SESSION'].includes(permit.proofMode)) &&
      authorization.purpose === 'ORGANIZATION_SEAL' &&
      sim.purpose === 'ORGANIZATION_SEAL' &&
      equal(authorization.keyID, sim.keyID) &&
      equal(authorization.certificateID, sim.certificateID) &&
      equal(authorization.policyHash, sim.policyHash) &&
      equal(authorization.activationHash, H('ActivationContext', activation)) &&
      equal(permit.activationEvidenceHash, sha512(raw)) &&
      Number.isSafeInteger(authorization.issuedAt) &&
      Number.isSafeInteger(authorization.expiresAt) &&
      authorization.issuedAt >= activation.issuedAt &&
      authorization.expiresAt <= activation.expiresAt &&
      authorization.issuedAt <= receipt.executedAt &&
      authorization.expiresAt > receipt.executedAt,
    'DOCUMENT_ORGANIZATION_BINDING',
  );
  return authorization;
}

/** The scope in which the authorities of a document are asked about. */
export const documentAuthorityScope = (sim, trust) => ({
  trustDomainID: sim.trustDomainID,
  profileID: sim.profileID,
  issuerID: trust.issuanceScope?.issuerID,
  representation: trust.issuanceScope?.representation,
});
export function verifyDocumentEvidence(input, trust, evaluation) {
  // The package verifier passes its own `hold`: it reports a TSA certificate that contradicts
  // itself about revocation after the certificate status that it reads at the proven time.
  return reportingFaults(
    input.hold,
    (hold) => documentEvidence(input, trust, evaluation, hold),
    evaluation,
  );
}
function documentEvidence(
  {
    format,
    values,
    sim,
    policy,
    activation,
    permit,
    receipt,
    knowledgeTime,
    verifyState,
    credential,
    classical,
  },
  trust,
  evaluation,
  hold,
) {
  evaluationPhase(evaluation, 'qualification');
  if (Object.hasOwn(policy, 'organizationDelegation')) {
    organizationEvidenceTypes(policy, format);
    throw orgError('ORG_CURRENT_VERIFIER_REQUIRED', 'UNSUPPORTED');
  }
  documentEvidenceTypes(policy, format);
  const authorityQueries = [],
    authorityFailures = [],
    unavailable = [],
    scope = documentAuthorityScope(sim, trust);
  let registration;
  if (format === 'CMS')
    registration = verifyRegistrationBinding(values.RegistrationAuthorization, values.Certificate, {
      raCertificate: trust.raCertificate,
      issuanceScope: trust.issuanceScope,
      subjectID: sim.subjectID,
      profileID: sim.profileID,
      policyHash: sim.policyHash,
      at: receipt.executedAt,
    });
  else {
    registration = evaluatedCheck(evaluation, 'integrity', () =>
      readControl(
        values.RegistrationAuthorization,
        'RegistrationAuthorization',
        trust.raCertificate,
      ),
    );
    requireThat(
      registration.schemaVersion === 2 &&
        credential &&
        equal(sha512(values.RegistrationAuthorization), credential.claims.ra_authorization_hash) &&
        (!policy.documentEvidence ||
          equal(
            H('RegistrationAuthorization', registration),
            credential.claims.ra_authorization_commitment,
          )) &&
        equal(registration.subjectID, sim.subjectID) &&
        registration.profileID === sim.profileID &&
        equal(registration.policyHash, sim.policyHash) &&
        equal(registration.spkiHash, sha512(spki(credential.publicKey))) &&
        Number.isSafeInteger(registration.issuedAt) &&
        registration.issuedAt <= credential.credentialIssuedAt &&
        Number.isSafeInteger(registration.expiresAt) &&
        registration.expiresAt > registration.issuedAt &&
        registration.expiresAt > credential.credentialIssuedAt &&
        registration.expiresAt - registration.issuedAt <= 300 &&
        equal(
          dcbor(snapshotIssuanceScope(registration.issuanceScope)),
          dcbor(snapshotIssuanceScope(trust.issuanceScope)),
        ),
      'DOCUMENT_REGISTRATION_BINDING',
    );
  }
  authorityQueries.push({
    certificate: trust.raCertificate,
    role: 'REGISTRATION_AUTHORITY',
    scope: issuanceAuthorityScope(registration),
    stateTime: registration.issuedAt,
    knowledgeTime,
  });
  const org = policy.documentEvidence?.organizationAuthorization ?? false;
  requireThat(
    org === (sim.profileID === 'CERTCONCORD-ORG-SEAL-v1'),
    'DOCUMENT_ORGANIZATION_PURPOSE',
  );
  if (!policy.documentEvidence) {
    evaluationPhase(evaluation, undefined);
    requireAuthorities(trust.authorityResolver, authorityQueries);
    return { subjectBinding: 'REGISTRATION_AUTHORIZATION' };
  }
  let authorization, authority;
  if (org) {
    evaluationPhase(evaluation, 'authorization');
    authority = trust.organizationAuthorities?.find((a) => equal(a.organizationID, sim.subjectID));
    requireThat(
      authority?.certificate && authority.statusCertificate,
      'DOCUMENT_ORGANIZATION_TRUST_REQUIRED',
    );
    authorization = evaluatedCheck(evaluation, 'integrity', () =>
      readControl(
        values.OrganizationAuthorization,
        'OrganizationAuthorization',
        authority.certificate,
      ),
    );
    verifyOrganizationAuthorizationBinding(authorization, {
      raw: values.OrganizationAuthorization,
      sim,
      activation,
      permit,
      receipt,
    });
  }
  let stateTime = receipt.executedAt,
    time = 'DECLARED_EXECUTION_TIME',
    timeResult,
    subsetFailure,
    revocation,
    heldFailure;
  // A classical token under the post-quantum subset, or a token without accuracy, is reported
  // after every remaining check: an INVALID result still wins, and the held result comes
  // before any other INDETERMINATE one wherever the later checks raise it.
  const subsetPrecedence = (callback) => {
    try {
      return callback();
    } catch (error) {
      throw heldFailure && verificationOutcome(error).overall === 'INDETERMINATE'
        ? heldFailure
        : error;
    }
  };
  if (policy.requireTrustedTime) {
    evaluationPhase(evaluation, 'time');
    requireThat(
      trust.timestamp?.certificate &&
        trust.timestamp.issuerKey &&
        typeof trust.timestamp.policy === 'string' &&
        typeof trust.timestamp.status === 'function',
      'DOCUMENT_TIMESTAMP_TRUST_REQUIRED',
    );
    const objects = Object.entries(values).map(([type, payload]) => ({ type, payload }));
    ({ info: timeResult, subsetFailure, revocation } = notingRevocation(
      values.DocumentTimestamp,
      evaluatedTimestampMark(evaluation),
      () =>
        evaluateTimestampToken(
          values.DocumentTimestamp,
          {
            ...trust.timestamp,
            imprint: documentTimestampImprint(format, objects),
            at: knowledgeTime,
            maxFutureSkew: 0,
          },
          { known: { policy: classical?.policy } },
          hold,
        ),
    ));
    const tsa = parseCertificate(trust.timestamp.certificate);
    // Without accuracy the token gives no upper bound and the package cannot be VALID. The
    // bound is still at or after genTime, and an accepted one is at or after the execution
    // time, so the checks below run at the later of the two: what fails there fails for every
    // accuracy. No bound is reported and nothing is covered by it.
    const bounded = timeResult.accuracy !== undefined,
      lower = bounded ? timeResult.poeLowerBound : timeResult.genTime,
      upper = bounded ? timeResult.poeUpperBound : timeResult.genTime;
    // The relying party's own proof of when these token bytes existed. A bound before the token's
    // own lower bound contradicts the token. A preserved document gives the bounds that hold
    // without the keys in doubt as `existedWithout`.
    const earliestProof = (read) => {
      const proof = classical
          ? classical.timestampProof
          : documentTimestampProof(trust.timestamp),
        bounds = proof && equal(proof.token, values.DocumentTimestamp) ? read(proof) : [];
      return Math.min(...bounds.filter((bound) => bound >= lower));
    };
    const existedBy = () => earliestProof((proof) => [proof.upperBound]),
      { existedWithout } = trust.timestamp,
      { failure: revoked, keyAtRiskFrom } = revocation({
        existedBy: existedWithout ? () => earliestProof(existedWithout) : existedBy,
      });
    // With the relying party's coverage source.
    if (revoked && verificationOutcome(revoked).overall === 'INVALID') throw revoked;
    // A preserved document gives with `keyDoubtedFrom` the time from which a CRL in another token puts
    // the key in doubt.
    const { keyDoubtedFrom } = trust.timestamp,
      unproven =
        keyDoubtedFrom !== undefined &&
        !(earliestProof(existedWithout ?? ((proof) => [proof.upperBound])) < keyDoubtedFrom)
          ? new VerificationError('TSA_REVOKED_NO_POE', 'INDETERMINATE', 'time')
          : undefined;
    heldFailure =
      subsetFailure ??
      revoked ??
      unproven ??
      (bounded
        ? undefined
        : new VerificationError('DOCUMENT_TIMESTAMP_ACCURACY_REQUIRED', 'INDETERMINATE', 'time'));
    requireThat(
      Number.isFinite(upper) &&
        upper <= knowledgeTime &&
        tsa.notBefore <= lower &&
        tsa.notAfter > upper,
      'DOCUMENT_TIMESTAMP_INTERVAL',
    );
    // At or after the end of the TSA certificate the token counts only with a proof that these
    // token bytes existed before that end. Such a bound is also before knowledgeTime. When a CRL
    // puts the key in doubt, a bound under that key proves nothing here either. The caller
    // raises this result after every other one, where the package would otherwise be VALID.
    const provenBy =
      existedWithout && (keyAtRiskFrom ?? keyDoubtedFrom) !== undefined
        ? earliestProof(existedWithout)
        : existedBy();
    if (knowledgeTime >= tsa.notAfter && !(provenBy < tsa.notAfter)) {
      const expired = new VerificationError(
        'DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE',
        'INDETERMINATE',
        'time',
      );
      if (classical) classical.timestampExpired = expired;
      else heldFailure ??= expired;
    }
    // S2 inputs for the caller. The imprint covers every leaf except the mutable ones, so a
    // post-quantum token covers the signature values inside them at its exact upper bound;
    // a classical token is itself a classical signature with no covering layer here.
    if (classical) {
      const algorithm = classicalKeyAlgorithm(tsa.publicKey);
      if (algorithm)
        classical.signatures.push({
          algorithm,
          role: 'DOCUMENT_TIMESTAMP',
          signature: () => cmsSignatureValue(values.DocumentTimestamp),
          certificate: trust.timestamp.certificate,
        });
      else if (bounded && postQuantumSubsetKey(tsa.publicKey))
        classical.cover = timestampUpperMicros(timeResult);
    }
    // The status callback answers for one time. A hold at genTime can be lifted before the
    // bound, so without a bound it is not asked.
    // Both sources are asked again for the time by which other evidence proves this token.
    const provenUntil = Math.min(
      existedWithout ? earliestProof(existedWithout) : existedBy(),
      knowledgeTime,
    );
    if (bounded) {
      const failure = statusSource(
        trust.timestamp.status,
        timestampStatusQuery(
          trust.timestamp.certificate,
          timeResult,
          values.DocumentTimestamp,
          knowledgeTime,
        ),
        'DOCUMENT_TIMESTAMP_STATUS',
        { postQuantumSubset: trust.timestamp.postQuantumSubset },
      ).revokedBy(provenUntil);
      if (failure) {
        evaluated(evaluation, 'time', failure.overall, failure.code);
        authorityFailures.push(failure);
      }
    }
    stateTime = bounded ? upper : Math.max(upper, receipt.executedAt);
    for (const time of bounded ? [lower, upper] : [upper])
      authorityQueries.push({
        certificate: trust.timestamp.certificate,
        role: 'TIMESTAMP_AUTHORITY',
        scope,
        stateTime: time,
        knowledgeTime,
      });
    if (bounded && provenUntil > upper)
      authorityQueries.push(existenceProbe(authorityQueries.at(-1), provenUntil));
    requireThat(
      receipt.executedAt <= stateTime &&
        sim.issuedAt <= stateTime &&
        sim.expiresAt > stateTime &&
        activation.issuedAt <= stateTime &&
        activation.expiresAt > stateTime &&
        permit.issuedAt <= stateTime &&
        permit.expiresAt > stateTime,
      'DOCUMENT_TIMESTAMP_OPERATION_WINDOW',
    );
    subsetPrecedence(() =>
      verifyState(
        stateTime,
        bounded
          ? {
              proofOfExistenceUpperBound: stateTime,
              proofUpperMicros: timestampUpperMicros(timeResult),
            }
          : undefined,
      ),
    );
    if (heldFailure) {
      evaluated(evaluation, 'time', heldFailure.overall, heldFailure.code);
      authorityFailures.push(heldFailure);
    }
    time = 'TRUSTED_PROOF_OF_EXISTENCE';
  }
  subsetPrecedence(() => {
    if (!org) return;
    evaluationPhase(evaluation, 'authorization');
    requireThat(
      authorization.issuedAt <= stateTime && authorization.expiresAt > stateTime,
      'DOCUMENT_ORGANIZATION_WINDOW',
    );
    evaluationPhase(evaluation, 'status');
    const status = readControl(
      values.OrganizationAuthorizationStatus,
      'OrganizationAuthorizationStatus',
      authority.statusCertificate,
    );
    const organizationQuery = {
      certificate: authority.certificate,
      role: 'ORGANIZATION_AUTHORITY',
      scope,
      stateTime,
      knowledgeTime,
    };
    authorityQueries.push(
      timeResult && timeResult.accuracy === undefined
        ? lowerBoundQuery(organizationQuery)
        : organizationQuery,
      ...statusAuthorityQueries(authority.statusCertificate, scope, status.publishedAt, knowledgeTime,
        trust.statusExistenceUpperBound ?? knowledgeTime),
    );
    requireThat(
      equal(status.authorizationID, authorization.authorizationID) &&
        equal(status.authorizationHash, sha512(values.OrganizationAuthorization)) &&
        equal(status.trustDomainID, sim.trustDomainID),
      'DOCUMENT_ORGANIZATION_STATUS_BINDING',
    );
    const result = evaluateStatus(status, {
      stateTime,
      knowledgeTime,
      scope: 'ORGANIZATION_AUTHORIZATION',
    });
    if (result.overall !== 'VALID')
      evaluated(evaluation, 'status', result.overall, 'DOCUMENT_ORGANIZATION_' + result.reason);
    if (result.overall === 'INDETERMINATE')
      unavailable.push('DOCUMENT_ORGANIZATION_' + result.reason);
    else if (result.overall !== 'VALID')
      authorityFailures.push(
        new AuthorityError({ ...result, reason: 'DOCUMENT_ORGANIZATION_' + result.reason }),
      );
  });
  evaluationPhase(evaluation, undefined);
  subsetPrecedence(() =>
    requireAuthorities(trust.authorityResolver, authorityQueries, unavailable, authorityFailures),
  );
  return {
    time,
    stateTime,
    ...(timeResult
      ? {
          proofOfExistenceUpperBound: stateTime,
          timestampGenerationTime: timeResult.genTime,
          timestampAccuracy: timeResult.accuracy,
          ...(timeResult.unevaluatedRevocation
            ? { timestampUnevaluatedRevocation: timeResult.unevaluatedRevocation }
            : {}),
        }
      : {}),
    subjectBinding: format === 'CMS' ? 'REGISTRATION_AUTHORIZATION' : 'NATIVE_MDOC',
    ...(org
      ? {
          organizationAuthorization: 'AUTHORITY_ATTESTED_OPERATION',
          actorType: authorization.actorType,
        }
      : {}),
  };
}
