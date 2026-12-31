import { ProtocolError, PublicKeyAlgorithmError } from './core.mjs';
import { AuthorityError, requireAuthority } from './authority-history.mjs';
import { MdocValidationError } from './vendor/mdoc-signing/errors.mjs';

export const verificationDimensions = Object.freeze([
  'integrity',
  'issuerTrust',
  'qualification',
  'keyBinding',
  'authorization',
  'status',
  'time',
  'transparency',
]);
const outcomes = ['VALID', 'INDETERMINATE', 'UNSUPPORTED', 'INVALID'];
// Two faults of a certificate are reported after every other result with the same outcome: a
// contradiction about revocation (RFC 9608 section 3, INVALID), so that it does not hide a
// revocation, and a path constraint that is not processed (UNSUPPORTED).
export const isReportedLast = (reason) =>
  typeof reason === 'string' &&
  (reason.endsWith('_NO_REVOCATION_CONFLICT') ||
    /^(?:(?:X5C|KEY_ATTESTATION|TSA|MTC)_)?CERTIFICATE_CONSTRAINTS_UNSUPPORTED$/.test(reason));
/** The first entry with this outcome; one that is reported last only where there is no other. */
export function firstWithOutcome(entries, overall) {
  const found = entries.filter((entry) => entry?.overall === overall);
  return found.find((entry) => !isReportedLast(entry.reason)) ?? found[0];
}
/** Whether an outcome replaces an earlier one: a worse one does, and so does another reason. */
export const outranks = (next, previous) =>
  outcomes.indexOf(next.overall) > outcomes.indexOf(previous.overall) ||
  (next.overall === previous.overall &&
    isReportedLast(previous.reason) &&
    !isReportedLast(next.reason));
// A dimension the selected path does not produce. It is reported, never folded into overall.
export const NOT_APPLICABLE = 'NOT_APPLICABLE';
const dimensionValues = [...outcomes, NOT_APPLICABLE];
export const coreRevision = 'draft-03';

/** Fixed result identity shared by independently selected verification operations. */
export function verificationResult({
  overall,
  reason,
  profile = null,
  dimensions = {},
  ...details
}) {
  if (
    !outcomes.includes(overall) ||
    typeof reason !== 'string' ||
    !reason.length ||
    !(profile === null || (typeof profile === 'string' && profile.length > 0))
  )
    throw new ProtocolError('VERIFICATION_RESULT_SHAPE');
  const evaluated = {};
  for (const [name, value] of Object.entries(dimensions)) {
    if (
      !verificationDimensions.includes(name) ||
      !dimensionValues.includes(value?.overall) ||
      typeof value.reason !== 'string' ||
      !value.reason.length
    )
      throw new ProtocolError('VERIFICATION_RESULT_DIMENSION');
    evaluated[name] = Object.freeze({ overall: value.overall, reason: value.reason });
  }
  return Object.freeze({
    ...details,
    overall,
    reason,
    coreRevision,
    profile,
    dimensions: Object.freeze(evaluated),
  });
}
const unavailable = new Set([
  'ECP_MISSING_OBJECT',
  'ACTIVATION_QUALIFICATION_ISSUERS_MISSING',
  'ECP_STATUS_STALE',
  'ECP_STATUS_UNKNOWN',
  'STATUS_LIST_STALE',
  'STATUS_LIST_MISSING',
  'STATUS_LIST_NOT_YET_KNOWN',
  'DOCUMENT_ORGANIZATION_STATUS_STALE',
  'DOCUMENT_ORGANIZATION_STATUS_UNKNOWN',
  'DOCUMENT_TIMESTAMP_ACCURACY_REQUIRED',
  'DETACHED_CONTENT_MISSING',
  'PASSKEY_STATUS_REQUIRED',
  'EXECUTION_STATUS_REQUIRED',
]);
const unsupported = new Set([
  'SDK_UNSUPPORTED_PROFILE',
  'ECP_UNSUPPORTED_SCHEMA',
  'ACTIVATION_EVIDENCE_UNSUPPORTED',
]);

/** A capability outcome chosen by a verification boundary, never by evidence text. */
export class VerificationError extends ProtocolError {
  constructor(code, overall, dimension) {
    super(code);
    this.overall = outcomes.includes(overall) ? overall : 'INVALID';
    if (verificationDimensions.includes(dimension)) this.dimension = dimension;
  }
}

export function verificationOutcome(error) {
  // Only these implementation-owned classes carry a typed outcome. Arbitrary
  // objects, callback exceptions and reason substrings cannot supply a verdict.
  const typed =
    error instanceof VerificationError ||
    error instanceof PublicKeyAlgorithmError ||
    error instanceof AuthorityError ||
    error instanceof MdocValidationError;
  const code =
    error instanceof ProtocolError || error instanceof MdocValidationError
      ? error.code
      : 'MALFORMED_EVIDENCE';
  const reason = typeof code === 'string' && code.length > 0 ? code : 'VERIFICATION_FAILURE';
  return Object.freeze({
    overall:
      typed && outcomes.includes(error.overall) && error.overall !== 'VALID'
        ? error.overall
        : unavailable.has(reason)
          ? 'INDETERMINATE'
          : unsupported.has(reason)
            ? 'UNSUPPORTED'
            : 'INVALID',
    reason,
  });
}

const authorityDimension = Object.freeze({
  ISSUER: 'issuerTrust',
  DOCUMENT_SEAL: 'issuerTrust',
  REGISTRATION_AUTHORITY: 'qualification',
  KEY_BINDING_AUTHORITY: 'keyBinding',
  PERMIT_AUTHORITY: 'authorization',
  RECEIPT_AUTHORITY: 'authorization',
  EXECUTION_BINDING_AUTHORITY: 'authorization',
  ORGANIZATION_AUTHORITY: 'authorization',
  STATUS_AUTHORITY: 'status',
  TIMESTAMP_AUTHORITY: 'time',
  TRANSPARENCY_LOG: 'transparency',
});
const missingDimension = Object.freeze({
  DocumentTimestamp: 'time',
  RegistrationAuthorization: 'qualification',
  CertificateStatus: 'status',
  CredentialStatusList: 'status',
  OrganizationAuthorizationStatus: 'status',
  OperationPermit: 'authorization',
  ExecutionReceipt: 'authorization',
  ActivationEvidence: 'authorization',
});
// A fixed eight-slot record for this verifier. It is not an evidence graph and
// cannot schedule checks or turn partial facts into an acceptance decision.
export class VerificationEvaluation {
  #dimensions = new Map();
  #observedErrors = new WeakSet();
  #phase;
  // The mark of the document timestamp, for a result that is not VALID.
  timestampUnevaluatedRevocation;
  phase(dimension) {
    this.#phase = dimension;
  }
  missing(types) {
    for (const type of types)
      this.observe(missingDimension[type], 'INDETERMINATE', 'ECP_MISSING_OBJECT');
    if (types.length) this.#phase = undefined;
  }
  observe(dimension, overall, reason) {
    if (
      !verificationDimensions.includes(dimension) ||
      !outcomes.includes(overall) ||
      typeof reason !== 'string' ||
      !reason.length
    )
      return;
    const previous = this.#dimensions.get(dimension);
    if (!previous || previous.overall === NOT_APPLICABLE || outranks({ overall, reason }, previous))
      this.#dimensions.set(dimension, Object.freeze({ overall, reason }));
  }
  failure(error, dimension = this.#phase) {
    // Only propagation of the same Error can be redundant. Two checks may have
    // the same code and outcome in different dimensions and both must survive.
    const object = error !== null && (typeof error === 'object' || typeof error === 'function');
    if (object && arguments.length < 2 && this.#observedErrors.has(error)) return;
    if (object) this.#observedErrors.add(error);
    const outcome = verificationOutcome(error);
    this.observe(
      error instanceof VerificationError ? (error.dimension ?? dimension) : dimension,
      outcome.overall,
      outcome.reason,
    );
  }
  authority(resolver) {
    if (typeof resolver !== 'function') return resolver;
    return (query) => {
      const role = query.role;
      let input;
      try {
        input = resolver(query);
      } catch (error) {
        this.failure(error, authorityDimension[role]);
        throw error;
      }
      let decision;
      try {
        const admitted = requireAuthority(() => input, query);
        const reason = Object.getOwnPropertyDescriptor(admitted, 'reason');
        decision =
          reason &&
          Object.hasOwn(reason, 'value') &&
          typeof reason.value === 'string' &&
          reason.value.length
            ? admitted
            : { overall: 'INDETERMINATE', reason: 'AUTHORITY_DECISION_MISSING' };
      } catch (error) {
        if (!(error instanceof AuthorityError)) throw error;
        decision = {
          overall: error.overall,
          reason:
            typeof error.code === 'string' && error.code.length
              ? error.code
              : 'AUTHORITY_DECISION_MISSING',
        };
      }
      // Quorum members are assessed as a set: an unused rejected vote must not
      // poison a sufficient set of independently admitted operators.
      if (decision && decision.overall !== 'VALID')
        this.observe(authorityDimension[role], decision.overall, decision.reason);
      return decision;
    };
  }
  // After a completed path: mark a dimension it did not produce. Any observed outcome wins.
  notApplicable(dimension, reason) {
    if (
      verificationDimensions.includes(dimension) &&
      typeof reason === 'string' &&
      reason.length &&
      !this.#dimensions.has(dimension)
    )
      this.#dimensions.set(dimension, Object.freeze({ overall: NOT_APPLICABLE, reason }));
  }
  result() {
    return Object.freeze(Object.fromEntries(this.#dimensions));
  }
}

export function evaluationPhase(evaluation, dimension) {
  if (evaluation instanceof VerificationEvaluation) evaluation.phase(dimension);
}
export function evaluationMissing(evaluation, types) {
  if (evaluation instanceof VerificationEvaluation) evaluation.missing(types);
}
export function evaluated(evaluation, dimension, overall, reason) {
  if (evaluation instanceof VerificationEvaluation) evaluation.observe(dimension, overall, reason);
}
/** The `note` of notingRevocation for the document timestamp. */
export function evaluatedTimestampMark(evaluation) {
  return (mark) => {
    if (evaluation instanceof VerificationEvaluation)
      evaluation.timestampUnevaluatedRevocation = mark;
  };
}
export function evaluatedCheck(evaluation, dimension, callback) {
  try {
    return callback();
  } catch (error) {
    if (evaluation instanceof VerificationEvaluation) evaluation.failure(error, dimension);
    throw error;
  }
}
