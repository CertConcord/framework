import { oidText, parseDER } from './core.mjs';
import { pathConstraintFault } from './path-constraints.mjs';
import { VerificationError, evaluated, verificationOutcome } from './verification-result.mjs';

const BASIC_CONSTRAINTS = '2.5.29.19',
  CRL_DISTRIBUTION_POINTS = '2.5.29.31',
  FRESHEST_CRL = '2.5.29.46',
  NO_REVOCATION_AVAILABLE = '2.5.29.56',
  AUTHORITY_INFORMATION_ACCESS = '1.3.6.1.5.5.7.1.1',
  OCSP_ACCESS = '1.3.6.1.5.5.7.48.1';

const wellFormed = (condition) => {
  if (!condition) throw new Error('Malformed extension');
};
function assertsCA(extension) {
  if (!extension) return false;
  const constraints = parseDER(extension.value);
  wellFormed(constraints.tag === 0x30 && Array.isArray(constraints.children));
  const [first] = constraints.children;
  return first?.tag === 0x01 && first.value.some((byte) => byte !== 0);
}
function namesOCSP(extension) {
  if (!extension) return false;
  const access = parseDER(extension.value);
  wellFormed(
    access.tag === 0x30 &&
      access.children?.length > 0 &&
      access.children.every(
        (entry) =>
          entry.tag === 0x30 && entry.children?.length === 2 && entry.children[0].tag === 0x06,
      ),
  );
  return access.children.some((entry) => oidText(entry.children[0]) === OCSP_ACCESS);
}

/**
 * The fault of a certificate with RFC 9608 noRevAvail, or undefined. Section 3 forbids noRevAvail
 * in a CA certificate and together with CRL distribution points, Freshest CRL or an OCSP location,
 * and a relying party has to treat such a certificate as invalid. A value other than NULL, and
 * basic constraints or authority information access that cannot be read beside noRevAvail, have
 * the code `malformed`. `extensions` maps an OID to { critical, value }, as parseCertificate
 * returns it, and `role` is the prefix of the reason.
 */
export function noRevocationFault(extensions, role, malformed = 'CERTIFICATE_EXTENSION') {
  const entry = extensions.get(NO_REVOCATION_AVAILABLE);
  if (!entry) return undefined;
  const fault = (code) =>
    new VerificationError(code, 'INVALID', role === 'TSA' ? 'time' : 'issuerTrust');
  let ca, ocsp;
  try {
    wellFormed(entry.value.length === 2 && entry.value[0] === 0x05 && entry.value[1] === 0);
    ca = assertsCA(extensions.get(BASIC_CONSTRAINTS));
    ocsp = namesOCSP(extensions.get(AUTHORITY_INFORMATION_ACCESS));
  } catch {
    return fault(malformed);
  }
  return ca || ocsp || extensions.has(CRL_DISTRIBUTION_POINTS) || extensions.has(FRESHEST_CRL)
    ? fault(role + '_NO_REVOCATION_CONFLICT')
    : undefined;
}

// Each hold with the list that it writes to, and whether it notes path constraints only.
const holds = new WeakMap();
function noting(faults, constraintsOnly) {
  const hold = (extensions, role, { malformed, place } = {}) => {
    const contradiction = noRevocationFault(extensions, role, malformed),
      constraint = pathConstraintFault(extensions, role, place);
    if (constraint) faults.push(constraint);
    if (contradiction && constraintsOnly) throw contradiction;
    if (contradiction) faults.push(contradiction);
  };
  holds.set(hold, { faults, constraintsOnly });
  return hold;
}
const isHold = (hold) => {
  if (!holds.has(hold)) throw new TypeError('A hold comes from faultHold or reportingFaults');
  return holds.get(hold);
};
/**
 * `hold(extensions, role, { malformed, place })` notes the faults of one certificate in `faults`
 * instead of raising them: a contradiction about revocation, and with `place` a path constraint
 * that is not processed (path-constraints.mjs). The owner of `faults` has to report them. Use
 * reportingFaults unless the faults are reported as separate checks.
 */
export function faultHold() {
  const faults = [];
  return { hold: noting(faults, false), faults };
}
/** Notes faults of another list with `hold`. */
export const noteFaults = (hold, faults) => isHold(hold).faults.push(...faults);
/** Whether a fault is noted, so that the caller does not ask or sign for what it will refuse. */
export const hasFaults = (hold) => isHold(hold).faults.length > 0;
/** A hold for the same list that raises a contradiction about revocation at once. */
export const constraintsOnly = (hold) => noting(isHold(hold).faults, true);

/** The fault to report first: a contradiction is INVALID, a path constraint is UNSUPPORTED. */
export const firstFault = (faults) =>
  faults.find(({ overall }) => overall === 'INVALID') ?? faults[0];
// An INVALID result keeps its reason, and so does one with the same outcome as the fault.
function reported(faults, error) {
  const fault = firstFault(faults),
    { overall } = verificationOutcome(error);
  return !fault || overall === 'INVALID' || overall === fault.overall ? error : fault;
}

/**
 * Runs a verification that notes certificate faults with `hold`, and reports the first one after
 * everything else: an INVALID result that the verification raises, a revocation for example, keeps
 * its reason, and a weaker or a successful result does not hide the fault. With the `outer` hold of
 * a caller, the faults go to that caller, which reports them the same way.
 */
export function reportingFaults(outer, verify, evaluation) {
  const target = outer === undefined ? undefined : isHold(outer);
  if (target && !target.constraintsOnly) return verify(outer);
  const { hold, faults } = faultHold(),
    own = () => (target ? faults.filter(({ overall }) => overall === 'INVALID') : faults);
  let value;
  try {
    value = verify(hold);
  } catch (error) {
    throw reported(own(), error);
  } finally {
    target?.faults.push(...faults.filter((fault) => !own().includes(fault)));
    for (const { dimension, overall, code } of own())
      evaluated(evaluation, dimension, overall, code);
  }
  if (own().length) throw firstFault(own());
  return value;
}

/**
 * As reportingFaults for path constraints only, for a verification whose certificate check raises a
 * contradiction about revocation at once. `verify` returns before anything is stored or accepted.
 */
export function reportingConstraints(outer, verify) {
  return outer === undefined
    ? reportingFaults(undefined, (hold) => verify(constraintsOnly(hold)))
    : verify(constraintsOnly(outer));
}
/** reportingConstraints for an asynchronous verification. */
export async function reportingConstraintsAsync(verify) {
  const { hold, faults } = faultHold();
  let value;
  try {
    value = await verify(constraintsOnly(hold));
  } catch (error) {
    throw reported(faults, error);
  }
  if (faults.length) throw firstFault(faults);
  return value;
}
