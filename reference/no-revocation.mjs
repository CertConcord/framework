import { oidText, parseDER } from './core.mjs';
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

const holds = new WeakSet();
/**
 * `hold(extensions, role, malformed)` notes the fault of one certificate in `faults` instead of
 * raising it. The owner of `faults` has to report them. Use reportingFaults unless the faults are
 * reported as separate checks.
 */
export function faultHold() {
  const faults = [];
  const hold = (...certificate) => {
    const fault = noRevocationFault(...certificate);
    if (fault) faults.push(fault);
  };
  holds.add(hold);
  return { hold, faults };
}

/**
 * Runs a verification that notes certificate faults with `hold`, and reports the first one after
 * everything else: an INVALID result that the verification raises, a revocation for example, keeps
 * its reason, and a weaker or a successful result does not hide the fault. With the `outer` hold of
 * a caller, the faults go to that caller, which reports them the same way.
 */
export function reportingFaults(outer, verify, evaluation) {
  if (outer !== undefined) {
    if (!holds.has(outer)) throw new TypeError('A hold comes from faultHold or reportingFaults');
    return verify(outer);
  }
  const { hold, faults } = faultHold();
  let value;
  try {
    value = verify(hold);
  } catch (error) {
    if (!faults.length || verificationOutcome(error).overall === 'INVALID') throw error;
    throw faults[0];
  } finally {
    for (const { dimension, overall, code } of faults)
      evaluated(evaluation, dimension, overall, code);
  }
  if (faults.length) throw faults[0];
  return value;
}
