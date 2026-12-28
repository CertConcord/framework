import { VerificationError } from './verification-result.mjs';

// RFC 5280 section 6.1.4 processes all three in an intermediate CA certificate. In the last
// certificate of a path only policyConstraints has an effect (section 6.1.5).
const processed = {
  LEAF: ['2.5.29.36'],
  CA: ['2.5.29.30', '2.5.29.36', '2.5.29.54'],
};
const prefixes = {
  X5C: 'X5C_',
  KEY_ATTESTATION: 'KEY_ATTESTATION_',
  TSA: 'TSA_',
  MTC: 'MTC_',
};

/**
 * The fault of a certificate with a constraint on its path that is not marked critical and that no
 * verifier here processes, or undefined: nameConstraints, policyConstraints or inhibitAnyPolicy in
 * an intermediate CA certificate, policyConstraints in the last certificate. A critical one is
 * refused where critical extensions are checked. `extensions` maps an OID to { critical, value },
 * as parseCertificate returns it, and `role` selects the prefix of the reason. `place` is LEAF or
 * CA; a trust anchor is not part of the path (section 6.1), so its extensions are not read.
 */
export function pathConstraintFault(extensions, role, place) {
  if (!processed[place]?.some((id) => extensions.get(id)?.critical === false)) return undefined;
  return new VerificationError(
    (prefixes[role] ?? '') + 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
    'UNSUPPORTED',
    role === 'TSA' ? 'time' : 'issuerTrust',
  );
}
/** The fault of an end-entity certificate to be issued: a critical constraint is refused too. */
export const issuedConstraintFault = (extensions) =>
  pathConstraintFault(
    new Map([...extensions].map(([id, entry]) => [id, { ...entry, critical: false }])),
    'TARGET',
    'LEAF',
  );
