import {
  ProtocolError, requireThat, fields, statusLifetimeAdmitted, dcbor, decodeCBOR, equal, keyID, publicFromDER, parseDER, intValue,
} from './core.mjs';
import { parseCertificate } from './pki.mjs';
import { isPromise, isProxy } from 'node:util/types';

export const authorityRoles = Object.freeze([
  'REGISTRATION_AUTHORITY', 'ISSUER', 'PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY',
  'STATUS_AUTHORITY', 'TIMESTAMP_AUTHORITY', 'ORGANIZATION_AUTHORITY',
  'EXECUTION_BINDING_AUTHORITY', 'KEY_BINDING_AUTHORITY', 'RECOVERY_AUTHORITY',
  'DOCUMENT_SEAL', 'TRANSPARENCY_LOG', 'COSIGNER', 'MIRROR', 'ARCHIVE_CUSTODIAN',
]);
const copy = (value) => decodeCBOR(dcbor(value));
const time = (value) => Number.isSafeInteger(value) && value >= 0;
const instant = (value) => Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER;
const result = (overall, reason, extra = {}) => Object.freeze({ overall, reason, ...extra });
const same = (a, b) => equal(dcbor(a), dcbor(b));
const scopeKeys = new Set(['trustDomainID', 'profileID', 'issuerID', 'representation', 'purpose']);

function validScope(scope) {
  return scope && !Array.isArray(scope) &&
    Buffer.isBuffer(scope.trustDomainID) && scope.trustDomainID.length === 32 &&
    Object.entries(scope).every(([key, value]) => scopeKeys.has(key) &&
      (key === 'trustDomainID' || (typeof value === 'string' && value.length > 0)));
}

function rsaPublicMaterial(key) {
  const spki = parseDER(key.export({ type: 'spki', format: 'der' }));
  if (spki.tag !== 0x30 || spki.children.length !== 2 || spki.children[0].tag !== 0x30 ||
      spki.children[1].tag !== 3 || spki.children[1].value[0] !== 0) return null;
  const material = parseDER(spki.children[1].value.subarray(1));
  if (material.tag !== 0x30 || material.children.length !== 2 || !material.children.every(value =>
    value.tag === 2 && !(value.value[0] & 128) && intValue(value) > 0n)) return null;
  return material.raw;
}

// Only key-wide negative evidence uses mathematical equivalence. Keep the
// original SPKI, KeyID and algorithm restrictions for every positive decision.
export function equivalentPublicKey(left, right) {
  if (left.asymmetricKeyType === right.asymmetricKeyType && left.equals(right)) return true;
  const isRSA = key => key.asymmetricKeyType === 'rsa' || key.asymmetricKeyType === 'rsa-pss';
  if (!isRSA(left) || !isRSA(right)) return false;
  const a = rsaPublicMaterial(left), b = rsaPublicMaterial(right);
  return a !== null && b !== null && equal(a, b);
}

/** Evaluate an already authenticated status statement; this function does not authenticate it. */
export function authorityStatus(statement, { authorityID, trustDomainID, stateTime, knowledgeTime }) {
  if (!statement) return result('INDETERMINATE', 'AUTHORITY_STATUS_MISSING');
  try {
    fields(statement, ['authorityID', 'trustDomainID', 'scope', 'status', 'publishedAt', 'nextUpdate'],
      ['effectiveTime', 'compromiseStart', 'critical']);
  } catch { return result('INVALID', 'AUTHORITY_STATUS_SCHEMA'); }
  if (!equal(statement.authorityID, authorityID) || !equal(statement.trustDomainID, trustDomainID))
    return result('INVALID', 'AUTHORITY_STATUS_BINDING');
  if (!instant(stateTime) || !instant(knowledgeTime) || stateTime > knowledgeTime ||
      statement.scope !== 'AUTHORITY' || !time(statement.publishedAt) ||
      !time(statement.nextUpdate) || statement.nextUpdate <= statement.publishedAt)
    return result('INVALID', 'AUTHORITY_STATUS_SCHEMA');
  if (!statusLifetimeAdmitted(statement.publishedAt, statement.nextUpdate))
    return result('INVALID', 'STATUS_LIFETIME');
  if (statement.publishedAt > knowledgeTime)
    return result('INDETERMINATE', 'AUTHORITY_STATUS_NOT_YET_KNOWN');
  if (statement.status === 'REVOKED') {
    if (!time(statement.effectiveTime) ||
        (statement.compromiseStart !== undefined && !time(statement.compromiseStart)))
      return result('INVALID', 'AUTHORITY_STATUS_SCHEMA');
    if (Math.min(statement.effectiveTime, statement.compromiseStart ?? Infinity) <= stateTime)
      return result('INVALID', 'AUTHORITY_REVOKED', { status: 'REVOKED' });
  }
  if (statement.critical !== undefined) {
    if (!Array.isArray(statement.critical) || !statement.critical.every((item) => typeof item === 'string'))
      return result('INVALID', 'AUTHORITY_STATUS_SCHEMA');
    if (statement.critical.length) return result('UNSUPPORTED', 'AUTHORITY_STATUS_CRITICAL_UNSUPPORTED');
  }
  if (statement.nextUpdate <= knowledgeTime)
    return result('INDETERMINATE', 'AUTHORITY_STATUS_STALE', { status: 'STALE' });
  if (!['GOOD', 'REVOKED'].includes(statement.status))
    return result('INDETERMINATE', 'AUTHORITY_STATUS_UNKNOWN', { status: 'UNKNOWN' });
  return result('VALID', 'AUTHORITY_STATUS_GOOD', { status: 'GOOD', coverageUntil: statement.nextUpdate });
}

/**
 * Build an immutable relying-party authority selection. Records and status callbacks
 * are authenticated external policy inputs, never inferred from evidence or pins.
 * A scope containing only trustDomainID explicitly grants the role throughout that domain.
 */
export function createAuthorityResolver({ trustDomainID, authorities }) {
  requireThat(Buffer.isBuffer(trustDomainID) && trustDomainID.length === 32 &&
    Array.isArray(authorities), 'AUTHORITY_CONFIGURATION');
  const domain = Buffer.from(trustDomainID);
  const records = authorities.map((input) => {
    const { status, ...fields } = input;
    const record = copy(fields);
    validateRecordFields(record);
    requireThat(['CERTIFICATE', 'RAW_KEY'].includes(record.mode) &&
      time(record.knownAt) &&
      time(record.validFrom) && time(record.validUntil) && record.validUntil > record.validFrom &&
      Array.isArray(record.roles) && record.roles.length > 0 &&
      new Set(record.roles).size === record.roles.length &&
      record.roles.every((role) => authorityRoles.includes(role)) &&
      Array.isArray(record.scopes) && record.scopes.length > 0 &&
      record.scopes.every((scope) => validScope(scope) && equal(scope.trustDomainID, domain)),
    'AUTHORITY_CONFIGURATION');
    let certificate, publicKey;
    if (record.mode === 'CERTIFICATE') {
      requireThat(Buffer.isBuffer(record.certificate) && !record.publicKeyDER, 'AUTHORITY_CERTIFICATE');
      certificate = parseCertificate(record.certificate);
      publicKey = certificate.publicKey;
    } else {
      requireThat(Buffer.isBuffer(record.publicKeyDER) && !record.certificate, 'AUTHORITY_RAW_KEY');
      publicKey = publicFromDER(record.publicKeyDER);
    }
    if (record.algorithmValidUntil !== undefined)
      requireThat(time(record.algorithmValidUntil), 'AUTHORITY_ALGORITHM_DEADLINE');
    return { ...record, parsed: certificate, publicKey, keyID: keyID(publicKey),
      status: typeof status === 'function' ? status : status === undefined ? undefined : copy(status) };
  });
  return Object.freeze((query) => {
    const { certificate, publicKeyDER, role, scope, stateTime, knowledgeTime } = query ?? {};
    if (!instant(stateTime) || !instant(knowledgeTime) || stateTime > knowledgeTime)
      return result('INVALID', 'AUTHORITY_TIME');
    if (!validScope(scope) || !equal(scope.trustDomainID, domain))
      return result('INVALID', 'AUTHORITY_SCOPE');
    if (!authorityRoles.includes(role)) return result('UNSUPPORTED', 'AUTHORITY_ROLE_UNSUPPORTED');
    let requestedKey, requestedKeyID;
    try {
      requestedKey = certificate ? parseCertificate(certificate).publicKey : publicFromDER(publicKeyDER);
      requestedKeyID = keyID(requestedKey);
    } catch { return result('INVALID', 'AUTHORITY_IDENTITY'); }
    const keyRecords = records.filter((r) => equal(r.keyID, requestedKeyID));
    const knownKeyRecords = keyRecords.filter((r) => r.knownAt <= knowledgeTime);
    const statusCache = new Map();
    const statusFor = (record) => {
      if (statusCache.has(record)) return statusCache.get(record);
      let status, decision;
      try {
        // Times stay plain numbers: RFC 3161 accuracy can make them fractional,
        // and deterministic CBOR carries only integers.
        status = typeof record.status === 'function'
          ? record.status({ ...copy({ authorityID: record.keyID, role, scope }), stateTime, knowledgeTime })
          : record.status;
      } catch { decision = result('INDETERMINATE', 'AUTHORITY_STATUS_UNAVAILABLE'); }
      if (!decision && status?.then) decision = result('INDETERMINATE', 'AUTHORITY_STATUS_UNAVAILABLE');
      if (!decision && status?.overall && status.overall !== 'VALID')
        decision = ['INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(status.overall)
          ? result(status.overall, status.reason ?? 'AUTHORITY_STATUS_UNAVAILABLE')
          : result('INVALID', 'AUTHORITY_STATUS_SCHEMA');
      decision ??= authorityStatus(status, { authorityID: record.keyID, trustDomainID: domain, stateTime, knowledgeTime });
      statusCache.set(record, decision);
      return decision;
    };
    // AUTHORITY revocation concerns the admitted key, across roles and renewals.
    const revoked = knownKeyRecords.map(statusFor).find((decision) => decision.reason === 'AUTHORITY_REVOKED');
    if (revoked) return revoked;
    // A compromise known for the same key under another encoding is an established failure
    // for every query, decided before any missing or not yet known appointment. This
    // negative evidence never admits an unselected encoding or certificate.
    const equivalentRevoked = records.find((record) => record.knownAt <= knowledgeTime &&
      !equal(record.keyID, requestedKeyID) &&
      equivalentPublicKey(record.publicKey, requestedKey) &&
      statusFor(record).overall === 'INVALID' && statusFor(record).reason === 'AUTHORITY_REVOKED');
    if (equivalentRevoked) return statusFor(equivalentRevoked);
    // This listed role may appear in an appointment but grants no query in draft 03.
    if (role === 'KEY_BINDING_AUTHORITY') return result('INVALID', 'AUTHORITY_ROLE');
    const identities = keyRecords.filter((r) => r.mode === 'RAW_KEY' || equal(r.certificate, certificate));
    if (!identities.length) return result('INDETERMINATE', 'AUTHORITY_MISSING');
    const known = identities.filter((r) => r.knownAt <= knowledgeTime);
    if (!known.length) return result('INDETERMINATE', 'AUTHORITY_NOT_YET_KNOWN');
    const roles = known.filter((r) => r.roles.includes(role));
    if (!roles.length) return result('INVALID', 'AUTHORITY_ROLE');
    const scoped = roles.filter((r) => r.scopes.some((grant) =>
      Object.entries(grant).every(([key, value]) => Object.hasOwn(scope, key) && same(value, scope[key]))));
    if (!scoped.length) return result('INVALID', 'AUTHORITY_SCOPE');
    const active = scoped.filter((r) => stateTime >= r.validFrom && stateTime < r.validUntil &&
      (!r.parsed || (stateTime >= r.parsed.notBefore && stateTime <= r.parsed.notAfter)));
    if (!active.length && scoped.every((r) => stateTime < Math.max(r.validFrom, r.parsed?.notBefore ?? 0)))
      return result('INVALID', 'AUTHORITY_NOT_YET_VALID');
    if (!active.length) return result('INVALID', 'AUTHORITY_EXPIRED');
    const outcomes = active.map((record) => {
      if (record.algorithmValidUntil !== undefined && stateTime >= record.algorithmValidUntil)
        return result('INVALID', 'AUTHORITY_ALGORITHM_EXPIRED');
      const outcome = statusFor(record);
      return outcome.overall === 'VALID'
        ? result('VALID', 'AUTHORITY_ADMITTED', { role, mode: record.mode, coverageUntil: outcome.coverageUntil })
        : outcome;
    });
    // Several active appointments conflict, but an established INVALID or a required
    // UNSUPPORTED capability among them still takes precedence (trust-core).
    return outcomes.find((outcome) => outcome.overall === 'INVALID') ??
      outcomes.find((outcome) => outcome.overall === 'UNSUPPORTED') ??
      (active.length > 1 ? result('INDETERMINATE', 'AUTHORITY_CONFLICT') : outcomes[0]);
  });
}

/**
 * Status-signer queries for an authenticated status statement. publishedAt is
 * self-declared, so the signer is admitted at that claim and again at the statement's
 * existence upper bound: knowledgeTime for a refreshable leaf, or an earlier
 * authenticated proof-of-existence bound the caller selected. A key known to be
 * compromised by that bound cannot backdate a statement.
 */
export function statusAuthorityQueries(certificate, scope, publishedAt, knowledgeTime,
  existenceUpperBound = knowledgeTime) {
  requireThat(instant(existenceUpperBound) && existenceUpperBound <= knowledgeTime,
    'STATUS_EXISTENCE_BOUND');
  if (!(publishedAt <= knowledgeTime)) return [];
  const query = { certificate, role: 'STATUS_AUTHORITY', scope, stateTime: publishedAt, knowledgeTime };
  if (publishedAt === existenceUpperBound) return [query];
  const probe = { ...query, stateTime: existenceUpperBound };
  revocationProbes.add(probe);
  return [query, probe];
}

// A revocation probe asks only whether the key is known compromised at its stateTime.
// Ordinary appointment or certificate expiry after the claimed time is not evidence
// of backdating, so only AUTHORITY_REVOKED from a probe rejects. A probe whose status could
// not be obtained is INDETERMINATE, not a status that records no revocation.
const revocationProbes = new WeakSet();
const probeExpiry = Object.freeze(['AUTHORITY_EXPIRED', 'AUTHORITY_ALGORITHM_EXPIRED']);
export const isRevocationProbe = (query) => revocationProbes.has(query);
/** A revocation probe for the same authority at a later existence bound. */
export function revocationProbe(query, stateTime) {
  const probe = { ...query, stateTime };
  revocationProbes.add(probe);
  return probe;
}
/** Keep the probe role on a defensive copy of a probe query. */
export function copyRevocationProbe(query, copy) {
  if (revocationProbes.has(query) && copy && typeof copy === 'object') revocationProbes.add(copy);
  return copy;
}

// The stateTime of a lower-bound query is the earliest time the unknown state time can have.
// Revocation, expiry, role and scope failures there hold at every later time. An appointment
// that is not yet valid there may still begin before the state time, so that alone is open.
const lowerBoundQueries = new WeakSet();
/** Mark a query whose stateTime is only a lower bound of the state time. */
export function lowerBoundQuery(query) {
  lowerBoundQueries.add(query);
  return query;
}

function validateRecordFields(record) {
  fields(record, ['mode', 'knownAt', 'validFrom', 'validUntil', 'roles', 'scopes'],
    ['certificate', 'publicKeyDER', 'algorithmValidUntil']);
}

export class AuthorityError extends ProtocolError {
  constructor(outcome) {
    super(outcome.reason);
    this.overall = outcome.overall;
  }
}

function selectedAuthorityRole(query) {
  if (!query || (typeof query !== 'object' && typeof query !== 'function'))
    return { reserved: false, unstable: false };
  try {
    if (isProxy(query))
      return { reserved: query.role === 'KEY_BINDING_AUTHORITY', unstable: true };
    const own = Object.getOwnPropertyDescriptor(query, 'role');
    if (own && Object.hasOwn(own, 'value'))
      return { reserved: own.value === 'KEY_BINDING_AUTHORITY', unstable: false };
    if (!own && !('role' in query)) return { reserved: false, unstable: false };
    return { reserved: query.role === 'KEY_BINDING_AUTHORITY', unstable: true };
  } catch {
    return { reserved: false, unstable: true };
  }
}

export function requireAuthority(resolver, query) {
  // Fix the selected role before an external callback can edit or re-read the query.
  const role = selectedAuthorityRole(query);
  const reservedRole = role.reserved;
  const rejectReservedRole = () => {
    throw new AuthorityError(result('INVALID', 'AUTHORITY_ROLE'));
  };
  if (role.unstable && !reservedRole)
    throw new AuthorityError(result('INDETERMINATE', 'AUTHORITY_DECISION_MISSING'));
  let outcome;
  try {
    outcome = typeof resolver === 'function'
      ? resolver(query)
      : result('INDETERMINATE', 'AUTHORITY_RESOLVER_REQUIRED');
  } catch (error) {
    if (reservedRole) rejectReservedRole();
    // An implementation-owned error keeps its code and outcome. Any other exception is a
    // resolver that could not answer, so it is INDETERMINATE and joins the other members'
    // failures.
    if (error instanceof ProtocolError) throw error;
    throw new AuthorityError(result('INDETERMINATE', 'AUTHORITY_RESOLVER_UNAVAILABLE'));
  }
  const missing = () => {
    if (reservedRole) rejectReservedRole();
    throw new AuthorityError(result('INDETERMINATE', 'AUTHORITY_DECISION_MISSING'));
  };
  if (isPromise(outcome)) {
    try { Promise.prototype.then.call(outcome, undefined, () => {}); }
    catch { /* Custom constructors/species can prevent rejection observation. */ }
    missing();
  }
  const probe = revocationProbes.has(query);
  const lowerBound = lowerBoundQueries.has(query);
  const revocationNotKnown = () => {
    if (reservedRole) throw new AuthorityError(result('INVALID', 'AUTHORITY_ROLE'));
    return result('VALID', 'AUTHORITY_REVOCATION_NOT_KNOWN');
  };
  // A probe needs a usable decision like any other query: a missing, malformed or pending
  // decision has not shown that no revocation was known at the bound.
  if (!outcome || typeof outcome !== 'object' || isProxy(outcome)) missing();
  const prototype = Object.getPrototypeOf(outcome);
  if ((prototype !== Object.prototype && prototype !== null) || 'then' in outcome) missing();
  const decision = Object.getOwnPropertyDescriptor(outcome, 'overall');
  if (!decision || !Object.hasOwn(decision, 'value') ||
    !['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(decision.value)) missing();
  if (probe) {
    const described = Object.getOwnPropertyDescriptor(outcome, 'reason');
    const reason = described && Object.hasOwn(described, 'value') &&
      typeof described.value === 'string' && described.value.length ? described.value : undefined;
    if (decision.value === 'INVALID' && reason === 'AUTHORITY_REVOKED')
      throw new AuthorityError(result('INVALID', 'AUTHORITY_REVOKED'));
    // The probe passes on an obtained status that records no revocation at the bound, or on
    // ordinary expiry after the claimed time. Anything else, such as an unavailable status
    // source, leaves the revocation question open.
    if (decision.value === 'VALID' ||
        (decision.value === 'INVALID' && probeExpiry.includes(reason)))
      return revocationNotKnown();
    if (reservedRole) rejectReservedRole();
    throw new AuthorityError(result('INDETERMINATE', reason ?? 'AUTHORITY_DECISION_MISSING'));
  }
  if (reservedRole) {
    const reason = Object.getOwnPropertyDescriptor(outcome, 'reason');
    if (decision.value === 'INVALID' && reason && Object.hasOwn(reason, 'value') &&
        reason.value === 'AUTHORITY_REVOKED')
      throw new AuthorityError(result('INVALID', 'AUTHORITY_REVOKED'));
    rejectReservedRole();
  }
  if (decision.value !== 'VALID') {
    const described = Object.getOwnPropertyDescriptor(outcome, 'reason');
    const reason = described && Object.hasOwn(described, 'value') &&
      typeof described.value === 'string' ? described.value : 'AUTHORITY_DECISION_MISSING';
    const open = lowerBound && decision.value === 'INVALID' && reason === 'AUTHORITY_NOT_YET_VALID';
    throw new AuthorityError(result(open ? 'INDETERMINATE' : decision.value, reason));
  }
  return outcome;
}
