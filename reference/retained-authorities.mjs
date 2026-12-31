import {
  afterFailure,
  D, H, dcbor, decodeCBOR, equal, keyID, publicFromDER, publicForComparison, verify, sha512,
  requireThat, fields, b64u,
} from './core.mjs';
import { parseCertificate } from './pki.mjs';
import {
  createAuthorityResolver, authorityStatus, AuthorityError, requireAuthority, equivalentPublicKey,
  copyQueryMarks, existenceProbe, isLowerBoundQuery, isOrdinaryEnd, isRevocationProbe, keyAtRisk, lowerBoundQuery,
  markHistoryFailure, revocationApplies, revocationProbe,
} from './authority-history.mjs';
import { evaluateTimestampToken, parseTimestampRequest } from './timestamp.mjs';
import { reportingConstraints, reportingFaults } from './no-revocation.mjs';
import { isPromise, isProxy, isUint8Array, isSharedArrayBuffer } from 'node:util/types';

const copy = (value) => decodeCBOR(dcbor(value));
const fail = (overall, reason) => { throw new AuthorityError({ overall, reason }); };
const validTime = (value) => Number.isSafeInteger(value) && value >= 0;
const instant = (value) => Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER;
const queryFields = ['certificate', 'publicKeyDER', 'role', 'scope', 'stateTime', 'knowledgeTime'];
const queryScopeFields = new Set(['trustDomainID', 'profileID', 'issuerID', 'representation', 'purpose']);
const typedArray = Object.getPrototypeOf(Uint8Array.prototype);
const byteLength = Object.getOwnPropertyDescriptor(typedArray, 'byteLength').get;
const backingBuffer = Object.getOwnPropertyDescriptor(typedArray, 'buffer').get;
const setBytes = Uint8Array.prototype.set;

function queryRecord(value) {
  requireThat(value !== null && typeof value === 'object' && !isProxy(value), 'HISTORY_QUERY');
  const prototype = Object.getPrototypeOf(value);
  requireThat(prototype === Object.prototype || prototype === null, 'HISTORY_QUERY');
}

function queryValue(record, key) {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  requireThat(!descriptor || Object.hasOwn(descriptor, 'value'), 'HISTORY_QUERY');
  return descriptor?.value;
}

function queryBytes(value) {
  requireThat(!isProxy(value) && isUint8Array(value) &&
    Object.getPrototypeOf(value) === Buffer.prototype, 'HISTORY_QUERY');
  requireThat(!isSharedArrayBuffer(Reflect.apply(backingBuffer, value, [])), 'HISTORY_QUERY');
  // Read the view's internal bytes, never caller length/valueOf/constructor hooks.
  const owned = Buffer.alloc(Reflect.apply(byteLength, value, []));
  try { Reflect.apply(setBytes, owned, [value]); }
  catch { requireThat(false, 'HISTORY_QUERY'); }
  return owned;
}

function snapshotQuery(input) {
  queryRecord(input);
  const query = Object.fromEntries(queryFields.map((key) => [key, queryValue(input, key)]));
  requireThat(instant(query.stateTime) && instant(query.knowledgeTime), 'HISTORY_TIME');
  requireThat(query.role === undefined || typeof query.role === 'string', 'HISTORY_QUERY');
  for (const key of ['certificate', 'publicKeyDER'])
    if (query[key] !== undefined && query[key] !== null) query[key] = queryBytes(query[key]);
  queryRecord(query.scope);
  const scope = Object.create(null);
  for (const key of Reflect.ownKeys(query.scope)) {
    if (typeof key !== 'string') continue;
    const descriptor = Object.getOwnPropertyDescriptor(query.scope, key);
    if (!descriptor.enumerable && !queryScopeFields.has(key)) continue;
    const value = queryValue(query.scope, key);
    requireThat(typeof value !== 'function', 'HISTORY_QUERY');
    const detached = value !== null && typeof value === 'object' ? queryBytes(value) : value;
    Object.defineProperty(scope, key, { value: detached, enumerable: descriptor.enumerable });
  }
  query.scope = scope;
  // Before copyQueryMarks: a caller that passes a probe on as a new object keeps this field.
  return queryValue(input, 'revocationProbe') === true
    ? existenceProbe(query, query.stateTime) : query;
}

const outcome = (error) => {
  const failure = { overall: 'INVALID', reason: 'HISTORY_INVALID' };
  if (!error || typeof error !== 'object' || isProxy(error)) return failure;
  const decision = Object.getOwnPropertyDescriptor(error, 'overall');
  const code = Object.getOwnPropertyDescriptor(error, 'code');
  if (decision && Object.hasOwn(decision, 'value') &&
    ['INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(decision.value))
    failure.overall = decision.value;
  if (code && Object.hasOwn(code, 'value') && typeof code.value === 'string')
    failure.reason = code.value;
  return failure;
};

function rootPolicy(policy) {
  fields(policy, ['roots', 'threshold']);
  requireThat(Array.isArray(policy.roots) && Number.isSafeInteger(policy.threshold) &&
    policy.threshold > 0 && policy.threshold <= policy.roots.length, 'HISTORY_ROOT_THRESHOLD');
  const roots = policy.roots.map((root) => {
    fields(root, ['publicKeyDER', 'validFrom', 'validUntil']);
    requireThat(validTime(root.validFrom) && validTime(root.validUntil) &&
      root.validFrom < root.validUntil, 'HISTORY_ROOT_LIFETIME');
    const publicKey = publicFromDER(root.publicKeyDER);
    return { ...root, publicKey, keyID: keyID(publicKey) };
  });
  requireThat(new Set(roots.map((root) => b64u(root.keyID))).size === roots.length, 'HISTORY_ROOT_DUPLICATE');
  return { roots, threshold: policy.threshold };
}

function threshold(manifest, signatures, policy, at, deadlines) {
  const good = new Set();
  for (const signature of signatures) {
    const root = policy.roots.find((root) => equal(root.keyID, signature.keyID));
    if (!root) continue;
    const deadline = deadlines[root.publicKey.asymmetricKeyType];
    if (!validTime(deadline)) fail('INDETERMINATE', 'HISTORY_ALGORITHM_DEADLINE_REQUIRED');
    if (root.validFrom <= at && at < Math.min(root.validUntil, deadline) &&
      verify(D('RootTrustManifest', manifest), signature.signature, root.publicKey)) good.add(b64u(root.keyID));
  }
  requireThat(good.size >= policy.threshold, 'HISTORY_ROOT_AUTHORIZATION');
}

export const manifestPublicationImprint = ({ manifest, signatures }) =>
  H('RootTrustManifestPublication', { manifest, signatures });

function publicationUpperBound(publication) {
  const missing = () => fail('INDETERMINATE', 'HISTORY_PUBLICATION_PROOF_REQUIRED');
  if (isPromise(publication)) {
    try { Promise.prototype.then.call(publication, undefined, () => {}); }
    catch { /* Custom constructors/species can prevent rejection observation. */ }
    missing();
  }
  if (!publication || typeof publication !== 'object' || isProxy(publication)) missing();
  const prototype = Object.getPrototypeOf(publication);
  if ((prototype !== Object.prototype && prototype !== null) || 'then' in publication) missing();
  const decision = Object.getOwnPropertyDescriptor(publication, 'overall');
  if (!decision || !Object.hasOwn(decision, 'value')) missing();
  if (['INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(decision.value)) {
    const reason = Object.getOwnPropertyDescriptor(publication, 'reason');
    fail(decision.value, reason && Object.hasOwn(reason, 'value') && typeof reason.value === 'string'
      ? reason.value : 'HISTORY_PUBLICATION_PROOF_REQUIRED');
  }
  const bound = Object.getOwnPropertyDescriptor(publication, 'poeUpperBound');
  if (decision.value !== 'VALID' || !bound || !Object.hasOwn(bound, 'value') ||
    !Number.isFinite(bound.value)) missing();
  return bound.value;
}

// The TSA that published an RTM entry is admitted only by a resolver configured outside the
// history it publishes: TIMESTAMP_AUTHORITY at the token's upper bound and not known revoked
// at K. A pin, a missing resolver or no decision leaves the publication unresolved.
function publicationAuthority(resolver, publication, trustDomainID, published, knowledgeTime) {
  const unresolved = () => fail('INDETERMINATE', 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED');
  if (typeof resolver !== 'function') unresolved();
  const certificate = Object.getOwnPropertyDescriptor(publication, 'certificate');
  if (!certificate || !Object.hasOwn(certificate, 'value') || !isUint8Array(certificate.value)) unresolved();
  const query = { certificate: Buffer.from(certificate.value), role: 'TIMESTAMP_AUTHORITY',
    scope: { trustDomainID: Buffer.from(trustDomainID) }, stateTime: published, knowledgeTime };
  const probe = revocationProbe({ ...query, revocationProbe: true }, knowledgeTime);
  for (const selected of published < knowledgeTime ? [query, probe] : [query]) {
    try { requireAuthority(resolver, selected); }
    catch (error) {
      // An established failure returned by the resolver (revocation, role, or a history that
      // fails its signature or structure) stays INVALID. A thrown resolver exception or any
      // incomplete decision leaves the publication unresolved.
      if (!(error instanceof AuthorityError)) unresolved();
      const decision = outcome(error);
      if (decision.overall === 'INVALID') fail('INVALID', decision.reason);
      unresolved();
    }
  }
}

/**
 * Build the resolver for the TSA that publishes a retained RTM history from a relying-party
 * appointment given as public data outside that history. Every record is a TIMESTAMP_AUTHORITY
 * appointment with its own status for the history's trust domain; nothing else is admitted.
 */
export function createPublicationAuthorityResolver({ trustDomainID, authorities }) {
  requireThat(Buffer.isBuffer(trustDomainID) && trustDomainID.length === 32 && Array.isArray(authorities) &&
    authorities.length > 0 && authorities.length <= 16 && authorities.every((record) =>
      record !== null && typeof record === 'object' && Array.isArray(record.roles) &&
      record.roles.length === 1 && record.roles[0] === 'TIMESTAMP_AUTHORITY'),
  'HISTORY_PUBLICATION_AUTHORITY_CONFIGURATION');
  return createAuthorityResolver({ trustDomainID, authorities });
}

// Shared raw-entry authentication. The durable source replays this function at
// each entry's recorded admission time; no serialized appointment is imported.
// An entry is later than the knowledge time when the upper bound of its publication exceeds it.
// It is left out (null), or with `includeLater` authenticated as known at its own publication.
export function authenticateRetainedAuthorityEntry({ trustDomainID, governance, algorithmDeadlines,
  entry, previous, validationTime, knowledgeTime, verifyPublication, publicationAuthorityResolver,
  strictRecords = false, includeLater = false }) {
  fields(entry, ['manifest', 'signatures', 'publicationProof']);
  const { manifest, signatures } = entry;
  const publication = verifyPublication({ imprint: manifestPublicationImprint(entry),
    proof: Buffer.from(entry.publicationProof), at: validationTime });
  const published = publicationUpperBound(publication);
  if (published > knowledgeTime && !includeLater) return null;
  publicationAuthority(publicationAuthorityResolver, publication, trustDomainID, published,
    Math.max(published, knowledgeTime));
  fields(manifest, ['schemaVersion', 'trustDomainID', 'serial', 'previousHash', 'issuedAt',
    'notBefore', 'notAfter', 'coverageUntil', 'authorities'], ['successor']);
  requireThat(manifest.schemaVersion === 2 && equal(manifest.trustDomainID, trustDomainID) &&
    validTime(manifest.serial) && manifest.serial === (previous?.serial ?? -1) + 1 &&
    (previous ? equal(manifest.previousHash, previous.hash) : manifest.previousHash === null) &&
    [manifest.issuedAt, manifest.notBefore, manifest.notAfter, manifest.coverageUntil].every(validTime) &&
    manifest.issuedAt <= published && manifest.notBefore <= published && published < manifest.notAfter &&
    published < manifest.coverageUntil && published >= (previous?.published ?? -1) &&
    Array.isArray(manifest.authorities), 'HISTORY_MANIFEST_CHAIN');
  let policy = previous?.policy ?? governance;
  threshold(manifest, signatures, rootPolicy(policy), published, algorithmDeadlines);
  if (manifest.successor) {
    threshold(manifest, signatures, rootPolicy(manifest.successor), published, algorithmDeadlines);
    policy = manifest.successor;
  }
  if (strictRecords) {
    createAuthorityResolver({ trustDomainID, authorities: manifest.authorities });
    for (const record of manifest.authorities) {
      const publicKey = record.mode === 'CERTIFICATE'
        ? parseCertificate(record.certificate).publicKey : publicForComparison(record.publicKeyDER);
      const status = authorityStatus(record.status, { authorityID: keyID(publicKey), trustDomainID,
        stateTime: published, knowledgeTime: published });
      requireThat(status.overall !== 'INVALID' || status.reason === 'AUTHORITY_REVOKED', 'HISTORY_STATUS_BINDING');
      requireThat(record.status && record.status.publishedAt <= published &&
        record.status.nextUpdate <= manifest.coverageUntil, 'HISTORY_STATUS_BINDING');
      if (!validTime(algorithmDeadlines[publicKey.asymmetricKeyType]))
        fail('INDETERMINATE', 'HISTORY_ALGORITHM_DEADLINE_REQUIRED');
    }
  }
  return { hash: H('RootTrustManifest', manifest), serial: manifest.serial, published,
    policy: copy(policy) };
}

/**
 * Resolve retained RTM snapshots with authenticated publication time and explicit
 * root succession. verifyPublication verifies an existing RFC 3161/ERS proof;
 * it must return its conservative proof-of-existence upper bound, never a claimed date.
 */
export function createRetainedAuthorityResolver({ trustDomainID, governance, history, algorithmDeadlines, verifyPublication,
  publicationAuthorityResolver, validationTime }) {
  requireThat(Buffer.isBuffer(trustDomainID) && trustDomainID.length === 32 &&
    Array.isArray(history) && typeof verifyPublication === 'function' && algorithmDeadlines && validTime(validationTime),
  'HISTORY_CONFIGURATION');
  const domain = Buffer.from(trustDomainID), retained = copy(history), initial = copy(governance), deadlines = copy(algorithmDeadlines);
  rootPolicy(initial);
  return Object.freeze((input) => {
    try {
      const query = copyQueryMarks(input, snapshotQuery(input));
      requireThat(query.stateTime <= query.knowledgeTime &&
        query.knowledgeTime <= validationTime, 'HISTORY_TIME');
      let previous, selected, atState;
      const states = [], laterStates = [];
      const appointments = new Map();
      const incidents = new Map();
      const incidentKeys = new Map();
      const currentStatus = new Map();
      // Entries later than K never decide the result. At the latest knowledge time they are
      // authenticated all the same, because a withdrawal they carry must not pass unnoticed.
      const laterIncidents = new Map();
      const laterStatus = new Map();
      // Whether one of these statements withdraws the key by the state time.
      const withdrawn = (statuses, key) => [...statuses].some(([id, status]) =>
        equivalentPublicKey(incidentKeys.get(id), key) && revocationApplies(status, query));
      const requested = () => query.certificate ? parseCertificate(query.certificate).publicKey : publicFromDER(query.publicKeyDER);
      // What the checkpoints before the present one say.
      let established = new Map();
      const read = (entry) => {
        const checkpoint = authenticateRetainedAuthorityEntry({ trustDomainID: domain,
          governance: initial, algorithmDeadlines: deadlines, entry, previous, validationTime,
          knowledgeTime: query.knowledgeTime, verifyPublication, publicationAuthorityResolver,
          includeLater: query.knowledgeTime === validationTime });
        if (!checkpoint) return false;
        const { manifest } = entry, { published } = checkpoint;
        const later = published > query.knowledgeTime;
        const records = manifest.authorities.map((record) => {
          const { status, knownAt, ...appointment } = record;
          const appointmentHash = b64u(H('AuthorityAppointment', appointment));
          if (!later && !appointments.has(appointmentHash)) appointments.set(appointmentHash, Math.ceil(published));
          const admittedAt = appointments.get(appointmentHash);
          const publicKey = record.mode === 'CERTIFICATE'
            ? parseCertificate(record.certificate).publicKey : publicForComparison(record.publicKeyDER);
          const authorityID = keyID(publicKey), id = b64u(authorityID);
          requireThat(status && equal(status.authorityID, authorityID) && equal(status.trustDomainID, domain) &&
            status.publishedAt <= published && status.nextUpdate <= manifest.coverageUntil,
          'HISTORY_STATUS_BINDING');
          const priorStatus = laterStatus.get(id) ?? currentStatus.get(id);
          requireThat(!priorStatus || status.publishedAt >= priorStatus.publishedAt,
            'HISTORY_STATUS_ROLLBACK');
          if (priorStatus?.publishedAt === status.publishedAt)
            requireThat(equal(dcbor(priorStatus), dcbor(status)), 'HISTORY_STATUS_CONFLICT');
          (later ? laterStatus : currentStatus).set(id, status);
          if (status.status === 'REVOKED') {
            // The earliest one that concerns the key and the earliest other one.
            const incident = `${id} ${keyAtRisk(status)}`;
            incidentKeys.set(incident, publicKey);
            const known = later ? laterIncidents : incidents, prior = known.get(incident);
            if (!prior || Math.min(status.effectiveTime, status.compromiseStart ?? Infinity) <
              Math.min(prior.effectiveTime, prior.compromiseStart ?? Infinity)) known.set(incident, status);
          }
          const deadline = deadlines[publicKey.asymmetricKeyType];
          if (!validTime(deadline)) fail('INDETERMINATE', 'HISTORY_ALGORITHM_DEADLINE_REQUIRED');
          return { ...record, knownAt: admittedAt,
            validFrom: Math.max(record.validFrom, admittedAt),
            algorithmValidUntil: Math.min(record.algorithmValidUntil ?? deadline, deadline),
            status };
        });
        if (later) {
          previous = checkpoint;
          return true;
        }
        selected = { manifest, records };
        states.push(selected);
        // Select appointments at the operation time; use subsequently learned status below.
        if (published <= query.stateTime) atState = selected;
        else laterStates.push(selected);
        previous = checkpoint;
        established = new Map(incidents);
        return true;
      };
      try {
        for (const entry of retained) if (!read(entry)) break;
      } catch (error) {
        // A checkpoint that cannot be used does not hide a compromise that an earlier one has established,
        // and by itself it says nothing about the key.
        let requestedKey;
        try { requestedKey = requested(); } catch { /* The failure of the history is reported. */ }
        if (requestedKey && withdrawn(established, requestedKey)) fail('INVALID', 'AUTHORITY_REVOKED');
        return markHistoryFailure(outcome(error));
      }
      if (!selected) fail('INDETERMINATE', 'HISTORY_MISSING');
      const requestedKey = requested();
      // A compromise of the queried key, under this or any equivalent encoding (including the
      // RSA family and EC point encodings), authenticated by K and effective by stateTime is an
      // established failure for every query. It is decided before coverage, admission and
      // appointment, and as negative evidence it never admits an unselected encoding.
      if (withdrawn(incidents, requestedKey)) fail('INVALID', 'AUTHORITY_REVOKED');
      // No authenticated history covers the operation time: the evidence is incomplete.
      if (!atState) fail('INDETERMINATE', 'HISTORY_NOT_COVERING_STATE_TIME');
      const requestedID = keyID(requestedKey);
      const recordKeyID = (record) => keyID(record.mode === 'CERTIFICATE'
        ? parseCertificate(record.certificate).publicKey : publicForComparison(record.publicKeyDER));
      // Each appointment is evaluated with its latest authenticated status statement: its
      // status, critical list, publication time and lifetime. The earliest incident decides
      // only the effective-time revocation above.
      const appointed = ({ records }) => createAuthorityResolver({ trustDomainID: domain,
        authorities: records.map((record) => {
          const publicKey = record.mode === 'CERTIFICATE'
            ? parseCertificate(record.certificate).publicKey : publicForComparison(record.publicKeyDER);
          return { ...record, status: currentStatus.get(b64u(keyID(publicKey))) };
        }) })(query);
      // A later checkpoint that does not appoint a TSA any more or only for a later time, or that
      // appoints nobody because it cannot be used, ends the appointment and revokes nothing. The
      // incidents of every checkpoint have been read above. Without a usable checkpoint the latest
      // status of the key still has to be good.
      const probe = query.role === 'TIMESTAMP_AUTHORITY' && isRevocationProbe(query);
      const ended = (result) => {
        if (!probe || !['AUTHORITY_MISSING', 'AUTHORITY_ROLE', 'AUTHORITY_SCOPE', 'AUTHORITY_CONFIGURATION',
          'AUTHORITY_NOT_YET_VALID', 'HISTORY_AUTHORITY_NOT_YET_ADMITTED'].includes(result.reason) ||
          !states.some(({ records }) => records.some((record) => equal(recordKeyID(record), requestedID))))
          return result;
        const status = result.reason === 'AUTHORITY_CONFIGURATION'
          ? authorityStatus(currentStatus.get(b64u(requestedID)), { authorityID: requestedID,
            trustDomainID: domain, stateTime: query.stateTime, knowledgeTime: query.knowledgeTime,
            role: query.role, revocationProbe: query.revocationProbe })
          : undefined;
        return status && status.overall !== 'VALID' ? status
          : { ...result, overall: 'INVALID', reason: 'AUTHORITY_EXPIRED' };
      };
      // The end of an appointment answers the second question about a TSA only when the history
      // covers the knowledge time and no later entry has a withdrawal.
      const settled = (result) => {
        if ((result.overall === 'INVALID' && !(probe && isOrdinaryEnd(result))) ||
            result.overall === 'UNSUPPORTED') return result;
        // The caller holds an authenticated withdrawal that was published after K.
        if (withdrawn(laterIncidents, requestedKey)) fail('INDETERMINATE', 'AUTHORITY_STATUS_NOT_YET_KNOWN');
        if (query.knowledgeTime >= selected.manifest.coverageUntil)
          fail('INDETERMINATE', 'HISTORY_KNOWLEDGE_COVERAGE');
        return result;
      };
      const judged = () => {
        try { return appointed(atState); } catch (error) { return outcome(error); }
      };
      // The unknown state time of a lower-bound query can be after a later checkpoint that
      // appoints the authority.
      const openLater = () => isLowerBoundQuery(query) && laterStates.some((state) => {
        const { overall, reason } = appointed(state);
        return reason === 'AUTHORITY_NOT_YET_VALID' || (overall !== 'INVALID' && reason !== 'AUTHORITY_MISSING');
      });
      // Covering history that admits the key only in a later checkpoint establishes that
      // it was not yet admitted at the operation time.
      if (!atState.records.some((record) => equal(recordKeyID(record), requestedID)) &&
        selected.records.some((record) => equal(recordKeyID(record), requestedID)))
        return settled(ended({ overall: 'INVALID',
          reason: openLater() ? 'AUTHORITY_NOT_YET_VALID' : 'HISTORY_AUTHORITY_NOT_YET_ADMITTED' }));
      const result = ended(judged());
      if (result.overall === 'INVALID' && openLater()) fail('INVALID', 'AUTHORITY_NOT_YET_VALID');
      // An established INVALID, then a required UNSUPPORTED capability, outranks missing
      // knowledge coverage (trust-core).
      return settled(result);
    } catch (error) { return outcome(error); }
  });
}

/** One SQLite commit publishes the RTM/custodian history and the existing ERS bytes. */
export class ArchivePublicationStore {
  constructor(journal, { validatePublication, crash = () => {} }) {
    requireThat(typeof validatePublication === 'function', 'ARCHIVE_VALIDATOR_REQUIRED');
    Object.assign(this, { journal, validatePublication, crash });
  }
  publish(input) {
    const publication = copy(input);
    fields(publication, ['archiveID', 'previousHash', 'dataHash', 'evidenceRecord', 'history']);
    requireThat(typeof publication.archiveID === 'string' && publication.archiveID.length > 0 &&
      Buffer.isBuffer(publication.dataHash) && publication.dataHash.length === 64 &&
      Buffer.isBuffer(publication.evidenceRecord) && Array.isArray(publication.history), 'ARCHIVE_PUBLICATION');
    const digest = sha512(dcbor(publication));
    const previous = this.journal.get('archive-publication', publication.archiveID);
    if (previous && equal(previous.value.digest, digest)) return previous.value;
    const validation = this.validatePublication(copy(publication));
    let admitted = false;
    if (isPromise(validation)) {
      // Observe ordinary native rejections without calling a supplied thenable.
      try { Promise.prototype.then.call(validation, undefined, () => {}); }
      catch { /* Custom constructors/species can prevent rejection observation. */ }
    } else if (!isProxy(validation)) {
      try {
        const prototype = validation && Object.getPrototypeOf(validation);
        const decision = validation && Object.getOwnPropertyDescriptor(validation, 'overall');
        admitted = validation !== null && typeof validation === 'object' &&
          (prototype === Object.prototype || prototype === null) && !('then' in validation) &&
          decision && Object.hasOwn(decision, 'value') && decision.value === 'VALID';
      } catch { /* A malformed callback result cannot authorize publication. */ }
    }
    requireThat(admitted, 'ARCHIVE_PUBLICATION_VALIDATION');
    return this.journal.transaction(() => {
      const current = this.journal.get('archive-publication', publication.archiveID);
      if (current && equal(current.value.digest, digest)) return current.value;
      requireThat(current ? equal(current.value.digest, publication.previousHash) &&
        equal(current.value.publication.dataHash, publication.dataHash) : publication.previousHash === null,
      'ARCHIVE_PUBLICATION_CONFLICT');
      const value = { digest, publication };
      this.crash('before-publication');
      this.journal.put('archive-publication', publication.archiveID, value, current?.revision ?? -1);
      this.crash('after-publication-before-commit');
      return value;
    });
  }
  read(archiveID) { return this.journal.get('archive-publication', archiveID)?.value; }
}

/** Reserve a renewal before contacting the TSA; uncertain requests are reconciled, never repeated. */
export class ArchiveRenewalCoordinator {
  constructor({ journal, store, requestTimestamp, timestampTrust, buildPublication, clock }) {
    requireThat(store?.journal === journal && typeof requestTimestamp === 'function' &&
      typeof buildPublication === 'function' && typeof clock === 'function', 'ARCHIVE_RENEWAL_CONFIGURATION');
    Object.assign(this, { journal, store, requestTimestamp, timestampTrust, buildPublication, clock });
  }
  async renew(input) {
    const request = copy(input);
    fields(request, ['operationID', 'archiveID', 'previousHash', 'timestampRequest', 'protectionDeadline']);
    requireThat(Buffer.isBuffer(request.operationID) && request.operationID.length === 32 &&
      typeof request.archiveID === 'string' && request.archiveID.length > 0 &&
      validTime(request.protectionDeadline), 'ARCHIVE_RENEWAL_REQUEST');
    const parsed = parseTimestampRequest(request.timestampRequest);
    requireThat(parsed.nonce !== undefined && parsed.policy === this.timestampTrust.policy,
      'ARCHIVE_RENEWAL_BINDING');
    const id = 'archive-renewal:' + b64u(request.operationID), digest = H('ArchiveRenewalRequest', request);
    const prior = this.journal.transaction(() => {
      const previous = this.journal.reserve(id, digest);
      if (previous) return previous;
      const head = this.store.read(request.archiveID);
      requireThat(head ? equal(head.digest, request.previousHash) : request.previousHash === null,
        'ARCHIVE_PUBLICATION_CONFLICT');
      requireThat(this.clock() < request.protectionDeadline, 'ARCHIVE_RENEWAL_LATE');
      this.journal.put('archive-renewal-request', id, request);
      return null;
    });
    if (prior) {
      if (prior.status === 'COMPLETED') return this.marked(id, decodeCBOR(prior.result));
      fail('INDETERMINATE', 'ARCHIVE_RENEWAL_UNKNOWN');
    }
    try {
      const token = await this.requestTimestamp(Buffer.from(request.timestampRequest));
      return this.reconcile(request.operationID, token);
    } catch (error) { throw afterFailure(error, () => this.journal.uncertain(id)); }
  }
  // The mark of the token that completed the operation. It is stored beside the publication, so a
  // replay without the token reports what the first call reported.
  marked(id, value) {
    const mark = this.journal.get('archive-renewal-unevaluated-revocation', id);
    return mark ? { ...value, unevaluatedRevocation: { ...mark.value } } : value;
  }
  reconcile(operationID, rawToken) {
    const id = 'archive-renewal:' + b64u(operationID), saved = this.journal.get('archive-renewal-request', id);
    requireThat(saved, 'ARCHIVE_RENEWAL_REQUEST_MISSING');
    const request = saved.value, digest = H('ArchiveRenewalRequest', request);
    const requireReservation = () => {
      const current = this.journal.get('archive-renewal-request', id);
      requireThat(current && this.journal.result(id), 'ARCHIVE_RENEWAL_REQUEST_MISSING');
      requireThat(equal(H('ArchiveRenewalRequest', current.value), digest), 'ARCHIVE_RENEWAL_REQUEST_BINDING');
      this.journal.reserve(id, digest);
    };
    this.journal.transaction(requireReservation);
    const token = Buffer.from(rawToken), parsed = parseTimestampRequest(request.timestampRequest);
    const { time, publication } = reportingConstraints(undefined, (constraints) => {
      const time = reportingFaults(constraints, (hold) => {
        const { info: time, subsetFailure, revocation } = evaluateTimestampToken(token,
          { ...this.timestampTrust, ...parsed, at: this.clock(), maxFutureSkew: 0 }, undefined, hold);
        if (subsetFailure) throw subsetFailure;
        // Without accuracy the bound is not known, but it is not before genTime. What fails there
        // fails for every accuracy. The authority can still be open there, so lateness comes first.
        const bounded = time.accuracy !== undefined,
          stateTime = bounded ? time.poeUpperBound : time.genTime,
          requireInTime = () => requireThat(
            Number.isFinite(stateTime) && stateTime < request.protectionDeadline,
            'ARCHIVE_RENEWAL_LATE'),
          query = {
            certificate: this.timestampTrust.certificate, role: 'TIMESTAMP_AUTHORITY',
            scope: { trustDomainID: this.timestampTrust.trustDomainID, purpose: 'ARCHIVE_PRESERVATION' },
            stateTime, knowledgeTime: this.clock(),
          };
        if (!bounded) requireInTime();
        requireAuthority(this.timestampTrust.authorityResolver, bounded ? query : lowerBoundQuery(query));
        requireInTime();
        if (!bounded) fail('INDETERMINATE', 'TSA_ACCURACY_REQUIRED');
        // INDETERMINATE: what is INVALID has been raised with the token.
        const { failure } = revocation();
        if (failure) throw failure;
        // The record does not contain this token yet, so nothing shows when it existed.
        if (query.knowledgeTime > stateTime)
          requireAuthority(this.timestampTrust.authorityResolver,
            existenceProbe(query, query.knowledgeTime));
        return time;
      });
      const publication = copy(this.buildPublication(copy(request), Buffer.from(token)));
      requireThat(publication.archiveID === request.archiveID &&
        (request.previousHash === null ? publication.previousHash === null : equal(publication.previousHash, request.previousHash)),
      'ARCHIVE_RENEWAL_PUBLICATION_BINDING');
      return { time, publication };
    });
    return this.journal.transaction(() => {
      requireReservation();
      const existing = this.journal.result(id);
      if (existing.status === 'COMPLETED') return this.marked(id, decodeCBOR(existing.result));
      const published = this.store.publish(publication);
      requireReservation();
      this.journal.reconcile(id, dcbor(published));
      if (time.unevaluatedRevocation)
        this.journal.put('archive-renewal-unevaluated-revocation', id, time.unevaluatedRevocation);
      return this.marked(id, published);
    });
  }
  result(operationID) {
    const id = 'archive-renewal:' + b64u(operationID), row = this.journal.result(id);
    return row ? this.marked(id, row) : row;
  }
}
