import { types } from 'node:util';
import { markHistoryFailure, revocationApplies } from './authority-history.mjs';
import {
  dcbor,
  decodeCBOR,
  equal,
  fields,
  keyID,
  parseDER,
  publicFromDER,
  PublicKeyAlgorithmError,
  spki,
  sha256,
} from './core.mjs';
import { parseCertificate } from './pki.mjs';
import { POST_QUANTUM_SUBSET, evaluateTimestampToken, notingRevocation } from './timestamp.mjs';
import { faultHold, reportingFaults } from './no-revocation.mjs';
import {
  createRetainedAuthorityResolver,
  createPublicationAuthorityResolver,
  authenticateRetainedAuthorityEntry,
} from './retained-authorities.mjs';
import {
  OrganizationHistoryKnowledgeStore,
  knowledgeCommitState,
} from './organization-history-knowledge.mjs';
import { observePromise, record, snapshot } from './organization-delegation-state.mjs';
import {
  VerificationError,
  isReportedLast,
  outranks,
  verificationOutcome,
  verificationResult,
} from './verification-result.mjs';

const MiB = 1024 * 1024;
const sources = new WeakMap();
const instant = (value) => Number.isSafeInteger(value) && value >= 0;
// An arc of more than 256 bits has the form of oidText.
const oid = /^(?:0|1|2)(?:\.(?:0|[1-9][0-9]*|0x[1-9a-f][0-9a-f]{64,}))+$/;
const need = (condition, code, overall = 'INVALID') => {
  if (!condition) throw new VerificationError(code, overall);
};
function binary(value, maximum, length = 1) {
  need(Buffer.isBuffer(value) && value.length >= length, 'ORG_HISTORY_SOURCE_BINARY');
  need(value.length <= maximum, 'ORG_HISTORY_SOURCE_LIMIT', 'UNSUPPORTED');
  return value;
}
/**
 * Omit an evidence record that was not supplied: an absent, undefined or null member. Supplied
 * bytes, empty ones included, stay for the record checks. The other own properties and the
 * prototype are kept as they are, so the input checks still see them.
 */
export function omitMissingRecord(input) {
  if (input === null || typeof input !== 'object' || types.isProxy(input)) return input;
  const { evidenceRecord, ...others } = Object.getOwnPropertyDescriptors(input);
  if (!evidenceRecord || !Object.hasOwn(evidenceRecord, 'value') || evidenceRecord.value != null)
    return input;
  return Object.create(Object.getPrototypeOf(input), others);
}
function list(value, maximum, minimum = 0) {
  need(Array.isArray(value) && value.length >= minimum, 'ORG_HISTORY_SOURCE_ARRAY');
  need(value.length <= maximum, 'ORG_HISTORY_SOURCE_LIMIT', 'UNSUPPORTED');
  return value;
}
function copy(value, maximum) {
  const result = snapshot(value);
  need(dcbor(result).length <= maximum, 'ORG_HISTORY_SOURCE_LIMIT', 'UNSUPPORTED');
  return result;
}
function deadlines(value, pattern) {
  need(value && typeof value === 'object' && !Array.isArray(value), 'ORG_HISTORY_SOURCE_DEADLINES');
  need(Object.keys(value).length <= 4096, 'ORG_HISTORY_SOURCE_LIMIT', 'UNSUPPORTED');
  for (const [name, deadline] of Object.entries(value))
    need(pattern.test(name) && instant(deadline) && deadline > 0, 'ORG_HISTORY_SOURCE_DEADLINES');
}
function publicKey(raw) {
  binary(raw, 65536);
  let key;
  try {
    key = publicFromDER(raw);
  } catch (error) {
    if (error instanceof PublicKeyAlgorithmError) throw error;
    need(false, 'ORG_HISTORY_SOURCE_PUBLIC_KEY');
  }
  need(key.type === 'public' && equal(spki(key), raw), 'ORG_HISTORY_SOURCE_PUBLIC_KEY');
  return key;
}
function governance(value) {
  fields(value, ['roots', 'threshold']);
  const ids = new Set();
  for (const root of list(value.roots, 64, 1)) {
    fields(root, ['publicKeyDER', 'validFrom', 'validUntil']);
    need(
      instant(root.validFrom) && instant(root.validUntil) && root.validFrom < root.validUntil,
      'ORG_HISTORY_SOURCE_ROOT_INTERVAL',
    );
    const id = keyID(publicKey(root.publicKeyDER)).toString('hex');
    need(!ids.has(id), 'ORG_HISTORY_SOURCE_DUPLICATE_ROOT');
    ids.add(id);
  }
  need(
    instant(value.threshold) && value.threshold > 0 && value.threshold <= ids.size,
    'ORG_HISTORY_SOURCE_ROOT_THRESHOLD',
  );
}
function timestampPins(values, publication) {
  const ids = new Set();
  return list(values, 64, 1).map((pin) => {
    fields(
      pin,
      [
        'certificate',
        'issuerPublicKeyDER',
        'policy',
        'validUntil',
        'signatureProfile',
        ...(pin.signatureProfile === 'EXTERNAL-RFC3161' ? ['trustedIssuerName'] : []),
        ...(publication ? ['validFrom', 'knowledgeValidUntil'] : []),
      ],
      ['revokedAt', 'postQuantumSubset'],
    );
    if (Object.hasOwn(pin, 'postQuantumSubset'))
      need(pin.postQuantumSubset === POST_QUANTUM_SUBSET, 'ORG_HISTORY_SOURCE_TIMESTAMP_POLICY');
    binary(pin.certificate, 65536);
    const certificate = parseCertificate(pin.certificate);
    if (pin.signatureProfile === 'EXTERNAL-RFC3161') {
      binary(pin.trustedIssuerName, 4096);
      const name = parseDER(pin.trustedIssuerName);
      need(
        name.tag === 0x30 && name.children?.length > 0 &&
          equal(name.raw, pin.trustedIssuerName) &&
          equal(certificate.issuer, pin.trustedIssuerName),
        'ORG_HISTORY_SOURCE_TSA_ISSUER_NAME',
      );
    }
    need(
      typeof pin.policy === 'string' &&
        oid.test(pin.policy) &&
        instant(pin.validUntil) &&
        pin.validUntil > 0 &&
        ['CERTCONCORD-PQ', 'EXTERNAL-RFC3161'].includes(pin.signatureProfile),
      'ORG_HISTORY_SOURCE_TIMESTAMP_POLICY',
    );
    if (Object.hasOwn(pin, 'revokedAt'))
      need(instant(pin.revokedAt), 'ORG_HISTORY_SOURCE_TIMESTAMP_POLICY');
    if (publication)
      need(
        instant(pin.validFrom) &&
          pin.validFrom < pin.validUntil &&
          instant(pin.knowledgeValidUntil) &&
          pin.knowledgeValidUntil > pin.validFrom,
        'ORG_HISTORY_SOURCE_PUBLICATION_INTERVAL',
      );
    const id = pin.certificate.toString('hex');
    need(!ids.has(id), 'ORG_HISTORY_SOURCE_DUPLICATE_TIMESTAMP');
    ids.add(id);
    return { ...pin, issuerKey: publicKey(pin.issuerPublicKeyDER), parsed: certificate };
  });
}
function trustShape(trust) {
  fields(trust, [
    'trustDomainID',
    'organizationID',
    'issuerID',
    'identityNamespace',
    'policy',
    'controlTrust',
    'credentialTrust',
    'algorithmDeadlines',
    'hashDeadlines',
    'keyDeadlines',
  ]);
  binary(trust.trustDomainID, 32, 32);
  binary(trust.organizationID, 32, 32);
  need(
    typeof trust.issuerID === 'string' &&
      trust.issuerID.length > 0 &&
      trust.issuerID.length <= 128 &&
      typeof trust.identityNamespace === 'string' &&
      /^[\x21-\x7e]{1,128}$/.test(trust.identityNamespace),
    'ORG_HISTORY_SOURCE_SCOPE',
  );
  fields(trust.policy, [
    'schemaVersion',
    'activationMode',
    'allowedProfiles',
    'allowedOrigins',
    'rpID',
    'audience',
    'maxActivationLifetime',
    'requireTrustedTime',
    'executionBinding',
    'organizationDelegation',
  ]);
  fields(trust.policy.executionBinding, ['profile', 'providerID', 'maxLeaseSeconds']);
  fields(trust.policy.organizationDelegation, [
    'profile',
    'mode',
    'identityNamespace',
    'minimumApprovers',
  ]);
  for (const member of list(trust.controlTrust, 64)) {
    fields(member, [
      'certificate',
      'organizationID',
      'identityNamespace',
      'issuerID',
      'purpose',
      'objectTypes',
    ]);
    binary(member.certificate, 65536);
    list(member.objectTypes, 3);
  }
  const credential = trust.credentialTrust;
  fields(credential, [
    'certificate',
    'registrationAuthorization',
    'issuerCertificate',
    'raCertificate',
    'statusCertificate',
    'issuanceScope',
  ]);
  for (const name of ['certificate', 'issuerCertificate', 'raCertificate', 'statusCertificate'])
    binary(credential[name], 65536);
  binary(credential.registrationAuthorization, 131072);
  fields(credential.issuanceScope, ['trustDomainID', 'issuerID', 'issuerKeyID', 'representation']);
  deadlines(trust.algorithmDeadlines, oid);
  deadlines(trust.hashDeadlines, oid);
  deadlines(trust.keyDeadlines, /^[a-f0-9]{128}$/);
}
function configuration(input) {
  const value = copy(input, 4 * MiB);
  fields(value, ['schemaVersion', 'trust', 'retainedAuthorities', 'preservation']);
  need(value.schemaVersion === 1, 'ORG_HISTORY_SOURCE_SCHEMA', 'UNSUPPORTED');
  trustShape(value.trust);
  const retained = value.retainedAuthorities;
  fields(retained, ['governance', 'algorithmDeadlines', 'publication']);
  governance(retained.governance);
  deadlines(retained.algorithmDeadlines, /^[a-z][a-z0-9-]{0,63}$/);
  fields(retained.publication, ['format', 'timestampAuthorities', 'hashValidUntil']);
  need(
    retained.publication.format === 'RFC3161',
    'ORG_HISTORY_SOURCE_PUBLICATION_FORMAT',
    'UNSUPPORTED',
  );
  deadlines(retained.publication.hashValidUntil, oid);
  fields(value.preservation, ['hashValidUntil', 'timestampAuthorities'], ['dataValidUntil']);
  deadlines(value.preservation.hashValidUntil, oid);
  if (Object.hasOwn(value.preservation, 'dataValidUntil'))
    need(
      instant(value.preservation.dataValidUntil) && value.preservation.dataValidUntil > 0,
      'ORG_HISTORY_SOURCE_PROTECTION',
    );
  return {
    value,
    publication: timestampPins(retained.publication.timestampAuthorities, true),
    archive: timestampPins(value.preservation.timestampAuthorities, false),
  };
}
function material(values) {
  for (const member of list(values, 64)) {
    fields(member, ['cms', 'issuerCertificate'], ['evidenceRecord']);
    binary(member.cms, 131072);
    binary(member.issuerCertificate, 65536);
    if (Object.hasOwn(member, 'evidenceRecord')) binary(member.evidenceRecord, 16 * MiB);
  }
}
function knowledge(input) {
  const value = copy(input, 16 * MiB);
  fields(value, [
    'knowledgeTime',
    'authorityHistory',
    'statusMaterial',
    'certificateStatusMaterial',
  ]);
  need(instant(value.knowledgeTime), 'ORG_KNOWLEDGE_TIME');
  material(value.statusMaterial);
  material(value.certificateStatusMaterial);
  const history = list(value.authorityHistory, 256).map((entry) => {
    fields(entry, ['manifest', 'signatures', 'publicationProof']);
    binary(entry.manifest, 16 * MiB);
    binary(entry.publicationProof, 16 * MiB);
    const manifest = decodeCBOR(entry.manifest);
    need(equal(dcbor(manifest), entry.manifest), 'ORG_HISTORY_SOURCE_MANIFEST_CANONICAL');
    for (const signature of list(entry.signatures, 64, 1)) {
      fields(signature, ['keyID', 'signature']);
      binary(signature.keyID, 64, 64);
      binary(signature.signature, 65536);
    }
    return { ...entry, manifest };
  });
  return { value, history };
}
function selectTimestamp(token, pins) {
  // The certificate set selects a candidate only. The existing verifier still
  // checks the signer, signature, exact certificate, imprint and issuer below.
  binary(token, 16 * MiB);
  const root = parseDER(token),
    set = root.children?.[1]?.children?.[0]?.children?.[3];
  need(set?.tag === 0xa0 && Array.isArray(set.children), 'ORG_HISTORY_SOURCE_TIMESTAMP');
  const candidates = pins.filter((pin) =>
    set.children.some((node) => equal(node.raw, pin.certificate)),
  );
  need(candidates.length !== 0, 'ORG_HISTORY_SOURCE_TIMESTAMP_PIN', 'INDETERMINATE');
  need(candidates.length === 1, 'ORG_HISTORY_SOURCE_TIMESTAMP_AMBIGUOUS', 'UNSUPPORTED');
  return candidates[0];
}
// The token is verified without a time limit. Whether its entry is later than the knowledge time
// is decided once, by the retained resolver, from the upper bound returned here.
// `publications` gets the serial and the counts of a token with unevaluated revocation records.
// A TSA certificate that contradicts itself about revocation is refused after the publication
// checks, or noted with `outer` in a replay and in the run of withKnownReason.
function publicationProof(outer, ...input) {
  return reportingFaults(outer, (hold) => publicationFacts(hold, ...input));
}
function publicationFacts(hold, proof, imprint, knowledgeTime, selected, serial, publications) {
  const pin = selectTimestamp(proof, selected.publication);
  const note = (mark) => {
    if (mark) publications.set(sha256(proof).toString('hex'), { serial, ...mark });
  };
  const { info, subsetFailure, revocation } = notingRevocation(proof, note, () =>
      evaluateTimestampToken(
        proof,
        { ...pin, imprint, at: Infinity },
        { known: { at: knowledgeTime } },
        hold,
      ),
    ),
    embedded = revocation(),
    revokedAt = Math.min(pin.revokedAt ?? Infinity, embedded.revokedAt);
  // A classical token under the post-quantum subset is reported after the publication checks:
  // an INVALID result still wins, and the subset outranks missing information.
  let result;
  try {
    result = publicationChecks(pin, info, knowledgeTime, selected, revokedAt);
  } catch (error) {
    throw subsetFailure && verificationOutcome(error).overall === 'INDETERMINATE'
      ? subsetFailure
      : error;
  }
  if (subsetFailure) throw subsetFailure;
  // The retained resolver skips an entry that is later than the knowledge time.
  if (embedded.failure && info.poeUpperBound <= knowledgeTime) throw embedded.failure;
  return result;
}
function publicationChecks(pin, info, knowledgeTime, selected, revokedAt) {
  need(
    Number.isFinite(info.accuracy) && info.accuracy >= 0 && Number.isFinite(info.poeUpperBound),
    'ORG_HISTORY_PUBLICATION_ACCURACY',
    'INDETERMINATE',
  );
  const first = info.poeLowerBound,
    last = info.poeUpperBound;
  need(
    first >= Math.max(pin.parsed.notBefore, pin.validFrom) &&
      last < Math.min(pin.parsed.notAfter, pin.validUntil, revokedAt),
    'ORG_HISTORY_PUBLICATION_INTERVAL',
  );
  // Authenticated future publications are skipped by the retained resolver.
  // Their later appointment/coverage cannot erase an already supported P view.
  if (last <= knowledgeTime) {
    need(knowledgeTime < revokedAt, 'ORG_HISTORY_PUBLICATION_REVOKED');
    const deadline = selected.value.retainedAuthorities.publication.hashValidUntil[info.hashOID];
    need(
      instant(deadline) && deadline > 0,
      'ORG_HISTORY_PUBLICATION_HASH_DEADLINE',
      'INDETERMINATE',
    );
    need(
      knowledgeTime <
        Math.min(pin.knowledgeValidUntil, pin.parsed.notAfter, pin.validUntil, deadline),
      'ORG_HISTORY_PUBLICATION_COVERAGE',
      'INDETERMINATE',
    );
  }
  return { overall: 'VALID', certificate: Buffer.from(pin.certificate), ...info };
}

function publicationAuthority(input, trustDomainID) {
  const value = copy(input, MiB);
  fields(value, ['authorities']);
  try {
    return createPublicationAuthorityResolver({
      trustDomainID: Buffer.from(trustDomainID),
      authorities: value.authorities,
    });
  } catch (error) {
    if (error instanceof PublicKeyAlgorithmError) throw new PublicKeyAlgorithmError();
    return need(false, 'ORG_HISTORY_SOURCE_PUBLICATION_AUTHORITY');
  }
}

/** Public-data source for the existing offline organization history verifier. */
export function createOrganizationHistorySource(options) {
  record(
    options,
    ['configuration', 'readKnowledge'],
    ['databasePath', 'publicationAuthority', 'publicationAuthorityResolver'],
  );
  need(typeof options.readKnowledge === 'function', 'ORG_HISTORY_SOURCE_READER');
  need(
    (options.publicationAuthorityResolver === undefined ||
      typeof options.publicationAuthorityResolver === 'function') &&
      (options.publicationAuthority === undefined ||
        options.publicationAuthorityResolver === undefined),
    'ORG_HISTORY_SOURCE_PUBLICATION_AUTHORITY',
  );
  const configured = configuration(options.configuration);
  const selected = {
      ...configured,
      // External trust input for the TSA that publishes the RTM history: a resolver, or the
      // public appointment from which one is built. Publication pins only select the
      // token's certificate; they never admit its authority.
      publicationAuthorityResolver:
        options.publicationAuthority === undefined
          ? options.publicationAuthorityResolver
          : publicationAuthority(options.publicationAuthority, configured.value.trust.trustDomainID),
    },
    read = options.readKnowledge;
  if (Object.hasOwn(options, 'databasePath'))
    need(
      typeof options.databasePath === 'string' &&
        options.databasePath.length > 0 &&
        options.databasePath !== ':memory:' &&
        !options.databasePath.includes('\0'),
      'ORG_HISTORY_DATABASE_PATH',
    );
  const store =
    options.databasePath === undefined
      ? null
      : new OrganizationHistoryKnowledgeStore(options.databasePath, selected.value);
  const state = {
    selected,
    read,
    store,
    closed: false,
    active: null,
    verifier: null,
    ledger: null,
    poisoned: false,
    publications: new Map(),
    hold: undefined,
    refused: false,
  };
  const source = Object.freeze({
    close() {
      if (state.closed) return;
      state.closed = true;
      state.active = null;
      state.store?.close();
    },
    readEvidence(evidenceID) {
      if (!state.store) return undefined;
      need(!state.closed && !state.poisoned, 'ORG_HISTORY_SOURCE_UNAVAILABLE', 'INDETERMINATE');
      return state.store.readEvidence(evidenceID);
    },
  });
  sources.set(source, state);
  return source;
}

// Internal connection only: no SDK consumer can import observations or outcomes.
export function connectOrganizationHistorySource(source, createVerifier) {
  const state = sources.get(source);
  need(state, 'ORG_HISTORY_SOURCE_REQUIRED');
  if (state.verifier) return state.verifier;
  if (state.store) {
    state.verifier = durableVerifier(state, createVerifier);
    return state.verifier;
  }
  const verifier = createVerifier(
    verifierOptions(state, () => {
      state.active = null;
      state.publications.clear();
      need(!state.closed, 'ORG_HISTORY_SOURCE_CLOSED', 'INDETERMINATE');
      state.active = readSnapshot(state);
      const { authorityHistory: ignored, ...current } = state.active.value;
      return current;
    }),
    undefined,
    state.publications,
  );
  // Used by withKnownReason only. It is made for one result, so that nothing is kept from it.
  const other = {
    verify: (input) =>
      createVerifier(
        verifierOptions(state, () => {
          const { authorityHistory: ignored, ...current } = state.active.value;
          return current;
        }),
      ).verify(input),
  };
  state.verifier = Object.freeze({
    verify(input) {
      state.refused = false;
      const result = verifier.verify(input);
      return withKnownReason(state, other, input, result, state.active);
    },
  });
  return state.verifier;
}
// Without the history that a refused publication timestamp dates, a status statement has no
// authority, and its revocation is not reported. When a publication timestamp was refused for a
// fault that is reported last, or the result has such a fault as its reason, the same evidence is
// therefore verified again with the faults of a publication TSA noted only. That run stores nothing
// and adds only INVALID results.
const views = ['historicalAuthorization', 'currentAdmissibility', 'preservation'];
function withKnownReason(state, verifier, input, result, active) {
  const refused =
    state.refused ||
    [result, ...views.map((name) => result[name])].some((r) => isReportedLast(r?.reason));
  if (!active || !refused) return result;
  state.active = active;
  state.hold = faultHold().hold;
  try {
    return withRefusals(result, verifier.verify(input));
  } finally {
    state.hold = undefined;
  }
}
function withRefusals(result, other) {
  const refused = (value, previous) =>
      value.overall === 'INVALID' && outranks(value, previous ?? { overall: 'VALID' }),
    { overall, reason } = other;
  return verificationResult({
    ...result,
    ...Object.fromEntries(
      views
        .filter((name) => result[name] && other[name])
        .map((name) => [name, withRefusals(result[name], other[name])]),
    ),
    ...(refused(other, result) ? { overall, reason } : {}),
    dimensions: {
      ...result.dimensions,
      ...Object.fromEntries(
        Object.entries(other.dimensions).filter(([name, value]) =>
          refused(value, result.dimensions[name]),
        ),
      ),
    },
    checks: [
      ...result.checks,
      ...other.checks.filter(
        (row) =>
          row.overall === 'INVALID' &&
          !result.checks.some((old) => old.check === row.check && old.reason === row.reason),
      ),
    ],
  });
}
function readSnapshot(state) {
  let raw;
  try {
    raw = state.read();
  } catch {
    throw new VerificationError('ORG_HISTORY_SOURCE_READER_UNAVAILABLE', 'INDETERMINATE');
  }
  if (types.isPromise(raw)) {
    observePromise(raw);
    throw new VerificationError('ORG_HISTORY_SOURCE_ASYNC', 'INDETERMINATE');
  }
  return knowledge(raw);
}
function verifierOptions(state, readKnowledge) {
  const { selected } = state,
    config = selected.value;
  const resolve = (query) => {
    try {
      need(!state.closed && state.active, 'ORG_HISTORY_SOURCE_UNAVAILABLE', 'INDETERMINATE');
      const negative = state.ledger?.negative(query);
      if (negative) return negative;
      const { value, history } = state.active;
      return createRetainedAuthorityResolver({
        trustDomainID: config.trust.trustDomainID,
        governance: config.retainedAuthorities.governance,
        algorithmDeadlines: config.retainedAuthorities.algorithmDeadlines,
        history,
        validationTime: value.knowledgeTime,
        verifyPublication: ({ imprint, proof }) => {
          try {
            return publicationProof(
              state.hold,
              proof,
              imprint,
              query.knowledgeTime,
              selected,
              history.find((entry) => equal(entry.publicationProof, proof)).manifest.serial,
              state.publications,
            );
          } catch (error) {
            const refusal = verificationOutcome(error);
            // Another failure can hide this reason in every view of the result.
            state.refused ||= isReportedLast(refusal.reason);
            return refusal;
          }
        },
        publicationAuthorityResolver: selected.publicationAuthorityResolver,
      })(query);
    } catch (error) {
      return verificationOutcome(error);
    }
  };
  const { timestampAuthorities: ignored, ...preservation } = config.preservation;
  return {
    trust: config.trust,
    authorityResolver: resolve,
    readKnowledge,
    preservationPolicy: {
      ...preservation,
      resolveTimestamp(token) {
        const pin = selectTimestamp(token, selected.archive);
        return {
          ...pin,
          status: ({ certificate, stateTime, knowledgeTime, revocationProbe }) =>
            resolve({
              certificate,
              stateTime,
              knowledgeTime,
              ...(revocationProbe ? { revocationProbe } : {}),
              role: 'TIMESTAMP_AUTHORITY',
              scope: { trustDomainID: config.trust.trustDomainID },
            }),
        };
      },
    },
  };
}

const rawID = (value) => sha256(dcbor(value)).toString('hex');
class RetainedHistory {
  constructor(selected, publications) {
    this.selected = selected;
    this.publications = publications;
    this.nodes = new Map();
    this.later = new Map();
  }
  add(entries, K, hold) {
    this.later.clear();
    const admitted = [],
      updates = [],
      failures = [],
      config = this.selected.value;
    for (const raw of entries) {
      try {
        const manifest = decodeCBOR(raw.manifest);
        need(equal(dcbor(manifest), raw.manifest), 'ORG_HISTORY_SOURCE_MANIFEST_CANONICAL');
        const previous =
          manifest.previousHash === null
            ? undefined
            : (this.nodes.get(manifest.previousHash?.toString('hex')) ??
              this.later.get(manifest.previousHash?.toString('hex')));
        if (manifest.serial !== 0 && !previous) {
          // Another manifest with the preceding serial is a conflict; an absent one can still arrive.
          const conflict = [...this.nodes.values(), ...this.later.values()].some(
            (node) => node.manifest.serial === manifest.serial - 1,
          );
          need(!conflict, 'HISTORY_MANIFEST_CHAIN');
          need(false, 'HISTORY_PREDECESSOR_MISSING', 'INDETERMINATE');
        }
        const checkpoint = authenticateRetainedAuthorityEntry({
          trustDomainID: config.trust.trustDomainID,
          governance: config.retainedAuthorities.governance,
          algorithmDeadlines: config.retainedAuthorities.algorithmDeadlines,
          entry: { ...raw, manifest },
          previous: previous?.checkpoint,
          validationTime: K,
          knowledgeTime: K,
          strictRecords: true,
          verifyPublication: ({ proof, imprint }) =>
            publicationProof(
              hold,
              proof,
              imprint,
              K,
              this.selected,
              manifest.serial,
              this.publications,
            ),
          publicationAuthorityResolver: this.selected.publicationAuthorityResolver,
          includeLater: true,
        });
        const id = checkpoint.hash.toString('hex'),
          old = this.nodes.get(id);
        if (checkpoint.published > K) {
          // Consulted for this verification only; it is retained once it is known.
          const fork = [...this.nodes, ...this.later].some(
            ([other, node]) => other !== id && node.manifest.serial === checkpoint.serial,
          );
          need(!fork, 'HISTORY_FORK');
          if (!old) this.later.set(id, { raw, manifest, checkpoint });
          continue;
        }
        if (!old || checkpoint.published < old.checkpoint.published) {
          this.nodes.set(id, { raw, manifest, checkpoint });
          updates.push(raw);
        }
        admitted.push(raw);
      } catch (error) {
        failures.push(verificationOutcome(error));
      }
    }
    return { admitted, updates, failures };
  }
  chain() {
    const known = new Map([...this.later, ...this.nodes]);
    let node = [...known.values()].sort((a, b) => b.manifest.serial - a.manifest.serial)[0];
    const entries = [];
    while (node) {
      entries.unshift({ ...node.raw, manifest: node.manifest });
      node =
        node.manifest.previousHash === null
          ? undefined
          : known.get(node.manifest.previousHash.toString('hex'));
    }
    return entries;
  }
  negative(query) {
    const nodes = [...this.nodes.values()]
      .filter((n) => n.checkpoint.published <= query.knowledgeTime)
      .sort((a, b) => a.manifest.serial - b.manifest.serial);
    const serials = new Map(),
      statuses = new Map();
    let requested;
    try {
      requested = keyID(
        query.certificate
          ? parseCertificate(query.certificate).publicKey
          : publicFromDER(query.publicKeyDER),
      ).toString('hex');
    } catch (error) {
      if (error instanceof PublicKeyAlgorithmError)
        return { overall: 'UNSUPPORTED', reason: 'PUBLIC_KEY_ALGORITHM_UNSUPPORTED' };
      return { overall: 'INVALID', reason: 'AUTHORITY_IDENTITY' };
    }
    for (const node of nodes) {
      const serial = node.manifest.serial,
        id = node.checkpoint.hash.toString('hex');
      if (serials.has(serial) && serials.get(serial) !== id)
        return markHistoryFailure({ overall: 'INVALID', reason: 'HISTORY_FORK' });
      serials.set(serial, id);
      for (const record of node.manifest.authorities) {
        const status = record.status,
          key = status.authorityID.toString('hex');
        const previous = statuses.get(key);
        if (
          previous &&
          (status.publishedAt < previous.publishedAt ||
            (status.publishedAt === previous.publishedAt && !equal(dcbor(status), dcbor(previous))))
        )
          return markHistoryFailure({
            overall: 'INVALID',
            reason:
              status.publishedAt < previous.publishedAt
                ? 'HISTORY_STATUS_ROLLBACK'
                : 'HISTORY_STATUS_CONFLICT',
          });
        statuses.set(key, status);
        if (
          key === requested &&
          status.status === 'REVOKED' &&
          revocationApplies(status, query)
        )
          return { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
      }
    }
    return null;
  }
}
// Material that the verifier withholds, and the time of a verification that adds nothing else, are
// not stored. A replay admits what the store lists in `listed`, also from a version that stored it.
function collector(listed = []) {
  let withheld = false;
  const status = new Map(),
    certificate = new Map(),
    observations = new Set(),
    independent = new Set();
  return {
    observe(event) {
      const semantic =
        event.kind === 'certificate-status' ? event.body : event.observation.semanticHash;
      const id = rawID({ kind: event.kind, semantic });
      if (event.withheld && !listed.includes(id)) {
        withheld = true;
        return false;
      }
      observations.add(id);
      if (event.kind === 'certificate-status' && !event.original) independent.add(id);
      if (event.original || !event.material) return true;
      const map = event.kind === 'organization-status' ? status : certificate;
      map.set(rawID(event.material), event.material);
      return true;
    },
    get withheld() {
      return withheld;
    },
    get statusMaterial() {
      return [...status.values()];
    },
    get certificateStatusMaterial() {
      return [...certificate.values()];
    },
    get observations() {
      return [...observations];
    },
    originalRequired(previous) {
      return [...observations].some((id) => !previous.includes(id) && !independent.has(id));
    },
  };
}
function addFailure(result, decision) {
  // A rejected RTM entry whose publication TSA has no external decision is the cause of
  // the resulting missing history, as in a memory source. Established failures still rank first.
  const cause =
    decision.overall === 'INDETERMINATE' &&
    decision.reason === 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED' &&
    result.overall === 'INDETERMINATE' &&
    result.reason === 'HISTORY_MISSING';
  const stronger = cause || outranks(decision, result);
  const old = result.dimensions.status;
  return verificationResult({
    ...result,
    ...(stronger ? { overall: decision.overall, reason: decision.reason } : {}),
    dimensions: {
      ...result.dimensions,
      ...(!old || outranks(decision, old) ? { status: decision } : {}),
    },
    checks: [...result.checks, { check: 'durable-knowledge', ...decision }],
  });
}
function durableVerifier(state, createVerifier) {
  const store = state.store;
  const receipt = (status, revision = null, evidenceID = null) => ({
    mode: 'SQLITE',
    state: status,
    scopeID: store.scopeID,
    configurationID: store.configurationID,
    revision,
    evidenceID,
  });
  const failed = (input, error, base, commitState) => {
    const decision = verificationOutcome(error);
    const result =
      base ??
      createVerifier(
        verifierOptions(state, () => {
          throw error;
        }),
        undefined,
        state.publications,
      ).verify(input);
    return verificationResult({
      ...addFailure(result, decision),
      knowledgeReceipt: receipt(commitState),
    });
  };
  return Object.freeze({
    verify(input) {
      let result,
        captured,
        commitState = 'NOT_COMMITTED',
        knownOverflow = false,
        verifier;
      const transact = (action) => {
        try {
          return store.transact(action);
        } catch (error) {
          commitState = knowledgeCommitState(error);
          throw error;
        }
      };
      state.active = null;
      state.ledger = null;
      state.refused = false;
      state.publications.clear();
      try {
        need(!state.closed && !state.poisoned, 'ORG_HISTORY_SOURCE_UNAVAILABLE', 'INDETERMINATE');
        input = omitMissingRecord(input);
        record(input, ['originalBytes'], ['evidenceRecord']);
        const supplied = Object.hasOwn(input, 'evidenceRecord');
        binary(input.originalBytes, 64 * MiB);
        if (supplied) binary(input.evidenceRecord, 16 * MiB);
        input = {
          originalBytes: Buffer.from(input.originalBytes),
          ...(supplied ? { evidenceRecord: Buffer.from(input.evidenceRecord) } : {}),
        };
        captured = readSnapshot(state); // The only caller read, before BEGIN IMMEDIATE.
        const commit = transact((row) => {
          const head = row.value,
            K = captured.value.knowledgeTime;
          knownOverflow = head.overflow;
          need(
            head.selectedKnowledge === null || K >= head.selectedKnowledge,
            'ORG_KNOWLEDGE_ROLLBACK',
          );
          const ledger = new RetainedHistory(state.selected, state.publications);
          state.ledger = ledger;
          const replayedObservations = new Set();
          let observed = collector();
          verifier = createVerifier(
            verifierOptions(state, () => {
              const { authorityHistory: ignored, ...current } = state.active.value;
              return current;
            }),
            (event) => observed.observe(event),
            state.publications,
          );
          let previousK = 0;
          // Retained entries are replayed under the rule that admitted them. A contradictory TSA
          // certificate among them is refused below, where the history is used.
          state.hold = faultHold().hold;
          for (const id of head.frames) {
            const frame = store.frame(id, head);
            need(frame.knowledgeTime >= previousK, 'ORG_HISTORY_STORAGE_CORRUPT', 'INDETERMINATE');
            previousK = frame.knowledgeTime;
            const authenticated = ledger.add(
              frame.authorityHistory,
              frame.knowledgeTime,
              state.hold,
            );
            need(
              !authenticated.failures.length &&
                authenticated.admitted.length === frame.authorityHistory.length,
              'ORG_HISTORY_REPLAY_AUTHENTICATION',
              'INDETERMINATE',
            );
            need(ledger.nodes.size <= 256, 'ORG_HISTORY_STORAGE_CORRUPT', 'INDETERMINATE');
            state.active = {
              value: {
                knowledgeTime: frame.knowledgeTime,
                statusMaterial: frame.statusMaterial,
                certificateStatusMaterial: frame.certificateStatusMaterial,
              },
              history: ledger.chain(),
            };
            observed = collector(head.observations);
            // An authority/selected-credential-only frame has no original to
            // replay. Empty input cannot admit an original target or status.
            const artifact = frame.evidenceID
              ? store.evidence(head, frame.evidenceID)
              : { originalBytes: Buffer.alloc(0), evidenceRecord: Buffer.alloc(0) };
            verifier.verify({
              originalBytes: artifact.originalBytes,
              evidenceRecord: artifact.evidenceRecord,
            });
            for (const id of observed.observations) replayedObservations.add(id);
            need(replayedObservations.size <= 4096, 'ORG_HISTORY_STORAGE_CORRUPT', 'INDETERMINATE');
            for (const name of ['statusMaterial', 'certificateStatusMaterial']) {
              const admitted = new Set(observed[name].map(rawID));
              need(
                frame[name].every((m) => admitted.has(rawID(m))),
                'ORG_HISTORY_REPLAY_AUTHENTICATION',
                'INDETERMINATE',
              );
            }
          }
          const replayedHistory = new Set([...ledger.nodes.values()].map((n) => rawID(n.manifest)));
          need(
            replayedObservations.size === head.observations.length &&
              head.observations.every((id) => replayedObservations.has(id)) &&
              replayedHistory.size === head.historySemantics.length &&
              head.historySemantics.every((id) => replayedHistory.has(id)),
            'ORG_HISTORY_STORAGE_CORRUPT',
            'INDETERMINATE',
          );
          state.hold = undefined;
          const authenticated = ledger.add(captured.value.authorityHistory, K);
          state.refused ||= authenticated.failures.some(({ reason }) => isReportedLast(reason));
          state.active = { value: captured.value, history: ledger.chain() };
          observed = collector();
          result = verifier.verify(input);
          for (const failure of authenticated.failures) result = addFailure(result, failure);
          const originalRequired = observed.originalRequired(head.observations);
          const commit = store.append(row, input, K, {
            authorityHistory: authenticated.updates,
            statusMaterial: originalRequired ? observed.statusMaterial : [],
            certificateStatusMaterial: observed.certificateStatusMaterial,
            observations: observed.observations,
            historySemantics: [...ledger.nodes.values()].map((n) => rawID(n.manifest)),
            originalRequired,
            withheld: observed.withheld,
          });
          if (commit.overflow)
            result = addFailure(result, {
              overall: 'UNSUPPORTED',
              reason: 'ORG_HISTORY_KNOWLEDGE_LIMIT',
            });
          return commit;
        });
        // The history as if the refused entries had been added.
        const history = state.ledger.chain();
        for (const entry of captured.history)
          if (entry.manifest.serial === history.length) history.push(entry);
        result = withKnownReason(state, verifier, input, result, {
          value: captured.value,
          history,
        });
        return verificationResult({
          ...result,
          knowledgeReceipt: receipt('COMMITTED', commit.revision, commit.evidenceID),
        });
      } catch (error) {
        if (commitState === 'UNKNOWN') state.poisoned = true;
        state.hold = undefined;
        const failure = failed(input, error, result, commitState);
        return knownOverflow &&
          !failure.checks.some((c) => c.reason === 'ORG_HISTORY_KNOWLEDGE_LIMIT')
          ? addFailure(failure, { overall: 'UNSUPPORTED', reason: 'ORG_HISTORY_KNOWLEDGE_LIMIT' })
          : failure;
      } finally {
        state.active = null;
        state.hold = undefined;
        state.ledger = null;
      }
    },
  });
}
