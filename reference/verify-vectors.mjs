import { createVectorReader } from './vector-corpus.mjs';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { createVerifier as sourceVerifier } from './sdk/index.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import {
  createRetainedAuthorityResolver,
  createPublicationAuthorityResolver,
} from './retained-authorities.mjs';
import { decodeCBOR, keyID } from './core.mjs';
import { verifyCMS, OID, parseCertificate } from './pki.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { verifyERSPreservation } from './archive.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';

export const defaultVectorDirectory = fileURLToPath(
  new URL('./vectors/document-acceptance-mtc07-rar2-mdoc2/', import.meta.url),
);
const outcomes = new Set(['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED']);
const dimensions = new Set([
  'integrity',
  'issuerTrust',
  'qualification',
  'keyBinding',
  'authorization',
  'status',
  'time',
  'transparency',
]);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const instant = (value) => Number.isSafeInteger(value) && value >= 0;
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
function need(condition, code) {
  if (!condition) throw Object.assign(new Error(code), { code });
}
function keys(value, required, optional = []) {
  need(
    object(value) &&
      required.every((name) => Object.hasOwn(value, name)) &&
      Object.keys(value).every((name) => required.includes(name) || optional.includes(name)),
    'VECTOR_SCHEMA',
  );
}
function freeze(value) {
  if (object(value) || Array.isArray(value)) {
    for (const entry of Object.values(value)) freeze(entry);
    Object.freeze(value);
  }
  return value;
}
function json(bytes) {
  need(bytes.length <= 4 * 1024 * 1024, 'VECTOR_JSON_SIZE');
  return JSON.parse(bytes.toString('utf8'));
}

/**
 * Explicit relying-party appointment of the TSA that publishes a retained RTM history:
 * TIMESTAMP_AUTHORITY for one trust domain over [validFrom, validUntil) with GOOD status
 * for that window. The caller states it; the history and its publication pin never do.
 */
export function explicitPublicationAuthorityResolver({ certificate, trustDomainID, validFrom, validUntil }) {
  const domain = Buffer.from(trustDomainID);
  return createAuthorityResolver({ trustDomainID: domain, authorities: [{ mode: 'CERTIFICATE',
    certificate: Buffer.from(certificate), roles: ['TIMESTAMP_AUTHORITY'], scopes: [{ trustDomainID: domain }],
    knownAt: validFrom, validFrom, validUntil,
    status: { scope: 'AUTHORITY', authorityID: keyID(parseCertificate(certificate).publicKey),
      trustDomainID: domain, status: 'GOOD', publishedAt: validFrom, nextUpdate: validUntil } }] });
}

/**
 * Build the publication TSA resolver from a corpus appointment input: a separate public
 * file of TIMESTAMP_AUTHORITY records with their status. The history, its publication pin
 * and the TSA certificate inside a token never supply it.
 */
export function publicationAuthorityFromInput(input, trustDomainID) {
  keys(input, ['schemaVersion', 'authorities']);
  need(input.schemaVersion === 1, 'VECTOR_VERSION');
  try {
    return createPublicationAuthorityResolver({ trustDomainID, authorities: input.authorities });
  } catch {
    return need(false, 'VECTOR_PUBLICATION_AUTHORITY');
  }
}

/** The fixture inventory is integrity metadata, never an authority appointment. */
export function loadVectorCorpus(directory = defaultVectorDirectory) {
  const { root, readContained } = createVectorReader(directory);
  const manifest = json(readContained('manifest.json', 4 * 1024 * 1024, 'VECTOR_JSON_SIZE'));
  keys(manifest, [
    'schemaVersion',
    'profile',
    'description',
    'files',
    'documents',
    'preservation',
    'retained',
  ]);
  need(
    manifest.schemaVersion === 1 &&
      manifest.profile === 'certconcord-document-acceptance-vectors-draft-03-mtc07-rar2-mdoc2',
    'VECTOR_VERSION',
  );
  need(
    Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= 512,
    'VECTOR_FILE_LIMIT',
  );
  const files = new Map();
  let total = 0;
  for (const file of manifest.files) {
    keys(file, [
      'path',
      'bytes',
      'sha256',
      'mediaType',
      'encoding',
      'decodedBytes',
      'decodedSHA256',
    ]);
    need(
      !files.has(file.path) &&
        file.path !== 'manifest.json' &&
        Number.isSafeInteger(file.bytes) &&
        file.bytes >= 0 &&
        file.bytes <= 32 * 1024 * 1024 &&
        typeof file.sha256 === 'string' &&
        /^[0-9a-f]{64}$/.test(file.sha256) &&
        typeof file.mediaType === 'string' &&
        ['utf8', 'base64'].includes(file.encoding) &&
        Number.isSafeInteger(file.decodedBytes) &&
        file.decodedBytes >= 0 &&
        file.decodedBytes <= 32 * 1024 * 1024 &&
        /^[0-9a-f]{64}$/.test(file.decodedSHA256),
      'VECTOR_FILE_DESCRIPTOR',
    );
    total += file.bytes;
    need(total <= 128 * 1024 * 1024, 'VECTOR_TOTAL_SIZE');
    const bytes = readContained(file.path, 32 * 1024 * 1024, 'VECTOR_FILE_SIZE', file.bytes);
    need(bytes.length === file.bytes && sha256(bytes) === file.sha256, 'VECTOR_FILE_HASH');
    const decoded =
      file.encoding === 'base64' ? Buffer.from(bytes.toString('utf8'), 'base64') : bytes;
    if (file.encoding === 'base64')
      need(Buffer.from(decoded.toString('base64') + '\n').equals(bytes), 'VECTOR_BASE64');
    need(
      decoded.length === file.decodedBytes && sha256(decoded) === file.decodedSHA256,
      'VECTOR_DECODED_HASH',
    );
    files.set(file.path, decoded);
  }
  const read = (name) => {
    need(files.has(name), 'VECTOR_FILE_UNDECLARED');
    return Buffer.from(files.get(name));
  };
  const materialize = (value, depth = 0) => {
    need(depth <= 64, 'VECTOR_CONFIG_DEPTH');
    if (Array.isArray(value)) return value.map((entry) => materialize(entry, depth + 1));
    if (!object(value)) return value;
    if (Object.hasOwn(value, '$hex')) {
      keys(value, ['$hex']);
      need(
        typeof value.$hex === 'string' &&
          /^(?:[0-9a-f]{2})*$/.test(value.$hex) &&
          value.$hex.length <= 8192,
        'VECTOR_HEX',
      );
      return Buffer.from(value.$hex, 'hex');
    }
    if (Object.hasOwn(value, '$file')) {
      keys(value, ['$file', 'type']);
      const bytes = read(value.$file);
      if (value.type === 'bytes') return bytes;
      if (value.type === 'x509') return new X509Certificate(bytes);
      need(value.type === 'spki', 'VECTOR_MATERIAL_TYPE');
      const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
      need(key.type === 'public', 'VECTOR_PUBLIC_KEY');
      return key;
    }
    need(
      Object.keys(value).every(
        (name) =>
          !name.startsWith('$') &&
          !['__proto__', 'prototype', 'constructor', 'privateKey', 'privateKeyDER'].includes(name),
      ),
      'VECTOR_CONFIG_FIELD',
    );
    return Object.fromEntries(
      Object.entries(value).map(([name, entry]) => [name, materialize(entry, depth + 1)]),
    );
  };
  const config = (name) => materialize(json(read(name)));
  const ids = new Set();
  for (const group of ['documents', 'preservation', 'retained']) {
    need(Array.isArray(manifest[group]) && manifest[group].length <= 128, 'VECTOR_CASE_LIMIT');
    for (const entry of manifest[group]) {
      const required =
        group === 'documents'
          ? ['id', 'description', 'format', 'bytes', 'trust', 'expected']
          : ['id', 'description', 'options', 'expected'];
      keys(entry, required);
      need(
        typeof entry.id === 'string' &&
          /^[a-z][a-z0-9-]{0,95}$/.test(entry.id) &&
          !ids.has(entry.id) &&
          typeof entry.description === 'string',
        'VECTOR_CASE_ID',
      );
      ids.add(entry.id);
      need(object(entry.expected), 'VECTOR_EXPECTED');
      if (group === 'documents') {
        need(['CMS', 'MDOC'].includes(entry.format), 'VECTOR_FORMAT');
        read(entry.bytes);
        read(entry.trust);
        stableDocumentResult(entry.expected);
      } else read(entry.options);
    }
  }
  return Object.freeze({ directory: root, manifest: freeze(manifest), read, config });
}

function timestampStatus(certificate, record) {
  keys(record, ['status', 'publishedAt', 'nextUpdate'], ['effectiveTime', 'compromiseStart']);
  need(
    ['GOOD', 'REVOKED'].includes(record.status) &&
      instant(record.publishedAt) &&
      instant(record.nextUpdate) &&
      record.nextUpdate > record.publishedAt,
    'VECTOR_STATUS',
  );
  if (record.status === 'REVOKED')
    need(
      instant(record.effectiveTime) &&
        (record.compromiseStart === undefined || instant(record.compromiseStart)),
      'VECTOR_STATUS',
    );
  return (query) => {
    if (
      !Buffer.isBuffer(query?.certificate) ||
      !certificate.equals(query.certificate) ||
      !Number.isFinite(query.stateTime) ||
      !Number.isFinite(query.knowledgeTime) ||
      query.stateTime > query.knowledgeTime
    )
      return { overall: 'INVALID', reason: 'TIMESTAMP_STATUS_BINDING' };
    if (record.publishedAt > query.knowledgeTime)
      return { overall: 'INDETERMINATE', reason: 'TIMESTAMP_STATUS_NOT_YET_KNOWN' };
    if (
      record.status === 'REVOKED' &&
      query.stateTime >= Math.min(record.effectiveTime, record.compromiseStart ?? Infinity)
    )
      return { overall: 'INVALID', reason: 'TIMESTAMP_STATUS_REVOKED' };
    if (query.knowledgeTime >= record.nextUpdate)
      return { overall: 'INDETERMINATE', reason: 'TIMESTAMP_STATUS_STALE' };
    return { overall: 'VALID', reason: 'TIMESTAMP_STATUS_GOOD' };
  };
}

function loadTrust(corpus, name) {
  const input = corpus.config(name);
  keys(input, ['schemaVersion', 'trust', 'authorities', 'timestampStatus']);
  need(input.schemaVersion === 1 && instant(input.trust?.knowledgeTime), 'VECTOR_TRUST_TIME');
  const trust = input.trust;
  need(
    !Object.hasOwn(trust, 'authorityResolver') && !Object.hasOwn(trust.timestamp ?? {}, 'status'),
    'VECTOR_CALLBACK_INPUT',
  );
  trust.authorityResolver = createAuthorityResolver({
    trustDomainID: trust.trustDomainID,
    authorities: input.authorities,
  });
  if (trust.timestamp)
    trust.timestamp.status = timestampStatus(trust.timestamp.certificate, input.timestampStatus);
  return trust;
}

/** Compare only the stable public result contract; retain details in the returned actual result. */
export function stableDocumentResult(result) {
  need(
    object(result) &&
      outcomes.has(result.overall) &&
      typeof result.reason === 'string' &&
      result.reason.length > 0 &&
      result.coreRevision === 'draft-03' &&
      (result.profile === null || typeof result.profile === 'string') &&
      object(result.dimensions),
    'VECTOR_RESULT_CONTRACT',
  );
  for (const [name, decision] of Object.entries(result.dimensions)) {
    keys(decision, ['overall', 'reason']);
    need(
      dimensions.has(name) &&
        outcomes.has(decision.overall) &&
        typeof decision.reason === 'string' &&
        decision.reason.length > 0,
      'VECTOR_DIMENSION',
    );
  }
  return {
    overall: result.overall,
    reason: result.reason,
    coreRevision: result.coreRevision,
    profile: result.profile,
    dimensions: result.dimensions,
  };
}
function compare(id, actual, expected, details) {
  if (!isDeepStrictEqual(actual, expected)) {
    throw Object.assign(new Error('VECTOR_EXPECTATION_MISMATCH: ' + id), {
      code: 'VECTOR_EXPECTATION_MISMATCH',
      id,
      actual,
      expected,
      details,
    });
  }
  return Object.freeze({ id, actual, details });
}

/**
 * The named historical v2 replay of this corpus's native mdoc originals. Their issuerAuth
 * is ES256, so the current entry refuses them. This replay selects the exact v2 profile
 * explicitly and states its own replay policy without the post-quantum requirement, so
 * the frozen expectations keep their mathematical coverage. It never applies to v3.
 * Under this replay the overall reason (VALID ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED)
 * refers to the replay policy; satisfiesSelectedPolicy, false for every v2 credential,
 * is the answer for the selected suite.
 */
export const LEGACY_MDOC_REPLAY = Object.freeze({
  allowLegacyClassical: true,
  legacyProfileID: 'MDOC-SIGNING-PERSON-PQ-v2',
  legacyReplayPolicy: Object.freeze({ requirePostQuantumDocument: false }),
});
const legacyTrust = (trust) => ({
  ...trust,
  allowLegacyClassical: LEGACY_MDOC_REPLAY.allowLegacyClassical,
  legacyProfileID: LEGACY_MDOC_REPLAY.legacyProfileID,
  legacyReplayPolicy: { ...LEGACY_MDOC_REPLAY.legacyReplayPolicy },
});

// Current exact expectations for the native mdoc vectors of the published mdoc2 corpus.
// Their frozen bytes keep ES256 issuerAuth, a historical v2 profile. The current entry
// runs every other check first and reports UNSUPPORTED MDOC_PROFILE_UNSUPPORTED only when
// nothing established an INVALID; it outranks INDETERMINATE. Each vector states its exact
// current expectation; the frozen manifest expectation is checked only by the named
// legacy replay.
export const CURRENT_MDOC_DOCUMENT_EXPECTATIONS = Object.freeze({
  'mdoc-valid': {
    overall: 'UNSUPPORTED',
    reason: 'MDOC_PROFILE_UNSUPPORTED',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: {
      issuerTrust: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
      integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' }
    }
  },
  'mdoc-changed-commitment': {
    overall: 'INVALID',
    reason: 'ECP_HASH',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: { integrity: { overall: 'INVALID', reason: 'ECP_HASH' } }
  },
  'mdoc-missing-time': {
    overall: 'INDETERMINATE',
    reason: 'ECP_MISSING_OBJECT',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: { time: { overall: 'INDETERMINATE', reason: 'ECP_MISSING_OBJECT' } }
  },
  'mdoc-unsupported-profile': {
    overall: 'UNSUPPORTED',
    reason: 'SDK_UNSUPPORTED_PROFILE',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-future-draft-99',
    dimensions: {}
  },
  'mdoc-unsupported-with-bad-commitment': {
    overall: 'INVALID',
    reason: 'ECP_HASH',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-future-draft-99',
    dimensions: { integrity: { overall: 'INVALID', reason: 'ECP_HASH' } }
  },
  'mdoc-wrong-domain': {
    overall: 'INVALID',
    reason: 'PERSONAL_MDOC_PURPOSE',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: { keyBinding: { overall: 'INVALID', reason: 'PERSONAL_MDOC_PURPOSE' } }
  },
  'mdoc-wrong-role': {
    overall: 'INVALID',
    reason: 'AUTHORITY_ROLE',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: {
      issuerTrust: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
      qualification: { overall: 'INVALID', reason: 'AUTHORITY_ROLE' },
      integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' }
    }
  },
  'mdoc-stale-status': {
    overall: 'UNSUPPORTED',
    reason: 'MDOC_PROFILE_UNSUPPORTED',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: {
      status: { overall: 'INDETERMINATE', reason: 'STATUS_LIST_STALE' },
      issuerTrust: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
      integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' }
    }
  },
  'mdoc-bad-signature': {
    overall: 'INVALID',
    reason: 'MDOC_DOCUMENT_SIGNATURE',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: {
      issuerTrust: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
      integrity: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' }
    }
  },
  'mdoc-bad-signature-missing-time': {
    overall: 'INVALID',
    reason: 'MDOC_DOCUMENT_SIGNATURE',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: {
      time: { overall: 'INDETERMINATE', reason: 'ECP_MISSING_OBJECT' },
      integrity: { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' }
    }
  },
  'mdoc-original-rar2-http-status': {
    overall: 'INVALID',
    reason: 'MDOC_STATUS_REFERENCE',
    coreRevision: 'draft-03',
    profile: 'certconcord-ecp-mdoc-document-draft-03',
    dimensions: { status: { overall: 'INVALID', reason: 'MDOC_STATUS_REFERENCE' } }
  },
});
export const CURRENT_MDOC_RETAINED_EXPECTATIONS = Object.freeze({
  'mdoc-retained-renewed': {
    overall: 'UNSUPPORTED',
    preservation: { overall: 'VALID' },
    historicalAuthorization: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    currentAdmissibility: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    historicalKnowledgeTime: 1792454402,
    currentKnowledgeTime: 1792627202
  },
  'mdoc-retained-stale-current': {
    overall: 'UNSUPPORTED',
    preservation: { overall: 'VALID' },
    historicalAuthorization: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    currentAdmissibility: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    historicalKnowledgeTime: 1792454402,
    currentKnowledgeTime: 1792627202
  },
  'mdoc-retained-known-compromise': {
    overall: 'INVALID',
    preservation: { overall: 'VALID' },
    historicalAuthorization: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    currentAdmissibility: { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
    historicalKnowledgeTime: 1792454402,
    currentKnowledgeTime: 1792627202
  },
  'mdoc-retained-missing-proof': {
    overall: 'INVALID',
    preservation: { overall: 'INVALID', reason: 'MALFORMED_EVIDENCE' },
    historicalAuthorization: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    currentAdmissibility: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    historicalKnowledgeTime: 1792454402,
    currentKnowledgeTime: 1792627202
  },
  'mdoc-retained-empty-proof': {
    overall: 'INVALID',
    preservation: { overall: 'INVALID', reason: 'DER_LIMIT_OR_TRUNCATION' },
    historicalAuthorization: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    currentAdmissibility: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    historicalKnowledgeTime: 1792454402,
    currentKnowledgeTime: 1792627202
  },
  'mdoc-retained-before-first-proof': {
    overall: 'UNSUPPORTED',
    preservation: { overall: 'VALID' },
    historicalAuthorization: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    currentAdmissibility: { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    historicalKnowledgeTime: 1792454401,
    currentKnowledgeTime: 1792627202
  },
  'mdoc-retained-historical-compromise': {
    overall: 'INVALID',
    preservation: { overall: 'VALID' },
    historicalAuthorization: { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
    currentAdmissibility: { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
    historicalKnowledgeTime: 1792627202,
    currentKnowledgeTime: 1792627202
  },
});

/**
 * Inject only the installed SDK's public createVerifier export for package-consumer replay.
 * `legacyMdocReplay: true` runs the named historical v2 replay instead of the current entry.
 */
export function runDocumentVectors({
  directory,
  createVerifier = sourceVerifier,
  legacyMdocReplay = false,
} = {}) {
  need(typeof createVerifier === 'function', 'VECTOR_VERIFIER_FACTORY');
  need(typeof legacyMdocReplay === 'boolean', 'VECTOR_REPLAY_SELECTION');
  const corpus = loadVectorCorpus(directory);
  return corpus.manifest.documents.map((entry) => {
    const trust = loadTrust(corpus, entry.trust);
    const result = createVerifier({
      format: entry.format,
      trust: legacyMdocReplay && entry.format === 'MDOC' ? legacyTrust(trust) : trust,
    }).verify(corpus.read(entry.bytes));
    const expected =
      !legacyMdocReplay && Object.hasOwn(CURRENT_MDOC_DOCUMENT_EXPECTATIONS, entry.id)
        ? CURRENT_MDOC_DOCUMENT_EXPECTATIONS[entry.id]
        : entry.expected;
    return compare(entry.id, stableDocumentResult(result), expected, result);
  });
}

function captured(action) {
  try {
    return { outcome: 'RETURNED', result: action() };
  } catch (error) {
    return { outcome: 'THREW', code: error.code ?? error.message };
  }
}
function archivePolicy(input, resolver, domain) {
  keys(input, ['at', 'dataValidUntil', 'hashValidUntil', 'timestampAuthorities']);
  need(
    instant(input.at) &&
      Array.isArray(input.timestampAuthorities) &&
      input.timestampAuthorities.length > 0 &&
      input.timestampAuthorities.length <= 16,
    'VECTOR_ARCHIVE_POLICY',
  );
  const authorities = input.timestampAuthorities.map((entry) => {
    keys(entry, ['certificate', 'issuerKey', 'policy', 'validUntil'], ['status', 'revokedAt']);
    return {
      ...entry,
      status: resolver
        ? ({ certificate, stateTime, knowledgeTime }) =>
            resolver({
              certificate,
              role: 'TIMESTAMP_AUTHORITY',
              scope: { trustDomainID: domain },
              stateTime,
              knowledgeTime,
            })
        : timestampStatus(entry.certificate, entry.status),
    };
  });
  return {
    at: input.at,
    dataValidUntil: input.dataValidUntil,
    hashValidUntil: input.hashValidUntil,
    resolveTimestamp(token) {
      const cert = verifyCMS(token, { expectedContentType: OID.tstInfo }).certificate;
      const matches = authorities.filter((entry) => entry.certificate.equals(cert));
      return matches.length === 1 ? matches[0] : undefined;
    },
  };
}

export function runPreservationVectors({ directory } = {}) {
  const corpus = loadVectorCorpus(directory);
  return corpus.manifest.preservation.map((entry) => {
    const input = corpus.config(entry.options);
    keys(input, ['schemaVersion', 'record', 'data', 'policy']);
    need(input.schemaVersion === 1, 'VECTOR_VERSION');
    const result = captured(() =>
      verifyERSPreservation(input.record, input.data, archivePolicy(input.policy)),
    );
    return compare(entry.id, result, entry.expected, result);
  });
}

/**
 * Retained RTM resolver for one materialized retained case. The publication pin verifies
 * each token; the separate `publicationAuthority` input, when present, admits its TSA.
 */
export function retainedHistoryResolver(corpus, input) {
  const publication = input.publicationTSA;
  const domain = input.historyTrust.trustDomainID;
  let publicationAuthorityResolver;
  if (Object.hasOwn(input, 'publicationAuthority')) {
    need(typeof input.publicationAuthority === 'string', 'VECTOR_PUBLICATION_AUTHORITY');
    publicationAuthorityResolver = publicationAuthorityFromInput(
      corpus.config(input.publicationAuthority),
      domain,
    );
  }
  return createRetainedAuthorityResolver({
    ...input.historyTrust,
    history: decodeCBOR(input.history),
    verifyPublication: ({ imprint, proof, at }) => ({
      overall: 'VALID',
      certificate: publication.certificate,
      ...verifyTimestampToken(proof, { ...publication, imprint, at, maxFutureSkew: 0 }),
    }),
    publicationAuthorityResolver,
  });
}

/** `legacyMdocReplay: true` runs the named historical v2 replay for the native mdoc cases. */
export function runRetainedVectors({ directory, legacyMdocReplay = false } = {}) {
  need(typeof legacyMdocReplay === 'boolean', 'VECTOR_REPLAY_SELECTION');
  const corpus = loadVectorCorpus(directory);
  return corpus.manifest.retained.map((entry) => {
    const input = corpus.config(entry.options);
    keys(
      input,
      [
        'schemaVersion',
        'format',
        'originalBytes',
        'currentBytes',
        'evidenceRecord',
        'historicalTrust',
        'currentTrust',
        'history',
        'historyTrust',
        'publicationTSA',
        'preservationPolicy',
        'historicalKnowledgeTime',
        'currentKnowledgeTime',
      ],
      ['originalStatusProof', 'publicationAuthority'],
    );
    need(input.schemaVersion === 1 && ['CMS', 'MDOC'].includes(input.format), 'VECTOR_VERSION');
    const selected = (trust) =>
      legacyMdocReplay && input.format === 'MDOC' ? legacyTrust(trust) : trust;
    const resolver = retainedHistoryResolver(corpus, input);
    const policy = archivePolicy(
      input.preservationPolicy,
      resolver,
      input.historyTrust.trustDomainID,
    );
    const result = verifyPreservedDocument({
      ...input,
      authorityResolver: resolver,
      preservationPolicy: policy,
      historicalTrust: selected(loadTrust(corpus, input.historicalTrust)),
      currentTrust: selected(loadTrust(corpus, input.currentTrust)),
      ...(Object.hasOwn(input, 'originalStatusProof')
        ? {
            originalStatusProof:
              input.originalStatusProof == null || !object(input.originalStatusProof)
                ? input.originalStatusProof
                : {
                    ...input.originalStatusProof,
                    ...(input.originalStatusProof.preservationPolicy != null
                      ? {
                          preservationPolicy: archivePolicy(
                            input.originalStatusProof.preservationPolicy,
                            resolver,
                            input.historyTrust.trustDomainID,
                          ),
                        }
                      : {}),
                  },
          }
        : {}),
    });
    const decision = (value) => ({
      overall: value.overall,
      ...(value.reason ? { reason: value.reason } : {}),
    });
    const stable = {
      overall: result.overall,
      preservation: decision(result.preservation),
      historicalAuthorization: decision(result.historicalAuthorization),
      currentAdmissibility: decision(result.currentAdmissibility),
      historicalKnowledgeTime: result.historicalKnowledgeTime,
      currentKnowledgeTime: result.currentKnowledgeTime,
      ...(Object.hasOwn(result, 'originalStatusProof')
        ? {
            originalStatusProof: {
              ...decision(result.originalStatusProof),
              ...(result.originalStatusProof.overall === 'VALID'
                ? {
                    proofOfExistenceUpperBound:
                      result.originalStatusProof.proofOfExistenceUpperBound,
                  }
                : {}),
            },
            historicalBytesVisibility: decision(result.historicalBytesVisibility),
          }
        : {}),
    };
    const expected =
      !legacyMdocReplay && Object.hasOwn(CURRENT_MDOC_RETAINED_EXPECTATIONS, entry.id)
        ? CURRENT_MDOC_RETAINED_EXPECTATIONS[entry.id]
        : entry.expected;
    return compare(entry.id, stable, expected, result);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    need(process.argv.length <= 3, 'VECTOR_ARGUMENTS');
    const options = process.argv[2] ? { directory: resolve(process.argv[2]) } : {};
    const documents = runDocumentVectors(options),
      preservation = runPreservationVectors(options),
      retained = runRetainedVectors(options);
    console.log(
      JSON.stringify(
        {
          documents: documents.map(({ id, actual }) => ({ id, ...actual })),
          preservation: preservation.map(({ id, actual }) => ({ id, ...actual })),
          retained: retained.map(({ id, actual }) => ({ id, ...actual })),
        },
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(
      JSON.stringify(
        {
          error: error.code ?? error.message,
          id: error.id,
          actual: error.actual,
          expected: error.expected,
        },
        null,
        2,
      ),
    );
    process.exitCode = 1;
  }
}
