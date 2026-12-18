import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { createVectorReader } from './vector-corpus.mjs';
import { createVerifier as sourceVerifier } from './sdk/index.mjs';
import { decodeCBOR } from './core.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { archivePolicy, loadTrust, retainedHistoryResolver } from './verify-vectors.mjs';
import { stableActivationResult } from './human-mdoc-vectors.mjs';

// The versioned original-byte acceptance corpus of the selected MTC -08 CMS document path.
// Each package retains a signed MTC certificate, the CMS document signature and a signed
// HUMAN_WEBAUTHN ActivationEvidence body. Expected results are read from the manifest
// only; this corpus has no expectation overlay. Replay is offline and uses the explicit
// knowledge times of each case.
export const MTC08_CMS_VECTOR_PROFILE = 'certconcord-document-acceptance-vectors-draft-03-mtc08-cms-v1';
export const mtc08CmsVectorDirectory = fileURLToPath(
  new URL('./vectors/document-acceptance-mtc08-cms-v1/', import.meta.url),
);
const timeFields = Object.freeze([
  'operationTime',
  'documentProofOfExistence',
  'lateDocumentProofOfExistence',
  'knowledgeTime',
  'firstPreservationProof',
  'historicalKnowledgeTime',
  'currentKnowledgeTime',
]);
const retainedFields = Object.freeze([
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
  'publicationAuthority',
  'preservationPolicy',
  'historicalKnowledgeTime',
  'currentKnowledgeTime',
]);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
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
// verifySignaturePackage reports a satisfied selected policy as VALID_UNDER_POLICY.
function outcome(value, positive = 'VALID') {
  keys(value, ['overall'], ['reason']);
  need(
    [positive, 'INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(value.overall) &&
      (value.reason === undefined || (typeof value.reason === 'string' && value.reason.length > 0)),
    'VECTOR_EXPECTED',
  );
}

/** The verifySignaturePackage outcome: its returned decision or the typed refusal. */
export function packageVerifierOutcome(bundle, trust) {
  try {
    const result = verifySignaturePackage(bundle, trust);
    return { overall: result.overall, reason: result.reason };
  } catch (error) {
    return { ...verificationOutcome(error) };
  }
}

/** The compared retained result: the three separate decisions and their knowledge times. */
export function stableRetainedResult(result) {
  const decision = (value) => ({
    overall: value.overall,
    ...(value.reason ? { reason: value.reason } : {}),
  });
  return {
    overall: result.overall,
    preservation: decision(result.preservation),
    historicalAuthorization: decision(result.historicalAuthorization),
    currentAdmissibility: decision(result.currentAdmissibility),
    historicalKnowledgeTime: result.historicalKnowledgeTime,
    currentKnowledgeTime: result.currentKnowledgeTime,
  };
}

/** Load and integrity-check the corpus. The inventory is never an authority appointment. */
export function loadMtc08CmsVectorCorpus(directory = mtc08CmsVectorDirectory) {
  const { root, readContained } = createVectorReader(directory);
  const manifest = json(readContained('manifest.json', 4 * 1024 * 1024, 'VECTOR_JSON_SIZE'));
  keys(manifest, [
    'schemaVersion',
    'profile',
    'description',
    'timeChoices',
    'files',
    'documents',
    'retained',
  ]);
  need(
    manifest.schemaVersion === 1 && manifest.profile === MTC08_CMS_VECTOR_PROFILE,
    'VECTOR_VERSION',
  );
  keys(manifest.timeChoices, timeFields);
  need(
    Object.values(manifest.timeChoices).every((value) => Number.isSafeInteger(value) && value >= 0),
    'VECTOR_TIME_CHOICES',
  );
  need(
    Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= 512,
    'VECTOR_FILE_LIMIT',
  );
  const files = new Map();
  let total = 0;
  for (const file of manifest.files) {
    keys(file, ['path', 'bytes', 'sha256', 'mediaType', 'encoding', 'decodedBytes', 'decodedSHA256']);
    need(
      !files.has(file.path) &&
        file.path !== 'manifest.json' &&
        Number.isSafeInteger(file.bytes) &&
        file.bytes >= 0 &&
        file.bytes <= 32 * 1024 * 1024 &&
        /^[0-9a-f]{64}$/.test(file.sha256) &&
        typeof file.mediaType === 'string' &&
        ['utf8', 'base64'].includes(file.encoding) &&
        Number.isSafeInteger(file.decodedBytes) &&
        file.decodedBytes >= 0 &&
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
  // Public configuration uses closed $hex and $file tags; no callbacks or private keys.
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
  const caseID = (entry) => {
    need(
      typeof entry.id === 'string' &&
        /^[a-z][a-z0-9-]{0,95}$/.test(entry.id) &&
        !ids.has(entry.id) &&
        typeof entry.description === 'string',
      'VECTOR_CASE_ID',
    );
    ids.add(entry.id);
  };
  need(
    Array.isArray(manifest.documents) &&
      manifest.documents.length > 0 &&
      manifest.documents.length <= 128 &&
      Array.isArray(manifest.retained) &&
      manifest.retained.length <= 128,
    'VECTOR_CASE_LIMIT',
  );
  // expected is the current verdict. historicalExpected and historicalPackageVerifier, when
  // present, keep the verdict published before the classical tier deadlines (S2).
  const documentExpected = (value) => {
    keys(value, ['overall', 'reason', 'coreRevision', 'profile', 'dimensions'], ['activation']);
    stableActivationResult(value);
  };
  const retainedExpected = (value) => {
    keys(value, [
      'overall',
      'preservation',
      'historicalAuthorization',
      'currentAdmissibility',
      'historicalKnowledgeTime',
      'currentKnowledgeTime',
    ]);
    for (const name of ['preservation', 'historicalAuthorization', 'currentAdmissibility'])
      outcome(value[name]);
  };
  for (const entry of manifest.documents) {
    keys(
      entry,
      ['id', 'description', 'format', 'bytes', 'trust', 'expected', 'packageVerifier'],
      ['historicalExpected', 'historicalPackageVerifier'],
    );
    caseID(entry);
    need(entry.format === 'CMS', 'VECTOR_FORMAT');
    read(entry.bytes);
    read(entry.trust);
    documentExpected(entry.expected);
    outcome(entry.packageVerifier, 'VALID_UNDER_POLICY');
    if (Object.hasOwn(entry, 'historicalExpected')) documentExpected(entry.historicalExpected);
    if (Object.hasOwn(entry, 'historicalPackageVerifier'))
      outcome(entry.historicalPackageVerifier, 'VALID_UNDER_POLICY');
  }
  for (const entry of manifest.retained) {
    keys(entry, ['id', 'description', 'options', 'expected'], ['historicalExpected']);
    caseID(entry);
    read(entry.options);
    retainedExpected(entry.expected);
    if (Object.hasOwn(entry, 'historicalExpected')) retainedExpected(entry.historicalExpected);
  }
  return Object.freeze({ directory: root, manifest: freeze(manifest), read, config });
}

function compare(id, actual, expected) {
  if (!isDeepStrictEqual(actual, expected))
    throw Object.assign(new Error('VECTOR_EXPECTATION_MISMATCH: ' + id), {
      code: 'VECTOR_EXPECTATION_MISMATCH',
      id,
      actual,
      expected,
    });
  return Object.freeze({ id, actual });
}

/** Replay the document cases. Inject only the installed SDK's public createVerifier. */
export function runMtc08CmsDocumentVectors({ directory, createVerifier = sourceVerifier } = {}) {
  need(typeof createVerifier === 'function', 'VECTOR_VERIFIER_FACTORY');
  const corpus = loadMtc08CmsVectorCorpus(directory);
  return corpus.manifest.documents.map((entry) => {
    const result = createVerifier({
      format: entry.format,
      trust: loadTrust(corpus, entry.trust),
    }).verify(corpus.read(entry.bytes));
    return compare(entry.id, stableActivationResult(result), entry.expected);
  });
}

/** Replay the same document cases through the reference verifySignaturePackage path. */
export function runMtc08CmsPackageVectors({ directory } = {}) {
  const corpus = loadMtc08CmsVectorCorpus(directory);
  return corpus.manifest.documents.map((entry) =>
    compare(
      entry.id,
      packageVerifierOutcome(decodeCBOR(corpus.read(entry.bytes)), loadTrust(corpus, entry.trust)),
      entry.packageVerifier,
    ),
  );
}

/** Replay the retained cases: preservation, historical authorization at H and current K. */
export function runMtc08CmsRetainedVectors({ directory } = {}) {
  const corpus = loadMtc08CmsVectorCorpus(directory);
  return corpus.manifest.retained.map((entry) => {
    const input = corpus.config(entry.options);
    keys(input, retainedFields);
    need(
      input.schemaVersion === 1 &&
        input.format === 'CMS' &&
        typeof input.publicationAuthority === 'string',
      'VECTOR_VERSION',
    );
    const resolver = retainedHistoryResolver(corpus, input);
    const result = verifyPreservedDocument({
      ...input,
      authorityResolver: resolver,
      preservationPolicy: archivePolicy(
        input.preservationPolicy,
        resolver,
        input.historyTrust.trustDomainID,
      ),
      historicalTrust: loadTrust(corpus, input.historicalTrust),
      currentTrust: loadTrust(corpus, input.currentTrust),
    });
    return compare(entry.id, stableRetainedResult(result), entry.expected);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    need(process.argv.length <= 3, 'VECTOR_ARGUMENTS');
    const options = process.argv[2] ? { directory: resolve(process.argv[2]) } : {};
    const documents = runMtc08CmsDocumentVectors(options),
      packages = runMtc08CmsPackageVectors(options),
      retained = runMtc08CmsRetainedVectors(options);
    console.log(
      JSON.stringify(
        {
          documents: documents.map(({ id, actual }) => ({ id, ...actual })),
          packageVerifier: packages.map(({ id, actual }) => ({ id, ...actual })),
          retained: retained.map(({ id, actual }) => ({ id, ...actual })),
        },
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(
      JSON.stringify(
        { error: error.code ?? error.message, id: error.id, actual: error.actual, expected: error.expected },
        null,
        2,
      ),
    );
    process.exitCode = 1;
  }
}
