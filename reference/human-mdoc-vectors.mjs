import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { createVectorReader } from './vector-corpus.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { createVerifier as sourceVerifier } from './sdk/index.mjs';
import { stableDocumentResult } from './verify-vectors.mjs';

// The frozen HUMAN_MDOC activation evidence corpus of D4d PR 2. Its packages retain an
// MDOC_PRESENTATION ActivationEvidence leaf (CMS plans in the disclosed form over the three
// admitted transports, the mdoc plan in the PERSONAL_MDOC form) and its negative cases
// change one input each. Replay is offline and uses each case's fixed knowledge time.
export const HUMAN_MDOC_VECTOR_PROFILE = 'certconcord-human-mdoc-activation-vectors-draft-03';
export const humanMdocVectorDirectory = fileURLToPath(
  new URL('./vectors/human-mdoc-activation/', import.meta.url),
);
const activationFields = Object.freeze([
  'activation',
  'activationCredential',
  'activationTransport',
  'qualificationStatus',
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

/** The compared result: the stable document contract plus the activation result fields. */
export function stableActivationResult(result) {
  const stable = stableDocumentResult(result);
  const activation = Object.fromEntries(
    activationFields.filter((name) => Object.hasOwn(result, name)).map((name) => [name, result[name]]),
  );
  return Object.keys(activation).length ? { ...stable, activation } : stable;
}

/** Load and integrity-check the corpus. The inventory is never an authority appointment. */
export function loadHumanMdocVectorCorpus(directory = humanMdocVectorDirectory) {
  const { root, readContained } = createVectorReader(directory);
  const manifest = json(readContained('manifest.json', 4 * 1024 * 1024, 'VECTOR_JSON_SIZE'));
  keys(manifest, ['schemaVersion', 'profile', 'description', 'files', 'cases']);
  need(
    manifest.schemaVersion === 1 && manifest.profile === HUMAN_MDOC_VECTOR_PROFILE,
    'VECTOR_VERSION',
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
        typeof value.$hex === 'string' && /^(?:[0-9a-f]{2})*$/.test(value.$hex) && value.$hex.length <= 8192,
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
  need(
    Array.isArray(manifest.cases) && manifest.cases.length > 0 && manifest.cases.length <= 128,
    'VECTOR_CASE_LIMIT',
  );
  for (const entry of manifest.cases) {
    keys(entry, ['id', 'description', 'format', 'bytes', 'trust', 'expected']);
    need(
      typeof entry.id === 'string' &&
        /^[a-z][a-z0-9-]{0,95}$/.test(entry.id) &&
        !ids.has(entry.id) &&
        typeof entry.description === 'string' &&
        ['CMS', 'MDOC'].includes(entry.format),
      'VECTOR_CASE_ID',
    );
    ids.add(entry.id);
    read(entry.bytes);
    read(entry.trust);
    keys(entry.expected, ['overall', 'reason', 'coreRevision', 'profile', 'dimensions'], ['activation']);
    stableDocumentResult(entry.expected);
    if (Object.hasOwn(entry.expected, 'activation'))
      keys(entry.expected.activation, [], activationFields);
  }
  return Object.freeze({ directory: root, manifest: freeze(manifest), read, config });
}

/** A case trust input: explicit relying-party configuration and authority appointments. */
export function humanMdocVectorTrust(corpus, name) {
  const input = corpus.config(name);
  keys(input, ['schemaVersion', 'trust', 'authorities']);
  need(
    input.schemaVersion === 1 &&
      Number.isSafeInteger(input.trust?.knowledgeTime) &&
      !Object.hasOwn(input.trust, 'authorityResolver'),
    'VECTOR_TRUST',
  );
  return {
    ...input.trust,
    authorityResolver: createAuthorityResolver({
      trustDomainID: input.trust.trustDomainID,
      authorities: input.authorities,
    }),
  };
}

/** Replay every case. Inject only the installed SDK's public createVerifier for consumers. */
export function runHumanMdocVectors({ directory, createVerifier = sourceVerifier } = {}) {
  need(typeof createVerifier === 'function', 'VECTOR_VERIFIER_FACTORY');
  const corpus = loadHumanMdocVectorCorpus(directory);
  return corpus.manifest.cases.map((entry) => {
    const result = createVerifier({
      format: entry.format,
      trust: humanMdocVectorTrust(corpus, entry.trust),
    }).verify(corpus.read(entry.bytes));
    const actual = stableActivationResult(result);
    if (!isDeepStrictEqual(actual, entry.expected))
      throw Object.assign(new Error('VECTOR_EXPECTATION_MISMATCH: ' + entry.id), {
        code: 'VECTOR_EXPECTATION_MISMATCH',
        id: entry.id,
        actual,
        expected: entry.expected,
      });
    return Object.freeze({ id: entry.id, actual });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    need(process.argv.length <= 3, 'VECTOR_ARGUMENTS');
    const results = runHumanMdocVectors(
      process.argv[2] ? { directory: resolve(process.argv[2]) } : {},
    );
    console.log(JSON.stringify(results.map(({ id, actual }) => ({ id, ...actual })), null, 2));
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
