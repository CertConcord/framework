import assert from 'node:assert/strict';
import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createVectorReader } from './vector-corpus.mjs';
import { createVerifier as sourceVerifier } from './sdk/index.mjs';
import { stableActivationResult } from './human-mdoc-vectors.mjs';
import { stableRetainedResult } from './mtc08-cms-vectors.mjs';
import { archivePolicy, loadTrust, retainedHistoryResolver } from './verify-vectors.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { OID } from './pki.mjs';

export const nativeMdocV3Directory = fileURLToPath(
  new URL('./vectors/native-mdoc-v3/', import.meta.url),
);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// This reader accepts one fixed inventory, including its expectations and external inputs.
// File integrity establishes fixture identity only. The trust inputs are synthetic.
// The inventory pin moved when the expectations took the classical tier deadlines (S2): each
// changed case keeps its earlier verdict as historicalExpected. Inputs are unchanged.
const inventoryHash = '090d3dc2ccc6954f3e724bc4c79fac90522e47759f7c62639576a537ab468dcb';
export const historicalInventoryHash =
  '845227c0cba3458ba913c6388f4791868a7d2705b92f358d44ea339915b02ca2';
export function loadNativeMdocV3Corpus(directory) {
  const { readContained } = createVectorReader(directory);
  const index = readContained('manifest.json', 1024 * 1024, 'VECTOR_JSON_SIZE');
  assert.equal(sha256(index), inventoryHash, 'Native mdoc v3 inventory changed');
  const manifest = JSON.parse(index);
  const files = new Map();
  for (const file of manifest.files) {
    const bytes = readContained(file.path, 4 * 1024 * 1024, 'VECTOR_FILE_SIZE', file.bytes);
    assert.equal(sha256(bytes), file.sha256, file.path);
    const decoded =
      file.encoding === 'base64' ? Buffer.from(bytes.toString('ascii'), 'base64') : bytes;
    assert.equal(decoded.length, file.decodedBytes, file.path);
    assert.equal(sha256(decoded), file.decodedSHA256, file.path);
    files.set(file.path, decoded);
  }
  function read(path) {
    assert(files.has(path), 'Unlisted native mdoc v3 file ' + path);
    return Buffer.from(files.get(path));
  }
  // Materialize the caller's own copy each time. loadTrust adds callbacks to it.
  function config(path) {
    return JSON.parse(read(path).toString('utf8'), (_, value) => {
      if (value === null || typeof value !== 'object' || !Object.hasOwn(value, '$file'))
        return value;
      const bytes = read(value.$file);
      if (value.type === 'bytes') return bytes;
      if (value.type === 'x509') return new X509Certificate(bytes);
      assert.equal(value.type, 'spki');
      return createPublicKey({ key: bytes, type: 'spki', format: 'der' });
    });
  }
  return { manifest, read, config };
}

function compare(entry, actual) {
  assert.deepEqual(actual, entry.expected, entry.id);
  return { id: entry.id, actual };
}

export function runNativeMdocV3Documents({
  directory = nativeMdocV3Directory,
  createVerifier = sourceVerifier,
} = {}) {
  const corpus = loadNativeMdocV3Corpus(directory);
  return corpus.manifest.documents.map((entry) => {
    const trust = loadTrust(corpus, entry.trust);
    assert.equal(trust.knowledgeTime, entry.knowledgeTime);
    assert.equal(trust.expectedPolicy.activationMode, 'HUMAN_WEBAUTHN');
    assert.equal(trust.expectedPolicy.requirePostQuantumDocument, true);
    assert.equal(trust.expectedPolicy.requireTrustedTime, true);
    const result = createVerifier({ format: entry.format, trust }).verify(corpus.read(entry.bytes));
    return compare(entry, stableActivationResult(result));
  });
}

// Only the source entry composes historical authorization, preservation and current admission.
export function runNativeMdocV3Retained({ directory = nativeMdocV3Directory } = {}) {
  const corpus = loadNativeMdocV3Corpus(directory);
  const { documents, retained } = corpus.manifest;
  const { historicalDocument, historicalKnowledgeTime, currentKnowledgeTime } = retained;
  const base = documents.find((doc) => doc.id === historicalDocument);
  assert.equal(base.knowledgeTime, historicalKnowledgeTime);
  return retained.cases.map((entry) => {
    const {
      historyTrust,
      publicationTSA,
      publication,
      preservationPolicy,
      currentTimestampStatus,
    } = corpus.config(retained.policy);
    const authorityResolver = retainedHistoryResolver(
      { config: () => publication },
      {
        historyTrust,
        publicationTSA,
        publicationAuthority: 'publication',
        history: corpus.read(entry.history),
      },
    );
    if (entry.sha256Deadline !== null)
      preservationPolicy.hashValidUntil[OID.sha256] = entry.sha256Deadline;
    // Two cases deliberately leave the historical document TSA status in place at K.
    // Neither document TSA status is a signed statement in the retained history.
    const current = corpus.config(base.trust);
    current.trust.knowledgeTime = currentKnowledgeTime;
    if (entry.timestampStatus === 'K') current.timestampStatus = currentTimestampStatus;
    else assert.equal(entry.timestampStatus, 'H');
    const result = verifyPreservedDocument({
      format: base.format,
      originalBytes: corpus.read(base.bytes),
      currentBytes: corpus.read(entry.current),
      evidenceRecord: corpus.read(entry.record),
      authorityResolver,
      preservationPolicy: archivePolicy(
        preservationPolicy,
        authorityResolver,
        historyTrust.trustDomainID,
      ),
      historicalTrust: loadTrust(corpus, base.trust),
      currentTrust: loadTrust({ config: () => current }, 'current'),
      historicalKnowledgeTime,
      currentKnowledgeTime,
    });
    return compare(entry, stableRetainedResult(result));
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const documents = runNativeMdocV3Documents();
  const retained = runNativeMdocV3Retained();
  console.log(JSON.stringify({ documents, retained }, null, 2));
}
