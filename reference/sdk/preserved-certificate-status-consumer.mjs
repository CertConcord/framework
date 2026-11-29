import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import crypto from 'node:crypto';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import dgram from 'node:dgram';
import childProcess from 'node:child_process';
import { registerHooks, syncBuiltinESMExports } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { basename } from 'node:path';

const [publicEntry, installedBundle, databasePath, phase] = process.argv.slice(2);
assert(publicEntry && installedBundle && databasePath && process.argv.length === 6);
assert(
  ['record-compromise', 'reopen-compromise', 'record-positive', 'reopen-missing'].includes(phase),
);
assert.equal(existsSync(databasePath), phase.startsWith('reopen-'));
const hash = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
const directory = new URL('../vectors/preserved-certificate-status-rar2/', import.meta.url);
const manifestBytes = readFileSync(new URL('manifest.json', directory));
const manifest = JSON.parse(manifestBytes);
assert(Array.isArray(manifest.files) && manifest.files.length <= 512);
for (const file of manifest.files)
  assert(/^files\/[a-f0-9]{64}\.[a-z0-9.]+$/.test(file.path) && file.path.length <= 240);
const before = new Map(
  ['manifest.json', ...manifest.files.map((file) => file.path)].map((path) => [
    path,
    hash(readFileSync(new URL(path, directory))),
  ]),
);

// These replay guards precede the installed package and public-byte loader.
// They are test instrumentation, not a hostile-code sandbox.
const forbiddenCalls = [];
const deny = (name) => () => {
  forbiddenCalls.push(name);
  throw Error('SDK_OFFLINE_FORBIDDEN: ' + name);
};
// The selected ML-DSA cosignature module generates one throwaway Ed25519 key while it
// loads, to identify native KeyObject prototypes. Only that call is allowed, only during
// the public entry import; key generation stays denied for the replay itself.
const nativeGenerateKeyPairSync = crypto.generateKeyPairSync;
let loadingPublicEntry = false;
globalThis.fetch = deny('fetch');
net.Socket.prototype.connect = deny('socket.connect');
for (const [module, names] of [
  [net, ['connect', 'createConnection']],
  [http, ['get', 'request']],
  [https, ['get', 'request']],
  [dgram, ['createSocket']],
  [crypto, ['generateKey', 'generateKeySync', 'generateKeyPair', 'sign']],
  [childProcess, ['exec', 'execSync', 'execFile', 'execFileSync', 'fork', 'spawn', 'spawnSync']],
])
  for (const name of names) module[name] = deny(name);
crypto.generateKeyPairSync = (...args) =>
  loadingPublicEntry && args.length === 1 && args[0] === 'ed25519'
    ? nativeGenerateKeyPairSync(...args)
    : deny('generateKeyPairSync')();
crypto.Sign.prototype.sign = deny('Sign.sign');
crypto.webcrypto.subtle.generateKey = deny('subtle.generateKey');
crypto.webcrypto.subtle.sign = deny('subtle.sign');
Date.now = deny('Date.now');
syncBuiltinESMExports();
registerHooks({
  resolve(specifier, context, nextResolve) {
    const resolved = nextResolve(specifier, context);
    if (
      resolved.url.startsWith('file:') &&
      /(?:fixture|freeze-.*vectors|(?:history-vector|certificate-status)-semantics)/i.test(
        basename(fileURLToPath(resolved.url)),
      )
    )
      deny('authoring import')();
    return resolved;
  },
});

loadingPublicEntry = true;
const sdk = await import(pathToFileURL(publicEntry)).finally(() => (loadingPublicEntry = false));
const { loadOrganizationHistoryVectorCorpus } = await import('../organization-vector-corpus.mjs');
const corpus = loadOrganizationHistoryVectorCorpus(fileURLToPath(directory));
const entry = (id) => {
  const value = corpus.manifest.cases.find((candidate) => candidate.id === id);
  assert(value, id);
  return value;
};
const positiveEntry = entry('preserved-good');
const positive = corpus.input(positiveEntry);
const incident = corpus.input(entry('compromise-before-document-proof'));
const successor = corpus.input(entry('unpreserved-current-successor'));
assert.deepEqual(incident.configuration, positive.configuration);
assert.deepEqual(successor.configuration, positive.configuration);
const input = { originalBytes: positive.originalBytes, evidenceRecord: positive.evidenceRecord };
// The saved configuration appoints no TSA for the RTM history it carries, and its
// publication pin admits none. Memory results are therefore INDETERMINATE
// HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED; a durable source admits no RTM entry,
// retains no original and names the same reason in its durable-knowledge check.
const UNRESOLVED = 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED';
let selected = phase === 'record-compromise' ? incident.knowledge : positive.knowledge;
if (phase === 'reopen-compromise') {
  const control = sdk.createOrganizationHistorySource({
    configuration: successor.configuration,
    readKnowledge: () => successor.knowledge,
  });
  try {
    const memory = sdk.createOrganizationHistoryVerifier({ source: control }).verify(input);
    assert.equal(memory.overall, 'INDETERMINATE');
    assert.equal(memory.reason, UNRESOLVED);
  } finally {
    control.close();
  }
  selected = { ...successor.knowledge, authorityHistory: [] };
} else if (phase === 'reopen-missing')
  selected = { ...positive.knowledge, authorityHistory: [], certificateStatusMaterial: [] };
const selectedInput =
  phase === 'record-compromise'
    ? { originalBytes: Buffer.from([0xff]), evidenceRecord: Buffer.from([0xff]) }
    : input;
let reads = 0;
const source = sdk.createOrganizationHistorySource({
  configuration: positive.configuration,
  readKnowledge: () => {
    reads++;
    return selected;
  },
  databasePath,
});
let actual, receipt;
try {
  const result = sdk.createOrganizationHistoryVerifier({ source }).verify(selectedInput);
  ({ knowledgeReceipt: receipt, ...actual } = result);
  assert.equal(reads, 1);
  assert.equal(receipt.mode, 'SQLITE');
  assert.equal(receipt.state, 'COMMITTED');
  assert(/^[a-f0-9]{128}$/.test(receipt.scopeID));
  assert(/^[a-f0-9]{128}$/.test(receipt.configurationID));
  assert(Number.isSafeInteger(receipt.revision) && receipt.revision > 0);
  assert.equal(receipt.evidenceID, null);
  assert.notEqual(corpus.expected(positiveEntry).reason, UNRESOLVED);
  if (phase === 'record-compromise') assert.equal(actual.overall, 'INVALID');
  else {
    assert.equal(actual.overall, 'INDETERMINATE');
    assert.equal(actual.historicalAuthorization.overall, 'INDETERMINATE');
    assert.equal(actual.currentAdmissibility.overall, 'INDETERMINATE');
  }
  if (selected.authorityHistory.length) {
    // An established INVALID input keeps its reason; otherwise the cause is the TSA authority.
    if (actual.overall === 'INDETERMINATE') assert.equal(actual.reason, UNRESOLVED);
    assert(
      actual.checks.some((row) => row.check === 'durable-knowledge' && row.reason === UNRESOLVED),
    );
  }
} finally {
  source.close();
}
assert.deepEqual(forbiddenCalls, []);
for (const [path, expectedHash] of before)
  assert.equal(hash(readFileSync(new URL(path, directory))), expectedHash, path);
console.log(
  JSON.stringify({
    phase,
    pid: process.pid,
    overall: actual.overall,
    currentAdmissibility: actual.currentAdmissibility.overall,
    completeResultSHA256: hash(Buffer.from(JSON.stringify(actual))),
    receipt,
    installedBundleSHA256: hash(readFileSync(installedBundle)),
    unchangedFiles: before.size,
    forbiddenCalls,
  }),
);
