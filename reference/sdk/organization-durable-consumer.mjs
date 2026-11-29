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
const corpus = new URL('../vectors/organization-history-rar2/', import.meta.url);
const manifestBytes = readFileSync(new URL('manifest.json', corpus));
const manifest = JSON.parse(manifestBytes);
assert(Array.isArray(manifest.files) && manifest.files.length <= 512);
for (const file of manifest.files)
  assert(/^files\/[a-f0-9]{64}\.[a-z0-9.]+$/.test(file.path) && file.path.length <= 240);
const before = new Map(
  ['manifest.json', ...manifest.files.map((file) => file.path)].map((path) => [
    path,
    hash(readFileSync(new URL(path, corpus))),
  ]),
);

// These guards precede both the installed package and corpus runner imports.
// They constrain this replay process; they are not a hostile-code sandbox.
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
      /(?:fixture|freeze-organization-vectors|organization-history-vector-semantics)/i.test(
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
const vectors = loadOrganizationHistoryVectorCorpus();
const entry = (id) => {
  const value = vectors.manifest.cases.find((candidate) => candidate.id === id);
  assert(value, id);
  return value;
};
const positiveEntry = entry('expired-issuer-scoped-successor');
const negativeEntry = entry('retrospective-compromise-grant');
const missingEntry = entry('missing-current-both');
for (const value of [negativeEntry, missingEntry]) {
  assert.equal(value.originalBytes, positiveEntry.originalBytes);
  assert.equal(value.evidenceRecord, positiveEntry.evidenceRecord);
}
const positive = vectors.input(positiveEntry);
const negative = vectors.input(negativeEntry);
const missing = vectors.input(missingEntry);
assert.deepEqual(negative.configuration, positive.configuration);
assert.deepEqual(missing.configuration, positive.configuration);
const input = { originalBytes: positive.originalBytes, evidenceRecord: positive.evidenceRecord };
let selected =
  phase === 'record-compromise'
    ? negative.knowledge
    : phase === 'reopen-missing'
      ? missing.knowledge
      : positive.knowledge;
// The saved configuration appoints no TSA for the RTM history it carries, and its
// publication pin admits none. Memory results are therefore INDETERMINATE
// HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED; a durable source admits no RTM entry,
// retains no original and names the same reason in its durable-knowledge check.
const UNRESOLVED = 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED';
if (phase === 'reopen-compromise') {
  let memoryKnowledge = negative.knowledge;
  const memorySource = sdk.createOrganizationHistorySource({
    configuration: positive.configuration,
    readKnowledge: () => memoryKnowledge,
  });
  try {
    const memoryVerifier = sdk.createOrganizationHistoryVerifier({ source: memorySource });
    for (const knowledge of [negative.knowledge, positive.knowledge]) {
      memoryKnowledge = knowledge;
      const memory = memoryVerifier.verify(input);
      assert.equal(memory.overall, 'INDETERMINATE');
      assert.equal(memory.reason, UNRESOLVED);
    }
  } finally {
    memorySource.close();
  }
}
for (const value of [positiveEntry, negativeEntry, missingEntry])
  assert.notEqual(vectors.expected(value).reason, UNRESOLVED);
const source = sdk.createOrganizationHistorySource({
  configuration: positive.configuration,
  readKnowledge: () => selected,
  databasePath,
});
let actual, receipt;
try {
  const verifier = sdk.createOrganizationHistoryVerifier({ source });
  const result = verifier.verify(input);
  ({ knowledgeReceipt: receipt, ...actual } = result);
  assert.equal(actual.overall, 'INDETERMINATE');
  assert.equal(actual.currentAdmissibility.overall, 'INDETERMINATE');
  assert.equal(actual.historicalAuthorization.overall, 'INDETERMINATE');
  if (selected.authorityHistory.length) {
    assert.equal(actual.reason, UNRESOLVED);
    assert(
      actual.checks.some((row) => row.check === 'durable-knowledge' && row.reason === UNRESOLVED),
    );
  }
  assert.equal(receipt.mode, 'SQLITE');
  assert.equal(receipt.state, 'COMMITTED');
  assert(/^[a-f0-9]{128}$/.test(receipt.scopeID));
  assert(/^[a-f0-9]{128}$/.test(receipt.configurationID));
  assert.equal(receipt.evidenceID, null);
  assert(Number.isSafeInteger(receipt.revision) && receipt.revision > 0);
} finally {
  source.close();
}
assert.deepEqual(forbiddenCalls, []);
for (const [path, expectedHash] of before)
  assert.equal(hash(readFileSync(new URL(path, corpus))), expectedHash, path);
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
