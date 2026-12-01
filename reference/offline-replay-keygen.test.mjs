import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

// Offline replay forbids key generation, including while modules load. The selected ML-DSA
// cosignature component takes its native KeyObject prototype from a fixed key, so nothing
// the replay guards import generates a key.
const stubs = `
import crypto from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
const refused = [];
const deny = (name) => () => { refused.push(name); throw Error('OFFLINE_REPLAY_FORBIDDEN: ' + name); };
for (const name of ['generateKeyPairSync', 'generateKeyPair', 'generateKeySync', 'generateKey'])
  crypto[name] = deny(name);
crypto.webcrypto.subtle.generateKey = deny('subtle.generateKey');
syncBuiltinESMExports();
`;
function runChild(t, body) {
  const directory = fs.mkdtempSync(join(os.tmpdir(), 'offline-replay-keygen-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const child = join(directory, 'child.mjs');
  fs.writeFileSync(child, stubs + body);
  const result = spawnSync(process.execPath, [child], { encoding: 'utf8', cwd: directory });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}
const url = (path) => JSON.stringify(pathToFileURL(join(import.meta.dirname, path)).href);

test('modules the offline replay guards import load without generating a key', (t) => {
  const modules = [
    'vendor/tlog-cosignature-ml-dsa/extension.mjs',
    'vendor/tlog-cosignature-ml-dsa/transport.mjs',
    'vendor/tlog-cosignature-ml-dsa/name.mjs',
    'sdk/index.mjs',
    'verify-organization-vectors.mjs',
    'organization-vector-corpus.mjs',
    'verify-vectors.mjs',
  ];
  const result = runChild(t, `
for (const module of [${modules.map(url).join(', ')}]) await import(module);
console.log(JSON.stringify({ refused }));
`);
  assert.deepEqual(result, { refused: [] });
});

test('a key generated while a module loads is refused', (t) => {
  const directory = fs.mkdtempSync(join(os.tmpdir(), 'offline-replay-keygen-module-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const module = join(directory, 'generates.mjs');
  fs.writeFileSync(module, `import { generateKeyPairSync } from 'node:crypto';
export const key = generateKeyPairSync('ed25519');
`);
  const result = runChild(t, `
let error = null;
try { await import(${JSON.stringify(pathToFileURL(module).href)}); } catch (e) { error = e.message; }
console.log(JSON.stringify({ error, refused }));
`);
  assert.deepEqual(result, {
    error: 'OFFLINE_REPLAY_FORBIDDEN: generateKeyPairSync',
    refused: ['generateKeyPairSync'],
  });
});

test('the SDK organization replay guard refuses a key generated while its public entry loads', (t) => {
  const directory = fs.mkdtempSync(join(os.tmpdir(), 'offline-replay-guard-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const entry = join(directory, 'generates-key.mjs');
  fs.writeFileSync(entry, `import { generateKeyPairSync } from 'node:crypto';
export const key = generateKeyPairSync('ed25519');
`);
  const result = spawnSync(
    process.execPath,
    [join(import.meta.dirname, 'sdk/organization-consumer.mjs'), entry, entry],
    { encoding: 'utf8', cwd: directory },
  );
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /SDK_OFFLINE_FORBIDDEN: generateKeyPairSync/);
});

test('every offline replay guard refuses key generation without a load-time exception', () => {
  for (const path of [
    './sdk/organization-consumer.mjs',
    './sdk/organization-durable-consumer.mjs',
    './sdk/preserved-certificate-status-consumer.mjs',
    './sdk/preserved-delegation-status-consumer.mjs',
    './organization-history-durable-independent-child.mjs',
    './organization-history-vectors.test.mjs',
  ]) {
    const source = fs.readFileSync(new URL(path, import.meta.url), 'utf8');
    assert.match(source, /crypto\.generateKeyPairSync = (deny(\('generateKeyPairSync'\))?|forbidden);/, path);
    assert.doesNotMatch(source, /ed25519LoadWindow|nativeGenerateKeyPairSync|'ed25519' \?/, path);
  }
});
