import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const Downloader = require('cmake-js/lib/downloader.js');
const tar = require('tar');

assert.equal(require('tar/package.json').version, '8.0.2');
assert.equal(require('cmake-js/package.json').dependencies.tar, '8.0.2');
const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
assert.equal(lock.packages['node_modules/tar'].version, '8.0.2');
assert.equal(lock.packages['node_modules/cmake-js'].dependencies.tar, '8.0.2');

test('cmake-js downloader extracts tar 8 archives and verifies the original compressed bytes', async () => {
  const root = mkdtempSync(join(tmpdir(), 'certconcord-tar-'));
  const source = join(root, 'source');
  const destination = join(root, 'destination');
  const archive = join(root, 'sample.tar.gz');
  mkdirSync(source);
  mkdirSync(destination);
  writeFileSync(join(source, 'sample.txt'), 'synthetic archive content');
  await tar.create({ cwd: source, file: archive, gzip: true }, ['sample.txt']);
  const bytes = readFileSync(archive);
  const sum = createHash('sha256').update(bytes).digest('hex');
  const fetchOriginal = globalThis.fetch;
  globalThis.fetch = async () => new Response(bytes, {
    status: 200,
    headers: { 'content-length': String(bytes.length) },
  });
  try {
    const downloader = new Downloader({});
    assert.equal(
      await downloader.downloadTgz('https://example.invalid/sample.tar.gz',
        { cwd: destination, hash: 'sha256', sum }),
      sum,
    );
    assert.equal(readFileSync(join(destination, 'sample.txt'), 'utf8'), 'synthetic archive content');
    await assert.rejects(
      downloader.downloadTgz('https://example.invalid/sample.tar.gz',
        { cwd: destination, hash: 'sha256', sum: '0'.repeat(64) }),
      /sum of download.*mismatch/i,
    );
  } finally {
    globalThis.fetch = fetchOriginal;
  }
});
