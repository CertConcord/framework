import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync, cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const Downloader = require('cmake-js/lib/downloader.js');
const tar = require('tar');

assert.equal(require('tar/package.json').version, '8.1.12');
assert.equal(require('cmake-js/package.json').dependencies.tar, '8.1.12');
const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
assert.equal(lock.packages['node_modules/tar'].version, '8.1.12');
assert.equal(lock.packages['node_modules/cmake-js'].dependencies.tar, '8.1.12');

const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const originalDownloaderHash = '6b566bbe14501453e0e2c0693455fb4f77bf2cb85a771bbe4935141c8bdd8e39';
const patchedDownloaderHash = '4fba6a6e087303936896c2e554baf89609e4d2f8d0c28ae7babf621551571aad';
const originalPackageHash = 'fbe6f05aa6f2964468ff263f9f63866f5784305a075972fc3e101f372ee7f7d1';
const patchedPackageHash = '69df0f811ee1fc4717b7b2d57b0a64969761e3489f138f2fd0d82fff4ba39c33';
const oldDownloader = [
  '\t\tconst extractor = tar.extract(options)',
  '\t\tgunzip.pipe(extractor)',
  '\t\tconst sum = await this.downloadToStream(url, gunzip, options.hash)',
  '\t\tthis.testSum(url, sum, options)',
  '\t\treturn sum',
].join('\n');
const newDownloader = [
  '\t\ttry {',
  '\t\t\tconst [sum] = await Promise.all([',
  '\t\t\t\tthis.downloadToStream(url, gunzip, options.hash),',
  '\t\t\t\ttar.extract({ ...options, input: gunzip }),',
  '\t\t\t])',
  '\t\t\tthis.testSum(url, sum, options)',
  '\t\t\treturn sum',
  '\t\t} catch (error) {',
  '\t\t\tgunzip.destroy()',
  '\t\t\tthrow error',
  '\t\t}',
].join('\n');

test('cmake-js patch accepts only exact original or exact patched files', (t) => {
  const livePackage = join(dirname(require.resolve('cmake-js')), '..');
  const patchedDownloader = readFileSync(join(livePackage, 'lib', 'downloader.js'), 'utf8');
  const patchedPackage = readFileSync(join(livePackage, 'package.json'), 'utf8');
  assert.equal(sha256(patchedDownloader), patchedDownloaderHash);
  assert.equal(sha256(patchedPackage), patchedPackageHash);
  const originalDownloader = patchedDownloader.replace(newDownloader, oldDownloader);
  const originalPackage = patchedPackage.replace('"tar": "8.1.12"', '"tar": "^7.5.6"');
  assert.equal(sha256(originalDownloader), originalDownloaderHash);
  assert.equal(sha256(originalPackage), originalPackageHash);

  const root = mkdtempSync(join(tmpdir(), 'certconcord-cmake-guard-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, 'tools'));
  mkdirSync(join(root, 'node_modules'));
  const copy = join(root, 'node_modules', 'cmake-js');
  cpSync(livePackage, copy, { recursive: true });
  const downloader = join(copy, 'lib', 'downloader.js');
  const packageFile = join(copy, 'package.json');
  const script = join(root, 'tools', 'patch-cmake-js.mjs');
  copyFileSync(new URL('../tools/patch-cmake-js.mjs', import.meta.url), script);
  writeFileSync(downloader, originalDownloader);
  writeFileSync(packageFile, originalPackage);
  const run = () => spawnSync(process.execPath, [script], { cwd: root, encoding: 'utf8' });

  assert.equal(run().status, 0);
  assert.equal(sha256(readFileSync(downloader)), patchedDownloaderHash);
  assert.equal(sha256(readFileSync(packageFile)), patchedPackageHash);
  assert.equal(run().status, 0);
  appendFileSync(downloader, '\n// unexpected bytes\n');
  const badDownloader = run();
  assert.notEqual(badDownloader.status, 0);
  assert.match(badDownloader.stderr, /cmake-js downloader source changed/);
  writeFileSync(downloader, patchedDownloader);
  appendFileSync(packageFile, '\n');
  const badPackage = run();
  assert.notEqual(badPackage.status, 0);
  assert.match(badPackage.stderr, /cmake-js package source changed/);
});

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
