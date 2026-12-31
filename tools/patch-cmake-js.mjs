import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const lib = dirname(require.resolve('cmake-js'));
const packageFile = join(lib, '..', 'package.json');
const packageSource = readFileSync(packageFile, 'utf8');
const packageInfo = JSON.parse(packageSource);
if (packageInfo.version !== '8.0.0') throw Error('cmake-js version changed');

const file = join(lib, 'downloader.js');
const source = readFileSync(file, 'utf8');
const originalHash = '6b566bbe14501453e0e2c0693455fb4f77bf2cb85a771bbe4935141c8bdd8e39';
const patchedHash = '4fba6a6e087303936896c2e554baf89609e4d2f8d0c28ae7babf621551571aad';
const old = [
  '\t\tconst extractor = tar.extract(options)',
  '\t\tgunzip.pipe(extractor)',
  '\t\tconst sum = await this.downloadToStream(url, gunzip, options.hash)',
  '\t\tthis.testSum(url, sum, options)',
  '\t\treturn sum',
].join('\n');
const updated = [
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

const sourceHash = sha256(source);
if (sourceHash === originalHash) {
  if (source.split(old).length !== 2) throw Error('cmake-js downloader source changed');
  const patched = source.replace(old, updated);
  if (sha256(patched) !== patchedHash) throw Error('cmake-js downloader patch changed');
  writeFileSync(file, patched);
} else if (sourceHash !== patchedHash) {
  throw Error('cmake-js downloader source changed');
}

const originalPackageHash = 'fbe6f05aa6f2964468ff263f9f63866f5784305a075972fc3e101f372ee7f7d1';
const patchedPackageHash = '69df0f811ee1fc4717b7b2d57b0a64969761e3489f138f2fd0d82fff4ba39c33';
const oldDependency = '"tar": "^7.5.6"';
const updatedDependency = '"tar": "8.1.12"';
const packageHash = sha256(packageSource);
if (packageHash === originalPackageHash) {
  if (packageSource.split(oldDependency).length !== 2) throw Error('cmake-js package source changed');
  const patched = packageSource.replace(oldDependency, updatedDependency);
  if (sha256(patched) !== patchedPackageHash) throw Error('cmake-js package patch changed');
  writeFileSync(packageFile, patched);
} else if (packageHash !== patchedPackageHash) {
  throw Error('cmake-js package source changed');
}
