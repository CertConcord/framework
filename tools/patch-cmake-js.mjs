import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const lib = dirname(require.resolve('cmake-js'));
const packageFile = join(lib, '..', 'package.json');
const packageSource = readFileSync(packageFile, 'utf8');
const packageInfo = JSON.parse(packageSource);
if (packageInfo.version !== '8.0.0') throw Error('cmake-js version changed');

const file = join(lib, 'downloader.js');
const source = readFileSync(file, 'utf8');
const originalHash = '6b566bbe14501453e0e2c0693455fb4f77bf2cb85a771bbe4935141c8bdd8e39';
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

if (!source.includes(updated) || source.includes(old)) {
  if (createHash('sha256').update(source).digest('hex') !== originalHash ||
      source.split(old).length !== 2) {
    throw Error('cmake-js downloader source changed');
  }
  writeFileSync(file, source.replace(old, updated));
}

const originalPackageHash = 'fbe6f05aa6f2964468ff263f9f63866f5784305a075972fc3e101f372ee7f7d1';
const oldDependency = '"tar": "^7.5.6"';
const updatedDependency = '"tar": "8.0.2"';
if (!packageSource.includes(updatedDependency) || packageSource.includes(oldDependency)) {
  if (createHash('sha256').update(packageSource).digest('hex') !== originalPackageHash ||
      packageSource.split(oldDependency).length !== 2) {
    throw Error('cmake-js package source changed');
  }
  writeFileSync(packageFile, packageSource.replace(oldDependency, updatedDependency));
}
