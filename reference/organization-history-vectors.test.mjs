import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setImmediate as immediate } from 'node:timers/promises';
import { createOrganizationHistorySource, createOrganizationHistoryVerifier } from './sdk/index.mjs';
import { connectOrganizationHistorySource } from './organization-history-source.mjs';
import { VerificationError } from './verification-result.mjs';
import { dcbor } from './core.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import {
  defaultOrganizationHistoryVectorDirectory,
  loadOrganizationHistoryVectorCorpus,
  organizationVectorExpectation,
  runOrganizationHistoryVectors,
} from './verify-organization-vectors.mjs';
import { vectorHash, canonicalVectorJSON } from './organization-vector-corpus.mjs';
import {
  organizationHistorySemantics,
  assertOrganizationHistoryOutcome,
  assertOrganizationHistoryOriginalPairs,
} from './organization-history-vector-semantics.mjs';

const cli = fileURLToPath(new URL('./verify-organization-vectors.mjs', import.meta.url));

for (const [slot, reason] of [
  ['readKnowledge', 'ORG_HISTORY_KNOWLEDGE_UNAVAILABLE'],
  ['authorityResolver', 'ORG_AUTHORITY_UNAVAILABLE'],
  ['resolveTimestamp', 'ORG_TIMESTAMP_TRUST_UNAVAILABLE'],
]) {
  test(`history source ${slot} Promise results retain typed uncertainty and recover`, async (t) => {
    // D4c: the saved corpus appoints no publication TSA, so its history never reaches these
    // callbacks. The independent fixture supplies that appointment as verifier configuration.
    const f = await createIndependentOrganizationHistoryFixture();
    t.after(() => f.close());
    const knowledge = {
      ...f.knowledge,
      authorityHistory: f.history.map((entry) => ({
        manifest: dcbor(entry.manifest),
        signatures: entry.signatures,
        publicationProof: entry.publicationProof,
      })),
    };
    const input = { originalBytes: f.input.originalBytes, evidenceRecord: f.input.evidenceRecord };
    const original = { originalBytes: Buffer.from(input.originalBytes), evidenceRecord: Buffer.from(input.evidenceRecord) };
    const source = createOrganizationHistorySource({
      configuration: f.publicSourceConfiguration,
      readKnowledge: () => knowledge,
      publicationAuthorityResolver: f.publicationAuthorityResolver,
    });
    t.after(() => source.close());
    let options;
    connectOrganizationHistorySource(source, (value) => { options = value; });
    let mode = 'synchronous', callbackCalls = 0, hookCalls = 0, thenCalls = 0;
    const callback = slot === 'resolveTimestamp' ? options.preservationPolicy[slot] : options[slot];
    const selected = (...args) => {
      const answer = callback(...args);
      if (mode === 'synchronous') return answer;
      callbackCalls++;
      const value = mode === 'rejected' || mode === 'own-then'
        ? Promise.reject(new Error('callback unavailable')) : Promise.resolve(answer);
      if (mode === 'own-then') Object.defineProperty(value, 'then', {
        get() { thenCalls++; throw new Error('own then must not be read'); },
      });
      if (mode.startsWith('constructor-') || mode.startsWith('species-')) {
        const get = () => {
          hookCalls++;
          throw mode.endsWith('-null') ? null
            : new VerificationError('CALLER_SELECTED_OUTCOME', 'UNSUPPORTED', 'authorization');
        };
        Object.defineProperty(value, 'constructor', mode.startsWith('constructor-')
          ? { get } : { value: Object.defineProperty({}, Symbol.species, { get }) });
      }
      return value;
    };
    const configured = slot === 'resolveTimestamp'
      ? { ...options, preservationPolicy: { ...options.preservationPolicy, [slot]: selected } }
      : { ...options, [slot]: selected };
    const verifier = createOrganizationHistoryVerifier(configured);
    const baseline = verifier.verify(input);
    assert.equal(baseline.overall, 'VALID', JSON.stringify(baseline));
    assert.deepEqual(baseline, createOrganizationHistoryVerifier(f.options).verify(f.input));
    mode = 'fulfilled';
    const unavailable = verifier.verify(input);
    assert.equal(unavailable.overall, 'INDETERMINATE');
    assert(unavailable.checks.some((row) => row.reason === reason && row.overall === 'INDETERMINATE'));
    for (const kind of ['fulfilled', 'rejected', 'own-then', 'constructor-null', 'constructor-typed', 'species-null', 'species-typed']) {
      await t.test(kind, async () => {
        mode = kind;
        callbackCalls = hookCalls = thenCalls = 0;
        assert.deepEqual(verifier.verify(input), unavailable);
        assert(callbackCalls > 0);
        assert.equal(hookCalls, kind.startsWith('constructor-') || kind.startsWith('species-') ? callbackCalls : 0);
        await immediate();
        assert.equal(thenCalls, 0);
        mode = 'synchronous';
        assert.deepEqual(verifier.verify(input), baseline);
        assert.deepEqual(input, original);
      });
    }
  });
}

test('schema1 organization corpora require their original verifier', () => {
  for (const name of [
    'organization-history',
    'preserved-certificate-status',
    'preserved-delegation-status',
  ])
    assert.throws(
      () =>
        loadOrganizationHistoryVectorCorpus(
          resolve(defaultOrganizationHistoryVectorDirectory, '..', name),
        ),
      { code: 'ORG_VECTOR_VERSION' },
    );
});
function copiedCorpus(t, ids) {
  const directory = fs.mkdtempSync(join(tmpdir(), 'certconcord-org-replay-'));
  t.after(() => {
    assert.equal(dirname(resolve(directory)), resolve(tmpdir()));
    assert(basename(directory).startsWith('certconcord-org-replay-'));
    fs.rmSync(directory, { recursive: true, force: true });
  });
  const corpus = join(directory, 'corpus');
  fs.cpSync(defaultOrganizationHistoryVectorDirectory, corpus, { recursive: true });
  const manifest = JSON.parse(fs.readFileSync(join(corpus, 'manifest.json')));
  if (ids) manifest.cases = manifest.cases.filter((entry) => ids.includes(entry.id));
  const save = () => fs.writeFileSync(join(corpus, 'manifest.json'), canonicalVectorJSON(manifest));
  save();
  return { directory, corpus, manifest, save };
}

// D4c: the saved configuration appoints no publication TSA outside its history. Cases that
// fail before the retained history keep their frozen result or decision; every other case is
// INDETERMINATE HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED.
const frozenOrganizationCases = [
  'missing-original-certificate',
  'early-raw-key-cutoff',
  'wrong-original-binding',
];
const keptOrganizationDecisions = [
  ...[
    'document',
    'registration-authorization',
    'sim',
    'signature-policy',
    'operation-permit',
    'execution-receipt',
    'certificate-status',
    'cms',
    'execution-binding-evidence',
    'organization-authorization',
    'organization-delegation-path',
    'organization-approval-set',
    'organization-delegation-status',
  ].map((name) => 'missing-original-' + name),
  'corrupt-approval',
  'corrupt-approval-missing-sim',
  'late-renewal',
];

test('saved organization history cases keep frozen semantics or become publication-unresolved', async (t) => {
  const corpus = loadOrganizationHistoryVectorCorpus();
  assert.equal(corpus.manifest.cases.length, organizationHistorySemantics.length);
  const results = runOrganizationHistoryVectors();
  const inputs = corpus.manifest.cases.map((entry) => corpus.input(entry));
  assertOrganizationHistoryOriginalPairs(inputs);
  for (let index = 0; index < inputs.length; index++) {
    const input = inputs[index],
      result = results[index];
    await t.test(input.id, () => {
      assert.equal(result.id, input.id);
      const expected = corpus.expected(corpus.manifest.cases[index]);
      const kind = organizationVectorExpectation(result.actual, expected);
      if (frozenOrganizationCases.includes(input.id)) {
        assert.equal(kind, 'FROZEN');
        assertOrganizationHistoryOutcome(input, result.actual);
        return;
      }
      assert.equal(kind, 'PUBLICATION_AUTHORITY_UNRESOLVED');
      assert.equal(result.actual.proofOfExistenceUpperBound, null);
      assert.deepEqual(
        [result.actual.overall, result.actual.reason],
        keptOrganizationDecisions.includes(input.id)
          ? [expected.overall, expected.reason]
          : ['INDETERMINATE', 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED'],
      );
    });
  }
});

test('saved organization corpus retains exact public original bytes and declared provenance', () => {
  const corpus = loadOrganizationHistoryVectorCorpus();
  for (const file of corpus.manifest.files) {
    const stored = fs.readFileSync(join(corpus.directory, file.path)),
      decoded = corpus.read(file.path);
    assert.equal(stored.length, file.bytes);
    assert.equal(vectorHash(stored), file.sha256);
    assert.equal(decoded.length, file.decodedBytes);
    assert.equal(vectorHash(decoded), file.decodedSHA256);
    assert(stored.every((byte) => byte < 128));
    assert(!stored.toString().includes('PRIVATE KEY'));
  }
  const provenance = JSON.parse(corpus.read(corpus.manifest.provenance));
  const { expectationRevision: revision, ...construction } = provenance;
  assert.deepEqual(construction, JSON.parse(corpus.read(revision.originalProvenance)));
  assert.equal(construction.semanticSHA256, '9ea41d36329a068f509352bd60458aee078f1ab1a0daac10e2de6ed12dcc3eac');
  assert.equal(
    revision.semanticSHA256,
    vectorHash(
      fs.readFileSync(new URL('./organization-history-vector-semantics.mjs', import.meta.url)),
    ),
  );
  assert.equal(revision.case, 'proof-30-1');
  assert.equal(revision.exactUpperMicroseconds, '1800000030001000');
  const entry = corpus.manifest.cases.find(row => row.id === revision.case);
  assert.equal(revision.evidenceRecord, entry.evidenceRecord);
  assert.equal(revision.expected, entry.expected);
  const paths = [
    '/proofOfExistenceUpperBound', '/historicalAuthorization/stateTime',
    '/historicalAuthorization/knowledgeTime', '/currentAdmissibility/stateTime',
    '/preservation/proofOfExistenceUpperBound',
  ];
  assert.deepEqual(revision.changes, paths.map(path => ({
    path, previous: 1800000030.001, current: 1800000030.0010002,
  })));
  const restored = corpus.expected(entry);
  for (const change of revision.changes) {
    const keys = change.path.slice(1).split('/'), key = keys.pop();
    const parent = keys.reduce((value, name) => value[name], restored);
    assert.equal(parent[key], change.current);
    parent[key] = change.previous;
  }
  // This exact comparison also preserves every verdict, reason and other field.
  assert.deepEqual(restored, JSON.parse(corpus.read(revision.previousExpected)));
  const scaledBinary64 = value => {
    const bytes = Buffer.alloc(8); bytes.writeDoubleBE(value);
    const bits = bytes.readBigUInt64BE(), exponent = Number((bits >> 52n) & 2047n) - 1023 - 52;
    assert(exponent < 0 && value > 0);
    return { numerator: ((bits & ((1n << 52n) - 1n)) | (1n << 52n)) * 1000000n, denominator: 1n << BigInt(-exponent) };
  };
  const oldBound = scaledBinary64(1800000030.001), bound = scaledBinary64(1800000030.0010002);
  const exact = BigInt(revision.exactUpperMicroseconds);
  assert(oldBound.numerator < exact * oldBound.denominator);
  assert(bound.numerator >= exact * bound.denominator);
  assert.equal(provenance.baselineCommit, 'ac43db6dfd52acbac57a091cb2c9b5cc71e06244');
  assert(
    provenance.sources.some(
      (source) => source.path === 'reference/organization-history-source.mjs',
    ),
  );
  assert.equal(typeof provenance.runtime.node, 'string');
  assert.equal(typeof provenance.runtime.openssl, 'string');
  // These are construction declarations, not a claim that the current runtime
  // or a later implementation has the author's exact source identity.
});

test('saved organization replay is offline and independent of wall clock and working directory', (t) => {
  const f = copiedCorpus(t, [
    'expired-issuer-scoped-successor',
    'missing-current-history',
    'late-renewal',
  ]);
  const before = new Map(
    ['manifest.json', ...f.manifest.files.map((file) => file.path)].map((path) => [
      path,
      vectorHash(fs.readFileSync(join(f.corpus, path))),
    ]),
  );
  const childPath = join(f.directory, 'offline.mjs');
  fs.writeFileSync(
    childPath,
    `
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import dgram from 'node:dgram';
import childProcess from 'node:child_process';
import { registerHooks, syncBuiltinESMExports } from 'node:module';
import { basename } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
const deny = () => { throw Error('OFFLINE_REPLAY_FORBIDDEN'); };
// The selected ML-DSA cosignature module generates one throwaway Ed25519 key while it loads,
// to identify native KeyObject prototypes; only that call, only during the runner import.
const nativeGenerateKeyPairSync = crypto.generateKeyPairSync;
let loading = false;
globalThis.fetch = deny;
net.Socket.prototype.connect = deny;
for (const [module, names] of [
  [net, ['connect', 'createConnection']], [http, ['get', 'request']], [https, ['get', 'request']],
  [dgram, ['createSocket']],
  [crypto, ['generateKey', 'generateKeySync', 'generateKeyPair', 'sign']],
  [childProcess, ['exec', 'execSync', 'execFile', 'execFileSync', 'fork', 'spawn', 'spawnSync']],
]) for (const name of names) module[name] = deny;
crypto.generateKeyPairSync = (...args) =>
  loading && args.length === 1 && args[0] === 'ed25519' ? nativeGenerateKeyPairSync(...args) : deny();
crypto.Sign.prototype.sign = deny;
crypto.webcrypto.subtle.sign = deny;
crypto.webcrypto.subtle.generateKey = deny;
syncBuiltinESMExports();
registerHooks({ resolve(specifier, context, nextResolve) {
  const value = nextResolve(specifier, context);
  if (value.url.startsWith('file:') && /fixture|freeze-organization-vectors|organization-history-vector-semantics/i.test(basename(fileURLToPath(value.url)))) deny();
  return value;
} });
Date.now = process.argv[4] === 'forbidden' ? deny : () => Number(process.argv[4]);
loading = true;
const { runOrganizationHistoryVectors } = await import(pathToFileURL(process.argv[2])).finally(() => (loading = false));
const actual = runOrganizationHistoryVectors({ directory: process.argv[3] });
assert.equal(actual.length, 3);
console.log(JSON.stringify(actual));
`,
  );
  const outputs = [0, Date.UTC(2100, 0, 1), 'forbidden'].map((time) => {
    const child = spawnSync(process.execPath, [childPath, cli, f.corpus, String(time)], {
      cwd: f.directory,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    });
    assert.equal(child.status, 0, child.stderr);
    return JSON.parse(child.stdout);
  });
  assert.deepEqual(outputs[0], outputs[1]);
  assert.deepEqual(outputs[0], outputs[2]);
  for (const [path, digest] of before)
    assert.equal(vectorHash(fs.readFileSync(join(f.corpus, path))), digest);
});

test('saved organization CLI separates result mismatch from malformed corpus data', async (t) => {
  await t.test('changed expected does not change the actual frozen result', (t) => {
    // A case that fails before the retained history keeps its complete frozen result.
    const f = copiedCorpus(t, ['wrong-original-binding']);
    const expected = JSON.parse(fs.readFileSync(join(f.corpus, f.manifest.cases[0].expected)));
    expected.currentAdmissibility.knowledgeTime--;
    const bytes = canonicalVectorJSON(expected),
      digest = vectorHash(bytes),
      path = `files/${digest}.json`;
    fs.writeFileSync(join(f.corpus, path), bytes);
    f.manifest.files.push({
      path,
      bytes: bytes.length,
      sha256: digest,
      mediaType: 'application/json',
      encoding: 'utf8',
      decodedBytes: bytes.length,
      decodedSHA256: digest,
    });
    f.manifest.cases[0].expected = path;
    f.save();
    const child = spawnSync(process.execPath, [cli, f.corpus], {
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
    });
    assert.equal(child.status, 1);
    const error = JSON.parse(child.stderr);
    assert.equal(error.error, 'ORG_VECTOR_EXPECTATION_MISMATCH');
    assert.equal(error.actual.overall, 'INVALID');
    assert.equal(error.actual.reason, 'CMS_CONTENT_DIGEST');
    assert.equal(
      error.actual.currentAdmissibility.knowledgeTime,
      error.expected.currentAdmissibility.knowledgeTime + 1,
    );
  });
  await t.test('corrupted original file is a corpus error', (t) => {
    const f = copiedCorpus(t, ['expired-issuer-scoped-successor']);
    const path = join(f.corpus, f.manifest.cases[0].originalBytes),
      bytes = fs.readFileSync(path);
    bytes[0] ^= 1;
    fs.writeFileSync(path, bytes);
    const child = spawnSync(process.execPath, [cli, f.corpus], { encoding: 'utf8' });
    assert.equal(child.status, 1);
    const error = JSON.parse(child.stderr);
    assert.equal(error.error, 'ORG_VECTOR_FILE_HASH');
    assert.equal(Object.hasOwn(error, 'actual'), false);
  });
});
