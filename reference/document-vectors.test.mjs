import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, cpSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { createVerifier } from './sdk/index.mjs';
import { dcbor, decodeCBOR } from './core.mjs';
import {
  defaultVectorDirectory,
  loadVectorCorpus,
  runDocumentVectors,
  runPreservationVectors,
  runRetainedVectors,
  stableDocumentResult,
  CURRENT_MDOC_DOCUMENT_EXPECTATIONS,
  CURRENT_MDOC_RETAINED_EXPECTATIONS,
  retainedHistoryResolver,
  ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS,
  ACTIVATION_EVIDENCE_RETAINED_EXPECTATIONS,
} from './verify-vectors.mjs';

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
function copyCorpus(t) {
  const parent = resolve(tmpdir()),
    directory = mkdtempSync(join(parent, 'certconcord-vectors-'));
  cpSync(defaultVectorDirectory, directory, { recursive: true });
  t.after(() => {
    assert(resolve(directory).startsWith(parent + sep + 'certconcord-vectors-'));
    rmSync(directory, { recursive: true });
  });
  return directory;
}
function changeManifest(directory, edit) {
  const path = join(directory, 'manifest.json'),
    manifest = JSON.parse(readFileSync(path, 'utf8'));
  edit(manifest);
  writeFileSync(path, JSON.stringify(manifest, null, 2) + '\n');
}

function replaceMaterial(directory, name, bytes) {
  const path = join(directory, name);
  let stored;
  changeManifest(directory, (manifest) => {
    const descriptor = manifest.files.find((entry) => entry.path === name);
    assert(descriptor, name);
    stored =
      descriptor.encoding === 'base64' ? Buffer.from(bytes.toString('base64') + '\n') : bytes;
    Object.assign(descriptor, {
      bytes: stored.length,
      sha256: hash(stored),
      decodedBytes: bytes.length,
      decodedSHA256: hash(bytes),
    });
  });
  writeFileSync(path, stored);
}

test('draft-06 document corpus requires its original verifier', () => {
  const legacy = resolve(defaultVectorDirectory, '..', 'document-acceptance');
  assert.equal(
    JSON.parse(readFileSync(join(legacy, 'manifest.json'), 'utf8')).profile,
    'certconcord-document-acceptance-vectors-draft-03',
  );
  assert.throws(() => loadVectorCorpus(legacy), { code: 'VECTOR_VERSION' });
});

test('schema1 document corpus requires its original verifier', () => {
  assert.throws(
    () => loadVectorCorpus(resolve(defaultVectorDirectory, '..', 'document-acceptance-mtc07')),
    { code: 'VECTOR_VERSION' },
  );
});

test('pre-contract RAR2 corpus keeps its original profile and bytes', () => {
  assert.throws(
    () => loadVectorCorpus(resolve(defaultVectorDirectory, '..', 'document-acceptance-mtc07-rar2')),
    { code: 'VECTOR_VERSION' },
  );
  const corpus = loadVectorCorpus();
  const legacy = corpus.manifest.documents.find(
    (row) => row.id === 'mdoc-original-rar2-http-status',
  );
  assert.equal(
    hash(corpus.read(legacy.bytes)),
    '57bf0e9588956107dd5f876e4f8b9a78b0faaee0400cdaca1b79170986973661',
  );
  // Its ES256 issuerAuth is a historical v2 profile, but its status reference is
  // established as invalid: the current entry reports that INVALID before the profile,
  // and the named legacy replay keeps the same original outcome.
  const current = runDocumentVectors().find((row) => row.id === legacy.id).actual;
  assert.equal(current.overall, 'INVALID');
  assert.equal(current.reason, 'MDOC_STATUS_REFERENCE');
  const result = runDocumentVectors({ legacyMdocReplay: true }).find(
    (row) => row.id === legacy.id,
  ).actual;
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'MDOC_STATUS_REFERENCE');
});

test('public SDK rejects malformed authority results for fixed CMS and mdoc documents', async (t) => {
  const corpus = loadVectorCorpus();
  const originals = corpus.manifest.documents.filter(({ id }) =>
    ['cms-valid', 'mdoc-valid'].includes(id),
  );
  assert.equal(originals.length, 2);
  const directory = copyCorpus(t);
  changeManifest(directory, (manifest) => {
    manifest.documents = originals;
  });
  const optionsByID = new Map();
  let index = 0;
  // The mdoc original is a historical v2 credential; its authority checks run in the
  // named legacy replay, which the current entry would refuse first.
  const controls = runDocumentVectors({
    directory,
    legacyMdocReplay: true,
    createVerifier(options) {
      optionsByID.set(originals[index++].id, options);
      return createVerifier(options);
    },
  });
  assert.equal(index, 2);
  for (const entry of originals)
    await t.test(entry.id, () => {
      const options = optionsByID.get(entry.id);
      const baseline = controls.find(({ id }) => id === entry.id).actual;
      // The fixed originals predate the retained activation body; every other check passes.
      assert.equal(baseline.overall, 'INDETERMINATE');
      assert.equal(baseline.reason, 'ECP_MISSING_OBJECT');
      const bytes = corpus.read(entry.bytes),
        original = Buffer.from(bytes);
      // Only the locally configured resolver changes. The signed corpus inputs
      // and the selected authority's positive control remain the same.
      const cases = [
        [
          'changing verdict',
          (touch) => {
            let reads = 0;
            return {
              get overall() {
                touch();
                return ++reads < 3 ? 'INVALID' : 'VALID';
              },
            };
          },
          'INDETERMINATE',
          'AUTHORITY_DECISION_MISSING',
        ],
        [
          'proxy result',
          (touch) =>
            new Proxy(
              { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' },
              {
                get(target, key) {
                  touch();
                  return Reflect.get(target, key);
                },
                getPrototypeOf(target) {
                  touch();
                  return Reflect.getPrototypeOf(target);
                },
                getOwnPropertyDescriptor(target, key) {
                  touch();
                  return Reflect.getOwnPropertyDescriptor(target, key);
                },
                has(target, key) {
                  touch();
                  return Reflect.has(target, key);
                },
              },
            ),
          'INDETERMINATE',
          'AUTHORITY_DECISION_MISSING',
        ],
        [
          'accessor reason',
          (touch) => ({
            overall: 'VALID',
            get reason() {
              touch();
              return 'AUTHORITY_ADMITTED';
            },
          }),
          'INDETERMINATE',
          'AUTHORITY_DECISION_MISSING',
        ],
        [
          'unsafe negative reason',
          (touch) => ({
            overall: 'INVALID',
            get reason() {
              touch();
              return 'UNSAFE_REASON';
            },
          }),
          'INVALID',
          'AUTHORITY_DECISION_MISSING',
        ],
        [
          'explicit rejection',
          () => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }),
          'INVALID',
          'AUTHORITY_REVOKED',
        ],
      ];
      for (const [name, make, overall, reason] of cases) {
        let hooks = 0;
        const selected = [];
        const result = createVerifier({
          ...options,
          trust: {
            ...options.trust,
            authorityResolver(query) {
              const decision = options.trust.authorityResolver(query);
              if (query.role !== 'STATUS_AUTHORITY') return decision;
              selected.push(decision.overall);
              return make(() => {
                hooks++;
              });
            },
          },
        }).verify(bytes);
        assert(selected.length > 0, name);
        assert(
          selected.every((outcome) => outcome === 'VALID'),
          name,
        );
        assert.equal(result.overall, overall, name);
        assert.equal(result.reason, reason, name);
        assert.deepEqual(result.dimensions.status, { overall, reason }, name);
        assert.equal(result.coreRevision, baseline.coreRevision);
        assert.equal(result.profile, baseline.profile);
        assert.equal(hooks, 0, name);
        assert.deepEqual(bytes, original, name);
      }
    });
});

test('published CMS and native mdoc originals lack only their retained activation body', () => {
  // The current entry refuses the v2 mdoc original before its missing body is reported; the
  // named legacy replay reaches the activation step for it.
  const current = new Map(runDocumentVectors().map(({ id, actual }) => [id, actual]));
  assert.deepEqual(
    { overall: current.get('mdoc-valid').overall, reason: current.get('mdoc-valid').reason },
    { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
  );
  const results = runDocumentVectors({ legacyMdocReplay: true });
  for (const format of ['cms', 'mdoc']) {
    const value = results.find(({ id }) => id === format + '-valid').actual;
    assert.equal(value.overall, 'INDETERMINATE');
    assert.equal(value.reason, 'ECP_MISSING_OBJECT');
    assert.equal(value.coreRevision, 'draft-03');
    assert(value.profile.includes(format));
    assert.deepEqual(value.dimensions, {
      authorization: { overall: 'INDETERMINATE', reason: 'ECP_MISSING_OBJECT' },
      integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' },
      transparency: { overall: 'VALID', reason: 'SELECTED_TRANSPARENCY_VALID' },
    });
  }
});

test('historical v2 mdoc originals: current refusal per vector and a named legacy replay', () => {
  const corpus = loadVectorCorpus();
  const current = new Map(runDocumentVectors().map(({ id, actual }) => [id, actual]));
  const mdoc = corpus.manifest.documents.filter((entry) => entry.format === 'MDOC');
  assert.deepEqual(
    mdoc.map((entry) => entry.id).sort(),
    Object.keys(CURRENT_MDOC_DOCUMENT_EXPECTATIONS).sort(),
  );
  for (const entry of mdoc)
    assert.deepEqual(stableDocumentResult(current.get(entry.id)), CURRENT_MDOC_DOCUMENT_EXPECTATIONS[entry.id], entry.id);
  const legacy = new Map(
    runDocumentVectors({ legacyMdocReplay: true }).map(({ id, actual }) => [id, actual]),
  );
  // The legacy replay reaches the activation step: a vector whose frozen result changed
  // without its ActivationEvidence leaf states its current result in the activation table.
  for (const entry of mdoc)
    assert.deepEqual(
      stableDocumentResult(legacy.get(entry.id)),
      Object.hasOwn(ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS, entry.id)
        ? ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS[entry.id]
        : entry.expected,
      entry.id,
    );
  assert.deepEqual(
    corpus.manifest.retained.filter((entry) => entry.id.startsWith('mdoc-')).map((entry) => entry.id).sort(),
    Object.keys(CURRENT_MDOC_RETAINED_EXPECTATIONS).sort(),
  );
  assert.equal(runRetainedVectors({ legacyMdocReplay: true }).length, corpus.manifest.retained.length);
});

test('the same v2 original under its signed requirePostQuantumDocument policy is MDOC_ECP_ASSURANCE', () => {
  const corpus = loadVectorCorpus();
  const entry = corpus.manifest.documents.find((value) => value.id === 'mdoc-valid');
  const outcomes = [];
  runDocumentVectors({
    legacyMdocReplay: true,
    createVerifier(options) {
      if (options.format !== 'MDOC') return createVerifier(options);
      const { legacyReplayPolicy, ...strict } = options.trust;
      assert.deepEqual(legacyReplayPolicy, { requirePostQuantumDocument: false });
      const verifier = createVerifier(options);
      return {
        verify(bytes) {
          const selected = createVerifier({ ...options, trust: strict }).verify(bytes);
          const wrongProfile = createVerifier({
            ...options,
            trust: { ...options.trust, legacyProfileID: 'MDOC-SIGNING-PERSON-DEVICE-v2' },
          }).verify(bytes);
          outcomes.push({ selected, wrongProfile });
          return verifier.verify(bytes);
        },
      };
    },
  });
  const index = corpus.manifest.documents
    .filter((value) => value.format === 'MDOC')
    .findIndex((value) => value.id === entry.id);
  assert.equal(entry.expected.overall, 'VALID');
  assert.deepEqual(
    { overall: outcomes[index].selected.overall, reason: outcomes[index].selected.reason },
    { overall: 'INVALID', reason: 'MDOC_ECP_ASSURANCE' },
  );
  assert.deepEqual(
    { overall: outcomes[index].wrongProfile.overall, reason: outcomes[index].wrongProfile.reason },
    { overall: 'INVALID', reason: 'MDOC_PROFILE' },
  );
});

test('published negative documents preserve exact typed outcomes', () => {
  // The mdoc negatives keep their original outcomes in the named legacy replay; their
  // current-entry outcomes are fixed per vector in verify-vectors.mjs.
  const results = new Map(
    runDocumentVectors({ legacyMdocReplay: true }).map((entry) => [entry.id, entry.actual]),
  );
  for (const format of ['cms', 'mdoc']) {
    for (const suffix of [
      'changed-commitment',
      'wrong-domain',
      'wrong-role',
      'bad-signature',
      'bad-signature-missing-time',
      'unsupported-with-bad-commitment',
    ]) {
      assert.equal(results.get(format + '-' + suffix).overall, 'INVALID', suffix);
    }
    assert.equal(results.get(format + '-missing-time').overall, 'INDETERMINATE');
    assert.equal(results.get(format + '-stale-status').overall, 'INDETERMINATE');
    assert.equal(results.get(format + '-unsupported-profile').overall, 'UNSUPPORTED');
    assert.deepEqual(results.get(format + '-unsupported-profile').dimensions, {});
    assert.equal(results.get(format + '-changed-commitment').reason, 'ECP_HASH');
    assert.equal(results.get(format + '-wrong-role').reason, 'AUTHORITY_ROLE');
  }
  assert.equal(results.get('cms-known-compromise').reason, 'ECP_STATUS_REVOKED');
});

test('published replay is offline and uses its declared knowledge time', (t) => {
  const network = t.mock.method(globalThis, 'fetch', () => {
    throw Error('Unexpected network');
  });
  const corpus = loadVectorCorpus();
  const inputs = corpus.manifest.documents.map((entry) => corpus.config(entry.trust));
  const declaredTimes = inputs.map((entry) => entry.trust.knowledgeTime);
  const bounds = inputs.flatMap((entry) =>
    entry.authorities.flatMap((authority) => [authority.validFrom, authority.validUntil]),
  );
  const clockValues = [0, 4102444800000];
  assert(clockValues[0] / 1000 < Math.min(...bounds));
  assert(clockValues[1] / 1000 > Math.max(...bounds));
  let wallClock = clockValues[0];
  t.mock.method(Date, 'now', () => wallClock);
  let previous;
  for (wallClock of clockValues) {
    const seenTimes = [];
    const documents = runDocumentVectors({
      createVerifier: (options) => {
        seenTimes.push(options.trust.knowledgeTime);
        return createVerifier(options);
      },
    });
    assert.deepEqual(seenTimes, declaredTimes);
    const actual = {
      documents: documents.map(({ id, actual }) => ({ id, actual })),
      preservation: runPreservationVectors().map(({ id, actual }) => ({ id, actual })),
      retained: runRetainedVectors().map(({ id, actual }) => ({ id, actual })),
    };
    if (previous) assert.deepEqual(actual, previous);
    previous = actual;
  }
  assert.equal(network.mock.callCount(), 0);
  for (const format of ['cms', 'mdoc']) {
    const normal = corpus.manifest.documents.find((entry) => entry.id === format + '-valid');
    const expired = corpus.manifest.documents.find(
      (entry) => entry.id === format + '-stale-status',
    );
    assert.equal(normal.bytes, expired.bytes);
    assert(
      corpus.config(normal.trust).trust.knowledgeTime <
        corpus.config(expired.trust).trust.knowledgeTime,
    );
  }
});

test('published ERS records distinguish timely missing and late renewal', () => {
  const results = new Map(runPreservationVectors().map((entry) => [entry.id, entry.actual]));
  for (const format of ['cms', 'mdoc']) {
    assert.equal(results.get(format + '-ers-original').result.timestamps, 1);
    const timely = results.get(format + '-ers-timely').result;
    assert.equal(timely.preservation, 'VALID');
    assert.equal(timely.timestamps, 3);
    assert.equal(timely.chains, 2);
    assert(timely.proofOfExistenceUpperBound < timely.latestRenewalUpperBound);
    assert.equal(results.get(format + '-ers-missing-renewal').code, 'ERS_FINAL_PROTECTION_EXPIRED');
    assert.equal(results.get(format + '-ers-missing-hash-renewal').code, 'ERS_HASH_RENEWAL_LATE');
    assert.equal(results.get(format + '-ers-late-renewal').code, 'ERS_HASH_RENEWAL_LATE');
  }
});

// The retained packages carry no ActivationEvidence leaf: an authorization decision that
// would otherwise be VALID is INDETERMINATE, while established failures keep their verdicts.
const missingBody = { overall: 'INDETERMINATE', reason: 'ECP_MISSING_OBJECT' };
test('published retained lifecycle separates preservation from current admissibility', () => {
  // The mdoc originals are historical v2 credentials; they run in the named legacy replay.
  const results = new Map(
    runRetainedVectors({ legacyMdocReplay: true }).map((entry) => [entry.id, entry.actual]),
  );
  for (const format of ['cms', 'mdoc']) {
    const renewed = results.get(format + '-retained-renewed');
    assert.equal(renewed.overall, 'INDETERMINATE');
    assert.equal(renewed.preservation.overall, 'VALID');
    assert.deepEqual(renewed.historicalAuthorization, missingBody);
    assert.deepEqual(renewed.currentAdmissibility, missingBody);
    assert(renewed.currentKnowledgeTime > renewed.historicalKnowledgeTime);
    const stale = results.get(format + '-retained-stale-current');
    assert.equal(stale.preservation.overall, 'VALID');
    assert.deepEqual(stale.historicalAuthorization, missingBody);
    assert.deepEqual(stale.currentAdmissibility, {
      overall: 'INDETERMINATE',
      reason: format === 'cms' ? 'ECP_STATUS_STALE' : 'STATUS_LIST_STALE',
    });
    const incident = results.get(format + '-retained-known-compromise');
    assert.equal(incident.preservation.overall, 'VALID');
    assert.deepEqual(incident.historicalAuthorization, missingBody);
    assert.deepEqual(incident.currentAdmissibility, {
      overall: 'INVALID',
      reason: 'AUTHORITY_REVOKED',
    });
    assert.equal(incident.overall, 'INVALID');
  }
});

test('published retained proof vectors preserve exact inputs and component outcomes', async (t) => {
  const corpus = loadVectorCorpus();
  const results = new Map(
    runRetainedVectors({ legacyMdocReplay: true }).map((row) => [row.id, row]),
  );
  const P = 1792454402;
  for (const format of ['cms', 'mdoc']) {
    const baseline = corpus.manifest.retained.find(
      (row) => row.id === format + '-retained-renewed',
    );
    const baselineOptions = JSON.parse(corpus.read(baseline.options));
    const baselineInput = corpus.config(baseline.options);
    const positive = results.get(baseline.id).details;
    assert.equal(baselineInput.historicalKnowledgeTime, P);
    assert.equal(positive.originalProof.overall, 'VALID');
    assert.equal(positive.originalProof.proofOfExistenceUpperBound, P);
    assert.equal(positive.historicalBytesVisibility.overall, 'VALID');
    assert.equal(positive.historicalAuthorization.overall, 'INDETERMINATE');
    assert.equal(positive.historicalAuthorization.reason, 'ECP_MISSING_OBJECT');

    for (const [kind, patch, preservation] of [
      [
        'missing-proof',
        { evidenceRecord: null },
        { overall: 'INDETERMINATE', reason: 'HISTORICAL_BYTES_UNPROVEN' },
      ],
      [
        'empty-proof',
        { evidenceRecord: { $hex: '' } },
        { overall: 'INVALID', reason: 'DER_LIMIT_OR_TRUNCATION' },
      ],
      ['before-first-proof', { historicalKnowledgeTime: P - 1 }, null],
    ])
      await t.test(`${format}: ${kind}`, (caseTest) => {
        const id = format + '-retained-' + kind;
        const entry = corpus.manifest.retained.find((row) => row.id === id);
        assert(entry, `Missing published vector: ${id}`);
        assert.deepEqual(JSON.parse(corpus.read(entry.options)), { ...baselineOptions, ...patch });
        const input = corpus.config(entry.options);
        for (const name of ['originalBytes', 'currentBytes'])
          assert.deepEqual(input[name], baselineInput[name], name);
        const { actual, details } = results.get(id);
        const reason =
          kind === 'before-first-proof'
            ? 'HISTORICAL_BYTES_NOT_YET_PROVEN'
            : 'HISTORICAL_BYTES_UNPROVEN';
        // The unproven bytes remain the time decision; the missing body is the reason.
        assert.deepEqual(actual.historicalAuthorization, missingBody);
        assert.deepEqual(details.historicalAuthorization.dimensions.time, {
          overall: 'INDETERMINATE',
          reason,
        });
        assert.deepEqual(details.historicalBytesVisibility, { overall: 'INDETERMINATE', reason });
        assert.deepEqual(actual.currentAdmissibility, missingBody);
        assert.equal(actual.currentKnowledgeTime, baselineInput.currentKnowledgeTime);

        if (kind !== 'before-first-proof') {
          assert.deepEqual(details.originalProof, { overall: 'INDETERMINATE', reason });
          assert.deepEqual(actual.preservation, preservation);
          assert.equal(actual.overall, preservation.overall);
          assert.equal(actual.historicalKnowledgeTime, P);
          return;
        }

        assert.deepEqual(input.evidenceRecord, baselineInput.evidenceRecord);
        assert.equal(actual.overall, 'INDETERMINATE');
        assert.equal(actual.preservation.overall, 'VALID');
        assert.equal(details.originalProof.overall, 'VALID');
        assert.equal(details.originalProof.proofOfExistenceUpperBound, P);
        assert.equal(actual.historicalKnowledgeTime, P - 1);
        assert.deepEqual(details.historicalAuthorization.dimensions, {
          authorization: missingBody,
          integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' },
          transparency: { overall: 'VALID', reason: 'SELECTED_TRANSPARENCY_VALID' },
          time: { overall: 'INDETERMINATE', reason: 'HISTORICAL_BYTES_NOT_YET_PROVEN' },
        });

        // At the same H, the original document itself is valid. Its timestamp
        // does not prove that the complete retained package existed by H.
        const document = corpus.manifest.documents.find((row) => row.id === format + '-valid');
        assert.equal(document.trust, input.historicalTrust);
        assert.deepEqual(corpus.read(document.bytes), input.originalBytes);
        const directory = copyCorpus(caseTest);
        changeManifest(directory, (manifest) => {
          manifest.documents = [document];
        });
        const resolver = retainedHistoryResolver(corpus, input);
        let calls = 0;
        const control = runDocumentVectors({
          directory,
          legacyMdocReplay: format === 'mdoc',
          createVerifier: (options) => {
            calls++;
            return createVerifier({
              ...options,
              trust: { ...options.trust, authorityResolver: resolver, knowledgeTime: P - 1 },
            });
          },
        })[0].actual;
        assert.equal(calls, 1);
        assert.equal(control.overall, 'INDETERMINATE');
        assert.equal(control.reason, 'ECP_MISSING_OBJECT');
        assert.deepEqual(control.dimensions, {
          authorization: missingBody,
          integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' },
          transparency: { overall: 'VALID', reason: 'SELECTED_TRANSPARENCY_VALID' },
        });
      });
  }
});

test('published historical knowledge vectors retain separate authority and status outcomes', async (t) => {
  const corpus = loadVectorCorpus();
  const results = new Map(
    runRetainedVectors({ legacyMdocReplay: true }).map((row) => [row.id, row]),
  );
  const D = 1792454400,
    P = 1792454402,
    K = 1792627202;
  for (const format of ['cms', 'mdoc'])
    await t.test(format, () => {
      const baseline = corpus.manifest.retained.find(
        (row) => row.id === format + '-retained-known-compromise',
      );
      const id = format + '-retained-historical-compromise';
      const entry = corpus.manifest.retained.find((row) => row.id === id);
      assert(entry, `Missing published vector: ${id}`);
      assert.deepEqual(JSON.parse(corpus.read(entry.options)), {
        ...JSON.parse(corpus.read(baseline.options)),
        historicalKnowledgeTime: K,
      });
      const input = corpus.config(entry.options);
      const original = corpus.config(baseline.options);
      for (const name of ['originalBytes', 'currentBytes', 'evidenceRecord', 'history'])
        assert.deepEqual(input[name], original[name], name);
      assert.equal(original.historicalKnowledgeTime, P);
      const previous = results.get(baseline.id).details;
      const { actual, details } = results.get(id);
      assert.deepEqual(actual, {
        overall: 'INVALID',
        preservation: { overall: 'VALID' },
        historicalAuthorization: { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
        currentAdmissibility: { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
        historicalKnowledgeTime: K,
        currentKnowledgeTime: K,
      });
      assert.equal(previous.historicalAuthorization.reason, 'ECP_MISSING_OBJECT');
      for (const name of [
        'preservation',
        'originalProof',
        'historicalBytesVisibility',
        'currentAdmissibility',
      ])
        assert.deepEqual(details[name], previous[name], name);
      assert.equal(details.originalProof.proofOfExistenceUpperBound, P);
      assert.deepEqual(details.historicalAuthorization.dimensions.authorization, {
        overall: 'INVALID',
        reason: 'AUTHORITY_REVOKED',
      });
      assert.deepEqual(
        details.historicalAuthorization.dimensions.status,
        format === 'cms'
          ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
          : { overall: 'INDETERMINATE', reason: 'STATUS_LIST_STALE' },
      );
      assert.equal(details.historicalAuthorization.dimensions.integrity.overall, 'VALID');

      const trust = corpus.config(input.historicalTrust).trust;
      const statusCertificate =
        format === 'cms' ? trust.statusCertificate : trust.issuerCertificate;
      assert.equal(statusCertificate.equals(trust.permitCertificate), format === 'cms');
      const resolver = retainedHistoryResolver(corpus, input);
      const scope = {
        trustDomainID: trust.trustDomainID,
        issuerID: trust.issuanceScope.issuerID,
        representation: trust.issuanceScope.representation,
        profileID: 'CERTCONCORD-PERSON-SIGN-v1',
      };
      let queries = 0;
      for (const [role, certificate, stateTimes, compromised] of [
        ['PERMIT_AUTHORITY', trust.permitCertificate, [D], true],
        ['RECEIPT_AUTHORITY', trust.receiptCertificate, [D], true],
        ['STATUS_AUTHORITY', statusCertificate, [D, P], format === 'cms'],
      ])
        for (const stateTime of stateTimes)
          for (const knowledgeTime of [K - 1, K]) {
            const decision = resolver({ certificate, role, scope, stateTime, knowledgeTime });
            queries++;
            if (compromised && knowledgeTime === K)
              assert.deepEqual(decision, { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' });
            else assert.equal(decision.overall, 'VALID', decision.reason);
          }
      assert.equal(queries, 8);
    });
});

test('public timestamp status bridge preserves staleness and known revocation for CMS and mdoc', async (t) => {
  for (const format of ['cms', 'mdoc']) {
    for (const revoked of [false, true])
      await t.test(`${format}: ${revoked ? 'revoked and stale' : 'stale'}`, (caseTest) => {
        const directory = copyCorpus(caseTest);
        const corpus = loadVectorCorpus(directory);
        const entry = corpus.manifest.documents.find((value) => value.id === format + '-valid');
        const input = JSON.parse(readFileSync(join(directory, entry.trust), 'utf8'));
        input.timestampStatus.nextUpdate = input.trust.knowledgeTime;
        assert(input.timestampStatus.publishedAt < input.timestampStatus.nextUpdate);
        if (revoked) Object.assign(input.timestampStatus, { status: 'REVOKED', effectiveTime: 0 });
        replaceMaterial(directory, entry.trust, Buffer.from(JSON.stringify(input) + '\n'));
        const overall = revoked ? 'INVALID' : 'INDETERMINATE';
        const reason = revoked ? 'TIMESTAMP_STATUS_REVOKED' : 'TIMESTAMP_STATUS_STALE';
        const expected = {
          ...entry.expected,
          overall,
          reason,
          // A known INVALID time ends evaluation. A stale status is only INDETERMINATE, so the
          // later checks still run and could report a known INVALID; here they are VALID.
          dimensions: revoked
            ? { authorization: missingBody, time: { overall, reason } }
            : {
                authorization: missingBody,
                time: { overall, reason },
                integrity: { overall: 'VALID', reason: 'SELECTED_SIGNATURES_AND_BINDINGS_VALID' },
                ...(format === 'cms'
                  ? { transparency: { overall: 'VALID', reason: 'SELECTED_TRANSPARENCY_VALID' } }
                  : {}),
              },
        };
        changeManifest(directory, (manifest) => {
          manifest.documents = [{ ...entry, expected }];
        });
        const actual = runDocumentVectors({
          directory,
          legacyMdocReplay: format === 'mdoc',
          manifestExpectations: true,
        })[0].actual;
        assert.equal(actual.overall, overall);
        assert.equal(actual.reason, reason);
        assert.deepEqual(actual.dimensions.time, { overall, reason });
        assert.deepEqual(loadVectorCorpus(directory).read(entry.bytes), corpus.read(entry.bytes));
      });
  }
});

test('retained ERS bridge reports missing latest governance coverage without changing original bytes', async (t) => {
  for (const format of ['cms', 'mdoc'])
    await t.test(format, (caseTest) => {
      const directory = copyCorpus(caseTest);
      const corpus = loadVectorCorpus(directory);
      const entry = corpus.manifest.retained.find(
        (value) => value.id === format + '-retained-renewed',
      );
      const original = corpus.config(entry.options);
      const encoded = JSON.parse(readFileSync(join(directory, entry.options), 'utf8'));
      const history = decodeCBOR(original.history);
      assert(history.length > 1);
      replaceMaterial(directory, encoded.history.$file, dcbor([history[0]]));
      const decision = { overall: 'INDETERMINATE', reason: 'HISTORY_KNOWLEDGE_COVERAGE' };
      changeManifest(directory, (manifest) => {
        manifest.retained = [
          {
            ...entry,
            expected: {
              ...entry.expected,
              overall: 'INDETERMINATE',
              preservation: decision,
              historicalAuthorization: missingBody,
              currentAdmissibility: decision,
            },
          },
        ];
      });
      const { actual, details } = runRetainedVectors({
        directory,
        legacyMdocReplay: format === 'mdoc',
        manifestExpectations: true,
      })[0];
      assert.equal(actual.overall, 'INDETERMINATE');
      assert.deepEqual(actual.preservation, decision);
      assert.deepEqual(actual.historicalAuthorization, missingBody);
      assert.deepEqual(actual.currentAdmissibility, decision);
      assert.equal(details.historicalKnowledgeTime, original.historicalKnowledgeTime);
      assert.equal(details.currentKnowledgeTime, original.currentKnowledgeTime);
      const retained = loadVectorCorpus(directory).config(entry.options);
      for (const name of ['originalBytes', 'currentBytes', 'evidenceRecord'])
        assert.deepEqual(retained[name], original[name], name);
    });
});

test('published corpus inventory contains only public material and exact hashes', () => {
  const corpus = loadVectorCorpus();
  assert.equal(corpus.manifest.documents.filter((entry) => entry.id.endsWith('-valid')).length, 2);
  const secretMarker = ['PRIVATE', ' KEY'].join('');
  for (const file of corpus.manifest.files) {
    const stored = readFileSync(join(defaultVectorDirectory, file.path));
    assert(
      stored.every((byte) => byte < 128),
      file.path,
    );
    assert.equal(stored.length, file.bytes);
    assert.equal(hash(stored), file.sha256);
    const decoded = corpus.read(file.path);
    assert.equal(decoded.length, file.decodedBytes);
    assert.equal(hash(decoded), file.decodedSHA256);
    assert(!stored.toString('utf8').includes(secretMarker));
    if (file.encoding === 'utf8') {
      assert(!/"privateKey(?:DER)?"\s*:/.test(stored.toString('utf8')));
      corpus.config(file.path);
    }
  }
});

test('vector loader rejects corrupt inventories and unsafe file references', async (t) => {
  for (const [name, edit, code] of [
    [
      'traversal',
      (m) => {
        m.files[0].path = '../outside';
      },
      'VECTOR_PATH',
    ],
    [
      'bad-size',
      (m) => {
        m.files[0].bytes += 1;
      },
      'VECTOR_FILE_SIZE',
    ],
    [
      'bad-file-hash',
      (m) => {
        m.files[0].sha256 = '0'.repeat(64);
      },
      'VECTOR_FILE_HASH',
    ],
    [
      'bad-decoded-hash',
      (m) => {
        m.files[0].decodedSHA256 = '0'.repeat(64);
      },
      'VECTOR_DECODED_HASH',
    ],
    [
      'duplicate-file',
      (m) => {
        m.files.push(m.files[0]);
      },
      'VECTOR_FILE_DESCRIPTOR',
    ],
    [
      'unknown-reference',
      (m) => {
        m.documents[0].bytes = 'absent.cbor.b64';
      },
      'VECTOR_FILE_UNDECLARED',
    ],
    [
      'unknown-version',
      (m) => {
        m.schemaVersion += 1;
      },
      'VECTOR_VERSION',
    ],
    [
      'unknown-dimension',
      (m) => {
        m.documents[0].expected.dimensions.fabricated = { overall: 'VALID', reason: 'unsupported' };
      },
      'VECTOR_DIMENSION',
    ],
  ])
    await t.test(name, (caseTest) => {
      const directory = copyCorpus(caseTest);
      changeManifest(directory, edit);
      assert.throws(() => loadVectorCorpus(directory), { code });
    });
});

test('vector runner rejects an incorrect expected verdict', (t) => {
  const directory = copyCorpus(t);
  changeManifest(directory, (manifest) => {
    manifest.documents[0].expected.overall = 'INVALID';
  });
  assert.throws(
    () => runDocumentVectors({ directory, manifestExpectations: true }),
    (error) => {
      assert.equal(error.code, 'VECTOR_EXPECTATION_MISMATCH');
      assert.equal(error.actual.overall, 'INDETERMINATE');
      assert.equal(error.expected.overall, 'INVALID');
      return true;
    },
  );
});

test('document replay uses the supplied public verifier factory', () => {
  const seen = [];
  const results = runDocumentVectors({
    createVerifier: (options) => {
      assert.deepEqual(Object.keys(options).sort(), ['format', 'trust']);
      assert(Number.isSafeInteger(options.trust.knowledgeTime));
      const verifier = createVerifier(options);
      return {
        verify(bytes) {
          assert(Buffer.isBuffer(bytes));
          seen.push(options.format);
          return verifier.verify(bytes);
        },
      };
    },
  });
  assert.equal(seen.length, loadVectorCorpus().manifest.documents.length);
  assert.equal(results.length, seen.length);
  assert(seen.includes('CMS') && seen.includes('MDOC'));
});

function smallCorpus(t) {
  const parent = resolve(tmpdir());
  const temporary = fs.mkdtempSync(join(parent, 'certconcord-vector-io-'));
  const directory = join(temporary, 'corpus');
  fs.mkdirSync(join(directory, 'files'), { recursive: true });
  const decoded = Buffer.from('original public bytes');
  const stored = Buffer.from(decoded.toString('base64') + '\n');
  const name = 'files/object.b64';
  const manifest = {
    schemaVersion: 1,
    profile: 'certconcord-document-acceptance-vectors-draft-03-mtc07-rar2-mdoc2',
    description: 'Original fixture',
    files: [
      {
        path: name,
        bytes: stored.length,
        sha256: hash(stored),
        mediaType: 'application/octet-stream',
        encoding: 'base64',
        decodedBytes: decoded.length,
        decodedSHA256: hash(decoded),
      },
    ],
    documents: [],
    preservation: [],
    retained: [],
  };
  fs.writeFileSync(join(directory, name), stored);
  fs.writeFileSync(join(directory, 'manifest.json'), JSON.stringify(manifest) + '\n');
  t.after(() => {
    assert(resolve(temporary).startsWith(parent + sep + 'certconcord-vector-io-'));
    fs.rmSync(temporary, { recursive: true });
  });
  return { directory, temporary, manifest, name, decoded, stored };
}

function mockFilesystem(t, name, implementation) {
  const replacement = t.mock.method(fs, name, implementation);
  syncBuiltinESMExports();
  t.after(() => {
    replacement.mock.restore();
    syncBuiltinESMExports();
  });
}

function fileReadBoundary(t, target, mutate) {
  const original = {
    open: fs.openSync,
    read: fs.readSync,
    readFile: fs.readFileSync,
    close: fs.closeSync,
  };
  const state = { opened: new Set(), closed: new Set(), requested: 0, returned: 0, mutated: false };
  const matches = (path) => typeof path === 'string' && resolve(path) === resolve(target);
  const change = () => {
    if (!state.mutated) {
      state.mutated = true;
      mutate?.();
    }
  };
  mockFilesystem(t, 'openSync', (path, flags, ...rest) => {
    const fd = original.open(path, flags, ...rest);
    if (
      matches(path) &&
      (flags === 'r' ||
        (typeof flags === 'number' &&
          (flags & (fs.constants.O_WRONLY | fs.constants.O_RDWR)) === 0))
    )
      state.opened.add(fd);
    return fd;
  });
  mockFilesystem(t, 'readSync', (fd, buffer, offset, length, position) => {
    if (state.opened.has(fd)) {
      change();
      state.requested += length;
    }
    const count = original.read(fd, buffer, offset, length, position);
    if (state.opened.has(fd)) state.returned += count;
    return count;
  });
  mockFilesystem(t, 'readFileSync', (path, ...rest) => {
    if (matches(path)) change();
    const bytes = original.readFile(path, ...rest);
    if (matches(path)) state.returned += bytes.length;
    return bytes;
  });
  mockFilesystem(t, 'closeSync', (fd) => {
    if (state.opened.has(fd)) state.closed.add(fd);
    return original.close(fd);
  });
  return state;
}

test('vector loader detects replacement of a checked manifest or material', async (t) => {
  for (const kind of ['manifest', 'material'])
    await t.test(kind, (caseTest) => {
      const fixture = smallCorpus(caseTest);
      const target = join(fixture.directory, kind === 'manifest' ? 'manifest.json' : fixture.name);
      const original = fs.lstatSync;
      let replaced = false;
      mockFilesystem(caseTest, 'lstatSync', (path, ...args) => {
        const result = original(path, ...args);
        if (!replaced && resolve(path) === resolve(target)) {
          replaced = true;
          fs.renameSync(target, target + '.original');
          const replacement =
            kind === 'manifest'
              ? Buffer.from(
                  JSON.stringify({ ...fixture.manifest, description: 'Replaced fixture' }) + '\n',
                )
              : Buffer.alloc(fixture.stored.length, 65);
          fs.writeFileSync(target, replacement);
        }
        return result;
      });
      assert.throws(() => loadVectorCorpus(fixture.directory), { code: 'VECTOR_FILE_CHANGED' });
      assert.equal(replaced, true);
    });
});

test('vector loader bounds descriptor reads when a file grows', (t) => {
  const fixture = smallCorpus(t),
    target = join(fixture.directory, fixture.name);
  const boundary = fileReadBoundary(t, target, () =>
    fs.appendFileSync(target, Buffer.alloc(1024 * 1024)),
  );
  assert.throws(() => loadVectorCorpus(fixture.directory), { code: 'VECTOR_FILE_CHANGED' });
  assert.equal(boundary.mutated, true);
  assert(boundary.requested <= fixture.stored.length + 1);
  assert(boundary.returned <= fixture.stored.length + 1);
  assert.equal(boundary.opened.size, 1);
  assert.deepEqual(boundary.closed, boundary.opened);
});

test('vector loader rejects truncation during a descriptor read', (t) => {
  const fixture = smallCorpus(t),
    target = join(fixture.directory, fixture.name);
  const boundary = fileReadBoundary(t, target, () => fs.truncateSync(target, 0));
  assert.throws(() => loadVectorCorpus(fixture.directory), { code: 'VECTOR_FILE_CHANGED' });
  assert.equal(boundary.mutated, true);
  assert.equal(boundary.opened.size, 1);
  assert.deepEqual(boundary.closed, boundary.opened);
});

test('vector loader closes its descriptor after a read failure', (t) => {
  const fixture = smallCorpus(t),
    target = join(fixture.directory, fixture.name);
  const boundary = fileReadBoundary(t, target, () => {
    throw Object.assign(new Error('Read failed'), { code: 'EIO' });
  });
  assert.throws(() => loadVectorCorpus(fixture.directory), { code: 'EIO' });
  assert.equal(boundary.mutated, true);
  assert.equal(boundary.opened.size, 1);
  assert.deepEqual(boundary.closed, boundary.opened);
});

test('vector loader retains directory and escaping link rejection', async (t) => {
  await t.test('directory', (caseTest) => {
    const fixture = smallCorpus(caseTest),
      target = join(fixture.directory, fixture.name);
    fs.unlinkSync(target);
    fs.mkdirSync(target);
    assert.throws(() => loadVectorCorpus(fixture.directory), { code: 'VECTOR_FILE_TYPE' });
  });
  await t.test('escaping-directory-link', (caseTest) => {
    const fixture = smallCorpus(caseTest);
    const outside = join(fixture.temporary, 'outside');
    fs.renameSync(join(fixture.directory, 'files'), outside);
    fs.symlinkSync(outside, join(fixture.directory, 'files'), 'junction');
    assert.throws(() => loadVectorCorpus(fixture.directory), { code: 'VECTOR_PATH' });
  });
});

test('vector loader closes descriptors after successful loading', (t) => {
  const fixture = smallCorpus(t),
    target = join(fixture.directory, fixture.name);
  const boundary = fileReadBoundary(t, target);
  assert.deepEqual(loadVectorCorpus(fixture.directory).read(fixture.name), fixture.decoded);
  assert.equal(boundary.opened.size, 1);
  assert.deepEqual(boundary.closed, boundary.opened);
});

test('activation evidence expectation tables list exactly the changed frozen vectors', () => {
  const corpora = ['document-acceptance-mtc07-rar2-mdoc2', 'cms-retirement-mtc07-rar2', 'original-status-proof-mtc07-rar2']
    .map((name) => loadVectorCorpus(resolve(defaultVectorDirectory, '..', name)));
  const seen = { documents: new Set(), retained: new Set() };
  for (const corpus of corpora)
    for (const [group, table] of [
      ['documents', ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS],
      ['retained', ACTIVATION_EVIDENCE_RETAINED_EXPECTATIONS],
    ])
      for (const entry of corpus.manifest[group]) {
        if (!Object.hasOwn(table, entry.id)) continue;
        seen[group].add(entry.id);
        // A listed vector differs from its frozen manifest expectation.
        assert.notDeepStrictEqual(table[entry.id], entry.expected, entry.id);
      }
  assert.deepEqual([...seen.documents].sort(), Object.keys(ACTIVATION_EVIDENCE_DOCUMENT_EXPECTATIONS).sort());
  assert.deepEqual([...seen.retained].sort(), Object.keys(ACTIVATION_EVIDENCE_RETAINED_EXPECTATIONS).sort());
  assert.equal(seen.documents.size, 8);
  assert.equal(seen.retained.size, 43);
  // The frozen manifests are unchanged, so a manifest-only replay reports the difference.
  assert.throws(() => runDocumentVectors({ manifestExpectations: true }), {
    code: 'VECTOR_EXPECTATION_MISMATCH',
  });
});
