import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, X509Certificate } from 'node:crypto';
import { publicFromDER } from './core.mjs';
import { createVerifier } from './sdk/index.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { loadTrust } from './verify-vectors.mjs';

// Saved document packages whose timestamp has outlived its TSA certificate. At the historical
// knowledge time H the evidence record is not VALID in most cases, so the document timestamp
// counts only while the first archive timestamp still counts on its own.
const corpus = JSON.parse(
    readFileSync(
      new URL('./vectors/document-first-archive-timestamp.json', import.meta.url),
      'utf8',
    ),
  ),
  read = (hash) => Buffer.from(corpus.files[hash], 'base64');
const materialize = (value) => {
  if (Array.isArray(value)) return value.map(materialize);
  if (value === null || typeof value !== 'object') return value;
  if (Object.hasOwn(value, '$hex')) return Buffer.from(value.$hex, 'hex');
  if (Object.hasOwn(value, '$file')) return read(value.$file);
  if (Object.hasOwn(value, '$certificate')) return new X509Certificate(read(value.$certificate));
  if (Object.hasOwn(value, '$key')) return publicFromDER(read(value.$key));
  return Object.fromEntries(
    Object.entries(value).map(([name, entry]) => [name, materialize(entry)]),
  );
};
const text = (result) =>
  result.overall === 'VALID' ? 'VALID' : `${result.overall}/${result.reason}`;

const EXPIRED = 'INDETERMINATE/DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE',
  DEADLINE = 'INDETERMINATE/CLASSICAL_DEADLINE_NO_POE',
  HASH = 'INVALID/ERS_HASH_RENEWAL_LATE',
  LATE = 'INVALID/ERS_RENEWAL_LATE',
  REVOKED = 'INVALID/TSA_REVOKED',
  UNKNOWN = 'INDETERMINATE/TSA_STATUS_UNKNOWN';
// The result of a direct verification; or, for a preserved package, preservation, original
// bytes visible at H, the historical and the current result. The original proof is VALID in all.
const expected = {
  'own-proof-at-lower-bound': 'VALID',
  'own-proof-before-lower-bound': EXPIRED,
  'own-proof-between': 'VALID',
  'deadline-before': [DEADLINE, 'VALID', EXPIRED, EXPIRED],
  'deadline-at': [DEADLINE, 'VALID', EXPIRED, EXPIRED],
  'deadline-after': [DEADLINE, 'VALID', 'VALID', EXPIRED],
  'deadline-default': [DEADLINE, 'VALID', EXPIRED, EXPIRED],
  'deadline-own-cover': ['VALID', 'VALID', 'VALID', 'VALID'],
  'deadline-own-cover-late': [DEADLINE, 'VALID', EXPIRED, EXPIRED],
  'deadline-own-cover-renewal-late': [LATE, 'VALID', 'VALID', EXPIRED],
  'deadline-own-cover-malformed': [
    'INVALID/CLASSICAL_COVERAGE_DECISION',
    'VALID',
    EXPIRED,
    EXPIRED,
  ],
  'deadline-renewed': ['VALID', 'VALID', 'VALID', 'VALID'],
  // The post-quantum layer is part of a record that fails, so it covers nothing.
  'deadline-renewed-record-fails': [LATE, 'VALID', EXPIRED, EXPIRED],
  'hash-before': [HASH, 'VALID', EXPIRED, EXPIRED],
  'hash-at': [HASH, 'VALID', EXPIRED, EXPIRED],
  'hash-after': [HASH, 'VALID', 'VALID', EXPIRED],
  // What is known at H about the archive TSA decides, not only what was known at its time.
  'status-revoked-by-h': [REVOKED, REVOKED, REVOKED, EXPIRED],
  'status-unknown-by-h': [UNKNOWN, UNKNOWN, EXPIRED, EXPIRED],
};
const rank = ['VALID', 'INDETERMINATE', 'UNSUPPORTED', 'INVALID'];

test('the first archive timestamp vectors name their bytes and hold public material only', () => {
  assert.deepEqual(
    corpus.cases.map(({ id }) => id),
    ['cms', 'mdoc'].flatMap((format) => Object.keys(expected).map((id) => `${format}-${id}`)),
  );
  for (const [hash, encoded] of Object.entries(corpus.files)) {
    assert.equal(createHash('sha256').update(read(hash)).digest('hex'), hash);
    assert.equal(read(hash).toString('base64'), encoded);
  }
  const names = [];
  JSON.stringify([corpus.inputs, corpus.cases], (name, value) => (names.push(name), value));
  assert.equal(
    names.some((name) => /private/i.test(name)),
    false,
  );
});

/** The relying party's preservation policy: its two callbacks answer from the saved values. */
function preservationPolicy(saved) {
  const { timestampAuthorities, coverage, ...policy } = materialize(saved);
  return {
    ...policy,
    ...(coverage && {
      classicalCoverage: ({ signatureHash, role }) =>
        signatureHash === coverage.signatureHash && role === 'ERS_TIMESTAMP'
          ? { coverUpperBound: coverage.coverUpperBound }
          : undefined,
    }),
    resolveTimestamp(token) {
      const { statusFrom, ...selected } = timestampAuthorities.find(({ certificate }) =>
        token.includes(certificate),
      );
      return {
        ...selected,
        status: ({ knowledgeTime }) =>
          statusFrom && knowledgeTime >= statusFrom.knowledgeTime ? statusFrom.decision : true,
      };
    },
  };
}

for (const entry of corpus.cases)
  test(`first archive timestamp: ${entry.id}`, () => {
    const { format } = entry,
      trust = (knowledgeTime) => {
        const input = materialize(corpus.inputs[entry.package]);
        input.trust.knowledgeTime = knowledgeTime;
        if (entry.proofOfExistence)
          input.trust.timestamp.proofOfExistence = materialize(entry.proofOfExistence);
        return loadTrust({ config: () => input }, entry.id);
      },
      bytes = read(corpus.packages[entry.package]),
      wanted = expected[entry.id.slice(format.length + 1)];
    if (entry.knowledgeTime !== undefined) {
      const verifier = createVerifier({ format, trust: trust(entry.knowledgeTime) });
      assert.equal(text(verifier.verify(bytes)), wanted);
      assert.deepEqual(entry.expected, { result: wanted });
      return;
    }
    const { historicalKnowledgeTime, currentKnowledgeTime } = entry,
      currentTrust = trust(currentKnowledgeTime),
      result = verifyPreservedDocument({
        format,
        originalBytes: bytes,
        currentBytes: bytes,
        evidenceRecord: read(entry.evidenceRecord),
        preservationPolicy: preservationPolicy(entry.preservation),
        historicalTrust: trust(historicalKnowledgeTime),
        currentTrust,
        authorityResolver: currentTrust.authorityResolver,
        historicalKnowledgeTime,
        currentKnowledgeTime,
      }),
      [preservation, historicalBytesVisibility, historicalAuthorization, currentAdmissibility] =
        wanted,
      results = {
        preservation,
        originalProof: 'VALID',
        historicalBytesVisibility,
        historicalAuthorization,
        currentAdmissibility,
      };
    assert.deepEqual(
      Object.fromEntries(Object.keys(results).map((name) => [name, text(result[name])])),
      results,
    );
    const overall = [preservation, historicalAuthorization, currentAdmissibility]
      .map((value) => value.split('/')[0])
      .reduce((a, b) => (rank.indexOf(a) > rank.indexOf(b) ? a : b));
    assert.equal(result.overall, overall);
    assert.deepEqual(entry.expected, { ...results, overall });
  });
