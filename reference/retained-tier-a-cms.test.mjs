import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import { decodeCBOR } from './core.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { archivePolicy, explicitPublicationAuthorityResolver, loadTrust } from './verify-vectors.mjs';

const directory = new URL('./vectors/retained-tier-a-cms-v1/', import.meta.url);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const manifestBytes = readFileSync(new URL('manifest.json', directory));
assert.equal(sha256(manifestBytes), '3157e4af6e68bdfba8389b34b8c400a24ed10e325a685e3e27d2e9c1f486ed22');
const { files, expected, times } = JSON.parse(manifestBytes);
const originals = new Map();
for (const { name, path, encoding, length, sha256: digest, storedSha256 } of files) {
  const stored = readFileSync(new URL(path, directory));
  assert.equal(sha256(stored), storedSha256, path);
  const bytes = encoding === 'base64' ? Buffer.from(stored.toString('ascii'), 'base64') : stored;
  if (encoding === 'base64') assert.deepEqual(stored, Buffer.from(bytes.toString('base64') + '\n'));
  assert.equal(bytes.length, length, name);
  assert.equal(sha256(bytes), digest, name);
  originals.set(name, bytes);
}
assert.equal(originals.size, 8);
const cases = JSON.parse(originals.get('cases.json'));
assert.deepEqual(cases.map((row) => row.id), Object.keys(expected));

function revive(_name, value) {
  if (!value || typeof value !== 'object') return value;
  const tag = Object.keys(value)[0];
  if (tag !== '$bytes' && tag !== '$spki') return value;
  assert.deepEqual(Object.keys(value), [tag]);
  const bytes = Buffer.from(value[tag], 'base64');
  assert.equal(bytes.toString('base64'), value[tag]);
  if (tag === '$bytes') return bytes;
  const key = createPublicKey({ key: bytes, type: 'spki', format: 'der' });
  assert.deepEqual(key.export({ type: 'spki', format: 'der' }), bytes);
  return key;
}

function evaluate(row) {
  const input = JSON.parse(originals.get('inputs.json'), revive);
  const { historicalKnowledgeTime, currentKnowledgeTime, publicationTSA } = input;
  assert.equal(input.synthetic, true);
  assert.equal(input.format, 'CMS');
  assert.equal(historicalKnowledgeTime, times.H);
  assert.equal(currentKnowledgeTime, times.K);
  assert.equal(CLASSICAL_TIER_DEADLINES.A, times.A);
  const authorityResolver = createRetainedAuthorityResolver({
    ...input.historyTrust,
    history: row.history.map((name) => decodeCBOR(originals.get(name))),
    verifyPublication: ({ imprint, proof, at }) => ({
      overall: 'VALID',
      certificate: publicationTSA.certificate,
      ...verifyTimestampToken(proof, { ...publicationTSA, imprint, at, maxFutureSkew: 0 }),
    }),
    publicationAuthorityResolver: explicitPublicationAuthorityResolver(input.publicationAppointment),
  });

  // loadTrust installs callbacks. Keep H and K independent, including their timestamp options.
  function trustAt(knowledgeTime) {
    const { trust, authorities, timestampStatus } = JSON.parse(originals.get('inputs.json'), revive);
    trust.knowledgeTime = knowledgeTime;
    if (row.override?.classicalDeadlines) trust.classicalDeadlines = { ...row.override.classicalDeadlines };
    return loadTrust({ config: () => ({ schemaVersion: 1, trust, authorities, timestampStatus }) }, row.id);
  }
  Object.assign(input.preservation.hashValidUntil, row.override?.hashValidUntil);
  return verifyPreservedDocument({
    format: input.format,
    originalBytes: originals.get(row.original),
    currentBytes: originals.get(row.current),
    evidenceRecord: originals.get(row.record),
    historicalKnowledgeTime,
    currentKnowledgeTime,
    historicalTrust: trustAt(historicalKnowledgeTime),
    currentTrust: trustAt(currentKnowledgeTime),
    authorityResolver,
    preservationPolicy: archivePolicy(input.preservation, authorityResolver, input.historyTrust.trustDomainID),
  });
}

// The manifest keeps its bytes. In case 05 the record is INVALID, so it no longer carries the
// document timestamp past the end of its TSA certificate, which lies between H and K. Only this
// layer of this case differs from the manifest; the overall result stays INVALID.
const CHANGED = {
  '05': {
    currentAdmissibility: {
      was: { overall: 'VALID' },
      now: { overall: 'INDETERMINATE', reason: 'DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE' },
    },
  },
};
assert.equal(expected['05'].overall, 'INVALID');

for (const row of cases) {
  test('Tier A retained CMS ' + row.id + ' - ' + expected[row.id].description, () => {
    const report = evaluate(row);
    const want = expected[row.id];
    assert.equal(report.overall, want.overall);
    assert.equal(report.originalProof.proofOfExistenceUpperBound, times.H);
    for (const name of ['preservation', 'originalProof', 'historicalBytesVisibility',
      'historicalAuthorization', 'currentAdmissibility']) {
      const layer = report[name];
      const change = CHANGED[row.id]?.[name];
      if (change) assert.deepEqual(want[name], change.was, name);
      const { overall, reason } = change?.now ?? want[name];
      assert.equal(layer.overall, overall, name);
      if (reason) assert.equal(layer.reason, reason, name);
    }
    for (const layer of [report.historicalAuthorization, report.currentAdmissibility]) {
      if (layer.overall === 'VALID') {
        assert.equal(layer.activation, 'EVIDENCE_VERIFIED');
        assert.equal(layer.proofOfExistenceUpperBound, times.T);
      }
    }
  });
}
