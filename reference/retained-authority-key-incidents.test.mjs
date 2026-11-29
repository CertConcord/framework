import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { createRetainedAuthorityResolver, authenticateRetainedAuthorityEntry } from './retained-authorities.mjs';
import { verifyTimestampToken } from './timestamp.mjs';

const vectors = JSON.parse(readFileSync(new URL('./vectors/retained-authority-key-incidents.json', import.meta.url)));
const raw = (entry) => {
  const bytes = Buffer.from(entry.cbor, 'base64');
  assert.equal(bytes.length, entry.bytes);
  assert.equal(c.sha256(bytes).toString('hex'), entry.sha256);
  const value = c.decodeCBOR(bytes);
  assert.deepEqual(c.dcbor(value), bytes);
  return value;
};
const materials = new Map(vectors.materials.map((entry) => [entry.id, raw(entry)]));
function configuration(fixture, calls = []) {
  return { trustDomainID: fixture.trustDomainID, governance: fixture.governance,
    algorithmDeadlines: fixture.algorithmDeadlines, validationTime: fixture.validationTime,
    verifyPublication: ({ proof, imprint, at }) => {
      const result = verifyTimestampToken(proof, { certificate: fixture.tsaCertificate,
        issuerKey: c.publicFromDER(fixture.governance.roots[0].publicKeyDER),
        policy: fixture.tsaPolicy, imprint, at, maxFutureSkew: 0 });
      calls.push({ proof: Buffer.from(proof), imprint: Buffer.from(imprint), at, published: result.poeUpperBound });
      return { overall: 'VALID', certificate: fixture.tsaCertificate, ...result };
    } };
}
// D4c: these frozen vectors configure no TIMESTAMP_AUTHORITY appointment for the TSA that
// publishes their history, and the verifier never derives one from the vector itself.
const unresolved = { overall: 'INDETERMINATE', reason: 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED' };
const publicationExpected = (expected, history, query) =>
  ['HISTORY_QUERY', 'HISTORY_TIME'].includes(expected.reason) ||
  history[0].manifest.issuedAt > query.knowledgeTime ? expected : unresolved;

test('retained authority vectors stop every frozen publication at the unresolved TSA authority', () => {
  for (const fixture of materials.values()) {
    for (const history of Object.values(fixture.histories)) {
      const before = c.dcbor(history);
      for (const entry of history) {
        assert.throws(() => authenticateRetainedAuthorityEntry({ ...configuration(fixture), entry,
          previous: undefined, knowledgeTime: fixture.validationTime, strictRecords: true }),
        { overall: 'INDETERMINATE', code: 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED' });
        for (const record of entry.manifest.authorities.filter((record) => record.mode === 'CERTIFICATE'))
          assert.equal(new X509Certificate(record.certificate).verify(
            c.publicFromDER(fixture.governance.roots[0].publicKeyDER)), true);
      }
      assert.deepEqual(c.dcbor(history), before);
    }
  }
});

for (const row of vectors.cases) {
  test('retained authority key incident: ' + row.name, () => {
    const fixture = materials.get(row.material), history = fixture.histories[row.history], query = raw(row.query);
    const beforeHistory = c.dcbor(history), beforeQuery = c.dcbor(query), calls = [];
    const encoded = row.checkPrivateKeyImport
      ? c.generate('ml-dsa-87').privateKey.export({ type: 'pkcs8', format: 'der' }) : undefined;
    const resolve = createRetainedAuthorityResolver({ ...configuration(fixture, calls), history });
    const expected = publicationExpected(row.expected, history, query);
    assert.deepEqual(resolve(query), expected);
    if (encoded)
      assert.equal(createPrivateKey({ key: encoded, type: 'pkcs8', format: 'der' }).asymmetricKeyType, 'ml-dsa-87');
    const unseen = history.findIndex((entry) => entry.manifest.issuedAt > query.knowledgeTime);
    const traversed = expected === unresolved ? history.slice(0, 1)
      : history.slice(0, unseen === -1 ? history.length : unseen + 1);
    assert.deepEqual(calls, traversed.map((entry) => ({ proof: entry.publicationProof,
      imprint: c.H('RootTrustManifestPublication', { manifest: entry.manifest, signatures: entry.signatures }),
      at: fixture.validationTime, published: entry.manifest.issuedAt })));
    assert.deepEqual(c.dcbor(history), beforeHistory);
    assert.deepEqual(c.dcbor(query), beforeQuery);
  });
}
