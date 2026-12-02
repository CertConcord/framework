import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import * as c from './core.mjs';
import { Journal, TrustStore } from './state.mjs';

const raw = readFileSync(new URL('./vectors/root-trust-time-admission.json', import.meta.url));
assert.equal(createHash('sha256').update(raw).digest('hex'),
  '598a5d45ccb31ec5f7f437e7e7a8973fe818ff561263a6943570fef91a5ecdd2');
const vectors = JSON.parse(raw);
assert.equal(vectors.schema, 'certconcord.root-trust-time-admission.v1');
const publicKey = c.publicFromDER(Buffer.from(vectors.publicKeyDER, 'base64'));
const signatureOf = (signedBytes, signature) => [{
  keyID: c.keyID(publicKey), signature: Buffer.from(signature, 'base64'),
}];

for (const entry of vectors.cases)
  test(`signed root validity time admission: ${entry.label}`, () => {
    const signedBytes = Buffer.from(entry.signedBytes, 'base64');
    const signature = Buffer.from(entry.signature, 'base64');
    assert(c.verify(signedBytes, signature, publicKey));
    const [namespace, version, label, manifest] = c.decodeCBOR(signedBytes);
    assert.deepEqual([namespace, version, label], ['CertConcord', 3, 'RootTrustManifest']);
    assert(c.D('RootTrustManifest', manifest).equals(signedBytes));
    for (const mode of ['LIVE', 'HISTORICAL']) {
      const journal = new Journal();
      try {
        const store = new TrustStore(journal, {
          domain: manifest.trustDomainID, pins: [publicKey], threshold: 1,
        });
        const accept = () => store.accept(manifest, signatureOf(signedBytes, signature), {
          mode, at: vectors.at, knowledgeTime: vectors.at,
        });
        if (entry.expected === 'ACCEPT') {
          assert.equal(accept().mode, mode);
          assert.equal(journal.get('rtm', store.domainID) === undefined, mode === 'HISTORICAL');
        } else {
          assert.throws(accept, /RTM_TIME/);
          assert.equal(journal.get('rtm', store.domainID), undefined);
        }
      } finally {
        journal.close();
      }
    }
  });

test('non-integer direct API inputs fail time admission before signature encoding', () => {
  const valid = vectors.cases[0];
  const [, , , manifest] = c.decodeCBOR(Buffer.from(valid.signedBytes, 'base64'));
  for (const field of ['issuedAt', 'notBefore', 'notAfter'])
    for (const value of [0.5, NaN, Infinity]) {
      const journal = new Journal();
      try {
        const store = new TrustStore(journal, {
          domain: manifest.trustDomainID, pins: [publicKey], threshold: 1,
        });
        const changed = { ...manifest, [field]: value };
        assert.throws(() => store.accept(changed, signatureOf(valid.signedBytes, valid.signature), {
          at: vectors.at, knowledgeTime: vectors.at,
        }), /RTM_TIME/);
        assert.equal(journal.get('rtm', store.domainID), undefined);
      } finally {
        journal.close();
      }
    }
});
