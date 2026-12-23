import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { Journal, TrustStore } from './state.mjs';

const raw = readFileSync(new URL('./vectors/root-trust-schema-admission.json', import.meta.url));
assert.equal(createHash('sha256').update(raw).digest('hex'),
  '7cabe1e2838277b5c5bbcfacbe9c626ca41383888b4a4f29130d0da59fbe840c');
const vectors = JSON.parse(raw);
assert.equal(vectors.schema, 'certconcord.root-trust-schema-admission.v1');
const key = c.publicFromDER(Buffer.from(vectors.publicKeyDER, 'base64'));

for (const item of vectors.cases)
  test(`signed bootstrap root manifest member admission: ${item.name}`, () => {
    const encoded = Buffer.from(item.manifestCBOR, 'base64');
    const manifest = c.decodeCBOR(encoded);
    const signature = Buffer.from(item.signature, 'base64');
    assert(c.dcbor(manifest).equals(encoded));
    assert(c.verify(c.D('RootTrustManifest', manifest), signature, key));
    const signatures = [{ keyID: c.keyID(key), signature }];
    for (const mode of ['LIVE', 'HISTORICAL']) {
      const journal = new Journal();
      try {
        const store = new TrustStore(journal, {
          domain: manifest.trustDomainID, pins: [key], threshold: 1,
        });
        const accept = () => store.accept(manifest, signatures,
          { mode, at: vectors.at, knowledgeTime: vectors.at });
        if (item.result === 'ACCEPT') {
          assert.deepEqual(store.verify(manifest, signatures),
            c.sha512(c.D('RootTrustManifest', manifest)));
          assert.equal(accept().mode, mode);
          assert.equal(!!journal.get('rtm', store.domainID), mode === 'LIVE');
        } else {
          assert.throws(() => store.verify(manifest, signatures), { code: item.result });
          assert.throws(accept, { code: item.result });
          assert.equal(journal.get('rtm', store.domainID), undefined);
        }
      } finally {
        journal.close();
      }
    }
  });
