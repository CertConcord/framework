import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import * as c from './core.mjs';
import { Journal, TrustStore } from './state.mjs';

const raw = readFileSync(new URL('./vectors/root-trust-time-admission.json', import.meta.url));
assert.equal(createHash('sha256').update(raw).digest('hex'),
  'cd8740c91ade9d234e05939114ecd50588240eee3345f7c73d22767283dbfb05');
const vectors = JSON.parse(raw);
assert.equal(vectors.schema, 'certconcord.root-trust-time-admission.v1');
assert.equal(vectors.cases.length, 18);
const publicKey = c.publicFromDER(Buffer.from(vectors.publicKeyDER, 'base64'));
const validDomain = c.decodeCBOR(Buffer.from(vectors.cases.find(
  (entry) => entry.label === 'valid').signedBytes, 'base64'))[3].trustDomainID;
assert(Buffer.isBuffer(validDomain) && validDomain.length === 32);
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
          domain: validDomain, pins: [publicKey], threshold: 1,
        });
        const accept = () => store.accept(manifest, signatureOf(signedBytes, signature), {
          mode, at: vectors.at, knowledgeTime: vectors.at,
        });
        if (entry.expected === 'ACCEPT') {
          assert.equal(accept().mode, mode);
          assert.equal(journal.get('rtm', store.domainID) === undefined, mode === 'HISTORICAL');
        } else {
          assert.throws(accept, new RegExp(entry.expected));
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
          domain: validDomain, pins: [publicKey], threshold: 1,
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

test('signed root validity times use inclusive lower and exclusive upper boundaries', () => {
  const valid = vectors.cases.find((entry) => entry.label === 'valid');
  const signedBytes = Buffer.from(valid.signedBytes, 'base64');
  const [, , , manifest] = c.decodeCBOR(signedBytes);
  const signature = signatureOf(signedBytes, valid.signature);
  const cases = [
    { label: 'issuedAt before knowledge', at: vectors.at,
      knowledgeTime: manifest.issuedAt - 1, expected: 'RTM_TIME' },
    { label: 'issuedAt at knowledge', at: vectors.at,
      knowledgeTime: manifest.issuedAt, expected: 'ACCEPT' },
    { label: 'notBefore before', at: manifest.notBefore - 1,
      knowledgeTime: vectors.at, expected: 'RTM_TIME' },
    { label: 'notBefore at', at: manifest.notBefore,
      knowledgeTime: vectors.at, expected: 'ACCEPT' },
    { label: 'notAfter before', at: manifest.notAfter - 1,
      knowledgeTime: manifest.notAfter - 1, expected: 'ACCEPT' },
    { label: 'notAfter at', at: manifest.notAfter,
      knowledgeTime: manifest.notAfter, expected: 'RTM_TIME' },
    { label: 'notAfter after', at: manifest.notAfter + 1,
      knowledgeTime: manifest.notAfter + 1, expected: 'RTM_TIME' },
  ];
  for (const boundary of cases)
    for (const mode of ['LIVE', 'HISTORICAL']) {
      const journal = new Journal();
      try {
        const store = new TrustStore(journal, {
          domain: validDomain, pins: [publicKey], threshold: 1,
        });
        const accept = () => store.accept(manifest, signature, {
          mode, at: boundary.at, knowledgeTime: boundary.knowledgeTime,
        });
        if (boundary.expected === 'ACCEPT')
          assert.equal(accept().mode, mode, boundary.label);
        else
          assert.throws(accept, /RTM_TIME/, boundary.label);
        if (boundary.expected !== 'ACCEPT' || mode === 'HISTORICAL')
          assert.equal(journal.get('rtm', store.domainID), undefined, boundary.label);
      } finally {
        journal.close();
      }
    }
});

test('configured and signed root domains require 32 bytes', () => {
  const mismatchedDomainBytes = Buffer.from(validDomain);
  mismatchedDomainBytes[0] ^= 0xff;
  const valid = vectors.cases.find((entry) => entry.label === 'valid');
  const signedBytes = Buffer.from(valid.signedBytes, 'base64');
  const [, , , manifest] = c.decodeCBOR(signedBytes);
  for (const mode of ['LIVE', 'HISTORICAL']) {
    const journal = new Journal();
    try {
      assert.throws(() => new TrustStore(journal, {
        domain: validDomain.subarray(0, 31), pins: [publicKey], threshold: 1,
      }), /TRUST_DOMAIN_ID/);
      const otherDomain = new TrustStore(journal, {
        domain: mismatchedDomainBytes, pins: [publicKey], threshold: 1,
      });
      assert.throws(() => otherDomain.accept(manifest,
        signatureOf(signedBytes, valid.signature), {
          mode, at: vectors.at, knowledgeTime: vectors.at,
        }), /RTM_DOMAIN_OR_SERIAL/);
      assert.equal(journal.get('rtm', otherDomain.domainID), undefined);
    } finally {
      journal.close();
    }
  }
});
