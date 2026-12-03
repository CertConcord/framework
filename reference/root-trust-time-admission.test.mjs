import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import * as c from './core.mjs';
import { Journal, TrustStore } from './state.mjs';

const raw = readFileSync(new URL('./vectors/root-trust-time-admission.json', import.meta.url));
assert.equal(createHash('sha256').update(raw).digest('hex'),
  '020c0fe9773f783710e30c4951e6869ef5e15fbda108d538a34343e8c43f86bf');
const vectors = JSON.parse(raw);
assert.equal(vectors.schema, 'certconcord.root-trust-time-admission.v1');
assert.equal(vectors.cases.length, 19);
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

test('caller-selected root validation times require nonnegative integer seconds', () => {
  const valid = vectors.cases.find((entry) => entry.label === 'valid');
  const signedBytes = Buffer.from(valid.signedBytes, 'base64');
  const [, , , manifest] = c.decodeCBOR(signedBytes);
  const signature = signatureOf(signedBytes, valid.signature);
  const makeStore = (journal) => new TrustStore(journal, {
    domain: validDomain, pins: [publicKey], threshold: 1,
  });

  for (const mode of ['LIVE', 'HISTORICAL']) {
    const journal = new Journal();
    try {
      const store = makeStore(journal);
      const result = store.accept(manifest, signature, {
        mode, at: vectors.at, knowledgeTime: vectors.at,
      });
      assert.equal(result.stateTime, vectors.at);
      assert.equal(result.knowledgeTime, vectors.at);
      assert.equal(typeof result.stateTime, 'number');
      assert.equal(typeof result.knowledgeTime, 'number');
      assert.equal(journal.get('rtm', store.domainID) === undefined, mode === 'HISTORICAL');
    } finally {
      journal.close();
    }
  }

  const rejected = [String(vectors.at), vectors.at + 0.5, -1, NaN, Infinity,
    true, null, Number.MAX_SAFE_INTEGER + 1, 10n];
  for (const mode of ['LIVE', 'HISTORICAL'])
    for (const field of ['at', 'knowledgeTime'])
      for (const value of rejected) {
        const journal = new Journal();
        try {
          const store = makeStore(journal);
          assert.throws(() => store.accept(manifest, signature, {
            mode, at: vectors.at, knowledgeTime: vectors.at, [field]: value,
          }), /RTM_TIME/, `${mode} ${field} ${String(value)}`);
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


test('caller mutation cannot redirect root-domain verification or Journal identity', () => {
  const valid = vectors.cases.find((entry) => entry.label === 'valid');
  const other = vectors.cases.find((entry) => entry.label === 'valid-other-domain');
  const [, , , a] = c.decodeCBOR(Buffer.from(valid.signedBytes, 'base64'));
  const [, , , b] = c.decodeCBOR(Buffer.from(other.signedBytes, 'base64'));
  assert.equal(a.trustDomainID.length, 32);
  assert.equal(b.trustDomainID.length, 32);
  assert.notDeepEqual(a.trustDomainID, b.trustDomainID);
  const aSignature = signatureOf(valid.signedBytes, valid.signature);
  const bSignature = signatureOf(other.signedBytes, other.signature);
  const journal = new Journal();
  try {
    const callerDomain = Buffer.from(a.trustDomainID);
    const aStore = new TrustStore(journal, {
      domain: callerDomain, pins: [publicKey], threshold: 1,
    });
    const aID = aStore.domainID;
    const accept = (store, manifest, signature) => store.accept(manifest, signature, {
      at: vectors.at, knowledgeTime: vectors.at,
    });
    const first = accept(aStore, a, aSignature);
    assert.equal(journal.get('rtm', aID).value.digest.toString('hex'),
      first.digest.toString('hex'));
    assert.throws(() => accept(aStore, b, bSignature), /RTM_DOMAIN_OR_SERIAL/);
    assert.equal(journal.get('rtm', aID).value.digest.toString('hex'),
      first.digest.toString('hex'));

    b.trustDomainID.copy(callerDomain);
    assert.equal(aStore.domainID, aID);
    assert.deepEqual(aStore.domain, a.trustDomainID);
    const exposed = aStore.domain;
    exposed.fill(0);
    assert.deepEqual(aStore.domain, a.trustDomainID);
    assert.throws(() => accept(aStore, b, bSignature), /RTM_DOMAIN_OR_SERIAL/);
    assert.equal(journal.get('rtm', aID).value.digest.toString('hex'),
      first.digest.toString('hex'));
    assert.equal(journal.get('rtm', c.b64u(b.trustDomainID)), undefined);

    const reopenedA = new TrustStore(journal, {
      domain: Buffer.from(a.trustDomainID), pins: [publicKey], threshold: 1,
    });
    assert.equal(reopenedA.domainID, aID);
    assert.deepEqual(accept(reopenedA, a, aSignature).digest, first.digest);
    const bStore = new TrustStore(journal, {
      domain: Buffer.from(b.trustDomainID), pins: [publicKey], threshold: 1,
    });
    const acceptedB = accept(bStore, b, bSignature);
    assert.notEqual(bStore.domainID, aID);
    assert.equal(journal.get('rtm', bStore.domainID).value.digest.toString('hex'),
      acceptedB.digest.toString('hex'));
    assert.equal(journal.get('rtm', aID).value.digest.toString('hex'),
      first.digest.toString('hex'));
    const reopenedB = new TrustStore(journal, {
      domain: Buffer.from(b.trustDomainID), pins: [publicKey], threshold: 1,
    });
    assert.deepEqual(accept(reopenedB, b, bSignature).digest, acceptedB.digest);
  } finally {
    journal.close();
  }
});


test('signature iterator cannot change the accepted manifest after verification', () => {
  const valid = vectors.cases.find((entry) => entry.label === 'valid');
  const signedBytes = Buffer.from(valid.signedBytes, 'base64');
  const [, , , a] = c.decodeCBOR(signedBytes);
  const b = { ...a, serial: a.serial + 1 };
  const signedA = signatureOf(valid.signedBytes, valid.signature);
  assert(c.verify(signedBytes, signedA[0].signature, publicKey));
  assert.equal(c.verify(c.D('RootTrustManifest', b), signedA[0].signature, publicKey), false);
  const options = { at: vectors.at, knowledgeTime: vectors.at };
  const makeStore = (journal) => new TrustStore(journal, {
    domain: Buffer.from(validDomain), pins: [publicKey], threshold: 1,
  });

  const positiveJournal = new Journal();
  try {
    const store = makeStore(positiveJournal);
    const accepted = store.accept(a, signedA, options);
    assert.equal(accepted.manifest.serial, a.serial);
    assert.equal(positiveJournal.get('rtm', store.domainID).value.serial, a.serial);
  } finally {
    positiveJournal.close();
  }

  const negativeJournal = new Journal();
  try {
    const store = makeStore(negativeJournal);
    assert.throws(() => store.accept(b, signedA, options), /ROOT_SIGNATURE_THRESHOLD/);
    assert.equal(negativeJournal.get('rtm', store.domainID), undefined);
  } finally {
    negativeJournal.close();
  }

  const mutationJournal = new Journal();
  try {
    const store = makeStore(mutationJournal);
    const mutable = { ...a };
    function* lateMutation() {
      yield signedA[0];
      mutable.serial = b.serial;
    }
    const accepted = store.accept(mutable, lateMutation(), options);
    assert.equal(mutable.serial, b.serial);
    assert.equal(accepted.manifest.serial, a.serial);
    assert.equal(mutationJournal.get('rtm', store.domainID).value.serial, a.serial);
    assert.deepEqual(accepted.digest, c.sha512(signedBytes));
    assert.throws(() => store.accept(mutable, signedA, options), /ROOT_SIGNATURE_THRESHOLD/);
    assert.equal(mutationJournal.get('rtm', store.domainID).value.serial, a.serial);
    const reopened = makeStore(mutationJournal);
    assert.deepEqual(reopened.accept(a, signedA, options).digest, accepted.digest);
  } finally {
    mutationJournal.close();
  }
});

test('a root verifier keeps its selected pins and quorum after construction', () => {
  const valid = vectors.cases.find((entry) => entry.label === 'valid');
  const signedBytes = Buffer.from(valid.signedBytes, 'base64');
  const [, , , manifest] = c.decodeCBOR(signedBytes);
  const other = c.generate('ml-dsa-87');
  const journal = new Journal();
  try {
    const selectedPins = [publicKey, other.publicKey];
    const store = new TrustStore(journal, {
      domain: validDomain, pins: selectedPins, threshold: 2,
    });
    selectedPins.splice(0, 2, other.publicKey);
    assert.throws(() => store.pins.pop(), TypeError);
    const one = signatureOf(signedBytes, valid.signature);
    assert.throws(() => store.verify(manifest, one), /ROOT_SIGNATURE_THRESHOLD/);
    assert.throws(() => { store.threshold = 1; }, TypeError);
    assert.throws(() => { store.pins = [publicKey]; }, TypeError);
    assert.throws(() => store.verify(manifest, one), /ROOT_SIGNATURE_THRESHOLD/);
    assert.throws(() => store.accept(manifest, one, {
      at: vectors.at, knowledgeTime: vectors.at,
    }), /ROOT_SIGNATURE_THRESHOLD/);
    assert.equal(journal.get('rtm', store.domainID), undefined);
    const both = [...one, {
      keyID: c.keyID(other.publicKey),
      signature: c.sign(signedBytes, other.privateKey),
    }];
    assert.equal(store.accept(manifest, both, {
      at: vectors.at, knowledgeTime: vectors.at,
    }).mode, 'LIVE');
  } finally {
    journal.close();
  }
});
