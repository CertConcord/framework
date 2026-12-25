import test from 'node:test';
import assert from 'node:assert/strict';
import { epoch, fixture, rewriteCMS, decision as decideCAdES } from './cades-fixtures.mjs';
import { padesFixture, independentDSS, decision as decidePAdES } from './pades-fixtures.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import * as cades from './cades.mjs';
import * as pades from './pades.mjs';

// Signing time +10, signature timestamp +20. The document carries CRL 1 (+0, no entry) and a CRL
// of LATER. The caller states a knowledge time K before LATER, although it holds that CRL.
const K = epoch + 24,
  LATER = epoch + 28;
const forms = {
  CAdES: {
    make: fixture,
    async stamped(f, authority) {
      return f.augment(cades, f.baseCMS(cades), 'T', { at: epoch + 20, authority }).cms;
    },
    embed: rewriteCMS,
    decide: (f, value, options) => decideCAdES(cades, f, value, 'LT', options),
    valid: 'CADES_VALID',
  },
  PAdES: {
    make: padesFixture,
    async stamped(f, authority) {
      return (await f.augment(pades, await f.sign(pades), 'T', { at: epoch + 20, authority })).pdf;
    },
    embed: independentDSS,
    decide: (f, value, options) => decidePAdES(pades, f, value, 'LT', options),
    valid: 'PADES_VALID',
  },
};
const NOT_YET_KNOWN = ['INDETERMINATE', 'CADES_CRL_NOT_YET_KNOWN'],
  REVOKED = ['INVALID', 'CADES_CERTIFICATE_REVOKED'];

for (const [name, form] of Object.entries(forms)) {
  const start = (t, options) => {
    const f = form.make(options);
    t.after(() => f.close());
    return f;
  };
  // The document holds CRL 1 and the given CRLs; the relying party adds nothing by default.
  const holding = async (f, crls, authority = f.tsa) => {
    const material = f.material();
    return form.embed(await form.stamped(f, authority), {
      ...material,
      crls: [...material.crls, ...crls],
    });
  };
  const expect = async (f, value, knowledgeTime, [overall, reason], policy = {}, options = {}) => {
    const result = await form.decide(f, value, {
      validationTime: knowledgeTime,
      knowledgeTime,
      policy: f.policy({ currentMaterial: undefined, ...policy }),
      ...options,
    });
    assert.deepEqual([result.overall, result.reason], [overall, reason]);
  };
  const VALID = ['VALID', form.valid];

  for (const [content, entries, known] of [
    ['a revocation before signing', [{ revokedAt: epoch + 5 }], REVOKED],
    ['a revocation between signing and timestamp', [{ revokedAt: epoch + 15 }], REVOKED],
    ['no entry', [], VALID],
  ])
    test(`${name}: a CRL later than the knowledge time excludes VALID, with ${content}`, async (t) => {
      const f = start(t),
        value = await holding(f, [f.crl({ number: 2, thisUpdate: LATER, entries })]);
      await expect(f, value, K, NOT_YET_KNOWN);
      await expect(f, value, LATER - 1, NOT_YET_KNOWN, {}, { validationTime: epoch + 22 });
      // At its own publication time the CRL is known and decides by its content.
      await expect(f, value, LATER, known);
    });

  test(`${name}: a later CRL counts also when only the relying party holds it`, async (t) => {
    const f = start(t),
      value = await holding(f, []),
      policy = { currentMaterial: { crls: [f.crl({ number: 2, thisUpdate: LATER })] } };
    for (const level of ['T', 'LT']) {
      await expect(f, value, K, VALID, {}, { minimumLevel: level });
      await expect(f, value, K, NOT_YET_KNOWN, policy, { minimumLevel: level });
    }
    // Level T here: the newer CRL is then used, and the document does not hold it.
    await expect(f, value, LATER, VALID, policy, { minimumLevel: 'T' });
  });

  test(`${name}: a revocation known at the knowledge time stays INVALID beside a later CRL`, async (t) => {
    const f = start(t),
      value = await holding(f, [
        f.crl({ number: 2, thisUpdate: epoch + 22, entries: [{ revokedAt: epoch + 5 }] }),
        f.crl({ number: 3, thisUpdate: LATER }),
      ]);
    await expect(f, value, K, REVOKED);
  });

  // The timestamp certificate has a root of its own here, so one CRL concerns one of the two.
  for (const [subject, issuer, holder] of [
    ['signer', 'root', 'signer'],
    ['timestamp', 'archiveRoot', 'successor'],
  ])
    test(`${name}: a later CRL for the ${subject} certificate alone excludes VALID`, async (t) => {
      const f = start(t, { archiveRootValidity: {} });
      for (const entries of [[], [{ serial: f[holder].cert.serial, revokedAt: epoch + 15 }]]) {
        const later = f.crl({ issuer: f[issuer], number: 2, thisUpdate: LATER, entries }),
          value = await holding(f, [later], f.successor);
        await expect(f, value, K, NOT_YET_KNOWN);
        await expect(f, value, LATER, entries.length ? REVOKED : VALID);
      }
    });

  test(`${name}: a later CRL that is not authentic for the issuer keeps its earlier result`, async (t) => {
    const f = start(t),
      changed = f.crl({ number: 2, thisUpdate: LATER });
    changed[changed.length - 1] ^= 1;
    await expect(f, await holding(f, [changed]), K, ['INVALID', 'CADES_CRL_SIGNATURE']);
    const other = f.certificate('CAdES Other Root'),
      foreign = f.crl({ issuer: other, number: 2, thisUpdate: LATER });
    await expect(f, await holding(f, [foreign]), K, VALID);
  });
}

test('the material check reads a later CRL from each of its three sources', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const { certificates, crls } = f.material(),
    later = f.crl({ number: 2, thisUpdate: LATER }),
    decide = (changes, currentCRLs = [], knowledgeTime = K) => {
      const result = validateCAdESMaterial({
        certificate: f.signer.der,
        certificates,
        crls,
        purpose: 'SIGNER',
        stateTime: epoch + 20,
        knowledgeTime,
        policy: f.policy({ currentMaterial: { crls: currentCRLs } }),
        ...changes,
      });
      return [result.overall, result.reason];
    };
  for (const [changes, current] of [
    [{ crls: [...crls, later] }],
    [{ knownCRLs: [later] }],
    [{}, [later]],
  ]) {
    assert.deepEqual(decide(changes, current), NOT_YET_KNOWN);
    assert.deepEqual(decide(changes, current, LATER), ['VALID', 'CADES_MATERIAL_VALID']);
  }
});
