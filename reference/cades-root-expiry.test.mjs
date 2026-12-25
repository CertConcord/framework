import test from 'node:test';
import assert from 'node:assert/strict';
import { epoch, fixture, rewriteCMS, decision as decideCAdES } from './cades-fixtures.mjs';
import { padesFixture, independentDSS, decision as decidePAdES } from './pades-fixtures.mjs';
import * as c from './core.mjs';
import * as cades from './cades.mjs';
import * as pades from './pades.mjs';

// The document root ends at END. The TSA of the archive timestamps has a root of its own.
const END = epoch + 35,
  LONG = epoch + 100000;
const forms = {
  CAdES: {
    make: fixture,
    sign: (f) => f.baseCMS(cades),
    add: (f, value, level, options) => f.augment(cades, value, level, options).cms,
    decide: (f, value, level, options) => decideCAdES(cades, f, value, level, options),
    embed: rewriteCMS,
    valid: 'CADES_VALID',
    noTime: 'CADES_SIGNER_POE_MISSING',
    lateKey: 'CADES_SIGNER_PROTECTION_GAP',
  },
  PAdES: {
    make: padesFixture,
    sign: (f) => f.sign(pades),
    add: async (f, value, level, options) => (await f.augment(pades, value, level, options)).pdf,
    decide: (f, value, level, options) => decidePAdES(pades, f, value, level, options),
    embed: independentDSS,
    valid: 'PADES_VALID',
    noTime: 'PADES_SIGNER_POE_MISSING',
    lateKey: 'PADES_SIGNER_PROTECTION_GAP',
  },
};

for (const [name, form] of Object.entries(forms)) {
  const start = (t, options = {}) => {
    const f = form.make({
      signerNotAfter: LONG,
      tsaNotAfter: LONG,
      rootValidity: { notAfter: END },
      archiveRootValidity: {},
      ...options,
    });
    t.after(() => f.close());
    return f;
  };
  const at = (seconds, policy) => ({
    validationTime: epoch + seconds,
    knowledgeTime: epoch + seconds,
    ...(policy ? { policy } : {}),
  });
  const expect = async (f, value, level, options, overall, reason) => {
    const result = await form.decide(f, value, level, options);
    assert.deepEqual([result.overall, result.reason], [overall, reason]);
    return result;
  };
  const refused = (operation, overall, code) =>
    assert.rejects(async () => operation(), { overall, code });
  const longTerm = async (f, authority = f.tsa) => {
    const t = await form.add(f, await form.sign(f), 'T', { at: epoch + 20, authority });
    return form.add(f, t, 'LT', { at: epoch + 25 });
  };
  const later = (f, seconds) => ({ at: epoch + seconds, authority: f.successor });

  test(`${name}: an archive timestamp before the end of the root keeps the document valid`, async (t) => {
    const f = start(t),
      lt = await longTerm(f);
    for (const archived of [30, 34]) {
      const lta = await form.add(f, lt, 'LTA', later(f, archived));
      for (const evaluated of [35, 36, 90]) {
        const result = await expect(f, lta, 'LTA', at(evaluated), 'VALID', form.valid);
        assert.equal(result.verifiedLevel, 'LTA');
      }
    }
  });

  test(`${name}: an archive timestamp at or after the end of the root comes too late`, async (t) => {
    const f = start(t),
      lt = await longTerm(f);
    for (const archived of [35, 40])
      await refused(
        () => form.add(f, lt, 'LTA', later(f, archived)),
        'INDETERMINATE',
        'CADES_ROOT_EXPIRED_NO_POE',
      );
  });

  test(`${name}: without an archive timestamp the status ends with the root`, async (t) => {
    const f = start(t),
      lt = await longTerm(f);
    await expect(f, lt, 'LT', at(34), 'VALID', form.valid);
    for (const evaluated of [35, 36])
      await expect(f, lt, 'LT', at(evaluated), 'INDETERMINATE', 'CADES_ROOT_EXPIRED_NO_POE');
  });

  test(`${name}: the end of the root counts for the signer and for the TSA alone`, async (t) => {
    const signer = start(t),
      tsa = start(t, { rootValidity: {}, archiveRootValidity: { notAfter: END } });
    for (const f of [signer, tsa]) {
      const lt = await longTerm(f, f.successor);
      await expect(f, lt, 'LT', at(34), 'VALID', form.valid);
      await expect(f, lt, 'LT', at(36), 'INDETERMINATE', 'CADES_ROOT_EXPIRED_NO_POE');
    }
  });

  test(`${name}: a known revocation stays INVALID after the end of the root`, async (t) => {
    const f = start(t),
      lt = await longTerm(f),
      revoked = f.crl({
        number: 2,
        thisUpdate: epoch + 32,
        entries: [{ revokedAt: epoch + 10 }],
      }),
      policy = f.policy({ currentMaterial: f.material(revoked) });
    for (const evaluated of [34, 36])
      await expect(f, lt, 'LT', at(evaluated, policy), 'INVALID', 'CADES_CERTIFICATE_REVOKED');
  });

  // From here on the TSA certificate ends at END and no root ends.
  const ending = { rootValidity: {}, archiveRootValidity: undefined, tsaNotAfter: END };
  const TSA_ENDED = ['INDETERMINATE', 'CADES_TSA_EXPIRED_NO_POE'];

  test(`${name}: a timestamp ends with its TSA certificate unless a later one covers it`, async (t) => {
    const f = start(t, ending),
      lt = await longTerm(f);
    for (const level of ['T', 'LT']) {
      await expect(f, lt, level, at(34), 'VALID', form.valid);
      for (const evaluated of [35, 36]) await expect(f, lt, level, at(evaluated), ...TSA_ENDED);
    }
    for (const archived of [30, 34]) {
      const lta = await form.add(f, lt, 'LTA', later(f, archived));
      for (const evaluated of [35, 36, 90])
        await expect(f, lta, 'LTA', at(evaluated), 'VALID', form.valid);
    }
    for (const archived of [35, 40])
      await refused(() => form.add(f, lt, 'LTA', later(f, archived)), ...TSA_ENDED);
  });

  test(`${name}: the accuracy of the later timestamp counts towards the end of the TSA`, async (t) => {
    const f = start(t, ending),
      lt = await longTerm(f),
      add = (accuracy) => form.add(f, lt, 'LTA', { ...later(f, 33), accuracy });
    await expect(f, await add(1), 'LTA', at(90), 'VALID', form.valid);
    await refused(() => add(2), ...TSA_ENDED);
  });

  test(`${name}: an archive timestamp ends with its own TSA certificate`, async (t) => {
    const f = start(t, ending),
      lt = await longTerm(f, f.successor),
      first = await form.add(f, lt, 'LTA', { at: epoch + 30 }),
      second = await form.add(f, first, 'LTA', later(f, 34));
    await expect(f, first, 'LTA', at(34), 'VALID', form.valid);
    await expect(f, first, 'LTA', at(36), ...TSA_ENDED);
    await expect(f, second, 'LTA', at(36), 'VALID', form.valid);
  });

  test(`${name}: a known revocation of the TSA stays INVALID after its end`, async (t) => {
    const f = start(t, ending),
      lt = await longTerm(f),
      revoked = f.crl({
        number: 2,
        thisUpdate: epoch + 32,
        entries: [{ serial: f.tsa.cert.serial, revokedAt: epoch + 10 }],
      }),
      policy = f.policy({ currentMaterial: f.material(revoked) });
    for (const evaluated of [34, 36])
      await expect(f, lt, 'LT', at(evaluated, policy), 'INVALID', 'CADES_CERTIFICATE_REVOKED');
  });

  test(`${name}: a timestamp that ended no longer protects the key of the signer`, async (t) => {
    const f = start(t, { ...ending, tsaNotAfter: epoch + 100 }),
      stamped = await form.add(f, await form.sign(f), 'T', { at: epoch + 20 }),
      policy = f.policy(),
      evaluate = (knowledge, ...expected) =>
        expect(
          f,
          stamped,
          'T',
          { validationTime: epoch + 40, knowledgeTime: epoch + knowledge, policy },
          ...expected,
        );
    policy.keyDeadlines[c.keyID(f.signer.publicKey).toString('hex')] = epoch + 50;
    for (const knowledge of [90, 99]) await evaluate(knowledge, 'VALID', form.valid);
    for (const knowledge of [100, 200]) {
      const { failures } = await evaluate(knowledge, 'INVALID', form.lateKey);
      assert(failures.some(({ reason }) => reason === 'CADES_TSA_EXPIRED_NO_POE'));
    }
  });

  // The timestamp is at +20 and its proof is lost at END. The CRL is known from +32 on.
  for (const [lost, options, tsaCRL, reason] of [
    ['its TSA certificate ended', ending, {}, 'CADES_TSA_EXPIRED_NO_POE'],
    [
      'the root of its TSA ended',
      { rootValidity: {}, archiveRootValidity: { notAfter: END } },
      {},
      'CADES_ROOT_EXPIRED_NO_POE',
    ],
    [
      'the status of its TSA is stale',
      { rootValidity: {} },
      { nextUpdate: END },
      'CADES_CRL_STALE',
    ],
  ])
    test(`${name}: when ${lost}, a timestamp still dates a revocation but proves nothing`, async (t) => {
      const f = start(t, options),
        ownRoot = !!f.archiveRoot,
        stamped = await form.add(f, await form.sign(f), 'T', {
          at: epoch + 20,
          authority: ownRoot ? f.successor : f.tsa,
        }),
        document = (entries) =>
          form.embed(stamped, {
            ...f.material(),
            crls: [
              f.crl({ number: 2, thisUpdate: epoch + 32, entries }),
              ...(ownRoot
                ? [f.crl({ issuer: f.archiveRoot, nextUpdate: epoch + 1000, ...tsaCRL })]
                : []),
            ],
          }),
        policy = f.policy({ currentMaterial: undefined }),
        unrevoked = document([]),
        after = document([{ revokedAt: epoch + 30 }]);
      for (const value of [unrevoked, after])
        for (const level of ['B', 'T', 'LT'])
          await expect(f, value, level, at(34, policy), 'VALID', form.valid);
      for (const value of [unrevoked, after])
        for (const level of ['B', 'T', 'LT', 'LTA'])
          await expect(f, value, level, at(36, policy), 'INDETERMINATE', reason);
      for (const revokedAt of [10, 20])
        await expect(
          f,
          document([{ revokedAt: epoch + revokedAt }]),
          'B',
          at(36, policy),
          'INVALID',
          'CADES_CERTIFICATE_REVOKED',
        );
    });

  for (const [ended, options] of [
    ['signer certificate', { rootValidity: {}, signerNotAfter: END }],
    ['root', {}],
  ])
    test(`${name}: a first timestamp after the end of the ${ended} leaves the signing time open`, async (t) => {
      const f = start(t, options),
        b = await form.sign(f);
      for (const stamped of [35, 40])
        await refused(() => form.add(f, b, 'T', later(f, stamped)), 'INDETERMINATE', form.noTime);
    });

  for (const [late, options, reason] of [
    ['signer certificate', { signerNotBefore: epoch + 30 }, 'CADES_CERTIFICATE_TIME'],
    ['root', { rootValidity: { notBefore: epoch + 30, notAfter: LONG } }, 'CADES_ROOT_TIME'],
  ])
    test(`${name}: a timestamp before the start of the ${late} is INVALID`, async (t) => {
      const f = start(t, { rootValidity: {}, crlTimes: { thisUpdate: epoch + 31 }, ...options }),
        b = await form.sign(f);
      await refused(() => form.add(f, b, 'T', later(f, 20)), 'INVALID', reason);
    });

  test(`${name}: an issuer appointed only after the timestamp stays INVALID after the end of the root`, async (t) => {
    const f = start(t),
      b = await form.sign(f),
      policy = f.policy(),
      resolver = policy.authorityResolver;
    policy.authorityResolver = (query) =>
      query.role === 'ISSUER' && c.equal(query.certificate, f.root.der)
        ? { overall: 'INVALID', reason: 'AUTHORITY_NOT_YET_VALID' }
        : resolver(query);
    for (const stamped of [35, 40])
      await refused(
        () => form.add(f, b, 'T', { ...later(f, stamped), policy }),
        'INVALID',
        'AUTHORITY_NOT_YET_VALID',
      );
  });

  test(`${name}: the earliest covering archive timestamp counts for the end of the TSA`, async (t) => {
    const f = start(t, ending),
      first = await form.add(f, await longTerm(f), 'LTA', later(f, 30)),
      second = await form.add(f, first, 'LTA', later(f, 40));
    for (const evaluated of [40, 90])
      await expect(f, second, 'LTA', at(evaluated), 'VALID', form.valid);
  });

  // CAdES checks the signer at the time of every signature timestamp that it carries, trusted or not.
  if (name === 'PAdES')
    test(`${name}: a timestamp after the validation time does not date a revocation`, async (t) => {
      const f = start(t, ending),
        stamped = await form.add(f, await form.sign(f), 'T', { at: epoch + 30 }),
        revoked = f.crl({
          number: 2,
          thisUpdate: epoch + 32,
          entries: [{ revokedAt: epoch + 25 }],
        }),
        policy = f.policy({ currentMaterial: f.material(revoked) }),
        evaluate = (validation) =>
          form.decide(f, stamped, 'B', {
            validationTime: epoch + validation,
            knowledgeTime: epoch + 36,
            policy,
          });
      // Revoked after the validation time and before the timestamp, whose TSA has ended.
      const open = await evaluate(22);
      assert.equal(open.overall, 'INDETERMINATE');
      assert(open.failures.some(({ reason }) => reason === 'PADES_SIGNER_REVOKED_NO_POE'));
      for (const validation of [25, 30]) {
        const known = await evaluate(validation);
        assert.deepEqual([known.overall, known.reason], ['INVALID', 'CADES_CERTIFICATE_REVOKED']);
      }
    });

  test(`${name}: an unsupported earlier status is not replaced by the end of the root`, async (t) => {
    const f = start(t),
      lta = await form.add(f, await longTerm(f), 'LTA', later(f, 30)),
      // A later CRL of the same issuer that no archive timestamp covers.
      { certificates, crls } = f.material(),
      value = form.embed(lta, {
        certificates,
        crls: [...crls, f.crl({ number: 2, thisUpdate: epoch + 32 })],
      }),
      policy = f.policy({ currentMaterial: undefined }),
      resolver = policy.authorityResolver;
    await expect(f, value, 'B', at(36, policy), 'VALID', form.valid);
    // The relying party has no supported decision for the time of the first CRL.
    policy.authorityResolver = (query) =>
      query.role === 'STATUS_AUTHORITY' &&
      query.stateTime === epoch &&
      c.equal(query.certificate, f.root.der)
        ? { overall: 'UNSUPPORTED', reason: 'AUTHORITY_UNSUPPORTED' }
        : resolver(query);
    await expect(f, value, 'B', at(36, policy), 'UNSUPPORTED', 'AUTHORITY_UNSUPPORTED');
  });
}
