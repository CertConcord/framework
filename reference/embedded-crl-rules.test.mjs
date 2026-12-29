import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  renewERS,
  renewXMLERS,
  verifyERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { runDemo } from './demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { crlAuthority, crlIssuer } from './embedded-crl-fixtures.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import {
  ArchivePublicationStore,
  ArchiveRenewalCoordinator,
  manifestPublicationImprint,
} from './retained-authorities.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
} from './sdk/index.mjs';
import { Journal } from './state.mjs';
import { timestampRequest, verifyExternalTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// More cases of a CRL in SignedData.crls of a timestamp token that lists the TSA certificate, with
// longer records, later knowledge times and a coverage source.
// T is the time of the first token and NOW the time of what is known.
const T = 1_796_083_200, // one day before the tier A classical signature deadline
  DEADLINE = T + 86_400,
  NOW = T + 300,
  END = T + 90_000,
  data = Buffer.from('a preserved document');
const VALID = 'VALID',
  REVOKED = 'INVALID/TSA_TIME_OR_REVOCATION',
  NO_POE = 'INDETERMINATE/TSA_REVOKED_NO_POE',
  HOLD = 'INDETERMINATE/TSA_CERTIFICATE_ON_HOLD',
  UNPROVEN = 'INDETERMINATE/TSA_REVOCATION_AUTHENTICITY_UNPROVEN',
  ENDED = 'INVALID/ERS_FINAL_PROTECTION_EXPIRED',
  NO_ACCURACY = 'INDETERMINATE/ERS_ACCURACY_REQUIRED',
  NAME = 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED',
  ALGORITHM = 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED';

const shown = ({ overall, reason }) => (overall === 'VALID' ? VALID : `${overall}/${reason}`);
/** `VALID`, or the outcome and the reason of what `run` returns or raises. */
async function outcome(run) {
  try {
    const value = await run();
    return value?.overall ? shown(value) : VALID;
  } catch (error) {
    return shown(verificationOutcome(error));
  }
}
const authority = (options) => crlAuthority({ notBefore: T - 600, notAfter: END, ...options }),
  /** A CRL of the TSA's issuer with this entry for the TSA certificate. */
  listed = (tsa, entry, { thisUpdate = T + 200, ...options } = {}) =>
    tsa.issuer.crl([{ serial: tsa.serial, ...entry }], { thisUpdate, ...options });
/** A preservation policy with the trust of the authority that made each token. */
const policyFor = (tsas, { at = NOW, trust = {}, ...changes } = {}) => ({
  at,
  dataValidUntil: END,
  hashValidUntil: { [p.OID.sha512]: END, [p.OID.sha256]: END },
  resolveTimestamp(token) {
    const index = tsas.findIndex((tsa) => token.includes(tsa.certificate));
    return { ...tsas[index].trust, validUntil: END, status: () => true, ...trust[index] };
  },
  ...changes,
});
const formats = {
  DER: [createERS, renewERS, verifyERS, verifyERSPreservation],
  XML: [createXMLERS, renewXMLERS, verifyXMLERS, verifyXMLERSPreservation],
};
/** A record of the format with one layer for each { tsa, ...options of issue }. */
async function recordOf([create, renew], layers, content = data) {
  let record;
  for (const { tsa, ...options } of layers)
    record = record
      ? await renew(record, content, { tsa: tsa.tsa(options) })
      : await create(content, { tsa: tsa.tsa(options) });
  return record;
}

// A, B, C and D have keys of their own. T and U are other certificates for the key of A.
const issuer = crlIssuer(),
  A = authority({ issuer }),
  tsas = {
    A,
    B: authority({ issuer, serial: 22 }),
    C: authority({ issuer, serial: 23 }),
    D: authority({ issuer, serial: 24 }),
    T: authority({ issuer, serial: 25, key: A.key }),
    U: authority({ issuer, serial: 26, key: A.key }),
  };
const REASON = { '*': undefined, h: 6, s: 4 };
/**
 * A layer is the authority and its time after T, then `+n` for an accuracy of n seconds or `?` for
 * none, then a CRL: `*` without reason, `h` a hold or `s` superseded, with the effective time after
 * T, and `@X` when the CRL lists the certificate of X and not the one of the layer.
 */
const layersOf = (text) =>
  text.split(' ').map((layer) => {
    const [, name, at, accuracy, kind, from, other] =
      /^([A-Z])(\d+)(\+\d+|\?)?(?:([*hs])(\d+))?(?:@([A-Z]))?$/.exec(layer);
    return {
      tsa: tsas[name],
      at: T + Number(at),
      accuracy: accuracy === '?' ? null : Number(accuracy ?? 0),
      crls: kind && [
        listed(tsas[other ?? name], { reason: REASON[kind], revokedAt: T + Number(from) }),
      ],
    };
  });

/** Each row is a label, the layers, the result and the trust changes for the authority A. */
async function preservationRows(t, rows) {
  for (const [label, layers, expected, trust] of rows)
    await t.test(`${label}: ${layers}`, async () => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, layersOf(layers)),
          policy = policyFor(Object.values(tsas), { trust: { 0: trust } });
        assert.equal(await outcome(() => functions[3](record, data, policy)), expected, format);
      }
    });
}

test('four and five layers with three keys in doubt', (t) =>
  preservationRows(t, [
    ['a clean fourth key proves all', 'A0*400 B20*400 C40*400 D60', VALID],
    ['the fourth key in doubt too', 'A0*400 B20*400 C40*400 D60*400', NO_POE],
    ['the first key again', 'A0*400 B20*400 C40*400 A60', NO_POE],
    ['the second key again', 'A0*400 B20*400 C40*400 B60', NO_POE],
    ['a doubtful key after the clean one', 'A0*400 B20*400 C40*400 D60 A80', VALID],
    ['two doubtful keys do not prove', 'A0*400 B20*400 C40*400 A60 B80', NO_POE],
    ['the CRL about B comes after B', 'A0*400 B20 C40*400 B60*400 A80', NO_POE],
    ['B and A without a CRL of their own', 'A0*400 B20*400 C40*400 B60 A80', NO_POE],
    ['the clean key last of five', 'A0*400 B20*400 C40*400 B60 D80', VALID],
  ]));

test('doubts that begin at different times, at the bound of the proving layer', (t) =>
  preservationRows(t, [
    ['proof one second before', 'A0*81 T10 C80', VALID],
    ['proof at the doubt', 'A0*80 T10 C80', NO_POE],
    ['proof one second after', 'A0*79 T10 C80', NO_POE],
    ['upper bound before the doubt', 'A0*81 T10 C78+2', VALID],
    ['upper bound at it, genTime before', 'A0*80 T10 C78+2', NO_POE],
    ['the later certificate is earlier: before', 'A0*400 T10*81 U20 C80', VALID],
    ['the later certificate is earlier: at', 'A0*400 T10*80 U20 C80', NO_POE],
    ['the first certificate is earlier: before', 'A0*81 T10*400 U20 C80', VALID],
    ['the first certificate is earlier: at', 'A0*80 T10*400 U20 C80', NO_POE],
    ['the proving key is doubted after its proof', 'A0*50 T5 B10*81 A20 C80', VALID],
    ['the proving key is doubted at its proof', 'A0*50 T5 B10*80 A20 C80', NO_POE],
  ]));

test('a hold, and a revocation of another certificate of the same key', (t) =>
  preservationRows(t, [
    ['hold after the token, proof in time', 'A0h400 T50*100 C80', VALID],
    ['proof one second before the doubt', 'A0h400 T50*100 T60 C99', VALID],
    ['proof at the doubt', 'A0h400 T50*100 T60 C100', NO_POE],
    ['a hold at the token stays with proof', 'A0h0 T50*100 C80', HOLD],
    ['the hold on the other certificate', 'A0*100 T50h400 C80', VALID],
    ['a hold puts no key in doubt', 'A0h400 T50', VALID],
    ['a held layer under a doubtful key', 'T0*100 A50h400', NO_POE],
  ]));

test('a CRL in the last layer about the key of the first', (t) =>
  preservationRows(t, [
    ['nothing after the doubtful layer', 'A0 C50 T80*400', NO_POE],
    ['another key after it', 'A0 C50 T80*400 C90', VALID],
    ['the last token at its effective time', 'A0 C50 T80*80', REVOKED],
  ]));

test('a CRL counts for the certificate of its own token only', (t) =>
  preservationRows(t, [
    ['lists its own certificate', 'A0*400 A50', NO_POE],
    ['lists another certificate only', 'A0*400@T A50', VALID],
    ['another TSA carries the CRL about A', 'A0 C50*400@A', VALID],
  ]));

test('the configured revokedAt together with a CRL', (t) =>
  preservationRows(t, [
    ['configured is earlier, proof before', 'A0*400 T50 C59', VALID, { revokedAt: T + 60 }],
    ['configured is earlier, proof at it', 'A0*400 T50 C60', NO_POE, { revokedAt: T + 60 }],
    ['CRL is earlier, proof before', 'A0*60 T50 C59', VALID, { revokedAt: T + 400 }],
    ['CRL is earlier, proof at it', 'A0*60 T50 C60', NO_POE, { revokedAt: T + 400 }],
    ['superseded puts no key in doubt', 'A0s400 T50 C60', VALID, { revokedAt: T + 60 }],
  ]));

test('a layer without accuracy as the only proof', (t) =>
  preservationRows(t, [
    ['with accuracy', 'A0*400 C50', VALID],
    ['without accuracy', 'A0*400 C50?', NO_ACCURACY],
    ['without accuracy, before one with it', 'A0*400 B50? C80', NO_ACCURACY],
  ]));

test('order: INVALID before INDETERMINATE across layers', (t) =>
  preservationRows(t, [
    ['no proof, then a token at its effective time', 'A0*400 A50*50', REVOKED],
    ['no proof, then a token before it', 'A0*400 A50*400', NO_POE],
    ['a hold, then a token at its effective time', 'A0h0 C50s50', REVOKED],
    ['a hold, then a token before it', 'A0h0 C50s400', HOLD],
  ]));

test('one token and a one-layer record, DER and XML alike', async (t) => {
  const tsa = authority(),
    sameName = crlIssuer(),
    own = (entry, options) => listed(tsa, entry, options),
    foreign = (entry) => sameName.crl([{ serial: tsa.serial, ...entry }], { thisUpdate: T + 200 }),
    early = { reason: 4, revokedAt: T },
    late = { reason: 4, revokedAt: T + 100 },
    doubt = { revokedAt: T + 100 };
  for (const [label, crls, expected, token = {}, trust = {}] of [
    ['accuracy: E at the upper bound', [own({ reason: 4, revokedAt: T + 2 })], REVOKED, { a: 2 }],
    ['accuracy: E one second after', [own({ reason: 4, revokedAt: T + 3 })], VALID, { a: 2 }],
    ['accuracy: no reason, E at it', [own({ revokedAt: T + 2 })], REVOKED, { a: 2 }],
    ['accuracy: no reason, E after', [own({ revokedAt: T + 3 })], NO_POE, { a: 2 }],
    ['invalidity later than revocation', [own({ ...early, invalidity: T + 100 })], REVOKED],
    [
      'revocation earlier than invalidity, after the token',
      [own({ reason: 4, revokedAt: T + 1, invalidity: T + 100 })],
      VALID,
    ],
    ['no reason, invalidity after', [own({ ...doubt, invalidity: T + 1 })], NO_POE],
    ['no reason, invalidity at the token', [own({ ...doubt, invalidity: T })], REVOKED],
    ['reason 1, revokedAt at the token', [own(doubt)], REVOKED, {}, { revokedAt: T }],
    ['reason 1, revokedAt after it', [own(doubt)], NO_POE, {}, { revokedAt: T + 1 }],
    ['reason 4, revokedAt at the token', [own(late)], REVOKED, {}, { revokedAt: T }],
    ['reason 4, revokedAt after it', [own(late)], VALID, {}, { revokedAt: T + 1 }],
    ['CRL at the token, revokedAt later', [own(early)], REVOKED, {}, { revokedAt: T + 100 }],
    ['CRL known now', [own(doubt, { thisUpdate: NOW })], NO_POE],
    ['CRL not yet known', [own(doubt, { thisUpdate: NOW + 1 })], VALID],
    ['signed by the issuer', [own(early)], REVOKED],
    ['signed by another key of the same name', [foreign(early)], VALID],
    ['two CRLs: only the later one counts', [foreign(early), own(doubt)], NO_POE],
    ['two CRLs: the doubt does not count', [foreign(doubt), own(late)], VALID],
    ['two CRLs: the damaged one is early', [own(early, { damage: true }), own(late)], VALID],
    ['two CRLs: the damaged one is a doubt', [own(early), own(doubt, { damage: true })], REVOKED],
    ['two CRLs: one is about another serial', [own({ ...early, serial: 5 }), own(doubt)], NO_POE],
  ])
    await t.test(label, async () => {
      const options = { at: T, crls, accuracy: token.a ?? 0 },
        imprint = c.sha512(data),
        known = { ...tsa.trust, at: NOW, ...trust };
      assert.equal(
        await outcome(() =>
          verifyExternalTimestampToken(tsa.issue(imprint, options), { ...known, imprint }),
        ),
        expected,
      );
      for (const [format, [create, , verify]] of Object.entries(formats)) {
        const record = await create(data, { tsa: tsa.tsa(options) });
        assert.equal(await outcome(() => verify(record, data, known)), expected, format);
      }
    });
});

test('order: INVALID before UNSUPPORTED before INDETERMINATE for an unreadable key', async (t) => {
  const tsa = authority({ composite: true }),
    imprint = c.sha512(data),
    known = { ...tsa.trust, at: NOW };
  for (const [label, entry, expected] of [
    ['superseded at the token', { reason: 4, revokedAt: T }, REVOKED],
    ['superseded after it', { reason: 4, revokedAt: T + 1 }, ALGORITHM],
    ['no reason after it', { revokedAt: T + 1 }, ALGORITHM],
    ['a hold at the token', { reason: 6, revokedAt: T }, ALGORITHM],
  ])
    await t.test(label, async () => {
      const options = { at: T, crls: [listed(tsa, entry)] };
      assert.equal(
        await outcome(() =>
          verifyExternalTimestampToken(tsa.issue(imprint, options), { ...known, imprint }),
        ),
        expected,
      );
      for (const [format, [create, , verify]] of Object.entries(formats)) {
        const record = await create(data, { tsa: tsa.tsa(options) });
        assert.equal(await outcome(() => verify(record, data, known)), expected, format);
      }
    });
});

/**
 * The authority with its tokens signed again in the CMS shape of the selected profile. A token of
 * the fixtures is outside that shape, with or without a name.
 */
const inProfile = (from) => ({
  ...from,
  tsa: (options) => async (imprint, hashOID) => {
    const [, wrapped] = c.parseDER(from.issue(imprint, { ...options, hashOID })).children,
      [, content] = wrapped.children[0].children[2].children;
    return p.signCMS(
      {
        content: content.children[0].value,
        contentType: p.OID.tstInfo,
        certificate: from.certificate,
      },
      from.key.privateKey,
    );
  },
});

test('a dNSName in a token, under the default profile', async (t) => {
  const outside = authority(),
    selected = inProfile(outside),
    tsaName = c.der(0x82, Buffer.from('tsa.example.test')),
    trust = { ...outside.trust, signatureProfile: undefined, at: NOW },
    policy = policyFor([outside], { trust: { 0: { signatureProfile: undefined } } }),
    plain = { tsa: selected },
    named = { tsa: selected, tsaName },
    // Each row ends with the result of the original proof, which reads the first token only.
    check = async (layers, expected, original) => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(
          functions,
          layers.map((layer, index) => ({ ...layer, at: T + 50 * index })),
        );
        const [, , verify, preserve] = functions;
        assert.equal(await outcome(() => verify(record, data, trust)), expected, format);
        assert.equal(await outcome(() => preserve(record, data, policy)), expected, format);
        if (format === 'DER')
          assert.equal(await outcome(() => verifyERSOriginalProof(record, data, policy)), original);
      }
    };
  await t.test('selected shape, no name', () => check([plain, plain], VALID, VALID));
  await t.test('outside the shape, a name in the renewal', () =>
    check([plain, { tsa: outside, tsaName }], NAME, VALID),
  );
  // Inside the selected profile the name itself is what is not supported.
  const unsupported = 'UNSUPPORTED/TSA_NAME_UNSUPPORTED';
  await t.test('selected shape, a name in the first token', () =>
    check([named, plain], unsupported, unsupported),
  );
  await t.test('selected shape, a name in the renewal', () =>
    check([plain, named], unsupported, VALID),
  );
});

test('when the coverage source is asked about a classical CRL', async (t) => {
  const classical = authority({ issuer: crlIssuer('ed25519') }),
    postQuantum = authority({ serial: 27 }),
    other = authority({ serial: 28 }),
    entry = { reason: 4, revokedAt: DEADLINE + 100 },
    x = [listed(classical, entry)],
    y = [listed(classical, entry, { thisUpdate: T + 201 })],
    first = { tsa: classical, at: T, crls: x },
    covering = (at, accuracy) => ({ tsa: other, at, accuracy });
  for (const [label, layers, expected, count, at = DEADLINE, bound = T + 10] of [
    ['one second before the deadline', [first], VALID, 0, DEADLINE - 1],
    ['at the deadline', [first], VALID, 1],
    ['the source covers one second before', [first], VALID, 1, DEADLINE, DEADLINE - 1],
    ['the source covers only at the deadline', [first], UNPROVEN, 1, DEADLINE, DEADLINE],
    ['a later timestamp before the deadline', [first, covering(DEADLINE - 1)], VALID, 0],
    ['a later timestamp at it', [first, covering(DEADLINE)], VALID, 1],
    ['its upper bound reaches it', [first, covering(DEADLINE - 1, 1)], VALID, 1],
    ['the same CRL in two layers', [first, { ...first, at: DEADLINE }], VALID, 1],
    ['two CRLs', [first, { ...first, at: DEADLINE, crls: y }], VALID, 2],
    [
      'a post-quantum CRL',
      [{ tsa: postQuantum, at: T, crls: [listed(postQuantum, entry)] }],
      VALID,
      0,
    ],
  ])
    await t.test(label, async () => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, layers),
          asked = [],
          policy = policyFor([classical, postQuantum, other], {
            at,
            classicalCoverage: ({ role }) => {
              asked.push(role);
              return { coverUpperBound: bound };
            },
          });
        assert.equal(await outcome(() => functions[3](record, data, policy)), expected, format);
        assert.deepEqual(asked, Array(count).fill('TSA_REVOCATION_LIST'), format);
      }
    });
});

test('what a coverage source and a later timestamp show about a classical CRL', async (t) => {
  const listing = crlIssuer('ed25519'),
    classical = authority({ issuer: listing }),
    rsa = authority({
      serial: 29,
      key: generateKeyPairSync('rsa', { modulusLength: 2048 }),
    }),
    clean = authority({ serial: 30 }),
    // The key is in doubt from T + 400.
    doubtful = authority({ serial: 31 }),
    doubt = [listed(doubtful, { revokedAt: T + 400 })],
    all = [classical, rsa, clean, doubtful],
    superseded = (revokedAt, thisUpdate) =>
      listed(classical, { reason: 4, revokedAt }, { thisUpdate }),
    check = async (layers, expected, changes) => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, layers);
        assert.equal(
          await outcome(() => functions[3](record, data, policyFor(all, changes()))),
          expected,
          format,
        );
      }
    };
  await t.test('a layer under a key in doubt covers nothing unless it is proven', async () => {
    const layers = (listedIn, last) => [
        { tsa: doubtful, at: T, crls: doubt },
        { tsa: clean, at: T + 10 },
        listedIn,
        { tsa: last, at: T + 30 },
      ],
      withCRL = { tsa: classical, at: T + 20, crls: [superseded(END)] },
      withRSA = { tsa: rsa, at: T + 20 },
      changes = () => ({ classicalDeadlines: { ed25519: T + 100, rsa: T + 100 } });
    await check(layers(withCRL, clean), VALID, changes);
    await check(layers(withCRL, doubtful), UNPROVEN, changes);
    await check(layers(withRSA, clean), VALID, changes);
    await check(layers(withRSA, doubtful), 'INDETERMINATE/CLASSICAL_DEADLINE_NO_POE', changes);
    // The same for a classical timestamp under the post-quantum subset.
    const subset = () => ({
      trust: all.map(() => ({
        postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1',
        status: () => ({
          overall: 'VALID',
          reason: 'STATUS_GOOD',
          evidenceAlgorithms: ['ML-DSA-65'],
        }),
      })),
    });
    await check(layers(withRSA, clean), VALID, subset);
    await check(layers(withRSA, doubtful), 'UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP', subset);
    // A later layer from before the deadline proves the doubtful one, and covers the CRL as well.
    const after = { tsa: clean, at: T + 99 };
    await check([...layers(withCRL, doubtful), after], VALID, changes);
    await check([...layers(withRSA, doubtful), after], VALID, changes);
  });
  await t.test('a proven layer under a key in doubt covers what is before it', () =>
    // The last layer is later than the deadline and proves the one before it, which is not.
    check(
      [
        { tsa: classical, at: T, crls: [superseded(END)] },
        { tsa: doubtful, at: T + 10, crls: doubt },
        { tsa: clean, at: T + 200 },
      ],
      VALID,
      () => ({ classicalDeadlines: { ed25519: T + 100 } }),
    ),
  );
  await t.test('a later layer outside the selected profile covers nothing', () =>
    check(
      [
        { tsa: classical, at: T, crls: [superseded(T)] },
        { tsa: clean, at: T + 50, tsaName: c.der(0x82, Buffer.from('tsa.example.test')) },
      ],
      NAME,
      () => ({ at: DEADLINE, trust: { 2: { signatureProfile: undefined } } }),
    ),
  );
  await t.test('a source that raises an error is asked once', async () => {
    let asked = 0;
    const layer = { tsa: classical, crls: [superseded(T)] };
    await check(
      [
        { ...layer, at: T },
        { ...layer, at: DEADLINE },
      ],
      UNPROVEN,
      () => ({
        at: DEADLINE,
        classicalCoverage() {
          asked++;
          throw new Error('the source is not available');
        },
      }),
    );
    assert.equal(asked, Object.keys(formats).length);
  });
  await t.test('two CRLs do not share an answer', async () => {
    const crls = [superseded(T), superseded(T + 1, T + 201)],
      runs = [];
    for (const [covered, expected] of [
      [0, REVOKED],
      [1, ENDED],
    ])
      await check([{ tsa: classical, at: T, crls }], expected, () => {
        const asked = [];
        runs.push(asked);
        return {
          at: DEADLINE,
          classicalCoverage({ signatureHash }) {
            asked.push(Buffer.from(signatureHash).toString('hex'));
            return asked.length === covered + 1 ? { coverUpperBound: T + 10 } : undefined;
          },
        };
      });
    for (const asked of runs) assert.deepEqual([asked.length, new Set(asked).size], [2, 2]);
  });
});

test('an archive renewal reports lateness and the authority first', async (t) => {
  const imprint = c.sha512(data),
    deadline = T + 4,
    granted = () => ({ overall: 'VALID', reason: 'AUTHORITY_VALID' }),
    revoked = () => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' });
  async function renew(tsa, crls, { time, resolver, clockAfter }) {
    const journal = new Journal();
    let clock = T + 1;
    try {
      const renewal = new ArchiveRenewalCoordinator({
        journal,
        store: new ArchivePublicationStore(journal, {
          validatePublication: () => ({ overall: 'VALID' }),
        }),
        clock: () => clock,
        timestampTrust: {
          ...tsa.trust,
          trustDomainID: c.random(),
          authorityResolver: resolver,
        },
        requestTimestamp: async () => {
          clock = clockAfter;
          return tsa.issue(imprint, { at: time, nonce: 9n, crls });
        },
        buildPublication: (saved, evidenceRecord) => ({
          archiveID: saved.archiveID,
          previousHash: saved.previousHash,
          dataHash: imprint,
          evidenceRecord,
          history: [],
        }),
      });
      const { der } = timestampRequest(imprint, { policy: tsa.trust.policy, nonce: 9n });
      return await outcome(() =>
        renewal.renew({
          operationID: c.random(),
          archiveID: 'document',
          previousHash: null,
          timestampRequest: der,
          protectionDeadline: deadline,
        }),
      );
    } finally {
      journal.close();
    }
  }
  for (const [label, type, entry, result, clockAfter = T + 9] of [
    ['no proof of existence', 'ml-dsa-87', { revokedAt: T + 100 }, NO_POE],
    ['a hold', 'ml-dsa-87', { reason: 6, revokedAt: T }, HOLD],
    ['an unproven CRL', 'ed25519', { reason: 4, revokedAt: T + 100 }, UNPROVEN, DEADLINE],
  ])
    await t.test(label, async () => {
      const tsa = authority({ issuer: crlIssuer(type) }),
        crls = [listed(tsa, entry, { thisUpdate: T + 3 })];
      for (const [time, resolver, expected] of [
        [deadline - 1, granted, result],
        [deadline, granted, 'INVALID/ARCHIVE_RENEWAL_LATE'],
        [deadline - 1, revoked, 'INVALID/AUTHORITY_REVOKED'],
      ])
        assert.equal(await renew(tsa, crls, { time, resolver, clockAfter }), expected);
    });
});

test('organization history at the knowledge time', async (t) => {
  const f = await createIndependentOrganizationHistoryFixture();
  t.after(() => f.close());
  const tsa = crlAuthority({ notBefore: f.A - 600, notAfter: f.end }),
    { publication } = f.publicSourceConfiguration.retainedAuthorities,
    appointment = createAuthorityResolver({
      trustDomainID: f.trust.trustDomainID,
      authorities: f.publicationAppointment.authorities.map((entry) => ({
        ...entry,
        certificate: tsa.certificate,
        status: {
          ...entry.status,
          authorityID: c.keyID(p.parseCertificate(tsa.certificate).publicKey),
        },
      })),
    }),
    pin = {
      certificate: tsa.certificate,
      issuerPublicKeyDER: c.spki(tsa.trust.issuerKey),
      policy: tsa.trust.policy,
      validFrom: f.A - 60,
      validUntil: f.end,
      knowledgeValidUntil: f.end,
      signatureProfile: 'EXTERNAL-RFC3161',
      trustedIssuerName: tsa.trust.trustedIssuerName,
    },
    PUBLICATION = 'INVALID/ORG_HISTORY_PUBLICATION_REVOKED',
    COVERAGE = 'INDETERMINATE/ORG_HISTORY_PUBLICATION_COVERAGE',
    UNPUBLISHED = 'INDETERMINATE/HISTORY_KNOWLEDGE_COVERAGE',
    superseded = (revokedAt, more) => ({ reason: 4, revokedAt, ...more }),
    ended = { knowledgeValidUntil: f.K };
  // `at` moves the last publication, and then only that one has the CRL. There is no row at K
  // without a CRL: the statements of this fixture are from K - 1, before such a publication.
  for (const [label, entry, expected, { at, accuracy, ...limits } = {}] of [
    ['a hold, published at it', { reason: 6, revokedAt: f.K }, HOLD, { at: f.K }],
    ['a hold, published later', { reason: 6, revokedAt: f.K }, UNPUBLISHED, { at: f.K + 1 }],
    ['no proof, published at it', { revokedAt: f.K + 5 }, NO_POE, { at: f.K }],
    ['no proof, published later', { revokedAt: f.K + 5 }, UNPUBLISHED, { at: f.K + 1 }],
    // The upper bound of the token counts, not its genTime.
    ['a hold, accuracy', { reason: 6, revokedAt: f.K }, UNPUBLISHED, { at: f.K, accuracy: 1 }],
    ['revoked by then, coverage ended', superseded(f.K), PUBLICATION, ended],
    ['revoked later, coverage ended', superseded(f.K + 1), COVERAGE, ended],
    ['invalid by then', superseded(f.K + 5, { invalidity: f.K }), PUBLICATION, ended],
    ['invalid later', superseded(f.K + 5, { invalidity: f.K + 1 }), COVERAGE, ended],
    ['coverage not yet ended', undefined, VALID, { knowledgeValidUntil: f.K + 1 }],
  ])
    await t.test(label, () => {
      publication.timestampAuthorities = [{ ...pin, ...limits }];
      const last = f.history.at(-1),
        authorityHistory = f.history.map((item) => ({
          manifest: c.dcbor(item.manifest),
          signatures: item.signatures,
          publicationProof: tsa.issue(manifestPublicationImprint(item), {
            at: (item === last && at) || item.manifest.issuedAt,
            ...(item === last && accuracy ? { accuracy } : {}),
            crls: entry &&
              (at === undefined || item === last) && [listed(tsa, entry, { thisUpdate: f.K })],
          }),
        })),
        source = createOrganizationHistorySource({
          configuration: f.publicSourceConfiguration,
          readKnowledge: () => ({ ...f.knowledge, authorityHistory }),
          publicationAuthorityResolver: appointment,
        });
      try {
        assert.equal(
          shown(createOrganizationHistoryVerifier({ source }).verify(f.input)),
          expected,
        );
      } finally {
        source.close();
      }
    });
});

/** The appointment of a timestamp authority, in front of the package's own resolver. */
function appoint(base, trustDomainID, certificate) {
  const own = createAuthorityResolver({
    trustDomainID,
    authorities: [
      {
        mode: 'CERTIFICATE',
        certificate,
        roles: ['TIMESTAMP_AUTHORITY'],
        scopes: [{ trustDomainID }],
        knownAt: T,
        validFrom: T - 600,
        validUntil: END,
        status: {
          authorityID: c.keyID(p.parseCertificate(certificate).publicKey),
          trustDomainID,
          scope: 'AUTHORITY',
          status: 'GOOD',
          publishedAt: T,
          nextUpdate: T + 3600,
        },
      },
    ],
  });
  return (query) => (query.role === 'TIMESTAMP_AUTHORITY' ? own(query) : base(query));
}

// The historical and the current knowledge time of a preserved document.
const H = T + 16,
  K = T + 20;
/**
 * verifyPreservedDocument over these bytes and a DER record of these layers, each
 * [name, time after T, CRL entry, thisUpdate of that CRL].
 */
async function preservedResult(originalBytes, archives, { trustAt, authorityResolver }) {
  const evidenceRecord = await recordOf(
    formats.DER,
    archives.map(([name, at, entry, thisUpdate = T + 15]) => ({
      tsa: tsas[name],
      at: T + at,
      crls: entry && [listed(tsas[name], entry, { thisUpdate })],
    })),
    originalBytes,
  );
  return verifyPreservedDocument({
    format: 'CMS',
    originalBytes,
    currentBytes: originalBytes,
    evidenceRecord,
    preservationPolicy: policyFor(Object.values(tsas), { at: K }),
    historicalTrust: trustAt(H),
    currentTrust: trustAt(K),
    authorityResolver,
    historicalKnowledgeTime: H,
    currentKnowledgeTime: K,
  });
}

test('what a preserved record shows at the historical knowledge time', async (t) => {
  // The visibility of the bytes is decided by the record alone, so no document package is needed.
  const preserved = (archives) =>
    preservedResult(data, archives, {
      trustAt: () => ({ trustDomainID: Buffer.alloc(32) }),
      authorityResolver: () => ({ overall: 'VALID', reason: 'AUTHORITY_VALID' }),
    });
  const atE = { reason: 4, revokedAt: T + 12 },
    hold = { reason: 6, revokedAt: T + 12 },
    later = { revokedAt: T + 30 },
    second = { revokedAt: T + 18 };
  for (const [label, archives, expected] of [
    ['superseded, known at H', [['C', 12, atE, H]], REVOKED],
    ['superseded, issued after H', [['C', 12, atE, H + 1]], VALID],
    ['a hold, known at H', [['C', 12, hold, H]], HOLD],
    ['a hold, issued after H', [['C', 12, hold, H + 1]], VALID],
    ['a doubt, known at H', [['C', 12, later, H]], NO_POE],
    ['a doubt, issued after H', [['C', 12, later, H + 1]], VALID],
    [
      'a layer from before H proves',
      [
        ['C', 12, second],
        ['A', 15],
      ],
      VALID,
    ],
    [
      'a layer from after H does not',
      [
        ['C', 12, second],
        ['A', 17],
      ],
      NO_POE,
    ],
    [
      'the CRL about the first key is in the second layer, proof before H',
      [
        ['A', 12],
        ['A', 13, { revokedAt: T + 19 }],
        ['C', 15],
      ],
      VALID,
    ],
  ])
    await t.test(label, async () => {
      const result = await preserved(archives);
      assert.equal(shown(result.historicalBytesVisibility), expected);
    });

  // At H the CRL in the second layer is known and puts the key of the first in doubt. The first
  // token is judged by its own CRLs alone, and it has none, so it stays as it is.
  for (const [label, name] of [
    ['the same certificate', 'A'],
    ['another certificate of the key', 'T'],
  ])
    await t.test(`a CRL in the second layer about the key of the first, ${label}`, async () => {
      const result = await preserved([
        ['A', 12],
        [name, 13, { revokedAt: T + 19 }],
        ['C', 17],
      ]);
      assert.equal(shown(result.historicalBytesVisibility), VALID);
    });
});

// The demo that makes the document package serves on the loopback address.
const loopbackRefused = await new Promise((resolve) => {
  const server = createServer();
  server.once('error', (error) => resolve(error.code === 'EPERM'));
  server.listen(0, '127.0.0.1', () => server.close(() => resolve(false)));
});
const needsLoopback = { skip: loopbackRefused && 'listening on 127.0.0.1 is not permitted' };

test('the document timestamp of a preserved document', needsLoopback, async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T * 1000 });
  let ran = false;
  await runDemo({
    trustedTime: true,
    activationMode: 'HUMAN_WEBAUTHN',
    onComplete: async (r) => {
      // The document timestamp is made at U by A.
      const U = T + 10,
        imprint = documentTimestampImprint('CMS', r.bundle.objects),
        authorityResolver = appoint(
          r.trust.authorityResolver,
          r.trust.trustDomainID,
          A.certificate,
        );
      const trustAt = (knowledgeTime) => ({
        ...r.trust,
        knowledgeTime,
        timestamp: { ...A.trust, status: () => true },
        authorityResolver,
      });
      /** `documentCRL` is the CRL of the document timestamp, or undefined. */
      const preserved = (documentCRL, archives) => {
        const token = A.issue(imprint, { at: U, crls: documentCRL && [documentCRL] }),
          originalBytes = c.dcbor(
            createEvidencePackage(
              r.bundle.plan.profile,
              r.bundle.objects.map((leaf) =>
                leaf.type === 'DocumentTimestamp' ? evidenceLeaf(leaf.type, token) : leaf,
              ),
            ),
          );
        return preservedResult(originalBytes, archives, { trustAt, authorityResolver });
      };
      const doc = (entry, options) => listed(A, entry, { thisUpdate: T + 15, ...options }),
        doubt = { revokedAt: T + 14 };

      for (const [label, crl, archives, atH, atK = atH] of [
        [
          'two layers under the key, one other after them',
          doc(doubt),
          [
            ['T', 11],
            ['A', 12],
            ['C', 13],
          ],
          VALID,
        ],
        [
          'only layers under the key',
          doc(doubt),
          [
            ['T', 11],
            ['A', 12],
            ['T', 13],
          ],
          NO_POE,
        ],
        ['the CRL lists another certificate', doc({ ...doubt, serial: 5 }), [['T', 12]], VALID],
        ['the CRL is damaged', doc(doubt, { damage: true }), [['T', 12]], VALID],
        ['the CRL is issued at H', doc(doubt, { thisUpdate: H }), [['T', 12]], NO_POE],
        [
          'the CRL is issued after H',
          doc(doubt, { thisUpdate: H + 1 }),
          [['T', 12]],
          VALID,
          NO_POE,
        ],
        // The record fails at K, so only its first timestamp can carry the proof at H.
        [
          'the first timestamp still counts at H',
          doc(doubt),
          [['C', 12, { reason: 4, revokedAt: H + 1 }]],
          VALID,
          NO_POE,
        ],
        ['it no longer counts at H', doc(doubt), [['C', 12, { reason: 4, revokedAt: H }]], NO_POE],
        [
          'a renewal under the key fails, the first counts',
          doc(doubt),
          [
            ['C', 12],
            ['T', 13, { revokedAt: T + 19 }],
          ],
          VALID,
          NO_POE,
        ],
      ])
        await t.test(`${label}`, async () => {
          const result = await preserved(crl, archives);
          assert.deepEqual(
            [result.historicalAuthorization, result.currentAdmissibility].map(shown),
            [atH, atK],
          );
        });
      ran = true;
    },
  });
  assert(ran);
});
