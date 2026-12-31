import test from 'node:test';
import assert from 'node:assert/strict';
import { KeyObject, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  evaluateERSPreservation,
  createERS,
  createXMLERS,
  renewERS,
  renewXMLERS,
  verifyERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  verifyTimestampToken,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import {
  createAuthorityResolver,
  equivalentPublicKey,
  isRevocationProbe,
  publicKeyIdentity,
} from './authority-history.mjs';
import { coverageAskedOnce } from './classical-deadline.mjs';
import { runDemo } from './demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { crlAuthority, crlIssuer } from './embedded-crl-fixtures.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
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
  ALGORITHM = 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
  EXPIRED = 'INDETERMINATE/DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE',
  DECISION = 'INVALID/CLASSICAL_COVERAGE_DECISION';

const shown = ({ overall, reason }) => (overall === 'VALID' ? VALID : `${overall}/${reason}`);
/**
 * `VALID`, or the outcome and the reason of what `run` returns or raises. A value without an
 * `overall` is the result of a record, the content of a token or a publication.
 */
async function outcome(run) {
  let value;
  try {
    value = await run();
  } catch (error) {
    return shown(verificationOutcome(error));
  }
  if (value?.overall) return shown(value);
  assert(value?.integrity === 'VALID' || value?.genTime || value?.publication, 'no known result');
  return VALID;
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

test('several CRLs: a doubt begins with the earliest effective time, whatever its reason', async () => {
  // Superseded at 40 and compromised at 80. T has the key of A and no CRL.
  const crls = [
    listed(tsas.A, { reason: 4, revokedAt: T + 40 }),
    listed(tsas.A, { reason: 1, revokedAt: T + 80 }),
  ];
  for (const functions of Object.values(formats))
    for (const [told, at, expected] of [
      [crls, 30, VALID],
      [crls, 60, NO_POE],
      [crls.toReversed(), 30, VALID],
      [crls.toReversed(), 60, NO_POE],
      // Without the earlier entry the proof at 60 is early enough, and without the later one the
      // key is not in doubt.
      [[crls[1]], 60, VALID],
      [[crls[0]], 60, VALID],
    ]) {
      const record = await recordOf(functions, [
        { tsa: tsas.A, at: T, crls: told },
        { tsa: tsas.T, at: T + 10 },
        { tsa: tsas.C, at: T + at },
      ]);
      assert.equal(
        await outcome(() => functions[3](record, data, policyFor(Object.values(tsas)))),
        expected,
      );
    }
});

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

test('a CRL under an issuer name that cannot be compared counts when the key of the issuer signed it', async () => {
  const composed = p.name('Issuer a' + '\u0344'.repeat(20)),
    decomposed = p.name('Issuer a' + '\u0308\u0301'.repeat(20)),
    shorter = p.name('Issuer a' + '\u0344'.repeat(15)),
    another = p.name('Another issuer'),
    entry = { revokedAt: T - 10 };
  for (const [own, name, expected] of [
    [composed, composed, REVOKED],
    [composed, decomposed, REVOKED],
    [decomposed, composed, REVOKED],
    // Neither name shows another issuer when one of them cannot be compared.
    [composed, another, REVOKED],
    [shorter, composed, REVOKED],
    [shorter, p.name('ISSUER A' + '\u0308\u0301'.repeat(15)), REVOKED],
    [shorter, another, VALID],
  ]) {
    const issuer = crlIssuer('ml-dsa-87', own),
      tsa = authority({ issuer }),
      clean = issuer.crl([{ ...entry, serial: 999 }], { thisUpdate: T + 1 }),
      judged = (...crls) =>
        outcome(() =>
          verifyExternalTimestampToken(tsa.issue(c.sha512(data), { at: T, crls }), {
            ...tsa.trust,
            imprint: c.sha512(data),
            at: NOW,
          }),
        ),
      crl = (by, serial) => by.crl([{ ...entry, serial }], { thisUpdate: T + 1, name });
    assert.equal(await judged(clean, crl(issuer, tsa.serial)), expected);
    assert.equal(await judged(crl(issuer, tsa.serial), clean), expected);
    assert.equal(await judged(crl(issuer, 998)), VALID);
    assert.equal(await judged(crl(crlIssuer('ml-dsa-87', own), tsa.serial)), VALID, 'another key');
  }
});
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
    ['no reason, revokedAt at the token', [own(doubt)], REVOKED, {}, { revokedAt: T }],
    ['no reason, revokedAt after it', [own(doubt)], NO_POE, {}, { revokedAt: T + 1 }],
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
  await t.test('a source that gives the same object with another bound', async () => {
    const crls = [superseded(T), superseded(T + 1, T + 201)];
    for (const [bounds, expected] of [
      [[DEADLINE, T + 10], ENDED],
      [[T + 10, DEADLINE], REVOKED],
    ])
      await check([{ tsa: classical, at: T, crls }], expected, () => {
        const answer = {};
        let asked = 0;
        return {
          at: DEADLINE,
          classicalCoverage() {
            answer.coverUpperBound = bounds[asked++];
            return answer;
          },
        };
      });
  });
  await t.test('an answer that is no decision is refused', () =>
    check([{ tsa: classical, at: T, crls: [superseded(T)] }], DECISION, () => ({
      at: DEADLINE,
      classicalCoverage: () => ({ coverUpperBound: 'soon' }),
    })),
  );
});

test('a policy keeps the methods of its class when its source is asked once', () => {
  class Policy {
    classicalCoverage = () => undefined;
    own = 1;
    resolveTimestamp() {
      return 'trust';
    }
  }
  const policy = new Policy(),
    once = coverageAskedOnce()(policy);
  assert.notEqual(once.classicalCoverage, policy.classicalCoverage);
  assert.deepEqual([once.own, once.resolveTimestamp()], [1, 'trust']);
  // The source can be an accessor of the class.
  class Computed extends Policy {
    constructor() {
      super();
      delete this.classicalCoverage;
    }
    get classicalCoverage() {
      return () => ({ coverUpperBound: T });
    }
  }
  const computed = coverageAskedOnce()(new Computed());
  assert.deepEqual(computed.classicalCoverage({ role: 'TSA_REVOCATION_LIST' }), {
    coverUpperBound: T,
  });
  assert.equal(computed.resolveTimestamp(), 'trust');
});

test('keys are grouped as equivalentPublicKey compares them', () => {
  const pair = (type, options) => generateKeyPairSync(type, options).publicKey,
    read = (der) => createPublicKey({ key: der, format: 'der', type: 'spki' }),
    [rsa, otherRSA] = [0, 1].map(() => pair('rsa', { modulusLength: 2048 })),
    [ec, otherEC] = [0, 1].map(() => generateKeyPairSync('ec', { namedCurve: 'P-256' })),
    [, bits] = c.parseDER(c.spki(rsa)).children,
    certified = (key, compressed) =>
      p.parseCertificate(authority({ key, compressed }).certificate).publicKey,
    otherPoint = (key) => {
      const [algorithm, bits] = c.parseDER(c.spki(key)).children,
        point = Buffer.from(bits.value.subarray(1, 34));
      // Compressed, with the other sign.
      point[0] = 2 + (bits.value.at(-1) & 1 ? 0 : 1);
      return read(c.seq(algorithm.raw, c.der(3, Buffer.concat([Buffer.alloc(1), point]))));
    },
    // The groups of keys that are one key each.
    groups = [
      [
        rsa,
        // The same modulus and exponent under id-RSASSA-PSS, and without the NULL parameters.
        read(c.seq(c.seq(c.oid('1.2.840.113549.1.1.10')), bits.raw)),
        read(c.seq(c.seq(c.oid('1.2.840.113549.1.1.1')), bits.raw)),
      ],
      [otherRSA],
      [certified(ec, false), certified(ec, true)],
      [certified(otherEC, true)],
      // The other point with the same first coordinate.
      [otherPoint(otherEC.publicKey)],
      [pair('ec', { namedCurve: 'P-384' })],
      [pair('ed25519')],
      [pair('ed25519')],
      [pair('ml-dsa-65')],
      [pair('ml-dsa-87')],
    ],
    keys = groups.flatMap((group, index) => group.map((key) => [key, index]));
  for (const [left, a] of keys)
    for (const [right, b] of keys) {
      assert.equal(publicKeyIdentity(left) === publicKeyIdentity(right), a === b);
      assert.equal(equivalentPublicKey(left, right), a === b);
    }
});

test('a record of many layers reads the key of each layer once', async (t) => {
  const keys = [0, 1].map(() => generateKeyPairSync('rsa', { modulusLength: 2048 })),
    tsas = keys.map((key, index) => authority({ issuer, serial: 40 + index, key })),
    count = async (length, { revoked = true } = {}) => {
      const layers = Array.from({ length }, (_, index) => ({
          tsa: tsas[index % 2],
          at: T + index,
          crls: revoked && [listed(tsas[index % 2], { revokedAt: T + 400 })],
        })),
        record = await recordOf(formats.DER, layers),
        exported = t.mock.method(Object.getPrototypeOf(keys[0].publicKey), 'export'),
        compared = t.mock.method(KeyObject.prototype, 'equals');
      assert.equal(
        await outcome(() => verifyERSPreservation(record, data, policyFor(tsas))),
        revoked ? NO_POE : VALID,
      );
      const calls = [exported.mock.callCount(), compared.mock.callCount()];
      exported.mock.restore();
      compared.mock.restore();
      return calls;
    };
  // Not the square of the number of layers. The keys of the certificates are not exported before.
  assert.deepEqual(await count(6), [6, 0]);
  assert.deepEqual(await count(18), [18, 0]);
  // Without a revocation only the keys of two different certificates are compared.
  assert.deepEqual(await count(6, { revoked: false }), [2, 0]);
  assert.deepEqual(await count(18, { revoked: false }), [2, 0]);
});

test('a walk that stops reports what is INVALID in the layers before', async (t) => {
  // The CRL of the first layer is classical, so it counts after the deadline only with the second.
  const classical = authority({ issuer: crlIssuer('ed25519') }),
    tsaName = c.der(0x82, Buffer.from('tsa.example.test')),
    crls = (revokedAt) => [listed(classical, { reason: 4, revokedAt })],
    unsupported = { tsa: inProfile(classical), at: T + 90, tsaName },
    NAMED = 'UNSUPPORTED/TSA_NAME_UNSUPPORTED';
  for (const [label, layers, expected, at = DEADLINE] of [
    ['revoked at the first token', [T, T + 50], REVOKED],
    ['revoked later', [T + 1, T + 50], NAMED],
    ['without a layer that covers the CRL', [T], NAMED],
    ['before the deadline the CRL needs no cover', [T], REVOKED, NOW],
  ])
    await t.test(label, async () => {
      const [revokedAt, second] = layers,
        list = [
          { tsa: classical, at: T, crls: crls(revokedAt) },
          ...(second ? [{ tsa: classical, at: second }] : []),
          unsupported,
        ];
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, list);
        assert.equal(
          await outcome(() => functions[2](record, data, { ...classical.trust, at })),
          expected,
          format,
        );
      }
    });
});

test('a fault that stops the walk comes before the CRLs', async () => {
  // The CRL of the first layer is classical, so it counts after the deadline by the second one.
  const tsa = authority({ issuer: crlIssuer('ed25519') }),
    revoked = { tsa, at: T, crls: [listed(tsa, { reason: 4, revokedAt: T })] },
    // A token for other data.
    misplaced = {
      tsa: (options) => (_, hashOID) =>
        tsa.issue(c.sha512(Buffer.from('other')), { ...options, hashOID }),
    };
  assert.equal(
    await outcome(async () =>
      verifyERS(
        await recordOf(formats.DER, [revoked, { tsa, at: T + 50 }, { tsa: misplaced, at: T + 90 }]),
        data,
        { ...tsa.trust, at: DEADLINE },
      ),
    ),
    'INVALID/TSA_REQUEST_BINDING',
  );
});

test('a layer outside the profile comes before a later one that gives no result', async () => {
  const outside = authority(),
    selected = inProfile(outside),
    trust = { ...outside.trust, at: NOW, signatureProfile: undefined },
    OUTSIDE = 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED';
  for (const [layers, expected] of [
    [[selected, selected], 'INDETERMINATE/TSA_ACCURACY_REQUIRED'],
    [[outside, selected], OUTSIDE],
  ])
    for (const [format, functions] of Object.entries(formats)) {
      const record = await recordOf(functions, [
        { tsa: layers[0], at: T },
        // Without accuracy it is not shown to be from before the revocation.
        { tsa: layers[1], at: T + 50, accuracy: null },
      ]);
      assert.equal(
        await outcome(() => functions[2](record, data, { ...trust, revokedAt: T + 400 })),
        expected,
        format,
      );
    }
});

test('a layer covers a classical CRL of an earlier one', async (t) => {
  // The CRLs of this issuer are classical and need a cover after the deadline.
  const classicalIssuer = crlIssuer('ed25519'),
    [first, second] = [51, 52].map((serial) => authority({ issuer: classicalIssuer, serial })),
    other = authority({ issuer, serial: 53 }),
    revoked = { tsa: first, at: T, crls: [listed(first, { reason: 4, revokedAt: T })] },
    doubt = { revokedAt: T + 60 },
    UNPROVEN = 'INDETERMINATE/TSA_REVOCATION_AUTHENTICITY_UNPROVEN';
  for (const [label, layers, expected] of [
    ['another key', [revoked, { tsa: other, at: T + 50 }], REVOKED],
    // Nothing covers the second CRL, so it puts no key in doubt.
    [
      'its own CRL is not covered',
      [revoked, { tsa: second, at: T + 50, crls: [listed(second, doubt)] }],
      REVOKED,
    ],
    ['without a cover', [revoked], UNPROVEN],
  ])
    await t.test(label, async () => {
      const tsas = layers.map(({ tsa }) => tsa);
      assert.equal(
        await outcome(async () =>
          verifyERSPreservation(
            await recordOf(formats.DER, layers),
            data,
            policyFor(tsas, { at: DEADLINE }),
          ),
        ),
        expected,
      );
    });
});

test('what a record proves is judged at each time with the keys in doubt then', async () => {
  // The CRL of a document timestamp under the key of A is known at K only.
  const doubts = [{ publicKey: A.key.publicKey, from: () => T + 14 }],
    evaluated = async (layers) =>
      evaluateERSPreservation(
        await recordOf(
          formats.DER,
          layers.map(([name, at]) => ({ tsa: tsas[name], at: T + at })),
        ),
        data,
        policyFor(Object.values(tsas), { at: K }),
        undefined,
        doubts,
      ),
    bound = (at) => ({ existedBy: T + at, coverMicros: BigInt(T + at) * 1_000_000n }),
    nothing = { existedBy: Infinity, coverMicros: undefined };
  const alone = await evaluated([['A', 12]]);
  assert.deepEqual(alone.provenBy(H, []), bound(12));
  assert.deepEqual(alone.provenBy(K, doubts), nothing);
  assert.deepEqual(alone.provenBy(H, doubts), nothing);
  const renewed = await evaluated([
    ['A', 12],
    ['C', 15],
  ]);
  assert.deepEqual(renewed.provenBy(H, []), bound(12));
  assert.deepEqual(renewed.provenBy(K, doubts), bound(15));
  assert.deepEqual(renewed.provenBy(T + 14, doubts), nothing);
});

test('an archive renewal reports lateness and the authority first', async (t) => {
  const imprint = c.sha512(data),
    deadline = T + 4,
    granted = () => ({ overall: 'VALID', reason: 'AUTHORITY_VALID' }),
    refused = (reason) => () => ({ overall: 'INVALID', reason }),
    revoked = refused('AUTHORITY_REVOKED'),
    LATE = 'INVALID/ARCHIVE_RENEWAL_LATE',
    WITHOUT = 'INDETERMINATE/TSA_ACCURACY_REQUIRED';
  async function renew(tsa, crls, { time, resolver, clockAfter, accuracy }) {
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
          return tsa.issue(imprint, { at: time, nonce: 9n, crls, accuracy });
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
        [deadline, granted, LATE],
        [deadline - 1, revoked, 'INVALID/AUTHORITY_REVOKED'],
      ])
        assert.equal(await renew(tsa, crls, { time, resolver, clockAfter }), expected);
    });
  // Without accuracy the bound is not known, but it is not before the time of the token. What fails
  // there fails for every accuracy.
  const early = refused('AUTHORITY_NOT_YET_VALID');
  for (const [label, time, resolver, bounded, unbounded] of [
    ['a second before the deadline', deadline - 1, granted, VALID, WITHOUT],
    ['at the deadline', deadline, granted, LATE, LATE],
    ['the authority is revoked', deadline - 1, revoked, 'INVALID/AUTHORITY_REVOKED'],
    [
      'the authority has ended',
      deadline - 1,
      refused('AUTHORITY_EXPIRED'),
      'INVALID/AUTHORITY_EXPIRED',
    ],
    // The authority can begin before the bound.
    [
      'the authority begins later',
      deadline - 1,
      early,
      'INVALID/AUTHORITY_NOT_YET_VALID',
      'INDETERMINATE/AUTHORITY_NOT_YET_VALID',
    ],
    [
      'late, and the authority begins later',
      deadline,
      early,
      'INVALID/AUTHORITY_NOT_YET_VALID',
      LATE,
    ],
  ])
    await t.test(`the time of the token, ${label}`, async () => {
      for (const [accuracy, expected] of [
        [0, bounded],
        [null, unbounded ?? bounded],
      ]) {
        const asked = [],
          probed = [],
          result = await renew(authority(), undefined, {
            time,
            accuracy,
            clockAfter: T + 9,
            resolver(query) {
              (query.revocationProbe ? probed : asked).push(query.stateTime);
              return resolver(query);
            },
          });
        assert.equal(result, expected);
        assert(asked.every((at) => at === time));
        // A renewal that is accepted is asked about once more, for the time of the renewal.
        assert.deepEqual(probed, expected === VALID ? [T + 9] : []);
      }
    });
  // The time of the token is between two terms of the authority.
  const terms = (query) => {
    const { trustDomainID } = query.scope,
      { publicKey } = p.parseCertificate(query.certificate),
      term = (validFrom, validUntil) => ({
        mode: 'RAW_KEY',
        publicKeyDER: c.spki(publicKey),
        roles: ['TIMESTAMP_AUTHORITY'],
        scopes: [{ trustDomainID }],
        knownAt: T,
        validFrom,
        validUntil,
        status: {
          authorityID: c.keyID(publicKey),
          trustDomainID,
          scope: 'AUTHORITY',
          status: 'GOOD',
          publishedAt: T,
          nextUpdate: T + 100,
        },
      });
    return createAuthorityResolver({
      trustDomainID,
      authorities: [term(T - 100, deadline - 2), term(deadline + 2, T + 100)],
    })(query);
  };
  for (const [accuracy, expected] of [
    [0, 'INVALID/AUTHORITY_EXPIRED'],
    [null, 'INDETERMINATE/AUTHORITY_NOT_YET_VALID'],
  ])
    await t.test(`a term that starts later, accuracy ${accuracy}`, async () =>
      assert.equal(
        await renew(authority(), undefined, {
          time: deadline - 1,
          accuracy,
          clockAfter: T + 9,
          resolver: terms,
        }),
        expected,
      ),
    );
  // With accuracy it is the upper bound of the token that counts, not its time.
  for (const [label, time, resolver, expected] of [
    ['the bound is before the deadline', deadline - 2, granted, VALID],
    ['the bound is at the deadline', deadline - 1, granted, LATE],
    [
      'the authority is revoked at the bound',
      deadline - 2,
      ({ stateTime }) => (stateTime < deadline - 1 ? granted() : revoked()),
      'INVALID/AUTHORITY_REVOKED',
    ],
  ])
    await t.test(`an accuracy of one second, ${label}`, async () =>
      assert.equal(
        await renew(authority(), undefined, { time, accuracy: 1, clockAfter: T + 9, resolver }),
        expected,
      ),
    );
  const tsa = authority(),
    at = (accuracy, entry) =>
      renew(tsa, entry && [listed(tsa, entry, { thisUpdate: T + 3 })], {
        time: T + 3,
        resolver: ({ stateTime }) =>
          Number.isFinite(stateTime) ? granted() : { overall: 'INVALID', reason: 'AUTHORITY_TIME' },
        clockAfter: T + 9,
        accuracy,
      });
  for (const [label, entry, bounded, unbounded] of [
    ['no CRL', undefined, VALID, WITHOUT],
    ['a later doubt', { revokedAt: T + 100 }, NO_POE, WITHOUT],
    ['revoked at the token', { reason: 4, revokedAt: T + 3 }, REVOKED, REVOKED],
  ])
    await t.test(`accuracy, ${label}`, async () => {
      assert.equal(await at(0, entry), bounded);
      assert.equal(await at(null, entry), unbounded);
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
 * [name, time after T, CRL entry, thisUpdate of that CRL, accuracy in seconds].
 */
async function preservedResult(originalBytes, archives, { trustAt, authorityResolver }) {
  const evidenceRecord = await recordOf(
    formats.DER,
    archives.map(([name, at, entry, thisUpdate = T + 15, accuracy]) => ({
      tsa: tsas[name],
      at: T + at,
      accuracy,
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

test('a classical signature of the document is covered by what is known at each time', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: T * 1000 });
  const r = await runPasskeyDemo({ algorithm: -9 }),
    { authorityResolver } = r.packageTrust,
    trust = { ...r.packageTrust, classicalDeadlines: { 'ecdsa-p256': T + 14 } },
    doubt = { revokedAt: T + 19 },
    UNCOVERED = 'INDETERMINATE/CLASSICAL_DEADLINE_NO_POE';
  // The CRL is known at H. A layer from after H proves the second one only at K.
  for (const [label, archives, atH, atK = VALID] of [
    [
      'no doubt',
      [
        ['B', 12],
        ['C', 18],
      ],
      VALID,
    ],
    [
      'the proof comes after H',
      [
        ['B', 12],
        ['B', 13, doubt],
        ['C', 18],
      ],
      UNCOVERED,
    ],
    [
      'the proof comes at H',
      [
        ['B', 12],
        ['B', 13, doubt],
        ['C', 16],
      ],
      VALID,
    ],
    [
      'the CRL comes after H',
      [
        ['B', 12],
        ['B', 13, doubt, H + 1],
        ['C', 18],
      ],
      VALID,
    ],
    ['nothing is known at H', [['B', 17]], UNCOVERED, UNCOVERED],
  ])
    await t.test(label, async () => {
      const result = await preservedResult(c.dcbor(r.bundle), archives, {
        trustAt: () => trust,
        authorityResolver,
      });
      assert.deepEqual([result.historicalAuthorization, result.currentAdmissibility].map(shown), [
        atH,
        atK,
      ]);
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
      /**
       * `documentCRL` is the CRL of the document timestamp, or undefined. `own` is the relying
       * party's bound for it and `tsa` the authority that made it. `asked` gets the times for which
       * the authority of the status is looked up, and `probed` those for which a revocation is.
       */
      const preserved = (documentCRL, archives, { own, tsa = A, asked = [], probed = [] } = {}) => {
        const token = tsa.issue(imprint, { at: U, crls: documentCRL && [documentCRL] }),
          originalBytes = c.dcbor(
            createEvidencePackage(
              r.bundle.plan.profile,
              r.bundle.objects.map((leaf) =>
                leaf.type === 'DocumentTimestamp' ? evidenceLeaf(leaf.type, token) : leaf,
              ),
            ),
          );
        const resolver = appoint(r.trust.authorityResolver, r.trust.trustDomainID, tsa.certificate);
        return preservedResult(originalBytes, archives, {
          trustAt: (knowledgeTime) => {
            const trust = trustAt(knowledgeTime);
            return {
              ...trust,
              timestamp: {
                ...trust.timestamp,
                ...tsa.trust,
                ...(own && { proofOfExistence: { token, upperBound: own } }),
              },
              authorityResolver: resolver,
            };
          },
          authorityResolver(query) {
            if (query.role === 'STATUS_AUTHORITY')
              (isRevocationProbe(query) ? probed : asked).push(query.stateTime);
            return resolver(query);
          },
        });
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
        [
          'the CRL of the archive timestamp is issued after H',
          undefined,
          [['A', 12, doubt, H + 1]],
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
          // What is VALID at H alone does not make the result VALID.
          assert.equal(
            result.overall === 'VALID',
            [atH, atK, shown(result.preservation)].every((x) => x === VALID),
          );
        });
      // With its own proof of the document timestamp the relying party can use that token. The
      // archive timestamps under the same key still have to be proven by another one.
      for (const [label, archives, bytes, atH, preservation = VALID, bounds = [12]] of [
        ['an archive timestamp under the key', [['A', 12]], NO_POE, NO_POE, NO_POE],
        [
          'two of them',
          [
            ['A', 12],
            ['T', 15],
          ],
          NO_POE,
          NO_POE,
          NO_POE,
        ],
        ['one under another key', [['C', 12]], VALID, VALID],
        [
          'another key before the doubt',
          [
            ['A', 12],
            ['C', 13],
          ],
          VALID,
          VALID,
        ],
        // Then only that later timestamp proves the bytes, and the status authority has to hold
        // there too.
        [
          'another key at the doubt',
          [
            ['A', 12],
            ['C', 14],
          ],
          VALID,
          VALID,
          VALID,
          [12, 14],
        ],
        // The bound of the first timestamp is T + 14, and the one of the second is before it.
        [
          'a later one with an earlier bound',
          [
            ['C', 12, undefined, undefined, 2],
            ['B', 13],
          ],
          VALID,
          VALID,
          VALID,
          [14],
        ],
        // The status says that it was published after this first timestamp. Only the later one
        // proves the bytes.
        [
          'a timestamp from before the status',
          [
            ['A', -5],
            ['C', 14],
          ],
          VALID,
          'INVALID/HISTORICAL_STATUS_PROOF_TIME',
          VALID,
          [],
        ],
        [
          'another key after H',
          [
            ['A', 12],
            ['C', 17],
          ],
          NO_POE,
          NO_POE,
        ],
        // The record fails at K. What is known at H decides the time of the proof there.
        [
          'another key, itself in doubt from what is known after H',
          [['C', 12, { revokedAt: T + 19 }, H + 1]],
          VALID,
          VALID,
          'INVALID/ERS_FINAL_PROTECTION_EXPIRED',
        ],
      ])
        await t.test(`own proof of the document timestamp, ${label}`, async () => {
          const asked = [],
            probed = [],
            result = await preserved(doc(doubt), archives, { own: T + 13, asked, probed });
          assert.deepEqual(
            [
              result.preservation,
              result.historicalBytesVisibility,
              result.historicalAuthorization,
              result.currentAdmissibility,
            ].map(shown),
            [preservation, bytes, atH, VALID],
          );
          if (bytes !== VALID) return;
          const among = (times) => [12, 13, 14].filter((at) => times.includes(T + at));
          assert.deepEqual(among(asked), bounds);
          if (atH === VALID) assert.deepEqual(among(probed), bounds.slice(-1));
        });
      // The certificate of this TSA ends at T + 13, so its token needs a proof from before that.
      const ending = authority({ issuer, serial: 81, notAfter: T + 13 }),
        later = { revokedAt: T + 19 };
      for (const [label, archives, expected] of [
        [
          'proven after H',
          [
            ['A', 12],
            ['A', 13, later],
            ['C', 17],
          ],
          EXPIRED,
        ],
        [
          'proven before H',
          [
            ['A', 12],
            ['A', 13, later],
            ['C', 15],
          ],
          VALID,
        ],
        [
          'another key first',
          [
            ['B', 12],
            ['A', 13, later],
            ['C', 17],
          ],
          VALID,
        ],
        [
          'no doubt',
          [
            ['A', 12],
            ['A', 13],
            ['C', 17],
          ],
          VALID,
        ],
      ])
        await t.test(`the end of the TSA certificate at H, ${label}`, async () => {
          const result = await preserved(undefined, archives, { tsa: ending });
          assert.deepEqual(
            [result.historicalAuthorization, result.currentAdmissibility].map(shown),
            [expected, VALID],
          );
        });
      ran = true;
    },
  });
  assert(ran);
});

test('a refused renewal cannot hide a later invalid imprint', async () => {
  for (const functions of Object.values(formats)) {
    const [create, renew, verify, preserve] = functions;
    const first = await create(data, { tsa: A.tsa({ at: T, accuracy: null }) });
    const policy = policyFor([A]);
    const good = await create(data, { tsa: A.tsa({ at: T }) });
    const normal = await renew(good, data, { tsa: A.tsa({ at: T + 10 }) });
    assert.equal(await outcome(() => preserve(normal, data, policy)), VALID);
    assert.equal(await outcome(() => verify(normal, data, A.trust)), VALID);
    const intact = await renew(first, data, { tsa: A.tsa({ at: T + 10 }) });
    assert.equal(
      await outcome(() => preserve(intact, data, policy)),
      'INDETERMINATE/ERS_ACCURACY_REQUIRED',
    );
    const broken = await renew(first, data, {
      tsa: (_, hashOID) =>
        A.issue(c.sha512(Buffer.from('another document')), {
          at: T + 10,
          hashOID,
        }),
    });
    const actual = await Promise.all([
      outcome(() => preserve(broken, data, policy)),
      outcome(() => verify(broken, data, { ...A.trust, at: NOW, revokedAt: END })),
    ]);
    assert.deepEqual(actual, Array(2).fill('INVALID/TSA_REQUEST_BINDING'));
  }
});

test('complete preservation can leave an earlier classical CRL unproven', async () => {
  const initial = authority({ issuer: crlIssuer('ed25519'), serial: 81 });
  const second = authority({ issuer, serial: 82 });
  const skipped = authority({ issuer, serial: 83 });
  const last = authority({ issuer, serial: 84, key: second.key });
  const layers = [
    { tsa: initial, at: T, crls: [listed(initial, { reason: 4, revokedAt: T })] },
    { tsa: second, at: T + 40, accuracy: 10 },
    { tsa: skipped, at: T + 35 },
    { tsa: last, at: T + 36, accuracy: null, crls: [listed(last, { revokedAt: T + 37 })] },
  ];
  const all = layers.map(({ tsa }) => tsa);
  const results = [];
  for (const [format, functions] of Object.entries(formats)) {
    const record = await recordOf(functions, layers);
    const preserve = functions[3];
    const policy = policyFor(all, { at: DEADLINE, trust: { 2: { certificate: undefined } } });
    results.push(await outcome(() => preserve(record, data, policy)));
    if (format === 'DER')
      results.push(await outcome(() => evaluateERSPreservation(record, data, policy)));
  }
  assert.deepEqual(results, Array(3).fill('INDETERMINATE/ERS_TSA_TRUST_REQUIRED'));
});

test('a timestamp subset failure outranks an unavailable accuracy bound', async () => {
  const tsa = authority({ key: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }) });
  const imprint = c.sha512(data);
  const options = { ...tsa.trust, imprint, at: NOW, revokedAt: END };
  assert.equal(
    await outcome(() => verifyTimestampToken(tsa.issue(imprint, { at: T }), options)),
    VALID,
  );
  const token = tsa.issue(imprint, { at: T, accuracy: null });
  assert.equal(
    await outcome(() => verifyTimestampToken(token, options)),
    'INDETERMINATE/TSA_ACCURACY_REQUIRED',
  );
  assert.equal(
    await outcome(() =>
      verifyTimestampToken(token, {
        ...options,
        postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1',
      }),
    ),
    'UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP',
  );
});

test('a kept layer can leave an intervening renewal open', async () => {
  const [first, middle, last] = [A, tsas.B, tsas.C];
  const layers = [
    { tsa: first, at: T, accuracy: 20 },
    { tsa: middle, at: T + 10 },
    { tsa: last, at: T + 30 },
  ];
  const policy = policyFor([first, middle, last], { trust: { 0: { validUntil: T + 25 } } });
  for (const functions of Object.values(formats)) {
    const preserve = functions[3];
    const full = await recordOf(functions, layers);
    const kept = await recordOf(functions, [
      layers[0],
      { ...layers[1], accuracy: null },
      layers[2],
    ]);
    const omitted = await recordOf(functions, [layers[0], layers[2]]);
    assert.equal(await outcome(() => preserve(full, data, policy)), VALID);
    assert.equal(
      await outcome(() => preserve(kept, data, policy)),
      'INDETERMINATE/ERS_ACCURACY_REQUIRED',
    );
    assert.equal(await outcome(() => preserve(omitted, data, policy)), 'INVALID/ERS_RENEWAL_LATE');
  }
});

test('a bare TSA resolver failure is rethrown at each position', async () => {
  const all = [A, tsas.B, tsas.C];
  for (const functions of Object.values(formats)) {
    const record = await recordOf(
      functions,
      all.map((tsa, index) => ({ tsa, at: T + 10 * index })),
    );
    const policy = policyFor(all);
    for (const [index, tsa] of all.entries()) {
      for (const thrown of [null, 'resolver failed']) {
        assert.throws(
          () =>
            functions[3](record, data, {
              ...policy,
              resolveTimestamp(token) {
                if (token.includes(tsa.certificate)) throw thrown;
                if (index > 0 && token.includes(A.certificate)) return undefined;
                return policy.resolveTimestamp(token);
              },
            }),
          (error) => error === thrown,
        );
      }
    }
  }
});

test('an overlapping run before a kept timestamp does not end at a synthetic cutoff', async () => {
  const all = [A, tsas.B, tsas.C];
  const layers = [
    { tsa: all[0], at: T, accuracy: 20 },
    { tsa: all[1], at: T + 10 },
    { tsa: all[2], at: T + 12 },
  ];
  const policy = policyFor(all, { at: T + 20, trust: { 1: { validUntil: T + 15 } } });
  for (const functions of Object.values(formats)) {
    const full = await recordOf(functions, layers);
    const kept = await recordOf(functions, [
      ...layers.slice(0, 2),
      { ...layers[2], accuracy: null },
    ]);
    assert.equal(await outcome(() => functions[3](full, data, policy)), VALID);
    assert.equal(
      await outcome(() => functions[3](kept, data, policy)),
      'INDETERMINATE/ERS_ACCURACY_REQUIRED',
    );
  }
});

test('a kept layer with a classical key covers nothing under the post-quantum subset', async () => {
  const classical = (serial) =>
      authority({ issuer, serial, key: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }) }),
    all = { E: classical(31), F: classical(32), P: tsas.B, Q: tsas.C },
    SUBSET = 'UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP',
    selected = {
      postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1',
      status: () => ({
        overall: 'VALID',
        reason: 'STATUS_GOOD',
        evidenceAlgorithms: ['ML-DSA-65'],
      }),
    };
  const check = async (text, subset = true) => {
    const layers = text.split(' ').map((name, index) => ({
        tsa: all[name[0]],
        at: T + 10 * index,
        accuracy: name[1] ? null : 0,
      })),
      trust = Object.values(all).map(() => (subset ? selected : {})),
      results = [];
    for (const functions of Object.values(formats)) {
      const record = await recordOf(functions, layers);
      results.push(
        await outcome(() => functions[3](record, data, policyFor(Object.values(all), { trust }))),
      );
    }
    assert.equal(results[0], results[1], text);
    return results[0];
  };
  // A question mark is a layer without an accuracy, which is kept. E and F have classical keys.
  for (const [layers, expected] of [
    ['E P', VALID],
    ['E F', SUBSET],
    ['E F?', SUBSET],
    ['P F?', SUBSET],
    ['E P?', NO_ACCURACY],
    ['E? P', NO_ACCURACY],
    ['E F? P', NO_ACCURACY],
    ['E F? P?', NO_ACCURACY],
    ['E P? F?', SUBSET],
    ['E P? F', SUBSET],
    ['P E? Q?', NO_ACCURACY],
  ])
    assert.equal(await check(layers), expected, layers);
  assert.equal(await check('E F?', false), NO_ACCURACY);
  // The functions that check integrity only take one trust for every layer. A revocation time makes
  // them need the accuracy.
  for (const functions of Object.values(formats))
    for (const [tsa, expected] of [
      [all.E, SUBSET],
      [all.P, 'INDETERMINATE/TSA_ACCURACY_REQUIRED'],
    ])
      for (const count of [1, 2]) {
        const record = await recordOf(
          functions,
          [T, T + 10].slice(0, count).map((at) => ({ tsa, at, accuracy: null })),
        );
        const trust = { ...tsa.trust, at: NOW, revokedAt: END };
        assert.equal(
          await outcome(() => functions[2](record, data, { ...trust, ...selected })),
          expected,
        );
        assert.equal(
          await outcome(() => functions[2](record, data, trust)),
          'INDETERMINATE/TSA_ACCURACY_REQUIRED',
        );
      }
});

test('an unknown TSA key is reported before a missing accuracy', async () => {
  const unread = authority({ issuer, serial: 33, composite: true }),
    KEY = 'UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED';
  for (const functions of Object.values(formats))
    for (const [accuracy, expected] of [
      [0, KEY],
      [null, KEY],
    ])
      for (const order of [
        [unread, tsas.B],
        [tsas.B, unread],
      ]) {
        const record = await recordOf(
          functions,
          order.map((tsa, index) => ({
            tsa,
            at: T + 10 * index,
            accuracy: tsa === unread ? accuracy : 0,
          })),
        );
        assert.equal(
          await outcome(() => functions[3](record, data, policyFor(order))),
          expected,
          `${accuracy} ${order[0] === unread}`,
        );
      }
});

test('a hash without a lifetime does not hide a lifetime that has ended', async () => {
  const all = [A, tsas.B, tsas.C],
    layers = all.map((tsa, index) => ({ tsa, at: T + 10 * index })),
    REQUIRED = 'INDETERMINATE/ERS_HASH_LIFETIME_REQUIRED',
    known = { [p.OID.sha256]: END, [p.OID.sha512]: END };
  const ended = (index, validUntil) => ({ trust: { [index]: { validUntil } } });
  for (const functions of Object.values(formats)) {
    const record = await recordOf(functions, layers),
      kept = await recordOf(functions, [...layers.slice(0, 2), { ...layers[2], accuracy: null }]);
    const check = (raw, changes) => outcome(() => functions[3](raw, data, policyFor(all, changes)));
    for (const [changes, withHash, withoutHash] of [
      [{}, VALID, REQUIRED],
      [ended(2, T + 200), ENDED, ENDED],
      [ended(1, T + 15), 'INVALID/ERS_RENEWAL_LATE', 'INVALID/ERS_RENEWAL_LATE'],
    ]) {
      assert.equal(await check(record, { ...changes, hashValidUntil: known }), withHash);
      // A lifetime that is no time is not given.
      for (const until of [undefined, null, 'x', -1, 0])
        assert.equal(
          await check(record, { ...changes, hashValidUntil: { [p.OID.sha512]: until } }),
          withoutHash,
          String(until),
        );
      assert.equal(await check(record, { ...changes, hashValidUntil: {} }), withoutHash);
    }
    // A hash renewal: the first hash has its lifetime and the second one does not, or the reverse.
    const [create, renew] = functions,
      renewed = await renew(
        await create(data, { tsa: A.tsa({ at: T }), hashOID: p.OID.sha256 }),
        data,
        { tsa: tsas.B.tsa({ at: T + 10 }), hashRenewal: true, hashOID: p.OID.sha512 },
      );
    for (const [first, second, expected] of [
      [END, END, VALID],
      [END, undefined, REQUIRED],
      [undefined, END, REQUIRED],
      [T + 5, END, 'INVALID/ERS_HASH_RENEWAL_LATE'],
      [T + 5, undefined, 'INVALID/ERS_HASH_RENEWAL_LATE'],
      [undefined, T + 100, 'INVALID/ERS_HASH_RENEWAL_LATE'],
    ])
      assert.equal(
        await check(renewed, {
          hashValidUntil: { [p.OID.sha256]: first, [p.OID.sha512]: second },
        }),
        expected,
        `${first} ${second}`,
      );
    // Nor does it hide a key that has no classical deadline.
    const other = authority({
        issuer,
        serial: 34,
        key: generateKeyPairSync('ec', { namedCurve: 'secp256k1' }),
      }),
      own = await recordOf(functions, [{ tsa: other, at: T }]);
    for (const hashValidUntil of [known, {}])
      assert.equal(
        await outcome(() => functions[3](own, data, policyFor([other], { hashValidUntil }))),
        'UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED',
      );
    assert.equal(await check(kept, { hashValidUntil: known }), NO_ACCURACY);
    assert.equal(
      await check(kept, { ...ended(0, T + 5), hashValidUntil: known }),
      'INVALID/ERS_RENEWAL_LATE',
    );
    assert.equal(
      await check(kept, { ...ended(0, T + 5), hashValidUntil: {} }),
      'INVALID/ERS_RENEWAL_LATE',
    );
  }
});

test('a hash whose lifetime ended is late also beside refused timestamps', async () => {
  const LATE = 'INVALID/ERS_HASH_RENEWAL_LATE',
    { sha256, sha512 } = p.OID;
  for (const [create, renew, , preserve] of Object.values(formats)) {
    // A question mark is a layer without an accuracy, which is refused, a number its accuracy and a
    // bar a hash renewal.
    const recordFor = async (text) => {
      let record;
      for (const [index, name] of text.split(' ').entries()) {
        const [, renewal, key, accuracy] = /^(\|?)([A-D])(?:\?|\+(\d+))?$/.exec(name),
          tsa = tsas[key].tsa({
            at: T + 10 * index,
            accuracy: name.endsWith('?') ? null : Number(accuracy ?? 0),
          });
        if (!record) record = await create(data, { tsa, hashOID: sha256 });
        else
          record = await renew(record, data, {
            tsa,
            ...(renewal ? { hashRenewal: true, hashOID: sha512 } : {}),
          });
      }
      return record;
    };
    for (const [text, first, second, expected] of [
      ['A B', END, END, VALID],
      ['A B', T + 100, END, LATE],
      ['A B?', END, END, NO_ACCURACY],
      ['A B?', NOW + 1, END, NO_ACCURACY],
      ['A B?', NOW, END, LATE],
      ['A B?', T + 100, END, LATE],
      ['A B?', T - 5, END, LATE],
      ['A? B', T + 100, END, LATE],
      ['A?', T + 100, END, LATE],
      ['A?', END, END, NO_ACCURACY],
      ['A? B?', T + 100, END, LATE],
      // The first timestamp of the next chain is known.
      ['A B? |C', T + 21, END, NO_ACCURACY],
      ['A B? |C', T + 20, END, LATE],
      ['A? |C', T + 11, END, NO_ACCURACY],
      ['A? |C', T + 10, END, LATE],
      ['A? |C D?', T + 11, T + 100, LATE],
      // It is refused, so the time of the renewal is unknown, but not before the timestamps under it.
      ['A |C?', T + 5, END, NO_ACCURACY],
      ['A |C?', T, END, LATE],
      ['A |C? D', T + 5, END, NO_ACCURACY],
      ['A B |C?', T + 11, END, NO_ACCURACY],
      ['A B |C?', T + 10, END, LATE],
      ['A B? |C?', T + 5, END, NO_ACCURACY],
      ['A+15 B |C?', T + 11, END, NO_ACCURACY],
      ['A B+4 |C?', T + 7, END, NO_ACCURACY],
      ['A B+4 |C?', T + 6, END, LATE],
      ['A B+15 |C?', T + 1, END, NO_ACCURACY],
      ['A B+15 |C?', T, END, LATE],
      // Only the first timestamp of the next chain ends the need for a hash.
      ['A B+15 |C', T + 21, END, VALID],
      ['A B+15 |C', T + 20, END, LATE],
      // Its whole accuracy interval counts.
      ['A? |C+3', T + 14, END, NO_ACCURACY],
      ['A? |C+3', T + 13, END, LATE],
      ['A |C? D', T + 5, T + 100, LATE],
      // A lifetime that is not given says nothing here.
      ['A? B?', undefined, END, NO_ACCURACY],
    ]) {
      const record = await recordFor(text);
      assert.equal(
        await outcome(() =>
          preserve(
            record,
            data,
            policyFor(Object.values(tsas), {
              hashValidUntil: { [sha256]: first, [sha512]: second },
            }),
          ),
        ),
        expected,
        `${text} ${first - T} ${second - T}`,
      );
    }
  }
});

test('the end of the data protection is not compared with a timestamp after a refused one', async () => {
  for (const functions of Object.values(formats))
    for (const [accuracy, dataValidUntil, expected] of [
      [0, T + 5, VALID],
      [null, T + 5, NO_ACCURACY],
      [0, T, 'INVALID/ERS_INITIAL_PROTECTION_LATE'],
    ]) {
      const record = await recordOf(functions, [
        { tsa: A, at: T, accuracy },
        { tsa: tsas.B, at: T + 10 },
      ]);
      const policy = policyFor([A, tsas.B], { dataValidUntil });
      assert.equal(await outcome(() => functions[3](record, data, policy)), expected);
    }
});

test('the coverage source is not asked for a classical timestamp before a refused one', async () => {
  const classical = authority({
    issuer,
    serial: 35,
    key: generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
  });
  for (const functions of Object.values(formats))
    for (const [accuracy, expected, count] of [
      [0, VALID, 0],
      [null, NO_ACCURACY, 0],
      [undefined, 'INDETERMINATE/CLASSICAL_DEADLINE_NO_POE', 1],
    ]) {
      const record = await recordOf(functions, [
        { tsa: classical, at: T },
        ...(accuracy === undefined ? [] : [{ tsa: tsas.B, at: T + 10, accuracy }]),
      ]);
      let asked = 0;
      const policy = policyFor([classical, tsas.B], {
        at: DEADLINE + 10,
        classicalCoverage() {
          asked++;
          return undefined;
        },
      });
      assert.equal(await outcome(() => functions[3](record, data, policy)), expected);
      assert.equal(asked, count, expected);
    }
});
