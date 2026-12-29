import test from 'node:test';
import assert from 'node:assert/strict';
import { sign as cryptoSign, generateKeyPairSync } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  evaluateERSOriginalProof,
  renewERS,
  renewXMLERS,
  verifyERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { createAuthorityResolver, isRevocationProbe } from './authority-history.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { classicalDeadlinePolicy } from './classical-deadline.mjs';
import { runDemo } from './demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { crlAuthority, crlIssuer } from './embedded-crl-fixtures.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { originalStatusContext } from './original-status-proof.mjs';
import {
  ArchivePublicationStore,
  ArchiveRenewalCoordinator,
  manifestPublicationImprint,
} from './retained-authorities.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
  createVerifier,
} from './sdk/index.mjs';
import { Journal } from './state.mjs';
import { verifyStatusPreservation } from './status-preservation.mjs';
import {
  evaluateTimestampToken,
  requestTimestamp,
  timestampRequest,
  verifyExternalTimestampToken,
  verifyTimestampToken,
} from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// A CRL in SignedData.crls of a timestamp token that lists the TSA certificate, at every function
// that verifies such a token. T is the time of the token and NOW the time of what is known.
const T = 1_796_083_200, // one day before the tier A classical signature deadline
  DEADLINE = T + 86_400,
  NOW = T + 300,
  END = T + 90_000,
  data = Buffer.from('a preserved document');
const VALID = 'VALID',
  REVOKED = 'INVALID/TSA_TIME_OR_REVOCATION',
  NO_POE = 'INDETERMINATE/TSA_REVOKED_NO_POE',
  HOLD = 'INDETERMINATE/TSA_CERTIFICATE_ON_HOLD',
  ACCURACY = 'INDETERMINATE/TSA_ACCURACY_REQUIRED',
  UNPROVEN = 'INDETERMINATE/TSA_REVOCATION_AUTHENTICITY_UNPROVEN',
  ENDED = 'INVALID/ERS_FINAL_PROTECTION_EXPIRED',
  LATE = 'INVALID/ERS_RENEWAL_LATE',
  SUBSET = 'UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP';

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
  // The value of requestTimestamp is the token.
  const known =
    value?.integrity === 'VALID' || value?.genTime || value?.publication || Buffer.isBuffer(value);
  assert(known, 'no known result');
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
const distribution = (hex) => ({
  extensions: [p.extension('2.5.29.28', Buffer.from(hex, 'hex'), true)],
});

test('one token without other evidence', async () => {
  const at = (revokedAt, reason) => ({ revokedAt, reason });
  for (const [label, entry, expected, crlOptions, preserved = expected, tokenOptions] of [
    // RFC 3161 section 4: the reasons that leave earlier tokens as they are.
    ...[0, 3, 4, 5].flatMap((reason) => [
      [`reason ${reason} before the token`, at(T - 1, reason), REVOKED],
      [`reason ${reason} at the token`, at(T, reason), REVOKED],
      [`reason ${reason} after the token`, at(T + 1, reason), VALID, {}, ENDED],
    ]),
    ...[1, 2, 9, 10, undefined].flatMap((reason) => [
      [`reason ${reason} at the token`, at(T, reason), REVOKED],
      [`reason ${reason} after the token`, at(T + 1, reason), NO_POE, {}, ENDED],
      [`reason ${reason} long after the token`, at(T + 100, reason), NO_POE, {}, ENDED],
    ]),
    ['an invalidity date at the token', { ...at(T + 100, 4), invalidity: T }, REVOKED],
    ['one after it', { ...at(T + 100, 4), invalidity: T + 1 }, VALID, {}, ENDED],
    ['a hold at the token', at(T, 6), HOLD],
    ['a hold after it', at(T + 1, 6), VALID],
    ['removeFromCRL', at(T, 8), VALID],
    ['another certificate', { ...at(T, 4), serial: 5 }, VALID],
    ['a wrong signature', at(T, 4), VALID, { damage: true }],
    ['a CRL from now', at(T, 4), REVOKED, { thisUpdate: NOW }],
    ['a CRL from later', at(T, 4), VALID, { thisUpdate: NOW + 1 }],
    ['a CRL for CA certificates only', at(T, 4), VALID, distribution('30038201ff')],
    ['a CRL for user certificates only', at(T, 4), REVOKED, distribution('30038101ff')],
    // The preservation of an evidence record has its own code for a token without accuracy.
    ...[at(T + 1, 4), at(T + 1), at(T + 1, 6)].map((entry) => [
      `no accuracy, reason ${entry.reason} after the token`,
      entry,
      ACCURACY,
      {},
      'INDETERMINATE/ERS_ACCURACY_REQUIRED',
      { accuracy: null },
    ]),
    ['no accuracy, reason 4 at the token', at(T, 4), REVOKED, {}, REVOKED, { accuracy: null }],
  ]) {
    const tsa = authority(),
      crls = [listed(tsa, entry, crlOptions)],
      options = { ...tsa.trust, imprint: c.sha512(data), at: NOW },
      token = tsa.issue(options.imprint, { at: T, crls, ...tokenOptions }),
      plain = tsa.issue(options.imprint, { at: T, ...tokenOptions });
    for (const verify of [verifyTimestampToken, verifyExternalTimestampToken]) {
      assert.equal(await outcome(() => verify(plain, options)), VALID, label);
      assert.equal(await outcome(() => verify(token, options)), expected, label);
      // The mark stays, whatever the CRL shows.
      if (expected === VALID)
        assert.deepEqual(verify(token, options).unevaluatedRevocation, {
          crls: 1,
          ocsp: 0,
          other: 0,
        });
    }
    for (const [format, [create, , verify, preserve]] of Object.entries(formats)) {
      const record = await create(data, { tsa: tsa.tsa({ at: T, crls, ...tokenOptions }) }),
        name = `${label}, ${format}`;
      assert.equal(
        await outcome(() => verify(record, data, { ...tsa.trust, at: NOW })),
        expected,
        name,
      );
      assert.equal(await outcome(() => preserve(record, data, policyFor([tsa]))), preserved, name);
    }
  }
});

test('a token whose name is not supported, under the default profile', async () => {
  // The external check of such a token ends before its CRLs are read.
  const tsa = authority(),
    trust = { ...tsa.trust, signatureProfile: undefined, at: NOW },
    options = { at: T, tsaName: c.der(0x82, Buffer.from('tsa.example.test')) },
    policy = policyFor([tsa], { trust: { 0: { signatureProfile: undefined } } }),
    check = async (run) =>
      assert.equal(await outcome(run), 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED');
  const imprint = c.sha512(data);
  const token = tsa.issue(imprint, options);
  await check(() => verifyTimestampToken(token, { ...trust, imprint }));
  assert.equal(
    await outcome(() => verifyTimestampToken(token, { ...tsa.trust, imprint, at: NOW })),
    'UNSUPPORTED/TSA_NAME_UNSUPPORTED',
  );
  for (const [format, [create, , verify, preserve]] of Object.entries(formats)) {
    const record = await create(data, { tsa: tsa.tsa(options) });
    await check(() => verify(record, data, trust));
    await check(() => preserve(record, data, policy));
    if (format === 'DER') await check(() => verifyERSOriginalProof(record, data, policy));
  }
});

test('an INDETERMINATE result of a CRL hides no other failure', async () => {
  const tsa = authority(),
    crls = [listed(tsa, { revokedAt: T + 100 })],
    imprint = c.sha512(data),
    token = tsa.issue(imprint, { at: T, crls }),
    options = { ...tsa.trust, imprint, at: NOW };
  const damaged = Buffer.from(token);
  damaged[damaged.length - 1] ^= 1;
  for (const verify of [verifyTimestampToken, verifyExternalTimestampToken]) {
    const check = (value, changes, expected) =>
      outcome(() => verify(value, { ...options, ...changes })).then((result) =>
        assert.equal(result, expected),
      );
    await check(token, {}, NO_POE);
    await check(token, { imprint: c.sha512(token) }, 'INVALID/TSA_REQUEST_BINDING');
    await check(token, { revokedAt: T }, REVOKED);
    await check(
      token,
      { policy: '1.2.3' },
      await outcome(() => {
        verify(tsa.issue(imprint, { at: T }), { ...options, policy: '1.2.3' });
      }),
    );
    assert.match(await outcome(() => verify(damaged, options)), /^INVALID\/CMS_/);
  }
  // Two entries for the certificate: the one that weighs most counts.
  for (const [entries, expected] of [
    [[{ revokedAt: T, reason: 6 }, { revokedAt: T + 100 }], NO_POE],
    [
      [
        { revokedAt: T, reason: 6 },
        { revokedAt: T + 100, reason: 4 },
      ],
      HOLD,
    ],
    [[{ revokedAt: T + 100 }, { revokedAt: T, reason: 4 }], REVOKED],
    [
      [
        { revokedAt: T, reason: 6 },
        { revokedAt: T, reason: 8 },
      ],
      HOLD,
    ],
  ])
    for (const split of [false, true]) {
      const all = entries.map((entry) => ({ serial: tsa.serial, ...entry })),
        lists = (split ? all.map((entry) => [entry]) : [all]).map((list) =>
          tsa.issuer.crl(list, { thisUpdate: T + 200 }),
        );
      assert.equal(
        await outcome(() =>
          verifyExternalTimestampToken(tsa.issue(imprint, { at: T, crls: lists }), options),
        ),
        expected,
      );
    }
});

test('the first timestamp of a record is judged by what is known at its own time', async () => {
  const tsa = authority();
  for (const [entry, thisUpdate, expected, counts] of [
    [{ revokedAt: T, reason: 4 }, T, REVOKED],
    [{ revokedAt: T, reason: 4 }, T + 1, VALID, [true, false]],
    [{ revokedAt: T + 5, reason: 4 }, T, VALID, [true, false]],
    [{ revokedAt: T + 5, reason: 4 }, T + 1, VALID, [true, false]],
    [{ revokedAt: T + 5 }, T, NO_POE],
    [{ revokedAt: T + 5 }, T + 1, VALID, [true, false]],
    [{ revokedAt: T, reason: 6 }, T, HOLD],
    [{ revokedAt: T, reason: 6 }, T + 1, VALID, [true, false]],
    [{ revokedAt: T + 5, reason: 6 }, T + 1, VALID, [true, true]],
  ]) {
    const record = await createERS(data, {
        tsa: tsa.tsa({ at: T, crls: [listed(tsa, entry, { thisUpdate })] }),
      }),
      policy = policyFor([tsa]);
    assert.equal(await outcome(() => verifyERSOriginalProof(record, data, policy)), expected);
    if (counts) {
      const { countsAt } = evaluateERSOriginalProof(record, data, policy);
      assert.deepEqual([countsAt(T), countsAt(T + 5)], counts, JSON.stringify([entry, thisUpdate]));
    }
  }
});

test('a later timestamp as evidence, and the limit of a protection', async () => {
  const issuer = crlIssuer(),
    first = authority({ issuer }),
    other = authority({ issuer, serial: 22 }),
    // Another certificate for the first key.
    twin = authority({ issuer, serial: 23, key: first.key }),
    tsas = [first, other, twin],
    E = T + 100;
  for (const [label, entry, later, expected, cutoff] of [
    // The same limit as from the relying party's own revokedAt, for every reason.
    ...[4, undefined].flatMap((reason) => [
      [
        `reason ${reason}, renewed before`,
        { reason, revokedAt: E },
        [[other, E - 1]],
        VALID,
        VALID,
      ],
      [`reason ${reason}, renewed then`, { reason, revokedAt: E }, [[other, E]], LATE, LATE],
      [`reason ${reason}, renewed after`, { reason, revokedAt: E }, [[other, E + 1]], LATE, LATE],
      [`reason ${reason}, not renewed`, { reason, revokedAt: E }, [], ENDED, ENDED],
    ]),
    ['the same certificate', { revokedAt: E }, [[first, T + 50]], NO_POE],
    ['the same key', { revokedAt: E }, [[twin, T + 50]], NO_POE],
    [
      'another key, then the same',
      { revokedAt: E },
      [
        [other, T + 50],
        [first, T + 80],
      ],
      VALID,
    ],
    [
      'the same key, then another',
      { revokedAt: E },
      [
        [twin, T + 50],
        [other, T + 80],
      ],
      VALID,
    ],
    [
      'the same key, then another too late',
      { revokedAt: E },
      [
        [twin, T + 50],
        [other, E],
      ],
      NO_POE,
    ],
    [
      'the same certificate, key not at risk',
      { reason: 4, revokedAt: E },
      [[first, T + 50]],
      VALID,
    ],
    // A hold limits nothing.
    ['a hold later than the token', { reason: 6, revokedAt: E }, [[other, E + 50]], VALID],
    ['a hold at the token', { reason: 6, revokedAt: T }, [[other, T + 50]], HOLD],
  ])
    for (const [format, [create, renew, verify, preserve]] of Object.entries(formats)) {
      const name = `${label}, ${format}`,
        build = async (crls) => {
          let record = await create(data, { tsa: first.tsa({ at: T, crls }) });
          for (const [tsa, at] of later)
            record = await renew(record, data, { tsa: tsa.tsa({ at }) });
          return record;
        },
        record = await build([listed(first, entry)]);
      assert.equal(await outcome(() => preserve(record, data, policyFor(tsas))), expected, name);
      if (cutoff) {
        const plain = await build(),
          trust = { 0: { revokedAt: entry.revokedAt } };
        assert.equal(
          await outcome(() => preserve(plain, data, policyFor(tsas, { trust }))),
          cutoff,
          name,
        );
      }
      // One certificate for the whole record, so no layer is under another key.
      if (later.length && later.every(([tsa]) => tsa === first))
        assert.equal(
          await outcome(() => verify(record, data, { ...first.trust, at: NOW })),
          expected,
          name,
        );
    }
  // The evidence has to be from before a revocation that the relying party has set as well.
  const record = await renewERS(
    await createERS(data, { tsa: first.tsa({ at: T, crls: [listed(first, { revokedAt: E })] }) }),
    data,
    { tsa: other.tsa({ at: T + 50 }) },
  );
  for (const [revokedAt, expected] of [
    [T + 51, VALID],
    [T + 50, LATE],
  ])
    assert.equal(
      await outcome(() =>
        verifyERSPreservation(record, data, policyFor(tsas, { trust: { 0: { revokedAt } } })),
      ),
      expected,
    );
});

test('keys that are in doubt do not prove each other', async () => {
  const issuer = crlIssuer(),
    tsas = Object.fromEntries(
      ['A', 'B', 'C'].map((name, index) => [name, authority({ issuer, serial: 21 + index })]),
    ),
    key = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  // P and Q have one key, which is encoded in two ways.
  tsas.P = authority({ issuer, key, serial: 24 });
  tsas.Q = authority({ issuer, key, serial: 25, compressed: true });
  const policy = policyFor(Object.values(tsas));
  // Each layer has its authority, its time and, after an asterisk, the time from which a CRL in it
  // puts the key in doubt. A last layer with a CRL still protects the record until then.
  for (const [record, expected] of [
    ['A0*400 B50*400 A80', NO_POE],
    ['A0*400 B50 B80*400', NO_POE],
    ['A0*400 B50*400 C80', VALID],
    ['A0*400 B50*400 A70 C80', VALID],
    ['A0*400 B50 A80', VALID],
    ['A0*400 B50*400 A70 B80', NO_POE],
    // C is from before the doubt about B only, and B from before the one about A.
    ['A0*70 B50*400 C80', VALID],
    ['A0*70 B50*400 A80', NO_POE],
    ['P0*400 Q80', NO_POE],
    ['P0*400 A80', VALID],
  ])
    for (const [format, [create, renew, , preserve]] of Object.entries(formats)) {
      let raw;
      for (const layer of record.split(' ')) {
        const [, name, at, from] = /^(\w)(\d+)(?:\*(\d+))?$/.exec(layer),
          tsa = tsas[name].tsa({
            at: T + Number(at),
            crls: from && [listed(tsas[name], { revokedAt: T + Number(from) })],
          });
        raw = raw ? await renew(raw, data, { tsa }) : await create(data, { tsa });
      }
      assert.equal(await outcome(() => preserve(raw, data, policy)), expected, record + format);
    }
});

test('a TSA key that cannot be read', async () => {
  const tsa = authority({ composite: true }),
    crls = [listed(tsa, { revokedAt: NOW + 100 })];
  for (const [create, renew, verify] of Object.values(formats)) {
    const record = await renew(await create(data, { tsa: tsa.tsa({ at: T, crls }) }), data, {
      tsa: tsa.tsa({ at: T + 50 }),
    });
    assert.equal(
      await outcome(() => verify(record, data, { ...tsa.trust, at: NOW })),
      'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
    );
  }
});

test('a CRL in a later timestamp is judged like one in the first', async () => {
  const first = authority(),
    second = authority({ serial: 22 });
  for (const [format, [create, renew, , preserve]] of Object.entries(formats))
    for (const [entry, expected] of [
      [{ reason: 4, revokedAt: T + 50 }, REVOKED],
      [{ reason: 6, revokedAt: T + 50 }, HOLD],
      [{ reason: 4, revokedAt: T + 51 }, ENDED],
      [{ reason: 6, revokedAt: T + 51 }, VALID],
    ]) {
      const record = await renew(await create(data, { tsa: first.tsa({ at: T }) }), data, {
        tsa: second.tsa({ at: T + 50, crls: [listed(second, entry)] }),
      });
      assert.equal(
        await outcome(() => preserve(record, data, policyFor([first, second]))),
        expected,
        format,
      );
    }
});

test('the signature of a classical CRL counts until its deadline, or with coverage', async () => {
  for (const type of ['ed25519', 'ec']) {
    const tsa = authority({ issuer: crlIssuer(type) }),
      other = authority({ serial: 22 });
    for (const [reason, revokedAt, sound, limited] of [
      [4, T, REVOKED, REVOKED],
      [4, T + 100, VALID, ENDED],
    ]) {
      const crls = [listed(tsa, { reason, revokedAt })],
        imprint = c.sha512(data),
        token = tsa.issue(imprint, { at: T, crls }),
        record = await createERS(data, { tsa: tsa.tsa({ at: T, crls }) }),
        renewed = await renewERS(record, data, { tsa: other.tsa({ at: T + 50 }) }),
        late = await renewERS(record, data, { tsa: other.tsa({ at: DEADLINE }) });
      const alone = (at) =>
          outcome(() => verifyExternalTimestampToken(token, { ...tsa.trust, imprint, at })),
        preserved = (value, at, changes) =>
          outcome(() =>
            verifyERSPreservation(value, data, policyFor([tsa, other], { at, ...changes })),
          );
      assert.equal(await alone(DEADLINE - 1), sound);
      assert.equal(await alone(DEADLINE), UNPROVEN);
      assert.equal(await preserved(record, DEADLINE - 1), limited);
      assert.equal(await preserved(record, DEADLINE), UNPROVEN);
      assert.equal(await preserved(renewed, DEADLINE), sound);
      assert.equal(await preserved(late, DEADLINE), UNPROVEN);
      // The later timestamp is under the same key. It covers the signature of the CRL all the same.
      for (const [create, renew, verify] of Object.values(formats)) {
        const own = await renew(await create(data, { tsa: tsa.tsa({ at: T, crls }) }), data, {
          tsa: tsa.tsa({ at: T + 50 }),
        });
        assert.equal(await outcome(() => verify(own, data, { ...tsa.trust, at: DEADLINE })), sound);
      }
      // The relying party's own deadlines and coverage.
      const algorithm = type === 'ec' ? 'ecdsa-p256' : 'ed25519',
        classicalDeadlines = { [algorithm]: NOW };
      assert.equal(await preserved(record, NOW, { classicalDeadlines }), UNPROVEN);
      assert.equal(await preserved(record, NOW - 1, { classicalDeadlines }), limited);
      const early = await createERS(data, {
        tsa: tsa.tsa({ at: T, crls: [listed(tsa, { reason, revokedAt }, { thisUpdate: T })] }),
      });
      for (const [deadline, expected] of [
        [T + 1, sound],
        [T, UNPROVEN],
      ]) {
        const policy = policyFor([tsa], { classicalDeadlines: { [algorithm]: deadline } });
        assert.equal(await outcome(() => verifyERSOriginalProof(early, data, policy)), expected);
        policy.classicalCoverage = () => ({ coverUpperBound: deadline - 1 });
        assert.equal(await outcome(() => verifyERSOriginalProof(early, data, policy)), sound);
      }
      const asked = [];
      const classicalCoverage = (query) => {
        asked.push(query.role);
        return { coverUpperBound: T + 10 };
      };
      assert.equal(await preserved(record, DEADLINE, { classicalCoverage }), limited);
      assert.deepEqual(asked, ['TSA_REVOCATION_LIST']);
      // The archive timestamp from before the deadline covers the CRL, so nobody is asked.
      asked.length = 0;
      assert.equal(await preserved(renewed, DEADLINE, { classicalCoverage }), sound);
      assert.deepEqual(asked, []);
      // A record that ends at a later layer still shows a revocation that the source covers.
      const stops = policyFor([tsa, other], { at: DEADLINE, classicalCoverage }),
        { resolveTimestamp } = stops;
      stops.resolveTimestamp = (raw) =>
        raw.includes(other.certificate) ? undefined : resolveTimestamp(raw);
      assert.equal(
        await outcome(() => verifyERSPreservation(late, data, stops)),
        sound === REVOKED ? REVOKED : 'INDETERMINATE/ERS_TSA_TRUST_REQUIRED',
      );
      assert.deepEqual(asked, ['TSA_REVOCATION_LIST']);
    }
  }
});

test('the two checks of a status proof ask once about one CRL', async () => {
  const tsa = authority({ issuer: crlIssuer('ed25519') }),
    asked = [],
    { publicKey, algorithm } = p.parseCertificate(tsa.certificate),
    { proofTime } = verifyStatusPreservation(
      {
        cms: data,
        issuerCertificate: tsa.certificate,
        evidenceRecord: await createERS(data, {
          tsa: tsa.tsa({
            at: T,
            crls: [listed(tsa, { reason: 4, revokedAt: END }, { thisUpdate: T })],
          }),
        }),
      },
      T,
      {
        keyDeadlines: { [c.keyID(publicKey).toString('hex')]: END },
        algorithmDeadlines: { [c.ALG['ml-dsa-65'].oid]: END, [algorithm]: END },
        hashDeadlines: { [p.OID.sha512]: END },
      },
      NOW,
      policyFor([tsa], {
        classicalDeadlines: { ed25519: T },
        classicalCoverage: ({ role }) => {
          asked.push(role);
          return { coverUpperBound: T - 1 };
        },
      }),
      'TEST',
    );
  assert.equal(proofTime, T);
  assert.deepEqual(asked, ['TSA_REVOCATION_LIST']);
});

test('a CRL that counts only with coverage comes before an UNSUPPORTED result', () => {
  const issuer = crlIssuer('ed25519'),
    tsa = authority({ issuer }),
    rsa = authority({ issuer, key: generateKeyPairSync('rsa', { modulusLength: 2048 }) }),
    composite = authority({ issuer, composite: true }),
    imprint = c.sha512(data),
    result = (from, { classicalCoverage, tokenOptions, ...options }) =>
      outcome(() =>
        evaluateTimestampToken(
          from.issue(imprint, {
            at: T,
            crls: [listed(from, { reason: 4, revokedAt: T })],
            ...tokenOptions,
          }),
          { ...from.trust, imprint, at: DEADLINE, ...options },
          { known: { policy: classicalDeadlinePolicy({ classicalCoverage }) } },
        ),
      ),
    classicalCoverage = () => ({ coverUpperBound: T + 10 });
  const cases = [
    // Without accuracy, and with a revocation time of the relying party.
    [
      tsa,
      { tokenOptions: { accuracy: null }, revokedAt: T + 50 },
      'INDETERMINATE/TSA_ACCURACY_REQUIRED',
      REVOKED,
    ],
    // A key that is not supported.
    [composite, {}, 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED', REVOKED],
  ];
  const checks = cases.flatMap(([from, options, without, covered]) => [
    result(from, options).then((value) => assert.equal(value, without)),
    result(from, { ...options, classicalCoverage }).then((value) => assert.equal(value, covered)),
  ]);
  // A caller of evaluateTimestampToken gets a subset failure back, and verifyTimestampToken raises it.
  const token = rsa.issue(imprint, { at: T, crls: [listed(rsa, { reason: 4, revokedAt: T })] }),
    subset = (coverage) =>
      outcome(() =>
        verifyTimestampToken(
          token,
          { ...rsa.trust, imprint, at: DEADLINE, postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1' },
          undefined,
          { policy: classicalDeadlinePolicy({ classicalCoverage: coverage }) },
        ),
      );
  return Promise.all([
    ...checks,
    subset().then((value) => assert.equal(value, SUBSET)),
    subset(classicalCoverage).then((value) => assert.equal(value, REVOKED)),
  ]);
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
for (const [format, run] of Object.entries({ CMS: runDemo, MDOC: runFoundationDemo }))
  test(`the document timestamp of ${format} packages and preserved documents`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: T * 1000 });
    let ran = false;
    await run({
      trustedTime: true,
      activationMode: 'HUMAN_WEBAUTHN',
      onComplete: async (r) => {
        const issuer = crlIssuer(),
          tsa = authority({ issuer }),
          other = authority({ issuer, serial: 22 }),
          twin = authority({ issuer, serial: 23, key: tsa.key }),
          imprint = documentTimestampImprint(format, r.bundle.objects),
          U = T + 10,
          H = T + 16,
          K = T + 20;
        const setting = (from) => {
          const authorityResolver = appoint(
            r.trust.authorityResolver,
            r.trust.trustDomainID,
            from.certificate,
          );
          return {
            authorityResolver,
            trustAt: (knowledgeTime, timestamp, changes) => ({
              ...r.trust,
              knowledgeTime,
              timestamp: { ...from.trust, status: () => true, ...timestamp },
              authorityResolver,
              ...changes,
            }),
            tokenWith: (entry) =>
              from.issue(imprint, {
                at: U,
                crls: entry && [listed(from, entry, { thisUpdate: T + 15 })],
              }),
          };
        };
        const { authorityResolver, trustAt, tokenWith } = setting(tsa),
          bundleOf = (token) =>
            createEvidencePackage(
              r.bundle.plan.profile,
              r.bundle.objects.map((leaf) =>
                leaf.type === 'DocumentTimestamp' ? evidenceLeaf(leaf.type, token) : leaf,
              ),
            ),
          evaluate = (bundle, trust) =>
            shown(createVerifier({ format, trust }).verify(c.dcbor(bundle)));
        for (const [entry, expected, proof] of [
          [undefined, VALID],
          [{ reason: 4, revokedAt: U }, REVOKED],
          [{ reason: 4, revokedAt: U + 1 }, VALID],
          [{ revokedAt: U }, REVOKED],
          [{ revokedAt: U + 2 }, NO_POE],
          // The relying party's own proof of the token bytes: before the revocation, and not before
          // the token itself.
          [{ revokedAt: U + 2 }, VALID, U + 1],
          [{ revokedAt: U + 2 }, NO_POE, U + 2],
          [{ revokedAt: U + 2 }, NO_POE, U - 1],
          [{ reason: 6, revokedAt: U }, HOLD],
          [{ reason: 6, revokedAt: U + 1 }, VALID],
        ]) {
          const token = tokenWith(entry),
            timestamp = proof && { proofOfExistence: { token, upperBound: proof } };
          assert.equal(evaluate(bundleOf(token), trustAt(K, timestamp)), expected);
        }
        // A proof for other token bytes shows nothing.
        const proofOfExistence = { token: tokenWith(), upperBound: U + 1 };
        assert.equal(
          evaluate(bundleOf(tokenWith({ revokedAt: U + 2 })), trustAt(K, { proofOfExistence })),
          NO_POE,
        );
        // A package with an unsupported schema version still shows a token that is INVALID, under
        // the relying party's own deadlines.
        const later = (bundle) => ({ ...bundle, schemaVersion: 99 }),
          unsupported = 'UNSUPPORTED/ECP_UNSUPPORTED_SCHEMA';
        for (const [entry, expected] of [
          [{ reason: 4, revokedAt: U }, REVOKED],
          [{ revokedAt: U + 2 }, unsupported],
        ])
          assert.equal(evaluate(later(bundleOf(tokenWith(entry))), trustAt(K)), expected);
        const classical = setting(authority({ issuer: crlIssuer('ed25519') })),
          revoked = bundleOf(classical.tokenWith({ reason: 4, revokedAt: U }));
        for (const [deadline, whole, partial] of [
          [K + 1, REVOKED, REVOKED],
          [K, UNPROVEN, unsupported],
        ]) {
          const trust = classical.trustAt(K, undefined, {
            classicalDeadlines: { ed25519: deadline },
          });
          assert.equal(evaluate(revoked, trust), whole);
          assert.equal(evaluate(later(revoked), trust), partial);
        }
        // Coverage of the CRL makes the token INVALID, also where the TSA key is not selected.
        const rsaSetting = setting(
            authority({
              issuer: crlIssuer('ed25519'),
              key: generateKeyPairSync('rsa', { modulusLength: 2048 }),
            }),
          ),
          unselected = bundleOf(rsaSetting.tokenWith({ reason: 4, revokedAt: U }));
        for (const [classicalCoverage, expected] of [
          [undefined, SUBSET],
          [({ role }) => role === 'TSA_REVOCATION_LIST' && { coverUpperBound: U }, REVOKED],
        ]) {
          const trust = rsaSetting.trustAt(
            K,
            { postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1' },
            { classicalDeadlines: { ed25519: K }, classicalCoverage },
          );
          assert.equal(evaluate(unselected, trust), expected);
          // Without the checks that are repeated after a failure.
          if (format === 'CMS')
            assert.equal(
              await outcome(() =>
                verifySignaturePackage(unselected, trust, undefined, {
                  reportAvailableChecks: false,
                }),
              ),
              expected,
            );
        }

        const classicallyListed = authority({ issuer: crlIssuer('ed25519'), serial: 24 });
        const preserved = async (
          entry,
          archives,
          { proof, proofToken, trust, coverage, currentCoverage, from, status, current } = {},
        ) => {
          const { tokenWith, trustAt, authorityResolver } = from ?? setting(tsa),
            token = tokenWith(entry),
            originalBytes = c.dcbor(bundleOf(token)),
            timestamp = proof && {
              proofOfExistence: { token: proofToken ?? token, upperBound: proof },
            };
          let evidenceRecord;
          for (const [archive, at, listing, accuracy] of archives) {
            const options = {
              tsa: archive.tsa({
                at,
                accuracy,
                crls: listing && [listed(archive, listing, { thisUpdate: T + 15 })],
              }),
            };
            evidenceRecord = evidenceRecord
              ? await renewERS(evidenceRecord, originalBytes, options)
              : await createERS(originalBytes, options);
          }
          return verifyPreservedDocument({
            format,
            originalBytes,
            currentBytes: current
              ? c.dcbor(bundleOf(current[0].tokenWith(current[1])))
              : originalBytes,
            evidenceRecord,
            preservationPolicy: policyFor([tsa, other, twin, classicallyListed], {
              at: K,
              trust,
              ...coverage,
            }),
            historicalTrust: trustAt(H, timestamp, coverage),
            currentTrust: (current?.[0].trustAt ?? trustAt)(K, timestamp, {
              ...coverage,
              ...currentCoverage,
            }),
            authorityResolver,
            historicalKnowledgeTime: H,
            currentKnowledgeTime: K,
            originalStatusProof: await status?.(originalBytes, trustAt(H)),
          });
        };
        // In a preserved document the evidence record proves when the token existed, but not with
        // an archive timestamp under the key that is in doubt.
        for (const [entry, archives, atH, atK = atH, proof] of [
          [undefined, [[tsa, T + 12]], VALID],
          [{ reason: 4, revokedAt: T + 14 }, [[tsa, T + 12]], VALID],
          [{ revokedAt: T + 14 }, [[other, T + 13]], VALID],
          [{ revokedAt: T + 14 }, [[other, T + 14]], NO_POE],
          [{ revokedAt: T + 14 }, [[tsa, T + 12]], NO_POE],
          [{ revokedAt: T + 14 }, [[twin, T + 12]], NO_POE],
          // The relying party proves the document timestamp, but not the whole bytes.
          [{ revokedAt: T + 14 }, [[twin, T + 12]], NO_POE, VALID, T + 13],
          [{ revokedAt: T + 14 }, [[other, T + 12]], VALID, VALID, T + 13],
          [{ revokedAt: T + 14 }, [[twin, T + 12]], NO_POE, NO_POE, T + 14],
          // The relying party's proof is later than H.
          [{ revokedAt: T + 19 }, [[twin, T + 12]], NO_POE, VALID, T + 18],
          [
            { revokedAt: T + 14 },
            [
              [twin, T + 11],
              [other, T + 13],
            ],
            VALID,
          ],
          // The archive timestamp under another key is later than H.
          [
            { revokedAt: T + 18 },
            [
              [twin, T + 11],
              [other, T + 17],
            ],
            NO_POE,
            VALID,
          ],
          // The key of the archive timestamp is in doubt too, and only the one of the document
          // timestamp says that it is from before that.
          [
            { revokedAt: T + 14 },
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [tsa, T + 13],
            ],
            NO_POE,
          ],
          // Without a CRL in the document timestamp its key can say so.
          [
            undefined,
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [tsa, T + 13],
            ],
            VALID,
          ],
        ]) {
          const result = await preserved(entry, archives, { proof });
          assert.deepEqual(
            [result.historicalAuthorization, result.currentAdmissibility].map(shown),
            [atH, atK],
            JSON.stringify([entry, archives.map(([, at]) => at - T), proof]),
          );
          assert.equal(
            result.overall,
            [atH, atK].every((x) => x === VALID) ? VALID : 'INDETERMINATE',
          );
        }
        // The CRL in the document timestamp puts the key of a renewal in doubt, also when the relying
        // party has its own proof of the document timestamp. The renewal proves nothing then.
        for (const [last, expected] of [
          [classicallyListed, VALID],
          [tsa, NO_POE],
          [twin, NO_POE],
        ]) {
          const result = await preserved(
            { revokedAt: T + 19 },
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [last, T + 14],
            ],
            { proof: T + 11 },
          );
          assert.deepEqual(
            [
              result.preservation,
              result.historicalBytesVisibility,
              result.historicalAuthorization,
              result.currentAdmissibility,
            ].map(shown),
            [expected, expected, expected, VALID],
          );
        }
        // The TSA certificate of the document timestamp has ended before H. An archive timestamp under
        // the key in doubt does not show that the token is from before that end either.
        const short = setting(authority({ issuer, serial: 25, key: tsa.key, notAfter: T + 13 })),
          EXPIRED = 'INDETERMINATE/DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE';
        for (const [entry, archive, proof, expected, atK = expected] of [
          [undefined, twin, undefined, VALID],
          [{ revokedAt: T + 14 }, other, undefined, VALID],
          [{ revokedAt: T + 14 }, twin, undefined, NO_POE],
          [{ revokedAt: T + 14 }, twin, T + 13, EXPIRED],
          [{ revokedAt: T + 14 }, twin, T + 12, NO_POE, VALID],
          [{ revokedAt: T + 14 }, other, T + 12, VALID],
        ]) {
          const result = await preserved(entry, [[archive, T + 12]], { from: short, proof });
          assert.deepEqual(
            [result.historicalAuthorization, result.currentAdmissibility].map(shown),
            [expected, atK],
          );
        }
        // The relying party's proof of other token bytes is not used.
        const otherBytes = await preserved({ revokedAt: T + 14 }, [[twin, T + 12]], {
          proof: T + 13,
          proofToken: tokenWith(),
        });
        assert.equal(shown(otherBytes.currentAdmissibility), NO_POE);
        // The upper bound of the second archive timestamp is later than H, but the third one covers
        // it and is not, so what its CRL shows is known at H. The fourth is later than H.
        const overlapping = await preserved(undefined, [
          [other, T + 12, { revokedAt: T + 19 }],
          [tsa, T + 13, { revokedAt: T + 25 }, 5],
          [tsa, T + 15],
          [classicallyListed, T + 19],
        ]);
        assert.deepEqual(
          [overlapping.preservation, overlapping.historicalBytesVisibility].map(shown),
          [VALID, NO_POE],
        );
        // Each row has the CRL of the document timestamp, the archive timestamps, and the results for
        // the record and for what is known at H.
        for (const [label, entry, archives, preservation, visibility, bound, options] of [
          [
            'the renewal proves nothing at H, and a later one does at K',
            { revokedAt: T + 19 },
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [tsa, T + 14],
              [classicallyListed, T + 17],
            ],
            VALID,
            NO_POE,
          ],
          [
            'a CRL in an archive timestamp that is later than H is not known at H',
            undefined,
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [tsa, T + 14],
              [tsa, T + 17, { revokedAt: K + 5 }],
              [classicallyListed, T + 18],
            ],
            VALID,
            VALID,
          ],
          [
            'one with an upper bound later than H proves nothing at H',
            { revokedAt: T + 25 },
            [
              [other, T + 12, { revokedAt: T + 19 }],
              [classicallyListed, T + 13, undefined, 5],
              [tsa, T + 15],
            ],
            VALID,
            NO_POE,
          ],
          [
            'the earliest bound is under a key in doubt',
            { revokedAt: T + 19 },
            [
              [other, T + 12, undefined, 3],
              [tsa, T + 13],
            ],
            VALID,
            VALID,
            T + 15,
          ],
          [
            'the same without a doubt',
            undefined,
            [
              [other, T + 12, undefined, 3],
              [tsa, T + 13],
            ],
            VALID,
            VALID,
            T + 13,
          ],
          ...[
            [undefined, REVOKED],
            [{ revokedAt: T + 19 }, UNPROVEN],
          ].map(([doubt, expected]) => [
            'a renewal under a key in doubt does not cover a classical CRL',
            doubt,
            [
              [classicallyListed, T + 12, { reason: 4, revokedAt: T + 12 }],
              [tsa, T + 13],
            ],
            expected,
            undefined,
            undefined,
            { coverage: { classicalDeadlines: { ed25519: H } } },
          ]),
          // The document timestamp of the original bytes and the one of the current bytes.
          ...[
            [[tsa, { revokedAt: T + 19 }], [other]],
            [[other], [tsa, { revokedAt: T + 19 }]],
          ].map(([[first, doubt], [last, listing]]) => [
            'the document timestamp is another one in the current bytes',
            doubt,
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [tsa, T + 14],
            ],
            NO_POE,
            undefined,
            undefined,
            { from: setting(first), current: [setting(last), listing] },
          ]),
          // Only the current trust has the proof that the classical CRL in the original bytes
          // existed before the deadline. The current bytes have another token of the same TSA.
          ...[
            [undefined, VALID],
            [({ role }) => role === 'TSA_REVOCATION_LIST' && { coverUpperBound: T + 15 }, NO_POE],
          ].map(([classicalCoverage, expected]) => [
            'the CRL in the original bytes counts under the current trust',
            { revokedAt: T + 19 },
            [
              [other, T + 12, { revokedAt: K + 5 }],
              [classicallyListed, T + 14],
            ],
            expected,
            undefined,
            undefined,
            {
              from: setting(classicallyListed),
              current: [setting(classicallyListed)],
              coverage: { classicalDeadlines: { ed25519: H } },
              currentCoverage: { classicalCoverage },
            },
          ]),
        ]) {
          const result = await preserved(entry, archives, options);
          assert.equal(shown(result.preservation), preservation, label);
          if (visibility) assert.equal(shown(result.historicalBytesVisibility), visibility, label);
          if (bound) assert.equal(result.preservation.proofOfExistenceUpperBound, bound, label);
        }
        // The proof fails here and not in the record. The result names the records all the same.
        {
          const elsewhere = { serial: 5, revokedAt: T + 14 },
            result = await preserved({ revokedAt: T + 14 }, [[twin, T + 12, elsewhere]]);
          assert.equal(shown(result.preservation), NO_POE);
          for (const part of ['originalProof', 'preservation'])
            assert.deepEqual(
              result[part].unevaluatedRevocation,
              [{ chain: 0, timestamp: 0, crls: 1, ocsp: 0, other: 0 }],
              part,
            );
        }
        // A CRL in the document timestamp of the current bytes is known at K only. It changes
        // neither what proves the original bytes at H nor when they existed.
        for (const [entry, archives, listing, proof, preservation, times] of [
          [
            { revokedAt: T + 14 },
            [
              [twin, T + 12],
              [other, T + 14],
            ],
            other,
            T + 13,
            NO_POE,
            [T + 12, T + 14],
          ],
          [
            { revokedAt: T + 14 },
            [
              [twin, T + 12],
              [other, T + 14],
              [classicallyListed, T + 15],
            ],
            other,
            T + 13,
            VALID,
            [T + 12, T + 14],
          ],
          // Only the evidence record shows that the document timestamp is from before the doubt.
          [{ revokedAt: T + 19 }, [[other, T + 12]], other, undefined, NO_POE, [T + 12]],
          // The second archive timestamp proves the first one at H, and the third at K.
          [
            undefined,
            [
              [other, T + 12, { revokedAt: T + 18 }],
              [tsa, T + 13],
              [classicallyListed, T + 17],
            ],
            tsa,
            undefined,
            VALID,
            [T + 12],
          ],
        ]) {
          const from = setting(tsa),
            asked = [],
            result = await preserved(entry, archives, {
              proof,
              current: [setting(listing), { revokedAt: T + 14 }],
              from: {
                ...from,
                authorityResolver(query) {
                  if (query.role === 'STATUS_AUTHORITY' && query.knowledgeTime === H)
                    asked.push(query.stateTime);
                  return from.authorityResolver(query);
                },
              },
            });
          assert.deepEqual(
            [
              result.preservation,
              result.historicalBytesVisibility,
              result.historicalAuthorization,
            ].map(shown),
            [preservation, VALID, VALID],
          );
          if (format === 'CMS')
            assert.deepEqual([...new Set(asked.filter((time) => time > T))].sort(), times);
        }
        // Nor does it change what covers a classical signature in the original bytes. The document
        // timestamp there is classical too, so only the evidence record covers it, at H by its
        // first timestamp.
        for (const [first, current, expected] of [
          [T + 12, undefined, VALID],
          [T + 12, [setting(tsa), { revokedAt: T + 14 }], VALID],
          [T + 14, undefined, 'INDETERMINATE/CLASSICAL_DEADLINE_NO_POE'],
        ]) {
          const result = await preserved(
            undefined,
            [
              [twin, first],
              [other, T + 15],
            ],
            {
              from: rsaSetting,
              current,
              coverage: { classicalDeadlines: { 'ecdsa-p256': T + 14 } },
            },
          );
          assert.deepEqual(
            [
              result.preservation,
              result.historicalBytesVisibility,
              result.historicalAuthorization,
            ].map(shown),
            [VALID, VALID, expected],
          );
        }
        // What the CRL in the first archive timestamp shows is judged at H too.
        for (const [archives, visibility, preservation = VALID] of [
          [[[other, T + 12, { reason: 4, revokedAt: T + 13 }]], VALID, ENDED],
          [[[other, T + 12, { reason: 4, revokedAt: T + 12 }]], REVOKED, REVOKED],
          [[[other, T + 12, { reason: 6, revokedAt: T + 12 }]], HOLD, HOLD],
          [
            [
              [other, T + 12, { revokedAt: T + 18 }],
              [tsa, T + 13],
            ],
            VALID,
          ],
          [
            [
              [other, T + 12, { revokedAt: T + 18 }],
              [tsa, T + 17],
            ],
            NO_POE,
          ],
        ]) {
          const result = await preserved(undefined, archives);
          assert.deepEqual(
            [result.originalProof, result.historicalBytesVisibility, result.preservation].map(
              shown,
            ),
            [VALID, visibility, preservation],
          );
          assert.equal(shown(result.historicalAuthorization), visibility);
        }
        // One source is asked once about one CRL, at H and at K together, whether the CRL is in the
        // archive timestamp or in the document timestamp.
        for (const [entry, archives, options, preservation] of [
          [undefined, [[classicallyListed, T + 12, { reason: 4, revokedAt: T + 13 }]], {}, ENDED],
          [{ reason: 4, revokedAt: T + 14 }, [[other, T + 12]], { from: classical }, VALID],
        ]) {
          const asked = [],
            result = await preserved(entry, archives, {
              ...options,
              coverage: {
                classicalDeadlines: { ed25519: H },
                classicalCoverage({ role, signatureHash }) {
                  if (role === 'TSA_REVOCATION_LIST') asked.push(signatureHash);
                  return { coverUpperBound: T + 15 };
                },
              },
            });
          assert.equal(shown(result.preservation), preservation);
          assert.equal(shown(result.currentAdmissibility), VALID);
          assert.equal(asked.length, 1);
        }
        // The checks after a failure read the same CRL again and do not ask again.
        {
          const asked = [],
            trust = classical.trustAt(K, undefined, {
              classicalDeadlines: { ed25519: K },
              classicalCoverage({ role }) {
                asked.push(role);
                return { coverUpperBound: U };
              },
            });
          assert.equal(
            evaluate(bundleOf(classical.tokenWith({ revokedAt: U + 2 })), trust),
            NO_POE,
          );
          assert.deepEqual(asked, ['TSA_REVOCATION_LIST']);
        }
        // The separate proof of the original status is part of the same verification.
        if (format === 'CMS') {
          const asked = [],
            listing = { reason: 4, revokedAt: T + 30 },
            coverage = {
              classicalDeadlines: { ed25519: T + 12 },
              classicalCoverage({ role }) {
                asked.push(role);
                return { coverUpperBound: T + 11 };
              },
            },
            deadlines = { [p.OID.sha512]: END, [p.OID.sha256]: END },
            /** The proof of the status by one token of `archive`. */
            statusProof = (archive, options, changes) => async (originalBytes, trust) => {
              const context = originalStatusContext(format, originalBytes, trust),
                signer = p.parseCertificate(context.certificate);
              return {
                evidenceRecord: await createERS(context.cms, { tsa: archive.tsa(options) }),
                preservationPolicy: policyFor([archive], { at: K, ...changes }),
                protectionTrust: {
                  keyDeadlines: { [c.keyID(signer.publicKey).toString('hex')]: END },
                  algorithmDeadlines: { [c.ALG['ml-dsa-65'].oid]: END, [signer.algorithm]: END },
                  hashDeadlines: deadlines,
                },
              };
            },
            result = await preserved(undefined, [[classicallyListed, T + 12, listing]], {
              coverage,
              status: statusProof(
                classicallyListed,
                {
                  at: T + 12,
                  crls: [listed(classicallyListed, listing, { thisUpdate: T + 15 })],
                },
                coverage,
              ),
            });
          assert.deepEqual([result, result.originalStatusProof].map(shown), [VALID, VALID]);
          assert.deepEqual(asked, ['TSA_REVOCATION_LIST']);
          // The archive timestamp that is not in doubt gives the later bound. The authority of the
          // status has to hold there and at the bound of the first one, but not later than the
          // status is proven by its own record.
          for (const [first, second, proven, expected, times, probe] of [
            [T + 12, T + 14, T + 15, VALID, [T + 12, T + 14], T + 14],
            [T + 12, T + 14, T + 13, VALID, [T + 12, T + 13], T + 13],
            [T + 12, T + 14, T + 11, VALID, [T + 11], T + 11],
            [T - 5, T + 14, T + 11, 'INVALID/HISTORICAL_STATUS_PROOF_TIME', []],
          ]) {
            const from = setting(tsa),
              queries = [],
              late = await preserved(
                { revokedAt: T + 14 },
                [
                  [twin, first],
                  [other, second],
                ],
                {
                  proof: T + 13,
                  status: statusProof(other, { at: proven }),
                  from: {
                    ...from,
                    authorityResolver(query) {
                      if (query.role === 'STATUS_AUTHORITY' && query.knowledgeTime === H)
                        queries.push([isRevocationProbe(query), query.stateTime]);
                      return from.authorityResolver(query);
                    },
                  },
                },
              ),
              later = (probes) =>
                queries.filter(([is, time]) => is === probes && time > T).map(([, time]) => time);
            assert.deepEqual(
              [late.historicalBytesVisibility, late.historicalAuthorization].map(shown),
              [VALID, expected],
            );
            assert.deepEqual([...new Set(later(false))], times);
            assert.deepEqual(
              [...new Set(late.originalStatusAdmission.map(({ B }) => B))],
              [probe ?? null],
            );
            if (probe) assert.deepEqual([...new Set(later(true))], [probe]);
          }
        }
        // A status that is not known at H does not hide what the CRL shows.
        const unknown = await preserved(
          undefined,
          [[other, T + 12, { reason: 4, revokedAt: T + 12 }]],
          {
            trust: {
              1: {
                status: ({ knowledgeTime }) =>
                  knowledgeTime !== H || { overall: 'INDETERMINATE', reason: 'STATUS_UNKNOWN' },
              },
            },
          },
        );
        assert.equal(shown(unknown.historicalBytesVisibility), REVOKED);
        // An INDETERMINATE result of the CRL does not hide a status.
        const refused = await preserved(
          undefined,
          [[other, T + 12, { reason: 6, revokedAt: T + 12 }]],
          {
            trust: {
              1: {
                status: ({ knowledgeTime }) =>
                  knowledgeTime !== H || { overall: 'INVALID', reason: 'STATUS_REVOKED' },
              },
            },
          },
        );
        assert.equal(shown(refused.historicalBytesVisibility), 'INVALID/STATUS_REVOKED');
        // The record no longer holds at K, but at H its first timestamp still counts alone.
        const ended = await preserved({ revokedAt: T + 14 }, [[other, T + 13]], {
          trust: { 1: { validUntil: T + 18 } },
        });
        assert.deepEqual(
          [ended.preservation, ended.historicalAuthorization, ended.currentAdmissibility].map(
            shown,
          ),
          [ENDED, VALID, NO_POE],
        );
        ran = true;
      },
    });
    assert(ran);
  });

test('the publication timestamps of an organization history', async (t) => {
  const f = await createIndependentOrganizationHistoryFixture();
  t.after(() => f.close());
  const tsa = crlAuthority({ notBefore: f.A - 600, notAfter: f.end }),
    { publication } = f.publicSourceConfiguration.retainedAuthorities,
    published = f.history[0].manifest.issuedAt,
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
    });
  publication.timestampAuthorities = [
    {
      certificate: tsa.certificate,
      issuerPublicKeyDER: c.spki(tsa.trust.issuerKey),
      policy: tsa.trust.policy,
      validFrom: f.A - 60,
      validUntil: f.end,
      knowledgeValidUntil: f.end,
      signatureProfile: 'EXTERNAL-RFC3161',
      trustedIssuerName: tsa.trust.trustedIssuerName,
    },
  ];
  // The publication authority must not be revoked at the knowledge time either, for any reason, so
  // the result is the same as with that time as `revokedAt` of the pin.
  const PUBLICATION = 'INVALID/ORG_HISTORY_PUBLICATION_REVOKED',
    COVERAGE = 'INDETERMINATE/ORG_HISTORY_PUBLICATION_COVERAGE',
    UNPUBLISHED = 'INDETERMINATE/HISTORY_KNOWLEDGE_COVERAGE',
    [pin] = publication.timestampAuthorities;
  for (const [entry, expected, thisUpdate = f.K, revokedAt, { at, ...limits } = {}] of [
    [undefined, VALID],
    [{ reason: 4, revokedAt: published }, REVOKED],
    [{ reason: 4, revokedAt: published }, VALID, f.K + 1],
    [undefined, REVOKED, undefined, published],
    ...[4, undefined].map((reason) => [{ reason, revokedAt: f.K }, PUBLICATION]),
    [undefined, PUBLICATION, undefined, f.K],
    [{ reason: 4, revokedAt: f.K + 1 }, VALID],
    [undefined, VALID, undefined, f.K + 1],
    [{ revokedAt: f.K + 1 }, NO_POE],
    [{ reason: 6, revokedAt: published }, HOLD],
    // A publication that is later than the knowledge time is left out, unless its CRL shows that
    // the token is not from before a revocation.
    [undefined, UNPUBLISHED, undefined, undefined, { at: f.K + 1 }],
    [{ reason: 6, revokedAt: published }, UNPUBLISHED, undefined, undefined, { at: f.K + 1 }],
    [{ reason: 4, revokedAt: published }, REVOKED, undefined, undefined, { at: f.K + 1 }],
    // A revocation comes before the end of the coverage.
    [undefined, COVERAGE, undefined, undefined, { knowledgeValidUntil: f.K }],
    [undefined, PUBLICATION, undefined, f.K, { knowledgeValidUntil: f.K }],
    [{ revokedAt: f.K }, PUBLICATION, undefined, undefined, { knowledgeValidUntil: f.K }],
  ]) {
    publication.timestampAuthorities = [{ ...pin, ...(revokedAt ? { revokedAt } : {}), ...limits }];
    const authorityHistory = f.history.map((item) => ({
        manifest: c.dcbor(item.manifest),
        signatures: item.signatures,
        publicationProof: tsa.issue(manifestPublicationImprint(item), {
          // `at` moves the last publication, and only that one has the CRL then.
          at: (item === f.history.at(-1) && at) || item.manifest.issuedAt,
          crls: entry &&
            (at === undefined || item === f.history.at(-1)) && [listed(tsa, entry, { thisUpdate })],
        }),
      })),
      source = createOrganizationHistorySource({
        configuration: f.publicSourceConfiguration,
        readKnowledge: () => ({ ...f.knowledge, authorityHistory }),
        publicationAuthorityResolver: appointment,
      });
    try {
      const result = createOrganizationHistoryVerifier({ source }).verify(f.input);
      assert.equal(
        shown(result),
        expected,
        JSON.stringify([entry, thisUpdate, revokedAt, at, limits]),
      );
    } finally {
      source.close();
    }
  }
});

test('a signature timestamp, a requested timestamp and an archive renewal', async () => {
  const signerRoot = c.generate('ml-dsa-87'),
    signer = c.generate('ml-dsa-65'),
    certificate = p.issueCertificate(
      {
        publicKey: signer.publicKey,
        serial: 31,
        issuer: p.name('Synthetic signer root'),
        subject: p.name('Synthetic signer'),
        profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
        notBefore: T - 600,
        notAfter: END,
      },
      signerRoot.privateKey,
    ),
    parsed = p.parseCertificate(certificate),
    signed = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.data)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(data))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
    ),
    signature = cryptoSign(null, signed, signer.privateKey),
    cms = c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(1),
          c.set(p.algID(p.OID.sha512)),
          c.seq(c.oid(p.OID.data)),
          c.der(0xa0, certificate),
          c.set(
            c.seq(
              c.integer(1),
              c.seq(parsed.issuer, c.integer(parsed.serial)),
              p.algID(p.OID.sha512),
              c.der(0xa0, c.parseDER(signed).value),
              c.seq(c.oid('2.16.840.1.101.3.4.3.18')),
              c.octet(signature),
            ),
          ),
        ),
      ),
    );
  for (const type of ['ml-dsa-87', 'ed25519'])
    for (const [entry, expected] of [
      [{ reason: 4, revokedAt: T }, REVOKED],
      [{ reason: 4, revokedAt: T + 5 }, VALID],
      [{ revokedAt: T + 5 }, NO_POE],
      [{ reason: 6, revokedAt: T }, HOLD],
    ]) {
      const tsa = authority({ issuer: crlIssuer(type) }),
        archive = authority({ serial: 22 }),
        crls = [listed(tsa, entry, { thisUpdate: T + 3 })],
        imprint = c.sha512(data);
      // An evidence record over the CMS says nothing about a token that is beside it.
      const verify = async (at, changes) =>
        outcome(async () =>
          verifyClassicalCMS(cms, {
            content: data,
            certificate,
            at,
            signatureTimestamp: {
              token: tsa.issue(c.sha512(signature), { at: T, crls }),
              trust: { ...tsa.trust, status: () => true },
            },
            evidenceRecord: {
              record: await createERS(cms, { tsa: archive.tsa({ at: T + 1 }) }),
              policy: policyFor([archive], { at }),
            },
            ...changes,
          }),
        );
      assert.equal(await verify(T + 2), VALID);
      assert.equal(await verify(T + 3), expected);
      if (type === 'ed25519') {
        assert.equal(await verify(DEADLINE), UNPROVEN);
        assert.equal(
          await verify(DEADLINE, { classicalCoverage: () => ({ coverUpperBound: T + 10 }) }),
          expected,
        );
      }
      if (type === 'ed25519') {
        // The same CRL is in the signature timestamp and in the evidence record.
        const asked = [];
        assert.equal(
          await verify(DEADLINE, {
            evidenceRecord: {
              record: await createERS(cms, { tsa: tsa.tsa({ at: T + 1, crls }) }),
              policy: policyFor([tsa], { at: DEADLINE }),
            },
            classicalCoverage({ role, signatureHash }) {
              if (role === 'TSA_REVOCATION_LIST') asked.push(signatureHash);
              return { coverUpperBound: T + 10 };
            },
          }),
          // The certificate of the last archive timestamp must not be revoked at the end.
          [REVOKED, HOLD].includes(expected) ? expected : ENDED,
        );
        assert.equal(asked.length, 1);
      }
      const requested = () =>
        requestTimestamp(imprint, {
          ...tsa.trust,
          endpoint: 'https://tsa.example.test/',
          nonce: 7n,
          at: T + 5,
          fetchImpl: async () => ({
            ok: true,
            headers: new Headers({ 'content-type': 'application/timestamp-reply' }),
            body: new Blob([
              c.seq(c.seq(c.integer(0)), tsa.issue(imprint, { at: T, nonce: 7n, crls })),
            ]).stream(),
          }),
        });
      assert.equal(await outcome(requested), expected);
      const appointed = (trustDomainID) => appoint(undefined, trustDomainID, tsa.certificate);
      for (const [resolver, time, renewed] of [
        [appointed, T, expected],
        // The renewal came too late, or its authority is not admitted: a CRL does not hide that.
        [appointed, T + 4, expected === REVOKED ? REVOKED : 'INVALID/ARCHIVE_RENEWAL_LATE'],
        [
          () => () => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }),
          T,
          expected === REVOKED ? REVOKED : 'INVALID/AUTHORITY_REVOKED',
        ],
      ])
        assert.equal(await renew(resolver, time), renewed);
      if (type === 'ed25519') {
        const rsa = authority({
          issuer: tsa.issuer,
          key: generateKeyPairSync('rsa', { modulusLength: 2048 }),
        });
        assert.equal(
          await renew((domain) => appoint(undefined, domain, rsa.certificate), T, {
            tsa: rsa,
            postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1',
          }),
          expected === REVOKED ? REVOKED : SUBSET,
        );
      }
      async function renew(resolver, time, { tsa: from = tsa, ...selection } = {}) {
        const journal = new Journal();
        let clock = T + 1;
        try {
          const trustDomainID = c.random(),
            operationID = c.random(),
            renewal = new ArchiveRenewalCoordinator({
              journal,
              store: new ArchivePublicationStore(journal, {
                validatePublication: () => ({ overall: 'VALID' }),
              }),
              clock: () => clock,
              timestampTrust: {
                ...from.trust,
                ...selection,
                trustDomainID,
                authorityResolver: resolver(trustDomainID),
              },
              requestTimestamp: async () => {
                clock = time + 5;
                return from.issue(imprint, { at: time, nonce: 9n, crls });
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
          const result = await outcome(() =>
            renewal.renew({
              operationID,
              archiveID: 'document',
              previousHash: null,
              timestampRequest: der,
              protectionDeadline: T + 4,
            }),
          );
          assert.equal(
            renewal.result(operationID).status,
            result === VALID ? 'COMPLETED' : 'UNKNOWN_EXECUTION',
          );
          return result;
        } finally {
          journal.close();
        }
      }
    }
});
