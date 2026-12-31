// A TSA key that the relying party has registered as compromised or revoked puts every token under it
// in doubt. The token counts only when other evidence proves that it existed before that.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as cades from './cades.mjs';
import * as pades from './pades.mjs';
import {
  createERS,
  createXMLERS,
  evaluateERSOriginalProof,
  evaluateERSPreservation,
  renewERS,
  renewXMLERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  verifyXMLERSPreservation,
} from './archive.mjs';
import {
  AuthorityError,
  copyQueryMarks,
  createAuthorityResolver,
  existenceProbe,
  isRevocationProbe,
  markHistoryFailure,
  requireAuthority,
} from './authority-history.mjs';
import { decision as decideCAdES, epoch, fixture as cadesFixture } from './cades-fixtures.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { crlAuthority, crlIssuer } from './embedded-crl-fixtures.mjs';
import { runDemo } from './demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { originalStatusContext } from './original-status-proof.mjs';
import { decision as decidePAdES, padesFixture } from './pades-fixtures.mjs';
import { ArchivePublicationStore, ArchiveRenewalCoordinator } from './retained-authorities.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
  createVerifier,
} from './sdk/index.mjs';
import { Journal, readControl } from './state.mjs';
import { keyDoubt, keyDoubtedFrom, statusSource } from './status-result.mjs';
import { applicationFixture } from './timestamp-application-fixtures.mjs';
import { TimestampResponseVerifier } from './timestamp-service.mjs';
import { timestampRequest } from './timestamp.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';

const T = 1_796_083_200,
  NOW = T + 300,
  END = T + 90_000,
  data = Buffer.from('a preserved document'),
  VALID = 'VALID',
  REVOKED = 'INVALID/AUTHORITY_REVOKED',
  NO_POE = 'INDETERMINATE/TSA_REVOKED_NO_POE',
  shown = ({ overall, reason }) => (overall === 'VALID' ? VALID : `${overall}/${reason}`),
  outcome = (run) => {
    try {
      const value = run();
      return value?.overall ? shown(value) : VALID;
    } catch (error) {
      return shown(verificationOutcome(error));
    }
  };
const issuer = crlIssuer(),
  authority = (serial, key, encoding) =>
    crlAuthority({
      issuer,
      serial,
      notBefore: T - 600,
      notAfter: END,
      ...(key ? { key } : {}),
      ...encoding,
    }),
  A = authority(21),
  C = authority(23),
  ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }),
  rsa = generateKeyPairSync('rsa', { modulusLength: 3072 }),
  // S is another certificate for the key of A, and D one for the key of C.
  tsas = {
    A,
    B: authority(22),
    C,
    S: authority(25, A.key),
    D: authority(26, C.key),
    // P and Q have one key, and their certificates encode its point in two forms.
    P: authority(27, ec),
    Q: authority(28, ec, { compressed: true }),
    R: authority(29, rsa),
    // L has the key of A too, and its certificate starts at +50.
    L: authority(30, A.key, { notBefore: T + 50 }),
    // So has M, and its certificate starts at +12.
    M: authority(32, A.key, { notBefore: T + 12 }),
    // The key of X cannot be read.
    X: authority(33, undefined, { composite: true }),
  },
  keyOf = (name) => (name === 'S' ? 'A' : name);
/** A status source with the time from which each key is revoked, and the time when that is known. */
const register =
  (
    revoked,
    known = 0,
    registered = keyOf,
    answer = { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
  ) =>
  (name) =>
  ({ stateTime, knowledgeTime }) =>
    knowledgeTime >= T + known && stateTime >= T + (revoked[registered(name)] ?? Infinity)
      ? answer
      : { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' };
const policyFor = (status, changes) => ({
  at: NOW,
  dataValidUntil: END,
  hashValidUntil: { [p.OID.sha512]: END, [p.OID.sha256]: END },
  resolveTimestamp(token) {
    const [name, { trust }] = Object.entries(tsas).find(([, tsa]) =>
      token.includes(tsa.certificate),
    );
    return { ...trust, validUntil: END, status: status(name) };
  },
  ...changes,
});
const formats = {
  DER: [createERS, renewERS, verifyERSPreservation],
  XML: [createXMLERS, renewXMLERS, verifyXMLERSPreservation],
};
/** Each layer is the authority and its time after T, then `+n` for an accuracy of n seconds. */
async function recordOf([create, renew], layers) {
  let record;
  for (const layer of layers.split(' ')) {
    const [, name, at, accuracy = 0] = /^([A-Z])(\d+)(?:\+(\d+))?$/.exec(layer),
      tsa = tsas[name].tsa({ at: T + Number(at), accuracy: Number(accuracy) });
    record = record ? await renew(record, data, { tsa }) : await create(data, { tsa });
  }
  return record;
}

test('the preservation of an evidence record', async (t) => {
  for (const [label, layers, revoked, expected] of [
    ['nothing is registered', 'A0 B100', {}, VALID],
    ['one second after the bound of the next layer', 'A0 B100', { A: 101 }, VALID],
    ['at the bound of the next layer', 'A0 B100', { A: 100 }, NO_POE],
    ['one second before it', 'A0 B100', { A: 99 }, NO_POE],
    ['one second after its own time', 'A0 B100', { A: 1 }, NO_POE],
    ['at its own time', 'A0 B100', { A: 0 }, REVOKED],
    ['the upper bound of the next layer counts', 'A0 B95+5', { A: 101 }, VALID],
    ['and not the time in it', 'A0 B95+5', { A: 100 }, NO_POE],
    ['no layer follows', 'A0', { A: 1 }, NO_POE],
    ['no layer follows the last one', 'A0 B100', { B: 101 }, NO_POE],
    ['at the knowledge time', 'A0 B100', { B: 300 }, NO_POE],
    ['one second after it', 'A0 B100', { B: 301 }, VALID],
    ['a layer under the same key', 'A0 S100', { A: 101 }, NO_POE],
    ['the same key, then another one', 'A0 S100 C200', { A: 201 }, VALID],
    ['the same key, then another one too late', 'A0 S100 C200', { A: 200 }, NO_POE],
    ['two keys in doubt do not prove each other', 'A0 B100', { A: 150, B: 150 }, NO_POE],
    ['one of them is proven', 'A0 B100 C200', { A: 101, B: 201 }, VALID],
    ['it is proven too late', 'A0 B100 C200', { A: 101, B: 200 }, NO_POE],
    ['the layer that is not proven is a later one', 'A0 B100 S120', { A: 150 }, NO_POE],
  ])
    await t.test(`${label}: ${layers}`, async () => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, layers),
          verify = (status) => outcome(() => functions[2](record, data, policyFor(status)));
        assert.equal(verify(register(revoked)), expected, format);
        // What is registered after the knowledge time is not known there.
        assert.equal(verify(register(revoked, 301)), VALID, format);
      }
    });
});

test('a revocation registered for one certificate concerns its key', async (t) => {
  // S and A are certificates of one key, and each source answers for one certificate only.
  const own = (name) => name;
  for (const [label, layers, revoked, expected] of [
    ['a renewal under the same key proves nothing', 'A0 S100', { A: 101 }, NO_POE],
    ['also when the later certificate is registered', 'A0 S100', { S: 101 }, NO_POE],
    ['the layer was made after the revocation', 'A0 S100', { A: 50 }, REVOKED],
    ['at its own time', 'A0 S100', { A: 100 }, REVOKED],
    ['the renewal is under another key', 'A0 B100', { A: 101 }, VALID],
    ['another key after both, in time', 'A0 S100 B200', { A: 201 }, VALID],
    ['another key after both, at the revocation', 'A0 S100 B200', { A: 200 }, NO_POE],
    ['another key between them', 'A0 B100 S200', { S: 201 }, NO_POE],
    ['another key between them, before the revocation', 'A0 B100 S200 C250', { S: 251 }, VALID],
    ['the earlier certificate is registered later', 'A0 S100 B200', { A: 210, S: 150 }, NO_POE],
    ['the earliest time counts', 'A0 S100 B200', { A: 150, S: 210 }, NO_POE],
    ...[['another form of the EC point', 'P', 'Q']].flatMap(([label, one, other]) => [
      [label, `${one}0 ${other}100 B200`, {}, VALID],
      [label, `${one}0 ${other}100 B200`, { [other]: 201 }, VALID],
      [label, `${one}0 ${other}100 B200`, { [other]: 150 }, NO_POE],
      [label, `${other}0 ${one}100 B200`, { [one]: 150 }, NO_POE],
      [label, `${one}0 ${other}100 B200`, { [one]: 100 }, REVOKED],
      [label, `${one}0 ${other}100 B200`, { [other]: 0 }, REVOKED],
    ]),
  ])
    await t.test(`${label}: ${layers}`, async () => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, layers);
        assert.equal(
          outcome(() => functions[2](record, data, policyFor(register(revoked, 0, own)))),
          expected,
          format,
        );
      }
    });
});

test('a revocation that one of several sources for a certificate knows', async (t) => {
  // Each token has its own source, and only one of them knows about A.
  for (const [layers, from, expected] of [
    ['A0 A100', 301, VALID],
    ['A0 A100', 150, NO_POE],
    ['A0 A100', 100, REVOKED],
    ['A0 A100 B200', 201, VALID],
    ['A0 A100 B200', 200, NO_POE],
    ['A0 A100 B200', 150, NO_POE],
    ['A0 A100 B200', 50, REVOKED],
    ['A0 B100 A200 C250', 251, VALID],
    ['A0 B100 A200 C250', 250, NO_POE],
  ])
    await t.test(`${layers}: ${from}`, async () => {
      for (const [format, functions] of Object.entries(formats)) {
        const record = await recordOf(functions, layers),
          verify = (knows) => {
            const { resolveTimestamp, ...policy } = policyFor(register({ A: from })),
              seen = [];
            return outcome(() =>
              functions[2](record, data, {
                ...policy,
                resolveTimestamp(token) {
                  const id = token.toString('hex');
                  if (!seen.includes(id)) seen.push(id);
                  const trust = resolveTimestamp(token);
                  return { ...trust, status: knows(seen.indexOf(id)) ? trust.status : () => true };
                },
              }),
            );
          };
        assert.equal(
          verify(() => false),
          VALID,
          format,
        );
        for (const [index, layer] of layers.split(' ').entries())
          if (layer.startsWith('A'))
            assert.equal(
              verify((asked) => asked === index),
              expected,
              `${format} ${index}`,
            );
      }
    });
});

test('a source that says false before its certificate starts', async () => {
  for (const [format, functions] of Object.entries(formats)) {
    // A0 is proven by +40, when the certificate of L is not valid yet.
    const record = await recordOf(functions, 'A0 B40 L100 B200');
    for (const [until, expected] of [
      [END, VALID],
      [T + 200, NO_POE],
    ])
      assert.equal(
        outcome(() =>
          functions[2](
            record,
            data,
            policyFor((name) =>
              name === 'L'
                ? ({ stateTime }) => stateTime >= T + 50 && stateTime < until
                : () => true,
            ),
          ),
        ),
        expected,
        `${format} ${until}`,
      );
  }
});

test('many timestamps under one key do not ask every source about every time', async () => {
  const layers = Array.from({ length: 40 }, (_, i) => `A${i * 2}`).join(' '),
    record = await recordOf(formats.DER, layers);
  for (const [revoked, expected] of [
    [{}, VALID],
    [{ A: 100 }, NO_POE],
    [{ A: 41 }, REVOKED],
  ]) {
    let asked = 0;
    const status = register(revoked);
    assert.equal(
      outcome(() =>
        verifyERSPreservation(
          record,
          data,
          policyFor((name) => (query) => {
            asked++;
            return status(name)(query);
          }),
        ),
      ),
      expected,
    );
    assert(asked < 40 * 10, `${asked} questions for ${expected}`);
  }
});

test('the first timestamp alone', async () => {
  const record = await recordOf(formats.DER, 'A0 B100'),
    evaluated = (revoked, known) =>
      evaluateERSOriginalProof(record, data, policyFor(register(revoked, known)));
  // This entry answers for the time in the timestamp only, and has no later knowledge time.
  assert.equal(
    verifyERSOriginalProof(record, data, policyFor(register({ A: 1 }))).proofOfExistenceUpperBound,
    T,
  );
  const against = (revoked, time, known = 1) => {
    const failure = evaluated(revoked, known).firstRevoked(time);
    return failure ? shown(verificationOutcome(failure)) : undefined;
  };
  assert.equal(against({ A: 1 }, NOW), NO_POE);
  assert.equal(against({ A: 0 }, NOW), REVOKED);
  assert.equal(against({ A: 301 }, NOW), undefined);
  assert.equal(against({ A: 50 }, T + 50), NO_POE);
  assert.equal(against({ A: 50 }, T + 49), undefined);
  assert.equal(against({ A: 50 }, T + 100, 200), undefined);
  // A source that knows only true and false.
  const plain = policyFor(
      () =>
        ({ knowledgeTime }) =>
          knowledgeTime < NOW,
    ),
    { firstRevoked } = evaluateERSOriginalProof(record, data, plain);
  assert.equal(firstRevoked(NOW - 1), undefined);
  assert.equal(firstRevoked(NOW).code, 'ERS_TSA_STATUS');
  // A timestamp under a key in doubt gives no time to anything else.
  const { provenBy } = evaluateERSPreservation(record, data, policyFor(register({})));
  assert.equal(provenBy(NOW, []).existedBy, T);
  assert.equal(
    provenBy(NOW, [
      {
        publicKey: A.key.publicKey,
        against: () => new VerificationError('AUTHORITY_REVOKED', 'INVALID', 'time'),
      },
    ]).existedBy,
    T + 100,
  );
});

test('a key that cannot be read is not the key of another token', async () => {
  const failure = new VerificationError('AUTHORITY_REVOKED', 'INVALID', 'time'),
    [a, b] = [A.key.publicKey, tsas.B.key.publicKey];
  for (const [known, asked, same] of [
    [a, a, true],
    [a, b, false],
    [a, undefined, false],
    [undefined, a, false],
    [undefined, undefined, false],
  ]) {
    const sources = [{ publicKey: known, from: () => T, against: () => failure }];
    assert.equal(keyDoubt(sources, asked, NOW, NOW), same ? failure : undefined);
    assert.equal(keyDoubtedFrom(sources, asked, NOW), same ? T : undefined);
  }
  // A token whose signature is wrong tells nothing about its key, and its own fault is reported.
  const record = Buffer.from(await recordOf(formats.DER, 'A0 B100')),
    judged = () => {
      const told = [],
        policy = policyFor(register({})),
        result = outcome(() =>
          evaluateERSPreservation(record, data, policy, undefined, undefined, told),
        );
      return [result, told.map(({ publicKey }) => (publicKey.equals(a) ? 'A' : 'B'))];
    };
  assert.deepEqual(judged(), [VALID, ['A', 'B']]);
  record[record.length - 1] ^= 1;
  assert.deepEqual(judged(), ['INVALID/CMS_SIGNATURE', ['A']]);
});

test('the second question to the status source of a TSA', async (t) => {
  const record = await recordOf(formats.DER, 'A0 B100'),
    queries = [];
  verifyERSPreservation(
    record,
    data,
    policyFor((name) => (query) => {
      queries.push([name, query]);
      return true;
    }),
  );
  const common = (name, at) => ({
    certificate: tsas[name].certificate,
    genTime: T + at,
    knowledgeTime: NOW,
  });
  assert.deepEqual(queries, [
    ['A', { ...common('A', 0), stateTime: T }],
    ['B', { ...common('B', 100), stateTime: T + 100 }],
    ['B', { ...common('B', 100), stateTime: NOW, revocationProbe: true }],
    ['A', { ...common('A', 0), stateTime: T + 100, revocationProbe: true }],
  ]);
  const query = { certificate: A.certificate, genTime: T, stateTime: T, knowledgeTime: NOW },
    decision = (overall, reason) => () => ({ overall, reason });
  const good = { overall: 'VALID', reason: 'GOOD', evidenceAlgorithms: ['ML-DSA-87'] },
    later = (answer, options) =>
      statusSource(
        ({ revocationProbe }) => (revocationProbe ? answer() : good),
        query,
        'CODE',
        options,
      );
  for (const [label, answer, expected, options] of [
    ['true', () => true, VALID],
    ['VALID', decision('VALID', 'GOOD'), VALID],
    ['the end of the appointment', decision('INVALID', 'AUTHORITY_EXPIRED'), VALID],
    ['the end of the algorithm', decision('INVALID', 'AUTHORITY_ALGORITHM_EXPIRED'), VALID],
    ['a revocation', decision('INVALID', 'AUTHORITY_REVOKED'), NO_POE],
    ['another INVALID reason', decision('INVALID', 'KEY_LOST'), NO_POE],
    ['false', () => false, NO_POE],
    ['a stale status', decision('INDETERMINATE', 'STALE'), 'INDETERMINATE/STALE'],
    ['UNSUPPORTED', decision('UNSUPPORTED', 'OTHER'), 'UNSUPPORTED/OTHER'],
    [
      'an exception',
      () => {
        throw Error('offline');
      },
      'INDETERMINATE/CODE_UNAVAILABLE',
    ],
    // A history that is not usable says nothing about the key; another source with that reason does.
    [
      'an unusable history',
      () => markHistoryFailure({ overall: 'INVALID', reason: 'HISTORY_STATUS_CONFLICT' }),
      'INVALID/HISTORY_STATUS_CONFLICT',
    ],
    ['its reason alone', decision('INVALID', 'HISTORY_STATUS_CONFLICT'), NO_POE],
    ['no decision', () => undefined, 'INVALID/CODE_DECISION'],
    ['a promise', async () => true, 'INVALID/CODE_DECISION'],
    [
      'no declared algorithms under the subset',
      () => true,
      'INDETERMINATE/PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED',
      { postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1' },
    ],
  ])
    await t.test(label, () => {
      assert.equal(
        outcome(() => {
          const failure = later(answer, options).revokedBy(Infinity);
          if (failure) throw failure;
        }),
        expected,
      );
    });
  // It is not asked when the proof is not later than the bound of the token itself.
  assert.equal(later(() => assert.fail('asked')).revokedBy(T), undefined);
});

test('what a status source tells about the key of another token', () => {
  const query = { certificate: A.certificate, genTime: T, stateTime: T, knowledgeTime: NOW },
    say = (value) => () => {
      const [overall, reason = 'GOOD'] = value.split('/');
      return { overall, reason };
    },
    unusable = () => markHistoryFailure(say('INVALID/HISTORY_STATUS_CONFLICT')());
  for (const [label, first, probe, expected, reportsOpen] of [
    ['nothing against it', say(VALID), say(VALID), undefined],
    ['a revocation', say(VALID), say(REVOKED), REVOKED],
    ['a revocation at first', say(REVOKED), say(REVOKED), REVOKED],
    ['another INVALID reason', say(VALID), say('INVALID/KEY_LOST'), 'INVALID/KEY_LOST'],
    ['false', say(VALID), () => false, 'INVALID/CODE'],
    ['the end of the appointment', say(VALID), say('INVALID/AUTHORITY_EXPIRED'), undefined],
    ['a malformed answer', say(VALID), () => 'no', undefined],
    ['an unusable history', unusable, unusable, undefined],
    ['a revocation in an unusable history', unusable, say(REVOKED), REVOKED],
    ['a stale status', say(VALID), say('INDETERMINATE/STALE'), undefined],
    [
      'a stale status, reported',
      say(VALID),
      say('INDETERMINATE/STALE'),
      'INDETERMINATE/STALE',
      true,
    ],
    ['a stale status at first only', say('INDETERMINATE/STALE'), say(VALID), undefined, true],
  ]) {
    let asked = 0;
    const { against } = statusSource(
        (question) => {
          asked++;
          return (question.revocationProbe ? probe : first)();
        },
        query,
        'CODE',
        { reportsOpen },
      ),
      tell = (time) => {
        const failure = against(time);
        return failure && shown(verificationOutcome(failure));
      };
    assert.equal(tell(T + 100), expected, label);
    const before = asked;
    assert.equal(tell(T + 200), expected, label);
    // A revocation is not asked for again at a later time.
    if (expected?.startsWith('INVALID')) assert.equal(asked, before, label);
  }
});

test('the earliest CRL counts for a key', () => {
  const told = (tsa, from) => ({
    publicKey: p.parseCertificate(tsa.certificate).publicKey,
    from: () => from,
  });
  for (const times of [
    [3, 5],
    [5, 3],
  ])
    assert.equal(
      keyDoubtedFrom(
        [told(A, times[0]), told(tsas.S, times[1]), told(tsas.B, 1), told(A)],
        told(A).publicKey,
        NOW,
      ),
      3,
    );
});

test('the second question to an authority resolver', () => {
  const ask = (answer) =>
      outcome(() =>
        requireAuthority(
          () => answer,
          existenceProbe(
            { certificate: A.certificate, role: 'TIMESTAMP_AUTHORITY', knowledgeTime: NOW },
            NOW,
          ),
        ),
      ),
    invalid = (reason) => ({ overall: 'INVALID', reason });
  assert.equal(ask({ overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }), VALID);
  assert.equal(ask(invalid('AUTHORITY_EXPIRED')), VALID);
  assert.equal(ask(invalid('AUTHORITY_ALGORITHM_EXPIRED')), VALID);
  assert.equal(ask(invalid('AUTHORITY_REVOKED')), NO_POE);
  assert.equal(ask(invalid('AUTHORITY_ROLE')), NO_POE);
  assert.equal(ask({ overall: 'INVALID' }), NO_POE);
  assert.equal(
    ask({ overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_STALE' }),
    'INDETERMINATE/AUTHORITY_STATUS_STALE',
  );
  assert.equal(ask({ overall: 'UNSUPPORTED', reason: 'OTHER' }), 'UNSUPPORTED/OTHER');
  assert.equal(ask(undefined), 'INDETERMINATE/AUTHORITY_DECISION_MISSING');
  assert.throws(
    () =>
      requireAuthority(
        () => {
          throw Error('offline');
        },
        existenceProbe({ role: 'TIMESTAMP_AUTHORITY' }, NOW),
      ),
    (error) => error instanceof AuthorityError && error.overall === 'INDETERMINATE',
  );
  const probe = existenceProbe({ role: 'TIMESTAMP_AUTHORITY', stateTime: T }, NOW);
  assert(isRevocationProbe(probe));
  assert.deepEqual(probe, { role: 'TIMESTAMP_AUTHORITY', stateTime: NOW, revocationProbe: true });
  // A copy that a verifier makes for a resolver stays this question.
  for (const [copy, expected] of [
    [copyQueryMarks(probe, { ...probe }), NO_POE],
    [{ ...probe }, 'INVALID/KEY_LOST'],
  ])
    assert.equal(
      outcome(() => requireAuthority(() => invalid('KEY_LOST'), copy)),
      expected,
    );
});

test('the end of an appointment does not hide the status of the key', () => {
  const trustDomainID = c.sha256(Buffer.from('a trust domain')),
    scope = { trustDomainID },
    status = {
      authorityID: c.keyID(A.key.publicKey),
      trustDomainID,
      scope: 'AUTHORITY',
      status: 'GOOD',
      publishedAt: T,
      nextUpdate: NOW + 10,
    },
    ask = (changes, { role = 'TIMESTAMP_AUTHORITY', stateTime = NOW } = {}) =>
      outcome(() =>
        requireAuthority(
          createAuthorityResolver({
            trustDomainID,
            authorities: [
              {
                certificate: A.certificate,
                mode: 'CERTIFICATE',
                knownAt: T,
                validFrom: T - 600,
                validUntil: T + 100,
                roles: ['TIMESTAMP_AUTHORITY'],
                scopes: [scope],
                status,
                ...changes,
              },
            ],
          }),
          existenceProbe(
            { certificate: A.certificate, role, scope, stateTime: T, knowledgeTime: NOW },
            stateTime,
          ),
        ),
      ),
    answer = (overall, reason) => () => ({ overall, reason });
  for (const ends of [{}, { validUntil: NOW + 1, algorithmValidUntil: T + 100 }])
    for (const [changes, expected] of [
      [{}, VALID],
      [{ status: () => status }, VALID],
      [{ status: { ...status, nextUpdate: NOW } }, 'INDETERMINATE/AUTHORITY_STATUS_STALE'],
      [{ status: undefined }, 'INDETERMINATE/AUTHORITY_STATUS_MISSING'],
      [
        {
          status() {
            throw Error('offline');
          },
        },
        'INDETERMINATE/AUTHORITY_STATUS_UNAVAILABLE',
      ],
      [{ status: answer('INVALID', 'KEY_LOST') }, NO_POE],
      [{ status: answer('UNSUPPORTED', 'OTHER') }, 'UNSUPPORTED/OTHER'],
      [{ status: { ...status, status: 'REVOKED', effectiveTime: NOW } }, NO_POE],
    ])
      assert.equal(ask({ ...ends, ...changes }), expected, JSON.stringify([ends, changes]));
  // Nor does another role or scope, or a term that starts later. Only this question asks for it.
  const direct = (changes, query) =>
      shown(
        createAuthorityResolver({
          trustDomainID,
          authorities: [
            {
              certificate: A.certificate,
              mode: 'CERTIFICATE',
              knownAt: T,
              validFrom: T - 600,
              validUntil: NOW + 100,
              roles: ['TIMESTAMP_AUTHORITY'],
              scopes: [scope],
              status,
              ...changes,
            },
          ],
        })({
          certificate: A.certificate,
          role: 'TIMESTAMP_AUTHORITY',
          scope,
          stateTime: NOW,
          knowledgeTime: NOW,
          ...query,
        }),
      ),
    stale = { status: { ...status, nextUpdate: NOW } },
    lost = { status: answer('INVALID', 'KEY_LOST') };
  for (const [appointment, reason] of [
    [{ roles: ['STATUS_AUTHORITY'] }, 'INVALID/AUTHORITY_ROLE'],
    [{ scopes: [{ trustDomainID, profileID: 'another' }] }, 'INVALID/AUTHORITY_SCOPE'],
    [{ validFrom: NOW + 50 }, 'INVALID/AUTHORITY_NOT_YET_VALID'],
    [{ validUntil: T + 100 }, 'INVALID/AUTHORITY_EXPIRED'],
  ]) {
    const probe = { revocationProbe: true };
    assert.equal(direct(appointment, probe), reason);
    assert.equal(
      direct({ ...appointment, ...stale }, probe),
      'INDETERMINATE/AUTHORITY_STATUS_STALE',
      reason,
    );
    assert.equal(direct({ ...appointment, ...lost }, probe), 'INVALID/KEY_LOST', reason);
    for (const unasked of [{}, { revocationProbe: 1 }])
      assert.equal(direct({ ...appointment, ...stale }, unasked), reason);
  }
});

test('the question about the key of a TSA, for each combination of terms and statuses', () => {
  const trustDomainID = c.sha256(Buffer.from('a trust domain')),
    // A small key, because the resolver reads it for each combination.
    { publicKey } = generateKeyPairSync('ed25519'),
    publicKeyDER = c.spki(publicKey),
    scope = { trustDomainID },
    good = {
      authorityID: c.keyID(publicKey),
      trustDomainID,
      scope: 'AUTHORITY',
      status: 'GOOD',
      publishedAt: T,
      nextUpdate: NOW + 10,
    },
    answer = (overall, reason) => () => ({ overall, reason }),
    // The status of a record, and the outcome of an ordinary query when that record alone applies.
    STATUSES = {
      good: [good, VALID],
      ended: [answer('INVALID', 'AUTHORITY_EXPIRED'), 'INVALID/AUTHORITY_EXPIRED'],
      algorithm: [
        answer('INVALID', 'AUTHORITY_ALGORITHM_EXPIRED'),
        'INVALID/AUTHORITY_ALGORITHM_EXPIRED',
      ],
      stale: [{ ...good, nextUpdate: NOW }, 'INDETERMINATE/AUTHORITY_STATUS_STALE'],
      lost: [answer('INVALID', 'KEY_LOST'), 'INVALID/KEY_LOST'],
      revoked: [answer('INVALID', 'AUTHORITY_REVOKED'), REVOKED],
      unsupported: [answer('UNSUPPORTED', 'OTHER'), 'UNSUPPORTED/OTHER'],
      unknown: [{ ...good, status: 'UNKNOWN' }, 'INDETERMINATE/AUTHORITY_STATUS_UNKNOWN'],
      offline: [
        () => {
          throw Error('offline');
        },
        'INDETERMINATE/AUTHORITY_STATUS_UNAVAILABLE',
      ],
      missing: [undefined, 'INDETERMINATE/AUTHORITY_STATUS_MISSING'],
    },
    USUAL = ['good', 'ended', 'algorithm'],
    BAD = ['lost', 'revoked', 'unsupported', 'unknown', 'offline', 'missing'],
    TERMS = { past: [0, 50], now: [50, 400], next: [350, 400] },
    names = Object.keys(STATUSES),
    // Whether a token that existed by the time in question counts.
    passes = (result) =>
      [VALID, 'INVALID/AUTHORITY_EXPIRED', 'INVALID/AUTHORITY_ALGORITHM_EXPIRED'].includes(result),
    bySet = new Map();
  const ordinary = (records, role) => {
    if (records.some(([, status]) => status === 'revoked')) return REVOKED;
    if (role !== 'TIMESTAMP_AUTHORITY') return 'INVALID/AUTHORITY_ROLE';
    const active = records.filter(([term]) => term === 'now').map(([, s]) => STATUSES[s][1]);
    if (!active.length)
      return records.every(([term]) => term === 'next')
        ? 'INVALID/AUTHORITY_NOT_YET_VALID'
        : 'INVALID/AUTHORITY_EXPIRED';
    return (
      ['INVALID', 'UNSUPPORTED']
        .map((overall) => active.find((outcome) => outcome.startsWith(overall)))
        .find(Boolean) ?? (active.length > 1 ? 'INDETERMINATE/AUTHORITY_CONFLICT' : active[0])
    );
  };
  const judge = (records, role = 'TIMESTAMP_AUTHORITY') => {
    const resolver = createAuthorityResolver({
        trustDomainID,
        authorities: records.map(([term, name]) => {
          const [from, until] = TERMS[term],
            [status] = STATUSES[name];
          return {
            publicKeyDER,
            mode: 'RAW_KEY',
            knownAt: T,
            validFrom: T + from,
            validUntil: T + until,
            algorithmValidUntil: END,
            roles: [role],
            scopes: [scope],
            ...(status ? { status } : {}),
          };
        }),
      }),
      query = {
        publicKeyDER,
        role: 'TIMESTAMP_AUTHORITY',
        scope,
        stateTime: NOW,
        knowledgeTime: NOW,
      },
      label = `${role}: ${records.map((record) => record.join(' ')).join(', ')}`,
      result = shown(resolver({ ...query, revocationProbe: true }));
    assert.equal(shown(resolver(query)), ordinary(records, role), label);
    // No other appointment hides a status that is not good.
    if (records.some(([, status]) => BAD.includes(status)))
      assert(!passes(result), `${label}: ${result}`);
    if (role !== 'TIMESTAMP_AUTHORITY') return;
    if (records.every(([, status]) => USUAL.includes(status)))
      assert(passes(result) !== records.every(([term]) => term === 'next'), `${label}: ${result}`);
    // The order of the records makes no difference.
    const set = records.map(String).sort().join();
    if (!bySet.has(set)) bySet.set(set, passes(result));
    assert.equal(passes(result), bySet.get(set), `${label}: ${result}`);
  };
  const records = Object.keys(TERMS).flatMap((term) => names.map((name) => [term, name]));
  for (const a of records)
    for (const b of records) {
      judge([a, b]);
      judge([a, b], 'STATUS_AUTHORITY');
    }
  // Three appointments, one in each term, in each order. Two statuses are left out, because the pairs
  // show that they count like others of their class.
  const some = names.filter((name) => !['algorithm', 'offline'].includes(name));
  for (const x of some)
    for (const y of some)
      for (const z of some) {
        const [a, b, d] = [
          ['past', x],
          ['now', y],
          ['next', z],
        ];
        for (const order of [
          [a, b, d],
          [a, d, b],
          [b, a, d],
          [b, d, a],
          [d, a, b],
          [d, b, a],
        ])
          judge(order);
      }
});

test('several appointments of one TSA', async (t) => {
  const trustDomainID = c.sha256(Buffer.from('a trust domain')),
    scope = { trustDomainID },
    status = (changes) => ({
      authorityID: c.keyID(A.key.publicKey),
      trustDomainID,
      scope: 'AUTHORITY',
      status: 'GOOD',
      publishedAt: T,
      nextUpdate: NOW + 10,
      ...changes,
    }),
    answer = (overall, reason) => ({ status: () => ({ overall, reason }) }),
    STALE = { status: status({ nextUpdate: NOW }) },
    OLD = answer('INDETERMINATE', 'AUTHORITY_STATUS_STALE'),
    UNKNOWN = { status: status({ status: 'UNKNOWN' }) },
    MISSING = { status: undefined },
    OFFLINE = {
      status() {
        throw Error('offline');
      },
    },
    LOST = answer('INVALID', 'KEY_LOST'),
    OTHER = answer('UNSUPPORTED', 'OTHER'),
    COMPROMISED = {
      status: status({ status: 'REVOKED', effectiveTime: NOW, compromiseStart: NOW }),
    },
    appointed = (from, until, changes) => ({
      certificate: A.certificate,
      mode: 'CERTIFICATE',
      knownAt: T,
      validFrom: T + from,
      validUntil: T + until,
      roles: ['TIMESTAMP_AUTHORITY'],
      scopes: [scope],
      status: status(),
      ...changes,
    }),
    raw = { mode: 'RAW_KEY', certificate: undefined, publicKeyDER: c.spki(A.key.publicKey) },
    resolverOf = (...authorities) =>
      createAuthorityResolver({
        trustDomainID,
        authorities: authorities.map((record) =>
          Object.fromEntries(Object.entries(record).filter(([, value]) => value !== undefined)),
        ),
      }),
    query = {
      certificate: A.certificate,
      role: 'TIMESTAMP_AUTHORITY',
      scope,
      stateTime: NOW,
      knowledgeTime: NOW,
    },
    first = (changes) => appointed(0, 100, changes),
    long = (changes) => appointed(0, 400, changes),
    second = (changes) => appointed(100, 400, changes),
    past = (changes) => appointed(100, 200, changes),
    next = (changes) => appointed(350, 400, changes),
    early = (changes) => appointed(0, 340, changes),
    // Good at the time in the token, and lost later.
    LOST_LATER = {
      status: ({ stateTime }) => (stateTime < T + 100 ? status() : LOST.status()),
    },
    ENDED = answer('INVALID', 'AUTHORITY_EXPIRED'),
    ENDED_LATER = {
      status: ({ stateTime }) => (stateTime < T + 100 ? status() : ENDED.status()),
    },
    CONFLICT = 'INDETERMINATE/AUTHORITY_CONFLICT',
    NOT_YET = 'INVALID/AUTHORITY_NOT_YET_VALID',
    IS_LOST = 'INVALID/KEY_LOST',
    EXPIRED = 'INVALID/AUTHORITY_EXPIRED',
    IS_STALE = 'INDETERMINATE/AUTHORITY_STATUS_STALE',
    IS_UNKNOWN = 'INDETERMINATE/AUTHORITY_STATUS_UNKNOWN';
  // The first answer is for an ordinary query and the second for the question about the key.
  for (const [label, authorities, ordinary, probed] of [
    ['one', [long()], VALID, VALID],
    ['two that overlap', [long(), second()], CONFLICT, VALID],
    ['a certificate and its key', [long(), second(raw)], CONFLICT, VALID],
    ['two, one of them stale', [long(STALE), second()], CONFLICT, VALID],
    ['the other one stale', [long(), second(STALE)], CONFLICT, VALID],
    ['a stale answer of a callback', [long(OLD), second()], CONFLICT, VALID],
    ['two that are stale', [long(STALE), second(STALE)], CONFLICT, IS_STALE],
    ['one of them unknown', [long(), second(UNKNOWN)], CONFLICT, IS_UNKNOWN],
    ['stale, unknown and good', [long(STALE), second(UNKNOWN), long()], CONFLICT, IS_UNKNOWN],
    [
      'one of them missing',
      [long(MISSING), second()],
      CONFLICT,
      'INDETERMINATE/AUTHORITY_STATUS_MISSING',
    ],
    [
      'one of them offline',
      [long(), second(OFFLINE)],
      CONFLICT,
      'INDETERMINATE/AUTHORITY_STATUS_UNAVAILABLE',
    ],
    ['one of them lost', [long(), second(LOST)], 'INVALID/KEY_LOST', 'INVALID/KEY_LOST'],
    ['one not supported', [long(OTHER), second()], 'UNSUPPORTED/OTHER', 'UNSUPPORTED/OTHER'],
    [
      'one that is wrong because it is stale',
      [long(answer('INVALID', 'AUTHORITY_STATUS_STALE')), second()],
      'INVALID/AUTHORITY_STATUS_STALE',
      'INVALID/AUTHORITY_STATUS_STALE',
    ],
    ['one of them compromised', [long(COMPROMISED), second()], REVOKED, REVOKED],
    ['one after the other', [first(), second()], VALID, VALID],
    ['the earlier one stale', [first(STALE), second()], VALID, VALID],
    ['the present one stale', [first(), second(STALE)], IS_STALE, VALID],
    ['both ended', [first(), past()], EXPIRED, EXPIRED],
    ['both ended, one of them stale', [first(STALE), past()], EXPIRED, EXPIRED],
    ['both ended and stale', [first(STALE), past(STALE)], EXPIRED, IS_STALE],
    ['none started, one of them stale', [next(STALE), next()], NOT_YET, NOT_YET],
    ['none started and stale', [next(STALE), next(STALE)], NOT_YET, IS_STALE],
    ['both ended, one of them unknown', [first(UNKNOWN), past()], EXPIRED, IS_UNKNOWN],
    [
      'the end of the algorithm',
      [long({ algorithmValidUntil: T + 200, ...STALE }), second()],
      'INVALID/AUTHORITY_ALGORITHM_EXPIRED',
      'INVALID/AUTHORITY_ALGORITHM_EXPIRED',
    ],
    [
      'the end of the algorithm beside an unknown status',
      [long({ algorithmValidUntil: T + 200 }), second(UNKNOWN)],
      'INVALID/AUTHORITY_ALGORITHM_EXPIRED',
      IS_UNKNOWN,
    ],
    // Only another appointment of the same identity for the same role and scope replaces a stale one.
    ['another role', [first(STALE), long({ roles: ['STATUS_AUTHORITY'] })], EXPIRED, IS_STALE],
    [
      'another scope',
      [first(STALE), long({ scopes: [{ trustDomainID, profileID: 'another' }] })],
      EXPIRED,
      IS_STALE,
    ],
    [
      'another certificate',
      [first(STALE), long({ certificate: tsas.S.certificate })],
      EXPIRED,
      IS_STALE,
    ],
    ['one that is not known yet', [first(STALE), long({ knownAt: NOW + 1 })], EXPIRED, IS_STALE],
    ['another role lost', [first(LOST), long({ roles: ['STATUS_AUTHORITY'] })], EXPIRED, IS_LOST],
    [
      'lost for another role',
      [first({ ...LOST, roles: ['STATUS_AUTHORITY'] }), second()],
      VALID,
      VALID,
    ],
    [
      'lost for another scope',
      [first({ ...LOST, scopes: [{ trustDomainID, profileID: 'another' }] }), second()],
      VALID,
      VALID,
    ],
    // The status of an appointment that is not in effect counts beside good ones that are.
    ...[
      ['lost', LOST, IS_LOST],
      ['not supported', OTHER, 'UNSUPPORTED/OTHER'],
      ['unknown', UNKNOWN, IS_UNKNOWN],
      ['offline', OFFLINE, 'INDETERMINATE/AUTHORITY_STATUS_UNAVAILABLE'],
      ['missing', MISSING, 'INDETERMINATE/AUTHORITY_STATUS_MISSING'],
      ['stale', STALE, VALID],
      ['compromised', COMPROMISED, REVOKED],
    ].flatMap(([name, changes, probed]) => {
      const ordinary = (otherwise) => (changes === COMPROMISED ? REVOKED : otherwise);
      return [
        [`an ended one ${name}`, [first(changes), second()], ordinary(VALID), probed],
        [
          `an ended one ${name}, two good`,
          [first(changes), second(), long()],
          ordinary(CONFLICT),
          probed,
        ],
        [`a later one ${name}`, [next(changes), early()], ordinary(VALID), probed],
        [
          `a later one ${name}, two good`,
          [next(changes), early(), past({ validUntil: T + 345 })],
          ordinary(CONFLICT),
          probed,
        ],
      ];
    }),
    ['an unknown and a lost one ended', [first(UNKNOWN), past(LOST), second()], VALID, IS_LOST],
    [
      'an unknown and an unsupported one',
      [first(UNKNOWN), next(OTHER), second()],
      VALID,
      'UNSUPPORTED/OTHER',
    ],
  ])
    await t.test(label, () => {
      const resolver = resolverOf(...authorities);
      assert.equal(shown(resolver(query)), ordinary);
      assert.equal(shown(resolver({ ...query, revocationProbe: true })), probed);
    });
  // The mark is one for the question about a TSA.
  const issuers = resolverOf(long({ roles: ['ISSUER'] }), second({ roles: ['ISSUER'] }));
  for (const mark of [{}, { revocationProbe: true }])
    assert.equal(shown(issuers({ ...query, ...mark, role: 'ISSUER' })), CONFLICT);
  // A timestamp from +10 in the first of two terms, at a time in both or in the second alone.
  const record = await recordOf(formats.DER, 'A10');
  for (const [authorities, at, expected] of [
    [[appointed(0, 50), appointed(15, 400)], 20, VALID],
    [[appointed(0, 50, STALE), appointed(50, 400)], 300, VALID],
    [[appointed(0, 50, STALE), appointed(50, 400, STALE)], 300, IS_STALE],
    [[appointed(0, 50), appointed(15, 400, COMPROMISED)], 300, NO_POE],
    [[appointed(0, 50, LOST_LATER), appointed(50, 400)], 300, NO_POE],
    [[appointed(0, 50, LOST_LATER), appointed(50, 400)], 99, VALID],
    [[appointed(0, 50, ENDED_LATER), appointed(50, 400, LOST_LATER)], 300, NO_POE],
    [[appointed(50, 400, LOST_LATER), appointed(0, 50, ENDED_LATER)], 300, NO_POE],
    [[appointed(0, 50, ENDED_LATER), appointed(50, 400)], 300, VALID],
    [[appointed(50, 400), appointed(0, 50, ENDED_LATER)], 300, VALID],
  ]) {
    // Until its status ends the first appointment has a good one.
    const resolver = resolverOf(...authorities);
    assert.equal(
      outcome(() =>
        verifyERSPreservation(
          record,
          data,
          policyFor(
            () => (query) =>
              resolver({
                ...query,
                role: 'TIMESTAMP_AUTHORITY',
                scope,
                ...(query.revocationProbe ? {} : { knowledgeTime: query.stateTime }),
              }),
            { at: T + at },
          ),
        ),
      ),
      expected,
    );
  }
});

test('the signature timestamp of a CMS has no proof in the evidence record', async () => {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    certificate = p.issueCertificate(
      {
        publicKey: key.publicKey,
        serial: 31,
        issuer: p.name('Synthetic document root'),
        subject: p.name('Synthetic document signer'),
        profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
        notBefore: T - 600,
        notAfter: END,
      },
      root.privateKey,
    ),
    parsed = p.parseCertificate(certificate),
    signed = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.data)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(data))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
    ),
    signature = c.sign(signed, key.privateKey),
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
    ),
    other = await createERS(cms, { tsa: tsas.B.tsa({ at: T + 100 }) }),
    same = await createERS(cms, { tsa: tsas.S.tsa({ at: T + 100 }) }),
    renewed = await renewERS(same, cms, { tsa: tsas.B.tsa({ at: T + 200 }) }),
    twice = await renewERS(await createERS(cms, { tsa: A.tsa({ at: T + 100 }) }), cms, {
      tsa: tsas.B.tsa({ at: T + 200 }),
    }),
    listing = async (from) =>
      renewERS(
        await createERS(cms, {
          tsa: tsas.S.tsa({
            at: T + 100,
            crls: [issuer.crl([{ serial: 25, revokedAt: T + from }], { thisUpdate: T + 260 })],
          }),
        }),
        cms,
        { tsa: tsas.B.tsa({ at: T + 200 }) },
      ),
    own = (name) => name;
  for (const [record, revoked, expected, recordKnows = revoked] of [
    [other, { A: 301 }, VALID],
    [other, { A: 300 }, NO_POE],
    // The record from T + 100 contains the CMS and not the token beside it.
    [other, { A: 101 }, NO_POE],
    [other, { A: 1 }, NO_POE],
    [other, { A: 0 }, REVOKED],
    // The first timestamp of the record is under another certificate of the same key.
    [renewed, {}, VALID],
    [renewed, { S: 301 }, VALID],
    [renewed, { S: 250 }, NO_POE],
    [renewed, { A: 250 }, NO_POE],
    [same, { A: 101 }, NO_POE],
    [same, { A: 100 }, REVOKED],
    // Only one of the two sources for the same certificate knows it.
    [twice, {}, VALID, {}],
    [twice, {}, VALID, { A: 301 }],
    [twice, {}, NO_POE, { A: 250 }],
    [twice, {}, REVOKED, { A: 0 }],
    [twice, { A: 301 }, VALID, {}],
    [twice, { A: 250 }, NO_POE, {}],
    [twice, { A: 100 }, REVOKED, {}],
    // Only a CRL in the record knows it.
    [await listing(250), {}, NO_POE],
  ])
    assert.equal(
      outcome(() =>
        verifyClassicalCMS(cms, {
          content: data,
          certificate,
          at: NOW,
          signatureTimestamp: {
            token: A.issue(c.sha512(signature), { at: T }),
            trust: { ...A.trust, status: register(revoked, 0, own)('A') },
          },
          evidenceRecord: { record, policy: policyFor(register(recordKnows, 0, own)) },
        }),
      ),
      expected,
      JSON.stringify([revoked, recordKnows]),
    );
  // The timestamp is later than the first one of the record, whose source alone knows it.
  const early = await renewERS(same, cms, { tsa: tsas.B.tsa({ at: T + 110 }) });
  for (const [from, expected] of [
    [120, REVOKED],
    [160, NO_POE],
    [301, VALID],
  ])
    assert.equal(
      outcome(() =>
        verifyClassicalCMS(cms, {
          content: data,
          certificate,
          at: NOW,
          signatureTimestamp: {
            token: A.issue(c.sha512(signature), { at: T + 150 }),
            trust: { ...A.trust, status: () => true },
          },
          evidenceRecord: { record: early, policy: policyFor(register({ S: from }, 0, own)) },
        }),
      ),
      expected,
      String(from),
    );
  // A timestamp whose own status is refused still tells the record what its source knows of the key.
  const STALE = { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_STALE' };
  for (const [record, from, expected] of [
    [same, 101, 'INDETERMINATE/AUTHORITY_STATUS_STALE'],
    [same, 100, REVOKED],
    [other, 100, 'INDETERMINATE/AUTHORITY_STATUS_STALE'],
  ])
    assert.equal(
      outcome(() =>
        verifyClassicalCMS(cms, {
          content: data,
          certificate,
          at: NOW,
          signatureTimestamp: {
            token: A.issue(c.sha512(signature), { at: T }),
            trust: {
              ...A.trust,
              status: ({ stateTime, ...query }) =>
                stateTime === T
                  ? STALE
                  : register({ A: from }, 0, own)('A')({ stateTime, ...query }),
            },
          },
          evidenceRecord: { record, policy: policyFor(register({})) },
        }),
      ),
      expected,
    );
});

test('a revocation registered under another RSA algorithm identifier', async () => {
  const trustDomainID = c.sha256(Buffer.from('a trust domain')),
    record = await recordOf(formats.DER, 'R0 B100'),
    // The key as one for RSASSA-PSS only. No timestamp under such a certificate is accepted.
    publicKeyDER = c.seq(
      c.seq(c.oid('1.2.840.113549.1.1.10')),
      c.parseDER(c.spki(rsa.publicKey)).children[1].raw,
    ),
    appointment = (publicKey, changes, from) => ({
      knownAt: T,
      validFrom: T - 600,
      validUntil: END,
      roles: ['TIMESTAMP_AUTHORITY'],
      scopes: [{ trustDomainID }],
      ...changes,
      status: {
        authorityID: c.keyID(publicKey),
        trustDomainID,
        scope: 'AUTHORITY',
        publishedAt: T,
        nextUpdate: END,
        ...(from === undefined
          ? { status: 'GOOD' }
          : { status: 'REVOKED', effectiveTime: T + from, compromiseStart: T + from }),
      },
    });
  assert(!c.equal(publicKeyDER, c.spki(rsa.publicKey)));
  for (const [from, expected] of [
    [undefined, VALID],
    [101, VALID],
    [100, NO_POE],
    [0, REVOKED],
  ]) {
    const resolver = createAuthorityResolver({
      trustDomainID,
      authorities: [
        appointment(rsa.publicKey, { mode: 'CERTIFICATE', certificate: tsas.R.certificate }),
        appointment(
          createPublicKey({ key: publicKeyDER, format: 'der', type: 'spki' }),
          {
            mode: 'RAW_KEY',
            publicKeyDER,
          },
          from,
        ),
      ],
    });
    assert.equal(
      outcome(() =>
        verifyERSPreservation(
          record,
          data,
          policyFor((name) =>
            name === 'R'
              ? (query) =>
                  resolver({ ...query, role: 'TIMESTAMP_AUTHORITY', scope: { trustDomainID } })
              : register({})(name),
          ),
        ),
      ),
      expected,
      String(from),
    );
  }
});

test('an archive renewal that is finished later', async () => {
  const imprint = c.sha512(data);
  async function renew(revoked, clockAfter) {
    const journal = new Journal();
    let clock = T;
    try {
      const status = register({ A: revoked })('A'),
        renewal = new ArchiveRenewalCoordinator({
          journal,
          store: new ArchivePublicationStore(journal, {
            validatePublication: () => ({ overall: 'VALID' }),
          }),
          clock: () => clock,
          timestampTrust: { ...A.trust, trustDomainID: c.random(), authorityResolver: status },
          requestTimestamp: async () => {
            clock = T + clockAfter;
            return A.issue(imprint, { at: T + 1, nonce: 9n });
          },
          buildPublication: (saved, evidenceRecord) => ({
            archiveID: saved.archiveID,
            previousHash: saved.previousHash,
            dataHash: imprint,
            evidenceRecord,
            history: [],
          }),
        });
      await renewal.renew({
        operationID: c.random(),
        archiveID: 'document',
        previousHash: null,
        timestampRequest: timestampRequest(imprint, { policy: A.trust.policy, nonce: 9n }).der,
        protectionDeadline: END,
      });
      return VALID;
    } catch (error) {
      return shown(verificationOutcome(error));
    } finally {
      journal.close();
    }
  }
  assert.equal(await renew(10, 9), VALID);
  assert.equal(await renew(10, 10), NO_POE);
  assert.equal(await renew(1, 9), REVOKED);
  assert.equal(await renew(2, 1), VALID);
});

test('a CRL in the token and the status source about the same key', async (t) => {
  const listed = (at) => [
      issuer.crl([{ serial: A.serial, revokedAt: T + at }], { thisUpdate: T + 250 }),
    ],
    record = async ([create, renew], at, crls) => {
      const first = await create(data, { tsa: A.tsa({ at: T, crls }) });
      return renew(first, data, { tsa: B.tsa({ at: T + at }) });
    },
    { B } = tsas;
  // The CRL also limits the time in which the timestamp can be renewed, which is INVALID. The
  // status source does not make that weaker, and neither source hides what the other one says.
  const LATE = 'INVALID/ERS_RENEWAL_LATE';
  for (const [byCRL, registered, expected] of [
    [101, undefined, VALID],
    [101, 101, VALID],
    [100, undefined, LATE],
    [100, 100, LATE],
    [1, 1, LATE],
    [1, 250, LATE],
    [250, 1, NO_POE],
    [250, 0, REVOKED],
    [1, 0, REVOKED],
    [undefined, 100, NO_POE],
    [undefined, 101, VALID],
  ])
    await t.test(`${byCRL} and ${registered}`, async () => {
      for (const [format, functions] of Object.entries(formats)) {
        const raw = await record(functions, 100, byCRL && listed(byCRL));
        assert.equal(
          outcome(() => functions[2](raw, data, policyFor(register({ A: registered })))),
          expected,
          format,
        );
      }
    });
});

for (const [format, run] of Object.entries({ CMS: runDemo, MDOC: runFoundationDemo }))
  test(`the document timestamp of a preserved ${format} document`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: T * 1000 });
    let ran = false;
    await run({
      trustedTime: true,
      activationMode: 'HUMAN_WEBAUTHN',
      onComplete: async (r) => {
        // The document timestamp is from U. S has the key of A.
        const U = 10,
          H = 16,
          K = 20,
          imprint = documentTimestampImprint(format, r.bundle.objects),
          bytesWith = (crls, tsa = A) =>
            c.dcbor(
              createEvidencePackage(
                r.bundle.plan.profile,
                r.bundle.objects.map((leaf) =>
                  leaf.type === 'DocumentTimestamp'
                    ? evidenceLeaf(leaf.type, tsa.issue(imprint, { at: T + U, crls }))
                    : leaf,
                ),
              ),
            ),
          authorityResolver = (query) =>
            query.role === 'TIMESTAMP_AUTHORITY'
              ? { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }
              : r.trust.authorityResolver(query),
          judge = async (
            layers,
            revoked,
            known,
            { crls, byResolver, archives, answer, archiveStatus, currently, unsure, reading } = {},
          ) => {
            // `archives` is what only the status sources of the archive timestamps know.
            const own = (name) => name,
              status = register(revoked, known, own, answer),
              resolver = (query) => {
                // A question about a time after the timestamp is one about its key only.
                if (query.role === 'TIMESTAMP_AUTHORITY')
                  assert(query.stateTime <= T + U || query.revocationProbe === true);
                // It knows the TSA for the documents of one profile and issuer only.
                return byResolver &&
                  query.role === 'TIMESTAMP_AUTHORITY' &&
                  query.scope.profileID &&
                  query.scope.issuerID &&
                  query.scope.representation
                  ? status('A')(query)
                  : authorityResolver(query);
              },
              originalBytes = bytesWith(crls),
              trustAt = (at) => ({
                ...r.trust,
                knowledgeTime: T + at,
                timestamp: {
                  ...A.trust,
                  status: reading
                    ? reading
                    : byResolver
                      ? () => unsure ?? true
                      : currently && at === K
                        ? register(currently)('A')
                        : status('A'),
                },
                authorityResolver: resolver,
              });
            let evidenceRecord;
            for (const layer of layers.split(' ').filter(Boolean)) {
              const options = { tsa: tsas[layer[0]].tsa({ at: T + Number(layer.slice(1)) }) };
              evidenceRecord = evidenceRecord
                ? await renewERS(evidenceRecord, originalBytes, options)
                : await createERS(originalBytes, options);
            }
            if (!evidenceRecord)
              return shown(createVerifier({ format, trust: trustAt(K) }).verify(originalBytes));
            const result = verifyPreservedDocument({
              format,
              originalBytes,
              evidenceRecord,
              preservationPolicy: policyFor(
                archiveStatus ??
                  (byResolver || archives ? register(archives ?? {}, known, own, answer) : status),
                { at: T + K },
              ),
              historicalTrust: trustAt(H),
              currentTrust: trustAt(K),
              authorityResolver: resolver,
              historicalKnowledgeTime: T + H,
              currentKnowledgeTime: T + K,
            });
            const parts = [
              result.preservation,
              result.historicalAuthorization,
              result.currentAdmissibility,
            ].map(shown);
            // The whole result is not VALID when one of them is not.
            assert.equal(
              result.overall === 'VALID',
              parts.every((part) => part === VALID),
            );
            return parts;
          },
          NOT_YET = 'INDETERMINATE/HISTORICAL_BYTES_NOT_YET_PROVEN';
        for (const byResolver of [false, true]) {
          assert.equal(await judge('', {}, 0, { byResolver }), VALID);
          assert.equal(await judge('', { A: U + 1 }, 0, { byResolver }), NO_POE);
          assert.equal(await judge('', { A: U }, 0, { byResolver }), REVOKED);
          for (const [layers, revoked, known, expected] of [
            ['B13', {}, 0, [VALID, VALID, VALID]],
            // It is registered after H, and the archive timestamp is from before the revocation.
            ['B13', { A: 14 }, 18, [VALID, VALID, VALID]],
            // The archive timestamp does not prove that. At H it was not known.
            ['B14', { A: 14 }, 18, [VALID, VALID, NO_POE]],
            ['B15', { A: 14 }, 18, [VALID, VALID, NO_POE]],
            ['B14', { A: 14 }, 15, [VALID, NO_POE, NO_POE]],
            ['B13', { A: 14 }, 15, [VALID, VALID, VALID]],
            // At H the document timestamp was seen only when the archive timestamp is not later.
            ['B15', { A: 12 }, 18, [VALID, VALID, NO_POE]],
            ['B16', { A: 12 }, 18, [VALID, VALID, NO_POE]],
            ['B17', { A: 12 }, 18, [VALID, NOT_YET, NO_POE]],
            ['B13', { A: 10 }, 18, [VALID, VALID, REVOKED]],
            ['B13', { A: 10 }, 15, [VALID, REVOKED, REVOKED]],
          ])
            assert.deepEqual(
              await judge(layers, revoked, known, { byResolver }),
              expected,
              [byResolver, layers, JSON.stringify(revoked), known].join(' '),
            );
        }
        // The archive timestamp is under the key of the document timestamp, with the same or with
        // another certificate, and the revocation is registered for one of the two.
        for (const [layers, revoked, known, expected] of [
          ['A12', {}, 0, [VALID, VALID, VALID]],
          ['S12', {}, 0, [VALID, VALID, VALID]],
          ['A12', { A: 14 }, 18, [NO_POE, NO_POE, NO_POE]],
          ['S12', { A: 14 }, 18, [NO_POE, NO_POE, NO_POE]],
          ['S12', { S: 14 }, 18, [NO_POE, NO_POE, NO_POE]],
          ['S12', { A: 14 }, 15, [NO_POE, NO_POE, NO_POE]],
          ['S12', { S: 14 }, 15, [NO_POE, NO_POE, NO_POE]],
          ['S11 B13', { A: 14 }, 18, [VALID, VALID, VALID]],
          ['S11 B13', { S: 14 }, 18, [VALID, VALID, VALID]],
          ['S11 B14', { S: 14 }, 18, [NO_POE, NO_POE, NO_POE]],
          ['B12 S13', { S: 14 }, 18, [NO_POE, VALID, NO_POE]],
        ]) {
          assert.deepEqual(
            await judge(layers, revoked, known),
            expected,
            [layers, JSON.stringify(revoked), known].join(' '),
          );
        }
        // Its own answer comes first among those of one class.
        for (const [own, other] of [
          ['AUTHORITY_REVOKED', 'KEY_LOST'],
          ['KEY_LOST', 'AUTHORITY_REVOKED'],
        ])
          assert.deepEqual(
            await judge('A12 B14', { A: U }, 18, {
              answer: { overall: 'INVALID', reason: own },
              archiveStatus: register({ A: U }, 18, (name) => name, {
                overall: 'INVALID',
                reason: other,
              }),
            }),
            [`INVALID/${other}`, `INVALID/${other}`, `INVALID/${own}`],
          );
        // The worse of what it and another source cannot tell.
        assert.deepEqual(
          await judge('B12', { A: 0 }, 0, {
            byResolver: true,
            answer: { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_STALE' },
            unsure: { overall: 'UNSUPPORTED', reason: 'OTHER' },
          }),
          [VALID, 'UNSUPPORTED/OTHER', 'UNSUPPORTED/OTHER'],
        );
        // Only the current trust knows it.
        for (const [layers, from, expected] of [
          ['A12', 14, [NO_POE, NO_POE, NO_POE]],
          ['S12', 14, [NO_POE, NO_POE, NO_POE]],
          ['A12', K + 1, [VALID, VALID, VALID]],
          ['B12', 14, [VALID, VALID, VALID]],
        ])
          assert.deepEqual(
            await judge(layers, {}, 0, { archives: {}, currently: { A: from } }),
            expected,
            [layers, from].join(' '),
          );
        // Only the source of the archive timestamp knows it, for the same certificate.
        for (const [layers, archives, known, expected] of [
          ['A12 B14', {}, 18, [VALID, VALID, VALID]],
          ['A12 B14', { A: 15 }, 18, [VALID, VALID, VALID]],
          ['A12 B14', { A: 14 }, 18, [NO_POE, NO_POE, NO_POE]],
          ['A12 B14', { A: 14 }, 15, [NO_POE, NO_POE, NO_POE]],
          ['A12 B14', { A: 10 }, 18, [REVOKED, REVOKED, REVOKED]],
        ])
          assert.deepEqual(
            await judge(layers, {}, known, { archives }),
            expected,
            [layers, JSON.stringify(archives), known].join(' '),
          );
        // Every refusal of the first archive timestamp takes its time away, whatever the reason.
        for (const [answer, from, historical, current] of [
          ['INVALID/TSA_KEY_COMPROMISED', 14, NO_POE, NO_POE],
          ['INVALID/TSA_KEY_COMPROMISED', 13],
          ['INVALID/HISTORY_STATUS_CONFLICT', 12],
          // The end of an appointment is no revocation, and this answer does not tell.
          ['INVALID/AUTHORITY_EXPIRED', 13, VALID],
          ['INDETERMINATE/STATUS_NOT_FOUND', 13, VALID],
        ]) {
          const [overall, reason] = answer.split('/');
          assert.deepEqual(
            await judge('B13', {}, 18, { archives: { B: from }, answer: { overall, reason } }),
            [current ?? answer, historical ?? answer, VALID],
            answer + from,
          );
        }
        // A malformed answer about it tells nothing.
        assert.deepEqual(await judge('B13', {}, 18, { archives: { B: 0 }, answer: 'no' }), [
          'INVALID/ERS_TSA_STATUS_DECISION',
          VALID,
          VALID,
        ]);
        // A history that cannot be used at K is not a refusal of the key, whether it is the source of
        // the archive timestamp or the authority for the document timestamp. A compromise that was
        // established before still counts.
        const CONFLICT = 'INVALID/HISTORY_STATUS_CONFLICT',
          unusable = markHistoryFailure({ overall: 'INVALID', reason: 'HISTORY_STATUS_CONFLICT' });
        for (const [from, historical] of [
          [Infinity, VALID],
          [K, NO_POE],
          [K - 1, NO_POE],
        ])
          assert.deepEqual(
            await judge('B13', {}, 0, {
              archiveStatus: () => (query) =>
                query.knowledgeTime < T + 18
                  ? { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }
                  : query.stateTime >= T + from
                    ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
                    : unusable,
            }),
            [CONFLICT, historical, VALID],
            String(from),
          );
        for (const layers of ['A12', 'S12', 'B12'])
          assert.deepEqual(
            await judge(layers, { A: 0 }, 18, { byResolver: true, answer: unusable }),
            [VALID, VALID, CONFLICT],
            layers,
          );
        // It counts for the document timestamp under the same key as well.
        for (const [from, expected] of [
          [14, [NO_POE, NO_POE, NO_POE]],
          [12, ['INVALID/TSA_KEY_COMPROMISED', 'INVALID/TSA_KEY_COMPROMISED', NO_POE]],
        ])
          for (const layers of ['A12', 'S12'])
            for (const byResolver of [false, true]) {
              if (byResolver && from === 12) continue;
              const answer = { overall: 'INVALID', reason: 'TSA_KEY_COMPROMISED' },
                known = { [layers[0]]: from };
              assert.deepEqual(
                byResolver
                  ? await judge(layers, { A: from }, 18, { byResolver, answer })
                  : await judge(layers, {}, 18, { archives: known, answer }),
                expected,
                [layers, from, byResolver].join(' '),
              );
            }
        // A callback reads the CRL in the document timestamp, which lists the other certificate of its key.
        const twin = [issuer.crl([{ serial: 25, revokedAt: T + 14 }], { thisUpdate: T + 15 })];
        for (const [layers, expected] of [
          ['S12', [NO_POE, NO_POE, NO_POE]],
          ['B13 S15', [REVOKED, VALID, NO_POE]],
          ['B13', [VALID, VALID, VALID]],
        ]) {
          const reading = ({ stateTime, unevaluatedRevocation }) => {
            assert.deepEqual(unevaluatedRevocation?.crls, twin);
            return stateTime >= T + 14
              ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
              : { overall: 'VALID', reason: 'GOOD' };
          };
          assert.deepEqual(
            await judge(layers, {}, 0, { crls: twin, reading, archives: {} }),
            expected,
            layers,
          );
        }
        // The certificate of the document timestamp has ended, and a CRL in another token puts its key
        // in doubt. Only a proof without that key shows that the timestamp is from before the end.
        const ended = authority(34, A.key, { notAfter: T + 15 }),
          endedBytes = bytesWith(undefined, ended),
          endedToken = c
            .decodeCBOR(endedBytes)
            .objects.find(({ type }) => type === 'DocumentTimestamp').payload;
        for (const [existedWithout, keyDoubtedFrom, expected] of [
          [14, 17, VALID],
          [15, 17, 'INDETERMINATE/DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE'],
          [15, undefined, VALID],
          [17, 17, NO_POE],
        ])
          assert.equal(
            shown(
              createVerifier({
                format,
                trust: {
                  ...r.trust,
                  knowledgeTime: T + K,
                  timestamp: {
                    ...ended.trust,
                    status: () => true,
                    proofOfExistence: { token: endedToken, upperBound: T + 11 },
                    existedWithout: () => [T + existedWithout],
                    ...(keyDoubtedFrom ? { keyDoubtedFrom: T + keyDoubtedFrom } : {}),
                  },
                  authorityResolver,
                },
              }).verify(endedBytes),
            ),
            expected,
            `${existedWithout} ${keyDoubtedFrom}`,
          );
        // The proof has to stand without the key of the document timestamp.
        for (const [existedWithout, expected] of [
          [T + 13, VALID],
          [T + 14, NO_POE],
        ]) {
          const originalBytes = bytesWith(),
            token = c
              .decodeCBOR(originalBytes)
              .objects.find(({ type }) => type === 'DocumentTimestamp').payload;
          for (const byResolver of [false, true]) {
            const status = register({ A: 14 })('A');
            assert.equal(
              shown(
                createVerifier({
                  format,
                  trust: {
                    ...r.trust,
                    knowledgeTime: T + K,
                    timestamp: {
                      ...A.trust,
                      status: byResolver ? () => true : status,
                      proofOfExistence: { token, upperBound: T + 11 },
                      existedWithout: () => [existedWithout],
                    },
                    authorityResolver: (query) =>
                      byResolver && query.role === 'TIMESTAMP_AUTHORITY'
                        ? status(query)
                        : authorityResolver(query),
                  },
                }).verify(originalBytes),
              ),
              expected,
            );
          }
        }
        // Only the authority resolver knows it, for the certificate of the document timestamp.
        for (const layers of ['A12', 'S12']) {
          assert.deepEqual(await judge(layers, { A: 14 }, 18, { byResolver: true }), [
            NO_POE,
            NO_POE,
            NO_POE,
          ]);
          assert.deepEqual(await judge(layers, { A: 21 }, 0, { byResolver: true }), [
            VALID,
            VALID,
            VALID,
          ]);
          // An authority that cannot tell leaves the archive timestamp open too.
          for (const open of ['INDETERMINATE/AUTHORITY_STATUS_STALE', 'UNSUPPORTED/OTHER']) {
            const [overall, reason] = open.split('/');
            for (const answer of [{ overall, reason }, markHistoryFailure({ overall, reason })])
              assert.deepEqual(await judge(layers, { A: 14 }, 0, { byResolver: true, answer }), [
                open,
                open,
                open,
              ]);
          }
          assert.deepEqual(
            await judge(layers, { A: 14 }, 0, {
              byResolver: true,
              answer: { overall: 'INVALID', reason: 'AUTHORITY_EXPIRED' },
            }),
            [VALID, VALID, VALID],
          );
        }
        // The CRL in the token of the document says the same.
        const crls = [issuer.crl([{ serial: 21, revokedAt: T + 14 }], { thisUpdate: T + 15 })];
        for (const layers of ['B13', 'B14', 'A12', 'S12', 'S11 B13']) {
          const alone = await judge(layers, {}, 0, { crls });
          assert.deepEqual(await judge(layers, { A: 14 }, 15), alone, layers + ' registered');
          assert.deepEqual(await judge(layers, { A: 14 }, 15, { crls }), alone, layers);
        }
        ran = true;
      },
    });
    assert(ran);
  });

const revokedFrom = (f, from) => ({
  authorityID: c.keyID(f.tsa.publicKey),
  trustDomainID: f.domain,
  scope: 'AUTHORITY',
  status: 'REVOKED',
  publishedAt: epoch + 35,
  nextUpdate: epoch + 100_000,
  effectiveTime: epoch + Math.max(35, from),
  compromiseStart: epoch + from,
});
const build = (kind, key, base) => async (f) => {
  const first = await base(f),
    T1 = (await f.augment(kind, first, 'T', { at: epoch + 20 }))[key],
    LT = (await f.augment(kind, T1, 'LT', { at: epoch + 25 }))[key],
    archived = async (options) =>
      (await f.augment(kind, LT, 'LTA', { at: epoch + 30, ...options }))[key];
  return { T: T1, LTA: await archived({ authority: f.successor }), same: await archived({}) };
};
for (const [name, make, decide, documents] of [
  [
    'CAdES',
    cadesFixture,
    (...args) => decideCAdES(cades, ...args),
    build(cades, 'cms', (f) => f.baseCMS(cades)),
  ],
  [
    'PAdES',
    padesFixture,
    (...args) => decidePAdES(pades, ...args),
    build(pades, 'pdf', (f) => f.sign(pades)),
  ],
])
  test(`the timestamps of ${name}`, async (t) => {
    const f = make();
    t.after(() => f.close());
    const document = await documents(f),
      good = `${name.toUpperCase()}_VALID`,
      unproven = 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE';
    // The signature timestamp is from +20 and the archive timestamp from +30.
    for (const [file, from, expected] of [
      ['T', undefined, good],
      ['T', 41, good],
      ['T', 40, unproven],
      ['T', 21, unproven],
      ['T', 20, REVOKED],
      ['LTA', undefined, good],
      ['LTA', 31, good],
      ['LTA', 30, unproven],
      ['LTA', 29, unproven],
      ['LTA', 21, unproven],
      ['LTA', 20, REVOKED],
      // The archive timestamp is under the same key.
      ['same', undefined, good],
      ['same', 41, good],
      ['same', 31, unproven],
    ]) {
      const { overall, reason } = await decide(f, document[file], file === 'T' ? 'T' : 'LTA', {
        validationTime: epoch + 40,
        knowledgeTime: epoch + 40,
        policy: f.policy(
          from === undefined
            ? {}
            : { authorityResolver: f.authorities({ states: { tsa: revokedFrom(f, from) } }) },
        ),
      });
      assert.equal(
        overall === 'VALID' ? reason : `${overall}/${reason}`,
        expected,
        `${file} ${from}`,
      );
    }
  });

test('CRL fixture encodes null, zero and the default reason', (t) => {
  const f = cadesFixture();
  t.after(() => f.close());
  const crl = f.crl({
      entries: [{ serial: 1, reason: null }, { serial: 2, reason: 0 }, { serial: 3 }],
    }),
    tbs = c.parseDER(crl).children[0],
    entries = tbs.children[5].children;
  assert.deepEqual(
    entries.map((entry) => entry.children.slice(2).map((field) => field.raw)),
    [
      [],
      [c.seq(p.extension('2.5.29.21', c.der(10, Buffer.from([0]))))],
      [c.seq(p.extension('2.5.29.21', c.der(10, Buffer.from([1]))))],
    ],
  );
});

test('an archive timestamp under another certificate of the same key', async (t) => {
  for (const [name, make, kind, decide] of [
    ['CAdES', cadesFixture, cades, decideCAdES],
    ['PAdES', padesFixture, pades, decidePAdES],
  ])
    await t.test(name, async (t) => {
      const f = make();
      t.after(() => f.close());
      const { publicKey, privateKey } = f.tsa,
        twin = f.certificate('CAdES TSA Twin', {
          issuer: f.root,
          tsa: true,
          key: { publicKey, privateKey },
        }),
        key = name === 'CAdES' ? 'cms' : 'pdf',
        base = name === 'CAdES' ? f.baseCMS(cades) : await f.sign(pades),
        own = f.authorities(),
        // Each certificate has its own appointment, and the twin has the one of the second TSA.
        resolver = (revoked) => (query) => {
          if (c.equal(query.certificate, spare.der)) {
            const [overall, reason] = (
              query.stateTime >= epoch + (revoked.spareFrom ?? 0) && revoked.spare
                ? revoked.spare
                : 'VALID/AUTHORITY_ADMITTED'
            ).split('/');
            return { overall, reason };
          }
          const isTwin = c.equal(query.certificate, twin.der),
            from = revoked[isTwin ? 'twin' : c.equal(query.certificate, f.tsa.der) ? 'tsa' : ''];
          if (query.role === 'TIMESTAMP_AUTHORITY' && query.stateTime >= epoch + from)
            return { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
          if (query.role === 'TIMESTAMP_AUTHORITY' && query.stateTime >= epoch + revoked.ends) {
            const [overall, reason] = revoked.answer.split('/');
            return { overall, reason };
          }
          if (query.role === 'STATUS_AUTHORITY' && query.stateTime === epoch + revoked.unknownAt)
            return { overall: 'INDETERMINATE', reason: 'SYNTHETIC_STATUS_UNKNOWN' };
          return own(isTwin ? { ...query, certificate: f.successor.der } : query);
        },
        // The key has one more certificate, which made none of the timestamps, under another root.
        spare = f.certificate('CAdES TSA Spare', {
          issuer: f.certificate('CAdES Other Root'),
          tsa: true,
          key: { publicKey, privateKey },
        }),
        policy = f.policy({ authorityResolver: resolver({}) }),
        material = f.material(),
        validationMaterial = { ...material, certificates: [...material.certificates, twin.der] },
        T1 = (await f.augment(kind, base, 'T', { at: epoch + 20, policy }))[key],
        LT = (await f.augment(kind, T1, 'LT', { at: epoch + 25, policy, validationMaterial }))[key],
        LTA = async (authority) =>
          (
            await f.augment(kind, LT, 'LTA', {
              at: epoch + 30,
              authority,
              policy,
              validationMaterial,
            })
          )[key],
        same = await LTA(twin),
        other = await LTA(f.successor),
        // The document names the second certificate only beside its second archive timestamp.
        added = await (async () => {
          let document = T1;
          for (const [level, at, options] of [
            ['LT', 25, { validationMaterial: material }],
            ['LTA', 30, { validationMaterial: material, authority: f.successor }],
            ['LTA', 35, { validationMaterial, authority: f.successor }],
          ])
            document = (
              await f.augment(kind, document, level, { at: epoch + at, policy, ...options })
            )[key];
          return document;
        })(),
        crl = (serial, from, reason) => ({
          currentMaterial: {
            ...material,
            crls: [
              ...material.crls,
              // The CRL in the document has a higher number and stays the selected one.
              f.crl({
                number: 0,
                thisUpdate: epoch + 35,
                entries: [{ serial, revokedAt: epoch + from, reason }],
              }),
            ],
          },
        }),
        withoutFirst = {
          ...material,
          certificates: material.certificates.filter((raw) => !c.equal(raw, f.tsa.der)),
        },
        withSpare = { ...material, certificates: [...material.certificates, spare.der] },
        good = `${name.toUpperCase()}_VALID`,
        unproven = 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE';
      for (const [label, document, changes, expected] of [
        ['nothing is revoked', same, {}, good],
        ['the first one is registered', same, { tsa: 31 }, unproven],
        ['the second one is registered', same, { twin: 31 }, unproven],
        ['registered from after the knowledge time', same, { tsa: 41 }, good],
        ['the second one was made after the revocation', same, { tsa: 30 }, REVOKED],
        ['another key', other, { tsa: 31 }, good],
        ['the second one was added later', added, { twin: 30 }, unproven],
        ['the second one was added later, in time', added, { twin: 31 }, good],
        ['a CRL lists the first one', same, crl(f.tsa.cert.serial, 31, 1), unproven],
        ['a CRL lists the second one', same, crl(twin.cert.serial, 31, 1), unproven],
        // A CRL entry without a reason counts as a compromise, and one that says unspecified does not.
        ['a CRL gives no reason', same, crl(f.tsa.cert.serial, 31, null), unproven],
        [
          'a CRL gives no reason for the second one',
          same,
          crl(twin.cert.serial, 31, null),
          unproven,
        ],
        ['no reason, another key in time', other, crl(f.tsa.cert.serial, 31, null), good],
        ['no reason, another key too late', other, crl(f.tsa.cert.serial, 25, null), unproven],
        ['unspecified, another key too late', other, crl(f.tsa.cert.serial, 25, 0), good],
        ['a CRL says unspecified', same, crl(f.tsa.cert.serial, 31, 0), good],
        ['the first one is superseded', same, crl(f.tsa.cert.serial, 31, 4), good],
        ['the second one is superseded', same, crl(twin.cert.serial, 31, 4), good],
        [
          'the first one is superseded before the second',
          same,
          crl(f.tsa.cert.serial, 25, 4),
          good,
        ],
        [
          'the first one is known from the document only',
          same,
          { tsa: 31, currentMaterial: withoutFirst },
          unproven,
        ],
        [
          'a CRL that cannot be authenticated lists the first one',
          same,
          { ...crl(f.tsa.cert.serial, 31, 1), unknownAt: 35 },
          'INDETERMINATE/SYNTHETIC_STATUS_UNKNOWN',
        ],
        ['the appointment ends', same, { ends: 31, answer: 'INVALID/AUTHORITY_EXPIRED' }, good],
        [
          'the algorithm ends',
          same,
          { ends: 31, answer: 'INVALID/AUTHORITY_ALGORITHM_EXPIRED' },
          good,
        ],
        [
          'there is no answer',
          same,
          { ends: 31, answer: 'INDETERMINATE/SYNTHETIC_STATUS_UNKNOWN' },
          'INDETERMINATE/SYNTHETIC_STATUS_UNKNOWN',
        ],
        [
          'a CRL lists the first one from before the second',
          same,
          crl(f.tsa.cert.serial, 30, 1),
          'INVALID/CADES_CERTIFICATE_REVOKED',
        ],
        ['a CRL lists the first one, another key', other, crl(f.tsa.cert.serial, 31, 1), good],
        // What the authority says about one more certificate of the key.
        ...[
          ['VALID/AUTHORITY_ADMITTED', good],
          ['INVALID/AUTHORITY_NOT_YET_VALID', good],
          ['INVALID/AUTHORITY_EXPIRED', good],
          ['INVALID/AUTHORITY_ROLE', good],
          ['INVALID/AUTHORITY_SCOPE', good],
          ['INDETERMINATE/AUTHORITY_MISSING', good],
          ['INDETERMINATE/AUTHORITY_NOT_YET_KNOWN', good],
          ['INVALID/AUTHORITY_REVOKED', REVOKED],
          ['INVALID/AUTHORITY_REVOKED', unproven, 31],
          ['INVALID/KEY_LOST', unproven, 31],
          ['INVALID/AUTHORITY_REVOKED', good, 41],
          ['INDETERMINATE/AUTHORITY_STATUS_STALE', 'INDETERMINATE/AUTHORITY_STATUS_STALE'],
          ['INDETERMINATE/AUTHORITY_STATUS_STALE', 'INDETERMINATE/AUTHORITY_STATUS_STALE', 31],
          ['UNSUPPORTED/OTHER', 'UNSUPPORTED/OTHER', 31],
        ].map(([spareSays, expected, spareFrom]) => [
          `another certificate: ${spareSays} from ${spareFrom}`,
          same,
          { spare: spareSays, spareFrom, currentMaterial: withSpare },
          expected,
        ]),
        [
          'the same with another root in the list of certificates only',
          same,
          { currentMaterial: withSpare },
          good,
        ],
        [
          'the second question about the certificate itself is not supported',
          same,
          { ends: 31, answer: 'UNSUPPORTED/OTHER' },
          'UNSUPPORTED/OTHER',
        ],
      ]) {
        const { overall, reason } = await decide(kind, f, document, 'LTA', {
          validationTime: epoch + 40,
          knowledgeTime: epoch + 40,
          policy: f.policy({
            authorityResolver: resolver(changes),
            ...(changes.currentMaterial ? { currentMaterial: changes.currentMaterial } : {}),
          }),
        });
        assert.equal(overall === 'VALID' ? reason : `${overall}/${reason}`, expected, label);
      }
    });
});

test('an organization history does not take its time from a timestamp in doubt', async (t) => {
  const f = await createIndependentOrganizationHistoryFixture();
  try {
    // The operation is at A, the first timestamp at A + 1, its renewal at A + 50.
    const { A: start, K } = f,
      grant = f.originalStatusMembers.findIndex(
        (member) =>
          readControl(member.cms, 'OrganizationDelegationStatus', member.issuerCertificate)
            .objectType === 'GRANT',
      ),
      material = (effective) =>
        f.knowledge.statusMaterial.map((item, i) =>
          i === grant && effective !== undefined
            ? f.organizationStatus(f.originalStatusMembers[grant], {
                status: 'REVOKED',
                effectiveTime: start + effective,
              })
            : item,
        ),
      // A later checkpoint that says that the key of the first timestamp is good again.
      conflicting = (after) =>
        f.manifest(
          f.currentAuthorities.map((record) =>
            c.equal(record.certificate, f.initialTSA.certificate)
              ? { ...record, status: { ...record.status, publishedAt: K } }
              : record,
          ),
          K,
          after,
          { signers: [f.successorRoot] },
        ),
      incident = (changes) =>
        f.manifest(
          f.currentAuthorities.map((record) =>
            c.equal(record.certificate, f.initialTSA.certificate)
              ? {
                  ...record,
                  status: {
                    ...record.status,
                    status: 'REVOKED',
                    publishedAt: K,
                    effectiveTime: K,
                    ...changes,
                  },
                }
              : record,
          ),
          K,
          f.latestManifest,
          { signers: [f.successorRoot] },
        ),
      // A later checkpoint without the signature of a root that governs it.
      unsigned = (after) => f.manifest(f.currentAuthorities, K, after, { signers: [f.root] }),
      // Another checkpoint in the place of the second one.
      rivalling = () =>
        f.manifest(f.currentAuthorities, K, f.firstManifest, {
          signers: [f.root, f.successorRoot],
          replacement: true,
        }),
      // The TSA of the first timestamp or of the renewal is not appointed any more.
      without = (tsa) =>
        f.manifest(
          f.currentAuthorities.filter((record) => !c.equal(record.certificate, tsa.certificate)),
          K,
          f.latestManifest,
          { signers: [f.successorRoot] },
        ),
      verify = ({
        grantRevoked,
        compromised,
        revoked,
        conflict,
        broken,
        rival,
        dropped,
        evidenceRecord = f.evidenceRecord,
        databasePath,
      }) => {
        const reported =
            compromised === undefined
              ? revoked
                ? [incident(revoked)]
                : []
              : [incident({ compromiseStart: start + compromised })],
          history = [
            f.firstManifest,
            f.latestManifest,
            ...(dropped ? [without(dropped)] : []),
            ...reported,
            ...(conflict ? [conflicting(reported[0])] : []),
            ...(broken ? [unsigned(reported[0] ?? f.latestManifest)] : []),
            ...(rival ? [rivalling()] : []),
          ],
          source = createOrganizationHistorySource({
            configuration: f.publicSourceConfiguration,
            publicationAuthority: f.publicationAppointment,
            ...(databasePath ? { databasePath } : {}),
            readKnowledge: () => ({
              ...f.knowledge,
              statusMaterial: material(grantRevoked),
              authorityHistory: history.map((item) => ({
                manifest: c.dcbor(item.manifest),
                signatures: item.signatures,
                publicationProof: item.publicationProof,
              })),
            }),
          });
        try {
          const result = createOrganizationHistoryVerifier({ source }).verify({
            originalBytes: f.originalBytes,
            evidenceRecord,
          });
          return [
            result,
            result.historicalAuthorization,
            result.currentAdmissibility,
            result.preservation,
            { overall: 'VALID', reason: result.proofOfExistenceUpperBound },
          ].map((item, i) =>
            i < 4
              ? shown(item)
              : result.proofOfExistenceUpperBound && result.proofOfExistenceUpperBound - start,
          );
        } finally {
          source.close();
        }
      },
      all = (value, bound) => [value, value, value, value, bound],
      late = await f.preserve(f.originalBytes, { firstAt: start + 5 });
    assert.deepEqual(verify({}), all(VALID, 1));
    assert.deepEqual(verify({ dropped: f.initialTSA }), all(VALID, 1));
    assert.deepEqual(verify({ dropped: f.renewalTSA }), all(VALID, 1));
    assert.deepEqual(verify({ compromised: 51 }), all(VALID, 1));
    for (const compromised of [50, 49, 2]) {
      assert.deepEqual(verify({ compromised }), all(NO_POE, null), String(compromised));
      assert.deepEqual(verify({ compromised, grantRevoked: 20 }), all(NO_POE, null));
    }
    assert.deepEqual(verify({ compromised: 1 }), all(REVOKED, null));
    // A checkpoint that cannot be used says nothing about the key, and it does not hide what an earlier
    // one says. The memory source replays it for the view at K and for the preservation. The database
    // does not retain it, or finds the conflict after the earlier one.
    const directory = mkdtempSync(join(tmpdir(), 'certconcord-tsa-revocation-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const ROOT = 'INVALID/HISTORY_ROOT_AUTHORIZATION',
      CONFLICT = 'INVALID/HISTORY_STATUS_CONFLICT',
      refused = (reason, historical, bound) => [reason, historical, reason, reason, bound];
    for (const [changes, inMemory, inDatabase = inMemory] of [
      [{ broken: true }, refused(ROOT, VALID, 1), [ROOT, VALID, VALID, VALID, 1]],
      // Without a usable history at K the renewal proves nothing there.
      [
        { compromised: 51, broken: true },
        refused(ROOT, NO_POE, null),
        [ROOT, VALID, VALID, VALID, 1],
      ],
      [
        { compromised: 50, broken: true },
        refused(ROOT, NO_POE, null),
        [ROOT, NO_POE, NO_POE, NO_POE, null],
      ],
      [{ compromised: 1, broken: true }, all(REVOKED, null)],
      [{ compromised: 50, conflict: true }, refused(CONFLICT, NO_POE, null)],
      [{ compromised: 1, conflict: true }, all(REVOKED, null)],
      [
        { rival: true },
        refused('INVALID/HISTORY_MANIFEST_CHAIN', VALID, 1),
        refused('INVALID/HISTORY_FORK', VALID, 1),
      ],
    ]) {
      const label = JSON.stringify(changes);
      assert.deepEqual(verify(changes), inMemory, label);
      assert.deepEqual(
        verify({ ...changes, databasePath: join(directory, label.replace(/\W/g, '')) }),
        inDatabase,
        label,
      );
    }
    // A reason that says nothing about the key puts no earlier token in doubt.
    for (const [reason, from, expected] of [
      ['superseded', 2, all(VALID, 1)],
      ['superseded', 1, all(REVOKED, null)],
      ['keyCompromise', 2, all(NO_POE, null)],
      [undefined, 2, all(NO_POE, null)],
    ]) {
      const revoked = { ...(reason ? { reason } : {}), effectiveTime: start + from },
        databasePath = join(directory, `${reason}-${from}`);
      assert.deepEqual(verify({ revoked }), expected, `${reason} from ${from}`);
      assert.deepEqual(verify({ revoked, databasePath }), expected, `${reason} from ${from}`);
      // The same when a later checkpoint cannot be used.
      const [, historical, , , bound] = verify({ revoked, conflict: true });
      assert.deepEqual([historical, bound], [expected[1], expected[4]], `${reason} from ${from}`);
    }
    // The grant is revoked from A + 3. A record from A + 5 is too late, and a timestamp in doubt
    // that states A + 1 is no earlier proof.
    assert.deepEqual(verify({ grantRevoked: 3, evidenceRecord: late }), [
      'INVALID/ORG_STATUS_REVOKED',
      VALID,
      'INVALID/ORG_STATUS_REVOKED',
      VALID,
      5,
    ]);
    assert.deepEqual(verify({ grantRevoked: 3 }), all(VALID, 1));
    assert.deepEqual(verify({ grantRevoked: 3, compromised: 4 }), all(NO_POE, null));
    // What the grant itself shows is still reported.
    assert.equal(verify({ grantRevoked: 1, compromised: 4 })[0], 'INVALID/ORG_STATUS_REVOKED');
  } finally {
    f.close();
  }
});

test('a timestamp response that is verified later', async (t) => {
  const f = applicationFixture();
  t.after(() => f.close());
  const requestDER = f.request(),
    responseDER = f.response(requestDER);
  // The token is from +20 and is verified at +40.
  for (const [from, expected] of [
    [undefined, 'VALID'],
    [41, 'VALID'],
    [40, 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE'],
    [21, 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE'],
    [20, REVOKED],
  ]) {
    const policy = f.policy(
        from === undefined
          ? {}
          : { authorityResolver: f.authorities({ states: { tsa: revokedFrom(f, from) } }) },
      ),
      verifier = new TimestampResponseVerifier({
        readContext: async () => ({ ...f.context(), policy }),
      });
    assert.equal(shown(await verifier.verify({ requestDER, responseDER })), expected, `${from}`);
  }
  // A CRL knows it.
  for (const [from, reason, expected] of [
    [40, 1, 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE'],
    [21, 1, 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE'],
    [21, 4, 'VALID'],
    [20, 1, 'INVALID/CADES_CERTIFICATE_REVOKED'],
  ]) {
    const material = f.material(),
      entries = [{ serial: f.tsa.cert.serial, revokedAt: epoch + from, reason }],
      policy = f.policy({
        currentMaterial: { ...material, crls: [f.crl({ thisUpdate: epoch + 40, entries })] },
      }),
      verifier = new TimestampResponseVerifier({
        readContext: async () => ({ ...f.context(), policy }),
      });
    assert.equal(
      shown(await verifier.verify({ requestDER, responseDER })),
      expected,
      `${from} ${reason}`,
    );
  }
  // Another certificate of the key, under another root.
  const { publicKey, privateKey } = f.tsa,
    spare = f.certificate('CAdES TSA Spare', {
      issuer: f.certificate('CAdES Other Root'),
      tsa: true,
      key: { publicKey, privateKey },
    }),
    own = f.authorities();
  for (const [answer, expected, from = 0] of [
    ['VALID/AUTHORITY_ADMITTED', 'VALID'],
    ['INVALID/AUTHORITY_NOT_YET_VALID', 'VALID'],
    ['INVALID/AUTHORITY_ROLE', 'VALID'],
    ['INDETERMINATE/AUTHORITY_MISSING', 'VALID'],
    ['INVALID/AUTHORITY_REVOKED', 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE', 40],
    ['INVALID/AUTHORITY_REVOKED', REVOKED, 20],
    ['INDETERMINATE/AUTHORITY_STATUS_STALE', 'INDETERMINATE/AUTHORITY_STATUS_STALE', 40],
  ]) {
    const material = f.material(),
      [overall, reason] = answer.split('/'),
      policy = f.policy({
        authorityResolver: (query) =>
          !c.equal(query.certificate, spare.der)
            ? own(query)
            : query.stateTime >= epoch + from
              ? { overall, reason }
              : { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' },
        currentMaterial: { ...material, certificates: [...material.certificates, spare.der] },
      }),
      verifier = new TimestampResponseVerifier({
        readContext: async () => ({ ...f.context(), policy }),
      });
    assert.equal(shown(await verifier.verify({ requestDER, responseDER })), expected, answer);
  }
});

test('the evidence records of a document and of its original status', async (t) => {
  t.mock.method(Date, 'now', () => T * 1000);
  let ran = false;
  await runDemo({
    trustedTime: true,
    activationMode: 'HUMAN_WEBAUTHN',
    async onComplete({ bundle, trust: demoTrust }) {
      // The document timestamp is from +10, under C.
      const [H, K] = [T + 16, T + 20],
        imprint = documentTimestampImprint('CMS', bundle.objects),
        // A layer or the document timestamp as `S12!15` has a CRL that lists its certificate from +15,
        // and a layer as `S13+5!15` an accuracy of 5 seconds as well. One as `S13-` has no accuracy.
        crlsFrom = (name, from) =>
          from && [
            issuer.crl(
              [
                {
                  serial: p.parseCertificate(tsas[name].certificate).serial,
                  revokedAt: T + Number(from),
                },
              ],
              { thisUpdate: T + 15 },
            ),
          ],
        documentWith = (made) => {
          const [name, from] = made.split('!');
          return c.dcbor(
            createEvidencePackage(
              bundle.plan.profile,
              bundle.objects.map((leaf) =>
                leaf.type === 'DocumentTimestamp'
                  ? evidenceLeaf(
                      leaf.type,
                      tsas[name].issue(imprint, { at: T + 10, crls: crlsFrom(name, from) }),
                    )
                  : leaf,
              ),
            ),
          );
        },
        { cms, certificate } = originalStatusContext('CMS', documentWith('C'), demoTrust),
        { publicKey, algorithm } = p.parseCertificate(certificate),
        hashValidUntil = { [p.OID.sha512]: END, [p.OID.sha256]: END },
        protectionTrust = {
          keyDeadlines: { [c.keyID(publicKey).toString('hex')]: END },
          algorithmDeadlines: { [c.ALG[publicKey.asymmetricKeyType].oid]: END, [algorithm]: END },
          hashDeadlines: hashValidUntil,
        },
        recordOver = async (bytes, layers) => {
          let record;
          for (const layer of layers.split(' ')) {
            const [, made, none, seconds = 0, from] = /^.(\d+)(-)?(?:\+(\d+))?(?:!(\d+))?$/.exec(
                layer,
              ),
              [at, accuracy] = [Number(made), none ? null : Number(seconds)],
              crls = crlsFrom(layer[0], from),
              options = { tsa: tsas[layer[0]].tsa({ at: T + at, accuracy, crls }) };
            record = record
              ? await renewERS(record, bytes, options)
              : await createERS(bytes, options);
          }
          return record;
        },
        ENDED = 'INVALID/ERS_FINAL_PROTECTION_EXPIRED',
        LATER = 'INVALID/TSA_TIME_OR_REVOCATION',
        EARLY = 'INVALID/ERS_TIMESTAMP_INTERVAL',
        NONE = 'INDETERMINATE/ERS_ACCURACY_REQUIRED',
        // Trust entries of some authorities with other members.
        unlike = (changes) => (name) => changes[name],
        declared = (evidenceAlgorithms) => ({
          postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1',
          status: ({ stateTime }) =>
            stateTime < T + 18
              ? { overall: 'VALID', reason: 'AUTHORITY_ADMITTED', evidenceAlgorithms }
              : { overall: 'INVALID', reason: 'AUTHORITY_REVOKED', evidenceAlgorithms },
        }),
        NO_KEY = 'UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED',
        NO_SIGNATURE = 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
        good = [VALID, VALID, VALID, VALID];
      for (const [
        document,
        status,
        revoked,
        expected,
        statusKnows = revoked,
        timestampedBy = 'C',
        authorityKnows,
        currentlyBy = timestampedBy,
      ] of [
        ['A12', 'S2', {}, good],
        // The CRL in the document timestamp concerns the original status.
        ['B12', 'S2', {}, [VALID, NO_POE, NO_POE, VALID], {}, 'A!15'],
        ['B12', 'A2', {}, [VALID, NO_POE, NO_POE, VALID], {}, 'A!15'],
        ['B12', 'S2 B3', {}, good, {}, 'A!15'],
        ['B12', 'S2 B15', {}, [VALID, NO_POE, NO_POE, VALID], {}, 'A!15'],
        ['B12', 'D2', {}, good, {}, 'A!15'],
        // A CRL in the record of the original status concerns the document and its timestamp.
        ['A12', 'S2!15', {}, [NO_POE, ENDED, ENDED, VALID]],
        ['A12', 'S2!15 B3', {}, [NO_POE, VALID, NO_POE, VALID]],
        ['A12 B13', 'S2!15 B3', {}, good],
        // The later timestamp proves the document by its own time.
        ['A12 B15', 'S2!15 B3', {}, good],
        ['D12', 'S2!15 B3', {}, good],
        ['B12', 'S2!15 B3', {}, good, {}, 'A'],
        ['B12', 'S2!11 B3', {}, [VALID, VALID, NO_POE, NO_POE], {}, 'A'],
        // One in a timestamp that did not exist at H is not known then, also when it is refused.
        ['A12 S13+5!15', 'B2', {}, ['INVALID/TSA_TIME_OR_REVOCATION', VALID, VALID, VALID]],
        ['A12 S18!15', 'B2', {}, ['INVALID/TSA_TIME_OR_REVOCATION', VALID, VALID, VALID]],
        ['B15 S18!15', 'D2', {}, ['INVALID/TSA_TIME_OR_REVOCATION', VALID, VALID, NO_POE], {}, 'A'],
        [
          'B15 S16!15',
          'D2',
          {},
          ['INVALID/TSA_TIME_OR_REVOCATION', VALID, NO_POE, NO_POE],
          {},
          'A',
        ],
        // One in the record of the document concerns the original status.
        ['S12!15 B13', 'A2', {}, [VALID, NO_POE, NO_POE, VALID]],
        ['S12!15 B13', 'A2 B3', {}, good],
        // Only the authority for the document timestamp knows it, or cannot tell.
        ['B12', 'S2', {}, [VALID, NO_POE, NO_POE, VALID], {}, 'A', { A: 15 }],
        ['B12', 'S2 B3', {}, good, {}, 'A', { A: 15 }],
        ['B12', 'S2', {}, good, {}, 'A', { A: 21 }],
        ['A12', 'S2', { A: 21, S: 21 }, good],
        // Both records are under one key, whichever certificate is registered.
        ['A12', 'S2', { A: 18 }, [NO_POE, NO_POE, NO_POE, VALID]],
        ['A12', 'S2', { S: 18 }, [NO_POE, NO_POE, NO_POE, VALID]],
        ['A12', 'S2', { S: 2 }, [REVOKED, REVOKED, REVOKED, VALID]],
        // Another key is not concerned.
        ['A12', 'B2', { A: 18 }, [NO_POE, VALID, NO_POE, VALID]],
        ['A12', 'B2', { B: 18 }, [VALID, NO_POE, NO_POE, VALID]],
        ['A12', 'B2', { S: 18 }, good],
        // A later timestamp of either record.
        ['A12', 'B2 S3', { S: 18 }, [NO_POE, NO_POE, NO_POE, VALID]],
        ['B12 A13', 'S2', { S: 18 }, [NO_POE, NO_POE, NO_POE, VALID]],
        ['A12 S13', 'B2', { S: 18 }, [NO_POE, VALID, NO_POE, VALID]],
        // The key of the document timestamp, which the archive timestamp proves by +12.
        ['A12', 'D2', { C: 18 }, [VALID, NO_POE, NO_POE, VALID]],
        ['A12', 'D2', { D: 18 }, [VALID, NO_POE, NO_POE, VALID]],
        ['A12', 'D2', { D: 11 }, [VALID, NO_POE, NO_POE, NO_POE]],
        ['A12', 'B2', { D: 11 }, good],
        // Only the sources of the status record know it, for a certificate that the document has too.
        ['A12', 'A2 B3', {}, good, {}],
        ['A12', 'A2 B3', {}, good, { A: 21 }],
        ['A12', 'A2 B3', {}, [NO_POE, VALID, NO_POE, VALID], { A: 18 }],
        ['A12', 'S2 B3', {}, [NO_POE, VALID, NO_POE, VALID], { S: 18 }],
        ['A12', 'A2 B3', {}, [REVOKED, VALID, REVOKED, VALID], { A: 11 }],
        ['A12', 'S2 B3', {}, [REVOKED, VALID, REVOKED, VALID], { S: 11 }],
        ['A12 B13', 'C2 B3', {}, good, {}],
        ['A12 B13', 'C2 B3', {}, [VALID, VALID, VALID, NO_POE], { C: 11 }],
        ['A12 B13', 'D2 B3', {}, [VALID, VALID, VALID, NO_POE], { D: 11 }],
        // A timestamp that is refused still tells what its source and its CRL say about the key: one
        // without accuracy, and one that is not in the time of its certificate.
        ...[
          ['S13-', 'INDETERMINATE/ERS_ACCURACY_REQUIRED'],
          ['M13+2', 'INVALID/ERS_TIMESTAMP_INTERVAL'],
          ['L13', 'INVALID/TSA_TIME_OR_REVOCATION'],
        ].flatMap(([refused, reason]) => [
          ['A12', `B2 ${refused}`, {}, [VALID, reason, reason, VALID], {}],
          ['A12', `B2 ${refused}`, {}, [NO_POE, reason, reason, VALID], { [refused[0]]: 18 }],
          ['A12', `B2 ${refused}!18`, {}, [NO_POE, reason, reason, VALID], {}],
          ['A12 B13', `B2 ${refused}`, {}, [VALID, reason, reason, VALID], { [refused[0]]: 18 }],
        ]),
        // `false` of M before the start of its certificate at +12 does not have to be about the key.
        [
          'A10 B11',
          'B2 M13+2',
          {},
          [VALID, EARLY, EARLY, VALID],
          unlike({ M: { status: () => false } }),
        ],
        [
          'A10 B13',
          'B2 M13+2',
          {},
          [NO_POE, EARLY, EARLY, VALID],
          unlike({ M: { status: () => false } }),
        ],
        // What the source of a refused token declares is read as for one that is not refused.
        ['A12', 'B2 S13-', {}, [NO_POE, NONE, NONE, VALID], unlike({ S: declared(['ML-DSA-87']) })],
        ['A12', 'B2 S13-', {}, [VALID, NONE, NONE, VALID], unlike({ S: declared('ML-DSA-87') })],
        // The key of X cannot be compared with that of another timestamp.
        ['A12 X25', 'B2', { X: 14 }, [LATER, VALID, VALID, VALID]],
        ['A12', 'B2', { X: 14 }, [VALID, VALID, NO_SIGNATURE, NO_SIGNATURE], {}, 'X'],
        ['A12', 'B2 X25', {}, [VALID, LATER, LATER, VALID]],
        ['A12', 'B2 X3', {}, [VALID, NO_KEY, NO_KEY, VALID]],
        ['A12 X25', 'B2', {}, [LATER, VALID, VALID, VALID]],
        ['A12 X13', 'B2', {}, [NO_KEY, VALID, VALID, VALID]],
        ['A12 X25', 'B2 X25', {}, [LATER, LATER, LATER, VALID]],
        // A document timestamp under it, in the original bytes or in the current ones only.
        ['A12', 'B2', {}, [VALID, VALID, NO_SIGNATURE, NO_SIGNATURE], {}, 'X'],
        ['A12', 'B2 X25', {}, [VALID, LATER, LATER, NO_SIGNATURE], {}, 'X'],
        ['A12', 'B2', {}, [VALID, VALID, VALID, NO_SIGNATURE], {}, 'C', undefined, 'X'],
        // Only the sources of the record of the document know it.
        ['A12 B13', 'A2', { A: 14 }, [VALID, NO_POE, NO_POE, VALID], {}],
      ]) {
        const sourceOf = (known) => {
            if (typeof known !== 'function') return policyFor(register(known, 18, (name) => name));
            const policy = policyFor(register({}));
            return {
              ...policy,
              resolveTimestamp(token) {
                const [name] = Object.entries(tsas).find(([, tsa]) =>
                  token.includes(tsa.certificate),
                );
                return { ...policy.resolveTimestamp(token), ...known(name) };
              },
            };
          },
          policy = sourceOf(revoked),
          statusPolicy = sourceOf(statusKnows),
          originalBytes = documentWith(timestampedBy),
          currentBytes = currentlyBy === timestampedBy ? originalBytes : documentWith(currentlyBy),
          authorityResolver = (query) =>
            query.role === 'TIMESTAMP_AUTHORITY'
              ? register(
                  query.scope.profileID ? (authorityKnows ?? {}) : {},
                  0,
                  (name) => name,
                )(timestampedBy[0])(query)
              : demoTrust.authorityResolver(query),
          trustFor = (made) => {
            const { certificate, trust: timestampTrust } = tsas[made[0]],
              { status } = policy.resolveTimestamp(certificate);
            return { ...demoTrust, timestamp: { ...timestampTrust, status }, authorityResolver };
          },
          result = verifyPreservedDocument({
            format: 'CMS',
            originalBytes,
            currentBytes,
            evidenceRecord: await recordOver(originalBytes, document),
            historicalTrust: trustFor(timestampedBy),
            currentTrust: trustFor(currentlyBy),
            preservationPolicy: { ...policy, at: K },
            authorityResolver,
            historicalKnowledgeTime: H,
            currentKnowledgeTime: K,
            originalStatusProof: {
              evidenceRecord: await recordOver(cms, status),
              preservationPolicy: {
                hashValidUntil,
                resolveTimestamp: statusPolicy.resolveTimestamp,
              },
              protectionTrust,
            },
          }),
          parts = [
            result.preservation,
            result.originalStatusProof,
            result.historicalAuthorization,
            result.currentAdmissibility,
          ].map(shown);
        assert.equal(
          result.overall === VALID,
          parts.every((part) => part === VALID),
        );
        assert.deepEqual(
          parts,
          expected,
          `${document}, ${status}, ${timestampedBy}, ${JSON.stringify([revoked, statusKnows, authorityKnows])}`,
        );
      }
      ran = true;
    },
  });
  assert(ran);
});

test('the evidence records of an organization history', async () => {
  const f = await createIndependentOrganizationHistoryFixture();
  try {
    const { A: start, K, initialTSA } = f,
      validity = { notBefore: start - 100, notAfter: K + 10_000 },
      root = crlIssuer(),
      make = (serial, key) =>
        crlAuthority({ issuer: root, serial, ...validity, ...(key ? { key } : {}) }),
      twin = make(31, { publicKey: initialTSA.publicKey, privateKey: initialTSA.privateKey }),
      other = make(32),
      renewal = make(33),
      // A main record under the certificate of `twin`, which the preserved statement has too.
      mainRecord = await renewERS(
        await createERS(f.originalBytes, { tsa: twin.tsa({ at: start + 1 }) }),
        f.originalBytes,
        { tsa: renewal.tsa({ at: start + 50 }) },
      ),
      { preservationPolicy, readKnowledge } = f.options,
      // With `next`, the same verifier is asked again, and then `next` applies.
      verify = async (
        tsa,
        revoked,
        evidenceRecord = f.evidenceRecord,
        { crls, second, next, accuracy } = {},
      ) => {
        // The renewal of the main record is at +50. The preserved statement is one of the current view.
        const material = await Promise.all(
            f.knowledge.statusMaterial.map(async (member, i) => {
              const by = [tsa, second][i];
              return by
                ? {
                    ...member,
                    evidenceRecord: await createERS(member.cms, {
                      tsa: by.tsa({ at: K - 1, crls, accuracy }),
                    }),
                  }
                : member;
            }),
          ),
          // Each token has its own source.
          from = (token, certificate) =>
            [f.renewalTSA, renewal].some((later) => c.equal(certificate, later.certificate))
              ? undefined
              : evidenceRecord.includes(token)
                ? revoked.main
                : second && token.includes(second.certificate)
                  ? undefined
                  : revoked.statement,
          statusOf =
            (token) =>
            ({ certificate, stateTime }) =>
              stateTime >= start + (from(token, certificate) ?? Infinity)
                ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
                : { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' },
          verifier = createOrganizationHistoryVerifier({
            ...f.options,
            readKnowledge: () => ({ ...readKnowledge(), statusMaterial: material }),
            preservationPolicy: {
              ...preservationPolicy,
              resolveTimestamp(token) {
                const own = [tsa, renewal, second].find(
                    (by) => by && token.includes(by.certificate),
                  ),
                  trust = own
                    ? { ...own.trust, validUntil: K + 10_000 }
                    : preservationPolicy.resolveTimestamp(token);
                return { ...trust, status: statusOf(Buffer.from(token)) };
              },
            },
          }),
          views = () => {
            const result = verifier.verify({ ...f.input, evidenceRecord });
            // The time of the original is given only when something proves it.
            assert.equal(
              result.proofOfExistenceUpperBound,
              shown(result.historicalAuthorization) === VALID ? start + 1 : null,
            );
            return [
              result,
              result.historicalAuthorization,
              result.currentAdmissibility,
              result.preservation,
            ].map(shown);
          },
          first = views();
        if (!next) return first;
        // The same question has the same answer.
        assert.deepEqual(views(), first);
        revoked = next;
        return [first, views()];
      },
      all = (value) => [value, value, value, value];
    assert.deepEqual(await verify(twin, {}), all(VALID));
    assert.deepEqual(await verify(twin, { statement: 51 + K }), all(VALID));
    // The first timestamp of the main record is proven by +50 only.
    assert.deepEqual(await verify(twin, { statement: 50 }), [REVOKED, NO_POE, REVOKED, NO_POE]);
    assert.deepEqual(await verify(twin, { main: 50 }), [REVOKED, NO_POE, REVOKED, NO_POE]);
    assert.deepEqual(await verify(other, { main: 50 }), all(NO_POE));
    assert.deepEqual(await verify(other, { statement: 50 }), [REVOKED, VALID, REVOKED, VALID]);
    assert.deepEqual(await verify(other, { main: 51 }), all(VALID));
    // The renewal proves the first timestamp, and the statement is under the same key.
    assert.deepEqual(await verify(twin, { main: 51 }), [REVOKED, VALID, REVOKED, VALID]);
    // A verification does not meet what it has itself observed before it was in doubt.
    for (const [tsa, revoked] of [
      [twin, { statement: 50 }],
      [twin, { main: 50 }],
      [other, { statement: 50 }],
    ]) {
      const doubted = await verify(tsa, revoked);
      assert.deepEqual(await verify(tsa, revoked, undefined, { next: {} }), [doubted, all(VALID)]);
      assert.deepEqual(await verify(tsa, {}, undefined, { next: revoked }), [all(VALID), doubted]);
    }
    // Both records are under one certificate, and only the source of one of them knows it.
    assert.deepEqual(await verify(twin, {}, mainRecord), all(VALID));
    assert.deepEqual(await verify(twin, { statement: 51 + K }, mainRecord), all(VALID));
    for (const knows of ['main', 'statement'])
      assert.deepEqual(await verify(twin, { [knows]: 50 }, mainRecord), [
        REVOKED,
        NO_POE,
        REVOKED,
        NO_POE,
      ]);
    assert.deepEqual(await verify(twin, { statement: 51 }, mainRecord), [
      REVOKED,
      VALID,
      REVOKED,
      VALID,
    ]);
    // Two statements under a key that is not one of the main record do not concern it.
    const second = make(34, other.key);
    assert.deepEqual(await verify(other, {}, f.evidenceRecord, { second }), all(VALID));
    assert.deepEqual(await verify(other, { statement: 50 }, f.evidenceRecord, { second }), [
      REVOKED,
      VALID,
      REVOKED,
      VALID,
    ]);
    // A CRL in the token of a statement is as good as its status source.
    const listed = (from, name = 31) => ({
      crls: [root.crl([{ serial: name, revokedAt: start + from }], { thisUpdate: K - 1 })],
    });
    assert.deepEqual(await verify(twin, {}, f.evidenceRecord, listed(50, 5)), all(VALID));
    assert.deepEqual(await verify(twin, {}, f.evidenceRecord, listed(51)), [
      'INVALID/TSA_TIME_OR_REVOCATION',
      VALID,
      'INVALID/TSA_TIME_OR_REVOCATION',
      VALID,
    ]);
    assert.deepEqual(await verify(twin, {}, f.evidenceRecord, listed(50)), [
      'INVALID/TSA_TIME_OR_REVOCATION',
      NO_POE,
      'INVALID/TSA_TIME_OR_REVOCATION',
      NO_POE,
    ]);
    // So is one without accuracy, which is refused for that.
    const ACCURACY = 'INDETERMINATE/ERS_ACCURACY_REQUIRED';
    for (const [revoked, options, first] of [
      [{}, {}],
      [{ statement: 51 }, {}],
      [{ statement: 50 }, {}, NO_POE],
      [{}, listed(51)],
      [{}, listed(50), NO_POE],
    ])
      assert.deepEqual(
        await verify(twin, revoked, undefined, { ...options, accuracy: null }),
        [first ?? ACCURACY, first ?? VALID, first ?? ACCURACY, first ?? VALID],
        JSON.stringify([revoked, first]),
      );
  } finally {
    f.close();
  }
});

test('what an organization history in doubt shows is not retained', async () => {
  const f = await createIndependentOrganizationHistoryFixture();
  try {
    const { A: start, K, initialTSA, knowledge } = f,
      { preservationPolicy } = f.options;
    for (const [from, reason, historical, answer = 'AUTHORITY_REVOKED'] of [
      [50, 'VALID', NO_POE],
      // The renewal at +50 proves the first timestamp, so this verification sets the earliest time.
      [51, 'INVALID/ORG_KNOWLEDGE_ROLLBACK', VALID],
      // The first timestamp is from +1, and at K it is refused with another reason.
      [1, 'VALID', 'INVALID/TSA_KEY_COMPROMISED', 'TSA_KEY_COMPROMISED'],
    ]) {
      let now, revokedFrom;
      const verifier = createOrganizationHistoryVerifier({
          ...f.options,
          readKnowledge: () => now,
          preservationPolicy: {
            ...preservationPolicy,
            resolveTimestamp: (token) => ({
              ...preservationPolicy.resolveTimestamp(token),
              status: ({ certificate, stateTime, knowledgeTime }) =>
                c.equal(certificate, initialTSA.certificate) &&
                stateTime >= start + revokedFrom &&
                knowledgeTime >= K
                  ? { overall: 'INVALID', reason: answer }
                  : { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' },
            }),
          },
        }),
        verify = (time, material, revoked) => {
          now = { ...knowledge, ...material, knowledgeTime: time };
          revokedFrom = revoked;
          return verifier.verify(f.input);
        },
        first = verify(K, { statusMaterial: [], certificateStatusMaterial: [] }, from);
      assert.equal(shown(first.historicalAuthorization), historical);
      assert.equal(shown(verify(K - 1, {}, Infinity)), reason);
    }
  } finally {
    f.close();
  }
});
