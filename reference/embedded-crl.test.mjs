import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  classicalDeadlinePolicy,
  coverageAskedOnce,
  signatureValueHash,
} from './classical-deadline.mjs';
import { embeddedRevocation, embeddedRevocations } from './embedded-crl.mjs';

const hex = (value) => Buffer.from(value, 'hex'),
  AT = 1_796_000_000,
  REVOKED = AT - 500,
  name = p.name('Example TSA issuer'),
  keys = {
    rsa: generateKeyPairSync('rsa', { modulusLength: 2048 }),
    ec: generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    'ml-dsa-65': generateKeyPairSync('ml-dsa-65'),
    ed448: generateKeyPairSync('ed448'),
  },
  algorithms = {
    rsa: [c.seq(c.oid('1.2.840.113549.1.1.11'), c.der(5, Buffer.alloc(0))), 'sha256'],
    ec: [c.seq(c.oid('1.2.840.10045.4.3.2')), 'sha256'],
    'ml-dsa-65': [c.seq(c.oid('2.16.840.1.101.3.4.3.18')), null],
    ed448: [c.seq(c.oid('1.3.101.113')), null],
  },
  SERIAL = 77n,
  time = (seconds) => p.generalizedTime(seconds),
  reason = (code) => p.extension('2.5.29.21', c.der(10, Buffer.from([code]))),
  invalidity = (seconds) => p.extension('2.5.29.24', time(seconds)),
  entry = (serial, at, ...list) =>
    c.seq(c.integer(serial), time(at), ...(list.length ? [c.seq(...list)] : [])),
  point = (value, critical = true) => p.extension('2.5.29.28', hex(value), critical);
function crl({
  key = 'rsa',
  signer = keys[key].privateKey,
  issuer = name,
  thisUpdate = AT - 100,
  entries = [entry(SERIAL, REVOKED)],
  extensions = [p.extension('2.5.29.20', c.integer(4))],
  version = [c.integer(1)],
  inner = algorithms[key][0],
  damage = false,
  next = [time(thisUpdate + 50)],
  more = [],
} = {}) {
  const [algorithm, hash] = algorithms[key],
    tbs = c.seq(
      ...version,
      inner,
      issuer,
      time(thisUpdate),
      ...next,
      ...(entries.length ? [c.seq(...entries)] : []),
      ...(extensions.length ? [c.der(0xa0, c.seq(...extensions))] : []),
      ...more,
    ),
    signature = sign(hash, tbs, signer);
  if (damage) signature[9] ^= 1;
  return c.seq(tbs, algorithm, c.bit(signature));
}
const read = (raws, { key = 'rsa', ...changes } = {}) =>
  embeddedRevocations([raws].flat(), {
    serial: SERIAL,
    issuerName: name,
    issuerKey: keys[key].publicKey,
    ...changes,
  }).map(({ signature, thisUpdate, ...rest }) => rest);
const shown = (effectiveTime = REVOKED, keyAtRisk = true, hold = false) => ({
  hold,
  keyAtRisk,
  effectiveTime,
});

test('an entry of a sound CRL is read under each kind of key', () => {
  for (const key of Object.keys(keys)) {
    assert.deepEqual(read(crl({ key }), { key }), [shown()], key);
    assert.deepEqual(read(crl({ key, damage: true }), { key }), [], `${key}, wrong signature`);
    assert.deepEqual(
      read(
        crl({
          key,
          signer: generateKeyPairSync(
            ...(key === 'rsa'
              ? ['rsa', { modulusLength: 2048 }]
              : key === 'ec'
                ? ['ec', { namedCurve: 'P-256' }]
                : [key]),
          ).privateKey,
        }),
        { key },
      ),
      [],
      `${key}, another key`,
    );
  }
  const [{ signature, thisUpdate }] = embeddedRevocations([crl()], {
    serial: SERIAL,
    issuerName: name,
    issuerKey: keys.rsa.publicKey,
  });
  assert.equal(signature.length, 256);
  assert.equal(thisUpdate, AT - 100);
});

test('the reason and the invalidity date of an entry', () => {
  for (const [list, expected] of [
    [[], [shown()]],
    ...[0, 3, 4, 5].map((code) => [[reason(code)], [shown(REVOKED, false)]]),
    ...[1, 2, 9, 10].map((code) => [[reason(code)], [shown()]]),
    [[reason(6)], [shown(REVOKED, true, true)]],
    [[reason(8)], []],
    [[reason(7)], []],
    [[reason(11)], []],
    [[p.extension('2.5.29.21', hex('0a020001'))], []],
    [[p.extension('2.5.29.21', hex('020101'))], []],
    [[invalidity(REVOKED - 50)], [shown(REVOKED - 50)]],
    [[invalidity(REVOKED + 50)], [shown()]],
    [[reason(4), invalidity(REVOKED - 50)], [shown(REVOKED - 50, false)]],
    [[p.extension('2.5.29.24', hex('170d3236303130313030303030305a'))], []],
    // An entry extension that is not read.
    [[p.extension('1.2.3.4', hex('0500'))], [shown()]],
    [[p.extension('1.2.3.4', hex('0500'), true)], []],
    [[p.extension('2.5.29.29', c.seq(c.der(0xa4, name)), true)], []],
    [[p.extension('2.5.29.29', c.seq(c.der(0xa4, name)))], []],
  ])
    assert.deepEqual(read(crl({ entries: [entry(SERIAL, REVOKED, ...list)] })), expected);
});

test('the entries of other certificates', () => {
  const other = entry(5n, REVOKED);
  assert.deepEqual(read(crl({ entries: [] })), []);
  assert.deepEqual(read(crl({ entries: [other] })), []);
  assert.deepEqual(read(crl({ entries: [other, entry(SERIAL, REVOKED)] })), [shown()]);
  // An indirect CRL, and a critical extension that is not read, anywhere in the list.
  for (const [id, critical] of [
    ['2.5.29.29', true],
    ['1.2.3.4', true],
  ]) {
    const value = id === '2.5.29.29' ? c.seq(c.der(0xa4, name)) : hex('0500');
    assert.deepEqual(
      read(
        crl({
          entries: [entry(5n, REVOKED, p.extension(id, value, critical)), entry(SERIAL, REVOKED)],
        }),
      ),
      [],
    );
  }
  // A serial number twice, and in two CRLs: every entry is reported.
  const twice = [entry(SERIAL, REVOKED, reason(4)), entry(SERIAL, REVOKED - 9)];
  assert.deepEqual(read(crl({ entries: twice })), [shown(REVOKED, false), shown(REVOKED - 9)]);
  assert.deepEqual(read(twice.map((one) => crl({ entries: [one] }))), [
    shown(REVOKED, false),
    shown(REVOKED - 9),
  ]);
  assert.deepEqual(read([Buffer.from('no CRL'), crl({ damage: true }), crl()]), [shown()]);
});

test('the issuer and the form of a CRL', () => {
  const printable = c.seq(
    c.der(0x31, c.seq(c.oid('2.5.4.3'), c.der(0x13, Buffer.from('EXAMPLE  tsa issuer')))),
  );
  for (const [changes, expected] of [
    [{ issuer: p.name('Another issuer') }, []],
    [{ issuer: printable }, [shown()]],
    // After its nextUpdate a CRL still shows the revocation.
    [{ thisUpdate: AT - 100_000 }, [shown()]],
    [{ version: [], extensions: [] }, [shown()]],
    [{ version: [c.integer(2)] }, []],
    [{ extensions: [] }, [shown()]],
    [{ inner: algorithms.ec[0] }, []],
  ])
    assert.deepEqual(read(crl(changes)), expected, JSON.stringify(Object.keys(changes)));
});

test('the extensions of a CRL', () => {
  const number = p.extension('2.5.29.20', c.integer(4));
  for (const [label, list, expected] of [
    ['a delta CRL', [p.extension('2.5.29.27', c.integer(3), true)], false],
    ['a delta CRL, not critical', [p.extension('2.5.29.27', c.integer(3))], false],
    ['an unknown one', [p.extension('1.2.3.4', hex('0500'))], true],
    ['an unknown critical one', [p.extension('1.2.3.4', hex('0500'), true)], false],
    ...['2.5.29.44', '2.5.29.45', '2.5.29.63'].map((id) => [
      id,
      [p.extension(id, hex('3000'))],
      false,
    ]),
    ['the same one twice', [number], false],
    // issuingDistributionPoint
    ['only a distribution point', [point('3006a004a0028600')], true],
    ['onlyContainsUserCerts', [point('30038101ff')], true],
    ['onlyContainsCACerts', [point('30038201ff')], false],
    ['onlySomeReasons', [point('300483020560')], true],
    ['indirectCRL', [point('30038401ff')], false],
    ['onlyContainsAttributeCerts', [point('30038501ff')], false],
    ['indirectCRL, not critical', [point('30038401ff', false)], false],
    ['user certificates and a distribution point', [point('3009a004a00286008101ff')], true],
    ['explicit FALSE flags', [point('300c810100820100840100850100')], true],
    ['user and CA certificates', [point('30068101ff8201ff')], false],
    ['user and attribute certificates', [point('30068101ff8501ff')], false],
    ['flags in another order', [point('30068401008101ff')], false],
    ['the same flag twice', [point('30068101ff8101ff')], false],
    ['an unknown field', [point('30038601ff')], false],
    ['a flag of two octets', [point('30048102ffff')], false],
    ['an empty sequence', [point('3000')], false],
    ['another type', [point('0500')], false],
  ])
    assert.deepEqual(
      read(crl({ extensions: [number, ...list] })),
      expected ? [shown()] : [],
      label,
    );
  // A CRL without an entry for the certificate shows nothing, whatever its scope is.
  for (const value of ['3006a004a0028600', '30038101ff', '300483020560'])
    assert.deepEqual(
      read(crl({ entries: [entry(5n, REVOKED)], extensions: [number, point(value)] })),
      [],
    );
});

// The deadline of an RSA signature, and a token whose interval ends at UPPER.
const DEADLINE = 1_805_068_800,
  UPPER = REVOKED - 100;
function judge(
  entries,
  {
    evidence,
    key = 'rsa',
    bounded = true,
    upper = UPPER,
    at = AT,
    revokedAt = Infinity,
    ...rest
  } = {},
) {
  const crls = entries.map((one) => (Buffer.isBuffer(one) ? one : crl({ key, ...one })));
  const { failure, revokedAt: end } = embeddedRevocation({
    crls,
    serial: SERIAL,
    issuerName: name,
    issuerKey: keys[key].publicKey,
    info: { genTime: upper, ...(bounded ? { accuracy: 1, poeUpperBound: upper } : {}) },
    revokedAt,
    at,
    ...rest,
  })(evidence);
  return [failure && `${failure.overall ?? 'INVALID'}/${failure.code}`, end];
}
const listed = (at, ...list) => ({ entries: [entry(SERIAL, at, ...list)] }),
  superseded = (at) => listed(at, reason(4)),
  held = (at) => listed(at, reason(6)),
  INVALID = 'INVALID/TSA_TIME_OR_REVOCATION',
  NO_POE = 'INDETERMINATE/TSA_REVOKED_NO_POE',
  ON_HOLD = 'INDETERMINATE/TSA_CERTIFICATE_ON_HOLD',
  ACCURACY = 'INDETERMINATE/TSA_ACCURACY_REQUIRED',
  UNPROVEN = 'INDETERMINATE/TSA_REVOCATION_AUTHENTICITY_UNPROVEN';

test('a CRL without nextUpdate, with critical extensions that are read, and with a field too much', () => {
  assert.deepEqual(read(crl({ next: [] })), [shown()]);
  assert.deepEqual(read(crl({ next: [c.integer(1)] })), []);
  assert.deepEqual(read(crl({ more: [c.integer(1)] })), []);
  assert.deepEqual(read(crl({ extensions: [p.extension('2.5.29.20', c.integer(4), true)] })), [
    shown(),
  ]);
  const critical = p.extension('2.5.29.21', c.der(10, Buffer.from([4])), true);
  assert.deepEqual(read(crl({ entries: [entry(SERIAL, REVOKED, critical)] })), [
    shown(REVOKED, false),
  ]);
});

test('a coverage source is asked once about one CRL and one deadline', () => {
  const asked = [],
    source = (query) => {
      asked.push(query);
      return { coverUpperBound: asked.length };
    },
    askingOnce = coverageAskedOnce(),
    [first, second] = [1, 2].map(
      (n) => askingOnce({ classicalCoverage: source, name: n }).classicalCoverage,
    ),
    query = { role: 'TSA_REVOCATION_LIST', signatureHash: 'aa', deadline: 5 };
  assert.deepEqual(first(query), { coverUpperBound: 1 });
  assert.deepEqual(second(query), { coverUpperBound: 1 });
  assert.deepEqual(second({ ...query, deadline: 6 }), { coverUpperBound: 2 });
  assert.deepEqual(first({ ...query, signatureHash: 'bb' }), { coverUpperBound: 3 });
  // Another signature is not a CRL inside a token.
  for (const bound of [4, 5])
    assert.deepEqual(first({ ...query, role: 'CMS' }), { coverUpperBound: bound });
});

test('a revocation and the interval of the token', () => {
  const by = (bound) => ({ existedBy: () => bound });
  for (const [entries, options, expected] of [
    [[], {}, [undefined, Infinity]],
    [[superseded(UPPER + 1)], {}, [undefined, UPPER + 1]],
    [[superseded(UPPER)], {}, [INVALID, UPPER]],
    [[superseded(UPPER - 9)], {}, [INVALID, UPPER - 9]],
    // Another reason, or none, puts the key in doubt.
    [[listed(UPPER)], {}, [INVALID, UPPER]],
    [[listed(UPPER + 1)], {}, [NO_POE, UPPER + 1]],
    [[listed(UPPER + 9)], { evidence: by(UPPER + 8) }, [undefined, UPPER + 9]],
    [[listed(UPPER + 9)], { evidence: by(UPPER + 9) }, [NO_POE, UPPER + 9]],
    [
      [listed(UPPER + 9)],
      { evidence: by(UPPER + 6), revokedAt: UPPER + 7 },
      [undefined, UPPER + 9],
    ],
    [[listed(UPPER + 9)], { evidence: by(UPPER + 7), revokedAt: UPPER + 7 }, [NO_POE, UPPER + 9]],
    // Of several entries the earliest time counts, and one doubt is enough.
    [[superseded(UPPER + 5), listed(UPPER + 9)], {}, [NO_POE, UPPER + 5]],
    [[superseded(UPPER + 5), listed(UPPER + 9)], { evidence: by(UPPER + 5) }, [NO_POE, UPPER + 5]],
    [
      [superseded(UPPER + 5), listed(UPPER + 9)],
      { evidence: by(UPPER + 4) },
      [undefined, UPPER + 5],
    ],
    [[superseded(UPPER + 5), superseded(UPPER)], {}, [INVALID, UPPER]],
    // Without accuracy.
    [[superseded(UPPER)], { bounded: false }, [INVALID, UPPER]],
    [[superseded(UPPER + 1)], { bounded: false }, [ACCURACY, UPPER + 1]],
    [[listed(UPPER + 1)], { bounded: false }, [ACCURACY, UPPER + 1]],
    // A hold is not the end of the certificate, and a revocation is judged before it.
    [[held(UPPER)], {}, [ON_HOLD, Infinity]],
    [[held(UPPER + 1)], {}, [undefined, Infinity]],
    [[held(UPPER)], { bounded: false }, [ON_HOLD, Infinity]],
    [[held(UPPER + 1)], { bounded: false }, [ACCURACY, Infinity]],
    [[held(UPPER), superseded(UPPER)], {}, [INVALID, UPPER]],
    [[held(UPPER), listed(UPPER + 1)], {}, [NO_POE, UPPER + 1]],
    [[held(UPPER), superseded(UPPER + 1)], {}, [ON_HOLD, UPPER + 1]],
  ])
    assert.deepEqual(judge(entries, options), expected);
});

test('a CRL counts from its thisUpdate', () => {
  const one = { ...superseded(UPPER), thisUpdate: AT };
  assert.deepEqual(judge([one]), [INVALID, UPPER]);
  assert.deepEqual(judge([one], { at: AT - 1 }), [undefined, Infinity]);
  assert.deepEqual(judge([one], { at: AT - 1, evidence: { at: AT } }), [INVALID, UPPER]);
  // After its nextUpdate it still shows the revocation.
  assert.deepEqual(judge([one], { at: AT + 5000 }), [INVALID, UPPER]);
});

test('a classical CRL signature after its deadline', () => {
  const cover = (seconds) => ({ evidence: { cover: BigInt(seconds) * 1_000_000n } }),
    late = { at: DEADLINE },
    policy = (coverage) => ({
      policy: classicalDeadlinePolicy({ classicalCoverage: coverage }),
    });
  assert.deepEqual(judge([superseded(UPPER)], { at: DEADLINE - 1 }), [INVALID, UPPER]);
  for (const one of [superseded(UPPER), superseded(UPPER + 1), listed(UPPER + 1), held(UPPER)])
    assert.deepEqual(judge([one], late), [UNPROVEN, Infinity]);
  assert.deepEqual(judge([superseded(UPPER)], { ...late, ...cover(DEADLINE - 1) }), [
    INVALID,
    UPPER,
  ]);
  assert.deepEqual(judge([superseded(UPPER)], { ...late, ...cover(DEADLINE) }), [
    UNPROVEN,
    Infinity,
  ]);
  // A wrong signature shows nothing at any time.
  assert.deepEqual(judge([{ ...superseded(UPPER), damage: true }], late), [undefined, Infinity]);
  // The coverage source of the relying party gets the signature value of the CRL.
  const raw = crl(superseded(UPPER)),
    asked = [];
  const source = (upper) => (query) => {
    asked.push(query);
    return { coverUpperBound: upper };
  };
  assert.deepEqual(judge([raw], { ...late, ...policy(source(DEADLINE - 1)) }), [INVALID, UPPER]);
  assert.deepEqual(judge([raw], { ...late, ...policy(source(DEADLINE)) }), [UNPROVEN, Infinity]);
  assert.deepEqual(asked[0], {
    algorithm: 'rsa',
    tier: 'B',
    role: 'TSA_REVOCATION_LIST',
    signatureHash: signatureValueHash(c.parseDER(raw).children[2].value.subarray(1)),
    deadline: DEADLINE,
  });
  // Another deadline of the relying party, a post-quantum issuer, and a key without a deadline.
  const early = classicalDeadlinePolicy({ classicalDeadlines: { rsa: AT } });
  assert.deepEqual(judge([superseded(UPPER)], { policy: early }), [UNPROVEN, Infinity]);
  assert.deepEqual(judge([superseded(UPPER)], { ...late, key: 'ml-dsa-65' }), [INVALID, UPPER]);
  assert.deepEqual(judge([superseded(UPPER)], { key: 'ed448' }), [UNPROVEN, Infinity]);
});

test('the times of a CRL', () => {
  const utc = (text) => c.der(23, Buffer.from(text)),
    general = (text) => c.der(24, Buffer.from(text)),
    revokedAt = (value) => read(crl({ entries: [c.seq(c.integer(SERIAL), value)] }));
  // RFC 5280 section 4.1.2.5.1: a two-digit year from 50 is in the twentieth century.
  for (const [value, expected] of [
    [utc('491231235959Z'), '2049-12-31T23:59:59Z'],
    [utc('500101000000Z'), '1950-01-01T00:00:00Z'],
    [general('20500101000000Z'), '2050-01-01T00:00:00Z'],
    [utc('240229000000Z'), '2024-02-29T00:00:00Z'],
  ])
    assert.deepEqual(revokedAt(value), [shown(Date.parse(expected) / 1000)]);
  for (const value of [
    utc('250229000000Z'),
    general('20260230000000Z'),
    general('20260101240000Z'),
    general('20260101000060Z'),
    general('20260101000000.5Z'),
    general('202601010000Z'),
    utc('260101000000+0100'),
    utc('20260101000000Z'),
    general('260101000000Z'),
    c.octet(Buffer.from('20260101000000Z')),
  ])
    assert.deepEqual(revokedAt(value), []);
});
