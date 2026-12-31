import assert from 'node:assert/strict';
import { createHash, sign, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import * as c from './core.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import * as cades from './cades.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import { classicalDeadlinePolicy } from './classical-deadline.mjs';
import { verificationOutcome } from './verification-result.mjs';
import * as pades from './pades.mjs';
import { extension, issueCertificate, name as distinguishedName } from './pki.mjs';
import { issueOCSP, ocspRequest, verifyOCSP } from './revocation.mjs';
import {
  O,
  epoch,
  fixture,
  cmsView,
  rewriteCMS,
  unsignedValues,
  replaceUnsigned,
} from './cades-fixtures.mjs';
import { padesFixture, independentDSS, replaceCMS } from './pades-fixtures.mjs';
import { applicationFixture } from './timestamp-application-fixtures.mjs';
import { encodeTimestampResponse } from './timestamp-protocol.mjs';
import { TimestampResponseVerifier } from './timestamp-service.mjs';
import { Journal } from './state.mjs';
import {
  TimestampAuthority,
  timestampRequest,
  tokenFromResponse,
  verifyExternalTimestampToken,
  verifyTimestampToken,
} from './timestamp.mjs';

const raw = readFileSync(new URL('./vectors/cades-timestamp-token-crls.json', import.meta.url));
assert.equal(
  createHash('sha256').update(raw).digest('hex'),
  'c9b2e2d8a0f5ad081641a9a1a3145be8f4e5d2cac6b61bb2fb9fe2884d550534',
);
const corpus = JSON.parse(raw);
const ES512 = '1.2.840.10045.4.3.4';
const bytes = (value) => Buffer.from(value, 'base64');

test('CRLs in timestamp tokens and equivalent issuer names: recorded documents', async (t) => {
  const { root, signer, tsa, successor } = Object.fromEntries(
    Object.entries(corpus.certificates).map(([name, value]) => [name, bytes(value)]),
  );
  const start = corpus.epoch - 100,
    end = corpus.epoch + 100000;
  const trustDomainID = Buffer.from(corpus.scope.trustDomainID, 'hex'),
    scope = { ...corpus.scope, trustDomainID };
  const id = (certificate) => c.keyID(new X509Certificate(certificate).publicKey);
  const authorityResolver = createAuthorityResolver({
    trustDomainID,
    authorities: [root, tsa, successor].map((certificate) => ({
      mode: 'CERTIFICATE',
      certificate,
      knownAt: start,
      validFrom: start,
      validUntil: end,
      roles: certificate === root ? ['ISSUER', 'STATUS_AUTHORITY'] : ['TIMESTAMP_AUTHORITY'],
      scopes: [scope],
      status: {
        authorityID: id(certificate),
        trustDomainID,
        scope: 'AUTHORITY',
        status: 'GOOD',
        publishedAt: start,
        nextUpdate: end,
      },
    })),
  });
  const certificates = [root, signer, tsa, successor];
  assert.equal(corpus.cases.length, 99);
  for (const entry of corpus.cases)
    await t.test(entry.name, () => {
      const at = corpus.epoch + entry.at;
      const result = cades.verifyCAdES(bytes(corpus.documents[entry.document]), {
        content: bytes(corpus.content),
        minimumLevel: entry.minimumLevel,
        validationTime: at,
        knowledgeTime: at,
        policy: {
          trustedRoots: [root],
          authorityResolver,
          scope,
          algorithmDeadlines: { [O.es256]: end },
          hashDeadlines: { [O.sha256]: end, [O.sha512]: end },
          keyDeadlines: Object.fromEntries(
            certificates.map((certificate) => [id(certificate).toString('hex'), end]),
          ),
          timestampPolicies: [corpus.timestampPolicy],
          currentMaterial: {
            certificates,
            crls: entry.relyingPartyCRLs.map((name) => bytes(corpus.crls[name])),
          },
        },
      });
      assert.deepEqual([result.overall, result.reason], [entry.overall, entry.reason]);
    });
});

test('recorded CRLs are signed by the root under the algorithm they name, unless a case says otherwise', () => {
  const key = new X509Certificate(bytes(corpus.certificates.root)).publicKey;
  const signed = (crl) => {
    const [tbs, algorithm, signature] = c.parseDER(crl).children,
      hash = { [O.es256]: 'sha256', [ES512]: 'sha512' }[c.oidText(algorithm.children[0])];
    assert(hash);
    return { hash, sound: verify(hash, tbs.raw, key, signature.value.subarray(1)) };
  };
  const inside = (document) =>
    [
      document,
      ...unsignedValues(document, O.signatureTimestamp),
      ...unsignedValues(document, O.archiveTimestamp),
    ].flatMap((value) => cmsView(value).crls.map((crl) => signed(crl.raw)));
  const sound = { relyingParty: 0, document: 0 };
  for (const entry of corpus.cases) {
    const places = {
      relyingParty: entry.relyingPartyCRLs.map((name) => signed(bytes(corpus.crls[name]))),
      document: inside(bytes(corpus.documents[entry.document])),
    };
    const all = Object.values(places).flat();
    assert.equal(
      all.some((crl) => !crl.sound),
      entry.name.includes('wrong signature'),
      entry.name,
    );
    assert.equal(
      all.some((crl) => crl.hash === 'sha512'),
      entry.name.includes('another algorithm'),
      entry.name,
    );
    for (const [place, crls] of Object.entries(places))
      sound[place] += crls.filter((crl) => crl.hash === 'sha512' && crl.sound).length;
  }
  assert.deepEqual(sound, { relyingParty: 2, document: 3 });
});

const at = epoch + 40;
const flip = (value) => {
  const changed = Buffer.from(value);
  changed[changed.length - 1] ^= 1;
  return changed;
};
// The same CRL signed again by the synthetic root with ECDSA and SHA-512, which is not selected.
// It can name another algorithm than that: one of another key type, or one that is not known. The
// identifier can have parameters, which none of these algorithms permits.
const ML_DSA_87 = '2.16.840.1.101.3.4.3.19',
  UNKNOWN = '1.3.6.1.4.1.99999.1',
  NULL = c.der(5, Buffer.alloc(0));
const otherAlgorithm = (f, crl, named = ES512, ...parameters) => {
  const fields = c.parseDER(crl).children[0].children.map((field) => field.raw),
    id = c.seq(c.oid(named), ...parameters),
    tbs = c.seq(fields[0], id, ...fields.slice(2)),
    hash = named === O.es256 ? 'sha256' : 'sha512';
  return c.seq(tbs, id, c.bit(sign(hash, tbs, f.root.privateKey)));
};
// The root under another issuer name: equivalent under RFC 5280 section 7.1, not comparable, or different.
const issuers = (f) => {
  const attribute = c.parseDER(f.root.cert.subject).children[0].children[0];
  const issuer = (tag, text) => ({
    ...f.root,
    cert: {
      ...f.root.cert,
      subject: c.seq(c.set(c.seq(attribute.children[0].raw, c.der(tag, Buffer.from(text))))),
    },
  });
  const { tag, value } = attribute.children[1],
    text = value.toString();
  return {
    same: f.root,
    equivalent: issuer(tag, text.toUpperCase()),
    incomparable: issuer(0x13, text.replaceAll(' ', '_')),
    other: issuer(tag, 'Other Root'),
  };
};
const revoking = (f, who, issuer, extra = {}) =>
  f.crl({
    issuer,
    number: 2,
    entries: [{ serial: f[who].cert.serial, reason: 1, revokedAt: epoch }],
    ...extra,
  });
const summary = (result) => `${result.overall}/${result.reason}`;

const formats = {
  CAdES: {
    make: fixture,
    timestamped: (f) => f.augment(cades, f.baseCMS(cades), 'T', { at: epoch + 20 }).cms,
    embed: (f, value, crls) => rewriteCMS(value, { certificates: f.material().certificates, crls }),
    verify: (f, value, policy) =>
      cades.verifyCAdES(value, {
        content: f.content,
        minimumLevel: 'T',
        validationTime: at,
        knowledgeTime: at,
        policy,
      }),
    valid: 'VALID/CADES_VALID',
  },
  PAdES: {
    make: padesFixture,
    timestamped: async (f) =>
      (await f.augment(pades, await f.sign(pades), 'T', { at: epoch + 20 })).pdf,
    embed: (f, value, crls) =>
      independentDSS(value, { certificates: f.material().certificates, crls }),
    verify: (f, value, policy) =>
      pades.verifyPAdES(value, {
        minimumLevel: 'T',
        validationTime: at,
        knowledgeTime: at,
        policy,
      }),
    valid: 'VALID/PADES_VALID',
  },
};

for (const [format, form] of Object.entries(formats))
  test(`${format}: the issuer name of a CRL decides after RFC 5280 name comparison`, async (t) => {
    const f = form.make();
    t.after(() => f.close());
    const names = issuers(f),
      document = await form.timestamped(f),
      good = f.material().crls[0],
      revoked = 'INVALID/CADES_CERTIFICATE_REVOKED',
      missing = 'INDETERMINATE/CADES_CRL_MISSING',
      name = 'INVALID/CADES_ISSUER_NAME_ENCODING',
      wrong = 'INVALID/CADES_CRL_SIGNATURE',
      unsupported = 'UNSUPPORTED/CADES_CRL_ALGORITHM_UNSUPPORTED';
    const rows = [
      // [case, CRL, result beside a good CRL, result as the only CRL]
      ['equivalent, without entries', f.crl({ issuer: names.equivalent }), null, form.valid],
      ...['signer', 'tsa'].flatMap((who) => [
        [`same bytes, revokes the ${who}`, revoking(f, who, names.same), revoked, revoked],
        [`equivalent, revokes the ${who}`, revoking(f, who, names.equivalent), revoked, revoked],
        [`different, revokes the ${who}`, revoking(f, who, names.other), form.valid, missing],
      ]),
      ...[
        ['other algorithm', (crl) => otherAlgorithm(f, crl), unsupported],
        ['other algorithm and wrong signature', (crl) => flip(otherAlgorithm(f, crl)), wrong],
        ['algorithm of another key type', (crl) => otherAlgorithm(f, crl, ML_DSA_87), wrong],
        ['unknown algorithm', (crl) => otherAlgorithm(f, crl, UNKNOWN), unsupported],
      ].map(([label, change, expected]) => [
        `same bytes, ${label}`,
        change(revoking(f, 'signer', names.same)),
        expected,
        expected,
      ]),
      [
        'equivalent, wrong signature',
        flip(revoking(f, 'signer', names.equivalent)),
        form.valid,
        missing,
      ],
      [
        'equivalent, other algorithm',
        otherAlgorithm(f, revoking(f, 'signer', names.equivalent)),
        unsupported,
        unsupported,
      ],
      [
        'equivalent, other algorithm and wrong signature',
        flip(otherAlgorithm(f, revoking(f, 'signer', names.equivalent))),
        form.valid,
        missing,
      ],
      // The key of the root cannot check these two, so they are not taken for another issuer's.
      ...[ML_DSA_87, UNKNOWN].map((id) => [
        `equivalent, named algorithm ${id}`,
        otherAlgorithm(f, revoking(f, 'signer', names.equivalent), id),
        unsupported,
        unsupported,
      ]),
      [
        'not comparable, signed by the root, without entries',
        f.crl({ number: 2, issuer: names.incomparable }),
        name,
        name,
      ],
      ['not comparable, signed by the root', revoking(f, 'signer', names.incomparable), name, name],
      [
        'not comparable, wrong signature',
        flip(revoking(f, 'signer', names.incomparable)),
        form.valid,
        missing,
      ],
      [
        'not comparable, other algorithm',
        otherAlgorithm(f, revoking(f, 'signer', names.incomparable)),
        name,
        name,
      ],
      ...[ML_DSA_87, UNKNOWN].map((id) => [
        `not comparable, named algorithm ${id}`,
        otherAlgorithm(f, revoking(f, 'signer', names.incomparable), id),
        form.valid,
        missing,
      ]),
      // The root signed these, and only the parameters of the identifier are wrong.
      ...[
        [O.es256, NULL],
        [ES512, NULL],
        // PAdES already refuses the structure of a CRL with two of them in the document.
        ...(format === 'CAdES'
          ? [
              [O.es256, c.integer(1)],
              [ES512, NULL, NULL],
            ]
          : []),
      ].flatMap(([id, ...parameters]) => {
        const named = (issuer) =>
            otherAlgorithm(f, revoking(f, 'signer', issuer), id, ...parameters),
          label = `${id} with parameters ${c.b64u(Buffer.concat(parameters))}`;
        return [
          [`same bytes, ${label}`, named(names.same), wrong, wrong],
          [`equivalent, ${label}`, named(names.equivalent), unsupported, unsupported],
          [`different, ${label}`, named(names.other), form.valid, missing],
          [`not comparable, ${label}`, named(names.incomparable), name, name],
          [
            `not comparable, ${label} and wrong signature`,
            flip(named(names.incomparable)),
            form.valid,
            missing,
          ],
        ];
      }),
      [
        'not comparable, algorithm of another key type with parameters',
        otherAlgorithm(f, revoking(f, 'signer', names.incomparable), ML_DSA_87, NULL),
        form.valid,
        missing,
      ],
      [
        'not comparable, other algorithm and wrong signature',
        flip(otherAlgorithm(f, revoking(f, 'signer', names.incomparable))),
        form.valid,
        missing,
      ],
    ];
    for (const [label, crl, beside, alone] of rows)
      for (const [crls, expected] of [
        [[good, crl], beside],
        [[crl], alone],
      ]) {
        if (!expected) continue;
        const policy = (list) => f.policy({ currentMaterial: { ...f.material(), crls: list } });
        const place = `${label}, ${crls.length === 1 ? 'as the only CRL' : 'beside a good CRL'}`;
        assert.equal(
          summary(await form.verify(f, document, policy(crls))),
          expected,
          `${place}, relying party`,
        );
        const embedded = form.embed(f, document, crls);
        assert.equal(
          summary(await form.verify(f, embedded, policy(crls))),
          expected,
          `${place}, document and relying party`,
        );
        if (crls.length === 2)
          assert.equal(
            summary(await form.verify(f, embedded, policy([good]))),
            expected,
            `${place}, document`,
          );
      }
  });

for (const [format, form] of Object.entries(formats))
  test(`${format}: every CRL counts when two state different reasons for one TSA certificate`, async (t) => {
    const f = form.make();
    t.after(() => f.close());
    const document = await form.timestamped(f),
      good = f.material().crls[0];
    for (const [revokedAt, earlier, later, expected] of [
      [epoch, 1, 4, 'INVALID/CADES_CERTIFICATE_REVOKED'],
      [epoch, 4, 1, 'INVALID/CADES_CERTIFICATE_REVOKED'],
      [epoch + 32, 1, 4, 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE'],
      [epoch + 32, 4, 1, 'INDETERMINATE/CADES_TSA_REVOKED_NO_POE'],
      [epoch + 32, 4, 4, form.valid],
    ]) {
      const entry = (reason) => [{ serial: f.tsa.cert.serial, reason, revokedAt }];
      const first = f.crl({ number: 2, thisUpdate: epoch + 33, entries: entry(earlier) }),
        second = f.crl({ number: 3, thisUpdate: epoch + 35, entries: entry(later) });
      for (const crls of [
        [good, first, second],
        [second, first, good],
      ]) {
        const label = `reasons ${earlier} and ${later}, revoked at ${revokedAt - epoch}`;
        const policy = (list) => f.policy({ currentMaterial: { ...f.material(), crls: list } });
        assert.equal(summary(await form.verify(f, document, policy(crls))), expected, label);
        assert.equal(
          summary(await form.verify(f, form.embed(f, document, crls), policy([good]))),
          expected,
          `${label}, in the document`,
        );
      }
    }
  });

test('a good CRL inside a timestamp token supports a PAdES result and not a CAdES result', async (t) => {
  const none = (f) => f.policy({ currentMaterial: { ...f.material(), crls: [] } });
  const f = fixture(),
    g = padesFixture();
  t.after(() => {
    f.close();
    g.close();
  });
  const cms = formats.CAdES.timestamped(f),
    [token] = unsignedValues(cms, O.signatureTimestamp);
  const carrying = replaceUnsigned(cms, O.signatureTimestamp, [
    rewriteCMS(token, { crls: [f.material().crls[0]] }),
  ]);
  assert.equal(cmsView(unsignedValues(carrying, O.signatureTimestamp)[0]).crls.length, 1);
  assert.equal(
    summary(formats.CAdES.verify(f, carrying, none(f))),
    'INDETERMINATE/CADES_CRL_MISSING',
  );
  const pdf = await formats.PAdES.timestamped(g);
  assert.equal(
    summary(await formats.PAdES.verify(g, pdf, none(g))),
    'INDETERMINATE/CADES_CRL_MISSING',
  );
  const carried = replaceCMS(pdf, -1, (value) =>
    rewriteCMS(value, { crls: [g.material().crls[0]] }),
  );
  assert.equal(summary(await formats.PAdES.verify(g, carried, none(g))), 'VALID/PADES_VALID');
});

test('the status is missing without a CRL that could show it, and stale when one does not fit', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const good = f.material().crls[0],
    stale = f.crl({ nextUpdate: epoch + 30 });
  for (const [crls, knownCRLs, expected] of [
    [[good], [], 'VALID/CADES_MATERIAL_VALID'],
    [[], [good], 'INDETERMINATE/CADES_CRL_MISSING'],
    [[], [stale], 'INDETERMINATE/CADES_CRL_MISSING'],
    [[], [], 'INDETERMINATE/CADES_CRL_MISSING'],
    [[stale], [], 'INDETERMINATE/CADES_CRL_STALE'],
    [[stale], [stale], 'INDETERMINATE/CADES_CRL_STALE'],
  ])
    assert.equal(
      summary(
        validateCAdESMaterial({
          certificate: f.signer.der,
          certificates: f.material().certificates,
          crls,
          knownCRLs,
          purpose: 'SIGNER',
          stateTime: at,
          knowledgeTime: at,
          policy: f.policy({ currentMaterial: { ...f.material(), crls: [] } }),
        }),
      ),
      expected,
    );
});

test('a CRL of the root counts only when it is dated within the period of the root certificate', (t) => {
  const f = fixture();
  t.after(() => f.close());
  // The knowledge time follows the end of the root, where the authority status of the fixture is stale.
  const { notBefore, notAfter } = f.root.cert,
    outside = 'INVALID/CADES_CRL_SIGNER_TIME',
    within = 'INDETERMINATE/AUTHORITY_STATUS_STALE';
  for (const [thisUpdate, expected] of [
    [notBefore - 1, outside],
    [notBefore, within],
    [notAfter - 1, within],
    [notAfter, outside],
  ])
    assert.equal(
      summary(
        validateCAdESMaterial({
          certificate: f.signer.der,
          certificates: f.material().certificates,
          knownCRLs: [f.crl({ number: 2, thisUpdate, nextUpdate: thisUpdate + 1000 })],
          purpose: 'SIGNER',
          stateTime: at,
          knowledgeTime: notAfter + 1,
          policy: f.policy({ currentMaterial: { ...f.material(), crls: [] } }),
        }),
      ),
      expected,
      `thisUpdate ${thisUpdate - notBefore} s after the start`,
    );
});

test('a CRL outside the selected profile gives the same result inside and outside a timestamp token', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const good = f.material().crls[0],
    names = issuers(f),
    cms = formats.CAdES.timestamped(f),
    archived = f.augment(cades, f.augment(cades, cms, 'LT', { at: epoch + 25 }).cms, 'LTA', {
      at: epoch + 30,
    }).cms;
  // Version 1 has neither a version field nor extensions.
  const version1 = (crl) => {
    const [tbs, algorithm] = c.parseDER(crl).children,
      body = c.seq(...tbs.children.slice(1, -1).map((field) => field.raw));
    return c.seq(body, algorithm.raw, c.bit(c.sign(body, f.root.privateKey)));
  };
  // Version 2 is written as 1, and version 1 has no version field.
  const written = (crl, version) => {
    const [tbs, algorithm] = c.parseDER(crl).children,
      body = c.seq(c.integer(version), ...tbs.children.slice(1).map((field) => field.raw));
    return c.seq(body, algorithm.raw, c.bit(c.sign(body, f.root.privateKey)));
  };
  const version = 'UNSUPPORTED/CADES_CRL_VERSION_UNSUPPORTED';
  const delta = [extension('2.5.29.27', c.integer(1), true)];
  const policy = (crls) => f.policy({ currentMaterial: { ...f.material(), crls } });
  for (const [label, crl, expected] of [
    [
      'version 1, another issuer',
      version1(f.crl({ number: 2, issuer: names.other })),
      'VALID/CADES_VALID',
    ],
    ['version 1, the root', version1(f.crl({ number: 2 })), version],
    [
      'version 1, another issuer, revokes the TSA',
      version1(revoking(f, 'tsa', names.other)),
      'VALID/CADES_VALID',
    ],
    ...['same', 'equivalent', 'incomparable'].map((issuer) => [
      `version 1, ${issuer} name, revokes the TSA`,
      version1(revoking(f, 'tsa', names[issuer])),
      version,
    ]),
    ...[0, 2].flatMap((number) =>
      ['same', 'other'].map((issuer) => [
        `written version ${number}, ${issuer} name, revokes the TSA`,
        written(revoking(f, 'tsa', names[issuer]), number),
        version,
      ]),
    ),
    [
      'delta CRL of the root',
      f.crl({ number: 2, extensions: delta }),
      'UNSUPPORTED/CADES_CRL_PROFILE_UNSUPPORTED',
    ],
    [
      'dated before the root certificate',
      f.crl({ number: 2, thisUpdate: f.root.cert.notBefore - 10 }),
      'INVALID/CADES_CRL_SIGNER_TIME',
    ],
    [
      'version 2 delta CRL, another issuer',
      f.crl({ number: 2, issuer: names.other, extensions: delta }),
      'VALID/CADES_VALID',
    ],
  ]) {
    const carrying = (value, oid) =>
      replaceUnsigned(value, oid, [rewriteCMS(unsignedValues(value, oid)[0], { crls: [crl] })]);
    for (const [place, value, crls] of [
      ['signature timestamp token', carrying(cms, O.signatureTimestamp), [good]],
      ['archive timestamp token', carrying(archived, O.archiveTimestamp), [good]],
      ['outer SignedData', formats.CAdES.embed(f, cms, [crl]), [good]],
      ['relying party', cms, [good, crl]],
    ])
      assert.equal(
        summary(formats.CAdES.verify(f, value, policy(crls))),
        expected,
        `${label}, ${place}`,
      );
    const upgrade = () => f.augment(cades, carrying(cms, O.signatureTimestamp), 'LT', { at });
    if (expected.startsWith('VALID')) assert.doesNotThrow(upgrade, label);
    else assert.throws(upgrade, { code: expected.split('/')[1] }, label);
  }
});

test('a CRL with a long algorithm identifier is judged without its decimal text', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const made = [],
    { toString } = BigInt.prototype,
    named = `2.25.0x1${'0'.repeat(400)}`,
    evaluate = (crls) =>
      summary(
        validateCAdESMaterial({
          certificate: f.signer.der,
          certificates: f.material().certificates,
          crls,
          purpose: 'SIGNER',
          stateTime: at,
          knowledgeTime: at,
          policy: f.policy({ currentMaterial: undefined }),
        }),
      ),
    crl = otherAlgorithm(f, revoking(f, 'signer', f.root), named);
  t.mock.method(BigInt.prototype, 'toString', function (radix = 10) {
    made.push([radix, BigInt(this)]);
    return toString.call(this, radix);
  });
  assert.equal(
    evaluate([f.material().crls[0], crl]),
    'UNSUPPORTED/CADES_CRL_ALGORITHM_UNSUPPORTED',
  );
  assert(made.some(([radix, value]) => radix === 16 && value === 2n ** 1600n));
  assert(made.every(([radix, value]) => radix === 16 || value < 2n ** 256n));
});

test('a root or a CRL whose name cannot be compared gives no positive result', (t) => {
  const pairs = (count) => ['\u0344'.repeat(count), '\u0308\u0301'.repeat(count)];
  for (const [count, accepted] of [
    [15, true],
    [16, false],
  ])
    for (const [own, other] of [pairs(count), pairs(count).reverse()]) {
      const f = fixture({ rootName: 'Root a' + own });
      t.after(() => f.close());
      const [attribute] = c.parseDER(f.root.cert.subject).children[0].children,
        spelled = c.seq(
          c.set(c.seq(attribute.children[0].raw, c.der(0x0c, Buffer.from('Root a' + other)))),
        ),
        issuer = { ...f.root, cert: { ...f.root.cert, subject: spelled } },
        good = f.crl(),
        evaluate = (...crls) =>
          validateCAdESMaterial({
            certificate: f.signer.der,
            certificates: f.material().certificates,
            crls,
            purpose: 'SIGNER',
            stateTime: at,
            knowledgeTime: at,
            policy: f.policy({ currentMaterial: undefined }),
          });
      assert.equal(evaluate(good).overall === 'VALID', accepted);
      assert.equal(evaluate(good, f.crl({ issuer, number: 2 })).overall === 'VALID', accepted);
      for (const same of [f.root, issuer])
        for (const order of [
          [0, 1],
          [1, 0],
        ]) {
          const crls = [good, revoking(f, 'signer', same)],
            result = evaluate(...order.map((index) => crls[index]));
          assert.equal(result.overall, 'INVALID');
          if (accepted) assert.equal(result.reason, 'CADES_CERTIFICATE_REVOKED');
        }
    }
});

test('a CRL under another algorithm hides no revocation that a CRL under the selected one shows', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const good = f.material().crls[0],
    other = otherAlgorithm(f, revoking(f, 'signer', f.root, { number: 3 })),
    evaluate = (knownCRLs, crls = [good]) =>
      summary(
        validateCAdESMaterial({
          certificate: f.signer.der,
          certificates: f.material().certificates,
          crls,
          knownCRLs,
          purpose: 'SIGNER',
          stateTime: at,
          knowledgeTime: at,
          policy: f.policy({ currentMaterial: undefined }),
        }),
      );
  assert.equal(evaluate([]), 'VALID/CADES_MATERIAL_VALID');
  for (const [crls, expected] of [
    [[other], 'UNSUPPORTED/CADES_CRL_ALGORITHM_UNSUPPORTED'],
    [[other, revoking(f, 'signer', f.root)], 'INVALID/CADES_CERTIFICATE_REVOKED'],
    [[revoking(f, 'signer', f.root), other], 'INVALID/CADES_CERTIFICATE_REVOKED'],
  ]) {
    assert.equal(evaluate(crls), expected);
    assert.equal(evaluate([], [good, ...crls]), expected);
  }
});

test('an upgrade to LT is refused for a CRL in the timestamp token that counts against the signature', (t) => {
  const f = fixture();
  t.after(() => f.close());
  const cms = formats.CAdES.timestamped(f),
    [token] = unsignedValues(cms, O.signatureTimestamp),
    names = issuers(f);
  const late = (reason) =>
    f.crl({
      number: 2,
      thisUpdate: epoch + 35,
      entries: [{ serial: f.tsa.cert.serial, reason, revokedAt: epoch + 32 }],
    });
  const upgrade = (crl) =>
    f.augment(
      cades,
      replaceUnsigned(cms, O.signatureTimestamp, [rewriteCMS(token, { crls: [crl] })]),
      'LT',
      { at },
    );
  for (const [crl, code] of [
    [revoking(f, 'tsa', names.same), 'CADES_CERTIFICATE_REVOKED'],
    [revoking(f, 'signer', names.same), 'CADES_CERTIFICATE_REVOKED'],
    [revoking(f, 'tsa', names.equivalent), 'CADES_CERTIFICATE_REVOKED'],
    [flip(revoking(f, 'tsa', names.same)), 'CADES_CRL_SIGNATURE'],
    [otherAlgorithm(f, revoking(f, 'tsa', names.same)), 'CADES_CRL_ALGORITHM_UNSUPPORTED'],
    [flip(otherAlgorithm(f, revoking(f, 'tsa', names.same))), 'CADES_CRL_SIGNATURE'],
    [otherAlgorithm(f, revoking(f, 'tsa', names.incomparable)), 'CADES_ISSUER_NAME_ENCODING'],
    [f.crl({ nextUpdate: epoch + 999 }), 'CADES_CRL_CONFLICT'],
    [f.crl({ number: 2, thisUpdate: at + 1 }), 'CADES_CRL_NOT_YET_KNOWN'],
    [late(1), 'CADES_TSA_REVOKED_NO_POE'],
  ])
    assert.throws(() => upgrade(crl), { code });
  for (const crl of [
    f.material().crls[0],
    late(4),
    flip(revoking(f, 'tsa', names.equivalent)),
    revoking(f, 'tsa', names.other),
  ])
    assert.equal(
      summary(formats.CAdES.verify(f, upgrade(crl).cms, f.policy())),
      'VALID/CADES_VALID',
    );
});

test('a timestamp on its own: CRLs under an equivalent name count, the token helpers read them but no OCSP response', async (t) => {
  const g = applicationFixture();
  t.after(() => g.close());
  const names = issuers(g),
    requestDER = g.request(),
    token = g.token(requestDER),
    good = g.material().crls[0];
  const verify = async (tokenDER, crls) =>
    summary(
      await new TimestampResponseVerifier({
        readContext: async () =>
          g.context({ policy: g.policy({ currentMaterial: { ...g.material(), crls } }) }),
      }).verify({
        requestDER,
        responseDER: encodeTimestampResponse({ status: 0, tokenDER }),
      }),
    );
  const accepted = await verify(token, [good]);
  assert.match(accepted, /^VALID\//);
  assert.equal(
    await verify(token, [good, revoking(g, 'tsa', names.equivalent)]),
    'INVALID/CADES_CERTIFICATE_REVOKED',
  );
  assert.equal(await verify(token, [good, flip(revoking(g, 'tsa', names.equivalent))]), accepted);
  // The helpers read a CRL in the token. An OCSP response is for the caller to evaluate.
  const carrying = rewriteCMS(token, { crls: [revoking(g, 'tsa', names.same)] });
  assert.equal(cmsView(carrying).crls.length, 1);
  const trust = {
    imprint: Buffer.alloc(32, 0x47),
    hashOID: O.sha256,
    nonce: 42n,
    policy: O.policy,
    certificate: g.tsa.der,
    issuerKey: g.root.publicKey,
    trustedIssuerName: g.root.cert.subject,
    at,
  };
  const responder = {
      issuer: g.root.cert.subject,
      issuerPublicKey: g.root.publicKey,
      serial: g.tsa.cert.serial,
    },
    request = ocspRequest(responder).raw;
  const response = issueOCSP(request, {
    ...responder,
    privateKey: g.root.privateKey,
    records: new Map([
      [g.tsa.cert.serial.toString(), { status: 'REVOKED', revokedAt: epoch, reason: 1 }],
    ]),
    thisUpdate: epoch,
    clock: { read: () => ({ genTime: epoch }) },
  });
  assert.equal(
    verifyOCSP(response, { request, issuerPublicKey: g.root.publicKey, at }).status,
    'REVOKED',
  );
  // RFC 5652 section 10.2.1 and RFC 5940: an OCSP response is another revocation format, version 5.
  const other = c.der(
      0xa1,
      c.parseDER(c.seq(c.oid('1.3.6.1.5.5.7.16.2'), c.parseDER(response).raw)).value,
    ),
    { root, sd } = cmsView(rewriteCMS(token, { crls: [other] })),
    answered = c.seq(
      root.children[0].raw,
      c.der(0xa0, c.seq(c.integer(5), ...sd.children.slice(1).map((field) => field.raw))),
    );
  assert.equal(cmsView(answered).crls[0].tag, 0xa1);
  for (const [helper, options] of [
    [verifyExternalTimestampToken, trust],
    [verifyTimestampToken, { ...trust, signatureProfile: 'EXTERNAL-RFC3161' }],
  ]) {
    const { genTime } = helper(token, options);
    assert(Number.isInteger(genTime));
    for (const [value, unevaluatedRevocation] of [
      [carrying],
      [answered, { crls: 0, ocsp: 1, other: 0 }],
    ]) {
      // Both records revoke the TSA. For the OCSP response the result says only that it was not
      // evaluated. The CRL counts until the deadline of its signature.
      if (unevaluatedRevocation)
        assert.deepEqual(helper(value, options), {
          ...helper(token, options),
          unevaluatedRevocation,
        });
      else
        assert.throws(
          () => helper(value, options),
          (error) =>
            summary(verificationOutcome(error)) ===
            'INDETERMINATE/TSA_REVOCATION_AUTHENTICITY_UNPROVEN',
        );
      assert.throws(() => helper(value, { ...options, revokedAt: epoch }), {
        code: 'TSA_TIME_OR_REVOCATION',
      });
    }
  }
  // Before the deadline, here a later one that the caller gives, the same CRL revokes the TSA.
  const external = { ...trust, signatureProfile: 'EXTERNAL-RFC3161' },
    known = { policy: classicalDeadlinePolicy({ classicalDeadlines: { 'ecdsa-p256': at + 1 } }) };
  assert.equal(
    verifyTimestampToken(token, external, undefined, known).genTime,
    verifyTimestampToken(token, external).genTime,
  );
  assert.throws(() => verifyTimestampToken(carrying, external, undefined, known), {
    code: 'TSA_TIME_OR_REVOCATION',
  });
});

test('a CERTCONCORD-PQ timestamp token that carries revocation records is refused', () => {
  const root = c.generate('ml-dsa-65'),
    tsa = c.generate('ml-dsa-65'),
    issuer = distinguishedName('Synthetic timestamp root');
  const certificate = issueCertificate(
    {
      publicKey: tsa.publicKey,
      issuer,
      subject: distinguishedName('Synthetic timestamp authority'),
      serial: 2,
      profileID: 'CERTCONCORD-TSA-v1',
      notBefore: epoch - 60,
      notAfter: epoch + 86400,
    },
    root.privateKey,
  );
  const authority = new TimestampAuthority({
      certificate,
      privateKey: tsa.privateKey,
      policy: O.policy,
      journal: new Journal(),
      clock: () => epoch,
    }),
    request = timestampRequest(Buffer.alloc(64, 0x47), { policy: O.policy, nonce: 42n }),
    token = tokenFromResponse(authority.issue(request.der)),
    options = { ...request, certificate, issuerKey: root.publicKey, at: epoch };
  assert.equal(verifyTimestampToken(token, options).genTime, epoch);
  assert(rewriteCMS(token).equals(token));
  const ocsp = c.der(
    0xa1,
    c.parseDER(c.seq(c.oid('1.3.6.1.5.5.7.16.2'), c.seq(c.der(10, Buffer.from([0]))))).value,
  );
  for (const record of [bytes(corpus.crls['crl-1']), ocsp])
    assert.throws(
      () => verifyTimestampToken(rewriteCMS(token, { crls: [record] }), options),
      (error) => error.code === 'CMS_DIGEST' && verificationOutcome(error).overall === 'INVALID',
    );
});
