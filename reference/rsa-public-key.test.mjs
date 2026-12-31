import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as cadesFixtures from './cades-fixtures.mjs';
import { inspectRFC3161Token } from './ades-cms.mjs';
import { createERS, verifyERS } from './archive.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { createCSR, verifyCSR } from './enrollment.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { attestationPathReason } from './key-attestation.mjs';
import { verifyX5C } from './openid.mjs';
import { timestampRequest, verifyTimestampToken } from './timestamp.mjs';
import { classicalTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';
import { issueUncheckedCertificateForTest } from './unchecked-certificate-fixtures.mjs';
import { verificationOutcome } from './verification-result.mjs';

// The key in an SPKI is one RSAPublicKey with a usable exponent. Native import does not check this.
const { der, seq, set, oid, bit, integer, octet, parseDER, spki } = c,
  RSA = '1.2.840.113549.1.1.1',
  PSS = '1.2.840.113549.1.1.10',
  X500 = '2.5.8.1.1',
  NULL = der(5, Buffer.alloc(0)),
  { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 }),
  N = BigInt(
    `0x${Buffer.from(publicKey.export({ format: 'jwk' }).n, 'base64url').toString('hex')}`,
  );
const outcome = (run) => {
  try {
    const { overall, reason } = run() ?? {};
    return overall ? `${overall}/${reason ?? ''}` : 'VALID';
  } catch (error) {
    const { overall } = verificationOutcome(error);
    return `${overall}/${error.code ?? error.message}`;
  }
};
const own = { [RSA]: [NULL], [PSS]: [], [X500]: [integer(2048)] },
  rsa = (key, { id = RSA, parameters = own[id], unused = 0 } = {}) =>
    seq(seq(oid(id), ...parameters), der(3, Buffer.concat([Buffer.from([unused]), key]))),
  numbers = (n, e) => seq(integer(n), integer(e)),
  withExponent = (e, id) => rsa(numbers(N, e), { id }),
  usable = numbers(N, 65537n);

// The content of the BIT STRING. Each refused one differs in one place from the accepted one after it.
// The last column tells whether only the size of a number is wrong and not its encoding.
const rows = [
  ['exponent 0', numbers(N, 0n), numbers(N, 3n), true],
  ['exponent 1', numbers(N, 1n), numbers(N, 3n), true],
  ['exponent 2', numbers(N, 2n), numbers(N, 3n), true],
  ['exponent 4', numbers(N, 4n), numbers(N, 5n), true],
  ['exponent 65536', numbers(N, 65536n), usable, true],
  ['a negative exponent', seq(integer(N), der(2, Buffer.from([0xfd]))), numbers(N, 3n)],
  ['an exponent like the modulus', numbers(N, N), numbers(N, N - 2n), true],
  ['an exponent above the modulus', numbers(N, N + 2n), numbers(N, N - 2n), true],
  ['modulus 0', numbers(0n, 3n), numbers(N, 3n), true],
  [
    'a negative modulus',
    seq(der(2, Buffer.from(N.toString(16), 'hex')), integer(3n)),
    numbers(N, 3n),
  ],
  ['an unused bit', usable, usable, false, { unused: 1 }],
  ['a byte after the key', Buffer.concat([usable, Buffer.alloc(1)]), usable],
  ['a third number', seq(integer(N), integer(3n), integer(5n)), numbers(N, 3n)],
  ['one number', seq(integer(N)), numbers(N, 3n)],
  ['another tag', der(0xa0, numbers(N, 3n).subarray(4)), numbers(N, 3n)],
  [
    'an exponent in more octets than needed',
    seq(integer(N), der(2, Buffer.from([0, 3]))),
    seq(integer(N), der(2, Buffer.from([3]))),
  ],
  [
    'a modulus in more octets than needed',
    seq(der(2, Buffer.concat([Buffer.alloc(2), Buffer.from(N.toString(16), 'hex')])), integer(3n)),
    numbers(N, 3n),
  ],
  [
    'a length in more octets than needed',
    Buffer.concat([Buffer.from([0x30, 0x83, 0]), usable.subarray(2)]),
    usable,
  ],
];
for (const [algorithm, id] of Object.entries({
  rsaEncryption: RSA,
  'id-RSASSA-PSS': PSS,
  'X.500 rsa': X500,
}))
  for (const [name, refused, accepted, onlySize = false, options] of rows)
    test(`an ${algorithm} key with ${name} is refused`, () => {
      const wrong = rsa(refused, { id, ...options });
      assert.equal(
        outcome(() => void c.publicFromDER(wrong)),
        'INVALID/PUBLIC_KEY_ENCODING',
      );
      assert.equal(
        outcome(() => void c.publicFromDER(wrong, 'OTHER')),
        'INVALID/OTHER',
      );
      // A configured record is only compared. Its key may have a wrong size and no wrong encoding.
      assert.equal(
        outcome(() => void c.publicForComparison(wrong)),
        onlySize ? 'VALID' : 'INVALID/PUBLIC_KEY_ENCODING',
      );
      // Native export names an X.500 key rsaEncryption.
      const expected = id === X500 ? rsa(accepted) : rsa(accepted, { id });
      for (const load of [c.publicFromDER, c.publicForComparison])
        assert.deepEqual(spki(load(rsa(accepted, { id }))), expected);
    });
test('the parameters of an RSA key', () => {
  const others = [[integer(0)], [octet(Buffer.alloc(0))], [der(5, Buffer.alloc(1))]];
  for (const load of [c.publicFromDER, c.publicForComparison]) {
    for (const parameters of others)
      assert.equal(
        outcome(() => void load(rsa(usable, { parameters }))),
        'INVALID/PUBLIC_KEY_ENCODING',
      );
    for (const parameters of [[], [NULL]])
      assert.equal(load(rsa(usable, { parameters })).asymmetricKeyType, 'rsa');
    // Native import does not look at those of an X.500 key.
    for (const parameters of [[], [NULL], ...others.slice(0, 2)])
      assert.equal(load(rsa(usable, { id: X500, parameters })).asymmetricKeyType, 'rsa');
    assert.equal(load(rsa(usable, { id: PSS })).asymmetricKeyType, 'rsa-pss');
  }
});
test('an RSA key under an algorithm that the check does not know is refused', (t) => {
  // No other algorithm is known that native import reads as RSA, so its answer is replaced here.
  const encoded = spki(generateKeyPairSync('ed25519').publicKey),
    { root } = path(65537n, () => Buffer.alloc(0)),
    pss = c.publicFromDER(rsa(usable, { id: PSS })),
    read = () => [
      outcome(() => void c.publicFromDER(encoded)),
      outcome(() => void c.publicForComparison(encoded)),
      outcome(() => void c.certificateFromDER(root).publicKey),
    ];
  assert.deepEqual(read(), Array(3).fill('VALID'));
  let answer;
  t.mock.method(crypto, 'createPublicKey', () => answer);
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  t.mock.getter(X509Certificate.prototype, 'publicKey', () => answer);
  for (answer of [publicKey, pss])
    assert.deepEqual(read(), [
      'INVALID/PUBLIC_KEY_ENCODING',
      'INVALID/PUBLIC_KEY_ENCODING',
      'INVALID/CERTIFICATE_SPKI',
    ]);
});

test('a key that is only compared needs a point', () => {
  const ec = (point) => seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bit(point)),
    encoded = spki(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey),
    point = parseDER(encoded).children[1].value.subarray(1);
  assert.equal(
    outcome(() => void c.publicForComparison(ec(Buffer.alloc(1)))),
    'INVALID/PUBLIC_KEY_ENCODING',
  );
  assert.deepEqual(spki(c.publicForComparison(ec(point))), encoded);
});

/** The fields of a certificate with another key or signature algorithm. */
const tbsWith = (raw, { key, algorithm }) => {
  const fields = parseDER(raw).children[0].children.map((node) => node.raw);
  if (key) fields[6] = key;
  if (algorithm) fields[2] = algorithm;
  return seq(...fields);
};
const SHA256_RSA = seq(oid('1.2.840.113549.1.1.11'), NULL);
/** What verifies under exponent 1: the encoded hash itself. No private key is used. */
const unsigned = (message) => {
  const info = Buffer.concat([
    Buffer.from('3031300d060960864801650304020105000420', 'hex'),
    createHash('sha256').update(message).digest(),
  ]);
  return Buffer.concat([
    Buffer.from([0, 1]),
    Buffer.alloc(253 - info.length, 255),
    Buffer.alloc(1),
    info,
  ]);
};
const signers = [RSA, X500].flatMap((id) => [
  [
    `the key of the holder, ${id}`,
    65537n,
    (message) => sign('sha256', message, privateKey),
    true,
    id,
  ],
  [`no key, exponent 65537, ${id}`, 65537n, unsigned, false, id],
  [`no key, exponent 1, ${id}`, 1n, unsigned, false, id],
]);

const at = c.now() - 5;
function path(exponent, signed, id) {
  const root = c.generate('ml-dsa-87'),
    names = ['root', 'authority', 'leaf'].map((text) => p.name(`Example ${text}`)),
    issue = (options) =>
      issueUncheckedCertificateForTest(
        {
          publicKey: c.generate('ml-dsa-65').publicKey,
          notBefore: at - 600,
          notAfter: at + 3600,
          ...options,
        },
        root.privateKey,
      ),
    again = (tbs, raw) =>
      seq(tbs, parseDER(raw).children[1].raw, bit(c.sign(tbs, root.privateKey)));
  let top = issue({ ...root, serial: 1, issuer: names[0], subject: names[0], ca: true });
  // The issued root allows no authority below it. This one has no such limit.
  const fields = parseDER(top).children[0].children.map((node) => node.raw),
    list = parseDER(fields.at(-1)).children[0].children.map((node) =>
      node.raw.includes(Buffer.from('0603551d13', 'hex'))
        ? p.extension('2.5.29.19', Buffer.from('30030101ff', 'hex'), true)
        : node.raw,
    );
  top = again(seq(...fields.slice(0, -1), der(0xa3, seq(...list))), top);
  const middle = issue({ serial: 2, issuer: names[0], subject: names[1], ca: true, pathLength: 0 }),
    authority = again(tbsWith(middle, { key: withExponent(exponent, id) }), middle),
    leaf = issue({
      serial: 3,
      issuer: names[1],
      subject: names[2],
      profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
    }),
    tbs = tbsWith(leaf, { algorithm: SHA256_RSA });
  return { root: top, chain: [seq(tbs, SHA256_RSA, bit(signed(tbs))), authority] };
}
test('a certificate path below an RSA authority', () => {
  for (const [name, exponent, signed, holds, id] of signers) {
    const { root, chain } = path(exponent, signed, id),
      status = () => ({
        status: 'GOOD',
        checkedAt: at,
        nextUpdate: at + 60,
        evidenceHash: Buffer.alloc(64, 1),
      }),
      x5c = outcome(
        () =>
          void verifyX5C(
            { x5c: chain.map((raw) => raw.toString('base64')) },
            [c.certificateFromDER(root)],
            { at },
          ),
      ),
      attested = outcome(() => {
        const reason = attestationPathReason(chain, { roots: [root], status }, at);
        return reason === null ? undefined : { overall: 'INVALID', reason };
      });
    if (holds) assert.deepEqual([x5c, attested], ['VALID', 'VALID'], name);
    else for (const result of [x5c, attested]) assert.match(result, /^INVALID\//, name);
    if (exponent === 1n)
      assert.deepEqual([x5c, attested], Array(2).fill('INVALID/CERTIFICATE_SPKI'));
  }
});

/** The CMS object with an RSA key in the certificate of its signer, and this signature. */
function withRSASigner(cms, from, issuer, exponent, signed, id) {
  const next = tbsWith(from, { key: withExponent(exponent, id) }),
    to = seq(next, parseDER(from).children[1].raw, bit(c.sign(next, issuer.privateKey))),
    view = cadesFixtures.cmsView(cms),
    attributes = view.signed.map(({ raw }) => {
      const copy = Buffer.from(raw);
      for (const hash of [c.sha256, c.sha512]) {
        const position = copy.indexOf(hash(from));
        if (position >= 0) hash(to).copy(copy, position);
      }
      return copy;
    }),
    fields = view.fields.slice(0, 6).map((node) => node.raw);
  fields[3] = der(0xa0, parseDER(set(...attributes)).value);
  fields[4] = SHA256_RSA;
  fields[5] = octet(signed(set(...attributes)));
  return {
    certificate: to,
    cms: cadesFixtures.rewriteCMS(cms, {
      certificates: view.certificates.map((node) => (c.equal(node.raw, from) ? to : node.raw)),
      signers: [seq(...fields)],
    }),
  };
}
test('a timestamp token of an RSA authority', () => {
  const f = cadesFixtures.fixture();
  try {
    const { der: request } = timestampRequest(c.sha256(Buffer.from('stamped')), {
        hashOID: p.OID.sha256,
        policy: cadesFixtures.O.policy,
      }),
      token = f.token(request);
    for (const [name, exponent, signed, holds, id] of signers) {
      const { cms, certificate } = withRSASigner(token, f.tsa.der, f.root, exponent, signed, id),
        external = outcome(
          () =>
            void verifyExternalCMS(cms, {
              certificate,
              expectedContentType: p.OID.tstInfo,
            }),
        ),
        inspected = outcome(() => inspectRFC3161Token(cms));
      // The inspection of a token admits no RSA signature, and now shows the wrong key first.
      assert.deepEqual(
        [external, inspected],
        exponent === 1n
          ? Array(2).fill('INVALID/CERTIFICATE_SPKI')
          : [
              holds ? 'VALID' : 'INVALID/CMS_SIGNATURE',
              'UNSUPPORTED/CADES_SIGNATURE_SUITE_UNSUPPORTED',
            ],
        name,
      );
    }
  } finally {
    f.close();
  }
});

test('an external timestamp and an evidence record of an RSA authority', async () => {
  const tsa = classicalTimestampAuthority({ clock: () => at }),
    data = Buffer.from('archived'),
    imprint = c.sha512(data);
  for (const [name, exponent, signed, holds, id] of signers) {
    let certificate;
    const issue = (value, hashOID) => {
        const result = withRSASigner(
          tsa.issue(value, hashOID),
          tsa.certificate,
          tsa.root,
          exponent,
          signed,
          id,
        );
        ({ certificate } = result);
        return result.cms;
      },
      token = issue(imprint),
      trust = {
        ...tsa.trust,
        signatureProfile: 'EXTERNAL-RFC3161',
        certificate,
        at: at + 5,
      },
      record = await createERS(data, { tsa: async (value, hashOID) => issue(value, hashOID) });
    const expected = holds
      ? 'VALID'
      : `INVALID/${exponent === 1n ? 'CERTIFICATE_SPKI' : 'CMS_SIGNATURE'}`;
    assert.deepEqual(
      [
        outcome(() => void verifyTimestampToken(token, { ...trust, imprint })),
        outcome(() => void verifyERS(record, data, { ...trust, certificate })),
        outcome(
          () =>
            void verifyClassicalCMS(token, {
              certificate: trust.certificate,
              expectedContentType: p.OID.tstInfo,
              at,
              classicalDeadlines: { rsa: at + 60 },
            }),
        ),
      ],
      Array(3).fill(expected),
      name,
    );
  }
});

test('a PKCS #10 request with an RSA key', () => {
  const key = c.generate('ml-dsa-65'),
    [info] = parseDER(createCSR({ subject: p.name('Subject'), ...key })).children;
  for (const [name, exponent, signed, , id] of signers) {
    const fields = info.children.map((node) => node.raw);
    fields[2] = withExponent(exponent, id);
    const next = seq(...fields);
    // An RSA key is not admitted here, whatever its exponent is. This one is not even read.
    const result = outcome(() => void verifyCSR(seq(next, SHA256_RSA, bit(signed(next)))));
    assert.match(result, /^(INVALID|UNSUPPORTED)\//, name);
    if (exponent === 1n) assert.equal(result, 'INVALID/PUBLIC_KEY_ENCODING');
  }
});

test('the time to refuse a long RSA key does not grow with the square of its length', () => {
  // No signature is needed to have these numbers read.
  const n = (1n << 4_194_303n) + 1n,
    long = rsa(numbers(n, n - 2n)),
    info = seq(integer(0n), p.name('Synthetic long key'), long, der(0xa0, Buffer.alloc(0))),
    request = seq(info, seq(oid('1.2.840.113549.1.1.11'), NULL), bit(Buffer.alloc(256))),
    within = (run) => {
      const started = performance.now();
      run();
      assert(performance.now() - started < 10_000);
    };
  within(() => assert.equal(c.publicFromDER(long).asymmetricKeyType, 'rsa'));
  within(() =>
    assert.throws(() => c.publicFromDER(rsa(numbers(n, n))), { code: 'PUBLIC_KEY_ENCODING' }),
  );
  within(() => assert.notEqual(outcome(() => verifyCSR(request)), 'VALID'));
});

test('a configured RSA key that cannot be used has no effect and is refused in a query', () => {
  const trustDomainID = Buffer.alloc(32, 1),
    scope = { trustDomainID },
    record = (key) => ({
      ...key,
      roles: ['STATUS_AUTHORITY'],
      scopes: [scope],
      validFrom: at - 100,
      validUntil: at + 100,
      knownAt: at - 100,
      status: ({ authorityID }) => ({
        scope: 'AUTHORITY',
        authorityID,
        trustDomainID,
        status: 'GOOD',
        publishedAt: at - 100,
        nextUpdate: at + 100,
      }),
    }),
    raw = (publicKeyDER) => record({ mode: 'RAW_KEY', publicKeyDER }),
    certified = (exponent, id) => path(exponent, () => Buffer.alloc(0), id).chain[1],
    withCertificate = (certificate) => record({ mode: 'CERTIFICATE', certificate }),
    configure = (...authorities) => createAuthorityResolver({ trustDomainID, authorities }),
    ask = (resolve, key) =>
      outcome(() => {
        const { overall, reason } = resolve({
          ...(Buffer.isBuffer(key) ? { publicKeyDER: key } : key),
          role: 'STATUS_AUTHORITY',
          scope,
          stateTime: at,
          knowledgeTime: at,
        });
        return { overall, reason };
      }),
    good = withExponent(3n),
    wrong = [
      withExponent(0n),
      withExponent(1n),
      withExponent(1n, PSS),
      withExponent(1n, X500),
      rsa(numbers(0n, 3n)),
    ],
    resolve = configure(...wrong.map(raw), raw(good));
  assert.equal(ask(resolve, good), 'VALID/AUTHORITY_ADMITTED');
  assert.equal(ask(configure(...wrong.map(raw)), good), 'INDETERMINATE/AUTHORITY_MISSING');
  for (const key of wrong) assert.equal(ask(resolve, key), 'INVALID/AUTHORITY_IDENTITY');
  // Native import reads each of these as the usable key, so such a record is refused.
  for (const key of [
    rsa(Buffer.concat([numbers(N, 3n), Buffer.alloc(1)])),
    rsa(numbers(N, 3n), { unused: 1 }),
    rsa(seq(integer(N), der(2, Buffer.from([0, 3])))),
    rsa(seq(der(2, Buffer.from(N.toString(16), 'hex')), integer(3n))),
  ])
    assert.equal(
      outcome(() => void configure(raw(key))),
      'INVALID/PUBLIC_KEY_ENCODING',
    );
  // A record with a certificate has no such exception.
  for (const id of [RSA, X500]) {
    assert.equal(
      outcome(() => void configure(withCertificate(certified(1n, id)), raw(good))),
      'INVALID/CERTIFICATE_SPKI',
    );
    const certificate = certified(3n, id);
    assert.equal(
      ask(configure(withCertificate(certificate)), { certificate }),
      'VALID/AUTHORITY_ADMITTED',
    );
  }
});
