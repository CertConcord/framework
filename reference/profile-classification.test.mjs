import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as m from './mtc.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { verificationOutcome } from './verification-result.mjs';

// Algorithms outside a profile. A result is UNSUPPORTED only after everything that can be
// computed has been checked, so a changed object stays INVALID.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/profile-classification.json', import.meta.url)),
);
assert.equal(vectors.profile, 'CERTCONCORD-PROFILE-CLASSIFICATION');
const { at } = vectors;
const original = ({ sha256, derBase64 }) => {
  const raw = Buffer.from(derBase64, 'base64');
  assert.equal(createHash('sha256').update(raw).digest('hex'), sha256);
  return raw;
};
const keys = Object.fromEntries(
  Object.entries(vectors.keys).map(([name, file]) => [
    name,
    createPublicKey({ key: original(file), format: 'der', type: 'spki' }),
  ]),
);
const outcome = (check) => {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
};

for (const entry of vectors.certificates)
  test(`certificate: ${entry.name}`, () => {
    const raw = original(entry.certificate),
      [tbs, , signature] = c.parseDER(raw).children,
      issuerKey = keys[entry.issuer];
    // The facts of the object, read without the verifier under test.
    assert.equal(
      nodeVerify(null, tbs.raw, issuerKey, signature.value.subarray(1)),
      entry.signatureHolds,
    );
    const options = { at, profileID: entry.profileID };
    assert.equal(
      outcome(() => p.validateCertificate(raw, issuerKey, options)),
      entry.expected,
    );
    const deferred = () =>
      p.validateCertificate(raw, issuerKey, { ...options, deferUnsupported: true });
    if (entry.expected.startsWith('UNSUPPORTED/'))
      assert.equal(`UNSUPPORTED/${deferred().unsupported}`, entry.expected);
    else assert.equal(outcome(deferred), entry.expected);
  });

for (const entry of vectors.messages)
  test(`CMS: ${entry.name}`, () => {
    const raw = original(entry.cms),
      sd = c.parseDER(raw).children[1].children[0].children,
      certificate = sd[3].children[0].raw,
      si = sd[4].children[0].children;
    assert.equal(
      nodeVerify(null, c.der(0x31, si[3].value), keys[entry.signer], si[5].value),
      entry.signatureHolds,
    );
    const names = {
        '2.16.840.1.101.3.4.2.1': ['sha256'],
        '2.16.840.1.101.3.4.2.2': ['sha384'],
        '2.16.840.1.101.3.4.2.3': ['sha512'],
        '2.16.840.1.101.3.4.2.10': ['sha3-512'],
        '2.16.840.1.101.3.4.2.12': ['shake256', { outputLength: 64 }],
        '1.3.14.3.2.26': ['sha1'],
        '1.2.840.113549.2.5': ['md5'],
      },
      attribute = si[3].children.find((n) => c.oidText(n.children[0]) === p.OID.messageDigest);
    assert.equal(
      createHash(...names[c.oidText(si[2].children[0])])
        .update(sd[2].children[1].children[0].value)
        .digest()
        .equals(attribute.children[1].children[0].value),
      entry.digestHolds,
    );
    assert.equal(
      outcome(() => p.verifyCMS(raw)),
      entry.expected,
    );
    assert.equal(
      outcome(() => verifyExternalCMS(raw, { certificate, expectedContentType: p.OID.data })),
      entry.external,
    );
  });

// FIPS 205 table 2: the public key is twice the security parameter n. RFC 9909: no parameters.
for (const [bits, length] of [
  [128, 32],
  [192, 48],
  [256, 64],
])
  for (const set of ['sha2', 'shake'].flatMap((hash) => [`${hash}-${bits}s`, `${hash}-${bits}f`]))
    test(`slh-dsa-${set}: a malformed certificate key is a key error`, () => {
      const [algorithm, key] = c.parseDER(
          c.spki(generateKeyPairSync(`slh-dsa-${set}`).publicKey),
        ).children,
        octets = key.value.subarray(1),
        certificate = c.parseDER(original(vectors.certificates[0].certificate)),
        withKey = (spki) => {
          const fields = certificate.children[0].children.map((node) => node.raw);
          fields[6] = spki;
          return c.seq(c.seq(...fields), ...certificate.children.slice(1).map((node) => node.raw));
        },
        parse = (id, unused, value) =>
          outcome(() =>
            p.parseCertificate(
              withKey(c.seq(id, c.der(3, Buffer.concat([Buffer.from([unused]), value])))),
            ),
          ),
        parameters = (hex) => c.seq(algorithm.children[0].raw, Buffer.from(hex, 'hex'));
      assert.equal(octets.length, length);
      assert.equal(parse(algorithm.raw, 0, octets), 'VALID');
      for (const [label, ...change] of [
        ['NULL parameters', parameters('0500'), 0, octets],
        ['other parameters', parameters('020100'), 0, octets],
        ['one unused bit', algorithm.raw, 1, octets],
        ['eight unused bits', algorithm.raw, 8, octets],
        ['a short key', algorithm.raw, 0, octets.subarray(0, -1)],
        ['a long key', algorithm.raw, 0, Buffer.concat([octets, Buffer.alloc(1)])],
        ['half a key', algorithm.raw, 0, octets.subarray(0, length / 2)],
        ['no key', algorithm.raw, 0, Buffer.alloc(0)],
      ])
        assert.equal(parse(...change), 'INVALID/CERTIFICATE_SPKI', label);
    });

// The subject key rule of the certificate profiles. The keys and certificates are made here.
const SIGNATURE = [
  'CERTCONCORD-PERSON-COMMIT-v1',
  'CERTCONCORD-ORG-SEAL-v1',
  'CERTCONCORD-SERVICE-SIGN-v1',
  'CERTCONCORD-EVIDENCE-SIGN-v1',
  'CERTCONCORD-TSA-v1',
  'CERTCONCORD-MDOC-DS-v1',
  'CERTCONCORD-MDOC-READER-v1',
  'CERTCONCORD-MDOC-PID-DS-ARF14',
  'CERTCONCORD-MDOC-PID-READER-ARF14',
];
const ENCRYPTION = 'CERTCONCORD-DOC-ENC-v1',
  PERSON = 'CERTCONCORD-PERSON-SIGN-v1',
  PASSKEY = 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1';
test('every certificate profile is covered', () => {
  assert.deepEqual(
    [...SIGNATURE, ENCRYPTION, PERSON, PASSKEY].sort(),
    Object.keys(p.profiles).sort(),
  );
});
const WRONG_USE = 'INVALID/CERTIFICATE_PROFILE_KEY_ALGORITHM',
  UNSELECTED = 'UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED';
const subjects = {
  'ml-dsa-65': ['VALID', WRONG_USE],
  'ml-dsa-87': ['VALID', WRONG_USE],
  ec: ['VALID', WRONG_USE, { namedCurve: 'P-256' }],
  'P-384': ['VALID', WRONG_USE, { type: 'ec', namedCurve: 'P-384' }],
  'P-521': ['VALID', WRONG_USE, { type: 'ec', namedCurve: 'P-521' }],
  // The profiles other than the person and passkey ones look at the key type only.
  secp256k1: ['VALID', WRONG_USE, { type: 'ec', namedCurve: 'secp256k1' }],
  brainpoolP256r1: ['VALID', WRONG_USE, { type: 'ec', namedCurve: 'brainpoolP256r1' }],
  ed25519: ['VALID', WRONG_USE],
  'ml-dsa-44': [UNSELECTED, WRONG_USE],
  'slh-dsa-shake-192f': [UNSELECTED, WRONG_USE],
  ed448: [UNSELECTED, WRONG_USE],
  'rsa-pss': [UNSELECTED, WRONG_USE, { modulusLength: 2048 }],
  rsa: [UNSELECTED, UNSELECTED, { modulusLength: 2048 }],
  dsa: [UNSELECTED, WRONG_USE, { modulusLength: 2048, divisorLength: 256 }],
  'ml-kem-768': [WRONG_USE, 'VALID'],
  'ml-kem-1024': [WRONG_USE, 'VALID'],
  x25519: [WRONG_USE, UNSELECTED],
};
const publicKeys = Object.fromEntries(
  Object.entries(subjects).map(([name, [, , { type = name, ...options } = {}]]) => [
    name,
    generateKeyPairSync(type, options).publicKey,
  ]),
);
// The person and passkey profiles select fewer keys. A key type that no signature profile selects
// is UNSUPPORTED there too, and so is an ECDSA key on a curve other than P-256, P-384 and P-521.
// Every other key that they refuse is INVALID with their own code.
const narrower = (type, admitted, code) =>
  admitted.includes(type)
    ? 'VALID'
    : subjects[type][0] === UNSELECTED || ['secp256k1', 'brainpoolP256r1'].includes(type)
      ? UNSELECTED
      : code;
const root = c.generate('ml-dsa-87'),
  selected = c.generate('ml-dsa-65');
/** The extensions of a profile, taken from a certificate that the issuer makes for an admitted key. */
function profileFields(profileID, publicKey) {
  const raw = p.tbsCertificate({
      publicKey: profileID === ENCRYPTION ? publicKeys['ml-kem-768'] : selected.publicKey,
      subject: p.name('Subject key'),
      issuer: p.name('Subject key root'),
      serial: 9,
      notBefore: at - 100,
      notAfter: at + 1000,
      signatureAlgorithm: 'ml-dsa-87',
      profileID,
    }),
    fields = c.parseDER(raw).children.map((node) => Buffer.from(node.raw));
  fields[6] = c.spki(publicKey);
  return fields;
}
const issue = (profileID, publicKey) => {
  const tbs = c.seq(...profileFields(profileID, publicKey));
  return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
};
for (const [type, [signature, encryption]] of Object.entries(subjects))
  test(`a ${type} subject key in the signature and encryption profiles`, () => {
    for (const profileID of [...SIGNATURE, ENCRYPTION])
      assert.equal(
        outcome(() =>
          p.validateCertificate(issue(profileID, publicKeys[type]), root.publicKey, {
            at,
            profileID,
          }),
        ),
        profileID === ENCRYPTION ? encryption : signature,
        profileID,
      );
  });

test('the person signature profile keeps its own code for another selected or unusable key', () => {
  for (const [type, publicKey] of Object.entries(publicKeys))
    assert.equal(
      outcome(() =>
        p.validateCertificate(issue(PERSON, publicKey), root.publicKey, { at, profileID: PERSON }),
      ),
      narrower(type, ['ml-dsa-65', 'ml-dsa-87'], 'INVALID/CERTIFICATE_DOCUMENT_KEY_ALGORITHM'),
      type,
    );
});

test('the passkey signature profile keeps its own code for another selected or unusable key', () => {
  const issuePasskey = (publicKey, critical) => {
    const fields = profileFields(PERSON, publicKey),
      extensions = c.parseDER(fields[7]).children[0].children.map((node) => node.raw);
    fields[7] = c.der(
      0xa3,
      c.seq(
        ...extensions,
        p.extension(p.RRA['id-pe-certconcordPasskeyBinding'], c.octet(Buffer.alloc(32)), critical),
      ),
    );
    const tbs = c.seq(...fields);
    return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
  };
  const result = (publicKey, critical) =>
    outcome(() =>
      p.validateCertificate(issuePasskey(publicKey, critical), root.publicKey, {
        at,
        profileID: PASSKEY,
      }),
    );
  for (const [type, publicKey] of Object.entries(publicKeys)) {
    assert.equal(
      result(publicKey, true),
      narrower(type, ['ec'], 'INVALID/PASSKEY_CERTIFICATE_BINDING'),
      type,
    );
    assert.equal(result(publicKey, false), 'INVALID/PASSKEY_CERTIFICATE_BINDING', type);
  }
});

for (const type of ['rsa', 'dsa', 'ed448', 'secp256k1', 'brainpoolP256r1'])
  test(`a ${type} subject key is UNSUPPORTED only after every check of the certificate`, () => {
    const binding = (critical) =>
        p.extension(p.RRA['id-pe-certconcordPasskeyBinding'], c.octet(Buffer.alloc(32)), critical),
      build = (profileID, change = (fields) => fields) => {
        const fields = profileFields(PERSON, publicKeys[type]);
        if (profileID === PASSKEY)
          fields[7] = c.der(
            0xa3,
            c.seq(
              ...c.parseDER(fields[7]).children[0].children.map((node) => node.raw),
              binding(true),
            ),
          );
        const tbs = c.seq(...change(fields));
        return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
      },
      check = (raw, profileID, { issuerKey = root.publicKey, time = at } = {}) =>
        outcome(() => p.validateCertificate(raw, issuerKey, { at: time, profileID })),
      flipped = (raw, offset) => {
        const copy = Buffer.from(raw);
        copy[offset] ^= 1;
        return copy;
      };
    for (const profileID of [PERSON, PASSKEY]) {
      const raw = build(profileID),
        subject = raw.indexOf(
          Buffer.from('Subject key', 'utf8'),
          raw.indexOf('Subject key root') + 16,
        );
      assert.equal(check(raw, profileID), UNSELECTED);
      assert.ok(subject > 0);
      for (const [label, expected, result] of [
        [
          'changed signature',
          'INVALID/CERTIFICATE_SIGNATURE',
          check(flipped(raw, raw.length - 1), profileID),
        ],
        ['changed TBS', 'INVALID/CERTIFICATE_SIGNATURE', check(flipped(raw, subject), profileID)],
        [
          'issuer key of another algorithm',
          'INVALID/CERTIFICATE_ALGORITHM',
          check(raw, profileID, { issuerKey: selected.publicKey }),
        ],
        [
          'before the validity period',
          'INVALID/CERTIFICATE_TIME',
          check(raw, profileID, { time: at - 101 }),
        ],
        [
          'after the validity period',
          'INVALID/CERTIFICATE_TIME',
          check(raw, profileID, { time: at + 1001 }),
        ],
      ])
        assert.equal(result, expected, `${profileID} ${label}`);
      // The purpose of another profile, signed correctly.
      const other = profileFields('CERTCONCORD-SERVICE-SIGN-v1', publicKeys[type]),
        extended = build(profileID, (fields) => {
          const purpose = (field) =>
              c
                .parseDER(field)
                .children[0].children.find((node) => c.oidText(node.children[0]) === '2.5.29.37')
                .raw,
            wrong = purpose(other[7]);
          return fields.with(
            7,
            c.der(
              0xa3,
              c.seq(
                ...c
                  .parseDER(fields[7])
                  .children[0].children.map((node) =>
                    c.oidText(node.children[0]) === '2.5.29.37' ? wrong : node.raw,
                  ),
              ),
            ),
          );
        });
      assert.equal(check(extended, profileID), 'INVALID/CERTIFICATE_EKU', profileID);
    }
    assert.equal(check(build(PERSON), PASSKEY), 'INVALID/PASSKEY_CERTIFICATE_BINDING');
  });

test('a wrong key usage or extended key usage is reported before the key algorithm', () => {
  const raw = issue(ENCRYPTION, selected.publicKey);
  assert.equal(
    outcome(() =>
      p.validateCertificate(raw, root.publicKey, { at, profileID: 'CERTCONCORD-TSA-v1' }),
    ),
    'INVALID/CERTIFICATE_EKU',
  );
});

test('verifyCMS reports a composite signer key as UNSUPPORTED and a changed digest as INVALID', () => {
  const composite = '1.3.6.1.5.5.7.6.45',
    filler = (length) => c.der(3, Buffer.concat([Buffer.from([0]), Buffer.alloc(length, 0x5a)])),
    fields = profileFields('CERTCONCORD-SERVICE-SIGN-v1', selected.publicKey);
  fields[6] = c.seq(c.seq(c.oid(composite)), filler(2017));
  const tbs = c.seq(...fields),
    certificate = p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey)),
    content = Buffer.from('composite');
  const message = (digest) => {
    const attributes = c.set(
        p.attribute(p.OID.contentType, c.oid(p.OID.data)),
        p.attribute(p.OID.messageDigest, c.octet(digest)),
        p.attribute(
          p.OID.ess,
          c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate))))),
        ),
      ),
      signer = c.seq(
        c.integer(1),
        c.seq(fields[3], fields[1]),
        p.algID(p.OID.sha512),
        c.der(0xa0, c.parseDER(attributes).value),
        c.seq(c.oid(composite)),
        c.octet(Buffer.alloc(3380, 0x5a)),
      );
    return c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(1),
          c.set(p.algID(p.OID.sha512)),
          c.seq(c.oid(p.OID.data), c.der(0xa0, c.octet(content))),
          c.der(0xa0, certificate),
          c.set(signer),
        ),
      ),
    );
  };
  const options = { issuerKey: root.publicKey, at, profileID: 'CERTCONCORD-SERVICE-SIGN-v1' };
  for (const extra of [{}, options]) {
    assert.equal(
      outcome(() => p.verifyCMS(message(c.sha512(content)), extra)),
      'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
    );
    assert.equal(
      outcome(() => p.verifyCMS(message(Buffer.alloc(64)), extra)),
      'INVALID/CMS_CONTENT_DIGEST',
    );
  }
});

// The same rule on the MTC path.
const caID = '32473.71',
  logNumber = 5,
  ca = c.generate('ml-dsa-87'),
  mirror = c.generate('ml-dsa-87');
const trust = {
  caID,
  caPublicKey: ca.publicKey,
  members: [{ id: '32473.72', operatorID: 'mirror', publicKey: mirror.publicKey }],
  threshold: 1,
  revokedRanges: [],
  membershipEpoch: 1,
  at,
};
/** An MTC certificate whose TBS was built elsewhere, so no issuer check has seen it. */
function mtcCertificate(profileID, publicKey, { signers = [ca, mirror], binding } = {}) {
  const fields = c
    .parseDER(
      m.createMTCTBS(
        {
          publicKey: profileID === ENCRYPTION ? publicKeys['ml-kem-768'] : selected.publicKey,
          subject: p.name('MTC subject key'),
          notBefore: at - 100,
          notAfter: at + 1000,
          profileID,
        },
        { caID, logNumber, index: 1 },
      ),
    )
    .children.map((node) => Buffer.from(node.raw));
  fields[6] = c.spki(publicKey);
  if (binding !== undefined)
    fields[7] = c.der(
      0xa3,
      c.seq(
        ...c.parseDER(fields[7]).children[0].children.map((node) => node.raw),
        p.extension(p.RRA['id-pe-certconcordPasskeyBinding'], c.octet(Buffer.alloc(32)), binding),
      ),
    );
  const tbs = c.seq(...fields),
    entries = [Buffer.alloc(4), m.logEntryFromTBS(tbs)];
  return {
    tbs,
    entries,
    // No profile here: this is the encoding of a foreign issuer, not a check of the profile.
    raw: m.issueMTC(tbs, {
      entries,
      index: 1,
      caID,
      logNumber,
      cosigners: [
        { id: caID, privateKey: signers[0].privateKey },
        { id: '32473.72', privateKey: signers[1].privateKey },
      ],
    }),
  };
}
for (const [type, [signature, encryption]] of Object.entries(subjects))
  test(`MTC: a ${type} subject key in the signature and encryption profiles`, () => {
    for (const profileID of ['CERTCONCORD-ORG-SEAL-v1', 'CERTCONCORD-TSA-v1', ENCRYPTION]) {
      const { raw } = mtcCertificate(profileID, publicKeys[type]);
      assert.equal(
        outcome(() => m.verifyMTC(raw, { ...trust, profileID })),
        profileID === ENCRYPTION ? encryption : signature,
        profileID,
      );
    }
  });

test('MTC: a proof that fails is INVALID also for an unselected subject key', () => {
  const profileID = 'CERTCONCORD-ORG-SEAL-v1',
    { raw } = mtcCertificate(profileID, publicKeys['ml-dsa-44'], { signers: [mirror, ca] });
  assert.equal(
    outcome(() => m.verifyMTC(raw, { ...trust, profileID })),
    'INVALID/MTC_COSIGNATURE',
  );
});

test('MTC: a cached landmark subtree gives the same result for an unselected subject key', () => {
  const profileID = 'CERTCONCORD-ORG-SEAL-v1',
    hash = Buffer.alloc(64, 1);
  for (const [type, expected] of [
    ['ml-dsa-65', 'VALID'],
    ['ml-dsa-44', UNSELECTED],
  ]) {
    const { raw, entries } = mtcCertificate(profileID, publicKeys[type]),
      proof = m.decodeProof(p.parseCertificate(raw).signature);
    const subtree = {
      caID,
      logNumber,
      start: proof.start,
      end: proof.end,
      root: m.treeHash(entries),
      membershipEpoch: 1,
      mode: 'LIVE',
      policyHash: hash,
      rtmHash: hash,
      validFrom: at - 1,
      expiresAt: at + 1,
    };
    assert.equal(
      outcome(() =>
        m.verifyMTC(raw, {
          ...trust,
          profileID,
          policyHash: hash,
          rtmHash: hash,
          trustedSubtrees: [subtree],
        }),
      ),
      expected,
      type,
    );
  }
});

test('MTC: the check before issuance keeps its codes in the person and passkey profiles', () => {
  for (const [type, publicKey] of Object.entries(publicKeys)) {
    assert.equal(
      outcome(() => m.requireMTCSubjectKey(PERSON, publicKey)),
      ['ml-dsa-65', 'ml-dsa-87'].includes(type) ? 'VALID' : 'INVALID/MTC_DOCUMENT_KEY_ALGORITHM',
      type,
    );
    assert.equal(
      outcome(() => m.requireMTCSubjectKey(PASSKEY, publicKey)),
      type === 'ec' ? 'VALID' : 'INVALID/PASSKEY_CERTIFICATE_BINDING',
      type,
    );
    const { tbs, entries } = mtcCertificate(PERSON, publicKey);
    assert.equal(
      outcome(() => m.requireMTCTBS(tbs, { caID, profileID: PERSON, entries, index: 1 })),
      ['ml-dsa-65', 'ml-dsa-87'].includes(type) ? 'VALID' : 'INVALID/MTC_DOCUMENT_KEY_ALGORITHM',
      type,
    );
  }
});

for (const type of Object.keys(subjects))
  test(`MTC: a ${type} subject key in the person and passkey profiles`, () => {
    const swapped = { signers: [mirror, ca] },
      verify = (profileID, { inclusion = true, ...options } = {}) => {
        const raw = Buffer.from(mtcCertificate(PERSON, publicKeys[type], options).raw);
        if (!inclusion)
          raw[raw.indexOf(m.decodeProof(p.parseCertificate(raw).signature).inclusion[0])] ^= 1;
        return outcome(() => m.verifyMTC(raw, { ...trust, profileID }));
      },
      person = narrower(type, ['ml-dsa-65', 'ml-dsa-87'], 'INVALID/MTC_DOCUMENT_KEY_ALGORITHM'),
      passkey = narrower(type, ['ec'], 'INVALID/PASSKEY_CERTIFICATE_BINDING');
    assert.equal(verify(PERSON), person);
    assert.equal(verify(PASSKEY, { binding: true }), passkey);
    // The passkey extension comes first, whatever the key is.
    assert.equal(verify(PASSKEY, { binding: false }), 'INVALID/PASSKEY_CERTIFICATE_BINDING');
    assert.equal(verify(PASSKEY), 'INVALID/PASSKEY_CERTIFICATE_BINDING');
    // UNSUPPORTED is reported only after the cosignatures hold.
    const failed = (result) => (result.startsWith('INVALID') ? result : 'INVALID/MTC_COSIGNATURE');
    assert.equal(verify(PERSON, swapped), failed(person));
    assert.equal(verify(PASSKEY, { ...swapped, binding: true }), failed(passkey));
    // A changed inclusion proof gives another subtree root, so the cosignatures do not hold.
    assert.equal(verify(PERSON, { inclusion: false }), failed(person));
    assert.equal(verify(PASSKEY, { inclusion: false, binding: true }), failed(passkey));
  });

test('the issuer refuses the same subject keys with the same codes', () => {
  for (const [type, publicKey] of Object.entries(publicKeys)) {
    // Classical output has its own gate.
    if (['ec', 'ed25519'].includes(publicKey.asymmetricKeyType)) continue;
    for (const [profileID, admitted] of [
      ['CERTCONCORD-ORG-SEAL-v1', ['ml-dsa-65', 'ml-dsa-87']],
      [ENCRYPTION, ['ml-kem-768', 'ml-kem-1024']],
    ]) {
      const fields = {
          publicKey,
          subject: p.name('Issuer subject key'),
          notBefore: at - 100,
          notAfter: at + 1000,
          profileID,
        },
        expected = admitted.includes(type) ? 'VALID' : 'INVALID/KEY_PURPOSE';
      assert.equal(
        outcome(() => m.createMTCTBS(fields, { caID, logNumber, index: 1 })),
        expected,
        `MTC ${type} ${profileID}`,
      );
      assert.equal(
        outcome(() =>
          p.tbsCertificate({
            ...fields,
            issuer: p.name('Subject key root'),
            serial: 9,
            signatureAlgorithm: 'ml-dsa-87',
          }),
        ),
        expected,
        `X.509 ${type} ${profileID}`,
      );
      // The check before log.append does not take over the refusal of the TBS builder.
      assert.equal(
        outcome(() => m.requireMTCSubjectKey(profileID, publicKey)),
        'VALID',
      );
    }
  }
});
