import test from 'node:test';
import assert from 'node:assert/strict';
import { constants, createHash, createPublicKey, sign, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { inspectAdESSignature } from './ades-cms.mjs';
import { verifyERSPreservation } from './archive.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import {
  ALGORITHM_PROTECTION,
  LEGACY_ALGORITHM_PROTECTION,
  sameAlgorithm,
} from './cms-signer-attributes.mjs';
import { certificateWithKey, cmsSigners, generateSigner } from './cms-signer-fixtures.mjs';
import { runDocumentDemo } from './document-demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { ArchivePublicationStore, ArchiveRenewalCoordinator } from './retained-authorities.mjs';
import { createVerifier } from './sdk/index.mjs';
import { Journal } from './state.mjs';
import { timestampRequest, verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// The attributes of a SignerInfo that say how it was made: CMSAlgorithmProtection (RFC 6211), the
// certificate reference (RFC 5035) and the structure of the unsigned attributes (RFC 5652 section
// 5.3). In every case the signature is correct, so nothing but the attribute decides.
const EXTERNAL = 'EXTERNAL-RFC3161',
  OWN = 'CERTCONCORD-PQ',
  PROTECTION = 'INVALID/CMS_ALGORITHM_PROTECTION',
  UNSIGNED = 'INVALID/CMS_UNSIGNED_ATTRIBUTE_STRUCTURE',
  { sha256: SHA256, sha512: SHA512 } = p.OID,
  NULL = Buffer.from('0500', 'hex'),
  alg = (id, ...parameters) => c.seq(c.oid(id), ...parameters),
  attr = (id, ...values) => c.seq(c.oid(id), c.set(...values)),
  tagged = (tag, node) => c.der(tag, c.parseDER(node).value);
const outcome = (check) => {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
};

const vectors = JSON.parse(
  readFileSync(new URL('./vectors/cms-signer-attributes.json', import.meta.url)),
);
assert.equal(vectors.profile, 'CERTCONCORD-CMS-SIGNER-ATTRIBUTES');
const original = ({ sha256, derBase64 }) => {
  const raw = Buffer.from(derBase64, 'base64');
  assert.equal(createHash('sha256').update(raw).digest('hex'), sha256);
  return raw;
};
const certificate = original(vectors.certificate),
  encapContentInfo = original(vectors.encapContentInfo);
/** The token of a recorded case, whose digest is compared with the recorded one. */
function recordedToken({ signerInfo, tokenSha256 }) {
  const token = c.seq(
    c.oid(p.OID.signed),
    c.der(
      0xa0,
      c.seq(
        c.integer(3),
        c.set(p.algID(SHA512)),
        encapContentInfo,
        c.der(0xa0, certificate),
        c.set(Buffer.from(signerInfo, 'base64')),
      ),
    ),
  );
  assert.equal(createHash('sha256').update(token).digest('hex'), tokenSha256);
  return token;
}

test('the recorded signer attributes have their results under both timestamp profiles', () => {
  const key = createPublicKey({
      key: p.parseCertificate(certificate).spki,
      format: 'der',
      type: 'spki',
    }),
    trust = {
      certificate,
      issuerKey: createPublicKey({ key: original(vectors.issuerKey), format: 'der', type: 'spki' }),
      trustedIssuerName: Buffer.from(p.parseCertificate(certificate).issuer),
      policy: vectors.policy,
      imprint: c.sha512(Buffer.from(vectors.data, 'base64')),
      hashOID: SHA512,
      at: vectors.at,
      maxFutureSkew: 0,
    };
  assert.equal(vectors.tokens.length, 96);
  for (const entry of vectors.tokens) {
    const token = recordedToken(entry),
      signer = c.parseDER(Buffer.from(entry.signerInfo, 'base64')).children;
    assert(nodeVerify(null, c.der(0x31, signer[3].value), key, signer[5].value), entry.name);
    for (const [signatureProfile, expected] of [
      [EXTERNAL, entry.external],
      [OWN, entry.own],
    ])
      assert.equal(
        outcome(() => verifyTimestampToken(token, { ...trust, signatureProfile })),
        expected,
        `${entry.name}, ${signatureProfile}`,
      );
    assert.equal(
      outcome(() => verifyExternalCMS(token, { certificate, expectedContentType: p.OID.tstInfo })),
      entry.external,
      entry.name,
    );
  }
});

const RSA = '1.2.840.113549.1.1.13',
  PSS = '1.2.840.113549.1.1.10',
  MGF1 = '1.2.840.113549.1.1.8',
  ECDSA = '1.2.840.10045.4.3.4';
/** RSASSA-PSS-params with the fields given as lists of elements. */
const pss = ({
  hash = [alg(SHA512)],
  mgf = [alg(MGF1, alg(SHA512))],
  salt = [c.integer(64)],
  trailer,
  more = [],
} = {}) =>
  c.seq(
    ...[hash, mgf, salt, trailer].flatMap((list, n) =>
      list ? [c.der(0xa0 + n, Buffer.concat(list))] : [],
    ),
    ...more,
  );
const nullHashes = { hash: [alg(SHA512, NULL)], mgf: [alg(MGF1, alg(SHA512, NULL))] };

test('algorithm identifiers are compared by their meaning', () => {
  const same = (a, b) => {
    const nodes = [c.parseDER(a), c.parseDER(b)],
      result = sameAlgorithm(...nodes);
    assert.equal(sameAlgorithm(...nodes.reverse()), result);
    return result;
  };
  const unknown = '1.3.6.1.4.1.32473.7';
  // NULL is another form of absent parameters.
  for (const id of [SHA256, SHA512, '1.2.156.10197.1.401', RSA, unknown])
    assert(same(alg(id), alg(id, NULL)), id);
  for (const last of [13, 14, 15, 16])
    assert(same(alg(`2.16.840.1.101.3.4.3.${last}`), alg(`2.16.840.1.101.3.4.3.${last}`, NULL)));
  // These algorithms have no parameters.
  for (const id of [
    '1.2.840.10040.4.3', // DSA with SHA-1
    '1.2.840.10045.4.1', // ECDSA with SHA-1
    '1.2.840.10045.4.3.2', // ECDSA with SHA-256
    '1.3.101.112', // Ed25519
    '1.3.101.113', // Ed448
    '1.3.6.1.5.5.7.6.30', // RSASSA-PSS with SHAKE128
    '1.3.6.1.5.5.7.6.45', // composite ML-DSA
    '2.16.840.1.101.3.4.2.7', // SHA3-224
    '2.16.840.1.101.3.4.2.8', // SHA3-256
    '2.16.840.1.101.3.4.2.9', // SHA3-384
    '2.16.840.1.101.3.4.2.10', // SHA3-512
    '2.16.840.1.101.3.4.2.11', // SHAKE128
    '2.16.840.1.101.3.4.2.12', // SHAKE256
    '2.16.840.1.101.3.4.3.2', // DSA with SHA-256
    '2.16.840.1.101.3.4.3.12', // ECDSA with SHA3-512
    '2.16.840.1.101.3.4.3.17', // ML-DSA-44
    '2.16.840.1.101.3.4.3.20', // SLH-DSA
  ]) {
    assert(same(alg(id), alg(id)), id);
    assert(!same(alg(id), alg(id, NULL)), id);
  }
  // Other parameters are the same only with the same bytes.
  for (const id of [SHA256, ECDSA, unknown]) {
    assert(same(alg(id, c.integer(1)), alg(id, c.integer(1))), id);
    for (const parameters of [[], [NULL], [c.integer(2)]])
      assert(!same(alg(id, c.integer(1)), alg(id, ...parameters)), id);
  }
  assert(!same(alg(SHA256), alg(SHA512)));
  for (const wrong of [
    c.seq(),
    c.seq(c.oid(SHA256), NULL, NULL),
    c.seq(c.integer(1)),
    c.integer(1),
  ])
    assert(!same(alg(SHA256), wrong));

  const equal = (a, b) => same(alg(PSS, a), alg(PSS, b));
  assert(equal(pss(), pss({ trailer: [c.integer(1)] })));
  assert(equal(pss(), pss(nullHashes)));
  // The defaults of the hash, the mask generation function and the salt length are not filled in.
  assert(equal(c.seq(), pss({ hash: null, mgf: null, salt: null, trailer: [c.integer(1)] })));
  for (const [label, other] of Object.entries({
    'another hash': pss({ hash: [alg(SHA256)] }),
    'no hash': pss({ hash: null }),
    'another mask generation function': pss({ mgf: [alg('1.3.6.1.4.1.32473.8', alg(SHA512))] }),
    'another hash of the mask generation function': pss({ mgf: [alg(MGF1, alg(SHA256))] }),
    'no mask generation function': pss({ mgf: null }),
    'another salt length': pss({ salt: [c.integer(32)] }),
    'no salt length': pss({ salt: null }),
    'another trailer': pss({ trailer: [c.integer(2)] }),
    'an element after the salt length': pss({ salt: [c.integer(64), c.integer(1)] }),
  }))
    assert(!equal(pss(), other), label);
  assert(!same(alg(PSS), alg(PSS, pss())));
  assert(!same(alg(PSS), alg(PSS, NULL)));
});

const AT = 1_796_083_200, // one day before the tier A classical signature deadline
  END = AT + 3600,
  policy = '1.3.6.1.4.1.32473.90.9',
  content = Buffer.from('Signed content');

/**
 * A TSA with the key of `kind` under an ML-DSA-87 root. `issue` signs a token and `document` a CMS
 * object over `content`. A change gives `add`, signed attributes, `references`, certificate
 * references after the first, `unsigned`, the bytes of [1], `algorithm`, the signature algorithm
 * identifier, `nonce`, or `bare`, without signed attributes.
 */
function authority(kind) {
  const root = c.generate('ml-dsa-87'),
    key = kind.pair ? generateSigner(kind) : c.generate('ml-dsa-65'),
    certificate = certificateWithKey(
      p.issueCertificate(
        {
          publicKey: root.publicKey,
          serial: 21,
          issuer: p.name('Synthetic TSA root'),
          subject: p.name('Synthetic TSA'),
          profileID: 'CERTCONCORD-TSA-v1',
          notBefore: AT - 600,
          notAfter: END,
        },
        root.privateKey,
      ),
      kind.spki ?? c.spki(key.publicKey),
      root.privateKey,
    ),
    fields = c.parseDER(certificate).children[0].children,
    digestID = p.algID(kind.digestOID ?? SHA512),
    signature = alg(
      kind.algorithm ?? '2.16.840.1.101.3.4.3.18',
      ...(kind.params ? [kind.params] : []),
    );
  let serial = 1;
  const object = (
    type,
    value,
    { add = [], references = [], unsigned, algorithm = signature, bare } = {},
  ) => {
    const attributes = c.set(
        attr(p.OID.contentType, c.oid(type)),
        attr(
          p.OID.messageDigest,
          c.octet(
            createHash(kind.digest ?? 'sha512')
              .update(value)
              .digest(),
          ),
        ),
        attr(
          p.OID.ess,
          c.seq(c.seq(c.seq(alg(SHA512), c.octet(c.sha512(certificate))), ...references)),
        ),
        ...add,
      ),
      padding = kind.algorithm === PSS && {
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 64,
      },
      value64 = sign(
        kind.hash ?? null,
        bare ? value : attributes,
        padding ? { key: key.privateKey, ...padding } : key.privateKey,
      ),
      signer = c.seq(
        c.integer(1),
        c.seq(fields[3].raw, fields[1].raw),
        digestID,
        ...(bare ? [] : [tagged(0xa0, attributes)]),
        algorithm,
        c.octet(value64),
        ...(unsigned ? [unsigned] : []),
      );
    return c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(type === p.OID.data ? 1 : 3),
          c.set(digestID),
          c.seq(c.oid(type), c.der(0xa0, c.octet(value))),
          c.der(0xa0, certificate),
          c.set(signer),
        ),
      ),
    );
  };
  const trust = {
    certificate,
    issuerKey: root.publicKey,
    trustedIssuerName: Buffer.from(
      p.parseCertificate(certificate, { deferUnsupported: true }).issuer,
    ),
    policy,
  };
  return {
    certificate,
    digestID,
    signature,
    trust,
    document: (change) => object(p.OID.data, content, change),
    issue: (imprint, change) =>
      object(
        p.OID.tstInfo,
        c.seq(
          c.integer(1),
          c.oid(policy),
          c.seq(p.algID(SHA512), c.octet(imprint)),
          c.integer(serial++),
          p.generalizedTime(AT),
          c.seq(c.integer(1)),
          ...(change?.nonce ? [c.integer(change.nonce)] : []),
        ),
        change,
      ),
    /** The result of a token with `change` under a signature profile. */
    token(signatureProfile, change) {
      const imprint = c.sha512(content);
      return outcome(() =>
        verifyTimestampToken(this.issue(imprint, change), {
          ...trust,
          signatureProfile,
          imprint,
          hashOID: SHA512,
          at: AT + 10,
          maxFutureSkew: 0,
        }),
      );
    },
  };
}
/** A change that adds algorithm protection with these two identifiers. */
const protect = (digestID, signature, id = ALGORITHM_PROTECTION) => ({
  add: [attr(id, c.seq(digestID, tagged(0xa1, signature)))],
});
const rsa = { pair: ['rsa', { modulusLength: 2048 }], hash: 'sha512' };

test('algorithm protection of a classical signer accepts every form of the same identifier', () => {
  for (const [kind, accepted, refused] of [
    [{ ...rsa, algorithm: RSA, params: NULL }, [alg(RSA, NULL), alg(RSA)], [alg(ECDSA)]],
    [{ ...rsa, algorithm: RSA }, [alg(RSA, NULL), alg(RSA)], [alg('1.2.840.113549.1.1.11', NULL)]],
    [
      { ...rsa, algorithm: PSS, params: pss() },
      [pss(), pss({ trailer: [c.integer(1)] }), pss(nullHashes)].map((x) => alg(PSS, x)),
      [
        alg(PSS),
        alg(PSS, pss({ salt: [c.integer(32)] })),
        alg(PSS, pss({ mgf: [alg(MGF1, alg(SHA256))] })),
        alg(RSA, NULL),
      ],
    ],
    [
      { pair: ['ec', { namedCurve: 'P-256' }], hash: 'sha512', algorithm: ECDSA },
      [alg(ECDSA)],
      [alg(ECDSA, NULL), alg('1.2.840.10045.4.3.2')],
    ],
  ]) {
    const tsa = authority(kind);
    for (const id of [ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION]) {
      for (const signature of accepted)
        assert.equal(tsa.token(EXTERNAL, protect(tsa.digestID, signature, id)), 'VALID');
      for (const signature of refused)
        assert.equal(tsa.token(EXTERNAL, protect(tsa.digestID, signature, id)), PROTECTION);
      assert.equal(tsa.token(EXTERNAL, protect(alg(SHA256), tsa.signature, id)), PROTECTION);
    }
  }
});

// CAdES selects ECDSA P-256 with SHA-256 only. Its inspection compares the algorithms in the same way
// before it says that others are not supported.
test('CAdES inspection compares algorithm protection by meaning for an algorithm it does not select', () => {
  const HASH = 'UNSUPPORTED/CADES_HASH_UNSUPPORTED',
    SUITE = 'UNSUPPORTED/CADES_SIGNATURE_SUITE_UNSUPPORTED',
    SHA384 = '2.16.840.1.101.3.4.2.2',
    ECDSA_384 = '1.2.840.10045.4.3.3';
  for (const [kind, alone, forms] of [
    [
      {
        pair: ['ec', { namedCurve: 'P-384' }],
        hash: 'sha384',
        digest: 'sha384',
        digestOID: SHA384,
        algorithm: ECDSA_384,
      },
      HASH,
      [alg(ECDSA_384)],
    ],
    [{ ...rsa, algorithm: RSA, params: NULL }, SUITE, [alg(RSA, NULL), alg(RSA)]],
    [
      { ...rsa, algorithm: PSS, params: pss() },
      SUITE,
      [pss(), pss({ trailer: [c.integer(1)] })].map((x) => alg(PSS, x)),
    ],
  ]) {
    const signer = authority(kind);
    for (const [profile, make] of [
      ['SMIME', (change) => signer.document(change)],
      ['RFC3161', (change) => signer.issue(c.sha512(content), change)],
    ]) {
      const result = (change) => {
        const { overall, reason } = inspectAdESSignature(make(change), { profile });
        return `${overall}/${reason}`;
      };
      assert.equal(result(), alone);
      for (const id of [ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION]) {
        for (const signature of forms)
          assert.equal(result(protect(signer.digestID, signature, id)), alone);
        for (const wrong of [
          protect(alg(SHA256), signer.signature, id),
          protect(signer.digestID, alg('1.2.840.10045.4.3.2'), id),
        ])
          assert.equal(result(wrong), 'INVALID/CADES_ALGORITHM_PROTECTION_BINDING');
      }
    }
  }
});

test('RSASSA-PSS parameters with another structure are refused, and all their forms accepted', () => {
  const tsa = authority({ ...rsa, algorithm: PSS, params: pss() }),
    result = (...parameters) => tsa.token(EXTERNAL, { algorithm: alg(PSS, ...parameters) });
  for (const value of [pss(), pss({ trailer: [c.integer(1)] }), pss(nullHashes)])
    assert.equal(result(value), 'VALID');
  assert.equal(result(pss({ trailer: [c.integer(2)] })), 'INVALID/CMS_PSS_HASH');
  const fields = c.parseDER(pss({ trailer: [c.integer(1)] })).children.map((node) => node.raw),
    [hash, mgf, salt, trailer] = fields;
  for (const [label, value] of Object.entries({
    'the hash after the mask generation function': c.seq(mgf, hash, salt),
    'the trailer before the salt length': c.seq(hash, mgf, trailer, salt),
    'the hash twice': c.seq(hash, hash, mgf, salt),
    'no hash': c.seq(mgf, salt),
    'no mask generation function': c.seq(hash, salt),
    'no salt length': c.seq(hash, mgf),
    'an element after the hash': pss({ hash: [alg(SHA512), c.integer(1)] }),
    'an element after the mask generation function': pss({
      mgf: [alg(MGF1, alg(SHA512)), c.integer(1)],
    }),
    'an element after the salt length': pss({ salt: [c.integer(64), c.integer(1)] }),
    'an element after the trailer': pss({ trailer: [c.integer(1), c.integer(1)] }),
    'an empty trailer': pss({ trailer: [] }),
    'three elements in the mask generation function': pss({
      mgf: [alg(MGF1, alg(SHA512), c.integer(1))],
    }),
    'no hash of the mask generation function': pss({ mgf: [alg(MGF1)] }),
    'field [4]': pss({ more: [c.der(0xa4, c.integer(1))] }),
    'an INTEGER after the fields': pss({ more: [c.integer(1)] }),
    'an INTEGER before the fields': c.seq(c.integer(1), hash, mgf, salt),
    'a SEQUENCE before the fields': c.seq(c.seq(c.integer(1)), hash, mgf, salt),
    'a salt length that is not an INTEGER': pss({ salt: [c.octet(Buffer.from([64]))] }),
    'a trailer that is not an INTEGER': pss({ trailer: [c.octet(Buffer.from([1]))] }),
    'a SET of parameters': c.der(0x31, c.parseDER(pss()).value),
  }))
    assert.equal(result(value), 'INVALID/CMS_PSS_PARAMETERS', label);
  // A digest identifier has at most two elements, also inside the parameters.
  const three = c.seq(c.oid(SHA512), NULL, NULL);
  for (const value of [pss({ hash: [three] }), pss({ mgf: [alg(MGF1, three)] })])
    assert.match(result(value), /^INVALID\/CMS_/);
  assert.equal(result(pss(), c.integer(1)), 'INVALID/CMS_SIGNATURE_ALGORITHM');
});

const COMPOSITE = '1.3.6.1.5.5.7.6.45';
const unselected = {
  ...Object.fromEntries(
    ['ML-DSA-44', 'SLH-DSA-SHA2-128f', 'ML-DSA-87 with SHA3-512', 'RSA with SM3', 'Ed448'].map(
      (name) => [name, cmsSigners[name]],
    ),
  ),
  // No runtime here computes a composite signature. This one is the filler of an RSA key.
  'composite ML-DSA': {
    ...cmsSigners.RSA,
    algorithm: COMPOSITE,
    params: undefined,
    spki: c.seq(
      c.seq(c.oid(COMPOSITE)),
      c.der(3, Buffer.concat([Buffer.alloc(1), Buffer.alloc(2017, 0x5a)])),
    ),
  },
};
for (const [name, kind] of Object.entries(unselected))
  test(`algorithm protection does not change an unsupported result, and a wrong one is INVALID: ${name}`, () => {
    const tsa = authority(kind),
      // The profile of CertConcord refuses a classical signer whose token has any fault.
      refused = (profile, reason) =>
        profile === OWN && ['Ed448', 'RSA with SM3'].includes(name)
          ? 'INVALID/CMS_ALGORITHM'
          : reason;
    for (const profile of [EXTERNAL, OWN]) {
      const alone = tsa.token(profile);
      if (profile === OWN) assert.match(alone, /^UNSUPPORTED\//);
      else assert.doesNotMatch(alone, /^INVALID\//);
      for (const id of [ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION]) {
        assert.equal(tsa.token(profile, protect(tsa.digestID, tsa.signature, id)), alone, profile);
        for (const wrong of [
          protect(p.algID(SHA256), tsa.signature, id),
          protect(tsa.digestID, alg('2.16.840.1.101.3.4.3.18'), id),
        ])
          assert.equal(tsa.token(profile, wrong), refused(profile, PROTECTION), profile);
      }
      // The structure of the unsigned attributes does not depend on the algorithm either.
      assert.equal(
        tsa.token(profile, { unsigned: c.der(0xa1, Buffer.alloc(0)) }),
        refused(profile, UNSIGNED),
      );
    }
  });

test('algorithm protection with NULL parameters does not name the digest SHA3-512', () => {
  const tsa = authority(cmsSigners['ML-DSA-87 with SHA3-512']),
    form = (...parameters) => alg('2.16.840.1.101.3.4.2.10', ...parameters),
    cades = (change) => {
      const { overall, reason } = inspectAdESSignature(tsa.document(change), { profile: 'SMIME' });
      return `${overall}/${reason}`;
    };
  for (const id of [ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION]) {
    for (const profile of [EXTERNAL, OWN]) {
      const result = (digestID) => tsa.token(profile, protect(digestID, tsa.signature, id));
      assert.equal(result(form()), tsa.token(profile), profile);
      assert.match(result(form()), /^UNSUPPORTED\//);
      assert.equal(result(form(NULL)), PROTECTION, profile);
    }
    // The CAdES inspection supports no SHA-3 digest, whatever its parameters are.
    for (const digestID of [form(), form(NULL)])
      assert.equal(
        cades(protect(digestID, tsa.signature, id)),
        'UNSUPPORTED/CADES_HASH_UNSUPPORTED',
      );
  }
});

test('CAdES inspection checks the digest parameters of algorithm protection by themselves', () => {
  for (const [digestOID, kind] of [
    [SHA512, {}],
    [
      SHA256,
      {
        pair: ['ec', { namedCurve: 'P-256' }],
        hash: 'sha256',
        digest: 'sha256',
        digestOID: SHA256,
        algorithm: '1.2.840.10045.4.3.2',
      },
    ],
  ]) {
    const signer = authority(kind),
      result = (change) => {
        const { overall, reason } = inspectAdESSignature(signer.document(change), {
          profile: 'SMIME',
        });
        return `${overall}/${reason}`;
      },
      alone = result();
    assert.doesNotMatch(alone, /^INVALID\//);
    for (const id of [ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION]) {
      for (const parameters of [[], [NULL]])
        assert.equal(result(protect(alg(digestOID, ...parameters), signer.signature, id)), alone);
      assert.equal(
        result(protect(alg(digestOID, c.integer(1)), signer.signature, id)),
        'INVALID/CADES_HASH_PARAMETERS',
      );
    }
  }
});

// The issuer of an attribute certificate can have any names (RFC 5035 section 4), and a reference
// does not say which kind of certificate it names.
test('only the structure of a certificate reference after the first is checked', () => {
  const tsa = authority({}),
    text = (tag, value) => c.der(tag, Buffer.from(value)),
    directory = c.der(0xa4, p.name('Attribute authority')),
    dns = text(0x82, 'authority.example'),
    uri = text(0x86, 'https://authority.example/'),
    number = c.integer(7),
    names = (...list) => c.seq(c.seq(...list), number),
    results = (...list) =>
      [EXTERNAL, OWN].map((profile) =>
        tsa.token(profile, {
          references: list.map((issuerSerial) =>
            c.seq(alg(SHA512), c.octet(c.sha512(content)), ...(issuerSerial ? [issuerSerial] : [])),
          ),
        }),
      ),
    refused = ['INVALID/CMS_ESS_CERTIFICATE', 'INVALID/ESS_CERTIFICATE_BINDING'];
  for (const [label, issuerSerial] of Object.entries({
    'no issuer and serial number': undefined,
    'one directoryName': names(directory),
    'a directoryName and a DNS name': names(directory, dns),
    'a DNS name and a directoryName': names(dns, directory),
    'two directoryNames': names(directory, c.der(0xa4, p.name('Another authority'))),
    'a DNS name only': names(dns),
    'a URI only': names(uri),
    'an otherName': names(c.der(0xa0, c.seq(c.oid('1.3.6.1.4.1.32473.1'), c.der(0xa0, NULL)))),
    'a mail address': names(text(0x81, 'authority@authority.example')),
    'an x400Address': names(c.der(0xa3, c.seq())),
    'an ediPartyName': names(c.der(0xa5, c.der(0xa1, text(0x0c, 'Authority')))),
    'an IP address': names(c.der(0x87, Buffer.from([192, 0, 2, 1]))),
    'a registeredID': names(c.der(0x88, c.parseDER(c.oid('1.3.6.1.4.1.32473.1')).value)),
  }))
    assert.deepEqual(
      results(issuerSerial),
      ['VALID', 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED'],
      label,
    );
  for (const [label, issuerSerial] of Object.entries({
    'no name': names(),
    'a name in field [9]': names(c.der(0x89, Buffer.from('name'))),
    'a constructed DNS name': names(c.der(0xa2, dns)),
    'a primitive directoryName': names(text(0x84, 'name')),
    'an OCTET STRING as a name': names(c.octet(Buffer.from('name'))),
    'field [9] after a directoryName': names(directory, c.der(0x89, Buffer.from('name'))),
    'field [9] before a directoryName': names(c.der(0x89, Buffer.from('name')), directory),
    'the names in a SET': c.seq(c.set(directory), number),
    'a directoryName without the list of names': c.seq(directory, number),
    'no serial number': c.seq(c.seq(directory)),
    'a serial number that is an OCTET STRING': c.seq(c.seq(directory), c.octet(Buffer.from([7]))),
    'an element after the serial number': c.seq(c.seq(directory), number, number),
    'field [0] of issuer and serial number': c.der(0xa0, c.parseDER(names(directory)).value),
    'an empty SEQUENCE': c.seq(),
  }))
    assert.deepEqual(results(issuerSerial), refused, label);
  // Every later reference is checked.
  assert.deepEqual(results(names(dns), names()), refused);
  assert.deepEqual(results(names(), names(dns)), refused);
});

test('a signer without signed attributes has the same checks of its unsigned attributes', () => {
  const signer = authority({}),
    result = (change) =>
      outcome(() =>
        verifyClassicalCMS(signer.document({ bare: true, ...change }), {
          certificate: signer.certificate,
          at: AT,
        }),
      ),
    some = attr('1.3.6.1.4.1.32473.90.20', c.octet(Buffer.from('value'))),
    unsigned = (...list) => ({ unsigned: c.der(0xa1, Buffer.concat(list)) }),
    sound = 'UNSUPPORTED/CMS_SIGNED_ATTRIBUTES_UNSUPPORTED';
  for (const change of [{}, unsigned(some), unsigned(attr('1.3.6.1.4.1.32473.90.20'))])
    assert.equal(result(change), sound);
  for (const change of [unsigned(), unsigned(some, c.seq(c.oid('1.3.6.1.4.1.32473.90.20')))])
    assert.equal(result(change), UNSIGNED);
  for (const id of [ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION])
    assert.equal(
      result(unsigned(attr(id, c.seq(signer.digestID, tagged(0xa1, signer.signature))))),
      PROTECTION,
    );
  assert.equal(
    result({ algorithm: c.seq(c.oid('2.16.840.1.101.3.4.3.18'), NULL, NULL) }),
    'INVALID/CMS_SIGNATURE_ALGORITHM',
  );
});

/** Faults that the token has beside a correct signature, with the result that they give. */
const faults = (tsa) => [
  [protect(p.algID(SHA256), tsa.signature), PROTECTION],
  [{ unsigned: c.der(0xa1, Buffer.alloc(0)) }, UNSIGNED],
];

test('a refused document timestamp does not hide a revocation in the package', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: AT * 1000 });
  const tsa = authority({});
  await runDocumentDemo({
    onComplete: async (r) => {
      const objects = r.bundle.objects,
        imprint = documentTimestampImprint('CMS', objects),
        certificate = objects.find(({ type }) => type === 'Certificate').payload,
        admitted = createAuthorityResolver({
          trustDomainID: r.trust.trustDomainID,
          authorities: [
            {
              mode: 'CERTIFICATE',
              certificate: tsa.certificate,
              roles: ['TIMESTAMP_AUTHORITY'],
              scopes: [{ trustDomainID: r.trust.trustDomainID }],
              knownAt: AT,
              validFrom: AT - 600,
              validUntil: END,
              status: {
                authorityID: c.keyID(p.parseCertificate(tsa.certificate).publicKey),
                trustDomainID: r.trust.trustDomainID,
                scope: 'AUTHORITY',
                status: 'GOOD',
                publishedAt: AT,
                nextUpdate: END,
              },
            },
          ],
        }),
        revoked = r.statusFor(certificate, {
          status: 'REVOKED',
          effectiveTime: AT,
          publishedAt: AT,
          nextUpdate: AT + 300,
        });
      const verify = (signatureProfile, { change, status, tsaStatus = true, withheld }) => {
        // The timestamp covers the status, so it is issued for the objects of this package.
        const changed = objects.map((leaf) =>
            status && leaf.type === 'CertificateStatus' ? evidenceLeaf(leaf.type, status) : leaf,
          ),
          token = tsa.issue(status ? documentTimestampImprint('CMS', changed) : imprint, change),
          stamped = changed.map((leaf) =>
            leaf.type === 'DocumentTimestamp' ? evidenceLeaf(leaf.type, token) : leaf,
          ),
          complete = createEvidencePackage(r.bundle.plan.profile, stamped);
        return createVerifier({
          format: 'CMS',
          trust: {
            ...r.trust,
            knowledgeTime: AT + 10,
            authorityResolver: (query) =>
              (query.role === 'TIMESTAMP_AUTHORITY' ? admitted : r.trust.authorityResolver)(query),
            timestamp: { ...tsa.trust, signatureProfile, status: () => tsaStatus },
          },
        }).verify(
          c.dcbor({
            ...complete,
            objects: complete.objects.filter(({ type }) => type !== withheld),
          }),
        );
      };
      for (const profile of [EXTERNAL, OWN]) {
        assert.equal(verify(profile, {}).overall, 'VALID');
        assert.equal(verify(profile, { withheld: 'Document' }).overall, 'INDETERMINATE');
        for (const [change, reason] of faults(tsa))
          for (const withheld of [undefined, 'Document', 'OperationPermit']) {
            const result = verify(profile, { change, withheld });
            assert.equal(`${result.overall}/${result.reason}`, reason, `${profile} ${withheld}`);
            for (const revocation of [{ status: revoked }, { tsaStatus: false }]) {
              assert.equal(verify(profile, revocation).overall, 'INVALID');
              assert.equal(verify(profile, { ...revocation, change, withheld }).overall, 'INVALID');
            }
          }
        // The revoked certificate is still reported by the dimension of its own check.
        for (const change of [undefined, ...faults(tsa).map(([fault]) => fault)])
          assert.deepEqual(verify(profile, { status: revoked, change }).dimensions.status, {
            overall: 'INVALID',
            reason: 'ECP_STATUS_REVOKED',
          });
      }
    },
  });
});

test('a refused archive timestamp in the middle of a renewal chain does not hide a revoked TSA', () => {
  const tsa = authority({}),
    data = Buffer.from('Archived document'),
    chain = (change) => {
      const stamps = [];
      let value = c.sha512(data);
      for (const n of [0, 1, 2]) {
        const token = tsa.issue(value, n === 1 ? change : undefined);
        stamps.push(c.seq(tagged(0xa0, p.algID(SHA512)), token));
        value = c.sha512(token);
      }
      return c.seq(c.integer(1), c.seq(p.algID(SHA512)), c.seq(c.seq(...stamps)));
    };
  for (const signatureProfile of [EXTERNAL, OWN]) {
    const verify = (record, status = () => true) => {
      let call = 0;
      return outcome(() => {
        const { overall, reason } = verifyERSPreservation(record, data, {
          at: AT + 10,
          dataValidUntil: END,
          hashValidUntil: { [SHA512]: END },
          resolveTimestamp: () => {
            const n = call++;
            return {
              ...tsa.trust,
              signatureProfile,
              validUntil: END,
              status: () => status(n),
            };
          },
        });
        assert(overall === undefined || overall === 'VALID', `${overall} ${reason}`);
      });
    };
    assert.equal(verify(chain()), 'VALID');
    assert.match(
      verify(chain(), () => false),
      /^INVALID\//,
    );
    for (const [change, reason] of faults(tsa)) {
      assert.equal(verify(chain(change)), reason);
      for (const revoked of [0, 1, 2])
        assert.match(
          verify(chain(change), (n) => n !== revoked),
          /^INVALID\//,
        );
    }
  }
});

test('a refused renewal timestamp publishes nothing, with a revoked TSA and without', async () => {
  const tsa = authority({}),
    trustDomainID = c.random(),
    dataHash = c.sha512(Buffer.from('retained operation'));
  for (const signatureProfile of [EXTERNAL, OWN])
    for (const revoked of [false, true])
      for (const [change, reason] of [[undefined, undefined], ...faults(tsa)]) {
        const journal = new Journal();
        let published = 0;
        try {
          const store = new ArchivePublicationStore(journal, {
              validatePublication: () => ({ overall: 'VALID' }),
            }),
            coordinator = new ArchiveRenewalCoordinator({
              journal,
              store,
              clock: () => AT + 10,
              timestampTrust: {
                ...tsa.trust,
                signatureProfile,
                trustDomainID,
                authorityResolver: () =>
                  revoked
                    ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
                    : { overall: 'VALID', reason: 'AUTHORITY_VALID' },
              },
              requestTimestamp: async () => {
                throw Error('response lost');
              },
              buildPublication: (request, token) => {
                published++;
                return {
                  archiveID: request.archiveID,
                  previousHash: request.previousHash,
                  dataHash,
                  evidenceRecord: token,
                  history: [],
                };
              },
            }),
            operationID = c.random();
          await assert.rejects(
            coordinator.renew({
              operationID,
              archiveID: 'document',
              previousHash: null,
              timestampRequest: timestampRequest(dataHash, { policy, nonce: 5n }).der,
              protectionDeadline: AT + 100,
            }),
            /response lost/,
          );
          const expected = reason ?? (revoked ? 'INVALID/AUTHORITY_REVOKED' : undefined),
            token = tsa.issue(dataHash, { ...change, nonce: 5n });
          if (expected) {
            assert.equal(
              outcome(() => coordinator.reconcile(operationID, token)),
              expected,
            );
            assert.equal(published, 0);
            assert.notEqual(coordinator.result(operationID).status, 'COMPLETED');
          } else {
            coordinator.reconcile(operationID, token);
            assert.equal(coordinator.result(operationID).status, 'COMPLETED');
          }
        } finally {
          journal.close();
        }
      }
});
