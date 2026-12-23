import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate, createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// Digest and RSA identifiers of the external CMS profile: RFC 9882 section 3.3 and RFC 8702
// section 3.1 for ML-DSA, RFC 4055 section 5 for PKCS #1 v1.5. The ML-DSA messages are signed
// here; the RSA tokens are published originals, and their negatives only change those bytes.
const sha2 = '2.16.840.1.101.3.4.2.';
const SHAKE256 = `${sha2}12`,
  SHA3_512 = `${sha2}10`,
  NULL = Buffer.from('0500', 'hex');
const at = 1790000000,
  policy = '1.3.6.1.4.1.32473.1',
  imprint = Buffer.alloc(64, 1);
const compute = {
  [`${sha2}1`]: (b) => createHash('sha256').update(b).digest(),
  [`${sha2}2`]: (b) => createHash('sha384').update(b).digest(),
  [`${sha2}3`]: (b) => createHash('sha512').update(b).digest(),
  [SHA3_512]: (b) => createHash('sha3-512').update(b).digest(),
  [SHAKE256]: (b) => createHash('shake256', { outputLength: 64 }).update(b).digest(),
};
const root = c.generate('ml-dsa-87'),
  rootName = p.name('Digest test root');
const signers = Object.fromEntries(
  ['ml-dsa-65', 'ml-dsa-87'].map((algorithm) => {
    const pair = c.generate(algorithm);
    const certificate = p.issueCertificate(
      {
        publicKey: pair.publicKey,
        subject: p.name('Digest test signer'),
        issuer: rootName,
        serial: 7,
        notBefore: at - 100,
        notAfter: at + 1000,
        profileID: 'CERTCONCORD-TSA-v1',
      },
      root.privateKey,
    );
    return [algorithm, { ...pair, certificate }];
  }),
);
const outcome = (check) => {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};

function token(
  algorithm,
  digest,
  { parameters = [], value, declared = digest, imprintValue = imprint } = {},
) {
  const { certificate, privateKey } = signers[algorithm],
    identifier = (id) => c.seq(c.oid(id), ...(id === digest ? parameters : [])),
    info = c.seq(
      c.integer(1),
      c.oid(policy),
      c.seq(p.algID(p.OID.sha512), c.octet(imprintValue)),
      c.integer(9),
      c.der(0x18, Buffer.from(new Date(at * 1000).toISOString().replace(/[-:T]|\.000/g, ''))),
      c.seq(c.integer(1)),
    ),
    cert = c.parseDER(certificate).children[0].children,
    attributes = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
      p.attribute(
        p.OID.messageDigest,
        c.octet(value ?? compute[digest]?.(info) ?? Buffer.alloc(32)),
      ),
      p.attribute(
        p.OID.ess,
        c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate))))),
      ),
    );
  return c.seq(
    c.oid(p.OID.signed),
    c.der(
      0xa0,
      c.seq(
        c.integer(3),
        c.set(identifier(declared)),
        c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
        c.der(0xa0, certificate),
        c.set(
          c.seq(
            c.integer(1),
            c.seq(cert[3].raw, cert[1].raw),
            identifier(digest),
            c.der(0xa0, c.parseDER(attributes).value),
            p.algID(algorithm),
            c.octet(c.sign(attributes, privateKey)),
          ),
        ),
      ),
    ),
  );
}
const external = (raw, algorithm) =>
  outcome(() =>
    verifyExternalCMS(raw, {
      certificate: signers[algorithm].certificate,
      expectedContentType: p.OID.tstInfo,
    }),
  );
const timestamp = (raw, algorithm, signatureProfile) =>
  outcome(() =>
    verifyTimestampToken(raw, {
      imprint,
      hashOID: p.OID.sha512,
      policy,
      certificate: signers[algorithm].certificate,
      issuerKey: root.publicKey,
      trustedIssuerName: rootName,
      at: at + 10,
      maxFutureSkew: 0,
      signatureProfile,
    }),
  );
const lastByte = (raw) => {
  const changed = Buffer.from(raw);
  changed[changed.length - 1] ^= 1;
  return changed;
};
const UNSUPPORTED = 'UNSUPPORTED CMS_DIGEST_UNSUPPORTED';

for (const algorithm of ['ml-dsa-65', 'ml-dsa-87']) {
  test(`${algorithm} with SHAKE256 verifies in the external profile`, () => {
    const raw = token(algorithm, SHAKE256);
    assert.equal(external(raw, algorithm), 'VALID');
    assert.equal(timestamp(raw, algorithm, 'EXTERNAL-RFC3161'), 'VALID');
    // The closed CMS profile selects SHA-512 alone.
    assert.equal(timestamp(raw, algorithm, 'CERTCONCORD-PQ'), UNSUPPORTED);
  });

  test(`${algorithm} with SHAKE256 needs 64 bytes and absent parameters`, () => {
    const short = createHash('shake256', { outputLength: 32 }).update('x').digest();
    assert.equal(
      external(token(algorithm, SHAKE256, { value: short }), algorithm),
      'INVALID CMS_CONTENT_DIGEST',
    );
    assert.equal(
      external(token(algorithm, SHAKE256, { value: Buffer.alloc(64) }), algorithm),
      'INVALID CMS_CONTENT_DIGEST',
    );
    assert.equal(
      external(token(algorithm, SHAKE256, { parameters: [NULL] }), algorithm),
      'INVALID CMS_DIGEST_ALGORITHM',
    );
    assert.equal(
      external(lastByte(token(algorithm, SHAKE256)), algorithm),
      'INVALID CMS_SIGNATURE',
    );
    assert.equal(
      external(token(algorithm, SHAKE256, { declared: `${sha2}3` }), algorithm),
      'INVALID CMS_DIGEST_SET',
    );
  });

  for (const [label, digest] of [
    ['SHA-256', `${sha2}1`],
    ['SHA-384', `${sha2}2`],
    ['SHA3-512', SHA3_512],
  ])
    test(`${algorithm} with ${label} is UNSUPPORTED only after its content and signature`, () => {
      const raw = token(algorithm, digest);
      assert.equal(external(raw, algorithm), UNSUPPORTED);
      assert.equal(timestamp(raw, algorithm, 'EXTERNAL-RFC3161'), UNSUPPORTED);
      assert.equal(
        timestamp(
          token(algorithm, digest, { imprintValue: Buffer.alloc(64, 2) }),
          algorithm,
          'EXTERNAL-RFC3161',
        ),
        'INVALID TSA_REQUEST_BINDING',
      );
      assert.equal(external(lastByte(raw), algorithm), 'INVALID CMS_SIGNATURE');
      assert.equal(
        external(token(algorithm, digest, { value: Buffer.alloc(64) }), algorithm),
        'INVALID CMS_CONTENT_DIGEST',
      );
    });

  test(`${algorithm} with an unknown digest is UNSUPPORTED, and a refused digest INVALID`, () => {
    const unknown = '1.3.6.1.4.1.32473.2';
    assert.equal(external(token(algorithm, unknown), algorithm), UNSUPPORTED);
    assert.equal(external(lastByte(token(algorithm, unknown)), algorithm), 'INVALID CMS_SIGNATURE');
    for (const refused of ['1.3.14.3.2.26', '1.2.840.113549.2.5'])
      assert.equal(external(token(algorithm, refused), algorithm), 'INVALID CMS_DIGEST_ALGORITHM');
  });
}

/** Encodes `node` again with the element at `path` replaced; a negative index counts from the end. */
function rewrite(node, path, replacement) {
  if (!path.length) return replacement(node);
  const target = path[0] < 0 ? node.children.length + path[0] : path[0];
  return c.der(
    node.tag,
    Buffer.concat(
      node.children.map((child, index) =>
        index === target ? rewrite(child, path.slice(1), replacement) : child.raw,
      ),
    ),
  );
}

const corpus = JSON.parse(
  readFileSync(
    new URL(
      '../spec/external/mtc-document-validation/vectors/raw-tsa-algorithms.json',
      import.meta.url,
    ),
    'utf8',
  ),
);
const original = ({ base64, sha256 }) => {
  const bytes = Buffer.from(base64, 'base64');
  assert.equal(c.sha256(bytes).toString('hex'), sha256);
  return bytes;
};
const rsa = (raw, tsa = 'rsa384') =>
  outcome(() =>
    verifyExternalCMS(raw, {
      certificate: original(corpus.tsas[tsa].certificate),
      expectedContentType: p.OID.tstInfo,
    }),
  );
const replaceLast = (raw, from, to) => {
  const position = raw.lastIndexOf(Buffer.from(from, 'hex')),
    changed = Buffer.from(raw);
  assert(position > 0 && from.length === to.length);
  Buffer.from(to, 'hex').copy(changed, position);
  return changed;
};

test('RSA signatures that name SHA-2 verify with NULL and with absent parameters', () => {
  for (const name of [
    'rsa-sha384',
    'rsa-sha512',
    'rsa-sha384-parameters-absent',
    'rsa-encryption-sha384',
  ])
    assert.equal(rsa(original(corpus.tokens[name])), 'VALID', name);
});

test('a timestamp token with a named RSA signature verifies in the external profile only', () => {
  const { certificate, issuer } = corpus.tsas.rsa384,
    covered = original(corpus.covered);
  for (const name of ['rsa-sha384', 'rsa-sha512', 'rsa-sha384-parameters-absent']) {
    const raw = original(corpus.tokens[name]);
    // The token names its own imprint algorithm.
    const info = c.parseDER(raw).children[1].children[0].children[2].children[1].children[0].value,
      hashOID = c.oidText(c.parseDER(info).children[2].children[0].children[0]),
      check = (value, signatureProfile, message = covered) =>
        outcome(() =>
          verifyTimestampToken(value, {
            imprint: compute[hashOID](message),
            hashOID,
            policy: corpus.policyOid,
            certificate: original(certificate),
            issuerKey: new X509Certificate(original(issuer)).publicKey,
            trustedIssuerName: p.parseCertificate(original(issuer), { deferUnsupported: true })
              .subject,
            at: corpus.genTime + 10,
            maxFutureSkew: 0,
            signatureProfile,
          }),
        );
    assert.equal(check(raw, 'EXTERNAL-RFC3161'), 'VALID', name);
    assert.equal(
      check(raw, 'CERTCONCORD-PQ'),
      'UNSUPPORTED TSA_SIGNATURE_PROFILE_NOT_SELECTED',
      name,
    );
    for (const signatureProfile of ['EXTERNAL-RFC3161', 'CERTCONCORD-PQ']) {
      assert.match(check(lastByte(raw), signatureProfile), /^INVALID CMS_/);
      assert.match(check(raw, signatureProfile, Buffer.from('other')), /^INVALID /);
    }
  }
});

test('RSA signatures that name SHA-2 keep every binding check', () => {
  const raw = original(corpus.tokens['rsa-sha384']);
  assert.equal(rsa(lastByte(raw)), 'INVALID CMS_SIGNATURE');
  // sha512WithRSAEncryption and sha256WithRSAEncryption beside a SHA-384 digest.
  for (const id of ['0d', '0b'])
    assert.equal(
      rsa(replaceLast(raw, '2a864886f70d01010c', `2a864886f70d0101${id}`)),
      'INVALID CMS_RSA_HASH',
    );
  // sha1WithRSAEncryption and md5WithRSAEncryption stay refused.
  for (const id of ['05', '04'])
    assert.equal(
      rsa(replaceLast(raw, '2a864886f70d01010c', `2a864886f70d0101${id}`)),
      'INVALID CMS_SIGNATURE_ALGORITHM',
    );
  // An empty OCTET STRING in place of NULL.
  assert.equal(
    rsa(replaceLast(raw, '2a864886f70d01010c0500', '2a864886f70d01010c0400')),
    'INVALID CMS_RSA_PARAMETERS',
  );
});

test('an RSA identifier under an EC key is INVALID', () => {
  // ecdsa-with-SHA384 has a shorter identifier, so the signature algorithm is rebuilt.
  const raw = original(corpus.tokens.p384),
    named = rewrite(c.parseDER(raw), [1, 0, -1, 0, 4], () =>
      c.seq(c.oid('1.2.840.113549.1.1.12'), NULL),
    );
  assert.equal(rsa(raw, 'ecp384'), 'VALID');
  assert.equal(rsa(named, 'ecp384'), 'INVALID CMS_RSA_PARAMETERS');
});

test('a digest changed in the SignerInfo alone, and in the SignedData set too, is INVALID', () => {
  const vectors = JSON.parse(
      readFileSync(new URL('./vectors/external-cms-container-shape.json', import.meta.url), 'utf8'),
    ),
    load = (entry) => Buffer.from(entry.derBase64, 'base64'),
    raw = load(vectors.positiveToken),
    check = (value) =>
      outcome(() =>
        verifyExternalCMS(value, {
          certificate: load(vectors.tsa),
          expectedContentType: p.OID.tstInfo,
        }),
      );
  /** Names another NIST digest at each path. */
  const digests = (last, ...paths) =>
    paths.reduce(
      (value, path) =>
        rewrite(c.parseDER(value), path, (node) => {
          assert.equal(c.oidText(node.children[0]), `${sha2}1`);
          return c.seq(c.oid(`${sha2}${last}`));
        }),
      raw,
    );
  const signerInfo = [1, 0, -1, 0, 2],
    declared = [1, 0, 1, 0];
  assert.equal(check(raw), 'VALID');
  for (const last of [8, 12]) {
    // SHA3-256 and SHAKE256: not declared by SignedData, then declared but not the content digest.
    assert.equal(check(digests(last, signerInfo)), 'INVALID CMS_DIGEST_SET');
    assert.equal(check(digests(last, declared)), 'INVALID CMS_DIGEST_SET');
    assert.equal(check(digests(last, signerInfo, declared)), 'INVALID CMS_CONTENT_DIGEST');
  }
  // An unknown digest cannot be computed; ecdsa-with-SHA256 still requires SHA-256.
  assert.equal(check(digests(99, signerInfo, declared)), 'INVALID CMS_ECDSA_HASH');
});

test('an SLH-DSA identifier of another parameter set than the key is INVALID', () => {
  const vectors = JSON.parse(
      readFileSync(
        new URL('./vectors/timestamp-unselected-algorithm.json', import.meta.url),
        'utf8',
      ),
    ),
    load = (entry) => Buffer.from(entry.der, 'base64'),
    { token: signed, certificate } = vectors.tokens.slh,
    path = [1, 0, -1, 0, 4],
    check = (value) =>
      outcome(() =>
        verifyExternalCMS(value, {
          certificate: load(certificate),
          expectedContentType: p.OID.tstInfo,
        }),
      ),
    raw = load(signed);
  let named;
  rewrite(c.parseDER(raw), path, (node) => {
    named = c.oidText(node.children[0]);
    return node.raw;
  });
  assert.equal(check(raw), 'UNSUPPORTED CMS_SIGNATURE_ALGORITHM_UNSUPPORTED');
  for (let last = 20; last <= 31; last++) {
    const id = `2.16.840.1.101.3.4.3.${last}`;
    if (id === named) continue;
    assert.equal(
      check(rewrite(c.parseDER(raw), path, () => c.seq(c.oid(id)))),
      'INVALID CMS_SIGNATURE_PARAMETERS',
      id,
    );
  }
});

/** SignedData over `content` whose SignerInfo has no signed attributes. */
function bare({
  certificate,
  signature,
  algorithm,
  digest = `${sha2}3`,
  declared = digest,
  type = p.OID.data,
  content = Buffer.from('ordinary content'),
}) {
  const cert = c.parseDER(certificate).children[0].children;
  return c.seq(
    c.oid(p.OID.signed),
    c.der(
      0xa0,
      c.seq(
        c.integer(type === p.OID.data ? 1 : 3),
        c.set(c.seq(c.oid(declared))),
        c.seq(c.oid(type), c.der(0xa0, c.octet(content))),
        c.der(0xa0, certificate),
        c.set(
          c.seq(
            c.integer(1),
            c.seq(cert[3].raw, cert[1].raw),
            c.seq(c.oid(digest)),
            algorithm,
            c.octet(signature),
          ),
        ),
      ),
    ),
  );
}
const NO_ATTRIBUTES = 'UNSUPPORTED CMS_SIGNED_ATTRIBUTES_UNSUPPORTED';
const plain = (raw, certificate, type = p.OID.data) =>
  outcome(() => verifyExternalCMS(raw, { certificate, expectedContentType: type }));

test('ML-DSA over the content without signed attributes is UNSUPPORTED only when it verifies', () => {
  const content = Buffer.from('ordinary content');
  for (const name of ['ml-dsa-65', 'ml-dsa-87']) {
    const { certificate, privateKey } = signers[name],
      message = {
        certificate,
        algorithm: p.algID(name),
        signature: c.sign(content, privateKey),
        content,
      };
    assert.equal(plain(bare(message), certificate), NO_ATTRIBUTES);
    assert.equal(
      outcome(() => verifyClassicalCMS(bare(message), { certificate, at })),
      NO_ATTRIBUTES,
    );
    assert.equal(
      plain(bare({ ...message, content: Buffer.from('changed content!') }), certificate),
      'INVALID CMS_SIGNATURE',
    );
    // RFC 9882 section 3.3: without signed attributes the digest algorithm is ignored.
    for (const digest of [`${sha2}1`, '1.3.14.3.2.26', '1.3.6.1.4.1.32473.2'])
      assert.equal(
        plain(bare({ ...message, digest, declared: `${sha2}3` }), certificate),
        NO_ATTRIBUTES,
      );
    // RFC 5652 section 5.3: any content type other than id-data requires signed attributes.
    assert.equal(
      plain(bare({ ...message, type: p.OID.tstInfo }), certificate, p.OID.tstInfo),
      'INVALID CMS_SIGNER',
    );
  }
});

test('an unselected signature over the content is checked before it is UNSUPPORTED', () => {
  const content = Buffer.from('ordinary content');
  for (const [name, last] of [
    ['ml-dsa-44', 17],
    ['slh-dsa-sha2-128f', 21],
    ['slh-dsa-shake-128f', 27],
  ]) {
    const pair = generateKeyPairSync(name),
      certificate = rewrite(c.parseDER(signers['ml-dsa-87'].certificate), [0, 6], () =>
        pair.publicKey.export({ format: 'der', type: 'spki' }),
      ),
      message = {
        certificate,
        algorithm: c.seq(c.oid(`2.16.840.1.101.3.4.3.${last}`)),
        signature: sign(null, content, pair.privateKey),
        content,
      };
    assert.equal(
      plain(bare(message), certificate),
      'UNSUPPORTED CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
      name,
    );
    assert.equal(
      plain(bare({ ...message, content: Buffer.from('changed content!') }), certificate),
      'INVALID CMS_SIGNATURE',
      name,
    );
  }
});

test('ECDSA over the content without signed attributes keeps its digest rules', () => {
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    content = Buffer.from('ordinary content'),
    // The verifier pins these bytes, so the certificate only has to carry the key.
    certificate = rewrite(c.parseDER(signers['ml-dsa-87'].certificate), [0, 6], () =>
      pair.publicKey.export({ format: 'der', type: 'spki' }),
    ),
    message = {
      certificate,
      algorithm: c.seq(c.oid('1.2.840.10045.4.3.2')),
      digest: `${sha2}1`,
      signature: sign('sha256', content, pair.privateKey),
      content,
    };
  assert.equal(plain(bare(message), certificate), NO_ATTRIBUTES);
  assert.equal(plain(lastByte(bare(message)), certificate), 'INVALID CMS_SIGNATURE');
  assert.equal(
    plain(bare({ ...message, digest: `${sha2}3` }), certificate),
    'INVALID CMS_ECDSA_HASH',
  );
  assert.equal(
    plain(bare({ ...message, declared: `${sha2}3` }), certificate),
    'INVALID CMS_DIGEST_SET',
  );
});
