import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  UNSUPPORTED_CLASSICAL_ALGORITHM,
  classicalDeadlineFailure,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  classicalKeyTier,
} from './classical-deadline.mjs';

// RFC 10073 composite ML-DSA is a standardized algorithm that no profile here selects. It is
// UNSUPPORTED, and only after every check that does not need the composite algorithm. All
// signatures below are ML-DSA; a composite signature value is filler and is never verified.
const composite = (last) => `1.3.6.1.5.5.7.6.${last}`;
const registered = Array.from({ length: 18 }, (_, index) => composite(37 + index));
const at = 1790000000;
const root = c.generate('ml-dsa-87'),
  signer = c.generate('ml-dsa-65');
const PROFILE = 'CERTCONCORD-TSA-v1';
const rootName = p.name('Composite test root');
const issue = (options = {}) =>
  p.issueCertificate(
    {
      publicKey: signer.publicKey,
      subject: p.name('Composite test signer'),
      issuer: rootName,
      serial: 7,
      notBefore: at - 100,
      notAfter: at + 1000,
      profileID: PROFILE,
      ...options,
    },
    root.privateKey,
  );
const bits = (value) => c.der(3, Buffer.concat([Buffer.from([0]), value]));
const filler = (length) => Buffer.alloc(length, 0x5a);
const compositeKey = (id, { parameters = [], length = 2017 } = {}) =>
  c.seq(c.seq(c.oid(id), ...parameters), bits(filler(length)));

/** Rebuilds a certificate with a composite subject key, a composite signature, or both. */
function rebuild(raw, { spki, signature, parameters = [], signingKey = root.privateKey, edit }) {
  const [tbs] = c.parseDER(raw).children,
    fields = tbs.children.map((node) => Buffer.from(node.raw));
  if (spki) fields[6] = spki;
  if (signature) fields[2] = c.seq(c.oid(signature), ...parameters);
  edit?.(fields);
  const body = c.seq(...fields);
  return c.seq(body, fields[2], bits(signature ? filler(3380) : c.sign(body, signingKey)));
}
const outcome = (check) => {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};
const validate = (raw, options = {}) =>
  outcome(() => p.validateCertificate(raw, root.publicKey, { at, profileID: PROFILE, ...options }));
const KEY = 'UNSUPPORTED CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED';
const SIGNATURE = 'UNSUPPORTED CERTIFICATE_SIGNATURE_ALGORITHM_UNSUPPORTED';

test('every registered composite algorithm in a certificate is UNSUPPORTED', () => {
  const raw = issue();
  assert.equal(validate(raw), 'VALID');
  for (const id of registered) {
    const key = rebuild(raw, { spki: compositeKey(id) });
    assert.equal(validate(key), KEY, id);
    assert.equal(outcome(() => p.parseCertificate(key)), KEY, id);
    assert.equal(validate(rebuild(raw, { signature: id })), SIGNATURE, id);
    assert.equal(validate(rebuild(raw, { spki: compositeKey(id), signature: id })), SIGNATURE, id);
  }
});

test('the neighbours of the registered range keep their INVALID results', () => {
  const raw = issue();
  for (const id of [composite(36), composite(55), '2.16.840.1.114027.80.9.1.0']) {
    assert.equal(validate(rebuild(raw, { spki: compositeKey(id) })), 'INVALID MALFORMED_EVIDENCE', id);
    assert.equal(validate(rebuild(raw, { signature: id })), 'INVALID CERTIFICATE_ALGORITHM', id);
  }
});

test('an INVALID certificate check comes before an unsupported composite algorithm', () => {
  const raw = issue(),
    id = composite(45),
    NULL = Buffer.from('0500', 'hex'),
    wrongUsage = (fields) => {
      const other = c.parseDER(issue({ profileID: 'CERTCONCORD-PERSON-SIGN-v1' })).children[0].children;
      fields[7] = Buffer.from(other[7].raw);
    };
  for (const [label, options, expected] of [
    ['key parameters', { spki: compositeKey(id, { parameters: [NULL] }) }, 'CERTIFICATE_SPKI'],
    ['empty key', { spki: compositeKey(id, { length: 0 }) }, 'CERTIFICATE_SPKI'],
    ['signature parameters', { signature: id, parameters: [NULL] }, 'CERTIFICATE_ALGORITHM'],
    ['issuer signature', { spki: compositeKey(id), signingKey: c.generate('ml-dsa-87').privateKey }, 'CERTIFICATE_SIGNATURE'],
    ['extended key usage, key', { spki: compositeKey(id), edit: wrongUsage }, 'CERTIFICATE_EKU'],
    ['extended key usage, signature', { signature: id, edit: wrongUsage }, 'CERTIFICATE_EKU'],
  ])
    assert.equal(validate(rebuild(raw, options)), `INVALID ${expected}`, label);
  for (const options of [{ spki: compositeKey(id) }, { signature: id }])
    assert.equal(validate(rebuild(raw, options), { at: at + 2000 }), 'INVALID CERTIFICATE_TIME');
});

/** A timestamp token under `certificate`, whose signer may declare a composite algorithm. */
const imprint = Buffer.alloc(64, 1),
  policy = '1.3.6.1.4.1.32473.1';
function token(certificate, { algorithm, imprintValue = imprint } = {}) {
  const info = c.seq(
      c.integer(1), c.oid(policy), c.seq(p.algID(p.OID.sha512), c.octet(imprintValue)), c.integer(9),
      c.der(0x18, Buffer.from(new Date(at * 1000).toISOString().replace(/[-:T]|\.000/g, ''))),
      c.seq(c.integer(1)),
    ),
    cert = c.parseDER(certificate).children[0].children,
    attributes = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(info))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate)))))),
    ),
    signerInfo = c.seq(
      c.integer(1), c.seq(cert[3].raw, cert[1].raw), p.algID(p.OID.sha512),
      c.der(0xa0, c.parseDER(attributes).value), algorithm ? c.seq(c.oid(algorithm)) : p.algID('ml-dsa-65'),
      c.octet(algorithm ? filler(3380) : c.sign(attributes, signer.privateKey)),
    );
  return c.seq(
    c.oid(p.OID.signed),
    c.der(0xa0, c.seq(
      c.integer(3), c.set(p.algID(p.OID.sha512)),
      c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
      c.der(0xa0, certificate), c.set(signerInfo),
    )),
  );
}
const timestamp = (raw, certificate, signatureProfile, options = {}) =>
  outcome(() =>
    verifyTimestampToken(raw, {
      imprint, hashOID: p.OID.sha512, policy, certificate, issuerKey: root.publicKey,
      trustedIssuerName: rootName, at: at + 10, maxFutureSkew: 0, signatureProfile, ...options,
    }),
  );

for (const profile of ['CERTCONCORD-PQ', 'EXTERNAL-RFC3161'])
  test(`${profile}: a composite timestamp signer or TSA certificate is UNSUPPORTED last`, () => {
    const id = composite(45),
      plain = issue(),
      key = rebuild(plain, { spki: compositeKey(id) }),
      signed = rebuild(plain, { signature: id });
    assert.equal(timestamp(token(plain), plain, profile), 'VALID');
    const signerResult = 'UNSUPPORTED CMS_SIGNATURE_ALGORITHM_UNSUPPORTED';
    assert.equal(timestamp(token(key, { algorithm: id }), key, profile), signerResult);
    assert.equal(timestamp(token(signed), signed, profile), SIGNATURE);
    for (const [certificate, algorithm] of [[key, id], [signed, undefined]]) {
      const other = Buffer.alloc(64, 2);
      assert.equal(timestamp(token(certificate, { algorithm, imprintValue: other }), certificate, profile), 'INVALID TSA_REQUEST_BINDING');
      assert.equal(timestamp(token(certificate, { algorithm }), certificate, profile, { revokedAt: at - 1 }), 'INVALID TSA_TIME_OR_REVOCATION');
    }
    // The signature of the token itself is checked when only the certificate is composite.
    const forged = Buffer.from(token(signed));
    forged[forged.length - 1] ^= 1;
    assert.equal(timestamp(forged, signed, profile), 'INVALID CMS_SIGNATURE');
    // The signer has to use the algorithm of its key.
    assert.match(timestamp(token(key, { algorithm: composite(46) }), key, profile), /^INVALID CMS_/);
    assert.match(timestamp(token(key), key, profile), /^INVALID CMS_/);
  });

test('an external CMS with a composite signer is UNSUPPORTED, and a changed content INVALID', () => {
  const id = composite(38),
    key = rebuild(issue(), { spki: compositeKey(id) }),
    raw = token(key, { algorithm: id }),
    options = { certificate: key, expectedContentType: p.OID.tstInfo };
  assert.equal(outcome(() => verifyExternalCMS(raw, options)), 'UNSUPPORTED CMS_SIGNATURE_ALGORITHM_UNSUPPORTED');
  const changed = Buffer.from(raw);
  changed[changed.indexOf(imprint)] ^= 1;
  assert.equal(outcome(() => verifyExternalCMS(changed, options)), 'INVALID CMS_CONTENT_DIGEST');
});

test('only the listed post-quantum signature keys are free of a classical deadline', () => {
  const { publicKey: unlisted } = generateKeyPairSync('x25519');
  const policy = classicalDeadlinePolicy();
  for (const key of [unlisted, generateKeyPairSync('ml-kem-768').publicKey, undefined, {}]) {
    const algorithm = classicalKeyAlgorithm(key);
    assert.equal(algorithm, UNSUPPORTED_CLASSICAL_ALGORITHM);
    assert.equal(classicalKeyTier(key), undefined);
    const failure = classicalDeadlineFailure(
      [{ algorithm, role: 'DOCUMENT_SIGNATURE', signature: filler(8), cover: 0n }],
      { at: 0, policy },
    );
    assert.equal(`${failure.overall} ${failure.code}`, 'UNSUPPORTED CLASSICAL_ALGORITHM_UNSUPPORTED');
  }
  const slh = ['sha2', 'shake'].flatMap((hash) =>
    ['128s', '128f', '192s', '192f', '256s', '256f'].map((set) => `slh-dsa-${hash}-${set}`));
  for (const type of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', ...slh])
    assert.equal(classicalKeyAlgorithm(generateKeyPairSync(type).publicKey), undefined, type);
});