import test from 'node:test';
import assert from 'node:assert/strict';
import { sign as cryptoSign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { verifyERS } from './archive.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { rewriteSigner, selectedTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';
import { verifyExternalTimestampToken, verifyTimestampToken } from './timestamp.mjs';

const T = 1_900_000_000,
  END = T + 90_000,
  ML_DSA_65 = '2.16.840.1.101.3.4.3.18',
  data = Buffer.from('signed content'),
  hash = p.algID(p.OID.sha512),
  text = c.octet(Buffer.from('value')),
  attribute = c.seq(c.oid('1.3.6.1.4.1.32473.3'), c.set(text));

// RFC 5652 section 5.3: only the unsigned attributes, [1], can follow the signature value.
const accepted = {
    nothing: [],
    'unsigned attributes': [c.der(0xa1, attribute)],
  },
  refused = {
    'an OCTET STRING': [text],
    'a SEQUENCE': [attribute],
    'a SET': [c.set(attribute)],
    'field [0]': [c.der(0xa0, attribute)],
    'field [2]': [c.der(0xa2, attribute)],
    'a primitive field [1]': [c.der(0x81, Buffer.from('value'))],
    'unsigned attributes twice': [c.der(0xa1, attribute), c.der(0xa1, attribute)],
    'unsigned attributes and another field': [c.der(0xa1, attribute), text],
  };
// RFC 5652 gives the unsigned attributes at least one member.
const empty = [c.der(0xa1, Buffer.alloc(0))],
  structure = { code: 'CMS_UNSIGNED_ATTRIBUTE_STRUCTURE' };
const append = (cms, fields) => rewriteSigner(cms, (signer) => signer.push(...fields));

const tsa = selectedTimestampAuthority({ at: T, notAfter: END }),
  trust = {
    ...tsa.trust,
    trustedIssuerName: Buffer.from(p.parseCertificate(tsa.certificate).issuer),
    signatureProfile: 'EXTERNAL-RFC3161',
    at: T + 300,
    maxFutureSkew: 0,
  },
  token = tsa.issue(c.sha512(data), { hashOID: p.OID.sha512 });

/** A CMS signature over `data`, with or without signed attributes. */
function documentSignature(attributes) {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    certificate = p.issueCertificate(
      {
        publicKey: key.publicKey,
        serial: 31,
        issuer: p.name('Synthetic signer root'),
        subject: p.name('Synthetic signer'),
        profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
        notBefore: T - 600,
        notAfter: END,
      },
      root.privateKey,
    ),
    { issuer, serial } = p.parseCertificate(certificate),
    signed = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.data)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(data))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
    ),
    signer = c.seq(
      c.integer(1),
      c.seq(issuer, c.integer(serial)),
      hash,
      ...(attributes ? [c.der(0xa0, c.parseDER(signed).value)] : []),
      c.seq(c.oid(ML_DSA_65)),
      c.octet(cryptoSign(null, attributes ? signed : data, key.privateKey)),
    );
  const cms = c.seq(
    c.oid(p.OID.signed),
    c.der(
      0xa0,
      c.seq(
        c.integer(1),
        c.set(hash),
        c.seq(c.oid(p.OID.data), c.der(0xa0, c.octet(data))),
        c.der(0xa0, certificate),
        c.set(signer),
      ),
    ),
  );
  return { cms, certificate };
}
const stamp = (value) => c.seq(c.der(0xa0, c.parseDER(hash).value), value);
const record = (...chains) =>
  c.seq(c.integer(1), c.seq(hash), c.seq(...chains.map((ats) => c.seq(ats))));
// Two digests that are already sorted, so that both orders of a hash renewal are the same.
const renewal = (() => {
  for (let n = 0; ; n++) {
    const content = Buffer.from('a preserved document ' + n),
      first = stamp(tsa.issue(c.sha512(content), { hashOID: p.OID.sha512 })),
      pair = [c.sha512(content), c.sha512(c.seq(c.seq(first)))];
    if (Buffer.compare(...pair) < 0)
      return {
        content,
        first,
        token: tsa.issue(c.sha512(Buffer.concat(pair)), { hashOID: p.OID.sha512 }),
      };
  }
})();

const imprint = { imprint: c.sha512(data), hashOID: p.OID.sha512 },
  signed = documentSignature(true),
  bare = documentSignature(false);
const entries = {
  'verifyExternalCMS for a token': (fields) =>
    verifyExternalCMS(append(token, fields), {
      certificate: tsa.certificate,
      expectedContentType: p.OID.tstInfo,
    }),
  verifyExternalTimestampToken: (fields) =>
    verifyExternalTimestampToken(append(token, fields), { ...trust, ...imprint }),
  verifyTimestampToken: (fields) =>
    verifyTimestampToken(append(token, fields), { ...trust, ...imprint }),
  verifyClassicalCMS: (fields) =>
    verifyClassicalCMS(append(signed.cms, fields), { certificate: signed.certificate, at: T }),
  'the first chain of an evidence record': (fields) =>
    verifyERS(record(stamp(append(token, fields))), data, trust),
  'a hash renewal in an evidence record': (fields) =>
    verifyERS(record(renewal.first, stamp(append(renewal.token, fields))), renewal.content, trust),
};
for (const [name, verify] of Object.entries(entries))
  test(`only unsigned attributes can follow the signature value: ${name}`, () => {
    for (const fields of Object.values(accepted)) assert(verify(fields));
    for (const [label, fields] of Object.entries(refused))
      assert.throws(() => verify(fields), { code: 'CMS_SIGNER' }, label);
    assert.throws(() => verify(empty), structure);
  });

test('only unsigned attributes can follow the signature value without signed attributes', () => {
  const verify = (fields) =>
    verifyClassicalCMS(append(bare.cms, fields), { certificate: bare.certificate, at: T });
  // The signature is sound and only the profile refuses it, so the shape is checked first.
  for (const fields of Object.values(accepted))
    assert.throws(() => verify(fields), { code: 'CMS_SIGNED_ATTRIBUTES_UNSUPPORTED' });
  for (const [label, fields] of Object.entries(refused))
    assert.throws(() => verify(fields), { code: 'CMS_SIGNER' }, label);
  assert.throws(() => verify(empty), structure);
});

test('a malformed signed certificate reference is refused with a reason code', () => {
  const { issuer, serial } = p.parseCertificate(tsa.certificate),
    certHash = c.octet(c.sha512(tsa.certificate)),
    names = (...values) => c.seq(...values.map((value) => c.der(0xa4, value))),
    number = c.integer(serial);
  // The changed attributes are signed again, so nothing but the reference is wrong.
  const verify = (reference) =>
    verifyExternalTimestampToken(
      rewriteSigner(token, (fields) => {
        const attributes = c
            .parseDER(fields[3])
            .children.filter((node) => c.oidText(node.children[0]) !== p.OID.ess)
            .map((node) => node.raw),
          changed = c.set(...attributes, p.attribute(p.OID.ess, c.seq(c.seq(reference))));
        fields[3] = c.der(0xa0, c.parseDER(changed).value);
        fields[5] = c.octet(cryptoSign(null, changed, tsa.key.privateKey));
      }),
      { ...trust, ...imprint },
    );
  assert(verify(c.seq(hash, certHash)));
  assert(verify(c.seq(hash, certHash, c.seq(names(issuer), number))));
  for (const [code, references] of Object.entries({
    CMS_ESS_CERTIFICATE: [
      c.seq(),
      c.integer(1),
      c.octet(c.sha512(tsa.certificate)),
      c.seq(hash),
      c.seq(hash, c.seq(names(issuer), number)),
      c.seq(hash, c.octet(c.sha512(data))),
    ],
    CMS_ESS_ISSUER_SERIAL: [
      certHash,
      c.integer(1),
      c.seq(),
      c.seq(names(issuer)),
      c.seq(c.integer(1), number),
      c.seq(c.seq(), number),
      c.seq(names(Buffer.alloc(0)), number),
      c.seq(names(Buffer.alloc(0), issuer), number),
      c.seq(names(issuer, Buffer.alloc(0)), number),
      c.seq(names(c.seq()), number),
      c.seq(names(issuer), c.integer(BigInt(serial) + 1n)),
    ].map((value) => c.seq(hash, certHash, value)),
  }))
    for (const reference of references)
      assert.throws(() => verify(reference), { code }, reference.toString('hex').slice(-80));
});
