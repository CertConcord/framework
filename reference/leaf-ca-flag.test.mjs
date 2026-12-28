import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { attestationPathReason, verifiedChain } from './key-attestation.mjs';
import { verifyX5C } from './openid.mjs';
import { verifyExternalTimestampToken } from './timestamp.mjs';
import {
  rewriteSigner,
  rfc5035Token,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';

// Last certificates with every form of basicConstraints, alone and beside one extension whose value
// is malformed. Node.js reports `ca` false for a CA certificate with such an extension.
const hex = (value) => Buffer.from(value, 'hex'),
  at = c.now() - 5,
  tsa = selectedTimestampAuthority({ at }),
  issuer = p.name('Synthetic PQ subset TSA root'),
  root = p.issueCertificate(
    {
      publicKey: tsa.root.publicKey,
      serial: 1,
      issuer,
      subject: issuer,
      ca: true,
      notBefore: at - 700,
      notAfter: at + 7200,
    },
    tsa.root.privateKey,
  ),
  signer = p.issueCertificate(
    {
      publicKey: c.generate('ml-dsa-65').publicKey,
      serial: 5,
      issuer,
      subject: p.name('Leaf'),
      profileID: 'CERTCONCORD-TSA-v1',
      notBefore: at - 600,
      notAfter: at + 3600,
    },
    tsa.root.privateKey,
  ),
  imprint = c.sha512(Buffer.from('imprint'));

const [ACCEPTED, X5C, TRAILING, TSA] = [
  'ACCEPTED',
  'X5C_KEY_USAGE',
  'DER_TRAILING',
  'TSA_TRUST_OR_EKU',
];
// The value of basicConstraints, and the results of verifyX5C and of the external timestamp check.
const forms = {
  'no basicConstraints': [undefined, 'X5C_CONSTRAINTS_REQUIRED', ACCEPTED],
  'an empty SEQUENCE': ['3000', ACCEPTED, ACCEPTED],
  'an explicit FALSE': ['3003010100', ACCEPTED, ACCEPTED],
  'a path length without cA': ['3003020100', ACCEPTED, ACCEPTED],
  'cA TRUE': ['30030101ff', X5C, TSA],
  'cA TRUE as another octet than FF': ['3003010101', X5C, TSA],
  'cA TRUE with a path length': ['30060101ff020100', X5C, TSA],
  'cA with two octets': ['300401020000', X5C, TSA],
  'cA without an octet': ['30020100', X5C, TSA],
  'cA of another type': ['30030401ff', X5C, TSA],
  'cA twice': ['3006010100010100', X5C, TSA],
  'the path length before cA': ['30060201000101ff', X5C, TSA],
  'another type than SEQUENCE': ['0500', X5C, TSA],
  'octets after the value': ['300004', TRAILING, TSA],
};
const malformed = {
  'no other extension': undefined,
  subjectKeyIdentifier: '2.5.29.14',
  authorityKeyIdentifier: '2.5.29.35',
  subjectAltName: '2.5.29.17',
  crlDistributionPoints: '2.5.29.31',
  extKeyUsage: '2.5.29.37',
  proxyCertInfo: '1.3.6.1.5.5.7.1.14',
  nsCertType: '2.16.840.1.113730.1.1',
  ipAddrBlocks: '1.3.6.1.5.5.7.1.7',
  autonomousSysNum: '1.3.6.1.5.5.7.1.8',
  nameConstraints: '2.5.29.30',
};
// digitalSignature, nonRepudiation and keyCertSign
const SIGNS_CERTIFICATES = '030202c4';
function leaf(base, value, id, timestamping = false, keyUsage = SIGNS_CERTIFICATES) {
  const fields = c.parseDER(p.parseCertificate(base).tbs).children.map((node) => node.raw),
    usage = p.extension('2.5.29.37', c.seq(c.oid('1.3.6.1.5.5.7.3.8')), true),
    list = keyUsage === null ? [] : [p.extension('2.5.29.15', hex(keyUsage), true)];
  if (value !== undefined) list.unshift(p.extension('2.5.29.19', hex(value), true));
  if (timestamping && id !== '2.5.29.37') list.push(usage);
  if (id) list.push(p.extension(id, hex('0500'), timestamping && id === '2.5.29.37'));
  const tbs = c.seq(...fields.slice(0, 7), c.der(0xa3, c.seq(...list)));
  return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, tsa.root.privateKey));
}
const outcome = (run) => {
  try {
    run();
    return ACCEPTED;
  } catch (error) {
    return error.code ?? error.message;
  }
};
function timestamp(certificate) {
  const { issuer: name, serial } = p.parseCertificate(certificate),
    token = rewriteSigner(
      tsa.issue(imprint),
      (fields) => {
        fields[1] = c.seq(name, c.integer(serial));
      },
      { certificates: [certificate] },
    );
  verifyExternalTimestampToken(
    rfc5035Token(token, certificate, (value) => c.sign(value, tsa.key.privateKey)),
    {
      imprint,
      policy: tsa.policy,
      certificate,
      issuerKey: tsa.root.publicKey,
      trustedIssuerName: issuer,
      at: at + 5,
    },
  );
}

for (const [form, [value, x5c, external]] of Object.entries(forms))
  test(`the last certificate of a path with ${form} in basicConstraints`, () => {
    for (const [other, id] of Object.entries(malformed)) {
      const signing = leaf(signer, value, id);
      assert.equal(
        outcome(() =>
          verifyX5C({ x5c: [signing.toString('base64')] }, [new X509Certificate(root)], { at }),
        ),
        x5c,
        `x5c, ${other}`,
      );
      // An unreadable extended key usage is refused by itself.
      assert.equal(
        outcome(() => timestamp(leaf(tsa.certificate, value, id, true))),
        id === '2.5.29.37' ? TSA : external,
        `timestamp, ${other}`,
      );
    }
  });

const trust = {
    roots: [root],
    status: () => ({
      status: 'GOOD',
      checkedAt: at,
      nextUpdate: at + 60,
      evidenceHash: Buffer.alloc(64),
    }),
  },
  path = (value, usage, id) => [leaf(signer, value, id, false, usage), root];
// Every entry that takes a last certificate.
const entries = {
  verifyX5C: (...form) =>
    verifyX5C({ x5c: [path(...form)[0].toString('base64')] }, [new X509Certificate(root)], { at }),
  'an external RFC 3161 token': (value, usage, id) =>
    timestamp(leaf(tsa.certificate, value, id, true, usage)),
  'a key attestation': (...form) => verifiedChain(path(...form), trust, at),
  'a WebAuthn attestation': (...form) =>
    assert.equal(attestationPathReason(path(...form), trust, at), null),
};
const [KEY_USAGE, LEAF, CHAIN] = ['KEY_USAGE', 'LEAF_USAGE', 'CHAIN_SIGNATURE'].map(
  (code) => 'KEY_ATTESTATION_' + code,
);
const MISSING = 'X5C_CONSTRAINTS_REQUIRED',
  TSA_USAGE = 'TSA_KEY_USAGE';
// basicConstraints, keyUsage, and the result of each entry in the order above. In the key
// attestations Node.js refuses the signature check beside the malformed extension, so the last
// column has their result there when it is another one.
const usages = [
  ['30030101ff', null, [MISSING, TSA_USAGE, KEY_USAGE, LEAF]],
  ['30030101ff', SIGNS_CERTIFICATES, [X5C, TSA, LEAF, LEAF]],
  ['30030101ff', '03020780', [ACCEPTED, ACCEPTED, ACCEPTED, ACCEPTED], CHAIN],
  [
    '3003010101',
    '03020780',
    [ACCEPTED, ACCEPTED, 'KEY_ATTESTATION_CA_CONSTRAINTS', 'KEY_ATTESTATION_CA_CONSTRAINTS'],
  ],
  // Eight unused bits.
  ['30030101ff', '03020884', [X5C, TSA_USAGE, KEY_USAGE, KEY_USAGE]],
  ['3000', '03020880', [X5C, TSA_USAGE, KEY_USAGE, KEY_USAGE]],
  ['3000', null, [MISSING, TSA_USAGE, KEY_USAGE, ACCEPTED], CHAIN],
  ['3000', '03020780', [ACCEPTED, ACCEPTED, ACCEPTED, ACCEPTED], CHAIN],
];
for (const [value, usage, results, besideMalformed] of usages)
  test(`a last certificate with basicConstraints ${value} and keyUsage ${usage ?? 'absent'}`, () => {
    for (const [i, [entry, run]] of Object.entries(entries).entries())
      for (const id of [undefined, malformed.nsCertType]) {
        const accepted = results[i] === ACCEPTED;
        assert.equal(
          outcome(() => run(value, usage, id)),
          id && i > 1 && accepted ? besideMalformed : results[i],
          `${entry}, ${id ?? 'no other extension'}`,
        );
      }
  });

test('the two extensions decide whether a certificate can be the last one of a path', () => {
  const set = (basic, usage) =>
    new Map(
      [
        ['2.5.29.19', basic],
        ['2.5.29.15', usage],
      ].flatMap(([id, value]) => (value ? [[id, { value: hex(value) }]] : [])),
    );
  for (const [basic, usage, expected] of [
    [undefined, undefined, true],
    [undefined, SIGNS_CERTIFICATES, true],
    ['30030101ff', undefined, false],
    ['30030101ff', SIGNS_CERTIFICATES, false],
    ['30030101ff', '03020780', true],
    ['30060101ff020100', '03020780', true],
    // cA of two octets or none, and a value of another type: not readable, whatever keyUsage says.
    ['3004010200ff', '03020780', false],
    ['30020100', '03020780', false],
    ['0500', '03020780', false],
    ['3100', '03020780', false],
    ['3003010100', '0500', false],
    ['3003010100', '04020780', false],
    ['3003010100', '0301', false],
    [undefined, '030100', false],
    [undefined, '03020880', false],
  ])
    assert.equal(p.isEndEntity(set(basic, usage)), expected, `${basic} ${usage}`);
});
