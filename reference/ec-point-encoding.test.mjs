import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { X509Certificate, generateKeyPairSync, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { encode } from './cose.mjs';
import { inspectIssuerSigned } from './mdoc.mjs';
import { directKeyImports } from '../tools/key-imports.mjs';

const { seq, oid, bit, parseDER } = c;

// Every entry runs in its own process and has to return both results: the first is for the key of the
// fixture, the second for the point at infinity.
const SPKI = 'INVALID/CERTIFICATE_SPKI',
  MALFORMED = 'INVALID/MALFORMED_EVIDENCE',
  entries = {
    'the document signer in CAdES': ['VALID/CADES_VALID', SPKI],
    // The key of a certificate that is not used is not read.
    'another certificate in CAdES': ['VALID/CADES_VALID', 'VALID/CADES_VALID'],
    'the timestamp authority in CAdES': ['VALID/CADES_VALID', SPKI],
    'the document signer in PAdES': ['VALID/PADES_VALID', SPKI],
    'the timestamp authority in PAdES': ['VALID/PADES_VALID', SPKI],
    'the inspection of an RFC 3161 token': ['VALID/CADES_VALID', SPKI],
    'an external timestamp token': ['VALID/', SPKI],
    'an external CMS signature': ['VALID/', SPKI],
    'a classical CMS signature': ['VALID/', SPKI],
    'an evidence record': ['VALID/', SPKI],
    'an evidence record for preservation': ['VALID/', SPKI],
    'the certificate of a CRL issuer': ['VALID/', SPKI],
    'the certificate of an OCSP issuer': ['VALID/', SPKI],
    'a PKCS #10 request': ['VALID/', 'INVALID/PUBLIC_KEY_ENCODING'],
    'the certificate of a CMP sender': ['VALID/', SPKI],
    // The chain is returned as it was received, without the tier of a key that cannot be read.
    'a certificate from an ACME server': ['VALID/TIER A', 'VALID/TIER undefined'],
    'the last certificate of x5c': ['VALID/', SPKI],
    'an intermediate certificate of x5c': ['VALID/', SPKI],
    'the last certificate of a key attestation path': ['VALID/', SPKI],
    'an intermediate certificate of a key attestation path': ['VALID/', SPKI],
    'an Android key attestation': ['VALID/', SPKI],
    'the attestation certificate of a WebAuthn registration': ['VALID/', SPKI],
    'the credential key of a WebAuthn registration': ['VALID/', MALFORMED],
    'the key in retained activation evidence': ['VALID/', 'INVALID/ACTIVATION_EVIDENCE_SHAPE'],
    'the issuer certificate in retained mdoc activation evidence': [
      'INDETERMINATE/ACTIVATION_QUALIFICATION_ISSUERS_MISSING',
      SPKI,
    ],
    'the key of an organization approver': [
      'VALID/ORG_EVIDENCE_VALID',
      'INVALID/PUBLIC_KEY_ENCODING',
    ],
    'the x5chain of an mdoc': ['VALID/', SPKI],
    'an mdoc certificate': ['VALID/', SPKI],
    'the certificate of an mdoc signing document': ['VALID/', 'INVALID/MDOC_CERTIFICATE'],
    'the certificate of an mdoc whose structure is read': ['VALID/', 'INVALID/MDOC_CERTIFICATE'],
    'the key of an mdoc issuer': ['VALID/', 'INVALID/MDOC_ISSUER_KEY'],
    'the key of an mdoc document signature': ['VALID/', 'INVALID/MDOC_DOCUMENT_KEY'],
    'the key of an mdoc document signature, passkey': ['VALID/', 'INVALID/MDOC_DOCUMENT_KEY'],
    'the key that is to sign an mdoc document': ['VALID/', 'INVALID/MDOC_DOCUMENT_KEY'],
    'the signing key in an mdoc credential': ['VALID/', 'INVALID/MDOC_DOCUMENT_KEY'],
    'a JWK': ['VALID/', MALFORMED],
    'a COSE key': ['VALID/', MALFORMED],
  };
const MDOC_SIGNING_VECTOR = new URL(
  '../spec/external/mdoc-signing/vectors/historical-v2-deferred-s2.json',
  import.meta.url,
).href;
const child = (...args) => {
  const { status, signal, stdout, stderr } = spawnSync(
    process.execPath,
    [fileURLToPath(new URL('./ec-point-entries-child.mjs', import.meta.url)), ...args],
    { encoding: 'utf8', env: { ...process.env, MDOC_SIGNING_VECTOR } },
  );
  assert.deepEqual({ status, signal }, { status: 0, signal: null }, stderr);
  return stdout.trimEnd().split('\n').map(JSON.parse);
};
// Everything that verifyCAdES reports. Each failure is a reason code and not the text of an error.
const IMPRINT = 'INVALID/CADES_SIGNATURE_TIMESTAMP_IMPRINT',
  INDEX = 'INVALID/CADES_ARCHIVE_INDEX_BINDING',
  DEADLINE = 'INDETERMINATE/CADES_PROTECTION_DEADLINE_MISSING',
  COVERAGE = 'INDETERMINATE/CADES_ARCHIVE_COVERAGE_MISSING',
  refused = (failures, linkage) => ({
    result: SPKI,
    failures: [SPKI, ...failures],
    ...(linkage !== undefined && { linkage }),
  }),
  inspections = {
    'the document signer, B': refused([]),
    // The signature over the changed certificate is another one than the timestamp names.
    'the document signer, T': refused([IMPRINT]),
    'the document signer, LTA': refused([IMPRINT, INDEX, COVERAGE]),
    'the document signer, with the same original': refused([SPKI], null),
    'the document signer, with another original': refused(
      ['INVALID/CADES_ORIGINAL_SIGNATURE_MISMATCH'],
      null,
    ),
    'the signature timestamp, T': refused([DEADLINE]),
    'the signature timestamp, LTA': refused([INDEX, DEADLINE, COVERAGE]),
    'the signature timestamp, with the original': refused([DEADLINE], 'MATCHED'),
    'the archive timestamp, LTA': refused([DEADLINE, COVERAGE]),
    'the archive timestamp, with the original': refused([DEADLINE, COVERAGE], 'MATCHED'),
    'a timestamp token that names its authority': [[], ['CERTIFICATE_SPKI']],
  };
// A root with the name of the issuer whose key cannot be read, before or after the root that issued
// the certificate, or alone. It never hides the other one. Alone, a key that native import reads and
// that verifies the signature gives the fault of the root, and any other one finds no root.
const [untrusted, untrustedX5C] = ['KEY_ATTESTATION_UNTRUSTED_ROOT', 'X5C_TRUST'],
  searches = {
    'the point at infinity': [untrusted, untrusted, untrustedX5C],
    'the hybrid form': ['CERTIFICATE_SPKI', 'KEY_ATTESTATION_STATUS', 'CERTIFICATE_SPKI'],
    'a point that is not on the curve': [untrusted, untrusted, 'MALFORMED_EVIDENCE'],
    'not DER': ['DER_NONMINIMAL', 'KEY_ATTESTATION_STATUS', 'DER_NONMINIMAL'],
    'not DER, with another key': [untrusted, untrusted, untrustedX5C],
  },
  everyForm = (found, alone) =>
    Object.fromEntries(
      Object.entries({ first: found, last: found, alone: `INVALID/${alone}` }).flatMap(
        ([place, result]) =>
          ['DER', 'X509Certificate', 'snapshotTrust'].map((form) => [`${place}, ${form}`, result]),
      ),
    );
test('EC point encoding: every entry of the child process has an expected result', () => {
  assert.deepEqual(child()[0], [
    Object.keys(entries),
    Object.keys(inspections),
    [...Object.keys(searches), 'the available checks'],
  ]);
});
for (const [name, expected] of Object.entries(inspections))
  test(`A key that cannot be read, the complete failures: ${name}`, () =>
    assert.deepEqual(child(name), [expected]));
for (const [kind, [root, revoked, x5c]] of Object.entries(searches))
  test(`A trust root that cannot be read hides no other root: ${kind}`, () =>
    assert.deepEqual(child(kind), [
      {
        verifiedChain: everyForm('VALID/', root),
        'verifiedChain, revoked': everyForm('INVALID/KEY_ATTESTATION_STATUS', revoked),
        attestationPathReason: everyForm('VALID/', root),
        'attestationPathReason, revoked': everyForm('INVALID/KEY_ATTESTATION_REVOKED', root),
        verifyX5C: everyForm('VALID/', x5c),
      },
    ]));
test('A trust root that cannot be read does not hide a fault of the issuer certificate', () => {
  const expected = [
    'UNSUPPORTED/MDOC_ISSUER_KEY_UNSUPPORTED',
    'INVALID/X5C_NO_REVOCATION_CONFLICT',
    'INVALID/MDOC_ISSUER_PIN',
    'INVALID/MDOC_ISSUER_PIN',
  ];
  assert.deepEqual(child('the available checks'), [
    Object.fromEntries(
      Object.keys(searches).flatMap((kind) =>
        ['first', 'last'].map((place) => [`${kind}, ${place}`, expected]),
      ),
    ),
  ]);
});
for (const [entry, expected] of Object.entries(entries))
  test(`EC point encoding: ${entry}`, () => assert.deepEqual(child(entry), expected));
// A signature that holds for the point at infinity. Native verification accepts it, so only the check
// of the key refuses these inputs.
for (const entry of [
  'a PKCS #10 request',
  'an external CMS signature',
  'the inspection of an RFC 3161 token',
  'the key in retained activation evidence',
  'the key of an mdoc document signature',
  'the key of an mdoc document signature, passkey',
])
  test(`EC point encoding: ${entry}, with its own signature`, () =>
    assert.deepEqual(child(entry, 'its own signature'), entries[entry]));
for (const curve of ['P-384', 'P-521', 'secp256k1'])
  test(`EC point encoding: the document signer in CAdES, ${curve}`, () =>
    assert.deepEqual(child('the document signer in CAdES', curve), ['VALID/CADES_VALID', SPKI]));

const curves = { 'P-256': 32, 'P-384': 48, 'P-521': 66, secp256k1: 32 },
  issuer = c.generate('ml-dsa-87');
/** A certificate with exactly these octets as its subjectPublicKeyInfo. */
function certificate(spki) {
  const { publicKey } = c.generate('ml-dsa-65'),
    issued = p.issueCertificate(
      { publicKey, issuer: p.name('Issuer'), subject: p.name('Subject'), serial: 7 },
      issuer.privateKey,
    ),
    [tbs] = parseDER(issued).children,
    fields = tbs.children.map((node) => node.raw);
  fields[6] = spki;
  const next = seq(...fields);
  return p.certificateFromTBS(next, 'ml-dsa-87', c.sign(next, issuer.privateKey));
}
const code = (run) => {
  try {
    run();
    return 'accepted';
  } catch (error) {
    return error.code;
  }
};
for (const [curve, octets] of Object.entries(curves))
  test(`EC point encoding: the form and the length of a point on ${curve}`, () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: curve }),
      [algorithm, key] = parseDER(c.spki(publicKey)).children,
      point = key.value.subarray(1),
      compressed = Buffer.concat([
        Buffer.from([2 + (point.at(-1) & 1)]),
        point.subarray(1, 1 + octets),
      ]),
      extra = Buffer.alloc(1),
      first = (octet, value) => Buffer.concat([Buffer.from([octet]), value.subarray(1)]),
      spki = (value) => seq(algorithm.raw, bit(value)),
      form = (value) => seq(algorithm.raw, value);
    assert.equal(point.length, 1 + 2 * octets);
    assert.equal(
      code(() => c.publicFromDER(form(c.der(3, Buffer.alloc(0))))),
      'PUBLIC_KEY_ENCODING',
    );
    const signature = sign('sha256', Buffer.from('message'), privateKey);
    for (const [name, value] of Object.entries({
      uncompressed: spki(point),
      compressed: spki(compressed),
    })) {
      const imported = c.publicFromDER(value);
      assert.equal(imported.equals(publicKey), true, name);
      assert.equal(
        imported.asymmetricKeyDetails.namedCurve,
        publicKey.asymmetricKeyDetails.namedCurve,
      );
      assert.equal(c.verify(Buffer.from('message'), signature, imported), true, name);
      assert.equal(p.nativeCertificate(certificate(value)).publicKey.equals(publicKey), true, name);
    }
    const infinity = Buffer.alloc(1);
    for (const [name, value] of Object.entries({
      'the point at infinity': spki(infinity),
      'no octets': spki(Buffer.alloc(0)),
      'the point at infinity in a constructed BIT STRING': form(c.der(0x23, bit(infinity))),
      'the point at infinity after its unused bits are cleared': form(
        c.der(3, Buffer.from([3, 4])),
      ),
      'an uncompressed point with one unused bit': form(
        c.der(3, Buffer.concat([Buffer.from([1]), point])),
      ),
      'a compressed point with one unused bit': form(
        c.der(3, Buffer.concat([Buffer.from([1]), compressed])),
      ),
      'first octet 00': spki(first(0, point)),
      'first octet 01': spki(first(1, point)),
      'first octet 02 with two coordinates': spki(first(2, point)),
      'first octet 03 with two coordinates': spki(first(3, point)),
      'first octet 04 with one coordinate': spki(first(4, compressed)),
      'first octet 05': spki(first(5, point)),
      'the hybrid form': spki(first(6 + (point.at(-1) & 1), point)),
      'the first octet only': spki(Buffer.from([4])),
      'an uncompressed point without its last octet': spki(point.subarray(0, -1)),
      'an uncompressed point and one octet': spki(Buffer.concat([point, extra])),
      'a compressed point without its last octet': spki(compressed.subarray(0, -1)),
      'a compressed point and one octet': spki(Buffer.concat([compressed, extra])),
    })) {
      assert.equal(
        code(() => c.publicFromDER(value)),
        'PUBLIC_KEY_ENCODING',
        name,
      );
      const raw = certificate(value);
      assert.equal(
        code(() => p.nativeCertificate(raw).publicKey),
        'CERTIFICATE_SPKI',
        name,
      );
      assert.equal(
        code(() => p.parseCertificate(raw)),
        'CERTIFICATE_SPKI',
        name,
      );
    }
  });

test('EC point encoding: another curve keeps its import, and no curve has the point at infinity', () => {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'brainpoolP256r1' }),
    [algorithm] = parseDER(c.spki(publicKey)).children;
  assert.equal(c.publicFromDER(c.spki(publicKey)).equals(publicKey), true);
  assert.equal(
    code(() => c.publicFromDER(seq(algorithm.raw, bit(Buffer.alloc(1))))),
    'PUBLIC_KEY_ENCODING',
  );
  for (const type of ['ed25519', 'x25519', 'ml-dsa-65', 'ml-kem-768']) {
    const other = generateKeyPairSync(type).publicKey;
    assert.equal(c.publicFromDER(c.spki(other)).equals(other), true, type);
  }
});

test('EC point encoding: a certificate without a version keeps its key', () => {
  const { publicKey } = c.generate('ml-dsa-65'),
    issued = p.issueCertificate(
      { publicKey, issuer: p.name('Issuer'), subject: p.name('Subject'), serial: 7 },
      issuer.privateKey,
    ),
    fields = parseDER(issued).children[0].children.map((node) => node.raw),
    version1 = (spki) => {
      const next = seq(...fields.slice(1, 6), spki);
      return p.certificateFromTBS(next, 'ml-dsa-87', c.sign(next, issuer.privateKey));
    },
    curve = seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7'));
  assert.equal(p.nativeCertificate(version1(fields[6])).publicKey.equals(publicKey), true);
  assert.equal(
    code(() => p.nativeCertificate(version1(seq(curve, bit(Buffer.alloc(1))))).publicKey),
    'CERTIFICATE_SPKI',
  );
});

test('EC point encoding: a certificate that is not DER does not pass on its key', () => {
  const { publicKey } = c.generate('ml-dsa-65'),
    issued = p.issueCertificate(
      { publicKey, issuer: p.name('Issuer'), subject: p.name('Subject'), serial: 7 },
      issuer.privateKey,
    ),
    fields = parseDER(issued).children[0].children.map((node) => node.raw),
    curve = seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7'));
  fields[6] = seq(curve, bit(Buffer.alloc(1)));
  // The length of the subject has one octet more than DER permits, which native parsing accepts.
  fields[5] = Buffer.concat([Buffer.from([0x30, 0x81]), fields[5].subarray(1)]);
  const next = seq(...fields),
    certificate = p.certificateFromTBS(next, 'ml-dsa-87', c.sign(next, issuer.privateKey));
  assert.equal(new X509Certificate(certificate).raw.equals(certificate), true);
  assert.throws(() => p.nativeCertificate(certificate).publicKey);
  assert.equal(
    code(() => inspectIssuerSigned(encode(new Map()), { issuerKey: publicKey, certificate })),
    'MDOC_CERTIFICATE',
  );
});

test('Public key imports outside the shared functions are reported', () => {
  const faults = (source, path = 'module.mjs') =>
    directKeyImports([[path, source]]).filter((fault) => !fault.endsWith('is listed and not used'));
  for (const source of [
    'new X509Certificate(raw).publicKey',
    'new crypto.X509Certificate(raw)',
    'createPublicKey(raw)',
    "crypto.createPublicKey({ key: Buffer.from(raw), format: 'der', type: 'spki' })",
    "createPublicKey({\n  key: read(raw),\n  format: 'jwk',\n})",
    'class Other extends X509Certificate {}',
    'const load = createPublicKey;',
    'const Native = X509Certificate;',
    'publicForComparison(raw)',
    'const load = publicForComparison;',
    'certificateFromDER(raw).uncheckedKey',
    'const { uncheckedKey } = certificate;',
    "import { publicForComparison as load } from './core.mjs';",
    "import { createPublicKey as load } from 'node:crypto';",
    "import { X509Certificate as Native } from 'node:crypto';",
    "import {\n  sign,\n  createPublicKey as load,\n} from 'node:crypto';",
    "import { publicFromDER } from './core.mjs';\nimport { createPublicKey as load } from 'node:crypto';",
  ])
    assert.equal(faults(source).length, 1, source);
  for (const source of [
    'publicFromDER(raw)',
    'certificateFromDER(raw).publicKey',
    "import { X509Certificate, createPublicKey } from 'node:crypto';",
    "import { publicFromDER, publicForComparison } from './core.mjs';",
    'value instanceof X509Certificate',
    "import { createHash as hash, X509Certificate } from 'node:crypto';",
  ])
    assert.deepEqual(faults(source), [], source);
  assert.equal(faults('createPublicKey(this.privateKey)', 'issuance.mjs').length, 0);
  assert.equal(faults('createPublicKey(this.privateKey)', 'other.mjs').length, 1);
  assert.equal(faults('certificateFromDER(root.raw).uncheckedKey', 'pki.mjs').length, 0);
  assert.equal(faults('certificateFromDER(leaf.raw).uncheckedKey', 'pki.mjs').length, 1);
  assert.deepEqual(faults('createPublicKey(raw)', 'module.test.mjs'), []);
  assert(
    directKeyImports([]).includes(
      'landmark.mjs: createPublicKey(this.caKey) is listed and not used',
    ),
  );
});
