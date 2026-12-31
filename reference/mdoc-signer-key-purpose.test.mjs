import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { b64u, der, generate, integer, octet, oid, parseDER, seq, spki } from './core.mjs';
import { publicJWK, signJWS } from './jose.mjs';
import { extension, name } from './pki.mjs';
import {
  BASE_PROFILE,
  SIGNING_NAMESPACE,
  issueIssuerSigned,
  prepareDocumentSignature,
} from './vendor/mdoc-signing/base.mjs';
import { decode, encode } from './vendor/mdoc-signing/cbor.mjs';
import { prepareHolderAuthentication } from './vendor/mdoc-signing/holder-auth.mjs';

const DOCUMENT_SIGNING = '1.0.18013.5.1.2';
const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const UNKNOWN = '1.3.6.1.4.1.99999.1.1';
const at = 1796233110;
const statusURI = 'https://example.invalid/status/1';
const sessionTranscript = Buffer.from(
  JSON.parse(
    readFileSync(
      new URL('../spec/external/mdoc-signing/vectors/holder-auth.json', import.meta.url),
    ),
  ).base.sessionTranscript,
  'hex',
);

const utcTime = (seconds) =>
  der(
    0x17,
    Buffer.from(new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'),
  );
const subjects = new WeakMap();
// Encoded here because issueCertificate refuses a leaf without its profile's key purpose.
function certificate({
  label,
  serial,
  key,
  issuer,
  issuerKey,
  ca = false,
  pathLen,
  purposes,
  critical = true,
  extra = [],
  usage = ca ? [1, 0x06] : [7, 0x80],
  subject = name(label),
  parameters = [],
  encode: encodeField = (field) => field,
}) {
  const algorithm = seq(oid('2.16.840.1.101.3.4.3.18'), ...parameters);
  const constraints = ca
    ? seq(der(1, Buffer.from([255])), ...(pathLen === undefined ? [] : [integer(pathLen)]))
    : seq();
  const tbs = seq(
    der(0xa0, integer(2)),
    integer(serial),
    algorithm,
    subjects.get(issuer) ?? name(label),
    seq(utcTime(at - 100), utcTime(at + 10000)),
    subject,
    spki(key.publicKey),
    encodeField(
      der(
        0xa3,
        seq(
          extension('2.5.29.19', constraints, true),
          extension('2.5.29.15', der(3, Buffer.from(usage)), true),
          ...(purposes
            ? [extension('2.5.29.37', seq(...purposes.map((purpose) => oid(purpose))), critical)]
            : []),
          ...extra,
        ),
      ),
    ),
  );
  const signature = sign(null, tbs, issuerKey.privateKey);
  const raw = seq(tbs, algorithm, der(3, Buffer.concat([Buffer.from([0]), signature])));
  subjects.set(raw, subject);
  return raw;
}

// One complete v3 document, holder proof and status token under a fresh ML-DSA-65 path.
function evaluate({
  leaf = {},
  intermediates = [],
  anchor = {},
  revoked = false,
  checked = false,
  changes = () => ({}),
} = {}) {
  const rootKey = generate('ml-dsa-65');
  const root = certificate({
    label: 'Synthetic root',
    serial: 1,
    key: rootKey,
    issuerKey: rootKey,
    ca: true,
    ...anchor,
  });
  let issuer = root;
  let issuerKey = rootKey;
  const path = [];
  intermediates.forEach((options, index) => {
    const key = generate('ml-dsa-65');
    issuer = certificate({
      label: `Synthetic intermediate ${index}`,
      serial: 10 + index,
      key,
      issuer,
      issuerKey,
      ca: true,
      ...options,
    });
    issuerKey = key;
    path.unshift(issuer);
  });
  const signer = generate('ml-dsa-65');
  const signerFields = {
    label: 'Synthetic document signer',
    serial: 2,
    key: signer,
    issuer,
    issuerKey,
    purposes: [DOCUMENT_SIGNING],
    ...leaf,
  };
  const signerCertificate = certificate(signerFields);
  const holder = generate('ml-dsa-65');
  const documentKey = generate('ml-dsa-65');
  const signingKey = spki(documentKey.publicKey);
  let credential = issueIssuerSigned({
    namespaces: {
      [SIGNING_NAMESPACE]: {
        subject_id: Buffer.alloc(32, 3),
        credential_id: Buffer.alloc(32, 4),
        issuer: 'https://example.invalid/',
        signing_key: signingKey,
        signing_key_id: createHash('sha512').update(signingKey).digest(),
        document_key_mode: 'INDEPENDENT_PQ',
        allowed_purposes: ['DOCUMENT_SIGN'],
        profile_id: BASE_PROFILE,
        status: { status_list: { uri: statusURI, idx: 0 } },
      },
    },
    holderJWK: publicJWK(holder.publicKey),
    // The component does not issue under a certificate that is not DER.
    certificate: leaf.encode
      ? certificate({ ...signerFields, encode: undefined })
      : signerCertificate,
    privateKey: signer.privateKey,
    signed: at - 10,
    validFrom: at - 10,
    validUntil: at + 3600,
  });
  if (leaf.encode) {
    const value = decode(credential);
    const [headers, chain, payload] = value.get('issuerAuth');
    const hash = createHash('sha256').update(signerCertificate).digest();
    const bound = encode(decode(headers).set(34, [-16, hash]));
    const tbs = encode(['Signature1', bound, Buffer.alloc(0), payload]);
    value.set('issuerAuth', [
      bound,
      chain.set(33, signerCertificate),
      payload,
      sign(null, tbs, signer.privateKey),
    ]);
    credential = encode(value);
  }
  if (path.length) {
    const value = decode(credential);
    value.get('issuerAuth')[1].set(33, [signerCertificate, ...path]);
    credential = encode(value);
  }
  const document = Buffer.from('Synthetic document\n');
  const prepared = prepareDocumentSignature(document, {
    credential,
    publicKey: documentKey.publicKey,
    // The complete entry below judges the certificate; some of these are wrong on purpose.
    credentialCheck: checked
      ? {
          profileID: BASE_PROFILE,
          certificate: signerCertificate,
          issuerKey: signer.publicKey,
          trustAnchorCertificate: root,
          at,
        }
      : 'NOT_CHECKED',
  });
  const proof = prepareHolderAuthentication(sessionTranscript, {
    holderPublicKey: holder.publicKey,
    profileID: BASE_PROFILE,
    credentialCheck: 'NOT_CHECKED',
  });
  const input = {
    document,
    signature: prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)),
    credential,
    deviceSigned: proof.finish(sign(null, proof.tbs, holder.privateKey)),
    sessionTranscript,
    certificate: signerCertificate,
    trustAnchorCertificate: root,
    stateTime: at,
    knowledgeTime: at,
    statusURI,
    statusEvidence: signJWS(
      {
        iss: statusURI,
        sub: statusURI,
        iat: at - 5,
        exp: at + 295,
        ttl: 300,
        status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(16, revoked ? 1 : 0))) },
      },
      signer.privateKey,
      { typ: 'statuslist+jwt' },
    ),
    // An issuer policy that pins the anchor only.
    authorizeIssuer: (context) => ({
      overall: context.trustAnchorCertificate.equals(root) ? 'VALID' : 'INVALID',
    }),
  };
  const { overall, reason } = evaluateMdocSigningDocument({ ...input, ...changes(input) });
  return reason === undefined ? { overall } : { overall, reason };
}

const unknown = [extension(UNKNOWN, octet(Buffer.from([5, 0])))];
for (const [label, options] of [
  ['a direct path', {}],
  ['a leaf with an unrecognized noncritical extension', { leaf: { extra: unknown } }],
  ['one intermediate', { intermediates: [{}] }],
  [
    'an intermediate with an unrecognized noncritical extension',
    { intermediates: [{ extra: unknown }] },
  ],
  ['two intermediates without a path length', { intermediates: [{}, {}] }],
  ['two intermediates within the path length', { intermediates: [{ pathLen: 1 }, { pathLen: 0 }] }],
  ['a noncritical document-signing purpose', { leaf: { critical: false } }],
  [
    'the document-signing purpose beside another',
    { leaf: { purposes: [SERVER_AUTH, DOCUMENT_SIGNING] } },
  ],
])
  test('the v3 document entry accepts ' + label, () => {
    assert.deepEqual(evaluate(options), { overall: 'VALID' });
  });

const refused = { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_EKU' };
for (const [label, leaf] of [
  ['without an extended key usage', { purposes: undefined }],
  ['whose only critical purpose is server authentication', { purposes: [SERVER_AUTH] }],
  [
    'whose only noncritical purpose is server authentication',
    { purposes: [SERVER_AUTH], critical: false },
  ],
  ['that asserts only anyExtendedKeyUsage', { purposes: ['2.5.29.37.0'] }],
])
  test('the v3 document entry refuses a signer certificate ' + label, () => {
    assert.deepEqual(evaluate({ leaf }), refused);
    assert.deepEqual(evaluate({ leaf, intermediates: [{}] }), refused);
  });

test('a component result is reported before the signer key purpose', () => {
  const leaf = { purposes: undefined };
  const results = [
    () => ({ document: Buffer.from('Another document\n') }),
    () => ({ trustAnchorCertificate: undefined }),
    () => ({ authorizeIssuer: () => ({ overall: 'INVALID' }) }),
  ].map((changes) => evaluate({ leaf, changes }));
  assert.deepEqual(results, [
    { overall: 'INVALID', reason: 'MDOC_DOCUMENT_SIGNATURE' },
    { overall: 'INDETERMINATE', reason: 'MDOC_PQC_TRUST_ANCHOR_MISSING' },
    { overall: 'INVALID', reason: 'MDOC_ISSUER_AUTHORIZATION' },
  ]);
});

// The tag [3] of the extensions in its long form is not DER. OpenSSL reads it, but a reader that
// looks for the short form would find a certificate without extensions.
const notDER = { overall: 'INVALID', reason: 'DER_HIGH_TAG' };
const longTag = (field) => Buffer.concat([Buffer.from([0xbf, 0x03]), field.subarray(1)]);
for (const [label, leaf, expected] of [
  ['ordinary extensions', {}, { overall: 'VALID' }],
  [
    'a key usage without digitalSignature',
    { usage: [1, 0x02] },
    { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' },
  ],
  [
    'an unrecognized critical extension',
    { extra: [extension(UNKNOWN, octet(Buffer.from([5, 0])), true)] },
    { overall: 'UNSUPPORTED', reason: 'MDOC_CERTIFICATE_CRITICAL_EXTENSION_UNSUPPORTED' },
  ],
])
  test('the v3 document entry refuses a signer certificate that is not DER, with ' + label, () => {
    assert.deepEqual(evaluate({ leaf }), expected);
    // The code is the one of this entry, so the test needs its check whatever the component does.
    assert.deepEqual(evaluate({ leaf: { ...leaf, encode: longTag } }), notDER);
  });

test('the v3 document entry refuses an intermediate certificate that is not DER', () => {
  assert.deepEqual(evaluate({ intermediates: [{}] }), { overall: 'VALID' });
  assert.deepEqual(evaluate({ intermediates: [{ encode: longTag }] }), notDER);
});

// The certificate rules of the mdoc component, at this entry.
const constraints = {
  nameConstraints: extension(
    '2.5.29.30',
    seq(der(0xa0, seq(der(0x82, Buffer.from('example.test'))))),
  ),
  policyConstraints: extension('2.5.29.36', seq(der(0x80, Buffer.from([0])))),
  inhibitAnyPolicy: extension('2.5.29.54', integer(0)),
};
const constrained = {
  overall: 'UNSUPPORTED',
  reason: 'MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED',
};
for (const [label, constraint] of Object.entries(constraints))
  test(`the v3 document entry reports ${label} that is not critical`, () => {
    const options = { intermediates: [{ extra: [constraint] }] };
    assert.deepEqual(evaluate(options), constrained);
    assert.deepEqual(evaluate({ leaf: { extra: [constraint] } }), {
      ...(label === 'policyConstraints' ? constrained : { overall: 'VALID' }),
    });
    // The trust anchor is not part of the path.
    assert.deepEqual(evaluate({ anchor: { extra: [constraint] } }), { overall: 'VALID' });
    // A proven fault keeps its result.
    assert.deepEqual(evaluate({ ...options, revoked: true }), {
      overall: 'INVALID',
      reason: 'MDOC_STATUS_REVOKED',
    });
  });

const noRevAvail = extension('2.5.29.56', Buffer.from([5, 0])),
  distributionPoint = extension(
    '2.5.29.31',
    seq(seq(der(0xa0, der(0xa0, der(0x86, Buffer.from('http://crl.example/a.crl')))))),
  );
for (const [label, ...intermediates] of [
  ['noRevAvail in a CA certificate', { extra: [noRevAvail] }],
  ['a subject key identifier that is empty', { extra: [extension('2.5.29.14', Buffer.alloc(0))] }],
  ['CRL distribution points without an entry', { extra: [extension('2.5.29.31', seq())] }],
  ['parameters in the signature algorithm', { parameters: [der(5, Buffer.alloc(0))] }],
  ['an empty subject', { subject: seq() }, {}],
])
  test('the v3 document entry refuses an intermediate certificate with ' + label, () => {
    assert.deepEqual(evaluate({ intermediates }), {
      overall: 'INVALID',
      reason: 'MDOC_PQC_TRUST_PATH',
    });
  });

const refusedPath = { overall: 'INVALID', reason: 'MDOC_PQC_TRUST_PATH' },
  malformed = (id) => extension(id, der(5, Buffer.alloc(0)));
// A signer certificate that already has the fault cannot be issued under, so it is added later.
const added = (extra) => (field) =>
  der(0xa3, seq(...parseDER(field).children[0].children.map((entry) => entry.raw), extra));
for (const [label, id] of [
  ['subject key identifier', '2.5.29.14'],
  ['authority key identifier', '2.5.29.35'],
  ['subject alternative name', '2.5.29.17'],
  ['name constraint', '2.5.29.30'],
  ['CRL distribution point', '2.5.29.31'],
])
  test(`the v3 document entry refuses a signer certificate with a malformed ${label}`, () => {
    for (const revoked of [false, true])
      assert.deepEqual(evaluate({ leaf: { encode: added(malformed(id)) }, revoked }), refusedPath);
  });

test('the v3 document entry accepts noRevAvail that nothing contradicts', () => {
  assert.deepEqual(evaluate({ leaf: { extra: [noRevAvail] } }), { overall: 'VALID' });
  assert.deepEqual(evaluate({ leaf: { extra: [distributionPoint] } }), { overall: 'VALID' });
  for (const revoked of [false, true])
    assert.deepEqual(
      evaluate({ leaf: { extra: [noRevAvail], encode: added(distributionPoint) }, revoked }),
      refusedPath,
    );
  assert.throws(() => evaluate({ leaf: { extra: [noRevAvail, distributionPoint] } }), {
    code: 'MDOC_CERTIFICATE_ENCODING',
    overall: 'INVALID',
  });
});

test('the v3 document entry reads the authority information access beside noRevAvail', () => {
  const issuers = oid('1.3.6.1.5.5.7.48.2'),
    location = Buffer.from('http://example.invalid/');
  const access = (method, tag) =>
    extension('1.3.6.1.5.5.7.1.1', seq(seq(method, der(tag, location))));
  const leaf = (entry) => ({ extra: [noRevAvail], encode: added(entry) });
  assert.deepEqual(evaluate({ leaf: leaf(access(issuers, 0x86)) }), { overall: 'VALID' });
  for (const entry of [
    access(issuers, 0x89),
    access(issuers, 4),
    access(der(6, Buffer.alloc(0)), 0x86),
    access(der(6, Buffer.from([0x80, 1])), 0x86),
  ])
    for (const more of [{}, { revoked: true }])
      assert.deepEqual(evaluate({ leaf: leaf(entry), ...more }), refusedPath);
  // A check of the credential before the signature has the same rule.
  const { reason: code, overall } = refusedPath;
  assert.deepEqual(evaluate({ leaf: leaf(access(issuers, 0x86)), checked: true }), {
    overall: 'VALID',
  });
  assert.throws(() => evaluate({ leaf: leaf(access(issuers, 4)), checked: true }), {
    code,
    overall,
  });
});

test('the v3 document entry refuses an Extensions field without an entry', () => {
  const empty = () => der(0xa3, seq());
  for (const options of [
    { leaf: { encode: empty } },
    { leaf: { encode: empty }, revoked: true },
    { anchor: { encode: empty } },
    { intermediates: [{ encode: empty }] },
  ])
    assert.deepEqual(evaluate(options), refusedPath);
  const { reason: code, overall } = refusedPath;
  assert.throws(() => evaluate({ leaf: { encode: empty }, checked: true }), { code, overall });
  // The issuer policy is not asked about such a path.
  const authorizeIssuer = () => assert.fail('issuer policy');
  assert.deepEqual(
    evaluate({ leaf: { encode: empty }, changes: () => ({ authorizeIssuer }) }),
    refusedPath,
  );
});
