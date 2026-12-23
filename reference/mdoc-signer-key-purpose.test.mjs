import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { b64u, der, generate, integer, octet, oid, seq, spki } from './core.mjs';
import { publicJWK, signJWS } from './jose.mjs';
import { extension, name, parseCertificate } from './pki.mjs';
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
}) {
  const algorithm = seq(oid('2.16.840.1.101.3.4.3.18'));
  const constraints = ca
    ? seq(der(1, Buffer.from([255])), ...(pathLen === undefined ? [] : [integer(pathLen)]))
    : seq();
  const tbs = seq(
    der(0xa0, integer(2)),
    integer(serial),
    algorithm,
    issuer ? parseCertificate(issuer).subject : name(label),
    seq(utcTime(at - 100), utcTime(at + 10000)),
    name(label),
    spki(key.publicKey),
    der(
      0xa3,
      seq(
        extension('2.5.29.19', constraints, true),
        extension('2.5.29.15', der(3, Buffer.from(ca ? [1, 0x06] : [7, 0x80])), true),
        ...(purposes
          ? [extension('2.5.29.37', seq(...purposes.map((purpose) => oid(purpose))), critical)]
          : []),
        ...extra,
      ),
    ),
  );
  const signature = sign(null, tbs, issuerKey.privateKey);
  return seq(tbs, algorithm, der(3, Buffer.concat([Buffer.from([0]), signature])));
}

// One complete v3 document, holder proof and status token under a fresh ML-DSA-65 path.
function evaluate({ leaf = {}, intermediates = [], changes = () => ({}) } = {}) {
  const rootKey = generate('ml-dsa-65');
  const root = certificate({
    label: 'Synthetic root',
    serial: 1,
    key: rootKey,
    issuerKey: rootKey,
    ca: true,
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
  const signerCertificate = certificate({
    label: 'Synthetic document signer',
    serial: 2,
    key: signer,
    issuer,
    issuerKey,
    purposes: [DOCUMENT_SIGNING],
    ...leaf,
  });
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
    certificate: signerCertificate,
    privateKey: signer.privateKey,
    signed: at - 10,
    validFrom: at - 10,
    validUntil: at + 3600,
  });
  if (path.length) {
    const value = decode(credential);
    value.get('issuerAuth')[1].set(33, [signerCertificate, ...path]);
    credential = encode(value);
  }
  const document = Buffer.from('Synthetic document\n');
  const prepared = prepareDocumentSignature(document, {
    credential,
    publicKey: documentKey.publicKey,
  });
  const proof = prepareHolderAuthentication(sessionTranscript, {
    holderPublicKey: holder.publicKey,
    profileID: BASE_PROFILE,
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
        status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(16))) },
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
