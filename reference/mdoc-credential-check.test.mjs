import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, sign } from 'node:crypto';
import * as c from './core.mjs';
import { publicJWK } from './jose.mjs';
import { prepareMdocDocument, verifyMdocDocument } from './signer-mdoc.mjs';
import { MDOC_SIGNING_V3_PROFILE } from './mdoc-signing-pq.mjs';
import { SIGNING_NAMESPACE, issueIssuerSigned } from './vendor/mdoc-signing/base.mjs';
import { issuerIdentity } from './status-list-fixtures.mjs';

const document = Buffer.from('Synthetic document\n');
const options = (credential, publicKey, more) => ({
  credential,
  publicKey,
  context: {
    schemaVersion: 1,
    trustDomainID: Buffer.alloc(32, 1),
    profileID: 'CERTCONCORD-PERSON-SIGN-v1',
    container: 'COSE',
    adapterID: 'certconcord-mdoc-document-v1',
    credentialType: 'MDOC',
  },
  simHash: Buffer.alloc(64, 2),
  policyHash: Buffer.alloc(64, 3),
  ...more,
});
const refused = (action, code, overall = 'INVALID') =>
  assert.throws(action, (error) => error.code === code && error.overall === overall);

test('the caller states whether the credential was checked', () => {
  const { publicKey } = c.generate('ml-dsa-65'),
    credential = Buffer.from('opaque credential'),
    prepare = (more) => prepareMdocDocument(document, options(credential, publicKey, more));
  refused(() => prepare({}), 'MDOC_CREDENTIAL_CHECK_REQUIRED');
  refused(() => prepare({ credentialCheck: undefined }), 'MDOC_CREDENTIAL_CHECK_REQUIRED');
  for (const credentialCheck of [null, false, true, '', 'CHECKED', 'not_checked', {}])
    refused(() => prepare({ credentialCheck }), 'MDOC_CREDENTIAL_CHECK_OPTION');
  // Recorded before the option existed: the statement changes no signed byte.
  assert.equal(
    createHash('sha256')
      .update(prepare({ credentialCheck: 'NOT_CHECKED' }).tbs)
      .digest('hex'),
    '13b653fd00b6a065c0635fe056968d0ef20396231b6ecb88b70461762465eeef',
  );
});

test('a credential over the size that a reader takes gives no bytes to sign', () => {
  const { publicKey } = c.generate('ml-dsa-65'),
    prepare = (size, more = { credentialCheck: 'NOT_CHECKED' }) =>
      prepareMdocDocument(document, options(Buffer.alloc(size), publicKey, more));
  assert(prepare(8 * 1024 * 1024).tbs.length > 0);
  refused(() => prepare(8 * 1024 * 1024 + 1), 'CBOR_SIZE');
  refused(() => prepare(8 * 1024 * 1024 + 1, {}), 'CBOR_SIZE');
});

test('a selected check of the credential comes before the bytes to sign', () => {
  const issuer = issuerIdentity(),
    other = issuerIdentity(),
    holder = c.generate('ml-dsa-65'),
    key = c.generate('ml-dsa-65'),
    signingKey = c.spki(key.publicKey),
    at = c.now(),
    credential = issueIssuerSigned({
      namespaces: {
        [SIGNING_NAMESPACE]: {
          subject_id: Buffer.alloc(32, 3),
          credential_id: Buffer.alloc(32, 4),
          issuer: 'https://issuer.example',
          signing_key: signingKey,
          signing_key_id: createHash('sha512').update(signingKey).digest(),
          document_key_mode: 'INDEPENDENT_PQ',
          allowed_purposes: ['DOCUMENT_SIGN'],
          profile_id: MDOC_SIGNING_V3_PROFILE,
          status: { status_list: { uri: 'https://issuer.example/status/1', idx: 0 } },
        },
      },
      holderJWK: publicJWK(holder.publicKey),
      certificate: issuer.certificate,
      privateKey: issuer.privateKey,
      signed: at,
      validFrom: at,
      validUntil: at + 3600,
    }),
    check = {
      profileID: MDOC_SIGNING_V3_PROFILE,
      certificate: issuer.certificate,
      issuerKey: issuer.publicKey,
      trustAnchorCertificate: issuer.roots[0].raw,
      at,
    },
    prepare = (changes, publicKey = key.publicKey) =>
      prepareMdocDocument(
        document,
        options(credential, publicKey, { credentialCheck: { ...check, ...changes } }),
      ),
    prepared = prepare(),
    stated = options(credential, key.publicKey, { credentialCheck: 'NOT_CHECKED' });
  assert.deepEqual(prepared.tbs, prepareMdocDocument(document, stated).tbs);
  const signature = prepared.finish(sign(null, prepared.tbs, key.privateKey));
  assert.deepEqual(verifyMdocDocument(signature, document, stated).tbs, prepared.tbs);

  // Each of these returned bytes to sign when nothing was checked.
  refused(() => prepare({ certificate: other.certificate }), 'MDOC_ISSUER_KEY');
  refused(() => prepare({ trustAnchorCertificate: other.roots[0].raw }), 'MDOC_PQC_TRUST_PATH');
  refused(() => prepare({ at: at + 3601 }), 'MDOC_EXPIRED');
  refused(() => prepare({}, c.generate('ml-dsa-65').publicKey), 'MDOC_DOCUMENT_SIGNATURE');
  refused(() => prepare({}, c.generate('ml-dsa-87').publicKey), 'MDOC_DOCUMENT_ALGORITHM_MISMATCH');
  refused(() => prepare({ profileID: 'unknown' }), 'MDOC_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  refused(() => prepare({ credential }), 'MDOC_CREDENTIAL_CHECK_OPTION');
  // The complete entry has no such selection.
  for (const selection of [
    { grantedElement: { namespace: 'example', elementIdentifier: 'one' } },
    { grantedElement: undefined },
    { namespace: SIGNING_NAMESPACE },
    { namespace: undefined },
  ])
    refused(() => prepare(selection), 'MDOC_CREDENTIAL_CHECK_OPTION');
  // A proxy is refused without a call of its handler.
  const revocable = Proxy.revocable(check, {});
  revocable.revoke();
  for (const credentialCheck of [new Proxy(check, {}), revocable.proxy])
    refused(
      () => prepareMdocDocument(document, options(credential, key.publicKey, { credentialCheck })),
      'MDOC_CREDENTIAL_CHECK_OPTION',
    );
});
