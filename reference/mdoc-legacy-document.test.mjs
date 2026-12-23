import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify as verifyNative } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { D } from './core.mjs';
import { decode, encode, get } from './cose.mjs';
import { prepareDocumentSignature, verifyDocumentSignature } from './vendor/mdoc-signing/base.mjs';
import { prepareMdocDocument, verifyMdocDocument } from './signer-mdoc.mjs';

const saved = JSON.parse(readFileSync(new URL('./vectors/mdoc-legacy-document-frozen.json', import.meta.url)));
const bytes = value => Buffer.from(value, 'hex');
const labels = {
  context: 'urn:certconcord:context:1',
  sim: 'urn:certconcord:sim:1',
  policy: 'urn:certconcord:policy:1',
};
function sample(entry) {
  const publicKey = createPublicKey({ key: bytes(entry.publicKeySPKI), format: 'der', type: 'spki' });
  const context = { ...entry.context, trustDomainID: bytes(entry.context.trustDomainID) };
  const options = { credential: bytes(entry.credential), publicKey, context,
    simHash: bytes(entry.simHash), policyHash: bytes(entry.policyHash) };
  const component = { credential: options.credential, publicKey,
    requiredProtectedHeaders: new Map([
      [labels.context, D('SignatureContext', context)],
      [labels.sim, options.simHash],
      [labels.policy, options.policyHash],
    ]) };
  return { document: bytes(entry.document), options, component,
    normal: bytes(entry.normal), reorderedCritical: bytes(entry.reorderedCritical) };
}
const code = (action, expected) => assert.throws(action, error => error.code === expected);
for (const entry of saved.cases) {
  test(`retained ${entry.id} original bytes verify across component and Framework`, () => {
    const f = sample(entry);
    const framework = verifyMdocDocument(f.normal, f.document, f.options);
    const component = verifyDocumentSignature(f.normal, f.document, f.component);
    assert.deepEqual(framework.tbs, component.tbs);
    assert.equal(verifyNative('sha256', framework.tbs, f.options.publicKey, framework.signature), true);
    code(() => verifyMdocDocument(f.normal, Buffer.from('wrong document'), f.options),
      'MDOC_DOCUMENT_SIGNATURE');
    code(() => verifyMdocDocument(f.normal, f.document,
      { ...f.options, policyHash: Buffer.alloc(64) }), 'MDOC_DOCUMENT_PROTECTED_HEADERS');
  });

  test(`retained ${entry.id} signed critical order has no compatibility fallback`, () => {
    const f = sample(entry);
    const value = decode(f.reorderedCritical);
    const tbs = encode(['Signature1', value[0], Buffer.alloc(0), f.document]);
    assert.equal(verifyNative('sha256', tbs,
      { key: f.options.publicKey, dsaEncoding: 'ieee-p1363' }, value[3]), true);
    code(() => verifyDocumentSignature(f.reorderedCritical, f.document, f.component),
      'MDOC_DOCUMENT_PROTECTED_HEADERS');
    code(() => verifyMdocDocument(f.reorderedCritical, f.document, f.options),
      'MDOC_DOCUMENT_PROTECTED_HEADERS');
  });

  test(`retained ${entry.id} bad mathematics precedes binding mismatch`, () => {
    const f = sample(entry);
    const value = decode(f.normal);
    value[3][0] ^= 1;
    const corrupted = encode(value);
    code(() => verifyMdocDocument(corrupted, f.document,
      { ...f.options, simHash: Buffer.alloc(64) }), 'MDOC_DOCUMENT_SIGNATURE');
  });

  test(`retained ${entry.id} can no longer be prepared as new output`, () => {
    const f = sample(entry);
    code(() => prepareDocumentSignature(f.document, f.component), 'MDOC_DOCUMENT_ALGORITHM');
    code(() => prepareMdocDocument(f.document, f.options), 'CLASSICAL_OUTPUT_UNSUPPORTED');
    code(() => verifyMdocDocument(f.normal, f.document,
      { ...f.options, context: { ...f.options.context, profileID: 'CERTCONCORD-PERSON-SIGN-v1' } }),
    'MDOC_DOCUMENT_ALGORITHM');
    assert.equal(get(decode(decode(f.normal)[0]), 1), -7);
  });
}
