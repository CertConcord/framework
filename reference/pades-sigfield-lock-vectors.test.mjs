import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { inspectAdESSignature } from './ades-cms.mjs';
import { ALG, keyID } from './core.mjs';
import { verifyPAdES } from './pades.mjs';
import { inspectPAdESContainer } from './pades-io.mjs';
import { OID } from './pki.mjs';

const raw = readFileSync(new URL('./vectors/pades-sigfield-lock-admission.json', import.meta.url));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
assert.equal(sha(raw), 'b4c6b183a6e301dbabb841edec694c42a415c273a5a132e63d5d8a224b1a9747');
const vectors = JSON.parse(raw);
assert.equal(vectors.schema, 'certconcord.pades-sigfield-lock-admission.v1');
const load = entry => {
  const bytes = Buffer.from(entry.base64, 'base64');
  assert.equal(bytes.length, entry.bytes);
  assert.equal(sha(bytes), entry.sha256);
  return bytes;
};
const rootDER = load(vectors.fixture.rootCertificate);
const signerDER = load(vectors.fixture.signerCertificate);
const crlDER = load(vectors.fixture.crl);
const root = new X509Certificate(rootDER);
const signer = new X509Certificate(signerDER);
const at = Date.parse('2026-11-17T12:00:00Z') / 1000;
const deadline = at + 86400 * 30;
const scope = { trustDomainID: Buffer.alloc(32, 0xa5), issuerID: 'labs-synthetic-external-ca', representation: 'X509' };
const policy = {
  trustedRoots: [rootDER], scope,
  authorityResolver: ({ certificate, role, scope: requested, stateTime, knowledgeTime }) =>
    Buffer.isBuffer(certificate) && certificate.equals(rootDER) &&
    ['ISSUER', 'STATUS_AUTHORITY'].includes(role) &&
    requested.issuerID === scope.issuerID &&
    Buffer.from(requested.trustDomainID).equals(scope.trustDomainID) &&
    stateTime <= knowledgeTime && knowledgeTime === at
      ? { overall: 'VALID', reason: 'SYNTHETIC_PINNED_AUTHORITY', validUntil: deadline }
      : { overall: 'INVALID', reason: 'SYNTHETIC_AUTHORITY_MISMATCH' },
  algorithmDeadlines: { [ALG.ec.oid]: deadline },
  hashDeadlines: { [OID.sha256]: deadline, [OID.sha512]: deadline },
  keyDeadlines: Object.fromEntries([root.publicKey, signer.publicKey]
    .map(key => [keyID(key).toString('hex'), deadline])),
  currentMaterial: { certificates: [rootDER, signerDER], crls: [crlDER] },
  timestampPolicies: [],
};

test('frozen signer and authority public certificates have valid issuer signatures', () => {
  assert(root.verify(root.publicKey));
  assert(signer.verify(root.publicKey));
});

for (const [label, entry] of Object.entries(vectors.signedPDF))
  test(`signed SigFieldLock /${entry.action} without /Fields: ${label}`, async () => {
    const pdf = load(entry.pdf);
    const cms = load(entry.cms);
    const [start, firstLength, secondStart, secondLength] = entry.byteRange;
    const content = Buffer.concat([
      pdf.subarray(start, start + firstLength),
      pdf.subarray(secondStart, secondStart + secondLength),
    ]);
    assert.equal(sha(content), entry.signedContentSha256);
    assert.equal(inspectAdESSignature(cms, { content, profile: 'PADES' }).overall, 'VALID');
    if (label === 'positive') {
      const inspected = await inspectPAdESContainer(pdf);
      assert.equal(inspected.revisions.length, 2);
      assert.equal(inspected.signatures.length, 1);
      assert(inspected.signatures[0].cms.equals(cms));
      assert.deepEqual(inspected.signatures[0].byteRange, entry.byteRange);
    } else {
      await assert.rejects(() => inspectPAdESContainer(pdf), /PADES_SIGFIELD_LOCK_FIELDS/);
    }
    const result = await verifyPAdES(pdf, {
      minimumLevel: 'B', validationTime: at, knowledgeTime: at, policy,
    });
    assert.deepEqual({ overall: result.overall, reason: result.reason,
      verifiedLevel: result.verifiedLevel ?? null }, entry.expected);
  });

test('structural /Exclude also requires /Fields', async () => {
  const pdf = load(vectors.signedPDF.negative.pdf);
  const include = Buffer.from('/Action /Include');
  const offset = pdf.indexOf(include);
  assert(offset >= 0);
  Buffer.from('/Action /Exclude').copy(pdf, offset);
  await assert.rejects(() => inspectPAdESContainer(pdf), /PADES_SIGFIELD_LOCK_FIELDS/);
});

test('structural /Include accepts an empty /Fields array', async () => {
  const pdf = load(vectors.signedPDF.positive.pdf);
  const original = Buffer.from('<<\n/Type /SigFieldLock\n/Action /All    \n>>');
  const replacement = Buffer.from('<<\n/Fields []\n/Action /Include\n         >>');
  assert.equal(original.length, replacement.length);
  const offset = pdf.indexOf(original);
  assert(offset >= 0);
  replacement.copy(pdf, offset);
  // This byte mutation invalidates CMS; only the PDF dictionary is inspected here.
  const inspected = await inspectPAdESContainer(pdf);
  assert.equal(inspected.signatures.length, 1);
});

test('structural /Include rejects a non-string /Fields member', async () => {
  const pdf = load(vectors.signedPDF.positive.pdf);
  const original = Buffer.from('<<\n/Type /SigFieldLock\n/Action /All    \n>>');
  const replacement = Buffer.from('<<\n/Fields [7]\n/Action /Include\n        >>');
  assert.equal(original.length, replacement.length);
  const offset = pdf.indexOf(original);
  assert(offset >= 0);
  replacement.copy(pdf, offset);
  await assert.rejects(() => inspectPAdESContainer(pdf), /PADES_SIGFIELD_LOCK_FIELDS/);
});

test('structural unsigned signature-field /Lock remains indirect', async () => {
  const pdf = load(vectors.signedPDF.positive.pdf);
  const original = Buffer.from('/Lock 5 0 R');
  const replacement = Buffer.from('/Lock <<>> ');
  assert.equal(original.length, replacement.length);
  const offset = pdf.indexOf(original);
  assert(offset >= 0);
  const baseline = await inspectPAdESContainer(pdf);
  assert.equal(baseline.signatures.length, 1);
  replacement.copy(pdf, offset);
  // This byte mutation invalidates CMS; only the PDF dictionary is inspected here.
  await assert.rejects(() => inspectPAdESContainer(pdf), /PADES_SIGFIELD_LOCK_INDIRECT/);
});

test('structural signature-field /Lock remains indirect', async () => {
  const pdf = load(vectors.signedPDF.positive.pdf);
  const original = Buffer.from('/Lock 5 0 R');
  const replacement = Buffer.from('/Lock <<>> ');
  assert.equal(original.length, replacement.length);
  // The first /Lock belongs to an unsigned widget; mutate the signed field.
  const offset = pdf.lastIndexOf(original);
  assert(offset >= 0);
  replacement.copy(pdf, offset);
  await assert.rejects(() => inspectPAdESContainer(pdf), /PADES_SIGFIELD_LOCK_INDIRECT/);
});

for (const [label, value, valid] of [
  ['empty array', '[]', true],
  ['non-array value', 'true', false],
  ['non-string member', '[7]', false],
])
  test(`structural /All ${valid ? 'accepts' : 'rejects'} an optional /Fields ${label}`, async () => {
    const pdf = load(vectors.signedPDF.positive.pdf);
    const original = Buffer.from('<<\n/Type /SigFieldLock\n/Action /All    \n>>');
    const replacementText = `<<\n/Fields ${value}\n/Action /All\n>>`;
    assert(replacementText.length <= original.length);
    const replacement = Buffer.from(replacementText.padEnd(original.length, ' '));
    const offset = pdf.indexOf(original);
    assert(offset >= 0);
    replacement.copy(pdf, offset);
    if (valid) {
      const inspected = await inspectPAdESContainer(pdf);
      assert.equal(inspected.signatures.length, 1);
    } else {
      await assert.rejects(() => inspectPAdESContainer(pdf), /PADES_SIGFIELD_LOCK_FIELDS/);
    }
  });
