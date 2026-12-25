import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import * as c from './core.mjs';
import { evidenceLeaf } from './evidence-plan.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { createVerifier } from './sdk/index.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { loadTrust } from './verify-vectors.mjs';

// CMS document packages that stop at a missing object, and packages without a timestamp. A
// package is stored as its objects in order, the plan profile and the types that are withheld;
// sha256 names the exact deterministic CBOR bytes. The vectors hold no private keys.
const corpus = JSON.parse(
  fs.readFileSync(new URL('./vectors/document-checks-cms.json', import.meta.url), 'utf8'),
);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const read = (hash) => Buffer.from(corpus.files[hash], 'base64');
const materialize = (value) => {
  if (Array.isArray(value)) return value.map(materialize);
  if (value === null || typeof value !== 'object') return value;
  if (Object.hasOwn(value, '$hex')) return Buffer.from(value.$hex, 'hex');
  if (Object.hasOwn(value, '$file')) return read(value.$file);
  if (Object.hasOwn(value, '$key')) return c.publicFromDER(read(value.$key));
  return Object.fromEntries(
    Object.entries(value).map(([name, entry]) => [name, materialize(entry)]),
  );
};
const trust = (name) =>
  loadTrust({ config: (selected) => materialize(corpus.trusts[selected]) }, name);
const packageBytes = ({ profile, objects, withheld }) => {
  const leaves = objects.map(([type, hash]) => evidenceLeaf(type, read(hash)));
  return c.dcbor({
    schemaVersion: 2,
    plan: {
      schemaVersion: 2,
      profile,
      objects: Object.fromEntries(leaves.map(({ type, id }) => [type, id])),
    },
    objects: leaves.filter(({ type }) => !withheld.includes(type)),
  });
};
const MISSING = 'INDETERMINATE/ECP_MISSING_OBJECT',
  SATISFIED = 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED';
const expected = {
  complete: SATISFIED,
  'status-missing': MISSING,
  'registration-missing': MISSING,
  'activation-audience': 'INVALID/ACTIVATION_TIME_OR_AUDIENCE',
  'receipt-permit-hash': 'INVALID/ECP_EXECUTION_RECEIPT',
  'receipt-signature-hash': 'INVALID/ECP_EXECUTION_RECEIPT',
  'session-body': 'UNSUPPORTED/ACTIVATION_EVIDENCE_UNSUPPORTED',
  'session-body-receipt': 'INVALID/ECP_EXECUTION_RECEIPT',
  'unknown-proof-mode-body': 'UNSUPPORTED/ACTIVATION_EVIDENCE_UNSUPPORTED',
  'organization-status-missing': MISSING,
  'organization-extra-body': 'INVALID/ACTIVATION_EVIDENCE_DUPLICATE',
  'issuance-scope-domain': 'INVALID/ECP_POLICY_AUTHORITY',
  'expected-policy': 'INVALID/ECP_POLICY_AUTHORITY',
  'sim-certificate-id': 'INVALID/ECP_CERTIFICATE_BINDING',
  'sim-certificate-representation-hash': 'INVALID/ECP_CERTIFICATE_BINDING',
  'sim-key-id': 'INVALID/ECP_CERTIFICATE_BINDING',
  'activation-trust-domain-id': 'INVALID/ECP_SIM_ACTIVATION',
  'activation-transaction-id': 'INVALID/ECP_SIM_ACTIVATION',
  'activation-key-id': 'INVALID/ECP_SIM_ACTIVATION',
  'activation-certificate-id': 'INVALID/ECP_SIM_ACTIVATION',
  'activation-certificate-representation-hash': 'INVALID/ECP_SIM_ACTIVATION',
  'activation-policy-hash': 'INVALID/ECP_SIM_ACTIVATION',
  'permit-signature': 'INVALID/CMS_SIGNATURE',
  'document-signature': 'INVALID/CMS_SIGNATURE',
  'status-certificate-id': 'INVALID/ECP_STATUS_BINDING',
  'status-revoked': 'INVALID/ECP_STATUS_REVOKED',
  'status-unknown': MISSING,
  'status-expired': MISSING,
  'declared-time': SATISFIED,
  'declared-time-authority-later': 'INVALID/AUTHORITY_NOT_YET_VALID',
};

test('the document check vectors name their bytes and hold public material only', () => {
  assert.deepEqual(
    corpus.cases.map(({ id }) => id),
    Object.keys(expected),
  );
  for (const [hash, encoded] of Object.entries(corpus.files)) {
    assert.equal(sha256(read(hash)), hash);
    assert.equal(read(hash).toString('base64'), encoded);
  }
  const names = [];
  JSON.stringify(corpus.trusts, (name, value) => (names.push(name), value));
  assert.equal(
    names.some((name) => /private/i.test(name)),
    false,
  );
});

for (const entry of corpus.cases)
  test(`document checks: ${entry.id}`, () => {
    const bytes = packageBytes(entry);
    assert.equal(sha256(bytes), entry.sha256);
    const result = createVerifier({ format: 'CMS', trust: trust(entry.trust) }).verify(bytes);
    assert.equal(`${result.overall}/${result.reason}`, expected[entry.id]);
    assert.deepEqual(
      {
        overall: result.overall,
        reason: result.reason,
        dimensions: Object.fromEntries(
          Object.entries(result.dimensions).filter(([, { reason }]) => reason !== 'NOT_EVALUATED'),
        ),
      },
      entry.expected,
    );
    let direct;
    try {
      const { overall, reason } = verifySignaturePackage(c.decodeCBOR(bytes), trust(entry.trust));
      direct = { overall, reason };
    } catch (error) {
      direct = { ...verificationOutcome(error) };
    }
    assert.deepEqual(direct, entry.packageVerifier);
  });

test('a receipt without a timestamp gives a declared time', () => {
  const time = (id) => corpus.cases.find((entry) => entry.id === id).expected.dimensions.time;
  assert.deepEqual(time('declared-time'), {
    overall: 'VALID',
    reason: 'DECLARED_EXECUTION_TIME',
  });
});
