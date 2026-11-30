import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  humanMdocVectorDirectory,
  loadHumanMdocVectorCorpus,
  runHumanMdocVectors,
} from './human-mdoc-vectors.mjs';

const expected = Object.freeze({
  'cms-annex-c-disclosed': ['VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
  'cms-dc-api-disclosed': ['VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
  'cms-direct-post-disclosed': ['VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
  'mdoc-dc-api-personal': ['VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
  'cms-dc-api-device-signed-changed': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'cms-dc-api-nonce-changed': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'cms-dc-api-origin-changed': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'cms-annex-c-extra-element': ['INVALID', 'ACTIVATION_EVIDENCE_SHAPE'],
  'cms-annex-c-status-reference': ['INVALID', 'ACTIVATION_EVIDENCE_SHAPE'],
  'cms-direct-post-missing-element': ['INVALID', 'MDOC_CLAIM_MISSING'],
  'cms-dc-api-untrusted-issuer': ['INVALID', 'UNTRUSTED_ISSUER'],
  'cms-dc-api-qualification-issuers-absent': [
    'INDETERMINATE',
    'ACTIVATION_QUALIFICATION_ISSUERS_MISSING',
  ],
  'cms-dc-api-qualification-issuers-absent-revoked': ['INVALID', 'AUTHORITY_REVOKED'],
  'cms-dc-api-binding-mismatch': ['INVALID', 'QUALIFICATION_DEVICE_BINDING'],
  'cms-dc-api-personal-form': ['INVALID', 'ACTIVATION_EVIDENCE_SHAPE'],
  'mdoc-disclosed-own-personal-mdoc': ['INVALID', 'ACTIVATION_EVIDENCE_SHAPE'],
  'mdoc-foreign-personal-form': ['INVALID', 'ACTIVATION_EVIDENCE_HASH'],
  'mdoc-webauthn-body': ['UNSUPPORTED', 'ACTIVATION_EVIDENCE_UNSUPPORTED'],
  'mdoc-webauthn-body-revoked': ['INVALID', 'AUTHORITY_REVOKED'],
  'mdoc-missing-body': ['INDETERMINATE', 'ECP_MISSING_OBJECT'],
  'mdoc-missing-body-revoked': ['INVALID', 'AUTHORITY_REVOKED'],
});

test('published HUMAN_MDOC activation vectors replay to their exact expectations', () => {
  const results = runHumanMdocVectors();
  assert.deepEqual(
    Object.fromEntries(results.map(({ id, actual }) => [id, [actual.overall, actual.reason]])),
    expected,
  );
  const transports = new Map(
    results
      .filter(({ actual }) => actual.activation)
      .map(({ id, actual }) => [id, actual.activation]),
  );
  assert.deepEqual([...transports.keys()].sort(), [
    'cms-annex-c-disclosed',
    'cms-dc-api-disclosed',
    'cms-direct-post-disclosed',
    'mdoc-dc-api-personal',
  ]);
  for (const [id, activation] of transports) {
    assert.equal(activation.activation, 'EVIDENCE_VERIFIED', id);
    assert.equal(activation.activationCredential, 'PERMIT_AUTHORITY_ATTESTED', id);
    assert.equal(
      activation.qualificationStatus,
      id.startsWith('mdoc-') ? 'COVERED_BY_PERSONAL_MDOC' : 'NOT_EVALUATED',
      id,
    );
  }
  assert.deepEqual(
    ['cms-annex-c-disclosed', 'cms-dc-api-disclosed', 'cms-direct-post-disclosed'].map(
      (id) => transports.get(id).activationTransport,
    ),
    ['ISO_18013_7_ANNEX_C', 'OPENID4VP_DC_API_JWT', 'OPENID4VP_DIRECT_POST_JWT'],
  );
});

test('HUMAN_MDOC vector inventory contains only public material and exact hashes', () => {
  const corpus = loadHumanMdocVectorCorpus();
  const listed = new Set(corpus.manifest.files.map((file) => file.path));
  const present = fs
    .readdirSync(join(humanMdocVectorDirectory, 'files'))
    .map((name) => 'files/' + name);
  assert.deepEqual([...listed].sort(), present.sort());
  for (const path of listed) {
    const text = corpus.read(path).toString('latin1');
    assert.equal(/PRIVATE KEY|privateKey/.test(text), false, path);
  }
  const trustFiles = new Set(corpus.manifest.cases.map((entry) => entry.trust));
  for (const name of trustFiles) {
    const input = JSON.parse(corpus.read(name));
    assert.deepEqual(Object.keys(input).sort(), ['authorities', 'schemaVersion', 'trust']);
    assert.equal(Object.hasOwn(input.trust, 'authorityResolver'), false);
  }
  const times = new Set(
    [...trustFiles].map((name) => JSON.parse(corpus.read(name)).trust.knowledgeTime),
  );
  assert.equal(times.size, 1);
});

test('HUMAN_MDOC vector loader rejects a changed file and an undeclared profile', () => {
  const copy = fs.mkdtempSync(join(tmpdir(), 'human-mdoc-vectors-'));
  try {
    fs.cpSync(humanMdocVectorDirectory, copy, { recursive: true });
    const manifest = JSON.parse(fs.readFileSync(join(copy, 'manifest.json')));
    const file = manifest.files.find((entry) => entry.encoding === 'base64');
    const bytes = fs.readFileSync(join(copy, file.path));
    bytes[0] = bytes[0] === 0x41 ? 0x42 : 0x41;
    fs.writeFileSync(join(copy, file.path), bytes);
    assert.throws(() => loadHumanMdocVectorCorpus(copy), { code: 'VECTOR_FILE_HASH' });
    fs.writeFileSync(
      join(copy, 'manifest.json'),
      JSON.stringify({ ...manifest, profile: 'certconcord-human-mdoc-activation-vectors-draft-02' }),
    );
    assert.throws(() => loadHumanMdocVectorCorpus(copy), { code: 'VECTOR_VERSION' });
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
});
