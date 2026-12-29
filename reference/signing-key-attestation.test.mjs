import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { verifySigningKeyGeneration, rawExtension } from './raw-signing.mjs';
import { PasskeySigningRegistry } from './passkey-credentials.mjs';
import { Journal } from './state.mjs';
import { WEBAUTHN_EXTERNAL_AUTHENTICATOR } from './classical-exceptions.mjs';
import { packedAttestations } from './webauthn-packed-fixtures.mjs';
import { readRegistration } from './webauthn-registration.mjs';
import { examplePasskey } from './example-passkey.mjs';
import { createRawSigningKey, generateRawSigningKey } from './browser.mjs';

const corpus = JSON.parse(
  readFileSync(new URL('./vectors/signing-key-attestation.json', import.meta.url)),
);
const rpID = 'website.example',
  origin = 'https://website.example',
  version = 'previewSign5-2026-09-09',
  { at } = corpus;
const make = packedAttestations(corpus, { rpID, origin });
const find = (id) => corpus.cases.find((row) => row.id === id);
const create = (row, challenge) => make.creation(row, challenge, version, rawExtension(version));
const generate = (evidence, challenge, attestationPolicy) =>
  verifySigningKeyGeneration(evidence, {
    challenge,
    origin,
    rpID,
    version,
    algorithms: [-9],
    attestationPolicy,
  });
function enrollment(t, attestationPolicy) {
  const journal = new Journal(':memory:');
  t.after(() => journal.close());
  const registry = new PasskeySigningRegistry({
    classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR,
    journal,
    trustDomainID: c.random(),
    policyHash: c.sha512(Buffer.from('synthetic policy')),
    origin,
    rpID,
    attestationPolicy,
    certificateVerifier: () => false,
  });
  return {
    journal,
    registry,
    ...registry.begin({ subjectID: c.random(), subject: p.name('Synthetic') }),
  };
}

for (const row of corpus.cases)
  test('Signing key attestation: ' + row.id, (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
    const challenge = c.random(),
      { input, attestationPolicy, calls } = create(row, challenge),
      { accepted, error, statusCalls } = row.expected;
    const run = () => generate(input, challenge, attestationPolicy);
    if (accepted) assert.equal(run().registration.attestationVerified, true);
    else assert.throws(run, { code: error });
    assert.deepEqual(
      calls.map((call) => call.id),
      statusCalls,
    );
    const { journal, registry, context, challenge: own } = enrollment(t, attestationPolicy),
      staged = create(row, own).input,
      stage = () => registry.stage({ requestID: context.requestID, ...staged });
    if (accepted) stage();
    else assert.throws(stage, { code: error });
    const saved = journal.get('passkey-parent-registration', staged.ceremony.rawId);
    assert.equal(saved?.value.attestationVerified, accepted || undefined);
  });

test('Signing key attestation: a completed binding is judged again when it is used', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  for (const id of [
    'control',
    'parent-leaf-cn-only',
    'parent-leaf-without-basic-constraints',
    'parent-other-aaguid',
    'parent-statement-another-member',
    'child-leaf-cn-only',
    'child-leaf-without-basic-constraints',
    'child-statement-another-member',
  ]) {
    const row = find(id),
      { attestationPolicy } = create(row, c.random()),
      { journal, registry, context, challenge } = enrollment(t, attestationPolicy),
      evidence = create(row, challenge).input,
      bindingID = context.requestID,
      name = c.b64u(bindingID);
    // The journal of a registry that completed this binding before the certificates were checked.
    const pending = journal.get('passkey-enrollment', name),
      result = row.expected.accepted && generate(evidence, challenge, attestationPolicy);
    journal.put(
      'passkey-enrollment',
      name,
      {
        state: 'ADMITTED',
        context,
        evidence,
        parent: { credentialID: c.unb64u(evidence.ceremony.rawId) },
        binding: {
          expiresAt: at + 60,
          attestationHash: c.sha512(evidence.generatedKey.attestationObject),
          modelPolicyHash: result ? result.modelPolicyHash : Buffer.alloc(64),
        },
      },
      pending.revision,
    );
    // The stored evidence of the enrollment is enough to check the parent credential again.
    const stored = journal.get('passkey-enrollment', name).value,
      again = () =>
        generate(stored.evidence, c.H('PasskeyKeyEnrollment', stored.context), attestationPolicy);
    if (row.expected.accepted) {
      assert.equal(registry.admitted(bindingID).state, 'ADMITTED');
      assert.equal(again().registration.attestationVerified, true);
    } else {
      assert.throws(() => registry.admitted(bindingID), { code: row.expected.error });
      assert.throws(again, { code: row.expected.error });
    }
  }
});

test('Signing key attestation: a key made during an assertion needs a complete subject too', async () => {
  const passkey = examplePasskey({ subject: p.name('Synthetic authenticator attestation') }),
    { attestationPolicy, credentials, credentialID } = passkey,
    refused = { code: 'ATTESTATION_CERTIFICATE_SUBJECT' },
    challenge = c.random(),
    binary = (key) => ({
      ...key,
      keyHandle: Buffer.from(key.keyHandle),
      publicKey: Buffer.from(key.publicKey),
      attestationObject: Buffer.from(key.attestationObject),
    });
  const created = await createRawSigningKey(
    {
      challenge,
      rp: { id: rpID, name: 'Example' },
      user: { id: c.random(), name: 'synthetic', displayName: 'Synthetic' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      attestation: 'direct',
    },
    { version, algorithms: [-9], credentials },
  );
  const first = { ceremony: created.registration, generatedKey: binary(created.key) };
  assert.throws(() => generate(first, challenge, attestationPolicy), refused);
  // A server that admitted this parent before its certificate was checked holds such a record.
  const read = readRegistration(created.registration, { challenge, origin, rpID, uv: true }, () =>
      assert.fail('the algorithm is supported'),
    ),
    registration = { ...read.registration, attestationVerified: true };
  const next = await generateRawSigningKey(
    { challenge, rpId: rpID, allowCredentials: [{ type: 'public-key', id: credentialID }] },
    { credentials },
  );
  const second = { ceremony: next.assertion, generatedKey: binary(next.key), registration };
  assert.throws(() => generate(second, challenge, attestationPolicy), refused);
});

test('Signing key attestation: the superseded results name the older files and a case that replaces them', () => {
  assert.deepEqual(
    corpus.superseded.map((entry) => [entry.file, entry.case]),
    [
      ['attestation-extension-admission.json', 'pscp-valid'],
      ['attestation-pathlen.json', 'pscp-both-rollovers'],
    ],
  );
  for (const entry of corpus.superseded)
    assert.equal(find(entry.replacement).expected.accepted, true);
});
