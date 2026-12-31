import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as sdk from './sdk/index.mjs';
import * as webauthn from './webauthn.mjs';
import { verifiedChain } from './key-attestation.mjs';
import { readRegistration } from './webauthn-registration.mjs';
import { verifySigningKeyGeneration, rawExtension } from './raw-signing.mjs';
import { PasskeySigningRegistry } from './passkey-credentials.mjs';
import { Journal } from './state.mjs';
import { WEBAUTHN_EXTERNAL_AUTHENTICATOR } from './classical-exceptions.mjs';
import { packedAttestations } from './webauthn-packed-fixtures.mjs';
import { examplePasskey } from './example-passkey.mjs';
import { createRawSigningKey, generateRawSigningKey } from './browser.mjs';

const corpus = JSON.parse(
  readFileSync(new URL('./vectors/webauthn-packed-attestation.json', import.meta.url)),
);
const rpID = 'website.example',
  origin = 'https://website.example',
  version = 'previewSign5-2026-09-09',
  { at } = corpus;
const make = packedAttestations(corpus, { rpID, origin });
// The results of this file that a later one replaces, by case.
const superseded = new Map(
  JSON.parse(readFileSync(new URL('./vectors/webauthn-ml-dsa.json', import.meta.url)))
    .superseded.filter((entry) => entry.file === 'webauthn-packed-attestation.json')
    .map((entry) => [entry.case, entry]),
);
const find = (id) => corpus.cases.find((row) => row.id === id);
const evaluate = (row, changes = {}) => {
  const challenge = c.random(),
    { calls, status } = make.statusAdapter(row);
  const run = () =>
    webauthn.verifyRegistration(make.registration(row, challenge), {
      challenge,
      origin,
      rpID,
      attestationRoots: make.roots(row).map((raw) => new X509Certificate(raw)),
      attestationStatus: status,
      at,
      ...changes,
    });
  return { run, calls };
};

test('Packed attestation: the superseded results are those of this file', () => {
  const file = readFileSync(new URL('./vectors/webauthn-packed-attestation.json', import.meta.url));
  // For the others only the status of the leaf is asked for as well.
  const verified = ['ml-dsa-65', 'ml-dsa-87'],
    asked = ['es384', 'es512', 'rs256', 'ed448', 'ed25519-fully-specified', 'esp256'];
  assert.deepEqual([...superseded.keys()], [...verified, ...asked]);
  for (const [id, { sha256, before, after }] of superseded) {
    assert.equal(c.sha256(file).toString('hex'), sha256);
    assert.deepEqual(find(id).expected, before);
    if (asked.includes(id)) assert.deepEqual(after, { ...before, statusCalls: find(id).chain });
  }
});

for (const row of corpus.cases)
  test(`Packed attestation, ${row.group}: ${row.id}`, () => {
    const { run, calls } = evaluate(row),
      expected = superseded.get(row.id)?.after ?? row.expected;
    if (expected.error) assert.throws(run, { code: expected.error });
    else {
      const result = run();
      assert.equal(result.attestationVerified, expected.attestationVerified);
      assert.equal(result.attestationReason, expected.reason);
      assert.equal(result.assurance, 'UNASSESSED');
    }
    assert.deepEqual(
      calls.map((call) => call.id),
      expected.statusCalls,
    );
    for (const [i, call] of calls.entries()) {
      assert.equal(call.at, at);
      const next = row.chain[i + 1];
      if (next) assert.deepEqual(call.issuer.raw, make.certificate(next));
    }
  });

test('Packed attestation: the default time is the current time', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  const now = () => evaluate(find('leaf-below-root'), { at: undefined }).run();
  assert.equal(now().attestationVerified, true);
  t.mock.timers.setTime((at + 3600) * 1000);
  assert.throws(now, { code: 'KEY_ATTESTATION_CERTIFICATE_TIME' });
});

test('Packed attestation: a trust anchor can be given as DER', () => {
  const row = find('leaf-below-root');
  assert.equal(
    evaluate(row, { attestationRoots: make.roots(row) }).run().attestationVerified,
    true,
  );
  assert.throws(evaluate(row, { attestationRoots: null }).run, {
    code: 'KEY_ATTESTATION_TRUST_POLICY',
  });
});

test('Packed attestation: the unfinished check is internal and never reports a verified chain', () => {
  assert.deepEqual(Object.keys(webauthn).sort(), [
    'authenticatorData',
    'authorizeHumanActivation',
    'clientData',
    'cosePublicKey',
    'verifyAssertion',
    'verifyAssertionBytes',
    'verifyRegistration',
    'webauthnActivationCommitment',
    'webauthnActivationEvidence',
    'webauthnAssertionBody',
  ]);
  for (const name of ['readRegistration', 'requirePackedCertificate', 'attestationPathReason'])
    assert.equal(Object.hasOwn(sdk, name), false);
  const challenge = c.random(),
    { registration } = readRegistration(
      make.registration(find('leaf-below-root'), challenge),
      { challenge, origin, rpID },
      () => assert.fail('the algorithm is supported'),
    );
  assert.equal(registration.attestationVerified, false);
  assert.equal(registration.attestationReason, 'NOT_ASSESSED');
});

test('Packed attestation: the shared path check keeps its limits for its other callers', () => {
  const { status } = make.statusAdapter({});
  for (const [id, code] of [
    ['leaf-below-root', null],
    ['chain-of-6', null],
    ['chain-of-7', 'KEY_ATTESTATION_CHAIN'],
    ['leaf-long-certificate', 'KEY_ATTESTATION_CHAIN'],
    ['leaf-without-key-usage', 'KEY_ATTESTATION_KEY_USAGE'],
    ['leaf-basic-constraints-not-critical', null],
  ]) {
    const row = find(id),
      run = () =>
        verifiedChain(row.chain.map(make.certificate), { roots: make.roots(row), status }, at);
    if (code) assert.throws(run, { code });
    else assert.equal(run().expiresAt, at + 3600);
  }
  for (const [root, code] of [
    ['root-without-key-usage', 'KEY_ATTESTATION_KEY_USAGE'],
    ['root-not-critical', 'KEY_ATTESTATION_CA_CONSTRAINTS'],
  ])
    assert.throws(
      () =>
        verifiedChain([make.certificate('leaf')], { roots: [make.certificate(root)], status }, at),
      { code },
    );
});

for (const row of corpus.creation)
  test('Signing key creation, parent attestation: ' + row.id, (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
    const extensionID = rawExtension(version),
      challenge = c.random(),
      direct = make.creation(row, challenge, version, extensionID),
      { attestationPolicy } = direct;
    const generation = () =>
      verifySigningKeyGeneration(direct.input, {
        challenge,
        origin,
        rpID,
        version,
        algorithms: [-9],
        attestationPolicy,
      });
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
    const enrollment = registry.begin({ subjectID: c.random(), subject: p.name('Synthetic') }),
      staged = make.creation(row, enrollment.challenge, version, extensionID).input;
    const stage = () => registry.stage({ requestID: enrollment.context.requestID, ...staged });
    if (!row.expected.accepted) {
      assert.throws(generation, { code: row.expected.error });
      assert.throws(stage, { code: row.expected.error });
      assert.equal(journal.get('passkey-parent-registration', staged.ceremony.rawId), undefined);
      return;
    }
    const { registration } = generation();
    assert.equal(registration.attestationVerified, true);
    assert.equal(registration.attestationReason, null);
    stage();
    const saved = journal.get('passkey-parent-registration', staged.ceremony.rawId).value;
    assert.equal(saved.attestationVerified, true);
  });

test('Signing key generation during an assertion needs a parent that the server admitted', async () => {
  const passkey = examplePasskey(),
    { attestationPolicy, credentials, credentialID } = passkey,
    binary = (key) => ({
      ...key,
      keyHandle: Buffer.from(key.keyHandle),
      publicKey: Buffer.from(key.publicKey),
      attestationObject: Buffer.from(key.attestationObject),
    }),
    policy = { origin, rpID, version, algorithms: [-9], attestationPolicy },
    first = c.random();
  const created = await createRawSigningKey(
    {
      challenge: first,
      rp: { id: rpID, name: 'Example' },
      user: { id: c.random(), name: 'synthetic', displayName: 'Synthetic' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      attestation: 'direct',
    },
    { version, algorithms: [-9], credentials },
  );
  const { registration } = verifySigningKeyGeneration(
    { ceremony: created.registration, generatedKey: binary(created.key) },
    { ...policy, challenge: first },
  );
  const registry = new PasskeySigningRegistry({
    classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR,
    journal: new Journal(':memory:'),
    trustDomainID: c.random(),
    policyHash: c.sha512(Buffer.from('synthetic policy')),
    origin,
    rpID,
    attestationPolicy,
    certificateVerifier: () => false,
  });
  const { context, challenge } = registry.begin({
    subjectID: c.random(),
    subject: p.name('Synthetic'),
  });
  const next = await generateRawSigningKey(
    { challenge, rpId: rpID, allowCredentials: [{ type: 'public-key', id: credentialID }] },
    { credentials },
  );
  const input = { ceremony: next.assertion, generatedKey: binary(next.key), registration },
    generate = (changes) =>
      verifySigningKeyGeneration(
        { ...input, registration: { ...registration, ...changes } },
        { ...policy, challenge },
      );
  assert.equal(generate({}).registration.attestationVerified, true);
  for (const attestationVerified of [false, undefined, 'true'])
    assert.throws(() => generate({ attestationVerified }), { code: 'RAW_PARENT_REGISTRATION' });
  // The registry has not admitted this parent, whatever the request says about it.
  assert.throws(() => registry.stage({ requestID: context.requestID, ...input }), {
    code: 'RAW_PARENT_REGISTRATION',
  });
});

test('passkey enrollment commits the offered parent credential algorithms', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  const row = corpus.creation.find(({ expected }) => expected.accepted);
  const extensionID = rawExtension(version);
  const { attestationPolicy } = make.creation(row, c.random(), version, extensionID);
  const journal = new Journal(':memory:');
  t.after(() => journal.close());
  const registry = new PasskeySigningRegistry({
    journal,
    origin,
    rpID,
    attestationPolicy,
    trustDomainID: c.random(),
    policyHash: c.sha512(Buffer.from('synthetic policy')),
    certificateVerifier: () => false,
    classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR,
  });
  const begin = (pubKeyCredParams) =>
    registry.begin({
      subjectID: c.random(),
      subject: p.name('Synthetic'),
      pubKeyCredParams,
    });
  assert.throws(() => begin([-7, -7]), { code: 'PASSKEY_ENROLLMENT_FIELDS' });
  for (const other of [2 ** 53, -(2 ** 60), 1.5])
    assert.throws(() => begin([-7, other]), { code: 'PASSKEY_ENROLLMENT_FIELDS' });
  const stage = (pubKeyCredParams) => {
    const { context, challenge } = begin(pubKeyCredParams);
    assert.deepEqual(context.pubKeyCredParams, pubKeyCredParams);
    assert.deepEqual(challenge, c.H('PasskeyKeyEnrollment', context));
    const { input } = make.creation(row, challenge, version, extensionID);
    return registry.stage({ requestID: context.requestID, ...input });
  };
  assert(stage([-7]));
  assert.throws(() => stage([-49]), { code: 'WEBAUTHN_CREDENTIAL_ALGORITHM_NOT_OFFERED' });
});
