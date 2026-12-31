import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  X509Certificate,
  createSecretKey,
  generateKeyPairSync,
  sign,
} from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as webauthn from './webauthn.mjs';
import { hasSmallOrderPoint } from './ed25519-order.mjs';
import { packedAttestations } from './webauthn-packed-fixtures.mjs';
import {
  activationClassicalSignatures,
  activationEvidenceCommitment,
  activationEvidenceLeaves,
  decodeActivationEvidence,
  packageActivationOutcome,
  verifyActivationEvidence,
} from './activation-evidence.mjs';
import { CapabilityRegistry, authorizeWebAuthnBatch, makeBatch } from './lifecycle.mjs';
import {
  PASSKEY_SIGN_PROFILE,
  rawExtension,
  rawSigningFacts,
  verifyRawSigningAssertion,
  verifySigningKeyGeneration,
} from './raw-signing.mjs';
import { rawOperationChallenge, verifyPasskeyOperation } from './passkey-credentials.mjs';
import { readRegistration } from './webauthn-registration.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { Journal, activationContext, readControl } from './state.mjs';
import { publicAssertion } from './browser.mjs';
import { decode, encode } from './cose.mjs';
import { examplePasskey } from './example-passkey.mjs';
import { runDemo } from './demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { createOrganizationFixture } from './organization-delegation-fixtures.mjs';
import {
  evaluateOrganizationRequest,
  verifyOrganizationApproval,
} from './organization-delegation-evidence.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import { verificationOutcome } from './verification-result.mjs';

const corpus = JSON.parse(readFileSync(new URL('./vectors/webauthn-ml-dsa.json', import.meta.url))),
  rpID = 'website.example',
  origin = 'https://website.example',
  { at } = corpus,
  make = packedAttestations(corpus, { rpID, origin });
const refuses = (run, { overall, error, failures }) =>
  assert.throws(run, (thrown) => {
    assert.equal(thrown.code, error ?? failures[0]);
    assert.equal(verificationOutcome(thrown).overall, overall);
    if (failures) assert.deepEqual(thrown.failures, failures);
    return true;
  });

for (const row of corpus.cases)
  test(`WebAuthn ML-DSA registration, ${row.group}: ${row.id}`, () => {
    const challenge = c.random(),
      { calls, status } = make.statusAdapter(row),
      { expected } = row;
    const run = () =>
      webauthn.verifyRegistration(make.registration(row, challenge), {
        challenge,
        origin,
        rpID,
        attestationRoots: make.roots(row).map((raw) => new X509Certificate(raw)),
        attestationStatus: status,
        at,
      });
    if (expected.error) refuses(run, expected);
    else {
      const result = run();
      assert.equal(result.attestationVerified, expected.attestationVerified);
      assert.equal(result.attestationReason, expected.reason);
      assert.deepEqual(
        result.publicKeyDER,
        c.spki(make.key(row.credential ?? 'credential').publicKey),
      );
    }
    assert.deepEqual(
      calls.map((call) => call.id),
      expected.statusCalls,
    );
  });

const member = (value) =>
  value?.octets ? Buffer.alloc(value.octets, 1) : value?.text ? 'x'.repeat(value.text) : value;
for (const row of corpus.credentialKeys)
  test('WebAuthn credential key: ' + row.id, () => {
    const { publicKey } = make.key(row.key),
      cose = make.coseKey(publicKey, -7);
    for (const [label, value] of Object.entries(row.members ?? {}))
      if (value === null) cose.delete(Number(label));
      else cose.set(Number(label), member(value));
    const run = () => webauthn.cosePublicKey(cose);
    if (row.expected.error) refuses(run, row.expected);
    else {
      assert.equal(run().asymmetricKeyType, row.expected.type);
      assert.deepEqual(c.spki(run()), c.spki(publicKey));
    }
  });

const context = () => ({
  schemaVersion: 1,
  trustDomainID: Buffer.alloc(32, 1),
  transactionID: Buffer.alloc(32, 2),
  operationID: c.random(),
  serverNonce: c.random(),
  policyHash: Buffer.alloc(64, 3),
  origin,
  rpID,
  audience: 'gateway',
  issuedAt: at,
  expiresAt: at + 60,
});
/** A retained activation body of a recipe, with the options of its verifier. */
function activation(row) {
  const batch = row.batch && makeBatch([context(), context()]),
    activation = batch ? batch.contexts[1] : context(),
    { publicKey } = make.key(row.key),
    { privateKey } = make.key(row.signer ?? row.key),
    credentialID = c.sha256(Buffer.from(row.id)),
    clientDataJSON = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: c.b64u(batch ? batch.hash : c.H('ActivationContext', activation)),
        origin,
      }),
    ),
    authenticatorData = Buffer.concat([
      c.sha256(Buffer.from(rpID)),
      Buffer.from([row.flags ?? 5, 0, 0, 0, 1]),
    ]),
    hash = ['ec', 'rsa'].includes(publicKey.asymmetricKeyType) ? 'sha256' : null,
    signature = row.octets
      ? Buffer.alloc(row.octets, 1)
      : sign(hash, Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]), {
          key: privateKey,
          ...(row.context ? { context: Buffer.from(row.context, 'hex') } : {}),
        }),
    credential = { publicKeyDER: c.spki(publicKey), backupEligible: false },
    evidence = {
      schemaVersion: 1,
      kind: batch ? 'WEBAUTHN_BATCH_ASSERTION' : 'WEBAUTHN_ASSERTION',
      assertion: { credentialID, clientDataJSON, authenticatorData, signature },
      credential: row.parent ? 'PASSKEY_PARENT' : credential,
      ...(batch ? { manifest: batch.manifest } : {}),
    };
  return {
    evidence,
    credential,
    options: {
      permit: {
        proofMode: 'HUMAN_WEBAUTHN',
        activation,
        activationEvidenceHash:
          row.commitment === 'other'
            ? Buffer.alloc(64)
            : activationEvidenceCommitment(evidence, credential),
      },
      ...(row.parent
        ? {
            parent: {
              registration: { publicKey, credentialID, backupEligible: false },
              binding: { parentCredentialIDHash: c.sha512(credentialID) },
            },
          }
        : {}),
    },
  };
}
for (const row of corpus.activations)
  test('WebAuthn activation body: ' + row.id, () => {
    const { evidence, options } = activation(row),
      run = () => verifyActivationEvidence(c.dcbor(evidence), options);
    if (row.expected.overall) refuses(run, row.expected);
    else {
      const result = run();
      assert.equal(result.activation, 'EVIDENCE_VERIFIED');
      // An ML-DSA assertion has no classical deadline.
      assert.deepEqual(
        activationClassicalSignatures(result).map(({ algorithm }) => algorithm),
        row.expected.classical,
      );
    }
  });

test('the limits of a retained assertion follow the key that verifies it', () => {
  const shape = { code: 'ACTIVATION_EVIDENCE_SHAPE' };
  for (const [key, limit] of [
    ['P-256', 1024],
    ['ed25519', 1024],
    ['ml-dsa-65', 4627],
    ['ml-dsa-87', 4627],
  ]) {
    const row = (octets, parent) => activation({ id: key, key, octets, parent });
    for (const parent of [false, true]) {
      // The body of a parent credential names no key. It is read, and refused with the key.
      const read = (octets) => decodeActivationEvidence(c.dcbor(row(octets, parent).evidence));
      read(limit);
      if (parent) read(4627);
      else assert.throws(() => read(limit + 1), shape);
      assert.throws(() => read(4628), shape);
    }
    // The package builder knows the key of the parent credential.
    for (const named of [false, true]) {
      const build = (octets) => {
        const { evidence, credential } = row(octets, named);
        return activationEvidenceLeaves(evidence, { policy: {}, passkeyRegistration: credential });
      };
      assert.equal(build(limit).length, 1);
      assert.throws(() => build(limit + 1), shape);
    }
  }
  const { evidence } = activation({ id: 'key', key: 'ml-dsa-87' }),
    withKey = (publicKeyDER) =>
      decodeActivationEvidence(
        c.dcbor({ ...evidence, credential: { publicKeyDER, backupEligible: false } }),
      );
  assert.equal(evidence.credential.publicKeyDER.length, 2614);
  assert.equal(evidence.assertion.signature.length, 4627);
  withKey(evidence.credential.publicKeyDER);
  assert.throws(
    () => withKey(Buffer.concat([evidence.credential.publicKeyDER, Buffer.alloc(1)])),
    shape,
  );
  // An RSA key of 8192 bits is a classical key of more than 1024 octets.
  const rsa = generateKeyPairSync('rsa', { modulusLength: 8192 }).publicKey;
  assert.ok(c.spki(rsa).length > 1024 && c.spki(rsa).length < 2614);
  assert.throws(
    () =>
      decodeActivationEvidence(
        c.dcbor({
          ...activation({ id: 'rsa', key: 'P-256' }).evidence,
          credential: { publicKeyDER: c.spki(rsa), backupEligible: false },
        }),
      ),
    shape,
  );
});

test('a credential algorithm that is not supported is deferred, a wrong body is not', () => {
  const outcome = (row) => {
    const { evidence, options } = activation({ id: 'deferred', ...row });
    return packageActivationOutcome(c.dcbor(evidence), options);
  };
  const { deferred, activated } = outcome({ key: 'ml-dsa-44' });
  assert.equal(activated, undefined);
  assert.equal(deferred.code, 'UNSUPPORTED_CREDENTIAL_ALGORITHM');
  assert.equal(deferred.overall, 'UNSUPPORTED');
  assert.throws(() => outcome({ key: 'ml-dsa-44', commitment: 'other' }), {
    code: 'ACTIVATION_EVIDENCE_HASH',
  });
  assert.throws(() => outcome({ key: 'ml-dsa-65', signer: 'ml-dsa-65-other' }), {
    code: 'ASSERTION_SIGNATURE',
  });
});

for (const [format, demo, verifyPackage] of [
  ['CMS', runDemo, verifySignaturePackage],
  ['MDOC', runFoundationDemo, verifyMdocSignaturePackage],
])
  test(`a ${format} package with an ML-DSA-44 activation is unsupported unless something is wrong`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: (CLASSICAL_TIER_DEADLINES.A - 86_400) * 1000 });
    let made;
    await demo({ onComplete: (value) => (made = value) });
    const { bundle, trust, signControl } = made,
      leaf = (type) => bundle.objects.find((entry) => entry.type === type).payload,
      control = (type, name = type) => readControl(leaf(type), name, trust.permitCertificate),
      permit = control('OperationPermit'),
      { publicKey, privateKey } = make.key('ml-dsa-44'),
      { clientDataJSON, authenticatorData, credentialID } = decodeActivationEvidence(
        leaf('ActivationEvidence'),
      ).assertion,
      body = {
        schemaVersion: 1,
        kind: 'WEBAUTHN_ASSERTION',
        assertion: {
          credentialID,
          clientDataJSON,
          authenticatorData,
          signature: sign(
            null,
            Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]),
            privateKey,
          ),
        },
        credential: { publicKeyDER: c.spki(publicKey), backupEligible: false },
      },
      operationPermit = signControl('OperationPermit', {
        ...permit,
        activationEvidenceHash: activationEvidenceCommitment(body, body.credential),
      }),
      replaced = {
        ActivationEvidence: c.dcbor(body),
        OperationPermit: operationPermit,
        ExecutionReceipt: signControl('ExecutionReceipt', {
          ...control('ExecutionReceipt'),
          permitHash: c.sha512(operationPermit),
        }),
      },
      // The outcome of the package with other leaves, and without those that are null.
      outcome = (changes, using = trust) => {
        const objects = bundle.objects
          .filter(({ type }) => changes[type] !== null)
          .map(({ type, payload }) => evidenceLeaf(type, changes[type] ?? payload));
        try {
          return verifyPackage(createEvidencePackage(bundle.plan.profile, objects), using).overall;
        } catch (error) {
          const { overall, reason } = verificationOutcome(error);
          return `${overall}/${reason}`;
        }
      },
      unsupported = 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM',
      // The authority of the permit is revoked, or its state is not known.
      authority = (overall, reason) => ({
        ...trust,
        authorityResolver: (query) =>
          query.role === 'PERMIT_AUTHORITY' ? { overall, reason } : trust.authorityResolver(query),
      }),
      revoked = authority('INVALID', 'AUTHORITY_REVOKED'),
      unknown = authority('INDETERMINATE', 'AUTHORITY_STATUS_UNKNOWN');
    assert.match(outcome({}), /^VALID/);
    assert.equal(outcome(replaced), unsupported);
    assert.equal(outcome({}, revoked), 'INVALID/AUTHORITY_REVOKED');
    assert.equal(outcome(replaced, revoked), 'INVALID/AUTHORITY_REVOKED');
    assert.equal(outcome({}, unknown), 'INDETERMINATE/AUTHORITY_STATUS_UNKNOWN');
    assert.equal(outcome(replaced, unknown), unsupported);
    if (format === 'MDOC') return;
    const { signStatus } = made,
      withdrawn = {
        CertificateStatus: signStatus({
          ...control('CertificateStatus'),
          status: 'REVOKED',
          effectiveTime: c.now() - 1,
        }),
      };
    assert.match(outcome(withdrawn), /^INVALID\/.*REVOKED$/);
    assert.equal(outcome({ ...replaced, ...withdrawn }), outcome(withdrawn));
    // A missing leaf is INDETERMINATE and comes after it.
    assert.equal(outcome({ CertificateStatus: null }), 'INDETERMINATE/ECP_MISSING_OBJECT');
    assert.equal(outcome({ ...replaced, CertificateStatus: null }), unsupported);
  });

test('a key that cannot sign is wrong and not unsupported', () => {
  const challenge = c.random(),
    body = {
      credentialID: c.random(),
      clientDataJSON: Buffer.from(
        JSON.stringify({ type: 'webauthn.get', challenge: c.b64u(challenge), origin }),
      ),
      authenticatorData: Buffer.concat([c.sha256(Buffer.from(rpID)), Buffer.from([5, 0, 0, 0, 1])]),
      signature: Buffer.alloc(64, 1),
    };
  for (const type of ['x25519', 'ml-kem-768']) {
    const { publicKey } = generateKeyPairSync(type);
    refuses(
      () =>
        webauthn.verifyAssertionBytes(
          body,
          { publicKey, backupEligible: false },
          { challenge, origin, rpID },
        ),
      { overall: 'INVALID', error: 'NOT_SIGNING_KEY' },
    );
  }
});

test('an organization approver has a P-256 key, and another key is unsupported', () => {
  const good = createOrganizationFixture(),
    { request } = evaluateOrganizationRequest(good.pureInput()).facts;
  for (const [approverKey, reason] of [
    ['ec', undefined],
    ['ed25519', 'ORG_APPROVER_ALGORITHM'],
    ['ml-dsa-65', 'ORG_APPROVER_ALGORITHM'],
    ['ml-dsa-87', 'ORG_PUBLIC_KEY_LIMIT'],
  ]) {
    const f = createOrganizationFixture({ approverKey }),
      { rosterNonces, ...input } = f.pureInput(),
      { personID } = f.persons[0].body,
      prepared = evaluateOrganizationRequest({ ...input, rosterNonces }),
      // Without a prepared request the one of another roster has to do.
      asked = prepared.facts?.request ?? {
        ...request,
        roster: request.roster.map((row, i) => ({ ...row, personID: f.persons[i].body.personID })),
      },
      approved = verifyOrganizationApproval({
        ...input,
        request: asked,
        personID,
        assertion: f.assertion(asked),
        counterBefore: 0,
      });
    try {
      for (const result of [prepared, approved]) {
        assert.equal(result.overall, reason ? 'UNSUPPORTED' : 'VALID');
        if (reason) assert.equal(result.reason, reason);
      }
      if (reason)
        assert.equal(
          approved.checks.find(({ check }) => check === 'assertion-math').reason,
          reason,
        );
    } finally {
      f.close();
    }
  }
  good.close();
});

const version = 'previewSign5-2026-09-09';
for (const row of corpus.creation)
  test('Signing key creation: ' + row.id, (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
    const challenge = c.random(),
      { input, attestationPolicy, calls } = make.creation(
        row,
        challenge,
        version,
        rawExtension(version),
      ),
      run = () =>
        verifySigningKeyGeneration(input, {
          challenge,
          origin,
          rpID,
          version,
          algorithms: [-9],
          attestationPolicy,
        });
    if (row.expected.accepted) {
      const result = run();
      assert.equal(result.registration.attestationVerified, true);
      assert.deepEqual(
        result.registration.publicKeyDER,
        c.spki(make.key(row.credential ?? 'credential').publicKey),
      );
      assert.equal(result.publicKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
    } else refuses(run, row.expected);
    assert.deepEqual(
      calls.map((call) => call.id),
      row.expected.statusCalls,
    );
  });

test('a key generated by a credential that is not supported: its own certificate is checked first', async () => {
  const generation = async (key, change = () => {}) => {
    const passkey = examplePasskey({ credentialAlgorithm: 'ml-dsa-65' }),
      challenge = c.random(),
      extensionID = rawExtension(version),
      made = await passkey.credentials.get({
        publicKey: { challenge, extensions: { [extensionID]: { generateKey: {} } } },
      }),
      policy = { ...passkey.attestationPolicy };
    change(policy);
    return () =>
      verifySigningKeyGeneration(
        {
          ceremony: publicAssertion(made),
          generatedKey: made.getClientExtensionResults()[extensionID].generatedKey,
          registration: {
            credentialID: passkey.credentialID,
            // The signature is not verified with a key that is not supported.
            publicKey: key === 'ml-dsa-65' ? passkey.parent.publicKey : make.key(key).publicKey,
            counter: 0,
            backupEligible: false,
            backedUp: false,
            attestationVerified: true,
            aaguid: passkey.aaguid,
            rpID,
            origin,
          },
        },
        { challenge, origin, rpID, version, algorithms: [-9], attestationPolicy: policy },
      );
  };
  const revoked = (policy) => (policy.status = () => ({ status: 'REVOKED' })),
    unknown = (policy) => (policy.status = () => ({ status: 'UNKNOWN' })),
    another = (policy) => (policy.roots = [examplePasskey().rootCertificate]),
    invalid = (error) => ({ overall: 'INVALID', error }),
    unsupported = { overall: 'UNSUPPORTED', error: 'UNSUPPORTED_CREDENTIAL_ALGORITHM' };
  assert.equal((await generation('ml-dsa-65'))().algorithm, -9);
  refuses(await generation('ml-dsa-65', revoked), invalid('KEY_ATTESTATION_STATUS'));
  refuses(await generation('ml-dsa-44'), unsupported);
  refuses(await generation('ml-dsa-44', revoked), invalid('KEY_ATTESTATION_REVOKED'));
  refuses(await generation('ml-dsa-44', another), invalid('KEY_ATTESTATION_UNTRUSTED_ROOT'));
  refuses(await generation('ml-dsa-44', unknown), unsupported);
});

// The checks that do not need the algorithm of the parent. The same change of the input has the same
// reason below a parent that is supported and below one that is not.
const generationFaults = {
  'the statement of the generated key': [
    'RAW_ATTESTATION_SIGNATURE',
    ({ statement }) => {
      const signature = Buffer.from(statement.get('sig'));
      signature[signature.length - 1] ^= 1;
      statement.set('sig', signature);
    },
  ],
  'the AAGUID of the generated key': [
    'RAW_ATTESTATION_AAGUID',
    ({ object }) => {
      const data = Buffer.from(object.get('authData'));
      data[37] ^= 1;
      object.set('authData', data);
    },
  ],
  'the public key that the client reports': [
    'RAW_ATTESTATION_CLIENT_MISMATCH',
    ({ input }) => {
      input.generatedKey.publicKey = Buffer.from(input.generatedKey.publicKey);
      input.generatedKey.publicKey[20] ^= 1;
    },
  ],
};
const withFault = (input, change) => {
  const object = decode(input.generatedKey.attestationObject);
  change({ input, object, statement: object.get('attStmt') });
  input.generatedKey.attestationObject = encode(object);
  return input;
};
// The same certificate with its point in the hybrid form, which RFC 5480 does not permit.
const hybridRoot = (root) => {
  const { spki } = p.parseCertificate(root),
    changed = Buffer.from(root),
    at = root.indexOf(spki) + spki.length - 65;
  assert.equal(changed[at], 4);
  changed[at] = 6 | (spki.at(-1) & 1);
  return changed;
};
// The same root with a validity that is over.
const endedRoot = (root) => {
  const [tbs, algorithm] = c.parseDER(root).children,
    fields = tbs.children.map(({ raw }) => raw);
  fields[4] = c.seq(p.generalizedTime(at - 200), p.generalizedTime(at - 100));
  const body = c.seq(...fields);
  return c.seq(body, algorithm.raw, c.bit(sign('sha256', body, make.key('root').privateKey)));
};
// A supported parent needs the status GOOD, and an unsupported one is refused only when revoked.
const revokedReason = {
  true: 'INVALID/KEY_ATTESTATION_STATUS',
  false: 'INVALID/KEY_ATTESTATION_REVOKED',
};
const reasonOf = (run) => {
  try {
    run();
    return 'VALID';
  } catch (error) {
    return `${verificationOutcome(error).overall}/${error.code}`;
  }
};
test('Signing key creation: what is wrong is reported before a parent that is not supported', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  const create = (id, change, changePolicy = () => {}, parts = {}) => {
    const row = { ...corpus.creation.find((entry) => entry.id === id), ...parts },
      challenge = c.random(),
      { input, attestationPolicy } = make.creation(row, challenge, version, rawExtension(version));
    changePolicy(attestationPolicy);
    return reasonOf(() =>
      verifySigningKeyGeneration(change ? withFault(input, change) : input, {
        challenge,
        origin,
        rpID,
        version,
        algorithms: [-9],
        attestationPolicy,
      }),
    );
  };
  const attestationKey = corpus.certificates['leaf-attestation'].key;
  for (const [id, plain] of [
    ['P-256-parent-credential', 'VALID'],
    ['ml-dsa-44-parent-credential', 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM'],
    ['esp256-parent-attestation', 'UNSUPPORTED/ATTESTATION_ALGORITHM_UNSUPPORTED'],
  ]) {
    assert.equal(create(id), plain, id);
    for (const [name, [code, change]] of Object.entries(generationFaults))
      assert.equal(create(id, change), 'INVALID/' + code, `${id}: ${name}`);
    assert.equal(
      create(id, undefined, (policy) => (policy.models = [])),
      'INVALID/RAW_AUTHENTICATOR_MODEL_POLICY',
      id,
    );
    // A root whose key cannot be read, before or after the one that issued the certificates.
    const unreadable = hybridRoot(make.certificate('root')),
      ended = endedRoot(make.certificate('root'));
    for (const place of ['unshift', 'push']) {
      const changeRoots = (policy) => policy.roots[place](unreadable);
      assert.equal(create(id, undefined, changeRoots), plain, `${id}: ${place}`);
      for (const revoked of ['leaf-attestation', 'leaf-attestation-other'])
        assert.equal(
          create(id, undefined, changeRoots, { status: { [revoked]: 'revoked' } }),
          revokedReason[plain === 'VALID'],
          `${id}: ${place}, ${revoked}`,
        );
    }
    assert.equal(
      create(id, undefined, (policy) => (policy.roots = [unreadable])),
      'INVALID/CERTIFICATE_SPKI',
      id,
    );
    // The reason is the one of the root that can be read when both of them fail.
    for (const roots of [
      [unreadable, ended],
      [ended, unreadable],
    ])
      assert.equal(
        create(id, undefined, (policy) => (policy.roots = roots)),
        'INVALID/KEY_ATTESTATION_CERTIFICATE_TIME',
        `${id}: ${roots[0] === ended}`,
      );
    assert.equal(
      create(id, undefined, (policy) => (policy.roots = [unreadable]), {
        status: { 'leaf-attestation-other': 'revoked' },
      }),
      // Below an unsupported parent the path is checked before any status.
      plain === 'VALID' ? 'INVALID/KEY_ATTESTATION_STATUS' : 'INVALID/CERTIFICATE_SPKI',
      id,
    );
    // The key of the attestation certificate or of the parent is no key of its own.
    for (const generated of [attestationKey, 'credential'])
      assert.equal(
        create(id, undefined, undefined, { generated }),
        generated === attestationKey || !id.startsWith('ml-dsa-44')
          ? 'INVALID/RAW_KEY_ROLE_COLLISION'
          : plain,
        `${id}: ${generated}`,
      );
    // Both roots are trusted, and the parent and the generated key have to be below the same one.
    assert.equal(
      create(id, undefined, (policy) => policy.roots.push(make.certificate('root-65')), {
        parent: 'leaf-attestation-below-65',
      }),
      'INVALID/RAW_PARENT_ATTESTATION_BINDING',
      id,
    );
  }
});

test('Signing key creation in an assertion: what is wrong is reported before the parent', async () => {
  const create = async (credentialAlgorithm, supported, change, registered = {}) => {
    const passkey = examplePasskey({ credentialAlgorithm }),
      challenge = c.random(),
      extensionID = rawExtension(version),
      made = await passkey.credentials.get({
        publicKey: { challenge, extensions: { [extensionID]: { generateKey: {} } } },
      });
    if (registered.backupEligible) {
      // The assertion has to report the same eligibility as the registration.
      const { authenticatorData, clientDataJSON } = made.response;
      authenticatorData[32] |= 8;
      made.response.signature = c.sign(
        Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]),
        passkey.parent.privateKey,
      );
    }
    const input = {
      ceremony: publicAssertion(made),
      generatedKey: made.getClientExtensionResults()[extensionID].generatedKey,
      registration: {
        credentialID: passkey.credentialID,
        publicKey: supported ? passkey.parent.publicKey : make.key('ml-dsa-44').publicKey,
        counter: 0,
        backupEligible: false,
        backedUp: false,
        attestationVerified: true,
        aaguid: passkey.aaguid,
        rpID,
        origin,
        ...registered,
      },
    };
    return reasonOf(() =>
      verifySigningKeyGeneration(change ? withFault(input, change) : input, {
        challenge,
        origin,
        rpID,
        version,
        algorithms: [-9],
        attestationPolicy: passkey.attestationPolicy,
      }),
    );
  };
  // An assertion that is wrong ends the checks.
  const [, otherAAGUID] = generationFaults['the AAGUID of the generated key'];
  assert.equal(
    await create('ml-dsa-65', true, otherAAGUID, { counter: 2 ** 31 }),
    'INVALID/SIGN_COUNT_ROLLBACK',
  );
  for (const [supported, plain] of [
    [true, 'VALID'],
    [false, 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM'],
  ]) {
    assert.equal(await create('ml-dsa-65', supported), plain);
    for (const [name, [code, change]] of Object.entries(generationFaults))
      assert.equal(await create('ml-dsa-65', supported, change), 'INVALID/' + code, name);
    for (const registered of [{ backupEligible: true }, { backedUp: true }])
      assert.equal(
        await create('ml-dsa-65', supported, undefined, registered),
        'INVALID/RAW_PARENT_DEVICE_BOUND_REQUIRED',
        Object.keys(registered)[0],
      );
    // The counter of the assertion says nothing when its signature is not verified.
    assert.equal(
      await create('ml-dsa-65', supported, undefined, { counter: 2 ** 31 }),
      supported ? 'INVALID/SIGN_COUNT_ROLLBACK' : plain,
    );
  }
});

test('a credential key has every member that its type requires, also when it is not supported', () => {
  const octets = Buffer.alloc(32, 1),
    unsupported = 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM';
  for (const [code, members, required] of [
    ['COSE_EC', { 1: 2, 3: -9, '-1': 1, '-2': octets, '-3': octets }, [-2, -3]],
    ['COSE_EC', { 1: 2, 3: -35, '-1': 2, '-2': octets, '-3': octets }, [-2, -3]],
    ['COSE_OKP', { 1: 1, 3: -19, '-1': 6, '-2': octets }, [-2]],
    ['COSE_OKP', { 1: 1, 3: -53, '-1': 7, '-2': octets }, [-2]],
    ['COSE_RSA', { 1: 3, 3: -257, '-1': octets, '-2': octets }, [-1, -2]],
  ]) {
    const key = () => new Map(Object.entries(members).map(([name, value]) => [+name, value])),
      read = (cose) => reasonOf(() => webauthn.cosePublicKey(cose));
    // Neither the length nor the point is checked for an algorithm that is not supported.
    assert.equal(read(key()), unsupported, `${members[3]}`);
    for (const name of required)
      for (const wrong of [undefined, Buffer.alloc(0), true, 'x'.repeat(32)]) {
        const cose = key();
        if (wrong === undefined) cose.delete(name);
        else cose.set(name, wrong);
        assert.equal(read(cose), 'INVALID/' + code, `${members[3]}: ${name} ${String(wrong)}`);
      }
  }
  // The key types of these two are their own, and Framework does not tell them apart.
  for (const algorithm of [-46, -260])
    assert.equal(
      reasonOf(() =>
        webauthn.cosePublicKey(
          new Map([
            [1, 2],
            [3, algorithm],
          ]),
        ),
      ),
      unsupported,
    );
});

test('readRegistration has no default for the check of the path', () => {
  const challenge = c.random(),
    row = corpus.cases.find(({ id }) => id === 'ml-dsa-65-below-P-256');
  assert.throws(
    () => readRegistration(make.registration(row, challenge), { challenge, origin, rpID }),
    TypeError,
  );
});

test('an assertion is verified with four kinds of keys, and any other signing key is unsupported', () => {
  const challenge = c.random(),
    clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge: c.b64u(challenge), origin }),
    ),
    authenticatorData = Buffer.concat([c.sha256(Buffer.from(rpID)), Buffer.from([5, 0, 0, 0, 1])]),
    data = Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]),
    unsupported = { overall: 'UNSUPPORTED', error: 'UNSUPPORTED_CREDENTIAL_ALGORITHM' };
  const verified = (pair, hash, signature = sign(hash, data, pair.privateKey)) =>
    webauthn.verifyAssertionBytes(
      { credentialID: c.random(), clientDataJSON, authenticatorData, signature },
      { publicKey: pair.publicKey, backupEligible: false },
      { challenge, origin, rpID },
    );
  for (const [type, hash] of [
    ['P-256', 'sha256'],
    ['ed25519', null],
    ['ml-dsa-65', null],
    ['ml-dsa-87', null],
  ]) {
    const pair = make.key(type);
    assert.equal(verified(pair, hash).counter, 1, type);
    refuses(() => verified(pair, hash, Buffer.alloc(64, 1)), {
      overall: 'INVALID',
      error: 'ASSERTION_SIGNATURE',
    });
  }
  // WebAuthn 5.8.5 uses ES256 with P-256 only, so SHA-256 does not make another curve supported.
  for (const curve of ['secp384r1', 'secp521r1', 'secp256k1', 'brainpoolP256r1'])
    refuses(
      () => verified(generateKeyPairSync('ec', { namedCurve: curve }), 'sha256'),
      unsupported,
    );
  for (const [type, hash] of [
    ['ml-dsa-44', null],
    ['ed448', null],
    ['rsa', 'sha256'],
  ])
    refuses(() => verified(make.key(type), hash), unsupported);
});

// A complete passkey operation with another parent credential: the certificate, the permit, both
// assertions and the receipt of the example are made again for it.
async function passkeyOperation() {
  let made;
  await runPasskeyDemo({ onComplete: (value) => (made = value) });
  const { evidence, permitControl, receiptControl, ca, issuer } = made,
    signed = (control, label, body) =>
      p.signCMS(
        { content: c.D(label, body), certificate: control.certificate },
        control.privateKey,
      ),
    permit = readControl(evidence.permit, 'OperationPermit', permitControl.certificate),
    receipt = readControl(evidence.receipt, 'ExecutionReceipt', receiptControl.certificate),
    old = p.parseCertificate(evidence.certificate),
    trust = {
      authorityResolver: made.registry.authorityResolver,
      permitCertificate: permitControl.certificate,
      receiptCertificate: receiptControl.certificate,
      certificateVerifier: () => true,
      audience: permit.activation.audience,
      status: () => true,
    };
  return (key, { signer = key, counters = [11, 12], changes = {} } = {}) => {
    const { publicKey } = make.key(key),
      { privateKey } = make.key(signer),
      binding = { ...evidence.binding, parentSPKIHash: c.sha512(c.spki(publicKey)) },
      certificate = p.issueCertificate(
        {
          publicKey: old.publicKey,
          subject: p.name('Synthetic Person'),
          issuer,
          serial: 77,
          profileID: PASSKEY_SIGN_PROFILE,
          extraExtensions: [
            p.extension(
              p.RRA['id-pe-certconcordPasskeyBinding'],
              c.octet(c.H('PasskeySigningBinding', binding)),
              true,
            ),
          ],
        },
        ca.privateKey,
      ),
      cert = p.parseCertificate(certificate),
      activation = {
        ...permit.activation,
        certificateID: cert.certificateID,
        certificateRepresentationHash: cert.representationHash,
      },
      registration = { ...evidence.registration, publicKey },
      { credentialID } = registration;
    const asserted = (challenge, counter, extensions) => {
      const count = Buffer.alloc(4);
      count.writeUInt32BE(counter);
      const clientDataJSON = Buffer.from(
          JSON.stringify({ type: 'webauthn.get', challenge: c.b64u(challenge), origin }),
        ),
        authenticatorData = Buffer.concat([
          c.sha256(Buffer.from(rpID)),
          Buffer.from([extensions ? 133 : 5]),
          count,
          ...(extensions ? [encode(extensions)] : []),
        ]);
      return {
        clientDataJSON,
        authenticatorData,
        signature: sign(
          publicKey.asymmetricKeyType === 'ec' ? 'sha256' : null,
          Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]),
          privateKey,
        ),
      };
    };
    const body = {
        schemaVersion: 1,
        kind: 'WEBAUTHN_ASSERTION',
        assertion: {
          credentialID,
          ...asserted(c.H('ActivationContext', activation), counters[0]),
        },
        credential: 'PASSKEY_PARENT',
      },
      operationPermit = signed(permitControl, 'OperationPermit', {
        ...permit,
        activation,
        activationEvidenceHash: activationEvidenceCommitment(body, {
          publicKeyDER: c.spki(publicKey),
          backupEligible: false,
        }),
      }),
      extension = new Map([[rawExtension(binding.version), new Map([[6, evidence.signature]])]]),
      raw = asserted(rawOperationChallenge(operationPermit, binding), counters[1], extension),
      assertion = {
        type: 'public-key',
        id: c.b64u(credentialID),
        rawId: c.b64u(credentialID),
        response: {
          ...Object.fromEntries(Object.entries(raw).map(([name, value]) => [name, c.b64u(value)])),
          userHandle: null,
        },
      },
      options = {
        challenge: rawOperationChallenge(operationPermit, binding),
        version: binding.version,
        algorithm: binding.algorithm,
        origin,
        rpID,
        publicKey: cert.publicKey,
        tbs: evidence.tbs,
      },
      signature = changes.signature ?? evidence.signature,
      executionReceipt = signed(receiptControl, 'ExecutionReceipt', {
        ...receipt,
        activationHash: c.H('ActivationContext', activation),
        permitHash: c.sha512(operationPermit),
        bindingHash: c.H('PasskeySigningBinding', binding),
        rawProofHash: c.H('PasskeyRawProof', {
          assertionHash: c.H(
            'WebAuthnAssertion',
            webauthn.webauthnAssertionBody(assertion, credentialID),
          ),
          signatureHash: c.sha512(evidence.signature),
          tbsHash: c.sha512(evidence.tbs),
          version: binding.version,
          algorithm: binding.algorithm,
        }),
        ...changes.receipt,
      });
    return {
      raw: () => verifyRawSigningAssertion({ assertion, signature }, registration, options),
      facts: () => rawSigningFacts({ assertion, signature }, registration, options),
      run: (other = {}) =>
        verifyPasskeyOperation(
          {
            permit: operationPermit,
            tbs: evidence.tbs,
            signature,
            assertion,
            ...(changes.withoutBody ? {} : { activationEvidence: c.dcbor(body) }),
            receipt: executionReceipt,
            binding,
            registration,
            certificate,
          },
          { ...trust, ...other },
        ),
      authority: (role, overall, reason) => ({
        authorityResolver: (query) =>
          query.role === role ? { overall, reason } : trust.authorityResolver(query),
      }),
    };
  };
}

test('a passkey operation of a credential that is not supported: everything else is checked first', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (CLASSICAL_TIER_DEADLINES.A - 86_400) * 1000 });
  const operation = await passkeyOperation(),
    unsupported = { overall: 'UNSUPPORTED', error: 'UNSUPPORTED_CREDENTIAL_ALGORITHM' },
    invalid = (error) => ({ overall: 'INVALID', error }),
    wrongHash = { receipt: { rawProofHash: Buffer.alloc(64) } },
    signature = sign('sha256', Buffer.from('another document'), make.key('P-256').privateKey);
  // The rebuilt operation is valid with each supported credential.
  for (const key of ['P-256', 'ml-dsa-65', 'ml-dsa-87']) {
    const good = operation(key);
    assert.equal(good.raw().counter, 12);
    const result = good.run();
    assert.equal(result.cryptographicValidity, 'VALID');
    assert.deepEqual(result.signatureCounters, { activation: 11, rawSigning: 12 });
    assert.equal(Object.hasOwn(result.proof, 'unsupported'), false);
    refuses(() => operation(key, { counters: [12, 11] }).run(), invalid('SIGN_COUNT_ROLLBACK'));
  }
  for (const key of ['ml-dsa-44', 'P-384', 'ed448']) {
    const made = operation(key);
    refuses(made.raw, unsupported);
    assert.equal(made.facts().unsupported.code, unsupported.error);
    assert.equal(Object.hasOwn(made.facts(), 'counter'), false);
    refuses(() => made.run(), unsupported);
    // The missing body is reported by the package verifier, and the credential is known without it.
    refuses(
      () =>
        operation(key, { changes: { withoutBody: true } }).run({ deferMissingActivation: true }),
      unsupported,
    );
    // Nobody can say whether these signatures and counters are right.
    refuses(() => operation(key, { counters: [12, 11] }).run(), unsupported);
  }
  refuses(() => operation('ml-dsa-44', { signer: 'ml-dsa-44-other' }).run(), unsupported);
  for (const key of ['ml-dsa-65', 'ml-dsa-44']) {
    const made = operation(key);
    refuses(
      () => operation(key, { changes: { signature } }).run(),
      invalid('RAW_SIGNATURE_DUAL_BINDING'),
    );
    refuses(
      () => operation(key, { changes: wrongHash }).run(),
      invalid('PASSKEY_EXECUTION_RECEIPT'),
    );
    refuses(() => made.run({ status: () => false }), invalid('PASSKEY_EVIDENCE_TRUST'));
    for (const role of ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY']) {
      for (const reason of ['AUTHORITY_REVOKED', 'AUTHORITY_ROLE'])
        refuses(() => made.run(made.authority(role, 'INVALID', reason)), invalid(reason));
      refuses(
        () => made.run(made.authority(role, 'INDETERMINATE', 'AUTHORITY_STATUS_UNKNOWN')),
        key === 'ml-dsa-44'
          ? unsupported
          : { overall: 'INDETERMINATE', error: 'AUTHORITY_STATUS_UNKNOWN' },
      );
    }
    // A status that is missing is INDETERMINATE.
    refuses(
      () => made.run({ status: undefined }),
      key === 'ml-dsa-44'
        ? unsupported
        : { overall: 'INDETERMINATE', error: 'PASSKEY_STATUS_REQUIRED' },
    );
  }
});

/** A registered credential, and its assertion over a challenge. */
function registered(key, documentKey) {
  const { publicKey, privateKey } = make.key(key),
    registration = {
      active: true,
      credentialID: c.random(),
      publicKey,
      subjectID: c.random(),
      keyID: c.keyID(documentKey),
      rpID,
      origin,
      counter: 0,
      backupEligible: false,
    };
  return {
    registration,
    asserted(challenge) {
      const clientDataJSON = Buffer.from(
          JSON.stringify({ type: 'webauthn.get', challenge: c.b64u(challenge), origin }),
        ),
        authenticatorData = Buffer.concat([
          c.sha256(Buffer.from(rpID)),
          Buffer.from([5, 0, 0, 0, 1]),
        ]),
        id = c.b64u(registration.credentialID);
      return {
        type: 'public-key',
        id,
        rawId: id,
        response: {
          clientDataJSON: c.b64u(clientDataJSON),
          authenticatorData: c.b64u(authenticatorData),
          signature: c.b64u(
            sign(null, Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]), privateKey),
          ),
        },
      };
    },
  };
}
const controlKey = (label) => {
  const key = c.generate('ml-dsa-87'),
    subject = p.name(label);
  return {
    privateKey: key.privateKey,
    certificate: p.issueCertificate(
      {
        publicKey: key.publicKey,
        subject,
        issuer: subject,
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      key.privateKey,
    ),
  };
};
const unsupportedCredential = {
  overall: 'UNSUPPORTED',
  error: 'UNSUPPORTED_CREDENTIAL_ALGORITHM',
};

for (const key of ['ml-dsa-65', 'ml-dsa-87', 'ml-dsa-44'])
  test(`batch consent with an ${key} credential`, () => {
    const journal = new Journal(),
      permits = controlKey('Synthetic Activation'),
      document = c.generate(),
      { registration, asserted } = registered(key, document.publicKey),
      policy = {
        activationMode: 'HUMAN_WEBAUTHN',
        allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
        allowedOrigins: [origin],
        rpID,
        audience: 'gateway',
        maxActivationLifetime: 120,
        batchEnabled: true,
        maxBatchSize: 3,
      },
      shared = {
        schemaVersion: 1,
        trustDomainID: c.random(),
        transactionID: c.random(),
        subjectID: registration.subjectID,
        profileID: 'CERTCONCORD-PERSON-SIGN-v1',
        keyID: registration.keyID,
        policyHash: c.H('SignaturePolicy', policy),
        origin,
        issuedAt: c.now(),
        expiresAt: c.now() + 120,
      },
      items = [1, 2].map((n) => {
        const sim = {
            ...shared,
            certificateID: c.random(64),
            certificateRepresentationHash: c.random(64),
          },
          tbs = Buffer.from('document ' + n),
          serverNonce = c.unb64u(journal.issueNonce('activation'));
        return {
          tbs,
          sim,
          publicKey: document.publicKey,
          activation: activationContext({
            ...sim,
            tbs,
            publicKey: document.publicKey,
            simHash: c.H('SIM', sim),
            rpID,
            audience: policy.audience,
            serverNonce,
          }),
        };
      }),
      batch = makeBatch(items.map(({ activation }) => activation)),
      authorize = (challenge) =>
        authorizeWebAuthnBatch({
          manifest: batch.manifest,
          items: items.map((item, i) => ({ ...item, activation: batch.contexts[i] })),
          assertion: asserted(challenge),
          registration,
          policy,
          journal,
          permitCertificate: permits.certificate,
          permitKey: permits.privateKey,
          authorizeItem: () => true,
        });
    try {
      refuses(() => authorize(c.random()), { overall: 'INVALID', error: 'WEBAUTHN_CLIENT_DATA' });
      if (key === 'ml-dsa-44') {
        refuses(() => authorize(batch.hash), unsupportedCredential);
        return;
      }
      const authorized = authorize(batch.hash);
      assert.equal(authorized.length, 2);
      for (const { permit, activationEvidence } of authorized)
        assert.equal(
          verifyActivationEvidence(c.dcbor(activationEvidence), {
            permit: readControl(permit, 'OperationPermit', permits.certificate),
          }).activation,
          'EVIDENCE_VERIFIED',
        );
    } finally {
      journal.close();
    }
  });

for (const key of ['ml-dsa-65', 'ml-dsa-87', 'ml-dsa-44'])
  test(`capability enrollment with an ${key} credential`, () => {
    const journal = new Journal(),
      { registration, asserted } = registered(key, c.generate().publicKey),
      capability = c.generate(),
      registry = new CapabilityRegistry({
        journal,
        certificate: controlKey('Synthetic RA').certificate,
        trustDomainID: c.random(),
      }),
      context = registry.challenge({
        registration,
        publicKey: capability.publicKey,
        expiresAt: c.now() + 3600,
      }),
      enroll = (challenge) => registry.enroll(context, asserted(challenge), registration),
      right = c.H('CapabilityEnrollment', context);
    try {
      refuses(() => enroll(c.random()), { overall: 'INVALID', error: 'WEBAUTHN_CLIENT_DATA' });
      if (key === 'ml-dsa-44') {
        refuses(() => enroll(right), unsupportedCredential);
        refuses(() => registry.active(registration), {
          overall: 'INVALID',
          error: 'CAPABILITY_INACTIVE',
        });
        return;
      }
      assert.equal(enroll(right).status, 'ACTIVE');
      assert.deepEqual(
        c.spki(registry.active(registration).publicKey),
        c.spki(capability.publicKey),
      );
    } finally {
      journal.close();
    }
  });

test('the accepted activation bodies are inside the limits of the CDDL', () => {
  const cddl = readFileSync(new URL('./schemas.cddl', import.meta.url), 'utf8');
  const limits = (rule) => {
    const [, body] = cddl.match(new RegExp(`\\n${rule} = \\{([^}]*)\\}`));
    return [...body.matchAll(/(\w+): bstr \.size \((\d+)\.\.(\d+)\)/g)].map(
      ([, field, least, most]) => [field, Number(least), Number(most)],
    );
  };
  const assertion = limits('webauthn-assertion-body'),
    credential = limits('webauthn-activation-credential'),
    inside = (value, rule) => {
      for (const [field, least, most] of rule)
        assert.ok(value[field].length >= least && value[field].length <= most, field);
    };
  assert.deepEqual(
    assertion.map(([field]) => field),
    ['credentialID', 'clientDataJSON', 'authenticatorData', 'signature'],
  );
  assert.deepEqual(credential, [['publicKeyDER', 1, 2614]]);
  assert.deepEqual(assertion.at(-1), ['signature', 1, 4627]);
  const accepted = corpus.activations.filter(({ expected }) => !expected.overall);
  assert.ok(accepted.some(({ key }) => key === 'ml-dsa-87'));
  for (const row of accepted) {
    const { evidence } = activation(row);
    inside(evidence.assertion, assertion);
    if (evidence.credential !== 'PASSKEY_PARENT') inside(evidence.credential, credential);
  }
});

// The clock is one day before the deadline of tier A, and the relying party's own deadline for
// ecdsa-p256 is already past.
const T0 = CLASSICAL_TIER_DEADLINES.A - 86_400,
  classicalDeadlines = { 'ecdsa-p256': T0 - 60 };
const withoutPoE = (role) => (error) =>
  error.code === 'CLASSICAL_DEADLINE_NO_POE' &&
  error.overall === 'INDETERMINATE' &&
  error.classicalSignature?.role === role;

for (const credentialAlgorithm of ['ml-dsa-65', 'ml-dsa-87'])
  test(`a package with an ${credentialAlgorithm} activation has no classical deadline`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
    const { bundle, trust, verification } = await runDemo({ credentialAlgorithm }),
      asked = [];
    const result = verifySignaturePackage(bundle, {
      ...trust,
      classicalDeadlines,
      classicalCoverage: (query) => void asked.push(query.role),
    });
    assert.equal(result.overall, verification.overall);
    assert.deepEqual(asked, []);
    const control = await runDemo();
    assert.throws(
      () => verifySignaturePackage(control.bundle, { ...control.trust, classicalDeadlines }),
      withoutPoE('WEBAUTHN_ACTIVATION'),
    );
  });

for (const credentialAlgorithm of ['ml-dsa-65', 'ml-dsa-87'])
  test(`the P-256 signature under an ${credentialAlgorithm} parent credential keeps its deadline`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
    const { evidence, trust, bundle, packageTrust, packageVerification } = await runPasskeyDemo({
      authenticator: examplePasskey({ credentialAlgorithm }),
    });
    assert.equal(verifyPasskeyOperation(evidence, trust).cryptographicValidity, 'VALID');
    assert.throws(
      () => verifyPasskeyOperation(evidence, { ...trust, classicalDeadlines }),
      withoutPoE('PASSKEY_RAW_SIGNATURE'),
    );
    const roles = [];
    const covered = verifySignaturePackage(bundle, {
      ...packageTrust,
      classicalDeadlines,
      classicalCoverage: ({ role }) => {
        roles.push(role);
        return { coverUpperBound: T0 - 61 };
      },
    });
    assert.equal(covered.overall, packageVerification.overall);
    assert.equal(roles.includes('WEBAUTHN_ACTIVATION'), false);
    assert.ok(roles.length > 0);
    assert.throws(
      () => verifySignaturePackage(bundle, { ...packageTrust, classicalDeadlines }),
      (error) => error.code === 'CLASSICAL_DEADLINE_NO_POE' && error.overall === 'INDETERMINATE',
    );
  });

function offeredRegistration(challenge, { idLength = 32, key } = {}) {
  const id = Buffer.alloc(idLength, 1);
  const head = Buffer.alloc(55);
  c.sha256(Buffer.from(rpID)).copy(head);
  head[32] = 0x45;
  head.writeUInt16BE(idLength, 53);
  const authData = Buffer.concat([
    head,
    id,
    encode(key ?? make.coseKey(make.key('ml-dsa-65').publicKey)),
  ]);
  return {
    type: 'public-key',
    id: c.b64u(id),
    rawId: c.b64u(id),
    response: {
      clientDataJSON: c.b64u(
        Buffer.from(
          JSON.stringify({
            type: 'webauthn.create',
            challenge: c.b64u(challenge),
            origin,
          }),
        ),
      ),
      attestationObject: c.b64u(
        encode(
          new Map([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ]),
        ),
      ),
    },
  };
}

test('WebAuthn registration caps the credential ID at 1023 bytes', () => {
  const challenge = c.random(),
    options = { challenge, origin, rpID };
  const accepted = webauthn.verifyRegistration(
    offeredRegistration(challenge, { idLength: 1023 }),
    options,
  );
  assert.equal(accepted.credentialID.length, 1023);
  const refused = offeredRegistration(challenge, { idLength: 1024 });
  assert.deepEqual(
    [
      reasonOf(() => webauthn.verifyRegistration(refused, options)),
      reasonOf(() => webauthn.verifyRegistration(refused, { ...options, challenge: c.random() })),
    ],
    ['INVALID/ATTESTED_CREDENTIAL_ID', 'INVALID/WEBAUTHN_CLIENT_DATA'],
  );
});

test('WebAuthn registration checks the list of offered credential algorithms', () => {
  const challenge = c.random(),
    options = { challenge, origin, rpID };
  const supported = offeredRegistration(challenge);
  const unsupported = offeredRegistration(challenge, {
    key: make.coseKey(make.key('ml-dsa-44').publicKey),
  });
  const read = (response, pubKeyCredParams, extra = {}) =>
    reasonOf(() =>
      webauthn.verifyRegistration(response, { ...options, pubKeyCredParams, ...extra }),
    );
  assert.equal(read(supported, [-49]), 'VALID');
  assert.equal(read(supported), 'VALID');
  assert.equal(read(unsupported, [-48]), 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM');
  assert.deepEqual(
    [
      read(supported, [-50]),
      read(unsupported, [-49]),
      read(supported, [-50], { challenge: c.random() }),
      ...[null, [], [-49, -49], ['-49'], [-49.5]].map((list) => read(supported, list)),
    ],
    [
      'INVALID/WEBAUTHN_CREDENTIAL_ALGORITHM_NOT_OFFERED',
      'INVALID/WEBAUTHN_CREDENTIAL_ALGORITHM_NOT_OFFERED',
      'INVALID/WEBAUTHN_CLIENT_DATA',
      ...Array(5).fill('INVALID/WEBAUTHN_REGISTRATION_OPTIONS'),
    ],
  );
});

function assertionReader() {
  const challenge = c.random();
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.get',
      challenge: c.b64u(challenge),
      origin,
    }),
  );
  const authenticatorData = Buffer.concat([
    c.sha256(Buffer.from(rpID)),
    Buffer.from([5, 0, 0, 0, 1]),
  ]);
  const data = Buffer.concat([authenticatorData, c.sha256(clientDataJSON)]);
  const read = (publicKey, signature, extra = {}) =>
    reasonOf(() =>
      webauthn.verifyAssertionBytes(
        { credentialID: Buffer.alloc(32), clientDataJSON, authenticatorData, signature },
        { publicKey, backupEligible: false },
        { challenge, origin, rpID, ...extra },
      ),
    );
  return { data, read };
}

test('WebAuthn assertion checks signature bytes before deferring an unsupported key', () => {
  const { data, read } = assertionReader();
  const pair = make.key('ml-dsa-44');
  assert.equal(
    read(pair.publicKey, sign(null, data, pair.privateKey)),
    'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM',
  );
  assert.deepEqual(
    [
      ...[null, Buffer.alloc(0), 'text'].map((sig) => read(pair.publicKey, sig)),
      read(pair.publicKey, null, { challenge: c.random() }),
    ],
    [
      'INVALID/ASSERTION_SIGNATURE',
      'INVALID/ASSERTION_SIGNATURE',
      'INVALID/ASSERTION_SIGNATURE',
      'INVALID/WEBAUTHN_CLIENT_DATA',
    ],
  );
});

test('WebAuthn assertion requires an asymmetric key object', () => {
  const { data, read } = assertionReader();
  const pair = make.key('ml-dsa-65');
  const signature = sign(null, data, pair.privateKey);
  assert.equal(read(pair.publicKey, signature), 'VALID');
  assert.equal(read(pair.privateKey, signature), 'VALID');
  assert.deepEqual(
    [
      ...[null, {}, { type: 'public' }, createSecretKey(Buffer.alloc(32))].map((key) =>
        read(key, signature),
      ),
      read(null, signature, { challenge: c.random() }),
    ],
    [...Array(4).fill('INVALID/NOT_SIGNING_KEY'), 'INVALID/WEBAUTHN_CLIENT_DATA'],
  );
});

test('an unknown COSE algorithm still requires an integer or text key type', () => {
  const key = (type) =>
    new Map([
      [1, type],
      [3, -70000],
    ]);
  const read = (type) => reasonOf(() => webauthn.cosePublicKey(key(type)));
  for (const type of [2, 'synthetic'])
    assert.equal(read(type), 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM');
  const challenge = c.random();
  const registration = offeredRegistration(challenge, { key: key(null) });
  assert.deepEqual(
    [
      ...[null, false, [], Buffer.from('key'), new Map()].map(read),
      reasonOf(() =>
        webauthn.verifyRegistration(registration, { challenge: c.random(), origin, rpID }),
      ),
    ],
    [...Array(5).fill('INVALID/COSE_KEY'), 'INVALID/WEBAUTHN_CLIENT_DATA'],
  );
});

test('an unknown packed algorithm refuses establishment-only certificate keys', () => {
  const challenge = c.random();
  const row = corpus.cases.find(({ id }) => id === 'ml-dsa-65-below-ml-dsa-65');
  const registration = make.registration(row, challenge);
  const base = decode(c.unb64u(registration.response.attestationObject));
  const attStmt = base.get('attStmt');
  attStmt.set('alg', -70000);
  const leaf = attStmt.get('x5c')[0];
  const [tbs, algorithm] = c.parseDER(leaf).children;
  const withKey = (type) => {
    const fields = tbs.children.map(({ raw }) => raw);
    fields[6] = c.spki(generateKeyPairSync(type).publicKey);
    const body = c.seq(...fields);
    return c.seq(body, algorithm.raw, c.bit(c.sign(body, make.key('ml-dsa-65-root').privateKey)));
  };
  const verify = (cert, extra = {}) => {
    attStmt.set('x5c', [cert]);
    const response = { ...registration.response, attestationObject: c.b64u(encode(base)) };
    return reasonOf(() =>
      webauthn.verifyRegistration(
        { ...registration, response },
        {
          challenge,
          origin,
          rpID,
          at,
          attestationRoots: make.roots(row),
          ...extra,
        },
      ),
    );
  };
  assert.equal(verify(leaf), 'UNSUPPORTED/ATTESTATION_ALGORITHM_UNSUPPORTED');
  assert.deepEqual(
    [
      ...['x25519', 'x448', 'ml-kem-768'].map((type) => verify(withKey(type))),
      verify(withKey('x25519'), { challenge: c.random() }),
    ],
    [...Array(3).fill('INVALID/ATTESTATION_ALGORITHM_UNSUPPORTED'), 'INVALID/WEBAUTHN_CLIENT_DATA'],
  );
});

test('a generated signing key conflicts with an unselected parent algorithm', () => {
  const row = corpus.creation.find(({ id }) => id === 'P-256-parent-credential');
  const challenge = c.random();
  const read = (generated, damage = false, { status, roots, members = [] } = {}) => {
    const { input, attestationPolicy } = make.creation(
      {
        ...row,
        generated,
        statement: { alg: -9 },
        status,
      },
      challenge,
      version,
      rawExtension(version),
    );
    const { response } = input.ceremony;
    const object = decode(c.unb64u(response.attestationObject));
    const auth = object.get('authData');
    const start = 55 + auth.readUInt16BE(53);
    const { value: cose, bytesRead } = decode(auth.subarray(start), { allowTrailing: true });
    cose.set(3, -9);
    for (const [label, change] of members) cose.set(label, change(cose.get(label)));
    const changed = Buffer.concat([
      auth.subarray(0, start),
      encode(cose),
      auth.subarray(start + bytesRead),
    ]);
    object.set('authData', changed);
    const statement = object.get('attStmt');
    statement.set(
      'sig',
      sign(
        'sha256',
        Buffer.concat([changed, c.sha256(c.unb64u(response.clientDataJSON))]),
        make.key('attestation').privateKey,
      ),
    );
    response.attestationObject = c.b64u(encode(object));
    if (damage) withFault(input, generationFaults['the statement of the generated key'][1]);
    if (roots) attestationPolicy.roots = roots;
    return reasonOf(() =>
      verifySigningKeyGeneration(input, {
        challenge,
        origin,
        rpID,
        version,
        algorithms: [-9],
        attestationPolicy,
        at,
      }),
    );
  };
  assert.equal(read('other'), 'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM');
  // Under an algorithm that is not registered, another key type, curve or coordinate is not known to
  // be the same key.
  const unregistered = [3, () => -70000];
  assert.equal(
    read('credential', false, { members: [unregistered] }),
    'INVALID/RAW_KEY_ROLE_COLLISION',
  );
  const another = (value) =>
    Buffer.concat([value.subarray(0, -1), Buffer.from([value.at(-1) ^ 1])]);
  for (const member of [
    [1, () => 'synthetic'],
    [-1, () => 2],
    [-2, another],
    [-3, another],
    [-3, () => true],
  ])
    assert.equal(
      read('credential', false, { members: [unregistered, member] }),
      'UNSUPPORTED/UNSUPPORTED_CREDENTIAL_ALGORITHM',
      `member ${member[0]}`,
    );
  assert.deepEqual(
    [
      read('credential'),
      read('credential', true),
      read('credential', false, { status: { [row.child]: 'revoked' } }),
      read('credential', false, { roots: [make.certificate('root-87')] }),
    ],
    [
      'INVALID/RAW_KEY_ROLE_COLLISION',
      'INVALID/RAW_ATTESTATION_SIGNATURE',
      'INVALID/KEY_ATTESTATION_REVOKED',
      'INVALID/KEY_ATTESTATION_UNTRUSTED_ROOT',
    ],
  );
});

test('the Ed25519 point helper reads a signature string as its UTF-8 bytes', () => {
  const key = make.key('ed25519').publicKey,
    small = Buffer.concat([Buffer.from([1]), Buffer.alloc(63)]);
  assert.equal(hasSmallOrderPoint(key, 'not a byte string'), false);
  assert.equal(hasSmallOrderPoint(key, 'a'.repeat(64)), false);
  assert.equal(hasSmallOrderPoint(key, small), true);
  assert.equal(hasSmallOrderPoint(key, small.toString()), true);
});

test('an unknown attestation key does not hide what else is wrong with a generated key', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  const own = structuredClone(corpus);
  own.keys.unknown = { algorithm: '1.3.6.1.5.5.7.6.36', octets: 1584 };
  for (const id of ['leaf-attestation', 'leaf-attestation-other'])
    own.certificates[id] = { ...own.certificates[id], key: 'unknown' };
  const read = (source, change, changePolicy = () => {}, status) => {
    const made = packedAttestations(source, { rpID, origin }),
      row = source.creation.find(({ id }) => id === 'P-256-parent-credential'),
      challenge = c.random(),
      { input, attestationPolicy } = made.creation(
        { ...row, status },
        challenge,
        version,
        rawExtension(version),
      );
    changePolicy(attestationPolicy);
    return reasonOf(() =>
      verifySigningKeyGeneration(change ? withFault(input, change) : input, {
        challenge,
        origin,
        rpID,
        version,
        algorithms: [-9],
        attestationPolicy,
      }),
    );
  };
  const unsupported = 'UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED',
    noModel = (policy) => (policy.models = []),
    algorithm = ({ statement }) => statement.set('alg', -8),
    [aaguid, changeAAGUID] = generationFaults['the AAGUID of the generated key'];
  assert.equal(read(corpus), 'VALID');
  assert.equal(read(own), unsupported);
  for (const source of [corpus, own]) {
    assert.equal(read(source, undefined, noModel), 'INVALID/RAW_AUTHENTICATOR_MODEL_POLICY');
    assert.equal(read(source, algorithm), 'INVALID/RAW_ATTESTATION_ALGORITHM');
    assert.equal(read(source, changeAAGUID), 'INVALID/' + aaguid);
  }
});
