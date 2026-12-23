import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import {
  D,
  H,
  b64u,
  dcbor,
  decodeCBOR,
  equal,
  generate,
  publicFromDER,
  random,
  sha256,
  sign,
  spki,
  unb64u,
  verify,
} from './core.mjs';
import { makeBatch } from './lifecycle.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { createSignaturePackage, verifySignaturePackage } from './evidence.mjs';
import { verifyPasskeyOperation } from './passkey-credentials.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  activationEvidenceCommitment,
  activationEvidenceLeaves,
  decodeActivationEvidence,
  requireParentCounterOrder,
  verifyActivationEvidence,
} from './activation-evidence.mjs';
import { createVerifier } from './sdk/index.mjs';
import { runDemo } from './demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { runDocumentDemo } from './document-demo.mjs';
import { Journal, readControl } from './state.mjs';
import { signCMS } from './pki.mjs';
import {
  OrganizationDelegationApplication,
  OrganizationDelegationVerifier,
} from './organization-delegation.mjs';
import { createOrganizationFixture, ORGANIZATION_PLAN } from './organization-delegation-fixtures.mjs';
import { createOrganizationHistorySource, createOrganizationHistoryVerifier } from './sdk/index.mjs';
import { loadOrganizationHistoryVectorCorpus } from './verify-organization-vectors.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { frozenLegacyCase } from './mdoc-legacy-composed-fixtures.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';

const origin = 'https://sign.example',
  rpID = 'sign.example';

function signedAssertion({
  key,
  credentialID,
  challenge,
  clientOrigin = origin,
  clientRpID = rpID,
  flags = 5,
  counter = 1,
}) {
  const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge: b64u(challenge), origin: clientOrigin, crossOrigin: false }),
    ),
    count = Buffer.alloc(4);
  count.writeUInt32BE(counter);
  const authenticatorData = Buffer.concat([sha256(Buffer.from(clientRpID)), Buffer.from([flags]), count]);
  return {
    credentialID,
    clientDataJSON,
    authenticatorData,
    signature: sign(Buffer.concat([authenticatorData, sha256(clientDataJSON)]), key.privateKey),
  };
}
function context(overrides = {}) {
  const at = Math.floor(Date.now() / 1000);
  return {
    schemaVersion: 1,
    trustDomainID: Buffer.alloc(32, 1),
    transactionID: Buffer.alloc(32, 2),
    operationID: random(),
    serverNonce: random(),
    policyHash: Buffer.alloc(64, 3),
    origin,
    rpID,
    audience: 'gateway',
    issuedAt: at,
    expiresAt: at + 60,
    ...overrides,
  };
}
// A body with a freshly recomputed commitment: only the verification of the body can fail.
function single({ key = classicalFixtureKey('ec'), activation = context(), ...options } = {}) {
  const credentialID = random(),
    evidence = {
      schemaVersion: 1,
      kind: 'WEBAUTHN_ASSERTION',
      assertion: signedAssertion({
        key,
        credentialID,
        challenge: H('ActivationContext', activation),
        ...options,
      }),
      credential: { publicKeyDER: spki(key.publicKey), backupEligible: false },
    };
  return {
    key,
    evidence,
    permit: {
      proofMode: 'HUMAN_WEBAUTHN',
      activation,
      activationEvidenceHash: activationEvidenceCommitment(evidence),
    },
  };
}
function batchFixture({ member = true } = {}) {
  const key = classicalFixtureKey('ec'),
    batch = makeBatch([context(), context()]),
    evidence = {
      schemaVersion: 1,
      kind: 'WEBAUTHN_BATCH_ASSERTION',
      manifest: batch.manifest,
      assertion: signedAssertion({ key, credentialID: random(), challenge: batch.hash }),
      credential: { publicKeyDER: spki(key.publicKey), backupEligible: false },
    };
  return {
    evidence,
    permit: {
      proofMode: 'HUMAN_WEBAUTHN',
      activation: member ? batch.contexts[1] : { ...context(), batchHash: batch.hash },
      activationEvidenceHash: activationEvidenceCommitment(evidence),
    },
  };
}
const code = (expected, overall = 'INVALID') => (error) => {
  assert.equal(error.code, expected);
  assert.equal(verificationOutcome(error).overall, overall);
  return true;
};
const verifyBody = (evidence, permit, parent) =>
  verifyActivationEvidence(dcbor(evidence), { permit, parent });

test('a single WebAuthn body verifies against its permit commitment', () => {
  const { evidence, permit } = single();
  assert.deepEqual(verifyBody(evidence, permit), {
    kind: 'WEBAUTHN_ASSERTION',
    activation: 'EVIDENCE_VERIFIED',
    activationCredential: 'PERMIT_AUTHORITY_ATTESTED',
    counter: 1,
  });
});

test('a one-byte change in each committed field fails the commitment', () => {
  for (const field of ['credentialID', 'clientDataJSON', 'authenticatorData', 'signature']) {
    const { evidence, permit } = single();
    const changed = Buffer.from(evidence.assertion[field]);
    changed[changed.length - 1] ^= 1;
    const body = { ...evidence, assertion: { ...evidence.assertion, [field]: changed } };
    assert.throws(() => verifyBody(body, permit), code('ACTIVATION_EVIDENCE_HASH'), field);
  }
});

test('a commitment failure does not hide a failed body, and both are evaluated', () => {
  const { evidence, permit } = single();
  const signature = Buffer.from(evidence.assertion.signature);
  signature[signature.length - 1] ^= 1;
  const body = { ...evidence, assertion: { ...evidence.assertion, signature } };
  assert.throws(
    () => verifyBody(body, permit),
    (error) => {
      assert.equal(error.code, 'ACTIVATION_EVIDENCE_HASH');
      assert.deepEqual(error.failures, ['ACTIVATION_EVIDENCE_HASH', 'ASSERTION_SIGNATURE']);
      return true;
    },
  );
});

test('a recommitted body with a wrong challenge, origin, RP ID, UV flag or signature is INVALID', () => {
  const cases = [
    ['challenge', { challenge: random(64) }, 'WEBAUTHN_CLIENT_DATA'],
    ['origin', { clientOrigin: 'https://other.example' }, 'WEBAUTHN_CLIENT_DATA'],
    ['RP ID', { clientRpID: 'other.example' }, 'RP_ID_HASH'],
    ['user verification', { flags: 1 }, 'USER_VERIFICATION_REQUIRED'],
    ['user presence', { flags: 4 }, 'USER_PRESENCE_REQUIRED'],
    ['signature key', { key: classicalFixtureKey('ec') }, 'ASSERTION_SIGNATURE'],
  ];
  for (const [name, options, expected] of cases) {
    const activation = context();
    const fixture =
      name === 'signature key'
        ? (() => {
            const value = single({ activation });
            const other = classicalFixtureKey('ec');
            value.evidence.credential.publicKeyDER = spki(other.publicKey);
            value.permit.activationEvidenceHash = activationEvidenceCommitment(value.evidence);
            return value;
          })()
        : (() => {
            const key = classicalFixtureKey('ec');
            const credentialID = random();
            const evidence = {
              schemaVersion: 1,
              kind: 'WEBAUTHN_ASSERTION',
              assertion: signedAssertion({
                key,
                credentialID,
                challenge: H('ActivationContext', activation),
                ...options,
              }),
              credential: { publicKeyDER: spki(key.publicKey), backupEligible: false },
            };
            return {
              evidence,
              permit: {
                proofMode: 'HUMAN_WEBAUTHN',
                activation,
                activationEvidenceHash: activationEvidenceCommitment(evidence),
              },
            };
          })();
    assert.throws(() => verifyBody(fixture.evidence, fixture.permit), code(expected), name);
  }
  const { evidence, permit } = single();
  evidence.credential.backupEligible = true;
  permit.activationEvidenceHash = activationEvidenceCommitment(evidence);
  assert.throws(() => verifyBody(evidence, permit), code('BACKUP_ELIGIBILITY_CHANGED'));
});

// ECDSA public-key recovery on P-256. For one signature and message there are two
// candidate keys (the two points with x = r); this returns the one that is not `publicKey`.
const P256 = {
  p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  a: 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn,
  b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  G: [
    0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
    0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
  ],
};
const mod = (value, m) => ((value % m) + m) % m;
function power(base, exponent, m) {
  let result = 1n;
  for (base = mod(base, m); exponent > 0n; exponent >>= 1n, base = (base * base) % m)
    if (exponent & 1n) result = (result * base) % m;
  return result;
}
const inverse = (value, m) => power(value, m - 2n, m);
function addPoints(P, Q) {
  if (!P) return Q;
  if (!Q) return P;
  const { p, a } = P256;
  if (P[0] === Q[0] && mod(P[1] + Q[1], p) === 0n) return null;
  const slope =
    P[0] === Q[0]
      ? mod((3n * P[0] * P[0] + a) * inverse(2n * P[1], p), p)
      : mod((Q[1] - P[1]) * inverse(mod(Q[0] - P[0], p), p), p);
  const x = mod(slope * slope - P[0] - Q[0], p);
  return [x, mod(slope * (P[0] - x) - P[1], p)];
}
function multiplyPoint(k, P) {
  let result = null;
  for (; k > 0n; k >>= 1n, P = addPoints(P, P)) if (k & 1n) result = addPoints(result, P);
  return result;
}
const integer = (bytes) => BigInt('0x' + Buffer.from(bytes).toString('hex'));
const coordinate = (value) => Buffer.from(value.toString(16).padStart(64, '0'), 'hex');
function derSignature(signature) {
  assert.equal(signature[0], 0x30);
  const values = [];
  for (let offset = 2, i = 0; i < 2; i++) {
    assert.equal(signature[offset], 0x02);
    const length = signature[offset + 1];
    values.push(integer(signature.subarray(offset + 2, offset + 2 + length)));
    offset += 2 + length;
  }
  return values;
}
function otherVerifyingKey(publicKey, message, signature) {
  const { p, a, b, n, G } = P256;
  const [r, s] = derSignature(signature);
  const e = integer(sha256(message));
  const rhs = mod(r * r * r + a * r + b, p);
  const y = power(rhs, (p + 1n) / 4n, p);
  assert.equal((y * y) % p, rhs);
  const own = publicKey.export({ format: 'jwk' });
  const candidates = [y, p - y].map((value) =>
    multiplyPoint(
      inverse(r, n),
      addPoints(multiplyPoint(s, [r, value]), multiplyPoint(mod(-e, n), G)),
    ),
  );
  const isOwn = (Q) =>
    equal(coordinate(Q[0]), unb64u(own.x)) && equal(coordinate(Q[1]), unb64u(own.y));
  assert.equal(candidates.filter(isOwn).length, 1);
  const other = candidates.find((Q) => !isOwn(Q));
  return createPublicKey({
    key: { kty: 'EC', crv: 'P-256', x: b64u(coordinate(other[0])), y: b64u(coordinate(other[1])) },
    format: 'jwk',
  });
}

test('the commitment is the documented formula over the assertion and its credential', () => {
  const credentialHash = (evidence) =>
    H('WebAuthnActivationCredential', {
      publicKeyDER: evidence.credential.publicKeyDER,
      backupEligible: evidence.credential.backupEligible,
    });
  const { evidence } = single();
  assert(
    equal(
      activationEvidenceCommitment(evidence),
      H('WebAuthnActivationEvidence', {
        assertionHash: H('WebAuthnAssertion', evidence.assertion),
        credentialHash: credentialHash(evidence),
      }),
    ),
  );
  const batch = batchFixture().evidence;
  assert(
    equal(
      activationEvidenceCommitment(batch),
      H('BatchActivationEvidence', {
        batchHash: H('ActivationBatch', { schemaVersion: 1, contexts: batch.manifest.contexts }),
        assertionHash: H('WebAuthnAssertion', batch.assertion),
        credentialHash: credentialHash(batch),
      }),
    ),
  );
});

test('another public key that verifies the same assertion fails the commitment', () => {
  for (const { evidence, permit } of [single(), batchFixture()]) {
    const { assertion } = evidence;
    const message = Buffer.concat([assertion.authenticatorData, sha256(assertion.clientDataJSON)]);
    const other = otherVerifyingKey(
      publicFromDER(evidence.credential.publicKeyDER),
      message,
      assertion.signature,
    );
    // The recovered key is a different key and verifies the unchanged assertion.
    assert(!equal(spki(other), evidence.credential.publicKeyDER));
    assert(verify(message, assertion.signature, other));
    assert.doesNotThrow(() => verifyBody(evidence, permit), evidence.kind);
    const substituted = {
      ...evidence,
      credential: { publicKeyDER: spki(other), backupEligible: evidence.credential.backupEligible },
    };
    // Only the commitment fails: the body itself verifies under the substituted key.
    assert.throws(
      () => verifyBody(substituted, permit),
      (error) => {
        assert.equal(error.code, 'ACTIVATION_EVIDENCE_HASH');
        assert.equal(verificationOutcome(error).overall, 'INVALID');
        assert.deepEqual(error.failures, ['ACTIVATION_EVIDENCE_HASH']);
        return true;
      },
      evidence.kind,
    );
  }
});

test('a changed backup eligibility fails the commitment', () => {
  for (const { evidence, permit } of [single(), batchFixture()]) {
    const flipped = {
      ...evidence,
      credential: { ...evidence.credential, backupEligible: !evidence.credential.backupEligible },
    };
    assert.throws(
      () => verifyBody(flipped, permit),
      (error) => {
        assert.equal(error.code, 'ACTIVATION_EVIDENCE_HASH');
        assert.deepEqual(error.failures, ['ACTIVATION_EVIDENCE_HASH', 'BACKUP_ELIGIBILITY_CHANGED']);
        return true;
      },
      evidence.kind,
    );
  }
});

test('batch bodies verify the manifest, membership and batch challenge', () => {
  const valid = batchFixture();
  assert.equal(
    verifyBody(valid.evidence, valid.permit).activationCredential,
    'PERMIT_AUTHORITY_ATTESTED',
  );
  const outsider = batchFixture({ member: false });
  assert.throws(() => verifyBody(outsider.evidence, outsider.permit), code('BATCH_MEMBERSHIP'));
  const changed = batchFixture();
  const contexts = [...changed.evidence.manifest.contexts];
  contexts[0] = { ...contexts[0], audience: 'other' };
  assert.throws(
    () =>
      verifyBody(
        { ...changed.evidence, manifest: { schemaVersion: 1, contexts } },
        changed.permit,
      ),
    code('ACTIVATION_EVIDENCE_HASH'),
  );
  const member = batchFixture();
  assert.throws(
    () => verifyBody({ ...member.evidence, kind: 'WEBAUTHN_ASSERTION' }, member.permit),
    code('ACTIVATION_EVIDENCE_SHAPE'),
  );
  const { manifest, ...withoutManifest } = member.evidence;
  assert.ok(manifest);
  assert.throws(
    () => verifyBody({ ...withoutManifest, kind: 'WEBAUTHN_ASSERTION' }, member.permit),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
  const { evidence, permit } = single();
  const batch = makeBatch([context()]);
  assert.throws(
    () =>
      verifyBody(
        { ...evidence, kind: 'WEBAUTHN_BATCH_ASSERTION', manifest: batch.manifest },
        permit,
      ),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
});

test('shape, kind and proofMode rules', () => {
  const { evidence, permit } = single();
  for (const body of [
    { ...evidence, extra: true },
    { ...evidence, schemaVersion: 2 },
    { ...evidence, kind: 'MDOC_PRESENTATION' },
    { ...evidence, assertion: { ...evidence.assertion, authenticatorData: Buffer.alloc(36) } },
    { ...evidence, credential: { publicKeyDER: Buffer.from('not a key'), backupEligible: false } },
  ])
    assert.throws(() => verifyBody(body, permit), code('ACTIVATION_EVIDENCE_SHAPE'));
  assert.throws(
    () => verifyActivationEvidence(Buffer.from([0xa0, 0x00]), { permit }),
    code('ACTIVATION_EVIDENCE_SHAPE'),
  );
  assert.throws(
    () => verifyBody({ ...evidence, credential: 'PASSKEY_PARENT' }, permit),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
  for (const proofMode of ['HUMAN_SESSION', 'WORKLOAD'])
    assert.throws(
      () => verifyBody(evidence, { ...permit, proofMode }),
      code('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED'),
    );
  // HUMAN_MDOC defines an MDOC_PRESENTATION body, so a WebAuthn body is the wrong kind.
  assert.throws(
    () => verifyBody(evidence, { ...permit, proofMode: 'HUMAN_MDOC' }),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
  assert.throws(
    () => verifyActivationEvidence(undefined, { permit }),
    code('ECP_MISSING_OBJECT', 'INDETERMINATE'),
  );
  assert.equal(decodeActivationEvidence(dcbor(evidence)).kind, 'WEBAUTHN_ASSERTION');
});

test('an organization plan admits no ActivationEvidence body', () => {
  const { evidence } = single();
  const policy = { documentEvidence: { organizationAuthorization: true } };
  assert.deepEqual(activationEvidenceLeaves(undefined, { policy }), []);
  assert.throws(
    () => activationEvidenceLeaves(evidence, { policy }),
    code('ACTIVATION_EVIDENCE_DUPLICATE'),
  );
  assert.throws(
    () => activationEvidenceLeaves(evidence, { policy: { organizationDelegation: {} } }),
    code('ACTIVATION_EVIDENCE_DUPLICATE'),
  );
});

test('PSCP signature counters: the raw-signing counter follows the activation counter', () => {
  for (const [activation, raw] of [
    [0, 0],
    [7, 8],
    [0, 3],
  ])
    assert.doesNotThrow(() => requireParentCounterOrder(activation, raw), `${activation}/${raw}`);
  for (const [activation, raw] of [
    [7, 7],
    [7, 6],
    [7, 0],
  ])
    assert.throws(
      () => requireParentCounterOrder(activation, raw),
      code('SIGN_COUNT_ROLLBACK'),
      `${activation}/${raw}`,
    );
});

const leaves = (bundle) => Object.fromEntries(bundle.objects.map((o) => [o.type, o.payload]));
function replaceLeaf(bundle, type, payload) {
  const objects = bundle.objects.filter((o) => o.type !== type);
  if (payload) objects.push(evidenceLeaf(type, payload));
  return createEvidencePackage(bundle.plan.profile, objects);
}
function changedBody(payload, edit) {
  const body = decodeCBOR(payload);
  edit(body);
  return dcbor(body);
}

for (const format of ['CMS', 'MDOC'])
  test(`${format} WebAuthn package: verified body, absent body and changed commitment`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const { bundle, trust } =
      format === 'CMS' ? await runDemo() : await runFoundationDemo();
    const verifier = createVerifier({ format, trust });
    const valid = verifier.verify(dcbor(bundle));
    assert.equal(valid.overall, 'VALID');
    assert.equal(valid.activation, 'EVIDENCE_VERIFIED');
    assert.equal(valid.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
    const absent = verifier.verify(dcbor(replaceLeaf(bundle, 'ActivationEvidence')));
    assert.equal(absent.overall, 'INDETERMINATE');
    assert.equal(absent.reason, 'ECP_MISSING_OBJECT');
    assert.deepEqual(absent.dimensions.authorization, {
      overall: 'INDETERMINATE',
      reason: 'ECP_MISSING_OBJECT',
    });
    const payload = leaves(bundle).ActivationEvidence;
    const changed = verifier.verify(
      dcbor(
        replaceLeaf(
          bundle,
          'ActivationEvidence',
          changedBody(payload, (body) => (body.assertion.credentialID[0] ^= 1)),
        ),
      ),
    );
    assert.equal(changed.overall, 'INVALID');
    assert.equal(changed.reason, 'ACTIVATION_EVIDENCE_HASH');
    assert.deepEqual(changed.dimensions.authorization, {
      overall: 'INVALID',
      reason: 'ACTIVATION_EVIDENCE_HASH',
    });
    const parent = verifier.verify(
      dcbor(
        replaceLeaf(
          bundle,
          'ActivationEvidence',
          changedBody(payload, (body) => (body.credential = 'PASSKEY_PARENT')),
        ),
      ),
    );
    assert.equal(parent.reason, 'ACTIVATION_EVIDENCE_KIND');
    const malformed = verifier.verify(
      dcbor(replaceLeaf(bundle, 'ActivationEvidence', Buffer.from('not a body'))),
    );
    assert.equal(malformed.overall, 'INVALID');
    assert.equal(malformed.reason, 'ACTIVATION_EVIDENCE_SHAPE');
  });

test('CMS PSCP package: the parent credential is anchored by the certified binding', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const { bundle, packageTrust, packageVerification, evidence, trust, verification } =
    await runPasskeyDemo({ version: 'previewSign5-2026-09-09', algorithm: -9 });
  assert.equal(packageVerification.activation, 'EVIDENCE_VERIFIED');
  assert.equal(packageVerification.activationCredential, 'CERTIFIED_BINDING');
  assert.equal(verification.activationCredential, 'CERTIFIED_BINDING');
  assert.equal(decodeCBOR(leaves(bundle).ActivationEvidence).credential, 'PASSKEY_PARENT');
  const sdk = createVerifier({ format: 'CMS', trust: packageTrust }).verify(dcbor(bundle));
  assert.equal(sdk.overall, 'VALID');
  assert.equal(sdk.activationCredential, 'CERTIFIED_BINDING');
  // verifyPasskeyOperation verifies the activation assertion as well as the raw signature.
  assert.throws(
    () => verifyPasskeyOperation({ ...evidence, activationEvidence: undefined }, trust),
    code('ECP_MISSING_OBJECT', 'INDETERMINATE'),
  );
  const changed = changedBody(evidence.activationEvidence, (body) => (body.assertion.signature[8] ^= 1));
  assert.throws(
    () => verifyPasskeyOperation({ ...evidence, activationEvidence: changed }, trust),
    code('ACTIVATION_EVIDENCE_HASH'),
  );
  const keyed = changedBody(leaves(bundle).ActivationEvidence, (body) => {
    body.credential = { publicKeyDER: decodeCBOR(leaves(bundle).PasskeyRawEvidence).registration.publicKeyDER, backupEligible: false };
  });
  const result = createVerifier({ format: 'CMS', trust: packageTrust }).verify(
    dcbor(replaceLeaf(bundle, 'ActivationEvidence', keyed)),
  );
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'ACTIVATION_EVIDENCE_KIND');
  assert.throws(
    () => verifySignaturePackage(replaceLeaf(bundle, 'ActivationEvidence', keyed), packageTrust),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
});

test('retained mdoc PSCP package is judged after the tier A deadline of its ES256 evidence', (t) => {
  // The capture time, after the tier A deadline, with no post-quantum time evidence before it.
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const { bundle, trust, expected, historicalExpected } = frozenLegacyCase('passkey-certified');
  assert.throws(() => verifyMdocSignaturePackage(bundle, trust), (error) =>
    error.code === expected.reason && error.overall === expected.overall);
  assert.equal(historicalExpected.activation, 'EVIDENCE_VERIFIED');
  assert.equal(historicalExpected.activationCredential, 'CERTIFIED_BINDING');
});

test('organization document seal: OrganizationAuthorization is the body and a second body is refused', async () => {
  let fixture;
  await runDocumentDemo({ onComplete: (value) => (fixture = value) });
  const { bundle, trust } = fixture;
  const valid = createVerifier({ format: 'CMS', trust }).verify(dcbor(bundle));
  assert.equal(valid.overall, 'VALID');
  assert.equal(valid.activation, 'EVIDENCE_VERIFIED');
  assert.equal(valid.activationCredential, 'ORGANIZATION_AUTHORIZATION');
  assert.equal(bundle.objects.some((o) => o.type === 'ActivationEvidence'), false);
  const { evidence } = single();
  const extra = replaceLeaf(bundle, 'ActivationEvidence', dcbor(evidence));
  const result = createVerifier({ format: 'CMS', trust }).verify(dcbor(extra));
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'ACTIVATION_EVIDENCE_DUPLICATE');
  assert.equal(result.dimensions.authorization.reason, 'ACTIVATION_EVIDENCE_DUPLICATE');
  const values = leaves(bundle);
  assert.throws(
    () =>
      createSignaturePackage({
        document: values.Document,
        certificate: values.Certificate,
        registrationAuthorization: values.RegistrationAuthorization,
        sim: decodeCBOR(values.SIM),
        policy: decodeCBOR(values.SignaturePolicy),
        permit: values.OperationPermit,
        receipt: values.ExecutionReceipt,
        status: values.CertificateStatus,
        cms: values.CMS,
        activationEvidence: evidence,
        documentEvidence: {
          OrganizationAuthorization: values.OrganizationAuthorization,
          OrganizationAuthorizationStatus: values.OrganizationAuthorizationStatus,
          DocumentTimestamp: values.DocumentTimestamp,
        },
      }),
    code('ACTIVATION_EVIDENCE_DUPLICATE'),
  );
});

const withActivationBody = (bundle) =>
  createEvidencePackage(bundle.plan.profile, [
    ...bundle.objects,
    evidenceLeaf('ActivationEvidence', dcbor(single().evidence)),
  ]);
const planCheck = (result, check) => result.checks.find((row) => row.check === check);

test('organization delegation package: OrganizationAuthorization is the body and a second body is refused', async () => {
  const f = createOrganizationFixture(),
    journal = new Journal();
  try {
    const app = new OrganizationDelegationApplication(f.applicationOptions);
    const prepared = app.prepare(f.prepareInput());
    assert.equal(prepared.overall, 'VALID');
    f.persons.forEach((person, i) =>
      assert.equal(
        app.approve({
          operationID: f.operationID,
          personID: person.body.personID,
          ...f.assertion(prepared.request, i, { counter: 1 }),
        }).overall,
        'VALID',
      ),
    );
    assert.equal(app.authorize({ operationID: f.operationID }).overall, 'VALID');
    const executed = await app.execute({ operationID: f.operationID });
    assert.equal(executed.overall, 'VALID');
    const bundle = decodeCBOR(executed.bundle);
    assert.equal(bundle.plan.profile, ORGANIZATION_PLAN);
    assert.equal(bundle.objects.some((o) => o.type === 'ActivationEvidence'), false);
    const verifier = new OrganizationDelegationVerifier({ journal, readContext: f.readContext });
    const clean = verifier.verify({ bundle: executed.bundle });
    assert.equal(clean.overall, 'VALID', JSON.stringify(clean.checks));
    assert.equal(planCheck(clean, 'evidence-plan'), undefined);
    const extra = verifier.verify({ bundle: dcbor(withActivationBody(bundle)) });
    assert.equal(extra.overall, 'INVALID');
    assert.deepEqual(planCheck(extra, 'evidence-plan'), {
      check: 'evidence-plan',
      overall: 'INVALID',
      reason: 'ACTIVATION_EVIDENCE_DUPLICATE',
    });
  } finally {
    journal.close();
    f.close();
  }
});

test('organization history verification refuses a second activation body', (t) => {
  const corpus = loadOrganizationHistoryVectorCorpus();
  const entry = corpus.manifest.cases.find((value) => value.id === 'expired-issuer-scoped-successor');
  const fixture = corpus.input(entry);
  const source = createOrganizationHistorySource({
    configuration: fixture.configuration,
    publicationAuthority: fixture.publicationAuthority,
    readKnowledge: () => fixture.knowledge,
  });
  t.after(() => source.close());
  const verifier = createOrganizationHistoryVerifier({ source });
  const input = { originalBytes: fixture.originalBytes, evidenceRecord: fixture.evidenceRecord };
  const clean = verifier.verify(input);
  assert.deepEqual(clean, corpus.expected(entry));
  assert.equal(clean.overall, 'VALID');
  const extra = verifier.verify({
    ...input,
    originalBytes: dcbor(withActivationBody(decodeCBOR(fixture.originalBytes))),
  });
  assert.equal(extra.overall, 'INVALID');
  assert.deepEqual(planCheck(extra, 'plan'), {
    check: 'plan',
    overall: 'INVALID',
    reason: 'ACTIVATION_EVIDENCE_DUPLICATE',
  });
});

// The raw-signing assertion is signed again by the parent key with a chosen counter, and the
// receipt is signed again over its new raw proof. The permit and its activation body stay
// unchanged, and the retained registration counter is zero, so only the PSCP order of the two
// assertions of the parent credential decides the counter outcome.
test('PSCP package: a raw-signing counter not above the activation counter is INVALID SIGN_COUNT_ROLLBACK', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  let context;
  const { bundle, packageTrust } = await runPasskeyDemo({ onComplete: (value) => (context = value) });
  const values = leaves(bundle);
  const activationCounter = decodeCBOR(values.ActivationEvidence).assertion.authenticatorData.readUInt32BE(33);
  const raw = decodeCBOR(values.PasskeyRawEvidence),
    binding = decodeCBOR(values.PasskeySigningBinding),
    receipt = readControl(values.ExecutionReceipt, 'ExecutionReceipt', packageTrust.receiptCertificate);
  const baseline = createVerifier({ format: 'CMS', trust: packageTrust }).verify(dcbor(bundle));
  assert.equal(baseline.overall, 'VALID');
  assert.deepEqual(baseline.signatureCounters, {
    activation: activationCounter,
    rawSigning: unb64u(raw.assertion.response.authenticatorData).readUInt32BE(33),
  });
  assert(activationCounter >= 1);
  const withRawCounter = (counter) => {
    const clientDataJSON = unb64u(raw.assertion.response.clientDataJSON),
      authenticatorData = Buffer.from(unb64u(raw.assertion.response.authenticatorData));
    authenticatorData.writeUInt32BE(counter, 33);
    const signature = sign(
      Buffer.concat([authenticatorData, sha256(clientDataJSON)]),
      context.authenticator.parent.privateKey,
    );
    const assertion = {
      ...raw.assertion,
      response: {
        ...raw.assertion.response,
        authenticatorData: b64u(authenticatorData),
        signature: b64u(signature),
      },
    };
    const rawProofHash = H('PasskeyRawProof', {
      assertionHash: H('WebAuthnAssertion', {
        credentialID: raw.registration.credentialID,
        clientDataJSON,
        authenticatorData,
        signature,
      }),
      signatureHash: receipt.signatureHash,
      tbsHash: receipt.tbsHash,
      version: binding.version,
      algorithm: binding.algorithm,
    });
    const signedReceipt = signCMS(
      {
        content: D('ExecutionReceipt', { ...receipt, rawProofHash }),
        certificate: context.receiptControl.certificate,
      },
      context.receiptControl.privateKey,
    );
    return replaceLeaf(
      replaceLeaf(
        bundle,
        'PasskeyRawEvidence',
        dcbor({ assertion, registration: { ...raw.registration, counter: 0 } }),
      ),
      'ExecutionReceipt',
      signedReceipt,
    );
  };
  const control = withRawCounter(activationCounter + 1);
  const accepted = createVerifier({ format: 'CMS', trust: packageTrust }).verify(dcbor(control));
  assert.equal(accepted.overall, 'VALID', accepted.reason);
  assert.deepEqual(accepted.signatureCounters, {
    activation: activationCounter,
    rawSigning: activationCounter + 1,
  });
  for (const counter of [activationCounter, activationCounter - 1]) {
    const changed = withRawCounter(counter);
    const result = createVerifier({ format: 'CMS', trust: packageTrust }).verify(dcbor(changed));
    assert.equal(result.overall, 'INVALID', String(counter));
    assert.equal(result.reason, 'SIGN_COUNT_ROLLBACK', String(counter));
    assert.deepEqual(result.dimensions.authorization, {
      overall: 'INVALID',
      reason: 'SIGN_COUNT_ROLLBACK',
    });
    assert.throws(() => verifySignaturePackage(changed, packageTrust), code('SIGN_COUNT_ROLLBACK'));
  }
});
