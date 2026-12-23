import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, sign } from 'node:crypto';
import * as c from './core.mjs';
import { name } from './pki.mjs';
import { Tag, coseKey, decode, embedded, encode, get, sign1 } from './cose.mjs';
import { issueIACA, issueMdocCertificate } from './mdoc-pki.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { readControl } from './state.mjs';
import { runDemo } from './demo.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { createVerifier } from './sdk/index.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  activationClassicalSignatures,
  mdocActivationCommitment,
  mdocSessionTranscript,
  verifyActivationEvidence,
} from './activation-evidence.mjs';
import { CLASSICAL_TIER_DEADLINES, signatureValueHash } from './classical-deadline.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// S2 for a retained HUMAN_MDOC presentation: the ISO 18013 identity exemption covers the live
// presentation only. A qualification issuerAuth and a DeviceAuth retained in a package are
// preservation evidence under the deadline of their keys at the package validation time. The
// fixture replaces the post-quantum qualification presentation of the CMS demo with an ES256
// issuerAuth under an ISO_MDOC document signer certificate and an ES256 DeviceAuth under a
// P-256 holder key, then signs the permit, the receipt and the DOCUMENT timestamp again.
// Packages are made one day before the tier A deadline T0 and verified at T0 + 120 against a
// relying-party deadline for ecdsa-p256: D = T0 + 60 after the DOCUMENT timestamp, or
// P = T0 - 60 before it.
const T0 = CLASSICAL_TIER_DEADLINES.A - 86_400,
  D = T0 + 60,
  P = T0 - 60;
const ISSUER = 'MDOC_ACTIVATION_ISSUER_AUTH',
  DEVICE = 'MDOC_ACTIVATION_DEVICE_AUTH';
const noPoE = (role, deadline) => (error) =>
  error.code === 'CLASSICAL_DEADLINE_NO_POE' &&
  error.overall === 'INDETERMINATE' &&
  error.classicalSignature?.role === role &&
  error.classicalSignature.algorithm === 'ecdsa-p256' &&
  error.classicalSignature.tier === 'A' &&
  error.classicalSignature.deadline === deadline;
const leaves = (bundle) => Object.fromEntries(bundle.objects.map((o) => [o.type, o.payload]));
const stamp = (seconds) => new Tag(0, new Date(seconds * 1000).toISOString().replace('.000Z', 'Z'));

// An ES256 issuerAuth over the same disclosed elements, with a P-256 holder key.
function classicalQualification(body, docType) {
  const iacaKey = classicalFixtureKey('ec'),
    signerKey = classicalFixtureKey('ec'),
    holder = classicalFixtureKey('ec');
  const iaca = issueIACA({
    publicKey: iacaKey.publicKey,
    privateKey: iacaKey.privateKey,
    subject: name('Synthetic Classical IACA'),
    serial: 71,
    issuerAltName: 'https://classical-iaca.example',
    crlURL: 'https://classical-iaca.example/crl',
  });
  const certificate = issueMdocCertificate({
    publicKey: signerKey.publicKey,
    subject: name('Synthetic Classical Document Signer'),
    serial: 72,
    issuerCertificate: iaca,
    issuerKey: iacaKey.privateKey,
  });
  const items = body.issuer.items.map((bytes) => {
    const item = decode(bytes).value;
    const value = decode(item);
    value.set('random', randomBytes(32));
    return encode(embedded(value));
  });
  const digests = new Map(
    items.map((bytes) => [
      get(decode(decode(bytes).value), 'digestID'),
      createHash('sha256').update(bytes).digest(),
    ]),
  );
  const mso = {
    version: '1.0',
    digestAlgorithm: 'SHA-256',
    valueDigests: new Map([[body.issuer.nameSpace, digests]]),
    deviceKeyInfo: { deviceKey: coseKey(holder.publicKey.export({ format: 'jwk' })) },
    docType,
    validityInfo: {
      signed: stamp(T0 - 60),
      validFrom: stamp(T0 - 60),
      validUntil: stamp(T0 + 86_400),
    },
  };
  const protectedBytes = encode(
      new Map([
        [1, -7],
        [34, [-16, createHash('sha256').update(certificate).digest()]],
      ]),
    ),
    payload = encode(embedded(mso)),
    signature = sign('sha256', encode(['Signature1', protectedBytes, Buffer.alloc(0), payload]), {
      key: signerKey.privateKey,
      dsaEncoding: 'ieee-p1363',
    });
  const issuerAuth = encode([protectedBytes, new Map([[33, certificate]]), payload, signature]);
  const device = decode(body.deviceSigned),
    names = get(device, 'nameSpaces');
  const deviceSignature = sign1(
    encode(
      embedded(['DeviceAuthentication', mdocSessionTranscript(body.transcript), docType, names]),
    ),
    holder.privateKey,
    { detached: true },
  );
  const deviceSigned = encode(
    new Map([
      ['nameSpaces', names],
      ['deviceAuth', new Map([['deviceSignature', deviceSignature]])],
    ]),
  );
  return {
    certificate,
    body: { ...body, issuer: { ...body.issuer, issuerAuth, items }, deviceSigned },
    issuerSignature: signature,
    deviceSignature,
  };
}

async function fixture(t) {
  t.mock.timers.enable({ apis: ['Date'], now: T0 * 1000 });
  let f;
  // The DOCUMENT timestamp authority is open only while the demo runs.
  await runDemo({
    activationMode: 'HUMAN_MDOC',
    trustedTime: true,
    onComplete: (r) => {
      f = classicalPackage(r);
    },
  });
  return f;
}

function classicalPackage(r) {
  const values = leaves(r.bundle);
  const original = c.decodeCBOR(values.ActivationEvidence);
  const permit = readControl(values.OperationPermit, 'OperationPermit', r.trust.permitCertificate);
  const classical = classicalQualification(original, original.docType);
  const permitBody = {
    ...permit,
    activationEvidenceHash: mdocActivationCommitment(classical.body, {
      activationHash: c.H('ActivationContext', permit.activation),
    }),
  };
  const permitBytes = r.signControl('OperationPermit', permitBody);
  const receipt = readControl(
    values.ExecutionReceipt,
    'ExecutionReceipt',
    r.trust.receiptCertificate,
  );
  const receiptBytes = r.signControl('ExecutionReceipt', {
    ...receipt,
    permitHash: c.sha512(permitBytes),
  });
  const replaced = {
    ActivationEvidence: c.dcbor(classical.body),
    OperationPermit: permitBytes,
    ExecutionReceipt: receiptBytes,
  };
  const objects = r.bundle.objects
    .filter((leaf) => leaf.type !== 'DocumentTimestamp')
    .map((leaf) =>
      Object.hasOwn(replaced, leaf.type) ? evidenceLeaf(leaf.type, replaced[leaf.type]) : leaf,
    );
  objects.push(
    evidenceLeaf('DocumentTimestamp', r.timestamp.issue(documentTimestampImprint('CMS', objects))),
  );
  const bundle = createEvidencePackage(r.bundle.plan.profile, objects);
  const trust = { ...r.trust, qualificationIssuers: [{ certificate: classical.certificate }] };
  const verification = verifySignaturePackage(bundle, trust);
  return {
    ...classical,
    bundle,
    trust,
    permit: permitBody,
    policy: c.decodeCBOR(values.SignaturePolicy),
    verification,
  };
}

test('a retained ES256 qualification issuerAuth and DeviceAuth are verified at the permit time and named for S2', async (t) => {
  const f = await fixture(t);
  assert.equal(f.verification.overall, 'VALID_UNDER_POLICY', f.verification.reason);
  assert.equal(f.verification.activation, 'EVIDENCE_VERIFIED');
  t.mock.timers.setTime((T0 + 120) * 1000);
  // The live presentation check carries no deadline: the body verifies and names both
  // classical signatures for the package verifier.
  const result = verifyActivationEvidence(c.dcbor(f.body), {
    permit: f.permit,
    policy: f.policy,
    format: 'CMS',
    qualificationIssuers: f.trust.qualificationIssuers,
    classicalDeadlines: { 'ecdsa-p256': P },
  });
  assert.equal(result.activation, 'EVIDENCE_VERIFIED');
  const entries = activationClassicalSignatures(result);
  assert.deepEqual(
    entries.map(({ algorithm, role }) => [algorithm, role]),
    [
      ['ecdsa-p256', ISSUER],
      ['ecdsa-p256', DEVICE],
    ],
  );
  assert.deepEqual(entries[0].signature, f.issuerSignature);
  assert.deepEqual(entries[0].certificate, f.certificate);
  assert.deepEqual(entries[1].signature, f.deviceSignature.value?.[3] ?? f.deviceSignature[3]);
  assert.equal(Object.hasOwn(entries[1], 'certificate'), false);
});

test('a retained HUMAN_MDOC presentation without post-quantum cover is INDETERMINATE after its deadline', async (t) => {
  const f = await fixture(t);
  t.mock.timers.setTime((T0 + 120) * 1000);
  const past = { ...f.trust, classicalDeadlines: { 'ecdsa-p256': P } };
  // The DOCUMENT timestamp at T0 is after P, so neither signature is covered.
  assert.throws(() => verifySignaturePackage(f.bundle, past), noPoE(ISSUER, P));
  const sdk = createVerifier({ format: 'CMS', trust: past }).verify(c.dcbor(f.bundle));
  assert.deepEqual([sdk.overall, sdk.reason], ['INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE']);
  assert.deepEqual(sdk.dimensions.time, {
    overall: 'INDETERMINATE',
    reason: 'CLASSICAL_DEADLINE_NO_POE',
  });
  // Coverage of the issuerAuth alone leaves DeviceAuth uncovered.
  const asked = [];
  assert.throws(
    () =>
      verifySignaturePackage(f.bundle, {
        ...past,
        classicalCoverage: (query) => {
          asked.push(query);
          return query.role === ISSUER ? { coverUpperBound: P - 1 } : undefined;
        },
      }),
    noPoE(DEVICE, P),
  );
  assert.deepEqual(
    asked.map(({ role, algorithm, tier, deadline }) => [role, algorithm, tier, deadline]),
    [
      [ISSUER, 'ecdsa-p256', 'A', P],
      [DEVICE, 'ecdsa-p256', 'A', P],
    ],
  );
  assert.equal(asked[0].signatureHash, signatureValueHash(f.issuerSignature));
  assert.equal(asked[0].certificateHash, signatureValueHash(f.certificate));
  assert.equal(Object.hasOwn(asked[1], 'certificateHash'), false);
  // A bound at the deadline does not cover.
  assert.throws(
    () =>
      verifySignaturePackage(f.bundle, {
        ...past,
        classicalCoverage: () => ({ coverUpperBound: P }),
      }),
    noPoE(ISSUER, P),
  );
});

test('a retained HUMAN_MDOC presentation with post-quantum cover before its deadline is VALID', async (t) => {
  const f = await fixture(t);
  t.mock.timers.setTime((T0 + 120) * 1000);
  // The relying party's coverage source covers both signatures before P.
  const covered = verifySignaturePackage(f.bundle, {
    ...f.trust,
    classicalDeadlines: { 'ecdsa-p256': P },
    classicalCoverage: () => ({ coverUpperBound: P - 1 }),
  });
  assert.equal(covered.overall, 'VALID_UNDER_POLICY');
  // The post-quantum DOCUMENT timestamp at T0 covers both signatures before D = T0 + 60.
  const timestamped = verifySignaturePackage(f.bundle, {
    ...f.trust,
    classicalDeadlines: { 'ecdsa-p256': D },
  });
  assert.equal(timestamped.overall, 'VALID_UNDER_POLICY');
  assert.equal(timestamped.activation, 'EVIDENCE_VERIFIED');
  const sdk = createVerifier({
    format: 'CMS',
    trust: { ...f.trust, classicalDeadlines: { 'ecdsa-p256': D } },
  }).verify(c.dcbor(f.bundle));
  assert.equal(sdk.overall, 'VALID', sdk.reason);
});

test('a forged retained DeviceAuth stays INVALID after its deadline', async (t) => {
  const f = await fixture(t);
  t.mock.timers.setTime((T0 + 120) * 1000);
  const device = decode(f.body.deviceSigned);
  const signatureMessage = get(get(device, 'deviceAuth'), 'deviceSignature');
  const parts = signatureMessage instanceof Tag ? signatureMessage.value : signatureMessage;
  parts[3] = Buffer.from(parts[3]);
  parts[3][parts[3].length - 1] ^= 1;
  const forged = { ...f.body, deviceSigned: encode(device) };
  const permit = {
    ...f.permit,
    activationEvidenceHash: mdocActivationCommitment(forged, {
      activationHash: c.H('ActivationContext', f.permit.activation),
    }),
  };
  assert.throws(
    () =>
      verifyActivationEvidence(c.dcbor(forged), {
        permit,
        policy: f.policy,
        format: 'CMS',
        qualificationIssuers: f.trust.qualificationIssuers,
        classicalDeadlines: { 'ecdsa-p256': P },
      }),
    (error) => verificationOutcome(error).overall === 'INVALID',
  );
});

test('an ES256 qualification issuerAuth keeps its validity check at the permit time', async (t) => {
  const f = await fixture(t);
  // The credential and its document signer certificate start at T0 - 60: a permit time before
  // them is refused whatever the deadline.
  assert.throws(
    () =>
      verifyActivationEvidence(c.dcbor(f.body), {
        permit: { ...f.permit, issuedAt: T0 - 3600 },
        policy: f.policy,
        format: 'CMS',
        qualificationIssuers: f.trust.qualificationIssuers,
      }),
    (error) => verificationOutcome(error).overall === 'INVALID',
  );
});
