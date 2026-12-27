// Bindings that were completed before both attestations of a signing key had to meet WebAuthn 8.2 and 8.2.1.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { encode, decode } from './cose.mjs';
import { Journal, issuePermit } from './state.mjs';
import { createRawSigningKey, generateRawSigningKey, rawSign } from './browser.mjs';
import { verifySigningKeyGeneration, PASSKEY_SIGN_PROFILE } from './raw-signing.mjs';
import {
  PasskeySigningRegistry,
  publishPasskeyCRL,
  verifyPasskeyOperation,
} from './passkey-credentials.mjs';
import { verifyCRL } from './revocation.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { examplePasskey } from './example-passkey.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { DEMONSTRATION_TIME } from './demonstration-clock.mjs';
import { WEBAUTHN_EXTERNAL_AUTHENTICATOR } from './classical-exceptions.mjs';

const version = 'previewSign5-2026-09-09',
  algorithm = -9,
  origin = 'https://website.example',
  rpID = 'website.example';
const commonNameOnly = () => ({ subject: p.name('Synthetic authenticator attestation') }),
  anotherAAGUID = () => ({
    extraExtensions: [p.extension('1.3.6.1.4.1.45724.1.1.4', c.octet(Buffer.alloc(16)))],
  }),
  certificate = (changes) => (statement, passkey) =>
    statement.set('x5c', [passkey.issueAttestationCertificate(changes())]),
  anotherMember = (statement) => statement.set('ver', '2.0');
const kinds = [
  ['parent statement with another member', { parent: anotherMember }, 'ATTESTATION_STATEMENT'],
  [
    'parent certificate for another AAGUID',
    { parent: certificate(anotherAAGUID) },
    'RAW_PARENT_CERTIFICATE_AAGUID',
  ],
  [
    'parent certificate with only a common name',
    { parent: certificate(commonNameOnly) },
    'ATTESTATION_CERTIFICATE_SUBJECT',
  ],
  [
    'key certificate with only a common name',
    { key: certificate(commonNameOnly) },
    'ATTESTATION_CERTIFICATE_SUBJECT',
  ],
  ['key statement with another member', { key: anotherMember }, 'ATTESTATION_STATEMENT'],
];

const withStatement = (object, change) => {
  const attestation = decode(object);
  change(attestation.get('attStmt'));
  return encode(attestation);
};
/** An authenticator with the given changes in its attestations. The signatures do not cover them. */
function authenticatorWith({ parent, key }) {
  const passkey = examplePasskey({ version, algorithm }),
    { credentials } = passkey,
    changed = (credential) => {
      const { response } = credential,
        results = credential.getClientExtensionResults(),
        generated = Object.values(results)[0]?.generatedKey;
      if (parent && response.attestationObject)
        response.attestationObject = withStatement(response.attestationObject, (statement) =>
          parent(statement, passkey),
        );
      if (key && generated)
        generated.attestationObject = withStatement(generated.attestationObject, (statement) =>
          key(statement, passkey),
        );
      return { ...credential, getClientExtensionResults: () => results };
    };
  return {
    ...passkey,
    credentials: {
      create: async (options) => changed(await credentials.create(options)),
      get: async (options) => changed(await credentials.get(options)),
    },
  };
}
/** Until it is restored, a registry gives the result for the same keys with sound attestations. */
function earlierRules(t, { attestationCertificate }) {
  const { generation } = PasskeySigningRegistry.prototype,
    sound = (object) =>
      withStatement(object, (statement) => {
        for (const name of statement.keys())
          if (!['alg', 'sig', 'x5c'].includes(name)) statement.delete(name);
        statement.set('x5c', [attestationCertificate]);
      });
  return t.mock.method(
    PasskeySigningRegistry.prototype,
    'generation',
    function (evidence, context) {
      const { ceremony, generatedKey } = evidence,
        { response } = ceremony,
        { attestationObject } = generatedKey;
      const result = generation.call(
        this,
        {
          ...evidence,
          ceremony: {
            ...ceremony,
            response: {
              ...response,
              ...(response.attestationObject
                ? { attestationObject: c.b64u(sound(c.unb64u(response.attestationObject))) }
                : {}),
            },
          },
          generatedKey: { ...generatedKey, attestationObject: sound(attestationObject) },
        },
        context,
      );
      return { ...result, attestationHash: c.sha512(attestationObject) };
    },
  );
}
const binaryKey = (key) =>
  Object.fromEntries(
    Object.entries(key).map(([name, value]) => [
      name,
      name === 'algorithm' ? value : Buffer.from(value),
    ]),
  );
async function finish(registry, staged, { credentials }) {
  const proof = await rawSign({ ...staged, credentials });
  return registry.finish({
    bindingID: staged.bindingID,
    assertion: proof.assertion,
    signature: Buffer.from(proof.signature),
  });
}
/** Another key of a parent credential that the registry knows. */
async function stageNext(registry, { credentials, credentialID }) {
  const { context, challenge } = registry.begin({
      subjectID: c.random(),
      subject: p.name('Synthetic'),
    }),
    { assertion, key } = await generateRawSigningKey(
      { challenge, rpId: rpID, allowCredentials: [{ type: 'public-key', id: credentialID }] },
      { credentials },
    );
  return () =>
    registry.stage({
      requestID: context.requestID,
      ceremony: assertion,
      generatedKey: binaryKey(key),
    });
}
/** The check of a parent credential from the enrollment that registered it. */
function checkParent(registry, credentialID) {
  const { journal, attestationPolicy } = registry,
    enrollments = journal
      .list('passkey-enrollment')
      .map(({ id }) => journal.get('passkey-enrollment', id).value)
      .filter(
        ({ evidence, parent }) =>
          evidence?.ceremony.response.attestationObject &&
          c.equal(parent.credentialID, credentialID),
      );
  assert.equal(enrollments.length, 1);
  const [{ evidence, context }] = enrollments;
  return verifySigningKeyGeneration(evidence, {
    challenge: c.H('PasskeyKeyEnrollment', context),
    origin,
    rpID,
    version: context.version,
    algorithms: context.algorithms,
    attestationPolicy,
  });
}

/** A registry for one authenticator, and the enrollment that registers its parent credential. */
function registryFor(t, passkey, authority) {
  const journal = new Journal(),
    trustDomainID = c.random(),
    policyHash = c.random(64),
    subjectID = c.random();
  t.after(() => journal.close());
  const registry = new PasskeySigningRegistry({
    classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR,
    journal,
    trustDomainID,
    policyHash,
    origin,
    rpID,
    attestationPolicy: passkey.attestationPolicy,
    certificateVerifier: () => false,
    ...authority?.(trustDomainID),
  });
  const enroll = async () => {
    const { context, challenge } = registry.begin({ subjectID, subject: p.name('Synthetic') }),
      created = await createRawSigningKey(
        {
          challenge,
          rp: { id: rpID, name: 'Example' },
          user: { id: subjectID, name: 'synthetic', displayName: 'Synthetic' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          attestation: 'direct',
        },
        { version, algorithms: [algorithm], credentials: passkey.credentials },
      );
    return registry.stage({
      requestID: context.requestID,
      ceremony: created.registration,
      generatedKey: binaryKey(created.key),
    });
  };
  return { registry, enroll, subjectID, policyHash };
}

for (const [name, changes, code] of [['sound attestations', {}, null], ...kinds])
  test('Earlier binding, issuance: ' + name, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: DEMONSTRATION_TIME * 1000 });
    const passkey = authenticatorWith(changes),
      identityEvidenceHash = c.random(64),
      { registry, enroll, subjectID, policyHash } = registryFor(t, passkey);
    if (code) await assert.rejects(enroll, { code });
    const earlier = earlierRules(t, passkey),
      staged = await enroll(),
      { csr } = await finish(registry, staged, passkey),
      issue = () =>
        registry.forIssuance(staged.bindingID, {
          csr,
          subjectID,
          policyHash,
          profileID: PASSKEY_SIGN_PROFILE,
          identityEvidenceHash,
        });
    assert.equal(issue().assurance.level, 'KAL2');
    earlier.mock.restore();
    if (code) {
      assert.throws(issue, { code });
      assert.throws(() => registry.activate(staged.bindingID, {}), { code });
      assert.throws(() => registry.activateMdoc(staged.bindingID, {}), { code });
      assert.throws(() => checkParent(registry, passkey.credentialID), { code });
    } else {
      assert.equal(issue().assurance.level, 'KAL2');
      const check = () => checkParent(registry, passkey.credentialID),
        { status } = registry.attestationPolicy;
      assert.equal(check().level, 'KAL2');
      // Sound attestations also fail this check when the status is not known or the time is over.
      registry.attestationPolicy.status = () => ({
        ...status(null, { at: c.now() }),
        status: 'UNKNOWN',
      });
      assert.throws(check, { code: 'KEY_ATTESTATION_STATUS' });
      registry.attestationPolicy.status = status;
      t.mock.timers.setTime((DEMONSTRATION_TIME + 2 * 86400) * 1000);
      assert.throws(check, { code: 'KEY_ATTESTATION_CERTIFICATE_TIME' });
    }
  });

/** The registry of an authenticator with an unsound parent, and the commands of its registration authority. */
function registryWithAuthority(t) {
  t.mock.timers.enable({ apis: ['Date'], now: DEMONSTRATION_TIME * 1000 });
  const [, changes, code] = kinds[0],
    passkey = authenticatorWith(changes),
    ca = c.generate('ml-dsa-87'),
    { publicKey, privateKey } = c.generate('ml-dsa-87'),
    certificate = p.issueCertificate(
      {
        publicKey,
        issuer: p.name('Synthetic CA'),
        subject: p.name('Synthetic RA'),
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      ca.privateKey,
    ),
    { registry, enroll } = registryFor(t, passkey, (trustDomainID) => ({
      registrationAuthorityCertificate: certificate,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID,
        authorities: [{ certificate, roles: ['REGISTRATION_AUTHORITY'] }],
      }),
    }));
  const change = ({ bindingID }, status, cascadeParent) =>
    registry.change({
      authorization: p.signCMS(
        {
          content: c.D('PasskeyBindingChange', {
            schemaVersion: 1,
            bindingID,
            revision: registry.journal.get('passkey-enrollment', c.b64u(bindingID)).revision,
            trustDomainID: registry.trustDomainID,
            policyHash: registry.policyHash,
            status,
            ...(cascadeParent ? { cascadeParent } : {}),
            reason: 'ATTESTATION_NOT_ACCEPTED',
            issuedAt: c.now(),
            expiresAt: c.now() + 60,
          }),
          certificate,
        },
        privateKey,
      ),
    });
  return {
    passkey,
    registry,
    change,
    /** The parent and its first key, from before the checks; `completed` also finishes the binding. */
    async enrollEarlier({ completed }) {
      const earlier = earlierRules(t, passkey),
        staged = await enroll();
      if (completed) await finish(registry, staged, passkey);
      earlier.mock.restore();
      assert.throws(() => checkParent(registry, passkey.credentialID), { code });
      return staged;
    },
    next: async () => (await stageNext(registry, passkey))(),
  };
}
const inactiveParent = { code: 'PASSKEY_PARENT_INACTIVE' },
  noChange = { code: 'PASSKEY_LIFECYCLE_STATE' };

test('Earlier binding: an enrollment that was not completed cannot stop its parent', async (t) => {
  const { passkey, registry, change, enrollEarlier, next } = registryWithAuthority(t),
    first = await enrollEarlier({ completed: false });
  assert.throws(() => change(first, 'REVOKED', true), noChange);
  const second = await next();
  assert.throws(() => change(second, 'REVOKED', true), noChange);
  await finish(registry, second, passkey);
  change(second, 'REVOKED', true);
  await assert.rejects(next, inactiveParent);
});

test('Earlier binding: a revoked binding cannot stop its parent afterwards', async (t) => {
  const { passkey, registry, change, enrollEarlier, next } = registryWithAuthority(t),
    first = await enrollEarlier({ completed: true });
  change(first, 'REVOKED', false);
  assert.throws(() => change(first, 'REVOKED', true), noChange);
  const second = await next();
  await finish(registry, second, passkey);
  assert.equal(registry.admitted(second.bindingID).state, 'ADMITTED');
  change(second, 'REVOKED', true);
  await assert.rejects(next, inactiveParent);
});

test('Earlier binding: a suspended binding can stop its parent', async (t) => {
  const { passkey, registry, change, enrollEarlier, next } = registryWithAuthority(t),
    first = await enrollEarlier({ completed: true }),
    second = await next();
  await finish(registry, second, passkey);
  change(first, 'SUSPENDED', false);
  assert.equal(registry.admitted(second.bindingID).state, 'ADMITTED');
  change(first, 'REVOKED', true);
  assert.throws(() => registry.admitted(second.bindingID), inactiveParent);
  await assert.rejects(next, inactiveParent);
});

for (const [name, changes, code] of kinds)
  test('Earlier binding, use and revocation: ' + name, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: DEMONSTRATION_TIME * 1000 });
    const authenticator = authenticatorWith(changes),
      earlier = earlierRules(t, authenticator);
    const { bundle, packageTrust, evidence, trust } = await runPasskeyDemo({
      version,
      algorithm,
      authenticator,
      onComplete: async (x) => {
        const { registry, service, journal, bindingID, raControl, ca, issuer } = x,
          id = c.b64u(bindingID);
        const permit = () =>
            issuePermit(
              { ...x.activation, operationID: c.random(), serverNonce: c.random() },
              {
                ...x.permitControl,
                activationEvidenceHash: c.random(64),
                proofMode: 'HUMAN_WEBAUTHN',
              },
            ),
          signed = (type, value) =>
            p.signCMS(
              {
                content: c.D(type, {
                  schemaVersion: 1,
                  trustDomainID: registry.trustDomainID,
                  bindingID,
                  issuedAt: c.now(),
                  expiresAt: c.now() + 60,
                  ...value,
                }),
                certificate: raControl.certificate,
              },
              raControl.privateKey,
            );
        const { operationID, ...request } = await service.begin({
            bindingID,
            permit: permit(),
            tbs: x.prepared.tbs,
          }),
          raw = await rawSign({ ...request, credentials: authenticator.credentials }),
          next = (await stageNext(registry, authenticator))();
        await finish(registry, next, authenticator);
        earlier.mock.restore();

        // The binding can no longer be used.
        assert.throws(() => registry.active(bindingID), { code });
        await assert.rejects(service.begin({ bindingID, permit: permit(), tbs: x.prepared.tbs }), {
          code,
        });
        // The dispatched operation cannot be completed and keeps its lock until it is abandoned.
        const lock = () => journal.get('passkey-operation-lock', id).value.operationID;
        await assert.rejects(
          service.complete({
            operationID,
            assertion: raw.assertion,
            signature: Buffer.from(raw.signature),
          }),
          { code },
        );
        assert.equal(service.getOperationResult(operationID).status, 'UNKNOWN_EXECUTION');
        assert.equal(lock(), c.b64u(operationID));
        service.abandon(signed('PasskeyOperationResolution', { operationID, outcome: 'ABANDON' }));
        assert.equal(lock(), null);

        // Another binding of the parent is judged by its own attestation only.
        if (changes.parent) assert.equal(registry.admitted(next.bindingID).state, 'ADMITTED');
        else assert.throws(() => registry.admitted(next.bindingID), { code });
        assert.throws(() => checkParent(registry, authenticator.credentialID), { code });

        // Revocation still works, for this binding and for the others of the parent.
        const more = await stageNext(registry, authenticator);
        const { serial } = p.parseCertificate(x.evidence.certificate),
          crlStatus = () =>
            verifyCRL(
              publishPasskeyCRL({
                registry,
                issuer,
                privateKey: ca.privateKey,
                existingEntries: [],
              }),
              { issuer, publicKey: ca.publicKey, serial },
            ).status;
        assert.equal(crlStatus(), 'GOOD');
        registry.change({
          authorization: signed('PasskeyBindingChange', {
            revision: journal.get('passkey-enrollment', id).revision,
            policyHash: registry.policyHash,
            status: 'REVOKED',
            cascadeParent: true,
            reason: 'ATTESTATION_NOT_ACCEPTED',
          }),
        });
        assert.equal(crlStatus(), 'REVOKED');
        assert.throws(() => registry.admitted(next.bindingID), { code: 'PASSKEY_PARENT_INACTIVE' });
        assert.throws(more, { code: changes.parent ? 'PASSKEY_PARENT_INACTIVE' : code });
      },
    });
    // A signature that was made before stays valid.
    assert.equal(verifySignaturePackage(bundle, packageTrust).overall, 'VALID_UNDER_POLICY');
    assert.equal(verifyPasskeyOperation(evidence, trust).authorization, 'PREAUTHORIZED_EVIDENCE');
  });
