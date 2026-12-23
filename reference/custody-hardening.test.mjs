import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal, readControl, assertRecoverySeparation } from './state.mjs';
import {
  EpochTransition,
  wrapperHeader,
  wrapRoot,
  encryptVault,
  decryptVault,
} from './protection.mjs';
import { CapabilityRegistry, EncryptionRecoveryService } from './lifecycle.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { normalizeIdentityProfile, identityProfileHash } from './identity-profiles.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';

const control = (label = 'Synthetic custody authority') => {
  const key = c.generate('ml-dsa-87'),
    name = p.name(label);
  return {
    ...key,
    certificate: p.issueCertificate(
      {
        publicKey: key.publicKey,
        issuer: name,
        subject: name,
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      key.privateKey,
    ),
  };
};

test('vault reads can require the authenticated object and root versions', () => {
  const root = c.random(),
    objectID = c.random(),
    rootID = c.random(),
    plaintext = c.random(100),
    current = encryptVault(root, plaintext, { objectID, objectVersion: 2, rootID, rootVersion: 3 }),
    older = encryptVault(root, c.random(100), {
      objectID,
      objectVersion: 1,
      rootID,
      rootVersion: 3,
    });
  const expected = { expectedObjectID: objectID, expectedRootID: rootID };
  assert(
    c.equal(
      decryptVault(root, current, {
        ...expected,
        expectedObjectVersion: 2,
        expectedRootVersion: 3,
      }),
      plaintext,
    ),
  );
  // Storage returns the older object under the same identifiers and root.
  assert.throws(() => decryptVault(root, older, { ...expected, expectedObjectVersion: 2 }), {
    code: 'VAULT_OBJECT_VERSION',
  });
  assert.throws(() => decryptVault(root, current, { ...expected, expectedRootVersion: 2 }), {
    code: 'VAULT_ROOT_VERSION',
  });
  // Without an expectation the authenticated older object still opens.
  assert.equal(decryptVault(root, older, expected).length, 100);
});

test('a missing control envelope is a coded protocol failure', () => {
  const authority = control();
  for (const envelope of [undefined, null, 'not bytes', {}])
    assert.throws(() => readControl(envelope, 'MdocCredentialSeal', authority.certificate), {
      name: 'ProtocolError',
      code: 'CONTROL_ENVELOPE',
    });
  assert.throws(() => readControl(undefined, 'MdocCredentialSeal'), {
    code: 'CONTROL_TRUST_REQUIRED',
  });
});

test('epoch transitions keep the highest committed epoch per context', () => {
  const journal = new Journal(),
    transition = new EpochTransition(journal),
    root = c.random(),
    base = {
      trustDomainID: c.random(),
      subjectID: c.random(),
      credentialIDHash: c.random(),
      rpID: 'example.org',
      purpose: 'ACCOUNT_WRAP',
    },
    next = (header) => ({
      ...header,
      epoch: header.epoch + 1,
      prfSalt: c.random(),
      kdfSalt: c.random(),
      wrapperID: c.random(),
    });
  try {
    const h0 = wrapperHeader({ ...base, contextID: c.random() }),
      p0 = c.random(),
      w0 = wrapRoot(p0, root, h0),
      h1 = next(h0),
      p1 = c.random();
    transition.prepare('first', { oldWrapper: w0, newWrapper: wrapRoot(p1, root, h1) });
    transition.commit('first', p1, p0);
    // A second epoch-1 wrapper from the same epoch-0 wrapper.
    assert.throws(
      () =>
        transition.prepare('second', {
          oldWrapper: w0,
          newWrapper: wrapRoot(c.random(), root, next(h0)),
        }),
      { code: 'EPOCH_WATERMARK' },
    );
    const h2 = next(h1),
      p2 = c.random();
    transition.prepare('third', {
      oldWrapper: wrapRoot(p1, root, h1),
      newWrapper: wrapRoot(p2, root, h2),
    });
    transition.commit('third', p2, p1);
    // The retired epoch-0 wrapper cannot migrate again after epoch 2.
    assert.throws(
      () =>
        transition.prepare('again', {
          oldWrapper: w0,
          newWrapper: wrapRoot(c.random(), root, next(h0)),
        }),
      { code: 'EPOCH_WATERMARK' },
    );

    // Two transitions prepared from the same wrapper before either commits: only one commits.
    const g0 = wrapperHeader({ ...base, contextID: c.random() }),
      q0 = c.random(),
      v0 = wrapRoot(q0, root, g0),
      qa = c.random(),
      qb = c.random();
    transition.prepare('a', { oldWrapper: v0, newWrapper: wrapRoot(qa, root, next(g0)) });
    transition.prepare('b', { oldWrapper: v0, newWrapper: wrapRoot(qb, root, next(g0)) });
    transition.commit('a', qa, q0);
    assert.throws(() => transition.commit('b', qb, q0), { code: 'EPOCH_WATERMARK' });
    assert.equal(journal.get('epoch', 'b').value.state, 'PREPARED');

    // Another purpose of the same context keeps its own watermark.
    const k0 = wrapperHeader({ ...base, contextID: g0.contextID, purpose: 'LOCAL_VAULT' }),
      r0 = c.random(),
      r1 = c.random();
    transition.prepare('other', {
      oldWrapper: wrapRoot(r0, root, k0),
      newWrapper: wrapRoot(r1, root, next(k0)),
    });
    transition.commit('other', r1, r0);
  } finally {
    journal.close();
  }
});

function recoveryFixture() {
  const authorities = [control(), control()],
    receipt = control(),
    recipient = c.generate('ml-kem-768'),
    trustDomainID = c.random(),
    root = c.random();
  const options = (graph, attackerRoots) => ({
    journal: new Journal(),
    approvers: authorities.map((authority, index) => ({
      certificate: authority.certificate,
      operatorID: 'synthetic-recovery-operator-' + index,
    })),
    threshold: 2,
    graph,
    attackerRoots,
    signingTargets: ['signing'],
    loadEncryptionRoot: async () => Buffer.from(root),
    trustDomainID,
    authorityResolver: exampleAuthorityResolver({
      trustDomainID,
      authorities: [...authorities, receipt].map((authority) => ({
        certificate: authority.certificate,
        roles: ['RECOVERY_AUTHORITY'],
      })),
    }),
    ...receipt,
  });
  const request = {
    schemaVersion: 1,
    trustDomainID,
    requestID: c.random(),
    targetRootID: c.random(),
    subjectID: c.random(),
    recipientKeyID: c.keyID(recipient.publicKey),
    purpose: 'ENCRYPTION_VAULT_WRAP',
    issuedAt: c.now(),
    expiresAt: c.now() + 120,
  };
  const approvals = authorities.map((authority) =>
    p.signCMS(
      {
        content: c.D('EncryptionRecoveryApproval', {
          requestHash: c.H('EncryptionRecoveryRequest', request),
          approved: true,
          expiresAt: request.expiresAt,
        }),
        certificate: authority.certificate,
      },
      authority.privateKey,
    ),
  );
  return { options, request, approvals, recipient };
}

test('encryption recovery refuses attacker roots that leave independent material out', async () => {
  const f = recoveryFixture(),
    separated = {
      nodes: ['admin', 'custodian', 'encryption', 'signing'],
      edges: [{ from: ['admin', 'custodian'], threshold: 2, to: 'encryption' }],
    },
    escrow = {
      nodes: separated.nodes,
      edges: [...separated.edges, { from: ['admin', 'custodian'], threshold: 2, to: 'signing' }],
    };
  // Control: complete roots and a path to signing is refused at construction.
  assert.throws(() => new EncryptionRecoveryService(f.options(escrow, ['admin', 'custodian'])), {
    code: 'SIGNING_ESCROW_PATH',
  });
  // An empty root set made the separation check pass vacuously.
  assert.throws(() => new EncryptionRecoveryService(f.options(escrow, [])), {
    code: 'RCG_ATTACKER_ROOTS',
  });
  assert.throws(() => assertRecoverySeparation(escrow, [], ['signing']), {
    code: 'RCG_ATTACKER_ROOTS',
  });
  // A subset of the nodes without incoming edges cannot reach the threshold edge.
  assert.throws(() => new EncryptionRecoveryService(f.options(escrow, ['admin'])), {
    code: 'RCG_ATTACKER_ROOTS',
  });
  assert.throws(() => new EncryptionRecoveryService(f.options(separated, ['custodian'])), {
    code: 'RCG_ATTACKER_ROOTS',
  });
  // Complete roots without a signing path recover.
  const service = new EncryptionRecoveryService(f.options(separated, ['admin', 'custodian']));
  try {
    const raw = await service.recover(f.request, f.approvals, f.recipient.publicKey);
    assert(Buffer.isBuffer(raw));
  } finally {
    service.journal.close();
  }
});

function webauthnAssertion(key, registration, challenge) {
  const cd = Buffer.from(
      JSON.stringify({
        type: 'webauthn.get',
        challenge: c.b64u(challenge),
        origin: registration.origin,
        crossOrigin: false,
      }),
    ),
    ad = Buffer.concat([
      c.sha256(Buffer.from(registration.rpID)),
      Buffer.from([5]),
      Buffer.alloc(4),
    ]),
    id = c.b64u(registration.credentialID);
  return {
    id,
    rawId: id,
    type: 'public-key',
    response: {
      clientDataJSON: c.b64u(cd),
      authenticatorData: c.b64u(ad),
      signature: c.b64u(c.sign(Buffer.concat([ad, c.sha256(cd)]), key.privateKey)),
    },
  };
}

test('capability revocation keeps a revoked public key from being enrolled again', () => {
  const journal = new Journal(),
    authority = control(),
    credential = c.generate('ml-dsa-65'),
    registration = {
      active: true,
      credentialID: c.random(),
      publicKey: credential.publicKey,
      subjectID: c.random(),
      keyID: c.random(64),
      rpID: 'example.org',
      origin: 'https://example.org',
      counter: 0,
      backupEligible: false,
    },
    trustDomainID = c.random(),
    registry = new CapabilityRegistry({
      journal,
      certificate: authority.certificate,
      trustDomainID,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID,
        authorities: [{ certificate: authority.certificate, roles: ['REGISTRATION_AUTHORITY'] }],
      }),
    }),
    enroll = (key) => {
      const context = registry.challenge({
        registration,
        publicKey: key.publicKey,
        expiresAt: c.now() + 3600,
      });
      return registry.enroll(
        context,
        webauthnAssertion(credential, registration, c.H('CapabilityEnrollment', context)),
        registration,
      );
    },
    revoke = (record) =>
      registry.revoke(registration, {
        authorization: p.signCMS(
          {
            content: c.D('CapabilityRevocation', {
              credentialIDHash: record.credentialIDHash,
              epoch: record.epoch,
              expiresAt: c.now() + 60,
            }),
            certificate: authority.certificate,
          },
          authority.privateKey,
        ),
      }),
    k1 = c.generate(),
    k2 = c.generate();
  try {
    revoke(enroll(k1));
    assert.throws(() => registry.active(registration), /CAPABILITY_INACTIVE/);
    assert.throws(() => enroll(k1), { code: 'CAPABILITY_KEY_REVOKED' });
    // A new key is still enrollable under the same registration.
    const second = enroll(k2);
    assert.equal(second.epoch, 1);
    assert(c.equal(c.keyID(registry.active(registration).publicKey), c.keyID(k2.publicKey)));
    revoke(second);
    // The first key stays refused after a later key is also revoked.
    for (const key of [k1, k2])
      assert.throws(() => enroll(key), { code: 'CAPABILITY_KEY_REVOKED' });
    assert.throws(() => registry.active(registration), /CAPABILITY_INACTIVE/);
  } finally {
    journal.close();
  }
});

test('identity profiles refuse rule properties that admission does not enforce', () => {
  const profile = (rule) => ({
    docType: 'org.example.identity.1',
    namespace: 'org.example.identity.1',
    namespaces: { 'org.example.identity.1': { family_name: rule } },
  });
  const accepted = profile({ type: 'string', maxLength: 150 });
  assert.equal(identityProfileHash(accepted).length, 64);
  for (const rule of [
    { type: 'string', pattern: '^[A-Z]+$' },
    { type: 'string', maxLength: 150, required: true },
    JSON.parse('{"type":"string","__proto__":{"maxLength":1}}'),
  ])
    assert.throws(() => normalizeIdentityProfile(profile(rule)), { code: 'IDENTITY_SCHEMA_RULE' });
});

test('the wallet refuses a sealed credential response without an extension verifier', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await runFoundationDemo({
    onComplete: async ({ wallet, credential, seal }) => {
      assert.equal(typeof wallet.verifyCredentialExtension, 'function');
      const sealed = () => ({
        credentials: [
          { credential: c.b64u(credential), certconcord_credential_seal: c.b64u(seal) },
        ],
        notification_id: 'synthetic-notification',
      });
      const receiver = (verifyCredentialExtension, response) => {
        const calls = [];
        return {
          calls,
          wallet: {
            ...wallet,
            verifyCredentialExtension,
            post: async (path) => {
              calls.push(path);
              return path === '/deferred' ? response() : {};
            },
          },
        };
      };
      const bare = receiver(undefined, sealed);
      await assert.rejects(
        OpenIDWallet.prototype.receive.call(bare.wallet, { transactionID: 'synthetic' }),
        { code: 'CREDENTIAL_EXTENSION_VERIFIER' },
      );
      assert.deepEqual(bare.calls, ['/deferred']);
      // Control: the configured verifier checks the seal before acceptance.
      const hooked = receiver(wallet.verifyCredentialExtension, sealed);
      const received = await OpenIDWallet.prototype.receive.call(hooked.wallet, {
        transactionID: 'synthetic',
      });
      assert.equal(received.certconcordCredentialSeal, c.b64u(seal));
      assert.deepEqual(hooked.calls, ['/deferred', '/notification']);
      // Control: an unsealed response needs no verifier.
      const unsealed = receiver(undefined, () => ({
        credentials: [{ credential: c.b64u(credential) }],
        notification_id: 'synthetic-notification',
      }));
      const plain = await OpenIDWallet.prototype.receive.call(unsealed.wallet, {
        transactionID: 'synthetic',
      });
      assert.equal(plain.certconcordCredentialSeal, undefined);
      assert.deepEqual(unsealed.calls, ['/deferred', '/notification']);
    },
  });
});
