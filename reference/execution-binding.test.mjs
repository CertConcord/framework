import test from 'node:test';
import assert from 'node:assert/strict';
import { unlinkSync, mkdirSync } from 'node:fs';
import { createServer } from 'node:http';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { ALGORITHM_PROTECTION } from './cms-signer-attributes.mjs';
import { Journal, SigningGateway, activationContext, issuePermit, readControl } from './state.mjs';
import { createEvidencePackage } from './evidence-plan.mjs';
import { RemoteCryptoKey, RemoteCryptoKeyService } from './providers.mjs';
import { readBody, sendJSON } from './transport.mjs';
import {
  EXECUTION_BINDING_PROFILE,
  ExecutionBindingGateway,
  issueExecutionBinding,
  verifyExecutionEvidence,
} from './execution-binding.mjs';
import { runDemo } from './demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { createVerifier } from './sdk/index.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { fixtureKey, CLASSICAL_VERIFICATION_FIXTURE } from './classical-fixtures.mjs';
import { frozenLegacyCase } from './mdoc-legacy-composed-fixtures.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { verificationOutcome } from './verification-result.mjs';

function fixture({ path, algorithm = 'ml-dsa-65' } = {}) {
  if (path) mkdirSync('.runtime', { recursive: true });
  const journal = new Journal(path),
    document = fixtureKey(algorithm),
    authority = c.generate('ml-dsa-87');
  const certificate = p.issueCertificate(
    {
      publicKey: authority.publicKey,
      issuer: p.name('Synthetic Control'),
      subject: p.name('Synthetic Control'),
      serial: 1,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
    },
    authority.privateKey,
  );
  const policy = {
    schemaVersion: 1,
    activationMode: 'HUMAN_WEBAUTHN',
    allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
    allowedOrigins: ['https://website.example'],
    audience: 'execution-broker',
    maxActivationLifetime: 120,
    executionBinding: {
      profile: EXECUTION_BINDING_PROFILE,
      providerID: 'test-broker',
      maxLeaseSeconds: 300,
    },
  };
  let at = c.now();
  const trustDomainID = c.random(),
    tbs = Buffer.from('Exact authorized input');
  const sim = {
    schemaVersion: 1,
    trustDomainID,
    transactionID: c.random(),
    subjectID: c.random(),
    profileID: 'CERTCONCORD-PERSON-SIGN-v1',
    keyID: c.keyID(document.publicKey),
    certificateID: c.random(64),
    certificateRepresentationHash: c.random(64),
    policyHash: c.H('SignaturePolicy', policy),
    origin: policy.allowedOrigins[0],
    issuedAt: at,
    expiresAt: at + 120,
  };
  const activation = activationContext({
    ...sim,
    tbs,
    simHash: c.H('SIM', sim),
    publicKey: document.publicKey,
    rpID: 'website.example',
    audience: policy.audience,
  });
  const permit = issuePermit(activation, {
    certificate,
    privateKey: authority.privateKey,
    activationEvidenceHash: c.random(64),
    proofMode: 'HUMAN_WEBAUTHN',
  });
  at = readControl(permit, 'OperationPermit', certificate).issuedAt;
  const binding = {
    schemaVersion: 1,
    profile: EXECUTION_BINDING_PROFILE,
    trustDomainID,
    providerID: 'test-broker',
    epoch: 1,
    status: 'ACTIVE',
    keyID: c.keyID(document.publicKey),
    permitKeyID: c.keyID(authority.publicKey),
    receiptKeyID: c.keyID(authority.publicKey),
    policyHash: sim.policyHash,
    audience: policy.audience,
    enforcement: 'BROKER_ENFORCED',
    issuedAt: at,
    expiresAt: at + 300,
  };
  const signBinding = (value) =>
    issueExecutionBinding(value, { certificate, privateKey: authority.privateKey });
  let calls = 0,
    time = at;
  const backend = {
    id: 'synthetic-provider',
    capabilities: async () => ({ publicKey: document.publicKey, input: 'MESSAGE' }),
    sign: async ({ tbs }) => {
      calls++;
      return c.sign(tbs, document.privateKey);
    },
  };
  const options = {
    journal,
    binding: signBinding(binding),
    bindingCertificate: certificate,
    permitCertificate: certificate,
    receiptCertificate: certificate,
    receiptKey: authority.privateKey,
    backend,
    keyRef: 'document',
    policy,
    trustDomainID,
    authorityResolver: exampleAuthorityResolver({
      trustDomainID,
      at,
      authorities: [
        {
          certificate,
          roles: ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY', 'EXECUTION_BINDING_AUTHORITY'],
        },
      ],
    }),
    authorize: async () => true,
    clock: () => time,
  };
  return {
    journal,
    document,
    authority,
    certificate,
    policy,
    trustDomainID,
    binding,
    signBinding,
    backend,
    options,
    input: { permit, tbs, sim },
    activation,
    at,
    calls: () => calls,
    advance: (seconds) => {
      time += seconds;
    },
  };
}
function nextPermit(f, activation) {
  const previous = readControl(f.input.permit, 'OperationPermit', f.certificate);
  return p.signCMS(
    { content: c.D('OperationPermit', { ...previous, activation }), certificate: f.certificate },
    f.authority.privateKey,
  );
}
function verifyResult(f, result, status = () => true) {
  return verifyExecutionEvidence(
    {
      ...f.input,
      policy: f.policy,
      signature: result.signature,
      publicKey: f.document.publicKey,
      receipt: result.receipt,
      evidence: result.executionEvidence,
    },
    {
      bindingCertificate: f.certificate,
      permitCertificate: f.certificate,
      receiptCertificate: f.certificate,
      trustDomainID: f.trustDomainID,
      at: f.at,
      knowledgeTime: f.at,
      authorityResolver: f.options.authorityResolver,
      status,
    },
  );
}

test('execution binding validates independent PQ and P-256 results and retries the identical result', async () => {
  for (const algorithm of ['ml-dsa-65', 'ec']) {
    const f = fixture({ algorithm });
    try {
      const gateway = new ExecutionBindingGateway(f.options),
        result = await gateway.execute(f.input);
      assert.equal(verifyResult(f, result).enforcement, 'BROKER_ENFORCED');
      assert.deepEqual(c.dcbor(await gateway.execute(f.input)), c.dcbor(result));
      assert.equal(f.calls(), 1);
      assert.throws(() => verifyResult(f, result, () => false), /EXECUTION_STATUS/);
      const changed = { ...result, signature: Buffer.from(result.signature) };
      changed.signature[0] ^= 1;
      assert.throws(() => verifyResult(f, changed));
      const other = fixture();
      try {
        assert.throws(() =>
          verifyExecutionEvidence(
            {
              ...f.input,
              policy: f.policy,
              publicKey: f.document.publicKey,
              ...result,
              evidence: result.executionEvidence,
            },
            {
              bindingCertificate: other.certificate,
              permitCertificate: f.certificate,
              receiptCertificate: f.certificate,
              trustDomainID: f.trustDomainID,
              at: f.at,
              status: () => true,
            },
          ),
        );
      } finally {
        other.journal.close();
      }
    } finally {
      f.journal.close();
    }
  }
});

test('execution binding denies false/absent policy decisions and Passkey evidence substitution before invoking a key', async () => {
  for (const decision of [false, undefined, { approved: true }]) {
    const f = fixture();
    try {
      const gateway = new ExecutionBindingGateway({
        ...f.options,
        authorize: async () => decision,
      });
      await assert.rejects(gateway.execute(f.input), /EXECUTION_DENIED/);
      assert.equal(f.calls(), 0);
    } finally {
      f.journal.close();
    }
  }
  await assert.rejects(
    runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE,
      executionBinding: true,
      documentKeyMode: 'PASSKEY_KEY',
      activationMode: 'HUMAN_WEBAUTHN',
    }),
    /EXECUTION_PASSKEY_COMPOSITION_UNDEFINED/,
  );
});

test('execution binding freezes caller bytes and separates policy callback inputs', async () => {
  const f = fixture();
  try {
    let release, entered;
    const ready = new Promise((resolve) => {
        entered = resolve;
      }),
      gate = new Promise((resolve) => {
        release = resolve;
      });
    const original = Buffer.from(f.input.tbs),
      originalPermit = Buffer.from(f.input.permit);
    const gateway = new ExecutionBindingGateway({
      ...f.options,
      authorize: async (request) => {
        request.permit.activation.tbsHash.fill(0);
        request.sim.subjectID.fill(0);
        entered();
        await gate;
        return true;
      },
    });
    const pending = gateway.execute(f.input);
    await ready;
    f.input.tbs.fill(0);
    f.input.permit.fill(0);
    f.input.sim.origin = 'https://attacker.example';
    release();
    const result = await pending;
    assert(c.verify(original, result.signature, f.document.publicKey));
    assert(!c.verify(f.input.tbs, result.signature, f.document.publicKey));
    assert.equal(f.calls(), 1);
    assert.notDeepEqual(originalPermit, f.input.permit);
  } finally {
    f.journal.close();
  }
});

test('execution binding rechecks expiry after authorization and keeps late outcomes unknown', async () => {
  const f = fixture();
  try {
    const gateway = new ExecutionBindingGateway({
      ...f.options,
      authorize: async () => {
        f.advance(31);
        return true;
      },
    });
    await assert.rejects(gateway.execute(f.input), /EXECUTION_PERMIT/);
    assert.equal(f.calls(), 0);
  } finally {
    f.journal.close();
  }
  const late = fixture();
  try {
    const original = late.backend.sign;
    late.backend.sign = async (args) => {
      const signature = await original(args);
      late.advance(31);
      return signature;
    };
    const gateway = new ExecutionBindingGateway(late.options);
    await assert.rejects(gateway.execute(late.input), /EXECUTION_PERMIT/);
    assert.equal(
      gateway.getOperationResult(late.activation.operationID).status,
      'UNKNOWN_EXECUTION',
    );
    await assert.rejects(gateway.execute(late.input));
    assert.equal(late.calls(), 1);
  } finally {
    late.journal.close();
  }
});

test('execution epochs reject rollback, forks and terminal revocation reversal', async () => {
  const f = fixture();
  try {
    const gateway = new ExecutionBindingGateway(f.options);
    assert.throws(
      () => gateway.installBinding(f.signBinding({ ...f.binding, expiresAt: f.at + 299 })),
      /EXECUTION_EPOCH_FORK/,
    );
    gateway.installBinding(f.signBinding({ ...f.binding, epoch: 2, status: 'SUSPENDED' }));
    await assert.rejects(gateway.execute(f.input), /EXECUTION_BINDING_INACTIVE/);
    assert.throws(() => gateway.installBinding(f.options.binding), /EXECUTION_EPOCH_ROLLBACK/);
    gateway.installBinding(f.signBinding({ ...f.binding, epoch: 3, status: 'REVOKED' }));
    assert.throws(
      () => gateway.installBinding(f.signBinding({ ...f.binding, epoch: 4 })),
      /EXECUTION_REVOCATION_TERMINAL/,
    );
    assert.equal(f.calls(), 0);
  } finally {
    f.journal.close();
  }
});

test('admission rejects substituted providers, keys, authorities and critical fields before dispatch', async () => {
  const f = fixture();
  try {
    for (const changed of [
      { providerID: 'other-broker' },
      { policyHash: c.random(64) },
      { trustDomainID: c.random() },
      { permitKeyID: c.random(64) },
      { receiptKeyID: c.random(64) },
      { audience: 'other-audience' },
      { expiresAt: f.at + 301 },
    ])
      assert.throws(
        () =>
          new ExecutionBindingGateway({
            ...f.options,
            binding: f.signBinding({ ...f.binding, ...changed }),
          }),
      );
    assert.throws(() => f.signBinding({ ...f.binding, unknownCritical: true }));
    assert.throws(
      () =>
        new ExecutionBindingGateway({
          ...f.options,
          policy: {
            ...f.policy,
            executionBinding: { ...f.policy.executionBinding, hardwareEnforced: true },
          },
        }),
    );
    assert.throws(
      () => new ExecutionBindingGateway({ ...f.options, binding: Buffer.alloc(65537) }),
      /BINDING_LIMIT/,
    );
    const wrongKey = new ExecutionBindingGateway({
      ...f.options,
      binding: f.signBinding({ ...f.binding, keyID: c.keyID(c.generate().publicKey) }),
    });
    await assert.rejects(wrongKey.execute(f.input), /EXECUTION_SCOPE/);
    const digestProvider = new ExecutionBindingGateway({
      ...f.options,
      backend: {
        ...f.backend,
        capabilities: async () => ({ publicKey: f.document.publicKey, input: 'DIGEST' }),
      },
    });
    await assert.rejects(digestProvider.execute(f.input), /MESSAGE_PROVIDER_REQUIRED/);
    assert.equal(f.calls(), 0);
  } finally {
    f.journal.close();
  }
});

test('execution receipt cannot backdate dispatch before provider admission', async () => {
  const f = fixture();
  try {
    f.advance(2);
    const binding = f.signBinding({
      ...f.binding,
      issuedAt: f.at + 1,
      expiresAt: f.at + 301,
    });
    const gateway = new ExecutionBindingGateway({ ...f.options, binding });
    const result = await gateway.execute(f.input);
    const atExecution = { ...f, at: f.at + 2 };
    assert.equal(verifyResult(atExecution, result).profile, EXECUTION_BINDING_PROFILE);
    const receipt = readControl(result.receipt, 'ExecutionReceipt', f.certificate);
    assert.throws(
      () =>
        verifyResult(atExecution, {
          ...result,
          receipt: p.signCMS(
            {
              content: c.D('ExecutionReceipt', { ...receipt, dispatchedAt: f.at }),
              certificate: f.certificate,
            },
            f.authority.privateKey,
          ),
        }),
      /EXECUTION_RECEIPT_BINDING/,
    );
  } finally {
    f.journal.close();
  }
});

test('signed malformed times, excessive inputs and forged execution receipts cannot gain acceptance', async () => {
  const f = fixture();
  try {
    const gateway = new ExecutionBindingGateway(f.options);
    const permit = readControl(f.input.permit, 'OperationPermit', f.certificate);
    for (const value of [
      { ...permit, issuedAt: String(f.at) },
      { ...permit, issuedAt: permit.activation.issuedAt - 1 },
      { ...permit, activation: { ...permit.activation, issuedAt: String(f.at) } },
      { ...permit, expiresAt: f.at + 31 },
    ]) {
      const signed = p.signCMS(
        { content: c.D('OperationPermit', value), certificate: f.certificate },
        f.authority.privateKey,
      );
      await assert.rejects(gateway.execute({ ...f.input, permit: signed }));
    }
    await assert.rejects(
      gateway.execute({ ...f.input, tbs: Buffer.alloc(16 * 1024 * 1024 + 1) }),
      /INPUT_LIMIT/,
    );
    await assert.rejects(
      gateway.execute({ ...f.input, permit: Buffer.alloc(1024 * 1024 + 1) }),
      /INPUT_LIMIT/,
    );
    assert.equal(f.calls(), 0);
    const result = await gateway.execute(f.input);
    const receipt = readControl(result.receipt, 'ExecutionReceipt', f.certificate);
    for (const changed of [
      { dispatchedAt: f.at - 1 },
      { executionRequestHash: c.random(64) },
      { executionBindingHash: c.random(64) },
      { provider: 'other-provider' },
      { enforcement: 'HARDWARE_ENFORCED' },
      { unknownCritical: true },
    ])
      assert.throws(() =>
        verifyResult(f, {
          ...result,
          receipt: p.signCMS(
            {
              content: c.D('ExecutionReceipt', { ...receipt, ...changed }),
              certificate: f.certificate,
            },
            f.authority.privateKey,
          ),
        }),
      );
    f.advance(31);
    await assert.rejects(gateway.execute(f.input));
    assert.deepEqual(
      c.dcbor(gateway.getOperationResult(f.activation.operationID).result),
      c.dcbor(result),
    );
    assert.equal(f.calls(), 1);
  } finally {
    f.journal.close();
  }
});

test('competing gateway instances retain a key lock while a provider call is pending', async () => {
  const path = '.runtime/execution-' + c.b64u(c.random()) + '.sqlite',
    f = fixture({ path });
  const secondJournal = new Journal(path);
  let release, pending;
  try {
    let entered;
    const ready = new Promise((resolve) => {
        entered = resolve;
      }),
      gate = new Promise((resolve) => {
        release = resolve;
      });
    const original = f.backend.sign;
    f.backend.sign = async (args) => {
      entered();
      await gate;
      return original(args);
    };
    const first = new ExecutionBindingGateway(f.options),
      second = new ExecutionBindingGateway({ ...f.options, journal: secondJournal });
    pending = first.execute(f.input);
    await ready;
    await assert.rejects(second.execute(f.input), /UNKNOWN_EXECUTION/);
    const nextActivation = { ...f.activation, operationID: c.random() };
    const next = {
      ...f.input,
      permit: nextPermit(f, nextActivation),
    };
    await assert.rejects(second.execute(next), /EXECUTION_KEY_PENDING/);
    assert.equal(secondJournal.result(c.b64u(nextActivation.operationID)), undefined);
    release();
    const result = await pending;
    assert.deepEqual(c.dcbor(await second.execute(f.input)), c.dcbor(result));
    assert.equal(f.calls(), 1);
    await second.execute(next);
    assert.equal(f.calls(), 2);
  } finally {
    release?.();
    if (pending) await pending.catch(() => {});
    secondJournal.close();
    f.journal.close();
    unlinkSync(path);
  }
});

test('lost results survive restart, block concurrent key use and reconcile without another invocation', async () => {
  const path = '.runtime/execution-' + c.b64u(c.random()) + '.sqlite',
    f = fixture({ path });
  let journal = f.journal;
  try {
    let originalSignature;
    const original = f.backend.sign;
    f.backend.sign = async (args) => {
      originalSignature = await original(args);
      throw Error('response lost');
    };
    let gateway = new ExecutionBindingGateway(f.options);
    await assert.rejects(gateway.execute(f.input), /response lost/);
    journal.close();
    journal = new Journal(path);
    gateway = new ExecutionBindingGateway({ ...f.options, journal });
    await assert.rejects(gateway.execute(f.input), /UNKNOWN_EXECUTION/);
    const nextActivation = { ...f.activation, operationID: c.random() };
    await assert.rejects(
      gateway.execute({ ...f.input, permit: nextPermit(f, nextActivation) }),
      /EXECUTION_KEY_PENDING/,
    );
    assert.equal(journal.result(c.b64u(nextActivation.operationID)), undefined);
    const result = await gateway.reconcile({
      operationID: f.activation.operationID,
      signature: originalSignature,
    });
    assert.equal(verifyResult(f, result).epoch, 1);
    assert.equal(f.calls(), 1);
    assert.deepEqual(
      c.dcbor(
        await gateway.reconcile({
          operationID: f.activation.operationID,
          signature: originalSignature,
        }),
      ),
      c.dcbor(result),
    );
  } finally {
    journal.close();
    unlinkSync(path);
  }
});

// Synthetic authenticated peer over real HTTP, with distinct local and remote journals.
async function remoteRecoveryFixture(t) {
  const path = '.runtime/remote-execution-' + c.b64u(c.random()) + '.sqlite',
    remotePath = path + '.remote',
    f = fixture({ path }),
    remoteJournal = new Journal(remotePath),
    id = c.b64u(f.activation.operationID),
    lockID = c.b64u(f.binding.keyID),
    nextActivation = { ...f.activation, operationID: c.random() },
    nextID = c.b64u(nextActivation.operationID),
    next = { ...f.input, permit: nextPermit(f, nextActivation) },
    requests = [];
  let journal = f.journal,
    gateway,
    responseOverride,
    advertisedKey = f.document.publicKey;
  const service = new RemoteCryptoKeyService({
    ...f.options,
    journal: remoteJournal,
    audience: f.policy.audience,
    provider: {
      ...f.backend,
      capabilities: async () => ({ publicKey: advertisedKey, input: 'MESSAGE' }),
    },
  });
  const server = createServer(async (req, res) => {
    try {
      assert.equal(req.method, 'POST');
      assert.equal(req.headers.authorization, 'Bearer synthetic-recovery');
      const route = req.url.slice('/rra/v1/'.length),
        data = JSON.parse((await readBody(req)).toString('utf8'));
      assert.equal(req.url, '/rra/v1/' + route);
      assert(['capabilities', 'sign', 'result'].includes(route));
      requests.push({ route, data });
      const result =
        route === 'result' && responseOverride
          ? responseOverride
          : await service.handle(route, data);
      // The remote signature is durably completed before this response is lost.
      if (route === 'sign') res.destroy();
      else sendJSON(res, 200, result);
    } catch (error) {
      sendJSON(res, 400, { error: error.code ?? 'INVALID_REQUEST' });
    }
  });
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    journal.close();
    remoteJournal.close();
    unlinkSync(path);
    unlinkSync(remotePath);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const remote = new RemoteCryptoKey({
    url: 'http://127.0.0.1:' + server.address().port,
    token: 'synthetic-recovery',
    allowLoopback: true,
  });
  const reopen = () => {
    journal.close();
    journal = new Journal(path);
    gateway = new ExecutionBindingGateway({ ...f.options, journal, backend: remote });
  };
  gateway = new ExecutionBindingGateway({ ...f.options, backend: remote });
  await assert.rejects(gateway.execute(f.input));
  assert.equal(remoteJournal.result(id).status, 'COMPLETED');
  assert.equal(gateway.getOperationResult(f.activation.operationID).status, 'UNKNOWN_EXECUTION');
  reopen();
  const snapshot = () => ({
    operation: journal.result(id),
    dispatch: journal.get('execution-dispatch', id),
    lock: journal.get('execution-key-lock', lockID),
  });
  const assertNoResign = () => {
    assert.equal(f.calls(), 1);
    assert.equal(requests.filter((r) => r.route === 'sign').length, 1);
  };
  const assertNoSuccessor = () => {
    assert.equal(journal.result(nextID), undefined);
    assert.equal(journal.get('execution-dispatch', nextID), undefined);
  };
  const assertBlocked = async () => {
    await assert.rejects(gateway.execute(f.input), { code: 'UNKNOWN_EXECUTION' });
    await assert.rejects(gateway.execute(next), { code: 'EXECUTION_KEY_PENDING' });
    assert.equal(gateway.getOperationResult(f.activation.operationID).status, 'UNKNOWN_EXECUTION');
    assert.equal(journal.get('execution-key-lock', lockID).value.operationID, id);
    assertNoSuccessor();
    assertNoResign();
  };
  assertNoResign();
  return {
    f,
    id,
    nextActivation,
    requests,
    remote,
    reopen,
    snapshot,
    assertBlocked,
    assertNoResign,
    assertNoSuccessor,
    gateway: () => gateway,
    completed: await service.handle('result', { operationID: id }),
    query: (context = { tbs: f.input.tbs, publicKey: f.document.publicKey }) =>
      remote.getOperationResult(id, context),
    override: (value) => {
      responseOverride = value;
    },
    advertise: (key) => {
      advertisedKey = key;
    },
  };
}

test('remote result recovery reconciles only the reserved operation after journal reopen', async (t) => {
  const r = await remoteRecoveryFixture(t),
    before = r.snapshot(),
    requestCount = r.requests.length,
    retrieved = await r.query(),
    signature = c.unb64u(retrieved.signature);
  assert.deepEqual({ ...retrieved }, r.completed);
  assert(c.verify(r.f.input.tbs, signature, r.f.document.publicKey));
  assert.deepEqual(r.requests.slice(requestCount), [
    { route: 'result', data: { operationID: r.id } },
  ]);
  assert.deepEqual(r.snapshot(), before);
  await r.assertBlocked();
  await assert.rejects(
    r.gateway().reconcile({ operationID: r.nextActivation.operationID, signature }),
    { code: 'EXECUTION_DISPATCH_REQUIRED' },
  );
  assert.deepEqual(r.snapshot(), before);
  r.assertNoSuccessor();
  const result = await r
    .gateway()
    .reconcile({ operationID: r.f.activation.operationID, signature });
  assert.equal(verifyResult(r.f, result).epoch, 1);
  const receipt = readControl(result.receipt, 'ExecutionReceipt', r.f.certificate);
  assert.deepEqual(receipt.operationID, r.f.activation.operationID);
  assert.deepEqual(receipt.keyID, r.f.binding.keyID);
  assert.deepEqual(receipt.tbsHash, c.sha512(r.f.input.tbs));
  assert.deepEqual(receipt.signatureHash, c.sha512(signature));
  assert.deepEqual(result.signature, c.unb64u(r.completed.signature));
  assert.deepEqual(result.executionEvidence.binding, before.dispatch.value.binding);
  assert.equal(r.snapshot().operation.status, 'COMPLETED');
  assert.equal(r.snapshot().lock.value.operationID, null);
  r.assertNoSuccessor();
  assert.deepEqual(
    c.dcbor(await r.gateway().reconcile({ operationID: r.f.activation.operationID, signature })),
    c.dcbor(result),
  );
  assert.deepEqual(
    c.dcbor(r.gateway().getOperationResult(r.f.activation.operationID).result),
    c.dcbor(result),
  );
  r.assertNoResign();
});

test('unresolved remote result states retain the execution key lock after journal reopen', async (t) => {
  for (const status of ['UNKNOWN_EXECUTION', 'NOT_FOUND']) {
    await t.test(status, async (t) => {
      const r = await remoteRecoveryFixture(t),
        before = r.snapshot();
      r.override({ operationID: r.id, status });
      const requestCount = r.requests.length;
      for (let i = 0; i < 2; i++)
        assert.deepEqual({ ...(await r.query()) }, { operationID: r.id, status });
      assert.deepEqual(
        r.requests.slice(requestCount),
        Array.from({ length: 2 }, () => ({ route: 'result', data: { operationID: r.id } })),
      );
      assert.deepEqual(r.snapshot(), before);
      r.reopen();
      assert.deepEqual(r.snapshot(), before);
      await r.assertBlocked();
      assert.deepEqual(r.snapshot(), before);
    });
  }
});

test('remote recovery rejects alternate query context and changed backend keys without releasing reservations', async (t) => {
  const r = await remoteRecoveryFixture(t),
    before = r.snapshot(),
    changed = Buffer.from('A different, mathematically valid remote input'),
    other = c.generate('ml-dsa-65');
  for (const [name, tbs, key, error] of [
    ['alternate input', changed, r.f.document, 'REMOTE_RESPONSE_BINDING'],
    ['alternate key', r.f.input.tbs, other, 'REMOTE_RESULT_SIGNATURE'],
  ]) {
    await t.test(name, async () => {
      r.override({
        ...r.completed,
        tbsHash: c.b64u(c.sha512(tbs)),
        signature: c.b64u(c.sign(tbs, key.privateKey)),
      });
      await assert.rejects(r.query(), { code: error });
      const candidate = await r.query({ tbs, publicKey: key.publicKey });
      assert(c.verify(tbs, c.unb64u(candidate.signature), key.publicKey));
      await assert.rejects(
        r
          .gateway()
          .reconcile({
            operationID: r.f.activation.operationID,
            signature: c.unb64u(candidate.signature),
          }),
        { code: 'EXECUTION_SIGNATURE' },
      );
      assert.deepEqual(r.snapshot(), before);
      await r.assertBlocked();
    });
  }
  r.override(undefined);
  const original = await r.query();
  r.advertise(other.publicKey);
  await assert.rejects(
    r
      .gateway()
      .reconcile({
        operationID: r.f.activation.operationID,
        signature: c.unb64u(original.signature),
      }),
    { code: 'ACTIVATION_BINDING' },
  );
  assert.deepEqual(r.snapshot(), before);
  r.assertNoSuccessor();
  r.assertNoResign();
});

test('admission changed during provider execution prevents release of an accepted result', async () => {
  const f = fixture();
  try {
    const gateway = new ExecutionBindingGateway(f.options),
      original = f.backend.sign;
    f.backend.sign = async (args) => {
      const signature = await original(args);
      gateway.installBinding(f.signBinding({ ...f.binding, epoch: 2, status: 'REVOKED' }));
      return signature;
    };
    await assert.rejects(gateway.execute(f.input), /EXECUTION_BINDING_CHANGED/);
    assert.equal(gateway.getOperationResult(f.activation.operationID).status, 'UNKNOWN_EXECUTION');
  } finally {
    f.journal.close();
  }
});

test('legacy gateways require explicit authorization and freeze inputs before asynchronous policy work', async () => {
  for (const remote of [false, true]) {
    const f = fixture();
    try {
      const options = {
        ...f.options,
        provider: f.backend,
        audience: f.policy.audience,
        authorize: async () => false,
      };
      let gateway = remote ? new RemoteCryptoKeyService(options) : new SigningGateway(options);
      const data = () => ({
        version: 1,
        keyRef: 'document',
        permit: c.b64u(f.input.permit),
        tbs: c.b64u(f.input.tbs),
        operationID: c.b64u(f.activation.operationID),
      });
      await assert.rejects(
        remote
          ? gateway.handle('sign', data())
          : gateway.execute({ ...f.input, keyRef: 'document' }),
        /AUTHORIZATION_DENIED/,
      );
      assert.equal(f.calls(), 0);
      let release, entered;
      const ready = new Promise((resolve) => {
          entered = resolve;
        }),
        gate = new Promise((resolve) => {
          release = resolve;
        });
      options.authorize = async () => {
        entered();
        await gate;
        return true;
      };
      gateway = remote ? new RemoteCryptoKeyService(options) : new SigningGateway(options);
      const request = data(),
        original = Buffer.from(f.input.tbs);
      const pending = remote
        ? gateway.handle('sign', request)
        : gateway.execute({ ...f.input, keyRef: 'document' });
      await ready;
      request.tbs = c.b64u(Buffer.from('substituted'));
      f.input.tbs.fill(0);
      release();
      const result = await pending,
        signature = remote ? c.unb64u(result.signature) : result.signature;
      assert(c.verify(original, signature, f.document.publicKey));
      assert.equal(f.calls(), 1);
    } finally {
      f.journal.close();
    }
  }
});

test('legacy gateway and remote service recheck permit expiry after asynchronous work', async () => {
  for (const remote of [false, true])
    // The first failure is reported also when the journal cannot record it.
    for (const stage of ['authorization', 'provider', 'journal']) {
      const f = fixture();
      try {
        const { uncertain } = f.journal;
        let recorded = 0;
        f.journal.uncertain = function (...args) {
          recorded++;
          if (stage === 'journal') throw new Error('journal unavailable');
          return uncertain.apply(this, args);
        };
        if (stage !== 'authorization') {
          const original = f.backend.sign;
          f.backend.sign = async (args) => {
            const result = await original(args);
            f.advance(31);
            return result;
          };
        }
        const options = {
          ...f.options,
          provider: f.backend,
          audience: f.policy.audience,
          authorize: async () => {
            if (stage === 'authorization') f.advance(31);
            return true;
          },
        };
        const gateway = remote ? new RemoteCryptoKeyService(options) : new SigningGateway(options);
        const call = remote
          ? gateway.handle('sign', {
              version: 1,
              keyRef: 'document',
              permit: c.b64u(f.input.permit),
              tbs: c.b64u(f.input.tbs),
              operationID: c.b64u(f.activation.operationID),
            })
          : gateway.execute({ ...f.input, keyRef: 'document' });
        await assert.rejects(call, /PERMIT/);
        assert.equal(f.calls(), stage === 'authorization' ? 0 : 1);
        assert.equal(recorded, f.calls());
        assert.equal(
          f.journal.result(c.b64u(f.activation.operationID))?.status,
          stage === 'authorization' ? undefined : 'UNKNOWN_EXECUTION',
        );
      } finally {
        f.journal.close();
      }
    }
});

function downgraded(bundle, profile) {
  const objects = bundle.objects.filter((o) => o.type !== 'ExecutionBindingEvidence');
  return createEvidencePackage(profile, objects);
}
test('execution evidence closes CMS/MTC and both mdoc key modes with mandatory anti-downgrade plans', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  for (const mode of ['CMS', 'INDEPENDENT_PQ', 'DEVICE_KEY']) {
    // The saved DEVICE_KEY package is replayed at its capture time, after the tier A deadline
    // of its ES256 evidence; the new packages run one day before that deadline (S2).
    t.mock.timers.setTime(mode === 'DEVICE_KEY' ? 1_800_000_000_000 : 1_796_083_200_000);
    const r = mode === 'CMS'
      ? await runDemo({ executionBinding: true, activationMode: 'HUMAN_WEBAUTHN' })
      : mode === 'DEVICE_KEY'
        ? frozenLegacyCase('execution-device')
        : await runFoundationDemo({
            executionBinding: true,
            documentKeyMode: mode,
            activationMode: 'HUMAN_WEBAUTHN',
            identityType: 'photoid',
          });
    const format = mode === 'CMS' ? 'CMS' : 'MDOC',
      verify = format === 'CMS' ? verifySignaturePackage : verifyMdocSignaturePackage;
    if (mode === 'DEVICE_KEY') {
      // Retained ES256 evidence without post-quantum time evidence before the deadline.
      assert.throws(() => verify(r.bundle, r.trust), (error) =>
        error.code === r.expected.reason && error.overall === r.expected.overall);
      const sdk = createVerifier({ format, trust: r.trust }).verify(c.dcbor(r.bundle));
      assert.deepEqual([sdk.overall, sdk.reason], [r.expected.overall, r.expected.reason]);
      assert.equal(r.historicalExpected.overall, 'VALID_UNDER_POLICY');
    } else {
      assert.equal(r.verification.execution.profile, EXECUTION_BINDING_PROFILE);
      assert.equal(
        createVerifier({ format, trust: r.trust }).verify(c.dcbor(r.bundle)).overall,
        'VALID',
      );
    }
    assert.throws(
      () =>
        createVerifier({ format, trust: { ...r.trust, executionBindingCertificate: undefined } }),
      /SDK_EXECUTION_TRUST_REQUIRED/,
    );
    assert.throws(
      () => createVerifier({ format, trust: { ...r.trust, executionStatus: undefined } }),
      /SDK_EXECUTION_TRUST_REQUIRED/,
    );
    // The saved DEVICE_KEY package fails the deadline of its ES256 issuer evidence while its
    // personal mdoc is read, before the execution status is consulted.
    assert.throws(
      () => verify(r.bundle, { ...r.trust, executionStatus: () => false }),
      mode === 'DEVICE_KEY' ? /MDOC_CLASSICAL_DEADLINE_NO_POE/ : /EXECUTION_STATUS/,
    );
    assert.throws(
      () =>
        verify(
          downgraded(
            r.bundle,
            format === 'CMS'
              ? 'certconcord-ecp-cms-attested-draft-03'
              : 'certconcord-ecp-mdoc-attested-draft-03',
          ),
          r.trust,
        ),
      /EXECUTION_DOWNGRADE/,
    );
  }
});

test('passkeyStatus and executionStatus follow the three-state status decision', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  // Research screen 20261216z: the package verifier classifies both caller callbacks as the
  // status-result helper does; the SDK construction gate above is a separate layer.
  const variants = {
    true: () => true,
    absent: undefined,
    undefined: () => undefined,
    false: () => false,
    throw: () => { throw new Error('status source unavailable'); },
    thenable: () => ({ then: (resolve) => resolve(true) }),
    promise: () => Promise.resolve(true),
    proxy: () => new Proxy({ overall: 'VALID', reason: 'GOOD' }, {}),
    structuredValid: () => ({ overall: 'VALID', reason: 'GOOD' }),
    structuredIndeterminate: () => ({ overall: 'INDETERMINATE', reason: 'STATUS_SOURCE_PENDING' }),
    structuredInvalid: () => ({ overall: 'INVALID', reason: 'REVOKED' }),
  };
  const outcome = (bundle, trust) => {
    try {
      const result = verifySignaturePackage(bundle, trust);
      return [result.overall, result.reason];
    } catch (error) {
      const classified = verificationOutcome(error);
      return [classified.overall, classified.reason, error.dimension ?? null];
    }
  };
  const passkey = await runPasskeyDemo(), execution = await runDemo({ executionBinding: true });
  for (const [bundle, trust, member, code, missing] of [
    [passkey.bundle, passkey.packageTrust, 'passkeyStatus', 'PASSKEY_EVIDENCE_TRUST', 'PASSKEY_STATUS_REQUIRED'],
    [execution.bundle, execution.trust, 'executionStatus', 'EXECUTION_STATUS', 'EXECUTION_STATUS_REQUIRED'],
  ]) {
    const valid = ['VALID_UNDER_POLICY', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'];
    const expected = {
      true: valid,
      absent: ['INDETERMINATE', missing, 'status'],
      undefined: ['INVALID', code + '_DECISION', 'status'],
      false: ['INVALID', code, 'status'],
      throw: ['INDETERMINATE', code + '_UNAVAILABLE', 'status'],
      thenable: ['INVALID', code + '_DECISION', 'status'],
      promise: ['INVALID', code + '_DECISION', 'status'],
      proxy: ['INVALID', code + '_DECISION', 'status'],
      structuredValid: valid,
      structuredIndeterminate: ['INDETERMINATE', 'STATUS_SOURCE_PENDING', 'status'],
      structuredInvalid: ['INVALID', 'REVOKED', 'status'],
    };
    for (const [name, callback] of Object.entries(variants)) {
      const selected = { ...trust };
      delete selected[member];
      if (callback) selected[member] = callback;
      assert.deepEqual(outcome(bundle, selected), expected[name], member + ' ' + name);
    }
  }
});
test('ML-DSA algorithm protection fits the execution binding envelope limit', () => {
  const f = fixture();
  try {
    const limit = 65536, length = 60000;
    const binding = (size) => p.signCMS({
      content: c.D('ExecutionBinding', f.binding),
      certificate: f.certificate,
      additionalAttributes: [p.attribute('1.3.6.1.4.1.32473.90.20', c.octet(Buffer.alloc(size)))],
    }, f.authority.privateKey);
    const nearby = length + limit - binding(length).length,
      edge = nearby + limit - binding(nearby).length,
      allowed = binding(edge),
      oversized = binding(edge + 1);
    assert.equal(allowed.length, limit);
    assert.equal(oversized.length, limit + 1);
    assert(c.parseDER(p.verifyCMS(allowed).tbs).children.some((node) =>
      c.oidText(node.children[0]) === ALGORITHM_PROTECTION));
    assert.throws(() => new ExecutionBindingGateway({ ...f.options, binding: oversized }), {
      code: 'EXECUTION_BINDING_LIMIT',
    });
    assert.deepEqual(f.journal.list('execution-binding'), []);
    assert.equal(f.calls(), 0);
    const gateway = new ExecutionBindingGateway({ ...f.options, binding: allowed });
    assert.equal(gateway.trust.binding.length, limit);
  } finally {
    f.journal.close();
  }
});
