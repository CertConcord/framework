import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import http from 'node:http';
import { lateSignature, notDispatched } from './execution-binding.mjs';
import { executionResolutionFixture } from './execution-resolution-fixtures.mjs';
import { createOrganizationGatewayFixture } from './organization-delegation-fixtures.mjs';
import { dispatchRecord, requestBytes } from './transport.mjs';

// EBP draft-03 section 6: an operation that provably never reached the key releases its
// lock; a possibly dispatched one is released only by a governed ExecutionResolution.
const fixture = (sign) => executionResolutionFixture(sign);

test('a provider failure before dispatch releases the document key', async () => {
  let fail = true;
  const f = fixture((x, document) => {
    if (fail) throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED', notDispatched: true });
    return c.sign(x.tbs, document.privateKey);
  });
  try {
    const first = f.request('first document');
    await assert.rejects(f.gateway.execute(first.input), /EXECUTION_NOT_DISPATCHED/);
    assert.equal(f.state.calls, 1);
    // The not-dispatched operation is terminal: it is never retried or completed.
    await assert.rejects(f.gateway.execute(first.input), /UNKNOWN_EXECUTION/);
    await assert.rejects(f.gateway.reconcile({ operationID: first.operationID,
      signature: c.sign(first.input.tbs, f.document.privateKey) }), /EXECUTION_OPERATION_RESOLVED/);
    assert.equal(f.state.calls, 1);
    assert.equal(f.gateway.getOperationResult(first.operationID).resolution, 'NOT_DISPATCHED');
    fail = false;
    const second = f.request('second document');
    const result = await f.gateway.execute(second.input);
    assert.ok(c.verify(second.input.tbs, result.signature, f.document.publicKey));
  } finally {
    f.journal.close();
  }
});

test('a bare connection error stays possibly dispatched until a governed resolution', async () => {
  const f = fixture(() => { throw Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }); });
  try {
    const first = f.request('first document');
    await assert.rejects(f.gateway.execute(first.input), /ECONNREFUSED/);
    await assert.rejects(f.gateway.execute(f.request('blocked').input), /EXECUTION_KEY_PENDING/);
    // Wrong key, wrong outcome and out-of-window resolutions are refused.
    for (const changes of [{ keyID: c.random(64) }, { outcome: 'COMPLETE' }, { expiresAt: c.now() + 3600 }])
      await assert.rejects(f.gateway.abandon(f.resolution(first.operationID, changes)), /EXECUTION_RESOLUTION/);
    assert.equal((await f.gateway.abandon(f.resolution(first.operationID))).outcome, 'ABANDONED');
    assert.equal((await f.gateway.abandon(f.resolution(first.operationID))).outcome, 'ABANDONED');
    await assert.rejects(f.gateway.reconcile({ operationID: first.operationID,
      signature: c.sign(first.input.tbs, f.document.privateKey) }), /EXECUTION_OPERATION_RESOLVED/);
    await assert.rejects(f.gateway.execute(f.request('next').input), /ECONNREFUSED/);
  } finally {
    f.journal.close();
  }
});

test('a late valid signature beyond the permit is resolved by governed abandonment', async () => {
  let late;
  const f = fixture((x, document, advance) => { advance(31); late = c.sign(x.tbs, document.privateKey); return late; });
  try {
    const first = f.request('slow document');
    await assert.rejects(f.gateway.execute(first.input), /EXECUTION_PERMIT/);
    await assert.rejects(f.gateway.reconcile({ operationID: first.operationID, signature: late }), /EXECUTION_PERMIT/);
    await assert.rejects(f.gateway.abandon(f.resolution(c.random())), /EXECUTION_RESOLUTION_DISPATCH/);
    await f.gateway.abandon(f.resolution(first.operationID));
    f.advance(5);
    await assert.rejects(f.gateway.reconcile({ operationID: first.operationID, signature: late }),
      /EXECUTION_OPERATION_RESOLVED/);
    // The late signature is kept with its observation time as evidence; it is not a receipt.
    const kept = lateSignature(f.journal, first.operationID);
    assert.deepEqual(kept.signature, late);
    assert.equal(kept.resolution, 'ABANDONED');
    assert.equal(Object.hasOwn(kept, 'receipt'), false);
    assert.equal(f.gateway.getOperationResult(first.operationID).status === 'COMPLETED', false);
    assert.equal(f.gateway.getOperationResult(first.operationID).resolution, 'ABANDONED');
    const other = c.sign(first.input.tbs, f.document.privateKey);
    await assert.rejects(f.gateway.reconcile({ operationID: first.operationID, signature: other }),
      /EXECUTION_OPERATION_RESOLVED/);
    assert.deepEqual(lateSignature(f.journal, first.operationID), kept);
  } finally {
    f.journal.close();
  }
});

test('a governed resolution is refused while the provider call is still in flight', async () => {
  let release;
  const f = fixture(() => new Promise((resolve, reject) => { release = reject; }));
  try {
    const first = f.request('first document');
    const pending = f.gateway.execute(first.input);
    while (!release) await new Promise((resolve) => setImmediate(resolve));
    await assert.rejects(f.gateway.abandon(f.resolution(first.operationID)), /EXECUTION_RESOLUTION_IN_FLIGHT/);
    await assert.rejects(f.gateway.execute(f.request('second document').input), /EXECUTION_KEY_PENDING/);
    assert.equal(f.state.calls, 1);
    release(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }));
    await assert.rejects(pending, /socket hang up/);
    // Once the outcome is recorded as UNKNOWN_EXECUTION, governed abandonment applies.
    assert.equal((await f.gateway.abandon(f.resolution(first.operationID))).outcome, 'ABANDONED');
  } finally {
    f.journal.close();
  }
});

test('another instance on the journal cannot abandon a call under a live dispatch lease', async () => {
  const pending = [];
  const f = fixture((x) => new Promise((resolve) => pending.push({ x, resolve })));
  try {
    const a = f.gateway, b = f.another();
    const first = f.request('first document');
    const running = a.execute(first.input);
    while (!pending.length) await new Promise((resolve) => setImmediate(resolve));
    // A rejected candidate on the other instance leaves the operation in flight.
    await assert.rejects(b.reconcile({ operationID: first.operationID, signature: c.random(64) }),
      /EXECUTION_SIGNATURE/);
    await assert.rejects(b.abandon(f.resolution(first.operationID)), /EXECUTION_RESOLUTION_IN_FLIGHT/);
    await assert.rejects(b.execute(f.request('second document').input), /EXECUTION_KEY_PENDING/);
    assert.equal(f.state.calls, 1);
    // The reservation carries a lease of the default 300 seconds, keyed by trust domain and
    // operation, and the rejected candidate wrote no uncertain row.
    const id = c.b64u(first.operationID),
      lease = f.journal.get('execution-lease', c.b64u(f.trustDomainID) + '.' + id)?.value;
    assert.equal(lease?.expiresAt - f.journal.get('execution-dispatch', id).value.dispatchedAt, 300);
    assert.equal(f.journal.get('execution-lease', id), undefined);
    assert.equal(f.journal.get('execution-uncertain', id), undefined);
    pending[0].resolve(c.sign(pending[0].x.tbs, f.document.privateKey));
    assert.ok(c.verify(first.input.tbs, (await running).signature, f.document.publicKey));
    assert.equal(b.getOperationResult(first.operationID).status, 'COMPLETED');
    const second = f.request('third document');
    const next = b.execute(second.input);
    while (pending.length < 2) await new Promise((resolve) => setImmediate(resolve));
    pending[1].resolve(c.sign(pending[1].x.tbs, f.document.privateKey));
    assert.ok(c.verify(second.input.tbs, (await next).signature, f.document.publicKey));
    assert.equal(f.state.calls, 2);
  } finally {
    f.journal.close();
  }
});

test('a dispatch lease that expires without an outcome permits governed abandonment', async () => {
  const pending = [];
  const f = fixture((x) => new Promise((resolve) => pending.push({ x, resolve })));
  try {
    const a = f.another({ dispatchLeaseSeconds: 20 });
    const first = f.request('first document');
    const lost = a.execute(first.input);
    while (!pending.length) await new Promise((resolve) => setImmediate(resolve));
    // The dispatching instance stops without recording an outcome; another one recovers.
    const c2 = f.another();
    assert.equal(c2.getOperationResult(first.operationID).status, 'DISPATCHED');
    f.advance(19);
    await assert.rejects(c2.abandon(f.resolution(first.operationID)), /EXECUTION_RESOLUTION_IN_FLIGHT/);
    f.advance(1);
    assert.equal((await c2.abandon(f.resolution(first.operationID))).outcome, 'ABANDONED');
    assert.equal(c2.getOperationResult(first.operationID).resolution, 'ABANDONED');
    const second = f.request('second document');
    const next = c2.execute(second.input);
    while (pending.length < 2) await new Promise((resolve) => setImmediate(resolve));
    pending[1].resolve(c.sign(pending[1].x.tbs, f.document.privateKey));
    assert.ok(c.verify(second.input.tbs, (await next).signature, f.document.publicKey));
    assert.equal(f.state.calls, 2);
    // A late original signature never completes the abandoned operation.
    pending[0].resolve(c.sign(pending[0].x.tbs, f.document.privateKey));
    await assert.rejects(lost, /EXECUTION_OPERATION_RESOLVED/);
  } finally {
    f.journal.close();
  }
});

test('a result query reports DISPATCHED while any instance holds a live dispatch lease', async () => {
  const pending = [];
  const f = fixture((x) => new Promise((resolve) => pending.push({ x, resolve })));
  try {
    const a = f.another({ dispatchLeaseSeconds: 20 });
    const first = f.request('first document');
    const lost = a.execute(first.input);
    while (!pending.length) await new Promise((resolve) => setImmediate(resolve));
    // Research BG K1: an operator on any instance sees the held call as dispatched, not as an
    // UNKNOWN_EXECUTION that asks for a governed ABANDON.
    const other = f.another();
    assert.equal(other.getOperationResult(first.operationID).status, 'DISPATCHED');
    assert.equal(a.getOperationResult(first.operationID).status, 'DISPATCHED');
    f.advance(19);
    assert.equal(other.getOperationResult(first.operationID).status, 'DISPATCHED');
    // Lease expiry without a recorded outcome leaves the operation possibly dispatched.
    f.advance(1);
    assert.equal(other.getOperationResult(first.operationID).status, 'UNKNOWN_EXECUTION');
    assert.equal((await other.abandon(f.resolution(first.operationID))).outcome, 'ABANDONED');
    assert.deepEqual(other.getOperationResult(first.operationID),
      { status: 'UNKNOWN_EXECUTION', resolution: 'ABANDONED' });
    pending[0].resolve(c.sign(pending[0].x.tbs, f.document.privateKey));
    await assert.rejects(lost, /EXECUTION_OPERATION_RESOLVED/);
  } finally {
    f.journal.close();
  }
});

test('a dispatcher that records its outcome leaves UNKNOWN_EXECUTION for the result query', async () => {
  const f = fixture(() => { throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }); });
  try {
    const first = f.request('first document');
    await assert.rejects(f.gateway.execute(first.input), { code: 'ECONNRESET' });
    assert.equal(f.another().getOperationResult(first.operationID).status, 'UNKNOWN_EXECUTION');
  } finally {
    f.journal.close();
  }
});

test('a dispatch lease is configured per instance', () => {
  const f = fixture(() => {});
  try {
    for (const options of [{ dispatchLeaseSeconds: 0 }, { dispatchLeaseSeconds: 86401 },
      { dispatchLeaseSeconds: 1.5 }, { instanceID: '' }, { instanceID: 'host one' }])
      assert.throws(() => f.another(options), /EXECUTION_CONFIGURATION/);
    f.another({ dispatchLeaseSeconds: 86400, instanceID: 'broker-1.example:7' });
  } finally {
    f.journal.close();
  }
});

const refusedURL = 'http://127.0.0.1:59999/sign';
const post = (url, dispatch) => requestBytes(url, { method: 'POST', body: 'tbs', allowLoopback: true, dispatch });

test('an internally retried request stays possibly dispatched when its last attempt is refused', async () => {
  // The first attempt reaches a server that drops the connection after reading the request.
  const server = http.createServer((request) => request.socket.destroy());
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const resetURL = `http://127.0.0.1:${server.address().port}/sign`;
  const f = fixture(async () => {
    const dispatch = dispatchRecord();
    await assert.rejects(post(resetURL, dispatch), (error) => !notDispatched(error));
    return post(refusedURL, dispatch);
  });
  try {
    const first = f.request('retried document');
    await assert.rejects(f.gateway.execute(first.input),
      (error) => error?.cause?.code === 'ECONNREFUSED' && !notDispatched(error));
    await assert.rejects(f.gateway.execute(first.input), /UNKNOWN_EXECUTION/);
    await assert.rejects(f.gateway.execute(f.request('blocked').input), /EXECUTION_KEY_PENDING/);
  } finally {
    server.close();
    f.journal.close();
  }
  // Control: a single refused attempt is known not to have been sent.
  const g = fixture(() => post(refusedURL, dispatchRecord()));
  try {
    await assert.rejects(g.gateway.execute(g.request('single attempt').input), /EXECUTION_NOT_DISPATCHED/);
  } finally {
    g.journal.close();
  }
});

test('an ExecutionResolution needs its authority, signature and window; a replay changes nothing', async () => {
  const f = fixture(() => { throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }); });
  try {
    const first = f.request('first document');
    await assert.rejects(f.gateway.execute(first.input), /socket hang up/);
    // Signature: one flipped bit in the signature value at the end of the envelope.
    const forged = Buffer.from(f.resolution(first.operationID));
    forged[forged.length - 1] ^= 1;
    await assert.rejects(f.gateway.abandon(forged));
    // Authority: the binding certificate no longer holds EXECUTION_BINDING_AUTHORITY.
    const admitted = f.gateway.trust.authorityResolver;
    f.gateway.trust.authorityResolver = f.resolver(['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY']);
    await assert.rejects(f.gateway.abandon(f.resolution(first.operationID)), /AUTHORITY/);
    f.gateway.trust.authorityResolver = admitted;
    // Window: not yet valid, and expired.
    await assert.rejects(f.gateway.abandon(f.resolution(first.operationID, { issuedAt: c.now() + 3600,
      expiresAt: c.now() + 3660 })), /EXECUTION_RESOLUTION/);
    const stale = f.resolution(first.operationID);
    f.advance(61);
    await assert.rejects(f.gateway.abandon(stale), /EXECUTION_RESOLUTION/);
    await assert.rejects(f.gateway.execute(f.request('still blocked').input), /EXECUTION_KEY_PENDING/);
    // Replay: the same resolution again returns the recorded outcome and releases nothing else.
    const valid = f.resolution(first.operationID);
    const recorded = await f.gateway.abandon(valid);
    assert.equal(recorded.outcome, 'ABANDONED');
    const second = f.request('second document');
    await assert.rejects(f.gateway.execute(second.input), /socket hang up/);
    f.advance(1);
    assert.deepEqual(c.dcbor(await f.gateway.abandon(valid)), c.dcbor(recorded));
    await assert.rejects(f.gateway.execute(f.request('third document').input), /EXECUTION_KEY_PENDING/);
  } finally {
    f.journal.close();
  }
});

test('organization gateway: not-dispatched release, refused abandonment and late-signature evidence', async () => {
  const f = createOrganizationGatewayFixture();
  try {
    const gateway = f.gateway();
    f.hooks.beforeSign = () => { throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }); };
    await assert.rejects(gateway.execute(f.input), /socket hang up/);
    // Governed abandonment is not defined for this gateway, so a possibly dispatched seal stays locked.
    await assert.rejects(gateway.abandon(Buffer.alloc(1)), /EXECUTION_RESOLUTION_UNSUPPORTED/);
    await assert.rejects(gateway.execute(f.input), /UNKNOWN_EXECUTION/);
  } finally {
    f.close();
  }
  const g = createOrganizationGatewayFixture();
  try {
    const gateway = g.gateway();
    g.hooks.beforeSign = () => { throw Object.assign(new Error('connect ECONNREFUSED'), { notDispatched: true }); };
    await assert.rejects(gateway.execute(g.input), /EXECUTION_NOT_DISPATCHED/);
    const late = c.sign(g.prepared.tbs, g.keys.seal.privateKey);
    await assert.rejects(gateway.reconcile({ operationID: Buffer.from(g.operationID), signature: late }),
      /EXECUTION_OPERATION_RESOLVED/);
    const kept = lateSignature(g.journal, g.operationID);
    assert.deepEqual(kept.signature, late);
    assert.equal(kept.resolution, 'NOT_DISPATCHED');
  } finally {
    g.close();
  }
});
