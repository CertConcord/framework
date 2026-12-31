import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import http from 'node:http';
import { ExecutionBindingGateway, lateSignature, notDispatched } from './execution-binding.mjs';
import { Journal } from './state.mjs';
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

const reset = () => { throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' }); };

test('a gateway settles only operations of its own domain, provider and key', async () => {
  const f = fixture(reset), g = executionResolutionFixture(reset, { journal: f.journal });
  try {
    const first = f.request('first document'), signature = c.sign(first.input.tbs, f.document.privateKey);
    await assert.rejects(f.gateway.execute(first.input), /socket hang up/);
    const locked = () => assert.rejects(f.gateway.execute(f.request('next').input), /EXECUTION_KEY_PENDING/);
    // The other domain has its own key and authority. Its resolution is valid for it, but names this operation.
    await assert.rejects(g.gateway.abandon(g.resolution(first.operationID)), { code: 'EXECUTION_RESOLUTION_DISPATCH' });
    assert.deepEqual(f.gateway.getOperationResult(first.operationID), { status: 'UNKNOWN_EXECUTION' });
    await locked();
    // The same domain and key under another provider, and the same domain and provider with another key.
    for (const changes of [{ providerID: 'other-broker' }, { key: c.generate('ml-dsa-65') }]) {
      const other = f.sibling(changes);
      await assert.rejects(other.gateway.abandon(other.resolution(first.operationID)),
        { code: 'EXECUTION_RESOLUTION_DISPATCH' });
      await locked();
    }
    assert.equal((await f.gateway.abandon(f.resolution(first.operationID))).outcome, 'ABANDONED');
    // The other domain cannot leave its own bytes as the late signature of this operation.
    await assert.rejects(g.gateway.reconcile({ operationID: first.operationID, signature: c.random(64) }),
      { code: 'EXECUTION_DISPATCH_REQUIRED' });
    assert.equal(lateSignature(f.journal, first.operationID), null);
    await assert.rejects(f.gateway.reconcile({ operationID: first.operationID, signature }),
      { code: 'EXECUTION_OPERATION_RESOLVED' });
    assert.deepEqual(lateSignature(f.journal, first.operationID).signature, signature);
  } finally {
    f.journal.close();
  }
});

test('a resolution of another domain does not settle an operation of the same key and provider', async () => {
  const f = fixture(reset);
  try {
    const first = f.request('first document');
    await assert.rejects(f.gateway.execute(first.input), /socket hang up/);
    const other = f.sibling({ trustDomainID: c.random() });
    await assert.rejects(other.gateway.abandon(other.resolution(first.operationID)),
      { code: 'EXECUTION_RESOLUTION_DISPATCH' });
    assert.deepEqual(f.gateway.getOperationResult(first.operationID), { status: 'UNKNOWN_EXECUTION' });
    await assert.rejects(other.gateway.execute(other.request('next').input), /EXECUTION_KEY_PENDING/);
  } finally {
    f.journal.close();
  }
});

test('a candidate from another domain leaves an operation in flight unchanged', async () => {
  let release;
  const f = fixture((x, document) => new Promise((resolve) => {
    release = () => resolve(c.sign(x.tbs, document.privateKey));
  })), g = executionResolutionFixture(reset, { journal: f.journal });
  try {
    const first = f.request('first document'), pending = f.gateway.execute(first.input);
    while (!release) await new Promise((resolve) => setImmediate(resolve));
    await assert.rejects(g.gateway.reconcile({ operationID: first.operationID, signature: c.random(64) }),
      { code: 'EXECUTION_DISPATCH_REQUIRED' });
    assert.equal(f.journal.get('execution-uncertain', c.b64u(first.operationID)), undefined);
    release();
    assert.ok(c.verify(first.input.tbs, (await pending).signature, f.document.publicKey));
  } finally {
    f.journal.close();
  }
});

test('an operation can be abandoned after the binding certificate was renewed', async () => {
  const f = fixture(reset);
  try {
    const first = f.request('first document');
    await assert.rejects(f.gateway.execute(first.input), /socket hang up/);
    const renewed = f.sibling({ renew: true });
    assert.equal((await renewed.gateway.abandon(renewed.resolution(first.operationID))).outcome, 'ABANDONED');
    await assert.rejects(f.gateway.execute(f.request('next').input), /EXECUTION_BINDING_CHANGED/);
    await assert.rejects(renewed.gateway.execute(renewed.request('next').input), /socket hang up/);
  } finally {
    f.journal.close();
  }
});

const recordLimit = 16 * 1024 * 1024;
function dispatchSizeFixture(kind, size, at) {
  const organization = kind === 'organization',
    f = organization
      ? createOrganizationGatewayFixture({ at, tbs: Buffer.alloc(size) })
      : fixture((x, document) => c.sign(x.tbs, document.privateKey)),
    request = organization ? f : f.request(Buffer.alloc(size)),
    key = (organization ? f.keys.seal : f.document).publicKey,
    id = c.b64u(request.operationID),
    journal = f.journal,
    backend = organization ? f.backend : f.gateway.backend,
    reserve = journal.reserve,
    events = [];
  const clock = organization ? () => f.context.knowledgeTime : f.gateway.clock;
  let checkedAt;
  journal.reserve = function (...args) {
    events.push('reserve');
    // The personal gateway takes the time of the record in this transaction.
    if (!organization) {
      f.advance(1);
      checkedAt = clock();
    }
    return reserve.apply(this, args);
  };
  const options = {
    clock,
    backend: {
      capabilities: async (...args) => {
        events.push('capabilities');
        f.advance(1);
        const result = await backend.capabilities(...args);
        return result;
      },
      sign: (...args) => {
        events.push('sign');
        const row = journal.get('execution-dispatch', id).value;
        assert.deepEqual(row.publicKey, c.spki(key));
        assert.equal(row.dispatchedAt, checkedAt);
        return backend.sign(...args);
      },
    },
    authorize: async () => {
      events.push('authorize');
      if (!events.includes('reserve')) {
        f.advance(1);
        checkedAt = clock();
      }
      return true;
    },
  };
  const gateway = organization
    ? new ExecutionBindingGateway({ ...f.gatewayOptions, ...options })
    : f.another(options);
  return { ...request, gateway, key, events, journal, id, close: () => journal.close() };
}

for (const kind of ['personal', 'organization'])
  test((kind === 'organization' ? 'organization gateway: ' : '') +
    'an input whose record could not be read back is refused before the provider is called', async () => {
    const at = c.now(), sampleLength = 65536;
    const sample = dispatchSizeFixture(kind, sampleLength, at);
    let limit;
    try {
      const result = await sample.gateway.execute(sample.input);
      assert(c.verify(sample.input.tbs, result.signature, sample.key));
      const row = sample.journal.get('execution-dispatch', sample.id).value;
      limit = sampleLength + recordLimit - c.dcbor(row).length;
    } finally {
      sample.close();
    }
    const most = dispatchSizeFixture(kind, limit, at);
    try {
      const result = await most.gateway.execute(most.input);
      assert(c.verify(most.input.tbs, result.signature, most.key));
      assert.equal(c.dcbor(most.journal.get('execution-dispatch', most.id).value).length, recordLimit);
      assert.deepEqual(most.events, ['capabilities', 'authorize', 'reserve', 'sign', 'authorize']);
    } finally {
      most.close();
    }
    const more = dispatchSizeFixture(kind, limit + 1, at);
    try {
      await assert.rejects(more.gateway.execute(more.input), { code: 'EXECUTION_INPUT_LIMIT' });
      assert.deepEqual(more.events, ['capabilities', 'authorize', 'reserve']);
      assert.equal(more.journal.get('execution-key-lock', c.b64u(c.keyID(more.key))), undefined);
      assert.deepEqual(more.journal.list('execution-lease'), []);
      assert.equal(more.journal.result(more.id), undefined);
      assert.equal(more.journal.get('execution-dispatch', more.id), undefined);
    } finally {
      more.close();
    }
  });

test('a completed operation is returned although its record would be too large now', async () => {
  const f = fixture((x, document) => c.sign(x.tbs, document.privateKey));
  try {
    let requestHash;
    const gateway = f.another({ authorize: async (x) => { requestHash = x.requestHash; return true; } }),
      whole = f.request(Buffer.alloc(recordLimit)),
      // The input alone still fits.
      other = c.dcbor(f.request(Buffer.alloc(65536)).input).length - 65536,
      large = f.request(Buffer.alloc(recordLimit - other)),
      id = c.b64u(large.operationID), result = { signature: Buffer.from('synthetic result') };
    await assert.rejects(gateway.execute(whole.input), { code: 'EXECUTION_INPUT_LIMIT' });
    assert.equal(requestHash, undefined);
    await assert.rejects(gateway.execute(large.input), { code: 'EXECUTION_INPUT_LIMIT' });
    f.journal.reserve(id, requestHash);
    f.journal.complete(id, c.dcbor(result));
    assert.deepEqual((await gateway.execute(large.input)).signature, result.signature);
    assert.equal(f.state.calls, 0);
  } finally {
    f.journal.close();
  }
});

test('the journal stores nothing that it cannot read back', () => {
  const journal = new Journal(), limit = 16 * 1024 * 1024;
  try {
    journal.put('n', 'bytes', Buffer.alloc(limit - 5));
    assert.equal(journal.get('n', 'bytes').value.length, limit - 5);
    assert.throws(() => journal.put('n', 'more', Buffer.alloc(limit - 4)), { code: 'STATE_LIMIT' });
    assert.equal(journal.get('n', 'more'), undefined);
    journal.put('n', 'items', Array(99999).fill(0));
    assert.equal(journal.get('n', 'items').value.length, 99999);
    assert.throws(() => journal.put('n', 'items', Array(100000).fill(0), 0), { code: 'STATE_LIMIT' });
    assert.equal(journal.get('n', 'items').revision, 0);
    for (const [write, before] of [['complete', () => {}], ['reconcile', (id) => journal.uncertain(id)]])
      for (const [size, stored] of [[limit, true], [limit + 1, false]]) {
        const id = `${write} ${size}`;
        journal.reserve(id, Buffer.alloc(64));
        before(id);
        if (stored) journal[write](id, Buffer.alloc(size));
        else assert.throws(() => journal[write](id, Buffer.alloc(size)), { code: 'STATE_LIMIT' });
        assert.equal(journal.result(id).status, stored ? 'COMPLETED' : 'UNKNOWN_EXECUTION');
      }
    // The limit is one of bytes and not of elements.
    journal.reserve('wide', Buffer.alloc(64));
    assert.throws(() => journal.complete('wide', new Uint32Array(limit / 4 + 1)), { code: 'STATE_LIMIT' });
  } finally {
    journal.close();
  }
});

test('a late signature is kept while the provider does not answer', async () => {
  const f = fixture(reset);
  try {
    const first = f.request('first document'), signature = c.sign(first.input.tbs, f.document.privateKey);
    await assert.rejects(f.gateway.execute(first.input), /socket hang up/);
    const down = f.another({ backend: { capabilities: async () => { throw new Error('provider down'); }, sign: reset } });
    // An operation that is not resolved still needs the key of the provider.
    await assert.rejects(down.reconcile({ operationID: first.operationID, signature }), /provider down/);
    assert.equal(lateSignature(f.journal, first.operationID), null);
    await f.gateway.abandon(f.resolution(first.operationID));
    await assert.rejects(down.reconcile({ operationID: first.operationID, signature }),
      { code: 'EXECUTION_OPERATION_RESOLVED' });
    assert.deepEqual(lateSignature(f.journal, first.operationID).signature, signature);
    // The broker of the domain keeps it also when it has another provider and document key by then.
    const second = f.request('second document'), later = c.sign(second.input.tbs, f.document.privateKey);
    await assert.rejects(f.gateway.execute(second.input), /socket hang up/);
    await f.gateway.abandon(f.resolution(second.operationID));
    const moved = f.sibling({ providerID: 'other-broker', key: c.generate('ml-dsa-65') });
    await assert.rejects(moved.gateway.reconcile({ operationID: second.operationID, signature: later }),
      { code: 'EXECUTION_OPERATION_RESOLVED' });
    assert.deepEqual(lateSignature(f.journal, second.operationID).signature, later);
  } finally {
    f.journal.close();
  }
});

for (const kind of ['personal', 'organization'])
  test(`${kind} gateway: the first failure is reported also when the journal cannot record it`, async () => {
    const unavailable = () => { throw new Error('journal unavailable'); };
    for (const [notDispatched, lost, expected] of [
      [false, 'uncertain', /first failure/],
      // The release of the key needs no other record.
      [true, 'uncertain', /EXECUTION_NOT_DISPATCHED/],
      // Without the release the operation stays unresolved and the key locked.
      [true, 'execution-resolution', /first failure/],
    ]) {
      const f = kind === 'organization' ? createOrganizationGatewayFixture() : fixture(() => failing()),
        { input, operationID } = kind === 'organization' ? f : f.request('first document'),
        journal = f.journal,
        put = journal.put;
      const failing = () => {
        throw Object.assign(new Error('first failure'), { notDispatched });
      };
      if (lost === 'uncertain') journal.uncertain = unavailable;
      else
        journal.put = function (namespace, ...rest) {
          if (namespace === lost) unavailable();
          return put.call(this, namespace, ...rest);
        };
      const gateway = kind === 'organization' ? f.gateway() : f.gateway;
      if (kind === 'organization') f.hooks.beforeSign = failing;
      try {
        await assert.rejects(gateway.execute(input), expected);
        const released = expected.source === 'EXECUTION_NOT_DISPATCHED';
        assert.deepEqual(gateway.getOperationResult(operationID), {
          status: kind === 'personal' && !released && lost === 'uncertain' ? 'DISPATCHED' : 'UNKNOWN_EXECUTION',
          ...(released ? { resolution: 'NOT_DISPATCHED' } : {}),
        });
        const key = (kind === 'organization' ? f.keys.seal : f.document).publicKey;
        assert.equal(journal.get('execution-key-lock', c.b64u(c.keyID(key))).value.operationID,
          released ? null : c.b64u(operationID));
      } finally {
        journal.close();
      }
    }
    // A signature that does not verify, from the provider and in a reconciliation.
    const wrong = Buffer.alloc(3309),
      f = kind === 'organization' ? createOrganizationGatewayFixture() : fixture(() => wrong),
      { input, operationID } = kind === 'organization' ? f : f.request('first document');
    if (kind === 'organization') f.backend.sign = async () => wrong;
    f.journal.uncertain = unavailable;
    const gateway = kind === 'organization' ? f.gateway() : f.gateway;
    try {
      await assert.rejects(gateway.execute(input), { code: 'EXECUTION_SIGNATURE' });
      await assert.rejects(gateway.reconcile({ operationID, signature: wrong }), { code: 'EXECUTION_SIGNATURE' });
      // After the end of the dispatch lease the binding is refused before the signature is checked.
      if (kind === 'personal') {
        f.advance(301);
        await assert.rejects(gateway.reconcile({ operationID, signature: wrong }), { code: 'EXECUTION_BINDING_INACTIVE' });
      }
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

test('organization gateway: foreign operations, the size of the record and a provider that does not answer', async () => {
  const f = createOrganizationGatewayFixture(), other = executionResolutionFixture(reset, { journal: f.journal });
  try {
    const gateway = f.gateway();
    const foreign = other.request('first document');
    await assert.rejects(other.gateway.execute(foreign.input), /socket hang up/);
    await other.gateway.abandon(other.resolution(foreign.operationID));
    await assert.rejects(gateway.reconcile({ operationID: foreign.operationID, signature: c.random(64) }),
      { code: 'EXECUTION_DISPATCH_REQUIRED' });
    assert.equal(lateSignature(f.journal, foreign.operationID), null);
    await assert.rejects(gateway.execute({ ...f.input, tbs: Buffer.alloc(16 * 1024 * 1024) }),
      { code: 'EXECUTION_INPUT_LIMIT' });
    assert.equal(gateway.getOperationResult(f.operationID), undefined);
    f.hooks.beforeSign = () => { throw Object.assign(new Error('connect ECONNREFUSED'), { notDispatched: true }); };
    await assert.rejects(gateway.execute(f.input), /EXECUTION_NOT_DISPATCHED/);
    const late = c.sign(f.prepared.tbs, f.keys.seal.privateKey);
    f.hooks.capabilities = () => { throw new Error('provider down'); };
    await assert.rejects(gateway.reconcile({ operationID: f.operationID, signature: late }),
      { code: 'EXECUTION_OPERATION_RESOLVED' });
    assert.deepEqual(lateSignature(f.journal, f.operationID).signature, late);
  } finally {
    f.close();
  }
});

const gatewayKinds = ['personal', 'organization'];
const otherDocumentKey = c.generate('ml-dsa-65').publicKey;
async function lateFixture(kind, outcome = 'UNKNOWN_EXECUTION') {
  const stopped = outcome === 'NOT_DISPATCHED';
  const stop = () => {
    if (stopped) throw Object.assign(new Error('before dispatch'), { notDispatched: true });
    throw Object.assign(new Error('provider stopped'), { code: 'ECONNRESET' });
  };
  const organization = kind === 'organization',
    f = organization ? createOrganizationGatewayFixture() : fixture(stop),
    gateway = organization ? f.gateway() : f.gateway,
    { input, operationID } = organization ? f : f.request('synthetic late signature'),
    document = organization ? f.keys.seal : f.document,
    journal = f.journal,
    id = c.b64u(operationID),
    clock = organization ? () => f.context.knowledgeTime : gateway.clock,
    calls = organization ? () => f.calls.sign : () => f.state.calls,
    baseBackend = organization ? f.backend : gateway.backend;
  if (organization) f.hooks.beforeSign = stop;
  const another = (provider = 'available', authorize = async () => false, query = async () => {}) => {
    const backend = {
      ...baseBackend,
      capabilities: async () => {
        if (await query() === true) return undefined;
        if (provider === 'unavailable')
          throw Object.assign(new Error('provider unavailable'), { code: 'PROVIDER_UNAVAILABLE' });
        return {
          input: 'MESSAGE',
          publicKey: provider === 'different key' ? otherDocumentKey : document.publicKey,
        };
      },
    };
    return organization
      ? new ExecutionBindingGateway({ ...f.gatewayOptions, backend, authorize })
      : f.another({ backend, authorize });
  };
  const resolve = async () => {
    if (!organization) {
      await f.another().abandon(f.resolution(operationID));
    } else {
      journal.transaction(() => {
        journal.put('execution-resolution', id, { outcome: 'NOT_DISPATCHED', at: clock() });
        const lockID = c.b64u(c.keyID(document.publicKey)),
          lock = journal.get('execution-key-lock', lockID);
        journal.put('execution-key-lock', lockID, { operationID: null }, lock.revision);
      });
    }
  };
  try {
    await assert.rejects(gateway.execute(input),
      { code: stopped ? 'EXECUTION_NOT_DISPATCHED' : 'ECONNRESET' });
    assert.equal(gateway.getOperationResult(operationID).status, 'UNKNOWN_EXECUTION');
    if (outcome === 'ABANDONED') await resolve();
    assert.equal(gateway.getOperationResult(operationID).resolution,
      outcome === 'UNKNOWN_EXECUTION' ? undefined : outcome);
  } catch (error) {
    journal.close();
    throw error;
  }
  const valid = c.sign(input.tbs, document.privateKey),
    second = c.sign(input.tbs, document.privateKey),
    invalid = Buffer.alloc(valid.length);
  assert.notDeepEqual(second, valid);
  assert(c.verify(input.tbs, valid, document.publicKey));
  assert(c.verify(input.tbs, second, document.publicKey));
  assert(!c.verify(input.tbs, invalid, document.publicKey));
  return {
    another, resolve, operationID, id, journal, document, clock, calls, advance: f.advance,
    signatures: { valid, second, invalid },
    kept: () => lateSignature(journal, operationID),
    raw: () => journal.get('execution-late-signature', id),
    replaceDispatchKey(publicKey) {
      const row = journal.get('execution-dispatch', id),
        { publicKey: previous, ...old } = row.value;
      assert.deepEqual(previous, c.spki(document.publicKey));
      journal.put('execution-dispatch', id,
        publicKey ? { ...old, publicKey: c.spki(publicKey) } : old, row.revision);
    },
    close: () => journal.close(),
  };
}

test('late signature retention by gateway, resolution, candidate, provider and record', async () => {
  const counts = { personal: 0, organization: 0 };
  for (const kind of gatewayKinds)
    for (const outcome of (kind === 'personal'
      ? ['UNKNOWN_EXECUTION', 'ABANDONED', 'NOT_DISPATCHED']
      : ['UNKNOWN_EXECUTION', 'NOT_DISPATCHED']))
      for (const candidates of [['valid'], ['invalid'], ['invalid', 'valid'], ['valid', 'second']])
        for (const provider of ['available', 'unavailable', 'different key'])
          for (const recorded of [true, false]) {
            const f = await lateFixture(kind, outcome);
            try {
              const label = [kind, outcome, candidates.join(' then '), provider, recorded].join(', '),
                resolved = outcome !== 'UNKNOWN_EXECUTION',
                hasKey = recorded || provider === 'available',
                gateway = f.another(provider),
                before = f.calls();
              if (!recorded) f.replaceDispatchKey();
              let expected = null;
              for (const candidate of candidates) {
                const signature = f.signatures[candidate], observedAt = f.clock();
                const code = resolved ? 'EXECUTION_OPERATION_RESOLVED'
                  : provider === 'unavailable' ? 'PROVIDER_UNAVAILABLE'
                    : provider === 'different key' ? 'ACTIVATION_BINDING'
                      : candidate === 'invalid' ? 'EXECUTION_SIGNATURE' : 'EXECUTION_DENIED';
                await assert.rejects(gateway.reconcile({ operationID: f.operationID, signature }),
                  { code }, label);
                if (resolved && !expected && (!hasKey || candidate !== 'invalid'))
                  expected = { signature, observedAt, resolution: outcome, verified: hasKey };
                assert.deepEqual(f.kept(), expected, label);
                assert.equal(f.raw()?.revision, expected === null ? undefined : 0, label);
                assert.equal(f.calls(), before, label);
                f.advance(1);
              }
              counts[kind]++;
            } finally {
              f.close();
            }
          }
  assert.deepEqual(counts, { personal: 72, organization: 48 });
});

for (const kind of gatewayKinds) {
  test(kind + ' gateway promotes or replaces the first unverified candidate', async () => {
    for (const initial of ['invalid', 'valid']) {
      const f = await lateFixture(kind, 'NOT_DISPATCHED');
      try {
        f.replaceDispatchKey();
        const call = (provider, signature) => assert.rejects(
          f.another(provider).reconcile({ operationID: f.operationID, signature }),
          { code: 'EXECUTION_OPERATION_RESOLVED' },
        );
        const first = { signature: f.signatures[initial], observedAt: f.clock(),
          resolution: 'NOT_DISPATCHED', verified: false };
        await call('unavailable', first.signature);
        assert.deepEqual(f.kept(), first);
        f.advance(1);
        await call('different key', f.signatures.second);
        assert.deepEqual(f.kept(), first);
        assert.equal(f.raw().revision, 0);
        f.advance(1);
        const expected = initial === 'valid' ? { ...first, verified: true } : {
          ...first, signature: f.signatures.second, observedAt: f.clock(), verified: true,
        };
        await call('available', f.signatures.second);
        assert.deepEqual(f.kept(), expected);
        f.advance(1);
        await call('unavailable', f.signatures.valid);
        assert.deepEqual(f.kept(), expected);
        assert.equal(f.raw().revision, 1);
        assert.equal(f.calls(), 1);
      } finally {
        f.close();
      }
    }
  });

  test(kind + ' gateway reads an older late-signature row as unverified', async () => {
    const f = await lateFixture(kind, 'NOT_DISPATCHED');
    try {
      f.replaceDispatchKey();
      const older = { signature: f.signatures.invalid, observedAt: f.clock(), resolution: 'NOT_DISPATCHED' };
      f.journal.put('execution-late-signature', f.id, older);
      assert.deepEqual(f.kept(), { ...older, verified: false });
      assert.deepEqual({ ...f.raw().value }, older);
      f.advance(1);
      await assert.rejects(f.another('available').reconcile({
        operationID: f.operationID, signature: f.signatures.valid,
      }), { code: 'EXECUTION_OPERATION_RESOLVED' });
      assert.deepEqual(f.kept(), {
        ...older, signature: f.signatures.valid, observedAt: f.clock(), verified: true,
      });
      assert.equal(f.calls(), 1);
    } finally {
      f.close();
    }
  });

  test(kind + ' gateway treats a recorded key outside the retained binding as unavailable', async () => {
    const f = await lateFixture(kind, 'NOT_DISPATCHED');
    try {
      f.replaceDispatchKey(otherDocumentKey);
      await assert.rejects(f.another('available').reconcile({
        operationID: f.operationID, signature: f.signatures.invalid,
      }), { code: 'EXECUTION_OPERATION_RESOLVED' });
      assert.deepEqual(f.kept(), { signature: f.signatures.invalid, resolution: 'NOT_DISPATCHED',
        observedAt: f.clock(), verified: false });
      assert.equal(f.calls(), 1);
    } finally {
      f.close();
    }
  });

  test(kind + ' gateway checks resolution after completion authorization', async () => {
    for (const method of ['finish', 'reconcile'])
      for (const resolved of [true, false])
        for (const decision of [true, false, 'throw']) {
          if (!resolved && decision === true) continue;
          const f = await lateFixture(kind);
          const denied = Object.assign(new Error('completion callback failed'), { code: 'COMPLETION_CALLBACK' });
          try {
            let authorizations = 0;
            const gateway = f.another('available', async () => {
              authorizations++;
              if (resolved) await f.resolve();
              f.advance(1);
              if (decision === 'throw') throw denied;
              return decision;
            });
            const signature = f.signatures.valid;
            const completion = method === 'finish'
              ? gateway.finish(f.id, signature, f.document.publicKey)
              : gateway.reconcile({ operationID: f.operationID, signature });
            if (resolved) await assert.rejects(completion, { code: 'EXECUTION_OPERATION_RESOLVED' });
            else if (decision === 'throw') await assert.rejects(completion, (error) => error === denied);
            else await assert.rejects(completion, { code: 'EXECUTION_DENIED' });
            assert.equal(authorizations, 1);
            assert.equal(f.calls(), 1);
            assert.deepEqual(f.kept(), resolved ? { signature, observedAt: f.clock(), verified: true,
              resolution: kind === 'personal' ? 'ABANDONED' : 'NOT_DISPATCHED' } : null);
          } finally {
            f.close();
          }
        }
  });

  test(kind + ' gateway finish refuses completion and keeps only a valid signature', async () => {
    const f = await lateFixture(kind, 'NOT_DISPATCHED');
    try {
      await assert.rejects(f.another().finish(f.id, f.signatures.invalid, f.document.publicKey),
        { code: 'EXECUTION_OPERATION_RESOLVED' });
      assert.equal(f.raw(), undefined);
      assert.equal(f.kept(), null);
      await assert.rejects(f.another().finish(f.id, f.signatures.valid, f.document.publicKey),
        { code: 'EXECUTION_OPERATION_RESOLVED' });
      assert.deepEqual(f.kept(), { signature: f.signatures.valid, observedAt: f.clock(),
        resolution: 'NOT_DISPATCHED', verified: true });
      assert.equal(f.calls(), 1);
    } finally {
      f.close();
    }
  });
}

for (const kind of gatewayKinds)
  test(kind + ' gateway does not update an unverified row on an invalid candidate with a key', async () => {
    const f = await lateFixture(kind, 'NOT_DISPATCHED');
    try {
      f.replaceDispatchKey();
      await assert.rejects(f.another('unavailable').reconcile({
        operationID: f.operationID, signature: f.signatures.valid,
      }), { code: 'EXECUTION_OPERATION_RESOLVED' });
      const before = f.raw();
      assert.equal(before.value.verified, false);
      f.advance(1);
      await assert.rejects(f.another('available').reconcile({
        operationID: f.operationID, signature: f.signatures.invalid,
      }), { code: 'EXECUTION_OPERATION_RESOLVED' });
      assert.deepEqual(f.raw(), before);
      assert.equal(f.calls(), 1);
    } finally {
      f.close();
    }
  });

for (const kind of gatewayKinds) {
  test(kind + ' gateway keeps a signature when the operation is resolved during the query of the key', async () => {
    for (const resolved of [true, false])
      for (const candidate of ['valid', 'invalid']) {
        const f = await lateFixture(kind);
        try {
          const down = Object.assign(new Error('provider unavailable'), { code: 'PROVIDER_UNAVAILABLE' }),
            gateway = f.another('available', async () => false, async () => {
              if (resolved) await f.resolve();
              throw down;
            }), signature = f.signatures[candidate];
          await assert.rejects(gateway.reconcile({ operationID: f.operationID, signature }),
            resolved ? { code: 'EXECUTION_OPERATION_RESOLVED' } : (error) => error === down);
          assert.deepEqual(f.kept(), resolved && candidate === 'valid' ? { signature, observedAt: f.clock(),
            verified: true, resolution: kind === 'personal' ? 'ABANDONED' : 'NOT_DISPATCHED' } : null);
        } finally {
          f.close();
        }
      }
  });

  test(kind + ' gateway reports the error of the completion when the check after it fails', async () => {
    const f = await lateFixture(kind);
    try {
      let broken = false;
      const get = f.journal.get, denied = new Error('completion callback failed');
      f.journal.get = function (...args) {
        if (broken) throw Error('journal unavailable');
        return get.apply(this, args);
      };
      const gateway = f.another('available', async () => { broken = true; throw denied; });
      await assert.rejects(gateway.finish(f.id, f.signatures.valid, f.document.publicKey),
        (error) => error === denied);
      broken = false;
      assert.equal(f.kept(), null);
    } finally {
      f.close();
    }
  });

  test(kind + ' gateway keeps the evidence when the provider names no key, and nothing invalid', async () => {
    for (const [answer, candidate, recorded, kept] of [
      ['nothing', 'valid', true, true], ['nothing', 'invalid', true, false],
      ['key', 'invalid', false, false], ['key', 'valid', false, true],
    ]) {
      const f = await lateFixture(kind);
      try {
        if (!recorded) f.replaceDispatchKey();
        const gateway = f.another('available', async () => true, async () => {
          if (!f.journal.get('execution-resolution', f.id)) await f.resolve();
          return answer === 'nothing';
        });
        await assert.rejects(gateway.reconcile({ operationID: f.operationID, signature: f.signatures[candidate] }),
          { code: 'EXECUTION_OPERATION_RESOLVED' });
        assert.equal(f.kept()?.verified, kept ? true : undefined);
      } finally {
        f.close();
      }
    }
  });

  test(kind + ' gateway reports that the evidence could not be stored', async () => {
    const f = await lateFixture(kind);
    try {
      const put = f.journal.put, full = new Error('disk full');
      f.journal.put = function (namespace, ...args) {
        if (namespace === 'execution-late-signature') throw full;
        return put.call(this, namespace, ...args);
      };
      const gateway = f.another('available', async () => { await f.resolve(); return true; });
      await assert.rejects(gateway.finish(f.id, f.signatures.valid, f.document.publicKey),
        (error) => error === full);
      assert.equal(f.kept(), null);
    } finally {
      f.close();
    }
  });

  test(kind + ' gateway judges a late signature before the other arguments', async () => {
    const f = await lateFixture(kind, 'NOT_DISPATCHED');
    try {
      const code = { code: 'EXECUTION_OPERATION_RESOLVED' };
      await assert.rejects(f.another().finish(f.id, Buffer.alloc(65537), f.document.publicKey), code);
      assert.equal(f.kept(), null);
      await assert.rejects(f.another().finish(f.id, f.signatures.valid, undefined), code);
      assert.equal(f.kept().verified, true);
    } finally {
      f.close();
    }
  });
}
