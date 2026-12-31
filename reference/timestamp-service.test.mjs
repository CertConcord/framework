import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { TimestampService, TimestampResponseVerifier } from './timestamp-service.mjs';
import { parseTimestampResponse } from './timestamp-protocol.mjs';
import {
  O,
  epoch,
  applicationFixture,
  deferred,
  operation,
  clone,
  assertVerdict,
  cmsView,
} from './timestamp-application-fixtures.mjs';
import { CLASSICAL_VERIFICATION_FIXTURE, classicalFixtureKey } from './classical-fixtures.mjs';
import { issueUncheckedCertificateForTest } from './unchecked-certificate-fixtures.mjs';

let f;
before(() => {
  f = applicationFixture();
});
after(() => f?.close());
function harness(t, overrides = {}) {
  const journal = overrides.journal ?? new Journal();
  if (!overrides.journal) t.after(() => journal.close());
  const state = {
    context: f.context(),
    reading: {
      sourceID: 'fixture-clock',
      genTime: epoch + 20,
      accuracyMicros: 0,
      synchronized: true,
    },
    signs: 0,
    clocks: 0,
    contexts: 0,
    signatures: [],
    ...overrides.state,
  };
  const authority = overrides.authority ?? f.tsa;
  const options = {
    journal,
    serviceID: overrides.serviceID ?? 'fixture-service',
    certificate: Buffer.from(authority.der),
    certificates: [Buffer.from(f.root.der)],
    signer: {
      publicKeyDER: c.spki(authority.publicKey),
      sign: async (tbs, metadata) => {
        state.signs++;
        assert.equal(journal.depth ?? 0, 0, 'external signer runs outside SQLite transaction');
        const signature = c.sign(tbs, authority.privateKey);
        state.signatures.push(Buffer.from(signature));
        return overrides.sign ? overrides.sign(tbs, metadata, signature, state) : signature;
      },
    },
    policyOID: O.policy,
    classicalException: CLASSICAL_VERIFICATION_FIXTURE,
    clock: {
      read: async () => {
        state.clocks++;
        return state.reading;
      },
    },
    readContext: async () => {
      state.contexts++;
      return overrides.readContext ? overrides.readContext(state) : state.context;
    },
  };
  return { service: new TimestampService(options), journal, state, options };
}
const persisted = (journal, op) => {
  const row = journal.db.prepare('SELECT value FROM state WHERE id=?').get(op.toString('hex'));
  return row && c.decodeCBOR(row.value);
};

for (const certReq of [true, false])
  test(`service emits a standard verifiable response for certReq=${certReq}`, async (t) => {
    const h = harness(t),
      requestDER = f.request({ certReq });
    const result = await h.service.issue({ operationID: operation(1), requestDER });
    assert.equal(result.state, 'COMPLETED');
    assertVerdict(result.verification, 'VALID');
    assert.equal(h.state.signs, 1);
    const token = parseTimestampResponse(result.responseDER).tokenDER;
    assert.equal(cmsView(token).certificates.length, certReq ? 2 : 0);
    assert.deepEqual(
      cmsView(token)
        .signed.map((node) => c.oidText(node.children[0]))
        .sort(),
      [O.contentType, O.messageDigest, O.ess].sort(),
    );
    assertVerdict(
      await new TimestampResponseVerifier({ readContext: async () => f.context() }).verify({
        requestDER,
        responseDER: result.responseDER,
      }),
      'VALID',
    );
    if (certReq) f.checkOpenSSL(token);
  });

test('service accepts a standard nonce-free request without asserting request freshness', async (t) => {
  const h = harness(t),
    result = await h.service.issue({
      operationID: operation(2),
      requestDER: f.request({ nonce: null }),
    });
  assertVerdict(result.verification, 'VALID');
  assert.equal(result.verification.nonceBound, false);
});

test('constructor binds the actual signing public key to the configured TSU certificate', (t) => {
  const h = harness(t);
  assert.throws(
    () =>
      new TimestampService({
        classicalException: CLASSICAL_VERIFICATION_FIXTURE,
        ...h.options,
        signer: { ...h.options.signer, publicKeyDER: c.spki(f.successor.publicKey) },
      }),
    { code: 'TSP_SIGNER_KEY_BINDING', overall: 'INVALID' },
  );
});

test('a callback signature from another key becomes a retained standard rejection', async (t) => {
  const h = harness(t, { sign: async (tbs) => c.sign(tbs, f.successor.privateKey) });
  const result = await h.service.issue({ operationID: operation(3), requestDER: f.request() });
  assert.equal(result.state, 'COMPLETED');
  assertVerdict(result.verification, 'INVALID');
  assert.equal(parseTimestampResponse(result.responseDER).status, 2);
  assert.deepEqual(parseTimestampResponse(result.responseDER).failureBits, [25]);
});

test('unaccepted policy is durably rejected before clock or signer callbacks', async (t) => {
  const h = harness(t),
    requestDER = f.request({ policyOID: '1.2.3.4' }),
    op = operation(4);
  const first = await h.service.issue({ operationID: op, requestDER });
  assert.equal(parseTimestampResponse(first.responseDER).status, 2);
  assert.deepEqual(parseTimestampResponse(first.responseDER).failureBits, [15]);
  const second = await h.service.issue({ operationID: op, requestDER });
  assert.deepEqual(second.responseDER, first.responseDER);
  assert.equal(h.state.signs + h.state.clocks + h.state.contexts, 0);
});

test('completed requests preserve exact randomized signature bytes without fresh callbacks', async (t) => {
  const h = harness(t),
    requestDER = f.request(),
    op = operation(5);
  const first = await h.service.issue({ operationID: op, requestDER });
  const expected = Buffer.from(first.responseDER),
    counts = [h.state.signs, h.state.clocks, h.state.contexts];
  first.responseDER.fill(0);
  first.verification.tokenDER.fill(0);
  first.operationID.fill(0);
  const lookup = h.service.result(op);
  assert.deepEqual(lookup.responseDER, expected);
  lookup.responseDER.fill(0);
  assert.deepEqual((await h.service.issue({ operationID: op, requestDER })).responseDER, expected);
  assert.deepEqual([h.state.signs, h.state.clocks, h.state.contexts], counts);
  await assert.rejects(
    h.service.issue({ operationID: op, requestDER: f.request({ nonce: 99n }) }),
    { code: 'IDEMPOTENCY_CONFLICT' },
  );
});

test('concurrent duplicate requests commit one serial and invoke the signer once', async (t) => {
  const entered = deferred(),
    release = deferred();
  const h = harness(t, {
    sign: async (_tbs, _metadata, signature) => {
      entered.resolve();
      await release.promise;
      return signature;
    },
  });
  const requestDER = f.request(),
    op = operation(6);
  const first = h.service.issue({ operationID: op, requestDER });
  await entered.promise;
  const retry = await h.service.issue({ operationID: op, requestDER });
  assert.equal(retry.state, 'UNKNOWN_EXECUTION');
  assert.equal(h.state.signs, 1);
  const reserved = persisted(h.journal, op);
  assert.equal(reserved.serial, '1');
  release.resolve();
  assertVerdict((await first).verification, 'VALID');
  assert.equal(h.state.signs, 1);
});

test('unknown signer outcome never repeats signing and reconciles the original signature', async (t) => {
  const h = harness(t, {
    sign: async () => {
      throw Error('connection lost after remote signing');
    },
  });
  const op = operation(7),
    requestDER = f.request();
  assert.equal((await h.service.issue({ operationID: op, requestDER })).state, 'UNKNOWN_EXECUTION');
  assert.equal((await h.service.issue({ operationID: op, requestDER })).state, 'UNKNOWN_EXECUTION');
  assert.equal(h.state.signs, 1);
  const reserved = persisted(h.journal, op);
  await assert.rejects(
    h.service.reconcile({
      operationID: op,
      signature: c.sign(reserved.tbs, f.successor.privateKey),
    }),
    { code: 'CADES_SIGNATURE_INVALID' },
  );
  const result = await h.service.reconcile({ operationID: op, signature: h.state.signatures[0] });
  assertVerdict(result.verification, 'VALID');
  assert.equal(persisted(h.journal, op).serial, reserved.serial);
  assert.equal(h.state.signs, 1);
});

test('nonzero accuracy retains the signed candidate until actual knowledge covers its upper bound', async (t) => {
  const h = harness(t);
  h.state.context.knowledgeTime = epoch + 20;
  h.state.reading.accuracyMicros = 500000;
  const op = operation(8),
    requestDER = f.request();
  const pending = await h.service.issue({ operationID: op, requestDER });
  assert.equal(pending.state, 'PENDING');
  assert.equal(pending.responseDER, undefined);
  assertVerdict(pending.verification, 'INDETERMINATE', 'TSP_NOT_YET_OBSERVABLE');
  const candidate = clone(persisted(h.journal, op));
  assert.equal(candidate.phase, 'SIGNED_PENDING');
  h.state.context.knowledgeTime++;
  const result = await h.service.reconcile({ operationID: op });
  assertVerdict(result.verification, 'VALID');
  assert.deepEqual(parseTimestampResponse(result.responseDER).tokenDER, candidate.tokenDER);
  assert.equal(persisted(h.journal, op).serial, candidate.serial);
  assert.equal(h.state.signs, 1);
});

test('service does not sign while a CRL is one second later than its knowledge time', async (t) => {
  const thisUpdate = epoch + 41,
    issue = async (knowledgeTime) => {
      const h = harness(t),
        context = f.context({ knowledgeTime });
      context.policy.currentMaterial.crls = [
        ...context.policy.currentMaterial.crls,
        f.crl({ number: 2, thisUpdate }),
      ];
      h.state.context = context;
      const result = await h.service.issue({ operationID: operation(12), requestDER: f.request() });
      return { result, response: parseTimestampResponse(result.responseDER), signs: h.state.signs };
    };
  const early = await issue(thisUpdate - 1);
  assert.equal(early.result.state, 'COMPLETED');
  assertVerdict(early.result.verification, 'INDETERMINATE', 'CADES_CRL_NOT_YET_KNOWN');
  assert.equal(early.response.status, 2);
  assert.deepEqual(early.response.failureBits, [17]);
  assert.equal(early.response.tokenDER, undefined);
  assert.equal(early.signs, 0);
  const equal = await issue(thisUpdate);
  assertVerdict(equal.result.verification, 'VALID');
  assert.equal(equal.response.status, 0);
  assert.equal(equal.signs, 1);
});

test('a CRL that arrives while signing holds the token back until its time is reached', async (t) => {
  const own = applicationFixture({ tsaNotAfter: epoch + 50 }),
    context = (knowledgeTime, ...crls) => {
      const value = own.context({ knowledgeTime });
      value.policy.currentMaterial.crls = [...value.policy.currentMaterial.crls, ...crls];
      return value;
    },
    later = own.crl({ number: 2, thisUpdate: epoch + 41 }),
    pending = async () => {
      const h = harness(t, {
        authority: own.tsa,
        state: { context: context(epoch + 40) },
        sign: async (_tbs, _metadata, signature, state) => {
          state.context = context(epoch + 40, later);
          return signature;
        },
      });
      const service = new TimestampService({
          ...h.options,
          certificates: [Buffer.from(own.root.der)],
        }),
        operationID = operation(13),
        held = [
          await service.issue({ operationID, requestDER: own.request() }),
          await service.issue({ operationID, requestDER: own.request() }),
          await service.reconcile({ operationID }),
          service.result(operationID),
        ];
      for (const result of held) {
        assert.equal(result.state, 'PENDING');
        assert.equal(result.responseDER, undefined);
        assertVerdict(result.verification, 'INDETERMINATE', 'CADES_CRL_NOT_YET_KNOWN');
      }
      return { h, service, operationID, tokenDER: persisted(h.journal, operationID).tokenDER };
    };
  t.after(() => own.close());
  const { h, service, operationID, tokenDER } = await pending();
  h.state.context = context(epoch + 41, later);
  const released = await service.reconcile({ operationID });
  assertVerdict(released.verification, 'VALID');
  assert.deepEqual(parseTimestampResponse(released.responseDER).tokenDER, tokenDER);
  assert.equal(h.state.signs, 1);
  // From the end of the TSA certificate on, the held token is refused for good.
  const late = await pending();
  late.h.state.context = context(epoch + 50, later);
  const refused = await late.service.reconcile({ operationID: late.operationID });
  assert.equal(refused.state, 'COMPLETED');
  assertVerdict(refused.verification, 'INVALID', 'CADES_CERTIFICATE_TIME');
  assert.equal(parseTimestampResponse(refused.responseDER).status, 2);
  assert.equal(parseTimestampResponse(refused.responseDER).tokenDER, undefined);
});

test('clock withdrawal while signing prevents release of the already signed candidate', async (t) => {
  const h = harness(t, {
    sign: async (_tbs, _metadata, signature, state) => {
      state.context.clockAdmission.status = 'WITHDRAWN';
      return signature;
    },
  });
  const op = operation(9),
    result = await h.service.issue({ operationID: op, requestDER: f.request() });
  assert.equal(result.state, 'PENDING');
  assert.equal(result.responseDER, undefined);
  assertVerdict(result.verification, 'INDETERMINATE', 'TSP_CLOCK_NOT_ADMITTED');
  assert(persisted(h.journal, op).tokenDER);
  assert.equal(h.state.signs, 1);
});

test('authority withdrawal while signing prevents a successful response and retains audit bytes', async (t) => {
  const h = harness(t, {
    sign: async (_tbs, _metadata, signature, state) => {
      const base = state.context.policy.authorityResolver;
      state.context.policy.authorityResolver = (query) =>
        query.role === 'TIMESTAMP_AUTHORITY'
          ? { overall: 'INVALID', reason: 'TEST_AUTHORITY_WITHDRAWN' }
          : base(query);
      return signature;
    },
  });
  const op = operation(10),
    result = await h.service.issue({ operationID: op, requestDER: f.request() });
  assert.equal(result.state, 'COMPLETED');
  assertVerdict(result.verification, 'INVALID', 'TEST_AUTHORITY_WITHDRAWN');
  assert.equal(parseTimestampResponse(result.responseDER).status, 2);
  assert(persisted(h.journal, op).tokenDER);
});

for (const [name, change] of [
  [
    'unknown source',
    (s) => {
      s.reading.sourceID = 'unadmitted';
    },
  ],
  [
    'unsynchronized source',
    (s) => {
      s.reading.synchronized = false;
    },
  ],
  [
    'withdrawn admission',
    (s) => {
      s.context.clockAdmission.status = 'WITHDRAWN';
    },
  ],
  [
    'accuracy beyond admission',
    (s) => {
      s.context.clockAdmission.maxAccuracyMicros = 1;
      s.reading.accuracyMicros = 2;
    },
  ],
  [
    'interval crosses admission',
    (s) => {
      s.context.clockAdmission.validUntil = epoch + 20;
    },
  ],
])
  test(`${name} is rejected before signing`, async (t) => {
    const h = harness(t);
    change(h.state);
    const result = await h.service.issue({ operationID: operation(11), requestDER: f.request() });
    assert.equal(parseTimestampResponse(result.responseDER).status, 2);
    assert.deepEqual(parseTimestampResponse(result.responseDER).failureBits, [14]);
    assert.equal(h.state.signs, 0);
  });

test('knowledge and source-clock rollback are unavailable rather than clamped', async (t) => {
  const h = harness(t);
  assertVerdict(
    (await h.service.issue({ operationID: operation(12), requestDER: f.request() })).verification,
    'VALID',
  );
  h.state.reading.genTime--;
  const rollback = await h.service.issue({
    operationID: operation(13),
    requestDER: f.request({ nonce: 43n }),
  });
  assertVerdict(rollback.verification, 'INDETERMINATE', 'TSP_CLOCK_ROLLBACK');
  h.state.reading.genTime += 2;
  h.state.context.knowledgeTime--;
  const knowledge = await h.service.issue({
    operationID: operation(14),
    requestDER: f.request({ nonce: 44n }),
  });
  assertVerdict(knowledge.verification, 'INDETERMINATE', 'TSP_CLOCK_ROLLBACK');
  assert.equal(h.state.signs, 1);
});

test('caller and signer buffer mutation cannot rewrite reserved input or the certificate', async (t) => {
  const entered = deferred(),
    release = deferred();
  const h = harness(t, {
    readContext: async (state) => {
      if (state.contexts === 1) {
        entered.resolve();
        await release.promise;
      }
      return state.context;
    },
    sign: async (tbs, metadata, signature) => {
      tbs.fill(0);
      metadata.operationID.fill(0);
      metadata.certificateID.fill(0);
      return signature;
    },
  });
  const requestDER = f.request(),
    expected = Buffer.from(requestDER),
    op = operation(15),
    expectedID = Buffer.from(op);
  const pending = h.service.issue({ operationID: op, requestDER });
  await entered.promise;
  requestDER.fill(0);
  op.fill(0);
  h.options.certificate.fill(0);
  h.options.certificates[0].fill(0);
  h.options.signer.publicKeyDER.fill(0);
  release.resolve();
  const result = await pending;
  assertVerdict(result.verification, 'VALID');
  assert.deepEqual(persisted(h.journal, expectedID).requestDER, expected);
  assert.deepEqual(result.operationID, expectedID);
});

test('an operation reserved before await remains bound to its original issuing certificate', async (t) => {
  const entered = deferred(),
    release = deferred(),
    journal = new Journal();
  t.after(() => journal.close());
  const h = harness(t, {
    journal,
    readContext: async (state) => {
      entered.resolve();
      await release.promise;
      return state.context;
    },
  });
  const op = operation(16),
    requestDER = f.request(),
    pending = h.service.issue({ operationID: op, requestDER });
  await entered.promise;
  const other = harness(t, { journal, authority: f.successor });
  await assert.rejects(other.service.issue({ operationID: op, requestDER }), {
    code: 'TSP_RESERVED_ISSUER_BINDING',
  });
  assert.equal(other.state.signs, 0);
  release.resolve();
  assertVerdict((await pending).verification, 'VALID');
});

test('service serials and completed bytes survive restart and configured TSU rotation', async (t) => {
  const path = f.file('application-service.sqlite'),
    op = operation(17),
    requestDER = f.request();
  let journal = new Journal(path),
    h = harness(t, { journal });
  const first = await h.service.issue({ operationID: op, requestDER });
  const firstSerial = c.intValue(
    c.parseDER(cmsView(parseTimestampResponse(first.responseDER).tokenDER).embeddedContent)
      .children[3],
  );
  journal.close();
  journal = new Journal(path);
  t.after(() => journal.close());
  h = harness(t, { journal, authority: f.successor });
  assert.deepEqual(h.service.result(op).responseDER, first.responseDER);
  assert.equal(h.state.contexts + h.state.signs, 0);
  const second = await h.service.issue({
    operationID: operation(18),
    requestDER: f.request({ nonce: 43n }),
  });
  assertVerdict(second.verification, 'VALID');
  const secondSerial = c.intValue(
    c.parseDER(cmsView(parseTimestampResponse(second.responseDER).tokenDER).embeddedContent)
      .children[3],
  );
  assert.equal(secondSerial, firstSerial + 1n);
});

test('a failed signed-candidate write keeps an uncertain operation and requires exact reconciliation', async (t) => {
  const h = harness(t),
    original = h.journal.put.bind(h.journal);
  let failOnce = true;
  h.journal.put = (namespace, id, value, revision) => {
    if (failOnce && value.phase === 'SIGNED_PENDING') {
      failOnce = false;
      throw Error('simulated write failure');
    }
    return original(namespace, id, value, revision);
  };
  const op = operation(19),
    requestDER = f.request();
  const first = await h.service.issue({ operationID: op, requestDER });
  assert.equal(first.state, 'UNKNOWN_EXECUTION');
  assert.equal(first.responseDER, undefined);
  assert.equal((await h.service.issue({ operationID: op, requestDER })).state, 'UNKNOWN_EXECUTION');
  assert.equal(h.state.signs, 1);
  assertVerdict(
    (await h.service.reconcile({ operationID: op, signature: h.state.signatures[0] })).verification,
    'VALID',
  );
});

test('failed final completion cannot escape as success or cause a replacement signature', async (t) => {
  const h = harness(t),
    original = h.journal.reconcile.bind(h.journal);
  let failOnce = true;
  h.journal.reconcile = (...args) => {
    if (failOnce) {
      failOnce = false;
      throw Error('simulated completion commit failure');
    }
    return original(...args);
  };
  const op = operation(20),
    requestDER = f.request();
  const first = await h.service.issue({ operationID: op, requestDER });
  assert.equal(first.state, 'UNKNOWN_EXECUTION');
  assert.equal(first.responseDER, undefined);
  assert.equal(h.state.signs, 1);
  const result = await h.service.reconcile({ operationID: op });
  assertVerdict(result.verification, 'VALID');
  assert.equal(h.state.signs, 1);
});

test('a known appointment gap inside the timestamp interval prevents signing', async (t) => {
  const h = harness(t),
    base = h.state.context.policy.authorityResolver;
  h.state.reading.accuracyMicros = 2000000;
  h.state.context.policy.authorityResolver = (query) =>
    query.role === 'TIMESTAMP_AUTHORITY' && query.stateTime === epoch + 19
      ? { overall: 'INDETERMINATE', reason: 'TEST_APPOINTMENT_GAP' }
      : base(query);
  const result = await h.service.issue({ operationID: operation(21), requestDER: f.request() });
  assert.notEqual(result.verification.overall, 'VALID');
  assert.equal(h.state.signs, 0, 'a known unauthorized interval must not reach the signer');
});

for (const corruption of ['missing', 'rolled back'])
  test(`${corruption} serial allocator does not reuse a previously reserved serial`, async (t) => {
    const h = harness(t);
    assertVerdict(
      (await h.service.issue({ operationID: operation(22), requestDER: f.request() })).verification,
      'VALID',
    );
    const row = h.journal.db
      .prepare("SELECT namespace, revision FROM state WHERE id='serial'")
      .get();
    if (corruption === 'missing')
      h.journal.db
        .prepare("DELETE FROM state WHERE namespace=? AND id='serial'")
        .run(row.namespace);
    else h.journal.put(row.namespace, 'serial', { value: '0' }, row.revision);
    const result = await h.service.issue({
      operationID: operation(23),
      requestDER: f.request({ nonce: 43n }),
    });
    assert.notEqual(result.verification.overall, 'VALID');
    assert.equal(h.state.signs, 1);
  });

test('serial exhaustion is a durable rejection rather than wraparound', async (t) => {
  const h = harness(t);
  await h.service.issue({ operationID: operation(24), requestDER: f.request() });
  const row = h.journal.db.prepare("SELECT namespace, revision FROM state WHERE id='serial'").get();
  h.journal.put(row.namespace, 'serial', { value: ((1n << 160n) - 1n).toString() }, row.revision);
  const result = await h.service.issue({
    operationID: operation(25),
    requestDER: f.request({ nonce: 43n }),
  });
  assert.notEqual(result.verification.overall, 'VALID');
  assert.equal(h.state.signs, 1);
});

test('policy withdrawal during the asynchronous clock read is rechecked before signing', async (t) => {
  const h = harness(t);
  h.options.clock.read = async () => h.state.reading;
  const base = h.state.context.policy.authorityResolver;
  const service = new TimestampService({
    classicalException: CLASSICAL_VERIFICATION_FIXTURE,
    ...h.options,
    clock: {
      read: async () => {
        h.state.context.policy.authorityResolver = (query) =>
          query.role === 'TIMESTAMP_AUTHORITY'
            ? { overall: 'INVALID', reason: 'TEST_WITHDRAWN_DURING_CLOCK' }
            : base(query);
        return h.state.reading;
      },
    },
  });
  const result = await service.issue({ operationID: operation(26), requestDER: f.request() });
  assert.notEqual(result.verification.overall, 'VALID');
  assert.equal(h.state.signs, 0);
});

test('a failing admitted clock callback produces timeNotAvailable without signing', async (t) => {
  const h = harness(t),
    service = new TimestampService({
      classicalException: CLASSICAL_VERIFICATION_FIXTURE,
      ...h.options,
      clock: {
        read: async () => {
          throw Error('offline');
        },
      },
    });
  const result = await service.issue({ operationID: operation(27), requestDER: f.request() });
  assert.equal(result.state, 'COMPLETED');
  assertVerdict(result.verification, 'INDETERMINATE', 'TSP_CLOCK_UNAVAILABLE');
  assert.deepEqual(parseTimestampResponse(result.responseDER).failureBits, [14]);
  assert.equal(h.state.signs, 0);
});

test('a pre-sign persistence failure is typed unavailable with the original operation ID and no external effect', async (t) => {
  const h = harness(t),
    original = h.journal.put.bind(h.journal),
    op = operation(28);
  let failOnce = true;
  h.journal.put = (...args) => {
    if (failOnce) {
      failOnce = false;
      throw Error('database unavailable');
    }
    return original(...args);
  };
  await assert.rejects(h.service.issue({ operationID: op, requestDER: f.request() }), (error) => {
    assert.equal(error.code, 'TSP_PERSISTENCE_UNAVAILABLE');
    assert.equal(error.overall, 'INDETERMINATE');
    assert.deepEqual(error.operationID, op);
    return true;
  });
  assert.equal(h.state.signs + h.state.clocks, 0);
  assertVerdict(
    (await h.service.issue({ operationID: op, requestDER: f.request() })).verification,
    'VALID',
  );
  assert.equal(h.state.signs, 1);
});

test('timestamp service constructor refuses unreadable certificate validity', (t) => {
  assert(harness(t).service);
  const [tbs, algorithm, signature] = c.parseDER(f.tsa.der).children;
  for (const index of [0, 1]) {
    const fields = tbs.children.map(({ raw }) => raw);
    const times = tbs.children[4].children.map(({ tag, value, raw }, i) => {
      if (i !== index) return raw;
      const changed = Buffer.from(value);
      changed[0] = 0xff;
      return c.der(tag, changed);
    });
    fields[4] = c.seq(...times);
    const der = c.seq(c.seq(...fields), algorithm.raw, signature.raw);
    assert.throws(() => harness(t, { authority: { ...f.tsa, der } }), {
      code: 'DER_TIME_CHARACTER',
    });
  }
});

test('the clock interval must fit inside the signing certificate before signing', async (t) => {
  const rootKey = classicalFixtureKey('ec'),
    tsaKey = classicalFixtureKey('ec');
  const rootName = p.name('Synthetic clock test root');
  const root = p.issueCertificate(
    {
      publicKey: rootKey.publicKey,
      subject: rootName,
      issuer: rootName,
      serial: 1,
      ca: true,
      notBefore: epoch - 40,
      notAfter: epoch + 100,
    },
    rootKey.privateKey,
  );
  const tsaCertificate = (extraExtensions, issue = p.issueCertificate) =>
    issue(
      {
        publicKey: tsaKey.publicKey,
        subject: p.name('Synthetic clock tester'),
        issuer: rootName,
        issuerCertificate: root,
        serial: 2,
        profileID: 'CERTCONCORD-TSA-v1',
        notBefore: epoch + 19,
        notAfter: epoch + 23,
        extraExtensions,
      },
      rootKey.privateKey,
    );
  const certificate = tsaCertificate([
      p.extension('2.5.29.35', c.seq(c.der(0x80, c.sha256(c.spki(rootKey.publicKey))))),
    ]),
    unidentified = tsaCertificate([], issueUncheckedCertificateForTest);
  const crl = f.crl({
    issuer: { cert: p.parseCertificate(root), privateKey: rootKey.privateKey },
    thisUpdate: epoch + 5,
    nextUpdate: epoch + 100,
  });
  const policy = f.policy({
    trustedRoots: [root],
    authorityResolver: () => ({ overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }),
    currentMaterial: { certificates: [root, certificate, unidentified], crls: [crl] },
    keyDeadlines: Object.fromEntries(
      [rootKey, tsaKey].map(({ publicKey }) => [c.keyID(publicKey).toString('hex'), epoch + 100]),
    ),
  });
  for (const [side, genTime, good, bad] of [
    ['lower', epoch + 20, 1000000, 1000001],
    ['upper', epoch + 22, 0, 1000000],
  ]) {
    const issue = async (accuracyMicros, der = certificate) => {
      const h = harness(t, { authority: { ...tsaKey, der } });
      h.state.context = f.context({ knowledgeTime: epoch + 22, policy });
      h.state.reading = { ...h.state.reading, genTime, accuracyMicros };
      const service = new TimestampService({ ...h.options, certificates: [root] });
      const result = await service.issue({ operationID: c.random(), requestDER: f.request() });
      return { result, signs: h.state.signs };
    };
    const accepted = await issue(good);
    assertVerdict(accepted.result.verification, 'VALID');
    assert.equal(accepted.signs, 1, side);
    const refused = await issue(bad);
    assertVerdict(refused.result.verification, 'INVALID', 'TSP_CERTIFICATE_INTERVAL');
    assert.equal(refused.signs, 0, side);
    // A certificate that does not name the key of its issuer is not judged.
    const unnamed = await issue(good, unidentified);
    assertVerdict(
      unnamed.result.verification,
      'UNSUPPORTED',
      'CADES_CERTIFICATE_AUTHORITY_KEY_IDENTIFIER_MISSING_UNSUPPORTED',
    );
    assert.equal(unnamed.signs, 0, side);
  }
});

for (const fault of [
  'write',
  'write and readback',
  'acknowledgement',
  'acknowledgement and readback',
]) {
  test(`a rejection before reservation tolerates a failed ${fault}`, async (t) => {
    const h = harness(t);
    const op = operation(99),
      key = op.toString('hex');
    const requestDER = Buffer.from([0]);
    const reconcile = h.journal.reconcile.bind(h.journal);
    const transaction = h.journal.transaction.bind(h.journal);
    const get = h.journal.get.bind(h.journal);
    let failRead = false,
      completedWrite = false,
      armed = true;
    h.journal.get = (namespace, id) => {
      if (failRead && id === key) throw Error('read unavailable');
      return get(namespace, id);
    };
    h.journal.reconcile = (...args) => {
      if (armed && fault.startsWith('write')) {
        armed = false;
        failRead = fault.endsWith('readback');
        throw Error('write unavailable');
      }
      const result = reconcile(...args);
      completedWrite = true;
      return result;
    };
    h.journal.transaction = (work) => {
      const outer = h.journal.depth === 0;
      const result = transaction(work);
      if (outer && armed && completedWrite && fault.startsWith('acknowledgement')) {
        armed = false;
        failRead = fault.endsWith('readback');
        throw Error('acknowledgement unavailable');
      }
      return result;
    };
    const call = h.service.issue({ operationID: op, requestDER });
    if (fault === 'acknowledgement') assert.equal((await call).state, 'COMPLETED');
    else
      await assert.rejects(call, {
        code: 'TSP_PERSISTENCE_UNAVAILABLE',
        overall: 'INDETERMINATE',
        operationID: op,
      });
    failRead = false;
    const committed = fault.startsWith('acknowledgement');
    assert.equal(persisted(h.journal, op).phase, committed ? 'COMPLETED' : 'REQUESTED');
    const operationRow = h.journal.db
      .prepare('SELECT status FROM operations WHERE id LIKE ?')
      .get('%/' + key);
    assert.equal(operationRow.status, committed ? 'COMPLETED' : 'DISPATCHED');
    assert.equal((await h.service.reconcile({ operationID: op })).state, 'COMPLETED');
    assert.equal(h.state.signs, 0);
  });
}

for (const method of ['issue', 'reconcile']) {
  test(`${method} resumes a legacy unknown operation without a signing reservation`, async (t) => {
    const h = harness(t);
    const op = operation(98),
      key = op.toString('hex'),
      requestDER = f.request();
    const put = h.journal.put.bind(h.journal);
    h.journal.put = (namespace, id, value, revision) => {
      if (value.phase === 'SIGNING') throw Error('reservation unavailable');
      return put(namespace, id, value, revision);
    };
    await assert.rejects(h.service.issue({ operationID: op, requestDER }), {
      code: 'TSP_PERSISTENCE_UNAVAILABLE',
    });
    const row = h.journal.db.prepare('SELECT namespace, revision FROM state WHERE id=?').get(key);
    put(
      row.namespace,
      key,
      {
        ...persisted(h.journal, op),
        phase: 'UNKNOWN_EXECUTION',
        reason: 'TSP_PERSISTENCE_OUTCOME_UNKNOWN',
      },
      row.revision,
    );
    h.journal.uncertain(row.namespace + '/' + key);
    h.journal.put = put;
    const result = await h.service[method](
      method === 'issue' ? { operationID: op, requestDER } : { operationID: op },
    );
    assert.equal(result.state, 'COMPLETED');
    assert.equal(result.reason, undefined);
    assert.equal(h.state.signs, 1);
    assert.equal(h.journal.result(row.namespace + '/' + key).status, 'COMPLETED');
  });
}

test('a failed rejection read before reservation leaves the operation requested', async (t) => {
  const h = harness(t);
  const op = operation(97),
    key = op.toString('hex'),
    requestDER = Buffer.from([0]);
  const get = h.journal.get.bind(h.journal);
  let reads = 0;
  h.journal.get = (namespace, id) => {
    if (id === key && h.journal.depth === 0 && ++reads === 2) throw Error('read unavailable');
    return get(namespace, id);
  };
  await assert.rejects(h.service.issue({ operationID: op, requestDER }), {
    code: 'TSP_PERSISTENCE_UNAVAILABLE',
    overall: 'INDETERMINATE',
    operationID: op,
  });
  assert.equal(persisted(h.journal, op).phase, 'REQUESTED');
  assert.equal((await h.service.issue({ operationID: op, requestDER })).state, 'COMPLETED');
  assert.equal(h.state.signs, 0);
});

test('a rejection does not replace a reservation that another host stored', async (t) => {
  const h = harness(t);
  const op = operation(96),
    key = op.toString('hex');
  const transaction = h.journal.transaction.bind(h.journal);
  let calls = 0;
  h.journal.transaction = (work) => {
    // The first transaction stores the request and the second one its rejection.
    if (!h.journal.depth && ++calls === 2) {
      const { namespace } = h.journal.db.prepare('SELECT namespace FROM state WHERE id=?').get(key);
      const row = h.journal.get(namespace, key);
      h.journal.put(
        namespace,
        key,
        { ...row.value, phase: 'SIGNING', serial: '7', tbs: Buffer.from([1]) },
        row.revision,
      );
    }
    return transaction(work);
  };
  const result = await h.service.issue({ operationID: op, requestDER: Buffer.from([0]) });
  assert.equal(result.state, 'UNKNOWN_EXECUTION');
  assert.equal(persisted(h.journal, op).phase, 'SIGNING');
  assert.equal(persisted(h.journal, op).serial, '7');
});

test('a failed read after a refused signature leaves an unknown outcome', async (t) => {
  const h = harness(t, { sign: async (tbs) => c.sign(tbs, f.successor.privateKey) });
  const op = operation(95),
    key = op.toString('hex');
  const get = h.journal.get.bind(h.journal);
  let reads = 0;
  h.journal.get = (namespace, id) => {
    // The first read is for the signature, the second one for its rejection.
    if (id === key && h.state.signs && !h.journal.depth && ++reads === 2)
      throw Error('read unavailable');
    return get(namespace, id);
  };
  const result = await h.service.issue({ operationID: op, requestDER: f.request() });
  assert.ok(reads >= 2);
  assert.equal(result.state, 'UNKNOWN_EXECUTION');
  assert.equal(result.reason, 'TSP_PERSISTENCE_OUTCOME_UNKNOWN');
  assert.equal(persisted(h.journal, op).phase, 'UNKNOWN_EXECUTION');
  assert.equal(h.state.signs, 1);
});

// A record of an earlier version: the outcome is unknown and nothing, or only a part, was reserved.
async function legacy(h, op, extra = {}) {
  const key = op.toString('hex'),
    requestDER = f.request(),
    put = h.journal.put.bind(h.journal);
  h.journal.put = (namespace, id, value, revision) => {
    if (value.phase === 'SIGNING') throw Error('reservation unavailable');
    return put(namespace, id, value, revision);
  };
  await assert.rejects(h.service.issue({ operationID: op, requestDER }));
  h.journal.put = put;
  const row = h.journal.db.prepare('SELECT namespace, revision FROM state WHERE id=?').get(key);
  const value = {
    ...persisted(h.journal, op),
    phase: 'UNKNOWN_EXECUTION',
    reason: 'TSP_PERSISTENCE_OUTCOME_UNKNOWN',
    ...extra,
  };
  put(row.namespace, key, value, row.revision);
  return { key, requestDER, value: persisted(h.journal, op) };
}

test('an unknown operation with a part of a reservation or another certificate is left as it is', async (t) => {
  const op = operation(94);
  for (const part of [{ tbs: Buffer.from([1]) }, { serial: '7' }]) {
    const h = harness(t),
      { requestDER, value } = await legacy(h, op, part);
    for (const call of [
      () => h.service.issue({ operationID: op, requestDER }),
      () => h.service.reconcile({ operationID: op }),
    ])
      assert.equal((await call()).state, 'UNKNOWN_EXECUTION');
    assert.deepEqual(persisted(h.journal, op), value);
    assert.equal(h.state.signs, 0);
  }

  const rotated = harness(t),
    before = await legacy(rotated, op),
    successor = harness(t, { journal: rotated.journal, authority: f.successor });
  await assert.rejects(
    successor.service.issue({ operationID: op, requestDER: before.requestDER }),
    { code: 'TSP_RESERVED_ISSUER_BINDING' },
  );
  assert.deepEqual(persisted(rotated.journal, op), before.value);
  assert.equal(successor.state.signs, 0);
});

test('the recovery of an unreserved operation stores its first step or changes nothing', async (t) => {
  const h = harness(t),
    op = operation(93),
    { key, value } = await legacy(h, op);
  await assert.rejects(h.service.reconcile({ operationID: op, signature: Buffer.from([1]) }), {
    code: 'TSP_RESERVATION_MISSING',
  });
  const put = h.journal.put.bind(h.journal);
  h.journal.put = () => {
    throw Error('write unavailable');
  };
  await assert.rejects(h.service.reconcile({ operationID: op }), {
    code: 'TSP_PERSISTENCE_UNAVAILABLE',
    overall: 'INDETERMINATE',
    operationID: op,
  });
  h.journal.put = put;
  assert.deepEqual(persisted(h.journal, op), value);

  // Another host reserves the operation, or loses its signature, just before that first step.
  const transaction = h.journal.transaction.bind(h.journal);
  for (const phase of ['SIGNING', 'UNKNOWN_EXECUTION']) {
    let taken = false;
    h.journal.transaction = (work) => {
      if (!h.journal.depth && !taken) {
        taken = true;
        const row = h.journal.db
          .prepare('SELECT namespace, revision FROM state WHERE id=?')
          .get(key);
        const other = { ...value, phase, serial: '7', tbs: Buffer.from([1]) };
        put(row.namespace, key, other, row.revision);
      }
      return transaction(work);
    };
    const result = await h.service.reconcile({ operationID: op });
    assert.equal(result.state, 'UNKNOWN_EXECUTION');
    assert.equal(persisted(h.journal, op).phase, phase);
    assert.equal(persisted(h.journal, op).serial, '7');
    assert.equal(h.state.signs, 0);
    // Back to the record without a reservation.
    h.journal.transaction = transaction;
    const row = h.journal.db.prepare('SELECT namespace, revision FROM state WHERE id=?').get(key);
    put(row.namespace, key, value, row.revision);
  }
});

test('an operation that waits does not replace the state that another host stored', async (t) => {
  const h = harness(t),
    op = operation(87),
    key = op.toString('hex'),
    get = h.journal.get.bind(h.journal);
  h.state.reading = { ...h.state.reading, genTime: h.state.context.knowledgeTime + 1 };
  let before;
  h.journal.get = (namespace, id) => {
    const record = get(namespace, id);
    // The last read before the operation is stored as one that has to wait.
    if (id === key && !h.journal.depth && h.state.clocks && !before) {
      h.journal.put(
        namespace,
        key,
        {
          ...record.value,
          phase: 'UNKNOWN_EXECUTION',
          serial: '7',
          tbs: Buffer.from([1]),
          reason: 'TSP_SIGNING_OUTCOME_UNKNOWN',
        },
        record.revision,
      );
      before = persisted(h.journal, op);
    }
    return record;
  };
  const result = await h.service.issue({ operationID: op, requestDER: f.request() });
  assert.ok(before);
  assert.equal(result.state, 'UNKNOWN_EXECUTION');
  assert.equal(result.reason, 'TSP_SIGNING_OUTCOME_UNKNOWN');
  assert.deepEqual(persisted(h.journal, op), before);
  assert.equal(h.state.signs, 0);
});

test('a reservation that cannot be read back is not stored', async (t) => {
  const h = harness(t),
    op = operation(86),
    key = op.toString('hex'),
    requestDER = f.request(),
    get = h.journal.get.bind(h.journal);
  let failed = 0;
  h.journal.get = (namespace, id) => {
    if (id === key && h.journal.depth === 1 && persisted(h.journal, op)?.phase === 'SIGNING') {
      failed++;
      throw Error('read unavailable');
    }
    return get(namespace, id);
  };
  await assert.rejects(h.service.issue({ operationID: op, requestDER }), {
    code: 'TSP_PERSISTENCE_UNAVAILABLE',
    overall: 'INDETERMINATE',
    operationID: op,
  });
  assert.deepEqual([failed, h.state.signs], [1, 0]);
  assert.equal(persisted(h.journal, op).phase, 'REQUESTED');
  h.journal.get = get;
  assert.equal((await h.service.issue({ operationID: op, requestDER })).state, 'COMPLETED');
  assert.equal(h.state.signs, 1);
});

test('no read stands between the stored reservation and the signer', async (t) => {
  const h = harness(t),
    op = operation(92),
    key = op.toString('hex'),
    get = h.journal.get.bind(h.journal);
  let failed = 0;
  h.journal.get = (namespace, id) => {
    if (id === key && !h.journal.depth && !h.state.signs) {
      if (persisted(h.journal, op)?.phase === 'SIGNING') {
        failed++;
        throw Error('read unavailable');
      }
    }
    return get(namespace, id);
  };
  const result = await h.service.issue({ operationID: op, requestDER: f.request() });
  assert.equal(result.state, 'COMPLETED');
  assertVerdict(result.verification, 'VALID');
  assert.deepEqual([failed, h.state.signs], [0, 1]);
});

test('a rejection returns the response that another host completed', async (t) => {
  const h = harness(t),
    op = operation(91),
    key = op.toString('hex'),
    transaction = h.journal.transaction.bind(h.journal);
  const { responseDER: other } = await harness(t).service.issue({
    operationID: op,
    requestDER: f.request(),
  });
  let calls = 0;
  h.journal.transaction = (work) => {
    if (!h.journal.depth && ++calls === 2) {
      const { namespace } = h.journal.db.prepare('SELECT namespace FROM state WHERE id=?').get(key);
      const row = h.journal.get(namespace, key);
      h.journal.put(
        namespace,
        key,
        {
          ...row.value,
          phase: 'COMPLETED',
          serial: '7',
          tbs: Buffer.from([1]),
          responseDER: other,
        },
        row.revision,
      );
    }
    return transaction(work);
  };
  const result = await h.service.issue({ operationID: op, requestDER: Buffer.from([0]) });
  assert.equal(result.state, 'COMPLETED');
  assert.deepEqual(result.responseDER, other);
});

test('a refused signature whose rejection cannot be stored leaves an unknown outcome', async (t) => {
  const h = harness(t, { sign: async (tbs) => c.sign(tbs, f.successor.privateKey) }),
    op = operation(90),
    put = h.journal.put.bind(h.journal);
  h.journal.put = (namespace, id, value, revision) => {
    if (value.phase === 'COMPLETED') throw Error('completion unavailable');
    return put(namespace, id, value, revision);
  };
  const result = await h.service.issue({ operationID: op, requestDER: f.request() });
  assert.equal(result.state, 'UNKNOWN_EXECUTION');
  assert.equal(result.reason, 'TSP_PERSISTENCE_OUTCOME_UNKNOWN');
  assert.equal(persisted(h.journal, op).phase, 'UNKNOWN_EXECUTION');
  assert.equal(h.state.signs, 1);
});

test('a completion that fails is compared with the response of another host only after signing', async (t) => {
  const { responseDER: other } = await harness(t).service.issue({
    operationID: operation(88),
    requestDER: f.request(),
  });
  for (const signed of [false, true]) {
    const h = harness(t),
      op = operation(89),
      key = op.toString('hex'),
      put = h.journal.put.bind(h.journal),
      transaction = h.journal.transaction.bind(h.journal);
    let written = false;
    h.journal.put = (namespace, id, value, revision) => {
      if (id === key && value.phase === 'COMPLETED' && !written) {
        written = true;
        throw Error('completion unavailable');
      }
      return put(namespace, id, value, revision);
    };
    h.journal.transaction = (work) => {
      const before = written;
      try {
        return transaction(work);
      } finally {
        // The other host completes the operation after this transaction was rolled back.
        if (!h.journal.depth && written && !before) {
          const { namespace } = h.journal.db
            .prepare('SELECT namespace FROM state WHERE id=?')
            .get(key);
          const row = h.journal.get(namespace, key);
          put(
            namespace,
            key,
            { ...row.value, phase: 'COMPLETED', serial: '7', responseDER: other },
            row.revision,
          );
        }
      }
    };
    const issue = () =>
      h.service.issue({ operationID: op, requestDER: signed ? f.request() : Buffer.from([0]) });
    if (signed) await assert.rejects(issue(), { code: 'TSP_RESPONSE_CONFLICT' });
    else assert.deepEqual((await issue()).responseDER, other);
    assert.ok(written);
    assert.equal(h.state.signs, signed ? 1 : 0);
  }
});
