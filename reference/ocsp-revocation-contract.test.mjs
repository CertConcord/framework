import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { generateKeyPairSync, sign } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { bit, der, integer, octet, parseDER, seq } from './core.mjs';
import { generalizedTime, name } from './pki.mjs';
import { issueOCSP, ocspRequest, verifyOCSP } from './revocation.mjs';
import { bindClassicalFixture } from './classical-fixtures.mjs';

const key = bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'prime256v1' })),
  issuer = name('Synthetic OCSP reason issuer'), serial = 47n,
  base = Date.parse('2026-02-02T00:00:00Z') / 1000,
  thisUpdate = base + 120, nextUpdate = base + 300, revokedAt = base + 60,
  request = ocspRequest({ issuer, issuerPublicKey: key.publicKey, serial });
const time = generalizedTime(revokedAt);
const reasonField = (bytes) => der(0xa0, der(10, Buffer.from(bytes)));
const issue = (reason, timing = {}) => issueOCSP(request.raw, {
  issuer, issuerPublicKey: key.publicKey, privateKey: key.privateKey,
  thisUpdate, nextUpdate, clock: { read: () => ({ genTime: thisUpdate }) },
  records: new Map([[String(serial), { status: 'REVOKED', revokedAt, reason }]]),
  ...timing,
});
const evaluate = (raw, at = base + 150, knowledgeTime = at, selectedRequest = request.raw) =>
  verifyOCSP(raw, { request: selectedRequest, issuerPublicKey: key.publicKey, at, knowledgeTime });
function replaceInfo(raw, contents) {
  return replaceFields(raw, { 1: der(0xa1, contents) });
}
// The issuer writes only a response that its own reader accepts, so a wrong one is made here.
function replaceFields(raw, fields) {
  const outer = parseDER(raw).children, response = outer[1].children[0].children,
    [oldTBS, algorithm] = parseDER(response[1].value).children,
    single = oldTBS.children[2].children[0].children,
    changed = seq(...single.map((n, i) => fields[i] ?? n.raw)),
    tbs = seq(...oldTBS.children.map((n, i) => i === 2 ? seq(changed) : n.raw));
  return seq(outer[0].raw, der(0xa0, seq(response[0].raw,
    octet(seq(tbs, algorithm.raw, bit(sign('sha256', tbs, key.privateKey)))))));
}
const held = issue(6);
const details = (revocationReason) => ({ thisUpdate, nextUpdate, producedAt: thisUpdate, revokedAt,
  ...(revocationReason === undefined ? {} : { revocationReason }) });

for (const reason of [0, 1, 2, 3, 4, 5, 6, 9, 10])
  test('OCSP issuer preserves numeric reason ' + reason, () => {
    const raw = issue(reason), current = evaluate(raw);
    assert.deepEqual(current, { ...details(reason), status: 'REVOKED', overall: 'INVALID', reason: 'OCSP_REVOKED' });
    assert.deepEqual(evaluate(raw, base + 30, base + 130), {
      ...details(reason), status: 'GOOD', overall: 'VALID',
    });
    assert(Object.isFrozen(current));
  });

for (const [label, reason] of [
  ['negative', -1], ['reserved', 7], ['unknown', 11], ['byte overflow', 256],
  ['hold after byte truncation', 262], ['fraction', 6.5], ['NaN', NaN],
  ['infinity', Infinity], ['string', '6'], ['true', true], ['false', false],
  ['bigint', 6n], ['object', {}], ['buffer', Buffer.from([6])],
]) test('OCSP issuer rejects ' + label + ' reason without coercion', () => {
  assert.throws(() => issue(reason), { code: 'OCSP_REVOCATION_REASON' });
});

test('OCSP issuer refuses an interval that its reader refuses', () => {
  for (const wrong of [thisUpdate, thisUpdate - 1, thisUpdate + 0.5, NaN, Infinity])
    assert.throws(() => issue(0, { nextUpdate: wrong }), { code: 'OCSP_INTERVAL' });
  for (const timing of [
    { thisUpdate: -Infinity }, { thisUpdate: NaN }, { thisUpdate: -0.0001, nextUpdate: 0 },
  ])
    assert.throws(() => issue(0, timing), { code: 'OCSP_INTERVAL' });
  assert.deepEqual(evaluate(replaceFields(held, { 3: der(0xa0, generalizedTime(thisUpdate)) })), {
    status: 'INVALID', overall: 'INVALID', reason: 'OCSP_INTERVAL',
  });
  for (const timing of [
    { nextUpdate: thisUpdate + 1 }, { thisUpdate: thisUpdate + 0.75, nextUpdate: thisUpdate + 1 },
  ])
    assert.equal(evaluate(issue(0, timing), thisUpdate).reason, 'OCSP_REVOKED');
});

test('OCSP issuer omits an absent reason, preserves zero and refuses null and removeFromCRL', (t) => {
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => {
    signing.mock.restore();
    syncBuiltinESMExports();
  });
  assert.throws(() => issue(8), { code: 'OCSP_REVOCATION_REASON_UNSUPPORTED' });
  assert.throws(() => issue(null), { code: 'OCSP_REVOCATION_REASON' });
  assert.equal(signing.mock.callCount(), 0);
  assert.deepEqual(evaluate(issue(undefined)), {
    ...details(), status: 'REVOKED', overall: 'INVALID', reason: 'OCSP_REVOKED',
  });
  assert.equal(evaluate(issue(0)).revocationReason, 0);
  assert.equal(signing.mock.callCount(), 2);
});

const malformed = [
  ['INTEGER reason', Buffer.concat([time, der(0xa0, integer(6))]), 'OCSP_REVOCATION_REASON'],
  ['empty reason', Buffer.concat([time, reasonField([])]), 'OCSP_REVOCATION_REASON'],
  ['negative reason', Buffer.concat([time, reasonField([255])]), 'OCSP_REVOCATION_REASON'],
  ['reserved reason', Buffer.concat([time, reasonField([7])]), 'OCSP_REVOCATION_REASON'],
  ['unknown reason', Buffer.concat([time, reasonField([11])]), 'OCSP_REVOCATION_REASON'],
  ['nonminimal reason', Buffer.concat([time, reasonField([0, 6])]), 'OCSP_REVOCATION_REASON'],
  ['multiple values', Buffer.concat([time, der(0xa0, Buffer.concat([der(10, Buffer.from([6])), der(10, Buffer.from([1]))]))]), 'OCSP_REVOCATION_REASON'],
  ['wrong wrapper', Buffer.concat([time, der(0xa1, der(10, Buffer.from([6])))]), 'OCSP_REVOCATION_REASON'],
  ['empty wrapper', Buffer.concat([time, der(0xa0, Buffer.alloc(0))]), 'OCSP_REVOCATION_REASON'],
  ['duplicate wrapper', Buffer.concat([time, reasonField([6]), reasonField([1])]), 'OCSP_REVOKED_INFO'],
  ['extra NULL', Buffer.concat([time, reasonField([6]), der(5, Buffer.alloc(0))]), 'OCSP_REVOKED_INFO'],
  ['empty RevokedInfo', Buffer.alloc(0), 'OCSP_REVOKED_INFO'],
  ['wrong time type', Buffer.concat([der(23, Buffer.from('260202000100Z')), reasonField([6])]), 'STATUS_TIME'],
  ['impossible date', Buffer.concat([der(24, Buffer.from('20260230000100Z')), reasonField([6])]), 'STATUS_TIME'],
];
for (const [label, contents, reason] of malformed)
  test('OCSP rejects ' + label + ' before temporal classification', () => {
    const raw = replaceInfo(held, contents);
    for (const [at, knowledgeTime] of [
      [base + 30, base + 130], [base + 150, base + 150],
      [base + 90, base + 90], [base + 610, base + 610],
    ]) {
      const result = evaluate(raw, at, knowledgeTime);
      assert.deepEqual(result, { status: 'INVALID', overall: 'INVALID', reason });
      assert(Object.isFrozen(result));
    }
  });

test('OCSP distinguishes omitted and explicit unspecified reasons from a temporary hold', () => {
  const absent = replaceInfo(held, time);
  assert.deepEqual(evaluate(absent), { ...details(), status: 'REVOKED', overall: 'INVALID', reason: 'OCSP_REVOKED' });
  for (const raw of [absent, issue(0), issue(1), issue(9), issue(10)]) {
    const result = evaluate(raw, nextUpdate, nextUpdate);
    assert.equal(result.status, 'REVOKED');
    assert.equal(result.overall, 'INVALID');
  }
  assert.equal(Object.hasOwn(evaluate(absent), 'revocationReason'), false);
  assert.equal(evaluate(issue(0)).revocationReason, 0);
});

test('OCSP temporary hold expires by knowledge time without asserting release', () => {
  assert.equal(evaluate(held, nextUpdate - 1).status, 'REVOKED');
  for (const [at, knowledgeTime] of [
    [nextUpdate, nextUpdate], [nextUpdate + 1, nextUpdate + 1],
    [base + 150, nextUpdate], [base + 30, nextUpdate],
  ]) assert.deepEqual(evaluate(held, at, knowledgeTime), {
    ...details(6), status: 'STALE', overall: 'INDETERMINATE', reason: 'OCSP_STALE',
  });
  assert.deepEqual(evaluate(held, base + 90, base + 90), {
    ...details(6), status: 'UNKNOWN', overall: 'INDETERMINATE', reason: 'OCSP_NOT_YET_KNOWN',
  });
  assert.equal(evaluate(held, nextUpdate + 10, nextUpdate - 1).status, 'REVOKED');
});

test('OCSP removeFromCRL is unsupported only after publication is known', () => {
  const raw = replaceInfo(held, Buffer.concat([time, reasonField([8])]));
  for (const [at, knowledgeTime] of [[base + 30, base + 130], [base + 150, base + 150], [nextUpdate, nextUpdate]])
    assert.deepEqual(evaluate(raw, at, knowledgeTime), {
      ...details(8), status: 'UNSUPPORTED', overall: 'UNSUPPORTED', reason: 'OCSP_REVOCATION_REASON_UNSUPPORTED',
    });
  assert.deepEqual(evaluate(raw, base + 90, base + 90), {
    ...details(8), status: 'UNKNOWN', overall: 'INDETERMINATE', reason: 'OCSP_NOT_YET_KNOWN',
  });
  const invalidInterval = replaceFields(held, {
    1: der(0xa1, Buffer.concat([time, reasonField([8])])), 3: der(0xa0, generalizedTime(thisUpdate)),
  });
  assert.deepEqual(evaluate(invalidInterval, base + 90, base + 90), {
    status: 'INVALID', overall: 'INVALID', reason: 'OCSP_INTERVAL',
  });
});

test('OCSP authentication and request binding precede unsupported and stale reasons', () => {
  for (const reason of [6, 8]) {
    const raw = replaceInfo(held, Buffer.concat([time, reasonField([reason])])), bad = Buffer.from(raw);
    bad[bad.length - 1] ^= 1;
    assert.deepEqual(evaluate(bad, nextUpdate), { status: 'INVALID', overall: 'INVALID', reason: 'OCSP_SIGNATURE' });
    const wrongNonce = ocspRequest({ issuer, issuerPublicKey: key.publicKey, serial });
    assert.deepEqual(evaluate(raw, nextUpdate, nextUpdate, wrongNonce.raw), {
      status: 'INVALID', overall: 'INVALID', reason: 'OCSP_NONCE',
    });
    const wrongSerial = ocspRequest({ issuer, issuerPublicKey: key.publicKey, serial: serial + 1n });
    assert.deepEqual(evaluate(raw, nextUpdate, nextUpdate, wrongSerial.raw), {
      status: 'INVALID', overall: 'INVALID', reason: 'OCSP_CONTEXT',
    });
  }
});

test('OCSP issuance binds the signing key and uses the signing clock', (t) => {
  const wrongKey = bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
  const signing = t.mock.method(crypto, 'sign');
  syncBuiltinESMExports();
  t.after(() => {
    signing.mock.restore();
    syncBuiltinESMExports();
  });
  const signedAt = thisUpdate + 1, clock = { read: () => ({ genTime: signedAt }) };
  const raw = issue(0, { clock });
  assert.equal(evaluate(raw).producedAt, signedAt);
  assert.equal(evaluate(raw, signedAt - 1).reason, 'OCSP_NOT_YET_KNOWN');
  const edge = issue(0, { clock, thisUpdate: signedAt });
  assert.equal(evaluate(edge).producedAt, signedAt);
  assert.equal(evaluate(edge).thisUpdate, signedAt);
  for (const [options, code] of [
    [{ clock, privateKey: wrongKey.privateKey }, 'OCSP_ISSUER_KEY'],
    [{ clock, issuerPublicKey: undefined }, 'OCSP_ISSUER_KEY'],
    [{ clock, thisUpdate: signedAt + 1 }, 'OCSP_INTERVAL'],
    [{ clock, thisUpdate: null }, 'OCSP_INTERVAL'],
    [{ clock, nextUpdate: 253402300800 }, 'OCSP_INTERVAL'],
    [{ clock: { read: () => ({ genTime: 253402300800 }) } }, 'OCSP_INTERVAL'],
    [{ clock, thisUpdate: signedAt + 1, privateKey: wrongKey.privateKey }, 'OCSP_ISSUER_KEY'],
  ]) {
    const count = signing.mock.callCount();
    assert.throws(() => issue(0, options), { code });
    assert.equal(signing.mock.callCount(), count);
  }
  assert(Buffer.isBuffer(issue(0, { clock, nextUpdate: 253402300799 })));
  assert(Buffer.isBuffer(issue(0, { clock: { read: () => ({ genTime: 0 }) }, thisUpdate: -1, nextUpdate: 1 })));
  for (const revokedAt of [undefined, null, 253402300800]) {
    const count = signing.mock.callCount();
    assert.throws(() => issue(0, { clock,
      records: new Map([[String(serial), { status: 'REVOKED', revokedAt, reason: 0 }]]) }),
    { code: 'OCSP_REVOCATION_TIME' });
    assert.equal(signing.mock.callCount(), count);
  }
  t.mock.method(Date, 'now', () => signedAt * 1000);
  const automatic = issue(0, { thisUpdate: undefined, nextUpdate: undefined, clock: undefined });
  assert.equal(evaluate(automatic).producedAt, signedAt);
  assert.equal(evaluate(automatic).thisUpdate, signedAt);
});
