import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { AuthorityError, authorityStatus, createAuthorityResolver, lowerBoundQuery, requireAuthority, revocationProbe } from './authority-history.mjs';
import { protectedAuthorityResolver } from './available-checks.mjs';
import { requireAuthorities } from './control-authority.mjs';

function fixture() {
  const root = c.generate('ml-dsa-87'), key = c.generate('ml-dsa-87');
  const certificate = p.issueCertificate({ publicKey: key.publicKey, serial: 1,
    issuer: p.name('Synthetic governance'), subject: p.name('Synthetic permit authority'),
    profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1', notBefore: 1800000000, notAfter: 1800001000 }, root.privateKey);
  const trustDomainID = c.random(), scope = { trustDomainID, profileID: 'CERTCONCORD-PERSON-SIGN-v1' };
  const record = { mode: 'CERTIFICATE', certificate, roles: ['PERMIT_AUTHORITY'], scopes: [scope],
    knownAt: 1800000000, validFrom: 1800000000, validUntil: 1800002000,
    status: { authorityID: c.keyID(key.publicKey), trustDomainID,
      scope: 'AUTHORITY', status: 'GOOD', publishedAt: 1800000000, nextUpdate: 1800003000 } };
  const query = { certificate, role: 'PERMIT_AUTHORITY', scope, stateTime: 1800000010, knowledgeTime: 1800000011 };
  const resolver = (records = [record]) => createAuthorityResolver({ trustDomainID, authorities: records });
  return { certificate, root, key, trustDomainID, record, query, resolver };
}

test('reserved key-binding role is never granted by RAW_KEY or CERTIFICATE appointments', () => {
  const f = fixture();
  const raw = { ...f.record, mode: 'RAW_KEY', publicKeyDER: c.spki(f.key.publicKey) };
  delete raw.certificate;
  for (const selected of [f.record, raw]) {
    const record = { ...selected, roles: ['PERMIT_AUTHORITY', 'KEY_BINDING_AUTHORITY'] };
    const query = selected.mode === 'RAW_KEY'
      ? { ...f.query, certificate: undefined, publicKeyDER: raw.publicKeyDER } : f.query;
    const resolve = f.resolver([record]);
    assert.equal(resolve(query).overall, 'VALID');
    const reserved = { ...query, role: 'KEY_BINDING_AUTHORITY' };
    assert.deepEqual([resolve(reserved).overall, resolve(reserved).reason],
      ['INVALID', 'AUTHORITY_ROLE']);
    assert.equal(f.resolver([])(reserved).reason, 'AUTHORITY_ROLE');
    assert.deepEqual([resolve({ ...reserved, role: 'UNKNOWN' }).overall,
      resolve({ ...reserved, role: 'UNKNOWN' }).reason],
    ['UNSUPPORTED', 'AUTHORITY_ROLE_UNSUPPORTED']);
    const revoked = { ...record, status: { ...record.status,
      status: 'REVOKED', effectiveTime: query.stateTime } };
    assert.equal(f.resolver([revoked])(reserved).reason, 'AUTHORITY_REVOKED');
  }
});

test('authority guard cannot promote a reserved role through an external callback', () => {
  const f = fixture(), query = { ...f.query, role: 'KEY_BINDING_AUTHORITY' };
  const positive = { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' };
  assert.equal(requireAuthority(() => positive, f.query), positive);
  assert.throws(() => requireAuthority(() => positive, query),
    { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  const mutable = { ...query };
  assert.throws(() => requireAuthority((received) => {
    received.role = 'PERMIT_AUTHORITY';
    return positive;
  }, mutable), { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  assert.throws(() => requireAuthority(() => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }), query),
    { overall: 'INVALID', code: 'AUTHORITY_REVOKED' });
  const probe = revocationProbe({ ...query }, query.stateTime);
  assert.throws(() => requireAuthority(() => positive, probe),
    { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  assert.throws(() => requireAuthority(() => null, probe),
    { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  assert.throws(() => requireAuthority(() => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }), probe),
    { overall: 'INVALID', code: 'AUTHORITY_REVOKED' });
});

test('reserved authority guard handles accessor, inherited and proxy query roles', () => {
  const admitted = { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' };
  const reserved = 'KEY_BINDING_AUTHORITY';
  for (const query of [
    { get role() { return reserved; } },
    Object.create({ role: reserved }),
    new Proxy({ role: reserved }, {}),
  ]) {
    assert.throws(() => requireAuthority(() => admitted, query),
      { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  }
  for (const resolver of [undefined, () => null, () => undefined,
    () => ({ overall: 'INDETERMINATE', reason: 'AUTHORITY_DECISION_MISSING' }),
    () => { throw Error('external callback failed'); }]) {
    assert.throws(() => requireAuthority(resolver, { role: reserved }),
      { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
  }
  assert.throws(() => requireAuthority(() =>
    ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }),
  { get role() { return reserved; } }),
  { overall: 'INVALID', code: 'AUTHORITY_REVOKED' });
  let reads = 0;
  const changing = new Proxy({ role: 'PERMIT_AUTHORITY' }, {
    get(target, key) {
      if (key === 'role') return reads++ === 0 ? 'PERMIT_AUTHORITY' : reserved;
      return Reflect.get(target, key);
    },
  });
  assert.throws(() => requireAuthority(() => admitted, changing),
    { overall: 'INDETERMINATE', code: 'AUTHORITY_DECISION_MISSING' });
  assert.equal(requireAuthority(() => admitted, { role: 'PERMIT_AUTHORITY' }), admitted);
});

test('control authority pins require role, scope, certificate validity and knowledge coverage', () => {
  const f = fixture(), resolve = f.resolver();
  assert.equal(resolve(f.query).overall, 'VALID');
  assert.equal(resolve({ ...f.query, stateTime: 1800000010.5 }).overall, 'VALID');
  assert.equal(resolve({ ...f.query, role: 'ISSUER' }).reason, 'AUTHORITY_ROLE');
  assert.equal(resolve({ ...f.query, scope: { ...f.query.scope, profileID: 'CERTCONCORD-ORG-SEAL-v1' } }).reason, 'AUTHORITY_SCOPE');
  assert.equal(resolve({ ...f.query, scope: { ...f.query.scope, trustDomainID: c.random() } }).reason, 'AUTHORITY_SCOPE');
  assert.equal(resolve({ ...f.query, stateTime: 1799999999 }).reason, 'AUTHORITY_NOT_YET_VALID');
  assert.equal(resolve({ ...f.query, stateTime: 1800001000, knowledgeTime: 1800001000 }).overall, 'VALID');
  assert.equal(resolve({ ...f.query, stateTime: 1800001000.125, knowledgeTime: 1800001000.125 }).reason, 'AUTHORITY_EXPIRED');
  assert.equal(resolve({ ...f.query, knowledgeTime: 1800003000 }).overall, 'INDETERMINATE');
  assert.equal(resolve({ ...f.query, knowledgeTime: 1800000010 }).overall, 'VALID');
});

test('a later discovered compromise changes current authorization without rewriting history', () => {
  const f = fixture();
  const compromised = { ...f.record, status: { ...f.record.status, status: 'REVOKED',
    publishedAt: 1800000100, nextUpdate: 1800003000, effectiveTime: 1800000100, compromiseStart: 1800000005 } };
  const resolve = f.resolver([compromised]);
  assert.equal(resolve(f.query).overall, 'INDETERMINATE');
  assert.equal(resolve({ ...f.query, knowledgeTime: 1800000100 }).reason, 'AUTHORITY_REVOKED');
  // A known revocation takes precedence over unavailable fresh evidence.
  assert.equal(resolve({ ...f.query, knowledgeTime: 1800004000 }).overall, 'INVALID');
  assert.equal(resolve({ ...f.query, stateTime: 1800000001, knowledgeTime: 1800000100 }).overall, 'VALID');
});

test('authority status cannot be transplanted from another key or domain', () => {
  const f = fixture();
  for (const change of [{ authorityID: c.random(64) }, { trustDomainID: c.random() }])
    assert.equal(f.resolver([{ ...f.record, status: { ...f.record.status, ...change } }])(f.query).overall, 'INVALID');
});

test('nonoverlapping appointments resolve at state time and future grants cannot be backdated', () => {
  const f = fixture();
  const earlier = { ...f.record, validUntil: 1800000020 };
  const later = { ...f.record, knownAt: 1800000020, validFrom: 1800000020 };
  assert.equal(f.resolver([earlier, later])(f.query).overall, 'VALID');
  assert.equal(f.resolver([later])(f.query).overall, 'INDETERMINATE');
  assert.equal(f.resolver([earlier, later])({ ...f.query, stateTime: 1800000030, knowledgeTime: 1800000030 }).overall, 'VALID');
  const revoked = { ...f.record, status: { ...f.record.status, status: 'REVOKED', effectiveTime: 1800000005 } };
  assert.equal(f.resolver([f.record, revoked])(f.query).overall, 'INVALID');
});

test('key compromise survives role changes and subsequent appointments', () => {
  const f = fixture();
  const status = { ...f.record.status, status: 'REVOKED', effectiveTime: 1800000005 };
  for (const earlier of [{ ...f.record, roles: ['ISSUER'], status },
    { ...f.record, validUntil: 1800000006, status }])
    assert.equal(f.resolver([f.record, earlier])(f.query).reason, 'AUTHORITY_REVOKED');
  assert.equal(f.resolver([{ ...f.record, status: { ...f.record.status, critical: ['futureConstraint'] } }])(f.query).overall, 'UNSUPPORTED');
});

test('status callbacks receive fractional proof times and key compromise does not depend on them', () => {
  const f = fixture(), seen = [];
  const good = (query) => { seen.push(query); return f.record.status; };
  const compromised = (query) => { seen.push(query);
    return { ...f.record.status, status: 'REVOKED', effectiveTime: 1800000005 }; };
  const resolve = f.resolver([{ ...f.record, status: good },
    { ...f.record, roles: ['ISSUER'], status: compromised }]);
  for (const stateTime of [1800000010, 1800000010.5]) {
    seen.length = 0;
    const decision = resolve({ ...f.query, stateTime, knowledgeTime: stateTime + 1 });
    assert.equal(decision.reason, 'AUTHORITY_REVOKED', `stateTime ${stateTime}`);
    assert.equal(seen.length, 2);
    assert.ok(seen.every((query) => query.stateTime === stateTime && query.knowledgeTime === stateTime + 1));
  }
  seen.length = 0;
  const callback = f.resolver([{ ...f.record, status: good }]);
  assert.equal(callback({ ...f.query, stateTime: 1800000010.5, knowledgeTime: 1800000011.25 }).overall, 'VALID');
  assert.equal(seen.length, 1);
  // The callback cannot reach the resolver's own configuration through its query.
  seen[0].scope.profileID = 'CERTCONCORD-ORG-SEAL-v1';
  assert.equal(callback(f.query).overall, 'VALID');
});

test('raw key admission has an explicit lifecycle independent of a wrapping certificate', () => {
  const f = fixture(), raw = { ...f.record, mode: 'RAW_KEY', publicKeyDER: c.spki(f.key.publicKey) };
  delete raw.certificate;
  const resolve = f.resolver([raw]);
  assert.equal(resolve({ ...f.query, stateTime: 1800001500, knowledgeTime: 1800001500 }).overall, 'VALID');
  assert.equal(resolve({ ...f.query, stateTime: 1800002000, knowledgeTime: 1800002000 }).reason, 'AUTHORITY_EXPIRED');
  assert.throws(() => f.resolver([{ ...raw, validUntil: undefined }]), /UNSUPPORTED_TYPE|CONFIGURATION/);
});

test('an ended term is open for a lower bound when a known term starts later', () => {
  const f = fixture(), start = 1800000000, { certificate, ...rest } = f.record;
  // The certificate of the fixture ends at 1000. The second one begins at 200.
  const renewed = p.issueCertificate({ publicKey: f.key.publicKey, serial: 3, issuer: p.name('Synthetic governance'),
    subject: p.name('Renewed authority certificate'), profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
    notBefore: start + 200, notAfter: start + 1000 }, f.root.privateKey);
  const certified = (from, until, certificate) => ({ ...rest, certificate, validFrom: start + from, validUntil: start + until });
  const term = (from, until, changes = {}) => ({ ...rest, mode: 'RAW_KEY', publicKeyDER: c.spki(f.key.publicKey),
    validFrom: start + from, validUntil: start + until, ...changes });
  const later = term(200, 300), OPEN = 'INDETERMINATE AUTHORITY_NOT_YET_VALID';
  for (const [label, records, at, ordinary, lowerBound = ordinary, asked = certificate] of [
    ['later term after its certificate', [term(0, 100), certified(1100, 1200, certificate)], 150, 'INVALID AUTHORITY_EXPIRED'],
    ['later certificate in a term', [term(0, 100), certified(0, 300, renewed)], 150, 'INVALID AUTHORITY_EXPIRED', OPEN, renewed],
    ['later term of a certificate', [term(0, 100), certified(250, 300, renewed)], 220, 'INVALID AUTHORITY_EXPIRED', OPEN, renewed],
    ['in the gap', [term(0, 100), later], 150, 'INVALID AUTHORITY_EXPIRED', OPEN],
    ['in the later term', [term(0, 100), later], 200, 'VALID'],
    ['after both', [term(0, 100), later], 300, 'INVALID AUTHORITY_EXPIRED'],
    ['one term', [term(0, 100)], 150, 'INVALID AUTHORITY_EXPIRED'],
    ['later term of another role', [term(0, 100), term(200, 300, { roles: ['ISSUER'] })], 150, 'INVALID AUTHORITY_EXPIRED'],
    ['later term of another scope', [term(0, 100),
      term(200, 300, { scopes: [{ ...f.query.scope, profileID: 'CERTCONCORD-ORG-SEAL-v1' }] })], 150, 'INVALID AUTHORITY_EXPIRED'],
    ['later term not known', [term(0, 100), term(200, 300, { knownAt: start + 1000 })], 150, 'INVALID AUTHORITY_EXPIRED'],
    ['algorithm ended', [term(0, 180, { algorithmValidUntil: start + 100 }), later], 150, 'INVALID AUTHORITY_ALGORITHM_EXPIRED', OPEN],
    ['algorithm ended in the later term too', [term(0, 100), term(200, 300, { algorithmValidUntil: start + 200 })], 150,
      'INVALID AUTHORITY_EXPIRED'],
    ['revoked in the gap', [term(0, 100), term(200, 300, { status: { ...f.record.status, status: 'REVOKED',
      effectiveTime: start + 120 } })], 150, 'INVALID AUTHORITY_REVOKED'],
  ]) {
    const resolve = f.resolver(records), query = () => ({ certificate: asked, role: f.query.role,
      scope: f.query.scope, stateTime: start + at, knowledgeTime: start + 900 });
    const outcome = (value) => {
      try { return requireAuthority(resolve, value).overall; } catch (error) { return `${error.overall} ${error.code}`; }
    };
    assert.equal(outcome(query()), ordinary, label);
    assert.equal(outcome(lowerBoundQuery(query())), lowerBound, `${label}, lower bound`);
  }
});

test('known key compromise survives a different certificate wrapping the same key', () => {
  const f = fixture();
  const previousCertificate = p.issueCertificate({ publicKey: f.key.publicKey, serial: 2,
    issuer: p.name('Synthetic governance'), subject: p.name('Earlier authority certificate'),
    profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1', notBefore: 1799999000, notAfter: 1800000001 }, f.root.privateKey);
  const incident = { ...f.record, certificate: previousCertificate, roles: ['ISSUER'],
    status: { ...f.record.status, status: 'REVOKED', effectiveTime: 1800000005 } };
  assert.equal(f.resolver([f.record, incident])(f.query).reason, 'AUTHORITY_REVOKED');
});

test('authority configuration is snapshotted and cannot gain roles after selection', () => {
  const f = fixture(), resolve = f.resolver();
  f.record.roles.push('ISSUER');
  f.record.status.status = 'REVOKED';
  f.record.scopes[0].profileID = 'CERTCONCORD-ORG-SEAL-v1';
  assert.equal(resolve({ ...f.query, scope: { trustDomainID: f.trustDomainID, profileID: 'CERTCONCORD-PERSON-SIGN-v1' } }).overall, 'VALID');
  assert.equal(resolve({ ...f.query, role: 'ISSUER' }).reason, 'AUTHORITY_ROLE');
});

test('missing, conflicting, unavailable and unsupported authority decisions prevent acceptance', () => {
  const f = fixture();
  assert.equal(f.resolver([])(f.query).overall, 'INDETERMINATE');
  assert.equal(f.resolver([f.record, f.record])(f.query).reason, 'AUTHORITY_CONFLICT');
  // An unsupported status among active appointments is not hidden by the conflict.
  const unsupported = { ...f.record, status: { ...f.record.status, critical: ['urn:example:unknown'] } };
  assert.equal(f.resolver([unsupported])(f.query).overall, 'UNSUPPORTED');
  assert.equal(f.resolver([f.record, unsupported])(f.query).overall, 'UNSUPPORTED');
  assert.equal(f.resolver([{ ...f.record, status: () => { throw Error('offline'); } }])(f.query).overall, 'INDETERMINATE');
  assert.equal(f.resolver([{ ...f.record, status: { overall: 'VALID' } }])(f.query).overall, 'INVALID');
  assert.equal(f.resolver()( { ...f.query, role: 'UNKNOWN' }).overall, 'UNSUPPORTED');
  assert.throws(() => requireAuthority(undefined, f.query), (error) => error.overall === 'INDETERMINATE');
  assert.throws(() => requireAuthority(f.resolver(), { ...f.query, role: 'ISSUER' }), (error) => error.overall === 'INVALID');
});


test('authority guard accepts own synchronous decisions and preserves query metadata', () => {
  const query = { role: 'TIMESTAMP_AUTHORITY', stateTime: 1800000000.25, knowledgeTime: 1800000200 };
  for (const decision of [{ overall: 'VALID', reason: 'AUTHORITY_ADMITTED', coverageUntil: 1800000300 },
    Object.assign(Object.create(null), { overall: 'VALID' })]) {
    let calls = 0;
    const actual = requireAuthority((received) => { calls++; assert.equal(received, query); return decision; }, query);
    assert.equal(actual, decision);
    assert.equal(actual.overall, 'VALID');
    assert.equal(calls, 1);
    assert.deepEqual(query, { role: 'TIMESTAMP_AUTHORITY', stateTime: 1800000000.25, knowledgeTime: 1800000200 });
  }
});

test('authority guard rejects malformed decisions without executing accessors or proxy traps', () => {
  let hooks = 0;
  const forged = new Proxy({}, {
    get() { hooks++; return 'VALID'; },
    getPrototypeOf() { hooks++; return Object.prototype; },
    getOwnPropertyDescriptor() { hooks++; return { value: 'VALID', configurable: true }; },
    has() { hooks++; return false; },
  });
  const revoked = Proxy.revocable({}, {}); revoked.revoke();
  const cases = [undefined, null, true, 'VALID', 1, {}, { overall: 'UNKNOWN' },
    { overall: new Proxy({}, { get() { hooks++; throw Error('must not coerce'); } }) },
    Object.assign([], { overall: 'VALID' }), Object.assign(() => {}, { overall: 'VALID' }),
    Object.assign(new Date(), { overall: 'VALID' }), Object.create({ overall: 'VALID' }),
    { get overall() { hooks++; return hooks === 1 ? 'INVALID' : 'VALID'; } },
    { overall: 'VALID', then() { hooks++; } },
    { overall: 'VALID', get then() { hooks++; throw Error('must not read then'); } },
    forged, revoked.proxy];
  for (const [index, decision] of cases.entries()) {
    assert.throws(() => requireAuthority(() => decision, {}),
      { overall: 'INDETERMINATE', code: 'AUTHORITY_DECISION_MISSING' }, 'case ' + index);
  }
  assert.equal(hooks, 0);
});

test('authority guard preserves negative verdicts with safe reason metadata', () => {
  let hooks = 0;
  for (const overall of ['INVALID', 'INDETERMINATE', 'UNSUPPORTED']) {
    assert.throws(() => requireAuthority(() => ({ overall, reason: 'SELECTED_POLICY_FAILURE' }), {}),
      { overall, code: 'SELECTED_POLICY_FAILURE' });
    for (const decision of [{ overall }, { overall, reason: 7 }, { overall, reason: Symbol('reason') },
      { overall, reason: new Proxy({}, { get() { hooks++; throw Error('must not coerce'); } }) },
      { overall, get reason() { hooks++; throw Error('must not read reason'); } }]) {
      assert.throws(() => requireAuthority(() => decision, {}),
        { overall, code: 'AUTHORITY_DECISION_MISSING' });
    }
  }
  assert.equal(hooks, 0);
});

test('authority guard rejects native promises and observes ordinary rejected results', async () => {
  const decisions = [Promise.resolve({ overall: 'VALID' }),
    Object.assign(Promise.resolve({ overall: 'INVALID' }), { overall: 'VALID' }),
    Promise.reject(Error('unavailable asynchronous authority')),
    Object.assign(Promise.reject(Error('decorated asynchronous authority')), { overall: 'VALID' })];
  for (const decision of decisions) {
    assert.throws(() => requireAuthority(() => decision, {}),
      { overall: 'INDETERMINATE', code: 'AUTHORITY_DECISION_MISSING' });
  }
  await new Promise((resolve) => setImmediate(resolve));
});

test('authority guard rejects promises when rejection observation throws', () => {
  const constructorFailure = Promise.resolve({ overall: 'VALID' });
  Object.defineProperty(constructorFailure, 'constructor', { get() { throw Error('constructor unavailable'); } });
  class SpeciesFailure extends Promise {
    static get [Symbol.species]() { throw Error('species unavailable'); }
  }
  for (const decision of [constructorFailure, SpeciesFailure.resolve({ overall: 'VALID' })]) {
    Object.assign(decision, { overall: 'VALID' });
    assert.throws(() => requireAuthority(() => decision, {}),
      { overall: 'INDETERMINATE', code: 'AUTHORITY_DECISION_MISSING' });
  }
});

test('authority guard types a missing resolver and a resolver exception', () => {
  assert.throws(() => requireAuthority(undefined, {}),
    { overall: 'INDETERMINATE', code: 'AUTHORITY_RESOLVER_REQUIRED' });
  // Research P13: an exception from the resolver is an unavailable decision, not a raw error.
  const unavailable = Error('selected policy unavailable');
  assert.throws(() => requireAuthority(() => { throw unavailable; }, {}),
    (error) => error instanceof AuthorityError && error.overall === 'INDETERMINATE' &&
      error.code === 'AUTHORITY_RESOLVER_UNAVAILABLE');
  const typed = new AuthorityError({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' });
  assert.throws(() => requireAuthority(() => { throw typed; }, {}), (error) => error === typed);
  assert.throws(() => requireAuthority(() => { throw unavailable; }, { role: 'KEY_BINDING_AUTHORITY' }),
    { overall: 'INVALID', code: 'AUTHORITY_ROLE' });
});

test('a revocation probe is INDETERMINATE unless an obtained status shows no revocation', () => {
  const f = fixture(), bound = 1800000500;
  const claim = { ...f.query, knowledgeTime: bound };
  const probe = () => revocationProbe({ ...claim }, bound);
  // A status source that fails only at the existence bound (research P10): the claim is
  // admitted, but the probe has not shown that no revocation was known there.
  const failing = (value) => ({ ...f.record, status: (query) => {
    if (query.stateTime === bound) return value();
    return f.record.status;
  } });
  for (const value of [() => { throw Error('status source down'); }, () => ({ then() {} })]) {
    const resolve = f.resolver([failing(value)]);
    assert.equal(requireAuthority(resolve, claim).overall, 'VALID');
    assert.throws(() => requireAuthority(resolve, probe()),
      { overall: 'INDETERMINATE', code: 'AUTHORITY_STATUS_UNAVAILABLE' });
  }
  // Missing, non-object, Proxy, thenable and unknown decisions.
  for (const decision of [undefined, null, 'VALID', new Proxy({ overall: 'VALID', reason: 'GOOD' }, {}),
    { overall: 'VALID', reason: 'GOOD', then() {} }, { overall: 'GOOD', reason: 'GOOD' }, { reason: 'GOOD' }])
    assert.throws(() => requireAuthority(() => decision, probe()),
      { overall: 'INDETERMINATE', code: 'AUTHORITY_DECISION_MISSING' });
  // Any other non-revoked result keeps the question open, with its reason.
  for (const [overall, reason] of [['INDETERMINATE', 'AUTHORITY_STATUS_UNAVAILABLE'],
    ['INDETERMINATE', 'AUTHORITY_STATUS_STALE'], ['UNSUPPORTED', 'AUTHORITY_STATUS_CRITICAL_UNSUPPORTED'],
    ['INVALID', 'AUTHORITY_STATUS_SCHEMA']])
    assert.throws(() => requireAuthority(() => ({ overall, reason }), probe()),
      { overall: 'INDETERMINATE', code: reason });
  // An obtained GOOD status, or ordinary expiry after the claimed time, passes; a known
  // revocation rejects.
  const passed = { overall: 'VALID', reason: 'AUTHORITY_REVOCATION_NOT_KNOWN' };
  assert.deepEqual({ ...requireAuthority(f.resolver(), probe()) }, passed);
  for (const reason of ['AUTHORITY_EXPIRED', 'AUTHORITY_ALGORITHM_EXPIRED'])
    assert.deepEqual({ ...requireAuthority(() => ({ overall: 'INVALID', reason }), probe()) }, passed);
  const expired = 1800001500, later = revocationProbe({ ...f.query, knowledgeTime: expired }, expired);
  assert.deepEqual({ ...requireAuthority(f.resolver(), later) }, passed);
  assert.throws(() => requireAuthority(() => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }), probe()),
    { overall: 'INVALID', code: 'AUTHORITY_REVOKED' });
});
test('a resolver exception joins the other authority failures instead of escaping', () => {
  // Research P13: one member whose resolver throws no longer hides a known revocation of
  // another member, and alone it is INDETERMINATE.
  const resolver = (query) => {
    if (query.role === 'PERMIT_AUTHORITY') throw Error('policy store unavailable');
    return { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
  };
  assert.throws(() => requireAuthorities(resolver, [{ role: 'PERMIT_AUTHORITY' }, { role: 'STATUS_AUTHORITY' }]),
    { overall: 'INVALID', code: 'AUTHORITY_REVOKED' });
  assert.throws(() => requireAuthorities(resolver, [{ role: 'PERMIT_AUTHORITY' }]),
    (error) => error instanceof AuthorityError && error.overall === 'INDETERMINATE' &&
      error.code === 'AUTHORITY_RESOLVER_UNAVAILABLE');
});

test('an authority status can name the reason of a revocation', () => {
  const authorityID = Buffer.alloc(64, 1), trustDomainID = Buffer.alloc(32, 2),
    good = { authorityID, trustDomainID, scope: 'AUTHORITY', status: 'GOOD', publishedAt: 100, nextUpdate: 200 },
    revoked = { ...good, status: 'REVOKED', effectiveTime: 50 },
    at = (statement, stateTime) =>
      authorityStatus(statement, { authorityID, trustDomainID, stateTime, knowledgeTime: 150 });
  for (const reason of ['unspecified', 'keyCompromise', 'cACompromise', 'affiliationChanged',
    'superseded', 'cessationOfOperation', 'privilegeWithdrawn', 'aACompromise']) {
    // The reason changes no time: before the effective time the statement stays VALID.
    assert.deepEqual(at({ ...revoked, reason }, 50),
      { overall: 'INVALID', reason: 'AUTHORITY_REVOKED', status: 'REVOKED', revocationReason: reason });
    assert.deepEqual(at({ ...revoked, reason }, 49), at(revoked, 49));
    assert.equal(at({ ...revoked, compromiseStart: 20, reason }, 20).reason, 'AUTHORITY_REVOKED');
  }
  assert.deepEqual(at(revoked, 50), { overall: 'INVALID', reason: 'AUTHORITY_REVOKED', status: 'REVOKED' });
  // A hold can end, but a revocation of an authority cannot.
  for (const reason of ['certificateHold', 'removeFromCRL', 'KeyCompromise', 'constructor', '', 1, null, undefined, ['superseded']])
    for (const stateTime of [49, 50])
      assert.deepEqual(at({ ...revoked, reason }, stateTime),
        { overall: 'INVALID', reason: 'AUTHORITY_STATUS_SCHEMA' }, String(reason));
  for (const status of ['GOOD', 'UNKNOWN'])
    assert.equal(at({ ...good, status, reason: 'superseded' }, 50).reason, 'AUTHORITY_STATUS_SCHEMA');
  assert.equal(at(good, 50).overall, 'VALID');
});

test('authority status schema keeps the optional final revocation reasons', () => {
  const schema = readFileSync(new URL('./schemas.cddl', import.meta.url), 'utf8'),
    status = /^authority-status = \{([^}]+)\}/m.exec(schema)?.[1],
    reason = /^authority-revocation-reason = (.+(?:\n  .+)*)/m.exec(schema)?.[1];
  assert.match(status, /\? reason: authority-revocation-reason\b/);
  assert.deepEqual([...reason.matchAll(/"([A-Za-z]+)"/g)].map((entry) => entry[1]).sort(),
    ['unspecified', 'keyCompromise', 'cACompromise', 'affiliationChanged',
      'superseded', 'cessationOfOperation', 'privilegeWithdrawn', 'aACompromise'].sort());
});

test('ordinary TSA retirement does not answer a later key probe as a compromise', () => {
  const authorityID = Buffer.alloc(64, 1), trustDomainID = Buffer.alloc(32, 2),
    query = { authorityID, trustDomainID, stateTime: 80, knowledgeTime: 150,
      role: 'TIMESTAMP_AUTHORITY', revocationProbe: true },
    statement = {
      authorityID, trustDomainID, scope: 'AUTHORITY', status: 'REVOKED',
      publishedAt: 100, nextUpdate: 200, effectiveTime: 60,
    },
    decide = (reason, extra = {}, changes = {}) =>
      authorityStatus({ ...statement, reason, ...extra }, { ...query, ...changes });
  assert.equal(decide('keyCompromise').reason, 'AUTHORITY_REVOKED');
  for (const reason of ['unspecified', 'affiliationChanged', 'superseded', 'cessationOfOperation']) {
    assert.equal(decide(reason).reason, 'AUTHORITY_EXPIRED');
    assert.equal(decide(reason, { compromiseStart: 59 }).reason, 'AUTHORITY_REVOKED');
    assert.equal(decide(reason, {}, { role: 'ISSUER' }).reason, 'AUTHORITY_REVOKED');
    assert.equal(decide(reason, {}, { revocationProbe: false }).reason, 'AUTHORITY_REVOKED');
    // Only a current statement that is understood says that the key is not at risk.
    for (const [extra, expected] of [
      [{ critical: [] }, 'INVALID/AUTHORITY_EXPIRED'],
      [{ critical: ['other'] }, 'UNSUPPORTED/AUTHORITY_STATUS_CRITICAL_UNSUPPORTED'],
      [{ critical: 'other' }, 'INVALID/AUTHORITY_STATUS_SCHEMA'],
      [{ nextUpdate: 151 }, 'INVALID/AUTHORITY_EXPIRED'],
      [{ nextUpdate: 150 }, 'INDETERMINATE/AUTHORITY_STATUS_STALE'],
    ]) {
      const { overall, reason: code } = decide(reason, extra);
      assert.equal(`${overall}/${code}`, expected);
      for (const revoked of [{ compromiseStart: 59 }, { reason: 'keyCompromise' }])
        assert.equal(decide(reason, { ...extra, ...revoked }).reason, 'AUTHORITY_REVOKED');
    }
  }
});
