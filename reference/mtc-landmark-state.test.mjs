import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as m from './mtc.mjs';
import { Journal, TrustStore, readControl } from './state.mjs';
import { LandmarkPublisher, LandmarkStore, parseLandmarks } from './landmark.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { landmarkRelativeCertificate } from './transparency.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

const hashes64 = { policyHash: Buffer.alloc(64, 0x11), rtmHash: Buffer.alloc(64, 0x22) };
const PERSON = 'CERTCONCORD-PERSON-SIGN-v1',
  caID = '32473.7',
  logNumber = 1;
const control = () => {
  const key = c.generate('ml-dsa-87'),
    subject = p.name('Synthetic landmark CA');
  return { ...key, certificate: p.issueCertificate({ publicKey: key.publicKey, subject, issuer: subject, serial: 1,
    profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, key.privateKey) };
};
const ca = control(),
  members = ['32473.8', '32473.9'].map((id, i) => ({ id, operatorID: 'op-' + i, ...c.generate('ml-dsa-87') }));
const journalOf = (sequence) => ({ get: () => ({ value: { sequence }, revision: 0 }), put() {}, transaction: (f) => f() });
const entriesFor = (count, label, notAfter = c.now() + 600) =>
  Array.from({ length: count }, (_, index) =>
    m.logEntryFromTBS(m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey,
      subject: p.name(`Synthetic ${label} ${index}`), notBefore: c.now() - 60, notAfter, profileID: PERSON },
    { caID, logNumber, index })));
const base = (hashes = {}) => ({ caID, logNumber, policyHash: Buffer.alloc(64, 0x11), rtmHash: Buffer.alloc(64, 0x22),
  membershipEpoch: 1, ...hashes });
// One signed view: its own mirror journals hold the entries the mirrors cosign.
async function distribution(entries, sequence, hashes) {
  const mirrors = members.map((x) => new m.Mirror({ journal: new Journal(), id: x.id, privateKey: x.privateKey }));
  try {
    for (const mirror of mirrors) mirror.cosign({ caID, logNumber, entries });
    return await new LandmarkPublisher({ ...base(hashes), journal: journalOf(sequence), caKey: ca.privateKey,
      certificate: ca.certificate, mirrors }).publish(entries);
  } finally {
    for (const mirror of mirrors) mirror.journal.close();
  }
}
// Appoints the pinned distribution certificate as the CA's ISSUER authority, with a status
// statement current at every acceptance time.
const landmarkAuthority = (certificate, status = 'GOOD', effectiveTime) => {
  const trustDomainID = c.random();
  return {
    trustDomainID,
    authorityResolver: exampleAuthorityResolver({ trustDomainID, at: 0, authorities: [{ certificate,
      roles: ['ISSUER'], validFrom: 0, status: ({ authorityID, knowledgeTime }) => ({ authorityID, trustDomainID,
        scope: 'AUTHORITY', status, publishedAt: knowledgeTime, nextUpdate: knowledgeTime + 3600,
        ...(effectiveTime === undefined ? {} : { effectiveTime }) }) }] }),
  };
};
const storeFor = (journal, hashes) => new LandmarkStore({ ...base(hashes), journal, certificate: ca.certificate,
  ...landmarkAuthority(ca.certificate),
  caPublicKey: ca.publicKey, members, threshold: 2 });
const code = (action) => {
  try {
    action();
    return 'ACCEPT';
  } catch (error) {
    return error.code;
  }
};

test('LF1: a LIVE landmark store detects every fork after the first acceptance', async () => {
  const E1 = c.now() + 1000,
    E2 = c.now() + 2000,
    genesis = { number: 0, size: 0, expiry: 0 },
    four = entriesFor(5, 'view');
  const L1 = await distribution(four.slice(0, 2), [genesis, { number: 1, size: 2, expiry: E1 }]),
    L2 = await distribution(four.slice(0, 4), [genesis, { number: 1, size: 2, expiry: E1 },
      { number: 2, size: 4, expiry: E2 }]),
    L2again = await distribution(four.slice(0, 4), [genesis, { number: 1, size: 2, expiry: E1 },
      { number: 2, size: 4, expiry: E2 }]),
    L2size5 = await distribution(four, [genesis, { number: 1, size: 2, expiry: E1 },
      { number: 2, size: 5, expiry: E2 }]),
    L2expiry = await distribution(four.slice(0, 4), [genesis, { number: 1, size: 2, expiry: E1 },
      { number: 2, size: 4, expiry: E2 + 1 }]),
    L1size3 = await distribution(four.slice(0, 3), [genesis, { number: 1, size: 3, expiry: E1 }]),
    L1other = await distribution(entriesFor(2, 'other view'), [genesis, { number: 1, size: 2, expiry: E1 }]);
  const journal = new Journal();
  try {
    const store = storeFor(journal);
    assert.equal(code(() => store.accept(L1)), 'ACCEPT');
    assert.equal(code(() => store.accept(L2)), 'ACCEPT');
    // Controls: an honest republication (new window and signatures) is not a fork.
    assert.equal(code(() => store.accept(L2again)), 'ACCEPT');
    assert.equal(code(() => store.accept(L1)), 'LANDMARK_ROLLBACK');
    assert.equal(code(() => store.accept(L1size3)), 'LANDMARK_ROLLBACK');
    const before = journal.get('landmark-store', caID + ':' + logNumber);
    assert.equal(code(() => store.accept(L1, { mode: 'HISTORICAL' })), 'ACCEPT');
    // The three Labs fork cases.
    assert.equal(code(() => store.accept(L2size5)), 'LANDMARK_FORK');
    assert.equal(code(() => store.accept(L2expiry)), 'LANDMARK_FORK');
    assert.deepEqual(journal.get('landmark-store', caID + ':' + logNumber), before);
  } finally {
    journal.close();
  }
  const fresh = new Journal();
  try {
    const store = storeFor(fresh);
    assert.equal(code(() => store.accept(L1)), 'ACCEPT');
    assert.equal(code(() => store.accept(L1other)), 'LANDMARK_FORK');
  } finally {
    fresh.close();
  }
});

test('LF1: legacy Journal requires an authenticated previous distribution before LIVE migration', async () => {
  const start = c.now(),
    expiry = start + 1000,
    sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 2, expiry }],
    entries = entriesFor(4, 'legacy baseline'),
    baseline = await distribution(entries.slice(0, 2), sequence),
    successor = await distribution(entries, [...sequence, { number: 2, size: 4, expiry: start + 2000 }]),
    conflicting = await distribution(entriesFor(2, 'legacy conflict'), sequence),
    at = c.now(),
    statement = readControl(baseline, 'LandmarkDistribution', ca.certificate),
    stored = parseLandmarks(statement.sequence, { at });
  const legacyJournal = (storedSequence = stored) => {
    const journal = new Journal();
    journal.put('landmark-store', caID + ':' + logNumber, {
      number: storedSequence[0].number, sequence: storedSequence,
      hash: c.H('LandmarkDistribution', statement),
    }, -1);
    return journal;
  };
  const journal = legacyJournal();
  try {
    const store = storeFor(journal),
      before = journal.get('landmark-store', store.id);
    assert.equal(code(() => store.accept(baseline, { at })), 'LANDMARK_MIGRATION_REQUIRED');
    assert.deepEqual(journal.get('landmark-store', store.id), before);
    assert.equal(code(() => store.accept(conflicting, {
      at, priorAcceptedDistribution: baseline,
    })), 'LANDMARK_FORK');
    assert.deepEqual(journal.get('landmark-store', store.id), before);
    assert.equal(code(() => store.accept(baseline, {
      at, priorAcceptedDistribution: conflicting,
    })), 'LANDMARK_MIGRATION_PROOF');
    assert.deepEqual(journal.get('landmark-store', store.id), before);
    assert.equal(code(() => store.accept(baseline, {
      at, priorAcceptedDistribution: baseline,
    })), 'ACCEPT');
    assert(journal.get('landmark-store', store.id).value.landmarks.some((entry) => entry.digest));
    assert.equal(code(() => store.accept(conflicting, { at })), 'LANDMARK_FORK');
  } finally {
    journal.close();
  }
  const truncated = legacyJournal(stored.slice(0, 1));
  try {
    assert.equal(code(() => storeFor(truncated).accept(baseline, {
      at, priorAcceptedDistribution: baseline,
    })), 'LANDMARK_MIGRATION_PROOF');
  } finally {
    truncated.close();
  }
  const upgraded = legacyJournal();
  try {
    const store = storeFor(upgraded);
    assert.equal(code(() => store.accept(successor, {
      at, priorAcceptedDistribution: baseline,
    })), 'ACCEPT');
    assert.equal(code(() => store.accept(conflicting, { at })), 'LANDMARK_ROLLBACK');
  } finally {
    upgraded.close();
  }
  const fresh = new Journal();
  try {
    const store = storeFor(fresh);
    assert.equal(code(() => store.accept(baseline, { at })), 'ACCEPT');
    assert.equal(code(() => store.accept(conflicting, { at })), 'LANDMARK_FORK');
  } finally {
    fresh.close();
  }
});

test('LF1: the order of signed subtree records is not a fork', async () => {
  const at = c.now(),
    sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 2, expiry: at + 1000 }],
    honest = await distribution(entriesFor(2, 'ordered view'), sequence),
    other = await distribution(entriesFor(2, 'another view'), sequence),
    statement = readControl(honest, 'LandmarkDistribution', ca.certificate),
    reordered = p.signCMS({
      content: c.D('LandmarkDistribution', { ...statement, subtrees: [...statement.subtrees].reverse() }),
      certificate: ca.certificate,
    }, ca.privateKey);
  assert.equal(statement.subtrees.length, 2);
  // The digest stored for an honest distribution is the one over its records as published.
  const published = c.H('LandmarkSubtrees', statement.subtrees.map((t) =>
    ({ start: BigInt(t.start), end: BigInt(t.end), root: t.root })));
  for (const [first, second] of [[honest, reordered], [reordered, honest]]) {
    const journal = new Journal();
    try {
      const store = storeFor(journal);
      assert.equal(code(() => store.accept(first)), 'ACCEPT');
      assert.deepEqual(journal.get('landmark-store', store.id).value.landmarks[0].digest, published);
      assert.equal(code(() => store.accept(first)), 'ACCEPT');
      assert.equal(code(() => store.accept(second)), 'ACCEPT');
      assert.equal(code(() => store.accept(other)), 'LANDMARK_FORK');
    } finally {
      journal.close();
    }
  }
  // Migration computes the digest of the prior distribution in the same order.
  const accepted = c.now(),
    stored = parseLandmarks(statement.sequence, { at: accepted }),
    legacy = new Journal();
  try {
    const prior = readControl(reordered, 'LandmarkDistribution', ca.certificate);
    legacy.put('landmark-store', caID + ':' + logNumber, {
      number: stored[0].number, sequence: stored, hash: c.H('LandmarkDistribution', prior),
    }, -1);
    const store = storeFor(legacy);
    assert.equal(code(() => store.accept(honest, {
      at: accepted, priorAcceptedDistribution: reordered,
    })), 'ACCEPT');
    assert.deepEqual(legacy.get('landmark-store', store.id).value.landmarks[0].digest, published);
  } finally {
    legacy.close();
  }
});

test('LF1: TrustStore compares RTM serials as integers across Number and BigInt', () => {
  const root = c.generate('ml-dsa-87'),
    domain = c.random(),
    at = c.now();
  const sign = (manifest) => [{ keyID: c.keyID(root.publicKey),
    signature: c.sign(c.D('RootTrustManifest', manifest), root.privateKey) }];
  const manifest = (serial, notAfter = at + 120) =>
    ({ trustDomainID: domain, serial, issuedAt: at - 1, notBefore: at - 1, notAfter });
  for (const [first, second, expected] of [
    [2, 2, 'TRUST_FORK'],
    [2n, 2n, 'TRUST_FORK'],
    [2, 2n, 'TRUST_FORK'],
    [2n, 2, 'TRUST_FORK'],
    [2n ** 60n, 2n ** 60n, 'TRUST_FORK'],
    [3n, 2, 'STALE_RTM'],
  ]) {
    const journal = new Journal();
    try {
      const store = new TrustStore(journal, { domain, pins: [root.publicKey], threshold: 1 }),
        a = manifest(first),
        b = manifest(second, at + 119);
      store.accept(a, sign(a));
      assert.equal(code(() => store.accept(b, sign(b))), expected, `${first}/${second}`);
    } finally {
      journal.close();
    }
  }
});

test('LF1: revokedRanges take integers of either type and refuse other types', () => {
  const at = c.now(),
    tbs = m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey, subject: p.name('Synthetic revoked'),
      notBefore: at - 60, notAfter: at + 3600, profileID: PERSON }, { caID, logNumber, index: 2 }),
    nul = Buffer.from('00000000', 'hex'),
    entries = [nul, nul, m.logEntryFromTBS(tbs), nul],
    raw = m.issueMTC(tbs, { entries, index: 2, caID, logNumber,
      cosigners: [{ id: caID, privateKey: ca.privateKey }, ...members] }),
    trust = { caID, caPublicKey: ca.publicKey, members, threshold: 2, membershipEpoch: 1, revokedRanges: [], at, ...hashes64 };
  const result = (revokedRanges) => {
    try {
      return m.verifyMTC(raw, { ...trust, revokedRanges }).mode;
    } catch (error) {
      return error.code;
    }
  };
  assert.equal(result([]), 'STANDALONE');
  for (const range of [
    { logNumber: 1, start: 2, end: 3 },
    { logNumber: 1, start: 2n, end: 3n },
    { logNumber: 1n, start: 2, end: 3 },
    { logNumber: 1n, start: 2n, end: 3n },
    { logNumber: 1n, start: 0n, end: 4n },
  ])
    assert.equal(result([range]), 'MTC_REVOKED', JSON.stringify(range, (k, v) => String(v)));
  for (const range of [
    { logNumber: 1, start: '2', end: '3' },
    { logNumber: '1', start: 2, end: 3 },
    { logNumber: 1, start: 2.5, end: 3 },
    { logNumber: 1, start: 3, end: 2 },
    null,
  ])
    assert.equal(result([range]), 'MTC_POLICY', JSON.stringify(range));
  assert.equal(result([{ logNumber: 2n, start: 2n, end: 3n }]), 'STANDALONE');
});

test('CH1: scope hashes are 64-byte commitments on the standalone, cache and landmark paths', async () => {
  const at = c.now(),
    tbs = m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey, subject: p.name('Synthetic scope'),
      notBefore: at - 60, notAfter: at + 3600, profileID: PERSON }, { caID, logNumber, index: 0 }),
    entries = [m.logEntryFromTBS(tbs), Buffer.from('00000000', 'hex')],
    standalone = m.issueMTC(tbs, { entries, index: 0, caID, logNumber, start: 0, end: 2,
      cosigners: [{ id: caID, privateKey: ca.privateKey }, ...members] }),
    relative = p.certificateFromTBS(tbs, p.OID.mtc, m.encodeProof({ start: 0, end: 2,
      inclusion: m.inclusionProof(entries, 0, 0, 2) })),
    trust = { caID, caPublicKey: ca.publicKey, members, threshold: 2, membershipEpoch: 1, revokedRanges: [], at, ...hashes64 };
  const cacheFor = (h) => [{ caID, logNumber, start: 0, end: 2, root: m.treeHash(entries), membershipEpoch: 1,
    mode: 'LIVE', policyHash: h, rtmHash: h, validFrom: at - 1, expiresAt: at + 60 }];
  const result = (raw, options) => {
    try {
      return m.verifyMTC(raw, { ...trust, ...options }).mode;
    } catch (error) {
      return error.code;
    }
  };
  for (const length of [0, 1, 32, 63, 64, 65]) {
    const h = Buffer.alloc(length, 7),
      expected = length === 64;
    assert.equal(result(standalone, { policyHash: h, rtmHash: h }), expected ? 'STANDALONE' : 'MTC_POLICY', `${length}`);
    assert.equal(result(relative, { policyHash: h, rtmHash: h, trustedSubtrees: cacheFor(h) }),
      expected ? 'LANDMARK' : 'MTC_POLICY', `${length}`);
  }
  const absent = { policyHash: undefined, rtmHash: undefined };
  assert.equal(result(standalone, absent), 'STANDALONE');
  assert.equal(result(standalone, { policyHash: '' }), 'MTC_POLICY');
  const h64 = Buffer.alloc(64, 7);
  assert.equal(result(relative, { ...absent, trustedSubtrees: cacheFor(h64) }), 'MTC_POLICY');
  assert.equal(result(relative, { policyHash: h64, rtmHash: h64, trustedSubtrees: cacheFor(Buffer.alloc(32, 7)) }),
    'MTC_POLICY');
  // The landmark pipeline refuses a non-SHA-512 binding at the publisher and the store.
  const genesis = { number: 0, size: 0, expiry: 0 },
    sequence = [genesis, { number: 1, size: 2, expiry: at + 3600 }];
  for (const length of [0, 1, 32, 63, 65])
    await assert.rejects(distribution(entries, sequence, { policyHash: Buffer.alloc(length), rtmHash: Buffer.alloc(length) }),
      { code: 'MTC_POLICY' });
  // The distribution is issued at `at`, so a second boundary during the test cannot move its
  // cache window past the verification time below.
  const realNow = Date.now;
  Date.now = () => at * 1000;
  let good;
  try {
    good = await distribution(entries, sequence);
  } finally {
    Date.now = realNow;
  }
  const journal = new Journal();
  try {
    assert.equal(code(() => storeFor(journal, { rtmHash: Buffer.alloc(32, 0x22) }).accept(good)), 'MTC_POLICY');
    assert.equal(code(() => storeFor(journal, { policyHash: Buffer.alloc(64, 0x33) }).accept(good)), 'LANDMARK_POLICY');
    const subtrees = storeFor(journal).accept(good),
      // Landmark 1 over [0, 2) is covered by the subtrees [0, 1) and [1, 2).
      covered = landmarkRelativeCertificate(tbs, { entries, index: 0, start: 0, end: 1, caID });
    assert.equal(result(covered, { ...base(), trustedSubtrees: subtrees, profileID: PERSON }), 'LANDMARK');
  } finally {
    journal.close();
  }
});

test('LandmarkPublisher.allocate reads notAfter from the entry bytes', () => {
  const T = c.now(),
    entries = [Buffer.from('00000000', 'hex'), ...entriesFor(1, 'allocation', T + 900)];
  const journal = new Journal();
  try {
    const publisher = new LandmarkPublisher({ ...base(), journal, caKey: ca.privateKey, certificate: ca.certificate,
      mirrors: [] });
    // A caller array claiming earlier expiries no longer matters.
    assert.equal(code(() => publisher.allocate(entries, { expiresAt: T + 600, certificateExpiries: [0, 0] })),
      'LANDMARK_EXPIRY');
    assert.equal(publisher.allocate(entries, { expiresAt: T + 900 }).number, 1);
  } finally {
    journal.close();
  }
});

test('LW1: a landmark-derived cache entry ends at E + 1, matching the last active second E', async () => {
  const now = c.now(),
    E = now + 60,
    tbs = m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey, subject: p.name('Synthetic person'),
      notBefore: now - 3600, notAfter: E, profileID: PERSON }, { caID, logNumber, index: 1 }),
    entries = [Buffer.from('00000000', 'hex'), m.logEntryFromTBS(tbs)],
    pj = new Journal(),
    mirrors = members.map((x) => new m.Mirror({ journal: pj, id: x.id, privateKey: x.privateKey }));
  let dist, relative;
  // The distribution is issued at `now`, so a second boundary during publication cannot move
  // its issue time past the acceptance times below.
  const realNow = Date.now;
  Date.now = () => now * 1000;
  try {
    for (const mirror of mirrors) mirror.cosign({ caID, logNumber, entries });
    const publisher = new LandmarkPublisher({ ...base(), journal: pj, caKey: ca.privateKey,
      certificate: ca.certificate, mirrors });
    // certificateExpiries is ignored now; it keeps the earlier allocate signature satisfied.
    publisher.allocate(entries, { expiresAt: E, certificateExpiries: [E, E] });
    dist = await publisher.publish(entries);
    relative = publisher.relative(tbs, { entries, index: 1 });
  } finally {
    Date.now = realNow;
    pj.close();
  }
  assert.equal(readControl(dist, 'LandmarkDistribution', ca.certificate).expiresAt, E + 1);
  const run = (acceptAt, verifyAt) => {
    const journal = new Journal();
    try {
      const subtrees = storeFor(journal).accept(dist, { at: acceptAt });
      assert.ok(subtrees.every((t) => t.expiresAt === E + 1));
      return m.verifyMTC(relative, { ...base(), members, threshold: 2, caPublicKey: ca.publicKey,
        profileID: PERSON, at: verifyAt, trustedSubtrees: subtrees, revokedRanges: [] }).mode;
    } catch (error) {
      return error.code;
    } finally {
      journal.close();
    }
  };
  assert.equal(run(now, E - 1), 'LANDMARK');
  assert.equal(run(now, E - 0.5), 'LANDMARK');
  assert.equal(run(now, E), 'LANDMARK');
  assert.equal(run(E, E), 'LANDMARK');
  assert.equal(run(E + 0.5, E + 0.5), 'MTC_SERIAL_OR_TIME');
  for (const invalidAt of [NaN, Infinity, -1, '0', null]) {
    assert.equal(run(invalidAt, E), 'LANDMARK_TIME');
    assert.equal(code(() => m.verifyMTC(relative, { ...base(), members, threshold: 2,
      caPublicKey: ca.publicKey, profileID: PERSON, at: invalidAt })), 'MTC_POLICY');
  }
  assert.equal(parseLandmarks(`1\n2 ${E}\n0 0\n`, { at: E }).length, 2);
  assert.equal(parseLandmarks(`1\n2 ${E}\n0 0\n`, { at: E + 0.5 }).length, 1);
  assert.equal(code(() => parseLandmarks(`1\n2 ${E}\n0 0\n`, { at: NaN })),
    'LANDMARK_TIME');
  // After E the landmark has expired: the signed window (half-open, E + 1) has ended.
  assert.equal(run(E + 1, E + 1), 'LANDMARK_POLICY');
  assert.equal(run(now, E + 1), 'MTC_SERIAL_OR_TIME');
});

test('signed landmark window admits only numeric whole-second bounds', async () => {
  const at = c.now(),
    entries = entriesFor(2, 'signed window', at + 3600),
    sequence = [{ number: 0, size: 0, expiry: 0 },
      { number: 1, size: 2, expiry: at + 3600 }],
    original = await distribution(entries, sequence),
    statement = readControl(original, 'LandmarkDistribution', ca.certificate),
    signWindow = (changes) => p.signCMS({
      content: c.D('LandmarkDistribution', { ...statement, ...changes }),
      certificate: ca.certificate,
    }, ca.privateKey),
    outcome = (envelope, time, mode) => {
      const journal = new Journal();
      try {
        const store = storeFor(journal),
          result = code(() => store.accept(envelope, { at: time, mode }));
        if (result !== 'ACCEPT') assert.equal(journal.get('landmark-store', store.id), undefined);
        return result;
      } finally {
        journal.close();
      }
    };
  for (const mode of ['LIVE', 'HISTORICAL']) {
    assert.equal(outcome(original, statement.issuedAt, mode), 'ACCEPT');
    assert.equal(outcome(original, statement.expiresAt - 1, mode), 'ACCEPT');
    assert.equal(outcome(original, statement.expiresAt, mode), 'LANDMARK_POLICY');
  }
  for (const field of ['issuedAt', 'expiresAt']) {
    for (const value of [String(statement[field]), true, null, -1]) {
      const signed = signWindow({ [field]: value });
      for (const mode of ['LIVE', 'HISTORICAL'])
        assert.equal(outcome(signed, statement.issuedAt, mode), 'LANDMARK_POLICY');
    }
    for (const value of [statement[field] + 0.5, Number.MAX_SAFE_INTEGER + 1])
      assert.equal(code(() => signWindow({ [field]: value })), 'NONINTEGER');
  }
});

test('P1: MTCProof and certificate size limits are UNSUPPORTED with coded reasons', () => {
  const at = c.now(),
    tbs = m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey, subject: p.name('Synthetic size'),
      notBefore: at - 60, notAfter: at + 3600, profileID: PERSON }, { caID, logNumber, index: 0 }),
    trust = { caID, caPublicKey: ca.publicKey, members, threshold: 2, membershipEpoch: 1, revokedRanges: [], at, ...hashes64 };
  const outcomeOf = (raw) => {
    try {
      return m.verifyMTC(raw, trust).mode;
    } catch (error) {
      const { overall, reason } = verificationOutcome(error);
      return `${overall} ${reason}`;
    }
  };
  const atLimit = Buffer.alloc(2 * 1024 * 1024),
    overLimit = Buffer.alloc(2 * 1024 * 1024 + 1);
  // A proof at the limit is parsed (and fails as malformed); one byte more is not parsed.
  assert.equal(outcomeOf(p.certificateFromTBS(tbs, p.OID.mtc, atLimit)), 'INVALID MTC_SIGNATURES_LENGTH');
  assert.equal(outcomeOf(p.certificateFromTBS(tbs, p.OID.mtc, overLimit)), 'UNSUPPORTED MTC_PROOF_SIZE_LIMIT');
  const overCertificate = p.certificateFromTBS(tbs, p.OID.mtc, Buffer.alloc(4 * 1024 * 1024));
  assert.ok(overCertificate.length > 4 * 1024 * 1024);
  assert.deepEqual([m.MTC_PROOF_LIMIT, m.MTC_CERTIFICATE_LIMIT], [2 * 1024 * 1024, 4 * 1024 * 1024]);
  assert.equal(outcomeOf(overCertificate), 'UNSUPPORTED MTC_CERTIFICATE_SIZE_LIMIT');
});


test('landmark root scope snapshots survive caller and returned-cache mutation', async () => {
  const at = c.now();
  const r0 = Buffer.alloc(64, 0x22);
  const r1 = Buffer.alloc(64, 0x44);
  const p0 = Buffer.alloc(64, 0x11);
  const p1 = Buffer.alloc(64, 0x33);
  const tbs = m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey,
    subject: p.name('Synthetic root scope'), notBefore: at - 60,
    notAfter: at + 3600, profileID: PERSON }, { caID, logNumber, index: 0 });
  const entries = [m.logEntryFromTBS(tbs), Buffer.from('00000000', 'hex')];
  const sequence = [{ number: 0, size: 0, expiry: 0 },
    { number: 1, size: 2, expiry: at + 3600 }];
  // The distributions are issued at `at`, so a second boundary while they are published cannot
  // move their issue time past the acceptance time below.
  const realNow = Date.now;
  Date.now = () => at * 1000;
  let d0, d1, d2;
  try {
    d0 = await distribution(entries, sequence, { rtmHash: r0 });
    d1 = await distribution(entries, sequence, { rtmHash: r1 });
    d2 = await distribution(entries, sequence, { rtmHash: r0, policyHash: p1 });
  } finally {
    Date.now = realNow;
  }
  const relative = p.certificateFromTBS(tbs, p.OID.mtc, m.encodeProof({
    start: 0, end: 1, inclusion: m.inclusionProof(entries, 0, 0, 1),
  }));
  const outcome = (cache, rtmHash, policyHash = p0) => {
    try {
      return m.verifyMTC(relative, {
        caID, caPublicKey: ca.publicKey, members, threshold: 2,
        membershipEpoch: 1, revokedRanges: [], policyHash, rtmHash,
        trustedSubtrees: cache, profileID: PERSON, at,
      }).mode;
    } catch (error) {
      return error.code;
    }
  };
  const journal = new Journal();
  try {
    const selected = Buffer.from(r0);
    const selectedPolicy = Buffer.from(p0);
    const store = storeFor(journal, { rtmHash: selected, policyHash: selectedPolicy });
    assert.equal(code(() => store.accept(d1, { at })), 'LANDMARK_POLICY');
    assert.equal(code(() => store.accept(d2, { at })), 'LANDMARK_POLICY');
    assert.equal(journal.get('landmark-store', store.id), undefined);
    const cache = store.accept(d0, { at });
    assert.equal(outcome(cache, r0), 'LANDMARK');
    assert.equal(outcome(cache, r1), 'MTC_QUORUM');
    assert.equal(outcome(cache, r0, p1), 'MTC_QUORUM');
    const row = journal.get('landmark-store', store.id);
    assert.equal(row.revision, 0);
    assert.equal(code(() => store.accept(d1, { at })), 'LANDMARK_POLICY');
    selected.set(r1);
    selectedPolicy.set(p1);
    assert.deepEqual(store.rtmHash, r0);
    assert.deepEqual(store.policyHash, p0);
    assert.deepEqual(cache[0].rtmHash, r0);
    assert.deepEqual(cache[0].policyHash, p0);
    assert.equal(outcome(cache, r1), 'MTC_QUORUM');
    assert.equal(outcome(cache, r0, p1), 'MTC_QUORUM');
    assert.equal(outcome(cache, r0), 'LANDMARK');
    assert.equal(code(() => store.accept(d1, { at })), 'LANDMARK_POLICY');
    assert.equal(code(() => store.accept(d2, { at })), 'LANDMARK_POLICY');
    assert.deepEqual(journal.get('landmark-store', store.id), row);
    const exposed = store.rtmHash;
    exposed.set(r1);
    assert.deepEqual(store.rtmHash, r0);
    const exposedPolicy = store.policyHash;
    exposedPolicy.set(p1);
    assert.deepEqual(store.policyHash, p0);
    const later = store.accept(d0, { at, mode: 'HISTORICAL' });
    assert.deepEqual(later[0].rtmHash, r0);
    assert.deepEqual(later[0].policyHash, p0);
    cache[0].rtmHash.set(r1);
    cache[0].policyHash.set(p1);
    assert.deepEqual(later[0].rtmHash, r0);
    assert.deepEqual(later[0].policyHash, p0);
    assert.deepEqual(store.rtmHash, r0);
    assert.deepEqual(store.policyHash, p0);
    assert.deepEqual(journal.get('landmark-store', store.id), row);
  } finally {
    journal.close();
  }
  const fresh = new Journal();
  try {
    const store = storeFor(fresh, { rtmHash: r1 });
    assert.equal(outcome(store.accept(d1, { at }), r1), 'LANDMARK');
  } finally {
    fresh.close();
  }
});


test('landmark mirror membership and nested public keys are fixed at construction', async () => {
  const at = c.now(), expiry = at + 1000,
    entries = entriesFor(2, 'member snapshot'),
    sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 2, expiry }],
    alternate = c.generate('ml-dsa-87'),
    // MTC -09 section 5.3: a cosigner ID specifies its public key, so the rotated key of the
    // first operator is a distinct cosigner with its own ID.
    alternateID = '32473.10';
  const signedWith = async (first, firstID = members[0].id) => {
    const journals = [new Journal(), new Journal()];
    const mirrors = [first, members[1]].map((key, index) => new m.Mirror({
      journal: journals[index], id: index === 0 ? firstID : members[index].id,
      privateKey: key.privateKey,
    }));
    try {
      for (const mirror of mirrors) mirror.cosign({ caID, logNumber, entries });
      return await new LandmarkPublisher({ ...base(), journal: journalOf(sequence),
        caKey: ca.privateKey, certificate: ca.certificate, mirrors }).publish(entries);
    } finally {
      for (const journal of journals) journal.close();
    }
  };
  const signedA = await signedWith(members[0]),
    signedB = await signedWith(alternate, alternateID),
    acceptanceAt = Math.max(
      readControl(signedA, 'LandmarkDistribution', ca.certificate).issuedAt,
      readControl(signedB, 'LandmarkDistribution', ca.certificate).issuedAt,
    );
  const configured = members.map(({ id, operatorID, publicKey }) =>
    ({ id, operatorID, publicKey }));
  const makeStore = (journal, selected, certificate = ca.certificate) => new LandmarkStore({
    ...base(), journal, certificate, ...landmarkAuthority(certificate), caPublicKey: ca.publicKey,
    members: selected, threshold: 2,
  });
  const journal = new Journal();
  try {
    const callerCertificate = Buffer.from(ca.certificate);
    const store = makeStore(journal, configured, callerCertificate);
    assert.equal(code(() => store.accept(signedA, { at: acceptanceAt })), 'ACCEPT');
    for (const [field, value] of [
      ['caID', 'different-ca'], ['logNumber', 2], ['threshold', 0],
      ['membershipEpoch', 2], ['id', 'different-ca:2'],
      ['policyHash', Buffer.alloc(64)], ['rtmHash', Buffer.alloc(64)],
      ['members', []], ['caPublicKey', alternate.publicKey],
    ]) assert.throws(() => { store[field] = value; }, TypeError);
    store.policyHash.fill(0);
    store.rtmHash.fill(0);
    const before = journal.get('landmark-store', store.id);
    // The rotated key signs under its own cosigner ID, which this store does not select.
    assert.equal(code(() => store.accept(signedB, { at: acceptanceAt })), 'LANDMARK_QUORUM');
    assert.deepEqual(journal.get('landmark-store', store.id), before);

    // Rewriting a caller member to the rotated cosigner must not reach the retained store.
    configured[0].id = alternateID;
    configured[0].publicKey = alternate.publicKey;
    configured.splice(1, 1, { ...configured[1], publicKey: alternate.publicKey });
    callerCertificate.fill(0);
    assert.deepEqual(store.certificate, ca.certificate);
    const exposed = store.members;
    exposed[0].id = alternateID;
    exposed[0].publicKey = alternate.publicKey;
    exposed.pop();
    // The rotated key signs under its own cosigner ID, which this store does not select.
    assert.equal(code(() => store.accept(signedB, { at: acceptanceAt })), 'LANDMARK_QUORUM');
    assert.deepEqual(journal.get('landmark-store', store.id), before);
    assert.equal(code(() => store.accept(signedA, { at: acceptanceAt })), 'ACCEPT');
  } finally {
    journal.close();
  }

  const rotated = new Journal();
  try {
    const selected = members.map(({ id, operatorID, publicKey }, index) =>
      index === 0 ? { id: alternateID, operatorID, publicKey: alternate.publicKey }
        : { id, operatorID, publicKey });
    const store = makeStore(rotated, selected);
    assert.equal(code(() => store.accept(signedA, { at: acceptanceAt })), 'LANDMARK_QUORUM');
    assert.equal(code(() => store.accept(signedB, { at: acceptanceAt })), 'ACCEPT');
  } finally {
    rotated.close();
  }
});

test('landmark verifier keeps the selected quorum after construction', async () => {
  const now = c.now(), expiry = now + 1000,
    entries = entriesFor(2, 'quorum snapshot'),
    sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 2, expiry }],
    mirrorJournal = new Journal(), journal = new Journal();
  try {
    const mirror = new m.Mirror({
      journal: mirrorJournal, id: members[0].id, privateKey: members[0].privateKey,
    });
    mirror.cosign({ caID, logNumber, entries });
    const one = await new LandmarkPublisher({
      ...base(), journal: journalOf(sequence), caKey: ca.privateKey,
      certificate: ca.certificate, mirrors: [mirror],
    }).publish(entries);
    const both = await distribution(entries, sequence);
    const at = Math.max(
      readControl(one, 'LandmarkDistribution', ca.certificate).issuedAt,
      readControl(both, 'LandmarkDistribution', ca.certificate).issuedAt,
    );
    const store = storeFor(journal);
    assert.equal(code(() => store.accept(one, { at })), 'LANDMARK_QUORUM');
    assert.equal(journal.get('landmark-store', store.id), undefined);
    assert.throws(() => { store.threshold = 1; }, TypeError);
    assert.throws(() => Object.defineProperty(store, 'threshold', { value: 1 }), TypeError);
    assert.equal(code(() => store.accept(one, { at })), 'LANDMARK_QUORUM');
    assert.equal(journal.get('landmark-store', store.id), undefined);
    assert.equal(code(() => store.accept(both, { at })), 'ACCEPT');
  } finally {
    mirrorJournal.close();
    journal.close();
  }
});

test('a landmark is published only for the entries that it was allocated for', async () => {
  const journal = new Journal(), at = c.now(), expiresAt = at + 7200,
    mirrors = (entries) => members.map((x) => {
      const mirror = new m.Mirror({ journal: new Journal(), id: x.id, privateKey: x.privateKey });
      mirror.cosign({ caID, logNumber, entries });
      return mirror;
    }),
    publisher = (entries) => new LandmarkPublisher({ ...base(), journal, caKey: ca.privateKey,
      certificate: ca.certificate, mirrors: mirrors(entries) }),
    publish = (entries) => publisher(entries).publish(entries);
  try {
    const entries = entriesFor(3, 'allocated'), first = entries.slice(0, 2);
    publisher(first).allocate(first, { expiresAt });
    assert(await publish(first));
    assert(await publish(entries));
    const later = entriesFor(2, 'later', expiresAt + 1), other = entriesFor(2, 'other');
    await assert.rejects(publish([first[0], later[1]]), { code: 'LANDMARK_EXPIRY' });
    await assert.rejects(publish([first[0], other[1]]), { code: 'LANDMARK_SEQUENCE' });
    // A row of an earlier version has no root. The expiry is then the only thing to compare.
    const row = journal.get('landmarks', caID + ':' + logNumber),
      sequence = row.value.sequence.map(({ root, ...rest }) => rest);
    journal.put('landmarks', caID + ':' + logNumber, { sequence }, row.revision);
    assert(await publish(first));
    assert(await publish([first[0], other[1]]));
    await assert.rejects(publish([first[0], later[1]]), { code: 'LANDMARK_EXPIRY' });
  } finally {
    journal.close();
  }
});
