import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { readControl, Journal } from './state.mjs';
import { LandmarkPublisher, LandmarkStore, parseLandmarks } from './landmark.mjs';
import {
  createMTCTBS,
  issueMTC,
  logEntryFromTBS,
  mtcLandmarkIDs,
  requireRecognizedLogEntry,
} from './mtc.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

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

// MTC draft-ietf-plants-merkle-tree-certs-09 section 5.4 and the landmark text format of
// C2SP mtc-tlog v0.2.0 "Landmarks" (MTC -08 section 6.4.3).
const control = () => {
  const key = c.generate('ml-dsa-87'), subject = p.name('Synthetic landmark CA');
  return { ...key, certificate: p.issueCertificate({ publicKey: key.publicKey, subject, issuer: subject,
    serial: 1, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, key.privateKey) };
};
const journalOf = (sequence) => ({ get: () => ({ value: { sequence }, revision: 0 }), put() {}, transaction: (f) => f() });
const atClock = (seconds, action) => {
  const realNow = Date.now;
  Date.now = () => seconds * 1000;
  try {
    return action();
  } finally {
    Date.now = realNow;
  }
};

test('landmark text ends in exactly one landmark that expired before the current time', () => {
  assert.equal(parseLandmarks('2\n2 150\n1 99\n', { at: 100 }).length, 2);
  // Equality with the current time is not "before" it: that landmark is still active.
  assert.throws(() => parseLandmarks('2\n2 150\n1 100\n', { at: 100 }), /LANDMARK_EXPIRED_PREDECESSOR/);
  assert.throws(() => parseLandmarks('2\n2 150\n1 101\n', { at: 100 }), /LANDMARK_EXPIRED_PREDECESSOR/);
  // A landmark that expired after publication ends the processed prefix (mtc-tlog "Landmarks").
  assert.deepEqual(parseLandmarks('2\n2 70\n1 50\n', { at: 100 }).map((v) => v.number), [2n]);
  assert.equal(parseLandmarks('2\n2 70\n', { at: 100 }).length, 1);
  // Lines after the processed prefix still meet the format, order and genesis rules.
  assert.throws(() => parseLandmarks('2\n2 70\n1 80\n', { at: 100 }), /LANDMARK_ORDER/);
  assert.throws(() => parseLandmarks('1\n1 70\n0 5\n', { at: 100 }), /LANDMARK_GENESIS/);
  assert.throws(() => parseLandmarks('1\n1 70\n0 0\n9 0\n', { at: 100 }), /LANDMARK_COUNT/);
});

test('the mtc-tlog v0.2.0 example document parses to landmarks 42 to 40 and expired 39', () => {
  // C2SP mtc-tlog v0.2.0 "Landmarks": published at 1700000000, latest landmark 42.
  const text = '42\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n1220000 1699999000\n';
  assert.deepEqual(
    parseLandmarks(text, { at: 1700000000 }).map(({ number, size, expiry }) => [number, size, expiry]),
    [
      [42n, 1234567n, 1700009800n],
      [41n, 1230000n, 1700006200n],
      [40n, 1225000n, 1700002600n],
      [39n, 1220000n, 1699999000n],
    ],
  );
});

test('landmark and landmark-group IDs of a configured log fit 32 octets', () => {
  // MTC -09 editor's copy (#384): {caID 1 N L} and {caID 2 N L} are trust anchor IDs, checked
  // for the largest landmark number when a publisher or store is configured.
  const sized = (length) => '32473' + '.1'.repeat(length - 3);
  assert.deepEqual(mtcLandmarkIDs('32473.1', 8), ['32473.1.1.8.281474976710655', '32473.1.2.8.281474976710655']);
  // 23 + 1 + 1 + 7 = 32 octets for log 1; one more CA octet or a two-octet log number is too long.
  assert.equal(mtcLandmarkIDs(sized(23), 1).length, 2);
  assert.throws(() => mtcLandmarkIDs(sized(24), 1), { code: 'TRUST_ANCHOR_ID' });
  assert.throws(() => mtcLandmarkIDs(sized(23), 128), { code: 'TRUST_ANCHOR_ID' });
  // The log ID itself fits ({caID 0 1} is 26 octets), so only the landmark rule refuses it.
  assert.throws(() => new LandmarkPublisher({ caID: sized(24), logNumber: 1 }), { code: 'TRUST_ANCHOR_ID' });
  const { certificate } = control();
  assert.throws(
    () => new LandmarkStore({ certificate, ...landmarkAuthority(certificate), caID: sized(24), logNumber: 1 }),
    { code: 'TRUST_ANCHOR_ID' },
  );
});

test('landmark zero is never active and only ends the processed prefix', () => {
  const numbers = (text, at) => parseLandmarks(text, { at }).map((v) => v.number);
  // MTC -09 section 6.4.1. At time 0 the zero expiry is not yet past, yet landmark zero is
  // still the expired end of the sequence rather than an active landmark.
  assert.deepEqual(numbers('0\n0 0\n', 0), [0n]);
  assert.deepEqual(numbers('1\n10 0\n0 0\n', 0), [1n, 0n]);
  assert.deepEqual(numbers('2\n20 5\n10 0\n0 0\n', 0), [2n, 1n, 0n]);
  // From time 1 on, a sequence with no allocated landmark has no active landmark either:
  // landmark zero is the end marker, never one of the selected active landmarks.
  for (const at of [1, 2.5, 100]) {
    const selected = parseLandmarks('0\n0 0\n', { at });
    assert.deepEqual(selected.map((v) => v.number), [0n]);
    assert.deepEqual(selected.slice(0, -1), []);
  }
  assert.deepEqual(numbers('1\n10 1\n0 0\n', 1), [1n, 0n]);
});

test('the bounded sequence selects the oldest 1024 active landmarks and one predecessor', () => {
  const text = '1025\n' + Array.from({ length: 1025 }, (_, i) => {
    const n = 1025 - i;
    return `${n} ${1000 + n}\n`;
  }).join('') + '0 0\n';
  const atLimit = parseLandmarks(text, { at: 1000 });
  assert.equal(atLimit.length, 1025);
  assert.equal(atLimit[0].number, 1024n);
  assert.equal(atLimit.at(-2).number, 1n);
  assert.equal(atLimit.at(-1).number, 0n);
  const afterOldestExpiry = parseLandmarks(text, { at: 1002 });
  assert.equal(afterOldestExpiry.length, 1025);
  assert.equal(afterOldestExpiry[0].number, 1025n);
  assert.equal(afterOldestExpiry.at(-1).number, 1n);
  assert.throws(() => parseLandmarks(text.replace('1025 2025\n', '1023 2025\n'),
    { at: 1000 }), /LANDMARK_ORDER/);
});

// Labs MTC08-L1: the publisher signs at T with landmark 1 active until T+10 and landmark 2
// until T+1000. Its own store must accept the distribution throughout the signed window.
const landmarkWindow = async ({ signedFor } = {}) => {
  const ca = control(), holder = classicalFixtureKey('ed25519'), T = c.now();
  const tbs = (index) => createMTCTBS({ publicKey: holder.publicKey, subject: p.name('Synthetic holder'),
    notBefore: 0, notAfter: 60, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, { caID: '32473.1', logNumber: 1, index });
  const entries = [logEntryFromTBS(tbs(0)), logEntryFromTBS(tbs(1))];
  const policyHash = c.random(64), rtmHash = c.random(64);
  const sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 1, expiry: T + 10 },
    { number: 2, size: 2, expiry: T + 1000 }];
  let envelope = await atClock(T, () => new LandmarkPublisher({ journal: journalOf(sequence), caID: '32473.1',
    logNumber: 1, caKey: ca.privateKey, certificate: ca.certificate, mirrors: [], policyHash, rtmHash,
    membershipEpoch: 1 }).publish(entries));
  const statement = readControl(envelope, 'LandmarkDistribution', ca.certificate);
  if (signedFor) {
    // The same statement re-signed with a longer window, as an earlier publisher issued it.
    envelope = p.signCMS({ content: c.D('LandmarkDistribution', { ...statement, expiresAt: T + signedFor }),
      certificate: ca.certificate }, ca.privateKey);
  }
  const accept = (at, mode) => {
    const store = new LandmarkStore({ journal: new Journal(), certificate: ca.certificate,
      ...landmarkAuthority(ca.certificate), caID: '32473.1',
      logNumber: 1, caPublicKey: ca.publicKey, members: [], threshold: 0, policyHash, rtmHash, membershipEpoch: 1 });
    try {
      return store.accept(envelope, { mode, at }).map((t) => `${t.start}-${t.end}`);
    } catch (error) {
      return error.code;
    } finally {
      store.journal.close();
    }
  };
  return { T, statement, accept };
};

test('a landmark distribution stays acceptable after its earliest active landmark expires', async () => {
  const { T, statement, accept } = await landmarkWindow({ signedFor: 300 });
  assert.equal(statement.sequence, `2\n2 ${T + 1000}\n1 ${T + 10}\n0 0\n`);
  for (const mode of ['LIVE', 'HISTORICAL']) {
    // Controls: both landmarks are active.
    assert.deepEqual(accept(T, mode), ['0-1', '1-2']);
    assert.deepEqual(accept(T + 10, mode), ['0-1', '1-2']);
    // Landmark 1 expired after publication: its subtree is ignored, landmark 2 remains.
    assert.deepEqual(accept(T + 11, mode), ['1-2']);
    assert.deepEqual(accept(T + 299, mode), ['1-2']);
    assert.equal(accept(T + 300, mode), 'LANDMARK_POLICY');
  }
});

test('the publisher ends the signed window after the earliest active landmark expiry', async () => {
  const { T, statement, accept } = await landmarkWindow();
  assert.equal(statement.issuedAt, T);
  // Labs LW1: landmark 1 is active through T + 10, so the half-open window ends at T + 11.
  assert.equal(statement.expiresAt, T + 11);
  assert.deepEqual(accept(T + 9, 'HISTORICAL'), ['0-1', '1-2']);
  assert.deepEqual(accept(T + 10, 'HISTORICAL'), ['0-1', '1-2']);
  assert.equal(accept(T + 11, 'HISTORICAL'), 'LANDMARK_POLICY');
});

test('landmark publication emits num_active + 1 lines, including none active', async () => {
  const ca = control(), holder = classicalFixtureKey('ed25519');
  const tbs = (index) => createMTCTBS({ publicKey: holder.publicKey, subject: p.name('Synthetic holder'),
    notBefore: 0, notAfter: 60, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, { caID: '32473.1', logNumber: 1, index });
  const entries = [logEntryFromTBS(tbs(0)), logEntryFromTBS(tbs(1))];
  const publish = (sequence) => atClock(100, () => new LandmarkPublisher({ journal: journalOf(sequence),
    caID: '32473.1', logNumber: 1, caKey: ca.privateKey, certificate: ca.certificate, mirrors: [],
    policyHash: c.random(64), rtmHash: c.random(64), membershipEpoch: 1 }).publish(entries));
  const text = async (sequence) =>
    readControl(await publish(sequence), 'LandmarkDistribution', ca.certificate).sequence;
  const genesis = { number: 0, size: 0, expiry: 0 };
  assert.equal(await text([genesis, { number: 1, size: 1, expiry: 50 }, { number: 2, size: 2, expiry: 150 }]),
    '2\n2 150\n1 50\n');
  assert.equal(await text([genesis, { number: 1, size: 1, expiry: 50 }, { number: 2, size: 2, expiry: 70 }]),
    '2\n2 70\n');
  // An expiry equal to the publication time remains active and keeps its predecessor line.
  assert.equal(await text([genesis, { number: 1, size: 1, expiry: 50 }, { number: 2, size: 2, expiry: 100 }]),
    '2\n2 100\n1 50\n');
});

test('the publisher signs a bounded prefix and the LIVE reader advances after expiry', async () => {
  const ca = control(), holder = classicalFixtureKey('ed25519'), T = c.now();
  const caID = '32473.1', logNumber = 1;
  const tbsFor = (index) => createMTCTBS({ publicKey: holder.publicKey,
    subject: p.name('Synthetic holder'), notBefore: T - 1,
    notAfter: T + 1000 + index,
    profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, { caID, logNumber, index });
  const entries = Array.from({ length: 1025 }, (_, index) => logEntryFromTBS(tbsFor(index)));
  const sequence = [{ number: 0, size: 0, expiry: 0 },
    ...Array.from({ length: 1025 }, (_, index) => ({
      number: index + 1, size: index + 1, expiry: T + 1001 + index,
    }))];
  const policyHash = c.random(64), rtmHash = c.random(64);
  const publisher = new LandmarkPublisher({ journal: journalOf(sequence), caID,
    logNumber, caKey: ca.privateKey, certificate: ca.certificate, mirrors: [],
    policyHash, rtmHash, membershipEpoch: 1 });
  const journal = new Journal();
  const store = new LandmarkStore({ journal, certificate: ca.certificate, ...landmarkAuthority(ca.certificate), caID,
    logNumber, caPublicKey: ca.publicKey, members: [], threshold: 0,
    policyHash, rtmHash, membershipEpoch: 1 });
  const relativeAt = (index, time) => atClock(time, () => publisher.relative(tbsFor(index),
    { entries, index }));
  try {
    assert.throws(() => relativeAt(0, T), /LANDMARK_UNAVAILABLE/);
    const bounded = await atClock(T, () => publisher.publish(entries));
    const first = readControl(bounded, 'LandmarkDistribution', ca.certificate);
    assert.equal(first.sequence.split('\n', 1)[0], '1024');
    assert.equal(first.subtrees.length, 1024);
    assert.equal(store.accept(bounded, { mode: 'LIVE', at: T }).length, 1024);
    const earlier = journal.get('landmark-store', store.id);
    assert.equal(BigInt(earlier.value.number), 1024n);
    assert.deepEqual(p.parseCertificate(relativeAt(0, T)).tbs, tbsFor(0));
    assert.throws(() => relativeAt(1024, T), /LANDMARK_UNAVAILABLE/);
    const recoveredAt = T + 1002;
    const recovered = await atClock(recoveredAt, () => publisher.publish(entries));
    const second = readControl(recovered, 'LandmarkDistribution', ca.certificate);
    assert.equal(second.sequence.split('\n', 1)[0], '1025');
    assert.equal(second.subtrees.length, 1024);
    assert.equal(second.issuedAt, recoveredAt);
    // A later signed distribution cannot justify a relative certificate before its issuedAt.
    assert.throws(() => relativeAt(1024, T), /LANDMARK_UNAVAILABLE/);
    assert.throws(() => relativeAt(1024, recoveredAt - 1), /LANDMARK_UNAVAILABLE/);
    assert.equal(store.accept(recovered, { mode: 'LIVE', at: recoveredAt }).length, 1024);
    const later = journal.get('landmark-store', store.id);
    assert.equal(BigInt(later.value.number), 1025n);
    assert.equal(later.revision, earlier.revision + 1);
    assert.deepEqual(p.parseCertificate(relativeAt(1024, recoveredAt)).tbs, tbsFor(1024));
    assert.throws(() => relativeAt(0, recoveredAt), /LANDMARK_UNAVAILABLE/);
  } finally {
    journal.close();
  }
});

test('a landmark-relative certificate requires its own covering landmark to be active', () => {
  const sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 1, expiry: 99 },
    { number: 2, size: 2, expiry: 300 }];
  const publisher = new LandmarkPublisher({ journal: journalOf(sequence), caID: '32473.1', logNumber: 1,
    mirrors: [], membershipEpoch: 1 });
  assert.throws(() => atClock(100, () => publisher.relative(Buffer.alloc(4),
    { entries: [Buffer.alloc(4), Buffer.alloc(4)], index: 0 })), /LANDMARK_UNAVAILABLE/);
});

test('the CA signs only subtrees whose entries it recognizes', () => {
  const ca = classicalFixtureKey('ed25519'), holder = classicalFixtureKey('ed25519'), at = c.now();
  const tbs = createMTCTBS({ publicKey: holder.publicKey, subject: p.name('Synthetic holder'),
    notBefore: at - 60, notAfter: at + 60, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' },
  { caID: '32473.1', logNumber: 1, index: 0 });
  const known = logEntryFromTBS(tbs), nullEntry = Buffer.from('00000000', 'hex');
  const typed = (type) => {
    const entry = Buffer.from(known);
    entry.writeUInt16BE(type, 2);
    return entry;
  };
  const withExtension = Buffer.concat([Buffer.from('00040007', 'hex'), Buffer.from('0000', 'hex'), known.subarray(2)]);
  const issue = (second) => issueMTC(tbs, { entries: [known, second], index: 0, caID: '32473.1', logNumber: 1,
    cosigners: [{ id: '32473.1', privateKey: ca.privateKey }], start: 0, end: 2 });
  assert.ok(issue(known).length > 0);
  assert.ok(issue(nullEntry).length > 0);
  for (const second of [typed(2), Buffer.from('ffff', 'hex'), withExtension, Buffer.from('000000000001', 'hex')])
    assert.throws(() => issue(second), /MTC_ENTRY_UNRECOGNIZED/);
  assert.equal(requireRecognizedLogEntry(known), known);
});
