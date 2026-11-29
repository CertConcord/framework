import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { readControl } from './state.mjs';
import { LandmarkPublisher, parseLandmarks } from './landmark.mjs';
import { createMTCTBS, issueMTC, logEntryFromTBS, requireRecognizedLogEntry } from './mtc.mjs';

// MTC draft-ietf-plants-merkle-tree-certs-08 sections 5.4 and 6.4.3.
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
  // A second expired line exceeds num_active + 1 lines.
  assert.throws(() => parseLandmarks('2\n2 70\n1 50\n', { at: 100 }), /LANDMARK_COUNT/);
  assert.equal(parseLandmarks('2\n2 70\n', { at: 100 }).length, 1);
});

test('landmark publication emits num_active + 1 lines, including none active', async () => {
  const ca = control(), holder = c.generate('ed25519');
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

test('a landmark-relative certificate requires its own covering landmark to be active', () => {
  const sequence = [{ number: 0, size: 0, expiry: 0 }, { number: 1, size: 1, expiry: 99 },
    { number: 2, size: 2, expiry: 300 }];
  const publisher = new LandmarkPublisher({ journal: journalOf(sequence), caID: '32473.1', logNumber: 1,
    mirrors: [], membershipEpoch: 1 });
  assert.throws(() => atClock(100, () => publisher.relative(Buffer.alloc(4),
    { entries: [Buffer.alloc(4), Buffer.alloc(4)], index: 0 })), /LANDMARK_UNAVAILABLE/);
});

test('the CA signs only subtrees whose entries it recognizes', () => {
  const ca = c.generate('ed25519'), holder = c.generate('ed25519'), at = c.now();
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
