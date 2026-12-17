import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { consistencyProof, treeHash, verifyConsistency, createMTCTBS, issueMTC, logEntryFromTBS,
  verifyMTC } from './mtc.mjs';
import { TlogWitness, witnessRequest, signedCheckpoint } from './transparency.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

test('a consistency proof binds the old root when the old size is not a complete subtree', () => {
  const entries = Array.from({ length: 7 }, (_, i) => Buffer.from('entry ' + i));
  const proof = consistencyProof(entries, 0, 3);
  const check = (node) => verifyConsistency({ start: 0, end: 3, size: 7, node, root: treeHash(entries), proof });
  check(treeHash(entries.slice(0, 3)));
  assert.throws(() => check(c.random(32)), /CONSISTENCY_HASH/);
  // A witness that saw size 3 must not cosign size 7 over a rewritten prefix.
  const journal = new Journal();
  try {
    const log = { ...classicalFixtureKey('ed25519'), name: 'log.example/fork', scheme: 'ed25519-log' };
    const witness = { ...classicalFixtureKey('ed25519'), name: 'witness.example/fork', scheme: 'ed25519-cosign' };
    const w = new TlogWitness({ journal, signer: witness, logs: new Map([[log.name, log]]) });
    w.addCheckpoint(witnessRequest(0, [], signedCheckpoint({ origin: log.name, entries: entries.slice(0, 3), signer: log })));
    const forked = entries.map((e, i) => (i < 3 ? Buffer.from('rewritten ' + i) : e));
    assert.throws(() => w.addCheckpoint(witnessRequest(3, consistencyProof(forked, 0, 3),
      signedCheckpoint({ origin: log.name, entries: forked, signer: log }))));
  } finally {
    journal.close();
  }
});

test('the MTC cosigner threshold counts distinct operators, not distinct keys', () => {
  const profileID = 'CERTCONCORD-PERSON-SIGN-v1', caID = '32473.10';
  const ca = c.generate('ml-dsa-87'), key = c.generate('ml-dsa-87');
  const run = (sameOperator) => {
    const members = [0, 1].map((i) => ({ id: '32473.2' + i,
      operatorID: sameOperator ? 'one-operator' : 'operator-' + i, ...c.generate('ml-dsa-87') }));
    const tbs = createMTCTBS({ publicKey: key.publicKey, subject: p.name('Synthetic subject'), profileID },
      { caID, logNumber: 1, index: 0 });
    const cert = issueMTC(tbs, { entries: [logEntryFromTBS(tbs)], index: 0, caID, logNumber: 1,
      cosigners: [{ id: caID, ...ca }, ...members] });
    return () => verifyMTC(cert, { caID, caPublicKey: ca.publicKey, members, threshold: 2,
      policyHash: c.random(64), membershipEpoch: 1, revokedRanges: [], rtmHash: c.random(64), profileID });
  };
  assert.equal(run(false)().verifiedCosigners.length, 2);
  assert.throws(run(true), /MTC_QUORUM/);
});

test('an empty-tree consistency proof requires the empty root hash', () => {
  const empty = c.sha256(Buffer.alloc(0));
  const check = (size, root, start = 0) =>
    verifyConsistency({ start, end: start, size, node: empty, root, proof: [] });
  assert.equal(check(0, empty), true);
  assert.throws(() => check(0, c.random(32)), /EMPTY_CONSISTENCY/);
  assert.throws(() => check(0, Buffer.alloc(0)), /EMPTY_CONSISTENCY/);
  // An empty subtree of a non-empty tree does not compare the root.
  assert.equal(check(4, c.random(32), 2), true);
});

test('the first consistency proof element must be one hash long', () => {
  const entries = Array.from({ length: 7 }, (_, i) => Buffer.from('entry ' + i));
  const proof = consistencyProof(entries, 0, 3);
  const check = (first) =>
    verifyConsistency({ start: 0, end: 3, size: 7, node: treeHash(entries.slice(0, 3)),
      root: treeHash(entries), proof: [first, ...proof.slice(1)] });
  assert.equal(check(proof[0]), true);
  assert.throws(() => check(proof[0].subarray(0, 31)), /CONSISTENCY_LENGTH/);
  assert.throws(() => check(Buffer.concat([proof[0], Buffer.alloc(1)])), /CONSISTENCY_LENGTH/);
});
