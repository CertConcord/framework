// DCP section 12.1: the credential-log trust names each mirror member by operator ID and sets
// a threshold from 1 to the member count. Receipts are matched to members by operator ID.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { generate, D, now } from './core.mjs';
import { treeHash, inclusionProof } from './mtc.mjs';
import { checkpointBody, noteSignature } from './transparency.mjs';
import { verifyCredentialLog } from './credential-log.mjs';

const SCHEME = 'CERTCONCORD-MLDSA87-SUBTREE-v1';
const at = now();
const log = { ...generate('ml-dsa-87'), name: 'log.example/credential', scheme: 'mldsa87-log' };
const mirror = (i, operatorID = 'op-' + i) => ({
  ...generate('ml-dsa-87'),
  name: `mirror${i}.example/m`,
  scheme: SCHEME,
  operatorID,
});
const expectedEntry = { credential: Buffer.from('synthetic credential') };
const entries = [D('PersonalMdocLogEntry', expectedEntry), Buffer.from('b'), Buffer.from('c')];
const size = entries.length,
  root = treeHash(entries),
  body = checkpointBody(log.name, size, root);
const signed = (signer) => body + '\n' + noteSignature(body, signer, { timestamp: at });
const receipt = (member) => ({ operatorID: member.operatorID, note: signed(member) });
const proof = (receipts) => ({
  schemaVersion: 1,
  adapterID: 'certconcord-mdoc-issuance-log-v1',
  entry: entries[0],
  index: 0,
  size,
  root,
  path: inclusionProof(entries, 0),
  checkpoint: signed(log),
  receipts,
});
const verify = (receipts, members, threshold) =>
  verifyCredentialLog(proof(receipts), expectedEntry, {
    log,
    members,
    threshold,
    knowledgeTime: at,
  });

test('the credential-log threshold is an integer', () => {
  const [m1, m2] = [mirror(1), mirror(2)];
  assert.equal(verify([receipt(m1), receipt(m2)], [m1, m2], 2).operatorCount, 2);
  for (const threshold of [1.5, 0.5, '1', 1n, NaN, Infinity])
    assert.throws(
      () => verify([receipt(m1), receipt(m2)], [m1, m2], threshold),
      {
        code: 'CREDENTIAL_LOG_ENTRY',
      },
      String(threshold),
    );
});

test('credential-log members have distinct operator IDs', () => {
  const a = mirror(1, 'op-dup'),
    b = mirror(2, 'op-dup'),
    c = mirror(3);
  assert.equal(verify([receipt(a), receipt(c)], [a, c], 2).operatorCount, 2);
  // List order would otherwise choose which key answers for the operator.
  for (const members of [
    [a, b],
    [b, a],
    [a, b, c],
    [c, c],
  ])
    for (const receipts of [[receipt(a)], [receipt(b)], [receipt(a), receipt(c)]])
      assert.throws(() => verify(receipts, members, 1), { code: 'CREDENTIAL_LOG_ENTRY' });
});

test('an ML-DSA-44 mirror counts toward the threshold with the option and not in the subset', () => {
  const large = mirror(1),
    small = {
      ...generateKeyPairSync('ml-dsa-44'),
      name: 'mirror2.example/m',
      scheme: 'mldsa44-cosign',
      operatorID: 'op-2',
    };
  const run = (threshold, trust = {}) =>
    verifyCredentialLog(proof([receipt(large), receipt(small)]), expectedEntry, {
      log,
      members: [large, small],
      threshold,
      knowledgeTime: at,
      countMlDsa44: true,
      ...trust,
    });
  assert.equal(run(2).operatorCount, 2);
  // It is not a classical algorithm, so a passed classical deadline does not remove it.
  assert.equal(run(2, { classicalDeadlines: { ed25519: 0 } }).operatorCount, 2);
  const subset = { postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1' };
  assert.equal(run(1, subset).operatorCount, 2);
  assert.throws(() => run(2, subset), {
    code: 'PQ_SUBSET_TRANSPARENCY_THRESHOLD',
    overall: 'UNSUPPORTED',
  });
});
