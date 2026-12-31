import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as m from './mtc.mjs';
import * as tlog from './transparency.mjs';
import { Journal } from './state.mjs';
import { verifyCredentialLog } from './credential-log.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

test('MTC proof parser enforces the reference 2 MiB resource bound', () => {
  const vector = (value, width) => {
      const length = Buffer.alloc(width);
      length.writeUIntBE(value.length, 0, width);
      return Buffer.concat([length, value]);
    },
    proof = (lastLength) => {
      const entries = Array.from({ length: 32 }, (_, index) =>
        Buffer.concat([
          vector(Buffer.from([0x81, 0xfd, 0x59, index + 1]), 1),
          vector(Buffer.alloc(index < 31 ? 65535 : lastLength, 0xaa), 2),
        ]),
      );
      return Buffer.concat([
        Buffer.alloc(2),
        Buffer.alloc(6),
        Buffer.from([0, 0, 0, 0, 0, 1]),
        Buffer.alloc(2),
        vector(Buffer.concat(entries), 3),
      ]);
    },
    digest = (bytes) => createHash('sha256').update(bytes).digest('hex'),
    atCap = proof(65324),
    aboveCap = proof(65325),
    duplicate = Buffer.from(
      '000000000000000000000000000100000000100481fd59010001aa0481fd59010001bb',
      'hex',
    );
  assert.equal(atCap.length, 2 * 1024 * 1024);
  assert.equal(digest(atCap), '6f125b87a7547b8d81206028d636a3f8842f5d81935fb124c3a90d2b8b805a04');
  assert.equal(aboveCap.length, atCap.length + 1);
  assert.equal(
    digest(aboveCap),
    'bc4a4ea40582ada9b5ca1e50d194fda769e6357af9507f047e1477400b8a12c6',
  );
  assert.equal(
    digest(duplicate),
    '95416f63bbe5498aec4b587b4203dfa86db71516ab05d6a714bfdc792c4488a1',
  );
  assert.equal(m.decodeProof(atCap).signatures.length, 32);
  // DTI section 20: beyond the published 2 MiB MTCProof limit is UNSUPPORTED, not INVALID.
  assert.throws(() => m.decodeProof(aboveCap), { code: 'MTC_PROOF_SIZE_LIMIT', overall: 'UNSUPPORTED' });
  assert.throws(() => m.decodeProof(duplicate), { code: 'MTC_COSIGNER_ORDER' });
});

test('fixed three-leaf consistency bytes do not authenticate an absolute tree size', () => {
  const entries = ['61', '62', '63'].map((hex) => Buffer.from(hex, 'hex')),
    node = Buffer.from('b137985ff484fb600db93107c77b0365c80d78f5b429ded0fd97361d077999eb', 'hex'),
    root = Buffer.from('36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1', 'hex'),
    proof = [
      Buffer.from('597fcb31282d34654c200d3418fca5705c648ebf326ec73d8ddef11841f876d8', 'hex'),
    ];
  assert.deepEqual(m.treeHash(entries.slice(0, 2)), node);
  assert.deepEqual(m.treeHash(entries), root);
  assert.deepEqual(m.consistencyProof(entries, 0, 2), proof);
  for (const size of [3, 4])
    assert.equal(m.verifyConsistency({ start: 0, end: 2, size, node, root, proof }), true);
  const signer = c.generate('ml-dsa-87'),
    message = (end) =>
      m.cosignedMessage({ cosignerID: '42', caID: '43', logNumber: 1, start: 0, end, root }),
    signature = c.sign(message(3), signer.privateKey);
  assert.equal(c.verify(message(3), signature, signer.publicKey), true);
  assert.equal(c.verify(message(4), signature, signer.publicKey), false);
});

for (const mode of ['STANDALONE', 'LANDMARK']) {
  test(`${mode} certificate verification rejects a substituted subtree end despite hash compatibility`, () => {
    const ca = { id: '32473.1', ...c.generate('ml-dsa-87') },
      mirror = { id: '32473.2', operatorID: 'range-mirror', ...c.generate('ml-dsa-87') },
      leaf = c.generate('ml-dsa-65'),
      tbs = m.createMTCTBS(
        { publicKey: leaf.publicKey, subject: p.name('Range contract') },
        { caID: ca.id, logNumber: 1, index: 0 },
      ),
      // A CA signs only recognized entries (draft-09 section 5.4); the null entry fills the tree.
      nullEntry = Buffer.alloc(4),
      entries = [m.logEntryFromTBS(tbs), nullEntry, nullEntry],
      certificate = m.issueMTC(tbs, {
        entries,
        index: 0,
        caID: ca.id,
        logNumber: 1,
        cosigners: [ca, mirror],
      }),
      proof = m.decodeProof(p.parseCertificate(certificate).signature),
      root = m.treeHash(entries),
      options = {
        caID: ca.id,
        caPublicKey: ca.publicKey,
        members: [mirror],
        threshold: 1,
        policyHash: c.random(64),
        rtmHash: c.random(64),
        membershipEpoch: 1,
        revokedRanges: [],
      };
    assert.equal(m.verifyMTC(certificate, options).mode, 'STANDALONE');
    assert.deepEqual(m.evaluateInclusion(m.leafHash(entries[0]), 0, 0, 4, proof.inclusion), root);
    if (mode === 'LANDMARK') {
      options.trustedSubtrees = [
        {
          ...options,
          logNumber: 1,
          start: 0,
          end: 3,
          root,
          mode: 'LIVE',
          validFrom: c.now() - 1,
          expiresAt: c.now() + 60,
        },
      ];
      proof.signatures = [];
    }
    const original = p.certificateFromTBS(tbs, p.OID.mtc, m.encodeProof(proof)),
      substituted = p.certificateFromTBS(tbs, p.OID.mtc, m.encodeProof({ ...proof, end: 4 }));
    assert.equal(m.verifyMTC(original, options).mode, mode);
    assert.throws(() => m.verifyMTC(substituted, options), {
      code: mode === 'LANDMARK' ? 'MTC_QUORUM' : 'MTC_COSIGNATURE',
    });
  });
}

test('a signed four-entry claim over three leaves cannot complete mirror custody or credential-log acceptance', (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const journal = new Journal(),
    log = { ...classicalFixtureKey('ed25519'), name: 'log.example/range', scheme: 'ed25519-log' },
    witnessKey = {
      ...classicalFixtureKey('ed25519'),
      name: 'witness.example/range',
      scheme: 'ed25519-cosign',
    },
    mirrorKey = {
      ...generateKeyPairSync('ml-dsa-44'),
      name: 'mirror.example/range',
      scheme: 'mldsa44-cosign',
      operatorID: 'range-mirror',
    },
    expectedEntry = { credential: Buffer.from('credential') },
    entries = [c.D('PersonalMdocLogEntry', expectedEntry), Buffer.from('b'), Buffer.from('c')],
    root = m.treeHash(entries),
    logs = new Map([[log.name, log]]),
    mirror = new tlog.TlogMirror({ journal, signer: mirrorKey, logs }),
    witness = new tlog.TlogWitness({ journal, signer: witnessKey, logs }),
    body = tlog.checkpointBody(log.name, 4, root),
    checkpoint = body + '\n' + tlog.noteSignature(body, log);
  try {
    assert.equal(tlog.verifyPublishedCheckpoint(checkpoint, log).size, 4n);
    assert.equal(witness.addCheckpoint(tlog.witnessRequest(0, [], checkpoint)).status, 200);
    assert.equal(mirror.addCheckpoint(tlog.witnessRequest(0, [], checkpoint)).status, 200);
    assert.equal(mirror.addEntries(tlog.mirrorUpload(log.name, entries, 0)).status, 409);
    assert.throws(() => mirror.checkpoint(log.name), { code: 'MIRROR_UNCOMMITTED' });
    const proof = {
        schemaVersion: 1,
        adapterID: 'certconcord-mdoc-issuance-log-v1',
        entry: entries[0],
        index: 0,
        size: 4,
        root,
        path: m.inclusionProof(entries, 0),
        checkpoint,
        receipts: [],
      },
      trust = { log, members: [mirrorKey], threshold: 1, countMlDsa44: true };
    assert.deepEqual(m.evaluateInclusion(m.leafHash(proof.entry), 0, 0, 4, proof.path), root);
    assert.throws(() => verifyCredentialLog(proof, expectedEntry, trust), {
      code: 'CREDENTIAL_LOG_QUORUM',
    });
    const actualBody = tlog.checkpointBody(log.name, 3, root),
      actualCheckpoint = actualBody + '\n' + tlog.noteSignature(actualBody, log),
      receipt = {
        operatorID: mirrorKey.operatorID,
        note: actualBody + '\n' + tlog.noteSignature(actualBody, mirrorKey),
      };
    assert.equal(
      verifyCredentialLog(
        { ...proof, size: 3, checkpoint: actualCheckpoint, receipts: [receipt] },
        expectedEntry,
        trust,
      ).status,
      'VALID',
    );
    assert.throws(
      () =>
        verifyCredentialLog(
          { ...proof, checkpoint: actualCheckpoint, receipts: [receipt] },
          expectedEntry,
          trust,
        ),
      { code: 'CREDENTIAL_LOG_INCLUSION' },
    );
    assert.throws(
      () => verifyCredentialLog({ ...proof, receipts: [receipt] }, expectedEntry, trust),
      { code: 'CREDENTIAL_LOG_MIRROR_PROOF' },
    );
  } finally {
    journal.close();
  }
});

test('MTC proof and log-entry encoders refuse unordered or duplicate extension types', () => {
  const vectors = [
      {
        id: 'ascending',
        hex: '00090002000000050001ff0000000000000000000000010000000000',
        sha256: 'cc801a409e77178fb331be89c183d28fd90cfa110c6b98e54393ef7c235957c6',
        expected: 'accepted',
      },
      {
        id: 'descending',
        hex: '000900050001ff000200000000000000000000000000010000000000',
        sha256: 'd7748f429d77232e3cf4bfe9bf3a971803baa7c83b38182538808d899c125439',
        expected: 'MTC_EXTENSION_ORDER',
      },
      {
        id: 'duplicate',
        hex: '000800020000000200000000000000000000000000010000000000',
        sha256: 'b9dd6c09c78ba9370b67129b9340b8dc997ac11a9e5e79034a9a5957884825ce',
        expected: 'MTC_EXTENSION_ORDER',
      },
    ],
    key = c.generate('ml-dsa-65'),
    tbs = m.createMTCTBS(
      { publicKey: key.publicKey, subject: p.name('Extension order') },
      { caID: '32473.1', logNumber: 1, index: 0 },
    );
  for (const { id, hex, sha256, expected } of vectors) {
    const wire = Buffer.from(hex, 'hex'),
      extensions = wire.subarray(2, 2 + wire.readUInt16BE(0));
    assert.equal(createHash('sha256').update(wire).digest('hex'), sha256, id);
    if (expected === 'accepted') {
      const decoded = m.decodeProof(wire);
      assert.deepEqual(
        m.encodeProof({
          extensions: decoded.extensions,
          start: decoded.start,
          end: decoded.end,
          inclusion: decoded.inclusion,
          signatures: decoded.signatures,
        }),
        wire,
      );
      const entry = m.logEntryFromTBS(tbs, extensions);
      assert.equal(entry.readUInt16BE(0), extensions.length);
      assert.deepEqual(entry.subarray(2, 2 + extensions.length), extensions);
    } else {
      assert.throws(() => m.decodeProof(wire), { code: expected }, id);
      assert.throws(
        () => m.encodeProof({ extensions, start: 0, end: 1, inclusion: [] }),
        {
          code: expected,
        },
        id,
      );
      assert.throws(() => m.logEntryFromTBS(tbs, extensions), { code: expected }, id);
    }
  }
  assert.throws(
    () => m.encodeProof({ extensions: Buffer.from([0, 2]), start: 0, end: 1, inclusion: [] }),
    { code: 'MTC_EXTENSION' },
  );
});
