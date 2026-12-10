import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, generateKeyPairSync } from 'node:crypto';
import * as c from './core.mjs';
import { checkpointBody, noteSignature, verifyNote, verifyPublishedCheckpoint, parseCheckpoint }
  from './transparency.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// MTC08 W1: draft-08 sections 5.3.1-5.3.2. A zero timestamp makes no statement about the
// signer's view, so it is never counted as a checkpoint cosignature (tlog component 377fd987).
test('W1: a subtree-scheme checkpoint cosignature with timestamp zero is not counted', () => {
  const at = c.now(),
    log = { name: 'log.example/w1', scheme: 'ed25519-log', ...classicalFixtureKey('ed25519') },
    body = checkpointBody('log.example/w1', 4, Buffer.alloc(32, 9));
  for (const scheme of ['CERTCONCORD-MLDSA87-SUBTREE-v1', 'mldsa44-cosign']) {
    const witness = { name: 'witness.example/w1', scheme,
      ...generateKeyPairSync(scheme === 'mldsa44-cosign' ? 'ml-dsa-44' : 'ml-dsa-87') },
      note = (timestamp) => body + '\n' + noteSignature(body, log) + noteSignature(body, witness, { timestamp });
    assert.throws(() => verifyNote(note(0), witness, { knowledgeTime: at }), { code: 'CHECKPOINT_TIMESTAMP_ZERO' });
    assert.equal(verifyNote(note(at - 5), witness, { knowledgeTime: at }).origin, 'log.example/w1');
  }
});

// Labs V1 item 3 and C2SP tlog-checkpoint: extension lines are opaque and OPTIONAL, with no
// verifier rule, so a checkpoint that carries one is UNSUPPORTED, never INVALID.
test('V1: a validly signed checkpoint with one extension line is UNSUPPORTED', () => {
  const vector = JSON.parse(
    readFileSync(new URL('./vectors/checkpoint-extension-line.json', import.meta.url)),
  );
  assert.equal(c.sha256(Buffer.from(vector.note)).toString('hex'), vector.noteSHA256);
  const log = { name: vector.log.name, scheme: 'ed25519-log',
    publicKey: createPublicKey({ key: Buffer.from(vector.log.publicKeyHex, 'hex'), type: 'spki', format: 'der' }) };
  for (const action of [() => parseCheckpoint(vector.note), () => verifyPublishedCheckpoint(vector.note, log)])
    assert.throws(action, (error) => {
      assert.deepEqual({ ...verificationOutcome(error) }, vector.expected);
      return true;
    });
});

// The log signature covers the body, extension line included, so it is verified first: a
// forged checkpoint with an extension line is INVALID, not UNSUPPORTED.
test('V1: a forged checkpoint with one extension line is INVALID', () => {
  const vector = JSON.parse(
    readFileSync(new URL('./vectors/checkpoint-extension-line.json', import.meta.url)),
  );
  assert.equal(c.sha256(Buffer.from(vector.forged.note)).toString('hex'), vector.forged.noteSHA256);
  const log = { name: vector.log.name, scheme: 'ed25519-log',
    publicKey: createPublicKey({ key: Buffer.from(vector.log.publicKeyHex, 'hex'), type: 'spki', format: 'der' }) };
  assert.throws(() => verifyPublishedCheckpoint(vector.forged.note, log), (error) => {
    assert.deepEqual({ ...verificationOutcome(error) }, vector.forged.expected);
    return true;
  });
});
