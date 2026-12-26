import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { Journal } from './state.mjs';
import { CredentialLog } from './credential-log.mjs';
import {
  MLDSA87_LOG_SIGNATURE_TYPE,
  checkpointBody,
  noteKeyID,
  noteSignature,
  verifyNote,
  verifyPublishedCheckpoint,
} from './transparency.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// The webauthn component's log-ml-dsa-87-checkpoint vector derives its synthetic log key from a
// published seed label, so the private key is public. The same key here must give the same
// signature type and C2SP key ID.
const origin = 'example.invalid/certconcord-synthetic-ml-dsa-log',
  privateKey = createPrivateKey({
    key: Buffer.concat([
      Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
      createHash('sha256').update('CertConcord ML-DSA-87 synthetic log checkpoint v1').digest(),
    ]),
    format: 'der',
    type: 'pkcs8',
  }),
  log = { privateKey, publicKey: createPublicKey(privateKey), name: origin, scheme: 'mldsa87-log' },
  at = 1796000000,
  body = checkpointBody(origin, 5, c.H('SyntheticRoot', {}).subarray(0, 32)),
  signed = (timestamp) => body + '\n' + noteSignature(body, log, { timestamp: BigInt(timestamp) }),
  code = (fn) => {
    try {
      fn();
      return 'VALID';
    } catch (error) {
      return error.code;
    }
  };

test('ML-DSA-87 log signature type and key ID match the webauthn component vector', () => {
  assert.equal(
    MLDSA87_LOG_SIGNATURE_TYPE.toString('hex'),
    'ff63657274636f6e636f72642f746c6f672d6d6c2d6473612d38372f7631',
  );
  assert.equal(noteKeyID(origin, log.publicKey, 'mldsa87-log').toString('hex'), '7fcc87e1');
});

test('ML-DSA-87 log checkpoints sign a CosignedSubtree under the origin', () => {
  const note = signed(at - 1000),
    payload = Buffer.from(note.split('\n\n')[1].split(' ')[2], 'base64');
  assert.equal(payload.length, 4 + 8 + 4627);
  assert.equal(payload.readBigUInt64BE(4), BigInt(at - 1000));
  assert.equal(code(() => verifyNote(note, log, { knowledgeTime: at })), 'VALID');
  assert.equal(code(() => verifyPublishedCheckpoint(note, log)), 'VALID');
  // The key name must be the origin, both to sign and to verify.
  const renamed = { ...log, name: 'example.invalid/other-log' };
  assert.equal(code(() => noteSignature(body, renamed)), 'NOTE_LOG_KEY_NAME');
  assert.equal(code(() => verifyNote(note, renamed, { knowledgeTime: at })), 'NOTE_UNTRUSTED_SIGNATURE');
  // A zero timestamp is not counted, and one beyond the 30-second skew does not verify.
  assert.equal(code(() => verifyNote(signed(0), log, { knowledgeTime: at })), 'CHECKPOINT_TIMESTAMP_ZERO');
  assert.equal(code(() => verifyNote(signed(at + 30), log, { knowledgeTime: at })), 'VALID');
  assert.equal(code(() => verifyNote(signed(at + 31), log, { knowledgeTime: at })), 'NOTE_UNTRUSTED_SIGNATURE');
  // The signature does not cover extension lines, so a checkpoint carrying one has none.
  const extended = body + 'extension\n' + '\n' + note.split('\n\n')[1];
  assert.equal(code(() => verifyPublishedCheckpoint(extended, log)), 'NOTE_UNTRUSTED_SIGNATURE');
});

// The recorded notes of the webauthn component, each at both entries: [verifyNote, verifyPublishedCheckpoint].
test('recorded ML-DSA-87 checkpoint notes at verifyNote and verifyPublishedCheckpoint', () => {
  const read = (name) => JSON.parse(readFileSync(new URL(
      '../spec/external/webauthn-sign-evidence/vectors/' + name, import.meta.url))),
    merged = read('log-ml-dsa-87-checkpoint.json'),
    recorded = read('log-ml-dsa-87-checkpoint-rejections.json'),
    text = (value) => Buffer.from(value, 'base64').toString('utf8'),
    notes = {
      ...Object.fromEntries(Object.entries(merged)
        .filter(([name]) => name.endsWith('CheckpointBase64'))
        .map(([name, value]) => [name.slice(0, -'CheckpointBase64'.length), text(value)])),
      ...Object.fromEntries(
        Object.entries(recorded.notes).map(([name, value]) => [name, text(value.noteBase64)])),
    },
    accepted = ['VALID', 'VALID'],
    untrusted = ['NOTE_UNTRUSTED_SIGNATURE', 'NOTE_UNTRUSTED_SIGNATURE'],
    otherLine = ['NOTE_UNTRUSTED_SIGNATURE', 'CHECKPOINT_LOG_SIGNATURE_REQUIRED'],
    zero = ['CHECKPOINT_TIMESTAMP_ZERO', 'CHECKPOINT_TIMESTAMP_ZERO'],
    // The system clock decides at verifyPublishedCheckpoint; a time from the caller has no effect.
    both = (note, time, claimed) => {
      const clock = mock.method(Date, 'now', () => time * 1000);
      try {
        return [
          code(() => verifyNote(note, log, { knowledgeTime: time })),
          code(() => verifyPublishedCheckpoint(note, log, { knowledgeTime: claimed })),
        ];
      } finally {
        clock.mock.restore();
      }
    };
  assert.equal(merged.at, at);
  assert.deepEqual(
    Object.fromEntries(Object.entries(notes).map(([name, note]) => [name, both(note, at)])),
    {
      previous: accepted,
      current: accepted,
      edgeFuture: accepted,
      future: untrusted,
      zeroTimestamp: zero,
      ed25519Only: otherLine,
      witnessHint: otherLine,
      keyIdOverSpki: otherLine,
      contextOneByte: untrusted,
      mlDsa44Signature: untrusted,
      signsNoteText: untrusted,
      otherCosignerName: untrusted,
      otherLogOrigin: untrusted,
      startOne: untrusted,
      otherSigningKey: untrusted,
      timestampHighBit: untrusted,
      repeatedLogLine: ['CHECKPOINT_DUPLICATE_SIGNATURE', 'CHECKPOINT_DUPLICATE_SIGNATURE'],
      logAndWitnessLines: accepted,
      currentTimeOne: accepted,
      previousTimeOne: accepted,
      previousTimeTwo: accepted,
      previousTimeZero: zero,
      previousFuture: untrusted,
      previousSameTime: accepted,
      previousOneSecondLater: accepted,
    },
  );
  assert.deepEqual(both(notes.edgeFuture, at - 1, at), untrusted);
});

test('the credential log refuses to sign new checkpoints with an Ed25519 key', (t) => {
  const journal = new Journal();
  t.after(() => journal.close());
  const legacy = { ...classicalFixtureKey('ed25519'), name: 'synthetic/legacy-log', scheme: 'ed25519-log' };
  assert.throws(() => new CredentialLog({ journal, log: legacy, mirrors: [] }), {
    code: 'CREDENTIAL_LOG_CLASSICAL_SIGNING',
    overall: 'UNSUPPORTED',
  });
  assert.throws(
    () => new CredentialLog({ journal, log: { ...log, scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1' }, mirrors: [] }),
    { code: 'CREDENTIAL_LOG_KEY' },
  );
  // A checkpoint the Ed25519 key signed earlier still verifies.
  const old = checkpointBody(legacy.name, 1, Buffer.alloc(32));
  assert.equal(code(() => verifyNote(old + '\n' + noteSignature(old, legacy), legacy, { knowledgeTime: at })), 'VALID');
});
