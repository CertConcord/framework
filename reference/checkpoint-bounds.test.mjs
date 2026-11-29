import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseCheckpoint, verifyNote, TlogWitness } from './transparency.mjs';
import { parseLandmarks } from './landmark.mjs';

// Selected ML-DSA cosignature component vectors: a generic envelope carries at most 64
// signature lines, counted before any base64 decoding.
const counts = JSON.parse(
  readFileSync(
    new URL(
      '../spec/external/tlog-cosignature-ml-dsa/vectors/checkpoint-signature-count.json',
      import.meta.url,
    ),
  ),
);
const stamp = Buffer.alloc(8);
stamp.writeBigUInt64BE(BigInt(counts.timestamp));
const countBody = Buffer.from(counts.bodyUtf8Hex, 'hex').toString('utf8');
const cosigners = counts.witnesses.map((w) => ({
  name: w.name,
  publicKey: createPublicKey({ key: Buffer.from(w.spkiHex, 'hex'), format: 'der', type: 'spki' }),
  line: `— ${w.name} ${Buffer.concat([Buffer.from(w.keyHintHex, 'hex'), stamp, Buffer.from(w.signatureHex, 'hex')]).toString('base64')}\n`,
}));
const filler = (n) =>
  Array.from(
    { length: n },
    (_, i) => `— ${counts.filler.namePrefix}${i} ${counts.filler.payloadBase64}\n`,
  ).join('');
const signedLines = cosigners.map((w) => w.line).join('');
const countNotes = {
  'envelope-16-mldsa87-cosignatures': countBody + signedLines,
  'envelope-64-signature-lines': countBody + signedLines + filler(48),
  'envelope-65-signature-lines': countBody + signedLines + filler(49),
  'envelope-10000-signature-lines': countBody + filler(10000),
};

for (const item of counts.cases)
  test(`checkpoint signature count replay: ${item.id}`, () => {
    const text = countNotes[item.id];
    assert.equal(Buffer.byteLength(text), item.noteBytes);
    assert.equal(createHash('sha256').update(text).digest('hex'), item.noteSha256);
    if (item.expected === 'VALID')
      assert.equal(parseCheckpoint(text).signatures.length, item.signatureLineCount);
    else assert.throws(() => parseCheckpoint(text), { code: item.expected });
  });

test('each of 16 ML-DSA-87 cosignatures verifies inside one checkpoint', () => {
  const text = countNotes['envelope-16-mldsa87-cosignatures'];
  for (const w of cosigners)
    assert.equal(
      verifyNote(
        text,
        { name: w.name, publicKey: w.publicKey, scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1' },
        { knowledgeTime: counts.timestamp },
      ).origin,
      counts.origin,
    );
});

// Unsigned 64-bit checkpoint and witness sizes have at most 20 decimal digits. Longer text
// is rejected before BigInt conversion, so a 1 MiB note cannot force a large conversion.
const root = Buffer.alloc(32).toString('base64');
const note = (size) => `example.com/log\n${size}\n${root}\n\n— w AAAAAAA=\n`;
const long = '1' + '0'.repeat(100000);

function conversions(action) {
  const original = globalThis.BigInt;
  let longest = 0;
  globalThis.BigInt = new Proxy(original, {
    apply(target, self, args) {
      if (typeof args[0] === 'string') longest = Math.max(longest, args[0].length);
      return Reflect.apply(target, self, args);
    },
  });
  let error;
  try {
    action();
  } catch (e) {
    error = e;
  } finally {
    globalThis.BigInt = original;
  }
  return { longest, code: error?.code };
}

test('checkpoint size keeps the unsigned 64-bit decimal boundary', () => {
  assert.equal(parseCheckpoint(note('18446744073709551615')).size, 0xffffffffffffffffn);
  assert.throws(() => parseCheckpoint(note('18446744073709551616')), { code: 'SUBTREE_RANGE' });
  assert.throws(() => parseCheckpoint(note('100000000000000000000')), { code: 'SUBTREE_RANGE' });
  assert.throws(() => parseCheckpoint(note('01')), { code: 'SUBTREE_RANGE' });
});

test('an overlong checkpoint size is rejected before decimal conversion', () => {
  const r = conversions(() => parseCheckpoint(note(long)));
  assert.equal(r.code, 'SUBTREE_RANGE');
  assert(r.longest <= 20, `converted ${r.longest} digits`);
});

test('an overlong witness old size is rejected before decimal conversion', () => {
  const witness = new TlogWitness({ journal: null, signer: null, logs: new Map() });
  const r = conversions(() => witness.addCheckpoint(`old ${long}\n\n${note(1)}`));
  assert.equal(r.code, 'NOTE_DECIMAL');
  assert(r.longest <= 20, `converted ${r.longest} digits`);
  const control = conversions(() => witness.addCheckpoint(`old 1\n\n${note(1)}`));
  assert.equal(control.code, 'WITNESS_UNKNOWN_LOG');
});

test('an overlong landmark number is rejected before decimal conversion', () => {
  const r = conversions(() => parseLandmarks(`2\n2 ${long}\n1 50\n`, { at: 100 }));
  assert.equal(r.code, 'LANDMARK_TEXT');
  assert(r.longest <= 20, `converted ${r.longest} digits`);
  assert.equal(parseLandmarks('2\n2 150\n1 50\n', { at: 100 }).length, 2);
});
