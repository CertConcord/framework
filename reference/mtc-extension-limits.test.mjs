import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as m from './mtc.mjs';
import { verificationOutcome } from './verification-result.mjs';

const extension = (type, length) => {
  const value = Buffer.alloc(4 + length);
  value.writeUInt16BE(type, 0);
  value.writeUInt16BE(length, 2);
  return value;
};
const tbs = m.createMTCTBS(
  { publicKey: c.generate('ml-dsa-65').publicKey, subject: p.name('Extension limits') },
  { caID: '32473.1', logNumber: 1, index: 0 },
);
const invalid = (code) => (error) =>
  error.code === code && verificationOutcome(error).overall === 'INVALID';

test('a log entry refuses an extension list that ends inside a header', () => {
  const complete = extension(1, 2);
  assert.deepEqual(m.logEntryFromTBS(tbs, complete).subarray(2, 8), complete);
  for (const length of [1, 2, 3])
    assert.throws(
      () => m.logEntryFromTBS(tbs, extension(2, 0).subarray(0, length)),
      invalid('MTC_EXTENSION'),
    );
});

test('a log entry refuses data after the last extension', () => {
  const complete = extension(1, 2);
  for (const length of [1, 2, 3])
    assert.throws(
      () => m.logEntryFromTBS(tbs, Buffer.concat([complete, Buffer.alloc(length)])),
      invalid('MTC_EXTENSION'),
    );
  // Four zero bytes are a complete header of type 0, which cannot follow type 1.
  assert.throws(
    () => m.logEntryFromTBS(tbs, Buffer.concat([complete, Buffer.alloc(4)])),
    invalid('MTC_EXTENSION_ORDER'),
  );
});

test('a log entry has at most 65535 octets, its extension list included', () => {
  const rest = m.logEntryFromTBS(tbs).length,
    sized = (total) => extension(1, total - rest - 4);
  assert.equal(m.logEntryFromTBS(tbs, sized(65535)).length, 65535);
  assert.throws(() => m.logEntryFromTBS(tbs, sized(65536)), invalid('MTC_ENTRY_SIZE'));
});

test('an extension list longer than its two-octet length is refused by both encoders', () => {
  const longest = extension(1, 65531),
    longer = Buffer.concat([extension(1, 65528), extension(2, 0)]),
    encode = (extensions) => m.encodeProof({ extensions, start: 0, end: 1, inclusion: [] });
  assert.equal(longest.length, 65535);
  assert.equal(longer.length, 65536);
  assert.deepEqual(m.decodeProof(encode(longest)).extensions, longest);
  assert.throws(() => encode(longer), invalid('TLS_UINT_RANGE'));
  assert.throws(() => m.logEntryFromTBS(tbs, longer), invalid('TLS_UINT_RANGE'));
});

test('a proof is refused when only its third extension is out of order', () => {
  const wire = (types) => {
    const list = Buffer.concat(types.map((type) => extension(type, 1))),
      length = Buffer.alloc(2);
    length.writeUInt16BE(list.length);
    return Buffer.concat([length, list, m.uint(0, 6), m.uint(1, 6), Buffer.alloc(5)]);
  };
  assert.equal(m.decodeProof(wire([2, 5, 6])).extensions.length, 15);
  // Type 3 is above the first type and below the second one.
  for (const types of [
    [2, 5, 3],
    [2, 5, 5],
    [2, 5, 1],
  ])
    assert.throws(() => m.decodeProof(wire(types)), invalid('MTC_EXTENSION_ORDER'));
});
