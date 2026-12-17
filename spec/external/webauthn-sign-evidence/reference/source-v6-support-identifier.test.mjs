import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {decodeSyntheticSignRequest, decodeSyntheticSignResponse, SupportIdentifierError,
  V6_EXTENSION_IDENTIFIER} from './source-v6-cbor-boundary.mjs';
import * as model from './source-v6-model.mjs';
import {chooseDraftSigningAlgorithm, decodeDraftSupportList} from './source-v6-model.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const supportVector = load('source-v6-sign-support-cbor.json');
const jws = load('optional-jws.json');
const hex = value => Buffer.from(value, 'hex');
const v7 = 'previewSign7';

// Existing signed bytes only: the 64-byte signature from the fixed JWS vector.
const signature = hex(jws.signatureHex);
assert.equal(signature.length, 64);

function cborInteger(value) {
  const major = value < 0 ? 0x20 : 0;
  const argument = value < 0 ? -1 - value : value;
  if (argument < 24) return Buffer.from([major | argument]);
  if (argument < 256) return Buffer.from([major | 24, argument]);
  return Buffer.from([major | 25, argument >> 8, argument & 0xff]);
}

function cborArray(items) {
  return Buffer.concat([Buffer.from([0x80 | items.length]),
    ...items.map(item => Array.isArray(item) ? cborArray(item) : cborInteger(item))]);
}

// Inner output map {6: sig, 8: support} in the signed location the v7 client reads.
const responseWithSupport = support => Buffer.concat([
  Buffer.from([0xa2, 0x06, 0x58, 0x40]), signature, Buffer.from([0x08]), cborArray(support)]);

// Labs YUBICO_V7_DIFF_20261217 inputs. W5 is the v7 [available, unavailable]
// value; W6a is a one-list value; W10 keeps an unsorted order.
const w5 = [[-7, -8, -35, -48], [-50]];
const w6a = [[-7, -8, -35, -48, -50]];
const w10 = [[-7, -48]];

test('the pinned v6 identifier is the v6 tag extension identifier', () => {
  assert.equal(V6_EXTENSION_IDENTIFIER, 'previewSign5');
});

test('v7 support values fail closed before the v6 support list is decoded', t => {
  const calls = t.mock.method(Array, 'isArray');
  for (const support of [w5, w6a, w10]) {
    const encoded = responseWithSupport(support);
    calls.mock.resetCalls();
    assert.throws(() => decodeSyntheticSignResponse(encoded, v7), error =>
      error instanceof SupportIdentifierError && error instanceof TypeError &&
      error.code === 'SUPPORT_REQUIRES_V6_IDENTIFIER');
    assert.equal(calls.mock.callCount(), 0, 'no support value was decoded');
  }
});

test('the same bytes under the v6 identifier keep the v6 result', () => {
  const w5List = decodeSyntheticSignResponse(responseWithSupport(w5), 'previewSign5')
    .supportList();
  assert.deepEqual(w5List, w5);
  const w5Support = decodeDraftSupportList(w5List);
  assert.deepEqual(w5Support.parentAlgorithms, [-7, -8, -35, -48]);
  assert.deepEqual(w5Support.childAlgorithms, [-50]);
  assert.deepEqual(w5Support.pairs, [[-48, -50], [-35, -50], [-8, -50], [-7, -50]]);
  assert.deepEqual(chooseDraftSigningAlgorithm(-7, [-50], w5Support), {chosenAlgorithm: -50});
  assert.deepEqual(chooseDraftSigningAlgorithm(-7, [-48], w5Support), {error: 2});
  const w6aList = decodeSyntheticSignResponse(responseWithSupport(w6a), 'previewSign5')
    .supportList();
  assert.deepEqual(chooseDraftSigningAlgorithm(-257, [-7], decodeDraftSupportList(w6aList)),
    {error: 3});
  assert.deepEqual(decodeSyntheticSignResponse(responseWithSupport(w10), 'previewSign5')
    .supportList(), w10);
});

test('an absent, unknown or non-string identifier fails closed when support is present', () => {
  const encoded = responseWithSupport(w5);
  for (const identifier of [undefined, null, '', 'previewSign', 'previewSign6', 'PreviewSign5',
    'previewSign5 ', ['previewSign5'], {toString: () => 'previewSign5'}]) {
    assert.throws(() => decodeSyntheticSignResponse(encoded, identifier),
      SupportIdentifierError, String(identifier));
  }
  assert.throws(() => decodeSyntheticSignResponse(encoded), SupportIdentifierError);
});

test('signature and key-handle decoding without support stay unchanged', () => {
  const omitted = hex(supportVector.omittedSupportResponseMapHex);
  for (const identifier of [undefined, 'previewSign5', v7, 'unknown']) {
    const response = decodeSyntheticSignResponse(omitted, identifier);
    assert.equal(response.supportList(), null);
    assert.equal(response.signatureBytes().toString('hex'), jws.signatureHex);
  }
  const request = decodeSyntheticSignRequest(hex(supportVector.signSupportRequestMapHex));
  assert.equal(request.keyHandleBytes().toString('hex'), 'a1b2c3d4');
  assert.equal(request.supportRequested, true);
});

test('the support model itself stays identifier-agnostic', () => {
  assert.equal(Object.keys(model).some(name => /identifier/i.test(name)), false);
});
