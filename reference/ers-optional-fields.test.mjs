import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { OID } from './pki.mjs';
import { verifyERS, verifyERSPreservation, renewERS } from './archive.mjs';
import { verificationOutcome } from './verification-result.mjs';

// RFC 4998 optional fields outside the selected preservation profile: a grammatically valid
// record that uses cryptoInfos, encryptionInfo or ArchiveTimeStamp attributes is UNSUPPORTED
// only after every token and hash chain verifies. Forged tokens and grammar violations stay INVALID.
const vectors = JSON.parse(readFileSync(new URL('./vectors/ers-optional-fields.json', import.meta.url)));
const bytes = (item) => {
  const value = Buffer.from(item.der, 'base64');
  assert.equal(value.length, item.bytes);
  assert.equal(c.sha256(value).toString('hex'), item.sha256);
  return value;
};
const t = vectors.timeline;
const data = bytes(vectors.data), certificate = bytes(vectors.certificate);
const issuerKey = c.publicFromDER(bytes(vectors.issuerSPKI));
const trust = { certificate, issuerKey, policy: vectors.policy };
const policy = {
  at: t.evaluation,
  dataValidUntil: t.dataValidUntil,
  hashValidUntil: { [OID.sha512]: t.notBefore + 10_000_000 },
  resolveTimestamp: () => ({ ...trust, validUntil: t.tsaValidUntil,
    status: () => ({ overall: 'VALID', reason: 'SYNTHETIC_STATUS' }) }),
};
const outcome = (action) => {
  try {
    const result = action();
    return { overall: 'VALID', result };
  } catch (error) {
    return verificationOutcome(error);
  }
};

for (const entry of vectors.cases)
  test(`ERS optional field ${entry.id}: ${entry.description}`, () => {
    const record = bytes(entry.record);
    const preservation = outcome(() => verifyERSPreservation(record, data, policy));
    const integrity = outcome(() => verifyERS(record, data, { ...trust, at: t.evaluation, maxFutureSkew: 0 }));
    for (const actual of [preservation, integrity]) {
      assert.equal(actual.overall, entry.expected.overall, JSON.stringify(actual));
      if (entry.expected.reason) assert.equal(actual.reason, entry.expected.reason);
    }
    if (entry.expected.overall === 'VALID') assert.equal(preservation.result.preservation, 'VALID');
  });

test('ERS renewal refuses a record whose optional fields it would not carry', async () => {
  for (const id of ['A2', 'A4', 'A5']) {
    const record = bytes(vectors.cases.find((entry) => entry.id === id).record);
    await assert.rejects(renewERS(record, data, { tsa: () => assert.fail('no renewal token') }),
      (error) => verificationOutcome(error).overall === 'UNSUPPORTED');
  }
});
