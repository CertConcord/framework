// DTI section 41: rotation commits the terminal checkpoint of the old log and the initial
// state of the new one, and a closed log allocates no further index.
import test from 'node:test';
import assert from 'node:assert/strict';
import { keyID } from './core.mjs';
import { verifyMTC } from './mtc.mjs';
import {
  mtcLogRotationFixture as fixture,
  rotationCAID as caID,
  rotationProfileID as profileID,
} from './mtc-log-rotation-fixtures.mjs';

test('a second log number opened without rotation cannot leave the first log allocating', async () => {
  const f = fixture();
  try {
    const old = f.issuer(1);
    await old.issue(await f.request());
    // Open log 2 on the same journal the only way the issuer API offered before rotation.
    let opened;
    try {
      await f.issuer(2).issue(await f.request());
      opened = 'ISSUED';
    } catch (error) {
      opened = error.code;
    }
    let again;
    try {
      await old.issue(await f.request());
      again = 'ISSUED';
    } catch (error) {
      again = error.code;
    }
    // Once log 2 has allocated, log 1 allocates no further index.
    assert.ok(
      f.logSize(2) === 0 || f.logSize(1) === 1,
      `log 1 grew to ${f.logSize(1)} after log 2 allocated`,
    );
    // Log 2 is opened only by rotation; log 1 stays the active log.
    assert.equal(opened, 'MTC_LOG_ROTATION');
    assert.equal(f.logSize(2), 0);
    assert.equal(again, 'ISSUED');
    assert.equal(f.logSize(1), 2);
  } finally {
    f.close();
  }
});
test('a rotated log allocates no further index, through the old instance or a new one', async () => {
  const f = fixture();
  try {
    const old = f.issuer(1);
    await old.issue(await f.request());
    const terminal = old.rotate({ logNumber: 2 });
    assert.equal(terminal.logNumber, 1);
    assert.equal(terminal.size, 1);
    assert.equal(terminal.successorLogNumber, 2);
    assert.deepEqual(terminal.root, old.log.root(1));
    await assert.rejects(old.issue(await f.request()), { code: 'MTC_LOG_CLOSED' });
    await assert.rejects(f.issuer(1).issue(await f.request()), { code: 'MTC_LOG_CLOSED' });
    assert.equal(f.logSize(1), 1);
    assert.throws(() => old.rotate({ logNumber: 3 }), { code: 'MTC_LOG_CLOSED' });
  } finally {
    f.close();
  }
});

test('the successor log allocates from index 0 under the committed scope and policy', async () => {
  const f = fixture();
  try {
    f.issuer(1).rotate({ logNumber: 2 });
    const next = f.issuer(2);
    const certificate = await next.issue(await f.request());
    const proof = verifyMTC(certificate, { ...f.trust, profileID, revokedRanges: [] });
    assert.equal(proof.mode, 'STANDALONE');
    assert.equal(f.logSize(2), 1);
    // A log the rotation did not open, another issuance scope or another membership epoch cannot allocate.
    await assert.rejects(f.issuer(3).issue(await f.request()), { code: 'MTC_LOG_ROTATION' });
    // Another issuing key under the same CA ID is another issuance scope.
    const otherScope = { ...f.scope, issuerKeyID: keyID(f.otherCA.publicKey) };
    await assert.rejects(
      f
        .issuer(2, { issuanceScope: otherScope, privateKey: f.otherCA.privateKey })
        .issue(await f.request(otherScope)),
      { code: 'ISSUANCE_SCOPE' },
    );
    await assert.rejects(f.issuer(2, { membershipEpoch: 2 }).issue(await f.request()), {
      code: 'MTC_LOG_ROTATION',
    });
    assert.equal(f.logSize(2), 1);
    assert.equal(f.logSize(3), 0);
  } finally {
    f.close();
  }
});

test('a request appended before rotation is still certified in the closed log', async () => {
  const f = fixture();
  try {
    const offline = f.mirrors.map(() => ({
      cosign: async () => {
        throw new Error('offline');
      },
    }));
    const old = f.issuer(1, { mirrors: offline });
    const pending = await f.request();
    await assert.rejects(old.issue(pending), { code: 'MTC_QUORUM' });
    old.rotate({ logNumber: 2 });
    const certificate = await f.issuer(1).issue(pending);
    assert.equal(
      verifyMTC(certificate, { ...f.trust, profileID, revokedRanges: [] }).mode,
      'STANDALONE',
    );
    assert.equal(f.logSize(1), 1);
  } finally {
    f.close();
  }
});

test('rotation refuses a log number that does not advance', () => {
  const f = fixture();
  try {
    const issuer = f.issuer(2);
    assert.throws(() => issuer.rotate({ logNumber: 2 }), { code: 'MTC_LOG_ROTATION' });
    assert.throws(() => issuer.rotate({ logNumber: 1 }), { code: 'MTC_LOG_ROTATION' });
    assert.ok(!f.shared.get('mtc-log-terminal', caID + '.0.2'));
  } finally {
    f.close();
  }
});
