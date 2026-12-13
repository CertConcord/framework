import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { decodeCBOR } from './core.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import {
  nativeMdocV3Directory,
  runNativeMdocV3Documents,
  runNativeMdocV3Retained,
} from './native-mdoc-v3-vectors.mjs';

const manifestBytes = readFileSync(join(nativeMdocV3Directory, 'manifest.json'));
const manifest = JSON.parse(manifestBytes);

test('native mdoc v3 checks direct WebAuthn activation and trusted time separately', () => {
  const rows = runNativeMdocV3Documents();
  const byID = Object.fromEntries(rows.map(({ id, actual }) => [id, actual]));
  assert.equal(rows.length, 7);
  for (const id of ['original', 'activation-full', 'time-full']) {
    assert.equal(byID[id].overall, 'VALID');
    assert.equal(byID[id].activation.activation, 'EVIDENCE_VERIFIED');
    assert.equal(byID[id].activation.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
  }
  for (const id of ['activation-missing', 'time-missing', 'original-without-time']) {
    assert.equal(byID[id].overall, 'INDETERMINATE');
    assert.equal(byID[id].reason, 'ECP_MISSING_OBJECT');
  }
  const conflict = byID['old-retained-timestamp'];
  assert.equal(conflict.overall, 'INVALID');
  assert.equal(conflict.reason, 'TSA_REQUEST_BINDING');
  assert.equal(conflict.dimensions.authorization.overall, 'INDETERMINATE');
});

test('only the activation omission needs a newly bound timestamp', () => {
  function evidence(id) {
    const row = manifest.documents.find((entry) => entry.id === id);
    const bytes = Buffer.from(
      readFileSync(join(nativeMdocV3Directory, row.bytes), 'utf8'),
      'base64',
    );
    const { objects } = decodeCBOR(bytes);
    return {
      leaves: Object.fromEntries(objects.map((o) => [o.type, o.payload])),
      imprint: documentTimestampImprint('MDOC', objects),
    };
  }
  const full = evidence('activation-full'),
    missing = evidence('activation-missing');
  assert(full.leaves.ActivationEvidence);
  assert.notDeepEqual(full.leaves.DocumentTimestamp, missing.leaves.DocumentTimestamp);
  assert.notDeepEqual(full.imprint, missing.imprint);
  delete full.leaves.ActivationEvidence;
  delete full.leaves.DocumentTimestamp;
  delete missing.leaves.DocumentTimestamp;
  assert.deepEqual(full.leaves, missing.leaves);

  const timed = evidence('time-full'),
    untimed = evidence('time-missing');
  assert(timed.leaves.DocumentTimestamp && untimed.leaves.ActivationEvidence);
  delete timed.leaves.DocumentTimestamp;
  assert.deepEqual(timed.leaves, untimed.leaves);
  assert.deepEqual(timed.imprint, untimed.imprint);
  const original = evidence('original'),
    old = evidence('old-retained-timestamp');
  delete original.leaves.ActivationEvidence;
  assert.deepEqual(original.leaves, old.leaves);
  assert.notDeepEqual(original.imprint, old.imprint);
});

test('source-only mdoc v3 retained decisions keep status, authorization and ERS renewal separate', () => {
  const rows = runNativeMdocV3Retained();
  assert.equal(rows.length, 10);
  const byID = Object.fromEntries(rows.map(({ id, actual }) => [id, actual]));
  assert.equal(byID.full.overall, 'VALID');
  assert.equal(byID.incident.historicalAuthorization.overall, 'VALID');
  assert.equal(byID.incident.currentAdmissibility.reason, 'AUTHORITY_REVOKED');
  assert.equal(byID.incident.preservation.overall, 'VALID');
  for (const id of ['staleTsa', 'staleTsaIncident']) {
    assert.equal(byID[id].currentAdmissibility.reason, 'TIMESTAMP_STATUS_STALE');
  }
  assert.equal(byID.incompleteHistory.preservation.reason, 'HISTORY_KNOWLEDGE_COVERAGE');
  assert.equal(byID.oneSecondBefore.overall, 'VALID');
  assert.equal(byID.atCutoff.preservation.reason, 'ERS_HASH_RENEWAL_LATE');
});

test('native mdoc v3 reader checks the pinned inventory and every listed file before verification', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'native-mdoc-v3-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(join(directory, 'files'));
  const index = join(directory, 'manifest.json');
  const replay = () =>
    runNativeMdocV3Documents({
      directory,
      createVerifier: () => assert.fail('unexpected verification'),
    });
  writeFileSync(index, JSON.stringify({ ...manifest, documents: [] }));
  assert.throws(replay, /inventory changed/);
  writeFileSync(index, manifestBytes);
  assert.throws(replay, { code: 'ENOENT' });
  const first = manifest.files[0];
  const bytes = readFileSync(join(nativeMdocV3Directory, first.path));
  bytes[0] ^= 1;
  writeFileSync(join(directory, first.path), bytes);
  assert.throws(
    replay,
    (error) =>
      error.code === 'ERR_ASSERTION' &&
      error.expected === first.sha256 &&
      error.message.split('\n', 1)[0] === first.path,
  );
});
