import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generate } from './core.mjs';
import { consistencyProof, treeHash } from './mtc.mjs';
import * as tlog from './transparency.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { Journal } from './state.mjs';

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'certconcord mirror process '));
  t.after(() => {
    assert.equal(dirname(resolve(directory)), resolve(tmpdir()));
    assert(basename(directory).startsWith('certconcord mirror process '));
    rmSync(directory, { recursive: true, force: true });
  });
  const log = {
    ...classicalFixtureKey('ed25519'),
    name: 'log.example/process',
    scheme: 'ed25519-log',
  };
  const signer = {
    ...generate('ml-dsa-87'),
    name: 'mirror.example/process',
    scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
  };
  const input = {
    path: join(directory, 'mirror.sqlite'),
    log: {
      name: log.name,
      scheme: log.scheme,
      publicKey: log.publicKey.export({ type: 'spki', format: 'pem' }),
    },
    signer: {
      name: signer.name,
      scheme: signer.scheme,
      privateKey: signer.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    },
  };
  const run = (action, values = {}) => {
    const child = spawnSync(
      process.execPath,
      [fileURLToPath(new URL('./mirror-custody-process-child.mjs', import.meta.url))],
      {
        cwd: directory,
        input: JSON.stringify({ ...input, action, ...values }),
        encoding: 'utf8',
        windowsHide: true,
        timeout: 15000,
        maxBuffer: 2 * 1024 * 1024,
      },
    );
    assert.ifError(child.error);
    if (values.fault) {
      const { reached, keyUses } = JSON.parse(child.stdout.trim());
      assert.deepEqual(reached, values.fault);
      assert(
        child.status !== 0 || child.signal !== null,
        'fault process must terminate abnormally',
      );
      if (process.platform !== 'win32') assert.equal(child.signal, 'SIGKILL');
      return { keyUses };
    }
    assert.equal(child.status, 0, child.stderr);
    assert.equal(child.signal, null);
    return JSON.parse(child.stdout.trim());
  };
  const checkpoint = (entries) => tlog.signedCheckpoint({ origin: log.name, entries, signer: log });
  const admit = (entries, priorSize = 0, fault) =>
    run('admit', {
      request: tlog.witnessRequest(
        priorSize,
        priorSize ? consistencyProof(entries, 0, priorSize) : [],
        checkpoint(entries),
      ),
      fault,
    });
  const upload = (entries, start = 0, fault) =>
    run('upload', {
      upload: tlog.mirrorUpload(log.name, entries, start).toString('base64'),
      fault,
    });
  const verify = (snapshot, entries) => {
    assert.equal(snapshot.storedSize, entries.length);
    assert.deepEqual(
      snapshot.entries,
      entries.map((entry) => entry.toString('base64')),
    );
    assert.equal(snapshot.storedRoot, treeHash(entries).toString('hex'));
    const receipt = tlog.verifyNote(snapshot.published.value.note, signer);
    assert.equal(receipt.size, BigInt(entries.length));
    assert.deepEqual(receipt.root, treeHash(entries));
    tlog.verifyPublishedCheckpoint(snapshot.published.value.note, log);
  };
  return { log, signer, run, admit, upload, checkpoint, verify, path: input.path };
}

for (const priorSize of [0, 3]) {
  for (const fault of [
    { namespace: 'mirror-pending', when: 'after' },
    { namespace: 'mirror-checkpoint-history', when: 'before' },
    { namespace: 'mirror-checkpoint-history', when: 'after' },
  ]) {
    test(`mirror process death ${fault.when} ${fault.namespace} preserves prior size ${priorSize}`, (t) => {
      const f = fixture(t);
      const entries = Array.from({ length: 4 }, (_, i) => Buffer.from('entry ' + i));
      if (priorSize) {
        assert.equal(f.admit(entries.slice(0, priorSize)).result.status, 200);
        f.verify(f.upload(entries.slice(0, priorSize)).snapshot, entries.slice(0, priorSize));
      }
      const before = f.run('inspect').snapshot;
      f.admit(entries, priorSize, fault);
      assert.deepEqual(f.run('inspect').snapshot, before);
      assert.equal(f.admit(entries, priorSize).result.status, 200);
      assert.equal(f.upload(entries, priorSize).result.status, 200);
      f.verify(f.run('inspect').snapshot, entries);
    });
  }
}

test('mirror process death before the entry commit leaves no new entries and does not use the signing key', (t) => {
  const f = fixture(t);
  const entries = [Buffer.from('entry')];
  assert.equal(f.admit(entries).result.status, 200);
  const before = f.run('inspect').snapshot;
  assert.equal(
    f.upload(entries, 0, { namespace: 'merkle:tlog:' + f.log.name, when: 'after' }).keyUses,
    0,
  );
  assert.deepEqual(f.run('inspect').snapshot, before);
  assert.equal(f.upload(entries).result.status, 200);
  f.verify(f.run('inspect').snapshot, entries);
});

for (const when of ['before', 'after']) {
  test(`mirror process death ${when} receipt persistence retains new entries and the prior receipt`, (t) => {
    const f = fixture(t);
    const entries = Array.from({ length: 300 }, (_, i) => Buffer.from('entry ' + i));
    const prefix = entries.slice(0, 256);
    assert.equal(f.admit(prefix).result.status, 200);
    f.verify(f.upload(prefix).snapshot, prefix);
    assert.equal(f.admit(entries, 256).result.status, 200);
    const before = f.run('inspect').snapshot;
    const oldView = f.run('inspect', { readTiles: true }).result;
    assert(f.upload(entries, 256, { namespace: 'mirror-data', when }).keyUses > 0);
    const gap = f.run('inspect', { readTiles: true });
    assert.deepEqual(gap.result, oldView);
    assert.deepEqual(gap.result.refusals, ['TILE_RANGE', 'TILE_RANGE']);
    assert.deepEqual(gap.snapshot, {
      ...before,
      entries: entries.map((entry) => entry.toString('base64')),
      storedRoot: treeHash(entries).toString('hex'),
      storedSize: entries.length,
    });
    f.verify(before, prefix);
    assert.equal(f.upload(entries, 256).result.status, 200);
    f.verify(f.run('inspect').snapshot, entries);
  });
}

test('a reader between the two commits sees the old checkpoint and tiles', (t) => {
  const f = fixture(t);
  const prefix = Array.from({ length: 256 }, (_, i) => Buffer.from('entry ' + i));
  const entries = [...prefix, Buffer.from('next entry')];
  const previous = f.admit(prefix).result;
  assert.equal(previous.status, 200);
  assert.equal(f.upload(prefix).result.status, 200);
  assert.equal(f.admit(entries, prefix.length).result.status, 200);
  const writer = new Journal(f.path),
    reader = new Journal(f.path);
  t.after(() => {
    writer.close();
    reader.close();
  });
  const logs = new Map([[f.log.name, f.log]]);
  const view = new tlog.TlogMirror({ journal: reader, signer: f.signer, logs });
  const checkpoint = view.checkpoint(f.log.name),
    tile = view.hashTile(f.log.name, 0, 0);
  let reads = 0;
  const signer = {
    ...f.signer,
    get privateKey() {
      reads++;
      assert.equal(view.storedSize(f.log.name), entries.length);
      assert.equal(view.checkpoint(f.log.name), checkpoint);
      assert.deepEqual(view.hashTile(f.log.name, 0, 0), tile);
      assert.throws(() => view.hashTile(f.log.name, 0, 1, { width: 1 }), { code: 'TILE_RANGE' });
      assert.throws(() => view.entryBundle(f.log.name, 1, { width: 1 }), { code: 'TILE_RANGE' });
      return f.signer.privateKey;
    },
  };
  const mirror = new tlog.TlogMirror({ journal: writer, signer, logs });
  assert.equal(
    mirror.addEntries(tlog.mirrorUpload(f.log.name, entries, prefix.length)).status,
    200,
  );
  assert(reads > 0);
  assert.equal(tlog.parseCheckpoint(view.checkpoint(f.log.name)).size, BigInt(entries.length));
  assert.equal(view.hashTile(f.log.name, 0, 1, { width: 1 }).length, 32);
});

test('a mirror does not sign a checkpoint when a larger one was published after its entries', (t) => {
  const f = fixture(t);
  const entries = ['a', 'b', 'c'].map((value) => Buffer.from(value));
  assert.equal(f.admit(entries.slice(0, 2)).result.status, 200);
  const journal = new Journal(f.path);
  t.after(() => journal.close());
  const signer = {
    ...f.signer,
    get privateKey() {
      return assert.fail('signing key used');
    },
  };
  const mirror = new tlog.TlogMirror({ journal, signer, logs: new Map([[f.log.name, f.log]]) });
  const transaction = journal.transaction.bind(journal);
  let depth = 0,
    commits = 0;
  t.mock.method(journal, 'transaction', (run) => {
    if (depth === 0 && commits === 1) {
      assert.equal(f.admit(entries, 2).result.status, 200);
      assert.equal(f.upload(entries, 2).result.status, 200);
    }
    depth++;
    try {
      return transaction(run);
    } finally {
      if (--depth === 0) commits++;
    }
  });
  const result = mirror.addEntries(tlog.mirrorUpload(f.log.name, entries.slice(0, 2)));
  assert.equal(commits, 2);
  assert.deepEqual(result, { status: 409, type: 'text/x.tlog.mirror-info', body: '3\n3\n\n' });
  assert.equal(tlog.parseCheckpoint(mirror.checkpoint(f.log.name)).size, 3n);
});

test('a four-entry mirror header carrying only three leaves remains uncommitted after restart', (t) => {
  const f = fixture(t);
  const entries = [Buffer.from('one'), Buffer.from('two'), Buffer.from('three')];
  const body = tlog.checkpointBody(f.log.name, 4, treeHash(entries));
  const request = tlog.witnessRequest(0, [], body + '\n' + tlog.noteSignature(body, f.log));
  assert.equal(f.run('admit', { request }).result.status, 200);
  const before = f.run('inspect').snapshot;
  const upload = tlog.mirrorUpload(f.log.name, entries);
  upload.writeBigUInt64BE(4n, 1 + Buffer.byteLength(f.log.name) + 8);
  assert.deepEqual(f.run('upload', { upload: upload.toString('base64') }).result, {
    error: 'MIRROR_TRUNCATED',
  });
  assert.deepEqual(f.run('inspect').snapshot, before);
  assert.equal(before.storedSize, 0);
  assert.equal(before.published, null);
  const control = fixture(t);
  const complete = [...entries, Buffer.from('four')];
  assert.equal(control.admit(complete).result.status, 200);
  assert.equal(control.upload(complete).result.status, 200);
  control.verify(control.run('inspect').snapshot, complete);
});

test('a truncated second mirror bundle retains only its verified prefix across restart and resumes once valid', (t) => {
  const f = fixture(t);
  const entries = Array.from({ length: 300 }, (_, i) => Buffer.from('entry ' + i));
  assert.equal(f.admit(entries).result.status, 200);
  const complete = tlog.mirrorUpload(f.log.name, entries);
  const partial = f.run('upload', { upload: complete.subarray(0, -17).toString('base64') });
  assert.deepEqual(partial.result, {
    status: 202,
    type: 'text/x.tlog.mirror-info',
    body: '300\n256\n\n',
  });
  const retained = f.run('inspect').snapshot;
  assert.equal(retained.storedSize, 256);
  assert.deepEqual(
    retained.entries,
    entries.slice(0, 256).map((entry) => entry.toString('base64')),
  );
  assert.equal(retained.storedRoot, treeHash(entries.slice(0, 256)).toString('hex'));
  assert.equal(retained.published, null);
  const malformed = tlog.mirrorUpload(f.log.name, entries, 256);
  malformed[malformed.length - 1] ^= 1;
  assert.deepEqual(f.run('upload', { upload: malformed.toString('base64') }).result, {
    error: 'CONSISTENCY_HASH',
  });
  assert.deepEqual(f.run('inspect').snapshot, retained);
  assert.equal(f.upload(entries, 256).result.status, 200);
  f.verify(f.run('inspect').snapshot, entries);
});

test('an invalid empty checkpoint never acquires a durable mirror receipt across restart', (t) => {
  const f = fixture(t);
  const body = tlog.checkpointBody(f.log.name, 0, Buffer.alloc(32, 9));
  const request = tlog.witnessRequest(0, [], body + '\n' + tlog.noteSignature(body, f.log));
  const before = f.run('inspect').snapshot;
  assert.deepEqual(f.run('admit', { request }).result, { error: 'WITNESS_EMPTY_ROOT' });
  assert.deepEqual(f.run('inspect').snapshot, before);
  assert.deepEqual(f.upload([]).result, { error: 'MIRROR_NO_CHECKPOINT' });
  assert.deepEqual(f.run('inspect').snapshot, before);
  assert.equal(before.pending, null);
  assert.deepEqual(before.history, []);
  assert.equal(before.storedSize, 0);
  assert.equal(before.published, null);
  assert.equal(f.admit([]).result.status, 200);
  assert.equal(f.upload([]).result.status, 200);
  f.verify(f.run('inspect').snapshot, []);
});
