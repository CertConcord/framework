import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as tlog from './transparency.mjs';
import { Journal } from './state.mjs';
import { consistencyProof } from './mtc.mjs';
import { classicalFixtureKey, fixtureKey } from './classical-fixtures.mjs';

const T = 1_796_000_000;
const entries = ['a', 'b', 'c', 'd'].map((value) => Buffer.from(value));

function setup(t, kind) {
  t.mock.timers.enable({ apis: ['Date'], now: T * 1000 });
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-cosignature-clock-'));
  const file = join(directory, 'state.sqlite');
  const log = {
    ...classicalFixtureKey('ed25519'),
    name: 'log.example/clock',
    scheme: 'ed25519-log',
  };
  const key = fixtureKey('ml-dsa-87');
  let uses = 0;
  const signer = {
    publicKey: key.publicKey,
    get privateKey() {
      uses++;
      return key.privateKey;
    },
    name: 'cosigner.example/clock',
    scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
  };
  const namespace = kind === 'witness' ? 'witness' : 'mirror-data';
  const f = {
    log,
    signer,
    namespace,
    journal: new Journal(file),
    at: (seconds) => t.mock.timers.setTime((T + seconds) * 1000),
    checkpoint: (size) =>
      tlog.signedCheckpoint({ origin: log.name, entries: entries.slice(0, size), signer: log }),
    admit(from, to) {
      f.service.addCheckpoint(
        tlog.witnessRequest(
          from,
          consistencyProof(entries.slice(0, to), 0, from),
          f.checkpoint(to),
        ),
      );
      f.pending = to;
    },
    // A witness signs on add-checkpoint; a mirror signs once the entries are complete.
    submit(from, to) {
      const request = tlog.witnessRequest(
        from,
        from === 0 ? [] : consistencyProof(entries.slice(0, to), 0, from),
        f.checkpoint(to),
      );
      if (kind === 'witness') return f.service.addCheckpoint(request);
      if (f.pending !== to) f.service.addCheckpoint(request);
      f.pending = to;
      return f.service.addEntries(tlog.mirrorUpload(log.name, entries.slice(0, to), from));
    },
    get row() {
      return f.journal.get(namespace, log.name);
    },
    rewrite(change) {
      const { value, revision } = f.row;
      f.journal.put(namespace, log.name, change({ ...value }), revision);
    },
    snapshot: () => f.journal.db.prepare('SELECT * FROM state ORDER BY namespace, id').all(),
    get uses() {
      return uses;
    },
    open(change = {}) {
      const Service = kind === 'witness' ? tlog.TlogWitness : tlog.TlogMirror;
      f.service = new Service({
        journal: f.journal,
        signer: change.signer ?? signer,
        logs: new Map([[log.name, log]]),
      });
    },
    reopen(change) {
      f.journal.close();
      f.journal = new Journal(file);
      f.open(change);
    },
  };
  f.open();
  t.after(() => {
    f.journal.close();
    rmSync(directory, { recursive: true, force: true });
  });
  return f;
}
const signedAt = (f, result) => {
  assert.equal(result.status, 200);
  const [line] = tlog.parseCheckpoint(
    tlog.checkpointBody(f.log.name, 0, Buffer.alloc(32)) + '\n' + result.body,
  ).signatures;
  return Number(line.signature.readBigUInt64BE(0)) - T;
};
// A clock refusal uses no key and leaves the published state unchanged.
function refused(f, run, code, retainedSize) {
  const state = () =>
    retainedSize === undefined
      ? f.snapshot()
      : f.snapshot().filter(({ namespace }) => namespace !== 'merkle:tlog:' + f.log.name);
  const before = state(),
    uses = f.uses;
  assert.throws(run, (error) => error.code === code);
  assert.deepEqual(state(), before);
  assert.equal(f.uses, uses);
  if (retainedSize !== undefined) {
    const store = f.service.store(f.log.name);
    assert.equal(store.head().size, retainedSize);
    assert.deepEqual(store.entries(0, retainedSize), entries.slice(0, retainedSize));
  }
}

for (const [kind, code] of [
  ['witness', 'WITNESS_CLOCK'],
  ['mirror', 'MIRROR_CLOCK'],
]) {
  test(`a ${kind} does not sign with a time before its last cosignature`, (t) => {
    const f = setup(t, kind);
    assert.equal(signedAt(f, f.submit(0, 1)), 0);
    // Registering the next checkpoint with a mirror signs nothing, so it precedes the check.
    if (kind === 'mirror') f.admit(1, 2);
    f.at(-1);
    refused(f, () => f.submit(1, 2), code, kind === 'mirror' ? 2 : undefined);
    f.reopen();
    refused(f, () => f.submit(1, 2), code);
    f.at(0);
    assert.equal(signedAt(f, f.submit(1, 2)), 0);
    f.at(5);
    assert.equal(signedAt(f, f.submit(2, 3)), 5);
    const to = kind === 'mirror' ? 4 : 3;
    if (kind === 'mirror') f.admit(3, to);
    f.at(4);
    refused(f, () => f.submit(3, to), code, kind === 'mirror' ? to : undefined);
    f.at(5);
    assert.equal(signedAt(f, f.submit(3, to)), 5);
  });

  test(`a ${kind} takes the time of an earlier stored row from its own signature line`, (t) => {
    const f = setup(t, kind);
    f.submit(0, 1);
    f.rewrite(({ cosignedAt, ...value }) => value);
    assert.equal(f.row.value.cosignedAt, undefined);
    const to = kind === 'mirror' ? 2 : 1;
    if (kind === 'mirror') f.admit(1, to);
    f.at(-1);
    refused(f, () => f.submit(1, to), code, kind === 'mirror' ? to : undefined);
    f.at(0);
    assert.equal(signedAt(f, f.submit(1, to)), 0);
    assert.equal(BigInt(f.row.value.cosignedAt), BigInt(T));
  });

  test(`a ${kind} does not rely on a kept time older than its signature line`, (t) => {
    const f = setup(t, kind);
    f.submit(0, 1);
    f.rewrite((value) => ({ ...value, cosignedAt: BigInt(T - 100) }));
    const to = kind === 'mirror' ? 2 : 1;
    if (kind === 'mirror') f.admit(1, to);
    f.at(-1);
    refused(f, () => f.submit(1, to), code, kind === 'mirror' ? to : undefined);
  });

  test(`a ${kind} keeps its last cosignature time across a key change under the same name`, (t) => {
    for (const legacy of kind === 'witness' ? [false, true] : [false]) {
      const f = setup(t, kind);
      f.at(0);
      f.submit(0, 1);
      if (legacy) f.rewrite(({ cosignedAt, ...value }) => value);
      f.reopen({
        signer: {
          ...fixtureKey('ml-dsa-87', 'second'),
          name: f.signer.name,
          scheme: f.signer.scheme,
        },
      });
      f.at(-1);
      refused(f, () => f.submit(1, 1), code);
      t.mock.timers.reset();
    }
  });
}

test('a mirror reuses an equal checkpoint without reading the clock or using the signing key', (t) => {
  const f = setup(t, 'mirror');
  const previous = f.submit(0, 1),
    row = f.row,
    uses = f.uses;
  const replay = tlog.mirrorUpload(f.log.name, entries.slice(0, 1), 1);
  const clock = t.mock.method(Date, 'now', () => assert.fail('clock read on replay'));
  try {
    assert.deepEqual(f.service.addEntries(replay), previous);
    assert.deepEqual(f.row, row);
    assert.equal(f.uses, uses);
  } finally {
    clock.mock.restore();
  }
  // A row of an earlier release gets the time of its line, which then holds for the next key.
  for (const earlier of [{}, { cosignedAt: BigInt(T - 100) }]) {
    f.rewrite(({ cosignedAt, ...value }) => ({ ...value, ...earlier }));
    assert.deepEqual(f.service.addEntries(replay), previous);
    assert.deepEqual(f.row.value, row.value);
  }
  const rotated = {
    ...fixtureKey('ml-dsa-87', 'second'),
    name: f.signer.name,
    scheme: f.signer.scheme,
  };
  f.reopen({ signer: rotated });
  f.at(-1);
  refused(f, () => f.submit(1, 1), 'MIRROR_CLOCK');
  f.at(1);
  const renewed = f.submit(1, 1);
  assert.equal(signedAt(f, renewed), 1);
  assert.equal(f.row.revision, row.revision + 5);
  assert.equal(tlog.verifyNote(f.checkpoint(1) + renewed.body, rotated).size, 1n);
});

test('a mirror does not return a stored line with the time zero', (t) => {
  const f = setup(t, 'mirror');
  f.submit(0, 1);
  const { body } = tlog.parseCheckpoint(f.checkpoint(1)),
    zero = tlog.noteSignature(body, f.signer, { timestamp: 0 });
  f.rewrite((value) => ({ ...value, note: f.checkpoint(1) + zero }));
  assert.equal(signedAt(f, f.submit(1, 1)), 0);
  assert.equal(tlog.verifyNote(f.service.checkpoint(f.log.name), f.signer).size, 1n);
});

test('a mirror publishes a checkpoint within the line and size limits', (t) => {
  const line = (name, bytes) => `— ${name} ${Buffer.concat(bytes).toString('base64')}\n`;
  const others = (count) =>
    Array.from({ length: count }, (_, i) =>
      line('other.example/' + i, [Buffer.from([0, 0, 0, i]), Buffer.alloc(8, 1)]),
    ).join('');
  const publish = (submitted, sizes = [1]) => {
    const f = setup(t, 'mirror');
    const [body, log] = f.checkpoint(1).split('\n\n');
    // The line of the log is the last one.
    const notes = [body + '\n\n' + submitted(f, body + '\n') + log, f.checkpoint(1)];
    for (const note of notes.slice(0, sizes.length)) {
      const old = f.pending ?? 0;
      assert.equal(f.service.addCheckpoint(tlog.witnessRequest(old, [], note)).status, 200);
      f.pending = 1;
    }
    f.at(1);
    assert.equal(signedAt(f, f.submit(0, 1)), 1);
    const published = f.service.checkpoint(f.log.name),
      { signatures } = tlog.verifyNote(published, f.signer);
    tlog.verifyPublishedCheckpoint(published, f.log);
    assert.equal(f.row.value.note, published);
    assert.deepEqual(f.service.store(f.log.name).entries(0, 1), entries.slice(0, 1));
    assert.equal(signatures.filter(({ name }) => name === f.signer.name).length, 1);
    return { f, note: notes[0], published, lines: signatures.length };
  };
  const next = ({ f }) => {
    assert.equal(signedAt(f, f.submit(1, 2)), 1);
    assert.equal(tlog.verifyNote(f.service.checkpoint(f.log.name), f.signer).size, 2n);
    t.mock.timers.reset();
  };
  let result = publish(() => others(62));
  assert.equal(result.lines, 64);
  next(result);
  // The mirror replaces a line under its own name and key, whatever that contains.
  for (const own of [
    (f, body) => tlog.noteSignature(body, f.signer, { timestamp: T }),
    (f) => {
      const keyID = tlog.noteKeyID(f.signer.name, f.signer.publicKey, f.signer.scheme);
      return line(f.signer.name, [keyID, Buffer.alloc(8, 0xff), Buffer.alloc(4627, 1)]);
    },
  ]) {
    result = publish((f, body) => others(62) + own(f, body));
    assert.equal(result.lines, 64);
    next(result);
  }
  // One of the lines has the name of the log and another key ID.
  result = publish(
    (f) => line(f.log.name, [Buffer.from([0, 0, 0, 99]), Buffer.alloc(64, 1)]) + others(62),
  );
  assert.equal(result.lines, 2);
  const { f, note, published } = result;
  // A stored row with every line and that of the mirror is read under the same rule.
  f.rewrite((value) => ({ ...value, note: note + published.split('\n').at(-2) + '\n' }));
  assert.equal(f.service.checkpoint(f.log.name), published);
  assert.equal(signedAt(f, f.submit(1, 1)), 1);
  // Such a row without a line of the log under its present key does not stop the next checkpoint.
  f.rewrite((value) => ({
    ...value,
    note: published.split('\n\n')[0] + '\n\n' + others(64) + published.split('\n').at(-2) + '\n',
  }));
  assert.throws(() => f.service.checkpoint(f.log.name), {
    code: 'CHECKPOINT_LOG_SIGNATURE_REQUIRED',
  });
  next(result);
  // The same size is submitted again without the other lines.
  result = publish(() => others(63), [1, 1]);
  assert.equal(result.lines, 2);
  next(result);
  // One line fills the checkpoint up to 1 MiB, and one octet more does not fit.
  const limit = 1024 * 1024,
    empty = Buffer.byteLength(publish(() => '').published);
  t.mock.timers.reset();
  for (const [size, lines] of [
    [limit, 3],
    [limit + 1, 2],
  ]) {
    const rest = size - empty - Buffer.byteLength('—  \n'),
      bytes = Math.floor((rest - 1) / 4) * 3 - 3,
      name = 'x'.repeat(rest - (bytes / 3) * 4);
    result = publish(() => line(name, [Buffer.alloc(bytes, 1)]));
    assert.equal(result.lines, lines);
    if (lines === 3) assert.equal(Buffer.byteLength(result.published), limit);
    next(result);
  }
});

test('a submitted checkpoint cannot set the time of a mirror', (t) => {
  // Signature lines are outside the log signature, so a submitter can add any.
  const later = Buffer.alloc(8, 0xff);
  const line = (name, keyID) =>
    `— ${name} ${Buffer.concat([keyID, later, Buffer.alloc(4627, 1)]).toString('base64')}\n`;
  for (const own of [true, false]) {
    const f = setup(t, 'mirror');
    const keyID = own
      ? tlog.noteKeyID(f.signer.name, f.signer.publicKey, f.signer.scheme)
      : Buffer.from([1, 2, 3, 4]);
    const checkpoint = f.checkpoint(1) + line(f.signer.name, keyID);
    f.service.addCheckpoint(tlog.witnessRequest(0, [], checkpoint));
    f.pending = 1;
    const upload = tlog.mirrorUpload(f.log.name, entries.slice(0, 1));
    assert.equal(signedAt(f, f.service.addEntries(upload)), 0);
    f.rewrite(({ cosignedAt, ...value }) => ({ ...value, note: own ? checkpoint : value.note }));
    const uses = f.uses;
    assert.equal(signedAt(f, f.service.addEntries(upload)), 0);
    if (own) assert(f.uses > uses);
    else assert.equal(f.uses, uses);
    if (own) {
      // A line of the mirror without a signature after its time is no stored cosignature.
      const { note } = tlog.parseCheckpoint(f.checkpoint(1));
      const short = Buffer.concat([keyID, later]).toString('base64');
      f.rewrite((value) => ({ ...value, note: `${note}\u2014 ${f.signer.name} ${short}\n` }));
      assert.equal(signedAt(f, f.service.addEntries(upload)), 0);
    }
    t.mock.timers.reset();
  }
});

test('a stale size and a wrong proof keep their result when the clock is behind', (t) => {
  const f = setup(t, 'witness');
  f.submit(0, 1);
  f.at(-60);
  const before = f.snapshot();
  assert.deepEqual(f.submit(0, 2), { status: 409, type: 'text/x.tlog.size', body: '1\n' });
  assert.throws(
    () => f.service.addCheckpoint(tlog.witnessRequest(1, [Buffer.alloc(32, 7)], f.checkpoint(2))),
    (error) => /^CONSISTENCY/.test(error.code),
  );
  assert.deepEqual(f.snapshot(), before);
});

test('an unsigned admission neither checks the clock nor forgets the last cosignature time', (t) => {
  const f = setup(t, 'witness');
  f.submit(0, 1);
  f.at(-60);
  const request = tlog.witnessRequest(
    1,
    consistencyProof(entries.slice(0, 2), 0, 1),
    f.checkpoint(2),
  );
  assert.equal(f.service.addCheckpoint(request, { sign: false }).body, '');
  refused(f, () => f.submit(2, 2), 'WITNESS_CLOCK');
});

test('a row that was never cosigned sets no earliest time', (t) => {
  const f = setup(t, 'witness');
  f.service.addCheckpoint(tlog.witnessRequest(0, [], f.checkpoint(1)), { sign: false });
  f.at(-60);
  assert.equal(signedAt(f, f.submit(1, 1)), -60);
});

for (const kind of ['witness', 'mirror'])
  test(`the HTTP service reports a ${kind} clock that is behind as 503`, async (t) => {
    const f = setup(t, kind);
    f.submit(0, 1);
    if (kind === 'mirror') f.admit(1, 2);
    f.at(-1);
    const server = createServer(tlog.createTransparencyHandler(f.service));
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const [path, body] =
      kind === 'witness'
        ? ['/add-checkpoint', tlog.witnessRequest(1, [], f.checkpoint(1))]
        : ['/add-entries', tlog.mirrorUpload(f.log.name, entries.slice(0, 2), 1)];
    const response = await fetch('http://127.0.0.1:' + server.address().port + path, {
      method: 'POST',
      body,
    });
    assert.equal(response.status, 503);
    assert.equal(await response.text(), kind === 'witness' ? 'WITNESS_CLOCK' : 'MIRROR_CLOCK');
  });
