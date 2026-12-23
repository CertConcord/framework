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
const entries = ['a', 'b', 'c'].map((value) => Buffer.from(value));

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
// Refused before the key is used, with every stored row unchanged.
function refused(f, run, code) {
  const before = f.snapshot(),
    uses = f.uses;
  assert.throws(run, (error) => error.code === code);
  assert.deepEqual(f.snapshot(), before);
  assert.equal(f.uses, uses);
}

for (const [kind, code] of [
  ['witness', 'WITNESS_CLOCK'],
  ['mirror', 'MIRROR_CLOCK'],
]) {
  test(`a ${kind} does not sign with a time before its last cosignature`, (t) => {
    const f = setup(t, kind);
    assert.equal(signedAt(f, f.submit(0, 1)), 0);
    // Registering the next checkpoint with a mirror signs nothing, so it precedes the check.
    if (kind === 'mirror') {
      f.service.addCheckpoint(
        tlog.witnessRequest(1, consistencyProof(entries.slice(0, 2), 0, 1), f.checkpoint(2)),
      );
      f.pending = 2;
    }
    f.at(-1);
    refused(f, () => f.submit(1, 2), code);
    f.reopen();
    refused(f, () => f.submit(1, 2), code);
    f.at(0);
    assert.equal(signedAt(f, f.submit(1, 2)), 0);
    f.at(5);
    assert.equal(signedAt(f, f.submit(2, 3)), 5);
    f.at(4);
    refused(f, () => f.submit(3, 3), code);
    f.at(5);
    assert.equal(signedAt(f, f.submit(3, 3)), 5);
  });

  test(`a ${kind} takes the time of an earlier stored row from its own signature line`, (t) => {
    const f = setup(t, kind);
    f.submit(0, 1);
    f.rewrite(({ cosignedAt, ...value }) => value);
    assert.equal(f.row.value.cosignedAt, undefined);
    f.at(-1);
    refused(f, () => f.submit(1, 1), code);
    f.at(0);
    assert.equal(signedAt(f, f.submit(1, 1)), 0);
    assert.equal(BigInt(f.row.value.cosignedAt), BigInt(T));
  });

  test(`a ${kind} does not rely on a kept time older than its signature line`, (t) => {
    const f = setup(t, kind);
    f.submit(0, 1);
    f.rewrite((value) => ({ ...value, cosignedAt: BigInt(T - 100) }));
    f.at(-1);
    refused(f, () => f.submit(1, 1), code);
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
    assert.equal(signedAt(f, f.service.addEntries(upload)), 0);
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
    f.at(-1);
    const server = createServer(tlog.createTransparencyHandler(f.service));
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const [path, body] =
      kind === 'witness'
        ? ['/add-checkpoint', tlog.witnessRequest(1, [], f.checkpoint(1))]
        : ['/add-entries', tlog.mirrorUpload(f.log.name, entries.slice(0, 1))];
    const response = await fetch('http://127.0.0.1:' + server.address().port + path, {
      method: 'POST',
      body,
    });
    assert.equal(response.status, 503);
    assert.equal(await response.text(), kind === 'witness' ? 'WITNESS_CLOCK' : 'MIRROR_CLOCK');
  });
