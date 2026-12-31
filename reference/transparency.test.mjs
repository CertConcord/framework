import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { Readable } from 'node:stream';
import { gzipSync } from 'node:zlib';
import { generate, random, equal } from './core.mjs';
import { IndexedMerkleLog } from './storage/merkle.mjs';
import { Journal } from './state.mjs';
import { consistencyProof, treeHash } from './mtc.mjs';
import * as t from './transparency.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { CredentialLog } from './credential-log.mjs';

async function request(service, method, url, body = Buffer.alloc(0), headers = {}) {
  const response = {
    writeHead(status, fields) {
      Object.assign(this, { status, fields });
    },
    end(value) {
      this.body = value;
    },
  };
  await t.createTransparencyHandler(service)(
    Object.assign(Readable.from([body]), { method, url, headers }),
    response,
  );
  return response;
}

const hash = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const leaf = (entry) => hash(Buffer.of(0), entry);
function fullTileRoot(hashes) {
  for (let layer = hashes; ;) {
    if (layer.length === 1) return layer[0];
    layer = layer
      .filter((_, i) => i % 2 === 0)
      .map((left, i) => hash(Buffer.of(1), left, layer[2 * i + 1]));
  }
}
test('C2SP checkpoint, witness conflict, durable mirror prefix upload and ML-DSA subtree', () => {
  const journal = new Journal(),
    log = { ...classicalFixtureKey('ed25519'), name: 'log.example/test', scheme: 'ed25519-log' },
    witness = {
      ...classicalFixtureKey('ed25519'),
      name: 'witness.example/test',
      scheme: 'ed25519-cosign',
    },
    mirrorSigner = {
      ...generateKeyPairSync('ml-dsa-44'),
      name: 'mirror.example/test',
      scheme: 'mldsa44-cosign',
    },
    logs = new Map([[log.name, log]]),
    entries = Array.from({ length: 300 }, (_, i) => Buffer.from('entry ' + i)),
    cp = t.signedCheckpoint({ origin: log.name, entries, signer: log }),
    request = t.witnessRequest(0, [], cp),
    w = new t.TlogWitness({ journal, signer: witness, logs }),
    mirror = new t.TlogMirror({ journal, signer: mirrorSigner, logs });
  try {
    const signed = w.addCheckpoint(request);
    t.verifyNote(cp + signed.body, witness);
    assert.equal(w.addCheckpoint(request).status, 409);
    assert.equal(mirror.addCheckpoint(request).body, '');
    assert.throws(() => mirror.checkpoint(log.name), /UNCOMMITTED/);
    const part = mirror.addEntries(
      gzipSync(t.mirrorUpload(log.name, entries, 0, { maxPackages: 1 })),
      { gzip: true },
    );
    assert.equal(part.status, 202);
    assert.equal(part.body, '300\n256\n\n');
    const complete = mirror.addEntries(t.mirrorUpload(log.name, entries, 256));
    assert.equal(complete.status, 200);
    t.verifyNote(mirror.checkpoint(log.name), mirrorSigner);
    assert(mirror.entryBundle(log.name, 1, { width: 44 }).length > 0);
    const subtree = mirror.signSubtree({
      origin: log.name,
      start: 256,
      end: 300,
      proof: consistencyProof(entries, 256, 300),
      checkpoint: t.checkpointForSubtree(mirror.checkpoint(log.name), mirrorSigner),
    });
    assert(equal(subtree.root, treeHash(entries.slice(256))));
    const forged = [...entries];
    forged[0] = Buffer.from('fork');
    const bad = t.signedCheckpoint({ origin: log.name, entries: forged, signer: log });
    assert.throws(() => w.addCheckpoint(t.witnessRequest(300, [], bad)), /HASH/);
  } finally {
    journal.close();
  }
});
const mirrorFixture = (entries, { admit = true } = {}) => {
  const journal = new Journal(),
    log = { ...classicalFixtureKey('ed25519'), name: 'log.example/limit', scheme: 'ed25519-log' },
    signer = {
      ...generateKeyPairSync('ml-dsa-44'),
      name: 'mirror.example/limit',
      scheme: 'mldsa44-cosign',
    },
    mirror = new t.TlogMirror({ journal, signer, logs: new Map([[log.name, log]]) });
  const checkpoint = t.signedCheckpoint({ origin: log.name, entries, signer: log });
  const checkpointRequest = t.witnessRequest(0, [], checkpoint);
  if (admit) mirror.addCheckpoint(checkpointRequest);
  return { journal, log, mirror, checkpointRequest };
};

test('mirror HTTP advertises gzip and caches full immutable files', async (context) => {
  const entries = Array.from({ length: 513 }, (_, i) => Buffer.from('entry ' + i));
  entries[0] = Buffer.alloc(258, 23);
  const { journal, log, mirror } = mirrorFixture(entries);
  context.after(() => journal.close());
  const upload = (body, encoding) =>
    request(mirror, 'POST', '/add-entries', body, encoding && { 'content-encoding': encoding });
  const prefix = '/' + hash(Buffer.from(log.name)).toString('hex');
  const get = (path) => request(mirror, 'GET', prefix + path);
  const partial = t.mirrorUpload(log.name, entries, 0, { maxPackages: 1 });
  const final = t.mirrorUpload(log.name, entries, 256);
  for (const [body, encoding, status] of [
    [partial, 'br', 400],
    [partial, undefined, 202],
    [t.mirrorUpload(log.name, entries, entries.length), undefined, 409],
    [gzipSync(final), 'gzip', 200],
  ]) {
    const response = await upload(body, encoding);
    assert.equal(response.status, status);
    assert.equal(response.fields['accept-encoding'], 'gzip');
    if (status === 400) assert.equal(response.body, 'MIRROR_CONTENT_ENCODING');
  }
  const hashes = entries.map(leaf);
  const full = await get('/tile/0/000');
  assert.equal(full.status, 200);
  assert.equal(full.body.length, 256 * 32);
  assert.deepEqual(full.body, Buffer.concat(hashes.slice(0, 256)));
  const bundled = await get('/tile/entries/000');
  assert.equal(bundled.status, 200);
  const expected = entries
    .slice(0, 256)
    .map((entry) => Buffer.concat([Buffer.of(entry.length >>> 8, entry.length & 255), entry]));
  assert.deepEqual(bundled.body, Buffer.concat(expected));
  assert.deepEqual(bundled.body.subarray(0, 2), Buffer.of(1, 2));
  for (const file of [full, bundled]) {
    assert.equal(file.fields['cache-control'], 'public, max-age=31536000, immutable');
    assert.equal(file.fields['content-encoding'], undefined);
  }
  const upper = await get('/tile/1/000.p/2');
  assert.equal(upper.status, 200);
  assert.deepEqual(
    upper.body,
    Buffer.concat([fullTileRoot(hashes.slice(0, 256)), fullTileRoot(hashes.slice(256, 512))]),
  );
  for (const path of ['/tile/entries/002.p/1', '/tile/0/002.p/1', '/checkpoint']) {
    const response = await get(path);
    assert.equal(response.status, 200);
    assert.equal(response.fields['cache-control'], 'no-store');
  }
  assert.equal(upper.fields['cache-control'], 'no-store');
  const beyond = await get('/tile/0/002.p/2');
  assert.equal(beyond.status, 400);
  assert.equal(beyond.body, 'TILE_RANGE');
  assert.equal(beyond.fields['cache-control'], 'no-store');
});

test('an ML-DSA-44 witness ends its raw subtree signature with exactly one LF', async (context) => {
  const entries = [Buffer.from('entry')];
  const { journal, log, mirror } = mirrorFixture(entries);
  context.after(() => journal.close());
  const witness = new t.TlogWitness({ journal, signer: mirror.signer, logs: mirror.logs });
  const checkpoint = t.signedCheckpoint({ origin: log.name, entries, signer: log });
  const cosignature = witness.addCheckpoint(t.witnessRequest(0, [], checkpoint)).body;
  const single = t.checkpointForSubtree(checkpoint + cosignature, mirror.signer);
  const wire = t.subtreeRequest({
    start: 0,
    end: 1,
    root: leaf(entries[0]),
    proof: [],
    checkpoint: single,
  });
  const response = await request(witness, 'POST', '/sign-subtree', Buffer.from(wire));
  assert.equal(response.status, 200);
  const bytes = Buffer.from(response.body);
  assert.equal(bytes.length, 4 * Math.ceil(2420 / 3) + 1);
  assert.equal(bytes.at(-1), 10);
  assert.equal(bytes.indexOf(10), bytes.length - 1);
  assert.equal(Buffer.from(bytes.subarray(0, -1).toString('ascii'), 'base64').length, 2420);
  const wrong = wire.replace(
    leaf(entries[0]).toString('base64'),
    Buffer.alloc(32).toString('base64'),
  );
  assert.equal((await request(witness, 'POST', '/sign-subtree', Buffer.from(wrong))).status, 422);
});

test('the outer transaction holds both the mirror entries and its receipt until commit', (context) => {
  const { journal, log, mirror, checkpointRequest } = mirrorFixture([Buffer.from('entry')], {
    admit: false,
  });
  context.after(() => journal.close());
  const upload = t.mirrorUpload(log.name, [Buffer.from('entry')]);
  assert.throws(
    () =>
      journal.transaction(() => {
        assert.equal(mirror.addCheckpoint(checkpointRequest).status, 200);
        const response = mirror.addEntries(upload);
        assert.equal(response.status, 200);
        t.verifyNote(mirror.checkpoint(log.name), mirror.signer);
        journal.put('receipt', log.name, response.body);
        throw Error('outer rollback');
      }),
    /outer rollback/,
  );
  assert.equal(mirror.storedSize(log.name), 0);
  assert.throws(() => mirror.checkpoint(log.name), { code: 'MIRROR_UNCOMMITTED' });
  assert.equal(journal.get('mirror-pending', log.name), undefined);
  assert.deepEqual(journal.list('mirror-checkpoint-history'), []);
  assert.equal(journal.get('receipt', log.name), undefined);
  assert.equal(mirror.addCheckpoint(checkpointRequest).status, 200);
  assert.equal(mirror.addEntries(upload).status, 200);
});

for (const [size, earlier] of [
  [17, false],
  [256, false],
  [512, false],
  [17, true],
])
  test(`credential log resumes a complete mirror upload at size ${size}, earlier receipt ${earlier}`, (context) => {
    const journal = new Journal(),
      mirrorJournal = new Journal();
    context.after(() => {
      journal.close();
      mirrorJournal.close();
    });
    const log = { ...generate('ml-dsa-87'), name: 'log.example/retry', scheme: 'mldsa87-log' };
    const mirrors = [],
      credentialLog = new CredentialLog({ journal, log, mirrors });
    const key = generateKeyPairSync('ml-dsa-44');
    let fail = true;
    const signer = {
      name: 'mirror.example/retry',
      scheme: 'mldsa44-cosign',
      publicKey: key.publicKey,
      get privateKey() {
        if (fail) throw Error('signing interrupted');
        return key.privateKey;
      },
    };
    const service = new t.TlogMirror({
      journal: mirrorJournal,
      signer,
      logs: new Map([[log.name, log]]),
    });
    for (let i = 1; i < size - 1; i++) credentialLog.append({ i });
    if (earlier) mirrors.push({ operatorID: 'mirror', service });
    fail = false;
    assert.equal(credentialLog.append({ i: size - 1 }).receipts.length, mirrors.length);
    fail = true;
    if (!earlier) mirrors.push({ operatorID: 'mirror', service });
    const before = credentialLog.append({ i: size });
    assert.deepEqual(before.receipts, []);
    assert.equal(service.storedSize(log.name), size);
    if (earlier)
      assert.equal(t.parseCheckpoint(service.checkpoint(log.name)).size, BigInt(size - 1));
    else assert.throws(() => service.checkpoint(log.name), { code: 'MIRROR_UNCOMMITTED' });
    fail = false;
    const numbers = Buffer.alloc(18);
    numbers.writeBigUInt64BE(BigInt(size));
    numbers.writeBigUInt64BE(BigInt(size), 8);
    const header = Buffer.concat([
      Buffer.of(Buffer.byteLength(log.name)),
      Buffer.from(log.name),
      numbers,
    ]);
    assert.throws(() => service.addEntries(Buffer.concat([header, Buffer.of(0)])), {
      code: 'MIRROR_TRAILING',
    });
    const uploads = [];
    const add = service.addEntries.bind(service);
    service.addEntries = (body) => {
      uploads.push(body);
      return add(body);
    };
    const after = credentialLog.append({ i: size });
    assert.deepEqual(uploads, [header]);
    assert.equal(after.index, before.index);
    assert.equal(after.size, size);
    assert.equal(after.receipts.length, 1);
    assert.equal(
      t.parseCheckpoint(after.receipts[0].note).body,
      t.parseCheckpoint(after.checkpoint).body,
    );
    assert.deepEqual(credentialLog.append({ i: size }).receipts, after.receipts);
    assert.deepEqual(uploads, [header, header]);
    // The receipt counts under the key that the mirror has now.
    const next = generateKeyPairSync('ml-dsa-44');
    service.signer = { ...signer, publicKey: next.publicKey, privateKey: next.privateKey };
    const [renewed] = credentialLog.append({ i: size }).receipts;
    assert.equal(t.verifyNote(renewed.note, service.signer).size, BigInt(size));
    // A status that announces missing entries gives no receipt.
    service.addEntries = (body) => ({ ...add(body), status: 202 });
    assert.deepEqual(credentialLog.append({ i: size }).receipts, []);
  });
test('a 409 answer names the requested checkpoint while the mirror still takes it', (context) => {
  const entries = ['a', 'b', 'c'].map((value) => Buffer.from(value));
  const { journal, log, mirror } = mirrorFixture(entries, { admit: false });
  context.after(() => journal.close());
  const checkpoint = (size) =>
    t.signedCheckpoint({ origin: log.name, entries: entries.slice(0, size), signer: log });
  mirror.addCheckpoint(t.witnessRequest(0, [], checkpoint(2)));
  mirror.addCheckpoint(t.witnessRequest(2, consistencyProof(entries, 0, 2), checkpoint(3)));
  const answer = (end, start) =>
    mirror.addEntries(t.mirrorUpload(log.name, entries.slice(0, end), start)).body;
  assert.equal(answer(2, 1), '2\n0\n\n');
  assert.equal(answer(1, 0), '3\n0\n\n');
  assert.equal(mirror.addEntries(t.mirrorUpload(log.name, entries)).status, 200);
  assert.equal(answer(2, 0), '3\n3\n\n');
});
test('the credential log completes a mirror from the middle of a tile', (context) => {
  const journal = new Journal(),
    mirrorJournal = new Journal();
  context.after(() => {
    journal.close();
    mirrorJournal.close();
  });
  const log = { ...generate('ml-dsa-87'), name: 'log.example/tiles', scheme: 'mldsa87-log' };
  const signer = {
    ...generate('ml-dsa-87'),
    name: 'mirror.example/tiles',
    scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
  };
  const service = new t.TlogMirror({
    journal: mirrorJournal,
    signer,
    logs: new Map([[log.name, log]]),
  });
  const mirrors = [],
    credentialLog = new CredentialLog({ journal, log, mirrors });
  for (let i = 1; i <= 258; i++) {
    if (i === 17 || i === 258) mirrors.push({ operatorID: 'mirror', service });
    const { receipts } = credentialLog.append({ i });
    assert.equal(receipts.length, mirrors.length);
    mirrors.length = 0;
  }
  assert.equal(service.storedSize(log.name), 258);
  // Between the checkpoint and the upload of an append, the mirror stores a later entry and does not
  // sign for it.
  mirrors.push({ operatorID: 'mirror', service });
  const add = service.addCheckpoint.bind(service);
  let later;
  service.addCheckpoint = (request) => {
    service.addCheckpoint = add;
    const answer = add(request);
    service.signer = {
      ...signer,
      get privateKey() {
        throw Error('signing interrupted');
      },
    };
    later = credentialLog.append({ i: 260 });
    service.signer = signer;
    return answer;
  };
  const { size, receipts } = credentialLog.append({ i: 259 });
  assert.deepEqual(later.receipts, []);
  assert.equal(service.storedSize(log.name), 260);
  assert.equal(size, 259);
  assert.equal(receipts.length, 1);
  assert.equal(t.verifyNote(receipts[0].note, signer).size, 259n);
  assert.equal(credentialLog.append({ i: 260 }).receipts.length, 1);
});
test('an upload without entries stays within the stored entries', (context) => {
  const journal = new Journal();
  context.after(() => journal.close());
  const store = new IndexedMerkleLog(journal, 'range');
  assert.throws(() => t.indexedMirrorUpload('log.example/range', store, 1, 1), {
    code: 'LOG_RANGE',
  });
});
// One full tile of the largest entries and one more entry that brings the request to the limit:
// the largest header, 256 entries with their lengths, the proof count and 63 hashes.
test('an add-entries request at the size limit is accepted and one octet more is not', async (context) => {
  const limit = 1 + 255 + 8 + 8 + 2 + 256 * (2 + 65535) + 1 + 63 * 32,
    entries = [...Array(256).fill(Buffer.alloc(65535, 1)), Buffer.alloc(0)];
  const origin = 'log.example/limit';
  entries[256] = Buffer.alloc(limit - t.mirrorUpload(origin, entries).length, 2);
  const upload = t.mirrorUpload(origin, entries),
    over = Buffer.concat([upload, Buffer.alloc(1)]);
  assert.equal(upload.length, limit);
  const { journal, mirror } = mirrorFixture(entries);
  context.after(() => journal.close());
  // The HTTP handler reads the body under the same limit. No socket is needed to call it.
  const request = Object.assign(Readable.from([upload]), {
      method: 'POST',
      url: '/add-entries',
      headers: {},
    }),
    response = {
      writeHead(status) {
        this.status = status;
      },
      end(body) {
        this.body = body;
      },
    };
  await t.createTransparencyHandler(mirror)(request, response);
  assert.equal(response.status, 200, String(response.body));
  assert.equal(mirror.addEntries(upload).status, 200);
  assert.equal(mirror.addEntries(gzipSync(upload), { gzip: true }).status, 200);
  for (const [input, gzip] of [
    [over, false],
    [gzipSync(over), true],
    [gzipSync(Buffer.concat([over, Buffer.alloc(1)])), true],
  ])
    assert.throws(() => mirror.addEntries(input, { gzip }), { code: 'MIRROR_REQUEST_LIMIT' });
});
test('a small add-entries request is accepted plain and compressed', () => {
  const entries = [Buffer.from('one'), Buffer.from('two')],
    { journal, log, mirror } = mirrorFixture(entries),
    upload = t.mirrorUpload(log.name, entries);
  try {
    assert.equal(mirror.addEntries(upload).status, 200);
    assert.equal(mirror.addEntries(gzipSync(upload), { gzip: true }).status, 200);
  } finally {
    journal.close();
  }
});
test('subtree requests have one selected witness and published checkpoints retain the log signature', () => {
  const journal = new Journal(),
    log = { ...classicalFixtureKey('ed25519'), name: 'log.example/subtree', scheme: 'ed25519-log' },
    signer = {
      ...generate('ml-dsa-87'),
      name: 'witness.example/subtree',
      scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
    },
    entries = [Buffer.from('one'), Buffer.from('two')],
    checkpoint = t.signedCheckpoint({ origin: log.name, entries, signer: log }),
    service = new t.TlogWitness({ journal, signer, logs: new Map([[log.name, log]]) });
  try {
    const cosignature = service.addCheckpoint(t.witnessRequest(0, [], checkpoint)).body,
      published = checkpoint + cosignature,
      single = t.checkpointForSubtree(published, signer),
      context = {
        origin: log.name,
        start: 0,
        end: entries.length,
        root: treeHash(entries),
        proof: [],
        checkpoint: single,
      };
    assert.equal(t.verifyPublishedCheckpoint(published, log).size, 2n);
    const cp = t.parseCheckpoint(published),
      logSignature = cp.signatures.find((value) => value.name === log.name),
      forged = Buffer.from(logSignature.signature);
    forged[0] ^= 1;
    const forgedPublished =
      cp.body +
      '\n' +
      `— ${log.name} ${Buffer.concat([logSignature.keyID, forged]).toString('base64')}\n` +
      cosignature;
    assert.throws(() => t.verifyPublishedCheckpoint(forgedPublished, log), {
      code: 'NOTE_UNTRUSTED_SIGNATURE',
    });
    assert.throws(() => t.verifyPublishedCheckpoint(single, log), {
      code: 'CHECKPOINT_LOG_SIGNATURE_REQUIRED',
    });
    assert.throws(() => t.subtreeRequest({ ...context, checkpoint: published }), {
      code: 'SUBTREE_ONE_WITNESS',
    });
    assert.throws(() => service.signSubtree({ ...context, checkpoint: published }), {
      code: 'SUBTREE_ONE_WITNESS',
    });
    const signature = service.signSubtree(context).signature,
      response = signature.toString('base64') + '\n';
    assert(t.verifySubtreeResponse(response, context, signer).equals(signature));
    assert.throws(() => t.verifySubtreeResponse(cosignature, context, signer), {
      code: 'SUBTREE_RESPONSE_ENCODING',
    });
    assert.throws(
      () =>
        t.verifySubtreeResponse(
          Buffer.concat([Buffer.alloc(8), signature]).toString('base64') + '\n',
          context,
          signer,
        ),
      { code: 'SUBTREE_SIGNATURE_LENGTH' },
    );
    assert.throws(() => t.verifySubtreeResponse(response, { ...context, root: random() }, signer), {
      code: 'SUBTREE_SIGNATURE',
    });
    assert.throws(() => service.signSubtree({ ...context, checkpoint }), {
      code: 'NOTE_UNTRUSTED_SIGNATURE',
    });
  } finally {
    journal.close();
  }
});
test('subtree request encoding caps the complete request at 1 MiB', () => {
  const signer = {
      ...classicalFixtureKey('ed25519'),
      name: 'witness.example/subtree',
      scheme: 'ed25519-cosign',
    },
    root = treeHash([Buffer.from('one')]),
    body = t.checkpointBody('log.example/subtree', 1, root),
    checkpoint = (text) => text + '\n' + t.noteSignature(text, signer),
    encode = (text) =>
      t.subtreeRequest({ start: 0, end: 1, root, proof: [], checkpoint: checkpoint(text) }),
    limit = 1048576,
    extension = 'x'.repeat(limit - Buffer.byteLength(encode(body)) - 1);
  assert.equal(Buffer.byteLength(encode(body + extension + '\n')), limit);
  assert.throws(() => encode(body + extension + 'x\n'), { code: 'SUBTREE_REQUEST' });
});

test('RRA ML-DSA-87 C2SP transport extension has a distinct key identifier and signature', () => {
  const signer = {
      ...generate('ml-dsa-87'),
      name: 'mirror.example/rra87',
      scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
    },
    body = t.checkpointBody('log.example/test', 1, random()),
    note = body + '\n' + t.noteSignature(body, signer);
  assert.equal(t.verifyNote(note, signer).size, 1n);
  assert.throws(() => t.verifyNote(note, { ...signer, name: 'mirror.example/other' }), /SIGNATURE/);
});

test('witness HTTP notes require UTF-8 even in another signer line', async (ctx) => {
  const log = { ...generate('ml-dsa-87'), name: 'log.example/test', scheme: 'mldsa87-log' };
  const signer = {
    ...generateKeyPairSync('ml-dsa-44'),
    name: 'witness.example/test',
    scheme: 'mldsa44-cosign',
  };
  const other = {
    ...generateKeyPairSync('ml-dsa-44'),
    name: 'extra.example/test',
    scheme: 'mldsa44-cosign',
  };
  const checkpoint = t.signedCheckpoint({ origin: log.name, entries: [], signer: log });
  const body = t.parseCheckpoint(checkpoint).body;
  const otherLine = t.noteSignature(body, other);
  const response = t.noteSignature(body, signer) + otherLine;
  const bad = (value) => {
    const bytes = Buffer.from(value);
    bytes[bytes.indexOf(other.name)] = 0xff;
    return bytes;
  };
  let reply = Buffer.from(response);
  ctx.mock.method(globalThis, 'fetch', async () => new Response(reply));
  const submit = () => t.submitWitness('https://witness.example', '', { signer, checkpoint });
  assert.equal((await submit()).status, 'SIGNED');
  reply = bad(response);
  const responseResult = await submit().then(
    () => 'SIGNED',
    ({ code }) => code,
  );
  const serve = async (bytes) => {
    const journal = new Journal();
    try {
      const witness = new t.TlogWitness({ journal, signer, logs: new Map([[log.name, log]]) });
      const req = Object.assign(Readable.from([bytes]), { method: 'POST', url: '/add-checkpoint' });
      let status, output;
      await t.createTransparencyHandler(witness)(req, {
        writeHead(value) {
          status = value;
        },
        end(value) {
          output = value;
        },
      });
      return [status, status === 200 ? 'SIGNED' : String(output)];
    } finally {
      journal.close();
    }
  };
  const request = t.witnessRequest(0, [], checkpoint + otherLine);
  assert.equal((await serve(Buffer.from(request)))[0], 200);
  const requestResult = await serve(bad(request));
  assert.deepEqual(
    [responseResult, requestResult],
    ['CHECKPOINT_ENCODING', [400, 'CHECKPOINT_ENCODING']],
  );
});

test('witness conflict sizes reject a no-break space', async (ctx) => {
  let reply = '1\n';
  ctx.mock.method(globalThis, 'fetch', async () => new Response(reply, { status: 409 }));
  const submit = () => t.submitWitness('https://witness.example', '', {});
  assert.deepEqual(await submit(), { status: 'CONFLICT', size: 1n });
  reply = '1\u00a0\n';
  await assert.rejects(submit(), { code: 'NOTE_DECIMAL' });
  reply = Buffer.of(0x31, 0xa0, 0x0a);
  await assert.rejects(submit(), { code: 'NOTE_DECIMAL' });
});
