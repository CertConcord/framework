import { readFileSync, writeSync } from 'node:fs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { Journal } from './state.mjs';
import { TlogMirror } from './transparency.mjs';

const input = JSON.parse(readFileSync(0, 'utf8'));
const log = { ...input.log, publicKey: createPublicKey(input.log.publicKey) };
const privateKey = createPrivateKey(input.signer.privateKey);
let keyUses = 0;
const signer = {
  ...input.signer,
  get privateKey() {
    keyUses++;
    return privateKey;
  },
};
const journal = new Journal(input.path);
const mirror = new TlogMirror({ journal, signer, logs: new Map([[log.name, log]]) });
const put = journal.put.bind(journal);
function terminate(namespace, when) {
  if (input.fault?.namespace !== namespace || input.fault.when !== when) return;
  writeSync(1, JSON.stringify({ reached: input.fault, keyUses }) + '\n');
  process.kill(process.pid, 'SIGKILL');
  throw new Error('Process survived SIGKILL');
}
journal.put = (namespace, ...args) => {
  terminate(namespace, 'before');
  const result = put(namespace, ...args);
  terminate(namespace, 'after');
  return result;
};
try {
  let result;
  try {
    if (input.action === 'admit') result = mirror.addCheckpoint(input.request);
    else if (input.action === 'upload')
      result = mirror.addEntries(Buffer.from(input.upload, 'base64'));
    else if (input.action !== 'inspect') throw new Error('Unknown process action');
  } catch (error) {
    if (!error.code) throw error;
    result = { error: error.code };
  }
  const store = mirror.store(log.name);
  if (input.readTiles) {
    result = {
      checkpoint: mirror.checkpoint(log.name),
      hashes: mirror.hashTile(log.name, 0, 0).toString('base64'),
      bundle: mirror.entryBundle(log.name, 0).toString('base64'),
    };
    for (const read of [
      () => mirror.hashTile(log.name, 0, 1, { width: 1 }),
      () => mirror.entryBundle(log.name, 1, { width: 1 }),
    ]) {
      try {
        read();
      } catch (error) {
        (result.refusals ??= []).push(error.code);
      }
    }
  }
  const snapshot = {
    pending: journal.get('mirror-pending', log.name) ?? null,
    history: journal
      .list('mirror-checkpoint-history')
      .map(({ id }) => [id, journal.get('mirror-checkpoint-history', id)]),
    published: journal.get('mirror-data', log.name) ?? null,
    storedSize: store.head().size,
    storedRoot: store.root().toString('hex'),
    entries: Array.from({ length: store.head().size }, (_, index) =>
      store.entry(index).toString('base64'),
    ),
  };
  writeSync(1, JSON.stringify({ result, snapshot }) + '\n');
} finally {
  journal.close();
}
