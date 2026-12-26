import { PostgresJournal } from './postgres.mjs';
import { IndexedMerkleLog } from './merkle.mjs';
import { Journal } from '../state.mjs';
import { StatusList } from '../openid.mjs';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { TlogWitness } from '../transparency.mjs';
const pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.max(0, ms));
const config = JSON.parse(process.env.CERTCONCORD_TEST_DB);
const j = config.path ? new Journal(config.path) : new PostgresJournal(config),
  mode = process.argv[2];
try {
  if (mode === 'nonce') {
    try {
      j.consumeNonce('test', process.argv[3]);
      process.stdout.write('CONSUMED');
    } catch (e) {
      if (e.code !== 'NONCE_EXPIRED_OR_REPLAY') throw e;
      process.stdout.write('REPLAY');
    }
  } else if (mode === 'append') {
    const log = new IndexedMerkleLog(j, 'race');
    for (let i = 0; i < 12; i++)
      log.append(Buffer.from(process.argv[3] + ':' + i), process.argv[3] + ':' + i);
    process.stdout.write('APPENDED');
  } else if (mode === 'allocate') {
    // Allocates status indexes from one start instant, across a list boundary.
    const { base, count, start } = JSON.parse(process.argv[3]),
      status = new StatusList({
        journal: j,
        uri: base + 1,
        size: 1024,
        uriFor: (n) => base + n,
      });
    pause(start - Date.now());
    process.stdout.write(
      JSON.stringify(Array.from({ length: count }, () => status.allocate().status_list)),
    );
  } else if (mode === 'checkpoint') {
    // Holds after the first read of the stored checkpoint, so that another process can read it too.
    const q = JSON.parse(process.argv[3]),
      der = (value, type) => ({ key: Buffer.from(value, 'base64'), format: 'der', type }),
      read = j.get.bind(j);
    let held = false;
    j.get = (namespace, id) => {
      const row = read(namespace, id);
      if (namespace === 'witness' && !held) {
        held = true;
        pause(q.hold);
      }
      return row;
    };
    const log = {
        name: q.logName,
        publicKey: createPublicKey(der(q.logKey, 'spki')),
        scheme: 'mldsa87-log',
      },
      witness = new TlogWitness({
        journal: j,
        signer: {
          name: q.witnessName,
          privateKey: createPrivateKey(der(q.witnessKey, 'pkcs8')),
          scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
        },
        logs: new Map([[log.name, log]]),
      });
    pause(q.start - Date.now());
    const { status, body } = witness.addCheckpoint(q.body);
    process.stdout.write(JSON.stringify({ status, body }));
  } else if (mode === 'crash') {
    j.transaction(() => {
      j.put('crash', 'uncommitted', { value: 1 });
      process.exit(0);
    });
  } else throw Error('WORKER_MODE');
} finally {
  j.close();
}
