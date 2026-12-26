import assert from 'node:assert/strict';
import * as c from './core.mjs';
import { consistencyProof } from './mtc.mjs';
import { TlogWitness, signedCheckpoint, verifyNote, witnessRequest } from './transparency.mjs';

/**
 * Two processes extend the same checkpoint of one log in one store at the same time. Each holds
 * for a second after it has read the stored checkpoint, so without the transaction of the witness
 * both read the same state. `child(mode, argument)` runs storage/concurrency-worker.mjs.
 */
export async function witnessRace(journal, child) {
  const key = c.generate('ml-dsa-87'),
    log = { ...key, name: 'log.example/race', scheme: 'mldsa87-log' },
    witness = {
      ...c.generate('ml-dsa-87'),
      name: 'witness.example/race',
      scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1',
    },
    entries = ['a', 'b', 'c'].map((value) => Buffer.from(value)),
    checkpoint = (size) =>
      signedCheckpoint({ origin: log.name, entries: entries.slice(0, size), signer: log }),
    stored = () => journal.get('witness', log.name);
  const first = new TlogWitness({
    journal,
    signer: witness,
    logs: new Map([[log.name, log]]),
  }).addCheckpoint(witnessRequest(0, [], checkpoint(1)));
  assert.equal(first.status, 200);
  const before = stored().revision,
    start = Date.now() + 1500;
  const answers = await Promise.all(
    [2, 3].map(async (size) => ({
      size,
      ...JSON.parse(
        await child(
          'checkpoint',
          JSON.stringify({
            logName: log.name,
            logKey: c.spki(log.publicKey).toString('base64'),
            witnessName: witness.name,
            witnessKey: witness.privateKey
              .export({ format: 'der', type: 'pkcs8' })
              .toString('base64'),
            body: witnessRequest(
              1,
              consistencyProof(entries.slice(0, size), 0, 1),
              checkpoint(size),
            ),
            start,
            hold: 1000,
          }),
        ),
      ),
    })),
  );
  assert.deepEqual(answers.map(({ status }) => status).sort(), [200, 409]);
  const signed = answers.find(({ status }) => status === 200),
    refused = answers.find(({ status }) => status === 409);
  assert.equal(refused.body, signed.size + '\n');
  assert.equal(
    verifyNote(checkpoint(signed.size) + signed.body, witness).size,
    BigInt(signed.size),
  );
  assert.equal(stored().revision, before + 1);
  assert.equal(BigInt(stored().value.size), BigInt(signed.size));
}
