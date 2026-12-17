import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { runFoundationDemo } from './foundation-demo.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { Journal } from './state.mjs';
import { TlogMirror } from './transparency.mjs';
import { IndexedMerkleLog } from './storage/merkle.mjs';
import { publicJWK } from './jose.mjs';

// The personal mdoc credential log commits in its own journal, outside the issuer transaction
// that a rejected credential request rolls back. A request must be rejected before the mint,
// and an offer has at most one log entry across retries (DCP section 12).
const LOG = 'credential:synthetic.example/personal-mdoc';

// Runs the foundation demo; before its own credential request, attack(wallet, send, head)
// sends requests with the demo's access token. Returns the log head after each phase.
async function issuance(attack) {
  const journals = {},
    original = OpenIDWallet.prototype.receive,
    head = () => new IndexedMerkleLog(journals.log, LOG).head().size,
    result = {};
  OpenIDWallet.prototype.receive = async function (options) {
    if (options.transactionID || result.attacked) return original.call(this, options);
    result.attacked = true;
    if (!this.metadata) await this.discover();
    const send = async (encryption, proof) => {
      proof ??= await this.proof((await this.post('/nonce', {})).c_nonce);
      return this.post(
        '/credential',
        {
          credential_configuration_id: options.configurationID,
          proofs: { jwt: [proof] },
          ...(encryption ? { credential_response_encryption: encryption } : {}),
        },
        { accessToken: options.accessToken },
      );
    };
    await attack({ wallet: this, send, head, options });
    result.before = head();
    const received = await original.call(this, options);
    result.after = head();
    return received;
  };
  try {
    await runFoundationDemo({
      journalFactory: (name) => (journals[name] = new Journal()),
      onComplete: async ({ issuer }) => {
        // The delivered credential holds the only status index allocated for the offer.
        const used = issuer.journal.get('status-list', issuer.status.uri).value.used,
          issued = issuer.journal
            .list('personal-mdoc')
            .map((row) => issuer.journal.get('personal-mdoc', row.id).value.status.status_list.idx);
        assert.equal(issued.length, 1);
        assert.deepEqual(used, issued);
      },
    });
  } finally {
    OpenIDWallet.prototype.receive = original;
  }
  assert.equal(result.attacked, true);
  return result;
}

const rejected = /encryption_parameters/;

test('unsupported response encryption is rejected before the credential log entry', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const offCurve = Buffer.alloc(32, 1).toString('base64url');
  const r = await issuance(async ({ wallet, send, head }) => {
    const proof = await wallet.proof((await wallet.post('/nonce', {})).c_nonce);
    for (const encryption of [
      { alg: 'ECDH-ES', enc: 'A192GCM' },
      { alg: 'ECDH-ES', enc: 'A256GCM', zip: 'DEF' },
      {
        alg: 'ECDH-ES',
        enc: 'A256GCM',
        jwk: { kty: 'EC', crv: 'P-256', x: offCurve, y: offCurve },
      },
    ]) {
      // The same token, proof and nonce, twice: neither attempt may reach the log.
      for (let i = 0; i < 2; i++) {
        await assert.rejects(send(encryption, proof), rejected);
        assert.equal(head(), 0, JSON.stringify(encryption));
      }
    }
  });
  assert.equal(r.before, 0);
  // The valid request then appends exactly one entry.
  assert.equal(r.after, 1);
});

test('a retry after a missed mirror quorum reuses the offer log entry', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const addCheckpoint = TlogMirror.prototype.addCheckpoint;
  let attempts = 0;
  try {
    const r = await issuance(async ({ send, head, options }) => {
      TlogMirror.prototype.addCheckpoint = () => {
        throw new Error('mirror unavailable');
      };
      const encryption = {
        alg: 'ECDH-ES',
        enc: 'A256GCM',
        jwk: publicJWK(createPublicKey(options.encryptionKey)),
      };
      for (let i = 0; i < 3; i++) {
        attempts++;
        await assert.rejects(send(encryption), /CREDENTIAL_LOG_QUORUM/);
        assert.equal(head(), 1);
      }
      TlogMirror.prototype.addCheckpoint = addCheckpoint;
    });
    assert.equal(attempts, 3);
    assert.equal(r.before, 1);
    // The successful request delivers the reserved entry at the same index.
    assert.equal(r.after, 1);
  } finally {
    TlogMirror.prototype.addCheckpoint = addCheckpoint;
  }
});
