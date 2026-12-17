import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import * as c from './core.mjs';
import * as j from './jose.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { OPENID_TRANSPORT } from './classical-exceptions.mjs';

// OpenID4VCI 1.0 sections 8.3, 9.2 and 10 from the wallet side: once the wallet asks for
// response encryption it refuses a plaintext Credential Response, immediate or deferred,
// before it verifies or acknowledges anything. It refuses credentials that arrive with a
// transaction_id and sends no notification without a notification_id (sections 8.3 and 11).
// W0 to W12 follow the Labs run; each case
// injects the issuer response into the demo wallet's post method.
const results = {};
// A fixed clock one day before the tier A classical signature deadline (S2).
mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
await runFoundationDemo({
  onComplete: async ({ wallet, credential, seal }) => {
    const K1 = c.generate('ec', { classicalException: OPENID_TRANSPORT }).privateKey;
    const issued = () => ({
      credentials: [{ credential: c.b64u(credential), certconcord_credential_seal: c.b64u(seal) }],
      notification_id: 'nid-1',
    });
    const encrypt = (value, key) =>
      j.encryptJWE(value, j.publicJWK(createPublicKey(key)), {
        classicalException: OPENID_TRANSPORT,
      });
    const post = wallet.post;
    const run = async (id, { encryptionKey, transactionID, response }) => {
      const requests = [],
        notifications = [];
      wallet.post = async (path, params) => {
        requests.push({ path, encrypted: Boolean(params?.credential_response_encryption) });
        if (path === '/nonce') return { c_nonce: 'n' };
        if (path === '/credential' || path === '/deferred') return response();
        if (path === '/notification') {
          notifications.push(params.event);
          return {};
        }
        throw new Error('UNEXPECTED_PATH ' + path);
      };
      let outcome;
      try {
        const r = await wallet.receive({
          accessToken: 'a',
          ...(encryptionKey ? { encryptionKey } : {}),
          ...(transactionID ? { transactionID } : {}),
        });
        outcome = r.deferred
          ? { outcome: 'DEFERRED', transactionID: r.transaction_id }
          : { outcome: 'ACCEPTED', credential: typeof r.credential === 'string' };
      } catch (error) {
        outcome = { outcome: 'REJECTED', code: error.code ?? error.message };
      } finally {
        wallet.post = post;
      }
      results[id] = { ...outcome, requests, notifications };
      console.log('wallet-enc ' + JSON.stringify({ id, ...results[id] }));
    };
    await run('W0', { encryptionKey: K1, response: () => encrypt(issued(), K1) });
    await run('W1', { encryptionKey: K1, response: () => issued() });
    await run('W2', { response: () => encrypt(issued(), K1) });
    await run('W10', { encryptionKey: K1, transactionID: 't1', response: () => issued() });
    await run('W11', {
      encryptionKey: K1,
      transactionID: 't1',
      response: () => encrypt(issued(), K1),
    });
    await run('W12', { response: () => issued() });
    await run('ack-encrypted', {
      encryptionKey: K1,
      response: () => encrypt({ transaction_id: 't1', interval: 1 }, K1),
    });
    await run('ack-plaintext', {
      encryptionKey: K1,
      response: () => ({ transaction_id: 't1', interval: 1 }),
    });
    await run('W7', { response: () => ({ ...issued(), transaction_id: 't1' }) });
    await run('W7-encrypted', {
      encryptionKey: K1,
      response: () => encrypt({ ...issued(), transaction_id: 't1' }, K1),
    });
    await run('W7-deferred', {
      transactionID: 't1',
      response: () => ({ ...issued(), transaction_id: 't1' }),
    });
    await run('W7-empty', { response: () => ({ transaction_id: '', interval: 1 }) });
    const withoutNotification = () => {
      const value = issued();
      delete value.notification_id;
      return value;
    };
    await run('W8', { response: withoutNotification });
    await run('W8-deferred', { transactionID: 't1', response: withoutNotification });
    await run('W8-empty', { response: () => ({ ...issued(), notification_id: '' }) });
    await run('W8-number', { response: () => ({ ...issued(), notification_id: 7 }) });
    await run('W8-null', { response: () => ({ ...issued(), notification_id: null }) });
  },
});
mock.timers.reset();

const accepted = (path, encrypted) => ({
  outcome: 'ACCEPTED',
  credential: true,
  requests: [
    ...(path === '/credential' ? [{ path: '/nonce', encrypted: false }] : []),
    { path, encrypted },
    { path: '/notification', encrypted: false },
  ],
  notifications: ['credential_accepted'],
});
const acceptedSilently = (path) => {
  const value = accepted(path, false);
  return { ...value, requests: value.requests.slice(0, -1), notifications: [] };
};
const rejected = (path, encrypted, code) => ({
  outcome: 'REJECTED',
  code,
  requests: [
    ...(path === '/credential' ? [{ path: '/nonce', encrypted: false }] : []),
    { path, encrypted },
  ],
  notifications: [],
});
for (const [id, name, expected] of [
  ['W0', 'W0 control: JWE to the requested key', accepted('/credential', true)],
  [
    'W1',
    'W1: plaintext after an encrypted request is refused without notification',
    rejected('/credential', true, 'CREDENTIAL_RESPONSE_ENCRYPTION'),
  ],
  [
    'W2',
    'W2 control: JWE without a requested key',
    rejected('/credential', false, 'CREDENTIAL_DECRYPTION_KEY'),
  ],
  [
    'W10',
    'W10: plaintext deferred response is refused without notification',
    rejected('/deferred', true, 'CREDENTIAL_RESPONSE_ENCRYPTION'),
  ],
  ['W11', 'W11 control: deferred JWE to the requested key', accepted('/deferred', true)],
  [
    'W12',
    'W12 control: plaintext when no encryption was requested',
    accepted('/credential', false),
  ],
  [
    'ack-encrypted',
    'an encrypted deferred acknowledgment yields the transaction',
    {
      outcome: 'DEFERRED',
      transactionID: 't1',
      requests: [
        { path: '/nonce', encrypted: false },
        { path: '/credential', encrypted: true },
      ],
      notifications: [],
    },
  ],
  [
    'ack-plaintext',
    'a plaintext deferred acknowledgment after an encrypted request is refused',
    rejected('/credential', true, 'CREDENTIAL_RESPONSE_ENCRYPTION'),
  ],
  // OpenID4VCI 1.0 section 8.3: transaction_id and credentials are exclusive.
  [
    'W7',
    'W7: credentials together with transaction_id are refused',
    rejected('/credential', false, 'CREDENTIAL_RESPONSE_EXCLUSIVE'),
  ],
  [
    'W7-encrypted',
    'W7: an encrypted response with credentials and transaction_id is refused',
    rejected('/credential', true, 'CREDENTIAL_RESPONSE_EXCLUSIVE'),
  ],
  [
    'W7-deferred',
    'W7: a deferred response with credentials and transaction_id is refused',
    rejected('/deferred', false, 'CREDENTIAL_RESPONSE_EXCLUSIVE'),
  ],
  [
    'W7-empty',
    'W7: an empty transaction_id is refused',
    rejected('/credential', false, 'CREDENTIAL_RESPONSE_EXCLUSIVE'),
  ],
  // OpenID4VCI 1.0 section 11: no notification without a notification_id.
  [
    'W8',
    'W8: a response without notification_id is accepted without a notification',
    acceptedSilently('/credential'),
  ],
  [
    'W8-deferred',
    'W8: a deferred response without notification_id is accepted without a notification',
    acceptedSilently('/deferred'),
  ],
  [
    'W8-empty',
    'W8: an empty notification_id sends no notification',
    acceptedSilently('/credential'),
  ],
  [
    'W8-number',
    'W8: a non-string notification_id sends no notification',
    acceptedSilently('/credential'),
  ],
  ['W8-null', 'W8: a null notification_id sends no notification', acceptedSilently('/credential')],
])
  test('wallet response encryption: ' + name, () => assert.deepEqual(results[id], expected));
