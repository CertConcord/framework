import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import { issueCertificate, name } from './pki.mjs';
import { signJAdES, verifyJAdES, verifyJWS } from './jose.mjs';
import { verificationOutcome } from './verification-result.mjs';

// ETSI TS 119 182-1 V1.2.1: new signatures carry iat (clause 5.1.11) and not sigT (clause
// 5.2.1); a validator still processes sigT. Clause 5.1.9 requires only sigD in crit.
const issuer = c.generate('ml-dsa-87'),
  signer = c.generate('ml-dsa-65'),
  certificate = issueCertificate(
    {
      publicKey: signer.publicKey,
      subject: name('Synthetic JAdES signer'),
      issuer: name('Synthetic CA'),
      serial: 1,
    },
    issuer.privateKey,
  ),
  options = {
    certificate,
    context: { schemaVersion: 1 },
    simHash: c.random(64),
    policyHash: c.random(64),
  },
  payload = Buffer.from('Synthetic JAdES payload'),
  bindings = ['certconcord_ctx', 'certconcord_sim', 'certconcord_policy', 'certconcord_cert'];
const outcome = (token) => {
  try {
    verifyJAdES(token, signer.publicKey, options);
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};
/** Sign the protected header of a new signature with another signing-time selection. */
function resigned(time, crit = bindings) {
  const { header } = verifyJWS(signJAdES(payload, signer.privateKey, options), signer.publicKey, {
    critical: bindings,
  });
  const { iat, alg, ...rest } = header;
  assert(Number.isSafeInteger(iat) && alg);
  const input = c.b64u(Buffer.from(JSON.stringify({ ...rest, ...time, crit, alg }))) + '.' + c.b64u(payload);
  return input + '.' + c.b64u(c.sign(Buffer.from(input), signer.privateKey));
}
const legacy = [...bindings, 'sigT'];

test('a new JAdES signature carries iat outside crit and no sigT', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_999 });
  const token = signJAdES(payload, signer.privateKey, options),
    { header } = verifyJAdES(token, signer.publicKey, options);
  assert.equal(header.iat, 1_796_083_200);
  assert.equal(Object.hasOwn(header, 'sigT'), false);
  assert.deepEqual(header.crit, bindings);
});

test('JAdES verification accepts exactly one well-formed claimed signing time', () => {
  const TIME = 'INVALID JADES_SIGNING_TIME',
    sigT = '2026-12-01T00:00:00Z';
  for (const [time, crit, expected] of [
    [{ iat: 0 }, bindings, 'VALID'],
    [{ iat: 1_796_083_200 }, bindings, 'VALID'],
    // Signatures made before iat replaced sigT keep their result.
    [{ sigT }, legacy, 'VALID'],
    [{ sigT }, bindings, 'INVALID JADES_CRIT'],
    [{}, bindings, TIME],
    [{ iat: 1_796_083_200, sigT }, legacy, TIME],
    [{ iat: 1_796_083_200, sigT }, bindings, TIME],
    [{ iat: 1_796_083_200.5 }, bindings, TIME],
    [{ iat: -1 }, bindings, TIME],
    [{ iat: '1796083200' }, bindings, TIME],
    [{ iat: null }, bindings, TIME],
    [{ sigT: '2026-12-01T00:00:00.000Z' }, legacy, TIME],
    [{ sigT: '2026-12-01T00:00:00+00:00' }, legacy, TIME],
    [{ sigT: '2026-12-01T00:00:00' }, legacy, TIME],
    [{ sigT: '2026-02-30T00:00:00Z' }, legacy, TIME],
    [{ sigT: 1_796_083_200 }, legacy, TIME],
    // crit names a header that is absent.
    [{ iat: 1_796_083_200 }, legacy, 'INVALID JWS_CRITICAL'],
  ])
    assert.equal(outcome(resigned(time, crit)), expected, JSON.stringify({ time, crit }));
});

test('a malformed signing time is reported before an unsupported certificate digest', () => {
  const unsupported = { 'x5t#o': { digAlg: 'sha3-512', digVal: '' } };
  assert.equal(
    outcome(resigned({ iat: 1, ...unsupported })),
    'UNSUPPORTED JADES_CERTIFICATE_DIGEST_UNSUPPORTED',
  );
  assert.equal(outcome(resigned({ iat: -1, ...unsupported })), 'INVALID JADES_SIGNING_TIME');
});

test('JAdES requires a canonical one-element x5c that matches the pinned certificate', () => {
  const text = certificate.toString('base64');
  assert.equal(outcome(resigned({ iat: 1, x5c: [text] })), 'VALID');
  for (const x5c of ['x', { 0: text, length: 1 }, [], [text + '='], [Buffer.from([0]).toString('base64')]])
    assert.equal(outcome(resigned({ iat: 1, x5c })), 'INVALID JADES_BINDING');
});
