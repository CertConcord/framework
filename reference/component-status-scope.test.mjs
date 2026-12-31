// The MTC component reads SLH-DSA and composite ML-DSA certificate status, some of it by option.
// Framework has its own status checks and selects neither, so the same records must not decide
// a certificate status here. The ML-DSA-87 controls show that the inputs are otherwise readable.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { algID, parseCertificate } from './pki.mjs';
import { issueOCSP, ocspRequest, verifyCRL, verifyOCSP } from './revocation.mjs';
import { uncheckedOCSPResponse } from './unchecked-ocsp-fixtures.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import { epoch, fixture, opensslAvailable } from './cades-fixtures.mjs';

const load = (name) =>
  JSON.parse(
    readFileSync(
      new URL(
        '../spec/external/mtc-document-validation/vectors/' + name + '.json',
        import.meta.url,
      ),
    ),
  );
const bytes = (item) => Buffer.from(item.base64, 'base64');
const crls = load('raw-timestamp-slh-dsa-crl'),
  crlCases = load('raw-timestamp-slh-dsa-crl-cases'),
  rollover = load('raw-timestamp-slh-dsa-rollover');
// OpenSSL names of the algorithm and the identifiers of RFC 9909 section 3.
const SLH_DSA = ['slh-dsa-sha2-192f', '2.16.840.1.101.3.4.3.23'],
  ML_DSA_87 = ['ml-dsa-87', '2.16.840.1.101.3.4.3.19'];
const conclusions = ['GOOD', 'REVOKED', 'STALE'];

// The parts of a certificate that a status check needs, without a profile decision.
function names(raw) {
  const fields = c.parseDER(raw).children[0].children;
  return {
    serial: c.intValue(fields[1]),
    subject: fields[5].raw,
    publicKey: createPublicKey({ key: fields[6].raw, format: 'der', type: 'spki' }),
  };
}
const statusOf = (corpus, record, tsa, issuer) => {
  const { subject, publicKey } = names(bytes(issuer));
  return verifyCRL(bytes(corpus.crls[record]), {
    issuer: subject,
    publicKey,
    serial: names(bytes(corpus.tsas[tsa])).serial,
    at: crlCases.knownAt,
    knowledgeTime: crlCases.knownAt,
  });
};

test('CRL control: a mirrored CRL under ML-DSA-87 states the revocation', () => {
  const signer = 'slh-dsa-sha2-192s/ml-dsa-87';
  const result = statusOf(
    crls,
    'signer:' + signer + '/revoked-after',
    'slh-dsa-sha2-192s',
    crls.signers[signer],
  );
  assert.equal(result.status, 'REVOKED');
});

for (const [title, corpus, record, issuer] of [
  ['a TSA CA', crls, 'slh-dsa-sha2-192s/revoked-after', 'slh-dsa-sha2-192s'],
  [
    'a key-rollover signer of a TSA CA',
    crls,
    'signer:slh-dsa-sha2-192s/slh-dsa-sha2-192s/revoked-after',
    'slh-dsa-sha2-192s/slh-dsa-sha2-192s',
  ],
  [
    'a key-rollover signer with another set',
    rollover,
    'signer:slh-dsa-sha2-192s/slh-dsa-shake-256s/revoked-after',
    'slh-dsa-sha2-192s/slh-dsa-shake-256s',
  ],
])
  test('an SLH-DSA CRL of ' + title + ' decides no status', () => {
    const certificate = corpus.signers[issuer] ?? corpus.cas[issuer];
    const result = statusOf(corpus, record, 'slh-dsa-sha2-192s', certificate);
    assert.notEqual(result.overall, 'VALID');
    assert.equal(conclusions.includes(result.status), false, result.status);
  });

function response([type, identifier], status) {
  const { publicKey, privateKey } = generateKeyPairSync(type),
    issuer = c.seq(),
    request = ocspRequest({ issuer, issuerPublicKey: publicKey, serial: 7n });
  const options = { request: request.raw, issuerPublicKey: publicKey, at: epoch + 1 },
    record = { status, revokedAt: epoch - 10 };
  const raw =
    type === ML_DSA_87[0]
      ? issueOCSP(request.raw, {
          issuer,
          issuerPublicKey: publicKey,
          privateKey,
          records: new Map([['7', record]]),
          thisUpdate: epoch,
          clock: { read: () => ({ genTime: epoch }) },
        })
      : uncheckedOCSPResponse(request.raw, {
          issuerPublicKey: publicKey,
          algorithm: algID(identifier),
          signResponse: (tbs) => sign(null, tbs, privateKey),
          record,
          thisUpdate: epoch,
        });
  return { raw, options };
}
for (const status of ['GOOD', 'REVOKED'])
  test('an SLH-DSA OCSP response with ' + status + ' decides no status', () => {
    const control = response(ML_DSA_87, status);
    assert.equal(verifyOCSP(control.raw, control.options).status, status);
    const other = response(SLH_DSA, status),
      result = verifyOCSP(other.raw, other.options);
    assert.notEqual(result.overall, 'VALID');
    assert.equal(conclusions.includes(result.status), false, result.status);
  });

test('a mirrored responder certificate with a composite key is UNSUPPORTED', () => {
  const { certificates } = load('raw-mtc-spki-parameters');
  const raw = (id) => Buffer.from(certificates[id].base64 ?? certificates[id], 'base64');
  assert.ok(parseCertificate(raw('mldsa87-responder')));
  assert.throws(() => parseCertificate(raw('composite-mldsa87-p384-responder')), {
    overall: 'UNSUPPORTED',
    code: 'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED',
  });
});

let f;
before(() => {
  if (opensslAvailable) f = fixture();
});
after(() => f?.close());
for (const [purpose, entry] of [
  ['SIGNER', 'signer'],
  ['TSA', 'tsa'],
])
  test(
    'an SLH-DSA CRL in retained CAdES material decides no status: ' + purpose,
    { skip: !opensslAvailable },
    () => {
      const run = (crl) =>
        validateCAdESMaterial({
          certificate: f[entry].der,
          certificates: [f.root.der, f[entry].der],
          crls: [crl],
          purpose,
          stateTime: epoch + 10,
          knowledgeTime: epoch + 60,
          policy: f.policy({ currentMaterial: undefined }),
        });
      const selected = f.crl({ thisUpdate: epoch + 20, nextUpdate: epoch + 100 });
      assert.equal(run(selected).overall, 'VALID');
      const fields = c.parseDER(selected).children[0].children.map((node) => node.raw);
      fields[1] = algID(SLH_DSA[1]);
      const tbs = c.seq(...fields),
        { privateKey } = generateKeyPairSync(SLH_DSA[0]);
      const result = run(c.seq(tbs, algID(SLH_DSA[1]), c.bit(sign(null, tbs, privateKey))));
      assert.notEqual(result.overall, 'VALID');
    },
  );
