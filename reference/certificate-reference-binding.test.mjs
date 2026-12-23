import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test, { after, before } from 'node:test';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as cades from './cades.mjs';
import { inspectAdESSignature } from './ades-cms.mjs';
import { O, attr, cmsView, fixture, opensslAvailable, resign } from './cades-fixtures.mjs';
import { signJWS, verifyJAdES } from './jose.mjs';
import { verifiedChain } from './key-attestation.mjs';
import { verifyExternalTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { requireStatusDecision } from './status-result.mjs';

const outcome = (run) => {
  try {
    run();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
};
const name = (value) => p.name(value);
const issuer = c.generate('ml-dsa-87'),
  signer = c.generate('ml-dsa-65');
const certificate = p.issueCertificate(
  {
    publicKey: signer.publicKey,
    subject: name('Synthetic signer'),
    issuer: name('Synthetic CA'),
    serial: 1,
  },
  issuer.privateKey,
);

test('JAdES checks x5t#o against the signing certificate when it is present', () => {
  const options = {
    certificate,
    context: { schemaVersion: 1 },
    simHash: c.random(64),
    policyHash: c.random(64),
  };
  const crit = [
    'certconcord_ctx',
    'certconcord_sim',
    'certconcord_policy',
    'certconcord_cert',
    'sigT',
  ];
  const header = {
    typ: 'JOSE',
    x5c: [certificate.toString('base64')],
    'x5t#S256': c.b64u(c.sha256(certificate)),
    certconcord_ctx: c.b64u(c.D('SignatureContext', options.context)),
    certconcord_sim: c.b64u(options.simHash),
    certconcord_policy: c.b64u(options.policyHash),
    certconcord_cert: c.b64u(c.sha512(certificate)),
    sigT: '2026-12-01T00:00:00Z',
    crit,
  };
  const verdict = (other, changes = {}, key = signer.publicKey) => {
    const token = signJWS(
      Buffer.from('Synthetic payload'),
      signer.privateKey,
      { ...header, ...(other === undefined ? {} : { 'x5t#o': other }), ...changes },
      {},
    );
    return outcome(() => verifyJAdES(token, key, options));
  };
  const digest = (hash, bytes = certificate) => c.b64u(createHash(hash).update(bytes).digest());
  assert.equal(verdict(undefined), 'VALID');
  assert.equal(verdict({ digAlg: 'sha-512', digVal: digest('sha512') }), 'VALID');
  assert.equal(verdict({ digAlg: 'sha-384', digVal: digest('sha384') }), 'VALID');
  for (const wrong of [
    { digAlg: 'sha-512', digVal: digest('sha512', Buffer.from('another certificate')) },
    { digAlg: 'sha-384', digVal: digest('sha512') },
    { digAlg: 'sha-512', digVal: createHash('sha512').update(certificate).digest('base64') },
    { digAlg: 'sha-512' },
    { digAlg: 'sha-512', digVal: digest('sha512'), extra: 1 },
    null,
    digest('sha512'),
    [],
  ])
    assert.equal(verdict(wrong), 'INVALID/JADES_BINDING', JSON.stringify(wrong));
  for (const digAlg of ['sha-256', 'SHA-512', 'S512', 'sha3-512'])
    assert.equal(
      verdict({ digAlg, digVal: digest('sha512') }),
      'UNSUPPORTED/JADES_CERTIFICATE_DIGEST_UNSUPPORTED',
      digAlg,
    );
  // An established binding failure is reported before an unsupported digest name.
  assert.equal(
    verdict({ digAlg: 'sha-256', digVal: '' }, { certconcord_sim: c.b64u(c.random(64)) }),
    'INVALID/JADES_BINDING',
  );
});

let f;
before(() => {
  if (opensslAvailable) f = fixture();
});
after(() => f?.close());
test(
  'ESSCertIDv2 admits SHA-256 with NULL parameters and refuses the encoded default',
  { skip: !opensslAvailable && 'OpenSSL is unavailable' },
  () => {
    const baseline = f.baseCMS(cades),
      sha256 = c.oid(O.sha256),
      nullParameters = Buffer.from('0500', 'hex');
    const verdict = (algorithm, hash = c.sha256(f.signer.der)) => {
      const signed = cmsView(baseline).signed.map((node) =>
        c.oidText(node.children[0]) === O.ess
          ? attr(O.ess, c.seq(c.seq(c.seq(...(algorithm ? [algorithm] : []), c.octet(hash)))))
          : node.raw,
      );
      const { overall, reason } = inspectAdESSignature(
        resign(baseline, signed, f.signer.privateKey),
        { content: f.content, profile: 'CADES' },
      );
      return `${overall}/${reason}`;
    };
    assert.equal(verdict(undefined), 'VALID/CADES_VALID');
    assert.equal(verdict(c.seq(sha256, nullParameters)), 'VALID/CADES_VALID');
    assert.equal(verdict(c.seq(sha256)), 'INVALID/CADES_SIGNING_CERTIFICATE_ENCODING');
    assert.equal(
      verdict(c.seq(sha256, nullParameters), c.sha256(f.root.der)),
      'INVALID/CADES_SIGNING_CERTIFICATE_BINDING',
    );
  },
);

test('an external timestamp token with an unselected digest carries a typed result', () => {
  const vectors = JSON.parse(
    readFileSync(new URL('./vectors/external-cms-container-shape.json', import.meta.url)),
  );
  const load = (entry) => Buffer.from(entry.derBase64, 'base64');
  const token = load(vectors.positiveToken),
    root = load(vectors.root);
  const digestAlgorithm = c.parseDER(token).children[1].children[0].children.at(-1).children[0]
    .children[2];
  const changed = Buffer.from(token),
    at = token.lastIndexOf(digestAlgorithm.raw);
  // SHA-256 becomes SHA3-256; the digest algorithm is refused before the signature is read.
  changed[at + digestAlgorithm.raw.indexOf(c.oid(O.sha256)) + c.oid(O.sha256).length - 1] = 8;
  assert.equal(
    c.oidText(
      c.parseDER(changed).children[1].children[0].children.at(-1).children[0].children[2]
        .children[0],
    ),
    '2.16.840.1.101.3.4.2.8',
  );
  assert.throws(
    () =>
      verifyExternalTimestampToken(changed, {
        imprint: c.sha256(load(vectors.content)),
        hashOID: O.sha256,
        certificate: load(vectors.tsa),
        issuerKey: new X509Certificate(root).publicKey,
        trustedIssuerName: p.parseCertificate(root).subject,
        at: 1800000040,
      }),
    { code: 'CMS_DIGEST_ALGORITHM', overall: 'INVALID' },
  );
});

test('a key attestation chain entry must be exactly one DER certificate', () => {
  const options = { roots: [certificate], status: () => ({}) };
  const code = (x5c) => {
    try {
      verifiedChain(x5c, options, 1800000000);
    } catch (error) {
      return error.code;
    }
  };
  assert.notEqual(code([certificate]), 'KEY_ATTESTATION_CHAIN_ENCODING');
  assert.equal(
    code([Buffer.concat([certificate, Buffer.from([0])])]),
    'KEY_ATTESTATION_CHAIN_ENCODING',
  );
});

test('a timestamp status callback cannot change the live trust certificate', () => {
  const live = Buffer.from(certificate);
  requireStatusDecision(
    (query) => {
      assert.deepEqual(query.certificate, certificate);
      query.certificate.fill(0);
      return { overall: 'VALID', reason: 'GOOD' };
    },
    { certificate: live, genTime: 1, stateTime: 1, knowledgeTime: 1 },
    'ERS_TSA_STATUS',
  );
  assert.deepEqual(live, certificate);
});
