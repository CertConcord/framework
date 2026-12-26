import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { issueMdoc, annexCPresent } from './mdoc.mjs';
import { encode, decode } from './cose.mjs';
import { publicJWK, thumbprint } from './jose.mjs';
import { PresentationVerifier, walletMdocPresentation } from './openid.mjs';
import { AnnexCVerifier } from './annex-verifier.mjs';
import { Journal } from './state.mjs';
import { assessIdentityStatus } from './identity.mjs';
import { identityProfiles } from './identity-profiles.mjs';
import { issueIACA, issueMdocCertificate } from './mdoc-pki.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';

// A PER_CREDENTIAL status source must be able to tell two issuances apart even when the
// presentation discloses identical values. A and B below differ only in holder key, salts
// and validity; the issuer has revoked A individually.
const ec = () => c.generate('ec', { classicalException: ISO_18013_IDENTITY });
const rootKey = ec(),
  root = issueIACA({
    publicKey: rootKey.publicKey,
    privateKey: rootKey.privateKey,
    subject: p.name('Synthetic IACA'),
    serial: 1,
    issuerAltName: 'https://synthetic.example',
    crlURL: 'https://synthetic.example/crl',
  }),
  roots = [new X509Certificate(root)];
const entity = (label, serial, reader = false) => {
  const k = ec();
  return {
    ...k,
    certificate: issueMdocCertificate({
      publicKey: k.publicKey,
      subject: p.name(label),
      serial,
      issuerCertificate: root,
      issuerKey: rootKey.privateKey,
      reader,
    }),
  };
};
const government = entity('Synthetic identity issuer', 2),
  reader = entity('Synthetic identity reader', 4, true);
const profile = {
  ...identityProfiles.custom,
  statusMode: 'PER_CREDENTIAL',
  maxCredentialLifetime: 86400,
};
const NS = 'org.example.identity.1',
  MS = 'org.example.membership.1',
  issuerID = 'https://government.example',
  origin = 'https://reader.example';
const narrow = [
  [NS, 'family_name'],
  [NS, 'given_name'],
];
const wide = [...narrow, [MS, 'member_id']];

const issue = (memberID, extra) => {
  const holder = ec(),
    at = Date.now(),
    // issueMdoc reads the clock again and refuses a validFrom before that second.
    clock = mock.method(Date, 'now', () => at),
    t = c.now();
  let credential;
  try {
    credential = issueMdoc({
      claims: { family_name: 'Applicant', given_name: 'Synthetic' },
      additionalNamespaces: { [MS]: { member_id: memberID } },
      certificateProfile: profile.certificateProfile,
      holderJWK: publicJWK(holder.publicKey),
      privateKey: government.privateKey,
      certificate: government.certificate,
      docType: profile.docType,
      namespace: NS,
      validFrom: t,
      validUntil: t + 3600 + extra,
    });
  } finally {
    clock.mock.restore();
  }
  // The issuer's own record of this issuance: SHA-256 of the signed MSO payload.
  const msoDigest = c.sha256(decode(credential).get('issuerAuth')[2]);
  return { holder, credential, msoDigest, memberID };
};

// The same issuance with its ECDSA issuerAuth signature rewritten to (r, n - s). Anyone can
// do this without the issuer key; the result still verifies.
const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
function rewriteSignature({ credential, ...rest }) {
  const signed = decode(credential),
    auth = [...signed.get('issuerAuth')],
    sig = auth[3],
    s = BigInt('0x' + sig.subarray(32).toString('hex'));
  auth[3] = Buffer.concat([
    sig.subarray(0, 32),
    Buffer.from((N - s).toString(16).padStart(64, '0'), 'hex'),
  ]);
  signed.set('issuerAuth', auth);
  return { ...rest, credential: encode(signed) };
}

// Issuer-side status source. It answers from the issuer-signed binding when the verifier
// provides one; otherwise it can only match disclosed values, which A and B share, and it
// then answers for the latest issuance with those values.
function statusSource(issuances, revoked, { echo = true, validity = true } = {}) {
  const calls = [];
  const validateIdentityStatus = async (input) => {
    calls.push(input);
    const id = input.credential?.msoDigest?.toString('hex');
    let record;
    if (id) record = issuances.find((x) => x.msoDigest.toString('hex') === id);
    else {
      const member = input.namespaces?.[MS]?.member_id;
      record = issuances.findLast((x) => member === undefined || x.memberID === member);
    }
    const t = c.now();
    return {
      status: 'GOOD',
      thisUpdate: t - 10,
      nextUpdate: t + 600,
      evidenceHash: Buffer.alloc(64, 7),
      coverage: 'ISSUER_AND_CREDENTIAL',
      credentialStatus: record && !revoked.includes(record) ? 'GOOD' : 'REVOKED',
      ...(echo && input.credential ? { credentialDigest: input.credential.digest } : {}),
      ...(validity ? { validUntil: t + 300 } : {}),
    };
  };
  return { calls, validateIdentityStatus };
}

const transports = {
  async openid(source, label, issued, paths) {
    const journal = new Journal();
    try {
      const verifier = new PresentationVerifier({
        baseURL: origin + '/ra',
        journal,
        privateKey: reader.privateKey,
        certificate: reader.certificate,
        issuerRegistry: new Map([[issuerID, issuerEntry(source)]]),
        trustRoots: roots,
      });
      const sessionID = 'session-' + label;
      const request = verifier.request({
        sessionID,
        origin,
        identityIssuerID: issuerID,
        requestBindingHash: c.random(64),
        claims: paths,
        mode: 'dc_api.jwt',
      });
      const response = await walletMdocPresentation(request.signed, {
        credential: c.b64u(issued.credential),
        holderKey: issued.holder.privateKey,
        verifierRoots: roots,
        origin,
        docType: profile.docType,
        namespace: NS,
        namespaces: [...new Set(paths.map((x) => x[0]))],
      });
      assert(journal.get('vp', request.id).value.privateKey);
      await verifier.response(request.id, response.response, { sessionID, mode: 'dc_api.jwt' });
      // The one-time response decryption key leaves the row with REQUESTED.
      assert.equal(journal.get('vp', request.id).value.privateKey, undefined);
      return journal.get('vp', request.id).value.result;
    } finally {
      journal.close();
    }
  },
  async annexC(source, label, issued, paths) {
    const journal = new Journal();
    try {
      const verifier = new AnnexCVerifier({
        journal,
        privateKey: reader.privateKey,
        certificate: reader.certificate,
        issuerRegistry: new Map([[issuerID, issuerEntry(source)]]),
        trustRoots: roots,
      });
      const sessionID = 'session-' + label;
      const request = verifier.request({
        sessionID,
        origin,
        identityIssuerID: issuerID,
        requestBindingHash: c.random(64),
        claims: paths,
      });
      const response = await annexCPresent(request.request, {
        origin,
        credential: issued.credential,
        holderKey: issued.holder.privateKey,
        readerPublicKey: reader.publicKey,
        readerCertificate: reader.certificate,
        readerCertificateProfile: profile.certificateProfile,
      });
      assert(journal.get('annex-c', request.id).value.privateKey);
      const result = await verifier.response(request.id, response, { sessionID, origin });
      assert.equal(journal.get('annex-c', request.id).value.privateKey, undefined);
      return result;
    } finally {
      journal.close();
    }
  },
};
const issuerEntry = (source) => ({
  publicKey: government.publicKey,
  certificate: government.certificate,
  identityProfile: profile,
  validateIdentityStatus: source.validateIdentityStatus,
});

async function outcome(run) {
  try {
    const r = await run();
    return { state: r.state, credentialStatus: r.statusAssessment?.credentialStatus, result: r };
  } catch (error) {
    return { error: error.code ?? error.message };
  }
}
const record = (name, fields) =>
  console.log('identity-binding ' + JSON.stringify({ name, ...fields }));

for (const [transport, present] of Object.entries(transports)) {
  test(`${transport}: PER_CREDENTIAL status rejects revoked A and accepts B with equal disclosed values`, async () => {
    const A = issue('member-001', 0),
      B = issue('member-001', 600);
    const source = statusSource([A, B], [A]);
    const a = await outcome(() => present(source, 'A', A, narrow)),
      b = await outcome(() => present(source, 'B', B, narrow));
    const strip = ({ at, ...rest }) => rest;
    const argsEqual =
      source.calls.length === 2 &&
      JSON.stringify(strip(source.calls[0])) === JSON.stringify(strip(source.calls[1]));
    record(`${transport} identical-values`, {
      A: a.state ?? a.error,
      B: b.state ?? b.error,
      callbackArgsEqualExceptAt: argsEqual,
      callbackInputKeys: Object.keys(source.calls[0] ?? {}).sort(),
    });
    assert.equal(a.error, 'IDENTITY_INDIVIDUAL_STATUS_REQUIRED');
    assert.equal(b.state, 'PRESENTED');
    assert.equal(b.credentialStatus, 'GOOD');
    assert.equal(argsEqual, false);
  });

  test(`${transport}: the status source is asked about the current time`, async () => {
    const B = issue('member-006', 0),
      source = statusSource([B], []),
      before = c.now(),
      b = await outcome(() => present(source, 'B-time', B, narrow)),
      after = c.now();
    assert.equal(b.state, 'PRESENTED');
    assert.equal(source.calls.length, 1);
    const { at } = source.calls[0];
    assert(before <= at && at <= after, `${before} <= ${at} <= ${after}`);
  });

  test(`${transport}: the status binding names the issuer-signed MSO, validity and holder key`, async () => {
    const B = issue('member-002', 0),
      source = statusSource([B], []);
    const b = await outcome(() => present(source, 'B', B, narrow));
    const binding = source.calls[0]?.credential;
    record(`${transport} binding-contents`, {
      B: b.state ?? b.error,
      bindingKeys: binding ? Object.keys(binding).sort() : null,
      assessmentRecordsDigest: Boolean(
        binding && b.result?.statusAssessment?.credentialDigest?.equals(binding.digest),
      ),
    });
    assert.equal(b.state, 'PRESENTED');
    assert(binding, 'callback received no credential binding');
    assert.equal(binding.docType, profile.docType);
    assert(binding.msoDigest.equals(B.msoDigest));
    assert.equal(binding.holderThumbprint, thumbprint(publicJWK(B.holder.publicKey)));
    assert.equal(binding.validUntil - binding.validFrom, 3600);
    assert.equal(binding.digest.length, 64);
    assert(b.result.statusAssessment.credentialDigest.equals(binding.digest));
  });

  test(`${transport}: a rewritten issuerAuth signature keeps the revoked issuance's binding`, async () => {
    const A = issue('member-003', 0),
      source = statusSource([A], [A]);
    const rewritten = rewriteSignature(A);
    assert(!rewritten.credential.equals(A.credential));
    const a = await outcome(() => present(source, 'A-rewritten', rewritten, narrow));
    record(`${transport} rewritten-signature`, { A: a.state ?? a.error });
    assert.equal(a.error, 'IDENTITY_INDIVIDUAL_STATUS_REQUIRED');
  });

  test(`${transport}: a PER_CREDENTIAL result that does not return the binding digest is rejected`, async () => {
    const B = issue('member-004', 0),
      source = statusSource([B], [], { echo: false });
    const b = await outcome(() => present(source, 'B-no-digest', B, narrow));
    record(`${transport} missing-digest`, { B: b.state ?? b.error });
    assert.equal(b.error, 'IDENTITY_STATUS_CREDENTIAL_BINDING');
  });

  test(`${transport}: a PER_CREDENTIAL result without validUntil is rejected`, async () => {
    const B = issue('member-005', 0),
      source = statusSource([B], [], { validity: false });
    const b = await outcome(() => present(source, 'B-no-valid-until', B, narrow));
    record(`${transport} missing-valid-until`, { B: b.state ?? b.error });
    assert.equal(b.error, 'IDENTITY_STATUS_VALID_UNTIL');
  });

  test(`${transport}: control with member_id requested still rejects A and accepts B`, async () => {
    const A = issue('member-A', 0),
      B = issue('member-B', 600);
    const source = statusSource([A, B], [A]);
    const a = await outcome(() => present(source, 'A-control', A, wide)),
      b = await outcome(() => present(source, 'B-control', B, wide));
    record(`${transport} member-id-control`, { A: a.state ?? a.error, B: b.state ?? b.error });
    assert.equal(a.error, 'IDENTITY_INDIVIDUAL_STATUS_REQUIRED');
    assert.equal(b.state, 'PRESENTED');
  });
}

// DCP-draft-03 section 15: an issuer-certificate result says nothing about the individual
// credential, so outside PER_CREDENTIAL a GOOD credentialStatus requires coverage
// ISSUER_AND_CREDENTIAL. The first row is the Labs coverage-label case P1.
const coverageAt = c.now(),
  coverageMSO = new Map([
    [
      'validityInfo',
      new Map([
        ['validFrom', { value: new Date((coverageAt - 60) * 1000).toISOString() }],
        ['validUntil', { value: new Date((coverageAt + 3600) * 1000).toISOString() }],
      ]),
    ],
  ]),
  issuerAndValidity = { statusMode: 'ISSUER_AND_VALIDITY', maxCredentialLifetime: 86400 };
function assessCoverage(coverage, credentialStatus) {
  try {
    const a = assessIdentityStatus(
      {
        status: 'GOOD',
        thisUpdate: coverageAt - 10,
        nextUpdate: coverageAt + 300,
        evidenceHash: Buffer.alloc(64, 7),
        coverage,
        credentialStatus,
      },
      issuerAndValidity,
      coverageMSO,
      coverageAt,
    );
    return { outcome: 'ACCEPTED', coverage: a.coverage, credentialStatus: a.credentialStatus };
  } catch (error) {
    return { outcome: 'REJECTED', code: error.code ?? error.message };
  }
}
for (const [coverage, credentialStatus, expected] of [
  ['ISSUER_CERTIFICATE', 'GOOD', { outcome: 'REJECTED', code: 'IDENTITY_STATUS_COVERAGE' }],
  [
    'ISSUER_CERTIFICATE',
    'NOT_PROVIDED',
    { outcome: 'ACCEPTED', coverage: 'ISSUER_CERTIFICATE', credentialStatus: 'NOT_PROVIDED' },
  ],
  [
    'ISSUER_AND_CREDENTIAL',
    'GOOD',
    { outcome: 'ACCEPTED', coverage: 'ISSUER_AND_CREDENTIAL', credentialStatus: 'GOOD' },
  ],
  [
    'ISSUER_AND_CREDENTIAL',
    'NOT_PROVIDED',
    { outcome: 'ACCEPTED', coverage: 'ISSUER_AND_CREDENTIAL', credentialStatus: 'NOT_PROVIDED' },
  ],
  ['ISSUER_CERTIFICATE', 'REVOKED', { outcome: 'REJECTED', code: 'IDENTITY_CREDENTIAL_REVOKED' }],
])
  test(`ISSUER_AND_VALIDITY status: coverage ${coverage} with credentialStatus ${credentialStatus}`, () => {
    const actual = assessCoverage(coverage, credentialStatus);
    console.log(
      'identity-binding ' +
        JSON.stringify({ name: `coverage ${coverage} ${credentialStatus}`, expected, actual }),
    );
    assert.deepEqual(actual, expected);
  });

// PER_CREDENTIAL takes the validity of the individual result from the status source; without
// it the assessment would fall back to the issuer-status nextUpdate.
const perCredentialDigest = Buffer.alloc(64, 9);
function assessPerCredential(update) {
  try {
    const a = assessIdentityStatus(
      {
        status: 'GOOD',
        thisUpdate: coverageAt - 10,
        nextUpdate: coverageAt + 600,
        evidenceHash: Buffer.alloc(64, 7),
        coverage: 'ISSUER_AND_CREDENTIAL',
        credentialStatus: 'GOOD',
        credentialDigest: perCredentialDigest,
        ...update,
      },
      { ...issuerAndValidity, statusMode: 'PER_CREDENTIAL' },
      coverageMSO,
      coverageAt,
      { digest: perCredentialDigest },
    );
    return { outcome: 'ACCEPTED', validUntil: a.validUntil - coverageAt };
  } catch (error) {
    return { outcome: 'REJECTED', code: error.code ?? error.message };
  }
}
const validUntilRejected = { outcome: 'REJECTED', code: 'IDENTITY_STATUS_VALID_UNTIL' };
for (const [name, update, expected] of [
  ['omitted', {}, validUntilRejected],
  ['at the check time', { validUntil: coverageAt }, validUntilRejected],
  ['not an integer', { validUntil: String(coverageAt + 300) }, validUntilRejected],
  ['fractional', { validUntil: coverageAt + 300.5 }, validUntilRejected],
  ['before nextUpdate', { validUntil: coverageAt + 300 }, { outcome: 'ACCEPTED', validUntil: 300 }],
])
  test(`PER_CREDENTIAL status: validUntil ${name}`, () => {
    const actual = assessPerCredential(update);
    console.log(
      'identity-binding ' + JSON.stringify({ name: `validUntil ${name}`, expected, actual }),
    );
    assert.deepEqual(actual, expected);
  });
