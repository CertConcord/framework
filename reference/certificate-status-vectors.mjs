import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createAuthorityResolver } from './authority-history.mjs';
import { dcbor, decodeCBOR, keyID } from './core.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { loadMtc08CmsVectorCorpus, packageVerifierOutcome } from './mtc08-cms-vectors.mjs';
import { parseCertificate } from './pki.mjs';
import { readControl } from './state.mjs';
import { loadTrust } from './verify-vectors.mjs';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// The historical verdict of the GOOD rows, before the classical tier deadlines (S2).
const historicalGood = Object.freeze(['VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED']);

function versionCases(original, executedAt) {
  const omitted = { ...original };
  delete omitted.schemaVersion;
  const revoked = { ...original, status: 'REVOKED', effectiveTime: executedAt };
  const malformed = ['INVALID', 'ECP_STATUS_SCHEMA'];
  return {
    // The base package's ES256 activation assertion has no post-quantum time evidence before
    // the tier A deadline (S2). The fourth value is the verdict published before that rule.
    good: [original, 'INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE', historicalGood],
    revoked: [revoked, 'INVALID', 'ECP_STATUS_REVOKED'],
    unknown: [{ ...original, status: 'FUTURE_STATUS' }, 'INDETERMINATE', 'ECP_STATUS_UNKNOWN'],
    nonText: [{ ...original, status: 7 }, ...malformed],
    omitted: [omitted, ...malformed],
    wrong: [{ ...original, schemaVersion: 2 }, ...malformed],
    text: [{ ...original, schemaVersion: '1' }, ...malformed],
    wrongRevoked: [{ ...revoked, schemaVersion: 2 }, ...malformed],
  };
}

function timeCases(original, executedAt) {
  const invalid = ['INVALID', 'ECP_STATUS_REVOCATION_TIME'];
  const future = { ...original, status: 'FUTURE_STATUS' };
  const revoked = { ...original, status: 'REVOKED' };
  return {
    goodTimes: [
      { ...original, effectiveTime: executedAt, compromiseStart: 0 },
      'INDETERMINATE',
      'CLASSICAL_DEADLINE_NO_POE',
      historicalGood,
    ],
    goodText: [{ ...original, effectiveTime: String(executedAt) }, ...invalid],
    goodBoolean: [{ ...original, compromiseStart: false }, ...invalid],
    unknownInteger: [{ ...future, compromiseStart: executedAt }, 'INDETERMINATE', 'ECP_STATUS_UNKNOWN'],
    unknownText: [{ ...future, compromiseStart: String(executedAt) }, ...invalid],
    missingEffective: [revoked, ...invalid],
    badEffective: [{ ...revoked, effectiveTime: String(executedAt) }, ...invalid],
    badCompromise: [{ ...revoked, effectiveTime: executedAt, compromiseStart: null }, ...invalid],
  };
}

export function runCertificateStatusVectors(createVerifier) {
  runCases(
    createVerifier,
    './vectors/certificate-status-versions.json',
    '38152e96c39a15058d9cc406be41b49d454a1b795701de6fc5e4a713c2eff0dd',
    versionCases,
  );
  runCases(
    createVerifier,
    './vectors/certificate-status-times.json',
    '0d8ecce67565ad3d45dd37e6ebeff6281d09e1c95978dc62f27aa27973104a6c',
    timeCases,
  );
}

// Replace only the refreshable status leaf. The document, MTC certificate, activation
// evidence and timestamp remain the original signed MTC -08 corpus bytes.
function runCases(createVerifier, path, digest, expectedCases) {
  const raw = readFileSync(new URL(path, import.meta.url));
  assert.equal(sha256(raw), digest);
  const vector = JSON.parse(raw);
  const corpus = loadMtc08CmsVectorCorpus();
  const entry = corpus.manifest.documents.find((row) => row.id === vector.base);
  const bytes = corpus.read(entry.bytes);
  assert.equal(sha256(bytes), vector.baseSHA256);
  const bundle = decodeCBOR(bytes);
  const trust = loadTrust(corpus, entry.trust);
  const { authorities } = corpus.config(entry.trust);
  const previous = authorities.find(
    (a) => a.roles.includes('STATUS_AUTHORITY') && a.certificate.equals(trust.statusCertificate),
  );
  const certificate = Buffer.from(vector.signer, 'base64');
  // The test policy appoints a separate status-only signer for the original scope
  // and times. The signed statement cannot appoint its own signer.
  const appointment = {
    ...previous,
    certificate,
    roles: ['STATUS_AUTHORITY'],
    status: { ...previous.status, authorityID: keyID(parseCertificate(certificate).publicKey) },
  };
  trust.statusCertificate = certificate;
  trust.authorityResolver = createAuthorityResolver({
    trustDomainID: trust.trustDomainID,
    authorities: [...authorities, appointment],
  });
  const verifier = createVerifier({ format: entry.format, trust });
  const payload = (type) => bundle.objects.find((obj) => obj.type === type).payload;
  const original = readControl(payload('CertificateStatus'), 'CertificateStatus', previous.certificate);
  const { executedAt } = readControl(payload('ExecutionReceipt'), 'ExecutionReceipt', trust.receiptCertificate);
  const cases = expectedCases(original, executedAt);
  assert.deepEqual(Object.keys(vector.controls).sort(), Object.keys(cases).sort());
  for (const [id, [expected, overall, reason]] of Object.entries(cases)) {
    const signed = Buffer.from(vector.controls[id], 'base64');
    const body = readControl(signed, 'CertificateStatus', certificate);
    assert.deepEqual(dcbor(body), dcbor(expected), id);
    function check(control, outcome, code) {
      const packet = createEvidencePackage(
        bundle.plan.profile,
        bundle.objects.map((obj) =>
          obj.type === 'CertificateStatus' ? evidenceLeaf(obj.type, control) : obj,
        ),
      );
      assert.deepEqual(packageVerifierOutcome(packet, trust), {
        overall: outcome === 'VALID' ? 'VALID_UNDER_POLICY' : outcome,
        reason: code,
      }, id);
      const result = verifier.verify(dcbor(packet));
      assert.equal(result.overall, outcome, id);
      assert.equal(result.reason, code, id);
      // A deadline result is ranked before the status dimension is reported.
      if (code === 'CLASSICAL_DEADLINE_NO_POE') assert.equal(result.dimensions.status, undefined, id);
      else assert.equal(result.dimensions.status.overall, outcome, id);
      if (code === 'ECP_STATUS_REVOCATION_TIME') {
        // Missing proof must not mask an authenticated, malformed status.
        const objects = packet.objects.filter((obj) => obj.type !== 'DocumentTimestamp');
        assert.equal(objects.length, packet.objects.length - 1);
        const missing = verifier.verify(dcbor({ ...packet, objects }));
        assert.equal(missing.overall, 'INVALID', id);
        assert.equal(missing.reason, code, id);
      }
    }
    check(signed, overall, reason);
    const damaged = Buffer.from(signed);
    damaged[damaged.length - 1] ^= 1;
    check(damaged, 'INVALID', 'CMS_SIGNATURE');
  }
}
