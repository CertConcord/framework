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

// Replace only the refreshable status leaf. The document, MTC certificate, activation
// evidence and timestamp remain the original signed MTC -08 corpus bytes.
export function runCertificateStatusVectors(createVerifier) {
  const raw = readFileSync(new URL('./vectors/certificate-status-versions.json', import.meta.url));
  assert.equal(sha256(raw), '38152e96c39a15058d9cc406be41b49d454a1b795701de6fc5e4a713c2eff0dd');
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
  const omitted = { ...original };
  delete omitted.schemaVersion;
  const revoked = { ...original, status: 'REVOKED', effectiveTime: executedAt };
  const malformed = ['INVALID', 'ECP_STATUS_SCHEMA'];
  const cases = {
    good: [original, 'VALID', 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED'],
    revoked: [revoked, 'INVALID', 'ECP_STATUS_REVOKED'],
    unknown: [{ ...original, status: 'FUTURE_STATUS' }, 'INDETERMINATE', 'ECP_STATUS_UNKNOWN'],
    nonText: [{ ...original, status: 7 }, ...malformed],
    omitted: [omitted, ...malformed],
    wrong: [{ ...original, schemaVersion: 2 }, ...malformed],
    text: [{ ...original, schemaVersion: '1' }, ...malformed],
    wrongRevoked: [{ ...revoked, schemaVersion: 2 }, ...malformed],
  };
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
      assert.equal(result.dimensions.status.overall, outcome, id);
    }
    check(signed, overall, reason);
    const damaged = Buffer.from(signed);
    damaged[damaged.length - 1] ^= 1;
    check(damaged, 'INVALID', 'CMS_SIGNATURE');
  }
}
