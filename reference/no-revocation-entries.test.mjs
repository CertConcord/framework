import test from 'node:test';
import assert from 'node:assert/strict';
import { entryCases, matrix, pathConstraints, selectFault } from './no-revocation-fixtures.mjs';

// Every entry that a caller uses directly, with the RFC 9608 conflict in every certificate that
// the entry reads and in none. `results` is the result without a conflict. `roles` has the prefix
// of the reason for each certificate, or undefined for one whose extensions the entry does not read.
const expected = [
  {
    entries: ['validateCertificate'],
    roles: { leaf: 'TARGET' },
    results: { good: 'VALID', 'another fault': 'INVALID/CERTIFICATE_SIGNATURE' },
  },
  {
    entries: ['verifyMTC'],
    roles: { leaf: 'MTC' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/MTC_REVOKED',
      'another fault': 'INVALID/MTC_COSIGNATURE',
    },
  },
  {
    entries: ['verifyX5C'],
    roles: { leaf: 'X5C', 'intermediate CA': 'X5C', 'selected root': 'X5C' },
    results: { good: 'VALID', 'another fault': 'INVALID/X5C_PIN' },
  },
  {
    entries: ['verifiedChain'],
    roles: {
      leaf: 'KEY_ATTESTATION',
      'intermediate CA': 'KEY_ATTESTATION',
      'selected root': 'KEY_ATTESTATION',
    },
    results: {
      good: 'VALID',
      'leaf revoked': 'INVALID/KEY_ATTESTATION_STATUS',
      'intermediate CA revoked': 'INVALID/KEY_ATTESTATION_STATUS',
      unknown: 'INVALID/KEY_ATTESTATION_STATUS',
    },
  },
  {
    entries: ['attestationPathReason'],
    roles: {
      leaf: 'KEY_ATTESTATION',
      'intermediate CA': 'KEY_ATTESTATION',
      'selected root': undefined,
    },
    results: {
      good: 'VALID',
      'leaf revoked': 'INVALID/KEY_ATTESTATION_REVOKED',
      'intermediate CA revoked': 'INVALID/KEY_ATTESTATION_REVOKED',
      unknown: 'UNDECIDED/STATUS_UNKNOWN',
      'not configured': 'UNDECIDED/STATUS_MISSING',
      'no trust anchor': 'UNDECIDED/TRUST_ANCHOR_MISSING',
    },
  },
  {
    entries: ['validateMdocCertificate'],
    roles: { leaf: 'MDOC' },
    results: { good: 'VALID', 'another fault': 'INVALID/CERTIFICATE_SIGNATURE' },
  },
  {
    entries: ['verifyIssuerSigned'],
    roles: { leaf: 'MDOC' },
    results: { good: 'VALID', 'another fault': 'INVALID/MDOC_DOCTYPE' },
  },
  {
    entries: ['verifyTimestampToken, CERTCONCORD-PQ', 'verifyTimestampToken, EXTERNAL-RFC3161'],
    roles: { leaf: 'TSA' },
    results: {
      good: 'VALID',
      'revoked before the token': 'INVALID/TSA_TIME_OR_REVOCATION',
      'another fault': 'INVALID/TSA_REQUEST_BINDING',
    },
  },
  {
    entries: ['verifyTimestampToken, token outside the selected profile'],
    roles: { leaf: 'TSA' },
    results: {
      good: 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED',
      'another fault': 'INVALID/CMS_SIGNERS',
    },
  },
  {
    entries: [
      'verifyERSPreservation, CERTCONCORD-PQ, status of the last layer',
      'verifyERSOriginalProof, CERTCONCORD-PQ, status of the same layer',
      'verifyXMLERSPreservation, CERTCONCORD-PQ, status of the last layer',
      'verifyERSPreservation, EXTERNAL-RFC3161, status of the last layer',
      'verifyERSOriginalProof, EXTERNAL-RFC3161, status of the same layer',
      'verifyXMLERSPreservation, EXTERNAL-RFC3161, status of the last layer',
    ],
    roles: { 'first layer': 'TSA' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/EXAMPLE_REVOKED',
      missing: 'INDETERMINATE/EXAMPLE_MISSING',
      unsupported: 'UNSUPPORTED/EXAMPLE_UNSUPPORTED',
      'another fault': 'INVALID/TSA_REQUEST_BINDING',
    },
  },
  {
    entries: [
      'verifyERS, CERTCONCORD-PQ',
      'verifyXMLERS, CERTCONCORD-PQ',
      'verifyERS, EXTERNAL-RFC3161',
      'verifyXMLERS, EXTERNAL-RFC3161',
    ],
    roles: { leaf: 'TSA' },
    results: { good: 'VALID', 'another fault': 'INVALID/TSA_REQUEST_BINDING' },
  },
  {
    entries: ['verifyClassicalCMS, signature timestamp'],
    roles: { leaf: 'TSA' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/EXAMPLE_REVOKED',
      missing: 'INDETERMINATE/EXAMPLE_MISSING',
      unsupported: 'UNSUPPORTED/EXAMPLE_UNSUPPORTED',
    },
  },
  {
    entries: ['ArchiveRenewalCoordinator.reconcile'],
    roles: { leaf: 'TSA' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/EXAMPLE_REVOKED',
      missing: 'INDETERMINATE/EXAMPLE_MISSING',
    },
  },
  {
    entries: ['validateCAdESMaterial, SIGNER'],
    roles: { leaf: 'TARGET', 'selected root': 'CADES_ROOT' },
    results: {
      good: 'VALID/CADES_MATERIAL_VALID',
      revoked: 'INVALID/CADES_CERTIFICATE_REVOKED',
      missing: 'INDETERMINATE/CADES_CRL_MISSING',
    },
  },
  {
    entries: ['validateCAdESMaterial, TSA'],
    roles: { leaf: 'TSA', 'selected root': 'CADES_ROOT' },
    results: {
      good: 'VALID/CADES_MATERIAL_VALID',
      revoked: 'INVALID/CADES_CERTIFICATE_REVOKED',
      missing: 'INDETERMINATE/CADES_CRL_MISSING',
    },
  },
  {
    entries: ['TimestampResponseVerifier'],
    roles: { leaf: 'TSA', 'selected root': 'CADES_ROOT' },
    results: {
      good: 'VALID/TSP_VALID',
      revoked: 'INVALID/CADES_CERTIFICATE_REVOKED',
      'revoked during the interval of the token': 'INVALID/CADES_CERTIFICATE_REVOKED',
      missing: 'INDETERMINATE/CADES_CRL_MISSING',
    },
  },
  {
    entries: ['verifyCAdES, level T'],
    roles: { leaf: 'TARGET', 'timestamp certificate': 'TSA' },
    results: {
      good: 'VALID/CADES_VALID',
      'other certificate revoked': 'INVALID/CADES_CERTIFICATE_REVOKED',
    },
  },
  {
    entries: ['verifyPAdES, level T'],
    roles: { leaf: 'TARGET', 'timestamp certificate': 'TSA' },
    results: {
      good: 'VALID/PADES_VALID',
      'other certificate revoked': 'INVALID/CADES_CERTIFICATE_REVOKED',
    },
  },
  {
    entries: ['identityCRLValidator'],
    roles: { leaf: 'TARGET', 'issuer certificate': 'ISSUER' },
    results: {
      good: 'VALID',
      revoked: 'REVOKED/CRL_REVOKED',
      'expired list': 'STALE/CRL_STALE',
      'list too old': 'INVALID/IDENTITY_CRL_FRESHNESS',
    },
  },
  {
    entries: ['admitDocumentRecipient'],
    roles: { leaf: 'MTC' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/DOCUMENT_RECIPIENT_STATUS_REVOKED',
      missing: 'INDETERMINATE/DOCUMENT_RECIPIENT_STATUS_UNKNOWN',
      unsupported: 'UNSUPPORTED/DOCUMENT_RECIPIENT_STATUS_UNSUPPORTED',
    },
  },
  {
    entries: ['admitDocumentRecipient, X.509 certificate'],
    roles: { leaf: 'TARGET' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/DOCUMENT_RECIPIENT_STATUS_REVOKED',
      missing: 'INDETERMINATE/DOCUMENT_RECIPIENT_STATUS_UNKNOWN',
      unsupported: 'UNSUPPORTED/DOCUMENT_RECIPIENT_STATUS_UNSUPPORTED',
    },
  },
  {
    entries: ['verifyPreservedDocument, historical authorization'],
    roles: { leaf: 'MTC', 'certificate of the archive timestamp': 'TSA' },
    results: {
      good: 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
      revoked: 'INVALID/ECP_STATUS_REVOKED',
      missing: 'INDETERMINATE/ECP_STATUS_UNKNOWN',
      'good, archive authority revoked': 'INVALID/EXAMPLE_REVOKED',
    },
  },
];

// The views and the overall result of a preserved document agree.
const inspect = ({ entry, where, status, result, overall }) => {
  if (overall) assert.equal(overall, result.overall, `${entry} | ${where} | ${status}`);
};
test('a certificate with the conflict is refused at every entry', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await matrix(entryCases(), expected, { inspect });
});
for (const name of pathConstraints)
  test(`${name}, not marked critical, is unsupported at every entry that reads it`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    t.after(() => selectFault('noRevAvail'));
    selectFault(name);
    // Adding a timestamp to a CAdES or PAdES signature already verifies it, so no such signature
    // is made. path-constraints.test.mjs has the cases without a timestamp.
    const signature = (entry) => /^verify[CP]AdES/.test(entry);
    await matrix(
      (async function* () {
        for await (const row of entryCases()) if (!signature(row.entry)) yield row;
      })(),
      expected.filter(({ entries }) => !entries.some(signature)),
      { inspect },
    );
  });
