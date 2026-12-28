import test from 'node:test';
import assert from 'node:assert/strict';
import { matrix, packageCases, selectFault } from './no-revocation-fixtures.mjs';

// Every package entry with every status answer, and with the RFC 9608 conflict in every
// certificate that has one and in none. `results` is the result without a conflict and `roles`
// the prefix of the reason for each certificate.
const expected = [
  {
    entries: ['CMS package, MTC certificate', 'CMS package, MTC certificate, with a timestamp'],
    roles: { leaf: 'MTC' },
    results: {
      good: 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
      revoked: 'INVALID/ECP_STATUS_REVOKED',
      missing: 'INDETERMINATE/ECP_MISSING_OBJECT',
      unsupported: 'UNSUPPORTED/ECP_STATUS_UNSUPPORTED',
      'revoked, no registration authorization': 'INVALID/ECP_STATUS_REVOKED',
      'good, another issuer key': 'INVALID/ISSUANCE_SCOPE',
    },
  },
  {
    entries: ['CMS package, MTC certificate of an organization, with a timestamp'],
    roles: { leaf: 'MTC' },
    results: {
      good: 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
      revoked: 'INVALID/ECP_STATUS_REVOKED',
      missing: 'INDETERMINATE/ECP_MISSING_OBJECT',
      unsupported: 'UNSUPPORTED/ECP_STATUS_UNSUPPORTED',
      'revoked at the later time': 'INVALID/ECP_STATUS_REVOKED',
      'revoked, no registration authorization': 'INVALID/ECP_STATUS_REVOKED',
      'good, another issuer key': 'INVALID/ISSUANCE_SCOPE',
    },
  },
  {
    entries: ['CMS package, document timestamp'],
    roles: { 'timestamp certificate': 'TSA' },
    results: {
      good: 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
      revoked: 'INVALID/EXAMPLE_REVOKED',
      missing: 'INDETERMINATE/EXAMPLE_MISSING',
      unsupported: 'UNSUPPORTED/EXAMPLE_UNSUPPORTED',
      'good, document certificate revoked at the later time': 'INVALID/ECP_STATUS_REVOKED',
      'good, no document certificate status': 'INDETERMINATE/ECP_MISSING_OBJECT',
    },
  },
  {
    entries: ['CMS package, X.509 certificate'],
    roles: { leaf: 'TARGET' },
    results: {
      good: 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
      revoked: 'INVALID/ECP_STATUS_REVOKED',
      missing: 'INDETERMINATE/ECP_MISSING_OBJECT',
      unsupported: 'UNSUPPORTED/ECP_STATUS_UNSUPPORTED',
      'revoked, no registration authorization': 'INVALID/ECP_STATUS_REVOKED',
      'good, another issuer key': 'INVALID/ISSUANCE_SCOPE',
    },
  },
  {
    entries: ['organization delegation, X.509 certificate'],
    roles: { leaf: 'TARGET', 'issuer certificate': 'ISSUER' },
    results: {
      good: 'VALID/ORG_VALID',
      revoked: 'INVALID/STATUS_REVOKED',
      missing: 'INDETERMINATE/ORG_CERTIFICATE_STATUS_MISSING',
      unsupported: 'UNSUPPORTED/STATUS_UNSUPPORTED',
      'good, seal authority revoked': 'INVALID/EXAMPLE_REVOKED',
    },
  },
  {
    entries: ['verifyDocumentEvidence'],
    roles: { 'timestamp certificate': 'TSA' },
    results: { good: 'VALID' },
  },
  {
    entries: ['verifyPersonalMdoc'],
    roles: { leaf: 'X5C', 'selected root': 'X5C' },
    results: {
      good: 'VALID',
      revoked: 'INVALID/STATUS_LIST_REVOKED',
      'good, another issuer key': 'INVALID/MDOC_ISSUER_KEY',
      'good, but stale': 'INDETERMINATE/STATUS_LIST_STALE',
    },
  },
  ...[
    [['mdoc package', 'mdoc package, current status'], {}],
    [
      ['mdoc package with a timestamp', 'mdoc package with a timestamp, current status'],
      { 'timestamp certificate': 'TSA' },
    ],
  ].map(([entries, timestamp]) => ({
    entries,
    roles: { leaf: 'X5C', 'selected root': 'X5C', ...timestamp },
    results: {
      good: 'VALID/ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
      revoked: 'INVALID/STATUS_LIST_REVOKED',
      missing: 'INDETERMINATE/ECP_MISSING_OBJECT',
      'not readable': 'INVALID/JWS_CRITICAL',
      'good, another issuer key': 'INVALID/MDOC_ISSUER_KEY',
      'good, but stale': 'INDETERMINATE/STATUS_LIST_STALE',
      'good, authorities not supported': 'UNSUPPORTED/EXAMPLE_UNSUPPORTED',
      'good, receipt authority revoked': 'INVALID/EXAMPLE_REVOKED',
    },
  })),
];
test('a package with a path constraint is unsupported and still reports a proven revocation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  t.after(() => selectFault('noRevAvail'));
  selectFault('policyConstraints');
  await matrix(packageCases(), expected, {
    inspect({ entry, where, status, result }, constraint) {
      const label = `${entry}, ${where}, ${status}`,
        { dimensions, checks } = result;
      if (entry.startsWith('organization delegation')) {
        assert.equal(
          checks.some(({ reason }) => reason === 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED'),
          Boolean(constraint),
          label,
        );
        return;
      }
      // An entry other than a package has no dimensions.
      if (!dimensions) return;
      if (/revoked/.test(status) && !result.reason.startsWith('EXAMPLE'))
        assert.equal(dimensions.status.reason, result.reason, label);
      if (!constraint) return;
      const found = dimensions[constraint.startsWith('TSA') ? 'time' : 'issuerTrust'];
      // An mdoc package that is refused before its timestamp has no result for the time.
      if (!found) assert.equal(result.overall, 'INVALID', label);
      // Another reason for the same dimension comes first.
      else if (found.reason !== constraint) assert.equal(found.reason, result.reason, label);
      else assert.equal(found.overall, 'UNSUPPORTED', label);
    },
  });
});
test('a package with the conflict is refused and still reports a proven revocation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await matrix(packageCases(), expected, {
    inspect({ entry, where, status, result }, conflict) {
      const label = `${entry}, ${where}, ${status}`,
        { dimensions, checks } = result;
      if (entry.startsWith('organization delegation')) {
        // The status and the conflict are separate checks.
        const row = checks.find(({ check }) => check === 'credential-no-revocation');
        assert.equal(row?.reason, conflict, label);
        if (status === 'revoked')
          assert(
            checks.some(({ reason }) => reason === 'STATUS_REVOKED'),
            label,
          );
        return;
      }
      // An entry other than a package has no dimensions.
      if (!dimensions) return;
      if (/revoked/.test(status) && !result.reason.startsWith('EXAMPLE'))
        assert.deepEqual(
          [dimensions.status?.overall, dimensions.status?.reason],
          ['INVALID', result.reason],
          label,
        );
      if (!conflict) return;
      const dimension = conflict.startsWith('TSA') ? 'time' : 'issuerTrust';
      // An mdoc package that is refused before its timestamp has no result for the time.
      if (dimension === 'time' && entry.startsWith('mdoc') && result.reason !== conflict) return;
      assert.equal(dimensions[dimension]?.overall, 'INVALID', label);
      assert.notEqual(dimensions.issuerTrust?.overall, 'VALID', label);
    },
  });
});
test('a noRevAvail value that is not NULL can be reported before a proven revocation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  t.after(() => selectFault('noRevAvail'));
  selectFault('noRevAvailValue');
  const [{ entries, results }] = expected,
    seen = {};
  for await (const { entry, where, status, result } of packageCases()) {
    if (entry !== entries[0]) break;
    if (where === 'none')
      assert.equal(`${result.overall}/${result.reason}`, results[status], status);
    else seen[status] = [`${result.overall}/${result.reason}`, result.dimensions.status?.reason];
  }
  assert.deepEqual(seen, {
    good: ['INVALID/MTC_CERTIFICATE_PROFILE', undefined],
    revoked: ['INVALID/ECP_STATUS_REVOKED', 'ECP_STATUS_REVOKED'],
    missing: ['INVALID/MTC_CERTIFICATE_PROFILE', 'ECP_MISSING_OBJECT'],
    unsupported: ['INVALID/MTC_CERTIFICATE_PROFILE', 'ECP_STATUS_UNSUPPORTED'],
    'revoked, no registration authorization': [
      'INVALID/MTC_CERTIFICATE_PROFILE',
      'ECP_STATUS_REVOKED',
    ],
    'good, another issuer key': ['INVALID/ISSUANCE_SCOPE', undefined],
  });
});
