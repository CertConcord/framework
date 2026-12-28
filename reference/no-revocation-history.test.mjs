import test from 'node:test';
import assert from 'node:assert/strict';
import {
  historyCases,
  matrix,
  selectFault,
  storedHistoryCases,
} from './no-revocation-fixtures.mjs';

// The organization history with every status of the certificate, and with the RFC 9608 conflict in
// each certificate that it reads and in none. `results` and `roles` are those of the other entries.
const expected = [
  {
    entries: ['organization history, X.509 certificate'],
    roles: {
      leaf: 'TARGET',
      'issuer certificate': 'ISSUER',
      'certificate of the first archive timestamp': 'TSA',
      'certificate of the second archive timestamp': 'TSA',
    },
    results: {
      good: 'VALID/ORG_HISTORY_VALID',
      revoked: 'INVALID/STATUS_REVOKED',
      missing: 'INDETERMINATE/STATUS_STALE',
    },
  },
  {
    entries: ['organization history with a public source'],
    roles: { 'certificate of the publication timestamp': 'TSA' },
    results: {
      good: 'VALID/ORG_HISTORY_VALID',
      revoked: 'INVALID/STATUS_REVOKED',
      missing: 'INDETERMINATE/STATUS_STALE',
    },
  },
];
const NOW = 1_796_083_200_000,
  CONFLICT = 'TSA_NO_REVOCATION_CONFLICT',
  publication = 'certificate of the publication timestamp',
  archive = 'certificate of the first archive timestamp',
  renewal = 'certificate of the second archive timestamp',
  changed = 'good, and a manifest changed after its publication';

test('an organization history with the conflict is refused and still reports a revocation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  const delegations = [];
  const cases = async function* () {
    for await (const row of historyCases())
      if (row.status === 'good, delegation revoked') delegations.push(row);
      else yield row;
  };
  await matrix(cases(), expected, {
    // Without the first archive timestamp there is no time for the status of the certificate.
    unproven: ({ where }) => where === archive,
    inspect({ entry, where, status, result }, conflict) {
      if (!conflict) return;
      const label = `${entry} | ${where} | ${status}`,
        { currentAdmissibility: current, historicalAuthorization: historical } = result;
      // A later archive timestamp is needed for the preservation only.
      assert.equal((where === renewal ? result.preservation : current).overall, 'INVALID', label);
      // The conflict of the credential is a check of its own.
      if (/^(TARGET|ISSUER)/.test(conflict))
        assert(
          current.checks.some(
            ({ check, reason }) =>
              check === 'original-credential-no-revocation' && reason === conflict,
          ),
          label,
        );
      if (where !== publication) return;
      assert.equal(historical.overall, 'INVALID', label);
      assert(
        result.checks.some(({ reason }) => reason === conflict),
        label,
      );
      if (status === 'revoked')
        assert.deepEqual(
          [current.reason, current.dimensions.status.reason],
          ['STATUS_REVOKED', 'STATUS_REVOKED'],
          label,
        );
    },
  });
  // A contradictory proof of one statement does not hide that another one is a revocation.
  assert.deepEqual(
    delegations.map(({ where, result }) => [where, result.overall, result.reason]),
    ['none', renewal].map((where) => [where, 'INVALID', 'ORG_STATUS_REVOKED']),
  );
  for (const { where, result } of delegations)
    assert.equal(
      result.currentAdmissibility.checks.find(({ check }) => check === 'organization-semantics')
        ?.reason,
      'ORG_STATUS_REVOKED',
      where,
    );
});

test('a source that stores its records refuses the conflict, also in older records', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  const results = {};
  for await (const { status, result } of storedHistoryCases()) {
    results[status] = result.reason;
    if (status === changed) assert.equal(result.dimensions.status.reason, result.reason);
    assert.equal(result.overall, 'INVALID', status);
    // The refused records are missing for the historical view, which does not accept anything.
    assert.notEqual(result.historicalAuthorization.overall, 'VALID', status);
    assert.equal(result.knowledgeReceipt.state, 'COMMITTED', status);
  }
  assert.deepEqual(results, {
    'revoked, new store': 'STATUS_REVOKED',
    'good, after a refused history': CONFLICT,
    // Another reason comes before the conflict, also when it is found after it.
    [changed]: 'TSA_REQUEST_BINDING',
    'good, in a store written before': CONFLICT,
    'revoked in a store written before, now missing': 'STATUS_REVOKED',
  });
});

test('an organization history with a path constraint is unsupported and still reports a revocation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  t.after(() => selectFault('noRevAvail'));
  selectFault('policyConstraints');
  const delegations = [];
  const cases = async function* () {
    for await (const row of historyCases())
      if (row.status === 'good, delegation revoked') delegations.push(row);
      else yield row;
  };
  await matrix(cases(), expected, {
    inspect({ entry, where, status, result }, constraint) {
      if (!constraint) return;
      const label = `${entry} | ${where} | ${status}`;
      assert(
        [
          ...result.checks,
          ...['preservation', 'currentAdmissibility'].flatMap((view) => result[view].checks ?? []),
        ].some(({ overall, reason }) => overall === 'UNSUPPORTED' && reason === constraint),
        label,
      );
      // The first archive timestamp and the credential have checks of their own.
      const { checks } = where === archive ? result : result.currentAdmissibility,
        own = {
          [archive]: 'original-proof',
          leaf: 'original-credential-path-constraint',
        }[where];
      if (own)
        assert(
          checks.some(({ check, reason }) => check === own && reason === constraint),
          label,
        );
      if (status === 'revoked')
        assert.equal(result.currentAdmissibility.reason, 'STATUS_REVOKED', label);
    },
  });
  assert.deepEqual(
    delegations.map(({ where, result }) => [where, result.overall, result.reason]),
    ['none', renewal].map((where) => [where, 'INVALID', 'ORG_STATUS_REVOKED']),
  );
});

test('a source that stores its records reads a revocation behind a path constraint', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: NOW });
  t.after(() => selectFault('noRevAvail'));
  selectFault('policyConstraints');
  const results = {},
    refused = 'UNSUPPORTED/TSA_CERTIFICATE_CONSTRAINTS_UNSUPPORTED';
  for await (const { status, result } of storedHistoryCases())
    results[status] = `${result.overall}/${result.reason}`;
  assert.deepEqual(results, {
    'revoked, new store': 'INVALID/STATUS_REVOKED',
    'good, after a refused history': refused,
    [changed]: 'INVALID/TSA_REQUEST_BINDING',
    'good, in a store written before': refused,
    'revoked in a store written before, now missing': 'INVALID/STATUS_REVOKED',
  });
});
