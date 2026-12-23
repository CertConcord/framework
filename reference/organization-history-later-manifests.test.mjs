import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as c from './core.mjs';
import { verifyCMS } from './pki.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
} from './sdk/index.mjs';

// A manifest is later than the knowledge time K when the upper bound of its publication token
// exceeds K. docs/historical-validation.md states what it can and cannot change.
const f = await createIndependentOrganizationHistoryFixture();
test.after(() => f.close());
const { A, P, K } = f;
const receiptSigner = verifyCMS(f.leaves.ExecutionReceipt).certificate;
const withdrawn = (compromiseStart) =>
  f.currentAuthorities.map((record) =>
    c.equal(record.certificate, receiptSigner) && record.roles.includes('RECEIPT_AUTHORITY')
      ? {
          ...record,
          status: {
            ...record.status,
            status: 'REVOKED',
            publishedAt: K,
            effectiveTime: K,
            compromiseStart,
          },
        }
      : record,
  );
const later = (records, { at = K + 1, previous = f.latestManifest, ...options } = {}) =>
  f.manifest(records, at, previous, { signers: [f.successorRoot], ...options });
const covering = [f.firstManifest, f.latestManifest];
const changed = (bytes) => {
  const copy = Buffer.from(bytes);
  copy[copy.length - 1] ^= 1;
  return copy;
};

function verify(history, { sqlite = false } = {}) {
  const directory = sqlite ? mkdtempSync(join(tmpdir(), 'certconcord-later-manifest-')) : undefined;
  const source = createOrganizationHistorySource({
    configuration: f.publicSourceConfiguration,
    publicationAuthority: f.publicationAppointment,
    readKnowledge: () => ({
      ...f.knowledge,
      authorityHistory: history.map((entry) => ({
        manifest: c.dcbor(entry.manifest),
        signatures: entry.signatures,
        publicationProof: entry.publicationProof,
      })),
    }),
    ...(sqlite ? { databasePath: join(directory, 'history.sqlite') } : {}),
  });
  try {
    return createOrganizationHistoryVerifier({ source }).verify(f.input);
  } finally {
    source.close();
    if (sqlite) rmSync(directory, { recursive: true, force: true });
  }
}
const decision = ({ overall, reason }) => overall + ' ' + reason;
const VALID = 'VALID ORG_HISTORY_VALID';
const NOT_YET_KNOWN = 'INDETERMINATE AUTHORITY_STATUS_NOT_YET_KNOWN';

for (const sqlite of [false, true]) {
  const name = sqlite ? 'SQLite' : 'memory';
  for (const [label, entries, expected] of [
    ['without a withdrawal is left out', () => [later(f.currentAuthorities)], VALID],
    [
      'with a withdrawal from execution time leaves the result open',
      () => [later(withdrawn(A))],
      NOT_YET_KNOWN,
    ],
    ['with a withdrawal from P leaves the result open', () => [later(withdrawn(P))], NOT_YET_KNOWN],
    ['with a withdrawal from after P is left out', () => [later(withdrawn(P + 1))], VALID],
    [
      'with a declared time of K and an upper bound after K is later',
      () => [later(withdrawn(A), { at: K, milliseconds: 1 })],
      NOT_YET_KNOWN,
    ],
    [
      'with an upper bound of exactly K is known',
      () => [later(withdrawn(A), { at: K })],
      'INVALID AUTHORITY_REVOKED',
    ],
    [
      'without the signature of the governing root is INVALID',
      () => [later(f.currentAuthorities, { signers: [f.root] })],
      'INVALID HISTORY_ROOT_AUTHORIZATION',
    ],
    [
      'with a changed token signature is INVALID',
      () => {
        const entry = later(f.currentAuthorities);
        return [{ ...entry, publicationProof: changed(entry.publicationProof) }];
      },
      'INVALID CMS_SIGNATURE',
    ],
    [
      'with a token over another manifest is INVALID',
      () => [
        {
          ...later(f.currentAuthorities),
          publicationProof: later(withdrawn(A)).publicationProof,
        },
      ],
      'INVALID TSA_REQUEST_BINDING',
    ],
  ])
    test(`${name}: a later manifest ${label}`, () => {
      const result = verify([...covering, ...entries()], { sqlite });
      assert.equal(decision(result), expected);
      assert.equal(result.historicalAuthorization.overall, 'VALID');
    });
}

const views = (result) =>
  [result, result.historicalAuthorization, result.currentAdmissibility, result.preservation].map(
    decision,
  );
const AUTHORIZED = 'VALID ORG_HISTORY_AUTHORIZED';
const PRESERVED = 'VALID ORG_HISTORY_PRESERVED';
// The memory source replays every supplied entry for the view at K and for preservation. The
// SQLite source answers those from the entries that it holds, and a refused entry is not among
// them, so it reports the refusal in the overall result only.
const refused = (entry, reason) => {
  const history = [...covering, entry];
  const failure = 'INVALID ' + reason;
  assert.deepEqual(views(verify(history)), [failure, AUTHORIZED, failure, failure]);
  assert.deepEqual(views(verify(history, { sqlite: true })), [
    failure,
    AUTHORIZED,
    AUTHORIZED,
    PRESERVED,
  ]);
};

test('each source reports a later manifest with a wrong root signature in its own views', () => {
  refused(later(f.currentAuthorities, { signers: [f.root] }), 'HISTORY_ROOT_AUTHORIZATION');
});

test('each source reports a later manifest with a changed token in its own views', () => {
  const entry = later(f.currentAuthorities);
  refused({ ...entry, publicationProof: changed(entry.publicationProof) }, 'CMS_SIGNATURE');
});

test('a later manifest that competes with a known one is INVALID in both sources', () => {
  const rival = later(withdrawn(A), {
    previous: f.firstManifest,
    signers: [f.root, f.successorRoot],
    replacement: true,
  });
  const history = [...covering, rival];
  assert.equal(decision(verify(history)), 'INVALID HISTORY_MANIFEST_CHAIN');
  assert.equal(decision(verify(history, { sqlite: true })), 'INVALID HISTORY_FORK');
});

test('the view at P does not depend on the content of a later manifest', () => {
  const alone = verify([f.firstManifest]).historicalAuthorization;
  assert.equal(alone.overall, 'VALID');
  const variants = [
    f.currentAuthorities,
    withdrawn(A),
    withdrawn(P + 1),
    f.initialAuthorities.slice(1),
  ].map((records) =>
    later(records, {
      previous: f.firstManifest,
      signers: [f.root, f.successorRoot],
      replacement: true,
    }),
  );
  for (const sqlite of [false, true])
    for (const variant of variants) {
      const result = verify([f.firstManifest, variant], { sqlite });
      assert.deepEqual(result.historicalAuthorization, alone);
      assert.notEqual(result.overall, 'VALID');
    }
});

test('two consecutive later manifests have the same result in both sources', () => {
  for (const [records, expected] of [
    [f.currentAuthorities, VALID],
    [withdrawn(A), NOT_YET_KNOWN],
  ]) {
    const first = later(f.currentAuthorities);
    const history = [...covering, first, later(records, { at: K + 2, previous: first })];
    assert.equal(decision(verify(history)), expected);
    assert.equal(decision(verify(history, { sqlite: true })), expected);
  }
});

test('a later manifest that conflicts with its known predecessor is INVALID in both sources', () => {
  const other = {
    manifest: { ...f.latestManifest.manifest, issuedAt: f.latestManifest.manifest.issuedAt - 1 },
  };
  refused(later(f.currentAuthorities, { previous: other }), 'HISTORY_MANIFEST_CHAIN');
});

test('a later manifest whose predecessor is absent leaves only the SQLite source open', () => {
  const absent = later(f.currentAuthorities);
  const history = [...covering, later(f.currentAuthorities, { at: K + 2, previous: absent })];
  assert.equal(decision(verify(history)), 'INVALID HISTORY_MANIFEST_CHAIN');
  // A database can receive the predecessor in a later call.
  assert.deepEqual(views(verify(history, { sqlite: true })), [
    'INDETERMINATE HISTORY_PREDECESSOR_MISSING',
    AUTHORIZED,
    AUTHORIZED,
    PRESERVED,
  ]);
});
