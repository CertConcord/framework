import assert from 'node:assert/strict';
import { decodeCBOR, equal, parseDER, sha512 } from './core.mjs';
import { OID, verifyCMS } from './pki.mjs';
import { readControl } from './state.mjs';
import { parseTSTInfo } from './timestamp.mjs';

// The outcomes of the boundary cases. They follow docs/organization-history.md and are fixed here
// before any result is captured. The replay runner does not import this module.
const A = 1_800_000_000;
const K = A + 7200;
const P = A + 1;
const V = 'VALID',
  I = 'INVALID',
  U = 'INDETERMINATE';
const TARGETS = ['GRANT', 'APPROVER_REGISTRATION', 'FINAL_AUTHORIZATION'];
const originalLeaves = (bytes) =>
  Object.fromEntries(decodeCBOR(bytes).objects.map((leaf) => [leaf.type, leaf.payload]));
const timestampFacts = (record) =>
  parseDER(record)
    .children[2].children.flatMap((chain) => chain.children)
    .map((stamp) =>
      parseTSTInfo(
        verifyCMS(stamp.children.at(-1).raw, { expectedContentType: OID.tstInfo }).content,
      ),
    );
const slug = (name) => name.toLowerCase().replaceAll('_', '-');
// Outcomes are [overall, historicalAuthorization, currentAdmissibility, preservation]. The reason
// belongs to the first of these that is not VALID.
const define = (id, kind, description, outcomes, reason, details = {}) =>
  Object.freeze({
    id,
    kind,
    description,
    outcomes: Object.freeze(outcomes),
    reason,
    proofTime: P,
    ...details,
  });

export const organizationHistoryBoundarySemantics = Object.freeze([
  ...TARGETS.map((target) =>
    define(
      `compromise-after-proof-${slug(target)}`,
      'organization-status',
      `A later learned ${target} compromise that starts after P does not reach the operation.`,
      [V, V, V, V],
      undefined,
      { target, change: { effectiveTime: K - 1, compromiseStart: P + 1 } },
    ),
  ),
  define(
    'compromise-after-proof-credential',
    'certificate-status',
    'A later learned credential compromise that starts after P does not reach the operation.',
    [V, V, V, V],
    undefined,
    { change: { effectiveTime: K - 1, compromiseStart: P + 1 } },
  ),
  define(
    'compromise-after-proof-receipt-authority',
    'authority-status',
    'A later learned receipt authority compromise that starts after P does not reach the operation.',
    [V, V, V, V],
    undefined,
    { change: { effectiveTime: K - 1, compromiseStart: P + 1 } },
  ),
  define(
    'successor-root-alone',
    'successor-root-alone',
    'A root transition signed only by the new root is not authorized by the old one.',
    [I, V, I, I],
    'HISTORY_ROOT_AUTHORIZATION',
  ),
  ...[
    ['proof', P],
    ['execution', A],
  ].flatMap(([name, effectiveTime]) => [
    define(
      `revocation-at-${name}-grant`,
      'organization-status',
      `An ordinary GRANT revocation effective at ${name} time reaches the operation.`,
      [I, V, I, V],
      'ORG_STATUS_REVOKED',
      { target: 'GRANT', change: { effectiveTime } },
    ),
    define(
      `revocation-at-${name}-credential`,
      'certificate-status',
      `An ordinary credential revocation effective at ${name} time reaches the operation.`,
      [I, V, I, V],
      'STATUS_REVOKED',
      { change: { effectiveTime } },
    ),
  ]),
  define(
    'status-after-knowledge-organization',
    'future-good-status',
    'Organization status published after K does not give the coverage that K needs.',
    [U, V, U, V],
    'STATUS_STALE',
    { category: 'organization' },
  ),
  define(
    'status-after-knowledge-certificate',
    'future-good-status',
    'Certificate status published after K does not give the coverage that K needs.',
    [U, V, U, V],
    'STATUS_STALE',
    { category: 'certificate' },
  ),
  define(
    'revocation-after-knowledge-organization',
    'future-revocation',
    'A GRANT revocation published after K is not yet known, and it withholds acceptance.',
    [U, V, U, V],
    'ORG_STATUS_NOT_YET_KNOWN',
    { category: 'organization' },
  ),
  define(
    'revocation-after-knowledge-certificate',
    'future-revocation',
    'A credential revocation published after K is not yet known, and it withholds acceptance.',
    [U, V, U, V],
    'ORG_CERTIFICATE_STATUS_NOT_YET_KNOWN',
    { category: 'certificate' },
  ),
  define(
    'history-after-knowledge',
    'history-after-knowledge',
    'An authority manifest published after K is left out. The earlier one still supports the view at P but does not cover K.',
    [U, V, U, U],
    'HISTORY_KNOWLEDGE_COVERAGE',
  ),
  // A manifest is later than K when the upper bound of its publication exceeds K. In these cases
  // it follows a history that covers K. `chain` lists the manifests after that history.
  ...[
    [
      'later-history-without-withdrawal',
      'It carries no withdrawal, and it is left out.',
      [V, V, V, V],
      undefined,
      [{ genTime: K + 1 }],
    ],
    [
      'later-history-compromise-at-execution',
      'It withdraws a receipt authority that the operation used, from execution time on.',
      [U, V, U, V],
      'AUTHORITY_STATUS_NOT_YET_KNOWN',
      [{ genTime: K + 1, compromiseStart: A }],
    ],
    [
      'later-history-compromise-at-proof',
      'It withdraws a receipt authority that the operation used, from P on.',
      [U, V, U, V],
      'AUTHORITY_STATUS_NOT_YET_KNOWN',
      [{ genTime: K + 1, compromiseStart: P }],
    ],
    [
      'later-history-compromise-after-proof',
      'It withdraws a receipt authority only from after P, and it is left out.',
      [V, V, V, V],
      undefined,
      [{ genTime: K + 1, compromiseStart: P + 1 }],
    ],
    [
      'later-history-known-at-upper-bound',
      'The upper bound of its publication is K, so the withdrawal is known.',
      [I, V, I, V],
      'AUTHORITY_REVOKED',
      [{ genTime: K, compromiseStart: A }],
    ],
    [
      'later-history-accuracy-crosses-knowledge',
      'The declared time is K, but its accuracy moves the upper bound past K.',
      [U, V, U, V],
      'AUTHORITY_STATUS_NOT_YET_KNOWN',
      [{ genTime: K, milliseconds: 500, compromiseStart: A }],
    ],
    [
      'later-history-accuracy-crosses-knowledge-without-withdrawal',
      'The declared time is K, but its accuracy moves the upper bound past K, and it is left out.',
      [V, V, V, V],
      undefined,
      [{ genTime: K, milliseconds: 500 }],
    ],
    [
      'later-history-two-manifests',
      'Two consecutive later manifests carry no withdrawal, and both are left out.',
      [V, V, V, V],
      undefined,
      [{ genTime: K + 1 }, { genTime: K + 2 }],
    ],
    [
      'later-history-two-manifests-compromise',
      'The second of two consecutive later manifests carries the withdrawal.',
      [U, V, U, V],
      'AUTHORITY_STATUS_NOT_YET_KNOWN',
      [{ genTime: K + 1 }, { genTime: K + 2, compromiseStart: A }],
    ],
    [
      'later-history-root-signature',
      'It is not signed by the root that governs it.',
      [I, V, I, I],
      'HISTORY_ROOT_AUTHORIZATION',
      [{ genTime: K + 1, defect: 'root' }],
    ],
    [
      'later-history-predecessor',
      'It does not continue the preceding manifest.',
      [I, V, I, I],
      'HISTORY_MANIFEST_CHAIN',
      [{ genTime: K + 1, defect: 'predecessor' }],
    ],
    [
      'later-history-token-signature',
      'The signature of its publication token is changed.',
      [I, V, I, I],
      'CMS_SIGNATURE',
      [{ genTime: K + 1, defect: 'token-signature' }],
    ],
    [
      'later-history-token-certificate',
      'Its publication token is signed by another authority but carries the configured certificate.',
      [I, V, I, I],
      'CMS_SIGNER_ID_OR_ALGORITHM',
      [{ genTime: K + 1, defect: 'token-certificate' }],
    ],
    [
      'later-history-token-authority',
      'Its publication token is from an authority that is not configured.',
      [U, V, U, U],
      'ORG_HISTORY_SOURCE_TIMESTAMP_PIN',
      [{ genTime: K + 1, defect: 'token-authority' }],
    ],
    [
      'later-history-token-binding',
      'Its publication token covers another manifest.',
      [I, V, I, I],
      'TSA_REQUEST_BINDING',
      [{ genTime: K + 1, defect: 'token-binding' }],
    ],
  ].map(([id, text, outcomes, reason, chain]) =>
    define(id, 'later-history', 'A later authority manifest. ' + text, outcomes, reason, { chain }),
  ),
  ...[
    ['before', K - 1, [I, V, V, I]],
    ['at', K, [I, V, V, I]],
    ['after', K + 1, [V, V, V, V]],
  ].map(([name, protectionEnd, outcomes]) =>
    define(
      `last-protection-ends-${name}-knowledge`,
      'last-protection',
      `The protection by the last timestamp ends ${name} K, and its end is exclusive.`,
      outcomes,
      outcomes[0] === V ? undefined : 'ERS_FINAL_PROTECTION_EXPIRED',
      { protectionEnd },
    ),
  ),
  define(
    'accuracy-reaches-authorization-expiry',
    'accuracy',
    'The first timestamp is one second before the authorization expires, and its accuracy of one second moves P onto the expiry.',
    [I, I, I, V],
    undefined,
    { genTime: A + 29, accuracy: 1000, proofTime: A + 30 },
  ),
  define(
    'exact-proof-before-protection-deadline',
    'accuracy',
    'The first timestamp is one second before the earliest original key deadline and has no uncertainty.',
    [V, V, V, V],
    undefined,
    { genTime: A + 1, accuracy: 0, proofTime: A + 1, keyDeadline: A + 2 },
  ),
  define(
    'accuracy-reaches-protection-deadline',
    'accuracy',
    'The same first timestamp with an accuracy of one second does not precede that deadline.',
    [I, I, I, I],
    'ERS_INITIAL_PROTECTION_LATE',
    { genTime: A + 1, accuracy: 1000, proofTime: null, keyDeadline: A + 2 },
  ),
  ...[
    ['before', A - 1],
    ['at', A],
  ].map(([name, appointmentEnd]) =>
    define(
      `receipt-authority-ends-${name}-execution`,
      'receipt-authority-ended',
      `The receipt authority appointment ends ${name} the declared execution time, and its end is exclusive.`,
      [I, I, I, V],
      'AUTHORITY_EXPIRED',
      { appointmentEnd },
    ),
  ),
]);

const definitions = new Map(organizationHistoryBoundarySemantics.map((entry) => [entry.id, entry]));
assert.equal(definitions.size, organizationHistoryBoundarySemantics.length);
const statusOf = (member, label) => readControl(member.cms, label, member.issuerCertificate);

/** Check the public facts of a case without asking a verifier for a decision. */
export function assertOrganizationHistoryBoundaryInput(entry) {
  const spec = definitions.get(entry.id);
  assert(spec, 'Unknown boundary case: ' + entry.id);
  const { configuration, knowledge } = entry;
  const leaves = originalLeaves(entry.originalBytes);
  const timestamps = timestampFacts(entry.evidenceRecord);
  const history = knowledge.authorityHistory.map((member) => decodeCBOR(member.manifest));
  const statuses = knowledge.statusMaterial.map((member) =>
    statusOf(member, 'OrganizationDelegationStatus'),
  );
  const certificates = knowledge.certificateStatusMaterial.map((member) =>
    statusOf(member, 'CertificateStatus'),
  );
  const receiptSigner = verifyCMS(leaves.ExecutionReceipt).certificate;
  const appointments = (manifest) =>
    manifest.authorities.filter(
      (row) => row.roles.includes('RECEIPT_AUTHORITY') && equal(row.certificate, receiptSigner),
    );
  assert.equal(
    readControl(leaves.ExecutionReceipt, 'ExecutionReceipt', receiptSigner).executedAt,
    A,
  );
  assert.equal(knowledge.knowledgeTime, K);
  assert(equal(timestamps[0].imprint, sha512(entry.originalBytes)));
  assert.equal(timestamps.length, 2);
  if (spec.kind === 'accuracy') {
    assert.equal(timestamps[0].genTime, spec.genTime);
    assert.equal(timestamps[0].poeUpperBound, spec.genTime + spec.accuracy / 1000);
    if (spec.keyDeadline)
      assert.equal(Math.min(...Object.values(configuration.trust.keyDeadlines)), spec.keyDeadline);
  } else assert.equal(timestamps[0].poeUpperBound, P);
  const incident = (rows) => {
    const revoked = rows.filter((row) => row.status === 'REVOKED');
    assert.equal(revoked.length, 1);
    return revoked[0];
  };
  const matches = (row) => {
    assert.equal(row.effectiveTime, spec.change.effectiveTime);
    assert.equal(row.compromiseStart, spec.change.compromiseStart);
    assert(row.publishedAt > P && row.publishedAt <= K);
  };
  if (spec.kind === 'organization-status') {
    const row = incident(statuses);
    assert.equal(row.objectType, spec.target);
    matches(row);
  }
  if (spec.kind === 'certificate-status') matches(incident(certificates));
  if (spec.kind === 'authority-status') {
    const rows = appointments(history.at(-1));
    assert(rows.length > 0);
    for (const row of rows) matches({ ...row.status, publishedAt: row.status.publishedAt });
  }
  if (spec.kind === 'successor-root-alone') {
    const initial = configuration.retainedAuthorities.governance.roots;
    const { successor } = history.at(-1);
    const { signatures } = knowledge.authorityHistory.at(-1);
    const named = (roots) =>
      roots.some((root) => equal(sha512(root.publicKeyDER), signatures[0].keyID));
    assert.equal(signatures.length, 1);
    assert(named(successor.roots) && !named(initial));
  }
  if (spec.kind === 'future-good-status') {
    const rows = spec.category === 'organization' ? statuses : certificates;
    assert(rows.length > 0 && rows.every((row) => row.status === 'GOOD' && row.publishedAt > K));
  }
  if (spec.kind === 'future-revocation') {
    const rows = spec.category === 'organization' ? statuses : certificates;
    const row = incident(rows);
    assert(row.publishedAt > K && row.effectiveTime <= P);
    assert(rows.some((other) => other.status === 'GOOD' && other.publishedAt <= K));
  }
  if (spec.kind === 'history-after-knowledge') {
    assert.equal(history.length, 2);
    assert(history[0].coverageUntil > P && history[0].coverageUntil < K);
    assert(history[1].issuedAt > K);
  }
  if (spec.kind === 'later-history') {
    assert.equal(history.length, 2 + spec.chain.length);
    assert(history[1].issuedAt < K && history[1].coverageUntil > K);
    for (const [index, expected] of spec.chain.entries()) {
      const member = knowledge.authorityHistory[2 + index];
      // A changed token does not verify, so its content is read without a check.
      const [, , encapsulated] = parseDER(member.publicationProof).children[1].children[0].children;
      const token = parseTSTInfo(encapsulated.children[1].children[0].value);
      assert.equal(token.genTime, expected.genTime);
      assert.equal(token.poeUpperBound, expected.genTime + (expected.milliseconds ?? 0) / 1000);
      const [row] = appointments(history[2 + index]);
      assert.equal(row.status.compromiseStart, expected.compromiseStart);
    }
  }
  if (spec.kind === 'last-protection') {
    assert.equal(
      configuration.preservation.timestampAuthorities.at(-1).validUntil,
      spec.protectionEnd,
    );
    assert(timestamps.at(-1).poeUpperBound < spec.protectionEnd);
  }
  if (spec.kind === 'receipt-authority-ended')
    for (const manifest of history) {
      const rows = appointments(manifest);
      assert(rows.length > 0);
      assert(rows.every((row) => row.validFrom < A && row.validUntil === spec.appointmentEnd));
    }
  return spec;
}

export function assertOrganizationHistoryBoundaryOutcome(entry, actual) {
  const spec = assertOrganizationHistoryBoundaryInput(entry);
  const views = [
    actual,
    actual.historicalAuthorization,
    actual.currentAdmissibility,
    actual.preservation,
  ];
  assert.deepEqual(
    views.map((view) => view.overall),
    spec.outcomes,
    entry.id,
  );
  if (spec.reason) {
    const failed = views.filter((view) => view.overall !== V);
    assert(
      failed.some((view) => view.checks.some((row) => row.reason === spec.reason)),
      entry.id + ' lacks ' + spec.reason,
    );
  }
  assert.equal(actual.operationTime, A);
  assert.equal(actual.knowledgeTime, K);
  assert.equal(actual.proofOfExistenceUpperBound, spec.proofTime);
}
