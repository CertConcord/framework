import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { createERS } from './archive.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import { selectedTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';

// S2 end to end: a passkey signature package whose ESP256 document signature has no
// post-quantum DOCUMENT timestamp, preserved by an evidence record with one ML-DSA-65 layer and
// judged after the tier A default deadline D of ESP256. The record covers the signature only if its bound,
// the layer's time plus one second of accuracy, is strictly before D.
const D = CLASSICAL_TIER_DEADLINES.A,
  judged = D + 60;

test('an evidence-record ML-DSA layer covers a passkey ESP256 signature judged after the deadline', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: (D - 120) * 1000 });
  const r = await runPasskeyDemo({ algorithm: -9 });
  assert.equal(r.packageVerification.overall, 'VALID_UNDER_POLICY');
  assert(!r.bundle.objects.some((o) => /Timestamp/.test(o.type)));
  const bytes = c.dcbor(r.bundle);
  const preserved = async (layerTime, coverage) => {
    const tsa = selectedTimestampAuthority({ at: layerTime });
    const evidenceRecord = await createERS(bytes, { tsa: async (h) => tsa.issue(h) });
    const roles = [];
    const trust = {
      ...r.packageTrust,
      classicalCoverage: (query) => {
        roles.push(query.role + ' ' + query.algorithm);
        return coverage?.(query);
      },
    };
    const result = verifyPreservedDocument({
      format: 'CMS',
      originalBytes: bytes,
      evidenceRecord,
      preservationPolicy: {
        dataValidUntil: judged + 86400,
        hashValidUntil: { [p.OID.sha512]: judged + 86400 },
        resolveTimestamp: () => ({ ...tsa.trust, validUntil: judged + 86400, status: () => true }),
      },
      historicalTrust: trust,
      currentTrust: trust,
      authorityResolver: r.packageTrust.authorityResolver,
      historicalKnowledgeTime: judged,
      currentKnowledgeTime: judged,
    });
    return { result, roles: [...new Set(roles)] };
  };
  const check = ({ result }, overall, reason) => {
    assert.equal(result.preservation.overall, 'VALID');
    for (const dimension of [result.historicalAuthorization, result.currentAdmissibility]) {
      assert.equal(dimension.overall, overall);
      if (reason) assert.equal(dimension.reason, reason);
    }
    assert.equal(result.overall, overall);
  };
  // Bound D - 1: covered by the record alone, so the relying party's source is never asked.
  const covered = await preserved(D - 2);
  check(covered, 'VALID');
  assert.deepEqual(covered.roles, []);
  // Bound D: not strictly before the deadline.
  const atDeadline = await preserved(D - 1);
  check(atDeadline, 'INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE');
  assert.deepEqual(atDeadline.roles, ['DOCUMENT_SIGNATURE ecdsa-p256']);
  // Bound after D.
  check(await preserved(D + 10), 'INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE');
  // The relying party's own earlier coverage still counts for an uncovered record.
  check(await preserved(D + 10, (query) => ({ coverUpperBound: query.deadline - 1 })), 'VALID');
});
