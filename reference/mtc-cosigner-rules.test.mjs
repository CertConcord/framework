import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { verifyMTC } from './mtc.mjs';
import { LandmarkStore } from './landmark.mjs';
import { MTCIssuer } from './issuance.mjs';
import { verificationOutcome } from './verification-result.mjs';

// The selected MTC Document Validation component defines cosigner rules that Framework does
// not apply. A policy that states one is refused, so no result appears to have applied it.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/mtc-extra-invalid-cosignature.json', import.meta.url)),
);
const spki = (value) =>
  createPublicKey({ key: Buffer.from(value, 'base64'), format: 'der', type: 'spki' });
const policy = {
  caID: vectors.policy.caID,
  caPublicKey: spki(vectors.policy.caPublicKeyDER),
  members: vectors.policy.members.map((m) => ({ ...m, publicKey: spki(m.publicKeyDER) })),
  threshold: vectors.policy.threshold,
  at: vectors.policy.at,
  profileID: vectors.policy.profileID,
  policyHash: Buffer.alloc(64),
  rtmHash: Buffer.alloc(64),
  membershipEpoch: 1,
  revokedRanges: [],
};
const certificate = Buffer.from(vectors.cases[0].certificate, 'base64');
const outcome = (action) => {
  try {
    action();
    return 'ACCEPT';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};
const REFUSED = 'UNSUPPORTED MTC_COSIGNER_RULE_UNSUPPORTED';
const policyRules = {
  independentThreshold: 1,
  failureBound: 0,
  keyStateTime: '1',
  cosignatureTimeEvidence: [],
};
const memberRules = {
  operatorId: 'operator',
  keyNotBefore: '0',
  keyNotAfter: '1',
  compromisedAt: '1',
};
const changes = [
  ...Object.entries(policyRules).map(([name, value]) => [name, { [name]: value }]),
  ...Object.entries(memberRules).map(([name, value]) => [
    'member ' + name,
    { members: [policy.members[0], { ...policy.members[1], [name]: value }] },
  ]),
  ['every policy rule at once', policyRules],
  [
    'a policy rule and every member rule at once',
    { failureBound: 0, members: [{ ...policy.members[0], ...memberRules }, policy.members[1]] },
  ],
];
const store = (change) =>
  new LandmarkStore({
    ...policy,
    certificate,
    trustDomainID: Buffer.alloc(32),
    authorityResolver: () => undefined,
    logNumber: 1,
    ...change,
  });
// The refusal precedes the issuer's own configuration, of which none is given here.
const issuer = (change) => new MTCIssuer({ ...policy, logNumber: 1, mirrors: [], ...change });

for (const [label, change] of changes)
  test('a cosigner policy that states ' + label + ' is UNSUPPORTED', () => {
    assert.equal(
      outcome(() => verifyMTC(certificate, { ...policy, ...change })),
      REFUSED,
    );
    assert.equal(
      outcome(() => store(change)),
      REFUSED,
    );
    assert.equal(
      outcome(() => issuer(change)),
      REFUSED,
    );
  });

test('a policy without these rules keeps its results', () => {
  assert.equal(
    outcome(() => verifyMTC(certificate, policy)),
    'ACCEPT',
  );
  assert.equal(
    outcome(() => store({})),
    'ACCEPT',
  );
  assert.equal(
    outcome(() => issuer({})),
    'INVALID MTC_MIRRORS',
  );
  for (const [name] of Object.entries(policyRules))
    assert.equal(
      outcome(() => verifyMTC(certificate, { ...policy, [name]: undefined })),
      'ACCEPT',
    );
});

test('a malformed policy stays INVALID beside an unapplied rule', () => {
  const change = { independentThreshold: 1 };
  assert.equal(
    outcome(() => verifyMTC(certificate, { ...policy, ...change, threshold: 0 })),
    'INVALID MTC_POLICY',
  );
  assert.equal(
    outcome(() => verifyMTC(certificate, { ...policy, ...change, revokedRanges: undefined })),
    'INVALID MTC_POLICY',
  );
  // The rule is reported ahead of a member set that can never reach the threshold.
  assert.equal(
    outcome(() => verifyMTC(certificate, { ...policy, ...change, threshold: 9 })),
    REFUSED,
  );
});
