import test from 'node:test';
import assert from 'node:assert/strict';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyPersonalMdoc, verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { evidenceLeaf, createEvidencePackage } from './evidence-plan.mjs';
import { readControl } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { CLASSICAL_VERIFICATION_FIXTURE } from './classical-fixtures.mjs';

const outcome = (action) => {
  try {
    action();
    return { overall: 'VALID' };
  } catch (error) {
    return verificationOutcome(error);
  }
};

test('signed personal mdoc v2 and v3 GOOD cover historical state in exported paths', async (t) => {
  // A fixed clock before the classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  for (const [profile, nativeMdocSuite] of [['v3', undefined], ['v2', 'legacy-v2']]) {
    await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE,
      ...(nativeMdocSuite ? { nativeMdocSuite } : {}),
      onComplete: (r) => {
        assert.equal(r.credentialTrust.allowLegacyClassical === true, profile === 'v2');
    const seal = readControl(r.seal, 'MdocCredentialSeal', r.credentialTrust.sealCertificate);
    const stateTime = seal.issuedAt;
    const knowledgeTime = stateTime + 2;
    const originalNow = Date.now;
    let covered, late;
    try {
      Date.now = () => stateTime * 1000;
      covered = r.issuer.status.token();
      Date.now = () => knowledgeTime * 1000;
      late = r.issuer.status.token();
    } finally {
      Date.now = originalNow;
    }
    const parts = late.split('.');
    const signature = Buffer.from(parts[2], 'base64url');
    signature[0] ^= 1;
    const bad = `${parts[0]}.${parts[1]}.${signature.toString('base64url')}`;
    const signerTrust = { ...r.credentialTrust, seal: r.seal,
      at: stateTime, knowledgeTime };
    const documentTrust = { ...r.trust, knowledgeTime };
    const documentWithStatus = (token) => createEvidencePackage(
      r.bundle.plan.profile,
      r.bundle.objects.map((object) => object.type === 'CredentialStatusList'
        ? evidenceLeaf(object.type, Buffer.from(token)) : object),
    );

    assert.deepEqual(outcome(() => verifyPersonalMdoc(r.credential,
      { ...signerTrust, statusToken: covered })), { overall: 'VALID' });
    assert.deepEqual(outcome(() => verifyPersonalMdoc(r.credential,
      { ...signerTrust, statusToken: late })),
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_HISTORY_UNKNOWN' });
    assert.deepEqual(outcome(() => verifyPersonalMdoc(r.credential,
      { ...signerTrust, statusToken: late, statusCoverageTime: knowledgeTime })),
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_HISTORY_UNKNOWN' });
    assert.deepEqual(outcome(() => verifyPersonalMdoc(r.credential,
      { ...signerTrust, statusToken: bad })),
    { overall: 'INVALID', reason: 'JWS_SIGNATURE' });

    assert.deepEqual(outcome(() => verifyMdocSignaturePackage(
      documentWithStatus(covered), documentTrust)), { overall: 'VALID' });
    assert.deepEqual(outcome(() => verifyMdocSignaturePackage(
      documentWithStatus(late), documentTrust)),
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_HISTORY_UNKNOWN' });
    assert.deepEqual(outcome(() => verifyMdocSignaturePackage(
      documentWithStatus(late), { ...documentTrust, statusCoverageTime: knowledgeTime })),
    { overall: 'INDETERMINATE', reason: 'MDOC_STATUS_HISTORY_UNKNOWN' });
    assert.deepEqual(outcome(() => verifyMdocSignaturePackage(
      documentWithStatus(bad), documentTrust)),
    { overall: 'INVALID', reason: 'JWS_SIGNATURE' });

    const issuedRows = r.journal.list('personal-mdoc');
    assert.equal(issuedRows.length, 1);
    const index = r.journal.get('personal-mdoc', issuedRows[0].id).value.status.status_list.idx;
    r.issuer.status.revoke(index);
    let revoked;
    try {
      Date.now = () => knowledgeTime * 1000;
      revoked = r.issuer.status.token();
    } finally {
      Date.now = originalNow;
    }
    assert.deepEqual(outcome(() => verifyPersonalMdoc(r.credential,
      { ...signerTrust, statusToken: revoked })),
    { overall: 'INVALID', reason: 'STATUS_LIST_REVOKED' });
    assert.deepEqual(outcome(() => verifyMdocSignaturePackage(
      documentWithStatus(revoked), documentTrust)),
    { overall: 'INVALID', reason: 'STATUS_LIST_REVOKED' });
      },
    });
  }
});
