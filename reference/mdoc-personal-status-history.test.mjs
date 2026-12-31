import test from 'node:test';
import assert from 'node:assert/strict';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyPersonalMdoc, verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { decodeJWS, signJWS } from './jose.mjs';
import { evidenceLeaf, createEvidencePackage } from './evidence-plan.mjs';
import { readControl } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { CLASSICAL_VERIFICATION_FIXTURE } from './classical-fixtures.mjs';
import { dcbor, now } from './core.mjs';
import { createVerifier } from './sdk/index.mjs';

const outcome = (action) => {
  try {
    action();
    return { overall: 'VALID' };
  } catch (error) {
    return verificationOutcome(error);
  }
};

test('signed personal mdoc v3 GOOD covers historical state in exported paths', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  for (const [profile, nativeMdocSuite] of [['v3', undefined]]) {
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

test('personal mdoc and retained document refuse an authenticated unselected status form', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE, trustedTime: true, onComplete: (r) => {
    const token = r.issuer.status.token(),
      { header, payload } = decodeJWS(token),
      claims = JSON.parse(payload);
    const verifyCredential = (statusToken) =>
      verifyPersonalMdoc(r.credential, { ...r.credentialTrust, seal: r.seal, statusToken,
        at: now(), knowledgeTime: now() });
    const documentWithStatus = (statusToken) => createEvidencePackage(
      r.bundle.plan.profile,
      r.bundle.objects.map((object) => object.type === 'CredentialStatusList'
        ? evidenceLeaf(object.type, Buffer.from(statusToken)) : object),
    );
    const verifyDocument = (statusToken) => verifyMdocSignaturePackage(documentWithStatus(statusToken), r.trust);
    const signed = (changes) => signJWS({ ...claims, ...changes }, r.issuer.privateKey, header);
    for (const verify of [verifyCredential, verifyDocument]) {
      assert.deepEqual(outcome(() => verify(token)), { overall: 'VALID' });
      assert.deepEqual(outcome(() => verify(signed({ exp: undefined }))),
        { overall: 'UNSUPPORTED', reason: 'STATUS_LIST_EXP_MISSING' });
      assert.deepEqual(outcome(() => verify(signed({ iat: -1 }))),
        { overall: 'UNSUPPORTED', reason: 'STATUS_LIST_IAT_NEGATIVE' });
      assert.deepEqual(outcome(() => verify(signed({ exp: undefined, sub: claims.sub + '/wrong' }))),
        { overall: 'INVALID', reason: 'STATUS_LIST_CONTEXT' });
      assert.deepEqual(outcome(() => verify(signed({ iat: now() - 9, exp: now() - 1 }))),
        { overall: 'INDETERMINATE', reason: 'STATUS_LIST_STALE' });
    }
    const sdk = createVerifier({ format: 'MDOC', trust: r.trust });
    const supported = sdk.verify(dcbor(documentWithStatus(token)));
    assert.equal(supported.overall, 'VALID');
    const unsupported = sdk.verify(dcbor(documentWithStatus(signed({ exp: undefined }))));
    assert.deepEqual([unsupported.overall, unsupported.reason], ['UNSUPPORTED', 'STATUS_LIST_EXP_MISSING']);
    const stale = sdk.verify(dcbor(documentWithStatus(signed({ iat: now() - 9, exp: now() - 1 }))));
    assert.deepEqual([stale.overall, stale.reason], ['INDETERMINATE', 'STATUS_LIST_STALE']);
  } });
});
