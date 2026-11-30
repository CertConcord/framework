import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { createOrganizationHistoryVerifier } from './sdk/index.mjs';
import { explicitPublicationAuthorityResolver } from './verify-vectors.mjs';

// G-07: a retained authority whose status carries an unknown critical extension is UNSUPPORTED.
// That required unsupported capability outranks lapsed knowledge coverage (trust-core).
test('retained UNSUPPORTED authority status outranks lapsed history coverage', () => {
  const trustDomainID = c.random(), root = c.generate('ml-dsa-87'), scope = { trustDomainID };
  const governance = { roots: [{ publicKeyDER: c.spki(root.publicKey), validFrom: 0, validUntil: 9e9 }], threshold: 1 };
  const algorithmDeadlines = { 'ml-dsa-87': 9e9 };
  const key = c.generate('ml-dsa-87'), der = c.spki(key.publicKey);
  const record = (extra) => ({ mode: 'RAW_KEY', publicKeyDER: der, roles: ['PERMIT_AUTHORITY'], scopes: [scope],
    knownAt: 0, validFrom: 0, validUntil: 8000, status: { authorityID: c.keyID(key.publicKey), trustDomainID,
      scope: 'AUTHORITY', status: 'GOOD', publishedAt: 1000, ...extra } });
  const chain = (authorities, coverageUntil) => {
    const manifest = { schemaVersion: 2, trustDomainID, serial: 0, previousHash: null, issuedAt: 1000,
      notBefore: 1000, notAfter: 9500, coverageUntil, authorities };
    return [{ manifest, publicationProof: Buffer.from('1000'), signatures: [{ keyID: c.keyID(root.publicKey),
      signature: c.sign(c.D('RootTrustManifest', manifest), root.privateKey) }] }];
  };
  const tsa = c.generate('ml-dsa-87');
  const tsaCertificate = p.issueCertificate({ publicKey: tsa.publicKey, serial: 9, issuer: p.name('Synthetic root'),
    subject: p.name('Synthetic publication TSA'), profileID: 'CERTCONCORD-TSA-v1', notBefore: 0, notAfter: 9000 },
  root.privateKey);
  const publicationAuthorityResolver = explicitPublicationAuthorityResolver({ certificate: tsaCertificate,
    trustDomainID, validFrom: 0, validUntil: 9000 });
  const verifyPublication = ({ proof }) => ({ overall: 'VALID', certificate: tsaCertificate,
    poeUpperBound: Number(proof.toString()) });
  const critical = { critical: ['urn:example:unknown'] };
  for (const [name, extra, coverageUntil, expected] of [
    ['U0 unsupported within coverage', critical, 1900,
      { overall: 'UNSUPPORTED', reason: 'AUTHORITY_STATUS_CRITICAL_UNSUPPORTED' }],
    ['U1 unsupported after coverage', critical, 1400,
      { overall: 'UNSUPPORTED', reason: 'AUTHORITY_STATUS_CRITICAL_UNSUPPORTED' }],
    ['G0 good within coverage', {}, 1900, { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }],
    ['G1 good after coverage', {}, 1400, { overall: 'INDETERMINATE', reason: 'HISTORY_KNOWLEDGE_COVERAGE' }],
  ]) {
    // Status nextUpdate may not exceed coverageUntil (HISTORY_STATUS_BINDING).
    const history = chain([record({ nextUpdate: coverageUntil, ...extra })], coverageUntil);
    const resolve = createRetainedAuthorityResolver({ trustDomainID, governance, history, algorithmDeadlines,
      verifyPublication, publicationAuthorityResolver, validationTime: 3000 });
    const result = resolve({ publicKeyDER: der, role: 'PERMIT_AUTHORITY', scope, stateTime: 1100, knowledgeTime: 1500 });
    assert.deepEqual({ overall: result.overall, reason: result.reason }, expected, name);
  }
});

// O-04: a verified credential revocation that claims a publication after K is not yet known.
// It makes the result INDETERMINATE rather than being skipped while a current GOOD is present.
const organizationCases = [
  ['C0 current GOOD only', (f) => { f.knowledge.certificateStatusMaterial = [f.certificateStatus()]; },
    (result) => assert.equal(result.overall, 'VALID', JSON.stringify(result))],
  ['C1 current GOOD plus a future credential REVOKED', (f) => {
    f.knowledge.certificateStatusMaterial = [f.certificateStatus(), f.certificateStatus({ status: 'REVOKED',
      publishedAt: f.K + 10, nextUpdate: f.K + 299, effectiveTime: f.K + 10, compromiseStart: f.A })];
  }, (result) => {
    assert.equal(result.overall, 'INDETERMINATE', JSON.stringify(result));
    assert.equal(result.currentAdmissibility.overall, 'INDETERMINATE');
    assert.equal(result.currentAdmissibility.reason, 'ORG_CERTIFICATE_STATUS_NOT_YET_KNOWN');
  }],
  ['C2 current GOOD plus a credential REVOKED published at K', (f) => {
    f.knowledge.certificateStatusMaterial = [f.certificateStatus(), f.certificateStatus({ status: 'REVOKED',
      publishedAt: f.K, nextUpdate: f.K + 299, effectiveTime: f.K, compromiseStart: f.A })];
  }, (result) => {
    assert.equal(result.overall, 'INVALID', JSON.stringify(result));
    assert.equal(result.currentAdmissibility.reason, 'STATUS_REVOKED');
  }],
  ['C3 current GOOD plus a future credential GOOD', (f) => {
    f.knowledge.certificateStatusMaterial = [f.certificateStatus(),
      f.certificateStatus({ publishedAt: f.K + 10, nextUpdate: f.K + 299 })];
  }, (result) => assert.equal(result.overall, 'VALID', JSON.stringify(result))],
  ['D1 future organization delegation withdrawal', (f) => {
    f.knowledge.statusMaterial.push(f.organizationStatus(f.originalStatusMembers[0], { epoch: 10,
      status: 'REVOKED', publishedAt: f.K + 10, effectiveTime: f.K + 10, compromiseStart: f.A }));
  }, (result) => {
    assert.equal(result.overall, 'INDETERMINATE', JSON.stringify(result));
    assert.equal(result.currentAdmissibility.reason, 'ORG_STATUS_NOT_YET_KNOWN');
  }],
];
for (const [name, mutate, check] of organizationCases)
  test(`organization history future status: ${name}`, async () => {
    const f = await createIndependentOrganizationHistoryFixture();
    try {
      mutate(f);
      check(createOrganizationHistoryVerifier(f.options).verify(f.input));
    } finally {
      f.close();
    }
  });
