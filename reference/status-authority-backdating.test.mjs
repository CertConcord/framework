import test from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { runDemo } from './demo.mjs';
import { createVerifier } from './sdk/index.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { readControl } from './state.mjs';
import { explicitPublicationAuthorityResolver } from './verify-vectors.mjs';

// A refreshable status leaf's publishedAt is self-declared. A status key that the relying
// party already knows to be compromised must not be able to backdate a GOOD statement
// to before its compromise, even with the longest admitted lifetime.
async function backdatingFixture(trustedTime) {
  let f;
  await runDemo({ activationMode: 'HUMAN_WEBAUTHN', trustedTime, onComplete: (r) => { f = r; } });
  const { bundle, trust } = f;
  const payload = (type) => bundle.objects.find((o) => o.type === type).payload;
  const replace = (type, value) => createEvidencePackage(bundle.plan.profile,
    bundle.objects.map((o) => (o.type === type ? evidenceLeaf(type, value) : o)));
  const receipt = readControl(payload('ExecutionReceipt'), 'ExecutionReceipt', trust.receiptCertificate);
  const original = readControl(payload('CertificateStatus'), 'CertificateStatus', trust.statusCertificate);
  const at = receipt.executedAt, { trustDomainID } = trust;
  const root = c.generate('ml-dsa-87'), S = c.generate('ml-dsa-87');
  const statusCertificate = p.issueCertificate({ publicKey: S.publicKey, serial: 7,
    issuer: p.name('Synthetic root'), subject: p.name('Synthetic status authority'),
    profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1', notBefore: at - 3600, notAfter: at + 86400 }, root.privateKey);
  const signStatus = (statement) =>
    p.signCMS({ content: c.D('CertificateStatus', statement), certificate: statusCertificate }, S.privateKey);
  const good = (key) => ({ authorityID: c.keyID(key), trustDomainID, scope: 'AUTHORITY', status: 'GOOD',
    publishedAt: at - 60, nextUpdate: at + 7200 });
  const cert = (certificate, roles, status) => {
    const parsed = p.parseCertificate(certificate);
    return { mode: 'CERTIFICATE', certificate, roles, scopes: [{ trustDomainID }], knownAt: at - 60,
      validFrom: parsed.notBefore, validUntil: parsed.notAfter, status: status ?? good(parsed.publicKey) };
  };
  const raw = (key, roles) => ({ mode: 'RAW_KEY', publicKeyDER: c.spki(key), roles, scopes: [{ trustDomainID }],
    knownAt: at - 60, validFrom: at - 60, validUntil: at + 86400, status: good(key) });
  const resolver = (statusRecordStatus) => createAuthorityResolver({ trustDomainID, authorities: [
    cert(trust.raCertificate, ['REGISTRATION_AUTHORITY']),
    cert(trust.permitCertificate, ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY', 'EXECUTION_BINDING_AUTHORITY']),
    ...(trust.timestamp ? [cert(trust.timestamp.certificate, ['TIMESTAMP_AUTHORITY'])] : []),
    raw(trust.mtc.caPublicKey, ['ISSUER']),
    ...trust.mtc.members.map((m) => raw(m.publicKey, ['COSIGNER'])),
    cert(statusCertificate, ['STATUS_AUTHORITY'], statusRecordStatus)] });
  const sGood = good(S.publicKey);
  const sCompromised = { ...sGood, status: 'REVOKED', publishedAt: at + 10, effectiveTime: at + 10,
    compromiseStart: at + 5 };
  const verify = (statement, authorityStatus, knowledgeTime = at + 1000) =>
    createVerifier({ format: 'CMS', trust: { ...trust, statusCertificate, knowledgeTime,
      authorityResolver: resolver(authorityStatus) } })
      .verify(c.dcbor(replace('CertificateStatus', signStatus(statement))));
  const forged = (publishedAt) => ({ ...original, status: 'GOOD', publishedAt,
    nextUpdate: publishedAt + c.STATUS_MAX_LIFETIME });
  return { at, original, sGood, sCompromised, verify, forged };
}

for (const trustedTime of [false, true])
  test(`status signer known compromised cannot backdate a GOOD status (trustedTime ${trustedTime})`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await backdatingFixture(trustedTime);
    const fresh = f.verify({ ...f.original, publishedAt: f.at, nextUpdate: f.at + 7200 }, f.sGood);
    assert.equal(fresh.overall, 'VALID');
    // Healthy signer, statement published long before knowledge time: still admitted.
    assert.equal(f.verify(f.forged(f.at + 1), f.sGood).overall, 'VALID');
    for (const publishedAt of [f.at + 6, f.at + 1, f.at - 30]) {
      const result = f.verify(f.forged(publishedAt), f.sCompromised);
      assert.equal(result.overall, 'INVALID', `publishedAt at${publishedAt - f.at}`);
      assert.equal(result.reason, 'AUTHORITY_REVOKED');
      assert.equal(result.dimensions.status.reason, 'AUTHORITY_REVOKED');
    }
  });

test('retained authority incidents propagate across rsaEncryption and RSASSA-PSS encodings', () => {
  const trustDomainID = c.random(), root = c.generate('ml-dsa-87'), scope = { trustDomainID };
  const governance = { roots: [{ publicKeyDER: c.spki(root.publicKey), validFrom: 0, validUntil: 9e9 }], threshold: 1 };
  const algorithmDeadlines = { 'ml-dsa-87': 9e9, rsa: 9e9, 'rsa-pss': 9e9, ec: 9e9 };
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const selected = publicKey.export({ type: 'spki', format: 'der' });
  const other = c.seq(c.seq(c.oid('1.2.840.113549.1.1.10')),
    c.bit(c.parseDER(selected).children[1].value.subarray(1)));
  const status = (der, at, extra = {}) => ({ authorityID: c.keyID(c.publicFromDER(der)), trustDomainID,
    scope: 'AUTHORITY', status: 'GOOD', publishedAt: at, nextUpdate: 9000, ...extra });
  const record = (der, at, extra) => ({ mode: 'RAW_KEY', publicKeyDER: der, roles: ['PERMIT_AUTHORITY'],
    scopes: [scope], knownAt: 0, validFrom: 0, validUntil: 8000, status: status(der, at, extra) });
  const chain = (sets) => {
    const history = [];
    let previousHash = null;
    sets.forEach(([issuedAt, authorities], serial) => {
      const manifest = { schemaVersion: 2, trustDomainID, serial, previousHash, issuedAt, notBefore: issuedAt,
        notAfter: 9500, coverageUntil: 9000, authorities };
      history.push({ manifest, publicationProof: Buffer.from(String(issuedAt)),
        signatures: [{ keyID: c.keyID(root.publicKey), signature: c.sign(c.D('RootTrustManifest', manifest), root.privateKey) }] });
      previousHash = c.H('RootTrustManifest', manifest);
    });
    return history;
  };
  const tsa = c.generate('ml-dsa-87');
  const tsaCertificate = p.issueCertificate({ publicKey: tsa.publicKey, serial: 9,
    issuer: p.name('Synthetic root'), subject: p.name('Synthetic publication TSA'),
    profileID: 'CERTCONCORD-TSA-v1', notBefore: 0, notAfter: 9000 }, root.privateKey);
  const publicationAuthorityResolver = explicitPublicationAuthorityResolver({
    certificate: tsaCertificate, trustDomainID, validFrom: 0, validUntil: 9000 });
  const verifyPublication = ({ proof }) => ({ overall: 'VALID', certificate: tsaCertificate,
    poeUpperBound: Number(proof.toString()) });
  const revoked = { status: 'REVOKED', effectiveTime: 2000, compromiseStart: 1010 };
  const query = { publicKeyDER: selected, role: 'PERMIT_AUTHORITY', scope, stateTime: 1500, knowledgeTime: 2500 };
  const histories = [
    chain([[1000, [record(selected, 1000)]], [2000, [record(selected, 2000), record(other, 2000, revoked)]]]),
    chain([[1000, [record(selected, 1000), record(other, 1000)]],
      [1200, [record(selected, 1200), record(other, 1200, { ...revoked, effectiveTime: 1200 })]],
      [1400, [record(selected, 1400)]]]),
  ];
  for (const history of histories) {
    const resolve = createRetainedAuthorityResolver({ trustDomainID, governance, history, algorithmDeadlines,
      verifyPublication, publicationAuthorityResolver, validationTime: 3000 });
    assert.equal(resolve(query).reason, 'AUTHORITY_REVOKED');
    // An incident after the operation does not reach back.
    assert.notEqual(resolve({ ...query, stateTime: 1005 }).reason, 'AUTHORITY_REVOKED');
  }
});
