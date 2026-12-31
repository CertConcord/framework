import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { createCSR, RegistrationAuthority } from './enrollment.mjs';
import { MTCIssuer } from './issuance.mjs';
import { Mirror, verifyMTC, decodeProof, encodeProof } from './mtc.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

// DTI draft-03 section 16: an appended but uncertified MTC issuance is reconciled by its
// stored commitments, not left APPENDED once its registration approval has expired.
async function fixture() {
  const realNow = Date.now;
  let skew = 0;
  Date.now = () => realNow() + skew * 1000;
  const profileID = 'CERTCONCORD-PERSON-SIGN-v1', trustDomainID = c.random(), policyHash = c.random(64);
  const ca = c.generate('ml-dsa-87'), raKey = c.generate('ml-dsa-87');
  const raCertificate = p.issueCertificate({ publicKey: raKey.publicKey, issuer: p.name('Synthetic CA'),
    subject: p.name('Synthetic RA'), serial: 1, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, ca.privateKey);
  const rawKey = (publicKey, roles) => ({ mode: 'RAW_KEY', publicKeyDER: c.spki(publicKey), knownAt: c.now() - 60,
    validFrom: c.now() - 60, validUntil: c.now() + 86400, roles });
  const members = [0, 1, 2].map((i) => ({ id: '32473.' + (20 + i), operatorID: 'op-' + i, ...c.generate('ml-dsa-87') }));
  const scope = { trustDomainID, issuerID: '32473.10', issuerKeyID: c.keyID(ca.publicKey), representation: 'MTC' };
  const authorityResolver = exampleAuthorityResolver({ trustDomainID, authorities: [
    { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] }, rawKey(ca.publicKey, ['ISSUER']),
    ...members.map((m) => rawKey(m.publicKey, ['COSIGNER']))] });
  const trust = { caID: '32473.10', caPublicKey: ca.publicKey, members, threshold: 2, policyHash,
    rtmHash: c.H('SyntheticRTM', {}), membershipEpoch: 1, revokedRanges: [] };
  const state = { mirrorsUp: false };
  const journals = [];
  const journal = new Journal();
  journals.push(journal);
  const mirrors = members.map((m) => {
    const mj = new Journal();
    journals.push(mj);
    const real = new Mirror({ journal: mj, id: m.id, privateKey: m.privateKey });
    return { cosign: async (args) => {
      if (!state.mirrorsUp) throw Error('MIRROR_UNAVAILABLE');
      return real.cosign(args);
    } };
  });
  const raJournal = new Journal();
  journals.push(raJournal);
  const ra = new RegistrationAuthority({ journal: raJournal, certificate: raCertificate, privateKey: raKey.privateKey,
    approve: async () => ({ approved: true }) });
  const issuer = new MTCIssuer({ ...trust, journal, raCertificate, privateKey: ca.privateKey, logNumber: 1, mirrors,
    allowedProfiles: [profileID], issuanceScope: scope, authorityResolver });
  const request = async (name) => {
    const key = c.generate(), csr = createCSR({ subject: p.name(name), ...key });
    return { csr, rar: await ra.authorize({ issuanceScope: scope, profileID, policyHash,
      identityEvidenceHash: c.random(64), subjectID: c.random(), csr }) };
  };
  const rowFor = (index) => {
    const id = journal.list('mtc-issuance').map((r) => r.id).find((rid) => journal.get('mtc-issuance', rid).value.index === index);
    return { id, value: journal.get('mtc-issuance', id).value };
  };
  return { issuer, trust, profileID, state, request, rowFor, journal,
    advance: (seconds) => { skew += seconds; },
    close: () => { Date.now = realNow; journals.forEach((j) => j.close()); } };
}

test('an appended request completes after approval expiry from its stored commitment', async () => {
  const f = await fixture();
  try {
    const first = await f.request('Orphan subject');
    // Unavailable mirrors are a transient failure: the request stays APPENDED (X-01).
    await assert.rejects(f.issuer.issue(first), /MTC_QUORUM/);
    assert.equal(f.rowFor(0).value.state, 'APPENDED');
    f.state.mirrorsUp = true;
    f.advance(121);
    // A fresh approval is still required for new allocations.
    const unrelated = await f.request('Unrelated subject');
    f.advance(121);
    await assert.rejects(f.issuer.issue(unrelated), /ISSUANCE_AUTHORIZATION/);
    const certificate = await f.issuer.issue(first);
    assert.equal(f.rowFor(0).value.state, 'CERTIFIED');
    assert.ok(c.equal(f.rowFor(0).value.certificate, certificate));
    assert.equal(verifyMTC(certificate, { ...f.trust, profileID: f.profileID }).mode, 'STANDALONE');
    assert.ok(c.equal(await f.issuer.issue(first), certificate));
  } finally {
    f.close();
  }
});

// 60 seconds is within the 120-second approval, 121 is past it.
for (const seconds of [60, 121]) {
  test(`a first completion whose mirrors answer after ${seconds} seconds is certified`, async () => {
    const f = await fixture();
    try {
      const first = await f.request('Slow mirror subject');
      f.state.mirrorsUp = true;
      const [slow] = f.issuer.mirrors;
      f.issuer.mirrors[0] = { cosign: async (args) => {
        f.advance(seconds);
        return slow.cosign(args);
      } };
      const certificate = await f.issuer.issue(first);
      assert.equal(f.rowFor(0).value.state, 'CERTIFIED');
      assert.equal(verifyMTC(certificate, { ...f.trust, profileID: f.profileID }).mode, 'STANDALONE');
    } finally {
      f.close();
    }
  });
}

for (const [how, cosign] of [
  ['rejects', async () => { throw Error('MIRROR_UNAVAILABLE'); }],
  ['throws synchronously', () => { throw Error('MIRROR_UNAVAILABLE'); }],
]) {
  test(`a mirror that ${how} does not stop an issuance with a quorum`, async () => {
    const f = await fixture();
    try {
      const first = await f.request('Failing mirror subject');
      f.state.mirrorsUp = true;
      f.issuer.mirrors[0] = { cosign };
      const certificate = await f.issuer.issue(first);
      assert.equal(verifyMTC(certificate, { ...f.trust, profileID: f.profileID }).mode, 'STANDALONE');
    } finally {
      f.close();
    }
  });
}

test('a voided appended request is revoked and cannot be completed later', async () => {
  const f = await fixture();
  try {
    const first = await f.request('Voided subject');
    await assert.rejects(f.issuer.issue(first), /MTC_QUORUM/);
    const { id, value } = f.rowFor(0);
    assert.equal(value.state, 'APPENDED');
    assert.equal(f.issuer.voidIssuance(id).state, 'VOIDED');
    assert.equal(f.issuer.voidIssuance(id).state, 'VOIDED');
    assert.deepEqual(f.issuer.revokedRanges(), [{ logNumber: 1, start: 0, end: 1 }]);
    f.state.mirrorsUp = true;
    await assert.rejects(f.issuer.issue(first), /MTC_ISSUANCE_VOIDED/);
    // A later CA-signed tree still covers the voided leaf; the revocation range rejects it.
    const later = await f.request('Later subject');
    const laterCertificate = await f.issuer.issue(later);
    const size = f.issuer.log.head().size;
    const assembled = p.certificateFromTBS(value.tbs, p.OID.mtc, encodeProof({ start: 0, end: size,
      inclusion: f.issuer.log.inclusion(0, size), signatures: decodeProof(p.parseCertificate(laterCertificate).signature).signatures }));
    assert.equal(verifyMTC(assembled, { ...f.trust, profileID: f.profileID }).mode, 'STANDALONE');
    assert.throws(() => verifyMTC(assembled, { ...f.trust, profileID: f.profileID,
      revokedRanges: f.issuer.revokedRanges() }), /MTC_REVOKED/);
    assert.throws(() => f.issuer.voidIssuance(f.rowFor(1).id), /MTC_ISSUANCE_STATE/);
  } finally {
    f.close();
  }
});
