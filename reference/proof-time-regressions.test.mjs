import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as fx from './cades-fixtures.mjs';
import * as cades from './cades.mjs';
import { padesFixture } from './pades-fixtures.mjs';
import * as pades from './pades.mjs';
import { Journal } from './state.mjs';
import { VerificationError } from './verification-result.mjs';
import { TimestampAuthority, timestampRequest, tokenFromResponse } from './timestamp.mjs';
import {
  createERS, verifyERSOriginalProof, createXMLERS, renewXMLERS, verifyXMLERSPreservation,
} from './archive.mjs';
import { applicationFixture, O } from './timestamp-application-fixtures.mjs';

const { epoch } = fx;

test('CAdES-B without POE cannot choose a validation time before a known revocation', () => {
  const f = fx.fixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
  try {
    const b = f.baseCMS(cades);
    const revoked = f.crl({ number: 2, thisUpdate: epoch + 50, nextUpdate: epoch + 1000,
      entries: [{ revokedAt: epoch + 30, reason: 1 }] });
    const policy = f.policy({ currentMaterial: { certificates: [], crls: [revoked] } });
    const verify = (validationTime) => cades.verifyCAdES(b, { content: f.content, minimumLevel: 'B',
      validationTime, knowledgeTime: epoch + 60, policy });
    assert.equal(verify(epoch + 60).reason, 'CADES_CERTIFICATE_REVOKED');
    for (const validationTime of [epoch + 29, epoch + 10]) {
      const result = verify(validationTime);
      assert.equal(result.overall, 'INDETERMINATE');
      assert.equal(result.reason, 'CADES_SIGNER_REVOKED_NO_POE');
    }
    // Without a known revocation the probe adds nothing to the caller's validation time.
    const fresh = f.crl({ number: 2, thisUpdate: epoch + 50, nextUpdate: epoch + 1000, entries: [] });
    const clean = f.policy({ currentMaterial: { certificates: [], crls: [fresh] } });
    assert.notEqual(cades.verifyCAdES(b, { content: f.content, minimumLevel: 'B', validationTime: epoch + 29,
      knowledgeTime: epoch + 60, policy: clean }).reason, 'CADES_SIGNER_REVOKED_NO_POE');
  } finally { f.close(); }
});

test('PAdES-B without POE cannot choose a validation time before a known revocation', async () => {
  const pf = padesFixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
  try {
    const b = await pf.sign(pades);
    const revoked = pf.crl({ number: 2, thisUpdate: epoch + 50, nextUpdate: epoch + 1000,
      entries: [{ revokedAt: epoch + 30, reason: 1 }] });
    const policy = pf.policy({ currentMaterial: { certificates: [], crls: [revoked] } });
    const verify = (t) => pades.verifyPAdES(b, { minimumLevel: 'B', validationTime: epoch + t,
      knowledgeTime: epoch + 60, policy });
    assert.equal((await verify(60)).reason, 'CADES_CERTIFICATE_REVOKED');
    const early = await verify(29);
    assert.equal(early.overall, 'INDETERMINATE');
    assert.equal(early.reason, 'PADES_SIGNER_REVOKED_NO_POE');
  } finally { pf.close(); }
});

// A certificateHold at +30 released by a later complete CRL at +55: at knowledgeTime the
// profile decides UNSUPPORTED, and an earlier caller-selected time cannot turn that into VALID.
const heldThenReleased = (f) => [
  f.crl({ number: 2, thisUpdate: epoch + 50, nextUpdate: epoch + 1000, entries: [{ revokedAt: epoch + 30, reason: 6 }] }),
  f.crl({ number: 3, thisUpdate: epoch + 55, nextUpdate: epoch + 1000, entries: [] })];

test('CAdES-B without POE keeps a released hold UNSUPPORTED at a caller-selected time', () => {
  const f = fx.fixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
  try {
    const b = f.baseCMS(cades);
    const policy = f.policy({ currentMaterial: { certificates: [], crls: heldThenReleased(f) } });
    const verify = (t) => cades.verifyCAdES(b, { content: f.content, minimumLevel: 'B',
      validationTime: epoch + t, knowledgeTime: epoch + 60, policy });
    assert.equal(verify(60).reason, 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED');
    const early = verify(29);
    assert.equal(early.overall, 'UNSUPPORTED');
    assert.equal(early.reason, 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED');
  } finally { f.close(); }
});

test('PAdES-B without POE keeps a released hold UNSUPPORTED at a caller-selected time', async () => {
  const pf = padesFixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
  try {
    const b = await pf.sign(pades);
    const policy = pf.policy({ currentMaterial: { certificates: [], crls: heldThenReleased(pf) } });
    const verify = (t) => pades.verifyPAdES(b, { minimumLevel: 'B', validationTime: epoch + t,
      knowledgeTime: epoch + 60, policy });
    assert.equal((await verify(60)).reason, 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED');
    const early = await verify(29);
    assert.equal(early.overall, 'UNSUPPORTED');
    assert.equal(early.reason, 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED');
  } finally { pf.close(); }
});

// A hold released by an earlier CRL stays the profile's unsupported decision even when the
// highest numbered CRL is issued after the caller-selected time. A2: hold +30, released +55,
// keyCompromise +57; A5: hold +20, released +35, second hold +45 still open at knowledgeTime.
const releasedBeforeLaterCRL = {
  A2: { at: 56, crls: (f) => [
    f.crl({ number: 2, thisUpdate: epoch + 50, nextUpdate: epoch + 1000, entries: [{ revokedAt: epoch + 30, reason: 6 }] }),
    f.crl({ number: 3, thisUpdate: epoch + 55, nextUpdate: epoch + 1000, entries: [] }),
    f.crl({ number: 4, thisUpdate: epoch + 58, nextUpdate: epoch + 1000, entries: [{ revokedAt: epoch + 57, reason: 1 }] })] },
  A5: { at: 40, crls: (f) => [
    f.crl({ number: 2, thisUpdate: epoch + 25, nextUpdate: epoch + 1000, entries: [{ revokedAt: epoch + 20, reason: 6 }] }),
    f.crl({ number: 3, thisUpdate: epoch + 35, nextUpdate: epoch + 1000, entries: [] }),
    f.crl({ number: 4, thisUpdate: epoch + 50, nextUpdate: epoch + 1000, entries: [{ revokedAt: epoch + 45, reason: 6 }] })] },
};
const releasedReasons = (v) => v.failures.map((item) => item.reason);

for (const [name, timeline] of Object.entries(releasedBeforeLaterCRL)) {
  test(`CAdES-B without POE reports ${name} released hold as unsupported, not revoked`, () => {
    const f = fx.fixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
    try {
      const b = f.baseCMS(cades);
      const policy = f.policy({ currentMaterial: { certificates: [], crls: timeline.crls(f) } });
      const v = cades.verifyCAdES(b, { content: f.content, minimumLevel: 'B',
        validationTime: epoch + timeline.at, knowledgeTime: epoch + 60, policy });
      assert.equal(v.overall, 'UNSUPPORTED');
      assert.equal(v.reason, 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED');
      assert.ok(!releasedReasons(v).includes('CADES_CERTIFICATE_REVOKED'));
      // The revocation known at knowledgeTime is still reported for a B-level signature.
      assert.ok(releasedReasons(v).includes('CADES_SIGNER_REVOKED_NO_POE'));
    } finally { f.close(); }
  });

  test(`PAdES-B without POE reports ${name} released hold as unsupported, not revoked`, async () => {
    const pf = padesFixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
    try {
      const b = await pf.sign(pades);
      const policy = pf.policy({ currentMaterial: { certificates: [], crls: timeline.crls(pf) } });
      const v = await pades.verifyPAdES(b, { minimumLevel: 'B', validationTime: epoch + timeline.at,
        knowledgeTime: epoch + 60, policy });
      assert.equal(v.overall, 'UNSUPPORTED');
      assert.equal(v.reason, 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED');
      assert.ok(!releasedReasons(v).includes('CADES_CERTIFICATE_REVOKED'));
      assert.ok(releasedReasons(v).includes('PADES_SIGNER_REVOKED_NO_POE'));
    } finally { pf.close(); }
  });
}

test('a keyCompromise effective by the caller time still revokes after a released hold', () => {
  const f = fx.fixture({ signerNotAfter: epoch + 50000, tsaNotAfter: epoch + 50000 });
  try {
    const b = f.baseCMS(cades);
    const policy = f.policy({ currentMaterial: { certificates: [], crls: releasedBeforeLaterCRL.A2.crls(f) } });
    const v = cades.verifyCAdES(b, { content: f.content, minimumLevel: 'B',
      validationTime: epoch + 59, knowledgeTime: epoch + 60, policy });
    assert.equal(v.overall, 'INVALID');
    assert.equal(v.reason, 'CADES_CERTIFICATE_REVOKED');
  } finally { f.close(); }
});

test('ERS original proof accepts certReq=false and external RFC 3161 first tokens', async () => {
  const f = applicationFixture();
  const journal = new Journal();
  try {
    const U = 1_800_000_000, bytes = Buffer.from('preserved original bytes');
    let clock = U + 5;
    const root = c.generate('ml-dsa-87'), key = c.generate('ml-dsa-87'), policy = '1.3.6.1.4.1.32473.90.2';
    const certificate = p.issueCertificate({ publicKey: key.publicKey, serial: 1, issuer: p.name('Archive Root'),
      subject: p.name('Archive TSA'), profileID: 'CERTCONCORD-TSA-v1', notBefore: U - 60, notAfter: U + 3600 },
    root.privateKey);
    const tsa = new TimestampAuthority({ certificate, privateKey: key.privateKey, policy, journal,
      clock: () => clock, accuracySeconds: 0 });
    const pqTrust = { certificate, issuerKey: root.publicKey, policy, validUntil: U + 3600, status: () => true };
    const pqIssue = (certReq) => async (imprint, hashOID) =>
      tokenFromResponse(tsa.issue(timestampRequest(imprint, { hashOID, policy, certReq }).der));
    const externalTrust = { certificate: Buffer.from(f.tsa.der), issuerKey: f.root.publicKey,
      trustedIssuerName: Buffer.from(p.parseCertificate(Buffer.from(f.root.der)).subject),
      policy: O.policy, validUntil: U + 900, status: () => true, signatureProfile: 'EXTERNAL-RFC3161' };
    const externalIssue = async (imprint, hashOID) => f.token(f.request({ imprint,
      hashAlgorithm: hashOID === p.OID.sha512 ? 'sha512' : 'sha256', certReq: true }), { genTime: clock, accuracyMicros: 0 });
    for (const [issue, trust] of [[pqIssue(true), pqTrust], [pqIssue(false), pqTrust], [externalIssue, externalTrust]]) {
      clock = U + 5;
      const record = await createERS(bytes, { tsa: issue });
      const verify = () => verifyERSOriginalProof(record, bytes, { dataValidUntil: U + 600,
        hashValidUntil: { [p.OID.sha512]: U + 600 }, resolveTimestamp: () => trust });
      if (trust === externalTrust) {
        // The external ECDSA P-256 token is accepted up to the classical deadline check, which
        // comes last: at P = U + 5, after the tier A deadline, it has no post-quantum cover (S2).
        assert.throws(verify, (error) => error.code === 'CLASSICAL_DEADLINE_NO_POE' &&
          error.overall === 'INDETERMINATE');
        continue;
      }
      const proof = verify();
      assert.equal(proof.integrity, 'VALID');
      assert.equal(proof.proofOfExistenceUpperBound, U + 5);
      // The candidate time is never accepted without the selected TSA.
      assert.throws(() => verifyERSOriginalProof(record, bytes, { dataValidUntil: U + 600,
        hashValidUntil: { [p.OID.sha512]: U + 600 }, resolveTimestamp: () => { throw Error('offline'); } }),
      (error) => error.code === 'ERS_TSA_TRUST_UNAVAILABLE');
      // A decision about the selected TSA keeps its result and its reason. An open one does not.
      for (const [thrown, code, overall = thrown] of [['INVALID', 'TSA_SELECTION_FAILED'],
        ['UNSUPPORTED', 'TSA_SELECTION_FAILED'], ['INDETERMINATE', 'ERS_TSA_TRUST_UNAVAILABLE'],
        ['VALID', 'ERS_TSA_TRUST_UNAVAILABLE', 'INDETERMINATE']])
        assert.throws(() => verifyERSOriginalProof(record, bytes, { dataValidUntil: U + 600,
          hashValidUntil: { [p.OID.sha512]: U + 600 },
          resolveTimestamp: () => { throw new VerificationError('TSA_SELECTION_FAILED', thrown); } }),
        { code, overall });
      // The same holds when the TSA is selected again for the walk over the record.
      let selections = 0;
      assert.throws(() => verifyERSOriginalProof(record, bytes, { dataValidUntil: U + 600,
        hashValidUntil: { [p.OID.sha512]: U + 600 }, resolveTimestamp: () => {
          if (selections++) throw Error('offline');
          return trust;
        } }), { code: 'ERS_TSA_TRUST_UNAVAILABLE', overall: 'INDETERMINATE' });
      assert.equal(selections, 2);
    }
  } finally { journal.close(); f.close(); }
});

test('XMLERS hash renewal of a whitespace-formatted record verifies under the sequence profile rule', async () => {
  const start = 1800000000, journal = new Journal();
  try {
    const root = c.generate('ml-dsa-87'), key = c.generate('ml-dsa-87'), policy = '1.3.6.1.4.1.32473.90.2';
    const certificate = p.issueCertificate({ publicKey: key.publicKey, serial: 1, issuer: p.name('Test root'),
      subject: p.name('TSA'), profileID: 'CERTCONCORD-TSA-v1', notBefore: start - 10, notAfter: start + 100000 },
    root.privateKey);
    let clock = start;
    const authority = new TimestampAuthority({ certificate, privateKey: key.privateKey, policy, journal,
      clock: () => clock, accuracySeconds: 0 });
    const tsa = async (imprint, hashOID) =>
      tokenFromResponse(authority.issue(timestampRequest(imprint, { hashOID, policy }).der));
    const preservation = (at) => ({ at, dataValidUntil: start + 50,
      hashValidUntil: { [p.OID.sha256]: start + 600, [p.OID.sha512]: start + 5000 },
      resolveTimestamp: () => ({ certificate, issuerKey: root.publicKey, policy, validUntil: start + 5000, status: () => true }) });
    const data = Buffer.from('original bytes');
    const compact = await createXMLERS(data, { tsa, hashOID: p.OID.sha256 });
    const pretty = compact
      .replace('<ArchiveTimeStampSequence>', '<ArchiveTimeStampSequence>\n  ')
      .replace('</ArchiveTimeStampSequence>', '\n</ArchiveTimeStampSequence>');
    clock = start + 200;
    for (const xml of [compact, pretty]) {
      const renewed = await renewXMLERS(xml, data, { tsa, hashRenewal: true, hashOID: p.OID.sha512 });
      assert.equal(verifyXMLERSPreservation(renewed, data, preservation(start + 1000)).preservation, 'VALID');
    }
    // Changing character data that the renewal covered breaks the renewal binding.
    const renewed = await renewXMLERS(pretty, data, { tsa, hashRenewal: true, hashOID: p.OID.sha512 });
    const reformatted = renewed.replace('<ArchiveTimeStampSequence>\n  ', '<ArchiveTimeStampSequence>\n    ');
    assert.throws(() => verifyXMLERSPreservation(reformatted, data, preservation(start + 1000)));
  } finally { journal.close(); }
});
