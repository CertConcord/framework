import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as m from './mtc.mjs';
import { Journal, readControl } from './state.mjs';
import { MTCIssuer } from './issuance.mjs';
import { RegistrationAuthority, createCSR, verifyCSR, issueRAR } from './enrollment.mjs';
import { issuanceRequestID } from './enrollment-scope.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { landmarkRelativeCertificate } from './transparency.mjs';
import { LandmarkStore } from './landmark.mjs';
import { IndexedMerkleLog } from './storage/merkle.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { rawMTCTBS } from './mtc-raw-fixtures.mjs';
import { bindClassicalFixture } from './classical-fixtures.mjs';

// Labs IG1 (and its matrix, landmark, MTCIssuer, residue and void supplements): issuance
// admits only what verifyMTC accepts for the same profile, and refuses it before log.append.
const corpus = JSON.parse(
  readFileSync(new URL('./vectors/mtc-issue-verify-labs.json', import.meta.url)),
);
const PERSON = 'CERTCONCORD-PERSON-SIGN-v1',
  PASSKEY = 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1';
const policyHash = Buffer.alloc(64, 1),
  rtmHash = Buffer.alloc(64, 2);
const keyOf = (hex) => {
  const der = Buffer.from(hex, 'hex');
  try {
    return createPublicKey({ key: der, type: 'spki', format: 'der' });
  } catch {
    return der;
  }
};
const outcome = (action) => {
  try {
    const result = action();
    return result.mode;
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return overall === 'INVALID' ? reason : `${overall} ${reason}`;
  }
};

for (const row of corpus.cases)
  test(`Labs issue/verify vector ${row.id}`, () => {
    const raw = Buffer.from(row.certificateHex, 'hex');
    assert.equal(c.sha256(raw).toString('hex'), row.sha256);
    const policy = row.policy,
      result = outcome(() =>
        m.verifyMTC(raw, {
          caID: policy.caID,
          caPublicKey: keyOf(policy.caPublicKeyHex),
          members: policy.members.map((v) => ({ ...v, publicKey: keyOf(v.publicKeyHex) })),
          threshold: policy.threshold,
          membershipEpoch: 1,
          revokedRanges: [],
          policyHash,
          rtmHash,
          at: policy.at,
          ...(policy.profileID ? { profileID: policy.profileID } : {}),
        }),
      );
    assert.equal(result, row.expectedOverall ? `${row.expectedOverall} ${row.expected}` : row.expected);
  });

const caID = '32473.10',
  logNumber = 1,
  at = c.now(),
  ca = c.generate('ml-dsa-87'),
  mirrors = [0, 1].map((i) => ({ id: '32473.' + (20 + i), operatorID: 'op-' + i, ...c.generate('ml-dsa-87') })),
  trust = { caID, caPublicKey: ca.publicKey, members: mirrors, threshold: 2, membershipEpoch: 1, revokedRanges: [], at, policyHash, rtmHash };
const cosigners = [{ id: caID, privateKey: ca.privateKey }, ...mirrors];
const nul = Buffer.from('00000000', 'hex');
const tlv = (tag, body) => c.der(tag, body);
const ext = (id, value, critical) =>
  tlv(0x30, Buffer.concat([c.oid(id), critical ? Buffer.from([1, 1, 255]) : Buffer.alloc(0), tlv(4, value)]));
const fields = (key, extra = {}) => ({
  publicKey: key.publicKey,
  subject: p.name('Synthetic person'),
  notBefore: at - 3600,
  notAfter: at + 3600,
  profileID: PERSON,
  ...extra,
});

test('IG1 H0-H3: PERSON-SIGN issuance refuses classical subject keys before an entry exists', () => {
  const holders = {
    H0: bindClassicalFixture(generateKeyPairSync('ml-dsa-65')),
    H1: bindClassicalFixture(generateKeyPairSync('ed25519')),
    H2: bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-256' })),
    H3: bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-384' })),
  };
  for (const [name, h] of Object.entries(holders)) {
    if (name === 'H0') {
      const tbs = m.createMTCTBS(fields(h), { caID, logNumber, index: 2 }),
        entries = [nul, nul, m.logEntryFromTBS(tbs), nul],
        raw = m.issueMTC(tbs, { entries, index: 2, caID, logNumber, cosigners, profileID: PERSON });
      assert.equal(m.verifyMTC(raw, { ...trust, profileID: PERSON }).mode, 'STANDALONE');
      continue;
    }
    assert.throws(() => m.createMTCTBS(fields(h), { caID, logNumber, index: 2 }), {
      code: 'MTC_DOCUMENT_KEY_ALGORITHM',
    });
    // The same shared check runs in issueMTC for a TBS built elsewhere.
    const tbs = rawMTCTBS(fields(h), { caID, logNumber, index: 2 });
    assert.throws(
      () =>
        m.issueMTC(tbs, {
          entries: [nul, nul, m.logEntryFromTBS(tbs), nul],
          index: 2,
          caID,
          logNumber,
          cosigners,
          profileID: PERSON,
        }),
      { code: 'MTC_DOCUMENT_KEY_ALGORITHM' },
    );
  }
});

test('IG1 G0-G5: the TBS checks of verifyMTC run before log.append', () => {
  const ml65 = () => bindClassicalFixture(generateKeyPairSync('ml-dsa-65')),
    p256 = () => bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-256' }));
  const cases = [
    ['G0', fields(ml65()), 'ISSUED'],
    ['G1', fields(ml65(), { ca: true }), 'MTC_CA_NOT_ALLOWED'],
    ['G2', fields(ml65(), { extraExtensions: [ext('1.3.6.1.4.1.32473.99.1', Buffer.from([5, 0]), true)] }),
      'MTC_UNKNOWN_CRITICAL_EXTENSION'],
    ['G3', fields(ml65(), { extraExtensions: [ext('1.3.6.1.4.1.32473.99.1', Buffer.from([5, 0]), false)] }),
      'ISSUED'],
    ['G4', fields(p256(), { profileID: PASSKEY }), 'PASSKEY_CERTIFICATE_BINDING'],
    ['G5', fields(ml65(), { extraExtensions: [ext('2.5.29.37', tlv(0x30, c.oid('1.3.6.1.5.5.7.3.4')), false)] }),
      'DUPLICATE_EXTENSION'],
  ];
  const journal = new Journal();
  try {
    for (const [name, options, expected] of cases) {
      const log = new IndexedMerkleLog(journal, 'ig1-' + name),
        index = log.head().size;
      const attempt = () => {
        const tbs = m.createMTCTBS(options, { caID, logNumber, index });
        assert.equal(log.append(m.requireRecognizedLogEntry(m.logEntryFromTBS(tbs)), name), index);
        const entries = log.entries(0, index + 1);
        return m.issueMTC(tbs, { entries, index, caID, logNumber, cosigners, profileID: options.profileID });
      };
      if (expected === 'ISSUED') {
        const raw = attempt();
        assert.equal(m.verifyMTC(raw, { ...trust, profileID: options.profileID }).mode, 'STANDALONE');
        assert.equal(log.head().size, 1);
      } else {
        assert.throws(attempt, { code: expected }, name);
        assert.equal(log.head().size, 0, name);
      }
    }
  } finally {
    journal.close();
  }
});

test('IG1 LR0/LR1: a landmark-relative certificate is bound to entries[index]', () => {
  const tbsAt = (index) =>
    m.createMTCTBS(fields(bindClassicalFixture(generateKeyPairSync('ml-dsa-65'))), { caID, logNumber, index });
  const tbs = Array.from({ length: 8 }, (_, i) => tbsAt(i)),
    entries = tbs.map((v) => m.logEntryFromTBS(v));
  const cache = [{ caID, logNumber, start: 4, end: 8, root: m.treeHash(entries.slice(4, 8)), membershipEpoch: 1,
    mode: 'LIVE', policyHash, rtmHash, validFrom: at - 1, expiresAt: at + 600 }];
  const lr0 = landmarkRelativeCertificate(tbs[5], { entries, index: 5, start: 4, end: 8, caID, profileID: PERSON });
  assert.equal(
    m.verifyMTC(lr0, { ...trust, policyHash, rtmHash, trustedSubtrees: cache, profileID: PERSON }).mode,
    'LANDMARK',
  );
  assert.throws(
    () => landmarkRelativeCertificate(tbs[6], { entries, index: 5, start: 4, end: 8, caID }),
    { code: 'MTC_ENTRY_BINDING' },
  );
  for (const [start, end] of [[3, 8], [0, 4], [5, 5]])
    assert.throws(() => landmarkRelativeCertificate(tbs[5], { entries, index: 5, start, end }), {
      code: 'SUBTREE_RANGE',
    });
});

// The MTCIssuer flow of the Labs probe: RA control certificate, ISSUER and COSIGNER
// authorities, one ML-DSA-87 mirror, threshold 1, PERSON-SIGN.
function issuerFixture(t, { path, mirrorFailure, caPrivateKey } = {}) {
  const failure = { mode: mirrorFailure };
  const journals = [],
    journal = (file) => {
      const j = new Journal(file);
      journals.push(j);
      return j;
    };
  t.after(() => journals.forEach((j) => j.close()));
  const control = (serial) => {
    const key = c.generate('ml-dsa-87'),
      subject = p.name('Synthetic MTC issuance authority ' + serial);
    return { ...key, certificate: p.issueCertificate({ publicKey: key.publicKey, issuer: subject, subject, serial,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1', notBefore: at - 60, notAfter: at + 86400 }, key.privateKey) };
  };
  const ra = control(1),
    caControl = control(2),
    member = { id: '32474.1', operatorID: 'identity-mirror', ...c.generate('ml-dsa-87') },
    scope = { trustDomainID: c.random(), issuerID: '32473.1', issuerKeyID: c.keyID(caControl.publicKey),
      representation: 'MTC' },
    resolver = exampleAuthorityResolver({ at, trustDomainID: scope.trustDomainID, authorities: [
      { certificate: ra.certificate, roles: ['REGISTRATION_AUTHORITY'] },
      { certificate: caControl.certificate, roles: ['ISSUER'] },
      { mode: 'RAW_KEY', publicKeyDER: c.spki(member.publicKey), roles: ['COSIGNER'], knownAt: at - 60,
        validFrom: at - 60, validUntil: at + 86400 }] }),
    raService = new RegistrationAuthority({ journal: journal(), ...ra, approve: async () => ({ approved: true }) }),
    real = new m.Mirror({ journal: journal(), id: member.id, privateKey: member.privateKey }),
    mirror = {
      cosign: async (args) => {
        if (failure.mode === 'unavailable') throw Error('MIRROR_UNAVAILABLE');
        const response = await real.cosign(args);
        return failure.mode === 'invalid-signature'
          ? { ...response, signature: Buffer.alloc(response.signature.length) }
          : response;
      },
    },
    config = { raCertificate: ra.certificate, caID: scope.issuerID, logNumber: 1,
      privateKey: caPrivateKey ?? caControl.privateKey,
      policyHash, rtmHash, membershipEpoch: 1, members: [member], threshold: 1, mirrors: [mirror],
      allowedProfiles: [PERSON], issuanceScope: scope, authorityResolver: resolver,
      issuerCertificate: caControl.certificate };
  let issuerJournal = journal(path);
  const state = { issuer: new MTCIssuer({ ...config, journal: issuerJournal }) };
  const reopen = () => {
    journals.splice(journals.indexOf(issuerJournal), 1);
    issuerJournal.close();
    issuerJournal = journal(path);
    state.issuer = new MTCIssuer({ ...config, journal: issuerJournal });
  };
  const rows = () =>
    issuerJournal.list('mtc-issuance').map((row) => issuerJournal.get('mtc-issuance', row.id).value);
  const csrOf = (key) => createCSR({ ...key, subject: p.name('Synthetic MTC issuance subject') });
  const approved = async (key) => {
    const csr = csrOf(key);
    return { csr, rar: await raService.authorize({ csr, subjectID: c.random(), profileID: PERSON, policyHash,
      identityEvidenceHash: c.random(64), issuanceScope: scope }) };
  };
  // An authorization signed with the RA key without the RA's profile check, so the issuer's
  // own refusal before log.append is observable.
  const signedWithoutRACheck = (key) => {
    const csr = csrOf(key),
      q = verifyCSR(csr);
    return { csr, rar: issueRAR({ schemaVersion: 2, requestID: c.random(), subjectID: c.random(), profileID: PERSON,
      policyHash, identityEvidenceHash: c.random(64), issuanceScope: scope, spkiHash: c.sha512(q.spki),
      csrHash: c.sha512(csr), possessionMode: q.possessionMode, issuedAt: c.now(), expiresAt: c.now() + 120 },
    ra) };
  };
  const verifyTrust = { caID: scope.issuerID, caPublicKey: caControl.publicKey, members: [member], threshold: 1,
    policyHash, rtmHash, membershipEpoch: 1, revokedRanges: [], profileID: PERSON, at };
  return { state, reopen, rows, approved, signedWithoutRACheck, verifyTrust, ra, failure,
    journal: () => issuerJournal, scope };
}

const classical = {
  S2: () => bindClassicalFixture(generateKeyPairSync('ed25519')),
  S3: () => bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-256' })),
  S4: () => bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'P-384' })),
};

test('IG1 S0-S4: MTCIssuer refuses a profile-invalid subject key with the log head at 0', async (t) => {
  t.mock.method(Date, 'now', () => at * 1000);
  for (const [name, key] of [['S0', c.generate('ml-dsa-65')], ['S1', c.generate('ml-dsa-87')]]) {
    const f = issuerFixture(t),
      certificate = await f.state.issuer.issue(await f.approved(key));
    assert.equal(m.verifyMTC(certificate, f.verifyTrust).mode, 'STANDALONE', name);
    assert.equal(f.state.issuer.log.head().size, 1);
    assert.deepEqual(f.rows().map((v) => v.state), ['CERTIFIED']);
  }
  for (const [name, generate] of Object.entries(classical)) {
    const f = issuerFixture(t);
    // RA approval refuses the key for the MTC representation.
    await assert.rejects(f.approved(generate()), { code: 'MTC_DOCUMENT_KEY_ALGORITHM' }, name);
    // An authorization that reached the CA anyway is refused before log.append.
    await assert.rejects(f.state.issuer.issue(f.signedWithoutRACheck(generate())), {
      code: 'MTC_DOCUMENT_KEY_ALGORITHM',
    }, name);
    assert.equal(f.state.issuer.log.head().size, 0, name);
    assert.deepEqual(f.rows(), [], name);
  }
});

test('IG1 A1-A3: no Ed25519 entry is appended, retried or carried into a cosigned range', async (t) => {
  t.mock.method(Date, 'now', () => at * 1000);
  const f = issuerFixture(t),
    a1 = f.signedWithoutRACheck(bindClassicalFixture(generateKeyPairSync('ed25519')));
  await assert.rejects(f.state.issuer.issue(a1), { code: 'MTC_DOCUMENT_KEY_ALGORITHM' });
  assert.equal(f.state.issuer.log.head().size, 0);
  await assert.rejects(f.state.issuer.issue(a1), { code: 'MTC_DOCUMENT_KEY_ALGORITHM' });
  assert.equal(f.state.issuer.log.head().size, 0);
  assert.deepEqual(f.rows(), []);
  const certificate = await f.state.issuer.issue(await f.approved(c.generate('ml-dsa-65'))),
    parsed = p.parseCertificate(certificate),
    proof = m.decodeProof(parsed.signature);
  assert.equal(parsed.serial & ((1n << 48n) - 1n), 0n);
  assert.deepEqual([proof.start, proof.end], [0n, 1n]);
  for (const entry of f.state.issuer.log.entries(0, Number(proof.end)))
    // The logged SPKI AlgorithmIdentifier is never id-Ed25519 (1.3.101.112).
    assert.notEqual(c.oidText(c.parseDER(c.seq(entry.subarray(4))).children[4].children[0]), '1.3.101.112');
  assert.equal(m.verifyMTC(certificate, f.verifyTrust).mode, 'STANDALONE');
});

// DTI section 16 and Review's IG1 scope ruling: only a deterministic failure after
// log.append voids the request; a transient one leaves it APPENDED for reconciliation.
const voidedDurably = async (t, prepare, code, fixtureOptions = {}) => {
  t.mock.method(Date, 'now', () => at * 1000);
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-ig1-'));
  const f = issuerFixture(t, { path: join(directory, 'issuer.sqlite'), ...fixtureOptions });
  // Registered after the fixture, so its journals close before the directory is removed.
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const request = await prepare(f);
  await assert.rejects(f.state.issuer.issue(request), { code });
  const check = () => {
    assert.equal(f.state.issuer.log.head().size, 1);
    assert.deepEqual(f.rows().map((v) => [v.state, v.reason, v.index]), [['VOIDED', code, 0]]);
    assert.deepEqual(f.state.issuer.revokedRanges(), [{ logNumber: 1, start: 0, end: 1 }]);
  };
  check();
  f.reopen();
  check();
  f.failure.mode = undefined;
  await assert.rejects(f.state.issuer.issue(request), { code: 'MTC_ISSUANCE_VOIDED' });
  const id = issuanceRequestID(readControl(request.rar, 'RegistrationAuthorization', f.ra.certificate));
  assert.equal(f.state.issuer.voidIssuance(id).state, 'VOIDED');
  check();
};

// A CA key that does not match the issuance scope is refused before log.append; a CA signer
// that produces a cosignature its own key does not verify (fault injected) voids the request.
test('IG1: a CA cosignature its own key does not verify voids the request durably', (t) =>
  voidedDurably(t, async (f) => {
    t.mock.method(f.state.issuer, 'caCosignature', () => Buffer.alloc(4627));
    return f.approved(c.generate('ml-dsa-65'));
  }, 'MTC_CA_COSIGNATURE'));

test('IG1: a CA key outside the issuance scope is refused before log.append', async (t) => {
  t.mock.method(Date, 'now', () => at * 1000);
  const f = issuerFixture(t, { caPrivateKey: c.generate('ml-dsa-87').privateKey });
  await assert.rejects(f.state.issuer.issue(await f.approved(c.generate('ml-dsa-65'))),
    { code: 'ISSUANCE_SCOPE' });
  assert.equal(f.state.issuer.log.head().size, 0);
  assert.deepEqual(f.rows(), []);
});

// The residue of an earlier issuer: a PERSON-SIGN entry that is in the log and APPENDED.
const retained = (key, extraExtensions = []) => async (f) => {
    const request = f.signedWithoutRACheck(key),
      authorization = readControl(request.rar, 'RegistrationAuthorization', f.ra.certificate),
      id = issuanceRequestID(authorization),
      tbs = rawMTCTBS({ publicKey: key.publicKey, subject: p.name('Synthetic MTC issuance subject'),
        profileID: PERSON, extraExtensions }, { caID: f.scope.issuerID, logNumber: 1, index: 0 });
    assert.equal(f.state.issuer.log.append(m.logEntryFromTBS(tbs), id), 0);
    f.journal().put('mtc-issuance', id, { state: 'APPENDED', tbs, index: 0, rarHash: c.sha512(request.rar),
      profileID: PERSON, appendedAt: at });
    return request;
  };
test('IG1: a retained appended entry the profile rejects is voided on its certification path', (t) =>
  // Labs A1: an Ed25519 key.
  voidedDurably(t, retained(bindClassicalFixture(generateKeyPairSync('ed25519'))), 'MTC_DOCUMENT_KEY_ALGORITHM'));
test('a retained appended entry with noRevAvail and CRL distribution points is voided', (t) =>
  voidedDurably(t, retained(c.generate('ml-dsa-65'), [
    p.extension('2.5.29.56', c.der(5, Buffer.alloc(0))),
    p.extension('2.5.29.31', c.seq(c.seq(c.der(0xa0, c.der(0xa0, c.der(0x86, Buffer.from('http://crl.example/a'))))))),
  ]), 'MTC_NO_REVOCATION_CONFLICT'));
test('a retained appended entry with policyConstraints that is not critical is voided', (t) =>
  voidedDurably(t, retained(c.generate('ml-dsa-65'), [
    p.extension('2.5.29.36', c.seq(c.der(0x80, Buffer.from([0])))),
  ]), 'MTC_CERTIFICATE_CONSTRAINTS_UNSUPPORTED'));

// A mirror that is unavailable or returns an invalid cosignature is a mirror-side fault a retry
// can cure: the quorum is short, and the request stays APPENDED for reconciliation.
for (const [failure, code] of [['unavailable', 'MTC_QUORUM'], ['invalid-signature', 'MTC_COSIGNATURE']])
test(`IG1: a mirror fault (${failure}) keeps the request APPENDED and reconciles it at the same index`, async (t) => {
  t.mock.method(Date, 'now', () => at * 1000);
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-ig1-'));
  const f = issuerFixture(t, { path: join(directory, 'issuer.sqlite'), mirrorFailure: failure });
  // Registered after the fixture, so its journals close before the directory is removed.
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const request = await f.approved(c.generate('ml-dsa-65'));
  await assert.rejects(f.state.issuer.issue(request), { code });
  await assert.rejects(f.state.issuer.issue(request), { code });
  assert.deepEqual(f.rows().map((v) => [v.state, v.index]), [['APPENDED', 0]]);
  assert.deepEqual(f.state.issuer.revokedRanges(), []);
  f.reopen();
  const root = f.state.issuer.log.root();
  f.failure.mode = undefined;
  const certificate = await f.state.issuer.issue(request);
  assert.equal(f.state.issuer.log.head().size, 1);
  assert.deepEqual(f.state.issuer.log.root(), root);
  assert.deepEqual(f.rows().map((v) => [v.state, v.index]), [['CERTIFIED', 0]]);
  assert.equal(p.parseCertificate(certificate).serial & ((1n << 48n) - 1n), 0n);
  assert.equal(m.verifyMTC(certificate, f.verifyTrust).mode, 'STANDALONE');
  assert.deepEqual(f.state.issuer.revokedRanges(), []);
});

test('an ML-DSA-87 CA cosignature uses the empty context and is 4627 octets', () => {
  // MTC -09 editor's copy (#379): an ML-DSA CA cosignature signs the encoded CosignedSubtree with
  // the default empty context string.
  const tbs = m.createMTCTBS(fields(c.generate('ml-dsa-65')), { caID, logNumber, index: 0 }),
    entries = [m.logEntryFromTBS(tbs)],
    raw = m.issueMTC(tbs, { entries, index: 0, caID, logNumber, cosigners }),
    { root } = m.verifyMTC(raw, trust),
    proof = m.decodeProof(p.parseCertificate(raw).signature),
    { signature } = proof.signatures.find((s) => s.cosignerID === caID),
    message = m.cosignedMessage({ cosignerID: caID, caID, logNumber, start: proof.start, end: proof.end, root });
  assert.equal(signature.length, 4627);
  assert.equal(cryptoVerify(null, message, { key: ca.publicKey, context: Buffer.alloc(0) }, signature), true);
  assert.equal(cryptoVerify(null, message, { key: ca.publicKey, context: Buffer.from('MTC') }, signature), false);
});

test('an ML-DSA-44 mirror cosignature is verified but never produced', () => {
  // C2SP mtc-tlog v0.2.0 "Cosigners": an MTC cosigner signs with ML-DSA-44. The reference
  // verifies such a cosignature; its CA, mirrors and landmark publisher still sign ML-DSA-87.
  const tbs = m.createMTCTBS(fields(c.generate('ml-dsa-65')), { caID, logNumber, index: 0 }),
    entries = [m.logEntryFromTBS(tbs)],
    raw = m.issueMTC(tbs, { entries, index: 0, caID, logNumber, cosigners: [cosigners[0], cosigners[1]] }),
    { root } = m.verifyMTC(raw, { ...trust, threshold: 1, members: [mirrors[0]] }),
    mirror44 = { id: '32473.30', operatorID: 'op-44', ...generateKeyPairSync('ml-dsa-44') },
    proof = m.decodeProof(p.parseCertificate(raw).signature);
  const message = m.cosignedMessage({ cosignerID: mirror44.id, caID, logNumber, start: proof.start, end: proof.end, root }),
    signature = cryptoSign(null, message, mirror44.privateKey);
  assert.equal(signature.length, 2420);
  const withMirror44 = p.certificateFromTBS(tbs, p.OID.mtc,
    m.encodeProof({ ...proof, signatures: [...proof.signatures, { cosignerID: mirror44.id, signature }] }));
  const policy = { ...trust, members: [mirrors[0], mirror44] };
  const result = m.verifyMTC(withMirror44, policy);
  assert.equal(result.mode, 'STANDALONE');
  assert.deepEqual(result.verifiedCosigners.map((v) => v.id).sort(), [mirrors[0].id, mirror44.id].sort());
  // A wrong-length or altered ML-DSA-44 signature does not count.
  for (const bad of [signature.subarray(0, 2419), Buffer.concat([signature.subarray(0, 2419), Buffer.from([signature[2419] ^ 1])])]) {
    const altered = p.certificateFromTBS(tbs, p.OID.mtc,
      m.encodeProof({ ...proof, signatures: [...proof.signatures, { cosignerID: mirror44.id, signature: bad }] }));
    assert.throws(() => m.verifyMTC(altered, policy), { code: 'MTC_COSIGNATURE' });
  }
  // Output stays ML-DSA-87: the issuer and the landmark publisher refuse an ML-DSA-44 key.
  assert.throws(() => m.requireMTCCosignerKey(mirror44.publicKey), { code: 'MTC_COSIGNER_ALGORITHM' });
  assert.equal(m.requireMTCCosignerKey(mirror44.publicKey, { verifyOnly: true }).length, 1334);
});

test('K1: CA and mirror cosigners admit ML-DSA-87 (and verify-only ML-DSA-44), decided from the SPKI before signatures', () => {
  const tbs = m.createMTCTBS(fields(c.generate('ml-dsa-65')), { caID, logNumber, index: 0 }),
    entries = [m.logEntryFromTBS(tbs)],
    issued = m.issueMTC(tbs, { entries, index: 0, caID, logNumber, cosigners }),
    proof = m.decodeProof(p.parseCertificate(issued).signature),
    raw = p.certificateFromTBS(tbs, p.OID.mtc, m.encodeProof({ ...proof,
      signatures: [...proof.signatures, { cosignerID: '32473.99', signature: c.random(64) }] }));
  // Control: all ML-DSA-87; an unknown cosigner ID is ignored whatever its algorithm.
  assert.equal(m.verifyMTC(raw, trust).mode, 'STANDALONE');
  const unsupported = { code: 'MTC_COSIGNER_ALGORITHM', overall: 'UNSUPPORTED' };
  // A configured ML-DSA-44 key is admitted for verification; a CA signature made by another key
  // then fails, and a valid quorum of the remaining mirror still stands.
  const mlDsa44 = generateKeyPairSync('ml-dsa-44').publicKey;
  assert.throws(() => m.verifyMTC(raw, { ...trust, caPublicKey: mlDsa44 }), { code: 'MTC_COSIGNATURE' });
  assert.equal(
    m.verifyMTC(raw, { ...trust, threshold: 1, members: [mirrors[0], { ...mirrors[1], publicKey: mlDsa44 }] }).mode,
    'STANDALONE',
  );
  for (const type of ['ml-dsa-65', 'ed25519']) {
    const other = bindClassicalFixture(generateKeyPairSync(type)).publicKey;
    assert.throws(() => m.verifyMTC(raw, { ...trust, caPublicKey: other }), unsupported, type);
    // A recognized mirror outside the set makes the policy unsupported even with a quorum left.
    assert.throws(
      () =>
        m.verifyMTC(raw, { ...trust, threshold: 1,
          members: [mirrors[0], { ...mirrors[1], publicKey: other }] }),
      unsupported,
      type,
    );
  }
  for (const der of [Buffer.from('3000', 'hex'), c.spki(ca.publicKey).subarray(0, 100), Buffer.alloc(0)])
    assert.throws(() => m.verifyMTC(raw, { ...trust, caPublicKey: der }), { code: 'MTC_COSIGNER_SPKI' });
  const distribution = p.name('Synthetic landmark distribution'),
    distributionCertificate = p.issueCertificate({ publicKey: ca.publicKey, issuer: distribution,
      subject: distribution, serial: 1 }, ca.privateKey),
    distributionDomain = c.random();
  const store = new LandmarkStore({ journal: undefined, caID, logNumber, caPublicKey: ca.publicKey,
    certificate: distributionCertificate, trustDomainID: distributionDomain,
    authorityResolver: exampleAuthorityResolver({ trustDomainID: distributionDomain,
      authorities: [{ certificate: distributionCertificate, roles: ['ISSUER'] }] }),
    members: [mirrors[0], { ...mirrors[1], publicKey: bindClassicalFixture(generateKeyPairSync('ed25519')).publicKey }], threshold: 2,
    policyHash, rtmHash, membershipEpoch: 1 });
  assert.throws(() => store.accept(Buffer.alloc(0)), unsupported);
});

test('issueMTC signs only the entry that the serial number names, with keys that the verifier admits', () => {
  const caID = '32473.7', key = c.generate('ml-dsa-87'), at = c.now(),
    tbs = (logNumber, index) => m.createMTCTBS({ publicKey: c.generate('ml-dsa-65').publicKey,
      subject: p.name('Synthetic holder'), notBefore: at - 60, notAfter: at + 3600,
      profileID: 'CERTCONCORD-PERSON-SIGN-v1' }, { caID, logNumber, index }),
    issue = (request, { index = 0, logNumber = 1, signer = key, others = [] } = {}) => {
      const entry = m.logEntryFromTBS(request);
      return m.issueMTC(request, { entries: [entry, entry], index, caID, logNumber,
        cosigners: [{ id: caID, privateKey: signer.privateKey }, ...others],
        profileID: 'CERTCONCORD-PERSON-SIGN-v1' });
    };
  assert(issue(tbs(1, 0)));
  assert(issue(tbs(1, 1), { index: 1 }));
  assert(issue(tbs(2, 1), { index: 1, logNumber: 2 }));
  for (const [request, options] of [[tbs(1, 1), {}], [tbs(1, 0), { index: 1 }], [tbs(1, 0), { logNumber: 2 }]])
    assert.throws(() => issue(request, options), { code: 'MTC_SERIAL' });
  for (const algorithm of ['ml-dsa-65', 'ml-dsa-44']) {
    const signer = generateKeyPairSync(algorithm);
    assert.throws(() => issue(tbs(1, 0), { signer }), { overall: 'UNSUPPORTED', code: 'MTC_COSIGNER_ALGORITHM' });
    assert.throws(() => issue(tbs(1, 0), { others: [{ id: '32473.8', privateKey: signer.privateKey }] }),
      { overall: 'UNSUPPORTED', code: 'MTC_COSIGNER_ALGORITHM' });
  }
  const second = c.generate('ml-dsa-87');
  assert(issue(tbs(1, 0), { others: [{ id: '32473.8', privateKey: second.privateKey }] }));
});
