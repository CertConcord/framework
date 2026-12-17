import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { createCSR, RegistrationAuthority } from './enrollment.mjs';
import { MTCIssuer } from './issuance.mjs';
import { Mirror, verifyMTC } from './mtc.mjs';
import { migrateArrayLog, IndexedMerkleLog } from './storage/merkle.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

// MTC draft-ietf-plants-merkle-tree-certs-09 section 5.4: a CA MUST NOT sign a subtree
// containing an entry whose type or extension_type it does not recognize, whichever
// path wrote that entry. Synthetic CA, RA and three mirrors with threshold 2.
const TYPE_2 = Buffer.from('0000000201', 'hex');
const EXTENDED_NULL = Buffer.from('00040007000000', 'hex');
const NULL_ENTRY = Buffer.from('00000000', 'hex');
const origin = '32473.10.0.1';

async function issueAfterMigration(legacy) {
  const profileID = 'CERTCONCORD-PERSON-SIGN-v1',
    trustDomainID = c.random(),
    policyHash = c.random(64);
  const ca = c.generate('ml-dsa-87'),
    raKey = c.generate('ml-dsa-87');
  const raCertificate = p.issueCertificate(
    {
      publicKey: raKey.publicKey,
      issuer: p.name('Synthetic CA'),
      subject: p.name('Synthetic RA'),
      serial: 1,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
    },
    ca.privateKey,
  );
  const rawKey = (publicKey, roles) => ({
    mode: 'RAW_KEY',
    publicKeyDER: c.spki(publicKey),
    knownAt: c.now() - 60,
    validFrom: c.now() - 60,
    validUntil: c.now() + 86400,
    roles,
  });
  const members = [0, 1, 2].map((i) => ({
    id: '32473.' + (20 + i),
    operatorID: 'op-' + i,
    ...c.generate('ml-dsa-87'),
  }));
  const scope = {
    trustDomainID,
    issuerID: '32473.10',
    issuerKeyID: c.keyID(ca.publicKey),
    representation: 'MTC',
  };
  const authorityResolver = exampleAuthorityResolver({
    trustDomainID,
    authorities: [
      { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
      rawKey(ca.publicKey, ['ISSUER']),
      ...members.map((m) => rawKey(m.publicKey, ['COSIGNER'])),
    ],
  });
  const trust = {
    caID: '32473.10',
    caPublicKey: ca.publicKey,
    members,
    threshold: 2,
    policyHash,
    rtmHash: c.H('SyntheticRTM', {}),
    membershipEpoch: 1,
    revokedRanges: [],
  };
  const journal = new Journal(),
    journals = [journal];
  const result = { migration: null, issue: null, certificate: null };
  try {
    if (legacy) {
      journal.put('mtc-log', origin, { entries: legacy, ids: legacy.map((_, i) => 'legacy:' + i) });
      try {
        result.migration = migrateArrayLog(journal, {
          namespace: 'mtc-log',
          id: origin,
          origin: 'mtc:' + origin,
        });
      } catch (error) {
        result.migration = error.code;
        // Model a log that an earlier release migrated without the recognition check.
        const log = new IndexedMerkleLog(journal, 'mtc:' + origin);
        legacy.forEach((entry, i) => log.append(entry, 'legacy:' + i));
        journal.put('log-migration', 'mtc:' + origin, {
          namespace: 'mtc-log',
          id: origin,
          sourceRevision: 0,
          size: legacy.length,
        });
      }
    }
    const mirrors = members.map((m) => {
      const mj = new Journal();
      journals.push(mj);
      const real = new Mirror({ journal: mj, id: m.id, privateKey: m.privateKey });
      return { cosign: async (args) => real.cosign(args) };
    });
    const raJournal = new Journal();
    journals.push(raJournal);
    const ra = new RegistrationAuthority({
      journal: raJournal,
      certificate: raCertificate,
      privateKey: raKey.privateKey,
      approve: async () => ({ approved: true }),
    });
    const signed = [];
    const issuer = new MTCIssuer({
      ...trust,
      journal,
      raCertificate,
      privateKey: ca.privateKey,
      logNumber: 1,
      mirrors: mirrors.map((m) => ({
        cosign: async (args) => {
          signed.push(args.size);
          return m.cosign(args);
        },
      })),
      allowedProfiles: [profileID],
      issuanceScope: scope,
      authorityResolver,
    });
    const key = c.generate(),
      csr = createCSR({ subject: p.name('Synthetic subject'), ...key });
    const rar = await ra.authorize({
      issuanceScope: scope,
      profileID,
      policyHash,
      identityEvidenceHash: c.random(64),
      subjectID: c.random(),
      csr,
    });
    try {
      result.certificate = await issuer.issue({ csr, rar });
      result.issue = verifyMTC(result.certificate, { ...trust, profileID }).mode;
    } catch (error) {
      result.issue = error.code ?? error.message;
    }
    result.mirrorRequests = signed.length;
    return result;
  } finally {
    journals.forEach((j) => j.close());
  }
}

test('control: a fresh CA log and a migrated null entry still issue standalone certificates', async () => {
  assert.equal((await issueAfterMigration(null)).issue, 'STANDALONE');
  const migrated = await issueAfterMigration([NULL_ENTRY]);
  assert.equal(migrated.migration.size, 1);
  assert.equal(migrated.issue, 'STANDALONE');
});

for (const [name, entry] of [
  ['type 2', TYPE_2],
  ['entry extension', EXTENDED_NULL],
]) {
  test(`migration into a CA issuance log refuses an unrecognized ${name} entry`, async () => {
    const r = await issueAfterMigration([entry]);
    assert.equal(r.migration, 'MTC_ENTRY_UNRECOGNIZED');
  });
  test(`the CA does not sign a range holding an already migrated unrecognized ${name} entry`, async () => {
    const r = await issueAfterMigration([entry]);
    assert.equal(r.certificate, null);
    assert.equal(r.issue, 'MTC_ENTRY_UNRECOGNIZED');
    assert.equal(r.mirrorRequests, 0);
  });
}

test('migration of a mirror archive does not apply the CA recognition rule', () => {
  const journal = new Journal();
  try {
    journal.put('mirror', 'example/log', { entries: [TYPE_2] });
    assert.equal(
      migrateArrayLog(journal, {
        namespace: 'mirror',
        id: 'example/log',
        origin: 'mtc-mirror:example/log',
      }).size,
      1,
    );
  } finally {
    journal.close();
  }
});
