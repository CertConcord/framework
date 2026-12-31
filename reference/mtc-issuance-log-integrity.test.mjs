import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { createCSR, RegistrationAuthority } from './enrollment.mjs';
import { MTCIssuer } from './issuance.mjs';
import { CredentialLog } from './credential-log.mjs';
import { Mirror, verifyMTC, decodeProof, encodeProof } from './mtc.mjs';
import { IndexedMerkleLog, migrateArrayLog, migrateMirrorLog } from './storage/merkle.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

// DTI draft-03 section 16: serial reuse under an issuer is forbidden, and a leaf that a later
// CA-signed subtree covers is either certified for an admitted request or distributed as a
// revoked range. Synthetic CA, two RAs and three mirrors with threshold 2, all ML-DSA-87;
// subject keys ML-DSA-65.
const NULL_ENTRY = Buffer.from('00000000', 'hex');
const origin = '32473.10.0.1';
const migration = { namespace: 'mtc-log', id: origin, origin: 'mtc:' + origin };
const profileID = 'CERTCONCORD-PERSON-SIGN-v1';
const serial = (index) => (1n << 48n) | BigInt(index);

function fixture() {
  const trustDomainID = c.random(),
    policyHash = c.random(64),
    ca = c.generate('ml-dsa-87');
  const ras = [1, 2].map((n) => {
    const key = c.generate('ml-dsa-87');
    const certificate = p.issueCertificate(
      {
        publicKey: key.publicKey,
        issuer: p.name('Synthetic CA'),
        subject: p.name('Synthetic RA ' + n),
        serial: n,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      ca.privateKey,
    );
    return { key, certificate };
  });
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
  const resolver = exampleAuthorityResolver({
    trustDomainID,
    authorities: [
      ...ras.map((ra) => ({ certificate: ra.certificate, roles: ['REGISTRATION_AUTHORITY'] })),
      rawKey(ca.publicKey, ['ISSUER']),
      ...members.map((m) => rawKey(m.publicKey, ['COSIGNER'])),
    ],
  });
  // ra1 answers the first RA's authority queries while set, or throws when it is a function;
  // a cosign call can arm it.
  const state = { ra1: null, armed: null, mirrorsUp: true };
  const authorityResolver = (query) =>
    state.ra1 &&
    query?.role === 'REGISTRATION_AUTHORITY' &&
    query.certificate &&
    c.equal(query.certificate, ras[0].certificate)
      ? typeof state.ra1 === 'function'
        ? state.ra1()
        : state.ra1
      : resolver(query);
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
  const mirrors = members.map((m) => {
    const mj = new Journal();
    journals.push(mj);
    const real = new Mirror({ journal: mj, id: m.id, privateKey: m.privateKey });
    return {
      cosign: async (args) => {
        if (state.armed) state.ra1 = state.armed;
        if (!state.mirrorsUp) throw Error('MIRROR_UNAVAILABLE');
        return real.cosign(args);
      },
    };
  });
  const issuer = (n = 0) =>
    new MTCIssuer({
      ...trust,
      journal,
      raCertificate: ras[n].certificate,
      privateKey: ca.privateKey,
      logNumber: 1,
      mirrors,
      allowedProfiles: [profileID],
      issuanceScope: scope,
      authorityResolver,
    });
  const services = ras.map((ra) => {
    const rj = new Journal();
    journals.push(rj);
    return new RegistrationAuthority({
      journal: rj,
      certificate: ra.certificate,
      privateKey: ra.key.privateKey,
      approve: async () => ({ approved: true }),
    });
  });
  const request = async (name, n = 0) => {
    const key = c.generate('ml-dsa-65'),
      csr = createCSR({ subject: p.name(name), ...key });
    const rar = await services[n].authorize({
      issuanceScope: scope,
      profileID,
      policyHash,
      identityEvidenceHash: c.random(64),
      subjectID: c.random(),
      csr,
    });
    return { csr, rar };
  };
  const rows = () =>
    journal
      .list('mtc-issuance')
      .map((r) => ({ id: r.id, ...journal.get('mtc-issuance', r.id).value }));
  const rowAt = (index) => rows().find((row) => row.index === index);
  const verify = (certificate, revokedRanges = []) =>
    verifyMTC(certificate, { ...trust, profileID, revokedRanges });
  return {
    journal,
    issuer,
    request,
    rows,
    rowAt,
    verify,
    state,
    close: () => journals.forEach((j) => j.close()),
  };
}

// The old release reads and rewrites only the array row: after a rollback it allocates the
// next index from that row.
const oldReleaseAppends = (journal, entries) => {
  const row = journal.get('mtc-log', origin);
  journal.put(
    'mtc-log',
    origin,
    {
      entries: [...row.value.entries, ...entries],
      ids: [...row.value.ids, ...entries.map((_, i) => 'legacy:' + (row.value.ids.length + i))],
    },
    row.revision,
  );
};

test('an issuer refuses a migration marker behind its source row after a rollback', () => {
  const f = fixture();
  try {
    f.journal.put('mtc-log', origin, { entries: [NULL_ENTRY], ids: ['legacy:0'] });
    assert.equal(migrateArrayLog(f.journal, migration).size, 1);
    oldReleaseAppends(f.journal, [NULL_ENTRY]);
    assert.throws(() => f.issuer(), { code: 'LOG_MIGRATION_REQUIRED' });
    assert.equal(new IndexedMerkleLog(f.journal, 'mtc:' + origin).head().size, 1);
  } finally {
    f.close();
  }
});

test('a repeated migration appends the old release entries before the next serial', async () => {
  const f = fixture();
  try {
    f.journal.put('mtc-log', origin, { entries: [NULL_ENTRY], ids: ['legacy:0'] });
    migrateArrayLog(f.journal, migration);
    oldReleaseAppends(f.journal, [NULL_ENTRY]);
    assert.equal(migrateArrayLog(f.journal, migration).size, 2);
    const marker = f.journal.get('log-migration', 'mtc:' + origin).value;
    assert.equal(marker.sourceRevision, 1);
    assert.equal(marker.size, 2);
    assert.equal(migrateArrayLog(f.journal, migration).size, 2);
    const certificate = await f.issuer().issue(await f.request('Later subject'));
    assert.equal(f.verify(certificate).mode, 'STANDALONE');
    assert.equal(p.parseCertificate(certificate).serial, serial(2));
    assert.deepEqual(
      f.rows().map((row) => [row.index, row.state]),
      [[2, 'CERTIFIED']],
    );
  } finally {
    f.close();
  }
});

test('an issuer started before a rollback does not append over the old release', async () => {
  const f = fixture();
  try {
    f.journal.put('mtc-log', origin, { entries: [NULL_ENTRY], ids: ['legacy:0'] });
    migrateArrayLog(f.journal, migration);
    const issuer = f.issuer(),
      pending = await f.request('Pending subject');
    oldReleaseAppends(f.journal, [NULL_ENTRY]);
    await assert.rejects(issuer.issue(pending), { code: 'LOG_MIGRATION_REQUIRED' });
    assert.equal(issuer.log.head().size, 1);
    assert.deepEqual(f.rows(), []);
  } finally {
    f.close();
  }
});

test('a migration after both releases appended stops at the reused index', async () => {
  const f = fixture();
  try {
    f.journal.put('mtc-log', origin, { entries: [NULL_ENTRY], ids: ['legacy:0'] });
    migrateArrayLog(f.journal, migration);
    await f.issuer().issue(await f.request('New release subject'));
    oldReleaseAppends(f.journal, [NULL_ENTRY]);
    assert.throws(() => f.issuer(), { code: 'LOG_MIGRATION_REQUIRED' });
    assert.throws(() => migrateArrayLog(f.journal, migration), { code: 'LOG_MIGRATION_CONFLICT' });
  } finally {
    f.close();
  }
});

test('a credential log refuses a stale migration marker until migrated again', () => {
  const journal = new Journal(),
    log = { scheme: 'mldsa87-log', name: 'example.org/credentials', ...c.generate('ml-dsa-87') };
  const options = { namespace: 'credential-log', id: log.name, origin: 'credential:' + log.name };
  try {
    journal.put('credential-log', log.name, { entries: [Buffer.from('a')], ids: ['a'] });
    migrateArrayLog(journal, options);
    assert.equal(new CredentialLog({ journal, log, mirrors: [] }).store.head().size, 1);
    journal.put(
      'credential-log',
      log.name,
      { entries: [Buffer.from('a'), Buffer.from('b')], ids: ['a', 'b'] },
      0,
    );
    assert.throws(() => new CredentialLog({ journal, log, mirrors: [] }), {
      code: 'LOG_MIGRATION_REQUIRED',
    });
    assert.equal(migrateArrayLog(journal, options).size, 2);
    assert.equal(new CredentialLog({ journal, log, mirrors: [] }).store.head().size, 2);
  } finally {
    journal.close();
  }
});

test('a credential log started before a rollback does not append over the old release', () => {
  const journal = new Journal(),
    log = { scheme: 'mldsa87-log', name: 'example.org/credentials', ...c.generate('ml-dsa-87') };
  const options = { namespace: 'credential-log', id: log.name, origin: 'credential:' + log.name };
  try {
    journal.put('credential-log', log.name, { entries: [Buffer.from('a')], ids: ['a'] });
    migrateArrayLog(journal, options);
    const live = new CredentialLog({ journal, log, mirrors: [] });
    // After a rollback the old release appends index 1 to the array row; the live instance
    // would give its next entry index 1 as well.
    journal.put(
      'credential-log',
      log.name,
      { entries: [Buffer.from('a'), Buffer.from('b')], ids: ['a', 'b'] },
      0,
    );
    assert.throws(() => live.append({ subject: 'after rollback' }), {
      code: 'LOG_MIGRATION_REQUIRED',
    });
    assert.equal(live.store.head().size, 1);
    assert.equal(migrateArrayLog(journal, options).size, 2);
    assert.equal(live.append({ subject: 'after migration' }).index, 2);
  } finally {
    journal.close();
  }
});

test('a mirror source row written again after a rollback migrates again', () => {
  const j = new Journal(),
    entries = [Buffer.from('one'), Buffer.from('two'), Buffer.from('three')];
  try {
    j.put('mirror-data', 'example/log', { entries: entries.slice(0, 2), size: 2n });
    assert.equal(migrateMirrorLog(j, { kind: 'tlog', origin: 'example/log' }).size, 2);
    const row = j.get('mirror-data', 'example/log');
    j.put('mirror-data', 'example/log', { ...row.value, entries, size: 3n }, row.revision);
    assert.equal(migrateMirrorLog(j, { kind: 'tlog', origin: 'example/log' }).size, 3);
    assert.equal(j.get('mirror-data', 'example/log').value.entries, undefined);
    assert.deepEqual(j.get('log-migration-archive', 'tlog:example/log').value.entries, entries);
    assert.equal(j.get('log-migration', 'tlog:example/log').value.size, 3);
  } finally {
    j.close();
  }
});

test('an authority refusal after append voids the request and revokes its leaf', async () => {
  const f = fixture();
  try {
    const first = await f.request('Refused subject');
    // The first RA is revoked while cosignatures are collected.
    f.state.armed = { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
    const refused = f.issuer(0);
    await assert.rejects(refused.issue(first), { code: 'AUTHORITY_REVOKED' });
    f.state.armed = null;
    assert.equal(f.rowAt(0).state, 'VOIDED');
    assert.equal(f.rowAt(0).reason, 'AUTHORITY_REVOKED');
    assert.deepEqual(refused.revokedRanges(), [{ logNumber: 1, start: 0, end: 1 }]);
    await assert.rejects(refused.issue(first), { code: 'MTC_ISSUANCE_VOIDED' });
    // A later issuance signs a subtree that covers the refused leaf. The leaf, that
    // certificate's signatures and an inclusion proof assemble a certificate for index 0,
    // which the revoked range keeps from verifying.
    const later = await f.issuer(1).issue(await f.request('Later subject', 1));
    const size = refused.log.head().size;
    assert.equal(size, 2);
    const assembled = p.certificateFromTBS(
      f.rowAt(0).tbs,
      p.OID.mtc,
      encodeProof({
        start: 0,
        end: size,
        inclusion: refused.log.inclusion(0, size),
        signatures: decodeProof(p.parseCertificate(later).signature).signatures,
      }),
    );
    assert.equal(f.verify(assembled).mode, 'STANDALONE');
    assert.throws(() => f.verify(assembled, refused.revokedRanges()), { code: 'MTC_REVOKED' });
    assert.equal(f.verify(later, refused.revokedRanges()).mode, 'STANDALONE');
  } finally {
    f.close();
  }
});

test('a refused reconciliation voids the appended request', async () => {
  const f = fixture();
  try {
    const first = await f.request('Appended subject'),
      issuer = f.issuer(0);
    f.state.mirrorsUp = false;
    await assert.rejects(issuer.issue(first), /MTC_QUORUM/);
    assert.equal(f.rowAt(0).state, 'APPENDED');
    f.state.mirrorsUp = true;
    f.state.ra1 = { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
    await assert.rejects(issuer.issue(first), { code: 'AUTHORITY_REVOKED' });
    assert.equal(f.rowAt(0).state, 'VOIDED');
    assert.deepEqual(issuer.revokedRanges(), [{ logNumber: 1, start: 0, end: 1 }]);
  } finally {
    f.close();
  }
});

test('control: an unavailable authority answer after append keeps the request APPENDED', async () => {
  const f = fixture();
  try {
    const first = await f.request('Retried subject'),
      issuer = f.issuer(0);
    f.state.armed = { overall: 'INDETERMINATE', reason: 'AUTHORITY_UNAVAILABLE' };
    await assert.rejects(issuer.issue(first), { code: 'AUTHORITY_UNAVAILABLE' });
    f.state.armed = null;
    assert.equal(f.rowAt(0).state, 'APPENDED');
    await assert.rejects(issuer.issue(first), { code: 'AUTHORITY_UNAVAILABLE' });
    assert.equal(f.rowAt(0).state, 'APPENDED');
    f.state.ra1 = null;
    const certificate = await issuer.issue(first);
    assert.equal(f.rowAt(0).state, 'CERTIFIED');
    assert.equal(p.parseCertificate(certificate).serial, serial(0));
    assert.deepEqual(issuer.revokedRanges(), []);
  } finally {
    f.close();
  }
});

// Authority answers as createAuthorityResolver and requireAuthority give them for the RA in the
// final certification transaction. Only an INVALID decision refuses the request.
for (const [reason, overall, state] of [
  ['AUTHORITY_REVOKED', 'INVALID', 'VOIDED'],
  ['AUTHORITY_ROLE', 'INVALID', 'VOIDED'],
  ['AUTHORITY_SCOPE', 'INVALID', 'VOIDED'],
  ['AUTHORITY_NOT_YET_VALID', 'INVALID', 'VOIDED'],
  ['AUTHORITY_MISSING', 'INDETERMINATE', 'APPENDED'],
  ['AUTHORITY_STATUS_STALE', 'INDETERMINATE', 'APPENDED'],
  ['AUTHORITY_RESOLVER_REQUIRED', 'INDETERMINATE', 'APPENDED'],
  ['AUTHORITY_ROLE_UNSUPPORTED', 'UNSUPPORTED', 'APPENDED'],
]) {
  test(`an ${overall} ${reason} answer after append leaves the request ${state}`, async () => {
    const f = fixture();
    try {
      const first = await f.request('Classified subject'),
        issuer = f.issuer(0);
      f.state.armed = { overall, reason };
      await assert.rejects(issuer.issue(first), { code: reason });
      assert.equal(f.rowAt(0).state, state);
      assert.deepEqual(
        issuer.revokedRanges(),
        state === 'VOIDED' ? [{ logNumber: 1, start: 0, end: 1 }] : [],
      );
    } finally {
      f.close();
    }
  });
}

test('a configuration error after append keeps the request APPENDED', async () => {
  const f = fixture();
  try {
    const first = await f.request('Configuration subject'),
      issuer = f.issuer(0);
    // A missing control pin is a configuration error of the deployment, not a refusal.
    f.state.armed = () => {
      throw new c.ProtocolError('CONTROL_TRUST_REQUIRED');
    };
    await assert.rejects(issuer.issue(first), { code: 'CONTROL_TRUST_REQUIRED' });
    assert.equal(f.rowAt(0).state, 'APPENDED');
    await assert.rejects(issuer.issue(first), { code: 'CONTROL_TRUST_REQUIRED' });
    assert.equal(f.rowAt(0).state, 'APPENDED');
    f.state.armed = null;
    f.state.ra1 = null;
    await issuer.issue(first);
    assert.equal(f.rowAt(0).state, 'CERTIFIED');
  } finally {
    f.close();
  }
});

test('a migration refuses an ID that names two entries, wherever the second one is', () => {
  for (const held of [0, 1, 2])
    for (const second of ['a', 'b']) {
      const journal = new Journal(),
        options = { namespace: 'credential-log', id: 'log', origin: 'credential:log' },
        entries = [Buffer.from('a'), Buffer.from(second)],
        log = new IndexedMerkleLog(journal, options.origin);
      try {
        for (const [index, entry] of entries.slice(0, held).entries())
          log.append(entry, 'held:' + index);
        journal.put('credential-log', 'log', { entries, ids: ['same', 'same'] });
        const label = [held, second].join(', ');
        assert.throws(
          () => migrateArrayLog(journal, options),
          { code: 'LOG_MIGRATION_CONFLICT' },
          label,
        );
        assert.equal(log.head().size, held, label);
        assert.equal(journal.get('log-migration', options.origin), undefined, label);
        // The ID has to be text; a number with the same digits is none.
        for (const [revision, ids] of [
          ['7', 7],
          ['one', 'x'.repeat(1025)],
        ].entries()) {
          journal.put('credential-log', 'log', { entries, ids }, revision);
          assert.throws(() => migrateArrayLog(journal, options), { code: 'LOG_ENTRY' }, label);
        }
        journal.put('credential-log', 'log', { entries, ids: ['one', 'two'] }, 2);
        assert.equal(migrateArrayLog(journal, options).size, 2, label);
      } finally {
        journal.close();
      }
    }
});
