import test from 'node:test';
import assert from 'node:assert/strict';
import crypto, { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  cosignedMessage,
  createMTCTBS,
  decodeProof,
  encodeProof,
  issueMTC,
  logEntryFromTBS,
  verifyMTC,
} from './mtc.mjs';
import { LandmarkPublisher, LandmarkStore } from './landmark.mjs';
import { readControl } from './state.mjs';
import { Journal } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

// Appoints the pinned distribution certificate as the CA's ISSUER authority, with a status
// statement current at every acceptance time.
const landmarkAuthority = (certificate, status = 'GOOD', effectiveTime) => {
  const trustDomainID = c.random();
  return {
    trustDomainID,
    authorityResolver: exampleAuthorityResolver({ trustDomainID, at: 0, authorities: [{ certificate,
      roles: ['ISSUER'], validFrom: 0, status: ({ authorityID, knowledgeTime }) => ({ authorityID, trustDomainID,
        scope: 'AUTHORITY', status, publishedAt: knowledgeTime, nextUpdate: knowledgeTime + 3600,
        ...(effectiveTime === undefined ? {} : { effectiveTime }) }) }] }),
  };
};

// MTC -09 section 7.2 step 12 and COMMON section 135: a sufficient set of valid cosignatures
// stands; a recognized cosigner's failing signature is not counted and cannot veto it.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/mtc-extra-invalid-cosignature.json', import.meta.url)),
);
const spki = (b64) =>
  createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' });
const policy = {
  caID: vectors.policy.caID,
  caPublicKey: spki(vectors.policy.caPublicKeyDER),
  members: vectors.policy.members.map((m) => ({ ...m, publicKey: spki(m.publicKeyDER) })),
  threshold: vectors.policy.threshold,
  at: vectors.policy.at,
  profileID: vectors.policy.profileID,
  // The standalone path does not read these cache-scope values.
  policyHash: Buffer.alloc(64),
  rtmHash: Buffer.alloc(64),
  membershipEpoch: 1,
  revokedRanges: [],
};
const outcome = (raw, trust = policy) => {
  try {
    const r = verifyMTC(raw, trust);
    return {
      mode: r.mode,
      invalid: r.invalidCarriedCosigners,
      counted: r.verifiedCosigners.length,
    };
  } catch (error) {
    return { code: error.code };
  }
};
// Replace one carried signature, re-encoding the original proof otherwise unchanged.
const withSignature = (raw, cosignerID, change) => {
  const cert = p.parseCertificate(raw),
    proof = decodeProof(cert.signature);
  const signatures = proof.signatures.map((s) =>
    s.cosignerID === cosignerID ? { ...s, signature: change(Buffer.from(s.signature)) } : s,
  );
  return p.certificateFromTBS(cert.tbs, p.OID.mtc, encodeProof({ ...proof, signatures }));
};
const flip = (b) => ((b[b.length - 1] ^= 1), b);

for (const v of vectors.cases)
  test(`extra recognized cosignature vector: ${v.id}`, () => {
    const raw = Buffer.from(v.certificate, 'base64');
    assert.equal(c.sha256(raw).toString('hex'), v.sha256);
    assert.deepEqual(outcome(raw), {
      mode: v.expected,
      invalid: v.invalidCarriedCosigners,
      counted: 2,
    });
  });

test('the only CA signature failing leaves no sufficient set', () => {
  const x0 = Buffer.from(vectors.cases[0].certificate, 'base64');
  assert.deepEqual(outcome(withSignature(x0, policy.caID, flip)), { code: 'MTC_COSIGNATURE' });
  // X1 with mirror 0 also failing leaves CA and mirror 1 only, below threshold 2.
  const x1 = Buffer.from(vectors.cases[1].certificate, 'base64');
  assert.deepEqual(outcome(withSignature(x1, '32473.20', flip)), { code: 'MTC_COSIGNATURE' });
  // Without any failing signature, a missing mirror is a plain quorum failure.
  assert.deepEqual(outcome(x0, { ...policy, threshold: 3 }), { code: 'MTC_QUORUM' });
});

test('a failing mirror signature with two valid mirrors remaining is accepted', () => {
  const ca = c.generate('ml-dsa-87'),
    holder = c.generate('ml-dsa-87'),
    at = c.now();
  const members = [20, 21, 22].map((n, i) => ({
    id: '32473.' + n,
    operatorID: 'op-' + i,
    ...c.generate('ml-dsa-87'),
  }));
  const tbs = createMTCTBS(
    {
      publicKey: holder.publicKey,
      subject: p.name('Synthetic holder'),
      notBefore: at - 60,
      notAfter: at + 60,
      profileID: 'CERTCONCORD-PERSON-SIGN-v1',
    },
    { caID: '32473.10', logNumber: 1, index: 0 },
  );
  const raw = issueMTC(tbs, {
    entries: [logEntryFromTBS(tbs)],
    index: 0,
    caID: '32473.10',
    logNumber: 1,
    cosigners: [{ id: '32473.10', privateKey: ca.privateKey }, ...members],
    start: 0,
    end: 1,
  });
  const trust = {
    ...policy,
    caID: '32473.10',
    caPublicKey: ca.publicKey,
    members,
    threshold: 2,
    at,
  };
  assert.deepEqual(outcome(raw, trust), { mode: 'STANDALONE', invalid: 0, counted: 3 });
  assert.deepEqual(outcome(withSignature(raw, '32473.20', flip), trust), {
    mode: 'STANDALONE',
    invalid: 1,
    counted: 2,
  });
  assert.deepEqual(
    outcome(withSignature(withSignature(raw, '32473.20', flip), '32473.21', flip), trust),
    { code: 'MTC_COSIGNATURE' },
  );
  // Configuration rules still reject a valid signature from a mirror using the CA key or a
  // key shared with another mirror.
  const reissue = (keyOf) =>
    issueMTC(tbs, {
      entries: [logEntryFromTBS(tbs)],
      index: 0,
      caID: '32473.10',
      logNumber: 1,
      cosigners: [
        { id: '32473.10', privateKey: ca.privateKey },
        ...members.map((m, i) => ({ id: m.id, privateKey: keyOf(i, m).privateKey })),
      ],
      start: 0,
      end: 1,
    });
  const caKeyed = members.map((m, i) => (i === 2 ? { ...m, publicKey: ca.publicKey } : m));
  assert.deepEqual(
    outcome(
      reissue((i, m) => (i === 2 ? ca : m)),
      { ...trust, members: caKeyed },
    ),
    { code: 'MTC_DUPLICATE_KEY' },
  );
  const shared = members.map((m, i) => (i === 2 ? { ...m, publicKey: members[1].publicKey } : m));
  assert.deepEqual(
    outcome(
      reissue((i, m) => (i === 2 ? members[1] : m)),
      { ...trust, members: shared },
    ),
    { code: 'MTC_DUPLICATE_KEY' },
  );
  // The key rule does not depend on the signature: a duplicate or CA-held key is reported even
  // when that cosigner's signature fails and the remaining valid set would be sufficient.
  assert.deepEqual(
    outcome(withSignature(raw, '32473.22', flip), { ...trust, members: shared }),
    { code: 'MTC_DUPLICATE_KEY' },
  );
  assert.deepEqual(
    outcome(withSignature(raw, '32473.22', flip), { ...trust, members: caKeyed }),
    { code: 'MTC_DUPLICATE_KEY' },
  );
  // The same holds when the first holder of the shared key is the one whose signature fails.
  assert.deepEqual(
    outcome(
      withSignature(
        reissue((i, m) => (i === 2 ? members[1] : m)),
        '32473.21',
        flip,
      ),
      { ...trust, members: shared },
    ),
    { code: 'MTC_DUPLICATE_KEY' },
  );
});

// Labs S0-S2: the same rule for landmark distributions (threshold 1, two configured mirrors).
test('a landmark store counts only valid recognized cosignatures', async (t) => {
  const key = c.generate('ml-dsa-87'),
    subject = p.name('Synthetic landmark CA');
  const certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      subject,
      issuer: subject,
      serial: 1,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
    },
    key.privateKey,
  );
  const caID = '32473.1',
    T = c.now();
  const tbs = Array.from({ length: 4 }, (_, i) =>
    createMTCTBS(
      {
        publicKey: classicalFixtureKey('ed25519').publicKey,
        subject: p.name('Synthetic holder ' + i),
        notBefore: T - 60,
        notAfter: T + 500,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      { caID, logNumber: 1, index: i },
    ),
  );
  const entries = tbs.map((item) => logEntryFromTBS(item));
  const policyHash = c.random(64),
    rtmHash = c.random(64);
  const sequence = [
    { number: 0, size: 0, expiry: 0 },
    { number: 1, size: 4, expiry: T + 600 },
  ];
  const journal = {
    get: () => ({ value: { sequence }, revision: 0 }),
    put() {},
    transaction: (f) => f(),
  };
  const mirrorA = { id: '32473.20', ...c.generate('ml-dsa-87') },
    mirrorB = { id: '32473.21', ...c.generate('ml-dsa-87') };
  const stale = c.generate('ml-dsa-87');
  const cosigner = (id, privateKey) => ({
    cosignSubtree: async (ctx) => ({
      cosignerID: id,
      signature: c.sign(cosignedMessage({ cosignerID: id, ...ctx }), privateKey),
    }),
  });
  const publisher = (mirrors) =>
    new LandmarkPublisher({
      journal,
      caID,
      logNumber: 1,
      caKey: key.privateKey,
      certificate,
      mirrors,
      policyHash,
      rtmHash,
      membershipEpoch: 1,
    });
  const atT = async (work) => {
    const realNow = Date.now;
    Date.now = () => T * 1000;
    try {
      return await work();
    } finally {
      Date.now = realNow;
    }
  };
  // The publisher refuses a cosignature that does not verify, so these are added afterwards.
  const publish = (cosigners) =>
    atT(async () => {
      const statement = readControl(
        await publisher([]).publish(entries),
        'LandmarkDistribution',
        certificate,
      );
      for (const { landmark, expiresAt, signatures, ...range } of statement.subtrees)
        for (const cosigner of cosigners)
          signatures.push(await cosigner.cosignSubtree({ caID, logNumber: 1, ...range }));
      return p.signCMS(
        { content: c.D('LandmarkDistribution', statement), certificate },
        key.privateKey,
      );
    });
  const members = [
    { id: mirrorA.id, operatorID: 'op-a', publicKey: mirrorA.publicKey },
    { id: mirrorB.id, operatorID: 'op-b', publicKey: mirrorB.publicKey },
  ];
  const accept = (envelope, storeMembers = members, threshold = 1) => {
    const store = new LandmarkStore({
      journal: new Journal(),
      certificate,
      ...landmarkAuthority(certificate),
      caID,
      logNumber: 1,
      caPublicKey: key.publicKey,
      members: storeMembers,
      threshold,
      policyHash,
      rtmHash,
      membershipEpoch: 1,
    });
    try {
      return store.accept(envelope, { mode: 'LIVE', at: T }).map((t) => t.invalidCarriedCosigners);
    } catch (error) {
      return error.code;
    } finally {
      store.journal.close();
    }
  };
  const s0 = await publish([cosigner(mirrorA.id, mirrorA.privateKey)]);
  const s1 = await publish([
    cosigner(mirrorA.id, mirrorA.privateKey),
    cosigner(mirrorB.id, stale.privateKey),
  ]);
  const s2 = await publish([
    cosigner(mirrorA.id, mirrorA.privateKey),
    cosigner('32473.88', stale.privateKey),
  ]);
  assert.deepEqual(accept(s0), [0, 0]);
  assert.deepEqual(accept(s1), [1, 1]);
  assert.deepEqual(accept(s2), [0, 0]);
  // Without a sufficient valid set the failing signature is the reported cause.
  assert.equal(accept(s1, members, 2), 'LANDMARK_SIGNATURE');
  assert.equal(accept(s0, members, 2), 'LANDMARK_QUORUM');
  // Two configured mirrors validly signing with one shared key still reject the distribution.
  const sharedKey = await publish([
    cosigner(mirrorA.id, mirrorA.privateKey),
    cosigner(mirrorB.id, mirrorA.privateKey),
  ]);
  assert.equal(
    accept(sharedKey, [members[0], { ...members[1], publicKey: mirrorA.publicKey }]),
    'LANDMARK_KEY_INDEPENDENCE',
  );
  // The key rule does not depend on the signature: mirror B's failing signature (s1) under a
  // configured key shared with mirror A or equal to the CA key still rejects, although mirror
  // A alone meets threshold 1.
  assert.equal(
    accept(s1, [members[0], { ...members[1], publicKey: mirrorA.publicKey }]),
    'LANDMARK_KEY_INDEPENDENCE',
  );
  assert.equal(
    accept(s1, [members[0], { ...members[1], publicKey: key.publicKey }]),
    'LANDMARK_KEY_INDEPENDENCE',
  );
  // The duplicate is found when the first holder of the shared key is the one whose
  // signature fails: mirror A fails, and mirror B validly signs with mirror A's key.
  const firstHolderFails = await publish([
    cosigner(mirrorA.id, stale.privateKey),
    cosigner(mirrorB.id, mirrorA.privateKey),
  ]);
  assert.equal(
    accept(firstHolderFails, [members[0], { ...members[1], publicKey: mirrorA.publicKey }]),
    'LANDMARK_KEY_INDEPENDENCE',
  );

  // The publisher signs nothing and keeps its window when one mirror answers wrongly.
  const mirror = ({ id, publicKey }, answer) => ({ id, publicKey, cosignSubtree: answer });
  const honest = (m) => mirror(m, cosigner(m.id, m.privateKey).cosignSubtree);
  const good = await atT(() => publisher([honest(mirrorA), honest(mirrorB)]).publish(entries));
  assert.deepEqual(accept(good, members, 2), [0, 0]);
  const plain = (m) =>
    mirror(m, async (context) => {
      const answer = await honest(m).cosignSubtree(context);
      return { ...answer, signature: new Uint8Array(answer.signature) };
    });
  const typed = await atT(() => publisher(new Set([plain(mirrorA), plain(mirrorB)])).publish(entries));
  assert.deepEqual(accept(typed, members, 2), [0, 0]);
  const signing = t.mock.method(crypto, 'sign'),
    signedByCA = () =>
      signing.mock.calls.filter(({ arguments: used }) =>
        used.some((value) => value === key.privateKey || value?.key === key.privateKey),
      ).length;
  syncBuiltinESMExports();
  t.after(() => {
    signing.mock.restore();
    syncBuiltinESMExports();
  });
  // One iterator serves every publication of the service.
  const once = await atT(async () => {
    const service = publisher([plain(mirrorA), plain(mirrorB)].values());
    await service.publish(entries);
    return service.publish(entries);
  });
  assert.deepEqual(accept(once, members, 2), [0, 0]);
  const signedOver = (change) => async (context) =>
    cosigner(mirrorB.id, mirrorB.privateKey).cosignSubtree({ ...context, ...change });
  for (const [name, answer] of Object.entries({
    'another key': cosigner(mirrorB.id, stale.privateKey).cosignSubtree,
    'another identifier': cosigner('32473.88', mirrorB.privateKey).cosignSubtree,
    'another start': signedOver({ start: 1 }),
    'another root': signedOver({ root: c.random(32) }),
    'another log': signedOver({ logNumber: 2 }),
    'a changed root of the request': async (context) => {
      context.root.fill(0);
      return cosigner(mirrorB.id, mirrorB.privateKey).cosignSubtree(context);
    },
    'no signature': async () => ({ cosignerID: mirrorB.id }),
    'no answer': async () => undefined,
  }))
    await atT(async () => {
      let faulty = false;
      const before = signedByCA();
      const right = honest(mirrorB).cosignSubtree,
        service = publisher([
          honest(mirrorA),
          mirror(mirrorB, (context) => (faulty ? answer(context) : right(context))),
        ]);
      faulty = true;
      await assert.rejects(
        service.publish(entries),
        { code: 'LANDMARK_MIRROR_COSIGNATURE', cosignerID: mirrorB.id },
        name,
      );
      assert.equal(signedByCA(), before, name);
      assert.throws(
        () => service.relative(tbs[0], { entries, index: 0 }),
        { code: 'LANDMARK_UNAVAILABLE' },
        name,
      );
      faulty = false;
      await service.publish(entries);
      assert.ok(signedByCA() > before, name);
      assert.ok(service.relative(tbs[0], { entries, index: 0 }), name);
      // A later failure keeps the window that is already published.
      faulty = true;
      await assert.rejects(service.publish(entries), { code: 'LANDMARK_MIRROR_COSIGNATURE' }, name);
      assert.ok(service.relative(tbs[0], { entries, index: 0 }), name);
    });
  // The CA has signed no subtree either when only the answer for a later one fails.
  await atT(async () => {
    const before = signedByCA();
    let answered = 0;
    const later = publisher([
      honest(mirrorA),
      mirror(mirrorB, (context) =>
        cosigner(mirrorB.id, answered++ ? stale.privateKey : mirrorB.privateKey).cosignSubtree(context)),
    ]);
    await assert.rejects(later.publish(entries), { code: 'LANDMARK_MIRROR_COSIGNATURE' });
    assert.equal(answered, 2);
    assert.equal(signedByCA(), before);
  });
  for (const [mirrors, code] of [
    [[honest(mirrorA), honest(mirrorA)], 'LANDMARK_KEY_INDEPENDENCE'],
    [[honest(mirrorA), honest({ ...mirrorA, id: mirrorB.id })], 'LANDMARK_KEY_INDEPENDENCE'],
    [[honest({ ...mirrorA, publicKey: key.publicKey })], 'LANDMARK_KEY_INDEPENDENCE'],
    [[honest({ ...mirrorA, id: caID })], 'LANDMARK_KEY_INDEPENDENCE'],
    [[cosigner(mirrorA.id, mirrorA.privateKey)], 'LANDMARK_MIRROR'],
    [undefined, 'LANDMARK_MIRROR'],
    [[honest({ ...mirrorA, id: 7 })], 'LANDMARK_MIRROR'],
    [[honest({ ...mirrorA, publicKey: mirrorA.privateKey })], 'LANDMARK_MIRROR'],
  ])
    await atT(() => assert.rejects(publisher(mirrors).publish(entries), { code }));
});

// K3-2: a cosigner policy that no member set can satisfy, an empty member list or an integer
// threshold above the member count, is missing relying-party trust input. Every other malformed
// threshold or member list, and any other structural policy error, keeps its INVALID code.
test('an unreachable independent cosigner policy is INDETERMINATE missing trust input', () => {
  const x0 = Buffer.from(vectors.cases[0].certificate, 'base64'),
    result = (trust) => {
      try {
        verifyMTC(x0, trust);
        return 'VALID';
      } catch (error) {
        const { overall, reason } = verificationOutcome(error);
        return `${overall} ${reason}${error.dimension ? ' ' + error.dimension : ''}`;
      }
    },
    required = 'INDETERMINATE MTC_INDEPENDENT_POLICY_REQUIRED transparency';
  assert.equal(result(policy), 'VALID');
  for (const [label, change] of [
    ['empty member list', { members: [], threshold: 1 }],
    ['threshold above the member count', { threshold: policy.members.length + 1 }],
    ['one member, threshold 2', { members: policy.members.slice(0, 1), threshold: 2 }],
  ])
    assert.equal(result({ ...policy, ...change }), required, label);
  // A reachable threshold that the carried cosignatures do not meet is still a quorum failure.
  assert.equal(result({ ...policy, members: policy.members.slice(0, 1), threshold: 1 }), 'VALID');
  assert.equal(result({ ...policy, threshold: 3 }), 'INVALID MTC_QUORUM');
  for (const [label, change] of [
    ['zero threshold', { members: [], threshold: 0 }],
    ['negative threshold', { threshold: -1 }],
    ['fractional threshold', { members: [], threshold: 0.5 }],
    ['fractional threshold above the count', { threshold: policy.members.length + 0.5 }],
    ['string threshold', { members: [], threshold: '1' }],
    ['missing threshold', { members: [], threshold: undefined }],
    ['empty member list with a malformed time', { members: [], at: Number.NaN }],
    ['empty member list with a malformed epoch', { members: [], membershipEpoch: 1.5 }],
    ['empty member list with a malformed scope hash', { members: [], policyHash: Buffer.alloc(32) }],
    ['empty member list with malformed revoked ranges', { members: [], revokedRanges: {} }],
  ])
    assert.equal(result({ ...policy, ...change }), 'INVALID MTC_POLICY', label);
  // A member key or identifier error keeps its own result ahead of the missing policy.
  const malformedMember = [{ ...policy.members[0], publicKey: classicalFixtureKey('ec').publicKey }];
  assert.equal(
    result({ ...policy, members: malformedMember, threshold: 2 }),
    result({ ...policy, members: malformedMember, threshold: 1 }),
  );
  assert.equal(
    result({ ...policy, members: malformedMember, threshold: 2 }),
    'UNSUPPORTED MTC_COSIGNER_ALGORITHM transparency',
  );
  assert.equal(
    result({ ...policy, caID: 'not an id', members: [] }),
    result({ ...policy, caID: 'not an id' }),
  );
});
