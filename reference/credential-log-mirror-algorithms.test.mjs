// The threshold of a credential log counts ML-DSA-44 mirrors only when the relying party says so.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import {
  credentialLogAuthorityQuorums,
  evaluateCredentialLog,
  requireCountableThreshold,
  verifyCredentialLog,
} from './credential-log.mjs';
import { requireAuthorities } from './control-authority.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { Journal } from './state.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { createVerifier } from './sdk/index.mjs';

const vectors = JSON.parse(
    readFileSync(new URL('./vectors/credential-log-mirror-algorithms.json', import.meta.url)),
  ),
  bytes = (value) => Buffer.from(value, 'base64'),
  signer = ({ publicKeyDER, ...value }) => ({
    ...value,
    publicKey: c.publicFromDER(bytes(publicKeyDER)),
  }),
  log = signer(vectors.log),
  members = vectors.members.map(signer),
  entry = Object.fromEntries(
    Object.entries(vectors.entry).map(([name, value]) => [
      name,
      typeof value === 'string' ? bytes(value) : value,
    ]),
  ),
  proof = (receipts) => ({
    schemaVersion: 1,
    adapterID: 'certconcord-mdoc-issuance-log-v1',
    entry: c.D('PersonalMdocLogEntry', entry),
    ...vectors.proof,
    root: bytes(vectors.proof.root),
    path: vectors.proof.path.map(bytes),
    receipts: receipts.map((name) => ({
      operatorID: members[name === 'wrong' ? 2 : name].operatorID,
      note: vectors.notes[name],
    })),
  }),
  DAY = 1_796_083_200, // before the deadline of classical signatures
  trust = (options) => ({ log, members, knowledgeTime: DAY, ...options }),
  subset = { postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1' },
  ALGORITHM = 'UNSUPPORTED/CREDENTIAL_LOG_MIRROR_ALGORITHM',
  result = (action) => {
    try {
      action();
      return 'VALID';
    } catch (error) {
      const { overall, reason } = verificationOutcome(error);
      return `${overall}/${reason}`;
    }
  };

for (const { name, receipts, threshold, knowledgeTime, expected } of vectors.cases)
  test(`credential-log mirrors: ${name}`, () => {
    const check = (options) =>
      result(() =>
        verifyCredentialLog(
          proof(receipts),
          entry,
          trust({ threshold, knowledgeTime, ...options }),
        ),
      );
    assert.equal(check({}), expected.default);
    assert.equal(check({ countMlDsa44: false }), expected.default);
    assert.equal(check({ countMlDsa44: true }), expected.countMlDsa44);
    // The subset takes ML-DSA-87 alone, whatever the option.
    assert.equal(check(subset), expected.postQuantumSubset);
    assert.equal(check({ ...subset, countMlDsa44: true }), expected.postQuantumSubset);
  });

test('the result lists the mirrors that do not count', () => {
  const run = (receipts, options) =>
      verifyCredentialLog(proof(receipts), entry, trust({ threshold: 1, ...options })),
    mirror = (i) => ({
      operatorID: members[i].operatorID,
      publicKeyDER: c.spki(members[i].publicKey),
    }),
    uncounted = (i) => ({ ...mirror(i), reason: 'ML_DSA_44_NOT_COUNTED' });
  const common = { status: 'VALID', logPublicKeyDER: c.spki(log.publicKey) };
  assert.deepEqual(run([0, 2, 3]), {
    ...common,
    operatorCount: 1,
    verifiedMirrors: [mirror(0)],
    uncountedMirrors: [uncounted(2), uncounted(3)],
  });
  assert.deepEqual(run([0, 1]), {
    ...common,
    operatorCount: 2,
    verifiedMirrors: [mirror(0), mirror(1)],
  });
  assert.deepEqual(run([0, 2], { countMlDsa44: true }), {
    ...common,
    operatorCount: 2,
    verifiedMirrors: [mirror(0), mirror(2)],
    mlDsa44Counted: true,
  });
});

test('the option is a Boolean', () => {
  for (const countMlDsa44 of [null, 0, 1, '', 'true', 'false', {}, []])
    assert.equal(
      result(() =>
        verifyCredentialLog(proof([0, 1]), entry, trust({ threshold: 2, countMlDsa44 })),
      ),
      'INVALID/CREDENTIAL_LOG_ML_DSA_44_OPTION',
    );
  assert.equal(
    result(() =>
      verifyCredentialLog(proof([0, 1]), entry, trust({ threshold: 2, countMlDsa44: undefined })),
    ),
    'VALID',
  );
  // The proof cannot select it.
  assert.equal(
    result(() =>
      verifyCredentialLog({ ...proof([0, 2]), countMlDsa44: true }, entry, trust({ threshold: 2 })),
    ),
    ALGORITHM,
  );
});

test('the mirrors that count need a quorum of their own among the authorities', () => {
  const good = { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' },
    revoked = { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
    unknown = { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_UNKNOWN' },
    run = (receipts, threshold, decisions, options) => {
      const evaluated = evaluateCredentialLog(
        proof(receipts),
        entry,
        trust({ threshold, ...options }),
      );
      return result(() =>
        requireAuthorities(
          ({ publicKeyDER }) =>
            decisions[receipts.findIndex((i) => publicKeyDER.equals(c.spki(members[i].publicKey)))],
          [],
          [],
          evaluated.countFailure ? [evaluated.countFailure] : [],
          credentialLogAuthorityQuorums(evaluated, {
            threshold,
            role: 'MIRROR',
            scope: { trustDomainID: Buffer.alloc(32) },
            stateTime: DAY,
            knowledgeTime: DAY,
          }),
        ),
      );
    },
    counted = { countMlDsa44: true },
    REJECTED = 'INVALID/MIRROR_AUTHORITY_QUORUM_REJECTED',
    UNAVAILABLE = 'INDETERMINATE/MIRROR_AUTHORITY_QUORUM_UNAVAILABLE';
  // Mirrors 0 and 1 have ML-DSA-87 keys and mirror 2 an ML-DSA-44 key.
  for (const [decisions, byDefault, withOption] of [
    [[good, good, good], 'VALID', 'VALID'],
    [[good, good, revoked], 'VALID', 'VALID'],
    [[good, revoked, good], ALGORITHM, 'VALID'],
    [[good, unknown, good], UNAVAILABLE, 'VALID'],
    [[good, unknown, unknown], UNAVAILABLE, UNAVAILABLE],
    [[good, revoked, revoked], REJECTED, REJECTED],
  ]) {
    assert.equal(run([0, 1, 2], 2, decisions), byDefault);
    assert.equal(run([0, 1, 2], 2, decisions, counted), withOption);
  }
  const SUBSET = 'UNSUPPORTED/PQ_SUBSET_TRANSPARENCY_THRESHOLD';
  assert.equal(run([0, 1, 2], 2, [good, good, revoked], subset), 'VALID');
  assert.equal(run([0, 1, 2], 2, [good, revoked, good], subset), SUBSET);
  // A threshold that only the ML-DSA-44 mirror completes: a known INVALID authority comes first.
  assert.equal(run([0, 2], 2, [good, good]), ALGORITHM);
  assert.equal(run([0, 2], 2, [good, unknown]), ALGORITHM);
  assert.equal(run([0, 2], 2, [revoked, good]), REJECTED);
  assert.equal(run([0, 2], 2, [good, revoked]), REJECTED);
});

test('native mdoc issuance and verification count ML-DSA-44 mirrors only with the option', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: DAY * 1000 });
  const mirrorSchemes = ['CERTCONCORD-MLDSA87-SUBTREE-v1', 'mldsa44-cosign', 'mldsa44-cosign'];
  await assert.rejects(runFoundationDemo({ mirrorSchemes }), {
    message: 'CREDENTIAL_LOG_MIRROR_ALGORITHM',
  });
  const issued = await runFoundationDemo({ mirrorSchemes, countMlDsa44: true }),
    configured = (options) => {
      const { countMlDsa44, ...logTrust } = issued.trust.credentialLogTrust;
      assert.equal(countMlDsa44, true);
      return { ...issued.trust, credentialLogTrust: { ...logTrust, ...options } };
    },
    verify = (options, changes) =>
      result(() =>
        verifyMdocSignaturePackage(issued.bundle, { ...configured(options), ...changes }),
      );
  assert.equal(verify({ countMlDsa44: true }), 'VALID');
  assert.equal(verify({}), ALGORITHM);
  // An INVALID result of the same verification comes first.
  const authorityResolver = (query) =>
    query.role === 'TRANSPARENCY_LOG'
      ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
      : issued.trust.authorityResolver(query);
  assert.equal(verify({}, { authorityResolver }), 'INVALID/AUTHORITY_REVOKED');
  const sdk = (options) => createVerifier({ format: 'MDOC', trust: configured(options) });
  assert.equal(sdk({ countMlDsa44: true }).verify(c.dcbor(issued.bundle)).overall, 'VALID');
  const { overall, reason } = sdk({}).verify(c.dcbor(issued.bundle));
  assert.equal(`${overall}/${reason}`, ALGORITHM);
  assert.throws(() => sdk({ countMlDsa44: 'true' }), { code: 'CREDENTIAL_LOG_ML_DSA_44_OPTION' });
  // Next to another failure that comes first, the mirrors are still reported.
  const both = createVerifier({
    format: 'MDOC',
    trust: {
      ...configured({}),
      authorityResolver: (query) =>
        query.role === 'REGISTRATION_AUTHORITY'
          ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
          : issued.trust.authorityResolver(query),
    },
  }).verify(c.dcbor(issued.bundle));
  assert.equal(`${both.overall}/${both.reason}`, 'INVALID/AUTHORITY_REVOKED');
  assert.deepEqual(both.dimensions.transparency, {
    overall: 'UNSUPPORTED',
    reason: 'CREDENTIAL_LOG_MIRROR_ALGORITHM',
  });
});

test('an issuer needs mirrors that reach the threshold before it writes to its log', () => {
  const check = (options) => result(() => requireCountableThreshold(trust(options)));
  // The members are two ML-DSA-87 mirrors at most, and ML-DSA-44 mirrors.
  const counted = members.filter(({ scheme }) => scheme !== 'mldsa44-cosign').length;
  assert(counted > 0 && counted < members.length);
  assert.equal(check({ threshold: counted }), 'VALID');
  assert.equal(check({ threshold: counted + 1 }), ALGORITHM);
  assert.equal(check({ threshold: counted + 1, countMlDsa44: false }), ALGORITHM);
  assert.equal(check({ threshold: members.length, countMlDsa44: true }), 'VALID');
  for (const countMlDsa44 of ['true', 1, null])
    assert.equal(check({ threshold: 1, countMlDsa44 }), 'INVALID/CREDENTIAL_LOG_ML_DSA_44_OPTION');
});

test('native mdoc issuance refuses a threshold that its counted mirrors cannot reach', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: DAY * 1000 });
  const written = async (countMlDsa44, message) => {
    let reservations = 0;
    const journalFactory = () => {
        const journal = new Journal(),
          put = journal.put.bind(journal);
        journal.put = (namespace, ...row) => {
          if (namespace === 'credential-reservation:synthetic.example/personal-mdoc')
            reservations++;
          return put(namespace, ...row);
        };
        return journal;
      },
      issue = runFoundationDemo({
        mirrorSchemes: ['CERTCONCORD-MLDSA87-SUBTREE-v1', 'mldsa44-cosign', 'mldsa44-cosign'],
        countMlDsa44,
        journalFactory,
      });
    if (message) await assert.rejects(issue, { message });
    else await issue;
    return reservations;
  };
  assert.equal(await written(undefined, 'CREDENTIAL_LOG_MIRROR_ALGORITHM'), 0);
  assert.equal(await written('true', 'CREDENTIAL_LOG_ML_DSA_44_OPTION'), 0);
  assert((await written(true)) > 0);
});

test('native mdoc issuance asks for the authority of every mirror first', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: DAY * 1000 });
  const issue = (countMlDsa44) => {
    let revoked;
    return runFoundationDemo({
      mirrorSchemes: [
        'CERTCONCORD-MLDSA87-SUBTREE-v1',
        'CERTCONCORD-MLDSA87-SUBTREE-v1',
        'mldsa44-cosign',
      ],
      countMlDsa44,
      authorityDecision(query, decision) {
        if (query.role !== 'MIRROR') return decision;
        const key = c.publicFromDER(query.publicKeyDER);
        if (key.asymmetricKeyType !== 'ml-dsa-87') return decision;
        revoked ??= query.publicKeyDER;
        return query.publicKeyDER.equals(revoked)
          ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
          : decision;
      },
    });
  };
  // One ML-DSA-87 mirror is revoked. The other one and the ML-DSA-44 mirror make two.
  await assert.rejects(issue(undefined), { message: 'CREDENTIAL_LOG_MIRROR_ALGORITHM' });
  assert.equal((await issue(true)).trust.credentialLogTrust.countMlDsa44, true);
});
