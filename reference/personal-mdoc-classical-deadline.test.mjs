import test from 'node:test';
import assert from 'node:assert/strict';
import { createAuthorityResolver } from './authority-history.mjs';
import { CLASSICAL_TIER_DEADLINES, signatureValueHash } from './classical-deadline.mjs';
import { decodeCBOR, H } from './core.mjs';
import { decode, encode, get, sign1SignatureValue } from './cose.mjs';
import { loadNativeMdocV3Corpus, nativeMdocV3Directory } from './native-mdoc-v3-vectors.mjs';
import { readControl } from './state.mjs';
import { verifyPersonalMdoc } from './signer-mdoc.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { LEGACY_MDOC_REPLAY, loadTrust, loadVectorCorpus } from './verify-vectors.mjs';

const outcome = (action) => {
  try {
    action();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
};
const undated = 'INDETERMINATE/CLASSICAL_DEADLINE_NO_POE';

// A saved v2 credential: ES256 issuerAuth and status, and an Ed25519 log checkpoint.
function classicalCredential() {
  const corpus = loadVectorCorpus();
  const row = corpus
    .config('certified-contract.json')
    .cases.find(({ id }) => id === 'credential-valid');
  const input = corpus.config(row.trust);
  const deadline = row.at + 2;
  return {
    credential: row.credential,
    statusToken: row.statusToken,
    at: row.at,
    deadline,
    trust: {
      ...input.trust,
      allowLegacyClassical: true,
      legacyProfileID: LEGACY_MDOC_REPLAY.legacyProfileID,
      at: row.at,
      seal: row.seal,
      statusToken: row.statusToken,
      statusURI: row.selectedStatusURI,
      authorityResolver: createAuthorityResolver({
        trustDomainID: input.trust.trustDomainID,
        authorities: input.authorities,
      }),
      classicalDeadlines: { 'ecdsa-p256': deadline, ed25519: deadline },
    },
  };
}
const f = classicalCredential();
const { deadline: D } = f;
const verify = (changes, credential = f.credential) =>
  outcome(() => verifyPersonalMdoc(credential, { ...f.trust, ...changes }));
const coverage = (bound) => ({ classicalCoverage: () => ({ coverUpperBound: bound }) });

for (const [label, changes, expected] of [
  ['before the deadline', { knowledgeTime: D - 1 }, 'VALID'],
  ['at the deadline', { knowledgeTime: D }, undated],
  ['after the deadline without coverage', { knowledgeTime: D + 1 }, undated],
  [
    'after the deadline with earlier coverage',
    { knowledgeTime: D + 1, ...coverage(D - 1) },
    'VALID',
  ],
  ['after the deadline with coverage at it', { knowledgeTime: D + 1, ...coverage(D) }, undated],
])
  test(`a classical personal mdoc ${label} is ${expected}`, () => {
    // The state time stays before the deadline: only the knowledge time decides.
    assert.equal(verify(changes), expected);
    assert.equal(verify({ ...changes, at: changes.knowledgeTime }), expected);
  });

test('every classical signature of a personal mdoc needs its own coverage', () => {
  const queries = [];
  const knowledgeTime = D + 1;
  const covered = (role) => ({
    classicalCoverage(query) {
      queries.push(query);
      return query.role === role ? undefined : { coverUpperBound: D - 1 };
    },
  });
  assert.equal(verify({ knowledgeTime, ...covered() }), 'VALID');
  const issuerAuth = get(decode(f.credential), 'issuerAuth');
  assert.deepEqual(
    queries.map(({ role, algorithm }) => [role, algorithm]),
    [
      ['MDOC_ISSUER_AUTH', 'ecdsa-p256'],
      ['MDOC_STATUS', 'ecdsa-p256'],
      ['CREDENTIAL_LOG_CHECKPOINT', 'ed25519'],
    ],
  );
  assert.equal(queries[0].signatureHash, signatureValueHash(sign1SignatureValue(issuerAuth)));
  assert.equal(
    queries[1].signatureHash,
    signatureValueHash(Buffer.from(f.statusToken.toString().split('.')[2], 'base64url')),
  );
  // The issuer key and the log key are bare keys: no certificate hash is given.
  assert(queries.every((query) => !Object.hasOwn(query, 'certificateHash')));
  for (const role of ['MDOC_ISSUER_AUTH', 'MDOC_STATUS', 'CREDENTIAL_LOG_CHECKPOINT'])
    assert.equal(verify({ knowledgeTime, ...covered(role) }), undated, role);
});

test('established failures of a personal mdoc rank before the classical deadline', () => {
  const knowledgeTime = D + 1;
  const changed = decode(f.credential);
  const signature = Buffer.from(get(changed, 'issuerAuth')[3]);
  signature[0] ^= 1;
  get(changed, 'issuerAuth')[3] = signature;
  const before = verify({ knowledgeTime: D - 1 }, encode(changed));
  assert.match(before, /^INVALID\//);
  assert.equal(verify({ knowledgeTime }, encode(changed)), before);
  assert.equal(
    verify({ knowledgeTime, allowLegacyClassical: false }),
    'UNSUPPORTED/MDOC_PROFILE_UNSUPPORTED',
  );
  assert.equal(
    verify({ knowledgeTime, authorityResolver: () => ({ overall: 'INVALID', reason: 'TEST' }) }),
    'INVALID/TEST',
  );
});

test('a personal mdoc deadline configuration error is reported before the evidence', () => {
  for (const changes of [
    { classicalDeadlines: { 'ecdsa-p256': -1 } },
    { classicalDeadlines: { unknown: 1 } },
    { classicalCoverage: 'covered' },
  ])
    assert.equal(
      verify({ knowledgeTime: D - 1, ...changes }, Buffer.from('not a credential')),
      'INVALID/CLASSICAL_DEADLINE_CONFIG',
    );
});

test('a post-quantum personal mdoc needs no coverage after the deadline', () => {
  const corpus = loadNativeMdocV3Corpus(nativeMdocV3Directory);
  const entry = corpus.manifest.documents.find(({ id }) => id === 'original');
  const trust = loadTrust(corpus, entry.trust);
  const { objects } = decodeCBOR(corpus.read(entry.bytes));
  const leaf = (type) => objects.find((object) => object.type === type).payload;
  const { executedAt } = readControl(
    leaf('ExecutionReceipt'),
    'ExecutionReceipt',
    trust.receiptCertificate,
  );
  const knowledgeTime = entry.knowledgeTime;
  assert(knowledgeTime >= CLASSICAL_TIER_DEADLINES.A);
  const asked = [];
  const result = verifyPersonalMdoc(leaf('PersonalMdoc'), {
    ...trust,
    seal: leaf('CredentialSeal'),
    statusToken: leaf('CredentialStatusList').toString('utf8'),
    policyHash: H('SignaturePolicy', trust.expectedPolicy),
    at: executedAt,
    knowledgeTime,
    classicalCoverage: ({ role }) => void asked.push(role),
  });
  assert.equal(result.credentialAlgorithmAssurance, 'POST_QUANTUM');
  assert.deepEqual(asked, []);
});
