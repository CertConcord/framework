import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal } from './state.mjs';
import { CredentialLog, verifyCredentialLog } from './credential-log.mjs';
import { TlogMirror } from './transparency.mjs';
import { requireStatusDecision } from './status-result.mjs';
import { requireAuthorities } from './control-authority.mjs';
import { POST_QUANTUM_SUBSET } from './post-quantum-subset.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { createERS, verifyERSOriginalProof, verifyERSPreservation } from './archive.mjs';
import { labsTimestamps } from './timestamp-pq-subset-fixtures.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { classicalFixtureKey, fixtureKey, CLASSICAL_VERIFICATION_FIXTURE } from './classical-fixtures.mjs';

// The relying party's post-quantum subset beyond timestamp signatures: TSA status decisions
// declare their evidence algorithms, credential-log mirrors count toward the threshold only
// under ML-DSA-87, and every subset result follows the algorithm-independent checks.
const subset = { postQuantumSubset: POST_QUANTUM_SUBSET },
  UNDECLARED = 'INDETERMINATE PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED',
  CLASSICAL_STATUS = 'UNSUPPORTED PQ_SUBSET_CLASSICAL_STATUS',
  CLASSICAL_MIRRORS = 'UNSUPPORTED PQ_SUBSET_CLASSICAL_TRANSPARENCY',
  CLASSICAL_TIMESTAMP = 'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP';
const outcome = (callback) => {
  try {
    callback();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};
const decided = (overall, reason, evidenceAlgorithms) => () => ({
  overall,
  reason,
  ...(evidenceAlgorithms === undefined ? {} : { evidenceAlgorithms }),
});

// [label, evaluator, without the subset, with the subset]
const statusCases = [
  ['legacy true', () => true, 'VALID', UNDECLARED],
  ['legacy false', () => false, 'INVALID TEST_TSA', 'INVALID TEST_TSA'],
  ['VALID undeclared', decided('VALID', 'GOOD'), 'VALID', UNDECLARED],
  ['VALID ML-DSA-87', decided('VALID', 'GOOD', ['ML-DSA-87']), 'VALID', 'VALID'],
  ['VALID ML-DSA-65 and 87', decided('VALID', 'GOOD', ['ML-DSA-65', 'ML-DSA-87']), 'VALID', 'VALID'],
  ['VALID ECDSA', decided('VALID', 'GOOD', ['ECDSA']), 'VALID', CLASSICAL_STATUS],
  ['VALID ML-DSA-87 and RSA', decided('VALID', 'GOOD', ['ML-DSA-87', 'RSA']), 'VALID', CLASSICAL_STATUS],
  ['VALID ML-DSA-44', decided('VALID', 'GOOD', ['ML-DSA-44']), 'VALID', CLASSICAL_STATUS],
  // A revocation stays INVALID whatever the declaration says.
  ['REVOKED undeclared', decided('INVALID', 'AUTHORITY_REVOKED'), 'INVALID AUTHORITY_REVOKED', 'INVALID AUTHORITY_REVOKED'],
  ['REVOKED ML-DSA-87', decided('INVALID', 'AUTHORITY_REVOKED', ['ML-DSA-87']), 'INVALID AUTHORITY_REVOKED', 'INVALID AUTHORITY_REVOKED'],
  ['REVOKED RSA', decided('INVALID', 'AUTHORITY_REVOKED', ['RSA']), 'INVALID AUTHORITY_REVOKED', 'INVALID AUTHORITY_REVOKED'],
  // A classical declaration outranks missing information; an evaluator UNSUPPORTED keeps its own.
  ['UNKNOWN undeclared', decided('INDETERMINATE', 'STATUS_UNKNOWN'), 'INDETERMINATE STATUS_UNKNOWN', 'INDETERMINATE STATUS_UNKNOWN'],
  ['UNKNOWN RSA', decided('INDETERMINATE', 'STATUS_UNKNOWN', ['RSA']), 'INDETERMINATE STATUS_UNKNOWN', CLASSICAL_STATUS],
  ['UNSUPPORTED RSA', decided('UNSUPPORTED', 'STATUS_FORMAT', ['RSA']), 'UNSUPPORTED STATUS_FORMAT', 'UNSUPPORTED STATUS_FORMAT'],
  // The field is read only under the subset.
  ['empty declaration', decided('VALID', 'GOOD', []), 'VALID', 'INVALID TEST_TSA_DECISION'],
  ['string declaration', decided('VALID', 'GOOD', 'ML-DSA-87'), 'VALID', 'INVALID TEST_TSA_DECISION'],
  ['empty name', decided('VALID', 'GOOD', ['']), 'VALID', 'INVALID TEST_TSA_DECISION'],
  [
    'accessor declaration',
    () =>
      Object.defineProperty({ overall: 'VALID', reason: 'GOOD' }, 'evidenceAlgorithms', {
        get: () => ['ML-DSA-87'],
        enumerable: true,
      }),
    'VALID',
    'INVALID TEST_TSA_DECISION',
  ],
  [
    'unavailable evaluator',
    () => {
      throw Error('offline');
    },
    'INDETERMINATE TEST_TSA_UNAVAILABLE',
    'INDETERMINATE TEST_TSA_UNAVAILABLE',
  ],
];

test('status decisions under the subset follow the declared evidence-algorithm table', () => {
  const query = { genTime: 1, stateTime: 1, knowledgeTime: 1 };
  for (const [label, evaluate, off, on] of statusCases) {
    assert.equal(outcome(() => requireStatusDecision(evaluate, query, 'TEST_TSA')), off, label);
    assert.equal(
      outcome(() => requireStatusDecision(evaluate, query, 'TEST_TSA', 'time', subset)),
      on,
      label,
    );
  }
  assert.equal(
    outcome(() =>
      requireStatusDecision(() => true, query, 'TEST_TSA', 'time', {
        postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v2',
      }),
    ),
    'INVALID TSA_POST_QUANTUM_SUBSET',
  );
});

test('a classical status declaration outranks noRevAvail; an undeclared one does not', () => {
  const issuer = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    certificate = p.issueCertificate(
      {
        publicKey: key.publicKey,
        serial: 5,
        issuer: p.name('Synthetic TSA root'),
        subject: p.name('Synthetic TSA without revocation information'),
        profileID: 'CERTCONCORD-TSA-v1',
        extraExtensions: [p.extension('2.5.29.56', c.der(0x05, Buffer.alloc(0)))],
      },
      issuer.privateKey,
    ),
    query = { certificate, genTime: 1, stateTime: 1, knowledgeTime: 1 },
    check = (evaluate) =>
      outcome(() => requireStatusDecision(evaluate, query, 'TEST_TSA', 'time', subset));
  assert.equal(check(decided('VALID', 'GOOD')), 'INDETERMINATE TSA_NO_REVOCATION_AVAILABLE');
  assert.equal(
    check(decided('VALID', 'GOOD', ['ML-DSA-87'])),
    'INDETERMINATE TSA_NO_REVOCATION_AVAILABLE',
  );
  assert.equal(check(decided('VALID', 'GOOD', ['RSA'])), CLASSICAL_STATUS);
});

// Credential log: an ML-DSA-87 log key with two ML-DSA-87 and two ed25519-cosign mirrors.
function credentialLog(t) {
  const journals = Array.from({ length: 5 }, () => new Journal());
  t.after(() => {
    for (const journal of journals) journal.close();
  });
  const log = { ...c.generate('ml-dsa-87'), name: 'synthetic/subset-log', scheme: 'mldsa87-log' },
    schemes = [
      'CERTCONCORD-MLDSA87-SUBTREE-v1',
      'CERTCONCORD-MLDSA87-SUBTREE-v1',
      'ed25519-cosign',
      'ed25519-cosign',
    ],
    members = schemes.map((scheme, i) => ({
      ...fixtureKey(scheme === 'ed25519-cosign' ? 'ed25519' : 'ml-dsa-87'),
      name: 'synthetic-subset-mirror-' + i,
      operatorID: 'subset-operator-' + i,
      scheme,
    })),
    ledger = new CredentialLog({
      journal: journals[0],
      log,
      mirrors: members.map((member, i) => ({
        operatorID: member.operatorID,
        service: new TlogMirror({
          journal: journals[i + 1],
          signer: member,
          logs: new Map([[log.name, log]]),
        }),
      })),
    }),
    entry = {
      schemaVersion: 1,
      trustDomainID: c.random(),
      credentialID: c.random(64),
      raAuthorizationHash: c.random(64),
      documentKeyID: c.random(64),
      policyHash: c.random(64),
    };
  return { log, members, entry, proof: ledger.append(entry) };
}

test('credential-log mirrors count toward a subset threshold only under ML-DSA-87', (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const { log, members, entry, proof } = credentialLog(t);
  assert.equal(proof.receipts.length, 4);
  const only = (...indexes) => ({
    ...proof,
    receipts: proof.receipts.filter((receipt) =>
      indexes.some((i) => receipt.operatorID === members[i].operatorID),
    ),
  });
  const swapped = {
    ...proof,
    receipts: proof.receipts.map((receipt) =>
      receipt.operatorID === members[2].operatorID
        ? { ...receipt, note: proof.receipts[3].note }
        : receipt,
    ),
  };
  const verify = (changed, threshold, flag = {}) =>
    outcome(() => verifyCredentialLog(changed, entry, { log, members, threshold, ...flag }));
  // [label, proof, threshold, without the subset, with the subset]
  for (const [label, changed, threshold, off, on] of [
    ['four mirrors, threshold 2', proof, 2, 'VALID', 'VALID'],
    ['two ML-DSA-87 mirrors, threshold 2', only(0, 1), 2, 'VALID', 'VALID'],
    ['four mirrors, threshold 3', proof, 3, 'VALID', CLASSICAL_MIRRORS],
    ['one ML-DSA-87 and two classical, threshold 3', only(0, 2, 3), 3, 'VALID', CLASSICAL_MIRRORS],
    ['classical mirrors only, threshold 2', only(2, 3), 2, 'VALID', CLASSICAL_MIRRORS],
    // INVALID results are algorithm-independent and keep their code under the subset.
    ['two receipts, threshold 3', only(0, 3), 3, 'INVALID CREDENTIAL_LOG_QUORUM', 'INVALID CREDENTIAL_LOG_QUORUM'],
    ['forged classical receipt', swapped, 3, 'INVALID NOTE_UNTRUSTED_SIGNATURE', 'INVALID NOTE_UNTRUSTED_SIGNATURE'],
    [
      'repeated ML-DSA-87 receipt',
      { ...proof, receipts: [proof.receipts[0], proof.receipts[0]] },
      2,
      'INVALID CREDENTIAL_LOG_MIRROR_PROOF',
      'INVALID CREDENTIAL_LOG_MIRROR_PROOF',
    ],
  ]) {
    assert.equal(verify(changed, threshold), off, label);
    assert.equal(verify(changed, threshold, subset), on, label);
  }
  assert.equal(
    verify(proof, 2, { postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v2' }),
    'INVALID CREDENTIAL_LOG_POST_QUANTUM_SUBSET',
  );
});

test('a subset mirror quorum fails as UNSUPPORTED when classical members carried it', () => {
  const keys = Array.from({ length: 3 }, () => classicalFixtureKey('ed25519')),
    member = (key, i) => ({ operatorID: 'operator-' + i, publicKeyDER: c.spki(key.publicKey) }),
    all = keys.map(member),
    quorum = (members, flag) => ({
      members,
      threshold: 2,
      role: 'MIRROR',
      scope: { trustDomainID: Buffer.alloc(32) },
      stateTime: 10,
      knowledgeTime: 10,
      ...(flag ? { postQuantumSubset: true } : {}),
    }),
    // Members 0 and 1 stand for the ML-DSA-87 mirrors, member 2 for a classical one.
    run = (decisions) =>
      outcome(() =>
        requireAuthorities(
          (query) => decisions[all.findIndex((m) => m.publicKeyDER.equals(query.publicKeyDER))],
          [],
          [],
          [],
          [quorum(all), quorum(all.slice(0, 2), true)],
        ),
      );
  const good = { overall: 'VALID', reason: 'ADMITTED' },
    revoked = { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' },
    unknown = { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_UNKNOWN' };
  assert.equal(run([good, good, good]), 'VALID');
  assert.equal(run([good, revoked, good]), CLASSICAL_MIRRORS);
  assert.equal(run([revoked, revoked, good]), 'INVALID MIRROR_AUTHORITY_QUORUM_REJECTED');
  assert.equal(run([good, unknown, good]), 'INDETERMINATE MIRROR_AUTHORITY_QUORUM_UNAVAILABLE');
});

test('native mdoc verification refuses a credential log carried by classical mirrors', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const classical = await runFoundationDemo({ classicalException: CLASSICAL_VERIFICATION_FIXTURE,
    mirrorSchemes: ['CERTCONCORD-MLDSA87-SUBTREE-v1', 'ed25519-cosign', 'ed25519-cosign'],
  });
  const verify = ({ bundle, trust }, flag = {}) =>
    outcome(() =>
      verifyMdocSignaturePackage(bundle, {
        ...trust,
        credentialLogTrust: { ...trust.credentialLogTrust, ...flag },
      }),
    );
  assert.equal(verify(classical), 'VALID');
  assert.equal(verify(classical, subset), CLASSICAL_MIRRORS);
  const selected = await runFoundationDemo();
  assert.equal(verify(selected, subset), 'VALID');
});

// Evidence records under EXTERNAL-RFC3161 with the subset: the status declaration decides.
const labs = labsTimestamps();
const records = {};
test.before(async () => {
  records.pq = await createERS(labs.data, { tsa: async () => labs.tokens['pqtsa-mldsa65'].token });
  records.classical = await createERS(labs.data, {
    tsa: async () => labs.tokens['local-ecdsa-p384'].token,
  });
});
const ersOutcomes = (record, status, flag = subset) => {
  const policy = {
    at: Math.max(...Object.values(labs.tokens).map((t) => t.at)) + 60,
    dataValidUntil: 2_000_000_000,
    hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
    resolveTimestamp: (token) => {
      const entry = Object.values(labs.tokens).find((t) => token.includes(t.certificate));
      return {
        certificate: entry.certificate,
        issuerKey: entry.issuerKey,
        trustedIssuerName: entry.trustedIssuerName,
        policy: entry.policy,
        signatureProfile: 'EXTERNAL-RFC3161',
        validUntil: 2_000_000_000,
        status,
        ...flag,
      };
    },
  };
  return [
    outcome(() => verifyERSPreservation(record, labs.data, policy)),
    outcome(() => verifyERSOriginalProof(record, labs.data, policy)),
  ];
};

test('evidence-record TSA status under the subset follows the declaration table', () => {
  const both = (value) => [value, value];
  assert.deepEqual(ersOutcomes(records.pq, () => true, {}), both('VALID'));
  assert.deepEqual(ersOutcomes(records.pq, () => true), both(UNDECLARED));
  assert.deepEqual(ersOutcomes(records.pq, decided('VALID', 'GOOD', ['ML-DSA-87'])), both('VALID'));
  assert.deepEqual(ersOutcomes(records.pq, decided('VALID', 'GOOD', ['RSA'])), both(CLASSICAL_STATUS));
  assert.deepEqual(
    ersOutcomes(records.pq, decided('INVALID', 'AUTHORITY_REVOKED', ['ML-DSA-87'])),
    both('INVALID AUTHORITY_REVOKED'),
  );
  // The classical token outranks the missing declaration.
  assert.deepEqual(ersOutcomes(records.classical, () => true), both(CLASSICAL_TIMESTAMP));
  assert.deepEqual(
    ersOutcomes(records.classical, decided('INVALID', 'AUTHORITY_REVOKED')),
    both('INVALID AUTHORITY_REVOKED'),
  );
});

// Every code the post-quantum subset adds: its outcome, its dimension, the specification text
// that names it and the test file that produces it.
// [code, outcome, dimension, test file]
const subsetCodes = [
  ['PQ_SUBSET_CLASSICAL_TIMESTAMP', 'UNSUPPORTED', 'time', 'timestamp-pq-subset.test.mjs'],
  ['PQ_SUBSET_CLASSICAL_STATUS', 'UNSUPPORTED', 'time', 'post-quantum-subset.test.mjs'],
  ['PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED', 'INDETERMINATE', 'time', 'post-quantum-subset.test.mjs'],
  ['PQ_SUBSET_CLASSICAL_ISSUER', 'UNSUPPORTED', 'issuerTrust', 'sdk-conformance.test.mjs'],
  ['PQ_SUBSET_CLASSICAL_TRANSPARENCY', 'UNSUPPORTED', 'transparency', 'post-quantum-subset.test.mjs'],
  ['TSA_POST_QUANTUM_SUBSET', 'INVALID', undefined, 'timestamp-pq-subset.test.mjs'],
  ['ECP_POST_QUANTUM_SUBSET', 'INVALID', undefined, 'sdk-conformance.test.mjs'],
  ['CREDENTIAL_LOG_POST_QUANTUM_SUBSET', 'INVALID', undefined, 'post-quantum-subset.test.mjs'],
];

test('the post-quantum subset code table is closed and specified', () => {
  const directory = new URL('./', import.meta.url),
    pattern = /'(PQ_SUBSET_[A-Z_]+|[A-Z_]+_POST_QUANTUM_SUBSET)'/g,
    emitted = new Set();
  for (const file of readdirSync(directory))
    if (file.endsWith('.mjs') && !file.endsWith('.test.mjs'))
      for (const [, code] of readFileSync(new URL(file, directory), 'utf8').matchAll(pattern))
        emitted.add(code);
  assert.deepEqual([...emitted].sort(), subsetCodes.map(([code]) => code).sort());
  const profiles = readFileSync(new URL('../spec/profiles.md', directory), 'utf8');
  for (const [code, overall, , file] of subsetCodes) {
    assert.ok(
      profiles.includes(code.startsWith('PQ_SUBSET_') ? `${overall}/${code}` : `\`${code}\``),
      code,
    );
    const source = readFileSync(new URL(file, directory), 'utf8');
    assert.ok(source.includes(`'${code}'`) || source.includes(` ${code}'`), code);
  }
  const table = Object.fromEntries(subsetCodes.map(([code, ...rest]) => [code, rest]));
  const raised = (callback) => {
    try {
      callback();
    } catch (error) {
      const { overall, reason } = verificationOutcome(error);
      return [reason, overall, error.dimension];
    }
    assert.fail('no failure');
  };
  const query = { genTime: 1, stateTime: 1, knowledgeTime: 1 },
    status = (evaluate, flag = POST_QUANTUM_SUBSET) =>
      raised(() =>
        requireStatusDecision(evaluate, query, 'TEST_TSA', 'time', { postQuantumSubset: flag }),
      );
  for (const [code, overall, dimension] of [
    status(decided('VALID', 'GOOD', ['RSA'])),
    status(decided('VALID', 'GOOD')),
    raised(() =>
      requireAuthorities(
        () => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }),
        [],
        [],
        [],
        [
          {
            members: [{ operatorID: 'operator', publicKeyDER: c.spki(classicalFixtureKey('ed25519').publicKey) }],
            threshold: 1,
            role: 'MIRROR',
            scope: { trustDomainID: Buffer.alloc(32) },
            stateTime: 10,
            knowledgeTime: 10,
            postQuantumSubset: true,
          },
        ],
      ),
    ),
  ]) {
    assert.equal(overall, table[code][0], code);
    if (dimension !== undefined) assert.equal(dimension, table[code][1], code);
  }
  assert.equal(status(() => true, 'CERTCONCORD-PQ-SUBSET-v2')[1], 'INVALID');
  assert.equal(status(() => true, 'CERTCONCORD-PQ-SUBSET-v2')[0], 'TSA_POST_QUANTUM_SUBSET');
});
