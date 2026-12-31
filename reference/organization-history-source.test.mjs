import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { classicalTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';
import { manifestPublicationImprint } from './retained-authorities.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { connectOrganizationHistorySource } from './organization-history-source.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
} from './sdk/index.mjs';

const copy = (value) => c.decodeCBOR(c.dcbor(value));
let fixture;
test.before(async () => {
  fixture = await createIndependentOrganizationHistoryFixture();
});
test.after(() => fixture?.close());

function descriptor(f = fixture) {
  const pin = (tsa) => ({
    certificate: tsa.certificate,
    issuerPublicKeyDER: c.spki(tsa.issuerKey),
    policy: tsa.policy,
    validUntil: tsa.validUntil,
    signatureProfile: 'CERTCONCORD-PQ',
  });
  const publicationCertificate = p.verifyCMS(f.history[0].publicationProof, {
    expectedContentType: p.OID.tstInfo,
  }).certificate;
  const value = copy({
    configuration: {
      schemaVersion: 1,
      trust: f.trust,
      retainedAuthorities: {
        governance: {
          roots: [
            { publicKeyDER: c.spki(f.root.publicKey), validFrom: f.A - 60, validUntil: f.end },
          ],
          threshold: 1,
        },
        algorithmDeadlines: { 'ml-dsa-65': f.end, 'ml-dsa-87': f.end, ec: f.end },
        publication: {
          format: 'RFC3161',
          timestampAuthorities: [
            {
              certificate: publicationCertificate,
              issuerPublicKeyDER: c.spki(f.root.publicKey),
              policy: f.initialTSA.policy,
              validFrom: f.A - 60,
              validUntil: f.end,
              knowledgeValidUntil: f.end,
              signatureProfile: 'CERTCONCORD-PQ',
            },
          ],
          hashValidUntil: { [p.OID.sha512]: f.end },
        },
      },
      preservation: {
        hashValidUntil: f.options.preservationPolicy.hashValidUntil,
        dataValidUntil: f.options.preservationPolicy.dataValidUntil,
        timestampAuthorities: [pin(f.initialTSA), pin(f.renewalTSA)],
      },
    },
    knowledge: {
      ...f.knowledge,
      authorityHistory: f.history.map((entry) => ({
        manifest: c.dcbor(entry.manifest),
        signatures: entry.signatures,
        publicationProof: entry.publicationProof,
      })),
    },
  });
  // Verifier configuration outside the published history: the publication TSA appointment.
  value.publicationAuthorityResolver = f.publicationAuthorityResolver;
  return value;
}
function sourceFor(value = descriptor()) {
  return createOrganizationHistorySource({
    configuration: value.configuration,
    readKnowledge: () => value.knowledge,
    publicationAuthorityResolver: value.publicationAuthorityResolver,
  });
}
function verify(value = descriptor(), input = fixture.input) {
  const source = sourceFor(value);
  try {
    return createOrganizationHistoryVerifier({ source }).verify(input);
  } finally {
    source.close();
  }
}

test('timestamp source pins may select the post-quantum subset by its exact identifier', () => {
  const expected = verify();
  assert.equal(expected.overall, 'VALID');
  const value = descriptor(),
    publication = value.configuration.retainedAuthorities.publication.timestampAuthorities,
    preservation = value.configuration.preservation.timestampAuthorities;
  // The synthetic history and its evidence record use ML-DSA timestamps only.
  for (const pin of publication) pin.postQuantumSubset = 'CERTCONCORD-PQ-SUBSET-v1';
  assert.deepEqual(verify(value), expected);
  // A preservation TSA status comes from the retained history, which declares no evidence
  // algorithm, so the subset cannot rest on it.
  for (const pin of preservation) pin.postQuantumSubset = 'CERTCONCORD-PQ-SUBSET-v1';
  const undeclared = verify(value);
  assert.equal(undeclared.overall, 'INDETERMINATE');
  assert.equal(undeclared.reason, 'PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED');
  publication[0].postQuantumSubset = 'CERTCONCORD-PQ-SUBSET-v2';
  assert.throws(() => sourceFor(value), { code: 'ORG_HISTORY_SOURCE_TIMESTAMP_POLICY' });
});

test('a timestamp policy with a long arc has the text form of the reader', () => {
  const zeros = '0'.repeat(64);
  for (const [policy, accepted] of [
    [`2.25.${2n ** 256n - 1n}`, true],
    [`2.25.0x1${zeros}`, true],
    [`2.25.0x1${zeros.slice(1)}`, false],
    [`2.25.0x01${zeros}`, false],
    [`2.25.0xA${zeros}`, false],
  ]) {
    const value = descriptor();
    value.configuration.preservation.timestampAuthorities[0].policy = policy;
    if (accepted) sourceFor(value).close();
    else
      assert.throws(
        () => sourceFor(value),
        { code: 'ORG_HISTORY_SOURCE_TIMESTAMP_POLICY' },
        policy,
      );
  }
});

// The retained history republished under a synthetic classical EXTERNAL-RFC3161 TSA, with the
// publication pin and the external appointment moved to it.
function classicalPublication(f = fixture) {
  const value = descriptor(f),
    pins = value.configuration.retainedAuthorities.publication.timestampAuthorities,
    original = pins[0];
  let genTime;
  const classical = classicalTimestampAuthority({
    clock: () => genTime,
    policy: original.policy,
    accuracySeconds: 0,
    validity: { notBefore: f.A - 120, notAfter: f.end + 60 },
  });
  value.knowledge.authorityHistory = f.history.map((entry) => {
    genTime = entry.manifest.issuedAt;
    return {
      manifest: c.dcbor(entry.manifest),
      signatures: entry.signatures,
      publicationProof: classical.issue(manifestPublicationImprint(entry)),
    };
  });
  pins[0] = {
    ...original,
    certificate: classical.certificate,
    issuerPublicKeyDER: c.spki(classical.trust.issuerKey),
    signatureProfile: 'EXTERNAL-RFC3161',
    trustedIssuerName: classical.trust.trustedIssuerName,
  };
  const authorityID = c.keyID(p.parseCertificate(classical.certificate).publicKey);
  value.publicationAuthorityResolver = createAuthorityResolver({
    trustDomainID: f.trust.trustDomainID,
    authorities: copy(f.publicationAppointment.authorities).map((authority) => ({
      ...authority,
      certificate: classical.certificate,
      status: { ...authority.status, authorityID },
    })),
  });
  return { value, pin: pins[0] };
}

test('a classical publication timestamp under the subset is UNSUPPORTED after its checks', () => {
  const { value, pin } = classicalPublication();
  assert.equal(verify(value).overall, 'VALID');
  pin.postQuantumSubset = 'CERTCONCORD-PQ-SUBSET-v1';
  const refused = verify(value);
  assert.equal(refused.overall, 'UNSUPPORTED');
  assert.equal(refused.reason, 'PQ_SUBSET_CLASSICAL_TIMESTAMP');
  // An INVALID publication interval still outranks the subset result.
  pin.revokedAt = fixture.A - 31;
  const revoked = verify(value);
  assert.equal(revoked.overall, 'INVALID', JSON.stringify(revoked.checks));
  // Missing coverage information does not hide it.
  delete pin.revokedAt;
  pin.knowledgeValidUntil = fixture.K - 1;
  const uncovered = verify(value);
  assert.equal(uncovered.overall, 'UNSUPPORTED');
  assert.equal(uncovered.reason, 'PQ_SUBSET_CLASSICAL_TIMESTAMP');
  delete pin.postQuantumSubset;
  assert.equal(verify(value).overall, 'INDETERMINATE');
});

test('external timestamp source pins require a trusted issuer Name paired with the issuer key', () => {
  const value = descriptor();
  const pin = value.configuration.preservation.timestampAuthorities[0];
  pin.signatureProfile = 'EXTERNAL-RFC3161';
  assert.throws(() => sourceFor(value));
  pin.trustedIssuerName = p.parseCertificate(pin.certificate).issuer;
  const source = sourceFor(value);
  source.close();
  pin.trustedIssuerName = p.name('Unrelated issuer');
  assert.throws(() => sourceFor(value), { code: 'ORG_HISTORY_SOURCE_TSA_ISSUER_NAME' });
});

test('declarative source verifies the saved original using only declared public material', () => {
  const expected = createOrganizationHistoryVerifier(fixture.options).verify(fixture.input);
  assert.equal(expected.overall, 'VALID');
  const fetch = globalThis.fetch;
  globalThis.fetch = () => {
    throw Error('offline verification attempted a network call');
  };
  try {
    assert.deepEqual(verify(), expected);
    assert.equal(fixture.source.calls.sign, 1);
  } finally {
    globalThis.fetch = fetch;
  }
});

test('only the external resolver admits the TSA that publishes the retained history', () => {
  const value = descriptor();
  assert.equal(verify(value).overall, 'VALID');
  // The same configuration pin and history, without the external appointment.
  value.publicationAuthorityResolver = undefined;
  const unresolved = verify(value);
  assert.equal(unresolved.overall, 'INDETERMINATE');
  assert.equal(unresolved.reason, 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED');
  assert.equal(unresolved.proofOfExistenceUpperBound, null);
  value.publicationAuthorityResolver = () => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' });
  const revoked = verify(value);
  assert.equal(revoked.overall, 'INVALID', JSON.stringify(revoked));
  assert.equal(revoked.reason, 'AUTHORITY_REVOKED');
});

test('a durable source names the unresolved publication TSA as the top-level reason', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'publication-authority-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const value = descriptor();
  const source = createOrganizationHistorySource({
    configuration: value.configuration,
    readKnowledge: () => value.knowledge,
    databasePath: join(directory, 'history.sqlite'),
  });
  try {
    const verifier = createOrganizationHistoryVerifier({ source });
    const unresolved = verifier.verify(fixture.input);
    assert.equal(unresolved.overall, 'INDETERMINATE', JSON.stringify(unresolved));
    assert.equal(unresolved.reason, 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED');
    assert.equal(unresolved.knowledgeReceipt.state, 'COMMITTED');
    assert(
      unresolved.checks.some(
        (row) =>
          row.check === 'durable-knowledge' &&
          row.reason === 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED',
      ),
    );
    // An established INVALID input keeps precedence over the unresolved history.
    const invalid = verifier.verify({
      originalBytes: Buffer.from([0xff]),
      evidenceRecord: Buffer.from([0xff]),
    });
    assert.equal(invalid.overall, 'INVALID');
    assert.notEqual(invalid.reason, 'HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED');
  } finally {
    source.close();
  }
});

test('declarative memory results preserve the legacy complete result and have no receipt', () => {
  const value = descriptor();
  value.knowledge.statusMaterial = [];
  value.knowledge.certificateStatusMaterial = [];
  const { authorityHistory: ignored, ...knowledge } = value.knowledge;
  const expected = createOrganizationHistoryVerifier({
    ...fixture.options,
    readKnowledge: () => knowledge,
  }).verify(fixture.input);
  assert.equal(expected.overall, 'INDETERMINATE');
  assert.deepEqual(verify(value), expected);
  assert.equal(Object.hasOwn(expected, 'knowledgeReceipt'), false);
});

test('one memory source shares admitted incidents across verifier instances', () => {
  const value = descriptor(),
    f = fixture;
  value.knowledge.statusMaterial.push(
    f.organizationStatus(f.originalStatusMembers[0], {
      epoch: 3,
      status: 'REVOKED',
      effectiveTime: f.K - 1,
      compromiseStart: f.A,
    }),
  );
  const source = sourceFor(value);
  try {
    const first = createOrganizationHistoryVerifier({ source }).verify(f.input);
    assert.equal(first.currentAdmissibility.overall, 'INVALID');
    const { authorityHistory: ignored, ...knowledge } = value.knowledge;
    assert.deepEqual(
      first,
      createOrganizationHistoryVerifier({ ...f.options, readKnowledge: () => knowledge }).verify(
        f.input,
      ),
    );
    value.knowledge.knowledgeTime++;
    value.knowledge.statusMaterial = f.originalStatusMembers.map((member) =>
      f.organizationStatus(member, { epoch: 4, publishedAt: f.K }),
    );
    const second = createOrganizationHistoryVerifier({ source }).verify(f.input);
    assert.equal(second.overall, 'INVALID');
    assert.equal(second.historicalAuthorization.overall, 'VALID');
    assert.equal(second.currentAdmissibility.overall, 'INVALID');
    assert.equal(verify(value).overall, 'VALID', 'a new memory source is not a durable source');
  } finally {
    source.close();
  }
});

test('one reader snapshot per verification preserves equality and rejects K rollback', () => {
  const value = descriptor();
  let reads = 0;
  const source = createOrganizationHistorySource({
    configuration: value.configuration,
    readKnowledge: () => {
      reads++;
      return value.knowledge;
    },
    publicationAuthorityResolver: value.publicationAuthorityResolver,
  });
  try {
    const first = createOrganizationHistoryVerifier({ source });
    assert.equal(first.verify(fixture.input).overall, 'VALID');
    assert.equal(reads, 1);
    assert.equal(
      createOrganizationHistoryVerifier({ source }).verify(fixture.input).overall,
      'VALID',
    );
    assert.equal(reads, 2);
    value.knowledge.knowledgeTime--;
    const rollback = first.verify(fixture.input);
    assert.equal(rollback.overall, 'INVALID');
    assert.equal(rollback.reason, 'ORG_KNOWLEDGE_ROLLBACK');
    assert.equal(reads, 3);
  } finally {
    source.close();
  }
});

test('empty retained history supplies no historical authority or preservation', () => {
  const value = descriptor();
  value.knowledge.authorityHistory = [];
  const result = verify(value);
  assert.equal(result.overall, 'INDETERMINATE');
  assert.equal(result.historicalAuthorization.overall, 'INDETERMINATE');
  assert.equal(result.currentAdmissibility.overall, 'INDETERMINATE');
  assert.equal(result.preservation.overall, 'INDETERMINATE');
  assert.equal(result.proofOfExistenceUpperBound, null);
});

test('declarative source retains exact fractional P for scoped authority queries', async () => {
  const f = await createIndependentOrganizationHistoryFixture({ firstAccuracyMillis: 500 });
  try {
    const result = verify(descriptor(f), f.input);
    assert.equal(result.overall, 'VALID', JSON.stringify(result));
    assert.equal(result.proofOfExistenceUpperBound, f.A + 1.5);
    assert.equal(result.historicalAuthorization.stateTime, f.A + 1.5);
    assert.equal(result.historicalAuthorization.knowledgeTime, f.A + 1.5);
    assert.equal(result.currentAdmissibility.stateTime, f.A + 1.5);
    assert.equal(result.currentAdmissibility.knowledgeTime, f.K);
  } finally {
    f.close();
  }
});

for (const kind of ['knowledge coverage', 'direct proof protection', 'hash protection'])
  test(`publication ${kind} ending at latest K preserves the earlier historical view`, () => {
    const value = descriptor(),
      publication = value.configuration.retainedAuthorities.publication;
    if (kind === 'knowledge coverage')
      publication.timestampAuthorities[0].knowledgeValidUntil = fixture.K;
    if (kind === 'direct proof protection')
      publication.timestampAuthorities[0].validUntil = fixture.K;
    if (kind === 'hash protection') publication.hashValidUntil[p.OID.sha512] = fixture.K;
    const result = verify(value);
    assert.equal(result.overall, 'INDETERMINATE', JSON.stringify(result));
    assert.equal(result.historicalAuthorization.overall, 'VALID');
    assert.equal(result.proofOfExistenceUpperBound, fixture.P);
    assert.equal(result.currentAdmissibility.overall, 'INDETERMINATE');
    assert.equal(result.preservation.overall, 'INDETERMINATE');
  });

test('publication coverage immediately beyond latest K remains usable', () => {
  const value = descriptor();
  value.configuration.retainedAuthorities.publication.timestampAuthorities[0].knowledgeValidUntil =
    fixture.K + 1;
  assert.equal(verify(value).overall, 'VALID');
});

test('selected publication revocation cannot become a default true status', () => {
  const value = descriptor();
  value.configuration.retainedAuthorities.publication.timestampAuthorities[0].revokedAt = fixture.K;
  const result = verify(value);
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.historicalAuthorization.overall, 'VALID');
  assert.equal(result.currentAdmissibility.overall, 'INVALID');
});

test('mutating descriptor buffers after construction does not change selected trust', () => {
  const value = descriptor(),
    source = sourceFor(value);
  value.configuration.trust.organizationID.fill(0);
  value.configuration.retainedAuthorities.governance.roots[0].publicKeyDER.fill(0);
  value.configuration.preservation.timestampAuthorities[0].certificate.fill(0);
  try {
    assert.equal(
      createOrganizationHistoryVerifier({ source }).verify(fixture.input).overall,
      'VALID',
    );
  } finally {
    source.close();
  }
});

for (const [name, mutate] of [
  [
    'an in-memory database path claiming durability',
    (value) => {
      value.databasePath = ':memory:';
    },
  ],
  [
    'an outcome callback',
    (value) => {
      value.configuration.authorityResolver = () => ({ overall: 'VALID' });
    },
  ],
  [
    'a private key field',
    (value) => {
      value.configuration.retainedAuthorities.governance.roots[0].privateKey =
        Buffer.from('private');
    },
  ],
  [
    'a KeyObject',
    (value) => {
      value.configuration.preservation.timestampAuthorities[0].issuerPublicKeyDER =
        fixture.root.publicKey;
    },
  ],
  [
    'an ambiguous timestamp certificate',
    (value) => {
      value.configuration.preservation.timestampAuthorities.push(
        copy(value.configuration.preservation.timestampAuthorities[0]),
      );
    },
  ],
  [
    'a duplicate governance root',
    (value) => {
      value.configuration.retainedAuthorities.governance.roots.push(
        copy(value.configuration.retainedAuthorities.governance.roots[0]),
      );
    },
  ],
  [
    'an unknown policy field',
    (value) => {
      value.configuration.trust.policy.callerOutcome = 'VALID';
    },
  ],
  [
    'an unbounded publication status',
    (value) => {
      delete value.configuration.retainedAuthorities.publication.timestampAuthorities[0]
        .knowledgeValidUntil;
    },
  ],
])
  test(`source constructor rejects ${name}`, () => {
    const value = descriptor(),
      options = { configuration: value.configuration, readKnowledge: () => value.knowledge };
    mutate(options);
    assert.throws(() => createOrganizationHistorySource(options));
  });

test('source rejects accessors without reading their values', () => {
  const value = descriptor();
  let reads = 0;
  Object.defineProperty(value.configuration, 'extra', {
    enumerable: true,
    get() {
      reads++;
      return true;
    },
  });
  assert.throws(() => sourceFor(value), { code: 'ORG_OBJECT_SCHEMA' });
  assert.equal(reads, 0);
});

test('source rejects noncanonical public SPKI and encoded private keys', () => {
  const noncanonical = descriptor();
  const pin = noncanonical.configuration.preservation.timestampAuthorities[0];
  pin.issuerPublicKeyDER = Buffer.concat([pin.issuerPublicKeyDER, Buffer.from([0])]);
  assert.throws(() => sourceFor(noncanonical), { code: 'ORG_HISTORY_SOURCE_PUBLIC_KEY' });
  const privateKey = descriptor();
  privateKey.configuration.retainedAuthorities.governance.roots[0].publicKeyDER =
    fixture.root.privateKey.export({ format: 'der', type: 'pkcs8' });
  assert.throws(() => sourceFor(privateKey));
});

test('source configuration byte budget rejects an oversized descriptor before use', () => {
  const value = descriptor();
  value.configuration.trust.policy.audience = 'x'.repeat(4 * 1024 * 1024);
  assert.throws(() => sourceFor(value), {
    code: 'ORG_HISTORY_SOURCE_LIMIT',
    overall: 'UNSUPPORTED',
  });
});

test('opaque source cannot be forged or mixed with caller decision overrides', () => {
  assert.throws(() =>
    createOrganizationHistoryVerifier({ source: { close() {}, readEvidence() {} } }),
  );
  const source = sourceFor();
  try {
    assert.throws(() =>
      createOrganizationHistoryVerifier({
        source,
        authorityResolver: () => ({ overall: 'VALID', reason: 'caller' }),
      }),
    );
    let reads = 0;
    assert.throws(
      () =>
        createOrganizationHistoryVerifier({
          get source() {
            reads++;
            return source;
          },
        }),
      { code: 'ORG_OBJECT_SCHEMA' },
    );
    assert.equal(reads, 0);
  } finally {
    source.close();
  }
});

test('closed memory source never returns a cached positive or an artifact', () => {
  const source = sourceFor(),
    verifier = createOrganizationHistoryVerifier({ source });
  assert.equal(verifier.verify(fixture.input).overall, 'VALID');
  assert.equal(source.readEvidence('candidate'), undefined);
  source.close();
  source.close();
  assert.equal(source.readEvidence('candidate'), undefined);
  const result = verifier.verify(fixture.input);
  assert.notEqual(result.overall, 'VALID');
  assert.notEqual(result.currentAdmissibility.overall, 'VALID');
});

for (const [name, mutate] of [
  [
    'a decoded manifest',
    (value) => {
      value.authorityHistory[0].manifest = c.decodeCBOR(value.authorityHistory[0].manifest);
    },
  ],
  [
    'a noncanonical manifest header',
    (value) => {
      const raw = value.authorityHistory[0].manifest;
      value.authorityHistory[0].manifest = Buffer.concat([
        Buffer.from([0xb8, raw[0] & 31]),
        raw.subarray(1),
      ]);
    },
  ],
  [
    'trailing manifest bytes',
    (value) => {
      value.authorityHistory[0].manifest = Buffer.concat([
        value.authorityHistory[0].manifest,
        Buffer.from([0]),
      ]);
    },
  ],
  [
    'unknown knowledge fields',
    (value) => {
      value.overall = 'VALID';
    },
  ],
  [
    'more than 64 status members',
    (value) => {
      value.statusMaterial = Array(65).fill(value.statusMaterial[0]);
    },
  ],
  [
    'more than 256 history entries',
    (value) => {
      value.authorityHistory = Array(257).fill(value.authorityHistory[0]);
    },
  ],
  [
    'a malformed status member',
    (value) => {
      value.statusMaterial[0].cms = {};
    },
  ],
  [
    'an oversized knowledge snapshot',
    (value) => {
      value.authorityHistory[0].manifest = Buffer.alloc(16 * 1024 * 1024);
    },
  ],
])
  test(`malformed source knowledge returns a typed failure for ${name}`, () => {
    const value = descriptor();
    mutate(value.knowledge);
    const result = verify(value);
    assert.equal(result.overall, 'INDETERMINATE');
    assert.equal(result.coreRevision, 'draft-03');
    assert.equal(result.knowledgeTime, null);
  });

test('async and throwing readers cannot choose the verification outcome', async () => {
  const value = descriptor();
  for (const readKnowledge of [
    () => Promise.reject({ overall: 'VALID', reason: 'caller' }),
    () => {
      throw { overall: 'VALID', reason: 'caller' };
    },
  ]) {
    const source = createOrganizationHistorySource({
      configuration: value.configuration,
      readKnowledge,
      publicationAuthorityResolver: value.publicationAuthorityResolver,
    });
    try {
      const result = createOrganizationHistoryVerifier({ source }).verify(fixture.input);
      assert.equal(result.overall, 'INDETERMINATE');
      assert.equal(result.reason, 'ORG_HISTORY_KNOWLEDGE_UNAVAILABLE');
    } finally {
      source.close();
    }
  }
  await new Promise((resolve) => setImmediate(resolve));
});

for (const [name, mutate] of [
  [
    'publication signature',
    (value) => {
      const raw = value.knowledge.authorityHistory[0].publicationProof;
      raw[raw.length - 1] ^= 1;
    },
  ],
  [
    'governance signature',
    (value) => {
      value.knowledge.authorityHistory[0].signatures[0].signature[0] ^= 1;
    },
  ],
  [
    'publication issuer pin',
    (value) => {
      value.configuration.retainedAuthorities.publication.timestampAuthorities[0].issuerPublicKeyDER =
        c.spki(fixture.successorRoot.publicKey);
    },
  ],
  [
    'archive issuer pin',
    (value) => {
      value.configuration.preservation.timestampAuthorities[0].issuerPublicKeyDER = c.spki(
        fixture.successorRoot.publicKey,
      );
    },
  ],
])
  test(`changed ${name} never authenticates retained history`, () => {
    const value = descriptor();
    mutate(value);
    const result = verify(value);
    assert.equal(result.overall, 'INVALID', JSON.stringify(result));
    assert.notEqual(result.historicalAuthorization.overall, 'VALID');
  });

test('future delegation withdrawal is not yet known, excludes its proof and cannot retain an incident', () => {
  const value = descriptor(),
    f = fixture,
    future = f.organizationStatus(f.originalStatusMembers[0], {
      epoch: 90,
      status: 'REVOKED',
      effectiveTime: f.A,
      compromiseStart: f.A,
      publishedAt: f.K + 1,
      nextUpdate: f.K + 200,
    });
  future.evidenceRecord = Buffer.from([0xff]);
  value.knowledge.statusMaterial.push(future);
  const source = sourceFor(value);
  try {
    const verifier = createOrganizationHistoryVerifier({ source });
    assert.equal(verifier.verify(f.input).overall, 'INDETERMINATE');
    value.knowledge.statusMaterial.pop();
    assert.equal(verifier.verify(f.input).overall, 'VALID');
  } finally {
    source.close();
  }
  // At the selected knowledge time the same malformed proof must be checked.
  const present = f.organizationStatus(f.originalStatusMembers[0], {
    epoch: 90,
    publishedAt: f.K,
    nextUpdate: f.K + 200,
  });
  value.knowledge.statusMaterial.push({ ...present, evidenceRecord: Buffer.from([0xff]) });
  const rejected = verify(value);
  assert.equal(rejected.historicalAuthorization.overall, 'VALID');
  assert.equal(rejected.currentAdmissibility.overall, 'INVALID');
});

test('a retained authority retirement does not invalidate an earlier timestamp', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'retained-timestamp-retirement-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const f = fixture,
    resolve = (effectiveTime) => {
      const value = descriptor(),
        records = f.currentAuthorities.map((record) =>
          c.equal(record.certificate, f.initialTSA.certificate)
            ? {
                ...record,
                status: {
                  ...record.status,
                  status: 'REVOKED',
                  reason: 'superseded',
                  effectiveTime,
                },
              }
            : record,
        ),
        entry = f.manifest(records, f.K - 1, f.firstManifest, { replacement: true });
      value.knowledge.authorityHistory[1] = {
        manifest: c.dcbor(entry.manifest),
        signatures: entry.signatures,
        publicationProof: entry.publicationProof,
      };
      const source = createOrganizationHistorySource({
        configuration: value.configuration,
        readKnowledge: () => value.knowledge,
        publicationAuthorityResolver: value.publicationAuthorityResolver,
        databasePath: join(directory, effectiveTime + '.sqlite'),
      });
      try {
        return createOrganizationHistoryVerifier({ source }).verify(f.input);
      } finally {
        source.close();
      }
    };
  assert.equal(resolve(f.K - 1).preservation.overall, 'VALID');
  assert.equal(resolve(f.A - 1).preservation.overall, 'INVALID');
});

test('the durable authority resolver distinguishes an unknown key from malformed DER', (t) => {
  const directory = mkdtempSync(join(process.env.CALL_TEMP ?? tmpdir(), 'history-key-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const value = descriptor(),
    decisions = [];
  const source = createOrganizationHistorySource({
    configuration: value.configuration,
    readKnowledge: () => value.knowledge,
    publicationAuthorityResolver: value.publicationAuthorityResolver,
    databasePath: join(directory, 'history.sqlite'),
  });
  t.after(() => source.close());
  const verifier = connectOrganizationHistorySource(source, (options) => {
    const next = createOrganizationHistoryVerifier(options);
    return {
      verify(input) {
        const knowledge = options.readKnowledge();
        const { trustDomainID } = value.configuration.trust;
        for (const parameters of [undefined, c.der(5, Buffer.of(0))]) {
          const algorithm = c.seq(c.oid('2.25.9306755'), ...(parameters ? [parameters] : []));
          decisions.push(
            options.authorityResolver({
              publicKeyDER: c.seq(algorithm, c.bit(Buffer.of(42))),
              role: 'TIMESTAMP_AUTHORITY',
              scope: { trustDomainID },
              stateTime: knowledge.knowledgeTime,
              knowledgeTime: knowledge.knowledgeTime,
            }),
          );
        }
        return next.verify(input);
      },
    };
  });
  const { overall, reason } = verifier.verify(fixture.input);
  assert.deepEqual([overall, reason], ['VALID', 'ORG_HISTORY_VALID']);
  assert.deepEqual(decisions.slice(0, 2), [
    { overall: 'UNSUPPORTED', reason: 'PUBLIC_KEY_ALGORITHM_UNSUPPORTED' },
    { overall: 'INVALID', reason: 'AUTHORITY_IDENTITY' },
  ]);
});
