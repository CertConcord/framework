import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { making } from './no-revocation-fixtures.mjs';

// What a history keeps of statements whose proof was dated under a path constraint.
const load = (file) => import(new URL(file, import.meta.url).href);
const c = await load('core.mjs'),
  p = await load('pki.mjs'),
  { createIndependentOrganizationHistoryFixture } = await load('fixtures-history-independent.mjs'),
  { createOrganizationHistorySource, createOrganizationHistoryVerifier } =
    await load('sdk/index.mjs'),
  { connectOrganizationHistorySource } = await load('organization-history-source.mjs'),
  { createERS } = await load('archive.mjs'),
  { Journal } = await load('state.mjs');

const policyConstraints = [p.extension('2.5.29.36', c.seq(c.der(0x80, Buffer.from([0]))), false)],
  VALID = 'VALID/ORG_HISTORY_AUTHORIZED',
  REFUSED = 'UNSUPPORTED/TSA_CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
  shown = ({ overall, reason }) => `${overall}/${reason}`,
  carries = (raw) => p.parseCertificate(raw).extensions.has('2.5.29.36');

/** A fixture whose `text` timestamp authority has policyConstraints in its certificate. */
async function fixture(text) {
  const f = await making(
    ({ ca, subject }) => (!ca && subject.includes(text) ? policyConstraints : []),
    () => createIndependentOrganizationHistoryFixture(),
  );
  // A record of one timestamp, by the authority and at the time that the caller selects.
  f.dated = async (bytes, tsa, at) => {
    await f.preserve(bytes, { renewalAt: at });
    return createERS(bytes, { tsa: tsa.issue });
  };
  return f;
}
/** The current result of each step in one history, and what the history holds after the last one. */
function results(f, steps, databasePath) {
  const authorityHistory = f.history.map((entry) => ({
    ...entry,
    manifest: c.dcbor(entry.manifest),
  }));
  let knowledge;
  const source = createOrganizationHistorySource({
      configuration: f.publicSourceConfiguration,
      readKnowledge: () => ({ ...f.knowledge, authorityHistory, ...knowledge }),
      publicationAuthorityResolver: f.publicationAuthorityResolver,
      ...(databasePath ? { databasePath } : {}),
    }),
    verifier = createOrganizationHistoryVerifier({ source });
  try {
    return steps.map(({ input = f.input, ...selected }) => {
      knowledge = selected;
      return shown(verifier.verify(input).currentAdmissibility);
    });
  } finally {
    source.close();
  }
}
function held(databasePath) {
  const journal = new Journal(databasePath);
  try {
    const { value } = journal.get('organization-history-v1', 'head');
    return value;
  } finally {
    journal.close();
  }
}
/** Runs `steps` in a history in memory and in a stored one. The results are the same. */
function both(f, steps) {
  const directory = mkdtempSync(join(tmpdir(), 'path-constraints-')),
    databasePath = join(directory, 'history.sqlite');
  try {
    const shown = results(f, steps, databasePath);
    assert.deepEqual(results(f, steps), shown);
    return { shown, head: held(databasePath) };
  } finally {
    rmSync(directory, { recursive: true });
  }
}
/** What a history has admitted, without the frames, which also name the configuration. */
const content = ({ selectedKnowledge, artifacts, observations }) => ({
  selectedKnowledge,
  artifacts: artifacts.length,
  observations: [...observations].sort(),
});

test('path constraints: a good statement proved under one is not kept, and a revocation is', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('Independent renewal TSA');
  try {
    assert(carries(f.renewalTSA.certificate) && !carries(f.initialTSA.certificate));
    const preserved = async (member) => ({
        ...member,
        evidenceRecord: await f.dated(member.cms, f.renewalTSA, f.K - 1),
      }),
      [first, ...others] = f.originalStatusMembers,
      rest = others.map((member) => f.organizationStatus(member)),
      // A later epoch than the statements of the clean input have.
      good = await preserved(f.organizationStatus(first, { epoch: 9 })),
      certificate = await preserved(f.certificateStatus()),
      changed = { status: 'REVOKED', effectiveTime: f.A - 1 },
      later = { knowledgeTime: f.K + 2 },
      without = both(f, [{}, later]);
    assert.deepEqual(without.shown, [VALID, VALID]);
    for (const step of [
      { statusMaterial: [good, ...rest] },
      { certificateStatusMaterial: [certificate] },
    ]) {
      const { shown, head } = both(f, [{}, { knowledgeTime: f.K + 5, ...step }, later]);
      assert.deepEqual(shown, [VALID, REFUSED, VALID]);
      assert.deepEqual(content(head), content(without.head));
    }
    for (const [step, reason] of [
      [
        { certificateStatusMaterial: [await preserved(f.certificateStatus(changed))] },
        'INVALID/STATUS_REVOKED',
      ],
      [
        {
          statusMaterial: [
            await preserved(f.organizationStatus(first, { ...changed, epoch: 9 })),
            ...rest,
          ],
        },
        'INVALID/ORG_STATUS_REVOKED',
      ],
    ])
      assert.deepEqual(both(f, [step, {}]).shown, [reason, reason]);
  } finally {
    f.close();
  }
});

test('path constraints: a revocation is reported beside another unsupported part', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  for (const constrained of [false, true]) {
    const f = await fixture(constrained ? 'Independent publication TSA' : 'no certificate');
    try {
      assert.equal(carries(f.publicationAuthority.certificate), constrained);
      const bundle = c.decodeCBOR(f.originalBytes);
      bundle.schemaVersion = 99;
      const originalBytes = c.dcbor(bundle),
        input = { originalBytes, evidenceRecord: await f.preserve(originalBytes) },
        revoked = [f.certificateStatus({ status: 'REVOKED', effectiveTime: f.A - 1 })];
      assert.deepEqual(both(f, [{ input }]).shown, ['UNSUPPORTED/ECP_UNSUPPORTED_SCHEMA']);
      assert.deepEqual(both(f, [{ input, certificateStatusMaterial: revoked }]).shown, [
        'INVALID/STATUS_REVOKED',
      ]);
      // A record with a wrong signature hides the constraint in the other parts of the result.
      const evidenceRecord = Buffer.from(input.evidenceRecord);
      evidenceRecord[evidenceRecord.length - 1] ^= 1;
      const damaged = { originalBytes, evidenceRecord };
      assert.deepEqual(both(f, [{ input: damaged }]).shown, ['UNSUPPORTED/ECP_UNSUPPORTED_SCHEMA']);
      assert.deepEqual(both(f, [{ input: damaged, certificateStatusMaterial: revoked }]).shown, [
        'INVALID/STATUS_REVOKED',
      ]);
      // The answer to one knowledge does not depend on an earlier one that was refused.
      const good = (nextUpdate) => ({
        input,
        certificateStatusMaterial: [f.certificateStatus({ nextUpdate })],
      });
      both(f, [good(f.K + 200), good(f.K + 299)]);
      both(f, [good(f.K + 299), good(f.K + 200), { input, knowledgeTime: f.K + 2 }]);
      both(f, [{ input, certificateStatusMaterial: revoked }, { input }]);
      // Only the verification that refused a publication timestamp is run again.
      let made = 0,
        authorityHistory = f.history.map((entry) => ({
          ...entry,
          manifest: c.dcbor(entry.manifest),
        }));
      const source = createOrganizationHistorySource({
        configuration: f.publicSourceConfiguration,
        readKnowledge: () => ({ ...f.knowledge, authorityHistory }),
        publicationAuthorityResolver: f.publicationAuthorityResolver,
      });
      try {
        const verifier = connectOrganizationHistorySource(source, (options) => {
          made++;
          return createOrganizationHistoryVerifier(options);
        });
        verifier.verify(damaged);
        assert.equal(made, constrained ? 2 : 1);
        authorityHistory = [];
        verifier.verify(damaged);
        assert.equal(made, constrained ? 2 : 1);
      } finally {
        source.close();
      }
    } finally {
      f.close();
    }
  }
});

test('path constraints: an original with a constrained timestamp is not kept', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('Independent initial TSA');
  try {
    assert(carries(f.initialTSA.certificate) && !carries(f.renewalTSA.certificate));
    const clean = {
        input: { ...f.input, evidenceRecord: await f.dated(f.originalBytes, f.renewalTSA, f.P) },
      },
      without = both(f, [clean]),
      refused = both(f, [{}]),
      after = both(f, [{}, clean]);
    assert.deepEqual(without.shown, [VALID]);
    assert.equal(without.head.artifacts.length, 1);
    assert.deepEqual(refused.shown, [REFUSED]);
    assert.equal(refused.head.artifacts.length, 0);
    // Only the current status of the certificate, which has its own proof.
    assert.equal(refused.head.observations.length, 1);
    assert.deepEqual(after.shown, [REFUSED, VALID]);
    assert.deepEqual(content(after.head), content(without.head));

    // An earlier version kept all of it. Its store is still read, and gives the same results.
    const directory = mkdtempSync(join(tmpdir(), 'path-constraints-')),
      databasePath = join(directory, 'history.sqlite');
    try {
      assert.deepEqual(
        await making(
          () => [],
          () => results(f, [{}], databasePath),
        ),
        [VALID],
      );
      const { artifacts, observations } = held(databasePath);
      assert.equal(artifacts.length, 1);
      assert.deepEqual([...observations].sort(), content(without.head).observations);
      assert.deepEqual(results(f, [{}, clean, {}], databasePath), [REFUSED, VALID, REFUSED]);
    } finally {
      rmSync(directory, { recursive: true });
    }
  } finally {
    f.close();
  }
});
