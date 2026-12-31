import assert from 'node:assert/strict';
import test from 'node:test';
import { sha256, der } from './core.mjs';
import { verifyCAdES, prepareCAdESAugmentation } from './cades.mjs';
import { verifyPAdES, preparePAdESAugmentation } from './pades.mjs';
import {
  O,
  attr,
  cmsView,
  epoch,
  fixture,
  independentArchive,
  replaceUnsigned,
  rewriteCMS,
} from './cades-fixtures.mjs';
import {
  independentApproval,
  independentCMS,
  independentDSS,
  independentTimestamp,
} from './pades-fixtures.mjs';

const times = { validationTime: epoch + 40, knowledgeTime: epoch + 40 };
const options = { additionalSigned: [attr(O.signingTime, der(23, Buffer.from('270115080010Z')))] };
const request = (imprint) => ({ hashOID: O.sha256, imprint, policy: O.policy, nonce: 701n });

function document(f, level, lists, accuracy = 0) {
  const { certificates } = f.material();
  let cms = rewriteCMS(independentCMS(f, f.content, options), { certificates, crls: lists });
  let { pdf } = independentApproval(f, { cmsOptions: options });
  pdf = independentDSS(pdf, { certificates, crls: lists });
  if (level !== 'B') {
    const token = f.token(request(sha256(cmsView(cms).signature)), { accuracy });
    cms = replaceUnsigned(cms, O.signatureTimestamp, [token]);
    pdf = independentTimestamp(f, pdf, { tokenOptions: { accuracy } }).pdf;
  }
  if (level === 'LTA') {
    cms = independentArchive(f, cms, 30);
    pdf = independentTimestamp(f, pdf, {
      at: epoch + 30,
      tokenOptions: { authority: f.successor },
    }).pdf;
  }
  return { cms, pdf };
}

async function verify(f, { cms, pdf }, level, policy, at = times) {
  const parameters = { ...at, minimumLevel: level, policy };
  return [
    verifyCAdES(cms, { ...parameters, content: f.content }),
    await verifyPAdES(pdf, parameters),
  ];
}

const freshness = 'CADES_REVOCATION_FRESHNESS';
const status = (update, proof) => ({
  thisUpdate: epoch + update,
  issuedAfterProof: update > proof,
});

export async function freshnessRows() {
  const f = fixture();
  const rows = [];
  try {
    const external = f.crl({
      number: 10,
      thisUpdate: epoch + 26,
      entries: [{ revokedAt: epoch + 5 }],
    });
    for (const level of ['B', 'T', 'LTA']) {
      const proof = level === 'B' ? 40 : 20;
      const scenarios = [
        ['before signing', [[0, 1]]],
        ['between signing and proof', [[15, 1]]],
        ['at signature timestamp', [[20, 1]]],
        ['after signature timestamp', [[25, 1]]],
        [
          'older list has higher number',
          [
            [0, 2],
            [25, 1],
          ],
        ],
        [
          'older list has higher number, reversed',
          [
            [25, 1],
            [0, 2],
          ],
        ],
        [
          'newer list has higher number',
          [
            [0, 1],
            [25, 2],
          ],
        ],
        [
          'newer list has higher number, reversed',
          [
            [25, 2],
            [0, 1],
          ],
        ],
        ['external revocation', [[0, 1]]],
      ];
      if (level === 'B')
        scenarios.push(
          ['at knowledge time', [[40, 1]]],
          ['after knowledge time', [[41, 1]]],
          [
            'external CRLs, older first',
            [
              [0, 2],
              [25, 1],
            ],
            true,
          ],
          [
            'external CRLs, newer first',
            [
              [25, 1],
              [0, 2],
            ],
            true,
          ],
        );
      for (const [scenario, specs, externalOnly] of scenarios) {
        const crls = specs.map(([update, number]) => f.crl({ thisUpdate: epoch + update, number }));
        const doc = document(f, level, externalOnly ? [] : crls);
        const revoked = scenario === 'external revocation';
        const currentMaterial = f.material();
        currentMaterial.crls = revoked ? [external] : externalOnly ? crls : [];
        const newest = Math.max(...specs.map(([update]) => update));
        const future = newest > 40;
        const first = specs.reduce((a, b) => (a[1] > b[1] ? a : b))[0];
        const limits = [
          ['unset', undefined],
          ['zero', 0],
          ['large enough', Math.max(1, proof - newest + 1)],
        ];
        if (proof >= newest) limits.push(['one second less', proof - newest]);
        for (const [label, limit] of limits) {
          const policy = f.policy({ currentMaterial, maximumRevocationFreshness: limit });
          const results = await verify(f, doc, level, policy);
          const meets = limit === undefined || newest > proof - limit;
          // A PAdES timestamp revision can select the older CRL before the newer one was issued.
          const plainPDF =
            level !== 'B' && specs.some(([update]) => update <= proof)
              ? specs
                  .filter(([update]) => update <= proof)
                  .reduce((a, b) => (a[1] > b[1] ? a : b))[0]
              : first;
          const updates = [first, plainPDF].map((update) =>
            limit !== undefined && meets && update <= proof - limit ? newest : update,
          );
          const expected = updates.map((update, index) => ({
            overall: revoked ? 'INVALID' : meets && !future ? 'VALID' : 'INDETERMINATE',
            reason: revoked
              ? 'CADES_CERTIFICATE_REVOKED'
              : future
                ? 'CADES_CRL_STALE'
                : meets
                  ? undefined
                  : freshness,
            status: future
              ? undefined
              : status(
                  revoked && (level === 'B' || (level === 'T' && index === 0)) ? 26 : update,
                  proof,
                ),
          }));
          rows.push({ level, scenario, label, limit, results, expected });
        }
      }
    }
    return rows;
  } finally {
    f.close();
  }
}

if (process.env.NODE_TEST_CONTEXT) {
  test('signer CRL freshness across CAdES and PAdES levels', async (t) => {
    for (const row of await freshnessRows()) {
      await t.test(`${row.level}: ${row.scenario}, ${row.label}`, () => {
        for (const [index, result] of row.results.entries()) {
          const expected = row.expected[index];
          assert.equal(result.overall, expected.overall, JSON.stringify(result));
          if (expected.reason) assert.equal(result.reason, expected.reason);
          assert.deepEqual(
            result.signerRevocationStatus,
            expected.status,
            index ? 'PAdES' : 'CAdES',
          );
        }
      });
    }
  });

  test('signer CRL freshness validates the policy option', async () => {
    const f = fixture();
    try {
      const doc = document(f, 'B', [f.crl()]);
      for (const value of [
        -1,
        0.5,
        Infinity,
        NaN,
        Number.MAX_SAFE_INTEGER + 1,
        '0',
        null,
        true,
        [],
      ]) {
        for (const [i, result] of (
          await verify(f, doc, 'B', f.policy({ maximumRevocationFreshness: value }))
        ).entries()) {
          assert.equal(result.overall, 'INVALID');
          assert.equal(
            result.reason,
            i ? 'PADES_POLICY_REVOCATION_FRESHNESS' : 'CADES_POLICY_REVOCATION_FRESHNESS',
          );
        }
      }
      const noCRL = document(f, 'B', []);
      const policy = f.policy({
        currentMaterial: { certificates: [], crls: [] },
        maximumRevocationFreshness: 0,
      });
      for (const result of await verify(f, noCRL, 'B', policy)) {
        assert.equal(result.overall, 'INDETERMINATE');
        assert.equal(result.signerRevocationStatus, undefined);
      }
    } finally {
      f.close();
    }
  });

  test('augmentation uses signer CRL freshness in both formats', async () => {
    const f = fixture();
    try {
      const doc = document(f, 'B', [f.crl()]);
      const settings = {
        targetLevel: 'T',
        timestampRequestOptions: { hashOID: O.sha256, policy: O.policy },
        policy: f.policy({ maximumRevocationFreshness: 0 }),
      };
      const cades = prepareCAdESAugmentation(doc.cms, { ...settings, content: f.content });
      const pades = await preparePAdESAugmentation(doc.pdf, settings);
      for (const prepared of [cades, pades]) {
        const token = f.token(prepared.requestDER);
        await assert.rejects(async () => prepared.finish(token, times), { code: freshness });
        assert.ok(Buffer.isBuffer(await prepared.finish(token, { ...times, policy: f.policy() })));
      }
    } finally {
      f.close();
    }
  });

  test('an archive timestamp preserves the earlier signer proof time', async () => {
    const f = fixture();
    try {
      const late = { validationTime: epoch + 40, knowledgeTime: epoch + 75 };
      for (const update of [21, 22, 23]) {
        const doc = document(f, 'LTA', [f.crl({ thisUpdate: epoch + update })], 2);
        const policy = f.policy({ maximumRevocationFreshness: 0, currentMaterial: { crls: [] } });
        for (const result of await verify(f, doc, 'LTA', policy, late)) {
          assert.equal(result.overall, update > 22 ? 'VALID' : 'INDETERMINATE');
          assert.deepEqual(result.signerRevocationStatus, status(update, 22));
        }
      }
    } finally {
      f.close();
    }
  });

  test('without a timestamp freshness uses knowledge time during historical validation', async () => {
    const f = fixture();
    try {
      const doc = document(f, 'B', [f.crl({ thisUpdate: epoch + 25 })]);
      const historical = { ...times, validationTime: epoch + 15 };
      for (const limit of [0, Number.MAX_SAFE_INTEGER]) {
        const policy = f.policy({
          maximumRevocationFreshness: limit,
          currentMaterial: { crls: [] },
        });
        for (const result of await verify(f, doc, 'B', policy, historical)) {
          assert.equal(result.overall, limit ? 'VALID' : 'INDETERMINATE');
          if (!limit) assert.equal(result.reason, freshness);
          assert.deepEqual(result.signerRevocationStatus, status(25, 40));
        }
      }
    } finally {
      f.close();
    }
  });

  test('a CRL whose issuer is not accepted is not replaced by a fresher one', async () => {
    const f = fixture();
    try {
      const doc = document(f, 'B', [
        f.crl({ number: 2, thisUpdate: epoch }),
        f.crl({ thisUpdate: epoch + 25 }),
      ]);
      const { authorityResolver } = f.policy();
      const policy = f.policy({
        maximumRevocationFreshness: 20,
        currentMaterial: { crls: [] },
        authorityResolver: (query) =>
          query.role === 'STATUS_AUTHORITY' && query.stateTime < epoch + 25
            ? { overall: 'INDETERMINATE', reason: 'AUTHORITY_UNKNOWN' }
            : authorityResolver(query),
      });
      for (const result of await verify(f, doc, 'B', policy)) {
        assert.equal(result.overall, 'INDETERMINATE', JSON.stringify(result));
        assert.deepEqual(result.signerRevocationStatus, status(0, 40));
      }
    } finally {
      f.close();
    }
  });

  test('an archive timestamp is the signer proof when there is no other', async () => {
    const f = fixture();
    try {
      for (const [update, overall] of [
        [20, 'INDETERMINATE'],
        [21, 'VALID'],
      ]) {
        const doc = document(f, 'B', [f.crl({ thisUpdate: epoch + update })]);
        doc.cms = independentArchive(f, doc.cms, 30);
        doc.pdf = independentTimestamp(f, doc.pdf, {
          at: epoch + 30,
          tokenOptions: { authority: f.successor },
        }).pdf;
        const policy = f.policy({ maximumRevocationFreshness: 10, currentMaterial: { crls: [] } });
        for (const result of await verify(f, doc, 'B', policy)) {
          assert.equal(result.overall, overall, JSON.stringify(result));
          if (overall !== 'VALID') assert.equal(result.reason, freshness);
          assert.deepEqual(result.signerRevocationStatus, status(update, 30));
        }
      }
    } finally {
      f.close();
    }
  });

  test('later archive coverage can supply a fresher CRL when the first one lacks a status', async () => {
    const f = fixture();
    try {
      const fresh = f.crl({ thisUpdate: epoch + 25, nextUpdate: epoch + 35, number: 2 }),
        old = f.crl(),
        certificates = f.material().certificates;
      const original = document(f, 'T', []);
      const first = {
        cms: independentArchive(f, original.cms, 24),
        pdf: independentTimestamp(f, original.pdf, { at: epoch + 24 }).pdf,
      };
      const renewed = {
        cms: independentArchive(f, rewriteCMS(first.cms, { crls: [old, fresh] }), 30),
        pdf: independentTimestamp(
          f,
          independentDSS(first.pdf, { certificates, crls: [old, fresh] }),
          {
            at: epoch + 30,
          },
        ).pdf,
      };
      const policy = f.policy({ maximumRevocationFreshness: 0, currentMaterial: { crls: [] } });
      for (const result of await verify(f, renewed, 'T', policy)) {
        assert.equal(result.overall, 'VALID', JSON.stringify(result));
        assert.deepEqual(result.signerRevocationStatus, status(25, 20));
      }
    } finally {
      f.close();
    }
  });

  test('later archive coverage can supply a fresher CRL past its nextUpdate', async () => {
    const f = fixture();
    try {
      const old = f.crl();
      const fresh = f.crl({ thisUpdate: epoch + 25, nextUpdate: epoch + 35, number: 2 });
      const original = document(f, 'T', [old]);
      const first = {
        cms: independentArchive(f, original.cms, 24),
        pdf: independentTimestamp(f, original.pdf, { at: epoch + 24 }).pdf,
      };
      const dss = independentDSS(first.pdf, {
        certificates: f.material().certificates,
        crls: [old, fresh],
      });
      const renewed = {
        cms: independentArchive(f, rewriteCMS(first.cms, { crls: [old, fresh] }), 30),
        pdf: independentTimestamp(f, dss, { at: epoch + 30 }).pdf,
      };
      const policy = f.policy({ maximumRevocationFreshness: 0, currentMaterial: { crls: [] } });
      for (const result of await verify(f, first, 'LTA', policy)) {
        assert.equal(result.reason, freshness);
        assert.deepEqual(result.signerRevocationStatus, status(0, 20));
      }
      for (const result of await verify(f, renewed, 'LTA', policy)) {
        assert.equal(result.overall, 'VALID', JSON.stringify(result));
        assert.deepEqual(result.signerRevocationStatus, status(25, 20));
      }
    } finally {
      f.close();
    }
  });

  const forged = (raw) => {
    const copy = Buffer.from(raw);
    copy[copy.length - 1] ^= 1;
    return copy;
  };

  test('a CRL with a broken signature makes no signer status fresh', async () => {
    const f = fixture();
    try {
      const old = f.crl({ number: 2 }),
        fresh = f.crl({ thisUpdate: epoch + 25 });
      const policy = f.policy({ maximumRevocationFreshness: 0, currentMaterial: { crls: [] } });
      for (const level of ['T', 'LTA']) {
        for (const result of await verify(f, document(f, level, [old, fresh]), level, policy))
          assert.equal(result.overall, 'VALID', JSON.stringify(result));
        for (const result of await verify(
          f,
          document(f, level, [old, forged(fresh)]),
          level,
          policy,
        )) {
          assert.equal(result.overall, 'INVALID', JSON.stringify(result));
          assert.deepEqual(result.signerRevocationStatus, status(0, 20));
          assert.ok(result.failures.some(({ reason }) => reason === freshness));
        }
      }
    } finally {
      f.close();
    }
  });

  test('material after the last archive timestamp can supply a fresher CRL', async () => {
    const f = fixture();
    try {
      const old = f.crl(),
        list = (update) => f.crl({ thisUpdate: epoch + update, number: 2 }),
        archived = document(f, 'LTA', [old]);
      const extended = (crl) => ({
        cms: rewriteCMS(archived.cms, { crls: [old, crl] }),
        pdf: independentDSS(archived.pdf, {
          certificates: f.material().certificates,
          crls: [old, crl],
        }),
      });
      for (const [label, crl, limit, overall, update] of [
        ['fresh', list(25), 0, 'VALID', 25],
        ['fresh and not needed', list(25), undefined, 'VALID', 0],
        ['newer and still too old', list(10), 0, 'INDETERMINATE', 0],
        ['broken signature', forged(list(25)), 0, 'INVALID', 0],
      ]) {
        const policy = f.policy({
          maximumRevocationFreshness: limit,
          currentMaterial: { crls: [] },
        });
        for (const result of await verify(f, extended(crl), 'LT', policy)) {
          assert.equal(result.overall, overall, label + JSON.stringify(result));
          assert.deepEqual(result.signerRevocationStatus, status(update, 20), label);
        }
      }
    } finally {
      f.close();
    }
  });

  test('a fresher CRL that the document does not hold does not support LT', async () => {
    const f = fixture();
    try {
      for (const [old, fresh] of [
        [1, 2],
        [2, 1],
      ]) {
        const policy = f.policy({
          maximumRevocationFreshness: 0,
          currentMaterial: {
            certificates: [],
            crls: [f.crl({ thisUpdate: epoch + 25, number: fresh })],
          },
        });
        for (const level of ['T', 'LTA']) {
          const doc = document(f, level, [f.crl({ number: old })]);
          for (const result of await verify(f, doc, 'T', policy)) {
            assert.equal(result.overall, 'VALID', JSON.stringify(result));
            assert.equal(result.verifiedLevel, 'T');
            assert.deepEqual(result.signerRevocationStatus, status(25, 20));
          }
          for (const result of await verify(f, doc, 'LT', policy))
            assert.equal(result.overall, 'INDETERMINATE', JSON.stringify(result));
        }
      }
    } finally {
      f.close();
    }
  });

  test('a CRL whose authority is not confirmed at its issue makes no status fresh', async () => {
    // The archive timestamp has a root of its own, so that its status does not depend on this CRL.
    const f = fixture({ archiveRootValidity: {} });
    try {
      const resolver = f.authorities(),
        policy = (update) =>
          f.policy({
            maximumRevocationFreshness: 0,
            currentMaterial: { crls: [] },
            authorityResolver: (query) =>
              query.role === 'STATUS_AUTHORITY' && query.stateTime === epoch + update
                ? { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_MISSING' }
                : resolver(query),
          });
      const old = f.crl({ number: 2 }),
        together = document(f, 'T', [old, f.crl({ thisUpdate: epoch + 25 })]),
        archived = document(f, 'LTA', f.material(old).crls),
        material = f.material(f.crl({ thisUpdate: epoch + 25, number: 3 }));
      material.crls.push(old);
      const later = {
        cms: rewriteCMS(archived.cms, material),
        pdf: independentDSS(archived.pdf, material),
      };
      for (const [doc, unconfirmed, expected] of [
        [together, -1, 'VALID'],
        [together, 25, 'INDETERMINATE'],
        [together, 0, 'INDETERMINATE'],
        [later, -1, 'VALID'],
        [later, 25, 'INDETERMINATE'],
      ])
        for (const result of await verify(f, doc, 'T', policy(unconfirmed))) {
          assert.equal(result.overall, expected, JSON.stringify(result));
          assert.deepEqual(
            result.signerRevocationStatus,
            status(expected === 'VALID' ? 25 : 0, 20),
          );
        }
    } finally {
      f.close();
    }
  });

  test('an unauthenticated timestamp does not date signer freshness', async () => {
    const f = fixture();
    try {
      const doc = document(f, 'T', [f.crl({ thisUpdate: epoch + 25 })]);
      const resolver = f.authorities();
      const policy = f.policy({
        maximumRevocationFreshness: 0,
        currentMaterial: { crls: [] },
        authorityResolver: (query) =>
          query.role === 'TIMESTAMP_AUTHORITY'
            ? { overall: 'UNSUPPORTED', reason: 'AUTHORITY_UNSUPPORTED' }
            : resolver(query),
      });
      for (const result of await verify(f, doc, 'T', policy)) {
        assert.equal(result.overall, 'UNSUPPORTED');
        assert.equal(result.reason, 'AUTHORITY_UNSUPPORTED');
        assert.deepEqual(result.signerRevocationStatus, status(25, 40));
        assert.ok(result.failures.some(({ reason }) => reason === freshness));
      }
    } finally {
      f.close();
    }
  });
}
