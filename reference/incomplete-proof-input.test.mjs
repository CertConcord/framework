import assert from 'node:assert/strict';
import test from 'node:test';
import { der, sha256 } from './core.mjs';
import { verifyCAdES } from './cades.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import { verifyPAdES } from './pades.mjs';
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

const options = { additionalSigned: [attr(O.signingTime, der(23, Buffer.from('270115080010Z')))] };
const times = { validationTime: epoch + 60, knowledgeTime: epoch + 60 };
const request = (imprint) => ({ hashOID: O.sha256, imprint, policy: O.policy, nonce: 701n });
const reasons = ({ failures }) => failures.map(({ reason }) => reason);

// Timestamps at these seconds with these accuracies. The first covers the signature, the others are
// archive timestamps in CAdES and document timestamps in PAdES.
async function layered(f, [[time, accuracy], ...archives]) {
  const { certificates, crls } = f.material();
  let cms = rewriteCMS(independentCMS(f, f.content, options), { certificates, crls }),
    pdf = independentDSS(independentApproval(f, { cmsOptions: options }).pdf, {
      certificates,
      crls,
    });
  const token = f.token(request(sha256(cmsView(cms).signature)), {
    genTime: epoch + time,
    accuracy,
  });
  cms = replaceUnsigned(cms, O.signatureTimestamp, [token]);
  pdf = independentTimestamp(f, pdf, { at: epoch + time, tokenOptions: { accuracy } }).pdf;
  for (const [later, bound] of archives) {
    cms = independentArchive(f, cms, later, { accuracy: bound });
    pdf = independentTimestamp(f, pdf, {
      at: epoch + later,
      tokenOptions: { accuracy: bound, authority: f.successor },
    }).pdf;
  }
  const parameters = { ...times, minimumLevel: 'B', policy: f.policy() };
  return [
    verifyCAdES(cms, { ...parameters, content: f.content }),
    await verifyPAdES(pdf, parameters),
  ];
}

test('a timestamp without accuracy is no proof of a wrong order', async () => {
  const f = fixture();
  try {
    for (const [stamps, overall, order] of [
      [
        [
          [20, 0],
          [30, 0],
          [40, 0],
        ],
        'VALID',
      ],
      [
        [
          [20, null],
          [30, 0],
        ],
        'INDETERMINATE',
      ],
      [
        [
          [20, 0],
          [30, null],
        ],
        'INDETERMINATE',
      ],
      [
        [
          [20, 0],
          [30, null],
          [40, 0],
        ],
        'INDETERMINATE',
      ],
      [
        [
          [20, 0],
          [30, 0],
          [40, null],
        ],
        'INDETERMINATE',
      ],
      [
        [
          [20, 6],
          [30, 5],
        ],
        'INVALID',
        'CADES_TIMESTAMP_TIME_ORDER',
      ],
      [
        [
          [20, 0],
          [30, 6],
          [40, 5],
        ],
        'INVALID',
        'CADES_ARCHIVE_TIME_ORDER',
      ],
      // The timestamp without accuracy does not hide the order of the ones around it.
      [
        [
          [20, 0],
          [30, 4],
          [35, null],
          [40, 5],
        ],
        'INDETERMINATE',
      ],
      [
        [
          [20, 0],
          [30, 6],
          [35, null],
          [40, 5],
        ],
        'INVALID',
        'CADES_ARCHIVE_TIME_ORDER',
      ],
      [
        [
          [20, 16],
          [30, null],
          [40, 5],
        ],
        'INVALID',
        'CADES_TIMESTAMP_TIME_ORDER',
      ],
    ]) {
      const results = await layered(f, stamps);
      for (const [index, result] of results.entries()) {
        const label = JSON.stringify([stamps, index, reasons(result)]);
        assert.equal(result.overall, overall, label);
        assert.equal(
          reasons(result).includes('CADES_TIMESTAMP_ACCURACY_MISSING'),
          stamps.some(([, accuracy]) => accuracy === null),
          label,
        );
        assert.ok(!reasons(result).includes('PADES_TIMESTAMP_NOT_YET_KNOWN'), label);
        const found = reasons(result).filter((reason) => reason.endsWith('_TIME_ORDER'));
        assert.deepEqual(found, order ? [index ? 'PADES_TIMESTAMP_TIME_ORDER' : order] : [], label);
      }
    }
  } finally {
    f.close();
  }
});

test('detached content that is not given is no difference from the original CMS', () => {
  const f = fixture();
  try {
    const cms = independentCMS(f, f.content, options),
      other = independentCMS(f, Buffer.from('Another content'), options),
      parameters = { ...times, policy: f.policy() };
    const decide = (originalCMS, content) => {
      const { overall, reason } = verifyCAdES(cms, { ...parameters, content, originalCMS });
      return overall + '/' + reason;
    };
    assert.equal(decide(undefined, f.content), 'VALID/CADES_VALID');
    assert.equal(decide(cms, f.content), 'VALID/CADES_VALID');
    for (const original of [undefined, cms])
      assert.equal(decide(original), 'INDETERMINATE/CADES_DETACHED_CONTENT_MISSING');
    // Only compared content is a match.
    for (const content of [undefined, f.content])
      assert.equal(
        verifyCAdES(cms, { ...parameters, content, originalCMS: cms }).originalCMSLinkage,
        content && 'MATCHED',
      );
    for (const content of [undefined, f.content]) {
      const { overall, failures } = verifyCAdES(cms, {
        ...parameters,
        content,
        originalCMS: other,
      });
      assert.equal(overall, 'INVALID');
      assert.ok(failures.some(({ reason }) => reason === 'CADES_ORIGINAL_SIGNATURE_MISMATCH'));
    }
  } finally {
    f.close();
  }
});

test('a policy without a scope is incomplete and one with a wrong scope is refused', async () => {
  const f = fixture();
  try {
    const cms = independentCMS(f, f.content, options),
      { pdf } = independentApproval(f, { cmsOptions: options });
    const { certificates, crls } = f.material();
    for (const [scope, cades, pades, more] of [
      [undefined, 'INDETERMINATE/CADES_AUTHORITY_SCOPE_REQUIRED'],
      [null, 'INDETERMINATE/CADES_AUTHORITY_SCOPE_REQUIRED'],
      [{}, 'INVALID/CADES_POLICY_SCOPE', 'INVALID/PADES_POLICY_SCOPE'],
      ['scope', 'INVALID/CADES_POLICY_SCOPE', 'INVALID/PADES_POLICY_SCOPE'],
      [{}, 'INVALID/CADES_POLICY_SCOPE', 'INVALID/PADES_POLICY_SCOPE', { trustedRoots: [] }],
      [
        undefined,
        'INDETERMINATE/CADES_TRUST_ROOTS_MISSING',
        'INDETERMINATE/PADES_TRUST_ROOTS_MISSING',
        { trustedRoots: [] },
      ],
    ]) {
      const policy = f.policy({ scope, ...more }),
        parameters = { ...times, policy },
        results = [
          verifyCAdES(cms, { ...parameters, content: f.content }),
          await verifyPAdES(pdf, parameters),
        ].map(({ overall, reason }) => overall + '/' + reason);
      assert.deepEqual(results, [cades, pades ?? cades], String(scope));
      if (scope == null && !more)
        assert.equal(
          validateCAdESMaterial({
            certificate: f.signer.der,
            certificates,
            crls,
            purpose: 'SIGNER',
            stateTime: times.validationTime,
            knowledgeTime: times.knowledgeTime,
            policy,
          }).reason,
          'CADES_AUTHORITY_SCOPE_REQUIRED',
        );
    }
    // Without a scope nobody is asked about an authority, and no CRL is read.
    const asked = [],
      status = f.crl({ entries: [{ revokedAt: epoch + 1 }] });
    for (const lists of [[], [status], [Buffer.from('no CRL')]]) {
      const { overall, reason, usedCRLs } = validateCAdESMaterial({
        certificate: f.signer.der,
        certificates,
        crls: lists,
        purpose: 'SIGNER',
        stateTime: times.validationTime,
        knowledgeTime: times.knowledgeTime,
        policy: f.policy({ scope: undefined, authorityResolver: (query) => asked.push(query) }),
      });
      assert.deepEqual(
        { overall, reason, usedCRLs },
        { overall: 'INDETERMINATE', reason: 'CADES_AUTHORITY_SCOPE_REQUIRED', usedCRLs: [] },
      );
    }
    assert.deepEqual(asked, []);
    // The end of a key's protection needs no authority.
    const keyDeadlines = { ...f.policy().keyDeadlines };
    for (const id of Object.keys(keyDeadlines)) keyDeadlines[id] = epoch + 1;
    for (const scope of [f.policy().scope, undefined]) {
      const parameters = { ...times, policy: f.policy({ scope, keyDeadlines }) };
      for (const { overall, failures } of [
        verifyCAdES(cms, { ...parameters, content: f.content }),
        await verifyPAdES(pdf, parameters),
      ]) {
        assert.equal(overall, 'INVALID');
        assert.ok(failures.some(({ reason }) => reason === 'CADES_KEY_PROTECTION_EXPIRED'));
      }
    }
  } finally {
    f.close();
  }
});
