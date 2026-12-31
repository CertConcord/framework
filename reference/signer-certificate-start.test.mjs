import assert from 'node:assert/strict';
import test from 'node:test';
import { sha256, der } from './core.mjs';
import { verifyCAdES } from './cades.mjs';
import { verifyPAdES } from './pades.mjs';
import { O, attr, cmsView, epoch, fixture, rewriteCMS } from './cades-fixtures.mjs';
import {
  independentApproval,
  independentCMS,
  independentDSS,
  independentTimestamp,
} from './pades-fixtures.mjs';

const signed = { additionalSigned: [attr(O.signingTime, der(23, Buffer.from('270115080010Z')))] };
const START = 'INDETERMINATE/CADES_CERTIFICATE_START_UNPROVEN',
  EARLY = 'INVALID/CADES_CERTIFICATE_TIME',
  REVOKED = 'INVALID/CADES_CERTIFICATE_REVOKED',
  VALID = 'VALID';

/** The results of CAdES and PAdES for signature timestamps given as [genTime, accuracy]. */
async function outcomes(notBefore, stamps, { entries = [], level = 'T', unknownAt } = {}) {
  const f = fixture({ signerNotBefore: epoch + notBefore }),
    authorities = f.authorities();
  try {
    const certificates = [f.signer.der, f.tsa.der, f.successor.der, f.root.der],
      crls = [f.crl({ entries })];
    let cms = rewriteCMS(independentCMS(f, f.content, signed), { certificates, crls }),
      { pdf } = independentApproval(f, { cmsOptions: signed });
    pdf = independentDSS(pdf, { certificates, crls });
    const request = {
      hashOID: O.sha256,
      imprint: sha256(cmsView(cms).signature),
      policy: O.policy,
      nonce: 701n,
    };
    const tokens = stamps.map(([time, accuracy, nonce]) =>
      f.token(request, { genTime: epoch + time, accuracy, nonce }),
    );
    cms = rewriteCMS(cms, { unsigned: tokens.map((token) => attr(O.signatureTimestamp, token)) });
    for (const [time, accuracy] of [...stamps].sort(([a], [b]) => a - b))
      pdf = independentTimestamp(f, pdf, { at: epoch + time, tokenOptions: { accuracy } }).pdf;
    const parameters = {
      validationTime: epoch + 60,
      knowledgeTime: epoch + 60,
      minimumLevel: level,
      policy: f.policy({
        authorityResolver: (query) =>
          query.role === 'TIMESTAMP_AUTHORITY' && query.stateTime === epoch + unknownAt
            ? { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_MISSING' }
            : authorities(query),
      }),
    };
    return [
      verifyCAdES(cms, { ...parameters, content: f.content }),
      await verifyPAdES(pdf, parameters),
    ].map((result) => {
      assert.equal(Object.hasOwn(result, 'verifiedLevel'), result.overall === 'VALID');
      return result.overall === 'VALID' ? VALID : `${result.overall}/${result.reason}`;
    });
  } finally {
    f.close();
  }
}

for (const [label, notBefore, stamps, expected, options] of [
  ['a timestamp at the start', 20, [[20, 0]], VALID],
  ['a timestamp a second before the start', 21, [[20, 0]], EARLY],
  ['only the lower bound before the start', 20, [[20, 5]], VALID],
  ['the time before the start and the upper bound after it', 21, [[20, 5]], START],
  ['the upper bound at the start', 25, [[20, 5]], START],
  ['the upper bound a second before the start', 26, [[20, 5]], EARLY],
  [
    'a revocation proven beside it',
    21,
    [[20, 5]],
    REVOKED,
    { entries: [{ revokedAt: epoch + 22 }] },
  ],
  [
    'two timestamps, the first one outside',
    21,
    [
      [20, 5],
      [30, 0],
    ],
    START,
  ],
  [
    'two timestamps, the outside one second',
    21,
    [
      [22, 0, null],
      [20, 5],
    ],
    // The bounds of the second document timestamp do not follow those of the first.
    [START, 'INVALID/PADES_TIMESTAMP_TIME_ORDER'],
  ],
  ...[
    [25, EARLY],
    [21, EARLY],
    [20, 'INDETERMINATE/AUTHORITY_STATUS_MISSING'],
  ].map(([start, expected]) => [
    `a certificate from second ${start} and two timestamps, the first one of a TSA without status`,
    start,
    [
      [20, 0],
      [30, 0],
    ],
    expected,
    { unknownAt: 20 },
  ]),
  [
    'two timestamps after the start',
    20,
    [
      [20, 5],
      [30, 0],
    ],
    VALID,
  ],
])
  test(label, async () => {
    const both = Array.isArray(expected) ? expected : [expected, expected];
    assert.deepEqual(await outcomes(notBefore, stamps, options), both);
  });
