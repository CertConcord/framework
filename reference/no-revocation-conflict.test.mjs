import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { createMTCTBS, issueMTC, logEntryFromTBS, requireMTCTBS } from './mtc.mjs';
import { rawMTCTBS } from './mtc-raw-fixtures.mjs';
import { landmarkRelativeCertificate } from './transparency.mjs';
import { verifyX5C } from './openid.mjs';
import { faultHold, noRevocationFault, reportingFaults } from './no-revocation.mjs';
import {
  connectOrganizationHistorySource,
  createOrganizationHistorySource,
} from './organization-history-source.mjs';
import {
  VerificationError,
  VerificationEvaluation,
  verificationOutcome,
  verificationResult,
} from './verification-result.mjs';
import { loadOrganizationHistoryVectorCorpus } from './verify-organization-vectors.mjs';

// RFC 9608 section 3: noRevAvail does not go together with cA TRUE, CRL distribution points,
// Freshest CRL or an OCSP location, and such a certificate is invalid.
const corpus = JSON.parse(
    readFileSync(new URL('./vectors/no-revocation-conflict.json', import.meta.url)),
  ),
  raw = (text) => Buffer.from(text, 'base64'),
  head = c.parseDER(raw(corpus.fieldsBase64)).children.map((node) => node.raw),
  issuerKey = createPublicKey({ key: raw(corpus.issuerKeyBase64), format: 'der', type: 'spki' }),
  outcome = (check) => {
    try {
      check();
      return 'VALID';
    } catch (error) {
      const { overall, reason } = verificationOutcome(error);
      return `${overall}/${reason}`;
    }
  },
  certificates = new Map(
    corpus.cases.map((entry) => {
      const tbs = c.seq(...head, raw(entry.extensionsBase64)),
        certificate = p.certificateFromTBS(tbs, 'ml-dsa-87', raw(entry.signatureBase64));
      return [entry.name, certificate];
    }),
  ),
  extensionsOf = (name) => p.parseCertificate(certificates.get(name)).extensions,
  CONFLICT = 'no revocation available, CRL distribution points';

test('certificates with noRevAvail give the results of the vectors', () => {
  assert.equal(corpus.cases.length, corpus.count);
  assert.equal(certificates.size, corpus.count);
  const results = new Set();
  for (const { name, certificateSha256, allowCA, result } of corpus.cases) {
    const certificate = certificates.get(name);
    assert.equal(createHash('sha256').update(certificate).digest('hex'), certificateSha256, name);
    const validate = (options) =>
      outcome(() =>
        p.validateCertificate(certificate, issuerKey, {
          at: corpus.at,
          profileID: corpus.profileID,
          ...(allowCA ? { allowCA } : {}),
          ...options,
        }),
      );
    assert.equal(validate(), result, name);
    results.add(result);
    // The signature is correct in every case, and a wrong one is reported before the conflict.
    assert.equal(
      outcome(() => p.validateCertificate(certificate, c.generate('ml-dsa-87').publicKey)),
      'INVALID/CERTIFICATE_SIGNATURE',
      name,
    );
    if (result === 'INVALID/TARGET_NO_REVOCATION_CONFLICT')
      assert.equal(validate({ at: corpus.at + 10 ** 6 }), 'INVALID/CERTIFICATE_TIME', name);
  }
  assert.deepEqual([...results].sort(), [
    'INVALID/CERTIFICATE_EXTENSION',
    'INVALID/TARGET_NO_REVOCATION_CONFLICT',
    'INVALID/UNKNOWN_CRITICAL_EXTENSION',
    'VALID',
  ]);
});

test('the reason has the prefix, the dimension and the malformed code of its caller', () => {
  const conflict = extensionsOf(CONFLICT),
    malformed = extensionsOf('value is a BOOLEAN');
  for (const [role, dimension] of [
    ['TSA', 'time'],
    ['X5C', 'issuerTrust'],
  ]) {
    const fault = noRevocationFault(conflict, role);
    assert(fault instanceof VerificationError);
    assert.deepEqual(
      [fault.code, fault.overall, fault.dimension],
      [role + '_NO_REVOCATION_CONFLICT', 'INVALID', dimension],
    );
  }
  assert.equal(noRevocationFault(malformed, 'X5C').code, 'CERTIFICATE_EXTENSION');
  assert.equal(noRevocationFault(malformed, 'MTC', 'EXAMPLE').code, 'EXAMPLE');
  assert.equal(noRevocationFault(extensionsOf('no revocation available'), 'X5C'), undefined);
});

test('a value with another tag or length is malformed', () => {
  const extension = (hex) => ({ critical: false, value: Buffer.from(hex, 'hex') }),
    code = (extensions) =>
      noRevocationFault(
        new Map(Object.entries(extensions).map(([id, hex]) => [id, extension(hex)])),
        'X5C',
      )?.code,
    noRevAvail = '2.5.29.56',
    basicConstraints = '2.5.29.19',
    access = '1.3.6.1.5.5.7.1.1',
    ocsp = '300c06082b060105050730018200';
  assert.equal(code({ [noRevAvail]: '0501' }), 'CERTIFICATE_EXTENSION');
  for (const [id, content] of [
    [basicConstraints, '030101ff'],
    [access, '0e' + ocsp],
  ]) {
    assert.equal(
      code({ [noRevAvail]: '0500', [id]: '30' + content }),
      'X5C_NO_REVOCATION_CONFLICT',
    );
    // A SET in the place of the SEQUENCE.
    assert.equal(code({ [noRevAvail]: '0500', [id]: '31' + content }), 'CERTIFICATE_EXTENSION');
    assert.equal(code({ [id]: '31' + content }), undefined);
  }
});

test('a noted conflict is reported after an INVALID result and before a weaker one', () => {
  const conflict = extensionsOf(CONFLICT),
    reason = 'INVALID/X5C_NO_REVOCATION_CONFLICT',
    run = (end, evaluation) =>
      outcome(() =>
        reportingFaults(
          undefined,
          (hold) => {
            hold(conflict, 'X5C');
            hold(conflict, 'TSA');
            return end();
          },
          evaluation,
        ),
      ),
    raises = (code, overall) => () => {
      throw new VerificationError(code, overall, 'status');
    };
  assert.equal(run(raises('EXAMPLE_REVOKED', 'INVALID')), 'INVALID/EXAMPLE_REVOKED');
  assert.equal(run(raises('EXAMPLE', 'UNSUPPORTED')), reason);
  assert.equal(run(raises('EXAMPLE', 'INDETERMINATE')), reason);
  assert.equal(
    run(() => 'accepted'),
    reason,
  );
  // An error without a result class is a refusal too.
  assert.equal(
    run(() => c.requireThat(false, 'EXAMPLE_REFUSED')),
    'INVALID/EXAMPLE_REFUSED',
  );
  // The evaluation of the caller has every conflict, whatever is raised.
  for (const end of [raises('EXAMPLE_REVOKED', 'INVALID'), () => 'accepted']) {
    const evaluation = new VerificationEvaluation();
    run(end, evaluation);
    const { issuerTrust, time } = evaluation.result();
    assert.equal(issuerTrust.reason, 'X5C_NO_REVOCATION_CONFLICT');
    assert.equal(time.reason, 'TSA_NO_REVOCATION_CONFLICT');
  }
  // Without a conflict the result and the error are those of the verification.
  assert.equal(
    reportingFaults(undefined, () => 'accepted'),
    'accepted',
  );
  assert.equal(
    outcome(() => reportingFaults(undefined, raises('EXAMPLE', 'INDETERMINATE'))),
    'INDETERMINATE/EXAMPLE',
  );
});

test('a dimension reports another INVALID reason before the conflict', () => {
  const conflict = 'X5C_NO_REVOCATION_CONFLICT',
    kept = (...reasons) => {
      const evaluation = new VerificationEvaluation();
      for (const reason of reasons) evaluation.observe('issuerTrust', 'INVALID', reason);
      return evaluation.result().issuerTrust.reason;
    };
  assert.equal(kept(conflict, 'EXAMPLE_REFUSED'), 'EXAMPLE_REFUSED');
  assert.equal(kept('EXAMPLE_REFUSED', conflict), 'EXAMPLE_REFUSED');
  // The first of two reasons of the same kind stays.
  assert.equal(kept('EXAMPLE_REFUSED', 'EXAMPLE_EXPIRED'), 'EXAMPLE_REFUSED');
  assert.equal(kept(conflict, 'TARGET_NO_REVOCATION_CONFLICT'), conflict);
});

test('only a caller that reports the conflicts can take them over', () => {
  const conflict = extensionsOf(CONFLICT),
    verify = (hold) => {
      hold(conflict, 'X5C');
      return 'accepted';
    },
    { hold, faults } = faultHold();
  assert.equal(reportingFaults(hold, verify), 'accepted');
  assert.deepEqual(
    faults.map(({ code }) => code),
    ['X5C_NO_REVOCATION_CONFLICT'],
  );
  for (const other of [() => {}, true, null, { hold: true }, (...input) => hold(...input)])
    assert.throws(() => reportingFaults(other, verify), TypeError);
  // An entry that a relying party calls does not take a function of its own either.
  assert.throws(
    () => p.validateCertificate(certificates.get(CONFLICT), issuerKey, { at: corpus.at }, () => {}),
    TypeError,
  );
  assert.throws(() => verifyX5C({}, [], {}, () => {}), TypeError);
  // An option of that name has no effect.
  assert.equal(
    outcome(() =>
      p.validateCertificate(certificates.get(CONFLICT), issuerKey, {
        at: corpus.at,
        profileID: corpus.profileID,
        hold,
        reportFaults: true,
      }),
    ),
    'INVALID/TARGET_NO_REVOCATION_CONFLICT',
  );
});

test('no Merkle Tree Certificate with the conflict is made', () => {
  const caID = '32473.1',
    log = { caID, logNumber: 1, index: 0 },
    profileID = corpus.profileID,
    ca = { id: caID, ...c.generate('ml-dsa-87') },
    { publicKey } = c.generate('ml-dsa-65'),
    noRevAvail = p.extension('2.5.29.56', Buffer.from('0500', 'hex')),
    points = p.extension(
      '2.5.29.31',
      c.seq(c.seq(c.der(0xa0, c.der(0xa0, c.der(0x86, Buffer.from('http://crl.example/a')))))),
    ),
    refused = { code: 'MTC_NO_REVOCATION_CONFLICT', overall: 'INVALID' };
  for (const [extraExtensions, conflict] of [
    [[noRevAvail], false],
    [[points], false],
    [[noRevAvail, points], true],
  ]) {
    const options = { publicKey, subject: p.name('Signer'), profileID, extraExtensions },
      tbs = rawMTCTBS(options, log),
      entries = [logEntryFromTBS(tbs)],
      range = { entries, index: 0, start: 0, end: 1, caID, profileID };
    for (const make of [
      () => createMTCTBS(options, log),
      () => requireMTCTBS(tbs, { caID, profileID }),
      () => issueMTC(tbs, { ...range, logNumber: 1, cosigners: [ca] }),
      () => landmarkRelativeCertificate(tbs, range),
    ])
      if (conflict) assert.throws(make, refused);
      else assert.doesNotThrow(make);
  }
  // A value other than NULL has the code of a certificate outside the profile.
  const malformed = [p.extension('2.5.29.56', Buffer.from('0101ff', 'hex'))];
  assert.throws(
    () =>
      requireMTCTBS(
        rawMTCTBS(
          { publicKey, subject: p.name('Signer'), profileID, extraExtensions: malformed },
          log,
        ),
        { caID, profileID },
      ),
    { code: 'MTC_CERTIFICATE_PROFILE' },
  );
});

test('a source without a store verifies a refused history again with another verifier', () => {
  const corpus = loadOrganizationHistoryVectorCorpus(),
    { configuration, publicationAuthority, knowledge, originalBytes, evidenceRecord } =
      corpus.input(
        corpus.manifest.cases.find(({ id }) => id === 'expired-issuer-scoped-successor'),
      ),
    source = createOrganizationHistorySource({
      configuration,
      publicationAuthority,
      readKnowledge: () => knowledge,
    }),
    calls = [];
  let made = 0,
    reason,
    view = ['VALID', 'EXAMPLE_VALID'],
    second = ['INVALID', 'STATUS_REVOKED'];
  const answer = (overall, reason, part) =>
    verificationResult({
      overall,
      reason,
      checks: [{ check: 'example', overall, reason }],
      dimensions: { status: { overall: part[0], reason: part[1] } },
      currentAdmissibility: verificationResult({ overall: part[0], reason: part[1], checks: [] }),
    });
  try {
    const verifier = connectOrganizationHistorySource(source, ({ readKnowledge }) => {
      const id = ++made;
      return {
        verify() {
          readKnowledge();
          calls.push(id);
          return id === 1 ? answer('INVALID', reason, view) : answer(...second, second);
        },
      };
    });
    assert.equal(made, 1);
    for (const [next, expected] of [
      ['EXAMPLE_REVOKED', [1]],
      ['TSA_NO_REVOCATION_CONFLICT', [1, 2]],
      ['EXAMPLE_REVOKED', [1]],
      ['TSA_NO_REVOCATION_CONFLICT', [1, 3]],
    ]) {
      reason = next;
      calls.length = 0;
      verifier.verify({ originalBytes, evidenceRecord });
      // The first verifier keeps what it accepts, so it never sees the refused history.
      assert.deepEqual(calls, expected, next);
    }
    assert.equal(made, 3);
    // Only an INVALID result of the second verification is added.
    for (const [value, overall, expected] of [
      [second, 'STATUS_REVOKED', 'INVALID/STATUS_REVOKED'],
      [['UNSUPPORTED', 'EXAMPLE_UNSUPPORTED'], 'TSA_NO_REVOCATION_CONFLICT', 'VALID/EXAMPLE_VALID'],
      [['INDETERMINATE', 'EXAMPLE_MISSING'], 'TSA_NO_REVOCATION_CONFLICT', 'VALID/EXAMPLE_VALID'],
      [['VALID', 'EXAMPLE_ACCEPTED'], 'TSA_NO_REVOCATION_CONFLICT', 'VALID/EXAMPLE_VALID'],
    ]) {
      second = value;
      const result = verifier.verify({ originalBytes, evidenceRecord });
      assert.deepEqual([result.overall, result.reason], ['INVALID', overall]);
      for (const part of [result.currentAdmissibility, result.dimensions.status])
        assert.equal(`${part.overall}/${part.reason}`, expected);
      assert.equal(result.checks.length, value[0] === 'INVALID' ? 2 : 1);
    }
    // A conflict that only a part of the result reports needs the second verification too.
    reason = 'EXAMPLE_REVOKED';
    view = ['INVALID', 'TSA_NO_REVOCATION_CONFLICT'];
    second = ['INVALID', 'STATUS_REVOKED'];
    calls.length = 0;
    const result = verifier.verify({ originalBytes, evidenceRecord });
    assert.deepEqual(calls, [1, made]);
    assert.equal(result.reason, 'EXAMPLE_REVOKED');
    assert.equal(result.currentAdmissibility.reason, 'STATUS_REVOKED');
  } finally {
    source.close();
  }
});
