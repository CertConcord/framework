import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { evaluatePresentedSignedDocument } from './vendor/mdoc-signing/holder-auth.mjs';
import { verifyPqStatusToken } from './vendor/mdoc-signing/pq-status-token.mjs';

// The component corpora for certificate encoding, device key algorithms, status references and
// the ML-DSA-87 profile, through the Framework v3 entry. The component has options for some of
// these forms. Framework has none, so a credential that needs one is never VALID here.
const read = (file) =>
  JSON.parse(
    readFileSync(
      new URL('../spec/external/mdoc-signing/vectors/' + file + '.json', import.meta.url),
    ),
  );
const bytes = (value) => (value === undefined ? undefined : Buffer.from(value, 'hex'));
const PQ87 = 'MDOC-SIGNING-PERSON-PQ87-v1';

function evaluate(input, issuer) {
  let authorizations = 0;
  const { overall, reason } = evaluateMdocSigningDocument({
    document: bytes(input.document),
    signature: input.wrongDocumentSignature
      ? bytes(input.signature.slice(0, -2) + (input.signature.endsWith('00') ? '01' : '00'))
      : bytes(input.signature),
    credential: bytes(input.credential),
    deviceSigned: bytes(input.deviceSigned),
    sessionTranscript: bytes(input.sessionTranscript ?? input.transcript),
    certificate: bytes(input.certificate),
    trustAnchorCertificate: bytes(input.trustAnchorCertificate),
    stateTime: input.stateTime,
    knowledgeTime: input.knowledgeTime,
    statusEvidence: input.statusEvidence,
    statusURI: input.statusURI,
    documentKeyMode: input.documentKeyMode,
    profileID: input.profileID,
    authorizeIssuer: (context) => {
      authorizations++;
      return { overall: context.issuer === issuer ? 'VALID' : 'INVALID' };
    },
  });
  return { overall, ...(reason ? { reason } : {}), authorizations };
}
const result = ({ overall, reason }) => ({ overall, ...(reason ? { reason } : {}) });
const withoutCount = ({ authorizations, ...value }) => value;

const form = read('pqc-certificate-form');
const direct = form.cases.filter((entry) => !entry.statusCertificate);
const separateStatus = form.cases.filter((entry) => entry.statusCertificate);
for (const entry of direct)
  test('Framework v3 entry replays pqc-certificate-form: ' + entry.id, () => {
    // Framework refuses a certificate that is not DER before the component reads its extensions.
    const expected = entry.id.endsWith('-long-form-tag')
      ? { overall: 'INVALID', reason: 'DER_HIGH_TAG' }
      : entry.expected;
    assert.deepEqual(evaluate({ ...form.base, ...form.trust, ...entry }, form.trust.issuer), {
      ...expected,
      authorizations: entry.issuerAuthorizations,
    });
  });

for (const entry of separateStatus)
  test('a separate status certificate is checked by the component alone: ' + entry.id, () => {
    const issuer = new X509Certificate(bytes(entry.certificate));
    const statuses = [];
    const actual = evaluatePresentedSignedDocument(
      bytes(form.base.document),
      bytes(entry.signature),
      bytes(entry.credential),
      bytes(form.base.deviceSigned),
      bytes(form.base.transcript),
      {
        certificate: bytes(entry.certificate),
        issuerKey: issuer.publicKey,
        trustAnchorCertificate: bytes(entry.trustAnchorCertificate),
        profileID: form.base.profileID,
        documentKeyMode: form.base.documentKeyMode,
        stateTime: form.base.stateTime,
        knowledgeTime: form.base.knowledgeTime,
        statusEvidence: form.base.externalStatusEvidence,
        authorizeIssuer: () => ({ overall: 'VALID' }),
        resolveStatus: (request) => {
          const status = verifyPqStatusToken(request, {
            selectedURI: form.trust.statusURI,
            externalStatusIssuer: {
              documentIssuer: form.trust.issuer,
              identity: form.trust.statusIssuer,
              certificate: bytes(entry.statusCertificate),
              sharedIntermediateCertificate: request.certificateChain[1],
              trustAnchorCertificate: bytes(entry.trustAnchorCertificate),
              authorize: () => true,
            },
          });
          statuses.push(status.status);
          return status;
        },
      },
    );
    assert.deepEqual(result(actual), entry.expected);
    assert.deepEqual(statuses, [entry.statusResult]);
    // The Framework entry takes the status token under the document signer, so it refuses this
    // token whatever the form of the status certificate.
    assert.deepEqual(
      evaluate(
        { ...form.base, ...form.trust, ...entry, statusEvidence: form.base.externalStatusEvidence },
        form.trust.issuer,
      ),
      { overall: 'INVALID', reason: 'MDOC_STATUS_INVALID', authorizations: 1 },
    );
  });

const algorithms = read('pqc-device-key-algorithm');
for (const entry of algorithms.cases)
  test('Framework v3 entry replays pqc-device-key-algorithm: ' + entry.id, () => {
    assert.deepEqual(
      withoutCount(
        evaluate({ ...algorithms.base, ...algorithms.trust, ...entry }, algorithms.trust.issuer),
      ),
      entry.expected,
    );
  });

const path = read('pqc-certificate-path-policy');
const pathResults = {
  'pqc-path-policy-leaf-without-extended-key-usage': 'MDOC_CERTIFICATE_EKU',
  'pqc-path-policy-leaf-critical-server-auth': 'MDOC_CERTIFICATE_EKU',
  'pqc-path-policy-intermediate-unrecognized-noncritical': undefined,
  'pqc-path-policy-two-intermediates-without-path-length': undefined,
};
for (const entry of path.cases)
  test(
    'Framework v3 entry decides what pqc-certificate-path-policy leaves open: ' + entry.id,
    () => {
      // The component leaves the purpose of the signer certificate to its caller.
      const reason = pathResults[entry.id];
      assert.ok(Object.hasOwn(pathResults, entry.id));
      assert.deepEqual(entry.expected, { overall: 'VALID' });
      assert.deepEqual(
        withoutCount(evaluate({ ...path.base, ...path.trust, ...entry }, path.trust.issuer)),
        reason ? { overall: 'INVALID', reason } : { overall: 'VALID' },
      );
    },
  );

const mso = read('pqc-mso-status');
for (const entry of mso.cases)
  test('Framework v3 entry selects no status reference in the MSO: ' + entry.id, () => {
    assert.deepEqual(
      withoutCount(
        evaluate(
          {
            ...mso.base,
            certificate: mso.certificates[entry.mode ?? 'default'].issuer,
            trustAnchorCertificate: mso.trust.trustAnchorCertificate,
            statusURI: mso.trust.statusURI,
            statusEvidence: mso.tokens[entry.token],
            ...entry,
          },
          mso.trust.issuer,
        ),
      ),
      entry.withoutSelection ?? entry.expected,
    );
  });

const parameterSet = read('pqc-profile-87');
const presented = (entry) => {
  const fixture = parameterSet.fixtures.find((value) => value.id === entry.fixture);
  return {
    ...parameterSet.base,
    ...fixture,
    ...entry,
    certificate: parameterSet.certificates[fixture.certificate],
    trustAnchorCertificate: parameterSet.certificates[entry.trustAnchor],
    statusEvidence: parameterSet.tokens[entry.token],
    statusURI: parameterSet.trust.listURI,
    ...(entry.wrongHolder ? { deviceSigned: parameterSet.base.wrongDevice['87'] } : {}),
  };
};
// These need a component option that Framework does not have.
const needsOption = (entry) =>
  entry.statusReference || entry.statusTrustPoint || entry.holderApproval || entry.historicalS2;
const unselected = parameterSet.cases.filter(
  (entry) => entry.profileID === PQ87 && !needsOption(entry),
);
for (const entry of unselected)
  test('Framework does not select the ML-DSA-87 profile: ' + entry.id, () => {
    const { overall, reason = '' } = entry.expected;
    // A proven failure stays INVALID. Framework does not evaluate the status token of a profile
    // that it does not select, so a status result of the component decides nothing here.
    const decided =
      overall === 'UNSUPPORTED' ||
      (overall === 'INVALID' &&
        (!reason.startsWith('MDOC_STATUS_') || reason === 'MDOC_STATUS_REFERENCE'));
    assert.deepEqual(
      withoutCount(evaluate(presented(entry), parameterSet.trust.issuer)),
      decided ? entry.expected : { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' },
    );
  });
test('no ML-DSA-87 profile case is VALID and an issuer policy still refuses first', () => {
  const profile = parameterSet.cases.filter((entry) => entry.profileID === PQ87);
  for (const entry of profile)
    assert.notEqual(
      evaluate(presented(entry), parameterSet.trust.issuer).overall,
      'VALID',
      entry.id,
    );
  const sound = profile.find((entry) => entry.id === 'pqc-profile-87-87-chain-jwt');
  assert.deepEqual(evaluate(presented(sound), 'https://other.example/'), {
    overall: 'INVALID',
    reason: 'MDOC_ISSUER_AUTHORIZATION',
    authorizations: 1,
  });
});

test('the component forms are replayed as counted', () => {
  assert.deepEqual(
    [direct, separateStatus, algorithms.cases, path.cases, mso.cases, unselected].map(
      (value) => value.length,
    ),
    [11, 6, 10, 4, 44, 29],
  );
});
