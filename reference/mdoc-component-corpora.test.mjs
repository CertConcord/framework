import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { verifyIssuerSigned } from './vendor/mdoc-signing/base.mjs';
import { verificationOutcome } from './verification-result.mjs';

// The component corpora for certificate roles, issuer headers, issuer items, signed MSO
// members and status order, replayed through the Framework v3 entry with the component's
// exact outcome. A case the component decides before the issuer policy must not call it.
const DOCUMENT_SIGNING = '1.0.18013.5.1.2';
const read = (file) =>
  JSON.parse(
    readFileSync(
      new URL('../spec/external/mdoc-signing/vectors/' + file + '.json', import.meta.url),
    ),
  );
const bytes = (value) => Buffer.from(value, 'hex');
const outcome = (value) => ({
  overall: value.overall,
  ...(value.reason ? { reason: value.reason } : {}),
});

function evaluate(input, policy) {
  let authorizations = 0;
  const actual = evaluateMdocSigningDocument({
    document: bytes(input.document),
    signature: bytes(input.signature),
    credential: bytes(input.credential),
    deviceSigned: bytes(input.deviceSigned),
    sessionTranscript: bytes(input.transcript ?? input.sessionTranscript),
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
      return { overall: policy(context) ? 'VALID' : 'INVALID' };
    },
  });
  return { ...outcome(actual), authorizations };
}

const decidedByPolicy = (expected) =>
  expected.overall === 'VALID' || expected.reason === 'MDOC_ISSUER_AUTHORIZATION';
const names = (issuer) => (context) =>
  context.issuer === issuer &&
  new X509Certificate(context.certificate).keyUsage?.includes(DOCUMENT_SIGNING);

let replayed = 0;
for (const file of ['pqc-certificate-extensions', 'pqc-certificate-key-usage']) {
  const { base, trust, cases } = read(file);
  for (const entry of cases) {
    // The Framework entry takes its status token under the document signer. A result that
    // rests on a separate status certificate belongs to the component alone.
    if (entry.expected.reason?.startsWith('MDOC_STATUS_')) continue;
    replayed++;
    test(`Framework v3 entry replays ${file}: ${entry.id}`, () => {
      const actual = evaluate(
        { ...base, ...entry, statusURI: trust.statusURI },
        names(trust.issuer),
      );
      assert.deepEqual(actual, {
        ...entry.expected,
        authorizations: entry.issuerAuthorizations,
      });
    });
  }
}

const headers = read('pqc-issuer-certificate-headers');
for (const entry of headers.cases) {
  replayed++;
  test('Framework v3 entry replays pqc-issuer-certificate-headers: ' + entry.id, () => {
    const actual = evaluate(
      {
        ...headers.base,
        ...entry,
        certificate: headers.certificates[entry.certificate],
        trustAnchorCertificate: headers.certificates.root,
        statusURI: headers.trust.statusURI,
      },
      names(headers.trust.issuer),
    );
    assert.deepEqual(actual, {
      ...entry.expected,
      authorizations: decidedByPolicy(entry.expected) ? 1 : 0,
    });
  });
}

for (const file of ['pqc-issuer-items', 'pqc-mso-extensions']) {
  const { base, trust, cases } = read(file);
  for (const entry of cases) {
    replayed++;
    test(`Framework v3 entry replays ${file}: ${entry.id}`, () => {
      const actual = evaluate(
        {
          ...base,
          ...entry,
          trustAnchorCertificate: trust.rootCertificate,
          statusURI: trust.statusURI,
        },
        names(trust.issuer),
      );
      assert.deepEqual(actual, {
        ...entry.expected,
        authorizations: decidedByPolicy(entry.expected) ? 1 : 0,
      });
    });
  }
}

const order = read('pqc-namespace-status-order');
for (const entry of order.cases) {
  // The Framework entry selects the signing namespace itself and has no separate status issuer.
  if (entry.namespace || entry.external) continue;
  replayed++;
  test('Framework v3 entry replays pqc-namespace-status-order: ' + entry.id, () => {
    const fixture = order.fixtures.find((value) => value.id === entry.fixture);
    const run = (knowledgeTime) =>
      evaluate(
        {
          ...order.base,
          ...fixture,
          ...entry,
          knowledgeTime,
          statusURI: order.trust.statusURI,
        },
        () => true,
      );
    assert.deepEqual(run(entry.knowledgeTime), {
      ...entry.expected,
      authorizations: entry.callbacks,
    });
    if (entry.beforeCutoff)
      assert.deepEqual(run(entry.knowledgeTime - 1), {
        ...entry.beforeCutoff,
        authorizations: entry.callbacks,
      });
  });
}

// ISO identity presentations use the component's direct issuer entry.
test('the direct issuer entry keeps UNSUPPORTED apart from INVALID in Framework results', () => {
  const direct = (certificate, credential, stateTime) => {
    try {
      const raw = bytes(certificate);
      verifyIssuerSigned(bytes(credential), {
        certificate: raw,
        issuerKey: new X509Certificate(raw).publicKey,
        at: stateTime,
      });
      return { outcome: 'RETURNED' };
    } catch (error) {
      return outcome(verificationOutcome(error));
    }
  };
  for (const file of ['pqc-issuer-items', 'pqc-mso-extensions']) {
    const { base, cases } = read(file);
    for (const entry of cases)
      assert.deepEqual(
        direct(base.certificate, entry.credential, base.stateTime),
        entry.standalone,
        entry.id,
      );
  }
  for (const entry of headers.cases)
    assert.deepEqual(
      direct(headers.certificates[entry.certificate], entry.credential, headers.base.stateTime),
      entry.standalone,
      entry.id,
    );
});

test('the component corpora are replayed as counted', () => {
  assert.equal(replayed, 93);
});

test('a v3 signer certificate for another purpose is refused under a permissive issuer policy', () => {
  const { base, trust, cases } = read('pqc-certificate-extensions');
  const entry = cases.find(
    (value) => value.id === 'pqc-extensions-leaf-server-auth-policy-refusal',
  );
  assert.deepEqual(
    evaluate({ ...base, ...entry, statusURI: trust.statusURI }, () => true),
    { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_EKU', authorizations: 1 },
  );
});
