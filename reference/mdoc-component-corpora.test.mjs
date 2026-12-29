import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import { verifyIssuerSigned, verifySigningCredential } from './vendor/mdoc-signing/base.mjs';
import { decode, encode } from './vendor/mdoc-signing/cbor.mjs';
import { b64u, now, unb64u } from './core.mjs';
import {
  MDOC_CONFIG,
  verifyIssuerSigned as verifyFrameworkIssuerSigned,
  verifyMdocStatusList,
} from './mdoc.mjs';
import { verifyStatusList } from './openid.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import {
  openIDIssuerFixture,
  presentationFixture,
  receiveWithWallet,
} from './status-list-fixtures.mjs';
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

/**
 * The cases of a file of the component with the results that hold now. The component keeps the first
 * result in the file and lists a later one in superseded.json. An entry that names no case of the
 * file, a repeated identifier, or an earlier result that differs from the file fails.
 */
const supersededEntries = JSON.parse(
  readFileSync(new URL('../spec/external/mdoc-signing/superseded.json', import.meta.url)),
).entries;
const current = (file, cases) => {
  const entries = supersededEntries.filter((entry) => entry.file === `vectors/${file}.json`),
    results = new Map(),
    replaced = new Set();
  for (const entry of cases) {
    assert(!results.has(entry.id), 'Repeated case: ' + entry.id);
    results.set(entry.id, entry);
  }
  for (const { array, id, earlier, now } of entries) {
    assert.equal(array, '/cases', id);
    assert(results.has(id), id);
    assert(!replaced.has(id), 'Repeated replacement: ' + id);
    replaced.add(id);
    for (const [name, value] of Object.entries(earlier))
      assert.deepEqual(results.get(id)[name], value, id);
    if (Object.hasOwn(now, 'expected'))
      results.set(id, { ...results.get(id), expected: now.expected });
  }
  return [...results.values()];
};

let replayed = 0;
for (const file of ['pqc-certificate-extensions', 'pqc-certificate-key-usage']) {
  const { base, trust, cases } = read(file);
  for (const entry of current(file, cases)) {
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
for (const entry of current('pqc-issuer-certificate-headers', headers.cases)) {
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
  const { base, trust, cases } = read(file),
    revised = current(file, cases);
  if (file === 'pqc-mso-extensions')
    test('a superseded result preserves the original case inputs', () => {
      const id = 'pqc-mso-extension-after-device-key-type',
        original = cases.find((entry) => entry.id === id),
        replacement = supersededEntries.find(
          (entry) => entry.file === `vectors/${file}.json` && entry.id === id,
        );
      assert.deepEqual(
        revised.find((entry) => entry.id === id),
        {
          ...original,
          expected: replacement.now.expected,
        },
      );
    });
  for (const entry of revised) {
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

// Cases without a status token for this entry. They count here only when the component decides them at
// the issuer certificate, its path or the credential, which come before the status.
const laterChecks =
  /^MDOC_(STATUS_|DOCUMENT_|ISSUER_AUTHORIZATION$|DEVICE_NAMESPACES_|HOLDER_MAC_)/;
// Framework reads both the pinned and carried certificates before the component, using DER only.
const readFirst = {
  'pqc-unsupported-order': {
    'pqc-unsupported-order-issuer-key': ['INVALID', 'MDOC_CERTIFICATE'],
  },
  'pqc-certificate-keys': {
    'pqc-certificate-key-issuer-unknown-complete': ['INVALID', 'MDOC_CERTIFICATE'],
  },
  'pqc-certificate-forms': {
    'pqc-certificate-form-time-start-length': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-time-end-length': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-leaf-signed-other': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-leaf-signed-44': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-leaf-signed-65': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-leaf-signed-87': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-leaf-signed-ml-dsa': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-leaf-signed-sequence': ['INVALID', 'DER_NONMINIMAL'],
    'pqc-certificate-form-algorithm-intermediate-signed': ['INVALID', 'DER_NONMINIMAL'],
  },
  'pqc-certificate-times': {
    'pqc-certificate-time-issuer-start': ['INVALID', 'DER_TIME_CHARACTER'],
    'pqc-certificate-time-intermediate-start': ['INVALID', 'DER_TIME_CHARACTER'],
    'pqc-certificate-time-issuer-end': ['INVALID', 'DER_TIME_CHARACTER'],
    'pqc-certificate-time-intermediate-end': ['INVALID', 'DER_TIME_CHARACTER'],
  },
};
const holderKeyTypes = read('pqc-holder-key-types');
const issuerPathCounts = {
  'pqc-holder-key-types': { same: 22, readFirst: 0 },
  'pqc-unsupported-order': { same: 10, readFirst: 1 },
  'pqc-certificate-keys': { same: 26, readFirst: 1 },
  'pqc-certificate-forms': { same: 49, readFirst: 9 },
  'pqc-certificate-times': { same: 2, readFirst: 4 },
};
assert(Object.keys(readFirst).every((file) => Object.hasOwn(issuerPathCounts, file)));
for (const [file, counts] of Object.entries(issuerPathCounts))
  test('Framework v3 entry replays the issuer path of ' + file, () => {
    const {
        base,
        certificates = {},
        cases,
      } = file === 'pqc-holder-key-types' ? holderKeyTypes : read(file),
      rest = holderKeyTypes,
      named = readFirst[file] ?? {},
      remaining = new Set(Object.keys(named)),
      seen = { same: 0, readFirst: 0 };
    for (const entry of current(file, cases)) {
      const { overall, reason } = entry.expected;
      if (!['credential', undefined].includes(entry.entry)) continue;
      if (overall === 'VALID' || laterChecks.test(reason)) continue;
      const input = { ...rest.base, signature: rest.cases[0].signature, ...base, ...entry },
        at = entry.at ?? base.at,
        { authorizations, ...actual } = evaluate(
          {
            ...input,
            certificate: certificates[input.certificate] ?? input.certificate,
            trustAnchorCertificate: certificates[input.trustAnchor] ?? input.trustAnchor,
            stateTime: at,
            knowledgeTime: at,
          },
          () => true,
        );
      assert.equal(authorizations, 0, entry.id);
      if (Object.hasOwn(named, entry.id)) {
        remaining.delete(entry.id);
        assert.deepEqual([actual.overall, actual.reason], named[entry.id], entry.id);
        seen.readFirst++;
      } else {
        assert.deepEqual(actual, { overall, reason }, entry.id);
        seen.same++;
      }
    }
    assert.deepEqual([...remaining], []);
    assert.deepEqual(seen, counts);
  });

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
  // An issuer key that the component does not implement, under the algorithm of ML-DSA-65.
  const refused = read('pqc-refused-credentials'),
    signer = current('pqc-refused-credentials', refused.cases).find(
      (entry) => entry.id === 'pqc-refused-credential-signer-ml-dsa-44',
    ),
    certificate = refused.certificates[signer.certificate];
  assert.deepEqual(signer.expected, {
    overall: 'INVALID',
    reason: 'MDOC_ISSUER_ALGORITHM_MISMATCH',
  });
  assert.deepEqual(direct(certificate, signer.credential, refused.base.stateTime), signer.expected);
  assert.deepEqual(
    evaluate(
      {
        ...holderKeyTypes.base,
        ...refused.base,
        signature: holderKeyTypes.cases[0].signature,
        credential: signer.credential,
        certificate,
        trustAnchorCertificate: refused.certificates[signer.trustAnchorCertificate],
      },
      () => true,
    ),
    { ...signer.expected, authorizations: 0 },
  );
  // The component refuses an array that holds one certificate since it wrote these cases. Its
  // later corpus lists each result that changed, with the earlier one.
  const { superseded } = read('pqc-certificate-encoding');
  assert.deepEqual(superseded.map((entry) => entry.id).sort(), [
    'pqc-certificate-headers-single-array-before-critical',
    'pqc-certificate-headers-single-array-before-thumbprint',
    'pqc-certificate-headers-single-array-protected',
    'pqc-certificate-headers-single-array-unprotected',
  ]);
  for (const entry of superseded) {
    assert.equal(entry.vector, 'vectors/pqc-issuer-certificate-headers.json');
    assert.equal(entry.member, 'standalone');
    assert.deepEqual(
      entry.earlier,
      headers.cases.find((value) => value.id === entry.id).standalone,
      entry.id,
    );
    assert.deepEqual(entry.result, { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' });
  }
  for (const entry of headers.cases)
    assert.deepEqual(
      direct(headers.certificates[entry.certificate], entry.credential, headers.base.stateTime),
      superseded.find((value) => value.id === entry.id)?.result ?? entry.standalone,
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

const encoding = read('pqc-certificate-encoding');
const omitted = new Set(
  [
    // Framework takes the status token under the document signer alone, so it never reads the
    // separate status certificate in which these cases differ.
    'status-leaf-ca-false',
    'status-leaf-extended-key-usage-critical-false',
    'status-leaf-version-1',
    'status-leaf-version-omitted',
    'status-leaf-version-2',
    'status-leaf-version-unknown',
    'status-leaf-ca-false-and-unrecognized-critical',
  ].map((name) => 'pqc-certificate-encoding-' + name),
);
const encoded = encoding.cases.filter(({ id }) => !omitted.has(id));
test('the certificate encoding corpus is replayed except for the seven named cases', () => {
  const ids = encoding.cases.map(({ id }) => id);
  assert.deepEqual(
    [...omitted].filter((id) => !ids.includes(id)),
    [],
  );
  assert.deepEqual([omitted.size, encoded.length, ids.length], [7, 30, 37]);
});
for (const entry of encoded)
  test('Framework v3 entry replays pqc-certificate-encoding: ' + entry.id, () => {
    // Framework requires the document signing purpose, which the component leaves to its caller.
    const withoutPurpose = /-no-extensions(-version-omitted)?$/.test(entry.id),
      expected = withoutPurpose
        ? { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_EKU' }
        : entry.expected;
    for (const [statusEvidence, value] of [
      [encoding.evidence[entry.token].default[0], expected],
      [encoding.evidence[entry.token].default[1], entry.listed],
    ])
      assert.deepEqual(
        outcome(
          evaluate(
            {
              ...encoding.base,
              ...encoding.trust,
              ...encoding.credentials[entry.credential],
              certificate: encoding.certificates[entry.certificate],
              trustAnchorCertificate: encoding.certificates.root,
              statusEvidence,
            },
            ({ issuer }) => issuer === encoding.trust.issuer,
          ),
        ),
        value,
      );
  });

// The unprotected x5chain is outside the issuer signature, so its form can change without a new one.
function withSingleArray(credential) {
  const value = decode(credential),
    headers = value.get('issuerAuth')[1],
    chain = headers.get(33);
  assert.ok(Buffer.isBuffer(chain));
  headers.set(33, [chain]);
  return encode(value);
}
const chainRefused = { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_CHAIN' };
const refusal = (error) => {
  assert.deepEqual(outcome(verificationOutcome(error)), chainRefused);
  return true;
};

test('an x5chain array of one certificate is refused at each reader of an identity credential', async () => {
  const f = openIDIssuerFixture({ issuer: 'https://issuer.example' });
  try {
    const { present } = presentationFixture(f),
      issued = f.issue(MDOC_CONFIG),
      credential = unb64u(issued.credential),
      array = withSingleArray(credential),
      verify = (value) =>
        verifyFrameworkIssuerSigned(value, {
          issuerKey: f.identity.publicKey,
          certificate: f.identity.certificate,
          certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
          at: now(),
        });
    verify(credential);
    assert.throws(() => verify(array), refusal);
    for (const format of ['mso_mdoc', 'annex-c']) {
      await present[format](issued);
      await assert.rejects(present[format]({ ...issued, credential: b64u(array) }), refusal);
    }
  } finally {
    f.journal.close();
  }
});

test('the wallet refuses an issued mdoc with an x5chain array of one certificate', async () => {
  let delivered = 0;
  const receive = (change) =>
    receiveWithWallet(MDOC_CONFIG, ({ issuer }) => {
      const issue = issuer.credential.bind(issuer);
      issuer.credential = (...input) => {
        const response = issue(...input),
          [entry] = response.credentials;
        entry.credential = b64u(change(unb64u(entry.credential)));
        delivered++;
        return response;
      };
    });
  await receive((credential) => credential);
  await assert.rejects(receive(withSingleArray), refusal);
  assert.equal(delivered, 2);
});

test('a revoked credential of a historical profile stays INVALID in either form', () => {
  const { cases, trust } = read('base'),
    entry = cases.find((value) => value.id === 'status-revoked'),
    certificate = bytes(entry.certificate),
    issuerKey = new X509Certificate(certificate).publicKey,
    verify = (credential) => {
      try {
        return outcome(
          verifySigningCredential(credential, {
            certificate,
            issuerKey,
            profileID: entry.profileID,
            documentKeyMode: entry.documentKeyMode,
            stateTime: entry.stateTime,
            knowledgeTime: entry.knowledgeTime,
            statusEvidence: entry.statusEvidence,
            allowLegacyClassical: true,
            authorizeIssuer: () => ({ overall: 'VALID' }),
            resolveStatus: ({ evidence, reference, knowledgeTime }) =>
              verifyMdocStatusList(evidence, {
                publicKey: issuerKey,
                uri: trust.statusURI,
                index: reference.idx,
                at: knowledgeTime,
                evaluateStatusList: verifyStatusList,
                allowLegacyClassical: true,
              }),
          }),
        );
      } catch (error) {
        return outcome(verificationOutcome(error));
      }
    };
  assert.deepEqual(verify(bytes(entry.credential)), {
    overall: 'INVALID',
    reason: 'MDOC_STATUS_REVOKED',
  });
  assert.deepEqual(verify(withSingleArray(bytes(entry.credential))), chainRefused);
});

for (const id of [
  'independent-ml-dsa-65',
  'independent-ml-dsa-87',
  'explicit-device-document-key',
  'explicit-associated-document-key',
])
  test('an x5chain array of one certificate is refused under a historical profile: ' + id, () => {
    const entry = read('base').cases.find((value) => value.id === id),
      certificate = bytes(entry.certificate),
      verify = (credential) =>
        verifySigningCredential(credential, {
          certificate,
          issuerKey: new X509Certificate(certificate).publicKey,
          profileID: entry.profileID,
          documentKeyMode: entry.documentKeyMode,
          stateTime: entry.stateTime,
          knowledgeTime: entry.knowledgeTime,
          statusEvidence: entry.statusEvidence,
          allowLegacyClassical: true,
          authorizeIssuer: () => ({ overall: 'VALID' }),
          resolveStatus: () => ({ overall: 'VALID', status: 'GOOD', algorithm: 'ES256' }),
        });
    verify(bytes(entry.credential));
    assert.throws(() => verify(withSingleArray(bytes(entry.credential))), refusal);
  });
