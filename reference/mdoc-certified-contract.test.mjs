import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyIssuerSigned, issueMdoc } from './mdoc.mjs';
import { encode, decode, get } from './cose.mjs';
import { signCMS } from './pki.mjs';
import { verifyPersonalMdoc, SIGNER_NAMESPACE } from './signer-mdoc.mjs';
import { verifyDocumentEvidence, DOCUMENT_EVIDENCE_PROFILE } from './document-evidence.mjs';
import { publicJWK } from './jose.mjs';
import { readControl } from './state.mjs';

const clone = (value) => c.decodeCBOR(c.dcbor(value));

test('signed historical personal mdoc requires explicit evidence knowledge time', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await runFoundationDemo({
    activationMode: 'HUMAN_WEBAUTHN',
    trustedTime: true,
    onComplete: async (result) => {
      const statusToken = result.issuer.status.token();
      const status = JSON.parse(Buffer.from(statusToken.split('.')[1], 'base64url'));
      const at = status.iat;
      const trust = { ...result.credentialTrust, seal: result.seal, statusToken, at };
      assert.throws(() => verifyPersonalMdoc(result.credential, trust),
        { code: 'PERSONAL_MDOC_KNOWLEDGE_TIME' });
      const current = verifyPersonalMdoc(result.credential, { ...trust, knowledgeTime: at });
      assert.equal(current.statusAssessment.overall, 'VALID');
      assert.throws(() => verifyPersonalMdoc(result.credential,
        { ...trust, knowledgeTime: at + status.ttl + 1 }),
      { code: 'STATUS_LIST_STALE' });
    },
  });
});

const uriCases = [
  ['HTTP', 'http://status.example/list'],
  ['relative', '/status/1'],
  ['userinfo', 'https://user:pass@status.example/list'],
  ['fragment', 'https://status.example/list#fragment'],
  ['empty-fragment', 'https://status.example/list#'],
  ['default-port', 'https://status.example:443/list'],
  ['uppercase-host', 'https://STATUS.example/list'],
  ['null', null],
  ['number', 7],
  ['array', ['https://status.example/list']],
];
const statusCases = [
  ...uriCases.map(([name, uri]) => [name, { status_list: { uri, idx: 0 } }]),
  ...[-1, '0', null].map((idx, i) => [
    'invalid-index-' + i,
    { status_list: { uri: 'https://issuer.example/status/1', idx } },
  ]),
  ['missing-status', null],
  ['missing-list', {}],
  [
    'extra-status-key',
    { status_list: { uri: 'https://issuer.example/status/1', idx: 0 }, extra: 1 },
  ],
  [
    'extra-reference-key',
    { status_list: { uri: 'https://issuer.example/status/1', idx: 0, extra: 1 } },
  ],
];

// Reissue complete credentials under the fixture's real issuer, seal and log keys.
// The HTTP wallet and signing operation are exercised by the original positive run.
async function withCredentials(callback) {
  await runFoundationDemo({
    activationMode: 'HUMAN_WEBAUTHN',
    trustedTime: true,
    onComplete: async (r) => {
      const trust = { ...r.credentialTrust, seal: r.seal,
        statusToken: r.issuer.status.token(), knowledgeTime: c.now() };
      const original = verifyPersonalMdoc(r.credential, trust);
      const originalSeal = readControl(r.seal, 'MdocCredentialSeal', trust.sealCertificate);
      const status = original.claims.status;
      const issue = (edit, selectedStatus = status) => {
        const claims = clone(original.claims);
        edit(claims);
        claims.status = selectedStatus;
        // Use the lower-level issuer primitive to model a dishonest but authorized issuer.
        // No production admission guard is disabled or replaced.
        const credential = issueMdoc({
          claims,
          holderJWK: publicJWK(c.publicFromDER(r.binding.holderSPKI)),
          certificate: r.issuer.certificate,
          privateKey: r.issuer.privateKey,
          docType: r.issuer.mdocDocType,
          namespace: SIGNER_NAMESPACE,
          certificateProfile: r.issuer.certificateProfile,
          validUntil: originalSeal.expiresAt,
        });
        const issuerAuth = encode(get(decode(credential), 'issuerAuth'));
        const credentialID = c.H('MdocIssuerAuth', issuerAuth);
        const logProof = r.issuer.credentialLog.append({
          schemaVersion: 1,
          trustDomainID: claims.trust_domain_id,
          credentialID,
          raAuthorizationHash: claims.ra_authorization_hash,
          documentKeyID: claims.signing_key_id,
          policyHash: claims.policy_hash,
        });
        const seal = signCMS(
          {
            certificate: r.issuer.sealCertificate,
            content: c.D('MdocCredentialSeal', {
              ...originalSeal,
              credentialID,
              issuerAuthHash: c.sha512(issuerAuth),
              logProof,
            }),
          },
          r.issuer.sealKey,
        );
        const selectedTrust = { ...trust, seal, knowledgeTime: c.now() };
        const math = verifyIssuerSigned(credential, {
          issuerKey: trust.issuerPublicKey,
          certificate: trust.issuerCertificate,
          docType: trust.docType,
          allowPartial: false,
        });
        assert(math.claims.get(SIGNER_NAMESPACE));
        assert(readControl(seal, 'MdocCredentialSeal', trust.sealCertificate));
        return { credential, trust: selectedTrust };
      };
      await callback(r, issue);
    },
  });
}

test('signed native mdoc status references reject malformed contracts before authority resolution', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await withCredentials(async (_r, issue) => {
    for (const [name, status] of statusCases)
      await t.test(name, () => {
        const item = issue(() => {}, status);
        let calls = 0;
        assert.throws(
          () =>
            verifyPersonalMdoc(item.credential, {
              ...item.trust,
              statusURI: status?.status_list?.uri,
              authorityResolver: () => {
                calls++;
                throw Error('must not resolve malformed reference');
              },
            }),
          { code: 'MDOC_STATUS_REFERENCE' },
        );
        assert.equal(calls, 0);
      });
    for (const idx of [0.5, Number.MAX_SAFE_INTEGER + 1])
      await t.test('issuer cannot encode non-safe-integer index ' + idx, () => {
        assert.throws(
          () => issue(() => {}, { status_list: { uri: 'https://issuer.example/status/1', idx } }),
          { code: 'CBOR_INTEGER' },
        );
      });
    await t.test('valid URI remains externally pinned', () => {
      const item = issue(() => {}, {
        status_list: { uri: 'https://issuer.example/status/1', idx: 0 },
      });
      assert.throws(
        () =>
          verifyPersonalMdoc(item.credential, {
            ...item.trust,
            statusURI: 'https://other.example/list',
          }),
        { code: 'PERSONAL_MDOC_STATUS' },
      );
      const result = verifyPersonalMdoc(item.credential, item.trust);
      assert.equal(result.statusAssessment.overall, 'VALID');
      assert.deepEqual(result.claims.status.status_list, {
        uri: 'https://issuer.example/status/1',
        idx: 0,
      });
    });
  });
});

test('DOCUMENT requires distinct authenticated CMS-byte and RA-body commitments', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await withCredentials(async (r, issue) => {
    const values = Object.fromEntries(r.bundle.objects.map(({ type, payload }) => [type, payload]));
    const body = readControl(
      values.RegistrationAuthorization,
      'RegistrationAuthorization',
      r.ra.certificate,
    );
    const input = {
      format: 'MDOC',
      values,
      sim: c.decodeCBOR(values.SIM),
      policy: {
        documentEvidence: { profile: DOCUMENT_EVIDENCE_PROFILE, organizationAuthorization: false },
        requireTrustedTime: false,
      },
      receipt: readControl(values.ExecutionReceipt, 'ExecutionReceipt', r.trust.receiptCertificate),
      knowledgeTime: c.now(),
    };
    const check = (edit) => {
      const item = issue(edit);
      const credential = verifyPersonalMdoc(item.credential, item.trust);
      return () => verifyDocumentEvidence({ ...input, credential }, r.trust);
    };
    const expected = {
      time: 'DECLARED_EXECUTION_TIME',
      stateTime: input.receipt.executedAt,
      subjectBinding: 'NATIVE_MDOC',
    };
    assert.deepEqual(check(() => {})(), expected);
    for (const [name, edit] of [
      [
        'missing-body',
        (claims) => {
          delete claims.ra_authorization_commitment;
        },
      ],
      [
        'null-body',
        (claims) => {
          claims.ra_authorization_commitment = null;
        },
      ],
      [
        'short-body',
        (claims) => {
          claims.ra_authorization_commitment = Buffer.alloc(63);
        },
      ],
      [
        'hex-text-body',
        (claims) => {
          claims.ra_authorization_commitment = c
            .H('RegistrationAuthorization', body)
            .toString('hex');
        },
      ],
      [
        'CMS-hash-as-body',
        (claims) => {
          claims.ra_authorization_commitment = c.sha512(values.RegistrationAuthorization);
        },
      ],
      [
        'different-authenticated-body',
        (claims) => {
          claims.ra_authorization_commitment = c.H('RegistrationAuthorization', {
            ...body,
            identityAssurance: 'DIFFERENT',
          });
        },
      ],
      [
        'body-hash-as-CMS',
        (claims) => {
          claims.ra_authorization_hash = c.H('RegistrationAuthorization', body);
        },
      ],
    ])
      await t.test(name, () =>
        assert.throws(check(edit), { code: 'DOCUMENT_REGISTRATION_BINDING' }),
      );
    await t.test('unselected DOCUMENT retains the separate DCP contract', () => {
      const item = issue((claims) => {
        delete claims.ra_authorization_commitment;
      });
      const credential = verifyPersonalMdoc(item.credential, item.trust);
      assert.deepEqual(verifyDocumentEvidence({ ...input, policy: {}, credential }, r.trust), {
        subjectBinding: 'REGISTRATION_AUTHORIZATION',
      });
    });
  });
});

import { loadVectorCorpus, LEGACY_MDOC_REPLAY } from './verify-vectors.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { verificationOutcome } from './verification-result.mjs';

const corpus = loadVectorCorpus();
const certifiedVectors = corpus.config('certified-contract.json');
assert.equal(certifiedVectors.schemaVersion, 1);
assert.equal(certifiedVectors.profile, 'certconcord-mdoc-certified-contract-draft-03-v1');
assert.deepEqual(
  certifiedVectors.cases.map((row) => row.id),
  [
    ...statusCases.map(([name]) => 'status-' + name.toLowerCase()),
    'credential-valid',
    'missing-body',
    'null-body',
    'short-body',
    'hex-text-body',
    'cms-hash-as-body',
    'different-body',
    'body-hash-as-cms',
    'document-valid',
    'dcp-without-document-commitment',
  ],
);
// Every credential in this frozen contract has ES256 issuerAuth, a historical v2 profile.
// The current entry runs every other check first: an established INVALID is reported,
// and the unselected profile is UNSUPPORTED only when nothing else fails. This table
// states that exact current expectation per vector. The frozen expectations hold in the
// named legacy replay.
const refused = { overall: 'UNSUPPORTED', code: 'MDOC_PROFILE_UNSUPPORTED' };
const statusReference = { overall: 'INVALID', code: 'MDOC_STATUS_REFERENCE' };
const registrationBinding = { overall: 'INVALID', code: 'DOCUMENT_REGISTRATION_BINDING' };
const currentCertifiedExpectations = {
  'status-http': statusReference,
  'status-relative': statusReference,
  'status-userinfo': statusReference,
  'status-fragment': statusReference,
  'status-empty-fragment': statusReference,
  'status-default-port': statusReference,
  'status-uppercase-host': statusReference,
  'status-null': statusReference,
  'status-number': statusReference,
  'status-array': statusReference,
  'status-invalid-index-0': statusReference,
  'status-invalid-index-1': statusReference,
  'status-invalid-index-2': statusReference,
  'status-missing-status': statusReference,
  'status-missing-list': statusReference,
  'status-extra-status-key': statusReference,
  'status-extra-reference-key': statusReference,
  'credential-valid': refused,
  'missing-body': registrationBinding,
  'null-body': registrationBinding,
  'short-body': registrationBinding,
  'hex-text-body': registrationBinding,
  'cms-hash-as-body': registrationBinding,
  'different-body': registrationBinding,
  'body-hash-as-cms': registrationBinding,
  'document-valid': refused,
  'dcp-without-document-commitment': refused,
};
const documentPolicy = (row) =>
  row.mode === 'dcp'
    ? {}
    : {
        documentEvidence: { profile: DOCUMENT_EVIDENCE_PROFILE, organizationAuthorization: false },
        requireTrustedTime: false,
      };
assert.deepEqual(
  Object.keys(currentCertifiedExpectations),
  certifiedVectors.cases.map((row) => row.id),
);
for (const row of certifiedVectors.cases) {
  test('published signed mdoc contract, current entry: ' + row.id, () => {
    const input = corpus.config(row.trust);
    const trust = {
      ...input.trust,
      at: row.at,
      knowledgeTime: row.at,
      seal: row.seal,
      statusToken: row.statusToken,
      statusURI: row.selectedStatusURI,
      authorityResolver: createAuthorityResolver({
        trustDomainID: input.trust.trustDomainID,
        authorities: input.authorities,
      }),
    };
    // The package entry ranks failures the same way: credential checks, then the
    // document checks, then the deferred profile refusal. This harness composes the
    // credential entry with the document checks in that order.
    const current = () => {
      let refusal;
      try {
        verifyPersonalMdoc(row.credential, trust);
      } catch (error) {
        if (error.code !== 'MDOC_PROFILE_UNSUPPORTED') throw error;
        refusal = error;
      }
      if (row.mode !== 'credential') {
        const evaluated = verifyPersonalMdoc(row.credential, {
          ...trust,
          allowLegacyClassical: true,
          legacyProfileID: LEGACY_MDOC_REPLAY.legacyProfileID,
        });
        verifyDocumentEvidence(
          {
            format: 'MDOC',
            credential: evaluated,
            values: { RegistrationAuthorization: row.registration },
            sim: row.sim,
            receipt: row.receipt,
            knowledgeTime: row.at,
            policy: documentPolicy(row),
          },
          trust,
        );
      }
      throw refusal;
    };
    const expected = currentCertifiedExpectations[row.id];
    assert.throws(current, (error) => {
      assert.deepEqual(
        { ...verificationOutcome(error), code: error.code },
        { ...expected, reason: expected.code },
      );
      return true;
    });
  });
  test('published signed mdoc contract, named legacy v2 replay: ' + row.id, () => {
    const input = corpus.config(row.trust),
      trust = {
        ...input.trust,
        allowLegacyClassical: LEGACY_MDOC_REPLAY.allowLegacyClassical,
        legacyProfileID: LEGACY_MDOC_REPLAY.legacyProfileID,
        legacyReplayPolicy: { ...LEGACY_MDOC_REPLAY.legacyReplayPolicy },
        at: row.at,
        knowledgeTime: row.at,
        seal: row.seal,
        statusToken: row.statusToken,
        statusURI: row.selectedStatusURI,
        authorityResolver: createAuthorityResolver({
          trustDomainID: input.trust.trustDomainID,
          authorities: input.authorities,
        }),
      };
    const authenticated = verifyIssuerSigned(row.credential, {
      issuerKey: trust.issuerPublicKey,
      certificate: trust.issuerCertificate,
      docType: trust.docType,
      at: row.at,
      allowPartial: false,
    });
    assert(authenticated.claims.get(SIGNER_NAMESPACE));
    const registration = readControl(
      row.registration,
      'RegistrationAuthorization',
      trust.raCertificate,
    );
    assert.equal(registration.schemaVersion, 2);
    const action = () => {
      const credential = verifyPersonalMdoc(row.credential, trust);
      if (row.mode === 'credential') return { status: credential.statusAssessment.overall };
      assert(['document', 'dcp'].includes(row.mode));
      return {
        result: verifyDocumentEvidence(
          {
            format: 'MDOC',
            credential,
            values: { RegistrationAuthorization: row.registration },
            sim: row.sim,
            receipt: row.receipt,
            knowledgeTime: row.at,
            policy:
              row.mode === 'dcp'
                ? {}
                : {
                    documentEvidence: {
                      profile: DOCUMENT_EVIDENCE_PROFILE,
                      organizationAuthorization: false,
                    },
                    requireTrustedTime: false,
                  },
          },
          trust,
        ),
      };
    };
    if (row.id.startsWith('status-')) {
      assert.deepEqual(row.expected, { outcome: 'THREW', code: 'MDOC_STATUS_REFERENCE' });
    } else if (
      [
        'missing-body',
        'null-body',
        'short-body',
        'hex-text-body',
        'cms-hash-as-body',
        'different-body',
        'body-hash-as-cms',
      ].includes(row.id)
    ) {
      assert.deepEqual(row.expected, { outcome: 'THREW', code: 'DOCUMENT_REGISTRATION_BINDING' });
    } else assert.equal(row.expected.outcome, 'RETURNED');
    if (row.expected.outcome === 'THREW') assert.throws(action, { code: row.expected.code });
    else assert.deepEqual({ outcome: 'RETURNED', ...action() }, row.expected);
  });
}
