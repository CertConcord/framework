import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal, SigningGateway, activationContext, readControl } from './state.mjs';
import { createCSR, issueRAR, RegistrationAuthority, AuthorizedIssuer } from './enrollment.mjs';
import { MTCIssuer } from './issuance.mjs';
import { Mirror, verifyMTC } from './mtc.mjs';
import { SoftwareProvider } from './providers.mjs';
import { createSignaturePackage, verifySignaturePackage } from './evidence.mjs';
import { createVerifier } from './sdk/index.mjs';
import { authorizeHumanActivation } from './webauthn.mjs';
import { exampleAssertion } from './example-authenticator.mjs';
import { exampleTimestamp } from './example-timestamp.mjs';
import { POST_QUANTUM_SUBSET } from './timestamp.mjs';
import {
  classicalTimestampAuthority,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';
import { createERS, renewERS, verifyERSPreservation } from './archive.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';
import { DOCUMENT_EVIDENCE_PROFILE } from './document-evidence.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { PersonalMdocCA } from './signer-mdoc.mjs';

const profileID = 'CERTCONCORD-PERSON-SIGN-v1';

function journalsFor(t) {
  const journals = [];
  t.after(() => journals.forEach((journal) => journal.close()));
  return () => {
    const journal = new Journal();
    journals.push(journal);
    return journal;
  };
}

async function issuanceFixture(t, representation) {
  const journal = journalsFor(t),
    root = c.generate('ml-dsa-87'),
    raKey = c.generate('ml-dsa-87'),
    documentKey = c.generate('ml-dsa-87'),
    issuerKey = c.generate('ml-dsa-87'),
    raCertificate = p.issueCertificate(
      {
        publicKey: raKey.publicKey,
        issuer: p.name('Synthetic RA root'),
        subject: p.name('Synthetic RA'),
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      root.privateKey,
    ),
    policyHash = c.random(64),
    csr = createCSR({
      subject: p.name('Synthetic approved subject'),
      publicKey: documentKey.publicKey,
      privateKey: documentKey.privateKey,
    }),
    ra = new RegistrationAuthority({
      journal: journal(),
      certificate: raCertificate,
      privateKey: raKey.privateKey,
      approve: async () => ({ approved: true }),
    }),
    issuanceScope = {
      trustDomainID: c.random(),
      issuerID: '32473.10',
      issuerKeyID: c.keyID(issuerKey.publicKey),
      representation,
    },
    originalRAR = await ra.authorize({
      csr,
      subjectID: c.random(),
      profileID,
      policyHash,
      identityEvidenceHash: c.random(64),
      issuanceScope,
    });
  // Sign the proposed scope explicitly so the baseline tests an ignored
  // authorization boundary, rather than the absence of a new constructor API.
  const rar = issueRAR(
    {
      ...readControl(originalRAR, 'RegistrationAuthorization', raCertificate),
      issuanceScope,
    },
    { certificate: raCertificate, privateKey: raKey.privateKey },
  );

  const makeIssuer = (scope = issuanceScope, key = issuerKey, overrides = {}) => {
    const issuerJournal = journal(),
      members =
        scope.representation === 'MTC'
          ? [0, 1, 2].map((i) => ({
              id: '32473.' + (20 + i),
              operatorID: 'synthetic-scope-mirror-' + i,
              ...c.generate('ml-dsa-87'),
            }))
          : [],
      common = {
        journal: issuerJournal,
        raCertificate,
        privateKey: key.privateKey,
        policyHash,
        allowedProfiles: [profileID],
        issuanceScope: scope,
        authorityResolver: exampleAuthorityResolver({
          trustDomainID: scope.trustDomainID,
          authorities: [
            { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
            {
              mode: 'RAW_KEY',
              publicKeyDER: c.spki(key.publicKey),
              roles: ['ISSUER'],
              knownAt: c.now() - 60,
              validFrom: c.now() - 60,
              validUntil: c.now() + 86400,
            },
            ...members.map((member) => ({
              mode: 'RAW_KEY',
              publicKeyDER: c.spki(member.publicKey),
              roles: ['COSIGNER'],
              knownAt: c.now() - 60,
              validFrom: c.now() - 60,
              validUntil: c.now() + 86400,
            })),
          ],
        }),
        ...overrides,
      };
    if (scope.representation === 'X509') {
      const issuer = new AuthorizedIssuer({ ...common, issuer: p.name(scope.issuerID) });
      return {
        issue: () => issuer.issue({ csr, rar }),
        validate: (certificate) => p.validateCertificate(certificate, key.publicKey, { profileID }),
        journal: issuerJournal,
      };
    }
    const mirrors = members.map(
        (member) =>
          new Mirror({ journal: journal(), id: member.id, privateKey: member.privateKey }),
      ),
      trust = {
        caID: scope.issuerID,
        caPublicKey: key.publicKey,
        members,
        threshold: 2,
        policyHash,
        rtmHash: c.H('SyntheticRTM', { trustDomainID: scope.trustDomainID, policyHash }),
        membershipEpoch: 1,
        revokedRanges: [],
        profileID,
      },
      issuer = new MTCIssuer({ ...common, ...trust, logNumber: 1, mirrors });
    return {
      issue: () => issuer.issue({ csr, rar }),
      validate: (certificate) => {
        assert.equal(verifyMTC(certificate, trust).mode, 'STANDALONE');
      },
      journal: issuerJournal,
    };
  };
  return { issuanceScope, issuerKey, raCertificate, makeIssuer };
}

for (const representation of ['X509', 'MTC']) {
  test(`${representation} issuance accepts its signed scope and reuses the same result`, async (t) => {
    const fixture = await issuanceFixture(t, representation),
      issuer = fixture.makeIssuer(),
      certificate = await issuer.issue();
    issuer.validate(certificate);
    assert.deepEqual(await issuer.issue(), certificate);
  });

  for (const boundary of ['issuer', 'domain', 'key', 'representation']) {
    test(`${representation} RAR rejects ${boundary} replay at an independent issuer`, async (t) => {
      const fixture = await issuanceFixture(t, representation),
        source = fixture.makeIssuer(),
        certificate = await source.issue(),
        key = boundary === 'key' ? c.generate('ml-dsa-87') : fixture.issuerKey,
        destinationScope = {
          ...fixture.issuanceScope,
          ...(boundary === 'issuer' ? { issuerID: '32473.11' } : {}),
          ...(boundary === 'domain' ? { trustDomainID: c.random() } : {}),
          issuerKeyID: c.keyID(key.publicKey),
          ...(boundary === 'representation'
            ? { representation: representation === 'X509' ? 'MTC' : 'X509' }
            : {}),
        },
        destination = fixture.makeIssuer(destinationScope, key);
      source.validate(certificate);
      assert.notEqual(source.journal, destination.journal);
      await assert.rejects(
        async () => {
          const replayed = await destination.issue();
          destination.validate(replayed);
          return replayed;
        },
        /ISSUANCE_SCOPE|ISSUANCE_AUTHORIZATION|MTC_REGISTRATION_AUTHORITY/,
        'An identical signed RAR must not authorize a different issuance scope',
      );
    });
  }

  for (const [boundary, reason] of [
    ['missing resolver', 'AUTHORITY_RESOLVER_REQUIRED'],
    ['wrong RA role', 'AUTHORITY_ROLE'],
    ['wrong RA scope', 'AUTHORITY_SCOPE'],
    ['stale authority status', 'AUTHORITY_STATUS_STALE'],
  ])
    test(`${representation} issuance rejects ${boundary} before accepting a signed RAR`, async (t) => {
      const f = await issuanceFixture(t, representation),
        at = c.now(),
        authorityResolver =
          boundary === 'missing resolver'
            ? undefined
            : exampleAuthorityResolver({
                trustDomainID: f.issuanceScope.trustDomainID,
                at: boundary === 'stale authority status' ? at - 3600 : at,
                nextUpdate: boundary === 'stale authority status' ? at - 1 : at + 3600,
                authorities: [
                  {
                    certificate: f.raCertificate,
                    roles: [
                      boundary === 'wrong RA role' ? 'PERMIT_AUTHORITY' : 'REGISTRATION_AUTHORITY',
                    ],
                    ...(boundary === 'wrong RA scope'
                      ? {
                          scopes: [
                            {
                              trustDomainID: f.issuanceScope.trustDomainID,
                              issuerID: '32473.99',
                            },
                          ],
                        }
                      : {}),
                  },
                  {
                    mode: 'RAW_KEY',
                    publicKeyDER: c.spki(f.issuerKey.publicKey),
                    roles: ['ISSUER'],
                    knownAt: at - 60,
                    validFrom: at - 60,
                    validUntil: at + 86400,
                  },
                ],
              }),
        issuer = f.makeIssuer(f.issuanceScope, f.issuerKey, { authorityResolver });
      await assert.rejects(async () => issuer.issue(), { code: reason });
    });

  test(`${representation} issuer authority certificate must identify the actual signing key`, async (t) => {
    const f = await issuanceFixture(t, representation),
      authorityResolver = exampleAuthorityResolver({
        trustDomainID: f.issuanceScope.trustDomainID,
        authorities: [
          {
            certificate: f.raCertificate,
            roles: ['REGISTRATION_AUTHORITY', 'ISSUER'],
          },
        ],
      }),
      issuer = f.makeIssuer(f.issuanceScope, f.issuerKey, {
        authorityResolver,
        issuerCertificate: f.raCertificate,
      });
    assert.notDeepEqual(
      c.keyID(p.parseCertificate(f.raCertificate).publicKey),
      f.issuanceScope.issuerKeyID,
    );
    await assert.rejects(
      async () => issuer.issue(),
      /ISSUANCE_SCOPE|AUTHORITY_IDENTITY|ISSUER.*BINDING/,
    );
  });
}

async function documentFixture(t, { expiredPermitAuthority = false, timestamp } = {}) {
  const makeJournal = journalsFor(t),
    journal = makeJournal(),
    ca = c.generate('ml-dsa-87'),
    documentKey = c.generate('ml-dsa-87'),
    raKey = c.generate('ml-dsa-87'),
    permitKey = c.generate('ml-dsa-87'),
    receiptKey = c.generate('ml-dsa-87'),
    statusKey = c.generate('ml-dsa-87'),
    at = c.now(),
    controlCertificate = (key, serial, expired = false) =>
      p.issueCertificate(
        {
          publicKey: key.publicKey,
          serial,
          issuer: p.name('Synthetic document CA'),
          subject: p.name('Synthetic control authority ' + serial),
          profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
          ...(expired ? { notBefore: at - 3600, notAfter: at - 60 } : {}),
        },
        ca.privateKey,
      ),
    raCertificate = controlCertificate(raKey, 1),
    permitCertificate = controlCertificate(permitKey, 2, expiredPermitAuthority),
    receiptCertificate = controlCertificate(receiptKey, 3),
    statusCertificate = controlCertificate(statusKey, 4),
    trustDomainID = c.random(),
    subjectID = c.random(),
    policy = {
      schemaVersion: 1,
      activationMode: 'HUMAN_WEBAUTHN',
      allowedOrigins: ['https://document.example'],
      allowedProfiles: [profileID],
      rpID: 'document.example',
      audience: 'synthetic-document-signer',
      maxActivationLifetime: 120,
      requireTrustedTime: true,
      documentEvidence: {
        profile: DOCUMENT_EVIDENCE_PROFILE,
        organizationAuthorization: false,
      },
    },
    policyHash = c.H('SignaturePolicy', policy),
    csr = createCSR({
      subject: p.name('Synthetic document subject'),
      publicKey: documentKey.publicKey,
      privateKey: documentKey.privateKey,
    }),
    issuanceScope = {
      trustDomainID,
      issuerID: '32473.10',
      issuerKeyID: c.keyID(ca.publicKey),
      representation: 'MTC',
    },
    ra = new RegistrationAuthority({
      journal,
      certificate: raCertificate,
      privateKey: raKey.privateKey,
      approve: async () => ({ approved: true }),
    }),
    rar = await ra.authorize({
      csr,
      subjectID,
      profileID,
      policyHash,
      identityEvidenceHash: c.H('SyntheticIdentity', { subjectID }),
      issuanceScope,
    }),
    members = [0, 1, 2].map((i) => ({
      id: '32473.' + (20 + i),
      operatorID: 'synthetic-document-mirror-' + i,
      ...c.generate('ml-dsa-87'),
    })),
    mirrors = members.map(
      (member) =>
        new Mirror({ journal: makeJournal(), id: member.id, privateKey: member.privateKey }),
    ),
    mtc = {
      caID: issuanceScope.issuerID,
      caPublicKey: ca.publicKey,
      members,
      threshold: 2,
      policyHash,
      rtmHash: c.H('SyntheticRTM', { trustDomainID, policyHash }),
      membershipEpoch: 1,
      revokedRanges: [],
    },
    authorities = [
      { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
      { certificate: permitCertificate, roles: ['PERMIT_AUTHORITY'] },
      { certificate: receiptCertificate, roles: ['RECEIPT_AUTHORITY'] },
      { certificate: statusCertificate, roles: ['STATUS_AUTHORITY'] },
      {
        mode: 'RAW_KEY',
        publicKeyDER: c.spki(ca.publicKey),
        roles: ['ISSUER'],
        knownAt: at - 60,
        validFrom: at - 60,
        validUntil: at + 86400,
      },
      ...members.map((member) => ({
        mode: 'RAW_KEY',
        publicKeyDER: c.spki(member.publicKey),
        roles: ['COSIGNER'],
        knownAt: at - 60,
        validFrom: at - 60,
        validUntil: at + 86400,
      })),
    ],
    authorityResolver = exampleAuthorityResolver({ trustDomainID, authorities, at }),
    issuer = new MTCIssuer({
      ...mtc,
      journal,
      raCertificate,
      privateKey: ca.privateKey,
      logNumber: 1,
      mirrors,
      allowedProfiles: [profileID],
      issuanceScope,
      authorityResolver,
    }),
    certificate = await issuer.issue({ csr, rar }),
    cert = p.parseCertificate(certificate),
    document = Buffer.from('Synthetic document authority lifecycle regression'),
    // One clock read: SIM and activation windows must not straddle a second boundary.
    issuedAt = c.now(),
    sim = {
      schemaVersion: 1,
      trustDomainID,
      transactionID: c.random(),
      subjectID,
      profileID,
      keyID: c.keyID(documentKey.publicKey),
      certificateID: cert.certificateID,
      certificateRepresentationHash: cert.representationHash,
      container: 'CMS',
      adapterID: 'certconcord-cms-v1',
      documents: [
        {
          documentID: c.random(),
          mediaType: 'text/plain',
          digestAlgorithm: 'SHA-512',
          digest: c.sha512(document),
          scope: 'CMS_CONTENT',
          displayName: 'Synthetic document',
        },
      ],
      purpose: 'DOCUMENT_SIGN',
      origin: 'https://document.example',
      policyHash,
      issuedAt,
      expiresAt: issuedAt + 120,
      nonce: c.random(),
      displayText: 'Approve synthetic document',
    },
    prepared = p.prepareCMS({
      content: document,
      certificate,
      detached: true,
      context: {
        schemaVersion: 1,
        trustDomainID,
        profileID,
        container: 'CMS',
        adapterID: sim.adapterID,
      },
      simHash: c.H('SIM', sim),
      policyHash,
    }),
    activation = activationContext({
      trustDomainID,
      tbsKind: 'CMS_SIGNED_ATTRS_DER',
      tbs: prepared.tbs,
      publicKey: documentKey.publicKey,
      simHash: c.H('SIM', sim),
      certificateID: cert.certificateID,
      certificateRepresentationHash: cert.representationHash,
      transactionID: sim.transactionID,
      policyHash,
      origin: sim.origin,
      rpID: policy.rpID,
      audience: policy.audience,
      issuedAt,
      serverNonce: c.unb64u(journal.issueNonce('activation')),
    }),
    proof = exampleAssertion({
      challenge: c.H('ActivationContext', activation),
      origin: sim.origin,
      rpID: policy.rpID,
      keyID: sim.keyID,
      subjectID,
    }),
    { permit, activationEvidence } = authorizeHumanActivation({
      ...proof,
      activation,
      policy,
      sim,
      journal,
      permitCertificate,
      permitKey: permitKey.privateKey,
    }),
    backend = new SoftwareProvider(new Map([['document', documentKey]])),
    gateway = new SigningGateway({
      journal,
      permitCertificate,
      receiptCertificate,
      receiptKey: receiptKey.privateKey,
      audience: policy.audience,
      backend,
      authorityResolver,
      authorize: async () => true,
    });
  const pack = (executed) => {
    const status = p.signCMS(
        {
          content: c.D('CertificateStatus', {
            schemaVersion: 1,
            trustDomainID,
            certificateID: cert.certificateID,
            scope: 'CERTIFICATE',
            status: 'GOOD',
            publishedAt: c.now(),
            nextUpdate: c.now() + 3600,
          }),
          certificate: statusCertificate,
        },
        statusKey.privateKey,
      ),
      tsa = timestamp ?? exampleTimestamp(journal),
      bundle = createSignaturePackage({
        document,
        certificate,
        sim,
        policy,
        permit,
        receipt: executed.receipt,
        status,
        cms: prepared.finish(executed.signature),
        registrationAuthorization: rar,
        activationEvidence,
        documentEvidence: { DocumentTimestamp: tsa.issue },
      }),
      trust = {
        mtc,
        permitCertificate,
        receiptCertificate,
        statusCertificate,
        expectedPolicy: policy,
        trustDomainID,
        raCertificate,
        timestamp: tsa.trust,
        issuanceScope,
        authorityResolver: exampleAuthorityResolver({
          trustDomainID,
          authorities: [
            ...authorities,
            { certificate: tsa.trust.certificate, roles: ['TIMESTAMP_AUTHORITY'] },
          ],
        }),
      };
    return { bundle, trust };
  };
  return {
    permitCertificate,
    activation,
    backend,
    execute: () => gateway.execute({ permit, tbs: prepared.tbs, keyRef: 'document' }),
    pack,
    // Construct a cryptographically authentic negative artifact independently
    // of gateway acceptance so offline verification remains a separate boundary.
    invalidAuthorityArtifact: () => {
      const signature = c.sign(prepared.tbs, documentKey.privateKey),
        receipt = p.signCMS(
          {
            content: c.D('ExecutionReceipt', {
              schemaVersion: 1,
              operationID: activation.operationID,
              activationHash: c.H('ActivationContext', activation),
              permitHash: c.sha512(permit),
              keyID: activation.keyID,
              tbsHash: activation.tbsHash,
              signatureHash: c.sha512(signature),
              executedAt: c.now(),
              provider: backend.id,
            }),
            certificate: receiptCertificate,
          },
          receiptKey.privateKey,
        );
      return pack({ signature, receipt });
    },
  };
}

test('MTC WebAuthn document accepts a current permit authority and trusted timestamp', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const fixture = await documentFixture(t),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    result = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(bundle));
  assert.equal(result.overall, 'VALID');
  assert.equal(result.certificateTrust, 'VALID');
  assert.equal(result.activation, 'EVIDENCE_VERIFIED');
  assert.equal(result.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
  assert.equal(result.time, 'TRUSTED_PROOF_OF_EXISTENCE');
  assert.equal(
    verifyMTC(bundle.objects.find((o) => o.type === 'Certificate').payload, trust.mtc).mode,
    'STANDALONE',
  );
});

const declaredStatus =
  (...evidenceAlgorithms) =>
  () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms });

test('the post-quantum subset reports a valid classical document timestamp as UNSUPPORTED', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const subset = { postQuantumSubset: POST_QUANTUM_SUBSET };
  const classical = classicalTimestampAuthority({ accuracySeconds: 0 }),
    fixture = await documentFixture(t, {
      timestamp: {
        issue: (imprint) => classical.issue(imprint),
        trust: { ...classical.trust, status: () => true },
      },
    }),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    verify = (timestamp) =>
      createVerifier({ format: 'CMS', trust: { ...trust, timestamp } }).verify(c.dcbor(bundle));
  const accepted = verify(trust.timestamp);
  assert.equal(accepted.overall, 'VALID');
  assert.equal(accepted.time, 'TRUSTED_PROOF_OF_EXISTENCE');
  const refused = verify({ ...trust.timestamp, ...subset });
  assert.equal(refused.overall, 'UNSUPPORTED');
  assert.equal(refused.reason, 'PQ_SUBSET_CLASSICAL_TIMESTAMP');
  assert.deepEqual(refused.dimensions.time, {
    overall: 'UNSUPPORTED',
    reason: 'PQ_SUBSET_CLASSICAL_TIMESTAMP',
  });
  // An INVALID time check still outranks the subset result.
  const lapsed = verify({ ...trust.timestamp, ...subset, status: () => false });
  assert.equal(lapsed.overall, 'INVALID');
  assert.equal(lapsed.reason, 'DOCUMENT_TIMESTAMP_STATUS');
  // The ML-DSA document timestamp keeps the post-quantum path under the same flag, with a
  // status decision that declares ML-DSA status evidence.
  const selected = await documentFixture(t),
    pq = selected.pack(await selected.execute()),
    result = createVerifier({
      format: 'CMS',
      trust: {
        ...pq.trust,
        timestamp: { ...pq.trust.timestamp, ...subset, status: declaredStatus('ML-DSA-87') },
      },
    }).verify(c.dcbor(pq.bundle));
  assert.equal(result.overall, 'VALID');
  assert.equal(result.time, 'TRUSTED_PROOF_OF_EXISTENCE');
});

test('the post-quantum subset requires a declared ML-DSA status for the document TSA', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const subset = { postQuantumSubset: POST_QUANTUM_SUBSET },
    fixture = await documentFixture(t),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    verify = (status, flag = subset) =>
      createVerifier({
        format: 'CMS',
        trust: { ...trust, timestamp: { ...trust.timestamp, ...flag, status } },
      }).verify(c.dcbor(bundle)),
    decided = (overall, reason, evidenceAlgorithms) => () => ({
      overall,
      reason,
      ...(evidenceAlgorithms ? { evidenceAlgorithms } : {}),
    });
  // [status decision, without the subset, with the subset]
  for (const [status, off, on] of [
    [() => true, 'VALID', 'INDETERMINATE PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED'],
    [decided('VALID', 'TSA_STATUS_GOOD'), 'VALID', 'INDETERMINATE PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED'],
    [decided('VALID', 'TSA_STATUS_GOOD', ['ML-DSA-87']), 'VALID', 'VALID'],
    [decided('VALID', 'TSA_STATUS_GOOD', ['ECDSA']), 'VALID', 'UNSUPPORTED PQ_SUBSET_CLASSICAL_STATUS'],
    [decided('INVALID', 'AUTHORITY_REVOKED', ['RSA']), 'INVALID AUTHORITY_REVOKED', 'INVALID AUTHORITY_REVOKED'],
    [() => false, 'INVALID DOCUMENT_TIMESTAMP_STATUS', 'INVALID DOCUMENT_TIMESTAMP_STATUS'],
  ]) {
    for (const [flag, expected] of [
      [{}, off],
      [subset, on],
    ]) {
      const result = verify(status, flag);
      assert.equal(
        result.overall === 'VALID' ? 'VALID' : `${result.overall} ${result.reason}`,
        expected,
      );
    }
  }
  const undeclared = verify(() => true);
  assert.deepEqual(undeclared.dimensions.time, {
    overall: 'INDETERMINATE',
    reason: 'PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED',
  });
});

test('a classical document timestamp under the subset outranks later INDETERMINATE and yields to INVALID', async (t) => {
  const subset = { postQuantumSubset: POST_QUANTUM_SUBSET };
  const classical = classicalTimestampAuthority({ accuracySeconds: 0 }),
    fixture = await documentFixture(t, {
      timestamp: {
        issue: (imprint) => classical.issue(imprint),
        trust: { ...classical.trust, status: () => true },
      },
    }),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    selectedTrust = (flag, role, decide) => ({
      ...trust,
      timestamp: { ...trust.timestamp, ...flag },
      authorityResolver: (query) =>
        query.role === role ? decide(query) : trust.authorityResolver(query),
    }),
    verify = (...selection) =>
      createVerifier({ format: 'CMS', trust: selectedTrust(...selection) }).verify(
        c.dcbor(bundle),
      ),
    direct = (...selection) => {
      try {
        verifySignaturePackage(bundle, selectedTrust(...selection));
        return 'VALID';
      } catch (error) {
        const { overall, reason } = verificationOutcome(error);
        return `${overall} ${reason}`;
      }
    };
  // The TSA authority is resolved after the time block. A resolver that cannot answer for it
  // no longer surfaces ahead of the subset result.
  const offline = () => {
    throw new VerificationError('TSA_AUTHORITY_OFFLINE', 'INDETERMINATE', 'time');
  };
  assert.equal(direct({}, 'TIMESTAMP_AUTHORITY', offline), 'INDETERMINATE TSA_AUTHORITY_OFFLINE');
  assert.equal(
    direct(subset, 'TIMESTAMP_AUTHORITY', offline),
    'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP',
  );
  const refused = verify(subset, 'TIMESTAMP_AUTHORITY', offline);
  assert.equal(refused.overall, 'UNSUPPORTED');
  assert.equal(refused.reason, 'PQ_SUBSET_CLASSICAL_TIMESTAMP');
  // An INVALID issuer authority, decided outside the document evidence, still wins.
  const revoked = () => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' });
  for (const flag of [{}, subset]) {
    const result = verify(flag, 'ISSUER', revoked);
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, 'AUTHORITY_REVOKED');
    assert.equal(direct(flag, 'ISSUER', revoked), 'INVALID AUTHORITY_REVOKED');
  }
});

// K1-S1: a classical evidence-record layer covered by a later ML-DSA layer moves only the ERS
// preservation result to T_r. The DOCUMENT timestamp and the original proof, which supplies the
// existence time compared with the signing window, keep the strict subset rule.
test('a covered classical evidence-record layer leaves the document and its signing window strict', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const subset = { postQuantumSubset: POST_QUANTUM_SUBSET };
  const classical = classicalTimestampAuthority({ accuracySeconds: 0 }),
    fixture = await documentFixture(t, {
      timestamp: {
        issue: (imprint) => classical.issue(imprint),
        trust: { ...classical.trust, status: () => true },
      },
    }),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    originalBytes = c.dcbor(bundle),
    start = c.now();
  // The DOCUMENT path: the classical document timestamp is still refused under the subset.
  const documentResult = createVerifier({
    format: 'CMS',
    trust: { ...trust, timestamp: { ...trust.timestamp, ...subset } },
  }).verify(originalBytes);
  assert.equal(`${documentResult.overall} ${documentResult.reason}`, 'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP');
  // An evidence record over the same bytes: classical first, then an ML-DSA-65 renewal.
  let clock = start;
  const pq = selectedTimestampAuthority({ at: start, clock: () => clock, accuracySeconds: 0 }),
    record = await renewERS(
      await createERS(originalBytes, { tsa: async (h) => classical.issue(h) }),
      originalBytes,
      {
        tsa: async (h) => {
          clock = start + 20;
          return pq.issue(h);
        },
      },
    ),
    K = start + 30,
    declared = () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-87'] });
  const preservationPolicy = (flag) => ({
    dataValidUntil: K + 600,
    hashValidUntil: { [p.OID.sha512]: K + 600 },
    resolveTimestamp: (token) => ({
      ...(Buffer.from(token).includes(pq.certificate) ? pq.trust : classical.trust),
      validUntil: K + 600,
      status: flag.postQuantumSubset ? declared : () => true,
      ...flag,
    }),
  });
  const preserved = (flag) =>
    verifyPreservedDocument({
      format: 'CMS',
      originalBytes,
      evidenceRecord: record,
      historicalTrust: trust,
      currentTrust: trust,
      authorityResolver: trust.authorityResolver,
      historicalKnowledgeTime: K,
      currentKnowledgeTime: K,
      preservationPolicy: preservationPolicy(flag),
    });
  const off = preserved({}),
    on = preserved(subset),
    direct = verifyERSPreservation(record, originalBytes, { ...preservationPolicy(subset), at: K });
  assert.equal(off.preservation.overall, 'VALID');
  assert.equal(off.originalProof.overall, 'VALID');
  const T0 = off.preservation.proofOfExistenceUpperBound;
  assert.equal(off.originalProof.proofOfExistenceUpperBound, T0);
  // Under the subset the preservation result is VALID at T_r, after T_0.
  assert.equal(on.preservation.overall, 'VALID');
  assert.equal(on.preservation.proofOfExistenceUpperBound, start + 20);
  assert.equal(direct.proofOfExistenceUpperBound, start + 20);
  assert(start + 20 > T0);
  // The original proof, and so every comparison of P with the signing window, stays strict.
  assert.equal(`${on.originalProof.overall} ${on.originalProof.reason}`, 'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP');
  assert.notEqual(on.overall, 'VALID');
});

// K3-2: an MTC cosigner policy that no member set can satisfy is missing trust input.
test('an unreachable MTC cosigner policy is INDETERMINATE through the SDK', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const fixture = await documentFixture(t),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    verify = (mtc) =>
      createVerifier({ format: 'CMS', trust: { ...trust, mtc: { ...trust.mtc, ...mtc } } }).verify(
        c.dcbor(bundle),
      );
  assert.equal(verify({}).overall, 'VALID');
  for (const change of [{ members: [], threshold: 1 }, { threshold: trust.mtc.members.length + 1 }]) {
    const result = verify(change);
    assert.equal(`${result.overall} ${result.reason}`, 'INDETERMINATE MTC_INDEPENDENT_POLICY_REQUIRED');
    assert.deepEqual(result.dimensions.transparency, {
      overall: 'INDETERMINATE',
      reason: 'MTC_INDEPENDENT_POLICY_REQUIRED',
    });
  }
  const malformed = verify({ members: [], threshold: 0 });
  assert.equal(`${malformed.overall} ${malformed.reason}`, 'INVALID MTC_POLICY');
  // A cosigner rule the verifier does not apply reaches it and is refused, not dropped.
  const [first, ...others] = trust.mtc.members;
  for (const change of [
    { independentThreshold: 1, failureBound: 0 },
    { keyStateTime: '1' },
    { cosignatureTimeEvidence: [] },
    { members: [{ ...first, compromisedAt: '1' }, ...others] },
    { members: [{ ...first, keyNotBefore: '0', keyNotAfter: '1' }, ...others] },
  ]) {
    const result = verify(change);
    assert.equal(`${result.overall} ${result.reason}`, 'UNSUPPORTED MTC_COSIGNER_RULE_UNSUPPORTED');
  }
});

test('gateway rejects an expired permit authority before invoking the document signer', async (t) => {
  const fixture = await documentFixture(t, { expiredPermitAuthority: true }),
    signer = t.mock.method(fixture.backend, 'sign');
  assert(p.parseCertificate(fixture.permitCertificate).notAfter < fixture.activation.issuedAt);
  await assert.rejects(fixture.execute, /AUTHORITY_(EXPIRED|VALIDITY|TIME)/);
  assert.equal(signer.mock.callCount(), 0);
});

test('offline verification rejects a document authorized by an expired permit authority', async (t) => {
  const fixture = await documentFixture(t, { expiredPermitAuthority: true }),
    { bundle, trust } = fixture.invalidAuthorityArtifact(),
    result = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(bundle));
  assert(p.parseCertificate(fixture.permitCertificate).notAfter < fixture.activation.issuedAt);
  assert.equal(result.overall, 'INVALID');
  assert.match(result.reason, /^AUTHORITY_/);
});

test('MDOC offer retries after issuance allocate no other grant', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-mdoc-retry-')),
    path = join(directory, 'authority.sqlite');
  try {
    await runFoundationDemo({
      activationMode: 'HUMAN_WEBAUTHN',
      journalFactory: (name) => new Journal(name === 'authority' ? path : ':memory:'),
      onComplete: async (r) => {
        const namespaces = ['offers', 'personal-mdoc-approval', 'personal-mdoc-rar'],
          before = namespaces.map((namespace) => r.journal.list(namespace));
        // The approval keeps no bearer code; once the grant is redeemed a retry is refused.
        assert.throws(() => r.issuer.offer(r.enrollment), {
          code: 'PERSONAL_MDOC_OFFER_CONSUMED',
        });
        assert.deepEqual(
          namespaces.map((namespace) => r.journal.list(namespace)),
          before,
        );
        const reopened = new Journal(path);
        try {
          const restarted = new PersonalMdocCA({
            ...r.issuer,
            journal: reopened,
            docType: r.issuer.mdocDocType,
          });
          assert.throws(() => restarted.offer(r.enrollment), {
            code: 'PERSONAL_MDOC_OFFER_CONSUMED',
          });
          assert.deepEqual(
            namespaces.map((namespace) => reopened.list(namespace)),
            before,
          );
          const body = readControl(r.enrollment.rar, 'RegistrationAuthorization', r.ra.certificate),
            changed = issueRAR({ ...body, identityEvidenceHash: c.random(64) }, r.ra);
          assert.throws(() => restarted.offer({ ...r.enrollment, rar: changed }), {
            code: 'ISSUANCE_CONFLICT',
          });
          assert.deepEqual(
            namespaces.map((namespace) => reopened.list(namespace)),
            before,
          );
        } finally {
          reopened.close();
        }
      },
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('MDOC offer enforces signed scope and authorization lifetime before durable allocation', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  await runFoundationDemo({
    activationMode: 'HUMAN_WEBAUTHN',
    onComplete: async (r) => {
      const body = readControl(r.enrollment.rar, 'RegistrationAuthorization', r.ra.certificate),
        before = r.journal.list('personal-mdoc-approval'),
        // Exercise the relying issuer with authenticated invalid content, independently
        // of the honest RA builder's own field and lifetime checks.
        offer = (request) =>
          r.issuer.offer({
            ...r.enrollment,
            rar: p.signCMS(
              {
                content: c.D('RegistrationAuthorization', request),
                certificate: r.ra.certificate,
              },
              r.ra.privateKey,
            ),
          });
      for (const [field, value] of [
        ['trustDomainID', c.random()],
        ['issuerID', 'https://other.example/issuer'],
        ['issuerKeyID', c.random(64)],
        ['representation', 'X509'],
      ])
        assert.throws(
          () => offer({ ...body, issuanceScope: { ...body.issuanceScope, [field]: value } }),
          { code: 'ISSUANCE_SCOPE' },
          field,
        );
      const at = c.now();
      for (const [issuedAt, expiresAt] of [
        [at + 60, at + 120],
        [at - 120, at - 1],
        [at, at + 301],
      ])
        assert.throws(() => offer({ ...body, issuedAt, expiresAt }), {
          code: 'ISSUANCE_AUTHORIZATION',
        });
      const missingScope = { ...body };
      delete missingScope.issuanceScope;
      assert.throws(() => offer(missingScope), { code: 'EXPECTED_MAP' });
      assert.throws(
        () => offer({ ...body, issuanceScope: { ...body.issuanceScope, issuerAlias: 'other' } }),
        { code: 'UNKNOWN_FIELD' },
      );
      const unauthorized = new PersonalMdocCA({ ...r.issuer, authorityResolver: undefined });
      assert.throws(() => unauthorized.offer(r.enrollment), {
        code: 'AUTHORITY_RESOLVER_REQUIRED',
      });
      assert.deepEqual(r.journal.list('personal-mdoc-approval'), before);
    },
  });
});

test('offline issuer authority certificate must identify the actual certificate signer', async (t) => {
  const fixture = await documentFixture(t),
    { bundle, trust } = fixture.pack(await fixture.execute()),
    substituted = {
      ...trust,
      issuerCertificate: trust.raCertificate,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID: trust.trustDomainID,
        authorities: [
          { certificate: trust.raCertificate, roles: ['REGISTRATION_AUTHORITY', 'ISSUER'] },
          { certificate: trust.permitCertificate, roles: ['PERMIT_AUTHORITY'] },
          { certificate: trust.receiptCertificate, roles: ['RECEIPT_AUTHORITY'] },
          { certificate: trust.statusCertificate, roles: ['STATUS_AUTHORITY'] },
          { certificate: trust.timestamp.certificate, roles: ['TIMESTAMP_AUTHORITY'] },
        ],
      }),
    },
    result = createVerifier({ format: 'CMS', trust: substituted }).verify(c.dcbor(bundle));
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'ISSUER_KEY_BINDING');
});
