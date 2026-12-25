import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { runDocumentDemo } from './document-demo.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { createSignaturePackage, verifySignaturePackage } from './evidence.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { verifyPasskeyOperation, PasskeySigningService } from './passkey-credentials.mjs';
import { operationAuthorityQueries } from './control-authority.mjs';
import { Journal, SigningGateway, activationContext, issuePermit, readControl } from './state.mjs';
import { SoftwareProvider } from './providers.mjs';
import { CapabilityRegistry } from './lifecycle.mjs';
import { LandmarkPublisher, LandmarkStore } from './landmark.mjs';
import { createMTCTBS, logEntryFromTBS } from './mtc.mjs';
import { OrganizationState } from './organization-delegation-state.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { frozenLegacyCase } from './mdoc-legacy-composed-fixtures.mjs';

const REQUIRED = { code: 'CONTROL_TRUST_REQUIRED' };
const withoutPin = (trust, pin) => ({ ...trust, [pin]: undefined });
const control = (label) => {
  const key = c.generate('ml-dsa-87'),
    name = p.name(label);
  return {
    ...key,
    certificate: p.issueCertificate(
      {
        publicKey: key.publicKey,
        issuer: name,
        subject: name,
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      key.privateKey,
    ),
  };
};
// A resolver appointing one certificate as an MTC CA's ISSUER authority, with a status statement
// current at every query; REVOKED takes effect at effectiveTime.
const issuerAuthority = (certificate, status = 'GOOD', effectiveTime) => {
  const trustDomainID = c.random();
  return {
    trustDomainID,
    authorityResolver: exampleAuthorityResolver({
      trustDomainID,
      at: c.now() - 60,
      authorities: [
        {
          certificate,
          roles: ['ISSUER'],
          status: ({ authorityID, knowledgeTime }) => ({
            authorityID,
            trustDomainID,
            scope: 'AUTHORITY',
            status,
            publishedAt: knowledgeTime,
            nextUpdate: knowledgeTime + 3600,
            ...(effectiveTime === undefined ? {} : { effectiveTime }),
          }),
        },
      ],
    }),
  };
};
// A copy of a service or registry with one configured field replaced.
const replaced = (object, changes) =>
  Object.assign(Object.create(Object.getPrototypeOf(object)), object, changes);

test('a re-signed permit and receipt under another ML-DSA-87 certificate are refused without and with pins', async () => {
  let checked = false;
  await runDocumentDemo({
    onComplete: async ({ bundle, trust, timestamp }) => {
      const leaf = (type) => bundle.objects.find((o) => o.type === type).payload;
      const body = (label) =>
        readControl(
          leaf(label),
          label,
          label === 'OperationPermit' ? trust.permitCertificate : trust.receiptCertificate,
        );
      // An unappointed key with a self-signed certificate re-signs the unchanged permit and a
      // receipt bound to it. The demo TSA issues a fresh ordinary document timestamp.
      const key = c.generate('ml-dsa-87'),
        name = p.name('Unappointed control signer'),
        certificate = p.issueCertificate(
          {
            publicKey: key.publicKey,
            issuer: name,
            subject: name,
            serial: 1,
            profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
          },
          key.privateKey,
        );
      const sign = (label, value) =>
        p.signCMS({ content: c.D(label, value), certificate }, key.privateKey);
      const permit = sign('OperationPermit', body('OperationPermit'));
      const receipt = sign('ExecutionReceipt', {
        ...body('ExecutionReceipt'),
        permitHash: c.sha512(permit),
      });
      const forged = createSignaturePackage({
        document: leaf('Document'),
        certificate: leaf('Certificate'),
        registrationAuthorization: leaf('RegistrationAuthorization'),
        sim: c.decodeCBOR(leaf('SIM')),
        policy: c.decodeCBOR(leaf('SignaturePolicy')),
        permit,
        receipt,
        status: leaf('CertificateStatus'),
        cms: leaf('CMS'),
        documentEvidence: {
          OrganizationAuthorization: leaf('OrganizationAuthorization'),
          OrganizationAuthorizationStatus: leaf('OrganizationAuthorizationStatus'),
          DocumentTimestamp: (imprint) => timestamp.issue(imprint),
        },
      });
      const pinned = { ...trust, knowledgeTime: c.now() };
      assert(!c.equal(certificate, trust.permitCertificate));
      // G4a: without the pins the package is refused before any control is read.
      for (const trustInput of [
        withoutPin(withoutPin(pinned, 'permitCertificate'), 'receiptCertificate'),
        withoutPin(pinned, 'permitCertificate'),
        withoutPin(pinned, 'receiptCertificate'),
      ])
        assert.throws(() => verifySignaturePackage(forged, trustInput), REQUIRED);
      // G4b: with the pins the re-signed permit is not the pinned control certificate.
      assert.throws(() => verifySignaturePackage(forged, pinned), {
        code: 'CERTIFICATE_REPRESENTATION',
      });
      assert.equal(verifySignaturePackage(bundle, trust).overall, 'VALID_UNDER_POLICY');
      checked = true;
    },
  });
  assert(checked);
});

test('the native mdoc package verifier requires both control pins', (t) => {
  // The capture time, after the tier A deadline of the saved ES256 evidence (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const { bundle, trust, expected } = frozenLegacyCase('direct-mdl');
  assert.throws(
    () => verifyMdocSignaturePackage(bundle, trust),
    (error) => error.code === expected.reason && error.overall === expected.overall,
  );
  for (const pin of ['permitCertificate', 'receiptCertificate'])
    assert.throws(() => verifyMdocSignaturePackage(bundle, withoutPin(trust, pin)), REQUIRED);
});

test('the passkey operation verifier requires both control pins', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const { evidence, trust } = await runPasskeyDemo();
  assert.equal(verifyPasskeyOperation(evidence, trust).cryptographicValidity, 'VALID');
  for (const pin of ['permitCertificate', 'receiptCertificate'])
    assert.throws(() => verifyPasskeyOperation(evidence, withoutPin(trust, pin)), REQUIRED);
});

test('operation authority queries and control reads fail closed without a pin', () => {
  const key = c.generate('ml-dsa-87'),
    name = p.name('Control pin test authority'),
    certificate = p.issueCertificate(
      { publicKey: key.publicKey, issuer: name, subject: name, serial: 1 },
      key.privateKey,
    );
  const scope = { trustDomainID: c.random() };
  const pins = { permitCertificate: certificate, receiptCertificate: certificate };
  assert.deepEqual(
    operationAuthorityQueries(pins, scope, 1, 2).map((query) => query.role),
    ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY'],
  );
  for (const pin of ['permitCertificate', 'receiptCertificate'])
    assert.throws(() => operationAuthorityQueries(withoutPin(pins, pin), scope, 1, 2), REQUIRED);
  const envelope = p.signCMS(
    { content: c.D('OperationPermit', { schemaVersion: 1 }), certificate },
    key.privateKey,
  );
  assert.equal(readControl(envelope, 'OperationPermit', certificate).schemaVersion, 1);
  assert.throws(() => readControl(envelope, 'OperationPermit', undefined), REQUIRED);
});

test('the signing gateway refuses a permit without the receipt pin before signing', async () => {
  const journal = new Journal(),
    holder = c.generate('ml-dsa-87'),
    permitControl = control('Gateway permit authority'),
    receiptControl = control('Gateway receipt authority'),
    trustDomainID = c.random(),
    tbs = Buffer.from('Synthetic gateway TBS'),
    provider = new SoftwareProvider(new Map([['document-key', holder]]));
  let signCalls = 0;
  const sign = provider.sign.bind(provider);
  provider.sign = async (input) => {
    signCalls++;
    return sign(input);
  };
  const options = {
    journal,
    permitCertificate: permitControl.certificate,
    receiptCertificate: receiptControl.certificate,
    receiptKey: receiptControl.privateKey,
    audience: 'test-gateway',
    backend: provider,
    authorize: async () => true,
    authorityResolver: exampleAuthorityResolver({
      trustDomainID,
      authorities: [
        { certificate: permitControl.certificate, roles: ['PERMIT_AUTHORITY'] },
        { certificate: receiptControl.certificate, roles: ['RECEIPT_AUTHORITY'] },
      ],
    }),
  };
  const permitFor = () => {
    const activation = activationContext({
      trustDomainID,
      tbs,
      publicKey: holder.publicKey,
      simHash: c.random(64),
      certificateID: c.random(64),
      certificateRepresentationHash: c.random(64),
      transactionID: c.random(),
      policyHash: c.random(64),
      origin: 'https://example.org',
      rpID: 'example.org',
      audience: 'test-gateway',
    });
    return issuePermit(activation, {
      certificate: permitControl.certificate,
      privateKey: permitControl.privateKey,
      activationEvidenceHash: c.random(64),
      proofMode: 'HUMAN_WEBAUTHN',
    });
  };
  try {
    await assert.rejects(
      new SigningGateway(withoutPin(options, 'receiptCertificate')).execute({
        permit: permitFor(),
        tbs,
        keyRef: 'document-key',
      }),
      REQUIRED,
    );
    assert.equal(signCalls, 0);
    const result = await new SigningGateway(options).execute({
      permit: permitFor(),
      tbs,
      keyRef: 'document-key',
    });
    assert(readControl(result.receipt, 'ExecutionReceipt', receiptControl.certificate));
    assert.equal(signCalls, 1);
  } finally {
    journal.close();
  }
});

test('passkey service checks and binding changes require their pins', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  let checked = false;
  await runPasskeyDemo({
    onComplete: async ({ journal, registry, service, raControl, bindingID, evidence }) => {
      const input = { bindingID, permit: evidence.permit, tbs: evidence.tbs };
      await assert.rejects(
        replaced(service, { receiptCertificate: undefined }).check(input),
        REQUIRED,
      );
      await assert.rejects(
        replaced(service, { permitCertificate: undefined }).check(input),
        REQUIRED,
      );
      await service.check(input);
      const authorization = p.signCMS(
        {
          content: c.D('PasskeyBindingChange', {
            schemaVersion: 1,
            bindingID,
            revision: journal.get('passkey-enrollment', c.b64u(bindingID)).revision,
            trustDomainID: registry.trustDomainID,
            policyHash: registry.policyHash,
            status: 'SUSPENDED',
            reason: 'SYNTHETIC_HOLD',
            issuedAt: c.now(),
            expiresAt: c.now() + 60,
          }),
          certificate: raControl.certificate,
        },
        raControl.privateKey,
      );
      assert.throws(
        () =>
          replaced(registry, { registrationAuthorityCertificate: undefined }).change({
            authorization,
          }),
        REQUIRED,
      );
      assert.throws(
        () => replaced(registry, { authorityResolver: undefined }).change({ authorization }),
        { code: 'AUTHORITY_RESOLVER_REQUIRED' },
      );
      assert.equal(journal.get('passkey-enrollment', c.b64u(bindingID)).value.state, 'ACTIVE');
      registry.change({ authorization });
      assert.equal(journal.get('passkey-enrollment', c.b64u(bindingID)).value.state, 'SUSPENDED');
      checked = true;
    },
  });
  assert(checked);
});

test('capability revocation requires its pinned certificate and registration authority', () => {
  const journal = new Journal(),
    authority = control('Capability revocation authority'),
    trustDomainID = c.random(),
    registration = { credentialID: c.random() },
    id = c.b64u(registration.credentialID),
    record = { credentialIDHash: c.sha256(registration.credentialID), epoch: 0, status: 'ACTIVE' },
    options = {
      journal,
      certificate: authority.certificate,
      trustDomainID,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID,
        authorities: [{ certificate: authority.certificate, roles: ['REGISTRATION_AUTHORITY'] }],
      }),
    };
  try {
    journal.put('capability', id, record);
    const authorization = p.signCMS(
      {
        content: c.D('CapabilityRevocation', {
          credentialIDHash: record.credentialIDHash,
          epoch: 0,
          expiresAt: c.now() + 60,
        }),
        certificate: authority.certificate,
      },
      authority.privateKey,
    );
    const revoke = (changes) =>
      new CapabilityRegistry({ ...options, ...changes }).revoke(registration, { authorization });
    assert.throws(() => revoke({ certificate: undefined }), REQUIRED);
    assert.throws(() => revoke({ authorityResolver: undefined }), {
      code: 'AUTHORITY_RESOLVER_REQUIRED',
    });
    assert.equal(journal.get('capability', id).value.status, 'ACTIVE');
    revoke({});
    assert.equal(journal.get('capability', id).value.status, 'REVOKED');
  } finally {
    journal.close();
  }
});

test('a landmark store requires a pinned distribution certificate', () => {
  const ca = control('Landmark distribution'),
    options = {
      journal: new Journal(),
      caID: '32473.1',
      logNumber: 1,
      caPublicKey: ca.publicKey,
      members: [],
      threshold: 1,
      policyHash: c.random(64),
      rtmHash: c.random(64),
      membershipEpoch: 1,
    };
  try {
    assert.throws(() => new LandmarkStore(options), REQUIRED);
    assert.throws(() => new LandmarkStore({ ...options, certificate: ca.certificate }), REQUIRED);
    assert.equal(
      new LandmarkStore({
        ...options,
        certificate: ca.certificate,
        ...issuerAuthority(ca.certificate),
      }).certificate.length,
      ca.certificate.length,
    );
  } finally {
    options.journal.close();
  }
});

test('a landmark distribution whose pinned signer is a revoked ISSUER authority is rejected', async () => {
  const ca = control('Landmark distribution'),
    T = c.now(),
    caID = '32473.1',
    logNumber = 1,
    policyHash = c.random(64),
    rtmHash = c.random(64);
  const entries = [0, 1].map((index) =>
    logEntryFromTBS(
      createMTCTBS(
        {
          publicKey: c.generate('ml-dsa-65').publicKey,
          subject: p.name(`Synthetic landmark subject ${index}`),
          notBefore: T - 60,
          notAfter: T + 600,
          profileID: 'CERTCONCORD-PERSON-SIGN-v1',
        },
        { caID, logNumber, index },
      ),
    ),
  );
  const sequence = [
    { number: 0, size: 0, expiry: 0 },
    { number: 1, size: 2, expiry: T + 1000 },
  ];
  const envelope = await new LandmarkPublisher({
    journal: {
      get: () => ({ value: { sequence }, revision: 0 }),
      put() {},
      transaction: (f) => f(),
    },
    caID,
    logNumber,
    caKey: ca.privateKey,
    certificate: ca.certificate,
    mirrors: [],
    policyHash,
    rtmHash,
    membershipEpoch: 1,
  }).publish(entries);
  // The distribution is issued at the publisher's own time, which can be later than T.
  const at = c.now();
  const accept = (authority) => {
    const journal = new Journal();
    try {
      return new LandmarkStore({
        journal,
        certificate: ca.certificate,
        ...authority,
        caID,
        logNumber,
        caPublicKey: ca.publicKey,
        members: [],
        threshold: 0,
        policyHash,
        rtmHash,
        membershipEpoch: 1,
      }).accept(envelope, { at }).length;
    } finally {
      journal.close();
    }
  };
  assert.ok(accept(issuerAuthority(ca.certificate)) > 0);
  assert.throws(() => accept(issuerAuthority(ca.certificate, 'REVOKED', T - 10)), {
    code: 'AUTHORITY_REVOKED',
  });
  // A resolver that never appointed the distribution certificate is not an authority.
  assert.throws(() => accept(issuerAuthority(control('Other issuer').certificate)), {
    code: 'AUTHORITY_MISSING',
  });
});

test('an execution binding under an unpinned certificate does not select stored execution state', () => {
  const pinned = control('Execution binding authority'),
    rogue = control('Unpinned execution binding signer'),
    domain = c.random(),
    journal = new Journal();
  const body = { trustDomainID: domain, providerID: 'provider-1', keyID: c.random(64) };
  const signed = (signer) =>
    p.signCMS(
      { content: c.D('ExecutionBinding', body), certificate: signer.certificate },
      signer.privateKey,
    );
  try {
    journal.put(
      'organization-delegation-execution',
      c.b64u(c.H('OrganizationExecutionState', body)),
      { observations: [{ status: 'REVOKED', semanticHash: c.random(64) }] },
    );
    const state = new OrganizationState(journal, domain),
      context = (executionCurrent) => ({
        knowledgeTime: c.now(),
        controlTrust: [
          {
            certificate: pinned.certificate,
            purpose: 'ORGANIZATION_DELEGATION_EXECUTION_BINDING',
          },
        ],
        credentialTrust: {},
        statusMaterial: [],
        executionCurrent,
      });
    const executions = (signer) => [
      state.load(context(null), { binding: { cms: signed(signer) } }).state.executions.length,
      state.load(context({ binding: signed(signer), observedAt: c.now() })).state.executions.length,
    ];
    assert.deepEqual(executions(rogue), [0, 0]);
    assert.deepEqual(executions(pinned), [1, 1]);
  } finally {
    journal.close();
  }
});
