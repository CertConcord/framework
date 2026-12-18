import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { H, dcbor, decodeCBOR, generate, random } from './core.mjs';
import { coseJWK, decode, embedded, encode, get, unembed } from './cose.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { readControl } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';
import * as activationEvidence from './activation-evidence.mjs';
import { createVerifier } from './sdk/index.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { runDemo } from './demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// Each admitted transport is exercised on a real presentation: the CMS demo presents a
// separate RRA qualification credential, so its package retains the disclosed form.
const transports = Object.freeze({
  ISO_18013_7_ANNEX_C: 'annex-c',
  OPENID4VP_DC_API_JWT: 'openid4vp',
  OPENID4VP_DIRECT_POST_JWT: 'openid4vp-direct-post',
});
const PERSONAL = 'PERSONAL_MDOC';
const leaves = (bundle) => Object.fromEntries(bundle.objects.map((o) => [o.type, o.payload]));
function replaceLeaf(bundle, type, payload) {
  const objects = bundle.objects.filter((o) => o.type !== type);
  if (payload) objects.push(evidenceLeaf(type, payload));
  return createEvidencePackage(bundle.plan.profile, objects);
}
const fixtures = new Map();
function fixture(transport) {
  if (!fixtures.has(transport))
    fixtures.set(
      transport,
      runDemo({ activationMode: 'HUMAN_MDOC', presentationTransport: transports[transport] }).then(
        ({ bundle, trust, verification }) => {
          const values = leaves(bundle);
          return {
            bundle,
            trust,
            verification,
            permit: readControl(values.OperationPermit, 'OperationPermit', trust.permitCertificate),
            policy: decodeCBOR(values.SignaturePolicy),
            body: decodeCBOR(values.ActivationEvidence),
          };
        },
      ),
    );
  return fixtures.get(transport);
}
const code = (expected, failures) => (error) => {
  assert.equal(error.code, expected);
  assert.equal(verificationOutcome(error).overall, 'INVALID');
  if (failures) assert.deepEqual(error.failures, failures);
  return true;
};
const missing = (failures) => (error) => {
  assert.equal(error.code, 'ACTIVATION_QUALIFICATION_ISSUERS_MISSING');
  assert.equal(verificationOutcome(error).overall, 'INDETERMINATE');
  assert.equal(error.dimension, 'authorization');
  assert.deepEqual(error.failures, failures);
  return true;
};
function verify(f, body, options = {}) {
  return activationEvidence.verifyActivationEvidence(dcbor(body), {
    permit: f.permit,
    policy: f.policy,
    format: 'CMS',
    qualificationIssuers: f.trust.qualificationIssuers,
    ...options,
  });
}
// A permit whose commitment is recomputed for a changed body, so only the body checks decide.
function recommit(f, body, issuerAuth) {
  return {
    ...f.permit,
    activationEvidenceHash: activationEvidence.mdocActivationCommitment(body, {
      activationHash: H('ActivationContext', f.permit.activation),
      issuerAuth,
    }),
  };
}
const element = (bytes) => unembed(decode(bytes));
// The disclosed credential taken as the package PersonalMdoc: its issuerAuth, claims and
// MSO holder key are the facts an mdoc plan verifies a PERSONAL_MDOC body against.
function personalFrom(body) {
  const auth = decode(body.issuer.issuerAuth),
    mso = unembed(decode(auth[2])),
    claims = Object.fromEntries(
      body.issuer.items.map((item) => [
        get(element(item), 'elementIdentifier'),
        get(element(item), 'elementValue'),
      ]),
    );
  return {
    issuerAuth: body.issuer.issuerAuth,
    docType: body.docType,
    claims,
    holderPublicKey: createPublicKey({
      key: coseJWK(get(get(mso, 'deviceKeyInfo'), 'deviceKey')),
      format: 'jwk',
    }),
  };
}
const personalBody = (body) => ({ ...body, issuer: PERSONAL });
const syntheticItem = (name, value) =>
  encode(
    embedded(
      new Map([
        ['digestID', 99],
        ['random', random(16)],
        ['elementIdentifier', name],
        ['elementValue', value],
      ]),
    ),
  );
const withItems = (body, items) => ({ ...body, issuer: { ...body.issuer, items } });
const itemName = (bytes) => get(element(bytes), 'elementIdentifier');

for (const transport of Object.keys(transports)) {
  test(`${transport}: the disclosed form verifies and reports NOT_EVALUATED`, async () => {
    const f = await fixture(transport);
    assert.equal(f.body.schemaVersion, 2);
    assert.equal(f.body.transcript.transport, transport);
    assert.deepEqual(
      f.body.issuer.items.map(itemName).sort(),
      ['binding_epoch', 'device_binding_id', 'qualification'],
    );
    assert.deepEqual(verify(f, f.body), {
      kind: 'MDOC_PRESENTATION',
      activation: 'EVIDENCE_VERIFIED',
      activationCredential: 'PERMIT_AUTHORITY_ATTESTED',
      activationTransport: transport,
      qualificationStatus: 'NOT_EVALUATED',
    });
    for (const result of [
      f.verification,
      createVerifier({ format: 'CMS', trust: f.trust }).verify(dcbor(f.bundle)),
    ]) {
      assert.ok(['VALID', 'VALID_UNDER_POLICY'].includes(result.overall), result.reason);
      assert.equal(result.activation, 'EVIDENCE_VERIFIED');
      assert.equal(result.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
      assert.equal(result.activationTransport, transport);
      assert.equal(result.qualificationStatus, 'NOT_EVALUATED');
      assert.equal(Object.hasOwn(result, 'signatureCounters'), false);
    }
  });

  test(`${transport}: the PERSONAL_MDOC form verifies and reports COVERED_BY_PERSONAL_MDOC`, async () => {
    const f = await fixture(transport);
    const personalMdoc = personalFrom(f.body);
    assert.deepEqual(verify(f, personalBody(f.body), { format: 'MDOC', personalMdoc }), {
      kind: 'MDOC_PRESENTATION',
      activation: 'EVIDENCE_VERIFIED',
      activationCredential: 'PERMIT_AUTHORITY_ATTESTED',
      activationTransport: transport,
      qualificationStatus: 'COVERED_BY_PERSONAL_MDOC',
    });
    // The builder turns a presentation of the package's own PersonalMdoc into that form.
    const [leaf] = activationEvidence.activationEvidenceLeaves(f.body, {
      policy: f.policy,
      personalMdoc: encode(new Map([['nameSpaces', new Map()], ['issuerAuth', decode(f.body.issuer.issuerAuth)]])),
    });
    assert.equal(decodeCBOR(leaf.payload).issuer, PERSONAL);
  });

  test(`${transport}: PERSONAL_MDOC with a different issuerAuth and the form rules`, async () => {
    const f = await fixture(transport);
    const personalMdoc = personalFrom(f.body);
    const other = { ...personalMdoc, issuerAuth: encode([Buffer.alloc(3), new Map(), Buffer.alloc(1), Buffer.alloc(1)]) };
    assert.throws(
      () => verify(f, personalBody(f.body), { format: 'MDOC', personalMdoc: other }),
      code('ACTIVATION_EVIDENCE_HASH', ['ACTIVATION_EVIDENCE_HASH']),
    );
    // The disclosed form is refused when it presents the PersonalMdoc itself.
    assert.throws(
      () => verify(f, f.body, { format: 'MDOC', personalMdoc }),
      code('ACTIVATION_EVIDENCE_SHAPE'),
    );
    // A CMS plan has no PersonalMdoc.
    assert.throws(() => verify(f, personalBody(f.body)), code('ACTIVATION_EVIDENCE_SHAPE'));
    assert.throws(
      () => activationEvidence.activationEvidenceLeaves(personalBody(f.body), { policy: f.policy }),
      code('ACTIVATION_EVIDENCE_SHAPE'),
    );
  });

  test(`${transport}: an extra element, a status reference or a duplicate is malformed`, async () => {
    const f = await fixture(transport);
    const items = f.body.issuer.items;
    for (const extra of [
      syntheticItem('issuer', 'https://issuer.example'),
      syntheticItem('status', new Map([['status_list', new Map([['idx', 1], ['uri', 'https://issuer.example/status']])]])),
      syntheticItem('given_name', 'Synthetic'),
    ])
      assert.throws(
        () => verify(f, withItems(f.body, [...items.slice(0, 2), extra])),
        code('ACTIVATION_EVIDENCE_SHAPE'),
      );
    assert.throws(
      () => verify(f, withItems(f.body, [...items, syntheticItem('status', 0)])),
      code('ACTIVATION_EVIDENCE_SHAPE'),
    );
    assert.throws(
      () => verify(f, withItems(f.body, [items[0], items[0]])),
      code('ACTIVATION_EVIDENCE_SHAPE'),
    );
  });

  test(`${transport}: a missing element keeps MDOC_CLAIM_MISSING`, async () => {
    const f = await fixture(transport);
    for (const name of ['qualification', 'device_binding_id', 'binding_epoch'])
      assert.throws(
        () =>
          verify(
            f,
            withItems(
              f.body,
              f.body.issuer.items.filter((item) => itemName(item) !== name),
            ),
          ),
        code('MDOC_CLAIM_MISSING', ['MDOC_CLAIM_MISSING']),
        name,
      );
  });

  test(`${transport}: origin and transcript inputs are committed`, async () => {
    const f = await fixture(transport);
    const transcript = f.body.transcript;
    if (Object.hasOwn(transcript, 'origin')) {
      const moved = { ...f.body, transcript: { ...transcript, origin: 'https://other.example' } };
      assert.throws(() => verify(f, moved), code('ACTIVATION_EVIDENCE_HASH'));
      // A commitment over the other origin still differs from the permit's activation origin.
      assert.throws(
        () => verify(f, moved, { permit: recommit(f, moved) }),
        code('ACTIVATION_EVIDENCE_HASH', ['ACTIVATION_EVIDENCE_HASH', 'COSE_SIGNATURE']),
      );
    } else {
      // The redirect transcript binds no origin; the device-signed activation_hash does.
      assert.deepEqual(Object.keys(transcript).sort(), [
        'clientID',
        'encryptionJWKThumbprint',
        'nonce',
        'responseURI',
        'transport',
      ]);
      assert.throws(
        () => verify(f, { ...f.body, transcript: { ...transcript, origin: f.permit.activation.origin } }),
        code('ACTIVATION_EVIDENCE_SHAPE'),
      );
    }
    const changes = {
      encryptionInfo: (value) => value.slice(0, -2) + (value.endsWith('AA') ? 'AB' : 'AA'),
      nonce: (value) => value + 'x',
      clientID: (value) => value + 'x',
      responseURI: (value) => value + 'x',
      encryptionJWKThumbprint: () => random(32),
    };
    for (const [field, change] of Object.entries(changes)) {
      if (!Object.hasOwn(transcript, field)) continue;
      const changed = { ...f.body, transcript: { ...transcript, [field]: change(transcript[field]) } };
      assert.throws(
        () => verify(f, changed),
        code('ACTIVATION_EVIDENCE_HASH', ['ACTIVATION_EVIDENCE_HASH', 'COSE_SIGNATURE']),
        field,
      );
      assert.throws(
        () => verify(f, changed, { permit: recommit(f, changed) }),
        code('COSE_SIGNATURE', ['COSE_SIGNATURE']),
        field,
      );
    }
    const device = decode(f.body.deviceSigned);
    device.set('nameSpaces', embedded(new Map()));
    const unsigned = { ...f.body, deviceSigned: encode(device) };
    assert.throws(
      () => verify(f, unsigned, { permit: recommit(f, unsigned) }),
      code('COSE_SIGNATURE', ['COSE_SIGNATURE']),
    );
  });

  test(`${transport}: a holder key other than the PersonalMdoc key is refused`, async () => {
    const f = await fixture(transport);
    const personalMdoc = {
      ...personalFrom(f.body),
      issuerAuth: encode([Buffer.alloc(3), new Map(), Buffer.alloc(1), Buffer.alloc(1)]),
      holderPublicKey: classicalFixtureKey('ec').publicKey,
    };
    assert.throws(
      () => verify(f, f.body, { format: 'MDOC', personalMdoc }),
      code('QUALIFICATION_DEVICE_BINDING', ['QUALIFICATION_DEVICE_BINDING']),
    );
    // With the presented holder key, the disclosed credential verifies in an mdoc plan.
    assert.equal(
      verify(f, f.body, {
        format: 'MDOC',
        personalMdoc: { ...personalMdoc, holderPublicKey: personalFrom(f.body).holderPublicKey },
      }).qualificationStatus,
      'NOT_EVALUATED',
    );
  });

  test(`${transport}: an issuer outside a non-empty trust input is UNTRUSTED_ISSUER`, async () => {
    const f = await fixture(transport);
    const other = await fixture(
      transport === 'ISO_18013_7_ANNEX_C' ? 'OPENID4VP_DC_API_JWT' : 'ISO_18013_7_ANNEX_C',
    );
    assert.throws(
      () => verify(f, f.body, { qualificationIssuers: other.trust.qualificationIssuers }),
      code('UNTRUSTED_ISSUER', ['UNTRUSTED_ISSUER']),
    );
  });

  test(`${transport}: absent qualificationIssuers is INDETERMINATE ACTIVATION_QUALIFICATION_ISSUERS_MISSING`, async () => {
    const f = await fixture(transport);
    assert.throws(
      () => verify(f, f.body, { qualificationIssuers: undefined }),
      missing(['ACTIVATION_QUALIFICATION_ISSUERS_MISSING']),
    );
  });

  test(`${transport}: empty qualificationIssuers is INDETERMINATE ACTIVATION_QUALIFICATION_ISSUERS_MISSING`, async () => {
    const f = await fixture(transport);
    assert.throws(
      () => verify(f, f.body, { qualificationIssuers: [] }),
      missing(['ACTIVATION_QUALIFICATION_ISSUERS_MISSING']),
    );
  });

  test(`${transport}: an established INVALID outranks missing qualificationIssuers`, async () => {
    const f = await fixture(transport);
    const transcript = f.body.transcript;
    // A commitment failure: an origin mismatch where the transcript has one.
    const changed = Object.hasOwn(transcript, 'origin')
      ? { ...f.body, transcript: { ...transcript, origin: 'https://other.example' } }
      : { ...f.body, transcript: { ...transcript, nonce: transcript.nonce + 'x' } };
    assert.throws(
      () => verify(f, changed, { qualificationIssuers: undefined }),
      code('ACTIVATION_EVIDENCE_HASH', ['ACTIVATION_EVIDENCE_HASH', 'COSE_SIGNATURE']),
    );
    // A body failure under a recomputed commitment is still evaluated without the trust input.
    const rebound = { ...f.body, bindingID: random(32) };
    assert.throws(
      () => verify(f, rebound, { permit: recommit(f, rebound), qualificationIssuers: [] }),
      code('QUALIFICATION_DEVICE_BINDING', ['QUALIFICATION_DEVICE_BINDING']),
    );
  });

  test(`${transport}: binding claim and qualification mismatches`, async () => {
    const f = await fixture(transport);
    for (const changed of [
      { ...f.body, bindingID: random(32) },
      { ...f.body, bindingEpoch: f.body.bindingEpoch + 1 },
    ]) {
      assert.throws(() => verify(f, changed), code('ACTIVATION_EVIDENCE_HASH'));
      assert.throws(
        () => verify(f, changed, { permit: recommit(f, changed) }),
        code('QUALIFICATION_DEVICE_BINDING', ['QUALIFICATION_DEVICE_BINDING']),
      );
    }
    assert.throws(
      () => verify(f, f.body, { policy: { ...f.policy, acceptedQualifications: ['OTHER'] } }),
      code('QUALIFICATION_DEVICE_BINDING', ['QUALIFICATION_DEVICE_BINDING']),
    );
    const personalMdoc = personalFrom(f.body);
    for (const claims of [
      { ...personalMdoc.claims, device_binding_id: 'other' },
      { ...personalMdoc.claims, binding_epoch: personalMdoc.claims.binding_epoch + 1 },
      { ...personalMdoc.claims, qualification: 'OTHER' },
    ])
      assert.throws(
        () => verify(f, personalBody(f.body), { format: 'MDOC', personalMdoc: { ...personalMdoc, claims } }),
        code('QUALIFICATION_DEVICE_BINDING', ['QUALIFICATION_DEVICE_BINDING']),
      );
  });
}

test('HUMAN_MDOC kind, shape and missing-body rules', async () => {
  const f = await fixture('OPENID4VP_DC_API_JWT');
  assert.throws(
    () => activationEvidence.verifyActivationEvidence(undefined, { permit: f.permit }),
    (error) => error.code === 'ECP_MISSING_OBJECT' && error.overall === 'INDETERMINATE',
  );
  assert.throws(
    () => verify(f, f.body, { permit: { ...f.permit, proofMode: 'HUMAN_WEBAUTHN' } }),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
  for (const body of [
    { ...f.body, schemaVersion: 1 },
    { ...f.body, extra: true },
    { ...f.body, transcript: { ...f.body.transcript, transport: 'OTHER' } },
    { ...f.body, deviceSigned: Buffer.concat([f.body.deviceSigned, Buffer.from([0])]) },
    { ...f.body, issuer: 'OTHER' },
    withItems(f.body, []),
  ])
    assert.throws(() => verify(f, body), code('ACTIVATION_EVIDENCE_SHAPE'));
});

test('a disclosed body outside the qualification namespace is malformed', async () => {
  const f = await fixture('OPENID4VP_DC_API_JWT');
  assert.equal(f.body.issuer.nameSpace, 'org.certconcord.rra.1');
  for (const nameSpace of ['org.certconcord.signer.1', 'eu.europa.ec.eudi.pid.1', 'org.certconcord.rra.2']) {
    const body = { ...f.body, issuer: { ...f.body.issuer, nameSpace } };
    // The commitment is recomputed, so only the namespace rule decides.
    assert.throws(
      () => verify(f, body, { permit: recommit(f, body) }),
      code('ACTIVATION_EVIDENCE_SHAPE'),
    );
  }
});

test('HUMAN_MDOC: a WebAuthn body is the wrong kind and a malformed leaf is malformed', async (t) => {
  const f = await fixture('OPENID4VP_DC_API_JWT');
  // The WebAuthn demo runs at a fixed clock one day before the tier A classical signature
  // deadline (S2); the mdoc fixture keeps its own clock.
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const webauthn = await runDemo();
  t.mock.timers.reset();
  const body = leaves(webauthn.bundle).ActivationEvidence;
  const options = { permit: f.permit, policy: f.policy, format: 'CMS' };
  assert.throws(
    () => activationEvidence.verifyActivationEvidence(body, options),
    code('ACTIVATION_EVIDENCE_KIND'),
  );
  const malformed = dcbor({ kind: 'WEBAUTHN_ASSERTION', junk: 1 });
  assert.throws(
    () => activationEvidence.verifyActivationEvidence(malformed, options),
    code('ACTIVATION_EVIDENCE_SHAPE'),
  );
  // The package path verifies the leaf in place: nothing is deferred.
  for (const [payload, expected] of [
    [body, 'ACTIVATION_EVIDENCE_KIND'],
    [malformed, 'ACTIVATION_EVIDENCE_SHAPE'],
  ]) {
    assert.equal(activationEvidence.deferredActivationOutcome(f.permit, { present: true }), undefined);
    assert.throws(() => activationEvidence.packageActivationOutcome(payload, options), code(expected));
    const result = createVerifier({ format: 'CMS', trust: f.trust }).verify(
      dcbor(replaceLeaf(f.bundle, 'ActivationEvidence', payload)),
    );
    assert.deepEqual([result.overall, result.reason], ['INVALID', expected]);
    assert.throws(
      () => verifySignaturePackage(replaceLeaf(f.bundle, 'ActivationEvidence', payload), f.trust),
      code(expected),
    );
  }
});

test('CMS HUMAN_MDOC package: SDK outcomes for a malformed body and an untrusted issuer', async () => {
  const f = await fixture('ISO_18013_7_ANNEX_C');
  const verifier = createVerifier({ format: 'CMS', trust: f.trust });
  const status = withItems(f.body, [...f.body.issuer.items.slice(0, 2), syntheticItem('status', 0)]);
  const malformed = verifier.verify(dcbor(replaceLeaf(f.bundle, 'ActivationEvidence', dcbor(status))));
  assert.deepEqual([malformed.overall, malformed.reason], ['INVALID', 'ACTIVATION_EVIDENCE_SHAPE']);
  assert.equal(malformed.dimensions.authorization.reason, 'ACTIVATION_EVIDENCE_SHAPE');
  const other = await fixture('OPENID4VP_DC_API_JWT');
  const untrusted = createVerifier({
    format: 'CMS',
    trust: { ...f.trust, qualificationIssuers: other.trust.qualificationIssuers },
  }).verify(dcbor(f.bundle));
  assert.deepEqual([untrusted.overall, untrusted.reason], ['INVALID', 'UNTRUSTED_ISSUER']);
  // Missing verifier configuration is INDETERMINATE and ranks after an established INVALID.
  const { qualificationIssuers, ...unconfigured } = f.trust;
  assert.ok(qualificationIssuers.length);
  for (const trust of [unconfigured, { ...f.trust, qualificationIssuers: [] }]) {
    const result = createVerifier({ format: 'CMS', trust }).verify(dcbor(f.bundle));
    assert.deepEqual(
      [result.overall, result.reason],
      ['INDETERMINATE', 'ACTIVATION_QUALIFICATION_ISSUERS_MISSING'],
    );
    assert.deepEqual(result.dimensions.authorization, {
      overall: 'INDETERMINATE',
      reason: 'ACTIVATION_QUALIFICATION_ISSUERS_MISSING',
    });
    assert.throws(() => verifySignaturePackage(f.bundle, trust), (error) => {
      assert.equal(error.code, 'ACTIVATION_QUALIFICATION_ISSUERS_MISSING');
      assert.equal(error.overall, 'INDETERMINATE');
      return true;
    });
    const revoked = {
      ...trust,
      authorityResolver: (query) =>
        query.role === 'PERMIT_AUTHORITY'
          ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
          : f.trust.authorityResolver(query),
    };
    const revokedResult = createVerifier({ format: 'CMS', trust: revoked }).verify(dcbor(f.bundle));
    assert.deepEqual([revokedResult.overall, revokedResult.reason], ['INVALID', 'AUTHORITY_REVOKED']);
  }
  const absent = verifier.verify(dcbor(replaceLeaf(f.bundle, 'ActivationEvidence')));
  assert.deepEqual([absent.overall, absent.reason], ['INDETERMINATE', 'ECP_MISSING_OBJECT']);
});

test('mdoc HUMAN_MDOC package retains the PERSONAL_MDOC form and verifies', async () => {
  const f = await runFoundationDemo({ activationMode: 'HUMAN_MDOC' });
  const body = decodeCBOR(leaves(f.bundle).ActivationEvidence);
  assert.equal(body.issuer, PERSONAL);
  assert.equal(body.transcript.transport, 'OPENID4VP_DC_API_JWT');
  for (const result of [
    f.verification,
    createVerifier({ format: 'MDOC', trust: f.trust }).verify(dcbor(f.bundle)),
  ]) {
    assert.ok(['VALID', 'VALID_UNDER_POLICY'].includes(result.overall), result.reason);
    assert.equal(result.activation, 'EVIDENCE_VERIFIED');
    assert.equal(result.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
    assert.equal(result.activationTransport, 'OPENID4VP_DC_API_JWT');
    assert.equal(result.qualificationStatus, 'COVERED_BY_PERSONAL_MDOC');
  }
  // A PERSONAL_MDOC body of another credential fails the commitment over this PersonalMdoc.
  const cms = await fixture('OPENID4VP_DC_API_JWT');
  const foreign = createVerifier({ format: 'MDOC', trust: f.trust }).verify(
    dcbor(replaceLeaf(f.bundle, 'ActivationEvidence', dcbor(personalBody(cms.body)))),
  );
  assert.deepEqual([foreign.overall, foreign.reason], ['INVALID', 'ACTIVATION_EVIDENCE_HASH']);
});
