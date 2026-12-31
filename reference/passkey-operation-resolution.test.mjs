import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as st from './state.mjs';
import * as en from './enrollment.mjs';
import * as pc from './passkey-credentials.mjs';
import * as rs from './raw-signing.mjs';
import * as br from './browser.mjs';
import * as wa from './webauthn.mjs';
import { examplePasskey } from './example-passkey.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { WEBAUTHN_EXTERNAL_AUTHENTICATOR } from './classical-exceptions.mjs';

// PSCP draft-03 section 10: a late or abandoned raw-signing ceremony leaves the binding
// locked until the admitting registration authority signs a governed resolution.
test('a governed resolution releases a binding locked by a late passkey response', async () => {
  const realNow = Date.now;
  let skew = 0;
  Date.now = () => realNow() + skew * 1000;
  const journal = new st.Journal();
  try {
    const subjectID = c.random(), trustDomainID = c.random(), identityEvidenceHash = c.H('SyntheticIdentity', {}),
      profileID = rs.PASSKEY_SIGN_PROFILE, rpID = 'website.example', origin = 'https://website.example',
      version = 'previewSign5-2026-09-09', algorithm = -9;
    const policy = { activationMode: 'HUMAN_WEBAUTHN', allowedProfiles: [profileID], rpID, allowedOrigins: [origin],
      maxActivationLifetime: 120, audience: 'certconcord-passkey-signing' };
    const policyHash = c.H('SignaturePolicy', policy), ca = c.generate('ml-dsa-87'), issuerName = p.name('Synthetic Passkey CA');
    const control = (label) => {
      const key = c.generate('ml-dsa-87');
      return { ...key, certificate: p.issueCertificate({ publicKey: key.publicKey, issuer: issuerName, subject: p.name(label),
        serial: BigInt('0x' + c.random(8).toString('hex')), profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, ca.privateKey) };
    };
    const raControl = control('Synthetic RA'), permitControl = control('Synthetic Activation'),
      receiptControl = control('Synthetic Receipt'), outsider = control('Unadmitted Signer'),
      authenticator = examplePasskey({ version, algorithm });
    const issuanceScope = { trustDomainID, issuerID: '32473.10', issuerKeyID: c.keyID(ca.publicKey), representation: 'X509' };
    const authorityResolver = exampleAuthorityResolver({ trustDomainID, nextUpdate: c.now() + 6 * 86400, authorities: [
      { certificate: raControl.certificate, roles: ['REGISTRATION_AUTHORITY'] },
      { certificate: permitControl.certificate, roles: ['PERMIT_AUTHORITY'] },
      { certificate: receiptControl.certificate, roles: ['RECEIPT_AUTHORITY'] },
      { mode: 'RAW_KEY', publicKeyDER: c.spki(ca.publicKey), knownAt: c.now() - 60, validFrom: c.now() - 60,
        validUntil: c.now() + 86400, roles: ['ISSUER'] }] });
    const registry = new pc.PasskeySigningRegistry({ classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR, journal, trustDomainID, policyHash, rpID, origin,
      attestationPolicy: authenticator.attestationPolicy, registrationAuthorityCertificate: raControl.certificate,
      certificateVerifier: (rawCert, options) => { p.validateCertificate(rawCert, ca.publicKey, options); return true; } });
    const enrollment = registry.begin({ subjectID, subject: p.name('Synthetic Person'), identityEvidenceHash, version,
      algorithms: [algorithm] });
    const generated = await br.createRawSigningKey({ challenge: enrollment.challenge, rp: { id: rpID, name: 'Example' },
      user: { id: subjectID, name: 'example', displayName: 'Synthetic Person' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], attestation: 'direct' },
    { version, algorithms: [algorithm], credentials: authenticator.credentials });
    const staged = registry.stage({ requestID: enrollment.context.requestID, ceremony: generated.registration,
      generatedKey: Object.fromEntries(Object.entries(generated.key).map(([k, v]) => [k, k === 'algorithm' ? v : Buffer.from(v)])) });
    const possession = await br.rawSign({ ...staged, credentials: authenticator.credentials });
    const admitted = registry.finish({ bindingID: staged.bindingID, assertion: possession.assertion,
      signature: Buffer.from(possession.signature) });
    const bindingID = staged.bindingID;
    const ra = new en.RegistrationAuthority({ journal, ...raControl, keyBindings: registry, approve: async () => ({ approved: true }) });
    const rar = await ra.authorize({ issuanceScope, csr: admitted.csr, subjectID, profileID, policyHash, identityEvidenceHash,
      keyBindingID: bindingID });
    const issuerJournal = new st.Journal();
    const cert = new en.AuthorizedIssuer({ issuanceScope, authorityResolver, journal: issuerJournal, raCertificate: raControl.certificate,
      privateKey: ca.privateKey, issuer: issuerName, policyHash, allowedProfiles: [profileID], keyBindings: registry })
      .issue({ csr: admitted.csr, rar });
    issuerJournal.close();
    registry.activate(bindingID, { certificate: cert, rar });
    const s = p.parseCertificate(cert);
    const service = new pc.PasskeySigningService({ authorityResolver, journal, registry, permitCertificate: permitControl.certificate,
      receiptCertificate: receiptControl.certificate, receiptKey: receiptControl.privateKey, audience: policy.audience,
      authorize: async () => true });
    const operation = async (label) => {
      const document = Buffer.from('Synthetic agreement ' + label + '\n');
      const sim = { schemaVersion: 1, trustDomainID, transactionID: c.random(), subjectID, profileID, keyID: c.keyID(s.publicKey),
        certificateID: s.certificateID, certificateRepresentationHash: s.representationHash, container: 'CMS',
        adapterID: 'certconcord-cms-passkey-v1', documents: [{ documentID: c.random(), mediaType: 'text/plain',
          digestAlgorithm: 'SHA-512', digest: c.sha512(document), scope: 'CMS_CONTENT', displayName: 'Synthetic agreement' }],
        purpose: 'Approve the agreement', displayText: 'Approve the exact synthetic agreement.', origin, policyHash,
        issuedAt: c.now(), expiresAt: c.now() + 120, nonce: c.random() };
      const prepared = p.prepareCMS({ classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR, content: document, certificate: cert, detached: true, context: { schemaVersion: 1,
        trustDomainID, profileID, container: 'CMS', adapterID: 'certconcord-cms-passkey-v1' }, simHash: c.H('SIM', sim), policyHash });
      const activation = st.activationContext({ trustDomainID, tbsKind: 'CMS_SIGNED_ATTRS_DER', tbs: prepared.tbs, publicKey: s.publicKey,
        simHash: c.H('SIM', sim), certificateID: s.certificateID, certificateRepresentationHash: s.representationHash,
        transactionID: sim.transactionID, policyHash, origin, rpID, audience: policy.audience, expiresAt: sim.expiresAt,
        serverNonce: c.unb64u(journal.issueNonce('activation')) });
      const proof = br.publicAssertion(await authenticator.credentials.get({ publicKey: { challenge: c.H('ActivationContext', activation),
        rpId: rpID, userVerification: 'required', allowCredentials: [{ type: 'public-key', id: authenticator.credentialID }] } }));
      const { permit } = wa.authorizeHumanActivation({ activation, assertion: proof, registration: registry.registration(bindingID),
        policy, sim, journal, permitCertificate: permitControl.certificate, permitKey: permitControl.privateKey });
      return { permit, tbs: prepared.tbs };
    };
    const resolution = (operationID, signer = raControl, changes = {}) => p.signCMS({ content: c.D('PasskeyOperationResolution', {
      schemaVersion: 1, operationID, trustDomainID, bindingID, outcome: 'ABANDON', issuedAt: c.now(), expiresAt: c.now() + 60,
      ...changes }), certificate: signer.certificate }, signer.privateKey);

    const request = await service.begin({ bindingID, ...(await operation('late')) });
    const late = await br.rawSign({ ...request, credentials: authenticator.credentials }),
      other = await br.rawSign({ ...request, credentials: authenticator.credentials });
    skew += 31;
    await assert.rejects(service.complete({ operationID: request.operationID, assertion: late.assertion,
      signature: Buffer.from(late.signature) }), /PASSKEY_PREAUTHORIZATION/);
    await assert.rejects(async () => service.begin({ bindingID, ...(await operation('blocked')) }), /PASSKEY_KEY_OPERATION_PENDING/);
    // Only the admitting RA, for this binding and dispatched operation, may resolve it.
    assert.throws(() => service.abandon(resolution(request.operationID, outsider)));
    assert.throws(() => service.abandon(resolution(request.operationID, raControl, { bindingID: c.random() })),
      /PASSKEY_RESOLUTION_DISPATCH/);
    assert.throws(() => service.abandon(resolution(c.random())), /PASSKEY_RESOLUTION_DISPATCH/);
    // Window: expired, or not yet valid.
    assert.throws(() => service.abandon(resolution(request.operationID, raControl,
      { issuedAt: c.now() - 120, expiresAt: c.now() - 60 })), /PASSKEY_RESOLUTION/);
    assert.throws(() => service.abandon(resolution(request.operationID, raControl,
      { issuedAt: c.now() + 3600, expiresAt: c.now() + 3660 })), /PASSKEY_RESOLUTION/);
    // Authority: the RA certificate no longer holds REGISTRATION_AUTHORITY.
    const raResolver = service.authorityResolver;
    service.authorityResolver = exampleAuthorityResolver({ trustDomainID, nextUpdate: c.now() + 86400, authorities: [
      { certificate: raControl.certificate, roles: ['PERMIT_AUTHORITY'] }] });
    assert.throws(() => service.abandon(resolution(request.operationID)), /AUTHORITY/);
    service.authorityResolver = raResolver;
    const valid = resolution(request.operationID);
    const recorded = service.abandon(valid);
    assert.equal(recorded.outcome, 'ABANDONED');
    const complete = (response, operationID = request.operationID) => service.complete({ operationID,
      assertion: response.assertion, signature: Buffer.from(response.signature) });
    const bytes = (response) => c.dcbor({ assertion: response.assertion, signature: Buffer.from(response.signature) });
    // A response that does not verify is not kept.
    const forged = { ...late, signature: Buffer.from(late.signature).fill(1, 10, 20) };
    for (const response of [forged, { ...late, assertion: {} }, { ...late, signature: Buffer.alloc(0) }]) {
      await assert.rejects(complete(response), /PASSKEY_OPERATION_RESOLVED/);
      assert.equal(service.lateResponse(request.operationID), null);
    }
    // A record from before responses were checked is replaced when it is not valid, also one that
    // cannot be decoded within the limits.
    const rowID = c.b64u(request.operationID), old = { observedAt: 1, resolution: 'ABANDONED' };
    const large = c.dcbor({ assertion: Array(150000).fill(0), signature: Buffer.alloc(1) });
    assert.throws(() => c.decodeCBOR(large));
    journal.put('passkey-late-response', rowID, { ...old, response: large });
    await assert.rejects(complete(late), /PASSKEY_OPERATION_RESOLVED/);
    assert.deepEqual(service.lateResponse(request.operationID).response, bytes(late));
    assert.equal(service.lateResponse(request.operationID).verified, true);
    journal.put('passkey-late-response', rowID, { ...old, response: bytes(forged) },
      journal.get('passkey-late-response', rowID).revision);
    assert.equal(service.lateResponse(request.operationID).verified, false);
    await assert.rejects(complete(forged), /PASSKEY_OPERATION_RESOLVED/);
    assert.equal(service.lateResponse(request.operationID).verified, false);
    await assert.rejects(complete(late), /PASSKEY_OPERATION_RESOLVED/);
    // The late response is kept with its observation time as evidence; it is not a receipt.
    const kept = service.lateResponse(request.operationID);
    assert.deepEqual(kept.response, bytes(late));
    assert.equal(kept.verified, true);
    assert.notEqual(kept.observedAt, 1);
    // The first valid one stays, with its observation time.
    skew += 5;
    assert.notDeepEqual(bytes(other), bytes(late));
    for (const response of [late, other]) {
      await assert.rejects(complete(response), /PASSKEY_OPERATION_RESOLVED/);
      assert.deepEqual(service.lateResponse(request.operationID), kept);
    }
    journal.put('passkey-late-response', rowID, { ...old, response: bytes(late) },
      journal.get('passkey-late-response', rowID).revision);
    await assert.rejects(complete(late), /PASSKEY_OPERATION_RESOLVED/);
    assert.deepEqual(service.lateResponse(request.operationID), { ...old, response: bytes(late), verified: true });
    assert.equal(kept.resolution, 'ABANDONED');
    assert.equal(Number.isSafeInteger(kept.observedAt), true);
    assert.equal(service.getOperationResult(request.operationID).status === 'COMPLETED', false);
    assert.equal(service.getOperationResult(request.operationID).resolution, 'ABANDONED');
    const next = await service.begin({ bindingID, ...(await operation('next')) });
    // Replay of the recorded resolution returns it and leaves the next operation's lock in place.
    assert.deepEqual(c.dcbor(service.abandon(valid)), c.dcbor(recorded));
    const raw = await br.rawSign({ ...next, credentials: authenticator.credentials });
    await service.complete({ operationID: next.operationID, assertion: raw.assertion, signature: Buffer.from(raw.signature) });
    assert.equal(service.getOperationResult(next.operationID).status, 'COMPLETED');

    // The operation is resolved while the response is checked.
    const during = await service.begin({ bindingID, ...(await operation('during')) }),
      response = await br.rawSign({ ...during, credentials: authenticator.credentials });
    service.authorize = async () => {
      service.abandon(resolution(during.operationID));
      return true;
    };
    await assert.rejects(complete(response, during.operationID), /PASSKEY_OPERATION_RESOLVED/);
    assert.deepEqual(service.lateResponse(during.operationID).response, bytes(response));
    // Also when the check itself fails then.
    service.authorize = async () => true;
    const denied = await service.begin({ bindingID, ...(await operation('denied')) }),
      deniedResponse = await br.rawSign({ ...denied, credentials: authenticator.credentials });
    service.authorize = async () => {
      service.abandon(resolution(denied.operationID));
      return false;
    };
    await assert.rejects(complete(deniedResponse, denied.operationID), /PASSKEY_OPERATION_RESOLVED/);
    assert.deepEqual(service.lateResponse(denied.operationID).response, bytes(deniedResponse));
    // The failure of the check is reported also when the journal cannot record it or be read.
    service.authorize = async () => true;
    const broken = await service.begin({ bindingID, ...(await operation('broken')) }),
      answer = await br.rawSign({ ...broken, credentials: authenticator.credentials });
    const { get } = journal, unavailable = () => { throw new Error('journal unavailable'); };
    let attempts = 0;
    journal.uncertain = () => { attempts++; unavailable(); };
    service.authorize = async () => false;
    await assert.rejects(complete(answer, broken.operationID), /PASSKEY_OPERATION_DENIED/);
    assert.equal(attempts, 1);
    service.authorize = async () => { journal.get = unavailable; return false; };
    await assert.rejects(complete(answer, broken.operationID), /PASSKEY_OPERATION_DENIED/);
    // Nothing obliges a journal to throw an Error.
    service.authorize = async () => { journal.get = () => { throw null; }; return false; };
    journal.get = get;
    await assert.rejects(complete(answer, broken.operationID), /PASSKEY_OPERATION_DENIED/);
    journal.get = get;
  } finally {
    Date.now = realNow;
    journal.close();
  }
});
