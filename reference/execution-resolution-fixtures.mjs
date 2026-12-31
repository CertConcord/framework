import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal, activationContext, issuePermit, readControl } from './state.mjs';
import { EXECUTION_BINDING_PROFILE, ExecutionBindingGateway, issueExecutionBinding }
  from './execution-binding.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

// Synthetic EBP draft-03 broker: ML-DSA-65 document key, ML-DSA-87 control authority and an
// injectable clock. `sign(x, document, advance)` is the provider call. `gateway(options)`
// creates a further instance on the same journal, or on its own facade of a shared store.
// `sibling(changes)` is the broker of the same domain with another provider, document key or
// binding certificate on the same journal.
export function executionResolutionFixture(sign, { journal = new Journal(), providerID = 'test-broker', epoch = 1,
  key: document = c.generate('ml-dsa-65'), authority = c.generate('ml-dsa-87'),
  trustDomainID = c.random() } = {}) {
  const certificate = p.issueCertificate({ publicKey: authority.publicKey, issuer: p.name('Synthetic Control'),
    subject: p.name('Synthetic Control'), serial: 1, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }, authority.privateKey);
  const policy = { schemaVersion: 1, activationMode: 'HUMAN_WEBAUTHN', allowedProfiles: ['CERTCONCORD-PERSON-SIGN-v1'],
    allowedOrigins: ['https://website.example'], audience: 'execution-broker', maxActivationLifetime: 120,
    executionBinding: { profile: EXECUTION_BINDING_PROFILE, providerID, maxLeaseSeconds: 300 } };
  const subjectID = c.random(), certificateID = c.random(64), representation = c.random(64);
  let time = c.now();
  const request = (text) => {
    const tbs = Buffer.from(text),
      sim = { schemaVersion: 1, trustDomainID, transactionID: c.random(), subjectID, profileID: 'CERTCONCORD-PERSON-SIGN-v1',
        keyID: c.keyID(document.publicKey), certificateID, certificateRepresentationHash: representation,
        policyHash: c.H('SignaturePolicy', policy), origin: policy.allowedOrigins[0], issuedAt: time, expiresAt: time + 120 },
      activation = activationContext({ ...sim, tbs, simHash: c.H('SIM', sim), publicKey: document.publicKey,
        rpID: 'website.example', audience: policy.audience, issuedAt: time, expiresAt: time + 120 }),
      permit = issuePermit(activation, { certificate, privateKey: authority.privateKey, activationEvidenceHash: c.random(64),
        proofMode: 'HUMAN_WEBAUTHN', expiresAt: time + 30 });
    const body = readControl(permit, 'OperationPermit', certificate);
    return { input: { tbs, sim, permit: p.signCMS({ content: c.D('OperationPermit', { ...body, issuedAt: time,
      expiresAt: time + 30 }), certificate }, authority.privateKey) }, operationID: activation.operationID };
  };
  const binding = issueExecutionBinding({ schemaVersion: 1, profile: EXECUTION_BINDING_PROFILE, trustDomainID,
    providerID, epoch, status: 'ACTIVE', keyID: c.keyID(document.publicKey),
    permitKeyID: c.keyID(authority.publicKey), receiptKeyID: c.keyID(authority.publicKey),
    policyHash: c.H('SignaturePolicy', policy), audience: policy.audience, enforcement: 'BROKER_ENFORCED',
    issuedAt: time, expiresAt: time + 300 }, { certificate, privateKey: authority.privateKey });
  const state = { calls: 0 };
  const gateway = (options = {}) => new ExecutionBindingGateway({ journal, binding, bindingCertificate: certificate,
    permitCertificate: certificate, receiptCertificate: certificate, receiptKey: authority.privateKey,
    keyRef: 'document', policy, trustDomainID,
    backend: { capabilities: async () => ({ publicKey: document.publicKey, input: 'MESSAGE' }),
      sign: async (x) => { state.calls++; return sign(x, document, (s) => { time += s; }); } },
    authorityResolver: exampleAuthorityResolver({ trustDomainID, at: time, authorities: [{ certificate,
      roles: ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY', 'EXECUTION_BINDING_AUTHORITY'] }] }),
    authorize: async () => true, clock: () => time, ...options });
  const resolution = (operationID, changes = {}) => p.signCMS({
    content: c.D('ExecutionResolution', { schemaVersion: 1, operationID, trustDomainID, providerID,
      keyID: c.keyID(document.publicKey), outcome: 'ABANDON', issuedAt: time, expiresAt: time + 60, ...changes }),
    certificate }, authority.privateKey);
  const resolver = (roles) => exampleAuthorityResolver({ trustDomainID, at: time, authorities: [{ certificate, roles }] });
  const sibling = ({ renew, ...changes }) => executionResolutionFixture(sign, { journal, providerID, trustDomainID,
    key: document, epoch: epoch + 1, ...(renew ? {} : { authority }), ...changes });
  return { journal, trustDomainID, sibling, gateway: gateway(), another: gateway, request, document, state, resolution, resolver,
    advance: (s) => { time += s; } };
}
