// Outcome precedence across evidence leaves, components and the SDK entry, and regressions for
// rejections that already hold. A known INVALID result is reported even when another leaf is
// missing, another component is INDETERMINATE or the unsigned plan names another profile.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { sign } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { Journal, readControl } from './state.mjs';
import { runDocumentDemo } from './document-demo.mjs';
import { runPasskeyDemo } from './passkey-demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { createVerifier } from './sdk/index.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { issueMdoc, verifyIssuerSigned } from './mdoc.mjs';
import {
  issueIACA,
  issueMdocCertificate,
  MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
} from './mdoc-pki.mjs';
import { publicJWK } from './jose.mjs';
import * as cbor from './vendor/mdoc-signing/cbor.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { defaultVectorDirectory, runDocumentVectors } from './verify-vectors.mjs';
import { evaluateOrganizationRequest } from './organization-delegation-evidence.mjs';
import { createOrganizationFixture } from './organization-delegation-fixtures.mjs';
import * as signer from './signer-mdoc.mjs';
import * as clog from './credential-log.mjs';
import * as tlog from './transparency.mjs';
import { EncryptionRecoveryService } from './lifecycle.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

const revoked = { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
const revoking = (trust, role) => ({
  ...trust,
  authorityResolver: (query) => (query?.role === role ? revoked : trust.authorityResolver(query)),
});
const outcome = (run) => {
  try {
    const result = run();
    return [result.overall, result.reason];
  } catch (error) {
    const classified = verificationOutcome(error);
    return [classified.overall, classified.reason];
  }
};
const rejection = (run) => {
  try {
    run();
    return 'OK';
  } catch (error) {
    return error.code ?? error.message;
  }
};

let documentFixture;
const documentDemo = async () =>
  (documentFixture ??= await new Promise((done, fail) => {
    runDocumentDemo({ onComplete: ({ bundle, trust }) => done({ bundle, trust }) }).catch(fail);
  }));

test('an unsigned plan edit does not skip the authority checks the available leaves support', async () => {
  const { bundle, trust } = await documentDemo();
  const raRevoked = revoking(trust, 'REGISTRATION_AUTHORITY');
  const verify = (edit, selected = raRevoked) => {
    const copy = { ...c.decodeCBOR(c.dcbor(bundle)) };
    edit?.(copy);
    const result = createVerifier({ format: 'CMS', trust: selected }).verify(c.dcbor(copy));
    return [result.overall, result.reason];
  };
  assert.deepEqual(verify(), ['INVALID', 'AUTHORITY_REVOKED']);
  // H2: another plan profile. H3: no plan. An unsigned schemaVersion change.
  for (const edit of [
    (b) => (b.plan = { ...b.plan, profile: 'x' }),
    (b) => delete b.plan,
    (b) => (b.plan = { ...b.plan, schemaVersion: 3 }),
    (b) => (b.schemaVersion = 3),
  ])
    assert.deepEqual(verify(edit), ['INVALID', 'AUTHORITY_REVOKED'], String(edit));
  // Without an established INVALID result the unsupported plan stays UNSUPPORTED.
  assert.deepEqual(
    verify((b) => (b.plan = { ...b.plan, profile: 'x' }), trust),
    ['UNSUPPORTED', 'SDK_UNSUPPORTED_PROFILE'],
  );
});

test('the direct package verifier runs the available checks before reporting a missing leaf', async () => {
  const { bundle, trust } = await documentDemo();
  const missing = {
    ...bundle,
    objects: bundle.objects.filter((leaf) => leaf.type !== 'DocumentTimestamp'),
  };
  assert.deepEqual(
    outcome(() => verifySignaturePackage(missing, trust)),
    ['INDETERMINATE', 'ECP_MISSING_OBJECT'],
  );
  assert.deepEqual(
    outcome(() => verifySignaturePackage(missing, revoking(trust, 'REGISTRATION_AUTHORITY'))),
    ['INVALID', 'AUTHORITY_REVOKED'],
  );
});

test('a known authority INVALID wins over another component that is INDETERMINATE', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const result = await runPasskeyDemo();
  const { passkeyStatus, ...withoutStatus } = result.packageTrust;
  assert.equal(typeof passkeyStatus, 'function');
  assert.deepEqual(
    outcome(() => verifySignaturePackage(result.bundle, withoutStatus)),
    ['INDETERMINATE', 'PASSKEY_STATUS_REQUIRED'],
  );
  assert.deepEqual(
    outcome(() =>
      verifySignaturePackage(result.bundle, revoking(withoutStatus, 'REGISTRATION_AUTHORITY')),
    ),
    ['INVALID', 'AUTHORITY_REVOKED'],
  );
});

const openssl = process.env.OPENSSL_BIN ?? 'openssl';
const opensslAvailable = spawnSync(openssl, ['version'], { encoding: 'utf8' }).status === 0;
test(
  'external CMS reports Ed25519, Ed448 and DSA signers as UNSUPPORTED and a bad signature as INVALID',
  { skip: !opensslAvailable && 'OpenSSL is not available' },
  (t) => {
    const directory = mkdtempSync(join(tmpdir(), 'certconcord-external-cms-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const file = (name) => join(directory, name);
    const run = (...args) => spawnSync(openssl, args, { stdio: 'pipe' });
    writeFileSync(file('content.bin'), 'external content\n');
    for (const [algorithm, expected] of [
      ['ed25519', 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED'],
      ['ed448', 'CLASSICAL_ALGORITHM_UNSUPPORTED'],
      ['dsa', 'CLASSICAL_ALGORITHM_UNSUPPORTED'],
    ]) {
      if (algorithm === 'dsa') {
        run(
          'genpkey',
          '-genparam',
          '-algorithm',
          'DSA',
          '-pkeyopt',
          'dsa_paramgen_bits:2048',
          '-out',
          file('dsa.pem'),
        );
        run('genpkey', '-paramfile', file('dsa.pem'), '-out', file('key.pem'));
      } else run('genpkey', '-algorithm', algorithm, '-out', file('key.pem'));
      run(
        'req',
        '-new',
        '-x509',
        '-key',
        file('key.pem'),
        '-subj',
        '/CN=External CMS',
        '-days',
        '1',
        '-outform',
        'DER',
        '-out',
        file('cert.der'),
      );
      run('x509', '-inform', 'DER', '-in', file('cert.der'), '-out', file('cert.pem'));
      const signed = run(
        'cms',
        '-sign',
        '-binary',
        '-nodetach',
        '-cades',
        '-md',
        'sha256',
        '-in',
        file('content.bin'),
        '-signer',
        file('cert.pem'),
        '-inkey',
        file('key.pem'),
        '-outform',
        'DER',
        '-out',
        file('signed.der'),
      );
      assert.equal(signed.status, 0, algorithm + ' ' + signed.stderr);
      const certificate = readFileSync(file('cert.der')),
        cms = readFileSync(file('signed.der'));
      const verify = (raw) => () =>
        verifyExternalCMS(raw, { certificate, expectedContentType: p.OID.data });
      assert.deepEqual(outcome(verify(cms)), ['UNSUPPORTED', expected], algorithm);
      // The result class is carried by the error itself, not only by the classification.
      assert.throws(
        verify(cms),
        (error) => error.overall === 'UNSUPPORTED' && error.code === expected,
      );
      const tampered = Buffer.from(cms);
      tampered[tampered.length - 2] ^= 1;
      assert.equal(outcome(verify(tampered))[0], 'INVALID', algorithm);
    }
  },
);

test('the SDK reads binary input through the intrinsic view and rejects look-alike objects', async () => {
  const { bundle, trust } = await documentDemo();
  const bytes = c.dcbor(bundle);
  const verifier = createVerifier({ format: 'CMS', trust });
  const intact = verifier.verify(bytes);
  assert.equal(intact.overall, 'VALID');
  const proxy = verifier.verify(new Proxy(Buffer.from(bytes), {}));
  assert.deepEqual([proxy.overall, proxy.reason], ['INVALID', 'SDK_BINARY_INPUT']);
  const shortened = Buffer.from(bytes);
  Object.defineProperty(shortened, 'length', { value: bytes.length - 1 });
  assert.deepEqual(verifier.verify(shortened), intact);
  const small = createVerifier({ format: 'CMS', trust, maxBytes: bytes.length - 1 });
  const disguised = Buffer.from(bytes);
  Object.defineProperty(disguised, 'byteLength', { get: () => 1 });
  Object.defineProperty(disguised, 'length', { value: 1 });
  const limited = small.verify(disguised);
  assert.deepEqual([limited.overall, limited.reason], ['INVALID', 'SIZE_LIMIT']);
});

test('SDK configuration errors throw, including a top-level mdoc subset and hidden trust', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  let mdocTrust;
  await runFoundationDemo({ onComplete: ({ trust }) => void (mdocTrust = trust) });
  assert.doesNotThrow(() => createVerifier({ format: 'MDOC', trust: mdocTrust }));
  assert.throws(
    () =>
      createVerifier({
        format: 'MDOC',
        trust: { ...mdocTrust, postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v2' },
      }),
    { code: 'SDK_POST_QUANTUM_SUBSET_SCOPE' },
  );
  const { trust } = await documentDemo();
  const hidden = { ...trust };
  Object.defineProperty(hidden, 'classicalDeadlines', { value: {}, enumerable: false });
  assert.throws(() => createVerifier({ format: 'CMS', trust: hidden }), {
    message: 'SDK_TRUST_NON_ENUMERABLE',
  });
});

test('the selected v3 mdoc profile requires an ML-DSA-65 holder unless legacy is explicit', () => {
  const at = c.now();
  const root = c.generate('ml-dsa-65'),
    issuer = c.generate('ml-dsa-65');
  const iaca = issueIACA({
    publicKey: root.publicKey,
    privateKey: root.privateKey,
    subject: p.name('Synthetic PQ IACA'),
    serial: 1,
    issuerAltName: 'https://example.invalid',
    crlURL: 'https://example.invalid/crl',
    notBefore: at - 100,
    notAfter: at + 10000,
  });
  const certificate = issueMdocCertificate({
    publicKey: issuer.publicKey,
    subject: p.name('Synthetic PQ mdoc issuer'),
    serial: 2,
    issuerCertificate: iaca,
    issuerKey: root.privateKey,
    certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    notBefore: at - 100,
    notAfter: at + 10000,
  });
  const issue = (holder) =>
    issueMdoc({
      claims: { family_name: 'Example' },
      holderJWK: publicJWK(holder.publicKey),
      certificate,
      privateKey: issuer.privateKey,
      certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    });
  // Issuance refuses a classical device key, so the classical case replaces the device key in
  // a signed MSO and signs it again with the same ML-DSA-65 issuer key.
  const withHolder = (credential, holder) => {
    const is = cbor.decode(credential),
      auth = cbor.get(is, 'issuerAuth'),
      mso = cbor.unembed(cbor.decode(auth[2]));
    cbor.get(mso, 'deviceKeyInfo').set('deviceKey', cbor.coseKey(publicJWK(holder.publicKey)));
    const payload = cbor.encode(cbor.embedded(mso));
    const signature = sign(
      null,
      cbor.encode(['Signature1', auth[0], Buffer.alloc(0), payload]),
      issuer.privateKey,
    );
    is.set('issuerAuth', [auth[0], auth[1], payload, signature]);
    return cbor.encode(is);
  };
  const options = {
    issuerKey: issuer.publicKey,
    certificate,
    certificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    allowPartial: false,
  };
  assert.equal(
    rejection(() => verifyIssuerSigned(issue(c.generate('ml-dsa-65')), options)),
    'OK',
  );
  const classical = withHolder(issue(c.generate('ml-dsa-65')), classicalFixtureKey('ec'));
  assert.equal(
    rejection(() => verifyIssuerSigned(classical, options)),
    'MDOC_PQC_AUTHENTICATION_REQUIRED',
  );
  assert.equal(
    rejection(() => verifyIssuerSigned(classical, { ...options, allowLegacyClassical: true })),
    'OK',
  );
});

test('a third-party corpus that reuses a published id is compared with its own manifest', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'certconcord-vectors-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  cpSync(defaultVectorDirectory, directory, { recursive: true });
  const published = runDocumentVectors().find(({ id }) => id === 'mdoc-valid').actual;
  const path = join(directory, 'manifest.json'),
    manifest = JSON.parse(readFileSync(path, 'utf8'));
  const source = manifest.documents.find(({ id }) => id === 'mdoc-valid');
  // The case named cms-valid carries other inputs and their own expectation.
  manifest.documents = [{ ...source, id: 'cms-valid', expected: published }];
  manifest.preservation = [];
  manifest.retained = [];
  writeFileSync(path, JSON.stringify(manifest, null, 2) + '\n');
  assert.deepEqual(
    runDocumentVectors({ directory }).map(({ id, actual }) => [id, actual.overall]),
    [['cms-valid', published.overall]],
  );
  const cli = spawnSync(
    process.execPath,
    [
      fileURLToPath(new URL('./verify-vectors.mjs', import.meta.url)),
      '--manifest-expectations',
      resolve(directory),
    ],
    { encoding: 'utf8' },
  );
  assert.equal(cli.status, 0, cli.stderr);
});

test('organization evidence reports an established operation INVALID before a missing leaf', () => {
  const f = createOrganizationFixture();
  try {
    const input = f.pureInput();
    assert.equal(evaluateOrganizationRequest(input).overall, 'VALID');
    assert.equal(
      evaluateOrganizationRequest({ ...f.pureInput(), tbs: null }).overall,
      'INDETERMINATE',
    );
    const changed = f.pureInput();
    changed.sim.origin = 'https://other.invalid';
    assert.equal(evaluateOrganizationRequest({ ...changed, tbs: null }).overall, 'INVALID');
    assert.equal(
      evaluateOrganizationRequest({ ...f.pureInput(), sim: null }).overall,
      'INDETERMINATE',
    );
    f.hooks.authority = (query) => (query.role === 'DOCUMENT_SEAL' ? revoked : undefined);
    assert.equal(evaluateOrganizationRequest({ ...f.pureInput(), sim: null }).overall, 'INVALID');
  } finally {
    f.close();
  }
});

test('personal mdoc scope, key roles, package policy, credential log and note scheme stay rejected', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  let checked = false;
  await runFoundationDemo({
    onComplete: async ({ credential, seal, credentialTrust, issuer, bundle, trust, binding }) => {
      const ctrust = () => ({
        ...credentialTrust,
        seal,
        statusToken: issuer.status.token(),
        knowledgeTime: c.now(),
      });
      assert.equal(
        rejection(() => signer.verifyPersonalMdoc(credential, ctrust())),
        'OK',
      );
      const sealPublicKey = p.parseCertificate(credentialTrust.sealCertificate).publicKey;
      for (const change of [
        { issuerKeyID: c.keyID(sealPublicKey) },
        { issuerID: 'https://other-issuer.example' },
      ])
        assert.equal(
          rejection(() =>
            signer.verifyPersonalMdoc(credential, {
              ...ctrust(),
              issuanceScope: { ...credentialTrust.issuanceScope, ...change },
            }),
          ),
          'ISSUANCE_SCOPE',
        );
      // A reissue whose document key is the seal key.
      assert.equal(issuer.privateKey.asymmetricKeyType, 'ml-dsa-65');
      const claims = c.decodeCBOR(c.dcbor(signer.verifyPersonalMdoc(credential, ctrust()).claims));
      claims.signing_key = sealPublicKey.export({ type: 'spki', format: 'der' });
      const reissued = issueMdoc({
        claims,
        holderJWK: publicJWK(c.publicFromDER(binding.holderSPKI)),
        certificate: issuer.certificate,
        privateKey: issuer.privateKey,
        docType: issuer.mdocDocType,
        namespace: signer.SIGNER_NAMESPACE,
        certificateProfile: issuer.certificateProfile,
      });
      assert.equal(
        rejection(() => signer.verifyPersonalMdoc(reissued, ctrust())),
        'PERSONAL_MDOC_KEY_ROLE_COLLISION',
      );
      // A substituted SignaturePolicy leaf with its id and plan entry recomputed.
      const leaf = bundle.objects.find((o) => o.type === 'SignaturePolicy');
      const policy = c.decodeCBOR(leaf.payload);
      const payload = c.dcbor({ ...policy, activationMode: policy.activationMode + '-other' });
      const id = c.H('EvidenceLeaf', { type: 'SignaturePolicy', payload });
      const swapped = {
        ...bundle,
        objects: bundle.objects.map((o) =>
          o.type === 'SignaturePolicy' ? { ...o, id, payload } : o,
        ),
        plan: { ...bundle.plan, objects: { ...bundle.plan.objects, SignaturePolicy: id } },
      };
      assert.equal(
        rejection(() => signer.verifyMdocSignaturePackage(swapped, trust)),
        'MDOC_ECP_POLICY',
      );
      // A mirror member that is the log key itself, with a receipt reusing the checkpoint.
      const logTrust = credentialTrust.credentialLogTrust;
      const proof = readControl(
        seal,
        'MdocCredentialSeal',
        credentialTrust.sealCertificate,
      ).logProof;
      const entry = c.decodeCBOR(proof.entry)[3];
      assert.equal(
        rejection(() => clog.verifyCredentialLog(proof, entry, logTrust)),
        'OK',
      );
      const selfProof = {
        ...proof,
        receipts: [...proof.receipts, { operatorID: 'self', note: proof.checkpoint }],
      };
      const selfTrust = {
        ...logTrust,
        members: [...logTrust.members, { ...logTrust.log, operatorID: 'self' }],
      };
      assert.equal(
        rejection(() => clog.verifyCredentialLog(selfProof, entry, selfTrust)),
        'CREDENTIAL_LOG_MIRROR_PROOF',
      );
      // A configured note scheme that does not match the signature.
      const note = (scheme) => () =>
        tlog.verifyNote(proof.checkpoint, { ...logTrust.log, scheme }, { knowledgeTime: c.now() });
      assert.equal(rejection(note('ed25519-log')), 'NOTE_KEY_SCHEME');
      assert.equal(rejection(note('CERTCONCORD-MLDSA87-SUBTREE-v1')), 'NOTE_UNTRUSTED_SIGNATURE');
      assert.equal(
        rejection(() =>
          clog.verifyCredentialLog(proof, entry, {
            ...logTrust,
            log: { ...logTrust.log, scheme: 'CERTCONCORD-MLDSA87-SUBTREE-v1' },
          }),
        ),
        'NOTE_UNTRUSTED_SIGNATURE',
      );
      checked = true;
    },
  });
  assert(checked);
});

test('a downgraded document evidence plan without its timestamp leaf is rejected', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  let checked = false;
  await runFoundationDemo({
    trustedTime: true,
    onComplete: async ({ bundle, trust }) => {
      const { documentPlans } = await import('./document-evidence.mjs');
      const base = documentPlans[bundle.plan.profile];
      assert.equal(typeof base, 'string');
      const { DocumentTimestamp, ...objects } = bundle.plan.objects;
      assert(DocumentTimestamp);
      const downgraded = {
        ...bundle,
        objects: bundle.objects.filter((o) => o.type !== 'DocumentTimestamp'),
        plan: { ...bundle.plan, profile: base, objects },
      };
      assert.equal(
        rejection(() => signer.verifyMdocSignaturePackage(downgraded, trust)),
        'DOCUMENT_EVIDENCE_DOWNGRADE',
      );
      checked = true;
    },
  });
  assert(checked);
});

test('recovery approvals count only exact approving bodies for the request', async () => {
  const control = () => {
    const key = c.generate('ml-dsa-87'),
      name = p.name('Synthetic recovery authority');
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
  const approve = (authority, body) =>
    p.signCMS(
      { content: c.D('EncryptionRecoveryApproval', body), certificate: authority.certificate },
      authority.privateKey,
    );
  const attempt = async (build) => {
    const authorities = [control(), control()],
      receipt = control(),
      recipient = c.generate('ml-kem-768'),
      trustDomainID = c.random();
    const request = {
      schemaVersion: 1,
      trustDomainID,
      requestID: c.random(),
      targetRootID: c.random(),
      subjectID: c.random(),
      recipientKeyID: c.keyID(recipient.publicKey),
      purpose: 'ENCRYPTION_VAULT_WRAP',
      issuedAt: c.now(),
      expiresAt: c.now() + 120,
    };
    const service = new EncryptionRecoveryService({
      journal: new Journal(':memory:'),
      approvers: authorities.map((a, i) => ({
        certificate: a.certificate,
        operatorID: 'synthetic-recovery-operator-' + i,
      })),
      threshold: 2,
      graph: {
        nodes: ['admin', 'custodian', 'encryption', 'signing'],
        edges: [{ from: ['admin', 'custodian'], threshold: 2, to: 'encryption' }],
      },
      attackerRoots: ['admin', 'custodian'],
      signingTargets: ['signing'],
      loadEncryptionRoot: async () => c.random(),
      trustDomainID,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID,
        authorities: [...authorities, receipt].map((a) => ({
          certificate: a.certificate,
          roles: ['RECOVERY_AUTHORITY'],
        })),
      }),
      ...receipt,
    });
    const good = {
      requestHash: c.H('EncryptionRecoveryRequest', request),
      approved: true,
      expiresAt: request.expiresAt,
    };
    try {
      await service.recover(request, build({ authorities, request, good }), recipient.publicKey);
      return 'OK';
    } catch (error) {
      return error.code ?? error.message;
    }
  };
  assert.equal(await attempt((f) => f.authorities.map((a) => approve(a, f.good))), 'OK');
  for (const change of [
    () => ({ approved: false }),
    (f) => ({
      requestHash: c.H('EncryptionRecoveryRequest', { ...f.request, requestID: c.random() }),
    }),
    (f) => ({ expiresAt: f.request.expiresAt - 1 }),
    () => ({ note: 'extra' }),
  ])
    assert.equal(
      await attempt((f) => [
        approve(f.authorities[0], f.good),
        approve(f.authorities[1], { ...f.good, ...change(f) }),
      ]),
      'RECOVERY_APPROVAL_THRESHOLD',
    );
});
