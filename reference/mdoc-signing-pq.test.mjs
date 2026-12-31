import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate, createHash, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import {
  evaluateMdocSigningDocument,
  evaluateExperimentalPqDocumentBundle,
  createMdocStatusResolver,
  verifyPqMdocStatusList,
  MDOC_SIGNING_V3_PROFILE,
} from './mdoc-signing-pq.mjs';
import {
  evaluateSignedDocument,
  issueIssuerSigned,
  prepareDocumentSignature,
  verifyDocumentSignature,
  SIGNING_NAMESPACE,
} from './vendor/mdoc-signing/base.mjs';
import { decode, encode, embedded, unembed } from './vendor/mdoc-signing/cbor.mjs';
import {
  prepareHolderAuthentication,
  verifyHolderAuthentication,
} from './vendor/mdoc-signing/holder-auth.mjs';
import { MdocValidationError } from './vendor/mdoc-signing/errors.mjs';
import { validateMdocCertificate, issueIACA, issueMdocCertificate } from './mdoc-pki.mjs';
import { generate, now, b64u, spki, parseDER, seq, bit, integer } from './core.mjs';
import { issueCertificate, name } from './pki.mjs';
import { publicJWK, signJWS } from './jose.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

const read = (path) => JSON.parse(readFileSync(new URL('../' + path, import.meta.url)));
const external = (file) => read('spec/external/mdoc-signing/vectors/' + file + '.json');
const vectors = external('pqc-base');
const holders = external('holder-auth');
const bytes = (value) => Buffer.from(value, 'hex');
const root = new X509Certificate(bytes(vectors.trust.rootCertificate));
const outcome = (value) => ({
  overall: value.overall,
  ...(value.reason ? { reason: value.reason } : {}),
});

function authorizeIssuer(context, policy) {
  const leaf = new X509Certificate(context.certificate);
  const valid =
    policy !== 'issuer-not-admitted' &&
    context.trustAnchorCertificate?.equals(root.raw) &&
    context.issuer === vectors.trust.issuer &&
    context.purpose === 'DOCUMENT_SIGN' &&
    context.statusAlgorithm === 'ML-DSA-65' &&
    context.profileID === 'MDOC-SIGNING-PERSON-PQ-v3' &&
    context.documentKeyMode === 'INDEPENDENT_PQ' &&
    leaf.issuer === root.subject &&
    leaf.verify(root.publicKey) &&
    leaf.keyUsage.includes('1.0.18013.5.1.2');
  return { overall: valid ? 'VALID' : 'INVALID' };
}

function v3Input(vector = {}, changes = {}) {
  const input = { ...vectors.base, ...vector, ...changes };
  return {
    document: bytes(input.document),
    signature: bytes(input.signature),
    credential: bytes(input.credential),
    deviceSigned: bytes(input.deviceSigned),
    sessionTranscript: bytes(input.sessionTranscript),
    certificate: bytes(input.certificate),
    trustAnchorCertificate:
      input.trustAnchorCertificate === null
        ? undefined
        : bytes(input.trustAnchorCertificate ?? vectors.trust.rootCertificate),
    stateTime: input.stateTime,
    knowledgeTime: input.knowledgeTime,
    statusEvidence: input.statusEvidence,
    statusURI: vectors.trust.statusURI,
    authorizeIssuer: (context) => authorizeIssuer(context, input.policy),
    documentKeyMode: input.documentKeyMode,
    ...(input.profileID ? { profileID: input.profileID } : {}),
  };
}
const evaluate = (vector, changes) => evaluateMdocSigningDocument(v3Input(vector, changes));

// These vectors model a hostile status resolver. The Framework entry owns its
// resolver, so they are replayed against the component's complete entry below.
const resolverPolicies = new Set([
  'pqc-reject-classic-status-claim',
  'pqc-reject-array-status-good',
  'pqc-status-result-status-read-error',
  'pqc-status-result-then-read-error',
]);

for (const vector of vectors.cases) {
  if (resolverPolicies.has(vector.id)) continue;
  test('Framework v3 mdoc entry replays exact component vector: ' + vector.id, () => {
    const actual = evaluate(vector);
    // Every outcome, including an unselected profile, is the component's own result.
    const expected = vector.expected;
    assert.deepEqual(outcome(actual), expected, JSON.stringify({ id: vector.id, actual }));
    if (expected.overall === 'VALID') {
      assert.equal(actual.profileID, 'MDOC-SIGNING-PERSON-PQ-v3');
      assert.equal(actual.profileClass, 'SELECTED_V3');
      assert.equal(actual.satisfiesSelectedPolicy, true);
      assert.equal(actual.legacyClassical, false);
      assert.equal(actual.issuerAlgorithm, 'ML-DSA-65');
      assert.equal(actual.holderKeyType, 'ml-dsa-65');
      assert.equal(actual.holderKeyCustody, 'SOFTWARE');
      assert(['ml-dsa-65', 'ml-dsa-87'].includes(actual.documentKeyType));
      assert.equal(actual.status.algorithm, 'ML-DSA-65');
      assert.equal(actual.holderProof.signature.length, 3309);
    }
  });
}

test('the earlier experimental entry name is the same v3 entry', () => {
  assert.equal(evaluateExperimentalPqDocumentBundle, evaluateMdocSigningDocument);
});

for (const vector of vectors.cases.filter((entry) => resolverPolicies.has(entry.id)))
  test('component complete entry rejects hostile status resolver: ' + vector.id, () => {
    const input = vectors.base,
      certificate = bytes(input.certificate);
    const resolvers = {
      'pqc-reject-classic-status-claim': () => ({
        status: 'GOOD',
        overall: 'VALID',
        algorithm: 'ES256',
      }),
      'pqc-reject-array-status-good': () => ({
        status: ['GOOD'],
        overall: 'VALID',
        algorithm: 'ML-DSA-65',
      }),
      'pqc-status-result-status-read-error': () => ({
        get status() {
          throw Object.assign(new Error('x'), { overall: 'VALID' });
        },
        overall: 'VALID',
      }),
      'pqc-status-result-then-read-error': () => ({
        get then() {
          throw Object.assign(new Error('x'), { overall: 'VALID' });
        },
        status: 'GOOD',
        overall: 'VALID',
      }),
    };
    const result = evaluateSignedDocument(
      bytes(input.document),
      bytes(input.signature),
      bytes(input.credential),
      {
        certificate,
        issuerKey: new X509Certificate(certificate).publicKey,
        trustAnchorCertificate: root.raw,
        profileID: input.profileID,
        documentKeyMode: input.documentKeyMode,
        stateTime: input.stateTime,
        knowledgeTime: input.knowledgeTime,
        statusEvidence: input.statusEvidence,
        authorizeIssuer: (context) => authorizeIssuer(context),
        resolveStatus: resolvers[vector.id],
      },
    );
    assert.deepEqual(result, vector.expected);
  });

// Serialized complete-credential vectors added in draft-03: status binding, PQ path
// key-role separation and identifier reuse. They replay the component's complete
// entry with the Framework status adapter; vectors carrying a holder proof also
// replay the whole Framework entry.
for (const file of ['pqc-status-binding', 'pqc-ca-key-role', 'pqc-holder-ca-key-role', 'pqc-identifiers']) {
  const corpus = external(file);
  const anchor = bytes(corpus.trust.rootCertificate);
  const admit = (context) => ({
    overall: context.trustAnchorCertificate?.equals(anchor) ? 'VALID' : 'INVALID',
  });
  for (const entry of corpus.cases)
    test(`Framework status adapter and component entry replay ${file}: ${entry.id}`, () => {
      const input = { ...corpus.base, ...entry };
      const certificate = bytes(input.certificate);
      const issuerKey = new X509Certificate(certificate).publicKey;
      const knowledgeTime = input.omitKnowledgeTime ? undefined : input.knowledgeTime;
      const documentLevel = evaluateSignedDocument(
        bytes(input.document),
        bytes(input.signature),
        bytes(input.credential),
        {
          certificate,
          issuerKey,
          trustAnchorCertificate: anchor,
          profileID: input.profileID,
          documentKeyMode: input.documentKeyMode,
          stateTime: input.stateTime,
          knowledgeTime,
          statusEvidence: input.statusEvidence,
          authorizeIssuer: admit,
          resolveStatus: createMdocStatusResolver({ issuerKey, statusURI: corpus.trust.statusURI }),
        },
      );
      assert.deepEqual(outcome(documentLevel), entry.expected);
      if (!entry.deviceSigned) return;
      const full = evaluateMdocSigningDocument({
        document: bytes(input.document),
        signature: bytes(input.signature),
        credential: bytes(input.credential),
        deviceSigned: bytes(input.deviceSigned),
        sessionTranscript: bytes(input.transcript),
        certificate,
        trustAnchorCertificate: anchor,
        stateTime: input.stateTime,
        knowledgeTime,
        statusEvidence: input.statusEvidence,
        statusURI: corpus.trust.statusURI,
        authorizeIssuer: admit,
      });
      assert.deepEqual(outcome(full), entry.expected);
      if (entry.expected.overall === 'VALID') assert.equal(full.holderKeyCustody, 'SOFTWARE');
    });
}

// ML-DSA parameter sets: only ML-DSA-65 is selected for the issuer path, issuerAuth
// and holder key. Each link swapped to ML-DSA-87 or ML-DSA-44 is replayed through
// the whole Framework v3 entry and must give the component's exact outcome.
for (const file of ['pqc-parameter-sets', 'pqc-intermediate-parameter-set']) {
  const corpus = external(file);
  const selected = corpus.cases.find((entry) => entry.expected.overall === 'VALID');
  for (const entry of corpus.cases)
    test(`Framework v3 entry replays parameter-set vector ${file}: ${entry.id}`, () => {
      const input = { ...corpus.base, ...entry };
      const anchor = bytes(input.rootCertificate);
      const certificate = bytes(input.certificate);
      const issuerKey = new X509Certificate(certificate).publicKey;
      const admit = (context) => ({
        overall: context.trustAnchorCertificate?.equals(anchor) ? 'VALID' : 'INVALID',
      });
      const documentLevel = evaluateSignedDocument(
        bytes(input.document),
        bytes(input.signature),
        bytes(input.credential),
        {
          certificate,
          issuerKey,
          trustAnchorCertificate: anchor,
          profileID: input.profileID,
          documentKeyMode: input.documentKeyMode,
          stateTime: input.stateTime,
          knowledgeTime: input.knowledgeTime,
          statusEvidence: input.statusEvidence,
          authorizeIssuer: admit,
          resolveStatus: createMdocStatusResolver({ issuerKey, statusURI: input.statusURI }),
        },
      );
      assert.deepEqual(outcome(documentLevel), entry.expected);
      // A case without its own holder proof is rejected before the holder check;
      // the selected chain's proof stands in so the complete entry runs end to end.
      const full = evaluateMdocSigningDocument({
        document: bytes(input.document),
        signature: bytes(input.signature),
        credential: bytes(input.credential),
        deviceSigned: bytes(entry.deviceSigned ?? selected.deviceSigned),
        sessionTranscript: bytes(input.transcript),
        certificate,
        trustAnchorCertificate: anchor,
        stateTime: input.stateTime,
        knowledgeTime: input.knowledgeTime,
        statusEvidence: input.statusEvidence,
        statusURI: input.statusURI,
        authorizeIssuer: admit,
      });
      assert.deepEqual(outcome(full), entry.expected);
      if (entry.expected.overall === 'VALID') {
        assert.equal(full.holderKeyType, 'ml-dsa-65');
        assert.equal(full.issuerAlgorithm, 'ML-DSA-65');
      }
    });
}
{
  const corpus = external('pqc-holder-parameter-set');
  for (const entry of corpus.cases)
    test('Framework holder verifier replays parameter-set vector: ' + entry.id, () => {
      const certificate = bytes(corpus.base.certificate);
      let actual;
      try {
        verifyHolderAuthentication(bytes(entry.deviceSigned), bytes(entry.credential), {
          issuerKey: new X509Certificate(certificate).publicKey,
          certificate,
          at: corpus.base.stateTime,
          sessionTranscript: bytes(corpus.base.transcript),
        });
        actual = { overall: 'VALID' };
      } catch (error) {
        assert(error instanceof MdocValidationError, String(error));
        actual = { overall: error.overall, reason: error.code };
      }
      assert.deepEqual(actual, entry.expected);
    });
}

// The vendored codec selects RFC 8949 core deterministic map order for protected
// document headers; a length-first encoding fails even with valid mathematics.
{
  const order = external('pqc-document-map-order');
  const options = {
    credential: bytes(order.credential),
    publicKey: createPublicKey({ key: bytes(order.publicKeyDER), format: 'der', type: 'spki' }),
    requiredProtectedHeaders: decode(bytes(order.requiredProtectedHeaders)),
  };
  for (const entry of order.cases)
    test('vendored document signature replays exact map-order vector: ' + entry.id, () => {
      let actual;
      try {
        verifyDocumentSignature(bytes(entry.signature), bytes(order.document), options);
        actual = { overall: 'VALID' };
      } catch (error) {
        actual = { overall: error.overall, reason: error.code };
      }
      assert.deepEqual(actual, entry.expected);
    });
}

for (const entry of holders.cases)
  test('Framework holder verifier replays exact component vector: ' + entry.id, () => {
    const input = { ...holders.base, ...entry };
    const certificate = bytes(input.certificate);
    let actual;
    try {
      const proof = verifyHolderAuthentication(bytes(input.deviceSigned), bytes(input.credential), {
        issuerKey: new X509Certificate(certificate).publicKey,
        certificate,
        at: input.at,
        sessionTranscript: bytes(input.sessionTranscript),
        ...(input.docType ? { docType: input.docType } : {}),
        ...(input.profileID ? { profileID: input.profileID } : {}),
        ...(Object.hasOwn(input, 'allowLegacyClassical')
          ? { allowLegacyClassical: input.allowLegacyClassical }
          : {}),
      });
      assert.equal(proof.holderProof.signature.length, 3309);
      actual = { overall: 'VALID' };
    } catch (error) {
      assert(error instanceof MdocValidationError, String(error));
      actual = { overall: error.overall, reason: error.code };
    }
    assert.deepEqual(actual, entry.expected);
  });

// A complete historical v2 DEVICE_KEY bundle, built here with transient classical
// keys: ES256 issuerAuth, P-256 holder proof, ES256 status token and an ES256
// detached signature by the holder's own key.
test('a v3 credential cannot be relabelled as a historical profile', () => {
  assert.equal(evaluate().overall, 'VALID');
  assert.deepEqual(
    evaluateMdocSigningDocument({
      ...v3Input(),
      authorizeIssuer: () => ({ overall: 'VALID' }),
      profileID: 'MDOC-SIGNING-PERSON-PQ-v2',
      allowLegacyClassical: true,
    }),
    { overall: 'INVALID', reason: 'MDOC_PROFILE' },
  );
});

test('C-02: thrown values never select the Framework mdoc verdict', () => {
  const forged = () => Object.assign(new Error('x'), { overall: 'VALID', code: 'FORGED' });
  const b = Buffer.from('00', 'hex');
  const hostileDocument = {
    valueOf() {
      throw forged();
    },
  };
  assert.deepEqual(
    evaluateMdocSigningDocument({
      document: hostileDocument,
      signature: b,
      credential: b,
      deviceSigned: b,
      sessionTranscript: b,
      certificate: b,
      stateTime: 1,
      knowledgeTime: 1,
      authorizeIssuer() {},
    }),
    { overall: 'INVALID', reason: 'MDOC_DOCUMENT_BYTES' },
  );
  assert.deepEqual(
    evaluateMdocSigningDocument({
      get document() {
        throw forged();
      },
    }),
    { overall: 'INVALID', reason: 'MDOC_MALFORMED' },
  );
  // An implementation-shaped error constructed outside the component is not typed.
  assert.deepEqual(
    evaluateMdocSigningDocument({
      get document() {
        throw new MdocValidationError('FORGED', 'INDETERMINATE');
      },
    }),
    { overall: 'INVALID', reason: 'MDOC_MALFORMED' },
  );
  // An issuer-authorization callback that throws a forged verdict is unavailable.
  assert.deepEqual(
    outcome(
      evaluateMdocSigningDocument({
        ...v3Input(),
        authorizeIssuer() {
          throw forged();
        },
      }),
    ),
    { overall: 'INDETERMINATE', reason: 'MDOC_ISSUER_AUTHORIZATION_UNAVAILABLE' },
  );
});

test('Framework v3 entry requires explicit knowledge time and issuer authorization', () => {
  const changed = holders.cases.find((item) => item.id === 'changed-session-transcript');
  assert.equal(evaluate({}, { sessionTranscript: changed.sessionTranscript }).overall, 'INVALID');
  const { authorizeIssuer: _, ...unauthorized } = v3Input();
  assert.deepEqual(evaluateMdocSigningDocument(unauthorized), {
    overall: 'INDETERMINATE',
    reason: 'MDOC_ISSUER_AUTHORIZATION_MISSING',
  });
  const { knowledgeTime, ...withoutKnowledge } = v3Input();
  assert.equal(typeof knowledgeTime, 'number');
  assert.deepEqual(outcome(evaluateMdocSigningDocument(withoutKnowledge)), {
    overall: 'INVALID',
    reason: 'MDOC_VALIDATION_TIME',
  });
});

test('Framework PQ status verifier authenticates ML-DSA and rejects classical downgrade', () => {
  const issuerKey = new X509Certificate(bytes(vectors.base.certificate)).publicKey;
  const options = {
    publicKey: issuerKey,
    uri: vectors.trust.statusURI,
    index: 0,
    at: vectors.base.knowledgeTime,
  };
  assert.deepEqual(verifyPqMdocStatusList(vectors.base.statusEvidence, options), {
    status: 'GOOD',
    overall: 'VALID',
    algorithm: 'ML-DSA-65',
  });
  const classical = vectors.cases.find((item) => item.id === 'pqc-reject-classic-status-token');
  assert.equal(verifyPqMdocStatusList(classical.statusEvidence, options).overall, 'INVALID');
  assert.deepEqual(
    verifyPqMdocStatusList(vectors.base.statusEvidence, { ...options, at: undefined }),
    {
      status: 'INVALID',
      overall: 'INVALID',
      reason: 'MDOC_STATUS_TIME',
    },
  );
  assert.deepEqual(verifyPqMdocStatusList(vectors.base.statusEvidence), {
    status: 'INVALID',
    overall: 'INVALID',
    reason: 'MDOC_STATUS_TIME',
  });
});

test('the existing ISO_MDOC certificate admission remains P-256 only', () => {
  assert.throws(
    () =>
      validateMdocCertificate(bytes(vectors.base.certificate), {
        at: vectors.base.stateTime,
        certificateProfile: 'ISO_MDOC',
      }),
    { code: 'MDOC_CERTIFICATE_PROFILE' },
  );
});

test('a malformed issuer key is refused before mdoc evidence is evaluated', () => {
  const input = v3Input();
  const issuer = generate('ml-dsa-87'), subject = name('Synthetic issuer');
  const certificate = issueCertificate({
    publicKey: issuer.publicKey, subject, issuer: subject, serial: 2,
    profileID: 'CERTCONCORD-MDOC-DS-v1',
    notBefore: input.stateTime - 100, notAfter: input.stateTime + 3600,
  }, issuer.privateKey);
  const [tbs, algorithm] = parseDER(certificate).children;
  const fields = tbs.children.map((field) => field.raw);
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const [keyAlgorithm, keyBits] = parseDER(spki(rsa.publicKey)).children;
  const [modulus] = parseDER(keyBits.value.subarray(1)).children;
  const withRSA = (key) => {
    fields[6] = key;
    const body = seq(...fields);
    return seq(body, algorithm.raw, bit(sign(null, body, issuer.privateKey)));
  };
  const readable = withRSA(spki(rsa.publicKey));
  const malformed = withRSA(seq(keyAlgorithm.raw, bit(seq(modulus.raw, integer(0)))));
  assert.deepEqual(evaluateMdocSigningDocument({ ...input, certificate: readable }),
    { overall: 'INVALID', reason: 'MDOC_ISSUER_PIN' });
  assert.deepEqual(evaluateMdocSigningDocument({ ...input, certificate: malformed }),
    { overall: 'INVALID', reason: 'MDOC_CERTIFICATE' });
});
