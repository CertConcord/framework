import {
  H,
  b64u,
  dcbor,
  decodeCBOR,
  equal,
  fields,
  certificateFromDER,
  isClassicalKey,
  publicFromDER,
  requireThat,
  sha512,
  spki,
} from './core.mjs';
import { decode, encode, get, unembed, Tag } from './cose.mjs';
import {
  MDOC_ACTIVATION_ELEMENTS,
  NAMESPACE,
  annexCTranscript,
  issuerCertificate,
  openidHandoverTranscript,
  verifyDeviceSigned,
  verifyMdoc,
} from './mdoc.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import { verifyAssertionBytes, webauthnActivationCommitment } from './webauthn.mjs';
import { makeBatch } from './lifecycle.mjs';
import { reportingConstraints } from './no-revocation.mjs';
import { VerificationError } from './verification-result.mjs';
import { evidenceLeaf } from './evidence-plan.mjs';
import { classicalKeyAlgorithm } from './classical-deadline.mjs';

// The retained activation evidence body of a selected CMS or mdoc plan. The commitment
// in OperationPermit.activationEvidenceHash is recomputed from this leaf, and for a PSCP
// package from the retained parent registration that the leaf names.
export const ACTIVATION_EVIDENCE = 'ActivationEvidence';
const maxBytes = 2 * 1024 * 1024;
const kinds = Object.freeze(['WEBAUTHN_ASSERTION', 'WEBAUTHN_BATCH_ASSERTION', 'MDOC_PRESENTATION']);
const proofKinds = Object.freeze({
  HUMAN_WEBAUTHN: ['WEBAUTHN_ASSERTION', 'WEBAUTHN_BATCH_ASSERTION'],
  HUMAN_MDOC: ['MDOC_PRESENTATION'],
});
// The SessionTranscript inputs of each admitted HUMAN_MDOC transport, in CDDL order.
const mdocTransports = Object.freeze({
  ISO_18013_7_ANNEX_C: ['encryptionInfo', 'origin'],
  OPENID4VP_DC_API_JWT: ['origin', 'nonce', 'encryptionJWKThumbprint'],
  OPENID4VP_DIRECT_POST_JWT: ['clientID', 'responseURI', 'nonce', 'encryptionJWKThumbprint'],
});
export const PERSONAL_MDOC = 'PERSONAL_MDOC';

const authorization = (code, overall = 'INVALID') =>
  new VerificationError(code, overall, 'authorization');

/**
 * True when the selected policy makes a retained OrganizationAuthorization the activation
 * body. Such plans carry no ActivationEvidence leaf.
 */
export function organizationActivationBody(policy) {
  return (
    !!policy &&
    (Object.hasOwn(policy, 'organizationDelegation') ||
      policy.documentEvidence?.organizationAuthorization === true)
  );
}
export function activationEvidenceTypes(policy) {
  return organizationActivationBody(policy) ? [] : [ACTIVATION_EVIDENCE];
}

const size = (value, min, max) =>
  Buffer.isBuffer(value) && value.length >= min && value.length <= max;

const text = (value, min, max) =>
  typeof value === 'string' && value.length >= min && value.length <= max;
const httpsOrigin = (value) => {
  try {
    return text(value, 9, 2048) && value.startsWith('https://') && new URL(value).origin === value;
  } catch {
    return false;
  }
};
// The limits of an assertion signature and of the public key in DER, in octets. The second pair is
// the sizes of ML-DSA-87.
const classicalLimits = Object.freeze({ signature: 1024, publicKeyDER: 1024 }),
  mlDSALimits = Object.freeze({ signature: 4627, publicKeyDER: 2614 });
const withinLimits = (assertion, publicKeyDER) => {
  const limits = isClassicalKey(publicFromDER(publicKeyDER)) ? classicalLimits : mlDSALimits;
  return (
    assertion.signature.length <= limits.signature && publicKeyDER.length <= limits.publicKeyDER
  );
};
// Exact deterministic CBOR of one structure: the committed hashes are over these bytes.
function canonical(bytes, max) {
  requireThat(size(bytes, 1, max), 'SHAPE');
  const value = decode(bytes, { maxBytes: max });
  requireThat(equal(encode(value), bytes), 'SHAPE');
  return value;
}
function issuerSignedItem(bytes) {
  const item = canonical(bytes, 8192);
  requireThat(item instanceof Tag && item.tag === 24, 'SHAPE');
  const data = unembed(item);
  requireThat(data instanceof Map && typeof data.get('elementIdentifier') === 'string', 'SHAPE');
  return data.get('elementIdentifier');
}

function mdocShape(value) {
  fields(value, [
    'schemaVersion',
    'kind',
    'bindingID',
    'bindingEpoch',
    'transcript',
    'docType',
    'deviceSigned',
    'issuer',
  ]);
  requireThat(
    value.schemaVersion === 2 &&
      size(value.bindingID, 32, 32) &&
      Number.isSafeInteger(value.bindingEpoch) &&
      value.bindingEpoch >= 0 &&
      text(value.docType, 1, 256),
    'SHAPE',
  );
  const transcript = value.transcript;
  requireThat(Object.hasOwn(mdocTransports, transcript?.transport), 'SHAPE');
  fields(transcript, ['transport', ...mdocTransports[transcript.transport]]);
  requireThat(
    (!Object.hasOwn(transcript, 'origin') || httpsOrigin(transcript.origin)) &&
      (!Object.hasOwn(transcript, 'encryptionInfo') || text(transcript.encryptionInfo, 1, 8192)) &&
      (!Object.hasOwn(transcript, 'nonce') || text(transcript.nonce, 16, 1024)) &&
      (!Object.hasOwn(transcript, 'clientID') || text(transcript.clientID, 1, 2048)) &&
      (!Object.hasOwn(transcript, 'responseURI') || text(transcript.responseURI, 1, 2048)) &&
      (!Object.hasOwn(transcript, 'encryptionJWKThumbprint') ||
        size(transcript.encryptionJWKThumbprint, 32, 32)),
    'SHAPE',
  );
  const device = canonical(value.deviceSigned, 65536);
  requireThat(device instanceof Map, 'SHAPE');
  if (value.issuer !== PERSONAL_MDOC) {
    fields(value.issuer, ['issuerAuth', 'nameSpace', 'items']);
    const auth = canonical(value.issuer.issuerAuth, 65536);
    requireThat(
      Array.isArray(auth) &&
        // The activation elements are issuer-signed in the qualification namespace.
        value.issuer.nameSpace === NAMESPACE &&
        Array.isArray(value.issuer.items) &&
        value.issuer.items.length >= 1 &&
        value.issuer.items.length <= MDOC_ACTIVATION_ELEMENTS.length,
      'SHAPE',
    );
    // Only the three activation elements are retained, each at most once. Any other
    // element, including a credential status reference, makes the body malformed.
    const names = value.issuer.items.map(issuerSignedItem);
    requireThat(
      names.every((name) => MDOC_ACTIVATION_ELEMENTS.includes(name)) &&
        new Set(names).size === names.length,
      'SHAPE',
    );
  }
  return value;
}

function shape(payload) {
  requireThat(Buffer.isBuffer(payload) && payload.length <= maxBytes, 'SHAPE');
  const value = decodeCBOR(payload, { maxBytes, maxItems: 20000 });
  requireThat(value !== null && typeof value === 'object' && !Array.isArray(value), 'SHAPE');
  requireThat(kinds.includes(value.kind), 'SHAPE');
  if (value.kind === 'MDOC_PRESENTATION') return mdocShape(value);
  const batch = value.kind === 'WEBAUTHN_BATCH_ASSERTION';
  fields(value, ['schemaVersion', 'kind', 'assertion', 'credential', ...(batch ? ['manifest'] : [])]);
  requireThat(value.schemaVersion === 1, 'SHAPE');
  const a = value.assertion;
  fields(a, ['credentialID', 'clientDataJSON', 'authenticatorData', 'signature']);
  requireThat(
    size(a.credentialID, 1, 1023) &&
      size(a.clientDataJSON, 1, 8192) &&
      size(a.authenticatorData, 37, 65536) &&
      size(a.signature, 1, mlDSALimits.signature),
    'SHAPE',
  );
  if (value.credential !== 'PASSKEY_PARENT') {
    fields(value.credential, ['publicKeyDER', 'backupEligible']);
    requireThat(
      size(value.credential.publicKeyDER, 1, mlDSALimits.publicKeyDER) &&
        typeof value.credential.backupEligible === 'boolean',
      'SHAPE',
    );
    requireThat(withinLimits(a, value.credential.publicKeyDER), 'SHAPE');
  }
  if (batch) {
    fields(value.manifest, ['schemaVersion', 'contexts']);
    requireThat(
      value.manifest.schemaVersion === 1 &&
        Array.isArray(value.manifest.contexts) &&
        value.manifest.contexts.length >= 1 &&
        value.manifest.contexts.length <= 100 &&
        value.manifest.contexts.every(
          (context) => context !== null && typeof context === 'object' && !Array.isArray(context),
        ),
      'SHAPE',
    );
  }
  return value;
}

// The body of a parent credential names no key, so the limit of its signature is checked here.
function requireParentLimits(evidence, publicKeyDER) {
  if (evidence.credential === 'PASSKEY_PARENT' && !withinLimits(evidence.assertion, publicKeyDER))
    throw authorization('ACTIVATION_EVIDENCE_SHAPE');
}

/**
 * Decode one leaf under the exact activation-evidence grammar. The signature of a PASSKEY_PARENT
 * body may have the length of an ML-DSA-87 signature, because the body does not name the key.
 */
export function decodeActivationEvidence(payload) {
  try {
    return shape(payload);
  } catch {
    throw authorization('ACTIVATION_EVIDENCE_SHAPE');
  }
}

/**
 * Package builder input. A PSCP package names its parent credential by reference, because
 * the parent registration is already retained in PasskeyRawEvidence. An organization
 * plan retains OrganizationAuthorization as the body and admits no ActivationEvidence.
 * Without a body the package is incomplete and verifiers report the missing leaf.
 */
export function activationEvidenceLeaves(
  evidence,
  { policy, passkeyRegistration, personalMdoc },
) {
  if (organizationActivationBody(policy)) {
    if (evidence !== undefined) throw authorization('ACTIVATION_EVIDENCE_DUPLICATE');
    return [];
  }
  if (evidence === undefined) return [];
  if (evidence?.kind === 'MDOC_PRESENTATION') {
    // A presentation of the package's own PersonalMdoc retains no issuer-signed data:
    // the verifier takes issuerAuth, claims and holder key from the PersonalMdoc leaf.
    const personal = personalMdoc && personalIssuerAuth(personalMdoc);
    let body = evidence;
    if (evidence.issuer === PERSONAL_MDOC) {
      if (!personal) throw authorization('ACTIVATION_EVIDENCE_SHAPE');
    } else if (
      personal &&
      Buffer.isBuffer(evidence.issuer?.issuerAuth) &&
      equal(encode(decode(evidence.issuer.issuerAuth)), personal)
    )
      body = { ...evidence, issuer: PERSONAL_MDOC };
    const payload = dcbor(body);
    decodeActivationEvidence(payload);
    return [evidenceLeaf(ACTIVATION_EVIDENCE, payload)];
  }
  let body = evidence;
  if (passkeyRegistration && evidence?.credential !== 'PASSKEY_PARENT') {
    requireThat(
      equal(evidence?.credential?.publicKeyDER, passkeyRegistration.publicKeyDER) &&
        evidence.credential.backupEligible === passkeyRegistration.backupEligible,
      'ACTIVATION_EVIDENCE_KIND',
    );
    body = { ...evidence, credential: 'PASSKEY_PARENT' };
  }
  const payload = Buffer.isBuffer(body) ? body : dcbor(body);
  const decoded = decodeActivationEvidence(payload);
  if (passkeyRegistration) requireParentLimits(decoded, passkeyRegistration.publicKeyDER);
  return [evidenceLeaf(ACTIVATION_EVIDENCE, payload)];
}

/** The issuerAuth bytes of a PersonalMdoc credential leaf. */
export function personalIssuerAuth(credential) {
  return encode(get(decode(credential), 'issuerAuth'));
}

/** The SessionTranscript recomputed from the retained transport inputs. */
export function mdocSessionTranscript(transcript) {
  return transcript.transport === 'ISO_18013_7_ANNEX_C'
    ? annexCTranscript(transcript.encryptionInfo, transcript.origin)
    : openidHandoverTranscript({
        clientID: transcript.clientID,
        responseURI: transcript.responseURI,
        nonce: transcript.nonce,
        origin:
          transcript.transport === 'OPENID4VP_DC_API_JWT' ? transcript.origin : undefined,
        encryptionJWKThumbprint: transcript.encryptionJWKThumbprint,
      });
}

/**
 * The HUMAN_MDOC permit commitment (DCP section 8). It covers the SessionTranscript, the
 * MSO, DeviceSigned, the binding and the ActivationContext, but not which issuer-signed
 * elements were disclosed. `issuerAuth` is the PersonalMdoc issuerAuth in that form.
 */
export function mdocActivationCommitment(evidence, { activationHash, issuerAuth }) {
  return H('MdocActivationEvidence', {
    schemaVersion: 2,
    transport: evidence.transcript.transport,
    sessionTranscriptHash: sha512(encode(mdocSessionTranscript(evidence.transcript))),
    docType: evidence.docType,
    issuerAuthHash: sha512(issuerAuth ?? evidence.issuer.issuerAuth),
    deviceSignedHash: sha512(evidence.deviceSigned),
    bindingID: evidence.bindingID,
    bindingEpoch: evidence.bindingEpoch,
    activationHash,
  });
}

/**
 * The OperationPermit commitment for a decoded WebAuthn body. It binds the assertion and the
 * credential that verifies it: the body's own credential, or for a PASSKEY_PARENT body the
 * retained parent registration given as `credential` ({publicKeyDER, backupEligible}).
 */
export function activationEvidenceCommitment(evidence, credential = evidence.credential) {
  requireThat(credential !== null && typeof credential === 'object', 'ACTIVATION_EVIDENCE_KIND');
  return webauthnActivationCommitment({
    assertionHash: H('WebAuthnAssertion', evidence.assertion),
    credential,
    ...(evidence.kind === 'WEBAUTHN_BATCH_ASSERTION'
      ? {
          batchHash: H('ActivationBatch', {
            schemaVersion: 1,
            contexts: evidence.manifest.contexts,
          }),
        }
      : {}),
  });
}

function verifyBody(evidence, activation, parent) {
  let challenge = H('ActivationContext', activation),
    origin = activation.origin,
    rpID = activation.rpID;
  if (evidence.kind === 'WEBAUTHN_BATCH_ASSERTION') {
    const batch = makeBatch(evidence.manifest.contexts);
    requireThat(
      equal(batch.hash, activation.batchHash) &&
        batch.contexts.some((context) => equal(dcbor(context), dcbor(activation))),
      'BATCH_MEMBERSHIP',
    );
    challenge = batch.hash;
    origin = batch.contexts[0].origin;
    rpID = batch.contexts[0].rpID;
  }
  let credential;
  if (parent) {
    requireThat(
      equal(evidence.assertion.credentialID, parent.registration.credentialID) &&
        equal(sha512(evidence.assertion.credentialID), parent.binding.parentCredentialIDHash),
      'CREDENTIAL_BINDING',
    );
    credential = parent.registration;
  } else
    credential = {
      publicKey: publicFromDER(evidence.credential.publicKeyDER),
      backupEligible: evidence.credential.backupEligible,
    };
  const proof = verifyAssertionBytes(evidence.assertion, credential, {
    challenge,
    origin,
    rpID,
    uv: true,
  });
  return { proof, publicKey: credential.publicKey };
}

// The S2 entries of each verified activation result, keyed by the result object.
const sign1Value = (value) => (value instanceof Tag && value.tag === 18 ? value.value : value)[3];
const activationSignatures = new WeakMap();

/**
 * The S2 entries of a verified activation result: [] for no body or a post-quantum body. A
 * WebAuthn body names its retained assertion signature, role WEBAUTHN_ACTIVATION. A HUMAN_MDOC
 * body names a certificate-bound ES256 qualification issuerAuth, role
 * MDOC_ACTIVATION_ISSUER_AUTH, verified at the permit time under the pinned qualification
 * certificate, and DeviceAuth under a classical holder key, role MDOC_ACTIVATION_DEVICE_AUTH.
 * The live exemptions cover authentication and presentation at the time of use only; a
 * signature retained and relied on later is preservation evidence and follows the deadline of
 * its key at the validation time. The body is a leaf of the DOCUMENT timestamp imprint, so the
 * package verifiers give these entries the DOCUMENT timestamp cover.
 * `carryActivationSignatures` passes the entries on to a derived result.
 */
export function activationClassicalSignatures(result) {
  return (result !== null && typeof result === 'object' && activationSignatures.get(result)) || [];
}
export function carryActivationSignatures(target, result) {
  const entries = activationClassicalSignatures(result);
  if (entries.length) activationSignatures.set(target, entries);
  return target;
}

const issuerProfile = (entry, publicKey) =>
  entry.certificateProfile ??
  (publicKey.asymmetricKeyType === 'ml-dsa-65' ? MDOC_SIGNING_PQ_CERTIFICATE_PROFILE : 'ISO_MDOC');

/**
 * The HUMAN_MDOC presentation checks after the commitment: issuerAuth and the disclosed
 * digests at the permit time under the relying party's qualification-issuer trust input
 * (or the already verified PersonalMdoc facts), DeviceAuth over the recomputed transcript,
 * the device-signed activation_hash, the binding claims, the qualification and, in an
 * mdoc plan, the PersonalMdoc holder key.
 */
function verifyMdocBody(
  evidence,
  { permit, policy, qualificationIssuers, personalMdoc, classicalDeadlines, classicalCoverage },
  hold,
) {
  const activationHash = H('ActivationContext', permit.activation),
    sessionTranscript = mdocSessionTranscript(evidence.transcript),
    expectedDeviceClaims = new Map([[NAMESPACE, new Map([['activation_hash', activationHash]])]]);
  let claims,
    holderPublicKey,
    issuerConfigured = true,
    signatures = [];
  if (evidence.issuer === PERSONAL_MDOC) {
    requireThat(evidence.docType === personalMdoc.docType, 'MDOC_DOCUMENT');
    verifyDeviceSigned(decode(evidence.deviceSigned), {
      holderPublicKey: personalMdoc.holderPublicKey,
      sessionTranscript,
      docType: evidence.docType,
      expectedDeviceClaims,
    });
    claims = personalMdoc.claims;
    holderPublicKey = personalMdoc.holderPublicKey;
  } else {
    const issuerAuth = decode(evidence.issuer.issuerAuth),
      certificate = issuerCertificate(new Map([['issuerAuth', issuerAuth]]));
    // Issuers are admitted by exact certificate pin, without chain building. An absent or
    // empty list is missing verifier configuration: the presented certificate then serves
    // only to evaluate the presentation, so an established failure is still reported, and
    // the admission itself is reported as INDETERMINATE by the caller.
    issuerConfigured = Array.isArray(qualificationIssuers) && qualificationIssuers.length > 0;
    const entry = issuerConfigured
      ? qualificationIssuers.find((candidate) => equal(candidate?.certificate, certificate))
      : { certificate };
    requireThat(entry, 'UNTRUSTED_ISSUER');
    const issuerKey = certificateFromDER(entry.certificate).publicKey,
      namespace = evidence.issuer.nameSpace,
      response = encode({
        version: '1.0',
        documents: [
          {
            docType: evidence.docType,
            issuerSigned: {
              nameSpaces: new Map([[namespace, evidence.issuer.items.map((item) => decode(item))]]),
              issuerAuth,
            },
            deviceSigned: decode(evidence.deviceSigned),
          },
        ],
        status: 0,
      }),
      verified = verifyMdoc(
        response,
        {
          issuerKey,
          certificate: entry.certificate,
          certificateProfile: issuerProfile(entry, issuerKey),
          sessionTranscript,
          requested: new Map([[namespace, [...MDOC_ACTIVATION_ELEMENTS]]]),
          docType: evidence.docType,
          at: permit.issuedAt,
          expectedDeviceClaims,
          // A certificate-bound ES256 issuerAuth is verified at the permit time and judged by
          // the package verifier (S2); any other ES256 issuerAuth meets the relying party's
          // deadlines at the permit time.
          deferClassical: true,
          ...(classicalDeadlines === undefined ? {} : { classicalDeadlines }),
          ...(classicalCoverage === undefined ? {} : { classicalCoverage }),
        },
        hold,
      ),
      values = verified.claims.get(namespace);
    claims = Object.fromEntries(MDOC_ACTIVATION_ELEMENTS.map((name) => [name, values.get(name)]));
    holderPublicKey = verified.holderPublicKey;
    signatures = (verified.classicalSignatures ?? []).map((entry) => ({
      ...entry,
      role: 'MDOC_ACTIVATION_ISSUER_AUTH',
    }));
  }
  // DeviceAuth under a classical holder key is retained classical evidence as well.
  const holderAlgorithm = classicalKeyAlgorithm(holderPublicKey);
  if (holderAlgorithm)
    signatures.push({
      algorithm: holderAlgorithm,
      role: 'MDOC_ACTIVATION_DEVICE_AUTH',
      signature: sign1Value(get(get(decode(evidence.deviceSigned), 'deviceAuth'), 'deviceSignature')),
    });
  requireThat(
    claims.device_binding_id === b64u(evidence.bindingID) &&
      claims.binding_epoch === evidence.bindingEpoch &&
      Array.isArray(policy?.acceptedQualifications) &&
      policy.acceptedQualifications.includes(claims.qualification) &&
      (!personalMdoc ||
        (equal(spki(holderPublicKey), spki(personalMdoc.holderPublicKey)) &&
          personalMdoc.claims.device_binding_id === b64u(evidence.bindingID) &&
          personalMdoc.claims.binding_epoch === evidence.bindingEpoch)),
    'QUALIFICATION_DEVICE_BINDING',
  );
  return { issuerConfigured, signatures };
}

function verifyMdocEvidence(
  evidence,
  { permit, policy, qualificationIssuers, format, personalMdoc, classicalDeadlines, classicalCoverage },
  signaturesOut,
  hold,
) {
  // The PERSONAL_MDOC form exists only in an mdoc plan, and an mdoc plan requires it
  // whenever the presented issuerAuth is the PersonalMdoc's own.
  if (evidence.issuer === PERSONAL_MDOC) {
    if (format !== 'MDOC') throw authorization('ACTIVATION_EVIDENCE_SHAPE');
    if (!personalMdoc) throw authorization('ECP_MISSING_OBJECT', 'INDETERMINATE');
  } else if (personalMdoc && equal(evidence.issuer.issuerAuth, personalMdoc.issuerAuth))
    throw authorization('ACTIVATION_EVIDENCE_SHAPE');
  const activationHash = H('ActivationContext', permit.activation);
  const failures = [];
  if (
    !equal(
      mdocActivationCommitment(evidence, {
        activationHash,
        issuerAuth: evidence.issuer === PERSONAL_MDOC ? personalMdoc.issuerAuth : undefined,
      }),
      permit.activationEvidenceHash,
    ) ||
    // The DC API transcripts bind the origin; it is the permit's activation origin.
    (Object.hasOwn(evidence.transcript, 'origin') &&
      evidence.transcript.origin !== permit.activation.origin)
  )
    failures.push(authorization('ACTIVATION_EVIDENCE_HASH'));
  try {
    const { issuerConfigured, signatures } = reportingConstraints(hold, (hold) =>
      verifyMdocBody(
        evidence,
        {
          permit,
          policy,
          qualificationIssuers,
          personalMdoc,
          classicalDeadlines,
          classicalCoverage,
        },
        hold,
      ),
    );
    signaturesOut.push(...signatures);
    // Ranked after every established INVALID or UNSUPPORTED failure of this body.
    if (!issuerConfigured)
      failures.push(authorization('ACTIVATION_QUALIFICATION_ISSUERS_MISSING', 'INDETERMINATE'));
  } catch (error) {
    failures.push(error);
  }
  return failures;
}

/**
 * Verify a retained activation body against its authenticated permit.
 * `parent` is the PSCP parent credential ({registration, binding}); it is required for
 * the passkey plans and forbidden elsewhere. A HUMAN_MDOC body also needs the selected
 * `policy`, the plan `format` ('CMS' or 'MDOC'), the relying party's
 * `qualificationIssuers` ([{certificate, certificateProfile?}]) for a disclosed credential
 * and, in an mdoc plan, the `personalMdoc` facts {issuerAuth, docType, claims,
 * holderPublicKey}. A failed commitment and a failed body are both evaluated; the error
 * names the first and lists every failure in `failures`. A path constraint of the qualification
 * issuer certificate that is not processed is noted with `hold`.
 */
export function verifyActivationEvidence(
  payload,
  {
    permit,
    parent,
    policy,
    qualificationIssuers,
    format,
    personalMdoc,
    classicalDeadlines,
    classicalCoverage,
  },
  hold,
) {
  if (!Object.hasOwn(proofKinds, permit.proofMode))
    throw authorization('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED');
  if (payload === undefined)
    throw authorization('ECP_MISSING_OBJECT', 'INDETERMINATE');
  const evidence = decodeActivationEvidence(payload);
  if (parent) requireParentLimits(evidence, spki(parent.registration.publicKey));
  const activation = permit.activation;
  // HUMAN_WEBAUTHN and HUMAN_MDOC both define a body, so a body of the other kind is wrong.
  if (!proofKinds[permit.proofMode].includes(evidence.kind))
    throw authorization('ACTIVATION_EVIDENCE_KIND');
  if (evidence.kind === 'MDOC_PRESENTATION') {
    if (parent) throw authorization('ACTIVATION_EVIDENCE_KIND');
    const signatures = [];
    const failures = verifyMdocEvidence(
      evidence,
      { permit, policy, qualificationIssuers, format, personalMdoc, classicalDeadlines, classicalCoverage },
      signatures,
      hold,
    );
    if (failures.length) {
      const error = failures[0];
      error.failures = failures.map((failure) => failure.code);
      throw error;
    }
    const result = {
      kind: evidence.kind,
      activation: 'EVIDENCE_VERIFIED',
      // Binding currency at activation remains the permit authority's statement.
      activationCredential: 'PERMIT_AUTHORITY_ATTESTED',
      activationTransport: evidence.transcript.transport,
      qualificationStatus:
        evidence.issuer === PERSONAL_MDOC ? 'COVERED_BY_PERSONAL_MDOC' : 'NOT_EVALUATED',
    };
    if (signatures.length) activationSignatures.set(result, signatures);
    return result;
  }
  if (
    (evidence.credential === 'PASSKEY_PARENT') !== !!parent ||
    (evidence.kind === 'WEBAUTHN_BATCH_ASSERTION') !== Object.hasOwn(activation, 'batchHash')
  )
    throw authorization('ACTIVATION_EVIDENCE_KIND');
  const failures = [];
  const credential = parent
    ? {
        publicKeyDER: spki(parent.registration.publicKey),
        backupEligible: parent.registration.backupEligible,
      }
    : evidence.credential;
  if (!equal(activationEvidenceCommitment(evidence, credential), permit.activationEvidenceHash))
    failures.push(authorization('ACTIVATION_EVIDENCE_HASH'));
  let proof, publicKey;
  try {
    ({ proof, publicKey } = verifyBody(evidence, activation, parent));
  } catch (error) {
    failures.push(error);
  }
  if (failures.length) {
    const error = failures[0];
    error.failures = failures.map((failure) => failure.code);
    throw error;
  }
  const result = {
    kind: evidence.kind,
    activation: 'EVIDENCE_VERIFIED',
    activationCredential: parent ? 'CERTIFIED_BINDING' : 'PERMIT_AUTHORITY_ATTESTED',
    counter: proof.counter,
  };
  const algorithm = classicalKeyAlgorithm(publicKey);
  if (algorithm)
    activationSignatures.set(result, [
      { algorithm, role: 'WEBAUTHN_ACTIVATION', signature: evidence.assertion.signature },
    ]);
  return result;
}

/** Whether a failure of a body verified in place is raised after every other selected check. */
export const isDeferredActivation = (error) =>
  error instanceof VerificationError &&
  (error.overall === 'INDETERMINATE' || error.code === 'UNSUPPORTED_CREDENTIAL_ALGORITHM');

/**
 * The activation outcome of a selected non-organization plan for a package verifier:
 * `{activated}` for a body verified in place, or `{deferred}` for an outcome the caller
 * raises after every other selected check. Deferred outcomes are the missing body, any body
 * under a proofMode without a defined body (UNSUPPORTED, see deferredActivationOutcome), a body
 * whose credential algorithm is not supported and an INDETERMINATE result of a verified body
 * (missing verifier configuration). A malformed body, a body of the wrong kind and every other
 * INVALID body failure are thrown at once.
 */
export function packageActivationOutcome(payload, options, hold) {
  const deferred = deferredActivationOutcome(options.permit, { present: payload !== undefined });
  if (deferred) return { deferred };
  try {
    return { activated: verifyActivationEvidence(payload, options, hold) };
  } catch (error) {
    if (isDeferredActivation(error)) return { deferred: error };
    throw error;
  }
}

/**
 * The result fields of a verified activation body beyond `activation` and
 * `activationCredential`: a HUMAN_MDOC result states its transport and whether the
 * qualification credential's status was evaluated. WebAuthn results add neither.
 */
export function activationResultFields(activated) {
  return activated?.kind === 'MDOC_PRESENTATION'
    ? {
        activationTransport: activated.activationTransport,
        qualificationStatus: activated.qualificationStatus,
      }
    : {};
}

/**
 * The outcome of a selected plan whose package lacks its ActivationEvidence leaf. A
 * proofMode without a defined body is unsupported; otherwise the evidence is missing.
 * By the result contract, package verifiers raise it after every other selected check, so
 * an established failure elsewhere keeps its outcome.
 */
export function missingActivationEvidence(permit) {
  return ['HUMAN_SESSION', 'WORKLOAD'].includes(permit.proofMode)
    ? authorization('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED')
    : authorization('ECP_MISSING_OBJECT', 'INDETERMINATE');
}

/**
 * The deferred outcome of a selected plan's activation body: the missing-body outcome when
 * the leaf is absent, UNSUPPORTED when any leaf is present under a proofMode without a
 * defined body (HUMAN_SESSION or WORKLOAD), and undefined when the body is verified in
 * place. Anyone can attach a leaf, so an undefined body is raised with the other
 * UNSUPPORTED outcomes, after every established INVALID. Under HUMAN_WEBAUTHN and
 * HUMAN_MDOC the leaf is decoded and shape-checked once by verifyActivationEvidence: a
 * malformed body is INVALID ACTIVATION_EVIDENCE_SHAPE and a body of the other defined kind
 * is INVALID ACTIVATION_EVIDENCE_KIND, on every path.
 */
export function deferredActivationOutcome(permit, { present }) {
  if (!present) return missingActivationEvidence(permit);
  return ['HUMAN_SESSION', 'WORKLOAD'].includes(permit.proofMode)
    ? authorization('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED')
    : undefined;
}

/**
 * The PSCP rule for the two assertions of one parent credential: when either signature
 * counter is non-zero, the raw-signing counter is greater than the activation counter.
 */
export function requireParentCounterOrder(activationCounter, rawCounter) {
  if (activationCounter !== 0 || rawCounter !== 0)
    requireThat(rawCounter > activationCounter, 'SIGN_COUNT_ROLLBACK');
}
