// The single registry of named classical-output exceptions.
//
// Post-quantum is the default. Classical key generation, signing and encryption are refused
// with CLASSICAL_OUTPUT_UNSUPPORTED unless the caller names one of the exceptions below and the
// exception covers the primitive. Verification of classical signatures is never gated here; on
// the verification side every classical signature that becomes evidence stays bound by the S2
// deadline of its algorithm's tier (classical-deadline.mjs), and no exception makes a
// post-quantum claim. Only three live uses are evaluated without that deadline, and each
// reports its classicalTier: WebAuthn authentication, ACME retrieval and the
// ISO-18013-IDENTITY live presentation. The list is closed.
//
// Each entry lists the classical inventory rows it covers, the primitives it may reach, the S2
// algorithm identifiers that bound its signatures, and its isolation note.
//
// No string identifier releases classical output for test fixtures. Fixtures hold an
// unforgeable token instead: a private frozen object that only classicalFixtureBinder() returns,
// once per process. Only classical-fixtures.mjs imports the binder, which
// classical-output-gate.test.mjs enforces for every module and for the SDK package. The token
// lives in this import-free module rather than in core.mjs so that the browser-only driver
// (browser.mjs, which must not load node:crypto) can check it too.

export const CLASSICAL_OUTPUT_UNSUPPORTED = 'CLASSICAL_OUTPUT_UNSUPPORTED';
export const CLASSICAL_EXCEPTION_UNKNOWN = 'CLASSICAL_EXCEPTION_UNKNOWN';

export const ISO_18013_IDENTITY = 'ISO-18013-IDENTITY';
export const OPENID_TRANSPORT = 'OPENID-TRANSPORT';
export const WEBAUTHN_EXTERNAL_AUTHENTICATOR = 'WEBAUTHN-EXTERNAL-AUTHENTICATOR';
export const HARDWARE_KEY_ATTESTATION = 'HARDWARE-KEY-ATTESTATION';
export const CSC_REMOTE_SIGNING = 'CSC-REMOTE-SIGNING';
export const GOOGLE_CLOUD_KMS = 'GOOGLE-CLOUD-KMS';
export const ACME_TLS_ACQUISITION = 'ACME-TLS-ACQUISITION';

const fixtureToken = Object.freeze(Object.create(null));
let fixtureTokenReleased = false;

const entry = (value) =>
  Object.freeze({
    ...value,
    rows: Object.freeze([...value.rows]),
    primitives: Object.freeze([...value.primitives]),
    deadlineAlgorithms: Object.freeze([...value.deadlineAlgorithms]),
    postQuantumClaim: false,
  });

export const CLASSICAL_EXCEPTIONS = Object.freeze({
  [ISO_18013_IDENTITY]: entry({
    rows: ['P10', 'P14', 'P16', 'V05'],
    primitives: [
      'core.generate',
      'core.sign',
      'pki.issueCertificate',
      'pki.classicalSubject',
      'revocation.issueCRL',
      'cose.sign1',
      'mdoc.issueMdoc',
      'jose.signJWS',
      'openid.mdocProofES256',
    ],
    deadlineAlgorithms: ['ecdsa-p256'],
    isolation:
      'ISO/IEC 18013-5 and 18013-7 identity and transport only: IACA, document signer and ' +
      'reader certificates and their CRL, issuerAuth of an externally issued identity mdoc, ' +
      'DeviceAuth, reader authentication, the Annex C HPKE session (the @hpke/core module as ' +
      'a whole, used only by mdoc.mjs) and an issuer that explicitly accepts ES256 holder ' +
      'proofs for an ISO mdoc. Never a document signature or a document claim.',
  }),
  [OPENID_TRANSPORT]: entry({
    rows: ['P13', 'P15'],
    primitives: ['core.generate', 'jose.signJWS', 'jose.encryptJWE'],
    deadlineAlgorithms: ['ecdsa-p256'],
    isolation:
      'OAuth 2.0 and OpenID4VCI/OpenID4VP transport only: client assertion, DPoP, the ' +
      'holder proof of an ISO mdoc credential request and ECDH-ES response encryption. ' +
      'Never a credential, status or document signature.',
  }),
  [WEBAUTHN_EXTERNAL_AUTHENTICATOR]: entry({
    rows: ['P07', 'V08', 'V18'],
    primitives: [
      'core.generate',
      'core.sign',
      'passkey.rawSigning',
      'pki.issueCertificate',
      'pki.classicalSubject',
      'pki.prepareCMS',
    ],
    deadlineAlgorithms: ['ecdsa-p256', 'ed25519'],
    isolation:
      'The signature value is computed by a WebAuthn authenticator outside the project ' +
      '(ESP256, ESP256-split, ARKG-P256 raw signing and WebAuthn assertions). The project ' +
      'binds the authenticator key and assembles the container around the value; it never ' +
      'holds the private key. A Passkey certificate has an ML-DSA issuer; only its subject ' +
      'key is classical. pki.issueCertificate is listed only for the authenticator vendor ' +
      'attestation chain (a P-256 root and attestation certificate, as WebAuthn packed ' +
      'attestation requires), which the in-repository authenticator simulators stand in for.',
  }),
  [HARDWARE_KEY_ATTESTATION]: entry({
    rows: ['V13'],
    primitives: [],
    deadlineAlgorithms: ['ecdsa-p256', 'rsa'],
    isolation:
      'Verification of Android, Apple and TPM key attestation chains only. No classical ' +
      'output is admitted under this exception.',
  }),
  [CSC_REMOTE_SIGNING]: entry({
    rows: ['P25'],
    primitives: ['providers.CSCProvider'],
    deadlineAlgorithms: ['ecdsa-p256'],
    isolation:
      'A Cloud Signature Consortium remote service that offers only ECDSA P-256; the key ' +
      'and the signature stay with the external provider.',
  }),
  [GOOGLE_CLOUD_KMS]: entry({
    rows: ['P25'],
    primitives: ['providers.GoogleKMSProvider'],
    deadlineAlgorithms: ['ecdsa-p256'],
    isolation:
      'A Google Cloud KMS EC_SIGN_P256_SHA256 key; the key and the signature stay with the ' +
      'external provider.',
  }),
  [ACME_TLS_ACQUISITION]: entry({
    rows: ['P30'],
    primitives: ['core.generate', 'jose.signJWS', 'enrollment.createCSR', 'pki.classicalSubject'],
    deadlineAlgorithms: ['ecdsa-p256'],
    isolation:
      'RFC 8555 TLS certificate acquisition only: the ACME account key, the TLS key CSR and ' +
      'the issued TLS certificate. Revisited after the ACME pqc-tlsjws adoption call.',
  }),
});

/** The registry entry of a named exception, or undefined for an unknown identifier. */
export function classicalExceptionEntry(id) {
  if (typeof id !== 'string' || !Object.hasOwn(CLASSICAL_EXCEPTIONS, id)) return undefined;
  return CLASSICAL_EXCEPTIONS[id];
}

/** True for a registered exception identifier or the fixture token. */
export const classicalExceptionKnown = (id) =>
  id === fixtureToken || classicalExceptionEntry(id) !== undefined;

/** True when the named exception, or the fixture token, admits the primitive. */
export function classicalExceptionCovers(id, primitive) {
  if (id === fixtureToken) return true;
  const e = classicalExceptionEntry(id);
  return !!e && e.primitives.includes(primitive);
}

/**
 * Returns the fixture token, once per process. Only classical-fixtures.mjs may import this
 * function; any later call is refused.
 */
export function classicalFixtureBinder() {
  if (fixtureTokenReleased) {
    const error = new Error(CLASSICAL_OUTPUT_UNSUPPORTED);
    error.code = CLASSICAL_OUTPUT_UNSUPPORTED;
    throw error;
  }
  fixtureTokenReleased = true;
  return fixtureToken;
}
