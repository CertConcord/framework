import type { KeyObject, X509Certificate } from 'node:crypto';
export const profiles: readonly ['CMS', 'MDOC'];
export interface EvidenceLeaf {
  id: Buffer;
  type: string;
  payload: Buffer;
}
export interface VerificationPlan {
  schemaVersion: 2;
  profile: string;
  objects: Record<string, Buffer>;
}
export interface EvidencePackage {
  schemaVersion: 2;
  plan: VerificationPlan;
  objects: EvidenceLeaf[];
}
export interface SignaturePolicy {
  schemaVersion: 1;
  allowedProfiles: string[];
  allowedOrigins: string[];
  rpID: string;
  audience: string;
  maxActivationLifetime: number;
  requireTrustedTime: boolean;
  /**
   * Native mdoc: the whole evidence is post-quantum, meaning issuerAuth, holder key, status
   * token and document key. Only MDOC-SIGNING-PERSON-PQ-v3 satisfies it; a historical v2
   * credential with an ML-DSA document key fails with MDOC_ECP_ASSURANCE.
   */
  requirePostQuantumDocument?: boolean;
  documentEvidence?: {
    profile: 'certconcord-document-evidence-draft-03';
    organizationAuthorization: boolean;
  };
  [field: string]: unknown;
}
export interface MTCTrust {
  caID: string;
  caPublicKey: KeyObject;
  members: { id: string; operatorID: string; publicKey: KeyObject }[];
  threshold: number;
  policyHash: Buffer;
  rtmHash: Buffer;
  membershipEpoch: number;
  /** Revoked serial ranges of the relying party; required, and an empty list is valid. */
  revokedRanges: { logNumber: number | bigint; start: number | bigint; end: number | bigint }[];
  [field: string]: unknown;
}
export interface LogSigner {
  name: string;
  publicKey: KeyObject;
  scheme: string;
  operatorID?: string;
}
export interface IssuanceScope {
  trustDomainID: Buffer;
  issuerID: string;
  issuerKeyID: Buffer;
  representation: 'X509' | 'MTC' | 'MDOC';
}
export interface AuthorityQuery {
  certificate?: Buffer;
  publicKeyDER?: Buffer;
  role: string;
  scope: {
    trustDomainID: Buffer;
    profileID?: string;
    issuerID?: string;
    representation?: 'X509' | 'MTC' | 'MDOC';
    purpose?: string;
  };
  stateTime: number;
  knowledgeTime: number;
  /** As for the status of a timestamp authority, in a TIMESTAMP_AUTHORITY query. */
  revocationProbe?: true;
}
export interface AuthorityDecision {
  overall: 'VALID' | 'INVALID' | 'INDETERMINATE' | 'UNSUPPORTED';
  reason: string;
  [field: string]: unknown;
}
/**
 * A TSA status decision. Under the post-quantum subset it declares evidenceAlgorithms, the
 * signature algorithms of the status evidence relied on. The declaration is the evaluator's
 * own and cannot be checked by the verifier. Undeclared, a VALID decision is INDETERMINATE
 * PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED; a name other than ML-DSA-65 or ML-DSA-87 is
 * UNSUPPORTED PQ_SUBSET_CLASSICAL_STATUS; an INVALID decision keeps its outcome.
 */
export interface TimestampStatusDecision extends AuthorityDecision {
  evidenceAlgorithms?: string[];
}
/**
 * Copies of the revocation records in SignedData.crls of an EXTERNAL-RFC3161 token. No signature of
 * the token covers them: a good record here proves nothing. This verifier uses only a CRL that lists
 * the TSA certificate of the token. The status decision still has to read the others.
 */
export interface CarriedRevocationRecords {
  crls: Buffer[];
  /** RFC 5940 OCSP responses, without the element around them. */
  ocsp: Buffer[];
  /** Whole elements of any other format. */
  other: Buffer[];
}
/** How many such records a token carries. The count itself changes no result. */
export interface UnevaluatedRevocationCounts {
  readonly crls: number;
  readonly ocsp: number;
  readonly other: number;
}
export interface CommonTrust {
  trustDomainID: Buffer;
  issuanceScope: IssuanceScope;
  authorityResolver: (query: AuthorityQuery) => AuthorityDecision;
  expectedPolicy: SignaturePolicy;
  permitCertificate: Buffer;
  receiptCertificate: Buffer;
  knowledgeTime?: number;
  raCertificate: Buffer;
  organizationAuthorities?: {
    organizationID: Buffer;
    certificate: Buffer;
    statusCertificate: Buffer;
  }[];
  timestamp?: {
    certificate: Buffer;
    issuerKey: KeyObject;
    policy: string;
    /** In Unix seconds. A token whose upper bound is not before it is INVALID TSA_TIME_OR_REVOCATION. */
    revokedAt?: number;
    status: (input: {
      certificate: Buffer;
      genTime: number;
      stateTime: number;
      knowledgeTime: number;
      /**
       * Set on the second question about a token: whether the key was revoked by `stateTime`, which is
       * then the time by which the token is proven to have existed, or the knowledge time.
       */
      revocationProbe?: true;
      unevaluatedRevocation?: CarriedRevocationRecords;
    }) => boolean | TimestampStatusDecision;
    /**
     * Relying-party selection of the post-quantum subset. A token outside it that passes
     * every other check, such as a valid classical EXTERNAL-RFC3161 token, is UNSUPPORTED
     * PQ_SUBSET_CLASSICAL_TIMESTAMP, and the status decision declares its evidence algorithms.
     * Absent, verification is unchanged.
     */
    postQuantumSubset?: 'CERTCONCORD-PQ-SUBSET-v1';
    /**
     * The relying party's own assertion that exactly these token bytes existed no later than
     * `upperBound`, in Unix seconds, for example from an evidence record it has verified. At or
     * after the notAfter of the TSA certificate a token counts only with such a bound, earlier
     * than that end and no earlier than the token's own lower bound; otherwise the result is
     * INDETERMINATE DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE. When a CRL inside the token puts the TSA
     * key in doubt, the bound has to be earlier than that revocation too, or the result is
     * INDETERMINATE TSA_REVOKED_NO_POE. A proof for another token is ignored. Any other
     * shape is refused when the verifier is created, also when the proof is not needed.
     */
    proofOfExistence?: { token: Buffer; upperBound: number };
  } & (
    | { signatureProfile?: 'CERTCONCORD-PQ'; trustedIssuerName?: never }
    | { signatureProfile: 'EXTERNAL-RFC3161'; trustedIssuerName: Buffer }
  );
  passkeyStatus?: (
    binding: unknown,
    time: { at: number; knowledgeTime: number },
  ) => boolean | AuthorityDecision;
  executionBindingCertificate?: Buffer;
  executionStatus?: (
    binding: unknown,
    time: { at: number; knowledgeTime: number },
  ) => boolean | AuthorityDecision;
  /**
   * Admitted issuers of a separately disclosed HUMAN_MDOC qualification credential, by
   * exact issuer certificate pin without chain building. The profile defaults from the key:
   * MDOC_SIGNING_PQ_V3 for ML-DSA-65, otherwise ISO_MDOC. A certificate outside a non-empty
   * list is INVALID UNTRUSTED_ISSUER; an absent or empty list yields INDETERMINATE
   * ACTIVATION_QUALIFICATION_ISSUERS_MISSING.
   */
  qualificationIssuers?: { certificate: Buffer; certificateProfile?: string }[];
  /**
   * Relying-party deadlines of classical signatures, in Unix seconds, by algorithm. An omitted
   * algorithm takes its tier default: tier A (ed25519, ecdsa-p256) 1796169600
   * (2026-12-02T00:00:00Z), tier B (ecdsa-p384, ecdsa-p521, rsa) 1805068800
   * (2027-03-15T00:00:00Z). Any other key or a value that is not a non-negative safe integer
   * is INVALID CLASSICAL_DEADLINE_CONFIG.
   */
  classicalDeadlines?: Partial<
    Record<'ed25519' | 'ecdsa-p256' | 'ecdsa-p384' | 'ecdsa-p521' | 'rsa', number>
  >;
  /**
   * Relying-party source of post-quantum time evidence over a classical signature value at or
   * after its deadline. It answers undefined or exactly { coverUpperBound }; the signature
   * counts only when that bound is strictly earlier than the deadline.
   */
  classicalCoverage?: (query: ClassicalCoverageQuery) => { coverUpperBound: number } | undefined;
}
/** The frozen query given to classicalCoverage. */
export interface ClassicalCoverageQuery {
  algorithm: 'ed25519' | 'ecdsa-p256' | 'ecdsa-p384' | 'ecdsa-p521' | 'rsa';
  tier: 'A' | 'B';
  role: string;
  signatureHash: string;
  certificateHash?: string;
  deadline: number;
}
export type CMSTrust = CommonTrust & {
  statusCertificate: Buffer;
  issuerCertificate?: Buffer;
  /**
   * Relying-party selection of the post-quantum subset for the X.509 issuer key. An X.509
   * document certificate issued under a key other than ML-DSA-65 or ML-DSA-87 that passes
   * every other check is UNSUPPORTED PQ_SUBSET_CLASSICAL_ISSUER. Absent, verification is
   * unchanged.
   */
  postQuantumSubset?: 'CERTCONCORD-PQ-SUBSET-v1';
} & (
    | { mtc: MTCTrust; issuerPublicKey?: never }
    | { issuerPublicKey: KeyObject; mtc?: never }
  );
export interface MdocTrust extends CommonTrust {
  issuerCertificate: Buffer;
  issuerPublicKey: KeyObject;
  issuerRoots: X509Certificate[];
  sealCertificate: Buffer;
  /**
   * The status list the credential must name. An issuer may open further lists: read the URI
   * from `sub` of the CredentialStatusList token in the package, admit it with the rule selected
   * for this issuer, and pass it here. Verification fails unless the authenticated credential
   * and the token both name this URI.
   */
  statusURI: string;
  credentialLogTrust: {
    log: LogSigner;
    members: LogSigner[];
    threshold: number;
    /**
     * Relying-party selection of the post-quantum subset: only CERTCONCORD-MLDSA87-SUBTREE-v1
     * mirror cosignatures count toward the threshold; a proof that reaches it only with other
     * mirrors is UNSUPPORTED PQ_SUBSET_TRANSPARENCY_THRESHOLD. A verify-only ed25519-log key is allowed.
     */
    postQuantumSubset?: 'CERTCONCORD-PQ-SUBSET-v1';
    /**
     * Whether ML-DSA-44 mirror cosignatures count toward the threshold; false when absent. A
     * proof that reaches it only with them is UNSUPPORTED CREDENTIAL_LOG_MIRROR_ALGORITHM.
     */
    countMlDsa44?: boolean;
  };
  docType?: string;
  /** Defaults from the pinned issuer key: MDOC_SIGNING_PQ_V3 for ML-DSA-65, otherwise ISO_MDOC. */
  certificateProfile?: string;
  /**
   * Explicit selection of the historical v2 classical mdoc profiles (ES256 issuerAuth,
   * P-256 holder, DEVICE_KEY/PASSKEY_KEY). Only the Boolean true enables them; their
   * results carry a legacy mdocProfile label and never satisfy the selected v3 suite.
   */
  allowLegacyClassical?: boolean;
  /** Required with allowLegacyClassical: the exact historical v2 profile ID being selected. */
  legacyProfileID?:
    | 'MDOC-SIGNING-PERSON-PQ-v2'
    | 'MDOC-SIGNING-PERSON-DEVICE-v2'
    | 'MDOC-SIGNING-PERSON-ASSOCIATED-v2';
  /**
   * A named legacy replay of retained v2 originals may state its own replay policy. Only
   * this exact value is accepted, and it never applies to a v3 credential.
   */
  legacyReplayPolicy?: { requirePostQuantumDocument: false };
}
export type VerificationOutcome = 'VALID' | 'INVALID' | 'INDETERMINATE' | 'UNSUPPORTED';
export type VerificationDimension =
  | 'integrity'
  | 'issuerTrust'
  | 'qualification'
  | 'keyBinding'
  | 'authorization'
  | 'status'
  | 'time'
  | 'transparency';
/** A dimension the selected path does not produce; it never enters overall. */
export type VerificationDimensionOutcome = VerificationOutcome | 'NOT_APPLICABLE';
export interface VerificationDimensionResult {
  readonly overall: VerificationDimensionOutcome;
  readonly reason: string;
}
export interface VerificationResult {
  readonly overall: VerificationOutcome;
  readonly coreRevision: 'draft-03';
  /** The parsed candidate plan label; this field does not imply acceptance. */
  readonly profile: string | null;
  readonly reason: string;
  /** NOT_APPLICABLE marks a dimension the completed path does not produce; omitted dimensions were not established by the checks that completed. */
  readonly dimensions: Readonly<
    Partial<Record<VerificationDimension, VerificationDimensionResult>>
  >;
  /**
   * Present when the document timestamp carries revocation records. They are not evaluated, except
   * for a CRL that lists the TSA certificate of the token.
   */
  readonly timestampUnevaluatedRevocation?: UnevaluatedRevocationCounts;
  [detail: string]: unknown;
}
export function createVerifier(
  options: ({ format: 'CMS'; trust: CMSTrust } | { format: 'MDOC'; trust: MdocTrust }) & {
    maxBytes?: number;
  },
): Readonly<{ verify(bytes: Uint8Array): Readonly<VerificationResult> }>;

export type MdocSigningV3Profile = 'MDOC-SIGNING-PERSON-PQ-v3';
export type MdocSigningLegacyProfile =
  | 'MDOC-SIGNING-PERSON-PQ-v2'
  | 'MDOC-SIGNING-PERSON-DEVICE-v2'
  | 'MDOC-SIGNING-PERSON-ASSOCIATED-v2';
export interface MdocSigningIssuerContext {
  issuer: string;
  docType: string;
  namespace: string;
  profileID: MdocSigningV3Profile | MdocSigningLegacyProfile;
  documentKeyMode: 'INDEPENDENT_PQ' | 'DEVICE_KEY' | 'PASSKEY_KEY';
  purpose: 'DOCUMENT_SIGN';
  statusAlgorithm: 'ML-DSA-65' | 'ES256';
  stateTime: number;
  knowledgeTime: number;
  certificate: Buffer;
  certificateChain: Buffer[];
  trustAnchorCertificate?: Buffer;
  credentialID: Buffer;
}
export interface MdocSigningDocumentInput {
  document: Buffer;
  signature: Buffer;
  credential: Buffer;
  deviceSigned: Buffer;
  /** Exact canonical SessionTranscript; the caller binds its challenge and freshness. */
  sessionTranscript: Buffer;
  certificate: Buffer;
  /** Required for v3: the exact DER ML-DSA-65 trust anchor selected by the relying party. */
  trustAnchorCertificate?: Buffer;
  stateTime: number;
  knowledgeTime: number;
  statusEvidence?: string;
  /** The status list the credential must name, admitted by the relying party's issuer rule. */
  statusURI: string;
  /** The relying party's selected status audience; without it a v3 token carrying aud is INVALID. */
  statusAudience?: string;
  /** Synchronous relying-party issuer policy; only overall VALID admits the issuer. */
  authorizeIssuer: (context: MdocSigningIssuerContext) => { overall: VerificationOutcome };
  /** Synchronous relying-party policy for the signer of a status token under a historical v2 profile. */
  authorizeStatusIssuer?: (context: {
    issuer: string;
    profileID: string;
    purpose: 'STATUS_SIGN';
    uri: string;
    certificate: Buffer;
    /** SHA-256 in lowercase hexadecimal. */
    signatureHash: string;
    stateTime: number;
    knowledgeTime: number;
    tokenTimes: unknown;
  }) => { overall: VerificationOutcome };
  profileID?: MdocSigningV3Profile | MdocSigningLegacyProfile;
  documentKeyMode?: 'INDEPENDENT_PQ' | 'DEVICE_KEY' | 'PASSKEY_KEY';
  /** Only the Boolean true enables a historical v2 profile ID. */
  allowLegacyClassical?: boolean;
  classicalDeadlines?: CommonTrust['classicalDeadlines'];
  classicalCoverage?: CommonTrust['classicalCoverage'];
}
export type MdocSigningDocumentResult =
  | { overall: 'INVALID' | 'INDETERMINATE' | 'UNSUPPORTED'; reason: string }
  | {
      overall: 'VALID';
      profileID: MdocSigningV3Profile | MdocSigningLegacyProfile;
      profileClass: 'SELECTED_V3' | 'LEGACY_CLASSICAL';
      legacyClassical: boolean;
      /** False for every historical v2 result. */
      satisfiesSelectedPolicy: boolean;
      algorithmAssurance: 'POST_QUANTUM' | 'CLASSICAL';
      issuerAlgorithm: 'ML-DSA-65' | 'ES256';
      documentKeyMode: 'INDEPENDENT_PQ' | 'DEVICE_KEY' | 'PASSKEY_KEY';
      documentKeyType: string;
      holderKeyType: string;
      /** SOFTWARE for v3; no hardware custody is claimed by this entry. */
      holderKeyCustody: 'SOFTWARE' | 'NOT_ASSESSED';
      issuer: string;
      representationHash: Buffer;
      status: { status: 'GOOD'; overall: 'VALID'; algorithm: 'ML-DSA-65' | 'ES256' };
      holderProof: { tbs: Buffer; signature: Buffer };
    };
/** Native mdoc document verification through the mdoc-signing component's complete entry. */
export function evaluateMdocSigningDocument(
  input: MdocSigningDocumentInput,
): MdocSigningDocumentResult;

export interface OrganizationHistoryMaterial {
  cms: Buffer;
  issuerCertificate: Buffer;
}
export interface OrganizationDelegationStatusMaterial extends OrganizationHistoryMaterial {
  /** Optional complete-CMS RFC 4998 proof. Statements published after selected K are excluded. */
  evidenceRecord?: Buffer;
}
export interface OrganizationCertificateStatusMaterial extends OrganizationHistoryMaterial {
  /** Optional RFC 4998 record covering the exact complete CMS bytes. No fallback on failure. */
  evidenceRecord?: Buffer;
}
export interface OrganizationHistoryKnowledge {
  /** Latest selected relying-party knowledge time; monotonic within its knowledge context. */
  knowledgeTime: number;
  /** Cumulative evidence must retain applicable incidents and same-epoch conflicts. */
  statusMaterial: OrganizationDelegationStatusMaterial[];
  certificateStatusMaterial: OrganizationCertificateStatusMaterial[];
}
export interface OrganizationHistoryTrust {
  trustDomainID: Buffer;
  organizationID: Buffer;
  issuerID: string;
  identityNamespace: string;
  policy: SignaturePolicy;
  controlTrust: {
    purpose: string;
    issuerID: string;
    organizationID: Buffer;
    identityNamespace: string;
    certificate: Buffer;
    objectTypes: ('GRANT' | 'APPROVER_REGISTRATION' | 'FINAL_AUTHORIZATION')[];
  }[];
  credentialTrust: {
    certificate: Buffer;
    registrationAuthorization: Buffer;
    issuerCertificate: Buffer;
    raCertificate: Buffer;
    statusCertificate: Buffer;
    issuanceScope: IssuanceScope;
  };
  algorithmDeadlines: Record<string, number>;
  hashDeadlines: Record<string, number>;
  keyDeadlines: Record<string, number>;
}
export type OrganizationHistoryTimestampTrust = {
  certificate: Buffer;
  issuerKey: KeyObject;
  policy: string;
  validUntil: number;
  revokedAt?: number;
  status: (query: {
    certificate: Buffer;
    genTime: number;
    stateTime: number;
    knowledgeTime: number;
    /**
     * Set on the second question about a token: whether the key was revoked by `stateTime`, which is
     * then the time by which the token is proven to have existed, or the knowledge time.
     */
    revocationProbe?: true;
    unevaluatedRevocation?: CarriedRevocationRecords;
  }) => boolean | TimestampStatusDecision;
  /**
   * Relying-party selection of the post-quantum subset for this timestamp authority; the
   * status decision then declares its evidence algorithms.
   */
  postQuantumSubset?: 'CERTCONCORD-PQ-SUBSET-v1';
} & (
  | { signatureProfile?: 'CERTCONCORD-PQ'; trustedIssuerName?: never }
  | { signatureProfile: 'EXTERNAL-RFC3161'; trustedIssuerName: Buffer }
);
export interface OrganizationHistoryView extends VerificationResult {
  readonly scope: 'AS_KNOWN_AT_PROOF_TIME' | 'HISTORICAL_EVIDENCE_UNDER_CURRENT_KNOWLEDGE';
  readonly stateTime: number | null;
  readonly knowledgeTime: number | null;
}
export interface OrganizationHistoryResult extends VerificationResult {
  readonly purpose: 'RETAINED_EVIDENCE_VERIFICATION';
  readonly operationTime: number | null;
  /** Exact first complete-package PoE upper bound, including fractional accuracy. */
  readonly proofOfExistenceUpperBound: number | null;
  readonly knowledgeTime: number | null;
  readonly historicalAuthorization: OrganizationHistoryView;
  readonly currentAdmissibility: OrganizationHistoryView;
  readonly preservation: VerificationResult;
  readonly originalProtectionDeadline?: number;
  /**
   * Timestamps that carry revocation records. They are not evaluated, except for a CRL that lists
   * the TSA certificate of its token. `chain` and `timestamp` count from zero within an evidence
   * record; `index` is the position in `statusMaterial` or `certificateStatusMaterial`; `serial` is
   * that of the manifest that the token publishes.
   */
  readonly unevaluatedRevocation?: readonly (UnevaluatedRevocationCounts &
    (
      | { readonly evidence: 'EVIDENCE_RECORD'; readonly chain: number; readonly timestamp: number }
      | {
          readonly evidence: 'ORGANIZATION_STATUS' | 'CERTIFICATE_STATUS';
          readonly index: number;
          readonly chain: number;
          readonly timestamp: number;
        }
      | { readonly evidence: 'AUTHORITY_HISTORY'; readonly serial: number }
    ))[];
  readonly limitations: readonly string[];
  readonly knowledgeReceipt?: Readonly<{
    mode: 'SQLITE';
    state: 'COMMITTED' | 'NOT_COMMITTED' | 'UNKNOWN';
    scopeID: string;
    configurationID: string;
    revision: number | null;
    evidenceID: string | null;
  }>;
}
export type OrganizationHistoryTimestampPin = {
  certificate: Buffer;
  /** Exact canonical public SPKI DER; private keys and KeyObject values are not accepted. */
  issuerPublicKeyDER: Buffer;
  policy: string;
  validUntil: number;
  revokedAt?: number;
  /** Relying-party selection of the post-quantum subset for this timestamp authority. */
  postQuantumSubset?: 'CERTCONCORD-PQ-SUBSET-v1';
} & (
  | { signatureProfile: 'CERTCONCORD-PQ'; trustedIssuerName?: never }
  | { signatureProfile: 'EXTERNAL-RFC3161'; trustedIssuerName: Buffer }
);
export interface OrganizationHistorySourceConfiguration {
  schemaVersion: 1;
  trust: OrganizationHistoryTrust;
  retainedAuthorities: {
    governance: {
      roots: { publicKeyDER: Buffer; validFrom: number; validUntil: number }[];
      threshold: number;
    };
    algorithmDeadlines: Record<string, number>;
    publication: {
      format: 'RFC3161';
      timestampAuthorities: (OrganizationHistoryTimestampPin & {
        validFrom: number;
        knowledgeValidUntil: number;
      })[];
      hashValidUntil: Record<string, number>;
    };
  };
  preservation: {
    hashValidUntil: Record<string, number>;
    dataValidUntil?: number;
    timestampAuthorities: OrganizationHistoryTimestampPin[];
  };
}
export interface OrganizationHistorySourceKnowledge extends OrganizationHistoryKnowledge {
  authorityHistory: {
    /** Exact deterministic-CBOR RTM body, with no JSON reconstruction. */
    manifest: Buffer;
    signatures: { keyID: Buffer; signature: Buffer }[];
    publicationProof: Buffer;
  }[];
}
declare const organizationHistorySource: unique symbol;
export interface OrganizationHistorySource {
  readonly [organizationHistorySource]: true;
  close(): void;
  /** Exact candidate bytes, never an authorization. Memory sources return undefined. */
  readEvidence(evidenceID: string):
    | undefined
    | Readonly<{
        classification: 'UNVERIFIED_BYTES';
        originalBytes: Buffer;
        evidenceRecord: Buffer;
      }>;
}
/** Bounded public-data adapter. Its reader supplies material, never decisions or outcomes. */
export function createOrganizationHistorySource(options: {
  configuration: OrganizationHistorySourceConfiguration;
  readKnowledge: () => OrganizationHistorySourceKnowledge;
  /** Dedicated immutable-configuration SQLite store; ':memory:' is not durable. */
  databasePath?: string;
  /**
   * Relying-party TIMESTAMP_AUTHORITY resolver for the TSA that publishes the retained RTM
   * history, configured outside that history. Without a decision the history is
   * INDETERMINATE HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED.
   */
  publicationAuthorityResolver?: (query: AuthorityQuery) => AuthorityDecision;
  /**
   * The same appointment as public data, exclusive with publicationAuthorityResolver: one to
   * 16 TIMESTAMP_AUTHORITY records for the configuration's trust domain, each with its own
   * status. The source builds the publication resolver from them.
   */
  publicationAuthority?: { authorities: ReadonlyArray<Readonly<Record<string, unknown>>> };
}): OrganizationHistorySource;
export function createOrganizationHistoryVerifier(options: {
  source: OrganizationHistorySource;
}): Readonly<{
  verify(input: {
    originalBytes: Buffer;
    evidenceRecord: Buffer;
  }): Readonly<OrganizationHistoryResult>;
}>;
/** Offline evidence verification; it grants no current execution or recovery permission. */
export function createOrganizationHistoryVerifier(options: {
  trust: OrganizationHistoryTrust;
  authorityResolver: (query: AuthorityQuery) => AuthorityDecision;
  readKnowledge: () => OrganizationHistoryKnowledge;
  preservationPolicy: {
    hashValidUntil: Record<string, number>;
    /** Optional tightening bound; it can never extend derived original protection. */
    dataValidUntil?: number;
    resolveTimestamp: (token: Buffer) => OrganizationHistoryTimestampTrust;
  };
}): Readonly<{
  verify(input: {
    originalBytes: Buffer;
    evidenceRecord: Buffer;
  }): Readonly<OrganizationHistoryResult>;
}>;
