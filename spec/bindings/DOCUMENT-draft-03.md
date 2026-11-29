# Document evidence and encrypted delivery — draft 03

Status: candidate application binding. This binding composes the shared certificate trust core with the document application. It introduces no new cryptographic primitive and makes no stable conformance claim.

## 1. Selection and trust

The signed SignaturePolicy selects `documentEvidence = {profile: "certconcord-document-evidence-draft-03", organizationAuthorization: boolean}` and an explicit boolean `requireTrustedTime`. The two verification plans are `certconcord-ecp-cms-document-draft-03` and `certconcord-ecp-mdoc-document-draft-03`. Their underlying signature, intent, activation, receipt and credential rules are those of the corresponding attested CMS or mdoc candidate in [DSCP](DSCP-draft-03.md) and [DCP](DCP-draft-03.md).

A verifier MUST obtain the policy and authority inputs from its relying-party configuration. A package MUST NOT install its own RA, issuer, organizational authority, TSA or status authority. The single schema-2 plan and every selected leaf MUST be checked before interpreting success. An old plan cannot satisfy a policy that selects this binding. Raw Passkey signing-key and experimental execution-binding plans have no composition with this binding in this edition; their selection MUST be rejected rather than downgraded. Ordinary WebAuthn activation of a separate document key is supported.

Every CMS and native mdoc plan retains the independent `RegistrationAuthorization`. An organizational seal additionally requires `OrganizationAuthorization` and `OrganizationAuthorizationStatus`. A policy requiring trusted time additionally requires `DocumentTimestamp`. Native mdoc binds the RA decision through its certified claim and seal; it requires no personal X.509 certificate. Organizational mdoc is outside this binding's implemented scope.

Leaf payloads are binary and use `H("EvidenceLeaf", {type, payload})`. The plan's object map MUST name exactly the types selected by the policy. The authenticated OperationPermit is the only source of ActivationContext; standalone copies and nested plans are rejected. SIM is unsigned data committed by the document signature. Unknown fields in the document-evidence selection and organizational authorization are rejected. Encodings are declared in [schemas.cddl](../../reference/schemas.cddl); the [reference verifier](../../reference/document-evidence.mjs) implements the additional predicates below.

## 2. Certified subject binding

For both representations, the verifier MUST authenticate RegistrationAuthorization with the configured RA certificate, resolve its RA role at issuance under the selected knowledge time, and verify that:

1. The CMS certificate's authorization extension or native mdoc's issuer-certified `ra_authorization_commitment` equals `H("RegistrationAuthorization", body)` using the COMMON domain-separated deterministic encoding. Native mdoc separately retains `ra_authorization_hash`, the SHA-512 commitment to the complete original signed RAR required by DCP; both commitments MUST match, and neither substitutes for the other.
2. The authorization's subject ID, profile, policy hash and public-key hash match the signed intent and credential. Public-key hashing uses the exact SPKI DER.
3. The signed schema-2 issuanceScope matches the expected trust domain, issuer identity, actual issuer key and representation. Purpose is fixed by the signed profile; one decision cannot admit multiple issuers.
4. The original RA authorization interval is positive and no longer than 300 seconds, and it begins no later than the declared execution time. For native mdoc credentials, whose signed issuance time is exact, credential issuance MUST also lie within that interval. An X.509 or MTC certificate carries no exact issuance instant (its notBefore may precede issuance), so for CMS the issuer enforces the interval when it consumes the authorization, and the verifier relies on the certificate's authorization commitment.

The authorization's expiry limits issuance, not the lifetime of an already issued certificate. Continued use depends on certificate validity and status. The issuer remains accountable for accepting the authorization within its issuance window. This object does not expose the underlying identity documents or grant the identity source authority over document signatures.

## 3. Organizational authority and execution

An organizational seal selects `CERTCONCORD-ORG-SEAL-v1`, the purpose `ORGANIZATION_SEAL`, and `organizationAuthorization: true`. The SIM contains a fresh 32-byte `organizationAuthorizationID`. The relying party maps the certified organizational subject ID to a permitted organizational authority certificate and status authority certificate.

The authority signs a COMMON control envelope labeled `OrganizationAuthorization`. Its body binds the authorization ID, trust domain, organization, actor ID/type, document key, certificate, purpose, policy hash, activation hash and validity interval. The activation hash transitively binds the exact document, intent, transaction and provider input. Its interval MUST fit inside the activation interval. `actorType=WORKLOAD` requires WORKLOAD activation; `actorType=PERSON` requires one of the selected human activation modes. The authority is responsible for authenticating that actor and evaluating its institutional entitlement before signing.

The operation permit MUST commit to the SHA-512 hash of that exact signed authorization in `activationEvidenceHash`. The existing gateway enforces one-use execution and binds its receipt to the permit, operation, key, input and resulting signature. The verifier checks both links. A personal certificate, an actor label or a workload permit alone cannot establish organizational authority.

The independently authenticated `OrganizationAuthorizationStatus` commits to the authorization's ID and signed-envelope hash, trust domain and `ORGANIZATION_AUTHORIZATION` scope. Its status is evaluated at the same state and knowledge times as the document. A revocation effective by the selected state time invalidates authorization, including a later-published compromise interval that reaches that time.

This is a direct authority-to-operation delegation model. It does not claim hierarchical delegation, an independently verified employment relationship, qualified seal status or hardware-enforced organizational custody. Changing the authority mapping is a relying-party policy change, not a package field.

## 4. Trusted proof of existence

`DocumentTimestamp` carries a DER RFC 3161 TimeStampToken. Its message imprint is SHA-512 over the COMMON domain-separated `DocumentTimeProof` object:

```text
{schemaVersion: 1, format: "CMS" | "MDOC",
 objects: [{type: text, payloadHash: SHA-512(exact payload bytes)}, ...]}
```

The object list contains every selected leaf type except `DocumentTimestamp`, `CertificateStatus`, `CredentialStatusList` and `OrganizationAuthorizationStatus`. The unsigned plan is outside the leaf array. The list is sorted by ascending ASCII type name; duplicate types are prohibited. All presently selected type names are ASCII. Excluding status allows authenticated status refresh without replacing the original time proof. Including the RA decision, receipt, permit and organizational authorization prevents their substitution under an earlier proof. No timestamp hashes itself.

The verifier MUST authenticate the token under an externally configured TSA certificate, issuer and policy OID, verify the message imprint, require explicit nonnegative accuracy, and obtain an affirmative TSA status decision at the proof bound using the specified knowledge time. The complete TSA accuracy interval MUST fit within its certificate validity interval. An absent accuracy value does not mean zero. A present `TSTInfo.tsa` name MUST bind to the actual ESS-identified signer certificate; it cannot select a different authority. Optional fields MUST retain their TSTInfo SEQUENCE order. The [selected helper timestamp contract](../../docs/timestamp-names.md) supports exact DER directoryName subject/SAN matching and rejects unselected name forms. The exact upper bound is `genTime + accuracy`; its conservative representation MUST NOT exceed knowledge time. The [selected time contract](../../docs/timestamp-time.md) defines canonical generation-time precision, outward interval bounds and finite revocation cutoffs.

The proof establishes existence of the committed bytes no later than that upper bound. It does not prove the exact time of signing, physical consent, delivery or document rendering. The execution receipt remains an authority's declaration.

The upper bound MUST be at or after the declared execution time and inside the SIM, activation and permit intervals. The verifier MUST re-evaluate signing-certificate or native-credential validity, certificate status and organizational authorization at this upper bound. Declaring an earlier execution time cannot evade compromise effective by the proof bound. Revocation effective strictly after the bound may permit historical validation only when the status evidence and all other selected requirements remain satisfied at knowledge time.

Required issuance-proof participants are checked at declared issuance and at the first trusted proof upper bound. The same member must be authorized at both points to contribute its operator's vote. This conservative selection does not treat a self-declared issuance time as proof that a signature predates compromise. Normal participant retirement before the first trusted preservation can also prevent acceptance; admitting that case requires a separately specified earlier authenticated anchor, which this binding does not implement.

CMS status intervals use `publishedAt <= knowledgeTime < nextUpdate`. A known revocation applicable at state time takes precedence over freshness failure. A stale statement cannot establish GOOD, including an otherwise later-effective revocation. Native mdoc retains its explicitly selected status-list rules. Offline validation requires externally configured authority/status decisions or locally retained authenticated material sufficient for those decisions; a package cannot supply an arbitrary GOOD callback.

This binding requires prompt timestamp acquisition within the operation window. It does not supply indefinite archive validity: later verification still needs admissible status and trust information. RFC 4998/RFC 6283 evidence-record renewal remains a separate selected archive mechanism. TSA clock calibration and operation are external assurance requirements, not properties of the synthetic example.

## 5. Certified recipient admission

`certconcord-document-encryption-draft-03` uses the same RA, issuer, transparency and status roles. A sender MUST validate each recipient under its independently configured subject ID, policy, issuer/MTC trust and current certificate status before encryption. The selected certificate profile is `CERTCONCORD-DOC-ENC-v1`; a signing or seal certificate cannot substitute for it.

The enrollment path uses a signed-statement CSR under an accepted signing certificate and additionally performs a fresh KEM challenge. The RA consumes the challenge once, checks its subject, public key, audience and expiry, and commits the resulting evidence hash in `kemPossessionEvidenceHash` in RegistrationAuthorization. The issuer verifies the CSR and RA authorization. Both the issuer and RA require an explicit possession-certificate validation policy. A signed statement alone is insufficient for this application binding.

The sender verifies the certificate's RA commitment and public-key/subject/policy/profile bindings, and requires the KEM possession evidence commitment. The RA attests that the direct proof was checked; the public package does not disclose the challenge response or identity material. KEM proof of possession establishes neither non-exportability nor deletion of other copies.

The selected CMS suite uses ML-KEM-768 or ML-KEM-1024, HKDF-SHA256, AES-256 key wrap and AES-256-GCM. CMS KEMRecipientInfo follows [RFC 9629](https://www.rfc-editor.org/rfc/rfc9629.html), and the signed-statement CSR follows [RFC 9883](https://www.rfc-editor.org/rfc/rfc9883.html). For a certificate recipient, RecipientIdentifier is the certificate's actual SubjectKeyIdentifier, not the framework's differently sized key ID. These identifiers MUST NOT be interchanged.

This selection uses a 32-byte KEK, a 12-byte GCM nonce and an explicitly encoded 16-byte GCM tag length. The sender generates a fresh 32-byte UKM; the receiver also accepts the standards-defined absent-UKM encoding. In both cases the KDF context contains the exact selected wrap algorithm, KEK length and optional UKM. ASN.1 tag substitution and conflicting parameters are rejected before returning plaintext.

## 6. Delivery, integrity and recovery

The encrypted delivery has an outer header containing schema version, profile, suite, trust-domain ID and a fresh delivery ID, plus CMS AuthEnvelopedData. The protected plaintext repeats that header and adds creation time, the exact recipient bindings, document hash and document bytes. Each recipient binding contains subject ID, certificate ID, representation hash and key ID. Duplicate recipient keys are rejected. The reference limits documents to 16 MiB and recipients to 100.

The recipient MUST obtain the expected trust domain and delivery ID from its application context, authenticate/decrypt the CMS content, and check the repeated header, its exact recipient binding and the document hash before returning bytes. Application replay policy MUST track expected delivery IDs; the decryptor does not maintain delivery state. Decryption errors MUST not release unauthenticated plaintext.

Confidential delivery does not authenticate the sender. A sender-authenticated workflow encrypts the complete signature evidence package and verifies that package after decryption. The enclosed creation time is not trusted time. All recipients can recover the shared content key and document; this is not recipient isolation or a sender-authenticated envelope. Certificate expiry or revocation prevents new encryption under policy but cannot erase previously distributed decryption capability. Recovery of an old encryption key is explicitly permitted for retained documents; it cannot restore trust in an invalid signature.

The recoverable object is an encrypted PKCS#8 encryption key under an encryption-only vault root. A recovery request binds trust domain, subject, root, replacement KEM key, purpose, request ID and expiry. The replacement key is admitted through the same certificate and possession flow before use. Two distinct configured operators authorize the exact snapshotted request. Both approvers and the result signer require current `RECOVERY_AUTHORITY` admission scoped to that domain and `ENCRYPTION_VAULT_WRAP`; certificate equality is insufficient. The recovery service returns the vault root encrypted to the bound replacement key and a signed receipt committing to request and ciphertext. The recipient validates both receipt commitments, opens the root envelope, authenticates the vault's object/root IDs and reconstructs the old encryption key locally.

The recovery graph MUST exclude signing authority. Duplicate operators, changed targets, replay conflicts and a signing-recovery purpose are rejected. Request, authorization, graph and expiry checks run again after asynchronous root loading; callback mutation cannot redirect an approved operation. Loaded root bytes are cleared on success and failure. Completed identical requests return their durable result within the execution API window; a separate result lookup can retrieve completion after expiry without executing recovery. Uncertain execution requires reconciliation. Compromise of the old decryption key remains a confidentiality compromise; rewrapping cannot undo it. External recovery operators, vault custody, device key import and secure erasure require separate deployment assessment.

### 6.1. Recovery control objects

The five `encryption-recovery-*` shapes in [schemas.cddl](../../reference/schemas.cddl) define the selected recovery objects. Maps use COMMON deterministic CBOR; the two signed controls use the COMMON CMS envelope. Their bodies are not interchangeable with a raw CMS content hash or a document-signature Evidence Closure Package. This selection defines the objects and service semantics, not an HTTP endpoint or authentication protocol for a recovery operator.

| Object                 | Encoding and commitment                                                                                                                                                                                                                                                                                                                                                                                                          |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Request                | `encryption-recovery-request`. `requestHash = H("EncryptionRecoveryRequest", request)` commits to the complete deterministic request, including domain, subject, target root, replacement key, purpose, request ID and both times.                                                                                                                                                                                               |
| Approval               | A CMS control whose content is `D("EncryptionRecoveryApproval", encryption-recovery-approval)`. `requestHash` MUST equal the request commitment, `approved` MUST be `true`, and `expiresAt` MUST be at least the request's expiry. The configured certificate-to-operator mapping determines the approving operator; the approval cannot install that mapping.                                                                   |
| Returned result        | Deterministic CBOR `encryption-recovery-result`. `encrypted` is the complete DER CMS AuthEnvelopedData and `receipt` is the complete DER signed control. There is no additional schema-version field in this outer map.                                                                                                                                                                                                          |
| Result receipt         | A CMS control whose content is `D("EncryptionRecoveryResult", encryption-recovery-result-receipt)`. `ciphertextHash` is SHA-512 of the exact `encrypted` bytes, not of the decrypted root or outer result. `requestHash` binds the same request. `operatorIDs` lists the distinct configured operators whose approvals were accepted. `issuedAt` is the recovery service's declared result time, not trusted proof of existence. |
| Encrypted root payload | Deterministic CBOR `encryption-recovery-root` inside `encrypted`. It binds the same domain and request commitment to the 32-byte encryption-only root. The root is secret material and MUST NOT be copied into public verification evidence.                                                                                                                                                                                     |

The request uses schema version 1 and purpose `ENCRYPTION_VAULT_WRAP`. Its IDs have the exact sizes in the schema. Its timestamps MUST be nonnegative safe integers, `issuedAt <= now < expiresAt`, with a maximum interval of 300 seconds. Unknown request or approval fields are rejected. The service accepts at most 128 submitted approval envelopes. Invalid or unmatched approval envelopes contribute no operator; acceptance still requires the configured threshold of at least two distinct operators and current role admission for every accepted approval authority and the result signer. Repeating a certificate or using multiple certificates mapped to one operator cannot increase the operator count.

Recovery root wrapping uses the CMS algorithms and parameters of section 5 with one recipient: the admitted replacement ML-KEM key. For this raw-key envelope, `KEMRecipientInfo.rid` is the 64-byte `request.recipientKeyID` in the SubjectKeyIdentifier form. It is the COMMON key identifier of the replacement SPKI; it is not the SubjectKeyIdentifier extension of the replacement certificate used for ordinary document delivery. The decryptor MUST use the identifier selected by this recovery envelope.

Replacement-key admission is a recovery-application precondition. Before invoking recovery, the application MUST perform section 5 admission under its independently configured domain, expected subject, issuer, policy and current status, then bind the admitted subject and exact key identifier to the recovery request. In the reference flow, `admitDocumentRecipient` performs that admission. The low-level `EncryptionRecoveryService.recover(request, approvals, recipientPublicKey)` receives only the replacement public key: it checks the request's key identifier and KEM type, but does not receive a replacement certificate, RA authorization or possession evidence. A deployment MUST enforce the admission boundary before exposing this method; merely passing an ML-KEM public key to it does not establish recipient qualification. The approval commitment authorizes the same admitted request key and cannot substitute another key.

The recipient authenticates the result receipt with its independently configured result authority and checks the request and exact ciphertext commitments before using the recovered root. The request commitment also binds the target vault root and subject; a result for another request cannot be used as a replacement. The returned root is used only with the authenticated vault root/object identifiers described above. A successful result does not authorize new signing, establish that an old decryption key was erased, or authenticate the sender of an encrypted document.

This selected result attests the recovery service's execution of its approval policy. It does not contain the approval envelopes or their authority history, and `operatorIDs` is the service's signed assertion rather than independent cryptographic proof of each operator's approval. The recipient relies on the admitted service to enforce that policy. A deployment claiming independently auditable approval evidence must additionally retain the original approvals, request and applicable authority knowledge under its access policy; the result object alone cannot establish that claim.

### 6.2. Recovery execution and failure

The service scopes its durable operation identity by trust domain and request ID and reserves the complete request commitment. Reusing that identity with a different request fails. Within the request's live execution window, an identical completed request returns the exact saved result bytes after the current request, approval and authority checks; it does not load the root or create another ciphertext. An operation without a confirmed completion remains uncertain and MUST NOT be automatically re-executed. A read-only completed-result lookup may return the saved bytes after expiry or authority withdrawal; retrieval is not a new recovery authorization.

Unsupported KEM suites, including ML-KEM-512, MUST be rejected before reserving the operation or loading a root. Such a rejection creates no uncertain execution and the same unsupported request remains rejectable without side effects. Bad request bindings, insufficient distinct approvals, an unsafe recovery graph or missing current authority admission also prevent root loading. Failure after reservation, including expiry or revocation learned while loading the root, prevents result release and retains uncertain execution state. Failure to acknowledge completion does not prove that no result was committed: a new service instance reconciles the durable record before any further action. The completion-acknowledgement vectors commit through the real file-backed journal before injecting the fault, verify visibility from another database connection, and reopen the journal in a new service instance. They require exact ciphertext and receipt replay without loading the root again, reject conflicting requests and cross-domain retrieval, and preserve read-only retrieval after expiry. Root buffers supplied by the loader are cleared on either success or failure. These execution controls are exercised by [recovery-security.test.mjs](../../reference/recovery-security.test.mjs); the complete delivery and recovery flow is exercised by [document-evidence.test.mjs](../../reference/document-evidence.test.mjs).

The live-window completed-replay tests use a real file-backed completion and fresh service instances over the same saved journal. An admitted baseline returns the exact saved result. Independently configured withdrawal of an approver or the result signer then prevents live replay before operation reservation, without loading the root, completing another operation or changing the saved digest, status, ciphertext or receipt. The same service can still retrieve those exact saved bytes without querying authority admission. These tests use synthetic authority status configurations and do not establish an external status-authentication or retrieval-access-control mechanism.

## 7. Results and evidence

Successful verification reports `TRUSTED_PROOF_OF_EXISTENCE`, its upper bound, TSA generation time/accuracy, certified subject-binding mode and, for seals, `AUTHORITY_ATTESTED_OPERATION`. It does not report an independently established signing instant or hardware custody. Missing committed objects, stale/unknown CMS or organizational status, and missing required timestamp accuracy prevent VALID. Conflicting commitments, wrong authorities/bindings, applicable revocation and failed cryptography are INVALID. Unrecognized plan/schema revisions are UNSUPPORTED at the SDK boundary.

Executable evidence is in [document-evidence.test.mjs](../../reference/document-evidence.test.mjs) and [openssl.test.mjs](../../reference/openssl.test.mjs). The [document flow](../../reference/document-demo.mjs) signs an organizational document, timestamps the evidence, admits two encryption keys through MTC issuance, encrypts the package, verifies it after decryption, and restores access through two-operator encryption-key recovery. These are synthetic reference flows, not a second independently developed implementation of this binding.

## 8. Offline distribution and preservation requirements

The [selected preservation contract](../../docs/document-preservation.md) composes a detached RFC 4998 record with the unchanged CMS or native mdoc evidence package. A preservation claim MUST distinguish the original proof bound, the latest renewal, the evaluation time, historical knowledge time and current admissibility. It MUST validate renewal timing against externally admitted TSA and algorithm lifetimes. Mathematical integrity alone MUST NOT be reported as completed preservation or current document validity.

An MTC document intended for offline distribution SHOULD select a standalone certificate before the signature binds its representation. A landmark-relative selection MUST specify authenticated distribution and retention of every required landmark dependency. Packaged checkpoints and certificates MUST NOT establish their own trust. The original representation bound by SIM and container MUST remain available; a later standalone encoding cannot replace it inside existing signed commitments.

An offline verification claim MUST identify the selected profile, independently configured authority/policy inputs, state time, knowledge time and locally available dependency closure. Offline operation does not waive status freshness, purpose, intent, organizational authority or trusted-time requirements. Missing required evidence MUST prevent VALID. A result from an earlier knowledge time MUST NOT be presented as a fresh validation result.

Certificate issuance transparency MUST NOT be reported as a log of every document-signing operation. A deployment claiming independent semantic monitoring MUST declare operator control boundaries, observation coverage and the separately governed register against which authorized subject, key-purpose and algorithm choices are evaluated. Witnessing, mirroring and semantic monitoring are distinct roles.

A deployment claiming document preservation MUST declare a validation horizon, dependency custodians, renewal policy and an authenticated archive succession process. Required evidence MUST remain retrievable across issuer retirement for that horizon. Retention MUST NOT be truncated solely to the leaf certificate's validity period. Preservation MUST include the original bytes and the trust/status/time dependencies of every required proof, with restricted access to qualification records. It MUST NOT require signing-key recovery.

The selected detached RFC 4998 path includes an authenticated retained-authority resolver, dual-quorum root succession, explicit algorithm deadlines, and atomic publication of renewal and governance/custodian history. Original bytes remain unchanged; historical authorization and current admissibility are separate decisions. Missing knowledge coverage is INDETERMINATE; backdating, late renewal and known applicable compromise cannot manufacture acceptance. [Retained validation](../../docs/historical-validation.md) states the external trust and publication-validator contract. Replication, emergency recovery, operational custody and container-specific LT/LTA augmentation remain outside this implementation. The [MTC document analysis](../../docs/mtc-document-validation.md) defines the format mappings and role obligations. An ECP timestamp or generic evidence record MUST NOT alone be labeled PAdES/CAdES/JAdES B-T, B-LT or B-LTA. Each such claim requires its own selected container profile and conformance evidence.

## 9. CMS evidence plan registry (normative)

This section fixes the identifiers and encodings an independent CMS verifier needs. The CDDL shapes in [`reference/schemas.cddl`](../../reference/schemas.cddl) and the OID registry in [`reference/registry.json`](../../reference/registry.json) are normative for draft 03. The governance register `reference/governance/registry.json` is a different file and carries no protocol identifiers.

### 9.1 Plans and leaves

An evidence package is the `evidence-package` of the CDDL: a plan profile and a list of `evidence-leaf` objects, each a leaf type name and its payload bytes. The CMS plans are `certconcord-ecp-cms-attested-draft-03`, `certconcord-ecp-cms-passkey-draft-03`, `certconcord-ecp-cms-execution-draft-03` and, when the signature policy selects document evidence, `certconcord-ecp-cms-document-draft-03` (whose base is the attested plan). Every CMS plan contains these leaves, each exactly once:

| Leaf type | Payload |
| --- | --- |
| `Document` | The exact signed content bytes. |
| `Certificate` | The DER X.509 or MTC certificate of the document signer. |
| `RegistrationAuthorization` | The signed control envelope (section 9.4). |
| `SIM` | Deterministic CBOR of the `signing-intent` map, without a domain prefix. |
| `SignaturePolicy` | Deterministic CBOR of the signature policy map, without a domain prefix. |
| `OperationPermit` | The signed control envelope. |
| `ExecutionReceipt` | The signed control envelope. |
| `CertificateStatus` | The signed control envelope (section 9.3). |
| `CMS` | The DER CMS SignedData of the document signature. |

The passkey plan adds `PasskeySigningBinding` and `PasskeyRawEvidence`, and the execution plan adds `ExecutionBindingEvidence`, each as deterministic CBOR. The document plan adds `OrganizationAuthorization` and `OrganizationAuthorizationStatus` when the policy's `documentEvidence.organizationAuthorization` is true, and `DocumentTimestamp` (an RFC 3161 token) when `requireTrustedTime` is true. `CertificateStatus`, `OrganizationAuthorizationStatus` and `DocumentTimestamp` are refreshable and are excluded from the `DocumentTimeProof` imprint of section 4. The document signer's `SIM.adapterID` is `certconcord-cms-v1`, or `certconcord-cms-passkey-v1` for the passkey plan.

### 9.2 Signature policy

The signature policy is a deterministic-CBOR map. `H("SignaturePolicy", policy)` is committed in `SIM.policyHash` and in the CMS signed attribute `id-aa-certconcordSignaturePolicy`. A verifier MUST compare that hash with the hash of the relying party's expected policy and MUST NOT accept a package carrying a different policy, including one that differs only in fields it does not interpret. The fields with defined meaning are `allowedProfiles` (admitted `SIM.profileID` values), `allowedOrigins`, `audience`, `activationMode` (the required `OperationPermit.proofMode`), `maxActivationLifetime`, and the optional selectors `documentEvidence` (`profile` `certconcord-document-evidence-draft-03` and boolean `organizationAuthorization`), `requireTrustedTime`, `executionBinding` and `organizationDelegation`, each of which selects the corresponding plan and evidence.

### 9.3 Certificate status statement

`CertificateStatus` is a signed control whose payload is a map with `schemaVersion` 1, `trustDomainID`, `certificateID`, `scope` `"CERTIFICATE"`, `status` (`"GOOD"` or `"REVOKED"`), integer `publishedAt` and `nextUpdate` with `nextUpdate > publishedAt`, and optionally `effectiveTime`, `compromiseStart` and `critical` (a list of field names). A `REVOKED` statement MUST carry `effectiveTime`. At state time `t` and knowledge time `K`: a statement with `publishedAt > K` is not yet known; a revocation applies when `min(effectiveTime, compromiseStart) <= t`; a non-empty `critical` list is UNSUPPORTED; a statement with `nextUpdate <= K` is stale; any other `status` value is UNKNOWN. The status signer's admission is specified in section 4.

### 9.4 Signed control envelope

Signed controls (COMMON section 4) and CertConcord document signatures use this CMS profile: a ContentInfo of SignedData; SignedData version 1 for id-data content; exactly one digest algorithm, equal to the SignerInfo's; encapsulated id-data content, or detached content supplied by the verifier; exactly one embedded certificate, unless the verifier supplies the expected certificate externally; exactly one SignerInfo, version 1, identified by issuerAndSerialNumber of that certificate; signed attributes present, each attribute type at most once and with exactly one value, including `contentType`, `messageDigest` and `signingCertificateV2` holding exactly one `ESSCertIDv2` whose hash algorithm is SHA-512 over the full certificate and which omits `issuerSerial`. The digest and signature algorithms are those of the certificate's key; an unknown algorithm is UNSUPPORTED rather than INVALID. Document signatures additionally carry the attributes of section 9.5 that their plan binds.

### 9.5 RRA object identifiers

These UUID-derived OIDs under ITU-T X.667 are RRA assignments, not IETF or IANA registrations. They are reproduced from `reference/registry.json`, which remains the authoritative copy.

| Name | OID | Status |
| --- | --- | --- |
| `id-aa-certconcordSignatureContext` | `2.25.43665819381632101883451524414537163796` | CERTCONCORD_DEFINED |
| `id-aa-certconcordSigningIntent` | `2.25.130247923154957363064964121504810401337` | CERTCONCORD_DEFINED |
| `id-aa-certconcordSignaturePolicy` | `2.25.3036324351646102106248683104202568478` | CERTCONCORD_DEFINED |
| `id-aa-certconcordActivationEvidence` | `2.25.306241989781183368700792204497935981726` | CERTCONCORD_DEFINED |
| `id-pe-certconcordAuthorizationID` | `2.25.88517716012860974494699872813281004879` | CERTCONCORD_DEFINED |
| `id-pe-certconcordKeyAssurance` | `2.25.286026539569658904545944844401011134441` | CERTCONCORD_DEFINED |
| `id-kp-certconcordDocumentSigning` | `2.25.194210630946043567986588520971235829030` | CERTCONCORD_DEFINED |
| `id-kp-certconcordOrganizationSeal` | `2.25.336652678910152027792758632754937276636` | CERTCONCORD_DEFINED |
| `id-kp-certconcordDocumentEncryption` | `2.25.130832698813632486198904565142066416305` | CERTCONCORD_DEFINED |
| `id-kp-certconcordServiceSigning` | `2.25.302029721032753681190327261094457953518` | CERTCONCORD_DEFINED |
| `id-kp-certconcordEvidenceSigning` | `2.25.285069820670495598854860104383310093720` | CERTCONCORD_DEFINED |
| `id-pe-certconcordPasskeyBinding` | `2.25.218478255492366100347295023697519495997` | CERTCONCORD_DEFINED |

The `id-aa-certconcordSignatureContext` attribute value is `D("SignatureContext", context)`, the `id-aa-certconcordSigningIntent` value is `H("SIM", sim)` and the `id-aa-certconcordSignaturePolicy` value is `H("SignaturePolicy", policy)`, each as an OCTET STRING. The `id-pe-certconcordAuthorizationID` certificate extension holds `H("RegistrationAuthorization", rar)` as an OCTET STRING.
