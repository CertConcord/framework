# Profiles, sources and maturity — draft 03

Draft edition: draft-03. Reference package: 0.3.0-draft.1. Initial composition: certconcord-governed-draft-03. All project specifications in this repository are working drafts, including detailed bindings inherited from earlier research. An upstream standard's edition is independent of this draft's maturity.

| Material                                                                                           | Status and role                                                                                                                       |
| -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Architecture, trust core, mdoc/Passkey contracts, document baseline                                | Current framework draft and its first application scope                                                                               |
| [COMMON](bindings/COMMON-draft-03.md), [DTI](bindings/DTI-draft-03.md)                             | Detailed candidate bindings for shared objects and the RRA/RA/CA composition                                                          |
| [DSCP](bindings/DSCP-draft-03.md), [DCP](bindings/DCP-draft-03.md)                                 | Document signature/provider and native mdoc credential candidates                                                                     |
| [PRF-KPP](bindings/PRF-KPP-draft-03.md) | Optional local key-protection candidate; not required for ordinary WebAuthn activation |
| [PSCP](bindings/PSCP-draft-03.md) | Optional experimental Passkey-associated signing; proposal and device support are not baseline prerequisites |
| [SEP](bindings/SEP-draft-03.md)                                                                    | Candidate security engineering requirements                                                                                           |
| [EBP](bindings/EBP-draft-03.md)                                                                    | Published experimental execution-binding proposal                                                                                     |
| [Document evidence and delivery](bindings/DOCUMENT-draft-03.md)                                    | Candidate subject/organizational authorization, trusted-time and certified-encryption composition; attested CMS and native mdoc plans |
| [Framework composition detail](bindings/FRAMEWORK-draft-03.md)                                     | Detailed mechanism/evolution contract, subject to the current architecture                                                            |
| [Binding conformance](bindings/CONFORMANCE-draft-03.md)                                            | Detailed role/capability criteria; not a certificate or complete assessment                                                           |
| [Adapter selections](../reference/adapter-lock.json), [source pins](../reference/source-lock.json) | Exact implementation bindings and cited upstream bytes; a pin is not a statement that a draft is final or still the newest edition    |
| Platform and ecosystem guides                                                                      | Optional mappings; selecting one adds its own requirements without redefining the core                                                |

A binding is evaluated along separate axes: origin (existing standard, extension, original design), maturity (proposal, draft, reviewed candidate, stable), implementation coverage and independent evidence. Original work need not remain permanently experimental; external standardization does not automatically make an integration safe or complete.

The [upstream draft baseline](../docs/upstream-baseline.md) records reviewed current revisions, historical compatibility selections and the distinction between draft contributions and mature-standard adaptation.

Existing certconcord-prefixed strings, OIDs, schemaVersion values and domain separation labels remain exact experimental wire identifiers. They are not the project name or a declaration of stable release 1.0. Their replacement needs a new protocol revision and corresponding vectors. The framework draft and package version MUST NOT be used to infer a wire format by number alone.

The [security-claim matrix](../docs/security-claims.md) identifies the algorithm and authority assumptions of each implemented path. A selected post-quantum document key does not upgrade identity-source signatures, holder authentication, clock assurance or physical key custody.

The [composition review](../docs/composition-review.md) records where existing standard fields suffice, where CertConcord still adds application semantics, and which local objects and transitions are unnecessary. The IETF MTC draft, C2SP transport/witness specifications and CertConcord governance are distinct sources; no upstream specification defines their complete CertConcord composition.

## Post-quantum subset

`CERTCONCORD-PQ-SUBSET-v1` is the part of the selected [MTC Document Validation draft-01](external/mtc-document-validation/draft.md) allowances, as its [profile](external/mtc-document-validation/profile.md) specifies them, on which a CertConcord post-quantum claim may depend. A relying party selects it in its own trust configuration by setting `postQuantumSubset: "CERTCONCORD-PQ-SUBSET-v1"` on each trust entry that configures a dependency of the claim:

- a timestamp trust entry, beside `signatureProfile`: the document `trust.timestamp`, each entry that an evidence-record `resolveTimestamp` returns, and each organization-history timestamp pin. It covers the TSA signature and the TSA status decision of that entry;
- the CMS verifier trust beside `issuerPublicKey`, for an X.509 document certificate;
- the native mdoc `credentialLogTrust`, for credential-log mirrors.

The selection is not part of the SignaturePolicy and changes no signed byte or policy hash. Without it, verification is unchanged. A relying party that makes the claim sets it on every entry the claim depends on. Any other value is an INVALID configuration: `TSA_POST_QUANTUM_SUBSET` on a timestamp entry, `ECP_POST_QUANTUM_SUBSET` on the CMS trust and `CREDENTIAL_LOG_POST_QUANTUM_SUBSET` on `credentialLogTrust`.

With the subset selected, the verifier refuses these dependencies:

| Dependency | Refused under the subset | Result |
| --- | --- | --- |
| TSA signature | A token that passes every algorithm-independent check and its signature, but whose TSA key is not ML-DSA-65 or ML-DSA-87, under either signature profile | `UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP` |
| TSA status | A status decision whose declared `evidenceAlgorithms` name anything other than ML-DSA-65 or ML-DSA-87 | `UNSUPPORTED/PQ_SUBSET_CLASSICAL_STATUS` |
| TSA status | A VALID status decision, or a legacy `true`, that declares no `evidenceAlgorithms` | `INDETERMINATE/PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED` |
| X.509 document certificate | A certificate outside MTC, issued under a key other than ML-DSA-65 or ML-DSA-87, that passes every other check | `UNSUPPORTED/PQ_SUBSET_CLASSICAL_ISSUER` |
| Credential-log mirrors | A proof, or a mirror authority quorum, that reaches the threshold only when mirrors outside `CERTCONCORD-MLDSA87-SUBTREE-v1` are counted | `UNSUPPORTED/PQ_SUBSET_TRANSPARENCY_THRESHOLD` |

The timestamp rule applies to the DOCUMENT timestamp, every evidence-record layer and organization-history timestamp pins. Every subset result is reported after the algorithm-independent checks of the same verification, the signature mathematics included: an INVALID result, such as a revoked TSA or issuer authority, a REVOKED status decision, a forged mirror cosignature or a quorum missed with every mirror counted, still takes precedence. A subset result takes precedence over INDETERMINATE wherever the later checks raise it, and the DOCUMENT path reports the timestamp result ahead of an INDETERMINATE raised after its time checks, a TSA authority that cannot be resolved included. An evaluator's own UNSUPPORTED status decision keeps its reason.

An evidence-record preservation result applies the timestamp rule by coverage, following RFC 4998 section 5.3. A later layer covers every earlier layer, through timestamp renewal or hash-tree renewal. A covering layer is one whose trust entry selects the subset, whose TSA key is ML-DSA-65 or ML-DSA-87, and which is inside the selected signature profile. A layer whose TSA key a [CRL inside a token](../docs/timestamp-time.md#evidence-that-the-token-existed-before-the-revocation) puts in doubt covers nothing unless a later layer proves it. A classical layer with such a later layer does not fail the preservation result. The result's `proofOfExistenceUpperBound` is then the earliest upper bound T_r among the covering layers after the last classical layer, not the bound T_0 of the first layer: every layer after the last classical layer is post-quantum and the lifetime rule chains them, so under post-quantum evidence alone the data existed at T_r. Accuracy intervals may overlap, so the layer with the earliest bound need not be the first of them. An earlier bound would also assume that a classical algorithm was still secure at the next renewal, including where a classical layer renews an earlier post-quantum layer. A classical layer with no later covering layer stays `UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP`, and every other check of a covered layer still applies. An INVALID layer still takes precedence. When a walk stops at a later layer before that layer is verified, coverage of the earlier layers is undetermined, and the result of the stop is reported. The rule changes only that preservation result. The DOCUMENT timestamp, `verifyERS`, `verifyXMLERS` and the original proof keep the strict rule, and so does every check that compares the existence time P with a permit or signing window, because historical and organization-history validation take P from the original proof.

When no layer of the record is classical under the subset, which includes every record judged without the subset, the preservation result's `proofOfExistenceUpperBound` is the earliest upper bound among its verified layers, without those that prove nothing because their TSA key is in doubt. Each layer covers the data, and a later layer's accuracy interval may end before the first layer's. The original proof and every check that takes P from it keep the first layer's bound. The exception is a preserved document whose first layer does not prove anything itself because its TSA key is in doubt. The earliest bound of a layer that proves something then bounds its original bytes, but not one before the first layer's, and the authority of the original status has to hold at that bound and at the one of the first layer. When the later layer has the earlier bound, only the first layer's bound is used.

`evidenceAlgorithms` is a non-empty list of signature algorithm names, such as `ML-DSA-87`, `RSA` or `ECDSA`, that the relying party's status evaluator declares for the status evidence it relied on. It is a declaration by the caller: Framework does not see the CRL, OCSP response or other status evidence and cannot verify it. A malformed declaration is `INVALID` with the call site's `_DECISION` code. Framework admits no CRL or OCSP field for this purpose. An organization-history evidence-record pin takes its TSA status from the retained history, which declares no algorithm, so the subset on such a pin is `INDETERMINATE/PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED`.

Independently of the subset, a token that follows RFC 3161, RFC 5035 and RFC 5280 outside the closed `CERTCONCORD-PQ` CMS and TSA certificate profile is `UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED` once the external verifier accepts it under the same pinned trust ([timestamp compatibility](../docs/timestamp-rfc3161-compat.md)). An evidence record reports that result for a layer only after every later layer is verified, so a later INVALID layer takes precedence. The same holds for an `EXTERNAL-RFC3161` layer whose only failure is an unselected signature algorithm, such as ML-DSA-44: its `UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED` result is collected, every later layer is verified, and a later INVALID layer takes precedence.

The subset excludes these draft-01 profile allowances:

| Profile section | Allowance outside the subset | Subset | Framework verifier |
| --- | --- | --- | --- |
| P2 Original signed authority-source claims | Ed25519 and ML-DSA-44 source keys | ML-DSA-65 or ML-DSA-87 | Not a Framework runtime path; the component reference is mirrored for review only |
| P3.1 Original standalone MTC issuance proof | ML-DSA-44 cosigners, Ed25519 cosigners by policy, Ed25519 and ML-DSA-44 CA keys | ML-DSA-87 CA and cosigners | MTC verification accepts ML-DSA-44 CA and cosigner keys for verification only, as C2SP mtc-tlog v0.2.0 requires of MTC cosigners, and reports any other cosigner key as `UNSUPPORTED/MTC_COSIGNER_ALGORITHM`; the reference signs with ML-DSA-87 only |
| P4.1 Original RFC 3161 timestamp claims | RSA PKCS #1 v1.5, ECDSA and ML-DSA-44 TSA signers and, with the component option `admitSlhDsa`, SLH-DSA TSA signers and TSA CAs | ML-DSA-65 or ML-DSA-87 | Enforced by the subset selection; ML-DSA-44 and SLH-DSA are UNSUPPORTED in both timestamp profiles, and Framework has no such option |
| P4.3 Original TSA retirement CRL and OCSP observation | RSA, ECDSA, ML-DSA-44 and composite ML-DSA CRL and OCSP signers and, with `admitSlhDsa`, SLH-DSA ones | ML-DSA-65 or ML-DSA-87 | Enforced on the status evaluator's declaration of its evidence algorithms, which Framework cannot verify |
| P6.1 CAdES signature with a standalone or landmark-relative MTC signing certificate | Ed25519 and ML-DSA-44 CMS signers; certificates signed with composite ML-DSA | ML-DSA-65 or ML-DSA-87 | The CertConcord CMS profile selects ML-DSA-65 and ML-DSA-87, and a composite certificate is UNSUPPORTED; the Passkey P-256 signer is a separately reported classical path |

Outside draft-01, the CertConcord CMS path also admits an X.509 document certificate under a relying-party issuer key, which may be P-256 or Ed25519; the subset refuses that issuer as above.

Credential-log checkpoints are signed with ML-DSA-87 (`mldsa87-log`). An Ed25519 log key (`ed25519-log`) is verify-only: checkpoints it signed earlier still verify, and the reference log refuses to sign new ones with it (`UNSUPPORTED/CREDENTIAL_LOG_CLASSICAL_SIGNING`). Under CC-CORE-08 such a key is a declared classical dependency that carries no part of the claim. It provides split-view resistance only and is not restricted by the selection. The post-quantum claim for credential issuance rests on the threshold of ML-DSA-87 mirror cosignatures (`CERTCONCORD-MLDSA87-SUBTREE-v1`): with the subset selected on `credentialLogTrust`, every receipt is still verified, but only those mirrors count toward the cryptographic threshold and the mirror authority quorum. C2SP assigns signature type 0x06 to timestamped ML-DSA-44 checkpoint cosignatures. Without the subset selection, an ML-DSA-44 mirror that the relying party lists as a member counts toward the threshold, before and after the classical deadlines. With it, a proof that reaches the threshold only with such mirrors is `UNSUPPORTED/PQ_SUBSET_TRANSPARENCY_THRESHOLD`.

## Classical output

Framework produces no new classical signature, key or encryption except through a named exception. Every classical generation and signing primitive refuses with `CLASSICAL_OUTPUT_UNSUPPORTED` unless the key was generated under, or the caller passes, an exception identifier from the single registry in `reference/classical-exceptions.mjs` that covers that primitive. An identifier outside the registry is `CLASSICAL_EXCEPTION_UNKNOWN`. A key bound to one exception cannot be used under another. Verification is never gated: a classical signature, certificate, CRL, OCSP response or token made earlier still verifies. The classical signature deadlines below apply to it where their [scope](#scope) says so. An OCSP response is outside that scope, and so is a CRL, except one inside a timestamp token that lists the TSA.

The gated primitives are `generate` and `sign` in `core.mjs`, `issueCertificate`, `signCMS` and `prepareCMS` in `pki.mjs`, `issueCRL` and `issueOCSP`, `createCSR`, the CMP protection, `signJWS`, `encryptJWE`, COSE_Sign1, note signatures, `issueMdoc`, `SoftwareProvider`, `CSCProvider`, `GoogleKMSProvider`, `PKCS11Provider` for P-256 keys, `WindowsTPMProvider`, `AppleNativeProvider`, `remoteCryptoSign`, the AdES signing side, `TimestampService` and `PasskeySigningRegistry`. The CAdES, PAdES and timestamp entries report the refusal as `UNSUPPORTED/CLASSICAL_OUTPUT_UNSUPPORTED`.

Every exception is isolated in the same three ways. Classical output requires its identifier at the call site, or a key generated under it; the identifier releases only the primitives listed for it, so its output stays on the named surface, and a key bound to it is refused on every other gated primitive. It makes no post-quantum claim. Every signature made under it that becomes evidence is bound by the classical signature deadline of its algorithm's tier: by default 2026-12-02T00:00:00Z for tier A and 2027-03-15T00:00:00Z for tier B. Only the three [live uses](#live-uses) are evaluated without the deadline.

| Exception | Inventory rows | Reason | Covers | Isolation | Deadline identifiers (tier) |
| --- | --- | --- | --- | --- | --- |
| `ISO-18013-IDENTITY` | P10, P14, P16, V05 | ISO/IEC 18013-5 and 18013-7 fix ECDSA P-256 for issuer, reader and device authentication and the Annex C HPKE session, for wallets and readers outside the framework | The IACA, reader and Annex C transport keys (the HPKE module as a whole, used only by `mdoc.mjs`), the ISO mdoc identity credential, its CRL, its DeviceAuth and an issuer's explicit acceptance of ES256 holder proofs | The identity credential and its transport; never a signing credential or document signature | `ecdsa-p256` (A) |
| `OPENID-TRANSPORT` | P13, P15 | Deployed OAuth 2.0, OpenID4VCI and OpenID4VP wallets and servers use ES256 and ECDH-ES for these protocol steps | Client assertions, wallet attestation, DPoP, key proofs, request objects and response encryption | Transport only; never a credential, status or document signature | `ecdsa-p256` (A) |
| `WEBAUTHN-EXTERNAL-AUTHENTICATOR` | P07, V08, V18 | Deployed authenticators and the selected signing-extension revisions offer only P-256 keys; the authenticator, not the framework, computes the signature | Passkey raw signing (ESP256, ESP256-split, ARKG-P256), the Passkey certificate subject key (its issuer is ML-DSA), the authenticator vendor's P-256 attestation chain and the Passkey CMS container; an ML-DSA-65 or ML-DSA-87 credential or attestation key needs no exception | The framework never holds the authenticator's private key; it binds the key and assembles the container around the signature value | `ecdsa-p256` (A), `ed25519` (A) |
| `HARDWARE-KEY-ATTESTATION` | V13 | Android, Apple and TPM attestation chains are issued by the platform vendors with classical keys | No output | Platform attestation chains are verified only | `ecdsa-p256` (A), `rsa` (B) |
| `CSC-REMOTE-SIGNING` | P25 | The selected CSC 2.2 remote signing service offers only ECDSA P-256 | `CSCProvider` | The key and the signature stay with the remote service | `ecdsa-p256` (A) |
| `GOOGLE-CLOUD-KMS` | P25 | The selected Google Cloud KMS key type is EC_SIGN_P256_SHA256 | `GoogleKMSProvider` | The key and the signature stay with the remote service | `ecdsa-p256` (A) |
| `ACME-TLS-ACQUISITION` | P30 | RFC 8555 servers and the TLS clients of a deployment require classical account keys and TLS certificates | ACME account and order keys, the TLS key and its certificate request | TLS server certificates for the deployment; never document evidence | `ecdsa-p256` (A) |

No identifier releases classical output for test fixtures. The fixtures that build classical material for the retained verification hold an unforgeable token from `classicalFixtureBinder`, which only the test module `classical-fixtures.mjs` imports; the package exports no generator for it and the SDK bundle does not contain one.

The OpenID4VCI `CredentialIssuer` accepts ML-DSA-65 holder proofs by default. It accepts ES256 holder proofs only when it is configured with `mdocProofAlgorithms: ['ES256']` and `classicalException: 'ISO-18013-IDENTITY'`.

The `DEVICE_KEY` and `PASSKEY_KEY` document-key modes, the historical v2 mdoc issuance and its automatic fallback, Ed25519 mirror cosignatures, the bare CAdES and PAdES signing side and the standalone timestamp application's ES256 issuance are removed from output; their verification is unchanged. The demonstration options `--device-key`, `--raw-passkey` and `--direct`, and a hardware attestation factory, therefore refuse with `CLASSICAL_OUTPUT_UNSUPPORTED`. Hardware providers whose keys are P-256 only (PKCS #11 P-256 keys, Windows TPM, Secure Enclave and a browser-held key) keep their code and refuse by default.

## Classical signature deadlines

A relying party relies on a classical signature only until the deadline of its algorithm. Before the deadline a classical signature stands alone. At or after it, the signature counts only if post-quantum evidence shows that its signature value existed strictly before the deadline. ETSI EN 319 102-1 calls the missing proof `CRYPTO_CONSTRAINTS_FAILURE_NO_POE`; Framework reports it as `INDETERMINATE/CLASSICAL_DEADLINE_NO_POE`.

The relying party configures the deadlines as `classicalDeadlines` and may add an external coverage source as `classicalCoverage`. Both are verifier configuration, never evidence, and change no signed byte or policy hash. They are read from:

| Entry | Configuration | Validation time T |
| --- | --- | --- |
| `createVerifier`, `verifySignaturePackage`, `verifyMdocSignaturePackage` | the verifier trust | `knowledgeTime` |
| `verifyPreservedDocument` | `historicalTrust` and `currentTrust` | each verification's knowledge time |
| `verifyERSPreservation`, `verifyXMLERSPreservation` | the preservation policy | `at` |
| `verifyERSOriginalProof` | its policy | the existence time P |
| `verifyCredentialLog` | `credentialLogTrust` | its `knowledgeTime` |
| `verifyPersonalMdoc` | its trust | `knowledgeTime` |
| `verifyPasskeyOperation` | its trust | `knowledgeTime` |
| `evaluateMdocSigningDocument` | its input | `knowledgeTime` |
| `verifyClassicalCMS` | its options | `at` |

### Deadlines

`classicalDeadlines` maps an algorithm identifier to its deadline in Unix seconds. Each identifier belongs to a frozen tier, and an identifier without an entry takes the default of its tier: tier A 1796169600 (2026-12-02T00:00:00Z), tier B 1805068800 (2027-03-15T00:00:00Z). A configured value may be earlier or later than the default. Both default dates are Framework policy. Where ETSI TS 119 312 V2.2.1 gives a date for the end of use of an algorithm or key size in these tiers, the default date is earlier. It gives none for ECDSA, EdDSA and RSASSA-PSS with keys of at least 3 000 bits. Framework does not check the dates that it gives for the end of issuance. The configuration snapshot holds the full resolved map, the tier defaults with the configured entries over them.

| Identifier | Tier | Signatures |
| --- | --- | --- |
| `ed25519` | A | Ed25519 |
| `ecdsa-p256` | A | ECDSA on P-256, ES256 and the passkey raw-signing algorithms ESP256, ESP256-split and ARKG-P256 |
| `ecdsa-p384` | B | ECDSA on P-384 |
| `ecdsa-p521` | B | ECDSA on P-521 |
| `rsa` | B | RSA PKCS #1 v1.5 and RSASSA-PSS of every modulus length, RSA-2048 included as legacy |
| none | A | Ed448, ECDSA on another curve and pairing-based signatures, listed for documentation only |

Another classical algorithm, such as Ed448, DSA or ECDSA on another curve, has no identifier and no deadline: a signature under it is `UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED` in the integrity dimension, before the deadline is evaluated and at any validation time. A CRL inside a timestamp token is an exception, because the token itself can still be judged: under such a key the CRL does not count, and the token is `INDETERMINATE/TSA_REVOCATION_AUTHENTICITY_UNPROVEN`. An INVALID result of the same verification still comes first. ML-DSA and SLH-DSA signatures are not classical and have no deadline here. Only these two families are recognized as post-quantum: a key of any other type, including one that the implementation does not know, is treated like a classical algorithm without an identifier. A composite ML-DSA algorithm of RFC 10073 is not selected: a certificate, CMS signer or timestamp token that uses one is UNSUPPORTED, after every check that does not need the composite algorithm.

`classicalDeadlines` must be a plain object: its prototype is `Object.prototype` or null, and it is not an array or a proxy. Every own key is checked. A key outside the table, a symbol or non-enumerable key, an accessor, or a value that is not a non-negative safe integer is a configuration error, as is a `classicalCoverage` that is not a function. The configuration is read once, into a frozen snapshot, before any evidence is evaluated. A configuration error is `INVALID/CLASSICAL_DEADLINE_CONFIG`, raised as `TSA_POST_QUANTUM_SUBSET` and the other trust-configuration codes are; `evaluateMdocSigningDocument`, which returns outcomes, returns it.

### Boundary

For a classical signature with deadline D, verified at validation time T:

- T < D: the signature counts, and the result is unchanged by this section.
- T >= D: the signature counts only with a cover upper bound U < D. U = D does not cover.

U is compared with D exactly. A timestamp bound is its exact `genTime` plus `accuracy` in microseconds, never truncated; a timestamp without `accuracy` has no bound and covers nothing. A bound converted to seconds is rounded up only. An instant exactly at the deadline counts as after the deadline: a validation at D is after D, and a bound U = D does not cover.

### Coverage

Coverage is post-quantum evidence over the signature value, under a TSA key of ML-DSA-65 or ML-DSA-87 inside the selected signature profile. Framework derives it:

- the DOCUMENT timestamp covers every signature inside the leaves its imprint commits to. Its mutable leaves (status, the DOCUMENT timestamp itself) are not covered by it;
- a signature timestamp over the hash of a CMS signature value covers that signature (`verifyClassicalCMS`, as for an RFC 5126 signature-time-stamp);
- an evidence-record layer covers every earlier layer and the data (RFC 4998 section 5.3). In a preservation result, a classical layer counts after its deadline only under a later post-quantum layer bound before that deadline; the cover is the earliest bound among all later post-quantum layers, again without a layer whose key is in doubt and that no later layer proves. An evidence record over a classical CMS covers its signature (`verifyClassicalCMS`). `verifyPreservedDocument` offers the earliest bound among a valid record's post-quantum layers as coverage for the signatures inside leaves that a refresh cannot change, when that bound is not later than the verification's knowledge time.

A classical TSA, classical evidence-record layer or classical signature timestamp is itself a classical signature under this section. A signature timestamp token is passed beside the CMS, not inside it, so neither an evidence record over the CMS bytes nor the coverage of the document signature covers a classical signature timestamp; after its deadline only `classicalCoverage` can. For the same reason a signature timestamp of any algorithm counts only while `at` is before `notAfter` of its TSA certificate. From then on `verifyClassicalCMS` with that token is `INDETERMINATE/SIGNATURE_TIMESTAMP_TSA_EXPIRED_NO_POE`, also next to a valid evidence record. The record can still cover the signature on its own when the caller no longer passes the token. Coverage does not move `proofOfExistenceUpperBound`.

`classicalCoverage` is asked only after the deadline and only for a signature that Framework-derived evidence does not cover. About the same CRL inside a timestamp token it is asked once in one verification for the same deadline. It receives a frozen `{ algorithm, tier, role, signatureHash, certificateHash, deadline }` and returns `{ coverUpperBound }` in seconds, or undefined for no coverage. `certificateHash` is the lowercase hexadecimal SHA-256 of the DER certificate the signature was verified under; it is absent for a bare key, such as a passkey raw key, an issuer key or a log checkpoint key. `coverUpperBound` may carry a fraction and is compared exactly. A thrown exception is no coverage. Any other answer is `INVALID/CLASSICAL_COVERAGE_DECISION`: another own key (a symbol or non-enumerable key included), a `coverUpperBound` that is an accessor rather than an own enumerable data property (the accessor is not invoked), a non-number, or a negative or non-finite value.

Coverage is keyed by the signature value, not by the key that made it. An RSA or ECDSA signature value also verifies under a substituted key chosen for other content, so coverage counts only because each verifier has already established, before this section applies, that the signed content binds the verification certificate (signing-certificate-v2 in CMS signatures and RFC 3161 tokens) or that the key is fixed by relying-party configuration or a post-quantum control. `certificateHash` gives the coverage source a cross-check; it does not replace that binding.

`signatureHash` is the lowercase hexadecimal SHA-256 of the signature value bytes only, never of the whole CMS, COSE or JWS object:

| Role | Signature value |
| --- | --- |
| `DOCUMENT_SIGNATURE` | the CMS `SignerInfo.signature` OCTET STRING content, the COSE_Sign1 signature bstr content, or the passkey raw signature |
| `CERTIFICATE_ISSUER` | the X.509 document certificate `signatureValue` BIT STRING content after its unused-bits octet, outside MTC |
| `MDOC_ISSUER_AUTH` | the issuerAuth COSE_Sign1 signature bstr content |
| `MDOC_STATUS` | the base64url-decoded third part of the status list JWS |
| `DOCUMENT_TIMESTAMP`, `ERS_TIMESTAMP`, `SIGNATURE_TIMESTAMP` | the timestamp token's own `SignerInfo.signature` content |
| `TSA_REVOCATION_LIST` | the `signatureValue` BIT STRING content, after its unused-bits octet, of a CRL inside a timestamp token that lists the TSA certificate |
| `CREDENTIAL_LOG_CHECKPOINT`, `CREDENTIAL_LOG_MIRROR` | the checkpoint note signature, without its cosignature timestamp |
| `PASSKEY_RAW_SIGNATURE` | the passkey raw signature in `verifyPasskeyOperation` |
| `WEBAUTHN_ACTIVATION` | the WebAuthn assertion signature of a retained HUMAN_WEBAUTHN activation body |
| `MDOC_ACTIVATION_ISSUER_AUTH` | the ES256 issuerAuth COSE_Sign1 signature bstr content of the qualification credential in a retained HUMAN_MDOC activation body |
| `MDOC_ACTIVATION_DEVICE_AUTH` | the DeviceAuth COSE_Sign1 signature bstr content of a retained HUMAN_MDOC activation body under a classical holder key |

A credential-log proof counts after the deadline when its checkpoint counts and the mirrors that count reach the threshold: ML-DSA-87 and ML-DSA-44 mirrors always, classical mirrors only with coverage.

### Precedence

The result ranks INVALID, then UNSUPPORTED, then INDETERMINATE. The deadline result is reported after every algorithm-independent check of the same verification, the signature mathematics included, and after the post-quantum subset results: a forged or tampered signature stays INVALID at any time, and an unselected algorithm stays UNSUPPORTED. Before the deadline, every result is unchanged.

### Scope

The rule applies where Framework verifies a classical signature on a document claim: document CMS and COSE signatures, classical X.509 document certificate issuers, classical TSA and evidence-record layers, a classical CRL inside a timestamp token that lists the TSA (with the result `TSA_REVOCATION_AUTHENTICITY_UNPROVEN` instead of the codes of this section), verify-only Ed25519 credential-log checkpoints and classical mirrors, the ES256 mdoc adapter path (issuerAuth, document signature and status token), passkey raw signatures and retained WebAuthn and HUMAN_MDOC activation signatures. Passkey raw signatures are an external-authenticator exception that carries no post-quantum claim; in a package they are evaluated once, as the document signature.

A `CLASSICAL_DEADLINE_NO_POE` result carries `classicalSignature` with the `algorithm`, `tier`, `role`, `signatureHash` and `deadline` of the first signature that does not count.

### Live uses

Three live uses are evaluated without the deadline. The list is closed:

- WebAuthn authentication: `verifyAssertion` and `verifyAssertionBytes`;
- ACME retrieval: the certificate chain that `ACMEClient.complete` returns;
- the `ISO-18013-IDENTITY` live presentation: mdoc issuance, wallet acceptance of an issued credential, and OpenID4VP and Annex C presentation, which pass `classicalException: 'ISO-18013-IDENTITY'` to the mdoc-signing component.

Each result reports `classicalTier`, `A` or `B`, for a classical key, so the caller sees the tier of what it relied on. The ACME chain carries it as a non-enumerable property. The same signature used later as evidence is not a live use: a retained mdoc credential or presentation, activation evidence, a credential-log checkpoint or mirror and an external-log checkpoint follow the deadline. The WebAuthn exemption covers the authentication at the time of use only. The assertion inside a retained HUMAN_WEBAUTHN activation body is evaluated at the validation time as `WEBAUTHN_ACTIVATION`: its key is fixed by the post-quantum OperationPermit commitment, and the body is a leaf of the DOCUMENT timestamp imprint, so a post-quantum DOCUMENT timestamp bound before the deadline covers it. A package verifier evaluates it with the document signature; `verifyPasskeyOperation` evaluates it with the raw signature. The ISO 18013 identity exemption likewise covers a HUMAN_MDOC presentation at the time of use only. In a retained HUMAN_MDOC body, a certificate-bound ES256 qualification issuerAuth is verified at the permit time under the pinned qualification certificate and evaluated at the validation time as `MDOC_ACTIVATION_ISSUER_AUTH`; DeviceAuth under a classical holder key is evaluated as `MDOC_ACTIVATION_DEVICE_AUTH`. A post-quantum DOCUMENT timestamp or an evidence record over the original bytes bound before the deadline covers both, and the relying party's deadlines and coverage source apply. An ES256 issuerAuth without a certificate binding meets the relying party's deadlines at the permit time. After the tier A deadline, classical credential-log mirrors count toward a threshold only with coverage. A WebAuthn assertion with an ML-DSA-65 or ML-DSA-87 key has no classical deadline and is not evaluated.

These classical uses authenticate a live protocol step, not a durable document claim, and are outside the rule: ISO 18013 holder authentication and transport, DPoP, OAuth client assertions, JWE, ACME, hardware key attestation and the online revocation check of an external identity certificate (`identityCRLValidator`). Their classical use ends with their retirement in the algorithm inventory. The CAdES and PAdES validation reports already apply the relying party's ETSI algorithm deadlines and protection times, and the rule is not applied to them again; MTC cosigner algorithms are the MTC component's. `verifyERS` and `verifyXMLERS`, which check integrity without a validation time, do not apply the rule to the timestamps; they and `verifyTimestampToken` apply the default deadlines to a CRL inside a token that lists the TSA.
