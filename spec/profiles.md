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

`CERTCONCORD-PQ-SUBSET-v1` is the part of the selected [MTC Document Validation draft-103](external/mtc-document-validation/draft.md) allowances on which a CertConcord post-quantum claim may depend. A relying party selects it in its own trust configuration by setting `postQuantumSubset: "CERTCONCORD-PQ-SUBSET-v1"` on a timestamp trust entry, beside `signatureProfile`: the document `trust.timestamp`, each entry that an evidence-record `resolveTimestamp` returns, and each organization-history timestamp pin. The selection is not part of the SignaturePolicy and changes no signed byte or policy hash. Without it, verification is unchanged. A relying party that makes the claim sets it on every timestamp entry the claim depends on; any other value is rejected.

With the subset selected, a timestamp token that passes every algorithm-independent check and its signature under `EXTERNAL-RFC3161`, but whose TSA key is not ML-DSA-65 or ML-DSA-87, is `UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP`. This applies to the DOCUMENT timestamp, every evidence-record layer and organization-history timestamp pins. The caller's own time checks run first: an INVALID result still takes precedence, and the subset result takes precedence over INDETERMINATE. An ML-DSA-65 or ML-DSA-87 token is unaffected. Independently of the subset, a token that follows RFC 3161, RFC 5035 and RFC 5280 outside the closed `CERTCONCORD-PQ` CMS and TSA certificate profile is `UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED` once the external verifier accepts it under the same pinned trust ([timestamp compatibility](../docs/timestamp-rfc3161-compat.md)).

The subset excludes these draft-103 allowances:

| Draft-103 section | Allowance outside the subset | Subset | Framework verifier |
| --- | --- | --- | --- |
| 3.3 Original signed authority-source claims | Ed25519 and ML-DSA-44 source keys | ML-DSA-65 or ML-DSA-87 | Not a Framework runtime path; the component reference is mirrored for review only |
| 3.4 Original standalone MTC issuance proof | ML-DSA-44 cosigners, Ed25519 cosigners by policy, Ed25519 and ML-DSA-44 CA keys | ML-DSA-87 CA and cosigners | MTC verification already reports another cosigner key as `UNSUPPORTED/MTC_COSIGNER_ALGORITHM` |
| 4.1 Original RFC 3161 timestamp claims | RSA PKCS #1 v1.5, ECDSA and ML-DSA-44 TSA signers | ML-DSA-65 or ML-DSA-87 | Enforced by the subset selection; ML-DSA-44 is UNSUPPORTED in both timestamp profiles |
| 4.3 Original TSA retirement CRL and OCSP observation | RSA and ECDSA CRL and OCSP signers | No classical status evidence | Not evaluated: TSA status reaches the verifier as the relying party's status decision, which names no algorithm |
| 6.1 CAdES signature with an MTC signing certificate | Ed25519 and ML-DSA-44 CMS signers | ML-DSA-65 or ML-DSA-87 | The CertConcord CMS profile selects ML-DSA-65 and ML-DSA-87; the Passkey P-256 signer is a separately reported classical path |

Under CC-CORE-08 the subset declares one classical dependency that carries no part of the claim: the `ed25519-log` key that signs credential-log checkpoints. It provides split-view resistance only. The post-quantum claim for credential issuance rests on the threshold of ML-DSA-87 mirror cosignatures (`CERTCONCORD-MLDSA87-SUBTREE-v1`). The relying party configures the credential-log log and mirror schemes; the subset selection does not check them in this draft.
