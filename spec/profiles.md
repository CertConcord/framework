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

`CERTCONCORD-PQ-SUBSET-v1` is the part of the selected [MTC Document Validation draft-106](external/mtc-document-validation/draft.md) allowances, as its [profile](external/mtc-document-validation/profile.md) specifies them, on which a CertConcord post-quantum claim may depend. A relying party selects it in its own trust configuration by setting `postQuantumSubset: "CERTCONCORD-PQ-SUBSET-v1"` on each trust entry that configures a dependency of the claim:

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
| Credential-log mirrors | A proof, or a mirror authority quorum, that reaches the threshold only when mirrors outside `CERTCONCORD-MLDSA87-SUBTREE-v1` are counted | `UNSUPPORTED/PQ_SUBSET_CLASSICAL_TRANSPARENCY` |

The timestamp rule applies to the DOCUMENT timestamp, every evidence-record layer and organization-history timestamp pins. Every subset result is reported after the algorithm-independent checks of the same verification, the signature mathematics included: an INVALID result, such as a revoked TSA or issuer authority, a REVOKED status decision, a forged mirror cosignature or a quorum missed with every mirror counted, still takes precedence. A subset result takes precedence over INDETERMINATE wherever the later checks raise it, and the DOCUMENT path reports the timestamp result ahead of an INDETERMINATE raised after its time checks, a TSA authority that cannot be resolved included. An evaluator's own UNSUPPORTED status decision keeps its reason.

An evidence-record preservation result applies the timestamp rule by coverage, following RFC 4998 section 5.3. A later layer covers every earlier layer, through timestamp renewal or hash-tree renewal. A covering layer is one whose trust entry selects the subset, whose TSA key is ML-DSA-65 or ML-DSA-87, and which is inside the selected signature profile. A classical layer with such a later layer does not fail the preservation result. The result's `proofOfExistenceUpperBound` is then the upper bound T_r of the first covering layer after the last classical layer, not the bound T_0 of the first layer: every layer from T_r on is post-quantum and the lifetime rule chains them, so under post-quantum evidence alone the data existed at T_r. An earlier bound would also assume that a classical algorithm was still secure at the next renewal, including where a classical layer renews an earlier post-quantum layer. A classical layer with no later covering layer stays `UNSUPPORTED/PQ_SUBSET_CLASSICAL_TIMESTAMP`, and every other check of a covered layer still applies. An INVALID layer still takes precedence. When a walk stops at a later layer before that layer is verified, coverage of the earlier layers is undetermined, and the result of the stop is reported. The rule changes only that preservation result. The DOCUMENT timestamp, `verifyERS`, `verifyXMLERS` and the original proof keep the strict rule, and so does every check that compares the existence time P with a permit or signing window, because historical and organization-history validation take P from the original proof.

`evidenceAlgorithms` is a non-empty list of signature algorithm names, such as `ML-DSA-87`, `RSA` or `ECDSA`, that the relying party's status evaluator declares for the status evidence it relied on. It is a declaration by the caller: Framework does not see the CRL, OCSP response or other status evidence and cannot verify it. A malformed declaration is `INVALID` with the call site's `_DECISION` code. Framework admits no CRL or OCSP field for this purpose. An organization-history evidence-record pin takes its TSA status from the retained history, which declares no algorithm, so the subset on such a pin is `INDETERMINATE/PQ_SUBSET_STATUS_ALGORITHM_UNDECLARED`.

Independently of the subset, a token that follows RFC 3161, RFC 5035 and RFC 5280 outside the closed `CERTCONCORD-PQ` CMS and TSA certificate profile is `UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED` once the external verifier accepts it under the same pinned trust ([timestamp compatibility](../docs/timestamp-rfc3161-compat.md)). An evidence record reports that result for a layer only after every later layer is verified, so a later INVALID layer takes precedence. The same holds for an `EXTERNAL-RFC3161` layer whose only failure is an unselected signature algorithm, such as ML-DSA-44: its `UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED` result is collected, every later layer is verified, and a later INVALID layer takes precedence.

The subset excludes these draft-106 profile allowances:

| Profile section | Allowance outside the subset | Subset | Framework verifier |
| --- | --- | --- | --- |
| P2 Original signed authority-source claims | Ed25519 and ML-DSA-44 source keys | ML-DSA-65 or ML-DSA-87 | Not a Framework runtime path; the component reference is mirrored for review only |
| P3.1 Original standalone MTC issuance proof | ML-DSA-44 cosigners, Ed25519 cosigners by policy, Ed25519 and ML-DSA-44 CA keys | ML-DSA-87 CA and cosigners | MTC verification already reports another cosigner key as `UNSUPPORTED/MTC_COSIGNER_ALGORITHM` |
| P4.1 Original RFC 3161 timestamp claims | RSA PKCS #1 v1.5, ECDSA and ML-DSA-44 TSA signers | ML-DSA-65 or ML-DSA-87 | Enforced by the subset selection; ML-DSA-44 is UNSUPPORTED in both timestamp profiles |
| P4.3 Original TSA retirement CRL and OCSP observation | RSA and ECDSA CRL and OCSP signers | No classical status evidence | Enforced on the status evaluator's declaration of its evidence algorithms, which Framework cannot verify |
| P6.1 CAdES signature with a standalone or landmark-relative MTC signing certificate | Ed25519 and ML-DSA-44 CMS signers | ML-DSA-65 or ML-DSA-87 | The CertConcord CMS profile selects ML-DSA-65 and ML-DSA-87; the Passkey P-256 signer is a separately reported classical path |

Outside draft-106, the CertConcord CMS path also admits an X.509 document certificate under a relying-party issuer key, which may be P-256 or Ed25519; the subset refuses that issuer as above.

Under CC-CORE-08 the subset declares one classical dependency that carries no part of the claim: the `ed25519-log` key that signs credential-log checkpoints. It provides split-view resistance only and is not restricted by the selection. The post-quantum claim for credential issuance rests on the threshold of ML-DSA-87 mirror cosignatures (`CERTCONCORD-MLDSA87-SUBTREE-v1`): with the subset selected on `credentialLogTrust`, every receipt is still verified, but only those mirrors count toward the cryptographic threshold and the mirror authority quorum.
