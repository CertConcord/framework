# MTC -08 CMS document acceptance vectors

This frozen corpus selects `certconcord-document-acceptance-vectors-draft-03-mtc08-cms-v1`. It is the original-byte acceptance corpus for the selected standalone MTC -08 CMS document path. Each package retains the exact signed MTC certificate, the detached CMS document signature, the registration authorization, SIM, policy, permit, receipt, status statement, document timestamp and the signed HUMAN_WEBAUTHN `ActivationEvidence` body that the current plan requires.

The [earlier document corpus](../document-acceptance-mtc07-rar2-mdoc2/README.md) remains byte-for-byte unchanged and keeps its historical replay. Its packages predate the activation body, so its CMS positives now replay to `INDETERMINATE/ECP_MISSING_OBJECT` through the runner's explicit expectation tables. This corpus has no expectation table: every result is compared with its manifest only, and no case identifier appears in the earlier runner's tables.

Run offline from the repository root:

```sh
node reference/mtc08-cms-vectors.mjs
node --test reference/mtc08-cms-vectors.test.mjs
```

`npm run sdk:test` replays the document cases through the installed tarball's public `createVerifier` export.

## Selected flow

The packages were produced by one run of the synthetic `runDemo` flow with HUMAN_WEBAUTHN activation and trusted time. The RA authorizes the request, the CA issues the MTC certificate under the MTC -08 compatible `mtc-draft07` adapter with three mirror cosigners and threshold 2, the holder's WebAuthn assertion signs the challenge `H(ActivationContext)`, the permit authority commits to the body with `webauthnActivationCommitment` over the assertion hash and `credentialHash`, the admitted document key signs the CMS signed attributes, and the document TSA timestamps the complete package. The retained cases preserve the same original package with RFC 4998 renewal under a separately signed retained trust history.

Framework runtime in this path uses the vendored `lifetimes.mjs` from the MTC document validation component for ERS lifetime rules. The component's mirrored status, history, retirement, monitoring and AdES modules are not used.

## Time choices

The manifest states every time choice in `timeChoices`; replay never reads the current clock.

| Choice | Value | Meaning |
| --- | --- | --- |
| `operationTime` | 1796691913 | Receipt execution time and permit issuance |
| `documentProofOfExistence` | 1796691913 | P: signed genTime of the document timestamp |
| `lateDocumentProofOfExistence` | 1796691973 | genTime of the late timestamp, 30 seconds after the permit expired at 1796691943 |
| `knowledgeTime` | 1796691975 | K of every document case |
| `firstPreservationProof` | 1796691975 | First ERS timestamp of the retained packages |
| `historicalKnowledgeTime` | 1796691975 | H of every retained case, equal to the first proof (inclusive boundary) |
| `currentKnowledgeTime` | 1796864775 | Current knowledge time, H + 172800 |

## Document cases

Each case names its package bytes, a separate public trust input, the exact stable SDK result (overall, reason, coreRevision, profile, dimensions and, for a verified body, `activation` and `activationCredential`) and the `verifySignaturePackage` decision.

| Case | Change | SDK result | verifySignaturePackage |
| --- | --- | --- | --- |
| `cms-webauthn-valid` | none | INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` (historically VALID `ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED`, `EVIDENCE_VERIFIED`, `PERMIT_AUTHORITY_ATTESTED`) | INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` (historically VALID_UNDER_POLICY) |
| `cms-webauthn-missing-evidence` | ActivationEvidence absent; the same TSA timestamps the remaining package at P | INDETERMINATE `ECP_MISSING_OBJECT` | same |
| `cms-webauthn-missing-evidence-wrong-role` | as above, and the permit signer lacks PERMIT_AUTHORITY | INVALID `AUTHORITY_ROLE` | same |
| `cms-webauthn-assertion-changed` | one byte of the retained assertion signature | INVALID `ACTIVATION_EVIDENCE_HASH` | same |
| `cms-webauthn-credential-changed` | the retained credential states the other backupEligible value | INVALID `ACTIVATION_EVIDENCE_HASH` | same |
| `cms-webauthn-commitment-changed` | a re-signed permit commits to the other credential; the receipt is re-signed over it | INVALID `ACTIVATION_EVIDENCE_HASH` | same |
| `cms-webauthn-permit-signer-wrong-role` | the permit signer is appointed only as RECEIPT, STATUS and EXECUTION_BINDING authority | INVALID `AUTHORITY_ROLE` | same |
| `cms-webauthn-registration-authority-wrong-role` | the RA certificate is appointed only as RECOVERY_AUTHORITY | INVALID `AUTHORITY_ROLE` | same |
| `cms-webauthn-late-timestamp` | the document timestamp is issued after the permit expired | INVALID `DOCUMENT_TIMESTAMP_OPERATION_WINDOW` | same |
| `cms-webauthn-late-execution` | a re-signed receipt states execution at the permit expiry | INVALID `ECP_PERMIT` | same |

Every time choice of this corpus is after the tier A classical signature deadline (2026-12-02T00:00:00Z). The retained ES256 WebAuthn activation assertion therefore has no post-quantum time evidence before that deadline, and a result that relies on it is INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` ([deadlines](../../../spec/profiles.md#live-uses)). A changed expectation keeps the verdict published before that rule as `historicalExpected` or `historicalPackageVerifier`. The bytes, trust inputs and time choices are unchanged.

Each changed package except the trust-only cases is timestamped again by the same document TSA, so only the named input differs. Re-signed permits and receipts use the appointed permit and receipt authority. The missing-evidence ordering case shows that an established INVALID outranks the missing body.

## Retained cases

Each retained case holds the original and current package bytes, the ERS record, the signed retained trust history, the publication and archive TSA inputs, the separate publication TSA appointment and the historical and current trust inputs. The initial ERS timestamp uses SHA-256 at H, a timestamp renewal follows at H + 1000 and a SHA-512 hash renewal at H + 2000.

| Case | Change | Overall | Historical at H | Current at K |
| --- | --- | --- | --- | --- |
| `cms-webauthn-retained-renewed` | current package carries a refreshed GOOD status statement | INDETERMINATE (historically VALID) | INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` (historically VALID) | INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` (historically VALID) |
| `cms-webauthn-retained-stale-current` | current package keeps the original status statement | INDETERMINATE | INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` (historically VALID) | INDETERMINATE `ECP_STATUS_STALE` |
| `cms-webauthn-retained-known-compromise` | the history publishes a compromise of the permit and receipt key at K | INVALID | INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` (historically VALID) | INVALID `AUTHORITY_REVOKED` |
| `cms-webauthn-retained-missing-evidence` | the preserved package lacks its ActivationEvidence leaf | INDETERMINATE | INDETERMINATE `ECP_MISSING_OBJECT` | INDETERMINATE `ECP_MISSING_OBJECT` |

Preservation is VALID in every retained case.

## Inputs and pinning

Each document trust input is a JSON file with the relying party's trust configuration (issuance scope, MTC CA key, mirror keys and threshold, RA, permit, receipt and status certificates, expected policy, document TSA and knowledge time), the explicit authority appointments from which the runner builds its resolver, and the document TSA status record. Every status record has a lifetime of at most 604800 seconds. In retained cases the signed retained history supplies authority decisions; the trust inputs supply the remaining configuration and the document TSA status.

The manifest inventories stored and decoded byte counts and SHA-256 hashes. Binary files are canonical base64 with one final newline. Public configuration uses closed `$hex` and `$file` tags. The loader verifies every file and returns the exact original bytes; replay never signs, repairs or contacts an issuer. No private keys or executable callbacks are included. Explicit external appointments and knowledge times supply fixture trust; signed evidence and manifest hashes cannot appoint their own authorities.

This is draft acceptance evidence for the selected CMS path. Keys and clocks are synthetic. It does not establish MTC/PQC AdES conformance, external interoperability, operational custody or clock assurance, or production readiness.
