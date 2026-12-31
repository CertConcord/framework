# CertConcord architecture — draft 03

Status: working draft. Normative language: English. The BCP 14 keywords MUST, MUST NOT, SHOULD and MAY express requirements only when capitalized. These requirements are proposed contracts for this draft, not a final standard.

## 1. Purpose

CertConcord defines an independently implementable certificate trust framework for qualifying subjects and keys, issuing purpose-bound credentials, accountable issuance, authorized cryptographic operations and independently verifiable evidence. The first complete application baseline is [document trust processing](document-baseline.md).

Research of original certificate structures, cryptographic constructions, signing and encryption flows, mdoc credentials and Passkey capabilities is core development alongside standards integration. An external standard is a source of mechanisms and interoperability contracts, not a ceiling on the framework's design. Conformance to an external standard can only be claimed for its actual selected requirements.

Mature standards and established ecosystem interfaces are adaptation and reference inputs across the framework. Original work specifies application capabilities and concrete gaps; it does not turn those dependencies into replacement-standard projects. Contributions to working drafts are distinguished from mature-standard integration by the [source classification](../docs/upstream-baseline.md).

## 2. Shared architecture

```mermaid
flowchart TB
  C[Shared certificate trust core]
  G[Governance, qualification, issuance and transparency]
  K[Credentials, keys, purposes and lifecycle]
  E[Operation authorization, status, time and evidence]
  C --> G
  C --> K
  C --> E
  C --> D[Document trust baseline]
  C --> T[Standalone timestamp service track]
  B[Selected standard or original mechanism bindings] --> C
```

A profile MUST select a version of the shared core and identify its application rules and mechanism bindings. Different application schedules MUST NOT create incompatible meanings for the same subject, issuer, key, purpose, state transition or evidence identifier. A different trust domain may select different authorities; sharing a core does not require global trust in every issuer.

Governance duties are mandatory: explicit authority, role scope, delegation, qualification, accountability, continuity, revocation and emergency decisions. RRA/RA/CA is the first concrete composition. MTC is the first explored issuance/transparency architecture. Successors MAY change roles, proof structures, credential representation and interfaces if their complete contract, threat assumptions and verification rules are supplied.

Post-quantum cryptography is the default. Every key, signature and encryption that the framework newly produces MUST be post-quantum, except under a named exception. A named exception covers only an external ecosystem whose protocol fixes a classical algorithm that the framework must interoperate with. Each exception states its reason, its isolation and its classical deadline, and makes no post-quantum claim. The named exceptions are ISO 18013 identity and transport, OpenID transport, WebAuthn external authenticators, CSC and Google Cloud KMS remote signing, and ACME TLS certificate acquisition; hardware key attestation is verified only. The [classical output](profiles.md#classical-output) section states the reason, isolation and deadline of each exception, and its registry is exhaustive: any other classical output is refused with `CLASSICAL_OUTPUT_UNSUPPORTED`.

Classical signatures made earlier remain verifiable. A relying party relies on one as evidence only until the deadline of its algorithm's tier: by default 2026-12-02T00:00:00Z (Unix time 1796169600) for tier A, Ed25519 and ECDSA on P-256, and 2027-03-15T00:00:00Z (Unix time 1805068800) for tier B, ECDSA on P-384 and P-521 and RSA, configurable per algorithm as `classicalDeadlines`. WebAuthn authentication, ACME retrieval and the ISO 18013 identity live presentation are the only live uses evaluated without it, and their results report the tier. At or after the deadline, a classical signature counts only when post-quantum evidence over its signature value has an upper bound strictly before the deadline; otherwise the result is `INDETERMINATE/CLASSICAL_DEADLINE_NO_POE`. A signature under another classical algorithm is `UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED` ([classical signature deadlines](profiles.md#classical-signature-deadlines)). Post-quantum renewal of classical-signed documents, through ML-DSA timestamps and evidence records over their signature values, is the primary application of this rule.

Log checkpoints are signed with ML-DSA-87, which is also the default for the cosignatures of witnesses and mirrors. With the post-quantum subset selected, only ML-DSA-87 mirror cosignatures count toward the quorum; earlier Ed25519 checkpoints and cosignatures are verify-only. C2SP assigns signature type 0x06 to timestamped ML-DSA-44 checkpoint cosignatures. A deployment MAY configure an ML-DSA-44 witness or mirror for interoperability. The cosignature of an ML-DSA-44 mirror that the relying party lists as a member of a credential log is verified, but it counts toward the threshold only when the relying party sets `countMlDsa44`; the post-quantum subset never counts it. This threshold belongs to the log of the project. The cosigners of an MTC certificate have a threshold of their own, where ML-DSA-44 counts, because C2SP mtc-tlog requires ML-DSA-44 output of them.

Ordinary WebAuthn activation authorizes a separately admitted post-quantum document key. Passkey raw signatures (ESP256, ESP256-split and ARKG-P256) are computed by the authenticator under the WebAuthn external-authenticator exception and carry no post-quantum claim. Once the identifier of the WebAuthn signing extension v7 (`previewSign7`) is final, the planned default activation path is an ES256 passkey credential with a subordinate ML-DSA-44 signing key.

Each path MUST identify which signatures, encryption secrets, identity sources, devices and archival dependencies have which classical, post-quantum or composite guarantees. A post-quantum issuer seal MUST NOT be described as converting a classical device signature into a post-quantum signature.

## 3. Mechanisms and representations

The shared semantics are subject, exact key, authorized purpose, issuer authority, validity/status, cryptographic suite and evidence dependencies. A certificate need not always be X.509. A native signer mdoc can be a certificate representation in its own right. A profile MUST define exact encoding, signature input, key binding, critical fields, interpretation and verification for its representation.

Security and the intended application can justify a dedicated verifier, client or plug-in. Compatibility profiles MUST declare their actual environment and limits. HTTPS-specific deployment compromises are not automatically inherited by document applications. Algorithms and structures may change through separately identified revisions; an incompatible construction MUST NOT reuse an existing identifier with a different meaning.

## 4. User and issuer independence

Wallets, authenticators, relying parties and issuers MUST have contracts definable independently of a particular ecosystem, implementation or service operator. EUDI, mDL, photoID and other ecosystems are optional mappings. Identity-source acceptance, issuer admission and document-signature acceptance are separate policy decisions; none implies either of the others.

Existing Passkeys can authorize selected operations. Research may also define certified signing capabilities associated with or provided by authenticators. A binding MUST distinguish these cases and MUST state the actual device and protocol support it requires. The framework does not mandate one physical-key arrangement across all future profiles.

## 5. Boundaries

The specification defines trust semantics and interoperable behavior. The reference code, wallet/provider examples and conformance materials make those contracts testable. Product UX, commercial operation, jurisdictional recognition and operational service deployment are separate responsibilities. An implementation MAY adopt the framework with independently operated infrastructure.

Cross-standard interoperability and composition experiments test whether the additional contract is necessary and implementable. They do not redefine the framework as a single production CA, wallet, log, HSM or document-parser product. A claimed gap in an existing standard requires a concrete counterexample against its actual selected edition and extension points; resemblance or a feature matrix alone does not establish novelty or incompatibility. [Composition benchmarks](../docs/ecosystem-comparison.md) and [conformance](conformance.md) separate comparative evidence from implemented and independently assessed behavior.

The first baseline includes necessary time evidence and historical verification, while a general timestamp issuing service is a separate application track that reuses the same core instead of redefining it. S/MIME is not part of the framework ([applications](applications.md)).

## 6. Evolution

Published drafts are immutable when cited by commit and content digest. Breaking changes are permitted while their new semantics, migration and historical verification scope are explicit. Retain original evidence bytes and their interpretation. A new runtime need not support every historical profile indefinitely; an archived verifier and declared retention period can provide the supported historical path. No unqualified backward-compatibility promise is made.

The [profile catalog](profiles.md), [conformance record](conformance.md), [research process](../docs/research.md) and [evolution policy](../docs/evolution.md) determine how candidates progress toward a stable specification. Neither a version number nor a successful demonstration substitutes for those gates.
