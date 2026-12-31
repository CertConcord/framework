# Path constraints that are not marked critical

[RFC 5280 section 6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) processes nameConstraints (2.5.29.30), policyConstraints (2.5.29.36) and inhibitAnyPolicy (2.5.29.54) in the certificates of a path, whether or not they are marked critical. RFC 5280 requires a CA to mark them critical, but a verifier can meet one that is not. Framework does not process these constraints, so it does not accept a path that has one.

A critical one is refused with the reason that the entry has for a critical extension that it does not process, for example `X5C_UNSUPPORTED_CRITICAL_CONSTRAINT`. One that is not critical gives `UNSUPPORTED` with a reason that ends in `CERTIFICATE_CONSTRAINTS_UNSUPPORTED`.

| Place in the path           | Extensions that are not accepted                        |
| --------------------------- | ------------------------------------------------------- |
| Intermediate CA certificate | nameConstraints, policyConstraints and inhibitAnyPolicy |
| Last certificate            | policyConstraints                                       |
| Trust anchor                | None                                                    |

In the last certificate of a path only policyConstraints has an effect, so nameConstraints and inhibitAnyPolicy are ignored there. An entry that checks one certificate treats it as the last one.

A trust anchor is not part of the path. Constraints in a root certificate are therefore not enforced and not reported when they are not critical. A deployment that relies on a constrained root has to apply the constraint in its own policy. This differs from [certificates without revocation information](no-revocation-available.md), because RFC 9608 makes a requirement of every certificate. CAdES and PAdES are stricter: they refuse the three extensions in the signer, the TSA and the root, critical or not.

## Entries

| Entry                                                                                                                                      | Start of the reason        |
| ------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------- |
| `validateCertificate`, `validateMdocCertificate`, `verifyIssuerSigned`, `verifyMdoc`, `annexCPresent`                                      | None                       |
| `verifyX5C`, `verifyWalletAttestation`, `verifyKeyAttestation`, `parseVPRequest`, `OpenIDWallet`, `PresentationVerifier`, `AnnexCVerifier` | `X5C_`                     |
| `verifiedChain`, Android and Apple key attestations, `verifySigningKeyGeneration`                                                          | `KEY_ATTESTATION_`         |
| `verifyMTC`, `requireMTCTBS`                                                                                                               | `MTC_`                     |
| Timestamp tokens, evidence records and `verifyClassicalCMS`                                                                                | `TSA_`                     |
| CAdES, PAdES and `TimestampResponseVerifier`                                                                                               | `CADES_`                   |
| Document packages, preserved documents, organization delegation and history                                                                | That of the entry they use |

`OpenIDWallet` reports a constraint in the issuer certificate of an mdoc credential without the prefix, as `CERTIFICATE_CONSTRAINTS_UNSUPPORTED`.

`verifyRegistration` returns `attestationVerified: false` with the `attestationReason` `CERTIFICATE_CONSTRAINTS_UNSUPPORTED`, before any reason about a missing trust anchor or status.

`evaluateMdocSigningDocument` gives the result of the mdoc component. In the path of the document signer it does not accept the extensions of the table above either: it reports them as `MDOC_CERTIFICATE_PATH_CONSTRAINT_UNSUPPORTED`, after every `INVALID` result. The component also reports them in the certificate of a trust point for its CWT status lists, which this entry does not accept. The entries of Framework do not read a root for these extensions unless they are critical. `identityCRLValidator` checks a CRL and `verifyPqMdocStatusList` a status token, both with an issuer that the caller has already accepted. They check no path and do not look at these extensions.

`issueCertificate`, `createMTCTBS` and `issueMTC` make no signer certificate with policyConstraints, critical or not. `MTCIssuer` voids a request that was logged with a constraint and has no certificate yet. A request that an earlier version completed stays completed: each retry is refused, and only a revocation withdraws its certificate. `issueCertificate` requires a nonempty issuer name, and a nonempty subject name for a CA certificate, both without an empty relative name. A CA certificate requires a subject key that can sign and permits only one extension per OID.

`issueCertificate` writes a noncritical authority key identifier into every certificate that is not self-signed. The value is the subject key identifier of `issuerCertificate`, if the caller gives this option and the certificate has one, and otherwise the SHA-256 hash of the issuer public key. A self-signed certificate can omit the identifier. One that the caller supplies must have the same value, which for a self-signed certificate is its own subject key identifier. If it also names a certificate by issuer and serial number, these must be the ones of the issuer certificate, as far as the caller gives it. `AuthorizedIssuer` passes its `issuerCertificate` on when that has the name of the issuer.

Before it signs, `issueCertificate` checks the syntax of each known extension that the caller supplies, the criticality that a standard requires with MUST, and whether a CA or an end entity can have it. A criticality that a standard only recommends is not enforced. No certificate of an end entity is issued with nameConstraints or inhibitAnyPolicy; for inhibitAnyPolicy this is a rule of `issueCertificate`, because RFC 5280 section 4.2.1.14 describes the extension only for certificates issued to CAs. The functions that read certificates do not apply this rule. Names follow RFC 5280 sections 4.2.1.6 and 4.2.1.10. One CRL distribution point has to cover every reason, and an ldap location names an entry and one attribute. The authorization lists of an Android key attestation are checked for their form and order, not for the type of each entry, and the MTC certification authority extension is written only for an ML-DSA-65 or ML-DSA-87 key. The caller is responsible for an unknown extension.

## Order of the results

The constraint is reported after the other checks of the entry, also when the entry checks more than certificates. A wallet compares the whole presentation request with its credential, an issuer checks the whole credential request, `CMPClient` compares the certificate with its request, `DeviceBindingRegistry` checks the authorization and the proof of the holder key, and `ArchiveRenewalCoordinator` compares the publication with the reserved renewal. The constraint does not take the place of a result that is `INVALID` or `UNSUPPORTED` for another reason, and it comes before `INDETERMINATE`:

- A proven revocation stays `INVALID` with its reason, also in a document package, an evidence record or an organization history. An organization history then lists the constraint of the seal certificate as the check `original-credential-path-constraint`.
- A wallet attestation, key attestation, presentation request, issuer metadata or presentation is checked completely first. A wrong nonce, audience, claim, key or signature keeps its reason.
- A classical timestamp under the post-quantum subset is still `PQ_SUBSET_CLASSICAL_TIMESTAMP`.
- A certificate that also [contradicts its noRevAvail extension](no-revocation-available.md) is `INVALID` with that reason.

These checks are not made before the constraint is reported:

- The answer of the holder and the `verifyCredentialExtension` callback of the wallet. Neither is asked about a request or credential that is refused.
- The rest of a request whose client authenticates with a wallet attestation. The attestation itself is checked completely. The client is not authenticated, so the grant, the authorization code and the transaction code of the request are not read and no state changes: a repeated code does not revoke its offer, and a wrong transaction code is not counted.
- The certificate, when `verifyMTC` is given fewer cosigners than its policy requires. That result is `INDETERMINATE` before the certificate is read.
- The authority of the cosigners, when `MTCIssuer` checks a certificate that it has made.
- The checks of the publication store of `ArchiveRenewalCoordinator`: `ARCHIVE_PUBLICATION`, `ARCHIVE_PUBLICATION_VALIDATION` and `ARCHIVE_PUBLICATION_CONFLICT`. They are part of the publication, which is not made.
- The checks of the function that signs an mdoc. `issueMdoc` checks the validity period and the namespaces first.
- The later checks of an operation that uses a binding which an earlier version admitted to `PasskeySigningRegistry` or `DeviceBindingRegistry`. The stored attestation is checked first at each use. For a passkey binding, the request to issue a certificate and the activation are compared with the binding before the constraint is reported, and `MTCIssuer` then voids a request that is already in its log. `PersonalMdocCA` compares the binding hash in the authorization of an mdoc only after the constraint. The `certificateVerifier` and `mdocVerifier` of the deployment decide about the order of their own checks.

In a presentation request with more than one signature, a signer with such a path does not count and the next signature is tried. If none is left, the result is `VP_NO_TRUSTED_SIGNATURE`.

## What is stored

A result that is not accepted because of a constraint changes no state that the acceptance would change. It can change other state. `MTCIssuer` voids a request that is already in its log. A held status token can be removed, as described below. A passkey signing operation whose completion is refused is recorded as one with an unknown outcome, as after every other refusal once the operation has been dispatched for signing, and its binding stays locked until the operation is completed or abandoned. The proof of possession of a wallet is not recorded as used, a presentation request stays open, and the nonce and the grant of a credential request can be used again. The wallet keeps no issuer metadata, a passkey enrollment stays at its step, and an archive renewal stays reserved. `CMPClient` tells the RA that it rejects the certificate, as it does for every certificate that it does not accept.

`DeviceBindingRegistry.enroll` and the steps of a passkey enrollment call the functions in the `attestationPolicy` of the deployment inside the write transaction of the journal. What a callback writes with the same journal is undone when the registration is refused. A callback must not write to the same database with another connection. `activate` and `activateMdoc` of `PasskeySigningRegistry` have no such transaction: what the `certificateVerifier` or `mdocVerifier` of the deployment writes stays written when the activation is refused.

A status token whose signer has such a path is not held. When it shows the presented credential as revoked, that presentation is `INVALID/STATUS_LIST_REVOKED`. A token covers a whole list, so it can also show another credential as revoked that an older held token shows as good. Such a token therefore removes a held token that is not newer, and the next presentation retrieves the list again. Without an answer the status is `INDETERMINATE`. A held token that showed a revocation is removed in the same way. If the list then has that credential as good, but only in a token with such a path, the result is `UNSUPPORTED` instead of `INVALID`. The credential is not accepted in these cases. One case is different: when the held token is removed and the list then answers with a token that is older than the removed one, has not expired, has no such path and shows the credential as good, the credential is accepted.

`OpenIDWallet` verifies a status token with the key of the credential issuer. It does not read a certificate path in the token, so a constraint there has no effect.

An organization history does not keep a good statement whose proof has a timestamp with such a path. When the timestamp of the original package has one, the history keeps neither the package nor the good statements in it. The knowledge time of such a verification does not advance the history either, unless the verification adds something else. A revocation is kept with either proof. The store of an earlier version is read with all statements that it already has.

The entries are tested with a constraint in each certificate and with each status answer: [verification entries](../reference/no-revocation-entries.test.mjs), [document packages](../reference/no-revocation-packages.test.mjs) and the [organization history](../reference/no-revocation-history.test.mjs). Further tests cover [entries that store what they accept](../reference/path-constraints.test.mjs), [checks outside the path](../reference/path-constraints-outer.test.mjs), [functions that call the path checks](../reference/path-constraints-callers.test.mjs) and [what a history keeps](../reference/path-constraints-history.test.mjs).
