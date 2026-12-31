# Passkey-managed Personal Signing Credentials

CertConcord connects Passkeys to personal document certificates through a common RA, key-admission, issuance and evidence model. [PSCP](../spec/bindings/PSCP-draft-03.md) defines the associated signing-key profile. [DSCP](../spec/bindings/DSCP-draft-03.md) retains activation of independent ML-DSA, native and remote keys; [PRF-KPP](../spec/bindings/PRF-KPP-draft-03.md) retains local key protection and recovery.

## Complete flow

```mermaid
flowchart TD
    Identity[Approved mDL, Photo ID, EUDI PID or custom identity evidence] --> RA[RA identity and exact-key approval]
    Parent[Attested parent WebAuthn credential] --> Child[Attested independent signing key or ARKG seed]
    Child --> PoP[Exact document-key CSR possession and parent assertion]
    PoP --> Binding[Passkey Signing Binding]
    Binding --> RA
    RA --> CA[Authorized issuing CA]
    CA --> MTC[MTC or X.509 certificate]
    CA --> Mdoc[Signer mdoc through OpenID4VCI]
    MTC --> Intent[Frozen document, SIM and container input]
    Mdoc --> Intent
    Intent --> Activation[Fresh WebAuthn activation verified by the authority]
    Activation --> Permit[Short-lived one-use permit]
    Permit --> Raw[Raw document signature and parent assertion]
    Raw --> Evidence[Execution receipt and independently verified evidence]
    Revocation[Signed binding or parent revocation] --> Status[Operation gate, CRL or mdoc status list]
    Status --> Evidence
```

The native mdoc path uses an independently admitted holder DeviceKey for credential presentation. Its associated Passkey document key creates a distinct COSE signature. OpenID4VP, Annex C and the Digital Credentials API remain credential transports; ordinary presentation does not become document signing. A signing application must operate under the key's registered RP/origin or use an explicitly configured signing service at that origin.

## Relationship to the source proposals

| Source                                                                                                                             | Incorporated design                                                                                   | Required RRA composition                                                                                          |
| ---------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| [WebAuthn PR 2078](https://github.com/w3c/webauthn/pull/2078)                                                                      | A separately associated signing key exposed through WebAuthn                                          | Its historical `sign` wire is distinct from the selected version 4 and 5 wires                                    |
| [Yubico version 4](https://yubicolabs.github.io/webauthn-sign-extension/4/)                                                        | `previewSign` registration generation and assertion signing                                           | Signed algorithm, child attestation, fixed UV, CSR possession and raw signature in signed extension output        |
| [Version 5 snapshot](https://github.com/yubicolabs/webauthn-sign-extension/blob/812b911a2a5d737d2ebdb91ead8bfd78f8277710/index.bs) | `previewSign5`, including generation during an assertion and explicit extension errors                | A previously admitted parent inventory, exact snapshot selection and no automatic version downgrade               |
| [ARKG](https://github.com/Yubico/arkg-rfc/blob/8ddd04d27ef7ea479d372c7b8bdfecfdad0d1e1c/draft-bradleylundberg-cfrg-arkg.md)        | Public derivation of a document key without exposing the seed secret                                  | Enrollment-scoped context, exact ticket/algorithm binding, individual possession proof and individual RA approval |
| [WebKit Remote CryptoKeys](https://github.com/WebKit/explainers/tree/6ce73fa4f91bbe7fb1990b6c1e7276c8dbd12609/remote-cryptokeys)   | A platform-backed CryptoKey handle used through WebCrypto                                             | Separate admission and provider authorization; API nonextractability is not hardware attestation                  |

These sources retain their own status and byte conventions. RRA's binding and evidence requirements are defined by PSCP; they are not attributed to upstream certification programs.

## Execute the protocol examples

```sh
npm ci
npm run demo:passkey
npm run demo:passkey -- --v4 --split --mtc
npm run demo:passkey -- --arkg
```

The raw signature is the authenticator's own output under the `WEBAUTHN-EXTERNAL-AUTHENTICATOR` exception ([classical output](../spec/profiles.md#classical-output)): it is bound by the tier A `ecdsa-p256` deadline and carries no post-quantum claim. The command runs the whole example at a fixed instant, `PASSKEY_DEMO_TIME`, one day before that deadline, since the example makes and verifies the signature without post-quantum cover. The former `npm run demo -- --raw-passkey` variants issued a historical v2 signer mdoc for the Passkey key; they now refuse with `CLASSICAL_OUTPUT_UNSUPPORTED`, and existing mdocs of that kind still verify.

The parent credential can have an ML-DSA-65 or ML-DSA-87 key. Then only the authorization step has no classical deadline: the signature of the signing key is still P-256 and keeps its own deadline.

The examples generate synthetic identities, test CA/attestation keys and software authenticator responses. They execute actual cryptographic verification, exact CSR construction, RA approval, MTC or X.509 issuance, and CMS or mdoc/COSE evidence verification. Device integrations replace `examplePasskey().credentials` with the supported browser/SDK interface and install the corresponding trusted attestation roots, model policy and status provider. The issuer never substitutes a software signing key when the platform API is unavailable.

## Integrate the boundaries

`PasskeySigningRegistry.begin()` returns a short-lived generation challenge. `stage()` checks both attestations and returns a real CSR input and possession challenge. `finish()` verifies the raw CSR signature and parent assertion and returns an admitted binding. `RegistrationAuthority` and `AuthorizedIssuer`/`MTCIssuer` require the configured registry for the new profile. `IdentityAdmission` and `PersonalMdocCA` use the same registry after external identity qualification.

`PasskeySigningRegistry.begin` and `verifySigningKeyGeneration` take the COSE algorithms that were asked for when the parent credential is created in the option `pubKeyCredParams`, as [`verifyRegistration`](adapters.md#webauthn-packed-attestation) does. The registry binds the list to the enrollment challenge. The option `algorithms` is about the generated signing key.

`verifySigningKeyGeneration` checks the attestation of the parent only when the key is generated during a registration. For a key generated during an assertion it reads `attestationVerified` from the `registration` that its caller passes, so that record must come from the registrations that the server has admitted. `PasskeySigningRegistry` takes it from its own journal, never from the request.

The certificate path of this profile is stricter than that of [packed attestation](adapters.md#webauthn-packed-attestation) alone: the leaf certificate must have `keyUsage`, and the root must have `keyUsage` and mark `basicConstraints` as critical. An authenticator whose certificates do not meet this is refused. Of the 20 distinct packed attestation leaves in the test data of three public WebAuthn libraries and in the examples of WebAuthn Level 3, 12 have no `keyUsage`, and the root that issued 10 of these does not mark `basicConstraints` as critical.

The attestation of the parent credential and that of the signing key must both have a statement with exactly `alg`, `sig` and `x5c`, and a leaf certificate that meets WebAuthn section 8.2.1. `verifySigningKeyGeneration` checks these leaf certificates after their path and status, so a certificate that is revoked is refused for its status. The [recorded cases](../reference/vectors/signing-key-attestation.json) are recipes for `signing-key-attestation.test.mjs`.

`PasskeySigningRegistry` keeps the evidence of a completed enrollment and checks it again, under the rules and the policy of that moment, before issuance, at activation and each time the binding is used. A binding that does not pass is refused. This concerns bindings from before these checks, in which:

- the statement of the parent or of the signing key has another member,
- the certificate of the parent names another AAGUID, or
- the certificate of the parent or of the signing key lacks the subject or the `basicConstraints` of section 8.2.1.

The authenticator supplies these certificates and statements, so another enrollment with the same device usually has the same result. The holder needs an authenticator that meets the requirements.

A refusal does not change what exists already. A signature made with the binding keeps its verification result. An issued certificate or mdoc is not revoked and its published status stays the same; the operator decides whether to revoke it, with `change()`, which works for a refused binding too. An operation that was dispatched but not completed when the new checks are installed cannot be completed: `complete()` refuses it, its result is `UNKNOWN_EXECUTION`, and the binding stays locked until `abandon()` resolves the operation. Let dispatched operations finish before an upgrade.

The record of a parent credential in `passkey-parent-registration` holds only the result of its registration. A parent is therefore not checked again when it generates another key during an assertion, and a binding made that way is judged by the attestation of its own key only. To check a parent again:

1. Go through the `passkey-enrollment` records with `journal.list()` and find the one whose `parent.credentialID` is that credential and whose `evidence.ceremony.response` has an `attestationObject`.
2. Call `verifySigningKeyGeneration` with its `evidence`, with `H('PasskeyKeyEnrollment', context)` as the challenge, where `context` is that of the record, and with the origin, RP ID, versions, algorithms and attestation policy of the registry.
3. If the attestation does not meet the requirements, sign a `PasskeyBindingChange` with status `REVOKED` and `cascadeParent: true` for a binding of the parent. It stops the parent and every binding made with it.

The binding in step 3, whether from the record of step 1 or another of the same parent, must be completed and must not be revoked; a suspended one can be used. Set `cascadeParent` in the first command that revokes such a binding, because it cannot be added later. A parent whose bindings are all incomplete, or revoked without `cascadeParent`, has no usable signing key, but it cannot be stopped and can still enroll a new key. When it does, stop the parent as soon as that enrollment is completed.

The check in step 2 uses the current time and the current status. A certificate that has expired since, or a status that is not known, also makes it fail, and says nothing about the registration at its time. `ATTESTATION_STATEMENT`, `ATTESTATION_CERTIFICATE_SUBJECT`, `ATTESTATION_CERTIFICATE_CONSTRAINTS` and `RAW_PARENT_CERTIFICATE_AAGUID` are the codes for the requirements above.

The issuer and RA are independent trust roles even when their interfaces share a process in an example. A production registry lookup is an authenticated service boundary or an authorized local store. The client supplies evidence, never an authoritative `approved`, `attestationVerified`, `KAL2` or `GOOD` decision.

After the existing DSCP activation service issues a permit, `PasskeySigningService.begin()` reserves a request. `rawSign()` invokes the selected extension. `complete()` verifies the exact raw signature, signed parent output and current authority, then persists a signed receipt. Its `authorize` callback must evaluate the application-independent signing policy and current credential authority. Identical completed responses are retrievable; unresolved operations cannot be dispatched again.

`verifyPasskeyOperation()` verifies a single certified-key operation with externally supplied trust and status policy; its permit and receipt control certificates are mandatory pins. `verifySignaturePackage()` composes it with document, SIM, CMS, certificate status and policy validation under `certconcord-ecp-cms-passkey-draft-03`. The native mdoc verifier uses `certconcord-ecp-mdoc-passkey-draft-03`. Both plans require the original raw-evidence object and an external binding-status resolver; an ordinary evidence plan rejects the new profile. Cryptographic validity, activation authority, key custody, algorithm assurance and trusted time remain separate results.

## Lifecycle and evidence portability

Signed binding changes stop key use immediately. Parent changes can disable all associated keys. The X.509/MTC branch merges revoked serials into a complete issuer CRL; the mdoc branch updates its signed status list. Issuers must publish those outputs through their normal authenticated status endpoints and retain prior status evidence for historical validation. A status token can be held for its validity, so an mdoc revocation reaches a relying party [at most 300 seconds later](status-lists.md#caching-and-revocation-delay) unless it requests a new token.

A replacement device or Passkey starts a new enrollment. The same SubjectID can be retained only after RA-authorized recovery. Original credentials, document signatures and evidence retain their original binding. The domain-separated binding commitment can be carried by MTC/X.509 or mdoc, while each issued representation has its own authorization, lifetime, identifier and status. This permits consistent verification across credential ecosystems without merging their trust chains.
