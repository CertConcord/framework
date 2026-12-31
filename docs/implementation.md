# CertConcord Implementation Guide

This guide describes the repository's executable examples, module interfaces and verification tools. The [profile catalog](../spec/profiles.md) identifies the applicable specifications; the [adapter catalog](adapters.md) identifies each implementation's supported wire and capability profile.

These examples implement the `certconcord-governed-draft-03` composition and its selected extensions. [FRAMEWORK draft 03](../spec/bindings/FRAMEWORK-draft-03.md) defines how other governance models, issuance mechanisms, protocol editions and wallets can be specified. Runtime support follows the concrete modules and admitted capabilities; a different composition requires its own executable bindings and assessment. The framework's extension model does not cause existing verifiers to accept unknown formats or mechanisms.

The wallet integration follows the selected CertConcord holder contracts; EUDI is an optional ecosystem configuration. Future implementations may adopt another holder architecture or a successor to MTC with incompatible formats and APIs. Continued support for these examples' interfaces is not a condition for that architectural advance.

## Requirements and installation

Use Node.js 24.15 or later within the supported range in [package.json](../reference/package.json), with native ML-DSA and ML-KEM support. Install the pinned dependencies from the repository directory:

```sh
npm ci
```

The default foundation and MTC examples use in-memory journals and generate temporary software keys for their synthetic trust domain. The MTC command writes `document.txt`, `signature.p7s`, `evidence.cbor` and `verification.json` under `.runtime/demo/`.

The independently packaged [verification SDK](../reference/sdk/README.md) exposes `createVerifier` and `profiles` for protocol experiments and interoperability tests. It bundles the same experimental parsers used by the reference implementation, even though it excludes their direct public API. It is not a recommended production verification boundary. Production implementations SHOULD use mature, independently evaluated parser and crypto stacks and MUST retain CertConcord's additional semantic checks, as specified in [SEP section 2](../spec/bindings/SEP-draft-03.md#2-parser-and-execution-boundaries). [Storage](storage.md), [security assurance](assurance.md) and [measurement methods](benchmarks.md) describe the remaining runtime and evidence boundaries.

## Personal mdoc signing example

```sh
npm run demo
```

`foundation-demo.mjs` composes the identity, issuer, wallet, signing and verification modules. It performs the following exchange:

1. Present a synthetic custom identity mdoc to the registration authority and validate it under the selected issuer and typed identity-source policy.
2. Approve the subject and document key, establish the holder binding and issue a personal signer mdoc with its PQ seal and issuance quorum.
3. Deliver the credential through an HTTP OpenID4VCI exchange.
4. Activate the requested document operation with a transaction-bound WebAuthn assertion.
5. Consume a one-use permit, create an ML-DSA COSE document signature and verify its Evidence Closure Package.

The command prints a summary of the credential, document-key mode, algorithm and verification assertions. Its policy accepts the configured activation authority and reports the execution receipt's declared time. The package retains the WebAuthn activation assertion and the verifier verifies it again; the command exits with an error unless the result is `VALID_UNDER_POLICY`. The command line selects WebAuthn activation, so `--passkey` names the default. This command and `demo.mjs` run at a fixed instant, `DEMONSTRATION_TIME` in `demonstration-clock.mjs`, one day before the tier A deadline: the retained ES256 activation assertion has no post-quantum cover, so after that deadline the verifier reports the package as INDETERMINATE `CLASSICAL_DEADLINE_NO_POE`. Activation by a presentation of the personal signer mdoc with Qualification Transaction Binding (HUMAN_MDOC) remains available to `runFoundationDemo`; its package retains the presentation in the `PERSONAL_MDOC` form, verifies as `VALID_UNDER_POLICY` with `EVIDENCE_VERIFIED`, and reports `qualificationStatus` `COVERED_BY_PERSONAL_MDOC`. To require trusted time, select a policy and verification plan that validate the necessary timestamp or archive evidence.

### Select a different issuance or signing path

| Command                                                                  | Exchange                                                                                                                                 |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `node foundation-demo.mjs --identity=mdl`                                | Admit the ISO mDL type and namespace under the configured identity policy.                                                               |
| `node foundation-demo.mjs --identity=photoid`                            | Request typed common and Photo ID attributes across two namespaces.                                                                      |
| `node foundation-demo.mjs --identity=pid`                                | Select the EUDI PID ARF 1.4.0 rulebook and its certificate-purpose profile.                                                              |
| `node foundation-demo.mjs --identity=custom`                             | Admit the configured custom identity and membership namespaces; this is the default.                                                     |
| `node foundation-demo.mjs --identity=pid --passkey`                      | Activate the issued ML-DSA document key with a transaction-bound WebAuthn assertion.                                                     |
| `node foundation-demo.mjs --annex-c`                                     | ISO 18013-7 Annex C carries the holder presentation and RRA transaction binding.                                                         |

Options can be combined, for example `--identity=pid --annex-c --passkey`. The `--passkey` examples use the software authenticator fixture in `example-authenticator.mjs`; browser integrations use actual credentials as described below. `--direct`, `--device-key` and `--raw-passkey` selected the historical v2 mdoc and its ES256 document signature; they now refuse with `CLASSICAL_OUTPUT_UNSUPPORTED` ([classical output](../spec/profiles.md#classical-output)), and only verification of that material remains.

The example mirror journals run in one process. Deploying an independent mirror quorum requires separate operators and failure domains as defined in DTI and COMMON. Platform key admission and native signing are described in the [native provider guide](../reference/native/README.md).

### Browser interface

```sh
npm start
```

Open `http://127.0.0.1:8787` and select **Run example**. The page invokes the same personal mdoc signing exchange at a fixed demonstration time and displays that time and the result. Each run generates its own sample identity, document and software keys. `PORT` selects another local port; the server binds to `127.0.0.1` and requires a matching origin and per-process request token.

## MTC certificate and CMS signing example

```sh
npm run demo:mtc
node demo.mjs --passkey
node demo.mjs --authorization-code
```

`demo.mjs` composes RA approval, MTC certificate issuance, document authorization, ML-DSA CMS signing and evidence verification. The command line uses HUMAN_WEBAUTHN document activation, whose retained assertion the verifier verifies again; `--passkey` names that default. `--authorization-code` selects the authorization-code issuance flow. For `HUMAN_MDOC` activation through an auxiliary qualification credential and native-holder proof, set `runDemo`'s `activationMode` to `HUMAN_MDOC` and its `presentationTransport` to `openid4vp` (DC API), `openid4vp-direct-post` or `annex-c`. Its package retains the transcript inputs, DeviceSigned, issuerAuth and the qualification, device_binding_id and binding_epoch elements of the presented credential, verifies as `VALID_UNDER_POLICY` with `EVIDENCE_VERIFIED` when the relying party admits the credential issuer in `qualificationIssuers`, and reports `qualificationStatus` `NOT_EVALUATED` because the credential status reference is not retained. The document certificate and container follow the MTC and CMS adapters in every case.

## Passkey-associated certificate example

```sh
npm run demo:passkey
npm run demo:passkey -- --v4 --split --mtc
npm run demo:passkey -- --arkg
```

`passkey-demo.mjs` executes PSCP admission, genuine PKCS #10 possession, scoped RA approval, X.509 or MTC issuance, WebAuthn activation, raw signing, CMS construction and dual-proof verification. `--v4` selects the version 4 extension; the default selects the pinned version 5 snapshot. `--split` selects the prehash operation, and `--arkg` selects public derivation followed by individual key certification. These two algorithm options are mutually exclusive. `--mtc` adds MTC inclusion with the separately specified CertConcord operator policy and quorum. These raw-signing paths are optional experiments; ordinary `--passkey` activation of a separate key needs none of these proposals.

The Passkey raw signature is produced by the external authenticator under the `WEBAUTHN-EXTERNAL-AUTHENTICATOR` exception ([classical output](../spec/profiles.md#classical-output)). The former mdoc equivalent, `foundation-demo.mjs --raw-passkey`, issued a historical v2 signer mdoc for the Passkey key and now refuses with `CLASSICAL_OUTPUT_UNSUPPORTED`; such mdocs still verify. The fixture's parent, document and attestation private keys are ephemeral software keys; platform deployment replaces the fixture with an actual supported authenticator and trusted attestation policy. See [the Passkey signing guide](passkey-signing.md).

## Passkey, WebAuthn and PRF integration

The browser interfaces are exported from [browser.mjs](../reference/browser.mjs). Use a secure context and the RP ID/origins registered for the application. Registration and transaction challenges originate at the authorization service and are consumed under the COMMON state-machine rules.

| Interface                                                     | Purpose and integration rule                                                                                                                             |
| ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `publicRegistration(credential)`                              | Serialize the public response from `navigator.credentials.create` for server-side registration verification and enrollment.                              |
| `publicAssertion(credential)`                                 | Serialize the public response from `navigator.credentials.get`; extension secrets are excluded.                                                          |
| `evaluatePRF({credentialID, rpID, challenge, first, second})` | Evaluate the selected credential's PRF inputs using `evalByCredential` and required UV; returns a public assertion and local secret outputs.             |
| `prfInput(header)`                                            | Construct the exact PRF-KPP input for the selected domain, subject, credential, purpose and epoch.                                                       |
| `wrapRoot(prf, root, header)` / `unwrapRoot(prf, wrapper)`    | Protect a local random root with WebCrypto HKDF and authenticated AES-GCM; ciphertext and authenticated public metadata may be stored remotely.          |
| `createRawSigningKey(options, profile)`                       | Generate the separate signing key during registration using the explicitly selected version 4 or 5 wire.                                                 |
| `generateRawSigningKey(options, profile)`                     | Generate a key during a version 5 assertion from one already admitted parent credential.                                                                 |
| `rawSign(request)`                                            | Sign exact message or prehash bytes through the selected extension, including required ARKG arguments; return public parent assertion and raw signature. |
| `getRemoteSigningKey(params)` / `remoteCryptoSign(request)`   | The WebKit signing path is available only to the test fixture. It checks the P1363 signature under the admitted SPKI.                    |

For HUMAN_WEBAUTHN signing, freeze the SIM and exact document input, obtain the corresponding activation challenge, and request a fresh assertion with the selected credential. The service calls `authorizeHumanActivation` in [webauthn.mjs](../reference/webauthn.mjs) with the current registered credential and authority binding. Successful verification and one-use consumption return `{permit, activationEvidence}`: the permit checked by `SigningGateway` and the retained assertion body that the evidence package builder stores as its `ActivationEvidence` leaf. The same authorization path applies to MTC/CMS and signer-mdoc/COSE documents. For HUMAN_MDOC signing, `authorizeMdocActivation` in [bridge.mjs](../reference/bridge.mjs) likewise returns `{permit, activationEvidence}`: the retained body holds the SessionTranscript inputs, DeviceSigned and, for a credential other than the PersonalMdoc, its issuerAuth and the qualification, device_binding_id and binding_epoch elements. A verifier of a package that discloses such a credential configures `qualificationIssuers` with the admitted issuer certificates. `authorizeWebAuthnBatch` in [lifecycle.mjs](../reference/lifecycle.mjs) returns one `{permit, activationEvidence}` per operation; every operation of a batch retains the same body, which contains the batch manifest. A verifier of one document therefore sees the activation contexts of the other operations of that batch (hashes, identifiers, origin and times, not their documents). Use single activations when operations must not reveal each other.

`SigningGateway` checks the permit, its authorities, the activation and the provider signature, but not the device binding behind the permit. Its `authorize` callback must call `bindings.active` for that binding. The gateway invokes the callback before and after provider dispatch, so a binding revoked after the permit was issued stops new signatures there, as in [foundation-demo.mjs](../reference/foundation-demo.mjs).

PRF evaluation has a separate purpose: derive a local wrapper key from the actual authenticator output. Send only its public assertion through the authenticated server channel; keep PRF outputs, unwrapped roots and capability private keys local. Apply the complete PRF-KPP wrapper and rotation rules before persisting or changing a protector. Unlocking a software signing vault does not bypass the document's activation or provider controls. Native non-exportable keys remain in their platform provider.

PSCP uses `PasskeySigningRegistry.begin`, `stage` and `finish` to bind enrollment, attestation and CSR possession. Trusted RA and issuer instances resolve that registry themselves. `activate` or `activateMdoc` validates the issued representation against the immutable admission. `PasskeySigningService.begin` accepts a permit already issued by the activation authority and reserves the raw operation; `complete` checks the parent/raw proofs and current authority before committing the result and receipt. It must share the registry's transactional journal. Its authenticated `authorize` callback and certificate/mdoc/status resolvers come from the trust service, never from the requesting browser.

`change` consumes an RA-signed lifecycle command. `publishPasskeyCRL` merges affected certificate serials with the complete issuer inventory and retained revocations. An issuer with a key identifier of its own passes it as `authorityKeyIdentifier`. `PersonalMdocCA.publishPasskeyStatus` publishes the corresponding native credential status changes, each on the [status list](status-lists.md) its credential names. Hosts publish these signed outputs through their configured endpoints and retain their history. Local authorization stops immediately on the binding or parent change, even while publication is pending. UNKNOWN_EXECUTION retains the operation lock; a valid original response can reconcile it without a second signing request while its authorization remains valid. Otherwise `PasskeySigningService.abandon` accepts a `PasskeyOperationResolution` signed by the admitting registration authority: the operation becomes terminal, a late response cannot complete it, and the binding lock is released. `lateResponse` returns the first valid response observed after the resolution, unless it is larger than 262144 bytes, with its observation time; it is evidence, not a receipt. Its `verified` is false for a record that was written before responses were checked; those bytes can be invalid, and a valid response replaces them. `ExecutionBindingGateway` releases a key directly only when its provider adapter reports `notDispatched` (the HTTPS transport does so for connection-establishment failures of the first attempt; an adapter that retries passes one `dispatchRecord()` to every attempt, so a refusal after an earlier attempt stays possibly dispatched), and otherwise through `abandon` with an `ExecutionResolution` from the execution-binding authority, whose trust domain, provider and key must be those of the retained operation; a request whose record is larger than the journal can read back is `EXECUTION_INPUT_LIMIT`, with nothing retained for it and no call of the key; the organization gateway refuses governed abandonment as `UNSUPPORTED`. `getOperationResult` reports a recorded `resolution`, and `lateSignature(journal, operationID)` returns the first valid signature observed after it, with its observation time; it is evidence, not a receipt. Its `verified` is false when the operation has no recorded public key and the provider did not give the key of the binding; those bytes can be invalid.

## Identity rulebook configuration

[identity-profiles.mjs](../reference/identity-profiles.mjs) provides admission presets for `mdl`, `photoid`, `pid` and `custom`. A configured profile declares exact namespace/element paths and value types, its certificate-purpose profile and status policy. The presets describe the disclosed admission subset; an issuer applies its complete issuance schema separately.

Claims may be requested as `[namespace, element]` pairs. A legacy string selects an element in the configured primary namespace. Both `PresentationVerifier` and `AnnexCVerifier` group requests by namespace, validate the exact returned disclosure and retain the profile commitment. The RA receives `namespaces` with the original namespace separation; the primary-namespace `claims` view is retained for existing callers. A changed profile invalidates an outstanding request before consumption.

An issuer registry additionally supplies authorized roots/DS certificates and a status validator. A custom schema does not create identity assurance by itself. See [DCP section 11](../spec/bindings/DCP-draft-03.md#11-external-identity-admission) for admission policy and [EUDI architecture](eudi-architecture.md) for the PID and wallet mapping.

## Integration interfaces

The examples show how to construct the modules with explicit trust registries, policies and authority callbacks. Integrators provide authenticated sessions, approved identity decisions, current issuer/key status and restricted access to signing providers.

| Responsibility                                 | Entry point                                                                                                                                                                                      |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| External identity intake                       | `IdentityAdmission` and `identityCRLValidator` in [identity.mjs](../reference/identity.mjs)                                                                                                      |
| Typed identity admission rules                 | `identityProfiles`, `identityClaimPaths` and `validateIdentityClaims` in [identity-profiles.mjs](../reference/identity-profiles.mjs)                                                             |
| Personal signing-credential issuance           | `PersonalMdocCA` in [signer-mdoc.mjs](../reference/signer-mdoc.mjs)                                                                                                                              |
| Native credential transparency                 | `CredentialLog` in [credential-log.mjs](../reference/credential-log.mjs)                                                                                                                         |
| Holder/document-key registration               | `DeviceBindingRegistry` in [bridge.mjs](../reference/bridge.mjs) and the enrollment interfaces in [device-enrollment.mjs](../reference/device-enrollment.mjs)                                    |
| Passkey signing-key admission and lifecycle    | `PasskeySigningRegistry`, `publishPasskeyCRL` in [passkey-credentials.mjs](../reference/passkey-credentials.mjs) and attestation verification in [raw-signing.mjs](../reference/raw-signing.mjs) |
| Passkey preauthorized signing and verification | `PasskeySigningService`, `verifyPasskeyOperation` in [passkey-credentials.mjs](../reference/passkey-credentials.mjs)                                                                             |
| Credential issuance and wallet exchange        | OpenID issuer interfaces in [openid.mjs](../reference/openid.mjs) and `OpenIDWallet` in [wallet.mjs](../reference/wallet.mjs)                                                                    |
| Presentation validation                        | `PresentationVerifier` in [openid.mjs](../reference/openid.mjs) or `AnnexCVerifier` in [annex-verifier.mjs](../reference/annex-verifier.mjs)                                                     |
| Durable operation state and signing dispatch   | `Journal` and `SigningGateway` in [state.mjs](../reference/state.mjs)                                                                                                                            |
| Native document verification                   | `verifyMdocSignaturePackage` in [signer-mdoc.mjs](../reference/signer-mdoc.mjs)                                                                                                                  |

Every document verification entry needs the relying party's `permitCertificate` and `receiptCertificate` pins: `createVerifier`, `verifySignaturePackage` in [evidence.mjs](../reference/evidence.mjs), `verifyMdocSignaturePackage` and `verifyPasskeyOperation`. Without either pin, the lower-level entries fail with `CONTROL_TRUST_REQUIRED` before any control is read, and `createVerifier` fails with `SDK_TRUST_REQUIRED`. A verifier never takes the certificate carried in a permit or receipt as its pin, and `readControl` refuses any control without its pinned certificate. The same applies to services and stores that read controls: `SigningGateway` and `PasskeySigningService` need both pins, `RemoteCryptoKeyService` its permit pin, `PasskeySigningRegistry` and `CapabilityRegistry` their registration authority certificate and resolver for lifecycle changes, and `LandmarkStore` its distribution certificate, which it also resolves as the CA's `ISSUER` authority on every acceptance. `OrganizationState` selects stored execution observations only from a binding that verifies under a pinned `ORGANIZATION_DELEGATION_EXECUTION_BINDING` certificate. A custom `authorityResolver` must bind its decision to the presented certificate; `AUTHORITY_IDENTITY` and exact certificate matching fail closed only in the reference resolver.

`CredentialIssuer` is the lower-level OpenID protocol engine. A personal signing-credential integration uses `PersonalMdocCA` to enforce scoped RA approval, the device/document-key relationship, signing purpose, credential seal and transparency requirements. `RRACredentialIssuer` provides the auxiliary qualification credential profile.

For `private_key_jwt` client authentication at both PAR and token endpoints, the selected reference profile requires the signed `aud` claim to be the authorization server issuer identifier as a single JSON string. An endpoint URL, another audience, or an audience array (including a singleton array) is rejected. The scalar requirement is a local profile restriction on the RFC 10070 issuer-only rule. The recommended `typ=client-authentication+jwt`, legacy `typ=JWT`, and an absent `typ` are accepted; an unrelated explicit type is rejected. Signature, issuer, subject, expiry, and replay checks still apply. This client authentication rule does not change authorization-grant JWT validation or the shared JWT verifier. See [RFC 10070, Sections 4 and 5](https://www.rfc-editor.org/rfc/rfc10070.html#section-4).

Each client registration names its token endpoint authentication method in `tokenEndpointAuthMethod`: `private_key_jwt` (the default) or `attest_jwt_client_auth`. A request authenticates only with the registered method, and a request that presents both a client assertion and a wallet attestation is refused with `invalid_client` ([RFC 6749, Section 2.3](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.3)). The token and PAR endpoints take only `application/x-www-form-urlencoded` bodies. A PAR request carries the offer's `issuer_state`. A client that presents a redeemed authorization code again gets `invalid_grant`, and the offer is revoked with every access and refresh token issued from it ([RFC 6749, Sections 4.1.2 and 10.5](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2)). A refresh token serves only first issuance: it expires with the offer and is refused after issuance, after such a revocation, and when the `authorizeRefresh` callback refuses the offer. `RRACredentialIssuer` and `PersonalMdocCA` refuse it once the device binding is no longer active. Every access token for first issuance therefore expires at most 360 seconds after the offer, and a deferred transaction at most 300 seconds after that. [Storage](storage.md#retention) describes how these rows are stored and deleted.

For a native holder, supply `holderPublicKey` and an asynchronous `holderSigner` to `OpenIDWallet`. The helper `holderSigner(provider, keyRef)` in [native-driver.mjs](../reference/native-driver.mjs) converts the provider signature to P1363. `AppleNativeProvider.sign` verifies the signature under its pinned key, and `OpenIDWallet.proof` verifies the signature under the configured holder key. The caller/session must be authenticated before invoking a key operation. An unavailable hardware capability returns an error without substituting a software key under the same assurance claim.

The local journal uses SQLite transactions. Another persistence implementation must preserve atomic authorization consumption, monotonic trust state, immutable results and the remote-provider reconciliation rules. [SECURITY.md](../SECURITY.md) describes these integration boundaries.

## Verification tools

Run the protocol tests and source-integrity checks:

```sh
npm test
npm run check
```

`npm test` uses Node's test runner. Test inputs include generated cryptographic keys, deterministic vectors, authenticated local HTTP exchanges, independent encoders/verifiers and failure cases.

| Area                                  | Test modules and inputs                                                                                                                                                                                                                          |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Encoding and cryptographic separation | `core.test.mjs`, `protocols.test.mjs`: exact bytes, malformed encodings, key/purpose substitution and authenticated-encryption failures                                                                                                          |
| Root state and mirror policy          | `protocols.test.mjs`, `transparency.test.mjs`, `lifecycle.test.mjs`: stale/fork decisions, quorum, consistency and revocation intervals                                                                                                          |
| Enrollment and status                 | `authority.test.mjs`, `enrollment-network.test.mjs`: signed CSR/RAR, one-use KEM possession, ACME/CMP HTTP, CRL and OCSP                                                                                                                         |
| Hardware key admission                | `key-attestation.test.mjs`, `device-enrollment.test.mjs`, `tpm-wire.test.mjs`: exact SPKI, challenge/session binding, platform policy and managed ACME CSR binding                                                                               |
| Holder and credential binding         | `adapters-network.test.mjs`, `mdoc.test.mjs`: wrong domain/holder/epoch, caller-created claims, revoked binding and issuer/device digest tampering                                                                                               |
| OpenID and Annex C                    | `interop.test.mjs`, `mdoc.test.mjs`, `evidence.test.mjs`: nonce/audience/DPoP, selective disclosure, origin/transcript encryption, session completion and transaction binding                                                                    |
| Signing authorization                 | `protocols.test.mjs`, `lifecycle.test.mjs`: exact message/key binding, one-use nonces, atomic batches, enrolled capability and unknown execution                                                                                                 |
| Containers and archive                | `containers.test.mjs`, `independent.test.mjs`, `openssl.test.mjs`: PDF ByteRange, CMS/JWS, timestamp imprint/nonce/EKU, ERS and XMLERS renewal                                                                                                   |
| Provider protocols                    | `authority.test.mjs`, `adapters-network.test.mjs`, `kms.test.mjs`: Remote CryptoKey, CSC and KMS authorization and result integrity                                                                                                              |
| Complete mdoc signing flow            | `foundation.test.mjs`, `foundation-security.test.mjs`: external identity and direct issuance, signer mdoc, PQ seal/log, OpenID delivery, ML-DSA/ES256 signatures and evidence verification                                                       |
| X.509/MTC composition                 | `evidence.test.mjs`: RA approval, MTC, OpenID delivery/presentation, signing permit, CMS and evidence verification                                                                                                                               |
| Passkey signing credentials           | `passkey.test.mjs`: v4/v5 pure/split/ARKG, upstream ARKG vectors, parent/child attestation, CSR admission, MTC/CMS and native mdoc/COSE composition, lifecycle and unknown outcomes; `openssl.test.mjs`: independent EC CSR and CMS verification |

### Independent cryptography and provider checks

The OpenSSL tests require OpenSSL 3.5 or later in `PATH`, or an executable path in `OPENSSL_BIN`. Set `CERTCONCORD_REQUIRE_OPENSSL=1` to require that dependency: a missing executable then fails the test. The [CI workflow](../.github/workflows/ci.yml) builds the pinned OpenSSL version and enables this requirement.

```sh
node hardware-check.mjs
node tpm-simulator-check.mjs
```

`hardware-check.mjs` requires SoftHSM 2 and its library. It creates an isolated token store, calls the PKCS #11 key-generation and signing interfaces and independently verifies the result. `PKCS11_LIBRARY` selects the library path. `tpm-simulator-check.mjs` requires Linux, `swtpm` and `tpm2-tools`; it validates the TPM ReadPublic/Certify exchange against a new software TPM, including key, Name and challenge substitution cases.

Apple and Android builds, physical key operations, attestation enrollment and app-to-wallet integration are documented in [native/README.md](../reference/native/README.md). Protocol tests, native builds and device evaluations provide evidence for different requirements in [CONFORMANCE.md](../spec/bindings/CONFORMANCE-draft-03.md).

## Source and profile integrity

[source-lock.json](../reference/source-lock.json) records upstream URLs, revisions and SHA-256 digests. [adapter-lock.json](../reference/adapter-lock.json) identifies selected wire profiles, modules and tests. [draft-manifest.json](../draft-manifest.json) hashes the published source files.

After an intentional source change, regenerate the manifest and verify it from the repository root:

```sh
npm run draft:manifest
npm run check
```

The check validates published-file hashes, source registry/lock agreement, source-digest syntax, dependency pins, adapter/source references, local documentation links and publication exclusions. It does not download upstream sources or verify their current remote contents.

The [upstream baseline](upstream-baseline.md) records compatibility findings. After reviewing and selecting exact upstream URLs in `reference/sources.mjs`, refresh only the intended records:

```sh
node reference/sources.mjs --refresh c2spCosignature arkgDraft coseSplitSigning
```

Omitting source IDs refreshes the complete registry. The command preserves unselected records, derives the package version locally and replaces the module-relative lock only after every selected retrieval succeeds. Each refreshed record has its own `retrievedAt`; the top-level value is the fallback retrieval time for older records. The manifest is regenerated after reviewing the resulting diff. Changed wire semantics require compatibility review and, where necessary, a new adapter identifier and historical reader; a source refresh alone does not change accepted protocol bytes.
