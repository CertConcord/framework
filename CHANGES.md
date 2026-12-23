# Changes

Changes that a consumer of Framework can see, one section per public snapshot, newest first.

## Draft 03, third snapshot

- A certificate signed with ML-DSA-44 or SLH-DSA is now verified. A correct signature gives `UNSUPPORTED/CERTIFICATE_SIGNATURE_ALGORITHM_UNSUPPORTED` and a wrong one `INVALID/CERTIFICATE_SIGNATURE`; both gave `INVALID/CERTIFICATE_ALGORITHM` before. A `CERTCONCORD-PQ` timestamp whose TSA certificate is signed this way reports these codes; a correct one gave `UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED` before.
- An ML-DSA-44 or SLH-DSA subject key now gives `UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED`. The certificate was VALID before, or `INVALID/CERTIFICATE_DOCUMENT_KEY_ALGORITHM` and `INVALID/PASSKEY_CERTIFICATE_BINDING` in the person and passkey signature profiles.
- X.509 and MTC certificates with a subject key that cannot serve their profile, such as a signature key in `CERTCONCORD-DOC-ENC-v1` or an ML-KEM key in a signature profile, are now `INVALID/CERTIFICATE_PROFILE_KEY_ALGORITHM`. A key that the profile does not select, such as RSA, Ed448 or, for MTC, ML-DSA-44, is `UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED`. Both were VALID before.
- The CertConcord CMS verifier checks the content digest and the signature before it reports an unselected digest. A correct message with SHA-224, SHA-256, SHA-384, SHA-512/224 or SHA-512/256, or with NULL parameters on the digest of its suite, is now `UNSUPPORTED/CMS_DIGEST_UNSUPPORTED` instead of `INVALID/CMS_DIGEST`, and a changed one is `INVALID/CMS_CONTENT_DIGEST` or `INVALID/CMS_SIGNATURE`.
- A wrong content digest under SHAKE128, SHAKE256 or SHA-3 is now `INVALID/CMS_CONTENT_DIGEST`, and SHAKE with parameters is `INVALID/CMS_DIGEST_ALGORITHM`; both were `UNSUPPORTED/CMS_DIGEST_UNSUPPORTED`.
- In the same verifier MD2, MD4 and MD5 are now `INVALID/CMS_DIGEST_ALGORITHM` instead of UNSUPPORTED, SHA-1 has that code instead of `CMS_DIGEST`, and a SignerInfo digest that SignedData does not declare is `INVALID/CMS_DIGEST_SET` instead of `INVALID/CMS_DIGEST`.
- An authority quorum compares its member keys by the identifier of the imported key, so two DER encodings of one key no longer count as two members; the query is refused with `AUTHORITY_QUORUM_DUPLICATE_KEY`.
- A quorum member whose key cannot be imported is now refused with `AUTHORITY_QUORUM_MEMBER`; it was counted as a member with an INVALID result before.
- A DER public key has to be exactly one DER item. A key followed by more bytes was accepted as the same key; a configured authority or root key, a remote provider key or a key in evidence of this form is now refused with `PUBLIC_KEY_ENCODING`, an authority query with `INVALID/AUTHORITY_IDENTITY`, and the SQLite history source keeps `ORG_HISTORY_SOURCE_PUBLIC_KEY`.
- An approver registration key followed by more bytes gives `PUBLIC_KEY_ENCODING` instead of `ORG_KEY_ENCODING`.
- The `alg` of an AKP JWK is compared as a case-sensitive string: `ml-dsa-65` is now refused with `AKP_PARAMETERS`. An `alg` that is not a string gives the same code; a credential request with one answered `invalid_request` before. The `alg` is checked before `pub`, so a JWK with both wrong reports `AKP_PARAMETERS`.
- The `x` of an Ed25519 JWK has to be canonical base64url of 32 bytes; other spellings are refused with `BAD_BASE64URL`, `NONCANONICAL_BASE64URL` or `JWK_COORDINATES`.
- A JWK thumbprint is computed from the imported key; the thumbprint of a canonical JWK does not change.
- A certificate with an ML-DSA or SLH-DSA key that has algorithm parameters, unused bits or a wrong length gives `INVALID/CERTIFICATE_SPKI` instead of `INVALID/MALFORMED_EVIDENCE`.

## Draft 03, second snapshot

- An authority manifest whose publication upper bound is after the knowledge time is now authenticated in full, and one that withdraws an authority the operation used, effective by proof time, gives `INDETERMINATE/AUTHORITY_STATUS_NOT_YET_KNOWN`; the Draft 03 snapshot ignored such a manifest and could return VALID when its declared time was not after the knowledge time but its stated accuracy reached past it.
- An authority manifest with a declared publication time after the knowledge time no longer makes an organization history INVALID by its date alone; it adds nothing to the result unless it fails to authenticate or carries such a withdrawal.
- The SQLite history source follows consecutive later manifests, and reports a manifest that conflicts with its known predecessor as `INVALID/HISTORY_MANIFEST_CHAIN` instead of `INDETERMINATE/HISTORY_PREDECESSOR_MISSING`.
- The external CMS and `EXTERNAL-RFC3161` verifiers accept SHAKE256 as the SignerInfo digest of ML-DSA-65 and ML-DSA-87, with 64 bytes of output and no parameters.
- The same verifiers accept `sha256WithRSAEncryption`, `sha384WithRSAEncryption` and `sha512WithRSAEncryption` with NULL or absent parameters, when the SignerInfo digest is the one that the identifier names; `CMS_RSA_HASH` reports any other digest as INVALID.
- A `CERTCONCORD-PQ` trust entry reports a timestamp token with such an RSA signature as `UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED` instead of INVALID, once every other check of the token passes.
- A SignerInfo digest that the external profile does not select is now `UNSUPPORTED/CMS_DIGEST_UNSUPPORTED` instead of `INVALID/CMS_DIGEST_ALGORITHM`, and only after the content digest and the signature have been checked where they can be computed.
- A SignerInfo digest that SignedData does not declare is now `INVALID/CMS_DIGEST_SET` also when the external profile does not select it; `INVALID/CMS_DIGEST_ALGORITHM` remains for MD2, MD4, MD5, SHA-1 and malformed identifiers.
- A CMS signature over id-data content without signed attributes is now `UNSUPPORTED/CMS_SIGNED_ATTRIBUTES_UNSUPPORTED` when it verifies and `INVALID/CMS_SIGNATURE` when it does not, instead of `INVALID/CMS_SIGNER` in both cases; an algorithm outside the profile keeps its own UNSUPPORTED code.
- An SLH-DSA signature identifier of another parameter set than the key is now `INVALID/CMS_SIGNATURE_PARAMETERS` instead of `UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED`.

## Draft 03 snapshot

- A verification has one of four overall results, VALID, INVALID, INDETERMINATE and UNSUPPORTED (CC-CORE-07); a check that does not apply is described with that check and is not a further overall result.
- The result code `PQ_SUBSET_CLASSICAL_TRANSPARENCY` is now `PQ_SUBSET_TRANSPARENCY_THRESHOLD`; a consumer that matches the earlier code has to match the new one.
- All five component locks carry the edition label draft-00 and name published component commits.
