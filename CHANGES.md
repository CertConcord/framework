# Changes

Changes that a consumer of Framework can see, one section per public snapshot, newest first.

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
