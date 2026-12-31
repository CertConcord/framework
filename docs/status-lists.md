# Credential status lists

A credential names its status by a list URI and an index in `status.status_list`. The list is a signed token whose `iss` and `sub` are that URI. An issuer can have more than one list, so a relying party decides which URIs belong to the issuer before it requests or accepts one.

## Which URIs are accepted

`statusURIAllowed` in [status-uri.mjs](../reference/status-uri.mjs) holds the rule. The wallet, the OpenID4VP verifier and the Annex C verifier apply it to the URI in the authenticated credential, and refuse the credential before any request when the URI is not accepted.

| Configuration | Accepted URIs |
| --- | --- |
| `statusURI` is `<issuer>/status/1` (the default) | `<issuer>/status/<n>`, n a canonical decimal from 1 to 2^53 - 1 |
| Any other `statusURI` | That URI only |
| `acceptStatusURI(uri)` supplied | `statusURI`, and every URI for which the function returns `true` |

A refused URI gives `CREDENTIAL_STATUS_URI` in the wallet, `CREDENTIAL_STATUS` in OpenID4VP and `ANNEX_C_ISSUER_STATUS` in Annex C. An `acceptStatusURI` function should compare complete URIs or a fixed prefix with a strict suffix; a loose rule lets a credential choose where the relying party connects.

## Where a list is retrieved

Verifiers call `fetchStatus(uri)` from the issuer registry entry with the accepted URI. A callback that ignores its argument keeps working for the first list. For a further list its token names the wrong list and verification fails with `STATUS_LIST_CONTEXT`.

The wallet retrieves the first list at `statusEndpoint`, which defaults to `statusURI`. It retrieves a further list at `statusEndpointFor(uri)` when that function is supplied, and otherwise at the list's own URI if the first list is also retrieved at its own URI. A wallet with a separate `statusEndpoint` and no `statusEndpointFor` refuses a further list with `STATUS_LIST_ENDPOINT`.

## Selecting `statusURI` for a personal mdoc

`verifyPersonalMdoc`, `evaluateMdocSigningDocument`, `createMdocStatusResolver` and the SDK `trust.statusURI` take one URI and require the credential to name it. They fetch nothing and apply no rule of their own. For an issuer with further lists the relying party:

1. reads the candidate URI from the credential, or from `sub` of the `CredentialStatusList` token in the signature package;
2. applies its rule for that issuer, for example `statusURIAllowed(uri, { issuer, statusURI: issuer + '/status/1' })`;
3. passes the accepted URI as `statusURI`, with the token of that list.

The candidate is unauthenticated at step 1. Verification then checks it against the authenticated credential claim and the signed token, so a wrong candidate fails.

## Rotation

A list has a fixed number of indexes, 131072 by default, and an index is never reused. When no index is free, the next allocation opens list n + 1 in the same journal transaction and continues there. Only the last list allocates. Earlier lists stay in place for the credentials that name them, so a full list does not stop issuance and no list is retired.

| Issuer configuration | Further lists |
| --- | --- |
| Default `statusURI` | `<issuer>/status/<n>` |
| `statusURIFor(n)` supplied | The URI it returns for n; `undefined` means there is no further list. `statusURIFor(1)` is the first list |
| Custom `statusURI` without `statusURIFor` | None; a full list gives `STATUS_LIST_FULL` |

The first and subsequent list settings require an RFC 3986 URI with a scheme. An existing list with a relative URI remains publishable and can record revocations, but receives no new indices. When it is full, the next list can follow it. A `statusURIFor` function must keep returning the same URI for the same n. It may not return a URI that already has a list (`STATUS_LIST_URI`). Relying parties of an issuer that uses it need a matching `acceptStatusURI`. The HTTP handler delivers list n at `<issuer path>/status/<n>`, whatever URI the list has, and answers 404 for a list that does not exist.

The row of the first list keeps its place and format. The list of URIs is a separate row, written when list 2 opens. A release without rotation reads only the first list: after a rollback to it, issuance stops with `STATUS_LIST_FULL` and it does not deliver the further lists.

### Indexes held by log reservations

`PersonalMdocCA` records a credential in the credential log before its own transaction commits. If that transaction then rolls back, for example because too few mirrors answered, the status index becomes free in the issuer journal while the reserved credential still names it. Allocation therefore excludes every index that a stored reservation names. The exclusion ends when retention deletes the reservation, not when the offer expires. The retry of the reserved request takes its exact list and index back, on an earlier list or on a list whose opening was rolled back.

Allocation reads the references of all stored reservations, so run `PersonalMdocCA.purge` regularly. Every issuer instance must run a release with this rule: an earlier release does not check reservations. A caller that uses `StatusList.allocate` directly on such an issuer passes `held` itself.

## Caching and revocation delay

A status token is valid for 300 seconds. The issuer's HTTP status route, HTTP caches, the wallet and both presentation verifiers can use one token for that time.

**This changes when a revocation is visible.** Earlier releases requested a new token for every use, so a revocation was visible at the next use. It is now visible at most 300 seconds later, unless the caller requests a new token. The limit holds across all caches together, because no cache keeps a token past its `exp`. It assumes that the clocks of issuer and relying party agree.

| Holder | Reuse | Ends |
| --- | --- | --- |
| HTTP status route, `StatusList.published(uri)` | While the journal holds the same status bits and at least 150 seconds of validity remain | At the next request after a revocation, by any instance on the same journal |
| HTTP caches | `Cache-Control: public, max-age=<seconds until exp>`; other answers of the route are `no-store` | At `max-age` |
| Wallet, `PresentationVerifier`, `AnnexCVerifier` | Per issuer and list URI, in memory, at most 256 tokens | When `ttl` has passed since retrieval or at `exp`, whichever is first |

`StatusList.token(uri)` signs a new token on every call and uses no cache.

A relying party holds a token only after it authenticated, and verifies the held token again on each use. A held token that no longer verifies is dropped and that use fails. An expired list in the cache does not show that a credential is not revoked. If no fresh token can be retrieved, the result is `INDETERMINATE/STATUS_LIST_MISSING`.

## Token forms and outcomes

The OpenID and framework mdoc verifiers select signed JWT status lists with `iss` and `sub` equal to the list URI, one bit per status and at most 1 MiB (1,048,576 bytes) of decompressed data. `iat` and optional `nbf` use non-negative whole seconds. `exp` is required, uses whole seconds, and must be later than `iat` by at most 300 seconds. A present `nbf` must precede `exp`. OpenID accepts an omitted `ttl` or any positive JSON number. The framework mdoc entry requires a positive whole-number `ttl` of at most 300 seconds.

These two entries report the following unselected forms as `UNSUPPORTED` after authenticating the token and checking its structure. A caller must distinguish `overall` from `reason`. Only a `VALID` assessment establishes `GOOD`. The wallet and both presentation verifiers throw an error with the `overall` of the assessment when it is not `VALID`; code that acts on that error must refuse the credential for every value and not for `INVALID` alone.

| Unselected form | Reason |
| --- | --- |
| Missing `iss` | `STATUS_LIST_ISS_MISSING` |
| String `iss` different from the list URI | `STATUS_LIST_ISS_MISMATCH` |
| Missing `exp` | `STATUS_LIST_EXP_MISSING` |
| More than 300 seconds between `iat` and `exp` | `STATUS_LIST_WINDOW_UNSUPPORTED` |
| Fractional `iat`, `exp` or `nbf` | `STATUS_LIST_IAT_FRACTION`, `STATUS_LIST_EXP_FRACTION` or `STATUS_LIST_NBF_FRACTION` |
| Negative `iat` | `STATUS_LIST_IAT_NEGATIVE` |
| Two, four or eight bits per status | `STATUS_LIST_BITS_UNSUPPORTED` |
| More than 1 MiB of decompressed data | `STATUS_LIST_SIZE_UNSUPPORTED` |
| Missing, fractional or greater-than-300 `ttl` in the framework mdoc entry | `MDOC_STATUS_TTL_MISSING`, `MDOC_STATUS_TTL_FRACTION` or `MDOC_STATUS_TTL_LIMIT` |

A bad signature, mismatched `sub`, prohibited bit width, malformed field, negative `nbf`, date beyond 2^53 - 1 seconds, inconsistent time interval or known out-of-range index is `INVALID` and takes precedence over an unselected form. An unselected form does not say that the credential is revoked, even when its status bit is set: the profile has no rule for how long such a token holds. The `ttl` of the framework mdoc entry is the exception, because everything else in the token has been verified by then, so a set bit is still `INVALID/STATUS_LIST_REVOKED`. Decompression stops at the size limit. A present `ttl` that is not a positive number is `INVALID/STATUS_LIST_TTL` in OpenID and `INVALID/MDOC_STATUS_TTL` in the mdoc entries. The post-quantum mdoc entry retains the component's selected token profile and its own rejection reasons.

When given an expired, otherwise selected token directly, OpenID and the framework mdoc entry still report `REVOKED` for a set status bit. The post-quantum mdoc entry reports `STALE` instead. An unset bit in an expired token yields `STALE` in all three entries. If `iat` is after knowledge time and all other checks pass, the post-quantum mdoc entry reports `INDETERMINATE/STATUS_LIST_NOT_YET_KNOWN`, while the component specification calls for `INVALID`.

The header and the claims of a status token are UTF-8. A token with other bytes in them is `INVALID` like a token whose JSON is malformed, also when it states a revocation. The same applies to a status token that is kept with a personal mdoc: if it has such bytes, the document no longer verifies.

## Cache replacement and refresh

**A new token that cannot be held removes the held one.** This applies to a newly requested token whose signature verifies, but that has expired or is not yet valid, has a `ttl` that is not a positive number, or has other content that is refused, including an `UNSUPPORTED` form. The held token can state that a credential is good where the new one states its revocation, so the next use requests a token again. The rule does not depend on the result for the credential that was checked, because the token speaks for the whole list.

- The held token stays when the new one names another list in `sub`, or has an earlier `iat`. Otherwise a `sub` that is missing or is not a string keeps nothing, and the `iss` makes no difference. The held token also stays when the signature of the new one does not verify, or when there is no answer.
- A request that began before a removal does not put an earlier token back. Its result is returned as before. Its token is held only if a token of that list is held by then and has an earlier `iat`. A removal on one list counts for all lists of the holder, which can cost one more request.
- A request that begins after a removal can still get the earlier token from an intermediary that ignores `no-cache`. This is the delay of at most 300 seconds that the next section describes.

### Requesting a new token

`refreshStatus: true` in `response()` of either verifier, or in `receive()`, `preAuthorized()` and `finishAuthorization()` of the wallet, skips the held token. It does not fall back to it when retrieval fails.

- An activation uses `refreshStatus: true` by default, because its result becomes signing evidence. A caller can pass `false` and accept the delay.
- Other presentations and the wallet use a held token by default.

Verifiers call `fetchStatus(uri, { refresh })`. **A callback that retrieves the list over HTTP must send `Cache-Control: no-cache` when `refresh` is true**; otherwise an HTTP cache can answer with an earlier token. The wallet sends that header itself, and the status route answers it with a newly signed token. An intermediary that ignores the header can still delay a revocation, within the same 300 seconds.

## What observers learn

A credential carries its list URI and index in every presentation. A list therefore hides which credential is checked only from a party that sees the list request and nothing else, and only among the credentials on that list.

| Observer | What it can learn |
| --- | --- |
| Issuer that serves its own lists | It knows every allocation. A request narrows the credential to the unexpired ones on that list: about the issuance rate multiplied by the credential lifetime, up to the list size. Expired credentials and unused indexes do not add to that number |
| Third-party host without allocation records | It sees which list is requested, among up to all indexes of the list |
| Verifier | It sees the list URI and index, and can link presentations of the same credential |
| Verifier together with the issuer | List URI and index identify the credential |

- A larger list does not help against the issuer when few credentials are valid at the same time. At low volume the number can be one.
- A new list starts with one credential, so the first credentials after a rotation are the least hidden.
- Caching removes some requests. It does not change which credentials share a list, and the request that does occur still shows when a relying party checks that list.

Rotation keeps issuance running and caching reduces requests and signatures. Neither one makes credentials unlinkable or hides a holder from the issuer.

## Issuer operations by list

`StatusList.revoke(idx, uri)` and `StatusList.token(uri)` take the list URI and default to the first list; `reassign` takes `{ uri, idx }` references. A URI that is not one of the issuer's lists gives `STATUS_LIST_UNKNOWN`. `PersonalMdocCA.publishPasskeyStatus` revokes each affected credential on the list it names and returns the token of the first list only. That return value does not carry revocations on other lists; publish `status.token(uri)` for each of them.
