# Checking a P-256 CMS signature after the algorithm deadline

This synthetic fixture answers a narrow question. Did a post-quantum timestamp
establish that the original CMS signature existed **before** the relying
party's P-256 deadline? A later renewal can preserve an earlier proof. It cannot
move the time of that proof back.

Run the six renewal cases and the tier-default cases from the repository root
with the reference dependencies installed and a supported Node version.

```sh
node --test reference/classical-cms-deadline.test.mjs
```

## Reconstruct the inputs

Read the detached document, the complete CMS and its signer certificate from
[cades-ec-signer-key-usage.json](cades-ec-signer-key-usage.json). Decode
`fixture.document.derBase64`, `variants.digitalSignature.cms.derBase64` and
`variants.digitalSignature.certificate.derBase64`, respectively. Match their
lengths and SHA-256 digests against `document.bin`, `document.p7s` and
`signer.der` in the `originals` table of
[classical-cms-deadline.json](classical-cms-deadline.json).

Decode each selected asset from base64 and check the recorded length and
SHA-256 digest. The digests identify the bytes. They do not establish trust.
Each case selects one complete DER EvidenceRecord and three status slots in
timestamp order. A null slot withholds that statement from the evaluator. For
`changed`, XOR the first detached document byte with 1 and keep the CMS,
signer and record intact.

## Apply the fixture policy

All times are Unix seconds. The relying party selects the exclusive P-256
deadline D = 1805068800 and knowledge time K = D + 300. It passes D
explicitly as `classicalDeadlines`; D is later than the tier A default of
P-256, which the tier-default cases below use. In this fixture only,
pin the original signer certificate, test root, issuer, three timestamp
certificates and status signer. Use the trust domain and timestamp policy OID
in the fixture. The data, SHA-512 and timestamp trust entries have the common
deadline 1861920000.

Use separate certificate appointments for TIMESTAMP_AUTHORITY and
STATUS_AUTHORITY scoped to this trust domain. Assume each appointment is
known and valid from D − 300 until K + 7200. Its synthetic authority status is
GOOD, published at K − 30 with the next update at K + 1200. The individual
timestamp certificate statuses are signed CMS objects published at K − 5.
Check the signer, domain, certificate ID, version and status at the timestamp's
upper bound using knowledge at K. Check timestamp authority at that upper
bound, status authority at publication and known revocation at K. These
assumptions support a retrospective test. The signed statuses do not show
what an earlier recipient knew.

Verify the original detached signature and evaluate the EvidenceRecord over
the complete, unmodified CMS bytes. The first two timestamps use ML-DSA-65.
The second renews time within the first chain. The third uses ML-DSA-87 and
starts the second chain by hash renewal. Both chains use SHA-512. Verify the
imprints, signatures and both certificate interval endpoints. Each timestamp
has one second of accuracy. Its upper bound is its generation time plus one
second. The two renewal upper bounds are D + 31 and D + 61.

| Case | First proof upper bound | Expected signature result at K | Reason or observation |
| --- | --- | --- | --- |
| before | D − 1 | VALID | The first proof covers the signature before D. |
| equal | D | INDETERMINATE | CLASSICAL_DEADLINE_NO_POE |
| after | D + 1 | INDETERMINATE | CLASSICAL_DEADLINE_NO_POE |
| missing | D − 1 | INDETERMINATE | TSA_STATUS_MISSING |
| revoked | D − 1 | INVALID | STATUS_REVOKED for the last timestamp at D + 61 |
| changed | D − 1 | INVALID | CMS_CONTENT_DIGEST before any status lookup |

The separate preservation check passes for the original CMS in the before,
equal, after and changed cases. For equal and after, the original signature
still lacks timely proof. For changed, the preserved CMS still refers to the
original detached content. None of these results establishes identity,
document authorization, a real appointment or continuous custody.

## Tier defaults

The `tierDefault` cases pass no `classicalDeadlines`, so each algorithm takes
the deadline of its tier. Tier A (Ed25519, ECDSA P-256) ends at 1796169600
(2026-12-02T00:00:00Z) and tier B (ECDSA P-384 and P-521, RSA) at 1805068800
(2027-03-15T00:00:00Z). An instant exactly at a deadline counts as after it.

The cases reuse three classical signature values already published in other
vectors, so they add no new classical signature:

| Signature | Algorithm | Tier | Source |
| --- | --- | --- | --- |
| p256-document | ecdsa-p256 | A | SignerInfo signature of the CMS in [cades-ec-signer-key-usage.json](cades-ec-signer-key-usage.json) |
| ed25519-checkpoint | ed25519 | A | Note signature in [checkpoint-extension-line.json](checkpoint-extension-line.json), after the 4-byte key ID |
| p384-timestamp | ecdsa-p384 | B | SignerInfo signature of `local-ecdsa-p384` in [timestamp-pq-subset.json](timestamp-pq-subset.json) |

Each case evaluates one signature at validation time T against its tier
deadline D, optionally with a relying-party coverage source that returns the
given cover upper bound for that exact signature hash. The signature counts if
T < D, or if the cover bound is strictly earlier than D. Otherwise the result
is INDETERMINATE CLASSICAL_DEADLINE_NO_POE and reports the algorithm, tier,
role, signature hash and deadline. The coverage query, when the source is
consulted, carries the same tier and deadline.

| Case suffix | T | Cover bound | Expected |
| --- | --- | --- | --- |
| before | D − 1 | none | VALID |
| at-deadline | D | none | INDETERMINATE |
| covered | D + 300 | D − 1 | VALID |
| cover-at-deadline | D + 300 | D | INDETERMINATE |
| after-tier-a (P-384 only) | 1796169900 | none | VALID: the tier B deadline is not reached |

The P-256 cases also run end to end through the classical CMS verifier with
the detached document. These cases check the deadline rule only. They do not
check certificate paths, status or authority.
