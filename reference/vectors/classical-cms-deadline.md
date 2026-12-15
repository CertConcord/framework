# Checking a P-256 CMS signature after the algorithm deadline

This synthetic fixture answers a narrow question. Did a post-quantum timestamp
establish that the original CMS signature existed **before** the relying
party's P-256 deadline? A later renewal can preserve an earlier proof. It cannot
move the time of that proof back.

Run the six cases from the repository root with the reference dependencies
installed and a supported Node version.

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
deadline D = 1805068800 and knowledge time K = D + 300. In this fixture only,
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
