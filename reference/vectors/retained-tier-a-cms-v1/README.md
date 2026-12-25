# Tier A retained CMS replay

Run `node --test reference/retained-tier-a-cms.test.mjs` from a source checkout with the repository prerequisites installed. This test calls `verifyPreservedDocument` offline. It uses the selected MTC -09 profile and a P-256 WebAuthn activation assertion. The older MTC -08 corpus keeps its own expectations.

## Two proofs, two decisions

All times are simulated Unix seconds. The post-quantum document timestamp binds the operation at T = 1796169599, one second before the default tier A deadline A = 1796169600. The first archive proof covers the original package at H = T + 2, one second after A. It establishes historical byte visibility at H. The earlier document proof supplies the timely evidence for the classical assertion.

The second archive stamp is at H + 1000. The SHA-256 to SHA-512 renewal is at H + 2000, before the usual SHA-256 cutoff at H + 2500. The reader assesses historical authorization at H and current admissibility at K = H + 172800. Both algorithm cutoffs are exclusive.

## Fixed inputs

The six binary inputs use a `.b64` suffix on disk. Decode each as a single canonical base64 line ending in LF before using its logical name below. The inventory pins both the stored and decoded SHA-256 digests.

- `01.cbor` holds the original evidence package. In `02.cbor` only the CertificateStatus payload changes among the eleven leaves. The original package remains the archive input in every case.
- `03.der` holds the evidence record. The renewal imprint uses the document digest first. A reader using a different digest order needs to check that binding separately.
- `04.cbor`, `05.cbor` and `06.cbor` hold the initial signed history, the update at K - 1 and a compromise disclosure at K. Apply the ordered selection in each case.
- `inputs.json` supplies synthetic policy, appointments, public keys and certificates. Decode single-field `$bytes` objects as base64 octets and `$spki` objects as base64 DER SubjectPublicKeyInfo.
- `cases.json` selects inputs and overrides. Case 05 changes only the old hash cutoff. Case 06 sets the P-256 deadline at both evaluations. Other cases leave the classical deadline unset.
- `manifest.json` records lengths, SHA-256 digests and the expected results from a separate offline replay on the same host using the same implementation.

## Expected results

The original proof and historical byte visibility are valid in all six cases. The table and `manifest.json` record the results of the original replay. In case 05 the current admissibility is now INDETERMINATE with `DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE`: the document timestamp's TSA certificate has ended by K, and an invalid evidence record does not carry the timestamp past that end. The overall result is unchanged.

| Case | Selection | Preservation | Historical authorization | Current admissibility | Overall |
| --- | --- | --- | --- | --- | --- |
| 01 | Refreshed package and updated history | VALID | VALID | VALID | VALID |
| 02 | Original package at K | VALID | VALID | INDETERMINATE | INDETERMINATE |
| 03 | Initial history only | INDETERMINATE | VALID | INDETERMINATE | INDETERMINATE |
| 04 | Include compromise disclosure | VALID | VALID | INVALID | INVALID |
| 05 | SHA-256 cutoff at renewal | INVALID | VALID | VALID | INVALID |
| 06 | P-256 cutoff at T | VALID | INDETERMINATE | INDETERMINATE | INDETERMINATE |

The fixtures were generated with test keys and a simulated clock. The document timestamp authority's GOOD status is a static test input. These results establish behavior under the supplied policy only. Real-world appointments, historical receipt, external trust and deployment remain unverified. The installed SDK does not expose this retained source entry point.
