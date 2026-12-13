# Fixed CMS issuer-retirement lifecycle

This packet retains one original document evidence package and its existing RFC 4998 records. It adds a distinct status signer under an explicitly selected synthetic governance policy. The original CMS signature is not regenerated. The new governance policy is not represented as a continuation signed by the original fixture roots.

The original package SHA-256 is `09e93450939c93b3dce9daa2ab8f278a357701b46d2d93f0c4fba3c9a0839133`; the timely ERS SHA-256 is `148c25cb9fb9c16846eb14ece6bc8927bdf442444d7ff76168b680236b343050`. The document key uses ML-DSA. The original includes a standalone MTC, intent, signed operation controls, status and a document timestamp. Its WebAuthn operation predates the required `ActivationEvidence` body.

The fixed seconds are S=1792454400, P=H=1792454402, R=1792454502 and K=1792627202. S is the original claimed status publication time; P is the verified first complete-package upper bound; H and K are historical and current knowledge cutoffs; R is the end of the selected old ISSUER and STATUS_AUTHORITY appointments. P precedes R. This does not infer an exact real signing instant from a claimed time. Other roles retain their independently stated intervals.

The manifest records the original expectations for one document case and sixteen retained cases. For current replay, use the activation evidence tables in [the vector runner](../../verify-vectors.mjs) for the document case and thirteen affected retained cases. Use the manifest for the other three. The original's integrity and transparency checks pass. Authorization and the overall document result are both `INDETERMINATE/ECP_MISSING_OBJECT`.

Across the sixteen retained cases, the overall result is INVALID in eleven and INDETERMINATE in five. No case is VALID overall. Preservation alone is VALID in ten cases, INVALID in five and INDETERMINATE in one.

| Retained case | Preservation | Historical authorization | Current admissibility |
| --- | --- | --- | --- |
| `cms-retirement-successor` | VALID | INDETERMINATE | INDETERMINATE |
| `cms-retirement-successor-publication-unappointed` | INDETERMINATE | INDETERMINATE | INDETERMINATE |
| `cms-retirement-successor-publication-revoked` | INVALID | INVALID | INVALID |

In the first row, the two chains and three timestamps establish preservation. Neither the first proof nor a valid successor status supplies the missing activation body. Wrong role, scope, target or operation still makes current admissibility INVALID. Missing or late renewal fails preservation. An authenticated fork prevents current authority and archive TSA admission.

All signatures and times are synthetic fixtures. Replay uses stored public inputs, fixed knowledge times and existing verification entry points; it requires no private keys, signing operation, network access or present wall-clock value. Full production trust, operational archive availability and hardware custody are separate claims. Detached ERS does not establish PAdES-LTA or MTC/PQC AdES conformance.

A second implementation must consume these same bytes and state its independently verified results and unsupported or unavailable conditions. A Framework VALID is not evidence that another implementation has accepted the complete policy.

## Offline replay

The corpus uses the existing `certconcord-document-acceptance-vectors-draft-03-mtc07-rar2-mdoc2` schema. Run from the repository root:

```sh
node reference/verify-vectors.mjs reference/vectors/cms-retirement-mtc07-rar2
node --test reference/cms-retirement-vectors.test.mjs
```

The TSA publishing each authenticated history needs a separate `TIMESTAMP_AUTHORITY` appointment. The runner obtains its authorization from the external `publicationAuthority` input. The pin selects the certificate used to verify the publication token. Configured status lifetimes are at most 604800 seconds.

A separate Go replay checked status signatures for the six distinct status input sets and matched the original and refreshed status digests. All three rows above share the same status inputs. The Go comparison leaves publication authority, activation evidence, ERS and the complete document decision unevaluated.

The last two rows differ from the first only in `publicationAuthority`. Omitting the appointment gives `HISTORY_PUBLICATION_AUTHORITY_UNRESOLVED` in all three dimensions. Reporting compromise from the first publication gives `AUTHORITY_REVOKED` in all three.

The manifest records encoded and decoded lengths and SHA-256 hashes. Its 57 files contain public keys, certificates, signed inputs and closed data-only configuration. The original package, original trust configuration and archive records are byte-identical to the matching entries in [the document acceptance corpus](../document-acceptance-mtc07-rar2-mdoc2/README.md). Supplemental current status and authenticated histories are separately signed fixtures; they neither rewrite the archived original nor repair an expired preservation interval.
