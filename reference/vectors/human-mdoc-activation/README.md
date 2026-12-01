# HUMAN_MDOC activation evidence vectors

This frozen corpus selects `certconcord-human-mdoc-activation-vectors-draft-03`. Its packages retain the HUMAN_MDOC `ActivationEvidence` leaf defined by COMMON and DCP section 8: the `MdocActivationEvidence` schemaVersion 2 commitment over the SessionTranscript, issuerAuth, DeviceSigned, binding and ActivationContext, and a body holding the SessionTranscript inputs, DeviceSigned and, for a qualification credential other than the PersonalMdoc, its issuerAuth and the `qualification`, `device_binding_id` and `binding_epoch` elements. The earlier document, CMS retirement and original-status corpora remain byte-for-byte unchanged; their packages carry no activation body.

Run offline from the repository root:

```sh
node reference/human-mdoc-vectors.mjs
node --test reference/human-mdoc-vectors.test.mjs
```

`npm run sdk:test` replays every case through the installed tarball's public `createVerifier` export.

## Cases

The manifest holds 21 cases. Each names its package bytes, a separate public trust input and the exact expected result: the stable document result contract (overall, reason, coreRevision, profile, dimensions) and, for a verified activation, `activation`, `activationCredential`, `activationTransport` and `qualificationStatus`.

Positive cases, each VALID with `EVIDENCE_VERIFIED` and `PERMIT_AUTHORITY_ATTESTED`:

| Case | Plan and transport | qualificationStatus |
| --- | --- | --- |
| `cms-annex-c-disclosed` | CMS, ISO_18013_7_ANNEX_C | NOT_EVALUATED |
| `cms-dc-api-disclosed` | CMS, OPENID4VP_DC_API_JWT | NOT_EVALUATED |
| `cms-direct-post-disclosed` | CMS, OPENID4VP_DIRECT_POST_JWT | NOT_EVALUATED |
| `mdoc-dc-api-personal` | native mdoc, OPENID4VP_DC_API_JWT, PERSONAL_MDOC form | COVERED_BY_PERSONAL_MDOC |

Negative cases change one input of a positive package or of its trust input:

| Case | Change | Expected |
| --- | --- | --- |
| `cms-dc-api-device-signed-changed` | DeviceSigned differs from the committed structure | INVALID `ACTIVATION_EVIDENCE_HASH` |
| `cms-dc-api-nonce-changed` | the OpenID4VP nonce in the transcript inputs differs | INVALID `ACTIVATION_EVIDENCE_HASH` |
| `cms-dc-api-origin-changed` | the DC API origin differs from the activation origin | INVALID `ACTIVATION_EVIDENCE_HASH` |
| `cms-annex-c-extra-element` | an `issuer` element is disclosed | INVALID `ACTIVATION_EVIDENCE_SHAPE` |
| `cms-annex-c-status-reference` | a credential status reference is disclosed | INVALID `ACTIVATION_EVIDENCE_SHAPE` |
| `cms-direct-post-missing-element` | `binding_epoch` is not disclosed | INVALID `MDOC_CLAIM_MISSING` |
| `cms-dc-api-untrusted-issuer` | `qualificationIssuers` lists only another issuer certificate | INVALID `UNTRUSTED_ISSUER` |
| `cms-dc-api-qualification-issuers-absent` | no `qualificationIssuers` trust input | INDETERMINATE `ACTIVATION_QUALIFICATION_ISSUERS_MISSING` |
| `cms-dc-api-qualification-issuers-absent-revoked` | as above, and the permit authority is revoked | INVALID `AUTHORITY_REVOKED` |
| `cms-dc-api-binding-mismatch` | a re-signed permit and receipt commit to another bindingID | INVALID `QUALIFICATION_DEVICE_BINDING` |
| `cms-dc-api-personal-form` | the PERSONAL_MDOC form in a CMS plan | INVALID `ACTIVATION_EVIDENCE_SHAPE` |
| `mdoc-disclosed-own-personal-mdoc` | the disclosed form presents the package PersonalMdoc itself | INVALID `ACTIVATION_EVIDENCE_SHAPE` |
| `mdoc-foreign-personal-form` | a PERSONAL_MDOC body of another credential | INVALID `ACTIVATION_EVIDENCE_HASH` |
| `mdoc-webauthn-body` | a WebAuthn body under the HUMAN_MDOC permit | INVALID `ACTIVATION_EVIDENCE_KIND` |
| `mdoc-webauthn-body-revoked` | as above, and the permit authority is revoked | INVALID `ACTIVATION_EVIDENCE_KIND` |
| `mdoc-missing-body` | the ActivationEvidence leaf is absent | INDETERMINATE `ECP_MISSING_OBJECT` |
| `mdoc-missing-body-revoked` | as above, and the permit authority is revoked | INVALID `AUTHORITY_REVOKED` |

The revoked cases show the ordering rule: an established INVALID outranks an INDETERMINATE missing body or missing verifier configuration. HUMAN_MDOC defines a body, so a WebAuthn body is the wrong kind: an INVALID body failure found while the activation body is verified, which is reported before the later permit authority status check, as other INVALID body failures are.

## Inputs and pinning

The packages were produced by the synthetic `runDemo` and `runFoundationDemo` flows. Each trust input is a JSON file with the relying party's trust configuration, including `knowledgeTime` and, for the CMS cases, `qualificationIssuers`, and the explicit authority appointments from which the runner builds its resolver. The revoked inputs differ only in the permit authority's status. Every case uses the same fixed knowledge time, so replay does not depend on the current clock.

The manifest inventories stored and decoded byte counts and SHA-256 hashes. Binary files are canonical base64 with one final newline. Public configuration uses closed `$hex` and `$file` tags. The loader verifies every file and returns the exact original bytes; replay never signs, repairs or contacts an issuer. No private keys or executable callbacks are included. Explicit external appointments and the knowledge time supply fixture trust; signed evidence and manifest hashes cannot appoint their own authorities.

This is draft acceptance evidence for the HUMAN_MDOC activation body. It does not establish external wallet interoperability, binding currency at activation or production readiness.
