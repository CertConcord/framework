# MTC document validation in CertConcord

The independent [MTC Document Validation draft](../spec/external/mtc-document-validation/draft.md) defines preservation horizons, offline evidence closure, independent monitoring, issuer retirement and renewal ordering; its [profile](../spec/external/mtc-document-validation/profile.md) fixes the inputs, algorithms and result codes of each step. Its [repository](https://github.com/CertConcord/mtc-document-validation) also contains the targeted deployment-use-case clarification. The exact selected commit and snapshot hashes are in [components.lock.json](../components.lock.json).

## Framework selection

CertConcord selects standalone MTC before document signing, the published draft-09 verifier (wire-compatible with draft-07 and draft-08) and separately admitted issuer/cosigner policy. The [revision transition](evolution.md#mtc-revision-07-selection) preserves exact evidence interpretation and rejects revision-06 placeholder certificates. MTC, C2SP and Root Registration Authority governance remain separately sourced mechanisms in this composition.

A cosigner policy that no member set can satisfy, an empty member list or an integer threshold above the member count, is missing relying-party trust input: standalone MTC verification reports it as `INDETERMINATE/MTC_INDEPENDENT_POLICY_REQUIRED` after the structural checks of the policy. Any other malformed threshold or member list is `INVALID/MTC_POLICY`.

The framework adds subject qualification, signing purpose, exact intent, activation, one-use authorization, organizational grants when required, and operation evidence. Those checks belong to the shared trust core and selected document binding. An issuance proof does not establish a later signing operation, and identity-source acceptance does not appoint a signing issuer.

The selected deployment analysis is the informational [WG use-cases draft-01](https://www.ietf.org/archive/id/draft-ietf-plants-mtc-deploy-use-cases-01.txt). Its section 3.5.5 asks deployments for an archival plan for an appropriate period, including after CA retirement; it no longer requires a minimum retention period. The retention and continued-access requirements this framework applies are CertConcord policy, not an upstream requirement. The component's [proposed clarification](../spec/external/mtc-document-validation/upstream-amendment.md) addresses application validation beyond that minimum and identifies the additional evidence and retention responsibilities; [upstream Draft PR #20](https://github.com/ietf-plants-wg/deploy-use-cases/pull/20) proposes the narrower archival-plan wording.

The code-signing `SigningReceipt` proves certificate inclusion in a batch. CertConcord's `ExecutionReceipt` instead binds an operation, permit, exact input and output, and provider statement. The former does not prove that a later document-signing operation occurred or satisfy the latter's contract.

## Evidence and reference implementation

The [preservation contract](document-preservation.md) maps the independent requirements to the existing CMS evidence package and RFC 4998 adapter. Framework applies the [vendored component lifetime rules](../reference/vendor/mtc-document-validation/lifetimes.mjs) to the exact signed microseconds of each authenticated timestamp. TSA verification and historical status resolution remain framework adapter responsibilities.

The offline SDK requires caller-provisioned trust and complete original evidence. Missing dependencies or stale required status cannot yield VALID. Historical replay and current admissibility retain distinct state and knowledge times. Archived evidence does not lower live trust watermarks.

PAdES, CAdES and JAdES remain adaptations of the selected ETSI editions. CMS evidence verification and detached ERS are implemented for the declared path. The separate selected [CAdES](cades-preservation.md) and [PAdES](pades-preservation.md) adapters implement ATSv3 and PDF DSS/document-timestamp renewal under explicit classical P-256/direct-root profiles. Those selections do not establish MTC/PQC AdES conformance. JAdES augmentation, broader algorithm/path coverage and operational archive assurance remain gaps; detached ERS alone does not establish an AdES LT/LTA level.

## Evaluation

Run the archive example and document/archival security tests through the [reference implementation](../reference/README.md). They cover signer-certificate expiry, issuer unavailability in the synthetic path, TSA and hash renewal, stale status and retrospective compromise. Independent operator deployment and a general historical trust resolver require further evidence.
