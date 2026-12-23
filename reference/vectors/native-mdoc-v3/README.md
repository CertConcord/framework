# Native signer mdoc v3 with WebAuthn activation

These synthetic draft-03 inputs exercise the personal document plan. They select the independent post-quantum document key and the v3 signer credential. WebAuthn authorizes the operation. It does not sign the document. The three operations have separate original signatures. All seven cases require a trusted document timestamp.

## Inputs

Pin the SHA-256 of [manifest.json](manifest.json) independently to `090d3dc2ccc6954f3e724bc4c79fac90522e47759f7c62639576a537ab468dcb`. The historical pin `845227c0cba3458ba913c6388f4791868a7d2705b92f358d44ea339915b02ca2` identifies the manifest before its expectations took the classical tier deadlines; the inputs did not change. Check the length and SHA-256 of every named file, then verify the decoded length and SHA-256. Each base64 file contains one standard padded encoding followed by one LF. The file name is the SHA-256 of the decoded bytes. UTF-8 files are separate relying-party inputs. No private key or network lookup is required. A valid inventory only identifies the materials.

Each document row names the original CBOR evidence package and the external policy file. A `$file` in policy resolves to the indicated bytes, a DER public key (spki) or a DER certificate (x509). Copy each value on use. The caller supplies the listed synthetic authority appointments and the unsigned status of the document time-stamping authority (TSA). The signed credential status list and the signed retained histories are separate. Neither authenticates the caller-supplied TSA status.

The document verifier consumes the package and the policy at `knowledgeTime`. For the separate cryptographic comparison only, `stateTime` fixes the proof upper bound of the corresponding complete operation. A missing or mismatched token does not establish that time. Never import this diagnostic time as proof for document admission.

## Document cases

| Case | Expected result | Distinguishing input |
| --- | --- | --- |
| original | INDETERMINATE / CLASSICAL_DEADLINE_NO_POE (historically VALID) | Complete package used by every retained case |
| old-retained-timestamp | INVALID / TSA_REQUEST_BINDING | Activation omitted while the token still covers it |
| original-without-time | INDETERMINATE / ECP_MISSING_OBJECT | Original operation without the required token |
| activation-full | INDETERMINATE / CLASSICAL_DEADLINE_NO_POE (historically VALID) | Second operation, complete |
| activation-missing | INDETERMINATE / ECP_MISSING_OBJECT | Second operation without activation, with a fresh token over exactly the remaining immutable leaves |
| time-full | INDETERMINATE / CLASSICAL_DEADLINE_NO_POE (historically VALID) | Third operation, complete |
| time-missing | INDETERMINATE / ECP_MISSING_OBJECT | Third operation without the token, preserving all other eleven leaves |

Under [COMMON draft 03](../../../spec/bindings/COMMON-draft-03.md), the personal WebAuthn plan requires ActivationEvidence. [DOCUMENT draft 03](../../../spec/bindings/DOCUMENT-draft-03.md) adds the time requirement. A bad available binding takes precedence over missing evidence. Compare the full expected object, including dimensions and activation metadata. Verifying only the detached signature cannot decide these cases.

The three operations are after the tier A classical signature deadline (2026-12-02T00:00:00Z). Their retained ES256 WebAuthn activation assertions have no post-quantum time evidence before it, so a complete operation is INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` ([deadlines](../../../spec/profiles.md#live-uses)). Each changed row keeps its earlier verdict as `historicalExpected`.

## Retained cases in the source verifier

The original document stays fixed. Each row selects the current package, ERS record, signed history and document TSA status input. H is the historical knowledge time and K is the later knowledge time. Rows marked H deliberately reuse the stale record at K. The K record is synthetic GOOD and unsigned. The refreshed package replaces only CredentialStatusList. Report preservation, historical authorization and current admissibility separately.

Historical authorization relies on the same retained assertion and is INDETERMINATE `CLASSICAL_DEADLINE_NO_POE` in every row. The verdicts below are the historical ones, kept as `historicalExpected`; preservation and the current status, incident and renewal outcomes are unchanged, and no row became INVALID. The full combination passed. Old credential status, old TSA status with the incident-free history, and incomplete history give three indeterminate results. A known incident gives an invalid result with either current or old TSA status: the history's own publication proof establishes the revocation, independent of the stale document TSA status. With initial protection alone, an absent hash renewal and renewal at the cutoff, that makes five invalid results. The remaining positive case protects the original one second before the cutoff. Deadline equality is too late.

## Offline replay

From the repository root with the locked dependencies installed, run the following commands.

```sh
node reference/native-mdoc-v3-vectors.mjs
node --test reference/native-mdoc-v3-vectors.test.mjs
```

The first command checks the inventory and prints all seven document and ten retained results. The tests also compare the paired packages leaf by leaf and check that changed or missing input stops the replay.

To exercise the seven document cases with the installed SDK, run `npm run sdk:build` and then `npm run sdk:test`. The consumer test installs the local tarball offline and passes the same bytes and trust inputs to its public verifier. Only the source verifier runs the ten retained cases through `verifyPreservedDocument`.

These results depend on test policies and synthetic inputs. They establish no external identity, status, custody, clock or deployment trust. This corpus is distinct from the historical v2 fixtures and from documents using an MTC signer certificate.
