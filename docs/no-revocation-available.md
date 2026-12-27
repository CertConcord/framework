# Certificates without revocation information

The issuer of a certificate with the noRevAvail extension (2.5.29.56) of [RFC 9608](https://www.rfc-editor.org/rfc/rfc9608.html) publishes no revocation information for it. A good status answer therefore proves nothing about such a certificate. The CAdES, PAdES, timestamp and external-identity checks then give `INDETERMINATE` with `TARGET_NO_REVOCATION_AVAILABLE` or `TSA_NO_REVOCATION_AVAILABLE`, as [CAdES preservation](cades-preservation.md#authority-status-and-time) describes.

## Contradictory certificates

[RFC 9608 section 3](https://www.rfc-editor.org/rfc/rfc9608.html#section-3) does not allow noRevAvail in a CA certificate, or beside CRL distribution points, Freshest CRL or an OCSP location in the authority information access extension. A certificate with such a combination is invalid. The entries below refuse it with `INVALID` and a reason that ends in `_NO_REVOCATION_CONFLICT`.

| Entry                                                                                                    | Certificates that are checked            | Start of the reason                 |
| -------------------------------------------------------------------------------------------------------- | ---------------------------------------- | ----------------------------------- |
| `validateCertificate`                                                                                    | The certificate                          | `TARGET`, or `TSA` with the profile |
| `verifyMTC`, `requireMTCTBS`                                                                             | The certificate                          | `MTC`                               |
| `createMTCTBS`, `issueMTC`, `landmarkRelativeCertificate`                                                | The certificate to be made               | `MTC`                               |
| `verifyX5C`                                                                                              | The path and the selected root           | `X5C`                               |
| `verifiedChain`                                                                                          | The path and the root                    | `KEY_ATTESTATION`                   |
| `attestationPathReason`, used by `verifyRegistration`                                                    | The path below the trust anchor          | `KEY_ATTESTATION`                   |
| `validateMdocCertificate`, `verifyIssuerSigned`                                                          | The document signer certificate          | `MDOC`                              |
| Timestamp tokens, evidence records, `verifyClassicalCMS` with a signature timestamp and archive renewals | The TSA certificate                      | `TSA`                               |
| `TimestampResponseVerifier`                                                                              | The TSA and the root                     | `TSA` and `CADES_ROOT`              |
| CAdES and PAdES                                                                                          | The signer, the TSA and the root         | `TARGET`, `TSA` and `CADES_ROOT`    |
| `identityCRLValidator`                                                                                   | The certificate and its issuer           | `TARGET` and `ISSUER`               |
| Organization delegation and history                                                                      | The seal certificate and its issuer      | `TARGET` and `ISSUER`               |
| Public source of an organization history                                                                 | The TSA of the publication timestamps    | `TSA`                               |
| `verifyPersonalMdoc`, `admitDocumentRecipient`, preserved documents and archive timestamps               | The certificates of the entries they use | That of the entry                   |
| Document packages                                                                                        | The certificates of the entries they use | That of the entry                   |

An entry checks a root when it also reads the other extensions of that root. `validateCertificate`, `validateMdocCertificate` and `verifyIssuerSigned` have only the public key of the issuer, and `verifyRegistration` does not read the extensions of a trust anchor, so a contradiction there is not noticed. `evaluateMdocSigningDocument` does not use this check. The mdoc component has its own one for the certificates below the trust anchor and gives `MDOC_PQC_TRUST_PATH`, before it asks for the status. An accepted signer certificate that `verifyClassicalCMS` receives, and pinned control certificates, are the choice of the relying party and are not checked either.

A noRevAvail value other than NULL is `INVALID` with the code that the entry has for a malformed extension, for example `CERTIFICATE_EXTENSION`. The same applies to basic constraints or authority information access that cannot be read beside noRevAvail. This code has the order of the other malformed extensions, not the one of the next section: a package that lacks an object, an organization delegation and an organization history can report it before a proven revocation. A location of the CA certificate alone, `id-ad-caIssuers`, is allowed. An entry that refuses every critical extension it does not process still refuses a critical noRevAvail with that reason.

## Order of the results

The contradiction is reported after every other check. A result that was `INVALID` without it keeps its reason, and `UNSUPPORTED`, `INDETERMINATE` and `VALID` become `INVALID` with the contradiction. This has the following effects:

- A proven revocation comes first. A document package reports `ECP_STATUS_REVOKED` or `STATUS_LIST_REVOKED`, also when only the later of two times shows it, and has the contradiction in the dimension `issuerTrust`. CAdES and PAdES report `CADES_CERTIFICATE_REVOKED`, also when the root that signed the CRL is contradictory. `verifyMTC` reports `MTC_REVOKED`. The MTC component, in contrast, refuses a contradictory issuer before it reads the records of that issuer. Both refuse the certificate.
- Organization delegation and history have a check of their own, after the certificate status: `credential-no-revocation` and `original-credential-no-revocation`. The checks of the signature and the status keep their results.
- A public source does not accept an authority history when the TSA certificate of its publication timestamps is contradictory. The same evidence is then verified once more as if that certificate were acceptable, and only the `INVALID` results of this run are added, so that a revocation is still reported. Nothing of the refused history is stored. A stored history that an earlier version accepted is refused when it is used, and a revocation stored with it keeps its effect.
- A package that lacks an object is `INVALID` when a certificate in it is contradictory.

The reason of a certificate check does not say whether the credential was revoked. `verifyX5C`, `validateCertificate` and the mdoc entries that check one certificate read no status, and a certificate that is refused for another reason, for example because it has expired, can hide the status of a package. The organization history cannot place a revocation in time while the first archive timestamp is refused.

The [vectors](../reference/vectors/no-revocation-conflict.json) contain certificates with every combination and malformed value, and [their tests](../reference/no-revocation-conflict.test.mjs) also cover the order of the results. Three more tests run [every entry](../reference/no-revocation-entries.test.mjs), the [organization history](../reference/no-revocation-history.test.mjs) and [every package](../reference/no-revocation-packages.test.mjs) with a contradiction in each certificate and with each status answer.
