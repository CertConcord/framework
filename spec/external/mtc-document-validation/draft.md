# MTC Document Validation — draft 01

Status: independent application draft. Normative keywords describe this proposed profile, not additional requirements of the IETF MTC specification. This text is the normative core. The reference implementation's choices, inputs, result codes and test corpora are described in the [implementation profile](profile.md), which cites the RFCs, ETSI standards and MTC drafts it implements and is not itself normative.

The normative text holds the MTC-specific requirements below, and the implementation profile records everything else.

## 1. Scope and applicability

A signed document may need to be verified after its signing certificate expires, its issuer retires and its issuance log stops serving. This draft states what a verifier needs from a Merkle Tree Certificate (MTC) to decide such a signature years later. It does not change MTC certificate bytes, define an archive-signature object or replace an AdES container standard.

MTC adds value to document signing only where an independent party can detect issuance that the certification authority (CA) did not authorize or later edited out of its own records. This draft therefore applies to multi-party document ecosystems, such as cross-border electronic signatures, contracts between independent organizations and public registers, under two deployment preconditions:

- At least one cosigner MUST be operated independently of the CA, as a mirror or witness of its issuance log ([MTC] §5.3, §10.2). The cosigner that Geomys operates for TrustAsia's issuance logs, described in TrustAsia's IAB PQWS position paper [PQWS-TRUSTASIA], shows that such operators exist; that deployment is a TLS test deployment, and no document-signing deployment is claimed here.
- Closed systems within a single jurisdiction, where the CA's audit record is the only party a relying party consults, are out of scope. They gain nothing from MTC that an ordinary certificate and audit log do not already provide.

The selected MTC baseline is [draft-ietf-plants-merkle-tree-certs-09](https://www.ietf.org/archive/id/draft-ietf-plants-merkle-tree-certs-09.txt) ([MTC]) with [draft-ietf-tls-trust-anchor-ids-08](https://www.ietf.org/archive/id/draft-ietf-tls-trust-anchor-ids-08.txt). A deployment MUST select an exact MTC revision in its admitted policy (`mtcRevision` `07`, `08` or `09`), the verifier MUST capture that value once before applying representation-specific checks, and every MTC result MUST report it. Any other value is unsupported. Evidence admitted under one revision keeps that admission; an implementation that no longer supports a revision MUST NOT claim to have validated it under a successor. MTC verification steps are those of [MTC]; this draft does not restate them.

## 2. Separate conclusions

A verifier receives the original document and signature bytes, the validation state time, the knowledge time and externally admitted trust and algorithm policies. Trust MUST NOT be bootstrapped from certificates, checkpoints or policy objects that only the document supplies.

The issuance proof, the status of the signing certificate, the preservation of the evidence and present admissibility are separate conclusions, each reported with the times it used. A historically valid result does not establish current acceptance. The state time comes from the selected application's evidence and time policy, never from a claimed signing time. In long-term validation the verifier MUST check the validity period of the signing certificate at the state time, an attested signing or existence time, and not at its current clock. The verifier reports the knowledge cutoff it actually evaluated and does not substitute its own clock.

Results are REJECTED when the evidence contradicts the claim, INDETERMINATE when a required dependency is missing or cannot be decided, and UNSUPPORTED when the evidence is understood but outside what the verifier implements. Identity qualification, possession of the signing key and authorization for a particular document are separate checks outside this draft.

## 3. Deployment model for document signing

This section answers, for document signing, the four questions that [PQWS-TRUSTASIA] asks of each MTC use case.

Identity model. The subject of the signing certificate identifies the signer as the selected application requires. The relying party admits the MTC CA through its CA representation and cosigner policy ([MTC] §5.5, §7.1, §7.3), configured outside the document. The CA's own key and any classical intermediate do not stand in for that admission.

Log and mirror topology. The CA operates an issuance log ([MTC] §5.2). At least one mirroring cosigner is operated independently of the CA (section 1). A relying party's cosigner policy names the cosigners whose signatures it requires; monitors check the checkpoints of all of them ([MTC] §10.2). A deployment SHOULD use monitors that require from each of these cosigners a checkpoint cosignature with a recent timestamp, because an older checkpoint can hide a later view of the log.

Lifecycle. A signing certificate is issued in standalone form (section 5). A landmark-relative certificate is used only with the retention of section 6. The signature binds one representation (section 4). The verifier proves issuance before it reads status (section 9). When the issuance log retires, the retained evidence still supports verification (section 8). When the CA or a cosigner rotates its key, the key in force at issuance stays admitted for evidence made under it (section 7).

Verifier profile. Offline, besides the document and signature, the verifier needs:

- the standalone signing certificate DER exactly as signed, with its proof, inclusion path and cosignatures;
- the CA ID and CA public key in force at issuance;
- the cosigner policy in force at issuance, including keys since rotated (section 7);
- an attested state time within the certificate's validity period, with its renewals;
- the status, revocation ranges and authority and monitoring evidence for that time.

It does not need the issuance log or a mirror to be online, a landmark cache or the current keys. From these inputs it can report the conclusions of section 2; it cannot report that the signing key was never misused.

## 4. Representation commitment

The signing-certificate attribute of the signature, ESSCertIDv2 ([RFC5035]), binds the hash of the complete DER encoding of the signing certificate. A standalone certificate and a landmark-relative certificate for the same TBSCertificate have different DER encodings ([MTC] §6.3, §6.4), so a signature commits to exactly one of them.

A verifier MUST accept only the representation the signature binds. It MUST NOT substitute the other representation, and it MUST NOT treat a conversion between them as the bound certificate. Once a signature commits to a representation, its original bytes MUST remain unchanged; replacing identifiers in a retained certificate is neither preservation nor migration. Evidence that supplements the bound certificate may be stored only under a declared supplementary binding, which this draft does not define.

The same rule applies to every container in the profile: CAdES, PAdES and JAdES each carry the bound certificate or its digest, and the verifier checks that binding before using the certificate.

## 5. Standalone by default

A signed document is a static object, verified long after signing and possibly offline. Following the guidance for signed artifacts in [draft-ietf-plants-mtc-deploy-use-cases-01](https://www.ietf.org/archive/id/draft-ietf-plants-mtc-deploy-use-cases-01.txt) §3.5, the signer SHOULD use a standalone certificate, which carries its cosignatures inline and needs no landmark at verification time. The size advantage of landmark-relative certificates in TLS does not apply to documents.

A signer MAY use a landmark-relative certificate only when it also retains everything section 6 requires.

## 6. Landmark-relative retention dependency

A landmark-relative certificate is verifiable only together with an authenticated landmark: the landmark publication and its covering checkpoint, together with the subtree and consistency proofs that connect them ([MTC] §4.4, §6.4, §7.4). The checkpoint authenticates the subtree, not the publication. The landmark number, tree size and expiration rest on the relying party's own admission of the publication bytes. A wrong number or a late expiration in an admitted publication may go undetected, but it cannot make the relying party accept an entry that is not in the cosigned log. The signer or archive MUST retain that material with the document, in one of these forms:

- the original landmark publication with its cosigned checkpoints;
- a retained landmark distribution point response ([draft-ietf-plants-mtc-ldp-00](https://www.ietf.org/archive/id/draft-ietf-plants-mtc-ldp-00.txt)) with its chained subtree proofs;
- a retained, complete C2SP `mtc-tlog` checkpoint note for the same landmark.

A live cache or issuer URL is not retention. Archived validation MUST NOT lower a live verifier's monotonic trust watermark. If any required element is missing, the issuance proof of a landmark-relative certificate is INDETERMINATE.

## 7. CA and cosigner historical keys

A cosignature is checked with the key the cosigner used when it signed. The CA is represented by its CA ID and public key ([MTC] §5.5), and the relying party chooses the cosigners it trusts in its own policy ([MTC] §7.3). A cosigner that changes its key does so under a new cosigner ID ([MTC] §5.3.3), so the policy lists the old and the new member. After a rotation, the relying party MUST retain the CA ID and CA public key in force at issuance, and the cosigner policy in force at issuance: member IDs, each member's public keys, operator IDs, threshold, membership epoch and profile ID. It MUST admit these, including keys since retired or rotated, through its own policy, outside the archive and outside the document. A key found only in archived evidence MUST NOT be admitted from that evidence.

The policy states which cosigners and quorum it requires, and each admitted key's validity for the evidence it covers. That validity is the set of state times at which the relying party admits the key, not the time the cosigner signed. After a rotation the old key's validity covers every state time at which its cosignatures are to count; ending it at the rotation makes earlier certificates INDETERMINATE once the state time is past it. A claim of post-quantum protection requires a policy that admits only post-quantum cosigner algorithms, such as ML-DSA-87, on that claim path.

A policy that relies on independent cosigners SHOULD state how many operators must have cosigned, k, and how many of the admitted operators it assumes can fail, f. An operator counts once, however many cosigners it runs. The CA does not count, and neither does a cosigner run by the CA's operator. k MUST be greater than f, so that at least one counted cosignature comes from an operator that has not failed. With k = 1 and f = 0 the relying party relies completely on whichever operator cosigned. This bound supports detection by monitors. It does not prevent two accepted views of the log, which for n admitted operators also needs 2k > n + f.

An operator whose cosigner key is known to be compromised counts as failed, even if the key was sound at issuance and even if the operator did not cosign, unless evidence that does not depend on that key shows that a verified cosignature of that operator existed before the compromise. The evidence MUST cover the cosignature itself: a landmark-relative certificate does not contain one, so there it covers the checkpoint or the note. A time equal to the compromise is not before it. An operator compromised at time C also does not count as failed when at least k operators each have a verified cosignature with such evidence strictly before C, because the quorum then existed before that operator failed. When more than f admitted operators count as failed, the issuance proof is INDETERMINATE.

## 8. Proof availability after log retirement

A standalone certificate carries its issuance proof and cosignatures, so verifying a retained document does not require the issuance log to be online. The short certificate lifetimes and log retention periods of the Web PKI are operating parameters of that deployment and do not bound document validation.

When an issuer or log retires, a verifier MAY rely on independently authenticated retained evidence: a signed inventory of the published heads and the document's required evidence, and retrieval from an independently admitted archive, as an input to the archival planning of [draft-ietf-plants-mtc-deploy-use-cases-01](https://www.ietf.org/archive/id/draft-ietf-plants-mtc-deploy-use-cases-01.txt) §3.5.5. An inventory or receipt supplied only by a successor or a former endpoint does not establish current availability. Retirement does not cancel an authorization that applied at the selected state time, and an unavailable successor record is not proof that nothing changed.

Retention MUST NOT end solely because the signing certificate expired.

## 9. Status only after the issuance proof

The verifier MUST establish the issuance proof of the bound certificate before it interprets any status record about that certificate. A status record about a certificate whose issuance is not proven decides nothing.

For an MTC signing certificate, a delegated OCSP responder or an indirect CRL issuer is admitted only when its own certificate is proven by the CA's cosigners, and a cosigner key that directly signs a status record or delegate is evidence against the CA under [MTC] §5.4. All other status processing follows RFC 5280 and RFC 6960 as configured in the profile.

## 10. Missing dependencies are indeterminate

When a required dependency is unavailable, such as a retained landmark, an admitted cosigner key, a status record, a time proof or an archive retrieval, the affected conclusion is INDETERMINATE. It is not REJECTED, and it is never treated as satisfied. Trying a weaker policy is not recovery, and unsupported revisions fail explicitly.

A policy member is unavailable when the policy lists it but states no key whose validity covers the state time (section 7). When the policy states a key whose validity covers that time, a cosignature that does not verify under it fails, whichever key the signature claims, with one exception given below. A standalone certificate does not count a failed cosignature. A checkpoint, signed note, LDP response or active subtree set that carries one is REJECTED as a whole, also when the policy does not require that member. Where the signature format carries a key identifier, as a C2SP signed note does, a cosignature under a listed member's name, of the signature type the policy admits for that member, whose identifier matches no key the policy states for that member is not checked under another key, and that member is unavailable for that cosignature. Cosignatures under IDs the policy does not list do not count. If the verified cosignatures do not reach the threshold, the verifier counts every cosignature the certificate carries from an unavailable member as valid, with each operator still counted once (section 7): the issuance proof is INDETERMINATE when that count reaches the threshold, and otherwise it is a quorum failure, which is REJECTED.

## 11. Security considerations

The main reasons to use MTC for document signing are two detection properties: an independent cosigner lets a party other than the CA detect issuance in a signer's name that the CA did not authorize, and detect later editing of the CA's records. Independent, timed cosignatures also fix the certificate's existence at a time independently of the CA key, but this adds time evidence only for a signature that has no independent RFC 3161 signature timestamp: without such a timestamp, a later CA key compromise or weakened CA algorithm cannot produce indistinguishable backdated certificates. These properties depend on the cosigner being independent in fact. They do not detect misuse of a legitimately issued signing key.

When the state time is carried by an RFC 4998 evidence record, a hash-tree renewal chain must use a hash algorithm no weaker than the chain before it. This is a rule of the profile, not an RFC 4998 requirement: a weaker renewal would let the record's protection rest on the algorithm whose weakening the renewal answers.

Adversarial cases include missing proof material, archive-supplied trust, substituted representations, inconsistent log scope, stale status and retrospective compromise; the profile lists the corpora that exercise them.

## 12. References

- [MTC] draft-ietf-plants-merkle-tree-certs-09.
- [RFC5035] Enhanced Security Services (ESS) Update: Adding CertID Algorithm Agility.
- [PQWS-TRUSTASIA] TrustAsia Technologies, "From End-to-End Test Deployment to Ecosystem Coordination: Lessons from Deploying Merkle Tree Certificates", IAB PQWS position paper, <https://www.ietf.org/slides/slides-pqws-s26-00.pdf>.
- RFC 3161, RFC 4998, RFC 5280, RFC 6960; ETSI EN 319 102-1, EN 319 122-1, EN 319 142-1 and TS 119 182-1, as pinned in [sources.json](sources.json) and applied in the [implementation profile](profile.md).
