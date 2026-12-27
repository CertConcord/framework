import {
  H,
  sha256,
  sha512,
  equal,
  random,
  now,
  b64u,
  requireThat,
  requireClassicalPrimitive,
} from './core.mjs';
import { decode } from './cose.mjs';
import { verifyCSR, issueRAR } from './enrollment.mjs';
import { snapshotIssuanceScope } from './enrollment-scope.mjs';
import { verifyCRL } from './revocation.mjs';
import { parseCertificate, validateKeyUsage } from './pki.mjs';
import { VerificationError } from './verification-result.mjs';
import { reportingFaults } from './no-revocation.mjs';

// External identity credentials use the issuer's own schema and status mechanism.
export function identityCRLValidator({
  issuerCertificate,
  fetchCRL,
  journal,
  minNumber = 0n,
  maxPublicationAge = 86400,
}) {
  const issuer = parseCertificate(issuerCertificate);
  // This adapter consumes an externally admitted issuer and complete direct CRLs.
  // Its v3 certificate must authorize CRL signing (RFC 10007, section 4).
  const usage = validateKeyUsage(
    issuer.extensions.get('2.5.29.15'),
    undefined,
    'IDENTITY_CRL_KEY_USAGE',
  );
  requireThat((usage[0] & 0x02) !== 0, 'IDENTITY_CRL_KEY_USAGE');
  requireThat(journal, 'IDENTITY_STATUS_JOURNAL_REQUIRED');
  const watermarkID = b64u(sha512(issuerCertificate));
  return async ({ certificate, at }) => {
    const leaf = parseCertificate(certificate),
      raw = await fetchCRL();
    requireThat(equal(leaf.issuer, issuer.subject), 'IDENTITY_CRL_ISSUER');
    return journal.transaction(() => {
      const row = journal.get('identity-crl-watermark', watermarkID),
        watermark = row?.value.number ?? BigInt(minNumber);
      const status = verifyCRL(raw, {
        issuer: issuer.subject,
        publicKey: issuer.publicKey,
        serial: leaf.serial,
        at,
        minNumber: watermark,
      });
      reportingFaults(undefined, (hold) => {
        // A revocation that the CRL shows decides, whatever the certificates say about revocation.
        if (status.status !== 'REVOKED') {
          hold(leaf.extensions, 'TARGET');
          hold(issuer.extensions, 'ISSUER');
        }
        // Only authenticated, already-published CRLs carry usable metadata. A typed failure
        // keeps its reason and its outcome (an unread CRL extension stays UNSUPPORTED) and
        // does not advance the watermark.
        if (!['GOOD', 'REVOKED', 'STALE'].includes(status.status))
          throw new VerificationError(
            status.reason ?? 'IDENTITY_CRL_STATUS',
            status.overall ?? 'INVALID',
            'status',
          );
        requireThat(at - status.thisUpdate <= maxPublicationAge, 'IDENTITY_CRL_FRESHNESS');
        requireThat(
          !row ||
            BigInt(status.number) !== BigInt(row.value.number) ||
            equal(sha512(raw), row.value.digest),
          'IDENTITY_CRL_FORK',
        );
        // RFC 9608 noRevAvail (2.5.29.56): the issuer provides no revocation information for
        // this certificate, so a CRL that omits it cannot show it unrevoked. A revocation
        // decides, and the INVALID checks above come first. The watermark does not advance.
        if (status.status === 'GOOD' && leaf.extensions.has('2.5.29.56'))
          throw new VerificationError('TARGET_NO_REVOCATION_AVAILABLE', 'INDETERMINATE', 'status');
      });
      journal.put(
        'identity-crl-watermark',
        watermarkID,
        { number: status.number, digest: sha512(raw) },
        row?.revision ?? -1,
      );
      return {
        ...status,
        validUntil: Math.min(
          status.nextUpdate,
          status.thisUpdate + maxPublicationAge,
          leaf.notAfter,
          issuer.notAfter,
        ),
        coverage: 'ISSUER_CERTIFICATE',
        credentialStatus: 'NOT_PROVIDED',
        evidenceHash: H('IdentityCRLEvidence', {
          certificateHash: sha512(certificate),
          crlHash: sha512(raw),
        }),
      };
    });
  };
}

// The issuer-signed facts that identify one verified mdoc issuance. msoDigest is SHA-256 over
// the exact issuerAuth payload (the tagged MobileSecurityObject bytes the issuer signed). The
// MSO carries salted value digests and the holder key, so it differs per issuance even when the
// disclosed values are equal. The issuerAuth signature is not hashed: an ECDSA signature can be
// rewritten without the issuer key, so its bytes do not name an issuance.
export function identityCredentialBinding({ mso, issuerAuthBytes, holderThumbprint }) {
  const payload = decode(issuerAuthBytes)?.[2],
    validity = mso?.get('validityInfo'),
    seconds = (name) => Date.parse(validity.get(name).value) / 1000;
  requireThat(
    Buffer.isBuffer(payload) && validity instanceof Map && typeof holderThumbprint === 'string',
    'IDENTITY_CREDENTIAL_BINDING',
  );
  const binding = {
    docType: mso.get('docType'),
    msoDigest: sha256(payload),
    signed: seconds('signed'),
    validFrom: seconds('validFrom'),
    validUntil: seconds('validUntil'),
    holderThumbprint,
  };
  requireThat(
    typeof binding.docType === 'string' &&
      [binding.signed, binding.validFrom, binding.validUntil].every(Number.isSafeInteger),
    'IDENTITY_CREDENTIAL_BINDING',
  );
  return Object.freeze({ ...binding, digest: H('IdentityCredentialBinding', binding) });
}

// validateIdentityStatus receives {claims, namespaces, at, certificate, credential}, where
// credential is identityCredentialBinding of the presented mdoc. Disclosed values need not
// distinguish two issuances, so a PER_CREDENTIAL callback decides on credential and returns
// credentialDigest equal to credential.digest and the validUntil of its result; the assessment
// records that digest. The framework does not see who signed the status, so the callback must
// bind the status signer to the issuer of the presented credential (certificate).
export function assessIdentityStatus(status, profile, mso, at = now(), credential) {
  requireThat(
    status?.status === 'GOOD' &&
      status.thisUpdate <= at &&
      status.nextUpdate > at &&
      status.evidenceHash?.length === 64,
    'IDENTITY_STATUS',
  );
  requireThat(
    ['ISSUER_AND_VALIDITY', 'PER_CREDENTIAL'].includes(profile.statusMode) &&
      Number.isSafeInteger(profile.maxCredentialLifetime) &&
      profile.maxCredentialLifetime > 0,
    'IDENTITY_STATUS_POLICY',
  );
  const validity = mso.get('validityInfo'),
    start = Date.parse(validity.get('validFrom').value) / 1000,
    end = Date.parse(validity.get('validUntil').value) / 1000;
  requireThat(
    start <= at && end > at && end - start <= profile.maxCredentialLifetime,
    'IDENTITY_CREDENTIAL_LIFETIME',
  );
  requireThat(
    ['ISSUER_CERTIFICATE', 'ISSUER_AND_CREDENTIAL'].includes(status.coverage),
    'IDENTITY_STATUS_COVERAGE',
  );
  if (profile.statusMode === 'PER_CREDENTIAL') {
    requireThat(
      status.coverage === 'ISSUER_AND_CREDENTIAL' && status.credentialStatus === 'GOOD',
      'IDENTITY_INDIVIDUAL_STATUS_REQUIRED',
    );
    requireThat(
      credential?.digest?.length === 64 &&
        Buffer.isBuffer(status.credentialDigest) &&
        equal(status.credentialDigest, credential.digest),
      'IDENTITY_STATUS_CREDENTIAL_BINDING',
    );
    // The individual result states its own validity; it does not inherit the issuer-status
    // nextUpdate.
    requireThat(
      Number.isSafeInteger(status.validUntil) && status.validUntil > at,
      'IDENTITY_STATUS_VALID_UNTIL',
    );
  } else {
    requireThat(
      ['NOT_PROVIDED', 'GOOD'].includes(status.credentialStatus),
      'IDENTITY_CREDENTIAL_REVOKED',
    );
    // An issuer-certificate result says nothing about the individual credential, so only
    // ISSUER_AND_CREDENTIAL coverage can carry an individual GOOD.
    requireThat(
      status.credentialStatus === 'NOT_PROVIDED' || status.coverage === 'ISSUER_AND_CREDENTIAL',
      'IDENTITY_STATUS_COVERAGE',
    );
  }
  return {
    mode: profile.statusMode,
    coverage: status.coverage,
    credentialStatus: status.credentialStatus,
    checkedAt: at,
    validUntil: Math.min(status.nextUpdate, status.validUntil ?? status.nextUpdate, end),
    evidenceHash: status.evidenceHash,
    ...(profile.statusMode === 'PER_CREDENTIAL' ? { credentialDigest: credential.digest } : {}),
  };
}

export function requireFreshIdentityAssessment(assessment, at = now()) {
  requireThat(
    assessment &&
      Number.isFinite(assessment.checkedAt) &&
      Number.isFinite(assessment.validUntil) &&
      assessment.checkedAt <= at &&
      assessment.validUntil > at,
    'IDENTITY_ASSESSMENT_EXPIRED',
  );
}

export class IdentityAdmission {
  constructor({
    journal,
    verifier,
    trustDomainID,
    policyHash,
    certificate,
    privateKey,
    decide,
    issuanceAudience,
    issuanceScope,
    keyBindings,
  }) {
    requireThat(
      typeof decide === 'function' &&
        verifier.journal === journal &&
        typeof issuanceAudience === 'string',
      'IDENTITY_POLICY_BOUNDARY',
    );
    Object.assign(this, {
      journal,
      verifier,
      trustDomainID,
      policyHash,
      certificate,
      privateKey,
      decide,
      issuanceAudience,
      issuanceScope: snapshotIssuanceScope(issuanceScope),
      keyBindings,
    });
    requireThat(this.issuanceScope.representation === 'MDOC' &&
      this.issuanceScope.issuerID === issuanceAudience &&
      equal(this.issuanceScope.trustDomainID, trustDomainID), 'ISSUANCE_SCOPE');
  }
  begin({
    csr,
    sessionID,
    issuerID,
    claims,
    origin,
    profileID = 'CERTCONCORD-PERSON-SIGN-v1',
    mode = 'dc_api.jwt',
    keyBindingID,
    classicalException,
  }) {
    const parsed = verifyCSR(csr);
    // DEVICE_KEY and PASSKEY_KEY document keys of the personal mdoc are removed (inventory P05);
    // a test fixture names the test exception to build historical v2 material.
    if (
      ['CERTCONCORD-PERSON-DEVICE-SIGN-v1', 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1'].includes(profileID)
    )
      requireClassicalPrimitive('identity.classicalDocumentKey', classicalException);
    requireThat(
      ['CERTCONCORD-PERSON-DEVICE-SIGN-v1', 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1'].includes(profileID)
        ? parsed.publicKey.asymmetricKeyType === 'ec' &&
            parsed.publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1'
        : profileID === 'CERTCONCORD-PERSON-SIGN-v1' &&
            ['ml-dsa-65', 'ml-dsa-87'].includes(parsed.publicKey.asymmetricKeyType),
      'IDENTITY_DOCUMENT_KEY_SUITE',
    );
    requireThat(
      profileID !== 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1' || (this.keyBindings && keyBindingID),
      'PASSKEY_ADMISSION_REQUIRED',
    );
    const request = {
        schemaVersion: 1,
        trustDomainID: this.trustDomainID,
        policyHash: this.policyHash,
        csrHash: sha512(csr),
        profileID,
        sessionIDHash: H('BrowserSession', sessionID),
        nonce: random(),
        ...(keyBindingID ? { keyBindingID } : {}),
      },
      requestBindingHash = H('IdentityEnrollment', request);
    const presentation = this.verifier.request({
      sessionID,
      identityIssuerID: issuerID,
      requestBindingHash,
      claims,
      origin,
      mode,
    });
    this.journal.put('identity-enrollment', presentation.id, {
      request,
      csr,
      sessionID,
      expiresAt: now() + 120,
    });
    return presentation;
  }
  authorize(presentationID, { sessionID }) {
    return this.journal.transaction(() => {
      const row = this.journal.get('identity-enrollment', presentationID),
        enrollment = row?.value;
      requireThat(
        enrollment &&
          enrollment.sessionID === sessionID &&
          enrollment.expiresAt > now() &&
          !enrollment.used,
        'IDENTITY_ENROLLMENT_STATE',
      );
      const evidence = this.verifier.consumeIdentity(presentationID, {
          sessionID,
          requestBindingHash: H('IdentityEnrollment', enrollment.request),
        }),
        csr = verifyCSR(enrollment.csr),
        decision = this.decide({ evidence, csr, profileID: enrollment.request.profileID });
      requireThat(
        decision?.approved === true &&
          decision.subjectID?.length === 32 &&
          typeof decision.assurance === 'string',
        'IDENTITY_POLICY_DENIED',
      );
      const identityEvidenceHash = H('VerifiedIdentityPresentation', {
          trustDomainID: this.trustDomainID,
          issuerID: evidence.issuerID,
          docType: evidence.docType,
          holderThumbprint: evidence.holderThumbprint,
          presentationHash: evidence.evidenceHash,
          statusEvidenceHash: evidence.statusEvidenceHash,
          requestBindingHash: evidence.requestBindingHash,
          ...(evidence.identityProfileHash
            ? { identityProfileHash: evidence.identityProfileHash }
            : {}),
          assurance: decision.assurance,
        }),
        keyAdmission =
          enrollment.request.profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1'
            ? this.keyBindings.forIssuance(enrollment.request.keyBindingID, {
                csr: enrollment.csr,
                subjectID: decision.subjectID,
                profileID: enrollment.request.profileID,
                policyHash: this.policyHash,
                identityEvidenceHash,
              })
            : null,
        request = {
          schemaVersion: 2,
          requestID: random(),
          trustDomainID: this.trustDomainID,
          audience: this.issuanceAudience,
          credentialFormat: 'mso_mdoc',
          issuanceScope: this.issuanceScope,
          identityAssurance: decision.assurance,
          subjectID: decision.subjectID,
          profileID: enrollment.request.profileID,
          policyHash: this.policyHash,
          identityEvidenceHash,
          spkiHash: sha512(csr.spki),
          csrHash: sha512(enrollment.csr),
          possessionMode: csr.possessionMode,
          issuedAt: now(),
          expiresAt: now() + 120,
          ...(keyAdmission
            ? { keyBindingID: keyAdmission.binding.bindingID, keyBindingHash: keyAdmission.hash }
            : {}),
        },
        rar = issueRAR(request, this);
      this.journal.put(
        'identity-enrollment',
        presentationID,
        { ...enrollment, used: true, rarHash: sha512(rar) },
        row.revision,
      );
      this.journal.put('identity-evidence', b64u(identityEvidenceHash), {
        issuerID: evidence.issuerID,
        docType: evidence.docType,
        evidenceHash: evidence.evidenceHash,
        statusEvidenceHash: evidence.statusEvidenceHash,
        ...(evidence.identityProfileHash
          ? { identityProfileHash: evidence.identityProfileHash }
          : {}),
        assurance: decision.assurance,
        verifiedAt: now(),
      });
      return { rar, subjectID: decision.subjectID, identityEvidenceHash };
    });
  }
}
