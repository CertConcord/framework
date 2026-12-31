import { types as utilTypes } from 'node:util';
import { documentKeyRelation, hasPublicPoint } from './vendor/mdoc-signing/key-relation.mjs';
import { prepareDocumentSignature, verifyDocumentSignature } from './vendor/mdoc-signing/base.mjs';
import {
  D,
  spki,
  H,
  b64u,
  unb64u,
  random,
  now,
  equal,
  requireThat,
  sha512,
  keyID,
  publicFromDER,
  sign,
  dcbor,
  decodeCBOR,
  fields,
  classicalExceptionOf,
  requireClassicalPrimitive,
} from './core.mjs';
import { encode, decode, get, coseJWK, sign1SignatureValue } from './cose.mjs';
import { importPublicJWK, decodeJWS, thumbprint } from './jose.mjs';
import { intervalBound } from './timestamp.mjs';
import { decodeJSON } from './json.mjs';
import { derToP1363, p1363ToDER } from './ecdsa.mjs';
import { validateAdmissionAssessment } from './key-attestation.mjs';
import { issueMdoc, verifyIssuerSigned, verifyMdocStatusList, MDOC_CONFIG } from './mdoc.mjs';
import { CredentialIssuer, grantKey, verifyX5C, verifyStatusList } from './openid.mjs';
import { verifyCSR } from './enrollment.mjs';
import {
  snapshotIssuanceScope,
  issuanceRequestID,
  requireIssuanceAuthority,
} from './enrollment-scope.mjs';
import { requireAuthority, AuthorityError, statusAuthorityQueries } from './authority-history.mjs';
import {
  operationAuthorityQueries,
  requireAuthorities,
  collectAuthorityFailure,
  collectComponentFailure,
  rankedFailure,
  requireOperationControlPins,
} from './control-authority.mjs';
import { signCMS, parseCertificate } from './pki.mjs';
import { reportingFaults } from './no-revocation.mjs';
import { readControl, validateActivation } from './state.mjs';
import { evidenceLeaf, createEvidencePackage, verifyEvidencePackage } from './evidence-plan.mjs';
import {
  credentialLogAuthorityQuorums,
  credentialLogClassicalFailure,
  evaluateCredentialLog,
  requireCountableThreshold,
  verifyCredentialLog,
} from './credential-log.mjs';
import {
  classicalDeadlineFailure,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  documentTimestampProof,
} from './classical-deadline.mjs';import { collectPostQuantumSubsetFailure } from './post-quantum-subset.mjs';
import { PASSKEY_SIGN_PROFILE } from './raw-signing.mjs';
import { verifyPasskeyOperation } from './passkey-credentials.mjs';
import { executionRequirement, verifyExecutionEvidence } from './execution-binding.mjs';
import {
  evaluationPhase,
  evaluationMissing,
  evaluated,
  evaluatedCheck,
  VerificationError,
  verificationOutcome,
} from './verification-result.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';

export const SIGNER_DOCTYPE = 'org.certconcord.signer.1';
export const SIGNER_NAMESPACE = SIGNER_DOCTYPE;
export const DEVICE_SIGN_PROFILE = 'CERTCONCORD-PERSON-DEVICE-SIGN-v1';

// The selected native signer mdoc suite is the mdoc-signing suite
// MDOC-SIGNING-PERSON-PQ-v3: ML-DSA-65 issuerAuth and status token, an ML-DSA-65
// software holder key and an INDEPENDENT_PQ document key. ES256 issuerAuth, P-256
// holder keys and the DEVICE_KEY/PASSKEY_KEY modes are the historical v2 profiles.
export const MDOC_SUITE_V3 = 'MDOC-SIGNING-PERSON-PQ-v3';
export const MDOC_LEGACY_SUITES = Object.freeze({
  INDEPENDENT_PQ: 'MDOC-SIGNING-PERSON-PQ-v2',
  DEVICE_KEY: 'MDOC-SIGNING-PERSON-DEVICE-v2',
  PASSKEY_KEY: 'MDOC-SIGNING-PERSON-ASSOCIATED-v2',
});
const pqKey = (key) => key?.asymmetricKeyType === 'ml-dsa-65';
const p256Key = (key) =>
  key?.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';

/** Historical v2 suites require the exact Boolean selection before any other evaluation. */
export function requireMdocSuiteSelection(issuerPublicKey, allowLegacyClassical) {
  if (pqKey(issuerPublicKey)) return false;
  if (allowLegacyClassical !== true)
    throw new VerificationError('MDOC_PROFILE_UNSUPPORTED', 'UNSUPPORTED');
  return true;
}

/** Classify a native signer mdoc; a legacy label never satisfies the selected suite. */
export function personalMdocSuite({
  issuerPublicKey,
  holderPublicKey,
  documentKeyMode: mode,
  allowLegacyClassical,
}) {
  const legacy = requireMdocSuiteSelection(issuerPublicKey, allowLegacyClassical);
  if (!legacy) {
    requireThat(pqKey(holderPublicKey), 'MDOC_PQC_AUTHENTICATION_REQUIRED');
    requireThat(mode === 'INDEPENDENT_PQ', 'MDOC_PQC_DOCUMENT_KEY_REQUIRED');
  } else
    requireThat(
      p256Key(issuerPublicKey) && p256Key(holderPublicKey) && Object.hasOwn(MDOC_LEGACY_SUITES, mode),
      'MDOC_LEGACY_AUTHENTICATION_REQUIRED',
    );
  return Object.freeze({
    mdocProfile: legacy ? MDOC_LEGACY_SUITES[mode] : MDOC_SUITE_V3,
    mdocProfileClass: legacy ? 'LEGACY_CLASSICAL' : 'SELECTED_V3',
    legacyClassical: legacy,
    satisfiesSelectedPolicy: !legacy,
    credentialAlgorithmAssurance: legacy ? 'CLASSICAL' : 'POST_QUANTUM',
    // No hardware custody is claimed for the v3 holder key.
    holderKeyCustody: legacy ? 'NOT_ASSESSED' : 'SOFTWARE',
  });
}

/** Certificate profile implied by the pinned issuer key unless configured explicitly. */
export function personalMdocCertificateProfile(issuerPublicKey, certificateProfile) {
  return certificateProfile ?? (pqKey(issuerPublicKey) ? MDOC_SIGNING_PQ_CERTIFICATE_PROFILE : 'ISO_MDOC');
}
export function documentKeyMode(profileID, publicKey, holderPublicKey) {
  const mode =
    profileID === PASSKEY_SIGN_PROFILE
      ? 'PASSKEY_KEY'
      : profileID === DEVICE_SIGN_PROFILE
        ? 'DEVICE_KEY'
        : 'INDEPENDENT_PQ';
  requireThat(
    mode !== 'INDEPENDENT_PQ' || profileID === 'CERTCONCORD-PERSON-SIGN-v1',
    'DOCUMENT_INDEPENDENT_PQ_KEY',
  );
  return documentKeyRelation(mode, spki(publicKey), spki(holderPublicKey));
}

const plain = (v) =>
  v instanceof Map
    ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)]))
    : Array.isArray(v)
      ? v.map(plain)
      : v;
const authBytes = (credential) => encode(get(decode(credential), 'issuerAuth'));

function canonicalStatusURI(value) {
  if (typeof value !== 'string') return false;
  try {
    const uri = new URL(value);
    return (
      uri.protocol === 'https:' &&
      !uri.username &&
      !uri.password &&
      !value.includes('#') &&
      uri.href === value
    );
  } catch {
    return false;
  }
}

const PRE_AUTHORIZED = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
// The bearer value of a credential offer: its pre-authorized code or issuer_state.
function offerCode(offer) {
  return (
    offer.grants[PRE_AUTHORIZED]?.['pre-authorized_code'] ??
    offer.grants.authorization_code?.issuer_state
  );
}
// A copy of the offer carrying `code` as its bearer value, or none when `code` is undefined.
function withOfferCode(offer, code) {
  const field = offer.grants[PRE_AUTHORIZED] ? 'pre-authorized_code' : 'issuer_state',
    type = offer.grants[PRE_AUTHORIZED] ? PRE_AUTHORIZED : 'authorization_code',
    grant = Object.fromEntries(
      Object.entries({ [field]: code, ...offer.grants[type] })
        .map(([key, value]) => [key, key === field ? code : value])
        .filter(([, value]) => value !== undefined),
    );
  return { ...offer, grants: { ...offer.grants, [type]: grant } };
}

export class PersonalMdocCA extends CredentialIssuer {
  constructor({
    bindings,
    raCertificate,
    sealCertificate,
    sealKey,
    credentialLog,
    credentialLogTrust,
    allowedProfiles = ['CERTCONCORD-PERSON-SIGN-v1'],
    validity = 86400,
    docType = SIGNER_DOCTYPE,
    certificateProfile,
    additionalNamespaces = () => ({}),
    keyBindings,
    issuanceScope,
    authorityResolver,
    allowLegacyClassical = false,
    ...options
  }) {
    // A P-256 issuer issues only the historical v2 profiles and needs the explicit
    // Boolean selection. The selected v3 issuer key is ML-DSA-65.
    const issuerPublicKey = parseCertificate(options.certificate).publicKey,
      legacy = requireMdocSuiteSelection(issuerPublicKey, allowLegacyClassical);
    // Historical v2 issuance (ES256 issuerAuth and status token) is not available on main. Only
    // a test fixture key reaches it, to exercise the retained v2 verification.
    if (legacy)
      requireClassicalPrimitive(
        'signer-mdoc.legacyIssuance',
        classicalExceptionOf(options.privateKey),
      );
    const { issuer, statusURI, statusURIFor } = options;
    let firstStatusURI = statusURI;
    if (firstStatusURI === undefined)
      firstStatusURI = statusURIFor === undefined ? issuer + '/status/1' : statusURIFor?.(1);
    requireThat(canonicalStatusURI(firstStatusURI), 'MDOC_STATUS_REFERENCE');
    super({
      ...options,
      statusURI: firstStatusURI,
      ...(statusURI === undefined && statusURIFor !== undefined
        ? { statusURIFor: (n) => (n === 1 ? firstStatusURI : statusURIFor(n)) }
        : {}),
      mdocDocType: docType,
      mdocNamespace: SIGNER_NAMESPACE,
      mdocProofAlgorithms: [legacy ? 'ES256' : 'ML-DSA-65'],
      ...(legacy ? { classicalException: classicalExceptionOf(options.privateKey) } : {}),
      authorizeCredential: ({ offer, holderJWK }) => {
        bindings.authorizeCredential({ offer, holderJWK });
        requireThat(offer.expiresAt > now(), 'PERSONAL_MDOC_GRANT_EXPIRED');
        return true;
      },
      authorizeRefresh: ({ offer }) => !!bindings.active(offer.claims.device_binding_id),
      mintCredential: (request) => this.mint(request),
    });
    const { uriFor } = this.status;
    if (uriFor)
      this.status.uriFor = (n) => {
        const uri = uriFor(n);
        requireThat(uri === undefined || canonicalStatusURI(uri), 'MDOC_STATUS_REFERENCE');
        return uri;
      };
    requireThat(
      credentialLog?.journal !== options.journal && credentialLog && credentialLogTrust,
      'CREDENTIAL_LOG_BOUNDARY',
    );
    requireCountableThreshold(credentialLogTrust);
    requireThat(
      parseCertificate(sealCertificate).publicKey.asymmetricKeyType === 'ml-dsa-87' &&
        typeof additionalNamespaces === 'function',
      'PERSONAL_MDOC_SEAL_AUTHORITY',
    );
    certificateProfile = personalMdocCertificateProfile(issuerPublicKey, certificateProfile);
    requireThat(
      legacy
        ? p256Key(issuerPublicKey) && certificateProfile !== MDOC_SIGNING_PQ_CERTIFICATE_PROFILE
        : pqKey(issuerPublicKey) &&
            certificateProfile === MDOC_SIGNING_PQ_CERTIFICATE_PROFILE &&
            allowedProfiles.every((profile) => profile === 'CERTCONCORD-PERSON-SIGN-v1'),
      'PERSONAL_MDOC_SUITE',
    );
    Object.assign(this, {
      bindings,
      raCertificate,
      sealCertificate,
      sealKey,
      credentialLog,
      credentialLogTrust,
      allowedProfiles,
      validity,
      certificateProfile,
      allowLegacyClassical: legacy,
      additionalNamespaces,
      keyBindings,
      issuanceScope: snapshotIssuanceScope(issuanceScope),
      authorityResolver,
    });
    requireThat(
      this.issuanceScope.representation === 'MDOC' && this.issuanceScope.issuerID === this.issuer,
      'ISSUANCE_SCOPE',
    );
  }
  metadata() {
    const m = super.metadata();
    m.credential_configurations_supported = {
      [MDOC_CONFIG]: m.credential_configurations_supported[MDOC_CONFIG],
    };
    delete m.batch_credential_issuance;
    return m;
  }
  offer({ csr, rar, bindingID, preAuthorized = false, txCode }) {
    ({ csr, rar, bindingID } = decodeCBOR(dcbor({ csr, rar, bindingID })));
    const r = readControl(rar, 'RegistrationAuthorization', this.raCertificate),
      q = verifyCSR(csr),
      b = this.bindings.active(bindingID);
    requireIssuanceAuthority(r, { ...this, issuerCertificate: this.certificate });
    requireThat(
      !equal(keyID(q.publicKey), keyID(parseCertificate(this.sealCertificate).publicKey)) &&
        !equal(keyID(q.publicKey), keyID(parseCertificate(this.raCertificate).publicKey)),
      'PERSONAL_MDOC_KEY_ROLE_COLLISION',
    );
    requireThat(
      r.schemaVersion === 2 &&
        r.audience === this.issuer &&
        r.credentialFormat === 'mso_mdoc' &&
        equal(r.issuanceScope.trustDomainID, b.trustDomainID) &&
        equal(r.trustDomainID, b.trustDomainID) &&
        equal(r.subjectID, b.subjectID) &&
        equal(r.policyHash, b.policyHash) &&
        equal(r.csrHash, sha512(csr)) &&
        equal(r.spkiHash, sha512(q.spki)) &&
        r.possessionMode === q.possessionMode &&
        equal(keyID(q.publicKey), b.documentKeyID) &&
        this.allowedProfiles.includes(r.profileID) &&
        (!b.profileID || r.profileID === b.profileID) &&
        r.issuedAt <= now() &&
        r.expiresAt > now(),
      'PERSONAL_MDOC_RA_AUTHORITY',
    );
    const mode = documentKeyMode(r.profileID, q.publicKey, publicFromDER(b.holderSPKI));
    personalMdocSuite({
      issuerPublicKey: parseCertificate(this.certificate).publicKey,
      holderPublicKey: publicFromDER(b.holderSPKI),
      documentKeyMode: mode,
      allowLegacyClassical: this.allowLegacyClassical,
    });
    requireThat(
      mode !== 'PASSKEY_KEY' || (this.keyBindings && r.keyBindingID),
      'PASSKEY_ADMISSION_REQUIRED',
    );
    const keyAdmission =
      mode === 'PASSKEY_KEY' ? this.keyBindings.forIssuance(r.keyBindingID, { ...r, csr }) : null;
    if (keyAdmission) requireThat(equal(keyAdmission.hash, r.keyBindingHash), 'PASSKEY_RA_BINDING');
    return this.journal.transaction(() => {
      const id = issuanceRequestID(r),
        inputHash = H('MdocIssuanceOffer', {
          rarHash: sha512(rar),
          csrHash: sha512(csr),
          bindingID,
          preAuthorized,
          txCode: txCode ?? null,
        }),
        old = this.journal.get('personal-mdoc-approval', id);
      if (old) {
        requireThat(equal(old.value.inputHash, inputHash), 'ISSUANCE_CONFLICT');
        // The approval keeps the offer without its bearer value and names the grant by hash.
        // An identical retry moves the unredeemed grant to a fresh bearer value, so the
        // approval still holds one grant and the earlier value is no longer found.
        const offerID = old.value.offerID ?? grantKey(offerCode(old.value.offer)),
          grant = offerID && this.journal.get('offers', offerID),
          claims = grant?.value.claims;
        // Retention deletes a grant once it can no longer be redeemed.
        requireThat(grant, 'PERSONAL_MDOC_OFFER_CONSUMED');
        requireThat(
          claims &&
            equal(claims.ra_authorization_hash, sha512(rar)) &&
            equal(claims.ra_authorization_commitment, H('RegistrationAuthorization', r)),
          'PERSONAL_MDOC_REGISTRATION_COMMITMENT',
        );
        requireThat(
          !grant.value.used &&
            !grant.value.issued &&
            !grant.value.revoked &&
            grant.value.expiresAt > now(),
          'PERSONAL_MDOC_OFFER_CONSUMED',
        );
        const code = b64u(random()),
          renewedID = grantKey(code);
        this.journal.delete('offers', offerID, grant.revision);
        this.journal.put('offers', renewedID, grant.value);
        this.journal.put(
          'personal-mdoc-approval',
          id,
          { ...old.value, offerID: renewedID, offer: withOfferCode(old.value.offer) },
          old.revision,
        );
        return withOfferCode(old.value.offer, code);
      }
      const offer = super.offer({
        configurationID: MDOC_CONFIG,
        subjectID: b64u(b.subjectID),
        preAuthorized,
        txCode,
        expiresIn: Math.min(300, r.expiresAt - now()),
        claims: {
          ...this.bindings.qualificationClaims(bindingID, { qualification: r.identityAssurance }),
          trust_domain_id: b.trustDomainID,
          subject_id: b.subjectID,
          signing_key: q.spki,
          signing_key_id: b.documentKeyID,
          profile_id: r.profileID,
          document_key_mode: mode,
          key_admission: b.keyAdmission,
          allowed_purposes: ['DOCUMENT_SIGN'],
          policy_hash: b.policyHash,
          ra_authorization_hash: sha512(rar),
          ra_authorization_commitment: H('RegistrationAuthorization', r),
          issuance_scope: r.issuanceScope,
          ...(keyAdmission
            ? { passkey_binding: keyAdmission.binding, passkey_binding_hash: keyAdmission.hash }
            : {}),
        },
      });
      this.journal.put('personal-mdoc-approval', id, {
        inputHash,
        offerID: grantKey(offerCode(offer)),
        offer: withOfferCode(offer),
      });
      this.journal.put('personal-mdoc-rar', b64u(sha512(rar)), { request: r });
      return offer;
    });
  }
  credential(params, ...rest) {
    requireThat(
      params.credential_configuration_id === MDOC_CONFIG && params.proofs?.jwt?.length === 1,
      'PERSONAL_MDOC_CREDENTIAL_PROFILE',
    );
    return super.credential(params, ...rest);
  }
  // A log reservation commits before this issuer's transaction, so it outlives a rollback that
  // frees its status index. The retry takes its own index back; no other request may use it.
  statusReservations(offer) {
    const own = this.credentialLog.reservation(b64u(offer.claims.ra_authorization_hash));
    return own
      ? { reserved: own.status.status_list }
      : { held: this.credentialLog.reservedStatus() };
  }
  // Retention also covers the credential-log reservations: one is deleted once the issuer
  // journal holds the delivered result for its offer, or once the offer has expired.
  purge(options = {}) {
    const { limit = 1000 } = options,
      result = super.purge(options),
      left = Object.values(result.deleted).reduce((rest, count) => rest - count, limit - result.nonces);
    return {
      ...result,
      reservations:
        left > 0
          ? this.credentialLog.purgeReservations({
              ...options,
              limit: left,
              delivered: (reservation) =>
                typeof reservation.offerID === 'string' &&
                !!this.journal.get('credential-results', reservation.offerID),
            })
          : 0,
    };
  }
  mint({ offer, offerID, holderJWK, status, configurationID }) {
    requireThat(configurationID === MDOC_CONFIG, 'PERSONAL_MDOC_FORMAT');
    const authorization = this.journal.get(
      'personal-mdoc-rar',
      b64u(offer.claims.ra_authorization_hash),
    );
    requireThat(authorization, 'PERSONAL_MDOC_RA_AUTHORITY');
    requireThat(
      equal(
        offer.claims.ra_authorization_commitment,
        H('RegistrationAuthorization', authorization.value.request),
      ),
      'PERSONAL_MDOC_REGISTRATION_COMMITMENT',
    );
    requireIssuanceAuthority(authorization.value.request, {
      ...this,
      issuerCertificate: this.certificate,
    });
    requireAuthority(this.authorityResolver, {
      certificate: this.sealCertificate,
      role: 'DOCUMENT_SEAL',
      scope: {
        trustDomainID: this.issuanceScope.trustDomainID,
        issuerID: this.issuer,
        representation: 'MDOC',
        profileID: offer.claims.profile_id,
      },
      stateTime: now(),
      knowledgeTime: now(),
    });
    const binding = this.bindings.active(offer.claims.device_binding_id);
    // DCP section 12: an offer has at most one log entry. The log append commits in its own
    // journal, so a retry after a failure (a missed mirror quorum) rebuilds the identical entry
    // from the reserved credential and reuses its index; its status index is taken back here.
    const reservationKey = b64u(offer.claims.ra_authorization_hash),
      holderThumbprint = thumbprint(holderJWK),
      reserved = this.credentialLog.reservation(reservationKey);
    let validUntil, credential;
    if (reserved) {
      requireThat(
        reserved.holderThumbprint === holderThumbprint &&
          this.status.uris().includes(reserved.status.status_list.uri) &&
          reserved.validUntil > now(),
        'PERSONAL_MDOC_LOG_RESERVATION',
      );
      if (
        reserved.status.status_list.uri !== status.status_list.uri ||
        reserved.status.status_list.idx !== status.status_list.idx
      )
        this.status.reassign(status.status_list, reserved.status.status_list);
      ({ validUntil } = reserved);
      status = reserved.status;
      credential = Buffer.from(reserved.credential);
    } else {
      validUntil = Math.min(
        binding.expiresAt,
        now() + this.validity,
        offer.claims.passkey_binding?.expiresAt ?? Infinity,
      );
      credential = issueMdoc({
        claims: { ...offer.claims, credential_id: random(), issuer: this.issuer, status },
        holderJWK,
        certificate: this.certificate,
        privateKey: this.privateKey,
        docType: this.mdocDocType,
        namespace: SIGNER_NAMESPACE,
        certificateProfile: this.certificateProfile,
        additionalNamespaces: this.additionalNamespaces({ offer, binding }),
        validUntil,
      });
    }
    const credentialID = H('MdocIssuerAuth', authBytes(credential)),
      entry = {
        schemaVersion: 1,
        trustDomainID: binding.trustDomainID,
        credentialID,
        raAuthorizationHash: offer.claims.ra_authorization_hash,
        documentKeyID: binding.documentKeyID,
        policyHash: binding.policyHash,
      },
      logProof = this.credentialLog.append(entry, {
        reservation: {
          key: reservationKey,
          value: {
            credential,
            status,
            validUntil,
            holderThumbprint,
            // Retention: the reservation ends with delivery of this offer or with its expiry.
            ...(offerID ? { offerID } : {}),
            expiresAt: offer.expiresAt,
          },
        },
      });
    const verifiedLog = verifyCredentialLog(logProof, entry, this.credentialLogTrust),
      issuedAt = now(),
      logScope = {
        trustDomainID: this.issuanceScope.trustDomainID,
        issuerID: this.issuer,
        representation: 'MDOC',
        profileID: offer.claims.profile_id,
      };
    requireAuthorities(
      this.authorityResolver,
      [
        {
          publicKeyDER: verifiedLog.logPublicKeyDER,
          role: 'TRANSPARENCY_LOG',
          scope: logScope,
          stateTime: issuedAt,
          knowledgeTime: issuedAt,
        },
      ],
      [],
      [],
      credentialLogAuthorityQuorums(
        { result: verifiedLog },
        {
          threshold: this.credentialLogTrust.threshold,
          role: 'MIRROR',
          scope: logScope,
          stateTime: issuedAt,
          knowledgeTime: issuedAt,
        },
      ),
    );
    const seal = signCMS(
      {
        certificate: this.sealCertificate,
        content: D('MdocCredentialSeal', {
          schemaVersion: 1,
          trustDomainID: binding.trustDomainID,
          credentialID,
          issuerAuthHash: sha512(authBytes(credential)),
          policyHash: binding.policyHash,
          documentKeyID: binding.documentKeyID,
          logProof,
          issuedAt,
          expiresAt: validUntil,
        }),
      },
      this.sealKey,
    );
    this.journal.put('personal-mdoc', b64u(credentialID), {
      credential,
      seal,
      bindingID: binding.bindingID,
      status,
      issuedAt,
      expiresAt: validUntil,
      ...(binding.profileID === PASSKEY_SIGN_PROFILE
        ? { passkeyBindingID: offer.claims.passkey_binding.bindingID }
        : {}),
    });
    return { credential: b64u(credential), certconcord_credential_seal: b64u(seal) };
  }
  /**
   * Revokes the credentials of suspended or revoked Passkey bindings, each on the list its
   * credential names, and returns the token of the first list. The returned token does not carry
   * revocations on other lists; `status.token(uri)` signs each of those.
   */
  publishPasskeyStatus() {
    requireThat(this.keyBindings, 'PASSKEY_ADMISSION_REQUIRED');
    for (const row of this.journal.list('personal-mdoc')) {
      const issued = this.journal.get('personal-mdoc', row.id).value;
      if (!issued.passkeyBindingID) continue;
      const binding = this.keyBindings.journal.get(
        'passkey-enrollment',
        b64u(issued.passkeyBindingID),
      )?.value;
      requireThat(binding, 'PASSKEY_STATUS_INVENTORY');
      const parent = this.keyBindings.journal.get(
        'passkey-parent-status',
        b64u(binding.parent.credentialID),
      );
      if (['SUSPENDED', 'REVOKED'].includes(binding.state) || parent)
        this.status.revoke(issued.status.status_list.idx, issued.status.status_list.uri);
    }
    return this.status.token();
  }
}

function inspectPersonalMdoc(
  credential, trust, hold, evaluation, proofUpperMicros, currentStatusAtKnowledgeTime = false,
) {
  // The historical selection is read from the relying party's own trust fields only;
  // an inherited value cannot select a classical profile.
  const ownTrust = (name) => (Object.hasOwn(trust, name) ? trust[name] : undefined);
  return inspectSelectedPersonalMdoc(
    credential,
    trust,
    ownTrust('allowLegacyClassical') === true,
    ownTrust('legacyProfileID'),
    evaluation,
    proofUpperMicros,
    currentStatusAtKnowledgeTime,
    hold,
  );
}
function inspectSelectedPersonalMdoc(
  credential,
  {
    issuerCertificate,
    issuerPublicKey,
    issuerRoots,
    issuanceScope,
    sealCertificate,
    seal,
    trustDomainID,
    policyHash,
    statusToken,
    statusURI,
    credentialLogTrust,
    docType = SIGNER_DOCTYPE,
    certificateProfile,
    knowledgeTime,
    at = knowledgeTime,
    statusExistenceUpperBound = knowledgeTime,
  },
  legacySelected,
  legacyProfileID,
  evaluation,
  proofUpperMicros,
  currentStatusAtKnowledgeTime,
  hold,
) {
  // Only the document verifier supplies a signed bound. Public times and the
  // execution receipt still use whole seconds. Keep the outward projection
  // for certificate and authority APIs, and compare signed windows in micros.
  requireThat(
    Number.isSafeInteger(knowledgeTime) && knowledgeTime >= 0 &&
      (proofUpperMicros === undefined
        ? Number.isSafeInteger(at)
        : typeof proofUpperMicros === 'bigint' && intervalBound(proofUpperMicros, 1) === at),
    'PERSONAL_MDOC_KNOWLEDGE_TIME',
  );
  const stateMicros = proofUpperMicros ?? BigInt(at) * 1000000n;
  const knowledgeMicros = BigInt(knowledgeTime) * 1000000n;
  requireThat(stateMicros >= 0n && stateMicros <= knowledgeMicros, 'PERSONAL_MDOC_KNOWLEDGE_TIME');
  const statusMicros = currentStatusAtKnowledgeTime ? knowledgeMicros : stateMicros;
  const covers = (start, end, point) =>
    Number.isSafeInteger(start) && Number.isSafeInteger(end) &&
    BigInt(start) * 1000000n <= point && point < BigInt(end) * 1000000n;
  evaluationPhase(evaluation, 'issuerTrust');
  // A classical issuer marks a historical v2 credential. Without the explicit selection
  // it is still evaluated in full, so an established INVALID (signature, digest,
  // binding, status reference, authority role or revocation) is reported first; the
  // unselected profile is reported as UNSUPPORTED only after every other check.
  const legacy = !pqKey(issuerPublicKey),
    unselected = legacy && !legacySelected;
  certificateProfile = personalMdocCertificateProfile(issuerPublicKey, certificateProfile);
  requireThat(
    parseCertificate(sealCertificate).publicKey.asymmetricKeyType === 'ml-dsa-87',
    'PERSONAL_MDOC_SEAL_AUTHORITY',
  );
  verifyX5C(
    { x5c: [issuerCertificate.toString('base64')] },
    issuerRoots,
    { at, expectedLeaf: issuerCertificate },
    hold,
  );
  const v = evaluatedCheck(evaluation, 'integrity', () => {
      const verified = verifyIssuerSigned(credential, {
        issuerKey: issuerPublicKey,
        certificate: issuerCertificate,
        docType,
        // The component takes seconds. Its signed MSO boundaries are integral
        // and half-open. Recheck the same MSO at the exact proof instant below.
        at: Number(stateMicros / 1000000n),
        allowPartial: false,
        certificateProfile,
      }, hold);
      const { validFrom, validUntil } = verified.validity;
      requireThat(covers(validFrom, validUntil, stateMicros), 'MDOC_EXPIRED');
      return verified;
    }),
    claims = plain(v.claims.get(SIGNER_NAMESPACE)),
    publicKey = publicFromDER(claims.signing_key),
    credentialID = H('MdocIssuerAuth', authBytes(credential)),
    s = evaluatedCheck(evaluation, 'integrity', () =>
      readControl(seal, 'MdocCredentialSeal', sealCertificate),
    );
  evaluationPhase(evaluation, 'keyBinding');
  requireThat(
    !equal(keyID(publicKey), keyID(parseCertificate(sealCertificate).publicKey)),
    'PERSONAL_MDOC_KEY_ROLE_COLLISION',
  );
  requireThat(
    equal(claims.trust_domain_id, trustDomainID) &&
      equal(claims.policy_hash, policyHash) &&
      equal(claims.signing_key_id, keyID(publicKey)) &&
      typeof claims.document_key_mode === 'string' &&
      claims.allowed_purposes?.includes('DOCUMENT_SIGN'),
    'PERSONAL_MDOC_PURPOSE',
  );
  requireThat(
    s.schemaVersion === 1 &&
      equal(s.credentialID, credentialID) &&
      equal(s.issuerAuthHash, sha512(authBytes(credential))) &&
      equal(s.documentKeyID, keyID(publicKey)) &&
      equal(s.policyHash, policyHash) &&
      equal(s.trustDomainID, trustDomainID) &&
      covers(s.issuedAt, s.expiresAt, stateMicros),
    'PERSONAL_MDOC_PQ_SEAL',
  );
  const holderPublicKey = importPublicJWK(coseJWK(get(get(v.mso, 'deviceKeyInfo'), 'deviceKey'))),
    mode = documentKeyMode(claims.profile_id, publicKey, holderPublicKey),
    selectedScope = snapshotIssuanceScope(issuanceScope),
    credentialIssuedAt = Date.parse(get(get(v.mso, 'validityInfo'), 'signed').value) / 1000,
    scope = {
      trustDomainID,
      profileID: claims.profile_id,
      issuerID: selectedScope.issuerID,
      representation: 'MDOC',
    };
  requireThat(
    equal(dcbor(snapshotIssuanceScope(claims.issuance_scope)), dcbor(selectedScope)) &&
      selectedScope.representation === 'MDOC' &&
      selectedScope.issuerID === claims.issuer &&
      equal(selectedScope.trustDomainID, trustDomainID) &&
      equal(selectedScope.issuerKeyID, keyID(issuerPublicKey)),
    'ISSUANCE_SCOPE',
  );
  requireThat(mode === claims.document_key_mode, 'PERSONAL_MDOC_KEY_ADMISSION');
  const suite = personalMdocSuite({
    issuerPublicKey,
    holderPublicKey,
    documentKeyMode: mode,
    allowLegacyClassical: legacy,
  });
  // The historical selection names the exact v2 profile; the flag alone selects none.
  if (legacySelected && legacy) requireThat(legacyProfileID === suite.mdocProfile, 'MDOC_PROFILE');
  if (!legacy) {
    // v3 key roles: the document and holder keys differ from every key in the
    // selected issuer path, as the component requires for its own path check.
    const pathKeys = [issuerPublicKey, ...issuerRoots.map((root) => root.publicKey)].map(spki);
    requireThat(
      pathKeys.every((key) => !equal(key, spki(publicKey)) && !equal(key, spki(holderPublicKey))),
      'MDOC_KEY_ROLE_COLLISION',
    );
  }
  if (mode === 'PASSKEY_KEY') {
    const binding = claims.passkey_binding;
    requireThat(
      binding?.schemaVersion === 1 &&
        binding.profileID === PASSKEY_SIGN_PROFILE &&
        equal(H('PasskeySigningBinding', binding), claims.passkey_binding_hash) &&
        equal(binding.documentSPKI, claims.signing_key) &&
        equal(binding.subjectID, claims.subject_id) &&
        equal(binding.trustDomainID, trustDomainID) &&
        equal(binding.policyHash, policyHash) &&
        covers(binding.issuedAt, binding.expiresAt, stateMicros) &&
        binding.keyAssurance?.level === 'KAL2' &&
        binding.keyAssurance.fixedFlags === 5,
      'PERSONAL_MDOC_PASSKEY_BINDING',
    );
  }
  validateAdmissionAssessment(claims.key_admission, holderPublicKey, at);
  const evaluatedLog = evaluatedCheck(evaluation, 'transparency', () =>
    evaluateCredentialLog(
      s.logProof,
      {
        schemaVersion: 1,
        trustDomainID,
        credentialID,
        raAuthorizationHash: claims.ra_authorization_hash,
        documentKeyID: claims.signing_key_id,
        policyHash,
      },
      { ...credentialLogTrust, knowledgeTime },
    ),
  );
  const { result: verifiedLog, countFailure: logCountFailure, classical: classicalLog } = evaluatedLog;
  evaluationPhase(evaluation, 'status');
  const status = claims.status?.status_list;
  requireThat(
    claims.status &&
      Object.keys(claims.status).length === 1 &&
      status &&
      typeof status === 'object' &&
      !Array.isArray(status) &&
      Object.keys(status).length === 2 &&
      canonicalStatusURI(status.uri) &&
      Number.isSafeInteger(status.idx) &&
      status.idx >= 0,
    'MDOC_STATUS_REFERENCE',
  );
  requireThat(status.uri === statusURI, 'PERSONAL_MDOC_STATUS');
  let assessment = verifyMdocStatusList(statusToken, {
    publicKey: issuerPublicKey,
    uri: statusURI,
    index: status.idx,
    at: knowledgeTime,
    evaluateStatusList: verifyStatusList,
    allowLegacyClassical: legacy,
  });
  // A verified GOOD at knowledge time establishes historical GOOD only while
  // its signed effective interval covers the selected state time.
  if (assessment.status === 'GOOD') {
    const { iat, nbf, exp } = decodeJSON(decodeJWS(statusToken).payload);
    if (!covers(iat, exp, statusMicros) ||
        (nbf !== undefined && !covers(nbf, exp, statusMicros)))
      assessment = Object.freeze({
        status: 'UNKNOWN',
        overall: 'INDETERMINATE',
        reason: 'MDOC_STATUS_HISTORY_UNKNOWN',
      });
  }
  if (assessment.overall !== 'VALID')
    evaluated(evaluation, 'status', assessment.overall, assessment.reason);
  requireThat(assessment.overall !== 'INVALID', assessment.reason);
  const authorityQueries = [
    {
      certificate: issuerCertificate,
      role: 'ISSUER',
      scope,
      stateTime: credentialIssuedAt,
      knowledgeTime,
    },
    {
      certificate: sealCertificate,
      role: 'DOCUMENT_SEAL',
      scope,
      stateTime: s.issuedAt,
      knowledgeTime,
    },
    {
      publicKeyDER: verifiedLog.logPublicKeyDER,
      role: 'TRANSPARENCY_LOG',
      scope,
      stateTime: s.issuedAt,
      knowledgeTime,
    },
  ];
  const mirrorQuorum = {
    threshold: credentialLogTrust.threshold,
    role: 'MIRROR',
    scope,
    stateTime: s.issuedAt,
    knowledgeTime,
  };
  const authorityQuorums = credentialLogAuthorityQuorums(evaluatedLog, mirrorQuorum);
  if (statusToken !== undefined && statusToken !== null) {
    const publishedAt = decodeJSON(decodeJWS(statusToken).payload).iat;
    // Negative NumericDates have no authority state time in this profile. The
    // revocation probe at the existence bound still applies.
    authorityQueries.push(...statusAuthorityQueries(issuerCertificate, scope, publishedAt,
      knowledgeTime, statusExistenceUpperBound).filter((query) => query.stateTime >= 0));
  }
  const authorityFailures =
    assessment.overall === 'UNSUPPORTED' ? [new AuthorityError(assessment)] : [];
  if (logCountFailure) {
    // Ranked by requireAuthorities after every INVALID and before INDETERMINATE.
    evaluated(evaluation, 'transparency', logCountFailure.overall, logCountFailure.code);
    authorityFailures.push(logCountFailure);
  }
  if (unselected) {
    // Ranked by requireAuthorities after every INVALID and before INDETERMINATE.
    evaluated(evaluation, 'issuerTrust', 'UNSUPPORTED', 'MDOC_PROFILE_UNSUPPORTED');
    authorityFailures.push(
      new AuthorityError({ overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' }),
    );
  }
  const inspected = {
    ...v,
    authorityQueries,
    authorityQuorums,
    authorityFailures,
    legacyUnselected: unselected,
    credentialIssuedAt,
    statusAssessment: assessment,
    claims,
    publicKey,
    holderPublicKey,
    documentKeyMode: mode,
    ...suite,
    credentialID,
    representationHash: sha512(credential),
  };
  // S2 inputs for the package verifier, kept out of every reported result.
  Object.defineProperty(inspected, 'classicalLog', { value: classicalLog });
  return inspected;
}

export function verifyPersonalMdoc(credential, trust) {
  return reportingFaults(undefined, (hold) => personalMdocResult(credential, trust, hold));
}
function personalMdocResult(credential, trust, hold) {
  // Relying-party S2 configuration: per-algorithm deadlines of classical signatures.
  const policy = classicalDeadlinePolicy(trust),
    result = inspectPersonalMdoc(credential, trust, hold);
  requireAuthorities(
    trust.authorityResolver,
    result.authorityQueries,
    result.statusAssessment.overall === 'VALID' ? [] : [result.statusAssessment.reason],
    result.authorityFailures,
    result.authorityQuorums,
  );
  delete result.authorityQueries;
  delete result.authorityQuorums;
  delete result.authorityFailures;
  requireThat(result.statusAssessment.overall === 'VALID', result.statusAssessment.reason);
  // S2 at knowledgeTime, after every result above. This entry has no post-quantum evidence
  // over the credential, so a classical signature past its deadline needs external coverage.
  // The package verifier applies S2 itself, with its document timestamp as coverage.
  const algorithm = classicalKeyAlgorithm(trust.issuerPublicKey),
    at = trust.knowledgeTime,
    failures = [
      classicalDeadlineFailure(
        [
          {
            algorithm,
            role: 'MDOC_ISSUER_AUTH',
            signature: () => sign1SignatureValue(get(decode(credential), 'issuerAuth')),
          },
          {
            algorithm,
            role: 'MDOC_STATUS',
            signature: () => Buffer.from(String(trust.statusToken).split('.')[2], 'base64url'),
          },
        ],
        { at, policy },
      ),
      credentialLogClassicalFailure(result.classicalLog, { at, policy }),
    ].filter(Boolean),
    failure = failures.find((error) => error.overall === 'UNSUPPORTED') ?? failures[0];
  if (failure) throw failure;
  return result;
}

const headers = ['urn:certconcord:context:1', 'urn:certconcord:sim:1', 'urn:certconcord:policy:1'];
function documentSignatureOptions({ credential, publicKey, context, simHash, policyHash }) {
  // Application key-purpose restrictions remain here. The component owns the
  // detached COSE encoding, critical-header order and signature mathematics.
  const classical = publicKey.asymmetricKeyType === 'ec';
  // The component checks this too, but the curve is read here first.
  requireThat(!classical || hasPublicPoint(publicKey), 'MDOC_DOCUMENT_KEY');
  requireThat(
    classical
      ? [DEVICE_SIGN_PROFILE, PASSKEY_SIGN_PROFILE].includes(context.profileID) &&
          publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1'
      : ['ml-dsa-65', 'ml-dsa-87'].includes(publicKey.asymmetricKeyType) &&
          ![DEVICE_SIGN_PROFILE, PASSKEY_SIGN_PROFILE].includes(context.profileID),
    'MDOC_DOCUMENT_ALGORITHM',
  );
  return {
    credential,
    publicKey,
    requiredProtectedHeaders: new Map([
      [headers[0], D('SignatureContext', context)],
      [headers[1], simHash],
      [headers[2], policyHash],
    ]),
  };
}
/**
 * `credentialCheck` is required and goes to the mdoc component as it is: an object that selects the
 * check of the credential before the signature, or `'NOT_CHECKED'` when the caller has it checked
 * elsewhere or not at all. The members `grantedElement` and `namespace` are refused: the check of a
 * whole document has no such selection, so it could refuse what is signed after a check with one.
 */
export function prepareMdocDocument(
  document,
  { classicalException, credentialCheck, ...options },
) {
  const classical = options.publicKey.asymmetricKeyType === 'ec',
    signatureOptions = documentSignatureOptions(options);
  // DEVICE_KEY and PASSKEY_KEY ES256 document signatures are removed (inventory P05, P08); a
  // test fixture may still build one for the retained v2 verification.
  if (classical)
    requireClassicalPrimitive(
      'signer-mdoc.prepareMdocDocument',
      classicalException ?? classicalExceptionOf(options.publicKey),
    );
  if (
    credentialCheck !== null &&
    typeof credentialCheck === 'object' &&
    // The component refuses a proxy without a call of its handler.
    !utilTypes.isProxy(credentialCheck) &&
    ('grantedElement' in credentialCheck || 'namespace' in credentialCheck)
  )
    throw new VerificationError('MDOC_CREDENTIAL_CHECK_OPTION', 'INVALID');
  const prepared = prepareDocumentSignature(document, { ...signatureOptions, credentialCheck });
  return {
    tbs: prepared.tbs,
    finish(signature) {
      return prepared.finish(classical ? derToP1363(signature) : signature);
    },
  };
}
export function verifyMdocDocument(signature, document, options) {
  const verified = verifyDocumentSignature(signature, document, documentSignatureOptions(options));
  return {
    tbs: verified.tbs,
    signature:
      options.publicKey.asymmetricKeyType === 'ec'
        ? p1363ToDER(verified.signature)
        : verified.signature,
  };
}

import {
  appendDocumentEvidence,
  selectDocumentPlan,
  documentPlans,
  documentEvidenceTypes,
  verifyDocumentEvidence,
} from './document-evidence.mjs';
import {
  ACTIVATION_EVIDENCE,
  activationEvidenceLeaves,
  activationClassicalSignatures,
  activationResultFields,
  packageActivationOutcome,
} from './activation-evidence.mjs';

/**
 * The PersonalMdoc facts a HUMAN_MDOC activation body is verified against: its issuerAuth,
 * docType, issuer-signed activation claims and MSO holder key. `facts` holds the claims
 * (a plain object) and the holder key of the inspected credential.
 */
export function personalMdocFacts(credential, facts, trust) {
  return {
    issuerAuth: authBytes(credential),
    docType: trust.docType ?? SIGNER_DOCTYPE,
    claims: {
      qualification: facts.claims.qualification,
      device_binding_id: facts.claims.device_binding_id,
      binding_epoch: facts.claims.binding_epoch,
    },
    holderPublicKey: facts.holderPublicKey,
  };
}

const types = [
  'Document',
  'PersonalMdoc',
  'RegistrationAuthorization',
  'CredentialSeal',
  'CredentialStatusList',
  'SIM',
  'SignaturePolicy',
  'OperationPermit',
  'ExecutionReceipt',
  'COSE',
];
export function createMdocSignaturePackage({
  document,
  credential,
  registrationAuthorization,
  seal,
  statusToken,
  sim,
  policy,
  permit,
  receipt,
  signature,
  passkeyEvidence,
  executionEvidence,
  documentEvidence,
  activationEvidence,
  ...unknown
}) {
  requireThat(!Object.hasOwn(unknown, 'activation'), 'ECP_DUPLICATE_ACTIVATION');
  fields(unknown, []);
  requireThat(
    !!executionRequirement(policy) === !!executionEvidence &&
      !(executionEvidence && passkeyEvidence),
    'MDOC_ECP_EXECUTION_PROFILE',
  );
  const payloads = [
      document,
      credential,
      registrationAuthorization,
      seal,
      Buffer.from(statusToken),
      dcbor(sim),
      dcbor(policy),
      permit,
      receipt,
      signature,
    ],
    objects = [
      ...types.map((type, i) => evidenceLeaf(type, payloads[i])),
      ...(passkeyEvidence ? [evidenceLeaf('PasskeyRawEvidence', dcbor(passkeyEvidence))] : []),
      ...(executionEvidence
        ? [evidenceLeaf('ExecutionBindingEvidence', dcbor(executionEvidence))]
        : []),
      ...activationEvidenceLeaves(activationEvidence, {
        policy,
        passkeyRegistration: passkeyEvidence?.registration,
        personalMdoc: credential,
      }),
    ];
  appendDocumentEvidence(objects, { policy, format: 'MDOC', evidence: documentEvidence });
  return createEvidencePackage(
    selectDocumentPlan(
      executionEvidence
        ? 'certconcord-ecp-mdoc-execution-draft-03'
        : passkeyEvidence
          ? 'certconcord-ecp-mdoc-passkey-draft-03'
          : 'certconcord-ecp-mdoc-attested-draft-03',
      policy,
    ),
    objects,
  );
}
export function verifyMdocSignaturePackage(bundle, trust, evaluation, options) {
  // The state is verified at more than one time. A certificate that contradicts itself about
  // revocation is reported after all of them, so a revocation found at any time comes first.
  return reportingFaults(
    undefined,
    (hold) => mdocSignaturePackage(bundle, trust, evaluation, options, hold),
    evaluation,
  );
}
function mdocSignaturePackage(
  bundle, trust, evaluation, { currentStatusAtKnowledgeTime = false } = {}, hold,
) {
  // The permit and receipt control certificates are mandatory relying-party pins.
  requireOperationControlPins(trust);
  // Relying-party S2 configuration: per-algorithm deadlines of classical signatures.
  const s2 = classicalDeadlinePolicy(trust),
    classical = {
      signatures: [],
      cover: undefined,
      policy: s2,
      timestampProof: documentTimestampProof(trust.timestamp),
    };
  evaluationPhase(evaluation, 'integrity');
  const { plan, values: preliminaryValues } = verifyEvidencePackage(bundle);
  const document = Object.hasOwn(documentPlans, plan?.profile);
  const passkey = plan?.profile === 'certconcord-ecp-mdoc-passkey-draft-03',
    execution = plan?.profile === 'certconcord-ecp-mdoc-execution-draft-03',
    selectedTypes = [
      ...(execution
        ? [...types, 'ExecutionBindingEvidence']
        : passkey
          ? [...types, 'PasskeyRawEvidence']
          : types),
      ...(document ? documentEvidenceTypes(trust.expectedPolicy, 'MDOC') : []),
      ACTIVATION_EVIDENCE,
    ];
  requireThat(
    execution ||
      passkey ||
      plan.profile === 'certconcord-ecp-mdoc-attested-draft-03' ||
      documentPlans[plan.profile] === 'certconcord-ecp-mdoc-attested-draft-03',
    'MDOC_ECP_PLAN',
  );
  const missingTypes = selectedTypes.filter((type) => !Object.hasOwn(preliminaryValues, type));
  // Result contract: a package that lacks only its activation body runs every other selected
  // check first. The missing body (or an undefined body for the proofMode) is reported last,
  // so an established INVALID or UNSUPPORTED result keeps its outcome.
  const activationMissing = missingTypes.length === 1 && missingTypes[0] === ACTIVATION_EVIDENCE;
  if (!activationMissing) evaluationMissing(evaluation, missingTypes);
  const { values: value } = verifyEvidencePackage(bundle, {
    requiredTypes: activationMissing
      ? selectedTypes.filter((type) => type !== ACTIVATION_EVIDENCE)
      : selectedTypes,
  });
  const sim = decodeCBOR(value.SIM),
    policy = decodeCBOR(value.SignaturePolicy),
    permit = readControl(value.OperationPermit, 'OperationPermit', trust.permitCertificate),
    activation = permit.activation,
    receipt = readControl(value.ExecutionReceipt, 'ExecutionReceipt', trust.receiptCertificate),
    at = receipt.executedAt,
    knowledgeTime = trust.knowledgeTime ?? now();
  evaluationPhase(evaluation, 'authorization');
  requireThat(!!executionRequirement(policy) === execution, 'MDOC_ECP_EXECUTION_DOWNGRADE');
  requireThat(!!policy.documentEvidence === document, 'DOCUMENT_EVIDENCE_DOWNGRADE');
  requireThat(
    equal(H('SignaturePolicy', policy), H('SignaturePolicy', trust.expectedPolicy)) &&
      at <= knowledgeTime,
    'MDOC_ECP_POLICY',
  );
  const authorityQueries = [],
    authorityQuorums = [],
    authorityFailures = [];
  const verifyState = (stateTime, proof) => {
    const proofOfExistenceUpperBound = proof?.proofOfExistenceUpperBound;
    const inspected = inspectPersonalMdoc(
      value.PersonalMdoc,
      {
        ...trust,
        seal: value.CredentialSeal,
        statusToken: value.CredentialStatusList.toString('utf8'),
        policyHash: H('SignaturePolicy', policy),
        at: stateTime,
        knowledgeTime,
      },
      hold,
      evaluation,
      proof?.proofUpperMicros,
      currentStatusAtKnowledgeTime,
    );
    authorityQueries.push(
      ...inspected.authorityQueries,
      ...operationAuthorityQueries(
        trust,
        {
          trustDomainID: trust.trustDomainID,
          profileID: sim.profileID,
          issuerID: trust.issuanceScope?.issuerID,
          representation: 'MDOC',
        },
        stateTime,
        knowledgeTime,
      ),
    );
    authorityFailures.push(...inspected.authorityFailures);
    authorityQuorums.push(
      ...inspected.authorityQuorums.map((quorum) => ({
        ...quorum,
        stateTimes:
          proofOfExistenceUpperBound === undefined
            ? [quorum.stateTime]
            : [quorum.stateTime, proofOfExistenceUpperBound],
      })),
    );
    if (proofOfExistenceUpperBound !== undefined)
      authorityQueries.push(
        ...inspected.authorityQueries
          .filter((query) => query.role === 'TRANSPARENCY_LOG')
          .map((query) => ({ ...query, stateTime: proofOfExistenceUpperBound })),
      );
    delete inspected.authorityQueries;
    delete inspected.authorityQuorums;
    delete inspected.authorityFailures;
    return inspected;
  };
  const v = verifyState(at);
  evaluationPhase(evaluation, 'keyBinding');
  requireThat(
    sim.container === 'COSE' &&
      sim.adapterID === 'certconcord-mdoc-document-v1' &&
      sim.credentialType === 'MDOC' &&
      sim.documents.length === 1 &&
      sim.documents[0].scope === 'COSE_PAYLOAD' &&
      sim.documents[0].digestAlgorithm === 'SHA-512' &&
      equal(sim.documents[0].digest, sha512(value.Document)) &&
      equal(sim.subjectID, v.claims.subject_id) &&
      sim.profileID === v.claims.profile_id &&
      policy.allowedProfiles.includes(sim.profileID) &&
      policy.allowedOrigins.includes(sim.origin) &&
      equal(sim.certificateID, v.credentialID) &&
      equal(sim.certificateRepresentationHash, v.representationHash),
    'MDOC_ECP_CREDENTIAL_BINDING',
  );
  // requirePostQuantumDocument asserts that the whole native evidence is post-quantum:
  // issuerAuth, holder key, status token and document key. Only the selected
  // MDOC-SIGNING-PERSON-PQ-v3 suite satisfies it; a historical v2 credential with an
  // ML-DSA document key does not. A named legacy replay may state its own replay
  // policy, exactly { requirePostQuantumDocument: false }, to keep the mathematical
  // coverage of retained v2 originals. It never applies to a v3 credential.
  //
  // Under a legacy replay the overall reason (VALID ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED)
  // refers to that replay policy; satisfiesSelectedPolicy remains the answer for the
  // selected suite and is false for every v2 credential. An unselected v2 credential is
  // reported as UNSUPPORTED at the end, which already covers this requirement.
  let requirePostQuantum = policy.requirePostQuantumDocument && !v.legacyUnselected;
  const replay = Object.hasOwn(trust, 'legacyReplayPolicy') ? trust.legacyReplayPolicy : undefined;
  if (v.legacyClassical && !v.legacyUnselected && replay !== undefined) {
    requireThat(
      replay !== null &&
        typeof replay === 'object' &&
        Object.keys(replay).length === 1 &&
        Object.hasOwn(replay, 'requirePostQuantumDocument') &&
        replay.requirePostQuantumDocument === false,
      'MDOC_LEGACY_REPLAY_POLICY',
    );
    requirePostQuantum = false;
  }
  requireThat(
    policy.holderKeyAdmission === v.claims.key_admission.assurance &&
      (!requirePostQuantum ||
        (v.documentKeyMode === 'INDEPENDENT_PQ' && v.satisfiesSelectedPolicy === true)),
    'MDOC_ECP_ASSURANCE',
  );
  evaluationPhase(evaluation, 'integrity');
  const context = {
      schemaVersion: 1,
      trustDomainID: trust.trustDomainID,
      profileID: sim.profileID,
      container: 'COSE',
      adapterID: sim.adapterID,
      credentialType: 'MDOC',
    },
    signed = verifyMdocDocument(value.COSE, value.Document, {
      credential: value.PersonalMdoc,
      publicKey: v.publicKey,
      context,
      simHash: H('SIM', sim),
      policyHash: H('SignaturePolicy', policy),
    });
  evaluationPhase(evaluation, 'authorization');
  for (const field of [
    'trustDomainID',
    'transactionID',
    'keyID',
    'certificateID',
    'certificateRepresentationHash',
    'policyHash',
  ])
    requireThat(equal(sim[field], activation[field]), 'MDOC_ECP_ACTIVATION');
  const activationHash = validateActivation(activation, {
    tbs: signed.tbs,
    publicKey: v.publicKey,
    audience: policy.audience,
    at,
    maxLifetime: policy.maxActivationLifetime,
  });
  requireThat(
    equal(sim.trustDomainID, trust.trustDomainID) &&
      equal(activation.simHash, H('SIM', sim)) &&
      activation.tbsKind === 'ADAPTER_MESSAGE' &&
      sim.origin === activation.origin &&
      sim.issuedAt <= at &&
      sim.expiresAt > at &&
      permit.proofMode === policy.activationMode &&
      permit.issuedAt <= at &&
      permit.expiresAt > at &&
      permit.expiresAt <= activation.expiresAt,
    'MDOC_ECP_PERMIT',
  );
  // verifyPasskeyOperation verifies the PSCP body against the certified parent credential.
  // A missing body, a body under a proofMode without a defined body of its kind, a body whose
  // credential algorithm is not supported, and an INDETERMINATE body result (missing verifier
  // configuration) are deferred and raised after every other selected check. A retained assertion has no live counter state: the result
  // reports the asserted signature counters so a stateful caller can apply its counter rule.
  const { activated, deferred: activationGap } =
    activationMissing || !passkey
      ? packageActivationOutcome(activationMissing ? undefined : value.ActivationEvidence, {
          permit,
          policy,
          format: 'MDOC',
          qualificationIssuers: trust.qualificationIssuers,
          personalMdoc: personalMdocFacts(value.PersonalMdoc, v, trust),
          classicalDeadlines: trust.classicalDeadlines,
          classicalCoverage: trust.classicalCoverage,
        }, hold)
      : {};
  if (activationGap) evaluated(evaluation, 'authorization', activationGap.overall, activationGap.code);
  let signatureCounters = activated?.counter !== undefined && { activation: activated.counter },
    activationSignatures = activationClassicalSignatures(activated);
  const activationCredential = passkey ? 'CERTIFIED_BINDING' : activated?.activationCredential;
  requireThat(
    equal(receipt.operationID, activation.operationID) &&
      equal(receipt.activationHash, activationHash) &&
      equal(receipt.permitHash, sha512(value.OperationPermit)) &&
      equal(receipt.keyID, keyID(v.publicKey)) &&
      equal(receipt.tbsHash, sha512(signed.tbs)) &&
      equal(receipt.signatureHash, sha512(signed.signature)),
    'MDOC_ECP_RECEIPT',
  );
  requireThat(passkey === (v.documentKeyMode === 'PASSKEY_KEY'), 'MDOC_ECP_PASSKEY_PROFILE');
  // A component that ends INDETERMINATE or UNSUPPORTED is held, so an INVALID result of
  // another component or an authority is still established.
  const componentFailures = [];
  const component = (check) => collectComponentFailure(check, componentFailures);
  if (passkey) {
    const evidence = decodeCBOR(value.PasskeyRawEvidence);
    const operation = component(() => collectAuthorityFailure(
      () =>
        verifyPasskeyOperation(
          {
            permit: value.OperationPermit,
            tbs: signed.tbs,
            signature: signed.signature,
            assertion: evidence.assertion,
            activationEvidence: value.ActivationEvidence,
            receipt: value.ExecutionReceipt,
            binding: v.claims.passkey_binding,
            registration: {
              ...evidence.registration,
              publicKey: publicFromDER(evidence.registration.publicKeyDER),
            },
            credential: value.PersonalMdoc,
            seal: value.CredentialSeal,
          },
          {
            authorityResolver: trust.authorityResolver,
            knowledgeTime,
            permitCertificate: trust.permitCertificate,
            receiptCertificate: trust.receiptCertificate,
            mdocVerifier: () => v,
            deferMissingActivation: activationMissing,
            deferClassicalDeadline: true,
            audience: policy.audience,
            at,
            status:
              typeof trust.passkeyStatus === 'function'
                ? ({ binding }) => trust.passkeyStatus(binding, { at, knowledgeTime })
                : undefined,
          },
        ),
      authorityFailures,
    ));
    signatureCounters = operation?.signatureCounters;
    activationSignatures = activationClassicalSignatures(operation);
  }
  const executionResult = execution
    ? component(() => collectAuthorityFailure(
        () =>
          verifyExecutionEvidence(
            {
              policy,
              sim,
              permit: value.OperationPermit,
              tbs: signed.tbs,
              signature: signed.signature,
              publicKey: v.publicKey,
              receipt: value.ExecutionReceipt,
              evidence: decodeCBOR(value.ExecutionBindingEvidence),
            },
            {
              authorityResolver: trust.authorityResolver,
              bindingCertificate: trust.executionBindingCertificate,
              permitCertificate: trust.permitCertificate,
              receiptCertificate: trust.receiptCertificate,
              trustDomainID: trust.trustDomainID,
              at,
              knowledgeTime,
              status: trust.executionStatus,
            },
          ),
        authorityFailures,
      ))
    : undefined;
  // A post-quantum subset result of the document evidence is ranked with the failures here.
  const documentResult = component(() => collectPostQuantumSubsetFailure(
    () =>
      collectAuthorityFailure(
        () =>
          verifyDocumentEvidence(
            {
              format: 'MDOC',
              values: value,
              sim,
              policy,
              activation,
              permit,
              receipt,
              knowledgeTime,
              verifyState,
              credential: v,
              classical,
              hold,
            },
            trust,
            evaluation,
          ),
        authorityFailures,
      ),
    authorityFailures,
  ));
  evaluated(evaluation, 'integrity', 'VALID', 'SELECTED_SIGNATURES_AND_BINDINGS_VALID');
  evaluationPhase(evaluation, undefined);
  // An undefined body for the proofMode ranks with the other UNSUPPORTED outcomes: after every
  // INVALID and before INDETERMINATE. A missing body is INDETERMINATE and is raised last.
  if (activationGap?.overall === 'UNSUPPORTED') authorityFailures.push(activationGap);
  let authorityFailure;
  try {
    requireAuthorities(
      trust.authorityResolver,
      authorityQueries,
      v.statusAssessment.overall === 'VALID' ? [] : [v.statusAssessment.reason],
      authorityFailures,
      authorityQuorums,
      evaluation,
    );
  } catch (error) {
    if (!componentFailures.length || verificationOutcome(error).overall === 'INVALID') throw error;
    authorityFailure = error;
  }
  // A held component result ranks with the authority result: INVALID, then UNSUPPORTED,
  // then the earlier result.
  const componentFailure = rankedFailure([
    ...componentFailures,
    ...(authorityFailure ? [authorityFailure] : []),
  ]);
  if (componentFailure) throw componentFailure;
  evaluated(evaluation, 'transparency', 'VALID', 'SELECTED_TRANSPARENCY_VALID');
  const missingTime = policy.requireTrustedTime && !policy.documentEvidence;
  requireThat(v.statusAssessment.overall === 'VALID', v.statusAssessment.reason);
  // S2 at the validation time knowledgeTime, after every INVALID and UNSUPPORTED result above.
  // A post-quantum DOCUMENT timestamp covers issuerAuth, the document signature, the retained
  // activation signatures and the credential-log proof; the status token is a mutable leaf and
  // is not covered by it.
  const classicalFailures = [
    classicalDeadlineFailure(
      [
        {
          algorithm: classicalKeyAlgorithm(trust.issuerPublicKey),
          role: 'MDOC_ISSUER_AUTH',
          signature: () => sign1SignatureValue(get(decode(value.PersonalMdoc), 'issuerAuth')),
          cover: classical.cover,
        },
        {
          algorithm: classicalKeyAlgorithm(v.publicKey),
          role: 'DOCUMENT_SIGNATURE',
          signature: () => sign1SignatureValue(value.COSE),
          cover: classical.cover,
        },
        {
          algorithm: classicalKeyAlgorithm(trust.issuerPublicKey),
          role: 'MDOC_STATUS',
          // JOSE: the base64url-decoded signature of the compact status token.
          signature: () =>
            Buffer.from(value.CredentialStatusList.toString('utf8').split('.')[2], 'base64url'),
        },
        ...activationSignatures.map((entry) => ({ ...entry, cover: classical.cover })),
        ...classical.signatures,
      ],
      { at: knowledgeTime, policy: s2 },
    ),
    credentialLogClassicalFailure(v.classicalLog, {
      at: knowledgeTime,
      policy: s2,
      cover: classical.cover,
    }),
  ].filter(Boolean);
  const classicalFailure =
    classicalFailures.find((error) => error.overall === 'UNSUPPORTED') ?? classicalFailures[0];
  if (classicalFailure) throw classicalFailure;
  if (activationGap) throw activationGap;
  if (classical.timestampExpired) throw classical.timestampExpired;
  return {
    ...(executionResult ? { execution: executionResult } : {}),
    profile: plan.profile,
    signerCredential: 'MDOC',
    mdocProfile: v.mdocProfile,
    mdocProfileClass: v.mdocProfileClass,
    legacyClassical: v.legacyClassical,
    satisfiesSelectedPolicy: v.satisfiesSelectedPolicy,
    credentialAlgorithmAssurance: v.credentialAlgorithmAssurance,
    holderKeyCustody: v.holderKeyCustody,
    documentAlgorithm:
      v.publicKey.asymmetricKeyType === 'ec' ? 'ES256' : v.publicKey.asymmetricKeyType,
    documentKeyMode: v.documentKeyMode,
    documentAlgorithmAssurance:
      v.documentKeyMode === 'INDEPENDENT_PQ' ? 'POST_QUANTUM' : 'CLASSICAL',
    holderKeyAssurance: v.claims.key_admission.assurance,
    documentKeyAssurance:
      v.documentKeyMode === 'DEVICE_KEY'
        ? v.claims.key_admission.keyAssurance
        : passkey
          ? v.claims.passkey_binding.keyAssurance.level
          : 'KAL1',
    cryptographicValidity: 'VALID',
    credentialTrust: 'VALID',
    activation: 'EVIDENCE_VERIFIED',
    activationCredential,
    ...activationResultFields(activated),
    ...(signatureCounters ? { signatureCounters } : {}),
    status: 'GOOD',
    time: 'DECLARED_EXECUTION_TIME',
    coverage: 'COSE_PAYLOAD',
    closure: 'COMPLETE',
    overall: missingTime ? 'INDETERMINATE' : 'VALID_UNDER_POLICY',
    reason: missingTime
      ? 'TRUSTED_TIME_EVIDENCE_REQUIRED'
      : 'ALL_SELECTED_POLICY_REQUIREMENTS_SATISFIED',
    stateTime: at,
    knowledgeTime,
    ...documentResult,
  };
}
