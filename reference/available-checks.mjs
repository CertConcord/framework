import {
  decodeCBOR,
  requireThat,
  H,
  certificateFromDER,
  publicFromDER,
  equal,
  now,
  sha512,
  keyID,
  spki,
  dcbor,
} from './core.mjs';
import {
  verifyMdocDocument,
  personalMdocCertificateProfile,
  personalMdocFacts,
  SIGNER_DOCTYPE,
  SIGNER_NAMESPACE,
} from './signer-mdoc.mjs';
import {
  documentTimestampImprint,
  verifyOrganizationAuthorizationBinding,
} from './document-evidence.mjs';
import { readControl, evaluateStatus, validateActivation } from './state.mjs';
import { issuingRoot, verifyCMS, parseCertificate, OID } from './pki.mjs';
import {
  classicalAlgorithmFailure,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
} from './classical-deadline.mjs';
import { inspectIssuerSigned, verifyIssuerSigned } from './mdoc.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import {
  notingRevocation,
  readTimestampOutsideProfile,
  verifyTimestampToken,
} from './timestamp.mjs';
import {
  requireAuthority,
  AuthorityError,
  statusAuthorityQueries,
  copyRevocationProbe,
} from './authority-history.mjs';
import { snapshotIssuanceScope, issuanceAuthorityScope } from './enrollment-scope.mjs';
import {
  deferredActivationOutcome,
  isDeferredActivation,
  organizationActivationBody,
  verifyActivationEvidence,
} from './activation-evidence.mjs';
import {
  VerificationError,
  VerificationEvaluation,
  isReportedLast,
  evaluatedCheck,
  evaluatedTimestampMark,
} from './verification-result.mjs';
import { snapshotTrust } from './sdk/trust-snapshot.mjs';
import { faultHold } from './no-revocation.mjs';

export function protectedAuthorityResolver(resolver) {
  return typeof resolver === 'function'
    ? (query) => resolver(copyRevocationProbe(query, snapshotTrust(query)))
    : resolver;
}

// This bounded scan is used only after a selected flat plan cannot complete.
// It reuses the selected primitives and every authority query the available leaves
// support, returns no permission or credential facts, and never invents missing
// content or trust. An unsigned plan or schema-version change does not skip it.
export function availableChecks(
  format,
  values,
  trust,
  evaluation,
  imprintComplete,
  missingTypes = [],
) {
  const resolver = protectedAuthorityResolver(trust.authorityResolver);
  const authorityResolver =
    evaluation instanceof VerificationEvaluation ? evaluation.authority(resolver) : resolver;
  const failures = [],
    last = [],
    controls = {};
  const check = (dimension, callback) => {
    try {
      return evaluatedCheck(evaluation, dimension, callback);
    } catch (error) {
      // A certificate that contradicts itself about revocation does not hide a revocation, and a
      // path constraint that is not processed hides nothing.
      (isReportedLast(error?.code) ? last : failures).push(error);
      return undefined;
    }
  };
  const safe = (callback) => {
    try {
      return callback();
    } catch {
      return undefined;
    }
  };
  // The certificates whose faults the complete check reports last.
  const { hold, faults } = faultHold();
  if (format === 'CMS' && values.Certificate)
    safe(() => {
      const signer = parseCertificate(values.Certificate, { deferUnsupported: true });
      if (signer.algorithm === OID.mtc)
        hold(signer.extensions, 'MTC', { malformed: 'MTC_CERTIFICATE_PROFILE', place: 'LEAF' });
      else hold(signer.extensions, 'TARGET', { place: 'LEAF' });
    });
  if (format === 'MDOC' && values.PersonalMdoc && trust.issuerCertificate)
    safe(() => {
      const leaf = certificateFromDER(trust.issuerCertificate),
        // This only selects the root whose extensions are read. It accepts nothing, so a signature
        // with a point of small order selects it too and does not hide a fault of the root.
        root = issuingRoot(
          leaf,
          trust.issuerRoots ?? [],
          (candidate) => leaf.issuer === candidate.subject,
          (certificate, key) => certificate.verify(key),
        );
      for (const certificate of root ? [leaf, root] : [leaf])
        hold(parseCertificate(certificate.raw, { deferUnsupported: true }).extensions, 'X5C', {
          place: certificate === leaf ? 'LEAF' : undefined,
        });
    });
  if (values.DocumentTimestamp && trust.timestamp?.certificate)
    safe(() => {
      const { extensions } = parseCertificate(trust.timestamp.certificate, {
        deferUnsupported: true,
      });
      hold(extensions, 'TSA', { place: 'LEAF' });
    });
  for (const fault of faults)
    check(fault.dimension, () => {
      throw fault;
    });
  for (const [type, certificate, dimension] of [
    ['RegistrationAuthorization', trust.raCertificate, 'integrity'],
    ['OperationPermit', trust.permitCertificate, 'integrity'],
    ['ExecutionReceipt', trust.receiptCertificate, 'integrity'],
    ['CertificateStatus', trust.statusCertificate, 'status'],
    ['CredentialSeal', trust.sealCertificate, 'integrity'],
  ])
    if (values[type] && certificate)
      controls[type] = check(dimension, () =>
        readControl(
          values[type],
          type === 'CredentialSeal' ? 'MdocCredentialSeal' : type,
          certificate,
        ),
      );
  const sim = values.SIM && check('integrity', () => decodeCBOR(values.SIM));
  const policy =
    values.SignaturePolicy && check('integrity', () => decodeCBOR(values.SignaturePolicy));
  let organizationAuthority;
  if (sim && values.OrganizationAuthorization) {
    organizationAuthority = trust.organizationAuthorities?.find((entry) =>
      equal(entry.organizationID, sim.subjectID),
    );
    if (organizationAuthority?.certificate)
      controls.OrganizationAuthorization = check('integrity', () =>
        readControl(
          values.OrganizationAuthorization,
          'OrganizationAuthorization',
          organizationAuthority.certificate,
        ),
      );
    if (values.OrganizationAuthorizationStatus && organizationAuthority?.statusCertificate)
      controls.OrganizationAuthorizationStatus = check('status', () =>
        readControl(
          values.OrganizationAuthorizationStatus,
          'OrganizationAuthorizationStatus',
          organizationAuthority.statusCertificate,
        ),
      );
  }
  let signedDocument, credentialBinding, personalMdoc;
  if (format === 'CMS' && values.CMS && values.Certificate && values.Document) {
    signedDocument = check('integrity', () =>
      verifyCMS(values.CMS, {
        content: values.Document,
        expectedCertificate: values.Certificate,
        ...(sim && policy
          ? {
              context: {
                schemaVersion: 1,
                trustDomainID: trust.trustDomainID,
                profileID: sim.profileID,
                container: sim.container,
                adapterID: sim.adapterID,
              },
              simHash: H('SIM', sim),
              policyHash: H('SignaturePolicy', policy),
            }
          : {}),
      }),
    );
    if (signedDocument) credentialBinding = signedDocument.cert;
  }
  if (format === 'MDOC' && values.PersonalMdoc) {
    // Receipt time is unavailable until its operation tuple has been bound.
    // Reuse the component's no-time facts without granting credential acceptance.
    const credential = check('integrity', () =>
      inspectIssuerSigned(values.PersonalMdoc, {
        issuerKey: trust.issuerPublicKey,
        certificate: trust.issuerCertificate,
        docType: trust.docType ?? SIGNER_DOCTYPE,
        allowPartial: false,
      }),
    );
    if (credential) {
      const claims = credential.claims.get(SIGNER_NAMESPACE);
      personalMdoc = check('integrity', () =>
        personalMdocFacts(
          values.PersonalMdoc,
          {
            claims: Object.fromEntries(
              ['qualification', 'device_binding_id', 'binding_epoch'].map((name) => [
                name,
                claims?.get(name),
              ]),
            ),
            holderPublicKey: credential.holderPublicKey,
          },
          trust,
        ),
      );
    }
    if (credential && values.COSE && values.Document && sim && policy) {
      credentialBinding = check('integrity', () => ({
        publicKey: publicFromDER(credential.claims.get(SIGNER_NAMESPACE).get('signing_key')),
        certificateID: H('MdocIssuerAuth', credential.issuerAuthBytes),
        representationHash: sha512(values.PersonalMdoc),
      }));
      if (credentialBinding)
        signedDocument = check('integrity', () =>
          verifyMdocDocument(values.COSE, values.Document, {
            credential: values.PersonalMdoc,
            publicKey: credentialBinding.publicKey,
            context: {
              schemaVersion: 1,
              trustDomainID: trust.trustDomainID,
              profileID: sim.profileID,
              container: 'COSE',
              adapterID: sim.adapterID,
              credentialType: 'MDOC',
            },
            simHash: H('SIM', sim),
            policyHash: H('SignaturePolicy', policy),
          }),
        );
    }
  }
  if (values.DocumentTimestamp && trust.timestamp?.certificate) {
    // A timestamp's embedded CMS mathematics can be assessed without inventing
    // a missing covered leaf. Its request imprint is checked only with closure.
    const checkToken = (callback) =>
      check('time', () =>
        notingRevocation(values.DocumentTimestamp, evaluatedTimestampMark(evaluation), callback),
      );
    const math = checkToken(() => {
      const profile = trust.timestamp.signatureProfile ?? 'CERTCONCORD-PQ';
      requireThat(
        ['CERTCONCORD-PQ', 'EXTERNAL-RFC3161'].includes(profile),
        'TSA_SIGNATURE_PROFILE',
      );
      if (profile === 'EXTERNAL-RFC3161')
        return verifyExternalCMS(values.DocumentTimestamp, {
          certificate: trust.timestamp.certificate,
          expectedContentType: OID.tstInfo,
        });
      try {
        return verifyCMS(values.DocumentTimestamp, {
          expectedCertificate: trust.timestamp.certificate,
          expectedContentType: OID.tstInfo,
          refuseClassicalSigner: true,
        });
      } catch (error) {
        // A token outside the closed CMS profile is classified by verifyTimestampToken.
        return readTimestampOutsideProfile(
          error,
          values.DocumentTimestamp,
          trust.timestamp.certificate,
        );
      }
    });
    if (math && imprintComplete)
      checkToken(() =>
        verifyTimestampToken(
          values.DocumentTimestamp,
          {
            ...trust.timestamp,
            imprint: documentTimestampImprint(
              format,
              Object.entries(values).map(([type, payload]) => ({ type, payload })),
            ),
            at: trust.knowledgeTime ?? now(),
            maxFutureSkew: 0,
          },
          undefined,
          { policy: classicalDeadlinePolicy(trust) },
        ),
      );
    // The signature of the token has been checked above, so its algorithm can be judged. Its
    // deadline is not: whether the token is covered depends on the complete package.
    if (math)
      check('integrity', () => {
        const { publicKey } = parseCertificate(trust.timestamp.certificate, {
            deferUnsupported: true,
          }),
          failure =
            publicKey &&
            classicalAlgorithmFailure([{ algorithm: classicalKeyAlgorithm(publicKey) }]);
        if (failure) throw failure;
      });
  }
  const receipt = controls.ExecutionReceipt;
  const permit = controls.OperationPermit;
  // A valid receipt signature alone supplies no operation time for this document.
  // Require the original signed message and the complete selected binding tuple.
  const boundReceipt =
    sim &&
    policy &&
    receipt &&
    permit &&
    signedDocument &&
    credentialBinding &&
    check('authorization', () => {
      const activation = permit.activation,
        prefix = format === 'CMS' ? 'ECP_' : 'MDOC_ECP_',
        at = receipt.executedAt;
      requireThat(
        equal(credentialBinding.certificateID, sim.certificateID) &&
          equal(credentialBinding.representationHash, sim.certificateRepresentationHash) &&
          equal(keyID(credentialBinding.publicKey), sim.keyID),
        prefix + 'CERTIFICATE_BINDING',
      );
      for (const field of [
        'trustDomainID',
        'transactionID',
        'keyID',
        'certificateID',
        'certificateRepresentationHash',
        'policyHash',
      ])
        requireThat(equal(sim[field], activation[field]), prefix + 'SIM_ACTIVATION');
      requireThat(
        Number.isSafeInteger(at) &&
          at >= 0 &&
          at <= (trust.knowledgeTime ?? now()) &&
          sim.issuedAt <= at &&
          sim.expiresAt > at &&
          sim.origin === activation.origin &&
          activation.tbsKind === (format === 'CMS' ? 'CMS_SIGNED_ATTRS_DER' : 'ADAPTER_MESSAGE') &&
          equal(activation.simHash, H('SIM', sim)),
        prefix + 'ACTIVATION_CONTEXT',
      );
      const activationHash = validateActivation(activation, {
        tbs: signedDocument.tbs,
        publicKey: credentialBinding.publicKey,
        audience: policy.audience,
        at,
        maxLifetime: policy.maxActivationLifetime,
      });
      requireThat(
        permit.proofMode === policy.activationMode &&
          permit.issuedAt <= at &&
          permit.expiresAt > at &&
          permit.expiresAt <= activation.expiresAt &&
          Buffer.isBuffer(permit.activationEvidenceHash) &&
          permit.activationEvidenceHash.length === 64,
        prefix + 'PERMIT',
      );
      requireThat(
        equal(receipt.operationID, activation.operationID) &&
          equal(receipt.activationHash, activationHash) &&
          equal(receipt.permitHash, sha512(values.OperationPermit)) &&
          equal(receipt.keyID, sim.keyID) &&
          equal(receipt.tbsHash, sha512(signedDocument.tbs)) &&
          equal(receipt.signatureHash, sha512(signedDocument.signature)) &&
          typeof receipt.provider === 'string',
        format === 'CMS' ? 'ECP_EXECUTION_RECEIPT' : 'MDOC_ECP_RECEIPT',
      );
      return true;
    });
  // The activation body is checked whenever the permit is authenticated, so a broken or
  // undefined body is reported even while another selected leaf is missing. Any body under a
  // proofMode without a defined body is UNSUPPORTED, and missing verifier configuration is
  // INDETERMINATE; both are recorded after every other available check. A malformed body
  // or a body of the wrong kind is INVALID at once.
  let undefinedActivationBody;
  if (permit && policy)
    check('authorization', () => {
      const organization = organizationActivationBody(trust.expectedPolicy);
      if (organization) {
        if (values.ActivationEvidence)
          throw new VerificationError('ACTIVATION_EVIDENCE_DUPLICATE', 'INVALID', 'authorization');
      } else if (
        permit.proofMode === 'HUMAN_SESSION' ||
        permit.proofMode === 'WORKLOAD' ||
        values.ActivationEvidence
      ) {
        undefinedActivationBody = deferredActivationOutcome(permit, {
          present: !!values.ActivationEvidence,
        });
        if (undefinedActivationBody) return;
        const raw = values.PasskeyRawEvidence && decodeCBOR(values.PasskeyRawEvidence);
        const parent =
          raw && values.PasskeySigningBinding
            ? {
                registration: {
                  ...raw.registration,
                  publicKey: publicFromDER(raw.registration.publicKeyDER),
                },
                binding: decodeCBOR(values.PasskeySigningBinding),
              }
            : undefined;
        // A planned but missing passkey leaf is a missing dependency, not an absent parent.
        const passkeyLeafMissing =
          missingTypes.includes('PasskeyRawEvidence') ||
          missingTypes.includes('PasskeySigningBinding');
        if ((!raw && !passkeyLeafMissing) || parent)
          try {
            verifyActivationEvidence(values.ActivationEvidence, {
              permit,
              parent,
              policy: trust.expectedPolicy,
              format,
              qualificationIssuers: trust.qualificationIssuers,
              personalMdoc,
            });
          } catch (error) {
            // Missing verifier configuration and a credential algorithm that is not supported
            // rank with the other deferred outcomes.
            if (!isDeferredActivation(error)) throw error;
            undefinedActivationBody = error;
          }
      }
    });
  if (boundReceipt && format === 'MDOC')
    check('integrity', () =>
      verifyIssuerSigned(values.PersonalMdoc, {
        issuerKey: trust.issuerPublicKey,
        certificate: trust.issuerCertificate,
        docType: trust.docType ?? SIGNER_DOCTYPE,
        certificateProfile: personalMdocCertificateProfile(
          trust.issuerPublicKey,
          trust.certificateProfile,
        ),
        at: receipt.executedAt,
        allowPartial: false,
      }),
    );
  if (boundReceipt && (controls.CertificateStatus || controls.OrganizationAuthorizationStatus)) {
    const knowledgeTime = trust.knowledgeTime ?? now();
    const scope = check('authorization', () => {
      const selected = snapshotIssuanceScope(trust.issuanceScope);
      requireThat(
        equal(selected.trustDomainID, trust.trustDomainID) &&
          equal(sim.trustDomainID, trust.trustDomainID) &&
          equal(H('SignaturePolicy', policy), H('SignaturePolicy', trust.expectedPolicy)) &&
          equal(sim.policyHash, H('SignaturePolicy', policy)) &&
          policy.allowedProfiles.includes(sim.profileID),
        'ECP_POLICY_AUTHORITY',
      );
      requireThat(
        Number.isSafeInteger(knowledgeTime) &&
          knowledgeTime >= 0 &&
          Number.isSafeInteger(receipt.executedAt) &&
          receipt.executedAt >= 0 &&
          receipt.executedAt <= knowledgeTime,
        'ECP_ACTIVATION_CONTEXT',
      );
      const scope = {
        trustDomainID: trust.trustDomainID,
        profileID: sim.profileID,
        issuerID: selected.issuerID,
        representation: selected.representation,
      };
      requireAuthority(authorityResolver, {
        certificate: trust.receiptCertificate,
        role: 'RECEIPT_AUTHORITY',
        scope,
        stateTime: receipt.executedAt,
        knowledgeTime,
      });
      return scope;
    });
    const statusCheck = (statement, certificate, kind, prefix, binding) =>
      check('status', () => {
        binding();
        // Only authenticated, presently known authority statements may establish
        // revocation. A pin or self-declared status signer is not admission, and a
        // self-declared publication time does not bound the signer's compromise.
        for (const query of statusAuthorityQueries(
          certificate,
          scope,
          statement.publishedAt,
          knowledgeTime,
          trust.statusExistenceUpperBound ?? knowledgeTime,
        ))
          requireAuthority(authorityResolver, query);
        const result = evaluateStatus(statement, {
          stateTime: receipt.executedAt,
          knowledgeTime,
          scope: kind,
        });
        if (result.overall !== 'VALID')
          throw new AuthorityError({ ...result, reason: prefix + result.reason });
      });
    if (scope && controls.CertificateStatus && values.Certificate)
      statusCheck(
        controls.CertificateStatus,
        trust.statusCertificate,
        'CERTIFICATE',
        'ECP_',
        () => {
          const cert = parseCertificate(values.Certificate);
          requireThat(
            equal(controls.CertificateStatus.certificateID, cert.certificateID) &&
              equal(controls.CertificateStatus.trustDomainID, trust.trustDomainID),
            'ECP_STATUS_BINDING',
          );
        },
      );
    const boundOrganization =
      scope &&
      controls.OrganizationAuthorization &&
      check('authorization', () => {
        requireThat(
          policy.documentEvidence?.organizationAuthorization === true,
          'DOCUMENT_ORGANIZATION_PURPOSE',
        );
        verifyOrganizationAuthorizationBinding(controls.OrganizationAuthorization, {
          raw: values.OrganizationAuthorization,
          sim,
          activation: permit.activation,
          permit,
          receipt,
        });
        return true;
      });
    if (boundOrganization && controls.OrganizationAuthorizationStatus)
      statusCheck(
        controls.OrganizationAuthorizationStatus,
        organizationAuthority.statusCertificate,
        'ORGANIZATION_AUTHORIZATION',
        'DOCUMENT_ORGANIZATION_',
        () => {
          const statement = controls.OrganizationAuthorizationStatus;
          requireThat(
            equal(statement.authorizationID, controls.OrganizationAuthorization.authorizationID) &&
              equal(statement.authorizationHash, sha512(values.OrganizationAuthorization)) &&
              equal(statement.trustDomainID, trust.trustDomainID),
            'DOCUMENT_ORGANIZATION_STATUS_BINDING',
          );
        },
      );
  }
  // The remaining authority queries the available leaves support. They run after every
  // check above, so an earlier established failure keeps its reason. A query runs only
  // when its signed leaf is authenticated and its scope agrees with the relying-party
  // selection; a disagreement is left to the complete path and nothing is guessed.
  const knowledgeTime = trust.knowledgeTime ?? now();
  const selected = safe(() => snapshotIssuanceScope(trust.issuanceScope));
  const registration = controls.RegistrationAuthorization;
  const registered =
    registration &&
    selected &&
    registration.schemaVersion === 2 &&
    Number.isSafeInteger(registration.issuedAt) &&
    registration.issuedAt >= 0 &&
    registration.issuedAt <= knowledgeTime &&
    safe(() => equal(dcbor(snapshotIssuanceScope(registration.issuanceScope)), dcbor(selected)));
  if (registered)
    check('qualification', () =>
      requireAuthority(authorityResolver, {
        certificate: trust.raCertificate,
        role: 'REGISTRATION_AUTHORITY',
        scope: issuanceAuthorityScope(registration),
        stateTime: registration.issuedAt,
        knowledgeTime,
      }),
    );
  if (format === 'CMS' && registered && values.Certificate) {
    const cert = safe(() => parseCertificate(values.Certificate));
    const representation = cert && (cert.algorithm === OID.mtc ? 'MTC' : 'X509');
    const issuerKey = representation === 'MTC' ? trust.mtc?.caPublicKey : trust.issuerPublicKey;
    if (
      issuerKey &&
      selected.representation === representation &&
      equal(selected.trustDomainID, trust.trustDomainID) &&
      safe(() => equal(selected.issuerKeyID, keyID(issuerKey)))
    )
      check('issuerTrust', () =>
        requireAuthority(authorityResolver, {
          ...(trust.issuerCertificate
            ? { certificate: trust.issuerCertificate }
            : { publicKeyDER: spki(issuerKey) }),
          role: 'ISSUER',
          scope: {
            trustDomainID: trust.trustDomainID,
            issuerID: selected.issuerID,
            representation,
            profileID: registration.profileID,
          },
          stateTime: registration.issuedAt,
          knowledgeTime,
        }),
      );
  }
  // The operation's permit and receipt authorities, under the scope the selected issuance and
  // policy fix. A known revocation of either is established even while another leaf is absent.
  const operationScope =
    boundReceipt &&
    selected &&
    safe(() =>
      equal(selected.trustDomainID, trust.trustDomainID) &&
      equal(sim.trustDomainID, trust.trustDomainID) &&
      equal(H('SignaturePolicy', policy), H('SignaturePolicy', trust.expectedPolicy)) &&
      equal(sim.policyHash, H('SignaturePolicy', policy)) &&
      policy.allowedProfiles.includes(sim.profileID)
        ? {
            trustDomainID: trust.trustDomainID,
            profileID: sim.profileID,
            issuerID: selected.issuerID,
            representation: selected.representation,
          }
        : undefined,
    );
  if (operationScope)
    for (const [role, certificate] of [
      ['PERMIT_AUTHORITY', trust.permitCertificate],
      // The status branch above has already resolved the receipt authority.
      ...(controls.CertificateStatus || controls.OrganizationAuthorizationStatus
        ? []
        : [['RECEIPT_AUTHORITY', trust.receiptCertificate]]),
    ])
      check('authorization', () =>
        requireAuthority(authorityResolver, {
          certificate,
          role,
          scope: operationScope,
          stateTime: receipt.executedAt,
          knowledgeTime,
        }),
      );
  if (undefinedActivationBody)
    check('authorization', () => {
      throw undefinedActivationBody;
    });
  return [...failures, ...last];
}
