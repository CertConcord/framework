import { createPrivateKey } from 'node:crypto';
import {
  assessIdentityStatus,
  identityCredentialBinding,
  requireFreshIdentityAssessment,
} from './identity.mjs';
import {
  identityClaimPaths,
  identityProfileHash,
  requestedNamespaces,
  validateIdentityClaims,
} from './identity-profiles.mjs';
import { b64u, random, now, unb64u, equal, H, requireThat } from './core.mjs';
import { annexCRequest, annexCVerify, mdocActivationPresentation, NAMESPACE } from './mdoc.mjs';
import { thumbprint } from './jose.mjs';
import { constrainedStatus, verifyX5C, examineStatusList } from './openid.mjs';
import {
  constraintsOnly,
  faultHold,
  noteFaults,
  reportingConstraintsAsync,
} from './no-revocation.mjs';
import { statusURIAllowed } from './status-uri.mjs';
import { StatusTokenCache, assessStatus } from './status-cache.mjs';
import { requireGoodStatus } from './status-result.mjs';

function plain(v) {
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [k, plain(x)]));
  if (Array.isArray(v)) return v.map(plain);
  return v;
}

// Platform origin and authenticated browser session are supplied by the host boundary.
export class AnnexCVerifier {
  constructor({ journal, privateKey, certificate, issuerRegistry, trustRoots }) {
    Object.assign(this, { journal, privateKey, certificate, issuerRegistry, trustRoots });
    this.statusCache = new StatusTokenCache();
  }
  request({
    sessionID,
    origin,
    issuerID,
    identityIssuerID,
    requestBindingHash,
    activationHash,
    displayText,
    claims,
    docType,
    namespace = NAMESPACE,
  }) {
    issuerID = identityIssuerID ?? issuerID;
    const issuer = this.issuerRegistry.get(issuerID),
      identity = identityIssuerID && issuer?.identityProfile;
    let claimPaths;
    requireThat(
      issuer &&
        typeof sessionID === 'string' &&
        (identity ? requestBindingHash?.length === 64 : activationHash?.length === 64),
      'ANNEX_C_REQUEST_POLICY',
    );
    if (identity) {
      requireThat(typeof issuer.validateIdentityStatus === 'function', 'IDENTITY_ISSUER_POLICY');
      docType = identity.docType;
      namespace = identity.namespace;
      claimPaths = identityClaimPaths(identity, claims);
    }
    const session = annexCRequest({
      origin,
      readerKey: this.privateKey,
      readerCertificate: this.certificate,
      requested: claimPaths
        ? requestedNamespaces(claimPaths)
        : new Map([[namespace, [...new Set(identity ? claims : [...claims, 'issuer', 'status'])]]]),
      activationHash,
      displayText,
      ...(docType ? { docType } : {}),
    });
    const id = b64u(random());
    this.journal.put('annex-c', id, {
      ...session,
      requested: claims,
      namespace,
      privateKey: session.privateKey.export({ type: 'pkcs8', format: 'der' }),
      issuerID,
      sessionID,
      expiresAt: now() + 120,
      status: 'REQUESTED',
      ...(identity
        ? {
            identityIssuerID,
            requestBindingHash,
            claimPaths,
            identityProfileHash: identityProfileHash(identity),
          }
        : {}),
    });
    return { id, request: session.request };
  }
  // `refreshStatus` requests a new status token instead of using a held one. It defaults to true
  // for an activation, whose result becomes signing evidence.
  async response(id, response, options) {
    const { row, answered, qualification } = await reportingConstraintsAsync((hold) =>
      this.#presented(id, response, options, hold),
    );
    this.journal.put(
      'annex-c',
      id,
      { ...answered, status: 'COMPLETED', result: qualification },
      row.revision,
    );
    return qualification;
  }
  async #presented(id, response, { sessionID, origin, refreshStatus }, hold) {
    const row = this.journal.get('annex-c', id),
      r = row?.value;
    requireThat(
      r &&
        r.status === 'REQUESTED' &&
        r.sessionID === sessionID &&
        r.origin === origin &&
        r.expiresAt > now(),
      'ANNEX_C_SESSION',
    );
    const issuer = this.issuerRegistry.get(r.issuerID);
    requireThat(issuer, 'ANNEX_C_ISSUER');
    if (r.identityIssuerID)
      requireThat(
        equal(r.identityProfileHash, identityProfileHash(issuer.identityProfile)),
        'IDENTITY_ISSUER_POLICY',
      );
    const chain = faultHold();
    verifyX5C(
      { x5c: [issuer.certificate.toString('base64')] },
      this.trustRoots,
      { expectedLeaf: issuer.certificate },
      constraintsOnly(chain.hold),
    );
    noteFaults(hold, chain.faults);
    const result = await annexCVerify(
      response,
      {
        ...r,
        requested: r.claimPaths
          ? requestedNamespaces(r.claimPaths)
          : new Map([
              [
                r.namespace,
                [
                  ...new Set(
                    r.identityIssuerID ? r.requested : [...r.requested, 'issuer', 'status'],
                  ),
                ],
              ],
            ]),
        privateKey: createPrivateKey({ key: r.privateKey, format: 'der', type: 'pkcs8' }),
      },
      {
        issuerKey: issuer.publicKey,
        certificate: issuer.certificate,
        certificateProfile: r.identityIssuerID
          ? issuer.identityProfile.certificateProfile
          : issuer.certificateProfile,
      },
      hold,
    );
    const claims = plain(result.claims.get(r.namespace) ?? new Map());
    const namespaces = r.identityIssuerID
      ? plain(validateIdentityClaims(issuer.identityProfile, result.claims, r.claimPaths))
      : undefined;
    let statusEvidenceHash, statusAssessment;
    if (r.identityIssuerID) {
      const at = now(),
        binding = identityCredentialBinding({
          mso: result.mso,
          issuerAuthBytes: result.issuerAuthBytes,
          holderThumbprint: thumbprint(result.holderJWK),
        });
      const status = await issuer.validateIdentityStatus({
        claims,
        namespaces,
        at,
        certificate: issuer.certificate,
        credential: binding,
      });
      statusAssessment = assessIdentityStatus(
        status,
        issuer.identityProfile,
        result.mso,
        at,
        binding,
      );
      statusEvidenceHash = H('IdentityStatusAssessment', statusAssessment);
    } else {
      const status = claims.status?.status_list;
      requireThat(
        claims.issuer === r.issuerID &&
          statusURIAllowed(status?.uri, {
            issuer: r.issuerID,
            statusURI: issuer.statusURI,
            acceptStatusURI: issuer.acceptStatusURI,
          }),
        'ANNEX_C_ISSUER_STATUS',
      );
      const assessment = await assessStatus(this.statusCache, {
        issuer: r.issuerID,
        uri: status.uri,
        refresh: refreshStatus ?? r.activationHash?.length > 0,
        retrieve: (options) => issuer.fetchStatus(status.uri, options),
        verify: (statusToken) =>
          constrainedStatus(
            examineStatusList(statusToken, {
              publicKey: issuer.publicKey,
              uri: status.uri,
              index: status.idx,
            }),
            chain.faults,
          ),
      });
      requireGoodStatus(assessment);
    }
    const qualification = {
      format: 'mso_mdoc',
      claims,
      holderThumbprint: thumbprint(result.holderJWK),
      activationHash: r.activationHash ?? Buffer.alloc(0),
      evidenceHash: H('AnnexCPresentation', { request: r.request, response, origin }),
      state: 'PRESENTED',
      // An activation keeps its retained form; the ECP does not carry the HPKE envelope.
      ...(r.activationHash && !r.identityIssuerID
        ? {
            presentation: mdocActivationPresentation(result.response, {
              transcript: {
                transport: 'ISO_18013_7_ANNEX_C',
                encryptionInfo: r.request.encryptionInfo,
                origin,
              },
              namespace: r.namespace,
            }),
          }
        : {}),
      ...(r.identityIssuerID
        ? {
            issuerID: r.issuerID,
            docType: r.docType,
            namespace: r.namespace,
            namespaces,
            identityProfileHash: r.identityProfileHash,
            requestBindingHash: r.requestBindingHash,
            statusEvidenceHash,
            statusAssessment,
          }
        : {}),
    };
    // The one-time HPKE recipient key has served its purpose once the row leaves REQUESTED.
    const answered = { ...r };
    delete answered.privateKey;
    return { row, answered, qualification };
  }
  consumeQualification(id, { sessionID, activationHash }) {
    const row = this.journal.get('annex-c', id),
      r = row?.value;
    requireThat(
      r &&
        r.status === 'COMPLETED' &&
        r.sessionID === sessionID &&
        r.expiresAt > now() &&
        equal(r.activationHash, activationHash),
      'QUALIFICATION_BINDING',
    );
    this.journal.put('annex-c', id, { ...r, status: 'CONSUMED' }, row.revision);
    return r.result;
  }
  consumeIdentity(id, { sessionID, requestBindingHash }) {
    const row = this.journal.get('annex-c', id),
      r = row?.value;
    requireThat(
      r?.identityIssuerID &&
        r.status === 'COMPLETED' &&
        r.sessionID === sessionID &&
        r.expiresAt > now() &&
        equal(r.requestBindingHash, requestBindingHash),
      'IDENTITY_PRESENTATION_BINDING',
    );
    requireThat(
      equal(
        r.identityProfileHash,
        identityProfileHash(this.issuerRegistry.get(r.issuerID)?.identityProfile),
      ),
      'IDENTITY_ISSUER_POLICY',
    );
    requireFreshIdentityAssessment(r.result.statusAssessment);
    this.journal.put('annex-c', id, { ...r, status: 'CONSUMED' }, row.revision);
    return r.result;
  }
  // Retention. Every use of a row requires it to be unexpired, so a row and the verified result
  // it holds are deleted once it has expired.
  purge({ at = now(), limit = 1000 } = {}) {
    requireThat(
      Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(limit) && limit > 0,
      'RETENTION_PARAMETERS',
    );
    let count = 0;
    for (const { id } of this.journal.list('annex-c')) {
      if (count === limit) break;
      this.journal.transaction(() => {
        const row = this.journal.get('annex-c', id);
        if (!row || !(row.value.expiresAt <= at)) return;
        this.journal.delete('annex-c', id, row.revision);
        count++;
      });
    }
    return { deleted: count ? { 'annex-c': count } : {} };
  }
}
