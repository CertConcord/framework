import { types } from 'node:util';
import {
  evaluateSignedDocument,
  isLegacyClassicalProfile,
  BASE_PROFILE,
} from './vendor/mdoc-signing/base.mjs';
import {
  evaluatePresentedSignedDocument,
  verifyHolderAuthentication,
} from './vendor/mdoc-signing/holder-auth.mjs';
import { requireThat, validationFailure } from './vendor/mdoc-signing/errors.mjs';
import { nativeUint8Copy } from './vendor/mdoc-signing/native-bytes.mjs';
import { verifyStatusList } from './openid.mjs';
import { verifyMdocStatusList } from './mdoc.mjs';
import { decodeJWS } from './jose.mjs';
import { decodeJSON } from './json.mjs';
import { decode, get, sign1SignatureValue } from './cose.mjs';
import { parseDER, certificateFromDER, ProtocolError, PublicKeyAlgorithmError } from './core.mjs';
import { certificateValidity } from './pki.mjs';
import {
  classicalDeadlineFailure,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  classicalSignatureCounts,
  signatureValueHash,
} from './classical-deadline.mjs';

/** The selected native mdoc suite of the mdoc-signing component. */
export const MDOC_SIGNING_V3_PROFILE = BASE_PROFILE;
/** Historical v2 profiles, reachable only under an explicit Boolean allowLegacyClassical. */
export const MDOC_SIGNING_LEGACY_PROFILES = Object.freeze([
  'MDOC-SIGNING-PERSON-PQ-v2',
  'MDOC-SIGNING-PERSON-DEVICE-v2',
  'MDOC-SIGNING-PERSON-ASSOCIATED-v2',
]);
/** ISO/IEC 18013-5 document-signing key purpose, required of the v3 signer certificate. */
const DOCUMENT_SIGNING_EKU = '1.0.18013.5.1.2';
const legacyModes = Object.freeze({
  'MDOC-SIGNING-PERSON-PQ-v2': 'INDEPENDENT_PQ',
  'MDOC-SIGNING-PERSON-DEVICE-v2': 'DEVICE_KEY',
  'MDOC-SIGNING-PERSON-ASSOCIATED-v2': 'PASSKEY_KEY',
});

const admitsAudience = (claims, audience) => {
  if (!Object.hasOwn(claims, 'aud')) return true;
  if (typeof audience !== 'string' || audience.length === 0) return false;
  const named = claims.aud;
  return typeof named === 'string'
    ? named === audience
    : Array.isArray(named) && named.length > 0 &&
        named.every((value) => typeof value === 'string') && named.includes(audience);
};

// The adapter admits only the exact DER of the signing leaf; a re-encodable variant, such
// as one with trailing bytes, is not the selected certificate.
const exactCertificate = (value) => {
  if (!types.isUint8Array(value)) return false;
  try {
    const bytes = nativeUint8Copy(value);
    return certificateFromDER(bytes).raw.equals(Buffer.from(bytes));
  } catch {
    return false;
  }
};

const statusResult = (status, reason, algorithm) => ({
  status,
  overall: {
    GOOD: 'VALID',
    REVOKED: 'INVALID',
    INVALID: 'INVALID',
    STALE: 'INDETERMINATE',
    MISSING: 'INDETERMINATE',
    UNKNOWN: 'INDETERMINATE',
    UNSUPPORTED: 'UNSUPPORTED',
  }[status],
  ...(reason ? { reason } : {}),
  ...(algorithm ? { algorithm } : {}),
});

// The v3 profile selects an ML-DSA-65 JWT status token under the admitted
// document signer. Its signed window covers only selected instants within it;
// the token does not establish pre-issuance status or replace issuer lifecycle policy.
// With `signingCertificate` (DER bytes of the document signing leaf, as the selected entry
// supplies), the authenticated iat must fall within that leaf's validity, [notBefore, notAfter).
/**
 * Verifies one selected v3 status token under the admitted issuer key.
 * The leaf-validity check on iat runs only when `signingCertificate` is given.
 * A token whose protected header carries `b64`, or whose claims carry `aud` that does not
 * name the selected `audience`, is INVALID; without a selected audience any `aud` is refused.
 */
export function verifyPqMdocStatusList(
  token,
  { publicKey, uri, index, at, stateTime, signingCertificate, audience } = {},
) {
  if (!Number.isSafeInteger(at) || at < 0 ||
      (stateTime !== undefined && (!Number.isSafeInteger(stateTime) || stateTime < 0 || stateTime > at)))
    return statusResult('INVALID', 'MDOC_STATUS_TIME');
  if (publicKey?.asymmetricKeyType !== 'ml-dsa-65')
    return statusResult('INVALID', 'MDOC_PQC_STATUS_KEY');
  if (token === undefined || token === null) return statusResult('MISSING', 'MDOC_STATUS_MISSING');
  const assessed = verifyStatusList(token, {
    publicKey, uri, index, at, strictZlibStream: true,
  });
  if (assessed.status === 'INVALID')
    return statusResult('INVALID',
      { STATUS_LIST_STREAM: 'MDOC_STATUS_INVALID', STATUS_LIST_TTL: 'MDOC_STATUS_TTL' }[assessed.reason] ??
        assessed.reason);
  try {
    const { header, payload } = decodeJWS(token);
    const claims = decodeJSON(payload);
    // The selected profile takes this spelling only.
    if (header.typ !== 'statuslist+jwt') return statusResult('INVALID', 'JWS_TYPE');
    if (
      header.alg !== 'ML-DSA-65' ||
      !Number.isSafeInteger(claims.ttl) ||
      claims.ttl <= 0 ||
      claims.ttl > 300 ||
      !Number.isSafeInteger(claims.iat + claims.ttl)
    )
      return statusResult('INVALID', 'MDOC_STATUS_TTL');
    // mdoc-signing pq-status-token: the selected token is always base64url-encoded, so a
    // protected b64 parameter is refused whatever its value, and an audience claim must name
    // the audience the relying party selected.
    if (Object.hasOwn(header, 'b64') || !admitsAudience(claims, audience))
      return statusResult('INVALID', 'MDOC_STATUS_INVALID');
    // mdoc-signing #55: a token issued outside its signing leaf's validity is INVALID, ahead of
    // any freshness result, so an expired TTL cannot turn it into STALE.
    if (signingCertificate !== undefined) {
      if (!exactCertificate(signingCertificate)) return statusResult('INVALID', 'MDOC_STATUS_INVALID');
      const { notBefore, notAfter } = certificateValidity(nativeUint8Copy(signingCertificate));
      if (
        !Number.isSafeInteger(claims.iat) ||
        claims.iat < notBefore ||
        claims.iat >= notAfter
      )
        return statusResult('INVALID', 'MDOC_STATUS_INVALID');
    }
    // nbf limits when this signed JWT may be processed at knowledge time. It is checked
    // before the TTL so a token that is both early and expired is INVALID, not STALE.
    if (claims.nbf !== undefined && at < claims.nbf)
      return statusResult('INVALID', 'MDOC_STATUS_INVALID');
    // A signed status bit cannot establish a current revocation result after the selected
    // token has gone stale. The generic status-list parser checks the bit before exp;
    // apply this PQ-only freshness rule after its signature and structural checks.
    if (assessed.status === 'REVOKED' && claims.exp <= at)
      return statusResult('STALE', 'STATUS_LIST_STALE');
    if ((assessed.status === 'GOOD' || assessed.status === 'REVOKED') &&
        claims.iat + claims.ttl <= at)
      return statusResult('STALE', 'MDOC_STATUS_TTL_EXPIRED');
    // The authenticated iat/exp interval covers the selected historical state.
    if ((assessed.status === 'GOOD' || assessed.status === 'REVOKED') &&
        stateTime !== undefined &&
        (claims.iat > stateTime || stateTime >= claims.exp))
      return statusResult('UNKNOWN', 'MDOC_STATUS_HISTORICAL_UNKNOWN');
    return statusResult(
      assessed.status,
      assessed.reason,
      assessed.status === 'GOOD' ? 'ML-DSA-65' : undefined,
    );
  } catch {
    return statusResult('INVALID', 'MDOC_STATUS_INVALID');
  }
}

/**
 * The status adapter given to the component's complete entry. v3 requires an
 * ML-DSA-65 token under the pinned issuer key; the ES256 adapter exists only for
 * an explicitly selected historical v2 profile. `statusURI` is the one list the credential must
 * name; for an issuer with further lists the relying party admits the URI with its own issuer
 * rule before passing it here.
 */
export function createMdocStatusResolver({ issuerKey, statusURI, statusAudience, legacy = false }) {
  const historical = legacy === true;
  return ({
    reference, evidence, stateTime, knowledgeTime: time, statusAlgorithm, certificate,
  }) => {
    if (statusAlgorithm !== (historical ? 'ES256' : 'ML-DSA-65') || reference.uri !== statusURI)
      return statusResult('INVALID', 'MDOC_STATUS_REFERENCE');
    if (!historical) {
      // The selected entry always supplies the exact signing leaf; without it the iat rule
      // cannot be applied, so a presented token is not accepted.
      if (evidence !== undefined && evidence !== null && !exactCertificate(certificate))
        return statusResult('INVALID', 'MDOC_STATUS_INVALID');
      return verifyPqMdocStatusList(evidence, {
        publicKey: issuerKey,
        uri: statusURI,
        index: reference.idx,
        at: time,
        stateTime,
        signingCertificate: certificate,
        audience: statusAudience,
      });
    }
    if (evidence === undefined || evidence === null)
      return statusResult('MISSING', 'MDOC_STATUS_MISSING');
    const assessed = verifyMdocStatusList(evidence, {
      publicKey: issuerKey,
      uri: statusURI,
      index: reference.idx,
      at: time,
      evaluateStatusList: verifyStatusList,
      allowLegacyClassical: true,
    });
    return statusResult(assessed.status, assessed.reason, assessed.algorithm);
  };
}

// Only outcomes classified by the component's own checks carry a typed verdict.
// A thrown object's fields, including `overall`, never select the result.
const failure = (error) => validationFailure(error) ?? { overall: 'INVALID', reason: 'MDOC_MALFORMED' };

// The certificates of the issuer path: the signer's and those that the credential carries. A
// credential or certificate that cannot be read here is left to the component.
function pathCertificates({ certificate, credential }) {
  const path = [certificate];
  try {
    const issuerAuth = get(decode(credential), 'issuerAuth'),
      chain = decode(issuerAuth[0]).get(33) ?? issuerAuth[1].get(33);
    path.push(...(Array.isArray(chain) ? chain : [chain]));
  } catch { /* The component reports the credential. */ }
  return path.flatMap((bytes) => {
    try { return [certificateFromDER(bytes).raw]; }
    catch { return []; }
  });
}
const ownedBytes = (value, code) => {
  requireThat(types.isUint8Array(value), code);
  return nativeUint8Copy(value);
};

// A historical v2 profile is selected only by the exact profile ID with Boolean true.
// An unselected or unknown profile is passed to the component unchanged: its complete
// entry checks issuerAuth, digests, document type, validity and the signed profile
// first and reports UNSUPPORTED/MDOC_PROFILE_UNSUPPORTED only after them (base.mjs).
const selectedLegacy = (profileID, allowLegacyClassical) =>
  allowLegacyClassical === true && isLegacyClassicalProfile(profileID);
// The component also knows post-quantum profiles that Framework does not select, such as
// MDOC-SIGNING-PERSON-PQ87-v1. Framework does not evaluate their status token, so the component
// receives this answer to finish its other checks, and the result is never VALID.
const unselectedProfileStatus = ({ statusAlgorithm }) =>
  statusResult('GOOD', undefined, statusAlgorithm);

/**
 * Complete native mdoc document verification through the mdoc-signing component:
 * credential, bounded PQ issuer path, explicit issuer authorization, status,
 * detached document signature and holder proof at the selected session.
 *
 * The selected suite is MDOC-SIGNING-PERSON-PQ-v3. Historical v2 profiles are
 * evaluated only with the exact profile ID and Boolean `allowLegacyClassical: true`;
 * their results carry `profileClass: 'LEGACY_CLASSICAL'` and
 * `satisfiesSelectedPolicy: false`. The v3 holder key is a software key: this
 * entry reports `holderKeyCustody: 'SOFTWARE'` and makes no hardware claim.
 */
export function evaluateMdocSigningDocument(input) {
  try {
    // Read caller fields inside the typed boundary: a throwing accessor yields
    // MDOC_MALFORMED, never a verdict carried by the thrown value.
    const source = input ?? {};
    const {
      document,
      signature,
      credential,
      deviceSigned,
      sessionTranscript,
      certificate,
      trustAnchorCertificate,
      stateTime,
      knowledgeTime,
      statusEvidence,
      statusURI,
      statusAudience,
      authorizeIssuer,
      authorizeStatusIssuer,
      documentKeyMode,
    } = source;
    // The profile and the historical selection are the caller's own fields only; an
    // inherited value selects nothing.
    const own = (name) => (Object.hasOwn(source, name) ? source[name] : undefined);
    // S2 configuration, read first: a configuration error is INVALID before any evidence.
    let s2;
    try {
      s2 = classicalDeadlinePolicy({
        classicalDeadlines: own('classicalDeadlines'),
        classicalCoverage: own('classicalCoverage'),
      });
    } catch {
      return { overall: 'INVALID', reason: 'CLASSICAL_DEADLINE_CONFIG' };
    }
    const profileID = own('profileID') ?? MDOC_SIGNING_V3_PROFILE;
    const legacy = selectedLegacy(profileID, own('allowLegacyClassical'));
    // v3 always requires INDEPENDENT_PQ; a different selection is refused by the
    // component as MDOC_PQC_DOCUMENT_KEY_REQUIRED. Each v2 profile fixes its mode.
    // A missing issuer policy is reported by the component in its own order.
    const mode =
      documentKeyMode ??
      (isLegacyClassicalProfile(profileID) ? legacyModes[profileID] : 'INDEPENDENT_PQ');
    const retained = {
      document: ownedBytes(document, 'MDOC_DOCUMENT_BYTES'),
      signature: ownedBytes(signature, 'MDOC_DOCUMENT_BYTES'),
      credential: ownedBytes(credential, 'MDOC_DOCUMENT_BYTES'),
      deviceSigned: ownedBytes(deviceSigned, 'MDOC_HOLDER_BYTES'),
      sessionTranscript: ownedBytes(sessionTranscript, 'MDOC_SESSION_TRANSCRIPT'),
      certificate: ownedBytes(certificate, 'MDOC_CERTIFICATE'),
      trustAnchorCertificate:
        trustAnchorCertificate === undefined
          ? undefined
          : ownedBytes(trustAnchorCertificate, 'MDOC_PQC_TRUST_PATH'),
    };
    let leaf, issuerKey, issuerPurposes;
    try {
      leaf = certificateFromDER(retained.certificate);
      // Node reports the extended key usage under this name.
      issuerPurposes = leaf.keyUsage ?? [];
    } catch (error) {
      requireThat(false, error instanceof ProtocolError && error.code === 'CERTIFICATE_STRUCTURE'
        ? 'MDOC_CERTIFICATE_ENCODING' : 'MDOC_CERTIFICATE');
    }
    // OpenSSL also reads certificates that are not DER, such as one with a long-form tag, and
    // the component then misses their extensions.
    try {
      for (const bytes of pathCertificates(retained)) parseDER(bytes);
    } catch (error) {
      return { overall: 'INVALID', reason: error.code };
    }
    try {
      issuerKey = leaf.publicKey;
    } catch (error) {
      // The component judges the rest of the evidence before a key algorithm that is not implemented.
      requireThat(error instanceof PublicKeyAlgorithmError, 'MDOC_CERTIFICATE');
    }
    if (legacy) {
      // The component verifies every signature, including the holder proof, at H and
      // returns only authenticated classical signature facts. S2 runs once at K.
      const statusToken = statusEvidence;
      const signed = evaluatePresentedSignedDocument(
        retained.document, retained.signature, retained.credential,
        retained.deviceSigned, retained.sessionTranscript,
        {
          certificate: retained.certificate,
          issuerKey,
          trustAnchorCertificate: retained.trustAnchorCertificate,
          profileID,
          documentKeyMode: mode,
          allowLegacyClassical: true,
          historicalS2: 'DEFERRED_V2',
          stateTime,
          knowledgeTime,
          statusEvidence: statusToken,
          authorizeIssuer,
          authorizeStatusIssuer,
          classicalDeadlines: { 'ecdsa-p256': s2.deadline('ecdsa-p256') },
        },
      );
      if (signed.reason !== 'MDOC_CLASSICAL_S2_PENDING' ||
          signed.overall !== 'INDETERMINATE') return signed;
      try {
        const pending = signed.s2Pending;
        const roles = ['ISSUER_AUTH', 'DOCUMENT_SIGNATURE', 'STATUS_JWS'];
        requireThat(Array.isArray(pending) && pending.length === roles.length,
          'MDOC_MALFORMED');
        const facts = new Map(pending.map(fact => [fact.role, fact]));
        requireThat(facts.size === roles.length && roles.every(role => facts.has(role)),
          'MDOC_MALFORMED');
        requireThat(typeof statusToken === 'string' && statusToken.split('.').length === 3,
          'MDOC_MALFORMED');
        const signatureValues = {
          ISSUER_AUTH: sign1SignatureValue(get(decode(retained.credential), 'issuerAuth')),
          DOCUMENT_SIGNATURE: sign1SignatureValue(retained.signature),
          STATUS_JWS: Buffer.from(statusToken.split('.')[2], 'base64url'),
        };
        const certificateHash = signatureValueHash(retained.certificate);
        const deadline = s2.deadline('ecdsa-p256');
        const selectedRoles = {
          ISSUER_AUTH: 'MDOC_ISSUER_AUTH',
          DOCUMENT_SIGNATURE: 'DOCUMENT_SIGNATURE',
          STATUS_JWS: 'MDOC_STATUS',
        };
        for (const role of roles) {
          const fact = facts.get(role);
          requireThat(fact.algorithm === 'ecdsa-p256' && fact.deadline === deadline &&
            fact.signatureHash === signatureValueHash(signatureValues[role]) &&
            fact.certificateHash ===
              (role === 'DOCUMENT_SIGNATURE' ? undefined : certificateHash),
          'MDOC_MALFORMED');
          if (!classicalSignatureCounts({
            algorithm: fact.algorithm,
            role: selectedRoles[role],
            signature: signatureValues[role],
            ...(role === 'DOCUMENT_SIGNATURE' ? {} : { certificate: retained.certificate }),
          }, { at: knowledgeTime, policy: s2 }))
            return { overall: 'INDETERMINATE', reason: 'CLASSICAL_DEADLINE_NO_POE' };
        }
      } catch (error) {
        return { overall: 'INVALID', reason: error?.code ?? failure(error).reason };
      }
      return {
        overall: 'VALID',
        profileID,
        profileClass: 'LEGACY_CLASSICAL',
        legacyClassical: true,
        satisfiesSelectedPolicy: false,
        algorithmAssurance: 'CLASSICAL',
        issuerAlgorithm: 'ES256',
        documentKeyMode: mode,
        documentKeyType: signed.publicKey.asymmetricKeyType,
        holderKeyType: signed.holderPublicKey.asymmetricKeyType,
        holderKeyCustody: 'NOT_ASSESSED',
        issuer: signed.signingClaims.get('issuer'),
        representationHash: signed.representationHash,
        status: signed.status,
        holderProof: signed.holderProof,
      };
    }
    const unselected =
      profileID !== MDOC_SIGNING_V3_PROFILE && !isLegacyClassicalProfile(profileID);
    const run = (historical) => {
      const signed = evaluatePresentedSignedDocument(
        retained.document, retained.signature, retained.credential,
        retained.deviceSigned, retained.sessionTranscript, {
        certificate: retained.certificate,
        issuerKey,
        trustAnchorCertificate: retained.trustAnchorCertificate,
        profileID,
        documentKeyMode: mode,
        allowLegacyClassical: historical,
        stateTime,
        knowledgeTime,
        statusEvidence,
        authorizeIssuer,
        resolveStatus: unselected
          ? unselectedProfileStatus
          : createMdocStatusResolver({
              issuerKey,
              statusURI,
              statusAudience,
              legacy: historical,
            }),
      });
      return signed.overall === 'VALID'
        ? { signed, holder: { holderProof: signed.holderProof } }
        : { signed };
    };
    const outcome = run(legacy);
    if (unselected && !['INVALID', 'UNSUPPORTED'].includes(outcome.signed.overall))
      return { overall: 'UNSUPPORTED', reason: 'MDOC_PROFILE_UNSUPPORTED' };
    if (!outcome.holder) {
      const refused = outcome.signed;
      // An unselected v2 credential is UNSUPPORTED only when nothing else fails. Its
      // remaining checks (issuer policy, status, document and holder signatures) run
      // as an evaluation-only pass; an established INVALID from that pass wins.
      if (
        !legacy &&
        isLegacyClassicalProfile(profileID) &&
        refused.overall === 'UNSUPPORTED' &&
        refused.reason === 'MDOC_PROFILE_UNSUPPORTED'
      ) {
        const complete = run(true).signed;
        if (complete.overall === 'INVALID') return { overall: 'INVALID', reason: complete.reason };
      }
      return refused;
    }
    const { signed, holder } = outcome;
    // The component leaves the signer's key purpose to the issuer policy. The selected v3
    // suite requires it here, after every component result. Only v3 reaches this point.
    if (!issuerPurposes.includes(DOCUMENT_SIGNING_EKU))
      return { overall: 'INVALID', reason: 'MDOC_CERTIFICATE_EKU' };
    // S2 at knowledgeTime, after every component result: issuerAuth, the document signature
    // and a classical status token count only with coverage from the relying party's source,
    // since this entry carries no post-quantum evidence over them. The v2 holder proof is
    // ISO 18013 identity and transport, a named exception outside S2.
    let classicalFailure;
    try {
      classicalFailure = classicalDeadlineFailure(
        [
          {
            algorithm: classicalKeyAlgorithm(issuerKey),
            role: 'MDOC_ISSUER_AUTH',
            signature: () =>
              sign1SignatureValue(get(decode(retained.credential), 'issuerAuth')),
          },
          {
            algorithm: classicalKeyAlgorithm(signed.publicKey),
            role: 'DOCUMENT_SIGNATURE',
            signature: () => sign1SignatureValue(retained.signature),
          },
          ...(legacy && statusEvidence !== undefined && statusEvidence !== null
            ? [
                {
                  algorithm: classicalKeyAlgorithm(issuerKey),
                  role: 'MDOC_STATUS',
                  signature: () =>
                    Buffer.from(
                      (statusEvidence instanceof Uint8Array
                        ? Buffer.from(statusEvidence).toString('utf8')
                        : String(statusEvidence)
                      ).split('.')[2],
                      'base64url',
                    ),
                },
              ]
            : []),
        ],
        { at: knowledgeTime, policy: s2 },
      );
    } catch (error) {
      return { overall: 'INVALID', reason: error?.code ?? 'MDOC_MALFORMED' };
    }
    if (classicalFailure)
      return { overall: classicalFailure.overall, reason: classicalFailure.code };
    return {
      overall: 'VALID',
      profileID,
      profileClass: legacy ? 'LEGACY_CLASSICAL' : 'SELECTED_V3',
      legacyClassical: legacy,
      satisfiesSelectedPolicy: !legacy,
      algorithmAssurance: legacy ? 'CLASSICAL' : 'POST_QUANTUM',
      issuerAlgorithm: legacy ? 'ES256' : 'ML-DSA-65',
      documentKeyMode: mode,
      documentKeyType: signed.publicKey.asymmetricKeyType,
      holderKeyType: signed.holderPublicKey.asymmetricKeyType,
      holderKeyCustody: legacy ? 'NOT_ASSESSED' : 'SOFTWARE',
      issuer: signed.signingClaims.get('issuer'),
      representationHash: signed.representationHash,
      status: signed.status,
      holderProof: holder.holderProof,
    };
  } catch (error) {
    return failure(error);
  }
}

/** Earlier name of evaluateMdocSigningDocument, retained for existing callers. */
export const evaluateExperimentalPqDocumentBundle = evaluateMdocSigningDocument;
