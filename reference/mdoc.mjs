import {
  issueIssuerSigned,
  inspectIssuerSigned as inspectBaseIssuerSigned,
  verifyIssuerSigned as verifyBaseIssuerSigned,
  verifyIssuerSignedDeferred as verifyBaseIssuerSignedDeferred,
} from './vendor/mdoc-signing/base.mjs';
import { validateMdocCertificate, MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import { webcrypto } from 'node:crypto';
import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256, Aes128Gcm } from '@hpke/core';
import {
  encode,
  decode,
  embedded,
  unembed,
  get,
  coseKey,
  coseJWK,
  sign1,
  verify1,
  prepareSign1,
} from './cose.mjs';
import {
  certificateFromDER,
  random,
  sha256,
  now,
  requireThat,
  equal,
  b64u,
  unb64u,
  generate,
  requireClassicalOutput,
  publicFromJWK,
} from './core.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { classicalTier } from './classical-deadline.mjs';
import { issueClassicalIdentityIssuerSigned } from './mdoc-classical-issuer.mjs';
import { publicJWK, thumbprint, decodeJWS, matchesJOSEType } from './jose.mjs';
import { decodeJSON } from './json.mjs';
import { admitsTTL } from './status-cache.mjs';
import { statusResult } from './status-result.mjs';
import {
  hasFaults,
  reportingConstraints,
  reportingConstraintsAsync,
  reportingFaults,
} from './no-revocation.mjs';

export const DOCTYPE = 'org.certconcord.rra.1';
export const NAMESPACE = 'org.certconcord.rra.1';
export const MDOC_CONFIG = 'certconcord_mdoc';
// An ML-DSA-65 document-signer key can satisfy only the selected native signer
// mdoc v3 certificate profile; every other key keeps the ISO_MDOC default.
const defaultCertificateProfile = (key) =>
  key?.asymmetricKeyType === 'ml-dsa-65' ? MDOC_SIGNING_PQ_CERTIFICATE_PROFILE : 'ISO_MDOC';
export function issueMdoc({
  claims,
  holderJWK,
  certificate,
  privateKey,
  docType = DOCTYPE,
  namespace = NAMESPACE,
  additionalNamespaces = {},
  certificateProfile = defaultCertificateProfile(privateKey),
  validFrom,
  validUntil,
}) {
  // ES256 issuerAuth is the ISO 18013 identity exception; the selected issuer key is ML-DSA-65.
  const classicalException = requireClassicalOutput(privateKey, 'mdoc.issueMdoc');
  const signed = now(),
    beginsAt = validFrom ?? signed,
    expiresAt = reportingConstraints(undefined, (hold) => {
      const ds = validateMdocCertificate(certificate, { certificateProfile, at: signed }, hold),
        expiresAt = Math.min(validUntil ?? beginsAt + 86400, ds.notAfter);
      requireThat(
        signed <= beginsAt && expiresAt > beginsAt && expiresAt - beginsAt <= 86400 * 30,
        'MDOC_VALIDITY',
      );
      requireThat(!Object.hasOwn(additionalNamespaces, namespace), 'MDOC_NAMESPACE_COLLISION');
      return expiresAt;
    });
  const input = {
    namespaces: { ...additionalNamespaces, [namespace]: claims },
    holderJWK,
    certificate,
    privateKey,
    docType,
    signed,
    validFrom: beginsAt,
    validUntil: expiresAt,
  };
  if (classicalException !== undefined) {
    requireThat(classicalException === ISO_18013_IDENTITY, 'CLASSICAL_OUTPUT_UNSUPPORTED');
    return issueClassicalIdentityIssuerSigned({
      ...input, certificateProfile, classicalException,
    });
  }
  return issueIssuerSigned(input);
}
export function issuerCertificate(credential) {
  return issuerCertificateChain(credential)[0];
}
export function issuerCertificateChain(credential) {
  const is = Buffer.isBuffer(credential) ? decode(credential) : credential,
    auth = get(is, 'issuerAuth');
  requireThat(
    Array.isArray(auth) && Buffer.isBuffer(auth[0]) && auth[1] instanceof Map,
    'MDOC_ISSUER_AUTH',
  );
  const chain = decode(auth[0]).get(33) ?? auth[1].get(33);
  requireThat(chain, 'MDOC_ISSUER_PIN');
  return Array.isArray(chain) ? chain : [chain];
}
/**
 * Verify IssuerSigned under a pinned issuer certificate. No status is read here, so a reason about
 * the certificate does not say whether the credential was revoked.
 */
export function verifyIssuerSigned(credential, options, hold) {
  return reportingFaults(hold, (hold) => issuerSignedFacts(credential, options, hold));
}
function issuerSignedFacts(
  credential,
  {
    issuerKey,
    certificate,
    docType = DOCTYPE,
    certificateProfile = defaultCertificateProfile(issuerKey),
    at = now(),
    allowPartial = true,
    allowLegacyClassical = false,
    classicalException,
    classicalDeadlines,
    classicalCoverage,
    deferClassical = false,
  } = {},
  hold,
) {
  validateMdocCertificate(certificate, { at, certificateProfile }, hold);
  // deferClassical is for retained evidence that a package verifier judges later: a
  // certificate-bound ES256 issuerAuth is verified at `at` without its deadline, and the result
  // names the signature in `classicalSignatures` for the caller's S2 evaluation at its own
  // validation time and cover. Any other issuerAuth takes the gated path below.
  if (deferClassical === true && classicalException === undefined) {
    const facts = inspectBaseIssuerSigned(credential, { issuerKey, certificate, docType, allowPartial });
    if (facts.issuerAlgorithm === -7 && facts.certificateBound) {
      const { overall, reason, ...deferred } = verifyBaseIssuerSignedDeferred(credential, {
        issuerKey,
        certificate,
        docType,
        at,
        allowPartial,
      });
      requireThat(
        certificateProfile !== MDOC_SIGNING_PQ_CERTIFICATE_PROFILE ||
          allowLegacyClassical === true ||
          deferred.holderPublicKey.asymmetricKeyType === 'ml-dsa-65',
        'MDOC_PQC_AUTHENTICATION_REQUIRED',
      );
      return {
        ...deferred,
        classicalTier: classicalTier('ecdsa-p256'),
        classicalSignatures: [
          {
            algorithm: 'ecdsa-p256',
            signature: decode(deferred.issuerAuthBytes)[3],
            certificate: deferred.certificateBytes,
          },
        ],
      };
    }
  }
  // classicalException is ISO-18013-IDENTITY only for a live ISO 18013 flow: issuance,
  // wallet acceptance and a live presentation. An ES256 issuerAuth is then evaluated without
  // the tier deadline and the result reports its classicalTier. A retained credential or
  // presentation is preservation and never passes it.
  const verified = verifyBaseIssuerSigned(credential, {
    issuerKey,
    certificate,
    docType,
    at,
    allowPartial,
    ...(classicalException === undefined ? {} : { classicalException }),
    ...(classicalDeadlines === undefined ? {} : { classicalDeadlines }),
    ...(classicalCoverage === undefined ? {} : { classicalCoverage }),
  });
  // The selected v3 profile authenticates the holder with ML-DSA-65. A classical holder key
  // under it is accepted only with an explicit Boolean allowLegacyClassical.
  requireThat(
    certificateProfile !== MDOC_SIGNING_PQ_CERTIFICATE_PROFILE ||
      allowLegacyClassical === true ||
      verified.holderPublicKey.asymmetricKeyType === 'ml-dsa-65',
    'MDOC_PQC_AUTHENTICATION_REQUIRED',
  );
  return verified;
}
// Structure and original-byte mathematics only. These facts do not establish
// certificate-profile admission or credential validity at an operation time.
export function inspectIssuerSigned(
  credential,
  { issuerKey, certificate, docType = DOCTYPE, allowPartial = false } = {},
) {
  // The component imports this key itself, so the key is read here first. A value that is no
  // certificate is left to the component, which has the same code for it.
  let leaf;
  try {
    leaf = certificateFromDER(certificate);
  } catch {}
  try {
    void leaf?.publicKey;
  } catch {
    requireThat(false, 'MDOC_CERTIFICATE');
  }
  return inspectBaseIssuerSigned(credential, { issuerKey, certificate, docType, allowPartial });
}
// The application supplies its status verifier explicitly to avoid a dependency
// cycle with OpenID. It must authenticate the token and validate the URI/index
// before returning an assessment; this adapter adds the selected mdoc TTL rule.
// The selected v3 suite signs the status token with ML-DSA-65 under the admitted
// issuer key. An ES256 token under a P-256 issuer belongs to the historical v2
// profiles and is evaluated only under an explicit Boolean allowLegacyClassical.
export function verifyMdocStatusList(
  token,
  { publicKey, uri, index, at = now(), evaluateStatusList, allowLegacyClassical = false },
) {
  requireThat(typeof evaluateStatusList === 'function', 'MDOC_STATUS_VERIFIER_REQUIRED');
  const legacy =
    publicKey?.asymmetricKeyType === 'ec' &&
    publicKey.asymmetricKeyDetails?.namedCurve === 'prime256v1';
  if (legacy && allowLegacyClassical !== true)
    return Object.freeze({
      status: 'UNSUPPORTED',
      overall: 'UNSUPPORTED',
      reason: 'MDOC_LEGACY_STATUS_UNSUPPORTED',
    });
  try {
    requireThat(legacy || publicKey?.asymmetricKeyType === 'ml-dsa-65', 'MDOC_STATUS_KEY');
    const assessment = evaluateStatusList(token, { publicKey, uri, index, at });
    requireThat(
      assessment &&
        {
          GOOD: 'VALID',
          REVOKED: 'INVALID',
          INVALID: 'INVALID',
          STALE: 'INDETERMINATE',
          UNKNOWN: 'INDETERMINATE',
          MISSING: 'INDETERMINATE',
          UNSUPPORTED: 'UNSUPPORTED',
        }[assessment.status] === assessment.overall,
      'MDOC_STATUS_RESULT',
    );
    if (token === undefined || token === null) return assessment;
    const { header, payload } = decodeJWS(token),
      claims = decodeJSON(payload);
    requireThat(
      header.alg === (legacy ? 'ES256' : 'ML-DSA-65') &&
        matchesJOSEType(header.typ, 'statuslist+jwt') &&
        admitsTTL(claims.ttl),
      'MDOC_STATUS_TTL',
    );
    if (assessment.overall === 'INVALID' || assessment.overall === 'UNSUPPORTED') return assessment;
    if (claims.ttl === undefined) return statusResult('UNSUPPORTED', 'MDOC_STATUS_TTL_MISSING');
    if (!Number.isInteger(claims.ttl)) return statusResult('UNSUPPORTED', 'MDOC_STATUS_TTL_FRACTION');
    if (claims.ttl > 300) return statusResult('UNSUPPORTED', 'MDOC_STATUS_TTL_LIMIT');
    requireThat(Number.isSafeInteger(claims.iat + claims.ttl), 'MDOC_STATUS_TTL');
    if (assessment.status === 'GOOD' && claims.iat + claims.ttl <= at)
      return Object.freeze({
        status: 'STALE',
        overall: 'INDETERMINATE',
        reason: 'MDOC_STATUS_TTL_EXPIRED',
      });
    // The authenticated token's suite is reported only for GOOD; a v3 credential
    // policy requires it to be ML-DSA-65.
    return assessment.status === 'GOOD'
      ? Object.freeze({ ...assessment, algorithm: legacy ? 'ES256' : 'ML-DSA-65' })
      : assessment;
  } catch (error) {
    return Object.freeze({
      status: 'INVALID',
      overall: 'INVALID',
      reason: error.code ?? 'MDOC_STATUS_INVALID',
    });
  }
}
export function openidTranscript({ clientID, nonce, responseURI, origin, encryptionJWK }) {
  return openidHandoverTranscript({
    clientID,
    nonce,
    responseURI,
    origin,
    encryptionJWKThumbprint: encryptionJWK ? unb64u(thumbprint(encryptionJWK)) : null,
  });
}
/** The OpenID4VP SessionTranscript from its public request inputs and the JWK thumbprint. */
export function openidHandoverTranscript({
  clientID,
  nonce,
  responseURI,
  origin,
  encryptionJWKThumbprint: th,
}) {
  requireThat(typeof nonce === 'string' && nonce.length >= 16, 'MDOC_NONCE');
  return [
    null,
    null,
    [
      origin ? 'OpenID4VPDCAPIHandover' : 'OpenID4VPHandover',
      sha256(encode(origin ? [origin, nonce, th] : [clientID, nonce, th, responseURI])),
    ],
  ];
}

// The issuer-signed elements an activation presentation retains in a public ECP.
export const MDOC_ACTIVATION_ELEMENTS = Object.freeze([
  'qualification',
  'device_binding_id',
  'binding_epoch',
]);
/**
 * The retained form of a verified activation DeviceResponse: the SessionTranscript inputs,
 * the exact DeviceSigned structure, issuerAuth and only the three activation elements of
 * `namespace`. Every other presented element, including a status reference, is omitted.
 */
export function mdocActivationPresentation(response, { transcript, namespace }) {
  const doc = get(decode(response), 'documents')[0],
    issuerSigned = get(doc, 'issuerSigned'),
    items = get(issuerSigned, 'nameSpaces').get(namespace) ?? [];
  return {
    transcript,
    docType: get(doc, 'docType'),
    deviceSigned: encode(get(doc, 'deviceSigned')),
    issuer: {
      issuerAuth: encode(get(issuerSigned, 'issuerAuth')),
      nameSpace: namespace,
      items: items
        .filter((item) =>
          MDOC_ACTIVATION_ELEMENTS.includes(get(unembed(item), 'elementIdentifier')),
        )
        .map((item) => encode(item)),
    },
  };
}
/** The items of the credential that `requested` names, by namespace. */
export function selectMdocItems(credential, requested) {
  const is = decode(credential),
    names = new Map();
  for (const [ns, wanted] of requested) {
    const available = get(is, 'nameSpaces').get(ns);
    requireThat(Array.isArray(available), 'MDOC_NAMESPACE');
    const selected = available.filter((i) => wanted.includes(get(unembed(i), 'elementIdentifier')));
    requireThat(selected.length === new Set(wanted).size, 'MDOC_REQUESTED_CLAIM');
    names.set(ns, selected);
  }
  return names;
}
export async function presentMdoc(
  credential,
  { holderKey, signer, sessionTranscript, requested, deviceClaims = new Map(), docType = DOCTYPE },
) {
  const names = selectMdocItems(credential, requested);
  const deviceNameSpaces = embedded(deviceClaims),
    payload = encode(
      embedded(['DeviceAuthentication', sessionTranscript, docType, deviceNameSpaces]),
    ),
    p = prepareSign1(payload, { detached: true });
  const deviceSignature = signer
    ? p.finish(await signer(p.tbs))
    : sign1(payload, holderKey, { detached: true });
  return encode({
    version: '1.0',
    documents: [
      {
        docType,
        issuerSigned: { nameSpaces: names, issuerAuth: get(decode(credential), 'issuerAuth') },
        deviceSigned: { nameSpaces: deviceNameSpaces, deviceAuth: { deviceSignature } },
      },
    ],
    status: 0,
  });
}
/** A path constraint of the issuer certificate is reported last, or noted with `hold`. */
export function verifyMdoc(response, options, hold) {
  return reportingConstraints(hold, (hold) => presentedMdoc(response, options, hold));
}
function presentedMdoc(
  response,
  {
    issuerKey,
    certificate,
    sessionTranscript,
    requested,
    docType = DOCTYPE,
    at = now(),
    expectedDeviceClaims = new Map(),
    certificateProfile = defaultCertificateProfile(issuerKey),
    allowLegacyClassical = false,
    classicalException,
    classicalDeadlines,
    classicalCoverage,
    deferClassical = false,
  },
  hold,
) {
  const r = decode(response);
  requireThat(
    get(r, 'version') === '1.0' && get(r, 'status') === 0 && get(r, 'documents').length === 1,
    'MDOC_RESPONSE',
  );
  const doc = get(r, 'documents')[0];
  requireThat(get(doc, 'docType') === docType && !doc.has('errors'), 'MDOC_DOCUMENT');
  const signed = verifyIssuerSigned(
    get(doc, 'issuerSigned'),
    {
      issuerKey,
      certificate,
      docType,
      at,
      certificateProfile,
      allowLegacyClassical,
      classicalException,
      classicalDeadlines,
      classicalCoverage,
      deferClassical,
    },
    hold,
  );
  for (const [ns, names] of requested)
    for (const name of names) requireThat(signed.claims.get(ns)?.has(name), 'MDOC_CLAIM_MISSING');
  const deviceClaims = verifyDeviceSigned(get(doc, 'deviceSigned'), {
    holderPublicKey: publicFromJWK(signed.holderJWK),
    sessionTranscript,
    docType,
    expectedDeviceClaims,
  });
  return { ...signed, deviceClaims };
}
/** DeviceAuth over DeviceAuthentication and the expected device-signed claims. */
export function verifyDeviceSigned(
  device,
  { holderPublicKey, sessionTranscript, docType, expectedDeviceClaims = new Map() },
) {
  const names = get(device, 'nameSpaces'),
    deviceClaims = unembed(names),
    auth = get(device, 'deviceAuth');
  requireThat(auth.size === 1 && auth.has('deviceSignature'), 'MDOC_DEVICE_AUTH');
  verify1(get(auth, 'deviceSignature'), holderPublicKey, {
    detached: encode(embedded(['DeviceAuthentication', sessionTranscript, docType, names])),
  });
  for (const [ns, values] of expectedDeviceClaims)
    for (const [name, value] of values)
      requireThat(
        equal(encode(deviceClaims.get(ns)?.get(name)), encode(value)),
        'MDOC_DEVICE_CLAIM',
      );
  return deviceClaims;
}

export function annexCTranscript(encryptionInfo, origin) {
  requireThat(new URL(origin).origin === origin && origin.startsWith('https://'), 'DCAPI_ORIGIN');
  return [null, null, ['dcapi', sha256(encode([encryptionInfo, origin]))]];
}
export function annexCRequest({
  origin,
  requested,
  readerKey,
  readerCertificate,
  docType = DOCTYPE,
  activationHash,
  displayText,
}) {
  // The Annex C HPKE recipient key is ISO 18013-7 transport (named exception).
  const keys = generate('ec', { classicalException: ISO_18013_IDENTITY }),
    info = b64u(
      encode([
        'dcapi',
        { nonce: random(16), recipientPublicKey: coseKey(publicJWK(keys.publicKey)) },
      ]),
    ),
    transcript = annexCTranscript(info, origin),
    items = embedded({
      docType,
      ...(activationHash
        ? {
            requestInfo: {
              'org.certconcord.rra.1': {
                activation_hash: activationHash,
                display_text: displayText,
              },
            },
          }
        : {}),
      nameSpaces: new Map(
        [...requested].map(([ns, names]) => [ns, new Map(names.map((n) => [n, false]))]),
      ),
    });
  const readerAuth = sign1(
    encode(embedded(['ReaderAuthentication', transcript, items])),
    readerKey,
    { certificate: readerCertificate, detached: true },
  );
  return {
    request: {
      deviceRequest: b64u(
        encode({ version: '1.0', docRequests: [{ itemsRequest: items, readerAuth }] }),
      ),
      encryptionInfo: info,
    },
    privateKey: keys.privateKey,
    sessionTranscript: transcript,
    origin,
    requested,
    docType,
    ...(activationHash ? { activationHash } : {}),
  };
}
const hpke = () =>
  new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
function validTransaction(transaction) {
  const activationHash = get(transaction, 'activation_hash'),
    displayText = get(transaction, 'display_text');
  return (
    Buffer.isBuffer(activationHash) &&
    activationHash.length === 64 &&
    typeof displayText === 'string' &&
    displayText.length > 0
  );
}
export async function annexCPresent(
  request,
  {
    origin,
    credential,
    holderKey,
    signer,
    readerPublicKey,
    readerCertificate,
    readerCertificateProfile = 'ISO_MDOC',
    deviceClaims = new Map(),
    approveTransaction,
  },
) {
  const { transcript, req, transaction, requestedElements, encryption } =
    await reportingConstraintsAsync(async (hold) => {
      validateMdocCertificate(
        readerCertificate,
        { reader: true, certificateProfile: readerCertificateProfile },
        hold,
      );
      const transcript = annexCTranscript(request.encryptionInfo, origin),
        info = decode(unb64u(request.encryptionInfo));
      requireThat(
        info.length === 2 && info[0] === 'dcapi' && get(info[1], 'nonce').length >= 16,
        'ANNEX_C_ENCRYPTION_INFO',
      );
      const dr = decode(unb64u(request.deviceRequest));
      requireThat(
        get(dr, 'version') === '1.0' && get(dr, 'docRequests').length === 1,
        'ANNEX_C_REQUEST',
      );
      const doc = get(dr, 'docRequests')[0],
        items = get(doc, 'itemsRequest'),
        req = unembed(items),
        auth = verify1(get(doc, 'readerAuth'), readerPublicKey, {
          detached: encode(embedded(['ReaderAuthentication', transcript, items])),
        });
      requireThat(equal(auth.certificate, readerCertificate), 'ANNEX_C_READER_PIN');
      const requestedElements = () =>
          new Map(
            [...get(req, 'nameSpaces')].map(([ns, values]) => {
              requireThat(
                [...values.values()].every((v) => v === false),
                'MDOC_RETENTION_POLICY',
              );
              return [ns, [...values.keys()]];
            }),
          ),
        encryption = async () => {
          const recipientPublicKey = await webcrypto.subtle.importKey(
            'jwk',
            coseJWK(get(info[1], 'recipientPublicKey')),
            { name: 'ECDH', namedCurve: 'P-256' },
            true,
            [],
          );
          return hpke().createSenderContext({ recipientPublicKey, info: encode(transcript) });
        },
        transaction = req.get('requestInfo')?.get('org.certconcord.rra.1');
      if (hasFaults(hold)) {
        // The holder is not asked about a request that is refused, and nothing is signed for it.
        requireThat(
          !transaction ||
            (validTransaction(transaction) && typeof approveTransaction === 'function'),
          'ANNEX_C_TRANSACTION_CONSENT',
        );
        selectMdocItems(credential, requestedElements());
        get(req, 'docType');
        await encryption();
      }
      return { transcript, req, transaction, requestedElements, encryption };
    });
  if (transaction) {
    const activationHash = get(transaction, 'activation_hash'),
      displayText = get(transaction, 'display_text');
    requireThat(
      validTransaction(transaction) &&
        typeof approveTransaction === 'function' &&
        (await approveTransaction({ activationHash, displayText })) === true,
      'ANNEX_C_TRANSACTION_CONSENT',
    );
    deviceClaims = new Map(deviceClaims);
    deviceClaims.set(NAMESPACE, new Map([['activation_hash', activationHash]]));
  }
  const requested = requestedElements();
  const plaintext = await presentMdoc(credential, {
    holderKey,
    signer,
    sessionTranscript: transcript,
    requested,
    deviceClaims,
    docType: get(req, 'docType'),
  });
  const ctx = await encryption();
  const ciphertext = Buffer.from(await ctx.seal(plaintext, new Uint8Array()));
  return {
    response: b64u(encode(['dcapi', { enc: Buffer.from(ctx.enc), cipherText: ciphertext }])),
  };
}
export async function annexCVerify(response, session, issuer, hold) {
  const v = decode(unb64u(response.response));
  requireThat(Array.isArray(v) && v.length === 2 && v[0] === 'dcapi', 'ANNEX_C_RESPONSE');
  const key = await webcrypto.subtle.importKey(
    'pkcs8',
    session.privateKey.export({ format: 'der', type: 'pkcs8' }),
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const ctx = await hpke().createRecipientContext({
      recipientKey: key,
      enc: get(v[1], 'enc'),
      info: encode(session.sessionTranscript),
    }),
    plain = Buffer.from(await ctx.open(get(v[1], 'cipherText'), new Uint8Array()));
  // A live Annex C presentation: the named ISO 18013 identity live-use exception.
  const verified = verifyMdoc(
    plain,
    {
      ...issuer,
      classicalException: ISO_18013_IDENTITY,
      sessionTranscript: session.sessionTranscript,
      requested: session.requested,
      docType: session.docType ?? DOCTYPE,
      ...(session.activationHash
        ? {
            expectedDeviceClaims: new Map([
              [NAMESPACE, new Map([['activation_hash', session.activationHash]])],
            ]),
          }
        : {}),
    },
    hold,
  );
  // The opened DeviceResponse lets the verifier retain the activation presentation.
  return { ...verified, response: plain };
}
