import { isDPoPResource, requestsDPoPNonce, responseDPoPNonce } from './dpop.mjs';
import { createPublicKey } from 'node:crypto';
import { b64u, unb64u, random, sha256, now, requireThat, equal, spki } from './core.mjs';
import { requestBytes, endpoint } from './transport.mjs';
import { decodeJSON } from './json.mjs';
import {
  publicJWK,
  joseAlgorithm,
  signJWS,
  verifyJWT,
  verifyJWS,
  dpopProof,
  thumbprint,
  decryptJWE,
} from './jose.mjs';
import { verifyX5C, examineStatusList, CONFIG_ID, VC_TYPE } from './openid.mjs';
import { decodeJWS, verifySDJWT } from './jose.mjs';
import { hasFaults, reportingConstraints, reportingConstraintsAsync } from './no-revocation.mjs';
import { MDOC_CONFIG, verifyIssuerSigned, NAMESPACE } from './mdoc.mjs';
import { ISO_18013_IDENTITY } from './classical-exceptions.mjs';
import { statusURIAllowed, statusListEndpoint } from './status-uri.mjs';
import { StatusTokenCache, assessStatus } from './status-cache.mjs';
import { requireGoodStatus } from './status-result.mjs';

// Checks a received credential and its status, and returns the holder key.
async function checkedCredential(wallet, credential, { configurationID, refreshStatus }, hold) {
  let claims, holderJWK, credentialHeader;
  if (configurationID === MDOC_CONFIG) {
    // Accepting a freshly issued credential is a live ISO 18013 flow: the named live-use
    // exception. The wallet does not retain this verification as evidence.
    const verified = verifyIssuerSigned(
      unb64u(credential),
      {
        issuerKey: wallet.issuerPublicKey,
        certificate: wallet.issuerCertificate,
        classicalException: ISO_18013_IDENTITY,
        allowPartial: false,
        certificateProfile: wallet.mdocCertificateProfile,
        ...(wallet.mdocDocType ? { docType: wallet.mdocDocType } : {}),
      },
      hold,
    );
    claims = Object.fromEntries(verified.claims.get(wallet.mdocNamespace));
    holderJWK = verified.holderJWK;
    requireThat(claims.issuer === wallet.issuer, 'CREDENTIAL_ISSUER');
  } else {
    requireThat(configurationID === CONFIG_ID, 'CREDENTIAL_FORMAT');
    const verified = verifySDJWT(credential, wallet.issuerPublicKey, {
      issuer: wallet.issuer,
      vct: VC_TYPE,
      primaryVctOnly: true,
    });
    claims = verified.claims;
    holderJWK = verified.holderJWK;
    credentialHeader = verified.header;
  }
  requireThat(
    thumbprint(holderJWK) === thumbprint(publicJWK(wallet.holderPublicKey)),
    'CREDENTIAL_HOLDER',
  );
  const rawStatus =
      claims.status instanceof Map ? Object.fromEntries(claims.status) : claims.status,
    status =
      rawStatus?.status_list instanceof Map
        ? Object.fromEntries(rawStatus.status_list)
        : rawStatus?.status_list;
  requireThat(statusURIAllowed(status?.uri, wallet), 'CREDENTIAL_STATUS_URI');
  const statusEndpoint = statusListEndpoint(status.uri, wallet);
  requireThat(typeof statusEndpoint === 'string', 'STATUS_LIST_ENDPOINT');
  if (credentialHeader && Object.hasOwn(credentialHeader, 'x5c')) {
    const leaf = verifyX5C(credentialHeader, wallet.issuerRoots, undefined, hold);
    requireThat(equal(spki(leaf.publicKey), spki(wallet.issuerPublicKey)), 'ISSUER_CERTIFICATE_KEY');
  }
  const assessment = await assessStatus(wallet.statusCache, {
    issuer: wallet.issuer,
    uri: status.uri,
    refresh: refreshStatus,
    retrieve: async ({ refresh }) => {
      const r = await requestBytes(statusEndpoint, {
        allowLoopback: wallet.allowLoopback,
        // An HTTP cache between the wallet and the issuer must not answer a refresh.
        headers: refresh ? { 'cache-control': 'no-cache' } : {},
      });
      return r.status === 200 ? r.body.toString('utf8') : undefined;
    },
    verify: (statusToken) => ({
      ...examineStatusList(statusToken, {
        publicKey: wallet.issuerPublicKey,
        uri: status.uri,
        index: status.idx,
      }),
      // The token has the key of the credential, so a path constraint of its issuer counts here too.
      withheld: hasFaults(hold),
    }),
  });
  requireGoodStatus(assessment);
  return holderJWK;
}

export class OpenIDWallet {
  #dpopNonces = new Map();

  constructor({
    issuer,
    statusURI = issuer + '/status/1',
    statusEndpoint = statusURI,
    // For issuers with further status lists; see status-uri.mjs for the rules without them.
    acceptStatusURI,
    statusEndpointFor,
    clientID,
    clientKey,
    clientAuthentication,
    dpopKey,
    holderKey,
    holderPublicKey,
    holderSigner,
    keyAttestation,
    issuerCertificate,
    issuerRoots,
    mdocDocType,
    mdocNamespace = NAMESPACE,
    mdocCertificateProfile = 'ISO_MDOC',
    verifyCredentialExtension,
    allowLoopback = false,
  }) {
    endpoint(issuer, { allowLoopback });
    requireThat(
      clientKey || typeof clientAuthentication === 'function',
      'WALLET_CLIENT_AUTH_REQUIRED',
    );
    Object.assign(this, {
      issuer,
      statusURI,
      statusEndpoint,
      acceptStatusURI,
      statusEndpointFor,
      clientID,
      clientKey,
      clientAuthentication,
      dpopKey,
      holderKey,
      holderPublicKey: holderPublicKey ?? createPublicKey(holderKey),
      holderSigner,
      keyAttestation,
      issuerCertificate,
      issuerRoots,
      mdocDocType,
      mdocNamespace,
      mdocCertificateProfile,
      verifyCredentialExtension,
      allowLoopback,
      statusCache: new StatusTokenCache(),
    });
  }
  async discover() {
    const u = new URL(this.issuer),
      url = u.origin + '/.well-known/openid-credential-issuer' + u.pathname.replace(/\/$/, '');
    const r = await requestBytes(url, {
      headers: { accept: 'application/jwt, application/json;q=0.5' },
      allowLoopback: this.allowLoopback,
    });
    requireThat(r.status === 200, 'ISSUER_DISCOVERY');
    // A compact body may also be labelled with the media type OpenID4VCI 1.0 registers for
    // signed metadata in Appendix G.6.3.
    const contentType = r.headers.get('content-type') ?? '',
      mediaType = contentType.split(';', 1)[0].trim().toLowerCase(),
      compact = ['application/jwt', 'application/openidvci-issuer-metadata+jwt'].includes(
        mediaType,
      );
    requireThat(
      !contentType.includes(',') && (compact || mediaType === 'application/json'),
      'ISSUER_METADATA_MEDIA_TYPE',
    );
    const signedMetadata = compact ? r.body.toString('utf8') : decodeJSON(r.body)?.signed_metadata;
    requireThat(typeof signedMetadata === 'string', 'SIGNED_METADATA_REQUIRED');
    const { leaf, signed } = reportingConstraints(undefined, (hold) => {
      const leaf = verifyX5C(
          decodeJWS(signedMetadata).header,
          this.issuerRoots,
          { expectedLeaf: this.issuerCertificate },
          hold,
        ),
        signed = verifyJWT(signedMetadata, leaf.publicKey, {
          typ: 'openidvci-issuer-metadata+jwt',
          issuer: this.issuer,
          maxAge: 300,
        }).claims;
      requireThat(
        signed.sub === this.issuer && signed.credential_issuer === this.issuer,
        'ISSUER_METADATA_BINDING',
      );
      // credential_endpoint is required; the other endpoints are optional (OpenID4VCI 1.0
      // section 12.2.4) and checked only when present.
      for (const field of [
        'credential_endpoint',
        'nonce_endpoint',
        'deferred_credential_endpoint',
        'notification_endpoint',
      ]) {
        if (field !== 'credential_endpoint' && signed[field] === undefined) continue;
        requireThat(
          typeof signed[field] === 'string' && URL.canParse(signed[field]),
          'ISSUER_METADATA_ENDPOINT',
        );
        endpoint(signed[field], { allowLoopback: this.allowLoopback });
        requireThat(new URL(signed[field]).origin === u.origin, 'ISSUER_ENDPOINT_ORIGIN');
      }
      if (Object.hasOwn(signed, 'batch_credential_issuance')) {
        const size = signed.batch_credential_issuance?.batch_size;
        requireThat(Number.isInteger(size) && size >= 2, 'ISSUER_METADATA_BATCH');
      }
      return { leaf, signed };
    });
    this.metadata = signed;
    this.issuerPublicKey = leaf.publicKey;
    return signed;
  }
  async auth() {
    if (this.clientAuthentication)
      return this.clientAuthentication({ clientID: this.clientID, issuer: this.issuer });
    return {
      parameters: {
        client_id: this.clientID,
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: signJWS(
          {
            iss: this.clientID,
            sub: this.clientID,
            aud: this.issuer,
            iat: now(),
            exp: now() + 60,
            jti: b64u(random()),
          },
          this.clientKey,
          { typ: 'JWT' },
        ),
      },
      headers: {},
    };
  }
  async post(path, parameters, { accessToken, authenticate = false, form = false } = {}) {
    const url = this.issuer + path,
      resource = isDPoPResource(path),
      // OpenID4VCI 1.0 section 7.2: the nonce endpoint supplies a nonce for the credential endpoint.
      nonceKey = JSON.stringify([
        this.issuer, resource || path === '/nonce' ? 'resource' : 'authorization',
      ]);
    for (let attempt = 0; attempt < 2; attempt++) {
      const auth = authenticate ? await this.auth() : { parameters: {}, headers: {} },
        value = { ...parameters, ...auth.parameters },
        headers = {
          ...auth.headers,
          'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json',
          dpop: dpopProof(this.dpopKey, {
            method: 'POST',
            url,
            accessToken,
            nonce: this.#dpopNonces.get(nonceKey),
          }),
          ...(accessToken ? { authorization: 'DPoP ' + accessToken } : {}),
        };
      const response = await requestBytes(url, {
        method: 'POST',
        headers,
        body: form ? new URLSearchParams(value).toString() : JSON.stringify(value),
        allowLoopback: this.allowLoopback,
      });
      const nonce = responseDPoPNonce(response.headers);
      if (nonce) this.#dpopNonces.set(nonceKey, nonce);
      if (resource && response.status === 401 &&
          requestsDPoPNonce(response.headers.get('www-authenticate'))) {
        if (attempt !== 0 || !nonce) throw Error('use_dpop_nonce');
        continue;
      }
      // OpenID4VCI 1.0 section 11.2: any 2xx acknowledges a notification, whatever its body is.
      if (path === '/notification' && response.status < 300) return undefined;
      const jwt = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() === 'application/jwt',
        body = jwt ? response.body.toString('utf8') : decodeJSON(response.body);
      if (response.status >= 400) {
        if (response.status === 400 && body?.error === 'use_dpop_nonce' && attempt === 0 && nonce)
          continue;
        throw Error(body?.error ?? 'WALLET_HTTP');
      }
      return body;
    }
    throw Error('DPOP_NONCE_RETRY');
  }
  async proof(nonce) {
    // ES256 for a P-256 holder; ML-DSA-65 for the native signer mdoc v3 holder key.
    const header = {
        alg: joseAlgorithm(this.holderPublicKey),
        typ: 'openid4vci-proof+jwt',
        jwk: publicJWK(this.holderPublicKey),
      },
      payload = { iss: this.clientID, aud: this.issuer, iat: now(), nonce };
    if (this.keyAttestation)
      header.key_attestation = await this.keyAttestation({
        nonce,
        holderPublicKey: this.holderPublicKey,
      });
    if (!this.holderSigner) return signJWS(payload, this.holderKey, header);
    const base =
        b64u(Buffer.from(JSON.stringify(header))) +
        '.' +
        b64u(Buffer.from(JSON.stringify(payload))),
      signature = await this.holderSigner(Buffer.from(base)),
      token = base + '.' + b64u(signature);
    verifyJWS(token, this.holderPublicKey, { typ: header.typ });
    return token;
  }
  // `refreshStatus` requests a new status token instead of using a held one.
  async receive({
    accessToken,
    configurationID = MDOC_CONFIG,
    encryptionKey,
    transactionID,
    refreshStatus = false,
  }) {
    if (!this.metadata) await this.discover();
    let response;
    // A deferred request carries its own encryption parameters (OpenID4VCI 1.0 section 9.2).
    const encryption = encryptionKey && {
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      jwk: { ...publicJWK(createPublicKey(encryptionKey)), alg: 'ECDH-ES' },
    };
    if (transactionID)
      response = await this.post(
        '/deferred',
        {
          transaction_id: transactionID,
          ...(encryption ? { credential_response_encryption: encryption } : {}),
        },
        { accessToken },
      );
    else {
      const nonce = await this.post('/nonce', {}),
        params = {
          credential_configuration_id: configurationID,
          proofs: { jwt: [await this.proof(nonce.c_nonce)] },
        };
      if (encryption) params.credential_response_encryption = encryption;
      response = await this.post('/credential', params, { accessToken });
    }
    // OpenID4VCI 1.0 sections 8.3, 9.2 and 10: once the wallet asks for encryption, every
    // Credential Response is encrypted whatever its content. A plaintext response is refused
    // before anything is verified or acknowledged.
    if (encryption) {
      requireThat(typeof response === 'string', 'CREDENTIAL_RESPONSE_ENCRYPTION');
      response = decryptJWE(response, encryptionKey);
    } else requireThat(typeof response !== 'string', 'CREDENTIAL_DECRYPTION_KEY');
    // OpenID4VCI 1.0 section 8.3: transaction_id is not used together with credentials. A
    // response carrying both is refused rather than returned as a deferral.
    if (response.transaction_id !== undefined) {
      requireThat(
        typeof response.transaction_id === 'string' &&
          response.transaction_id !== '' &&
          response.credentials === undefined,
        'CREDENTIAL_RESPONSE_EXCLUSIVE',
      );
      return { deferred: true, ...response };
    }
    requireThat(response.credentials?.length === 1, 'CREDENTIAL_COUNT');
    const credential = response.credentials[0].credential;
    // A CertConcord credential seal is verified and stored before acceptance. Without the
    // extension verifier the wallet refuses a sealed response instead of passing the seal on.
    requireThat(
      this.verifyCredentialExtension ||
        !Object.hasOwn(response.credentials[0], 'certconcord_credential_seal'),
      'CREDENTIAL_EXTENSION_VERIFIER',
    );
    // The extension verifier can store what it accepts, so it does not get a refused credential.
    const holderJWK = await reportingConstraintsAsync((hold) =>
      checkedCredential(this, credential, { configurationID, refreshStatus }, hold),
    );
    if (this.verifyCredentialExtension)
      await this.verifyCredentialExtension(response.credentials[0]);
    // OpenID4VCI 1.0 section 11: a notification names the notification_id the issuer
    // returned, a non-empty string, so without one the wallet sends none.
    if (typeof response.notification_id === 'string' && response.notification_id !== '')
      await this.post(
        '/notification',
        { notification_id: response.notification_id, event: 'credential_accepted' },
        { accessToken },
      );
    return {
      credential,
      configurationID,
      issuer: this.issuer,
      holderThumbprint: thumbprint(holderJWK),
      ...(response.credentials[0].certconcord_credential_seal
        ? { certconcordCredentialSeal: response.credentials[0].certconcord_credential_seal }
        : {}),
    };
  }
  async preAuthorized(
    offer,
    { txCode, configurationID = MDOC_CONFIG, encryptionKey, refreshStatus } = {},
  ) {
    if (!this.metadata) await this.discover();
    requireThat(
      offer.credential_issuer === this.issuer &&
        offer.credential_configuration_ids?.includes(configurationID),
      'CREDENTIAL_OFFER',
    );
    const grant = 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      code = offer.grants?.[grant]?.['pre-authorized_code'];
    requireThat(typeof code === 'string', 'CREDENTIAL_GRANT');
    const token = await this.post(
      '/token',
      { grant_type: grant, 'pre-authorized_code': code, ...(txCode ? { tx_code: txCode } : {}) },
      { authenticate: true, form: true },
    );
    return this.receive({
      accessToken: token.access_token,
      configurationID,
      encryptionKey,
      refreshStatus,
    });
  }
  async startAuthorization(offer, { redirectURI, configurationID = MDOC_CONFIG }) {
    if (!this.metadata) await this.discover();
    requireThat(
      offer.credential_issuer === this.issuer &&
        offer.credential_configuration_ids?.includes(configurationID) &&
        typeof offer.grants?.authorization_code?.issuer_state === 'string',
      'CREDENTIAL_OFFER',
    );
    const state = b64u(random()),
      codeVerifier = b64u(random()),
      params = {
        client_id: this.clientID,
        response_type: 'code',
        redirect_uri: redirectURI,
        scope: configurationID,
        issuer_state: offer.grants.authorization_code.issuer_state,
        state,
        code_challenge: b64u(sha256(Buffer.from(codeVerifier))),
        code_challenge_method: 'S256',
      };
    const par = await this.post('/par', params, { authenticate: true, form: true });
    return {
      authorizationURL:
        this.issuer +
        '/authorize?' +
        new URLSearchParams({ client_id: this.clientID, request_uri: par.request_uri }),
      state,
      codeVerifier,
      redirectURI,
      configurationID,
      expiresAt: now() + par.expires_in,
    };
  }
  async finishAuthorization(redirect, session, { encryptionKey, refreshStatus } = {}) {
    const url = new URL(redirect),
      expected = new URL(session.redirectURI),
      params = url.searchParams;
    requireThat(
      url.origin === expected.origin &&
        url.pathname === expected.pathname &&
        [...params.keys()].length === new Set(params.keys()).size &&
        params.get('state') === session.state &&
        params.get('iss') === this.issuer &&
        params.get('code') &&
        session.expiresAt > now() &&
        !session.consumed,
      'AUTHORIZATION_RESPONSE_BINDING',
    );
    for (const [k, v] of expected.searchParams)
      requireThat(params.get(k) === v, 'AUTHORIZATION_REDIRECT');
    session.consumed = true;
    const token = await this.post(
      '/token',
      {
        grant_type: 'authorization_code',
        code: params.get('code'),
        redirect_uri: session.redirectURI,
        code_verifier: session.codeVerifier,
      },
      { authenticate: true, form: true },
    );
    return this.receive({
      accessToken: token.access_token,
      configurationID: session.configurationID,
      encryptionKey,
      refreshStatus,
    });
  }
}
