import { dpopAccessToken, dpopInput, dpopStorage } from './dpop.mjs';
import { createPublicKey, createPrivateKey, randomInt } from 'node:crypto';
import { deflateSync, inflateSync } from 'node:zlib';
import { decodeJSON } from './json.mjs';
import { evaluateStatusEvidence, requireGoodStatus, statusResult } from './status-result.mjs';
import {
  constraintsOnly,
  faultHold,
  hasFaults,
  noteFaults,
  reportingConstraints,
  reportingConstraintsAsync,
  reportingFaults,
} from './no-revocation.mjs';
import { isStatusListURI, statusURIAllowed } from './status-uri.mjs';
import { StatusTokenCache, admitsTTL, assessStatus } from './status-cache.mjs';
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
import {
  ProtocolError,
  PublicKeyAlgorithmError,
  requireThat,
  random,
  b64u,
  unb64u,
  sha256,
  sha512,
  now,
  generate,
  equal,
  spki,
  D,
  H,
  dcbor,
  parseDER,
  intValue,
  requireClassicalPrimitive,
  certificateFromDER,
} from './core.mjs';
import {
  signJWS,
  verifyJWT,
  verifyJWS,
  decodeJWS,
  decodeX5CCertificate,
  matchesJOSEType,
  publicJWK,
  importPublicJWK,
  thumbprint,
  issueSDJWT,
  verifySDJWT,
  presentSDJWT,
  selectSDJWT,
  verifyDPoP,
  DPOP_ALGORITHMS,
  encryptJWE,
  decryptJWE,
} from './jose.mjs';
import {
  certificateSignedBy, isEndEntity, namesIssuer, parseCertificate, pathRoot, unreadableIssuers,
} from './pki.mjs';
import { ISO_18013_IDENTITY, OPENID_TRANSPORT } from './classical-exceptions.mjs';
import {
  MDOC_CONFIG,
  DOCTYPE,
  NAMESPACE,
  issueMdoc,
  issuerCertificate,
  issuerCertificateChain,
  verifyMdoc,
  presentMdoc,
  selectMdocItems,
  openidTranscript,
  mdocActivationPresentation,
} from './mdoc.mjs';
import { decode as decodeISO, get as isoGet } from './cose.mjs';

export const VC_TYPE = 'https://github.com/CertConcord/framework/credentials/trust-qualification/v1';
export const CONFIG_ID = 'certconcord_trust_qualification';
const SD_JWT_PROOF_ALGORITHMS = ['ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87'];
const PRE_AUTH = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
export const TX_CODE_MAX_ATTEMPTS = 5;
const CODE_LIFETIME = 60,
  ACCESS_LIFETIME = 300,
  DEFERRED_LIFETIME = 300,
  // An offer, its codes, results and notifications stay until every token derived from it
  // has expired: a code is redeemable up to CODE_LIFETIME after the offer expires, an access
  // token lives ACCESS_LIFETIME for first issuance and can collect a deferred result for
  // DEFERRED_LIFETIME after issuance.
  OFFER_RETENTION = CODE_LIFETIME + ACCESS_LIFETIME + DEFERRED_LIFETIME,
  // jose.verifyJWT admits an iat up to 30 seconds ahead, so a replay record outlives the
  // proof it records by that much.
  REPLAY_SKEW = 30;
const CLIENT_AUTH_METHODS = ['private_key_jwt', 'attest_jwt_client_auth'];
const commitBeforeThrow = new WeakSet();
/**
 * What a status token shows whose signer has a path constraint that is not processed (`faults`). A
 * revocation counts for this presentation. No cache holds the token (`withheld`), because it proves
 * no other status. It removes an older held token, which can lack a revocation that the new one has.
 */
export function constrainedStatus(examined, faults) {
  return faults.length ? { ...examined, withheld: true } : examined;
}
// Pre-authorized codes, issuer_state values and authorization codes are bearer values. The
// journal keys their rows by a hash, as it does for access and refresh tokens.
export function grantKey(value) {
  return typeof value === 'string' && value.length > 0
    ? b64u(sha256(Buffer.from(value)))
    : undefined;
}
function txCodeHash(salt, txCode) {
  return sha256(Buffer.concat([salt, Buffer.from(txCode)]));
}
/**
 * Check an x5c path and its selected root. A certificate of the path, or the root, that contradicts
 * itself about revocation is refused last, or noted with the `hold` of a caller that reports it. So
 * is a path constraint of a certificate of the path that is not processed; those of the root are
 * not read. No status is read here, so no reason of this function says whether the credential was
 * revoked.
 */
export function verifyX5C(header, roots, options, hold) {
  return reportingFaults(hold, (pathHold) => {
    const leaf = verifiedX5C(header, roots, options, pathHold);
    try {
      header.x5c.forEach((value) => decodeX5CCertificate(value));
    } catch (error) {
      // Keep faults found by the enclosing signature or credential verification first.
      noteFaults(hold ?? pathHold, [Object.assign(error, { overall: 'INVALID', dimension: 'issuerTrust' })]);
    }
    return leaf;
  });
}
function verifiedX5C(header, roots, { at = now(), expectedLeaf } = {}, hold) {
  requireThat(
    Array.isArray(header.x5c) && header.x5c.length > 0 && header.x5c.length <= 8,
    'X5C_REQUIRED',
  );
  const chain = header.x5c.map((s) => {
    requireThat(typeof s === 'string' && s.length <= 65536, 'X5C_SIZE');
    return certificateFromDER(Buffer.from(s, 'base64'));
  });
  const readKey = (cert) => {
    try {
      return cert.publicKey;
    } catch (error) {
      if (!(error instanceof PublicKeyAlgorithmError)) throw error;
      noteFaults(hold, [error]);
      return undefined;
    }
  };
  const constraints = (cert, isCA, caBelow, place = isCA ? 'CA' : 'LEAF', noted = hold) => {
    const parsed = parseCertificate(cert.raw, { deferUnsupported: true }),
      basic = parsed.extensions.get('2.5.29.19'),
      usage = parsed.extensions.get('2.5.29.15');
    noted(parsed.extensions, 'X5C', { place });
    requireThat(basic?.critical && usage?.critical, 'X5C_CONSTRAINTS_REQUIRED');
    const bc = parseDER(basic.value),
      ku = parseDER(usage.value);
    requireThat(
      bc.tag === 0x30 &&
        ku.tag === 3 &&
        ku.value.length >= 2 &&
        (ku.value[1] & (isCA ? 4 : 128)) !== 0 &&
        cert.ca === isCA &&
        (isCA || isEndEntity(parsed.extensions)),
      'X5C_KEY_USAGE',
    );
    if (isCA && bc.children.length === 2)
      requireThat(intValue(bc.children[1]) >= BigInt(caBelow), 'X5C_PATH_LENGTH');
    for (const [id, e] of parsed.extensions)
      requireThat(
        !e.critical || ['2.5.29.19', '2.5.29.15', '2.5.29.37'].includes(id),
        'X5C_UNSUPPORTED_CRITICAL_CONSTRAINT',
      );
    requireThat(at >= parsed.notBefore && at < parsed.notAfter, 'X5C_TIME');
  };
  if (expectedLeaf) requireThat(equal(chain[0].raw, expectedLeaf), 'X5C_PIN');
  // Success refuses the leaf here, so the rule about points of small order does not apply.
  const leafKey = readKey(chain[0]);
  requireThat(!leafKey || !chain[0].verify(leafKey), 'X5C_SELF_SIGNED_LEAF');
  for (let i = 0; i < chain.length; i++) {
    const cert = chain[i];
    constraints(cert, i > 0, Math.max(0, i - 1));
    requireThat(
      at * 1000 >= Date.parse(cert.validFrom) && at * 1000 < Date.parse(cert.validTo),
      'X5C_TIME',
    );
    if (i > 0) requireThat(cert.ca, 'X5C_NOT_CA');
    let issuer = chain[i + 1];
    if (!issuer) {
      const named = (r) => namesIssuer(cert, r);
      issuer = pathRoot(cert, roots, named, () => unreadableIssuers(roots, named),
        (root, noted) => constraints(root, true, i, 'ANCHOR', noted));
    }
    requireThat(issuer && namesIssuer(cert, issuer), 'X5C_TRUST');
    const issuerKey = readKey(certificateFromDER(issuer.raw));
    requireThat(
      !issuerKey || certificateSignedBy(cert, issuerKey),
      'X5C_TRUST',
    );
    if (i === chain.length - 1) constraints(issuer, true, i, 'ANCHOR');
    if (i === chain.length - 1)
      requireThat(!roots.some((r) => equal(r.raw, cert.raw)), 'X5C_ROOT_INCLUDED');
  }
  return chain[0];
}
export function verifyWalletAttestation(attestation, pop, { roots, clientID, issuer, journal }) {
  const { claims, jti } = reportingConstraints(undefined, (hold) => {
    const leaf = verifyX5C(decodeJWS(attestation).header, roots, undefined, hold),
      a = verifyJWT(attestation, leaf.publicKey, { typ: 'oauth-client-attestation+jwt' }).claims;
    requireThat(
      a.sub === clientID && typeof a.iss === 'string' && a.exp > now() && a.cnf?.jwk,
      'WALLET_ATTESTATION',
    );
    const k = importPublicJWK(a.cnf.jwk),
      p = verifyJWT(pop, k, {
        typ: 'oauth-client-attestation-pop+jwt',
        audience: issuer,
        maxAge: 120,
      }).claims;
    requireThat(
      p.iss === clientID && typeof p.jti === 'string' && !journal.get('wallet-pop', p.jti),
      'WALLET_POP',
    );
    return { claims: a, jti: p.jti };
  });
  journal.put('wallet-pop', jti, { expiresAt: now() + 120 });
  return claims;
}
export function verifyKeyAttestation(attestation, { roots, nonce, holderJWK, allowedAlgorithms }, hold) {
  return reportingConstraints(hold, (hold) => {
    const header = decodeJWS(attestation).header,
      leaf = verifyX5C(header, roots, undefined, hold),
      a = verifyJWT(attestation, leaf.publicKey, { typ: 'key-attestation+jwt', maxAge: 300 }).claims;
    requireThat(
      (!allowedAlgorithms || allowedAlgorithms.includes(header.alg)) &&
        a.exp > now() &&
        a.nonce === nonce &&
        Array.isArray(a.attested_keys) &&
        a.attested_keys.length > 0,
      'KEY_ATTESTATION',
    );
    let attested;
    try {
      attested = a.attested_keys.map((k) => thumbprint(k));
    } catch {
      requireThat(false, 'KEY_ATTESTATION');
    }
    requireThat(
      attested.includes(thumbprint(holderJWK)),
      'KEY_ATTESTATION',
    );
    return a;
  });
}

function storedStatusList(journal, uri) {
  return typeof uri === 'string' &&
    (journal.get('status-list', uri) || journal.get('status-list-rotation', uri));
}

function requireListURI(condition, setting) {
  if (!condition) throw new ProtocolError('STATUS_LIST_URI', 'STATUS_LIST_URI: ' + setting);
}

// The status lists of one issuer. `uri` names the first list. `uriFor(n)` names list n for
// n >= 2; without it, or when it returns undefined, the last list is final and a full list
// refuses further allocation. Only the last list allocates; every list stays available.
export class StatusList {
  constructor({ journal, uri, privateKey, certificate, size = 16384, uriFor }) {
    requireThat(Number.isInteger(size) && size >= 1024 && size <= 1048576, 'STATUS_LIST_SIZE');
    requireListURI(
      isStatusListURI(uri) || storedStatusList(journal, uri),
      'statusURI',
    );
    Object.assign(this, { journal, uri, privateKey, certificate, size, uriFor });
    this.publishedTokens = new Map();
  }
  /** The URIs of the issuer's lists, the first list first. */
  uris() {
    return this.journal.get('status-list-rotation', this.uri)?.value.uris ?? [this.uri];
  }
  // The stored row of one of the issuer's lists; undefined before its first allocation.
  row(uri) {
    requireThat(this.uris().includes(uri), 'STATUS_LIST_UNKNOWN');
    return this.journal.get('status-list', uri);
  }
  empty() {
    return { bytes: Buffer.alloc(this.size), used: [] };
  }
  // Opens the next list. It becomes a list of the issuer with the surrounding transaction.
  open() {
    return this.journal.transaction(() => {
      const row = this.journal.get('status-list-rotation', this.uri),
        uris = row?.value.uris ?? [this.uri],
        uri = this.uriFor?.(uris.length + 1);
      requireThat(uri !== undefined, 'STATUS_LIST_FULL');
      requireListURI(
        isStatusListURI(uri) && !uris.includes(uri) && !this.journal.get('status-list', uri),
        `statusURIFor(${uris.length + 1})`,
      );
      this.journal.put('status-list-rotation', this.uri, { uris: [...uris, uri] }, row?.revision);
      this.save(uri, this.empty());
      return uri;
    });
  }
  // Takes one exact free index. A rolled-back attempt may name a list whose opening was rolled
  // back with it; that list is always the next one.
  take({ uri, idx }) {
    const uris = this.uris();
    requireListURI(isStatusListURI(uri), uri === this.uri ? 'statusURI' : 'statusURIFor');
    if (!uris.includes(uri) && this.uriFor?.(uris.length + 1) === uri) this.open();
    const row = this.row(uri),
      state = row?.value ?? this.empty();
    requireThat(
      Number.isSafeInteger(idx) &&
        idx >= 0 &&
        idx < state.bytes.length * 8 &&
        !state.used.includes(idx),
      'STATUS_INDEX',
    );
    state.used.push(idx);
    this.save(uri, state, row?.revision);
    return { status_list: { idx, uri } };
  }
  /**
   * Allocates a random free index of the last list, opening the next list when none is free.
   * `held` lists { uri, idx } references that other pending credentials already carry; none of
   * them is allocated. `reserved` is the reference a retried credential already carries; it is
   * taken back instead of allocating a new one.
   */
  allocate({ held = [], reserved } = {}) {
    return this.journal.transaction(() => {
      if (reserved) return this.take(reserved);
      const select = (uri) => {
        const row = this.row(uri),
          state = row?.value ?? this.empty(),
          unavailable = new Set(state.used);
        for (const reference of held) if (reference.uri === uri) unavailable.add(reference.idx);
        const free = state.bytes.length * 8 - unavailable.size;
        // A full list with a relative URI can still be followed by another one.
        requireListURI(free <= 0 || isStatusListURI(uri), uri === this.uri ? 'statusURI' : 'statusURIFor');
        return { uri, row, state, unavailable, free };
      };
      let selected = select(this.uris().at(-1));
      while (selected.free <= 0) selected = select(this.open());
      const { uri, row, state, unavailable, free } = selected;
      // Uniform rank among the remaining indices avoids modulo bias and retry exhaustion.
      let idx = randomInt(free);
      for (const taken of [...unavailable].sort((a, b) => a - b)) {
        if (taken > idx) break;
        idx++;
      }
      state.used.push(idx);
      this.save(uri, state, row?.revision);
      return { status_list: { idx, uri } };
    });
  }
  save(uri, state, revision = -1) {
    this.journal.put('status-list', uri, state, revision);
  }
  // Moves a fresh allocation to the list and index that an earlier, rolled-back attempt already
  // put into a credential. The index must still be free. Both arguments are { uri, idx }.
  reassign(from, to) {
    this.journal.transaction(() => {
      const old = this.row(from.uri);
      requireThat(old?.value.used.includes(from.idx), 'STATUS_INDEX');
      old.value.used = old.value.used.filter((idx) => idx !== from.idx);
      this.save(from.uri, old.value, old.revision);
      this.take(to);
    });
  }
  /** Revokes one index of the list at `uri`, by default the first list. */
  revoke(idx, uri = this.uri) {
    this.journal.transaction(() => {
      const r = this.row(uri);
      requireThat(r && r.value.used.includes(idx), 'STATUS_INDEX');
      r.value.bytes[idx >> 3] |= 1 << (idx & 7);
      this.save(uri, r.value, r.revision);
    });
  }
  /** A freshly signed token for the list at `uri`, by default the first list. */
  token(uri = this.uri) {
    return this.sign(uri, (this.row(uri)?.value ?? this.empty()).bytes).token;
  }
  sign(uri, bytes) {
    requireListURI(
      isStatusListURI(uri) ||
        (this.uris().includes(uri) && this.journal.get('status-list', uri)),
      uri === this.uri ? 'statusURI' : 'statusURIFor',
    );
    const iat = now(),
      exp = iat + 300;
    return {
      iat,
      exp,
      token: signJWS(
        {
          iss: uri,
          sub: uri,
          iat,
          exp,
          ttl: 300,
          status_list: { bits: 1, lst: b64u(deflateSync(bytes)) },
        },
        this.privateKey,
        { typ: 'statuslist+jwt', x5c: [this.certificate.toString('base64')] },
      ),
    };
  }
  /**
   * The token that the HTTP status route delivers for the list at `uri`, with the seconds it
   * remains valid. It is signed once and delivered again while the journal still holds the same
   * status bits and at least half of the validity remains; `refresh` signs a new one. The bits
   * are read on every call, so a revocation by any instance changes the next delivery.
   */
  published(uri = this.uri, { refresh = false } = {}) {
    const { bytes } = this.row(uri)?.value ?? this.empty(),
      at = now();
    let held = this.publishedTokens.get(uri);
    if (refresh || !held || !equal(held.bytes, bytes) || held.iat > at || held.exp - at < 150) {
      held = { bytes: Buffer.from(bytes), ...this.sign(uri, bytes) };
      this.publishedTokens.set(uri, held);
    }
    return { token: held.token, maxAge: Math.min(held.exp - at, 300) };
  }
}
/**
 * @returns {Readonly<{status: 'GOOD'|'REVOKED'|'INVALID'|'STALE'|'UNKNOWN'|'UNSUPPORTED',
 * overall: 'VALID'|'INVALID'|'INDETERMINATE'|'UNSUPPORTED', reason?: string}>}
 */
export function verifyStatusList(token, options) {
  return examineStatusList(token, options).assessment;
}
/**
 * The assessment of `verifyStatusList` with what a token cache needs besides: `authentic`, whether
 * the signature of the token verified, and the `sub` and `iat` that could then be read.
 */
export function examineStatusList(token, options) {
  const seen = { authentic: false, claims: undefined },
    assessment = evaluateStatusEvidence(
      () => inspectStatusList(token, options, seen),
      'STATUS_LIST',
    );
  return { assessment, ...seen };
}
function inspectStatusList(
  token,
  { publicKey, uri, index, at = now(), strictZlibStream = false },
  seen,
) {
  requireThat(Number.isSafeInteger(at) && at >= 0, 'STATUS_LIST_TIME');
  if (token === undefined || token === null)
    return Object.freeze({
      status: 'UNKNOWN',
      overall: 'INDETERMINATE',
      reason: 'STATUS_LIST_MISSING',
    });
  // Status freshness is evidence availability, not authorization-token expiry.
  // Authenticate and validate the complete status value before classifying it.
  const { payload } = verifyJWS(token, publicKey, { typ: 'statuslist+jwt' });
  seen.authentic = true;
  const c = decodeJSON(payload);
  requireThat(c !== null && typeof c === 'object' && !Array.isArray(c), 'STATUS_LIST_CONTEXT');
  seen.claims = { sub: c.sub, iat: c.iat };
  const { iss, sub, iat, exp, nbf, status_list: list } = c,
    bits = list?.bits,
    numericDate = (value) => Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER;
  requireThat(
    (iss === undefined || typeof iss === 'string') &&
      typeof sub === 'string' && sub === uri &&
      numericDate(iat) &&
      (exp === undefined || (numericDate(exp) && exp > iat)) &&
      (nbf === undefined || (numericDate(nbf) && nbf >= 0 && (exp === undefined || nbf < exp))) &&
      [1, 2, 4, 8].includes(bits) &&
      Number.isSafeInteger(index) &&
      index >= 0,
    'STATUS_LIST_CONTEXT',
  );
  const unsupported = [
    [iss === undefined, 'STATUS_LIST_ISS_MISSING'],
    [iss !== uri, 'STATUS_LIST_ISS_MISMATCH'],
    [exp === undefined, 'STATUS_LIST_EXP_MISSING'],
    [!Number.isInteger(iat), 'STATUS_LIST_IAT_FRACTION'],
    [!Number.isInteger(exp), 'STATUS_LIST_EXP_FRACTION'],
    [nbf !== undefined && !Number.isInteger(nbf), 'STATUS_LIST_NBF_FRACTION'],
    [iat < 0, 'STATUS_LIST_IAT_NEGATIVE'],
    [exp - iat > 300, 'STATUS_LIST_WINDOW_UNSUPPORTED'],
    [bits !== 1, 'STATUS_LIST_BITS_UNSUPPORTED'],
  ].find(([unselected]) => unselected)?.[1];
  // The PQ mdoc entry uses its component's closed profile and strict stream checks.
  if (strictZlibStream === true) requireThat(!unsupported, 'STATUS_LIST_CONTEXT');
  const compressed = unb64u(list.lst);
  // With the window of the header, the runtime refuses a longer distance only at some places of the
  // output. The full window makes the result independent of the place.
  let inflated;
  try {
    inflated = inflateSync(compressed, {
      maxOutputLength: 1048576,
      windowBits: 15,
      info: strictZlibStream === true,
    });
  } catch (error) {
    if (strictZlibStream === true || error.code !== 'ERR_BUFFER_TOO_LARGE') throw error;
    requireThat(admitsTTL(c.ttl), 'STATUS_LIST_TTL');
    return statusResult('UNSUPPORTED', unsupported ?? 'STATUS_LIST_SIZE_UNSUPPORTED');
  }
  // The selected PQ mdoc profile admits one complete zlib stream. The generic
  // OpenID status-list path retains its existing input policy.
  const b = strictZlibStream === true ? inflated.buffer : inflated;
  if (strictZlibStream === true)
    requireThat(inflated.engine.bytesWritten === compressed.length, 'STATUS_LIST_STREAM');
  requireThat(index < b.length * 8 / bits, 'STATUS_INDEX');
  requireThat(admitsTTL(c.ttl), 'STATUS_LIST_TTL');
  if (unsupported) return statusResult('UNSUPPORTED', unsupported);
  if (c.iat > at || (c.nbf !== undefined && c.nbf > at))
    return Object.freeze({
      status: 'UNKNOWN',
      overall: 'INDETERMINATE',
      reason: 'STATUS_LIST_NOT_YET_KNOWN',
    });
  if (b[index >> 3] & (1 << (index & 7)))
    return Object.freeze({ status: 'REVOKED', overall: 'INVALID', reason: 'STATUS_LIST_REVOKED' });
  if (c.exp <= at)
    return Object.freeze({
      status: 'STALE',
      overall: 'INDETERMINATE',
      reason: 'STATUS_LIST_STALE',
    });
  return Object.freeze({ status: 'GOOD', overall: 'VALID' });
}

export class CredentialIssuer {
  constructor({
    issuer,
    // statusURIFor(n) names status list n, or returns undefined when there is no further list.
    // Without it the default first list continues at <issuer>/status/<n> and a custom
    // statusURI has one list.
    statusURIFor,
    statusURI,
    journal,
    privateKey,
    certificate,
    clients,
    walletRoots = [],
    keyAttestationRoots = [],
    requireKeyAttestation = false,
    enforceDPoPNonce = false,
    authorizeCredential = () => true,
    // Rechecks the offer's subject binding before a refresh grant; throws or returns false to refuse.
    authorizeRefresh = () => true,
    mintCredential,
    mdocDocType = DOCTYPE,
    mdocNamespace = NAMESPACE,
    // The selected holder proof is ML-DSA-65. An ES256 holder proof for an ISO mdoc holder is
    // accepted only when the issuer selects it and names the ISO 18013 identity exception.
    mdocProofAlgorithms = ['ML-DSA-65'],
    classicalException,
  }) {
    const firstURI = statusURIFor?.(1);
    if (statusURI === undefined) {
      if (statusURIFor === undefined) statusURI = issuer + '/status/1';
      else {
        requireListURI(
          isStatusListURI(firstURI) || storedStatusList(journal, firstURI),
          'statusURIFor(1)',
        );
        statusURI = firstURI;
      }
    }
    requireThat(
      Array.isArray(mdocProofAlgorithms) &&
        mdocProofAlgorithms.length === 1 &&
        ['ES256', 'ML-DSA-65'].includes(mdocProofAlgorithms[0]),
      'MDOC_PROOF_ALGORITHM',
    );
    if (mdocProofAlgorithms[0] === 'ES256')
      requireClassicalPrimitive('openid.mdocProofES256', classicalException);
    Object.assign(this, {
      issuer,
      statusURI,
      journal,
      privateKey,
      certificate,
      clients,
      walletRoots,
      keyAttestationRoots,
      requireKeyAttestation,
      enforceDPoPNonce,
      authorizeCredential,
      authorizeRefresh,
      mintCredential,
      mdocDocType,
      mdocNamespace,
      mdocProofAlgorithms: [...mdocProofAlgorithms],
    });
    requireListURI(
      statusURIFor === undefined ||
        (typeof statusURI === 'string' && firstURI === statusURI),
      'statusURIFor(1) must match statusURI',
    );
    this.status = new StatusList({
      journal,
      uri: statusURI,
      privateKey,
      certificate,
      uriFor:
        statusURIFor ??
        (statusURI === issuer + '/status/1' ? (n) => issuer + '/status/' + n : undefined),
    });
    for (const name of ['par', 'authorize', 'token', 'credential', 'deferred', 'notification']) {
      const method = this[name].bind(this);
      this[name] = (...args) => {
        let committed;
        const value = journal.transaction(() => {
          try {
            return method(...args);
          } catch (error) {
            // A rejection that must still record state (an attempt counter) commits first.
            if (!commitBeforeThrow.has(error)) throw error;
            committed = error;
            return undefined;
          }
        });
        if (committed) throw committed;
        return value;
      };
    }
  }
  // The status references that outlive a rolled-back credential request; see StatusList.allocate.
  statusReservations() {
    return {};
  }
  metadata() {
    return {
      credential_issuer: this.issuer,
      authorization_servers: [this.issuer],
      credential_endpoint: this.issuer + '/credential',
      nonce_endpoint: this.issuer + '/nonce',
      deferred_credential_endpoint: this.issuer + '/deferred',
      notification_endpoint: this.issuer + '/notification',
      batch_credential_issuance: { batch_size: 10 },
      credential_response_encryption: {
        alg_values_supported: ['ECDH-ES'],
        enc_values_supported: ['A128GCM', 'A256GCM'],
        encryption_required: false,
      },
      credential_configurations_supported: {
        [MDOC_CONFIG]: {
          format: 'mso_mdoc',
          scope: MDOC_CONFIG,
          doctype: this.mdocDocType,
          cryptographic_binding_methods_supported: ['cose_key'],
          credential_signing_alg_values_supported:
            this.mdocProofAlgorithms[0] === 'ML-DSA-65' ? [-49] : [-7],
          proof_types_supported: {
            jwt: {
              proof_signing_alg_values_supported: [...this.mdocProofAlgorithms],
              ...(this.requireKeyAttestation ? { key_attestations_required: {} } : {}),
            },
          },
        },
        [CONFIG_ID]: {
          format: 'dc+sd-jwt',
          scope: CONFIG_ID,
          vct: VC_TYPE,
          cryptographic_binding_methods_supported: ['jwk'],
          credential_signing_alg_values_supported: ['ES256', 'ML-DSA-65', 'ML-DSA-87'],
          proof_types_supported: {
            jwt: {
              proof_signing_alg_values_supported: [...SD_JWT_PROOF_ALGORITHMS],
              ...(this.requireKeyAttestation ? { key_attestations_required: {} } : {}),
            },
          },
        },
      },
    };
  }
  signedMetadata() {
    return signJWS(
      { ...this.metadata(), iss: this.issuer, sub: this.issuer, iat: now(), exp: now() + 300 },
      this.privateKey,
      { typ: 'openidvci-issuer-metadata+jwt', x5c: [this.certificate.toString('base64')] },
    );
  }
  dpopNonce() {
    for (let attempt = 0; ; attempt++) {
      const r = dpopStorage(() => this.journal.get('dpop-nonce', this.issuer));
      if (r && r.value.expiresAt > now()) return r.value.nonce;
      const nonce = b64u(random());
      try {
        dpopStorage(() => this.journal.put(
          'dpop-nonce', this.issuer, { nonce, expiresAt: now() + 300 }, r?.revision ?? -1,
        ));
        return nonce;
      } catch (error) {
        // Another process has just written the next nonce, which serves this one too.
        if (attempt > 0 || error?.code !== 'CAS_CONFLICT') throw error;
      }
    }
  }
  requireDPoP(headers) {
    if (this.enforceDPoPNonce) {
      const nonce = this.dpopNonce();
      requireThat(
        headers.dpop && dpopInput(() => decodeJSON(decodeJWS(headers.dpop).payload).nonce) === nonce,
        'use_dpop_nonce',
      );
    }
  }
  authorizationMetadata() {
    return {
      issuer: this.issuer,
      authorization_endpoint: this.issuer + '/authorize',
      token_endpoint: this.issuer + '/token',
      pushed_authorization_request_endpoint: this.issuer + '/par',
      require_pushed_authorization_requests: true,
      grant_types_supported: ['authorization_code', PRE_AUTH, 'refresh_token'],
      response_types_supported: ['code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
      // The algorithms jose.verifyDPoP accepts.
      dpop_signing_alg_values_supported: [...DPOP_ALGORITHMS],
      authorization_response_iss_parameter_supported: true,
    };
  }
  authenticate(params, headers, url) {
    const client = this.clients.get(params.client_id);
    requireThat(client, 'invalid_client');
    // A registration names one authentication method (private_key_jwt when it names none); a
    // request uses that method and no other (RFC 6749 section 2.3).
    const method = client.tokenEndpointAuthMethod ?? 'private_key_jwt',
      attested =
        headers['oauth-client-attestation'] !== undefined ||
        headers['oauth-client-attestation-pop'] !== undefined,
      asserted =
        params.client_assertion !== undefined || params.client_assertion_type !== undefined;
    requireThat(
      CLIENT_AUTH_METHODS.includes(method) &&
        !(attested && asserted) &&
        attested === (method === 'attest_jwt_client_auth'),
      'invalid_client',
    );
    if (attested) {
      requireThat(
        typeof headers['oauth-client-attestation'] === 'string' &&
          typeof headers['oauth-client-attestation-pop'] === 'string',
        'invalid_client',
      );
      verifyWalletAttestation(
        headers['oauth-client-attestation'],
        headers['oauth-client-attestation-pop'],
        {
          roots: this.walletRoots,
          clientID: params.client_id,
          issuer: this.issuer,
          journal: this.journal,
        },
      );
    } else {
      requireThat(
        params.client_assertion_type === 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        'invalid_client',
      );
      let a;
      try {
        const assertion = verifyJWT(params.client_assertion, client.publicKey, {
          audience: this.issuer,
          maxAge: 60,
        });
        // Client authentication uses the issuer as its sole audience; grant JWTs have separate rules.
        requireThat(assertion.claims.aud === this.issuer, 'JWT_AUDIENCE');
        requireThat(
          assertion.header.typ === undefined ||
            matchesJOSEType(assertion.header.typ, 'JWT') ||
            matchesJOSEType(assertion.header.typ, 'client-authentication+jwt'),
          'JWS_TYPE',
        );
        a = assertion.claims;
      } catch (cause) {
        const error = new ProtocolError('invalid_client');
        error.cause = cause;
        throw error;
      }
      requireThat(
        a.iss === params.client_id &&
          a.sub === params.client_id &&
          a.exp > now() &&
          a.exp <= now() + 120 &&
          typeof a.jti === 'string' &&
          !this.journal.get('client-assertion', a.jti),
        'invalid_client',
      );
      this.journal.put('client-assertion', a.jti, { expiresAt: a.exp });
    }
    return client;
  }
  offer({
    claims,
    subjectID,
    configurationID = MDOC_CONFIG,
    preAuthorized = false,
    txCode,
    expiresIn = 300,
  }) {
    requireThat(
      [CONFIG_ID, MDOC_CONFIG].includes(configurationID),
      'unknown_credential_configuration',
    );
    // The tx_code hash is salted per offer, so one table of six-digit codes does not serve
    // every offer in a journal.
    const id = b64u(random()),
      txCodeSalt = txCode ? random(16) : Buffer.alloc(0),
      grant = {
        claims,
        subjectID,
        configurationID,
        grantType: preAuthorized ? PRE_AUTH : 'authorization_code',
        issued: false,
        expiresAt: now() + expiresIn,
        used: false,
        txCodeSalt,
        txCodeHash: txCode ? txCodeHash(txCodeSalt, txCode) : Buffer.alloc(0),
      };
    this.journal.put('offers', grantKey(id), grant);
    return {
      credential_issuer: this.issuer,
      credential_configuration_ids: [configurationID],
      grants: preAuthorized
        ? {
            [PRE_AUTH]: {
              'pre-authorized_code': id,
              ...(txCode ? { tx_code: { input_mode: 'numeric', length: txCode.length } } : {}),
            },
          }
        : { authorization_code: { issuer_state: id, scope: configurationID } },
    };
  }
  par(params, headers = {}) {
    const client = this.authenticate(params, headers, this.issuer + '/par');
    requireThat(
      params.response_type === 'code' &&
        [CONFIG_ID, MDOC_CONFIG].includes(params.scope) &&
        params.code_challenge_method === 'S256' &&
        /^[A-Za-z0-9_-]{43}$/.test(params.code_challenge) &&
        client.redirectURIs.includes(params.redirect_uri) &&
        typeof params.state === 'string' &&
        params.state.length >= 16 &&
        // Every authorization here redeems an issuer-initiated offer.
        typeof params.issuer_state === 'string' &&
        params.issuer_state.length > 0,
      'invalid_request',
    );
    const requestURI = 'urn:ietf:params:oauth:request_uri:' + b64u(random());
    this.journal.put('par', requestURI, { params, expiresAt: now() + 90, used: false });
    return { request_uri: requestURI, expires_in: 90 };
  }
  authorize({ request_uri, client_id }, { approved, subjectID }) {
    requireThat(approved === true, 'access_denied');
    const row = this.journal.get('par', request_uri),
      p = row?.value.params;
    requireThat(
      row && !row.value.used && row.value.expiresAt > now() && p.client_id === client_id,
      'invalid_request_uri',
    );
    const offerID = grantKey(p.issuer_state),
      offer = offerID && this.journal.get('offers', offerID);
    requireThat(
      offer &&
        !offer.value.used &&
        offer.value.expiresAt > now() &&
        offer.value.subjectID === subjectID &&
        offer.value.grantType === 'authorization_code' &&
        offer.value.configurationID === p.scope,
      'invalid_grant',
    );
    this.journal.put('offers', offerID, { ...offer.value, used: true }, offer.revision);
    this.journal.put('par', request_uri, { ...row.value, used: true }, row.revision);
    const code = b64u(random());
    this.journal.put('codes', grantKey(code), {
      params: p,
      offerID,
      expiresAt: now() + CODE_LIFETIME,
      used: false,
    });
    return { redirect_uri: p.redirect_uri, code, state: p.state, iss: this.issuer };
  }
  token(params, headers = {}) {
    this.requireDPoP(headers);
    this.authenticate(params, headers, this.issuer + '/token');
    const jkt = verifyDPoP(headers.dpop, {
      method: 'POST',
      url: this.issuer + '/token',
      journal: this.journal,
    });
    let offerID, grantRow, namespace, id;
    const reject = () => {
      const rejection = new ProtocolError('invalid_grant');
      commitBeforeThrow.add(rejection);
      throw rejection;
    };
    if (params.grant_type === 'authorization_code') {
      namespace = 'codes';
      id = grantKey(params.code);
      grantRow = id && this.journal.get(namespace, id);
      const p = grantRow?.value.params;
      // RFC 6749 sections 4.1.2 and 10.5: a code its client presents again is refused, and the
      // tokens issued from it are revoked with their offer.
      if (grantRow?.value.used && p.client_id === params.client_id) {
        const offer = this.journal.get('offers', grantRow.value.offerID);
        if (offer && !offer.value.revoked)
          this.journal.put(
            'offers',
            grantRow.value.offerID,
            { ...offer.value, revoked: true },
            offer.revision,
          );
        reject();
      }
      requireThat(
        p &&
          p.client_id === params.client_id &&
          p.redirect_uri === params.redirect_uri &&
          /^[A-Za-z0-9._~-]{43,128}$/.test(params.code_verifier) &&
          p.code_challenge === b64u(sha256(Buffer.from(params.code_verifier))),
        'invalid_grant',
      );
      offerID = grantRow.value.offerID;
    } else if (params.grant_type === PRE_AUTH) {
      namespace = 'offers';
      id = grantKey(params['pre-authorized_code']);
      grantRow = id && this.journal.get(namespace, id);
      requireThat(grantRow && grantRow.value.grantType === PRE_AUTH, 'invalid_grant');
      const txCode = typeof params.tx_code === 'string' ? params.tx_code : '';
      if (grantRow.value.txCodeHash.length &&
          !equal(grantRow.value.txCodeHash, txCodeHash(grantRow.value.txCodeSalt, txCode))) {
        // DCP draft-03: transaction codes have an attempt limit. Each failure is
        // recorded before the rejection; the limit consumes the grant.
        const failures = (grantRow.value.txCodeFailures ?? 0) + 1;
        this.journal.put(namespace, id, { ...grantRow.value, txCodeFailures: failures,
          ...(failures >= TX_CODE_MAX_ATTEMPTS ? { used: true } : {}) }, grantRow.revision);
        reject();
      }
      offerID = id;
    } else if (params.grant_type === 'refresh_token') {
      namespace = 'refresh';
      id = grantKey(params.refresh_token);
      grantRow = id && this.journal.get(namespace, id);
      requireThat(
        grantRow && grantRow.value.clientID === params.client_id && grantRow.value.jkt === jkt,
        'invalid_grant',
      );
      offerID = grantRow.value.offerID;
      // A refresh token only carries an offer to its first issuance: it ends with the offer,
      // after issuance, after a code replay and when the subject binding is no longer active.
      const offer = this.journal.get('offers', offerID);
      let authorized = false;
      try {
        authorized =
          !!offer &&
          !offer.value.issued &&
          !offer.value.revoked &&
          offer.value.expiresAt > now() &&
          this.authorizeRefresh({ offer: offer.value, clientID: params.client_id }) === true;
      } catch (cause) {
        const error = new ProtocolError('invalid_grant');
        error.cause = cause;
        throw error;
      }
      requireThat(authorized, 'invalid_grant');
    } else throw Error('unsupported_grant_type');
    requireThat(
      grantRow && !grantRow.value.used && grantRow.value.expiresAt > now(),
      'invalid_grant',
    );
    const offer = this.journal.get('offers', offerID);
    requireThat(offer && !offer.value.revoked, 'invalid_grant');
    const accessToken = b64u(random()),
      refreshToken = b64u(random()),
      accessID = grantKey(accessToken),
      refreshID = grantKey(refreshToken);
    this.journal.put(namespace, id, { ...grantRow.value, used: true }, grantRow.revision);
    this.journal.put('access', accessID, {
      offerID,
      clientID: params.client_id,
      jkt,
      expiresAt: now() + ACCESS_LIFETIME,
    });
    // F14: the refresh chain cannot outlive the offer, so first issuance has an absolute end.
    this.journal.put('refresh', refreshID, {
      offerID,
      clientID: params.client_id,
      jkt,
      expiresAt: Math.min(now() + 86400, offer.value.expiresAt),
      used: false,
    });
    return {
      access_token: accessToken,
      token_type: 'DPoP',
      expires_in: ACCESS_LIFETIME,
      refresh_token: refreshToken,
      scope: offer.value.configurationID,
    };
  }
  nonce() {
    return { c_nonce: this.journal.issueNonce('oid4vci', 120) };
  }
  access(headers, url) {
    const token = dpopAccessToken(headers.authorization);
    if (!token && headers.authorization === undefined) this.requireDPoP(headers);
    requireThat(token, 'invalid_token');
    const r = dpopStorage(() => this.journal.get('access', grantKey(token))),
      at = now();
    requireThat(
      r &&
        (r.value.expiresAt > at ||
          // Then the token still collects its deferred credential and acknowledges it.
          (['/deferred', '/notification'].some((path) => url === this.issuer + path) &&
            r.value.deferredExpiresAt > at)) &&
        !dpopStorage(() => this.journal.get('offers', r.value.offerID))?.value.revoked,
      'invalid_token',
    );
    this.requireDPoP(headers);
    verifyDPoP(headers.dpop, {
      method: 'POST',
      url,
      accessToken: token,
      expectedThumbprint: r.value.jkt,
      journal: this.journal,
    });
    return r.value;
  }
  // The holder keys and the grant of a credential request, or the stored result of a retry. A path
  // constraint of a key attestation is reported after every other check of the request. The
  // transaction around the endpoint then keeps nothing, not even the use of the nonce.
  admittedRequest(params, headers, defer, hold) {
    const access = this.access(headers, this.issuer + '/credential');
    requireThat(
      [CONFIG_ID, MDOC_CONFIG].includes(params.credential_configuration_id) &&
        Object.hasOwn(params, 'credential_configuration_id') &&
        !Object.hasOwn(params, 'credential_identifier'),
      'unknown_credential_configuration',
    );
    const proofs = params.proofs;
    requireThat(
      proofs &&
        Object.keys(proofs).length === 1 &&
        Array.isArray(proofs.jwt) &&
        proofs.jwt.length >= 1 &&
        proofs.jwt.length <= 10,
      'invalid_proof',
    );
    const mdoc = params.credential_configuration_id === MDOC_CONFIG,
      proofAlgorithms = mdoc ? this.mdocProofAlgorithms : SD_JWT_PROOF_ALGORITHMS;
    const holderKeys = proofs.jwt.map((token) => {
      try {
        const h = decodeJWS(token).header;
        requireThat(
          Object.hasOwn(h, 'jwk') && !Object.hasOwn(h, 'kid') && !Object.hasOwn(h, 'x5c'),
          'invalid_proof',
        );
        const k = importPublicJWK(h.jwk),
          p = verifyJWT(token, k, {
            typ: 'openid4vci-proof+jwt',
            audience: this.issuer,
            maxAge: 120,
          }).claims;
        requireThat(typeof p.aud === 'string', 'JWT_AUDIENCE');
        requireThat(!Object.hasOwn(p, 'iss') || p.iss === access.clientID, 'invalid_proof');
        requireThat(typeof p.nonce === 'string', 'invalid_nonce');
        if (this.requireKeyAttestation || Object.hasOwn(h, 'key_attestation'))
          verifyKeyAttestation(
            h.key_attestation,
            { roots: this.keyAttestationRoots, nonce: p.nonce, holderJWK: h.jwk,
              allowedAlgorithms: proofAlgorithms },
            hold,
          );
        if (mdoc)
          requireThat(
            proofAlgorithms.includes(h.alg) &&
              (h.alg === 'ES256'
                ? h.jwk.kty === 'EC' && h.jwk.crv === 'P-256'
                : h.jwk.kty === 'AKP' && h.jwk.alg === 'ML-DSA-65'),
            'invalid_proof',
          );
        return { jwk: h.jwk, nonce: p.nonce };
      } catch (error) {
        error.oauthError = error.code === 'invalid_nonce' ? 'invalid_nonce' : 'invalid_proof';
        throw error;
      }
    });
    // OpenID4VCI 1.0 section 8.3: each key provided by the Wallet binds at most one Credential.
    requireThat(
      new Set(holderKeys.map((k) => thumbprint(k.jwk))).size === holderKeys.length,
      'invalid_proof',
    );
    for (const nonce of new Set(holderKeys.map((k) => k.nonce))) {
      try {
        this.journal.consumeNonce('oid4vci', nonce);
      } catch (error) {
        if (error.code === 'NONCE_EXPIRED_OR_REPLAY') error.oauthError = 'invalid_nonce';
        throw error;
      }
    }
    const offer = this.journal.get('offers', access.offerID);
    requireThat(
      offer &&
        offer.value.configurationID === params.credential_configuration_id,
      'invalid_credential_request',
    );
    // Only an absent member asks for a plaintext response.
    requireThat(params.credential_response_encryption !== null, 'invalid_encryption_parameters');
    const requestHash = H('CredentialIssuance', {
      configurationID: params.credential_configuration_id,
      holders: holderKeys.map((k) => thumbprint(k.jwk)),
      encryption: params.credential_response_encryption ?? null,
      defer,
    }), previous = this.journal.get('credential-results', access.offerID);
    const authorize = () => {
      for (const k of holderKeys)
        requireThat(
          this.authorizeCredential({ offer: offer.value, holderJWK: k.jwk, access }) === true,
          'credential_request_denied',
        );
    };
    if (previous) {
      requireThat(equal(previous.value.requestHash, requestHash), 'ISSUANCE_CONFLICT');
      // A stored result is returned only while its authorization still holds, so an identical
      // retry after a device binding is revoked is refused like a new request.
      authorize();
      return { previous };
    }
    requireThat(!offer.value.issued, 'invalid_credential_request');
    this.journal.put('offers', access.offerID, { ...offer.value, issued: true }, offer.revision);
    authorize();
    // Every check of the request comes before the first mint: a mint may append to a credential
    // log in its own journal, which a later rejection here would not roll back.
    if (params.credential_response_encryption !== undefined) {
      requireResponseEncryption(params.credential_response_encryption);
      try {
        importPublicJWK(params.credential_response_encryption.jwk);
      } catch {
        throw new ProtocolError('invalid_encryption_parameters');
      }
    }
    return { access, holderKeys, offer, requestHash };
  }
  credential(params, headers = {}, { defer = false, onDeferred } = {}) {
    const { access, holderKeys, offer, requestHash, previous } = reportingConstraints(
      undefined,
      (hold) => this.admittedRequest(params, headers, defer, hold),
    );
    if (defer) onDeferred?.();
    if (previous) return previous.value.result;
    const remember = (result) => {
      this.journal.put('credential-results', access.offerID, { requestHash, result });
      return result;
    };
    // Each allocation can open another list and refuse its URI, so all come before the first mint.
    const statuses = holderKeys.map(() => this.status.allocate(this.statusReservations(offer.value)));
    const credentials = holderKeys.map((k, i) => {
      const status = statuses[i];
      if (this.mintCredential)
        return this.mintCredential({
          offer: offer.value,
          offerID: access.offerID,
          holderJWK: k.jwk,
          status,
          configurationID: params.credential_configuration_id,
        });
      return {
        credential:
          params.credential_configuration_id === MDOC_CONFIG
            ? b64u(
                issueMdoc({
                  claims: { ...offer.value.claims, issuer: this.issuer, status },
                  holderJWK: k.jwk,
                  privateKey: this.privateKey,
                  certificate: this.certificate,
                  docType: this.mdocDocType,
                  namespace: this.mdocNamespace,
                }),
              )
            : issueSDJWT(
                {
                  claims: offer.value.claims,
                  issuer: this.issuer,
                  holderJWK: k.jwk,
                  vct: VC_TYPE,
                  status,
                },
                this.privateKey,
                { x5c: [this.certificate.toString('base64')] },
              ).credential,
      };
    });
    const notification_id = b64u(random());
    this.journal.put('notifications', notification_id, {
      clientID: access.clientID,
      offerID: access.offerID,
      received: false,
    });
    const response = { credentials, notification_id };
    if (defer) {
      const transaction_id = b64u(random()),
        expiresAt = now() + DEFERRED_LIFETIME,
        accessID = grantKey(dpopAccessToken(headers.authorization)),
        token = this.journal.get('access', accessID);
      // The holder keys let deferred() ask authorizeCredential again before it delivers.
      this.journal.put('deferred', transaction_id, {
        response,
        holders: holderKeys.map((k) => k.jwk),
        clientID: access.clientID,
        offerID: access.offerID,
        expiresAt,
        used: false,
      });
      this.journal.put('access', accessID, { ...token.value, deferredExpiresAt: expiresAt }, token.revision);
      // OpenID4VCI 1.0 section 8.3: a requested encryption applies whatever the content.
      const acknowledgment = { transaction_id, interval: 1 };
      return remember(
        params.credential_response_encryption !== undefined
          ? encryptResponse(acknowledgment, params.credential_response_encryption)
          : acknowledgment,
      );
    }
    if (params.credential_response_encryption !== undefined)
      return remember(encryptResponse(response, params.credential_response_encryption));
    return remember(response);
  }
  deferred(params, headers) {
    const a = this.access(headers, this.issuer + '/deferred');
    requireThat(typeof params.transaction_id === 'string', 'invalid_transaction_id');
    const row = this.journal.get('deferred', params.transaction_id);
    requireThat(
      row &&
        !row.value.used &&
        row.value.expiresAt > now() &&
        row.value.clientID === a.clientID &&
        row.value.offerID === a.offerID,
      'invalid_transaction_id',
    );
    // A stored deferred result is delivered only while its authorization still holds. A row
    // written by an earlier release carries no holder keys and cannot be rechecked.
    requireThat(
      Array.isArray(row.value.holders) && row.value.holders.length > 0,
      'DEFERRED_TRANSACTION_FORMAT',
    );
    const offer = this.journal.get('offers', row.value.offerID);
    requireThat(offer, 'credential_request_denied');
    for (const holderJWK of row.value.holders)
      requireThat(
        this.authorizeCredential({ offer: offer.value, holderJWK, access: a }) === true,
        'credential_request_denied',
      );
    // OpenID4VCI 1.0 sections 9.1 and 9.2: the deferred request's own
    // credential_response_encryption decides, whatever the initial request carried.
    const encryption = params.credential_response_encryption;
    if (encryption !== undefined) requireResponseEncryption(encryption);
    this.journal.put('deferred', params.transaction_id, { ...row.value, used: true }, row.revision);
    return encryption !== undefined ? encryptResponse(row.value.response, encryption) : row.value.response;
  }
  notification(params, headers) {
    const a = this.access(headers, this.issuer + '/notification'),
      r =
        typeof params.notification_id === 'string'
          ? this.journal.get('notifications', params.notification_id)
          : undefined;
    requireThat(
      r &&
        r.value.clientID === a.clientID &&
        r.value.offerID === a.offerID &&
        (!r.value.received || r.value.event === params.event) &&
        ['credential_accepted', 'credential_failure', 'credential_deleted'].includes(params.event),
      'invalid_notification_id',
    );
    this.journal.put(
      'notifications',
      params.notification_id,
      { ...r.value, received: true, event: params.event },
      r.revision,
    );
    return {};
  }
  // Retention. Deletes rows no request can use any more: replay records once the proofs they
  // record have expired, PAR requests, unused codes and tokens at their last usable time, and an offer
  // with its used codes, results and notifications once every token derived from it has
  // expired. Expired nonces go with them. A deployment runs this off the request path; each
  // call deletes at most `limit` rows, nonces included, journal rows first. A credential log
  // reservation counts once, with its status row.
  purge({ at = now(), limit = 1000 } = {}) {
    requireThat(
      Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(limit) && limit > 0,
      'RETENTION_PARAMETERS',
    );
    const offerEnd = (offerID) => {
      const offer = this.journal.get('offers', offerID);
      return offer ? offer.value.expiresAt + OFFER_RETENTION : -Infinity;
    };
    const deleted = purgeRows(
      this.journal,
      [
        ['dpop', (v) => v.expiresAt + REPLAY_SKEW],
        ['client-assertion', (v) => v.expiresAt + REPLAY_SKEW],
        ['wallet-pop', (v) => v.expiresAt + REPLAY_SKEW],
        ['par', (v) => v.expiresAt],
        // A used code stays while its tokens live, so a replay can still revoke them.
        ['codes', (v) => (v.used ? offerEnd(v.offerID) : v.expiresAt)],
        ['access', (v) => Math.max(v.expiresAt, v.deferredExpiresAt ?? v.expiresAt)],
        ['refresh', (v) => v.expiresAt],
        ['deferred', (v) => v.expiresAt],
        ['notifications', (v) => offerEnd(v.offerID)],
        ['credential-results', (v, id) => offerEnd(id)],
        ['offers', (v) => v.expiresAt + OFFER_RETENTION],
      ],
      { at, limit },
    );
    const left = limit - Object.values(deleted).reduce((sum, count) => sum + count, 0);
    return { deleted, nonces: left > 0 ? this.journal.purgeNonces(at, left) : 0 };
  }
}

// Deletes the rows of each namespace whose retention end, computed from the row, has passed.
function purgeRows(journal, rules, { at, limit }) {
  const deleted = {};
  let budget = limit;
  for (const [namespace, end] of rules)
    for (const { id } of journal.list(namespace)) {
      if (budget === 0) return deleted;
      journal.transaction(() => {
        const row = journal.get(namespace, id);
        if (!row || !(end(row.value, id) <= at)) return;
        journal.delete(namespace, id, row.revision);
        deleted[namespace] = (deleted[namespace] ?? 0) + 1;
        budget--;
      });
    }
  return deleted;
}

// OpenID4VCI 1.0 sections 8.2 and 10 carry the key management algorithm as the JWK's alg.
// A top-level alg from earlier drafts is accepted when it names the same algorithm.
function requireResponseEncryption(e) {
  const alg = e?.jwk && Object.hasOwn(e.jwk, 'alg') ? e.jwk.alg : e?.alg;
  requireThat(
    alg === 'ECDH-ES' &&
      (e.alg === undefined || e.alg === alg) &&
      ['A128GCM', 'A256GCM'].includes(e.enc) &&
      e.zip === undefined &&
      e.jwk.kty === 'EC' &&
      e.jwk.crv === 'P-256' &&
      !Object.hasOwn(e.jwk, 'd'),
    'invalid_encryption_parameters',
  );
}
function encryptResponse(response, e) {
  return encryptJWE(response, e.jwk, {
    enc: e.enc,
    kid: e.jwk.kid,
    classicalException: OPENID_TRANSPORT,
  });
}

const STATIC_WALLET_AUDIENCE = 'https://self-issued.me/v2';
function requireVPRequestAudience(request) {
  const audience = request.aud;
  requireThat(
    audience === STATIC_WALLET_AUDIENCE ||
      (Array.isArray(audience) &&
        audience.every((value) => typeof value === 'string') &&
        audience.some((value) => value === STATIC_WALLET_AUDIENCE)),
    'VP_REQUEST_AUDIENCE',
  );
}

export class PresentationVerifier {
  constructor({ baseURL, journal, privateKey, certificate, issuerRegistry, trustRoots }) {
    Object.assign(this, { baseURL, journal, privateKey, certificate, issuerRegistry, trustRoots });
    this.clientID = 'x509_hash:' + b64u(sha256(certificate));
    this.statusCache = new StatusTokenCache();
  }
  signedRequest(id) {
    const r = this.journal.get('vp', id),
      request = r?.value.request;
    requireThat(r?.value.status === 'REQUESTED' && request?.exp > now(), 'VP_STATE');
    requireVPRequestAudience(request);
    return signJWS(request, this.privateKey, {
      typ: 'oauth-authz-req+jwt',
      x5c: [this.certificate.toString('base64')],
    });
  }
  request({
    sessionID,
    claims = ['qualification'],
    activationHash,
    format = 'mso_mdoc',
    displayText = '',
    mode = 'direct_post.jwt',
    origin,
    aki = [],
    identityIssuerID,
    requestBindingHash,
    docType = DOCTYPE,
    namespace = NAMESPACE,
  }) {
    const identityIssuer = identityIssuerID && this.issuerRegistry.get(identityIssuerID);
    let claimPaths;
    if (identityIssuerID) {
      requireThat(
        format === 'mso_mdoc' &&
          identityIssuer?.identityProfile &&
          typeof identityIssuer.validateIdentityStatus === 'function' &&
          requestBindingHash?.length === 64,
        'IDENTITY_ISSUER_POLICY',
      );
      docType = identityIssuer.identityProfile.docType;
      namespace = identityIssuer.identityProfile.namespace;
      claimPaths = identityClaimPaths(identityIssuer.identityProfile, claims);
    }
    requireThat(
      sessionID && ['direct_post.jwt', 'dc_api.jwt'].includes(mode),
      'VP_SESSION_OR_MODE',
    );
    const id = b64u(random()),
      nonce = b64u(random()),
      state = b64u(random()),
      // ECDH-ES P-256 response encryption is OpenID transport (named exception).
      encryption = generate('ec', { classicalException: OPENID_TRANSPORT }),
      kid = b64u(random(16));
    const request = {
      client_id: this.clientID,
      aud: STATIC_WALLET_AUDIENCE,
      response_type: 'vp_token',
      response_mode: mode,
      nonce,
      state,
      dcql_query: {
        credentials: [
          {
            id: 'qualification',
            format,
            meta: format === 'mso_mdoc' ? { doctype_value: docType } : { vct_values: [VC_TYPE] },
            claims: claimPaths
              ? claimPaths.map((path, i) => ({ id: 'c' + i, path }))
              : [
                  ...new Set(
                    format === 'mso_mdoc' && !identityIssuerID
                      ? [...claims, 'issuer', 'status']
                      : claims,
                  ),
                ].map((name, i) => ({
                  id: 'c' + i,
                  path: format === 'mso_mdoc' ? [namespace, name] : [name],
                })),
            ...(aki.length ? { trusted_authorities: [{ type: 'aki', values: aki }] } : {}),
          },
        ],
      },
      client_metadata: {
        jwks: { keys: [{ ...publicJWK(encryption.publicKey), kid, alg: 'ECDH-ES', use: 'enc' }] },
        encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
        vp_formats_supported: {
          mso_mdoc: { issuerauth_alg_values: [-7, -49], deviceauth_alg_values: [-7, -49] },
          'dc+sd-jwt': {
            'sd-jwt_alg_values': ['ES256', 'ML-DSA-65', 'ML-DSA-87'],
            'kb-jwt_alg_values': ['ES256', 'Ed25519', 'ML-DSA-65', 'ML-DSA-87'],
          },
        },
      },
      ...(mode === 'direct_post.jwt'
        ? { response_uri: this.baseURL + '/response/' + id }
        : { expected_origins: [origin] }),
      iat: now(),
      exp: now() + 120,
    };
    if (mode === 'dc_api.jwt') delete request.state;
    requireThat(['mso_mdoc', 'dc+sd-jwt'].includes(format), 'VP_FORMAT');
    if (activationHash) {
      requireThat(activationHash.length === 64, 'ACTIVATION_HASH');
      request.transaction_data = [
        b64u(
          Buffer.from(
            JSON.stringify({
              type: 'urn:certconcord:activation:1',
              credential_ids: ['qualification'],
              activation_hash: b64u(activationHash),
              display_text: displayText,
            }),
          ),
        ),
      ];
    }
    const signed = signJWS(request, this.privateKey, {
      typ: 'oauth-authz-req+jwt',
      x5c: [this.certificate.toString('base64')],
    });
    this.journal.put('vp', id, {
      request,
      sessionID,
      activationHash: activationHash ?? Buffer.alloc(0),
      privateKey: encryption.privateKey.export({ format: 'der', type: 'pkcs8' }),
      kid,
      status: 'REQUESTED',
      origin: origin ?? '',
      ...(identityIssuerID
        ? {
            identityIssuerID,
            requestBindingHash,
            identityProfileHash: identityProfileHash(identityIssuer.identityProfile),
          }
        : {}),
    });
    return {
      id,
      request,
      signed,
      uri:
        'haip-vp://?' +
        new URLSearchParams({
          client_id: this.clientID,
          request_uri: this.baseURL + '/request/' + id,
        }),
      request_uri: this.baseURL + '/request/' + id,
    };
  }
  // `refreshStatus` requests a new status token instead of using a held one. It defaults to true
  // for an activation, whose result becomes signing evidence.
  async response(id, jwe, options) {
    const { row, answered, responseCode, result } = await reportingConstraintsAsync((hold) =>
      this.#presented(id, jwe, options, hold),
    );
    this.journal.put('vp', id, { ...answered, responseCode, result }, row.revision);
    return { redirect_uri: this.baseURL + '/complete/' + id + '?response_code=' + responseCode };
  }
  async #presented(
    id,
    jwe,
    { sessionID, mode = 'direct_post.jwt', refreshStatus } = {},
    hold,
  ) {
    const row = this.journal.get('vp', id),
      r = row?.value;
    requireThat(
      r && r.status === 'REQUESTED' && r.request.exp > now() && r.request.response_mode === mode,
      'VP_STATE',
    );
    if (mode === 'dc_api.jwt') requireThat(r.sessionID === sessionID, 'VP_SESSION');
    const decoded = decryptJWE(
      jwe,
      createPrivateKey({ key: r.privateKey, type: 'pkcs8', format: 'der' }),
      { kid: r.kid },
    );
    requireThat(
      decoded.state === r.request.state &&
        decoded.vp_token &&
        Object.keys(decoded.vp_token).length === 1 &&
        Array.isArray(decoded.vp_token.qualification) &&
        decoded.vp_token.qualification.length === 1,
      'VP_RESPONSE',
    );
    const token = decoded.vp_token.qualification[0],
      query = r.request.dcql_query.credentials[0];
    let credential, issuer, certificates, statusEvidenceHash, statusAssessment, presentation;
    if (query.format === 'mso_mdoc') {
      const bytes = unb64u(token),
        doc = isoGet(decodeISO(bytes), 'documents')[0],
        issuerSigned = isoGet(doc, 'issuerSigned'),
        chain = issuerCertificateChain(issuerSigned),
        certificate = chain[0];
      issuer = r.identityIssuerID
        ? this.issuerRegistry.get(r.identityIssuerID)
        : [...this.issuerRegistry.values()].find((i) => equal(i.certificate, certificate));
      requireThat(issuer && equal(issuer.certificate, certificate), 'UNTRUSTED_ISSUER');
      if (r.identityIssuerID)
        requireThat(
          this.issuerRegistry.get(r.identityIssuerID) === issuer &&
            query.meta.doctype_value === issuer.identityProfile.docType &&
            equal(r.identityProfileHash, identityProfileHash(issuer.identityProfile)),
          'IDENTITY_ISSUER_POLICY',
        );
      certificates = query.trusted_authorities ? chain : [certificate];
      requireThat(certificates.every(Buffer.isBuffer), 'MDOC_CERTIFICATE_CHAIN');
      verifyX5C(
        { x5c: certificates.map((value) => value.toString('base64')) },
        this.trustRoots,
        { expectedLeaf: issuer.certificate },
        hold,
      );
      const recipient = r.request.client_metadata.jwks.keys[0],
        sessionTranscript = openidTranscript({
          clientID: this.clientID,
          nonce: r.request.nonce,
          responseURI: r.request.response_uri,
          origin: mode === 'dc_api.jwt' ? r.origin : undefined,
          encryptionJWK: recipient,
        });
      const expectedDeviceClaims = r.activationHash.length
        ? new Map([[NAMESPACE, new Map([['activation_hash', r.activationHash]])]])
        : new Map();
      // A live OpenID4VP presentation: the named ISO 18013 identity live-use exception.
      const v = verifyMdoc(
        bytes,
        {
          issuerKey: issuer.publicKey,
          certificate,
          classicalException: ISO_18013_IDENTITY,
          sessionTranscript,
          requested: requestedNamespaces(query.claims.map((c) => c.path)),
          docType: query.meta.doctype_value,
          certificateProfile: r.identityIssuerID
            ? issuer.identityProfile.certificateProfile
            : issuer.certificateProfile,
          expectedDeviceClaims,
        },
        hold,
      );
      credential = {
        mso: v.mso,
        claims: isoPlain(
          v.claims.get(
            r.identityIssuerID ? issuer.identityProfile.namespace : query.claims[0].path[0],
          ) ?? new Map(),
        ),
        namespaces: r.identityIssuerID
          ? isoPlain(
              validateIdentityClaims(
                issuer.identityProfile,
                v.claims,
                query.claims.map((c) => c.path),
              ),
            )
          : undefined,
        holderJWK: v.holderJWK,
        issuerAuthBytes: v.issuerAuthBytes,
      };
      if (!r.identityIssuerID)
        requireThat(this.issuerRegistry.get(credential.claims.issuer) === issuer, 'MDOC_ISSUER_ID');
      // An activation keeps its retained form: the transcript inputs, DeviceSigned,
      // issuerAuth and the three activation elements.
      if (r.activationHash.length && !r.identityIssuerID)
        presentation = mdocActivationPresentation(bytes, {
          transcript:
            mode === 'dc_api.jwt'
              ? {
                  transport: 'OPENID4VP_DC_API_JWT',
                  origin: r.origin,
                  nonce: r.request.nonce,
                  encryptionJWKThumbprint: unb64u(thumbprint(recipient)),
                }
              : {
                  transport: 'OPENID4VP_DIRECT_POST_JWT',
                  clientID: this.clientID,
                  responseURI: r.request.response_uri,
                  nonce: r.request.nonce,
                  encryptionJWKThumbprint: unb64u(thumbprint(recipient)),
                },
          namespace: query.claims[0].path[0],
        });
    } else {
      const issuerJWT = token.split('~')[0],
        { header, payload } = decodeJWS(issuerJWT),
        untrusted = decodeJSON(payload);
      issuer = this.issuerRegistry.get(untrusted.iss);
      requireThat(issuer, 'UNTRUSTED_ISSUER');
      const leaf = verifyX5C(
        header,
        this.trustRoots,
        { expectedLeaf: issuer.certificate },
        hold,
      );
      credential = verifySDJWT(token, issuer.publicKey, {
        issuer: untrusted.iss,
        vct: VC_TYPE,
        primaryVctOnly: true,
        requireKeyBinding: true,
        recipient: this.clientID,
        audience: mode === 'dc_api.jwt' ? 'origin:' + r.origin : this.clientID,
        nonce: r.request.nonce,
        transactionData: r.request.transaction_data,
      });
      for (const c of query.claims)
        requireThat(Object.hasOwn(credential.claims, c.path[0]), 'DCQL_CLAIM_MISSING');
      requireThat(equal(spki(leaf.publicKey), spki(issuer.publicKey)), 'ISSUER_CERTIFICATE_KEY');
      if (query.trusted_authorities)
        certificates = header.x5c.map((value) => decodeX5CCertificate(value));
    }
    if (query.trusted_authorities) requireTrustedAuthority(query, certificates);
    if (r.identityIssuerID) {
      const at = now(),
        binding = identityCredentialBinding({
          mso: credential.mso,
          issuerAuthBytes: credential.issuerAuthBytes,
          holderThumbprint: thumbprint(credential.holderJWK),
        });
      const status = await issuer.validateIdentityStatus({
        claims: credential.claims,
        namespaces: credential.namespaces,
        at,
        certificate: issuer.certificate,
        credential: binding,
      });
      statusAssessment = assessIdentityStatus(
        status,
        issuer.identityProfile,
        credential.mso,
        at,
        binding,
      );
      statusEvidenceHash = H('IdentityStatusAssessment', statusAssessment);
    } else {
      const status = credential.claims.status?.status_list,
        issuerID = query.format === 'mso_mdoc' ? credential.claims.issuer : credential.claims.iss;
      requireThat(
        statusURIAllowed(status?.uri, {
          issuer: issuerID,
          statusURI: issuer.statusURI,
          acceptStatusURI: issuer.acceptStatusURI,
        }),
        'CREDENTIAL_STATUS',
      );
      const assessment = await assessStatus(this.statusCache, {
        issuer: issuerID,
        uri: status.uri,
        refresh: refreshStatus ?? r.activationHash.length > 0,
        retrieve: (options) => issuer.fetchStatus(status.uri, options),
        verify: (statusToken) => {
          const chain = faultHold();
          if (statusToken !== undefined)
            verifyX5C(
              decodeJWS(statusToken).header,
              this.trustRoots,
              { expectedLeaf: issuer.certificate },
              constraintsOnly(chain.hold),
            );
          noteFaults(hold, chain.faults);
          return constrainedStatus(
            examineStatusList(statusToken, {
              publicKey: issuer.publicKey,
              uri: status.uri,
              index: status.idx,
            }),
            chain.faults,
          );
        },
      });
      requireGoodStatus(assessment);
    }
    const responseCode = b64u(random()),
      result = {
        format: query.format,
        claims: credential.claims,
        holderThumbprint: thumbprint(credential.holderJWK),
        activationHash: r.activationHash,
        evidenceHash: sha512(Buffer.from(token)),
        state: 'PRESENTED',
        ...(presentation ? { presentation } : {}),
        ...(r.identityIssuerID
          ? {
              issuerID: r.identityIssuerID,
              docType: query.meta.doctype_value,
              namespace: issuer.identityProfile.namespace,
              namespaces: credential.namespaces,
              identityProfileHash: r.identityProfileHash,
              statusEvidenceHash,
              statusAssessment,
              requestBindingHash: r.requestBindingHash,
            }
          : {}),
      };
    // The one-time response decryption key has served its purpose once the row leaves REQUESTED.
    const answered = { ...r, status: mode === 'dc_api.jwt' ? 'COMPLETED' : 'AWAITING_REDIRECT' };
    delete answered.privateKey;
    return { row, answered, responseCode, result };
  }
  complete(id, { sessionID, responseCode }) {
    const row = this.journal.get('vp', id),
      r = row?.value;
    requireThat(
      r &&
        r.status === 'AWAITING_REDIRECT' &&
        r.sessionID === sessionID &&
        r.responseCode === responseCode &&
        r.request.exp > now(),
      'VP_SESSION_BINDING',
    );
    this.journal.put('vp', id, { ...r, status: 'COMPLETED' }, row.revision);
    return r.result;
  }
  consumeQualification(id, { sessionID, activationHash }) {
    const row = this.journal.get('vp', id),
      r = row?.value;
    requireThat(
      r &&
        r.status === 'COMPLETED' &&
        r.sessionID === sessionID &&
        r.request.exp > now() &&
        equal(r.activationHash, activationHash),
      'QUALIFICATION_BINDING',
    );
    this.journal.put('vp', id, { ...r, status: 'CONSUMED' }, row.revision);
    return r.result;
  }
  consumeIdentity(id, { sessionID, requestBindingHash }) {
    const row = this.journal.get('vp', id),
      r = row?.value;
    requireThat(
      r?.identityIssuerID &&
        r.status === 'COMPLETED' &&
        r.sessionID === sessionID &&
        r.request.exp > now() &&
        equal(r.requestBindingHash, requestBindingHash),
      'IDENTITY_PRESENTATION_BINDING',
    );
    requireThat(
      equal(
        r.identityProfileHash,
        identityProfileHash(this.issuerRegistry.get(r.identityIssuerID)?.identityProfile),
      ),
      'IDENTITY_ISSUER_POLICY',
    );
    requireFreshIdentityAssessment(r.result.statusAssessment);
    this.journal.put('vp', id, { ...r, status: 'CONSUMED' }, row.revision);
    return r.result;
  }
  // Retention. Every use of a vp row requires its request to be unexpired, so a row and the
  // verified result it holds are deleted once the request has expired.
  purge({ at = now(), limit = 1000 } = {}) {
    requireThat(
      Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(limit) && limit > 0,
      'RETENTION_PARAMETERS',
    );
    return { deleted: purgeRows(this.journal, [['vp', (v) => v.request?.exp]], { at, limit }) };
  }
}
function walletCredentialQuery(request) {
  const dcql = request.dcql_query,
    queries = dcql?.credentials;
  requireThat(Array.isArray(queries) && queries.length === 1 &&
    !Object.hasOwn(dcql, 'credential_sets'), 'DCQL_QUERY');
  const q = queries[0];
  // The wallet returns one credential.
  requireThat(q && !Object.hasOwn(q, 'claim_sets') && [undefined, false].includes(q.multiple) &&
    [undefined, true, false].includes(q.require_cryptographic_holder_binding) &&
    (!Object.hasOwn(q, 'claims') ||
      (Array.isArray(q.claims) && q.claims.every((c) => c && !Object.hasOwn(c, 'values')))),
  'DCQL_QUERY');
  return q;
}
function walletEncryptionKey(request) {
  const keys = request.client_metadata?.jwks?.keys;
  requireThat(Array.isArray(keys) && keys.every((k) => typeof k?.kid === 'string' && k.kid.length) &&
    new Set(keys.map((k) => k.kid)).size === keys.length, 'VP_ENCRYPTION_KEY');
  // RFC 7517 section 4.2 makes use optional. A key that names it comes first, whatever the order.
  const usable = keys.filter((k) => k.alg === 'ECDH-ES' && k.crv === 'P-256'),
    recipient = usable.find((k) => k.use === 'enc') ??
      usable.find((k) => !Object.hasOwn(k, 'use') && (!Object.hasOwn(k, 'key_ops') ||
        (Array.isArray(k.key_ops) && k.key_ops.some((op) => op === 'deriveKey' || op === 'deriveBits'))));
  requireThat(recipient, 'VP_ENCRYPTION_KEY');
  return recipient;
}
function requireTrustedAuthority(query, certificates) {
  requireThat(
    Array.isArray(query.trusted_authorities) && certificates.some((certificate) => {
      const ext = parseCertificate(certificate).extensions.get('2.5.29.35'),
        aki = ext && parseDER(ext.value).children.find((n) => n.tag === 0x80)?.value;
      return aki && query.trusted_authorities.some((a) => a?.type === 'aki' &&
        Array.isArray(a.values) && a.values.includes(b64u(aki)));
    }),
    'DCQL_TRUSTED_AUTHORITY',
  );
}
const transactionAlgorithms = (list) => list === undefined ||
  (Array.isArray(list) && list.length > 0 && list.every((item) => typeof item === 'string'));
export function walletPresentation(
  signedRequest,
  { credential, holderKey, verifierRoots, expectedResponseOrigin, origin, approveTransaction },
) {
  const { r, q, claimNames, encrypt, known } = reportingConstraints(undefined, (hold) => {
    const r = parseVPRequest(
      signedRequest,
      { verifierRoots, expectedResponseOrigin, origin },
      hold,
    );
    const q = walletCredentialQuery(r);
    requireThat(
      q.format === 'dc+sd-jwt' &&
        Array.isArray(q.meta?.vct_values) &&
        q.meta.vct_values.some((value) => value === VC_TYPE),
      'DCQL_QUERY',
    );
    requireThat(
      (q.claims ?? []).every((c) => Array.isArray(c.path) &&
        c.path.length === 1 && typeof c.path[0] === 'string'),
      'DCQL_CLAIM_PATH',
    );
    const recipient = walletEncryptionKey(r);
    if (Object.hasOwn(q, 'trusted_authorities')) {
      const leaf = decodeJWS(credential.split('~')[0]).header.x5c?.[0];
      requireTrustedAuthority(q, typeof leaf === 'string' ? [decodeX5CCertificate(leaf)] : []);
    }
    if (r.transaction_data) {
      requireThat(q.require_cryptographic_holder_binding !== false, 'TRANSACTION_DATA');
      requireThat(typeof approveTransaction === 'function', 'TRANSACTION_CONSENT_REQUIRED');
    }
    const claimNames = (q.claims ?? []).map((c) => c.path[0]),
      encrypt = responseEncryption(r, recipient),
      known = (t) =>
        t.type === 'urn:certconcord:activation:1' &&
        t.credential_ids?.includes(q.id) &&
        transactionAlgorithms(t.transaction_data_hashes_alg) &&
        (t.transaction_data_hashes_alg === undefined || t.transaction_data_hashes_alg.includes('sha-256'));
    if (hasFaults(hold)) {
      // The holder is not asked about a request that is refused, and nothing is signed for it.
      for (const encoded of r.transaction_data || [])
        requireThat(known(decodeJSON(unb64u(encoded))), 'TRANSACTION_DECLINED');
      selectSDJWT(credential, claimNames, { requireClaims: true });
      encrypt({});
    }
    return { r, q, claimNames, encrypt, known };
  });
  for (const encoded of r.transaction_data || []) {
    const t = decodeJSON(unb64u(encoded));
    requireThat(known(t) && approveTransaction(t) === true, 'TRANSACTION_DECLINED');
  }
  const vp = presentSDJWT(credential, holderKey, {
    audience: r.response_mode === 'dc_api.jwt' ? 'origin:' + origin : r.client_id,
    nonce: r.nonce,
    claimNames,
    requireClaims: true,
    transactionData: r.transaction_data,
  });
  return {
    response: encrypt({ state: r.state, vp_token: { [q.id]: [vp] } }),
    responseURI: r.response_uri,
  };
}
/** Encrypts to the selected key, using A128GCM by default and preferring A256GCM when offered. */
const responseEncryption = (r, recipient) => {
  const supported = r.client_metadata.encrypted_response_enc_values_supported;
  requireThat(supported === undefined || (Array.isArray(supported) &&
    (supported.includes('A256GCM') || supported.includes('A128GCM'))), 'JWE_ALGORITHM');
  const enc = supported?.includes('A256GCM') ? 'A256GCM' : 'A128GCM';
  return (response) => encryptJWE(response, recipient, {
    enc,
    kid: recipient.kid,
    classicalException: OPENID_TRANSPORT,
  });
};

function isoPlain(v) {
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [k, isoPlain(x)]));
  if (Array.isArray(v)) return v.map(isoPlain);
  return v;
}

export async function walletMdocPresentation(
  signedRequest,
  {
    credential,
    holderKey,
    signer,
    verifierRoots,
    expectedResponseOrigin,
    origin,
    approveTransaction,
    docType = DOCTYPE,
    namespace = NAMESPACE,
    namespaces = [namespace],
  },
) {
  const { r, q, transaction, requested, sessionTranscript, encrypt } = reportingConstraints(
    undefined,
    (hold) => {
      const r = parseVPRequest(
        signedRequest,
        { verifierRoots, expectedResponseOrigin, origin },
        hold,
      );
      const q = walletCredentialQuery(r);
      requireThat(
        q.format === 'mso_mdoc' &&
          q.meta.doctype_value === docType &&
          (q.claims ?? []).every((c) => Array.isArray(c.path) && c.path.length === 2 &&
            namespaces.includes(c.path[0]) && typeof c.path[1] === 'string'),
        'DCQL_QUERY',
      );
      const recipient = walletEncryptionKey(r);
      if (Object.hasOwn(q, 'trusted_authorities')) requireTrustedAuthority(q, [issuerCertificate(unb64u(credential))]);
      let transaction;
      if (r.transaction_data) {
        requireThat(
          r.transaction_data.length === 1 && typeof approveTransaction === 'function',
          'TRANSACTION_CONSENT_REQUIRED',
        );
        const t = (transaction = decodeJSON(unb64u(r.transaction_data[0])));
        requireThat(
          t.type === 'urn:certconcord:activation:1' &&
            t.credential_ids?.length === 1 &&
            t.credential_ids[0] === q.id &&
            unb64u(t.activation_hash).length === 64 &&
            transactionAlgorithms(t.transaction_data_hashes_alg),
          'TRANSACTION_DATA',
        );
      }
      const requested = () => requestedNamespaces((q.claims ?? []).map((c) => c.path)),
        sessionTranscript = () =>
          openidTranscript({
            clientID: r.client_id,
            nonce: r.nonce,
            responseURI: r.response_uri,
            origin: r.response_mode === 'dc_api.jwt' ? origin : undefined,
            encryptionJWK: recipient,
          }),
        encrypt = responseEncryption(r, recipient);
      if (hasFaults(hold)) {
        // The holder is not asked about a request that is refused, and nothing is signed for it.
        sessionTranscript();
        selectMdocItems(unb64u(credential), requested());
        encrypt({});
      }
      return { r, q, transaction, requested, sessionTranscript, encrypt };
    },
  );
  const deviceClaims = new Map();
  if (r.transaction_data) {
    requireThat(await approveTransaction(transaction), 'TRANSACTION_DECLINED');
    deviceClaims.set(
      NAMESPACE,
      new Map([['activation_hash', unb64u(transaction.activation_hash)]]),
    );
  }
  const vp = await presentMdoc(unb64u(credential), {
    holderKey,
    signer,
    sessionTranscript: sessionTranscript(),
    requested: requested(),
    docType,
    deviceClaims,
  });
  return {
    response: encrypt({ state: r.state, vp_token: { [q.id]: [b64u(vp)] } }),
    responseURI: r.response_uri,
  };
}

/**
 * A path constraint of the certificate that signed a request is reported last, or noted with the
 * `hold` of a caller that checks more.
 */
export function parseVPRequest(input, options, hold) {
  return reportingConstraints(hold, (hold) => checkedVPRequest(input, options, hold));
}
function checkedVPRequest(input, { verifierRoots, expectedResponseOrigin, origin }, hold) {
  const dcParameters = [
    'response_type', 'response_mode', 'nonce', 'client_metadata',
    'dcql_query', 'transaction_data', 'verifier_info',
  ];
  let r,
    signed = true;
  if (typeof input === 'string') {
    const leaf = verifyX5C(decodeJWS(input).header, verifierRoots, undefined, hold);
    r = verifyJWT(input, leaf.publicKey, { typ: 'oauth-authz-req+jwt', maxAge: 120 }).claims;
    requireThat(r.client_id === 'x509_hash:' + b64u(sha256(leaf.raw)), 'VP_CLIENT_ID');
  } else if (input?.protocol === 'openid4vp-v1-signed') {
    requireThat(typeof input.data?.request === 'string', 'VP_REQUEST_PROTOCOL');
    return parseVPRequest(
      input.data.request,
      { verifierRoots, expectedResponseOrigin, origin },
      hold,
    );
  } else if (input?.protocol === 'openid4vp-v1-unsigned') {
    signed = false;
    requireThat(
      origin && new URL(origin).origin === origin && origin.startsWith('https://'),
      'VP_DC_ORIGIN',
    );
    r = Object.fromEntries(
      dcParameters.filter((k) => Object.hasOwn(input.data, k)).map((k) => [k, input.data[k]]),
    );
    r.exp = now() + 120;
  } else if (input?.protocol === 'openid4vp-v1-multisigned') {
    const jws = input.data.request;
    requireThat(
      jws &&
        Array.isArray(jws.signatures) &&
        jws.signatures.length >= 1 &&
        jws.signatures.length <= 8,
      'VP_MULTISIGNATURE',
    );
    const payload = decodeJSON(unb64u(jws.payload));
    requireThat(
      !Object.hasOwn(payload, 'client_id') && !Object.hasOwn(payload, 'verifier_info'),
      'VP_MULTISIGNATURE_PARAMETERS',
    );
    // A signature whose certificate path has a constraint that is not processed does not count.
    for (const sig of jws.signatures) {
      try {
        requireThat(!Object.hasOwn(sig, 'header'), 'VP_UNPROTECTED_HEADER');
        const token = sig.protected + '.' + jws.payload + '.' + sig.signature,
          header = decodeJWS(token).header,
          leaf = verifyX5C(header, verifierRoots);
        requireThat(header.client_id === 'x509_hash:' + b64u(sha256(leaf.raw)), 'VP_CLIENT_ID');
        r = {
          ...verifyJWT(token, leaf.publicKey, { typ: 'oauth-authz-req+jwt', maxAge: 120 }).claims,
          client_id: header.client_id,
        };
        break;
      } catch {}
    }
    requireThat(r, 'VP_NO_TRUSTED_SIGNATURE');
  } else throw Error('VP_REQUEST_PROTOCOL');
  if (signed) requireVPRequestAudience(r);
  const given = signed ? r : input.data;
  if (signed && r.response_mode === 'dc_api.jwt') {
    const allowed = [...dcParameters, 'client_id', 'expected_origins', 'aud', 'iat', 'nbf', 'exp'];
    r = Object.fromEntries(allowed.filter((k) => Object.hasOwn(r, k)).map((k) => [k, r[k]]));
  }
  const parameters = r.response_mode === 'dc_api.jwt' || signed ? r : input.data,
    urlSafe = (value) => typeof value === 'string' && value.length > 0 &&
      !/[^A-Za-z0-9._~-]/.test(value);
  requireThat(
    r.exp > now() &&
      r.response_type === 'vp_token' &&
      urlSafe(r.nonce) &&
      r.nonce.length >= 16 &&
      (!Object.hasOwn(parameters, 'state') || urlSafe(parameters.state)) &&
      // Also over the Digital Credentials API, where a scope alone is not supported.
      Object.hasOwn(given, 'dcql_query') !== Object.hasOwn(given, 'scope') &&
      (r.response_mode !== 'dc_api.jwt' || Object.hasOwn(given, 'dcql_query')) &&
      !(Object.hasOwn(parameters, 'redirect_uri') && Object.hasOwn(parameters, 'response_uri')) &&
      ['direct_post.jwt', 'dc_api.jwt'].includes(r.response_mode),
    'VP_REQUEST',
  );
  if (Object.hasOwn(r, 'transaction_data'))
    requireThat(
      Array.isArray(r.transaction_data) && r.transaction_data.length > 0 &&
        r.transaction_data.every((item) => typeof item === 'string'),
      'TRANSACTION_DATA',
    );
  if (r.response_mode === 'direct_post.jwt')
    requireThat(
      typeof input === 'string' && new URL(r.response_uri).origin === expectedResponseOrigin,
      'VP_RESPONSE_ORIGIN',
    );
  else requireThat(origin && (!signed || (Array.isArray(r.expected_origins) &&
    r.expected_origins.every((item) => typeof item === 'string') &&
    r.expected_origins.includes(origin))), 'VP_DC_ORIGIN');
  return r;
}
