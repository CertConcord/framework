import * as crypto from 'node:crypto';
import { hasSmallOrderPoint } from './ed25519-order.mjs';
import { decodeJSON } from './json.mjs';
import {
  ALG,
  requireThat,
  b64u,
  unb64u,
  sha256,
  sha512,
  random,
  now,
  spki,
  parseDER,
  seq,
  oid,
  bit,
  publicFromDER,
  publicFromJWK,
  equal,
  seal,
  open,
  D,
  requireClassicalOutput,
  requireClassicalPrimitive,
} from './core.mjs';
import { uint, vector } from './mtc.mjs';
import { parseCertificate } from './pki.mjs';
import { VerificationError } from './verification-result.mjs';
export function joseAlgorithm(key) {
  if (key.asymmetricKeyType === 'ec')
    return key.asymmetricKeyDetails?.namedCurve === 'prime256v1' ? 'ES256' : undefined;
  return { ed25519: 'Ed25519', 'ml-dsa-65': 'ML-DSA-65', 'ml-dsa-87': 'ML-DSA-87' }[
    key.asymmetricKeyType
  ];
}
export function publicJWK(key) {
  if (key.asymmetricKeyType.startsWith('ml-dsa-'))
    return {
      kty: 'AKP',
      alg: joseAlgorithm(key),
      pub: b64u(parseDER(spki(key)).children[1].value.subarray(1)),
    };
  return key.export({ format: 'jwk' });
}
export function importPublicJWK(jwk) {
  requireThat(
    jwk &&
      typeof jwk === 'object' &&
      !['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'].some((k) => Object.hasOwn(jwk, k)),
    'PUBLIC_JWK_REQUIRED',
  );
  if (jwk.kty === 'AKP') {
    // RFC 7517 section 4.4: the alg value is a case-sensitive string.
    requireThat(['ML-DSA-65', 'ML-DSA-87'].includes(jwk.alg), 'AKP_PARAMETERS');
    const pub = unb64u(jwk.pub);
    requireThat(
      pub.length === { 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 }[jwk.alg],
      'AKP_PARAMETERS',
    );
    return publicFromDER(seq(seq(oid(ALG[jwk.alg.toLowerCase()].oid)), bit(pub)));
  }
  requireThat(
    (jwk.kty === 'EC' && jwk.crv === 'P-256') || (jwk.kty === 'OKP' && jwk.crv === 'Ed25519'),
    'JWK_ALGORITHM',
  );
  requireThat(
    unb64u(jwk.x).length === 32 && (jwk.kty === 'OKP' || unb64u(jwk.y).length === 32),
    'JWK_COORDINATES',
  );
  return publicFromJWK(jwk);
}
export function thumbprint(value) {
  // The members come from the imported key, so one key has one thumbprint.
  const jwk = publicJWK(importPublicJWK(value));
  const keys =
    jwk.kty === 'AKP'
      ? ['alg', 'kty', 'pub']
      : jwk.kty === 'EC'
        ? ['crv', 'kty', 'x', 'y']
        : ['crv', 'kty', 'x'];
  return b64u(
    sha256(Buffer.from(JSON.stringify(Object.fromEntries(keys.map((k) => [k, jwk[k]]))))),
  );
}
function signBytes(data, key) {
  const alg = joseAlgorithm(key);
  requireThat(alg, 'JOSE_ALGORITHM');
  requireClassicalOutput(key, 'jose.signJWS');
  return crypto.sign(
    alg === 'ES256' ? 'sha256' : null,
    data,
    alg === 'ES256' ? { key, dsaEncoding: 'ieee-p1363' } : key,
  );
}
function verifyBytes(data, sig, key) {
  const alg = joseAlgorithm(key);
  return (
    (alg !== 'ES256' || sig.length === 64) &&
    !hasSmallOrderPoint(key, sig) &&
    crypto.verify(
      alg === 'ES256' ? 'sha256' : null,
      data,
      alg === 'ES256' ? { key, dsaEncoding: 'ieee-p1363' } : key,
      sig,
    )
  );
}
export function signJWS(payload, key, header = {}, { detached = false, unencoded = false } = {}) {
  payload = Buffer.isBuffer(payload) ? payload : Buffer.from(JSON.stringify(payload));
  const h = { ...header, alg: joseAlgorithm(key) };
  if (unencoded) {
    h.b64 = false;
    h.crit = [...new Set([...(h.crit ?? []), 'b64'])];
    requireThat(detached, 'UNENCODED_REQUIRES_DETACHED');
  }
  const protectedHeader = b64u(Buffer.from(JSON.stringify(h))),
    encoded = unencoded ? payload : Buffer.from(b64u(payload)),
    tbs = Buffer.concat([Buffer.from(protectedHeader + '.'), encoded]);
  return (
    protectedHeader +
    '.' +
    (detached ? '' : encoded.toString('ascii')) +
    '.' +
    b64u(signBytes(tbs, key))
  );
}
export function decodeJWS(token) {
  requireThat(typeof token === 'string' && token.length <= 4 * 1024 * 1024, 'JWS_SIZE');
  const parts = token.split('.');
  requireThat(parts.length === 3, 'JWS_STRUCTURE');
  return {
    parts,
    header: decodeJSON(unb64u(parts[0]), { maxBytes: 65536 }),
    payload: parts[1] ? unb64u(parts[1]) : Buffer.alloc(0),
  };
}
export function verifyJWS(
  token,
  key,
  { typ, detached, critical = [], allowedAlgorithms = [joseAlgorithm(key)] } = {},
) {
  const { parts, header, payload } = decodeJWS(token),
    algorithm = joseAlgorithm(key);
  requireThat(
    algorithm && allowedAlgorithms.includes(header.alg) && header.alg === algorithm,
    'JWS_ALGORITHM',
  );
  if (typ) requireThat(header.typ === typ, 'JWS_TYPE');
  if (header.crit !== undefined) {
    requireThat(
      Array.isArray(header.crit) &&
        header.crit.length > 0 &&
        new Set(header.crit).size === header.crit.length &&
        header.crit.every((n) => ['b64', ...critical].includes(n) && Object.hasOwn(header, n)),
      'JWS_CRITICAL',
    );
  }
  if (header.b64 === false)
    requireThat(
      header.crit?.includes('b64') && detached !== undefined && !parts[1],
      'JWS_UNENCODED',
    );
  else requireThat(header.b64 === undefined || header.b64 === true, 'JWS_B64');
  if (detached !== undefined) requireThat(!parts[1], 'JWS_DETACHED_CONFLICT');
  const content = detached ?? payload,
    tbs = Buffer.concat([
      Buffer.from(parts[0] + '.'),
      header.b64 === false
        ? content
        : Buffer.from(detached !== undefined ? b64u(content) : parts[1]),
    ]);
  requireThat(verifyBytes(tbs, unb64u(parts[2]), key), 'JWS_SIGNATURE');
  return { header, payload: content };
}
export function verifyJWT(
  token,
  key,
  { typ, audience, issuer, at = now(), maxAge, critical } = {},
) {
  const r = verifyJWS(token, key, { typ, critical }),
    claims = decodeJSON(r.payload);
  if (audience !== undefined)
    requireThat(
      claims.aud === audience || (Array.isArray(claims.aud) && claims.aud.includes(audience)),
      'JWT_AUDIENCE',
    );
  if (issuer !== undefined) requireThat(claims.iss === issuer, 'JWT_ISSUER');
  if (claims.exp !== undefined)
    requireThat(Number.isSafeInteger(claims.exp) && claims.exp > at, 'JWT_EXPIRED');
  if (claims.nbf !== undefined)
    requireThat(Number.isSafeInteger(claims.nbf) && claims.nbf <= at, 'JWT_NOT_YET_VALID');
  if (maxAge !== undefined)
    requireThat(
      Number.isSafeInteger(claims.iat) && claims.iat <= at + 30 && claims.iat >= at - maxAge,
      'JWT_AGE',
    );
  return { ...r, claims };
}
// Hash names of the IANA Named Information registry admitted in x5t#o (ETSI TS 119 182-1
// clause 5.2.2.2, which excludes SHA-256 there).
const x5toHashes = new Map([
  ['sha-384', 'sha384'],
  ['sha-512', 'sha512'],
]);
const certconcordCritical = ['certconcord_ctx', 'certconcord_sim', 'certconcord_policy', 'certconcord_cert'];
// The claimed signing time of ETSI TS 119 182-1 V1.2.1: iat (clause 5.1.11), or in an earlier
// signature sigT (clause 5.2.1), which is UTC without a fraction and was listed in crit.
function requireSigningTime(header) {
  const { iat, sigT } = header;
  requireThat(Object.hasOwn(header, 'iat') !== Object.hasOwn(header, 'sigT'), 'JADES_SIGNING_TIME');
  if (Object.hasOwn(header, 'iat'))
    return requireThat(Number.isSafeInteger(iat) && iat >= 0, 'JADES_SIGNING_TIME');
  const time = typeof sigT === 'string' ? Date.parse(sigT) : NaN;
  requireThat(
    Number.isFinite(time) && new Date(time).toISOString().replace('.000Z', 'Z') === sigT,
    'JADES_SIGNING_TIME',
  );
  requireThat(header.crit.includes('sigT'), 'JADES_CRIT');
}
export function signJAdES(
  payload,
  key,
  { certificate, context, simHash, policyHash, detached = false, unencoded = false },
) {
  return signJWS(
    payload,
    key,
    {
      typ: 'JOSE',
      x5c: [certificate.toString('base64')],
      'x5t#S256': b64u(sha256(certificate)),
      certconcord_ctx: b64u(D('SignatureContext', context)),
      certconcord_sim: b64u(simHash),
      certconcord_policy: b64u(policyHash),
      certconcord_cert: b64u(sha512(certificate)),
      iat: now(),
      crit: certconcordCritical,
    },
    { detached, unencoded },
  );
}
export function verifyJAdES(
  token,
  publicKey,
  { certificate, context, simHash, policyHash, detached },
) {
  const r = verifyJWS(token, publicKey, {
      typ: 'JOSE',
      detached,
      critical: [...certconcordCritical, 'sigT'],
    }),
    h = r.header;
  requireThat(
    certconcordCritical.every((n) => h.crit?.includes(n)),
    'JADES_CRIT',
  );
  requireThat(
    h.x5c?.length === 1 &&
      h.x5c[0] === certificate.toString('base64') &&
      h['x5t#S256'] === b64u(sha256(certificate)) &&
      h.certconcord_cert === b64u(sha512(certificate)) &&
      h.certconcord_ctx === b64u(D('SignatureContext', context)) &&
      h.certconcord_sim === b64u(simHash) &&
      h.certconcord_policy === b64u(policyHash),
    'JADES_BINDING',
  );
  // The x5c certificate names the signer only when it carries the verification key.
  requireThat(
    equal(spki(parseCertificate(certificate).publicKey), spki(publicKey)),
    'JADES_CERTIFICATE_KEY',
  );
  requireSigningTime(h);
  // x5t#o is optional beside x5t#S256; when present it must name the same certificate.
  if (Object.hasOwn(h, 'x5t#o')) {
    const other = h['x5t#o'];
    requireThat(
      other !== null &&
        typeof other === 'object' &&
        Object.keys(other).sort().join() === 'digAlg,digVal' &&
        typeof other.digAlg === 'string' &&
        typeof other.digVal === 'string',
      'JADES_BINDING',
    );
    const algorithm = x5toHashes.get(other.digAlg);
    if (!algorithm) throw new VerificationError('JADES_CERTIFICATE_DIGEST_UNSUPPORTED', 'UNSUPPORTED');
    requireThat(
      other.digVal === b64u(crypto.createHash(algorithm).update(certificate).digest()),
      'JADES_BINDING',
    );
  }
  return r;
}

function validateSDJWTHashClaims(value, topLevel = false) {
  if (value === null || typeof value !== 'object') return;
  if (Object.hasOwn(value, '_sd_alg'))
    requireThat(topLevel && value._sd_alg === 'sha-256', 'SD_FORMAT');
  for (const child of Object.values(value)) validateSDJWTHashClaims(child);
}

function validateSDJWTTypes(claims) {
  requireThat(typeof claims.vct === 'string' && claims.vct.length > 0, 'SD_FORMAT');
  if (Object.hasOwn(claims, 'aka_vcts'))
    requireThat(
      Array.isArray(claims.aka_vcts) &&
        claims.aka_vcts.length > 0 &&
        Array.from(claims.aka_vcts).every(
          (type) => typeof type === 'string' && type.length > 0 && type !== claims.vct,
        ),
      'SD_FORMAT',
    );
}

export function issueSDJWT(
  {
    claims,
    disclose = Object.keys(claims),
    issuer,
    holderJWK,
    vct,
    expiresAt = now() + 3600,
    status,
  },
  key,
  { x5c } = {},
) {
  importPublicJWK(holderJWK);
  requireThat(
    new Set(disclose).size === disclose.length &&
      disclose.every(
        (k) =>
          Object.hasOwn(claims, k) &&
          !nonDisclosableClaims.includes(k),
      ),
    'SD_DISCLOSURE_NAMES',
  );
  const disclosures = disclose.map((k) =>
      b64u(Buffer.from(JSON.stringify([b64u(random(16)), k, claims[k]]))),
    ),
    payload = {
      ...Object.fromEntries(
        Object.entries(claims).filter(([k]) => k !== '_sd' && !disclose.includes(k)),
      ),
      iss: issuer,
      iat: now(),
      exp: expiresAt,
      vct,
      cnf: { jwk: holderJWK },
      _sd_alg: 'sha-256',
      ...(disclosures.length
        ? { _sd: disclosures.map((d) => b64u(sha256(Buffer.from(d)))).sort() }
        : {}),
    };
  if (status) payload.status = status;
  const payloadBytes = Buffer.from(JSON.stringify(payload));
  const serializedPayload = decodeJSON(payloadBytes);
  requireThat(
    serializedPayload && typeof serializedPayload === 'object' && !Array.isArray(serializedPayload),
    'SD_FORMAT',
  );
  validateSDJWTTypes(serializedPayload);
  validateSDJWTHashClaims(serializedPayload, true);
  for (const d of disclosures)
    validateSDJWTHashClaims(decodeJSON(unb64u(d))[2]);
  return {
    credential: [
      signJWS(payloadBytes, key, { typ: 'dc+sd-jwt', ...(x5c ? { x5c } : {}) }),
      ...disclosures,
      '',
    ].join('~'),
    disclosures,
  };
}
// SD-JWT VC registered claims that must not be selectively disclosed. A disclosed copy
// would also escape the signed-claim checks (nbf, exp, status) made before resolution.
const nonDisclosableClaims = Object.freeze(['_sd', '_sd_alg', 'cnf', 'iss', 'nbf', 'iat', 'exp', 'vct',
  'vct#integrity', 'aka_vcts', 'status']);

export function verifySDJWT(
  credential,
  issuerKey,
  {
    issuer,
    vct,
    primaryVctOnly = false,
    at = now(),
    requireKeyBinding = false,
    audience,
    nonce,
    maxAge = 120,
    transactionData,
  } = {},
) {
  requireThat(typeof credential === 'string' && credential.length <= 2 * 1024 * 1024, 'SD_SIZE');
  const parts = credential.split('~'),
    issuerJWT = parts.shift(),
    kb = parts.pop();
  requireThat(kb !== undefined, 'SD_SERIALIZATION');
  const r = verifyJWT(issuerJWT, issuerKey, { typ: 'dc+sd-jwt', issuer, at });
  validateSDJWTTypes(r.claims);
  requireThat(
    (!Object.hasOwn(r.claims, '_sd_alg') || r.claims._sd_alg === 'sha-256') &&
      r.claims.cnf?.jwk &&
      (!vct || r.claims.vct === vct ||
        (!primaryVctOnly && r.claims.aka_vcts?.includes(vct))),
    'SD_FORMAT',
  );
  importPublicJWK(r.claims.cnf.jwk);
  const pending = new Map();
  for (const d of parts) {
    const h = b64u(sha256(Buffer.from(d))),
      v = decodeJSON(unb64u(d));
    requireThat(
      !pending.has(h) && Array.isArray(v) && [2, 3].includes(v.length) && typeof v[0] === 'string',
      'SD_DISCLOSURE',
    );
    pending.set(h, v);
  }
  const used = new Set(),
    references = new Set();
  function resolve(value, depth = 0) {
    requireThat(depth < 32, 'SD_DEPTH');
    if (value === null || typeof value !== 'object') return value;
    requireThat(depth === 0 || !Object.hasOwn(value, '_sd_alg'), 'SD_FORMAT');
    if (Array.isArray(value)) {
      const a = [];
      for (const item of value) {
        if (item && Object.hasOwn(item, '...')) {
          requireThat(Object.keys(item).length === 1, 'SD_ARRAY_PLACEHOLDER');
          const d = lookup(item['...'], 2);
          if (d) a.push(resolve(d[1], depth + 1));
        } else a.push(resolve(item, depth + 1));
      }
      return a;
    }
    const out = Object.create(null);
    for (const [k, v] of Object.entries(value))
      if (k !== '_sd' && k !== '_sd_alg') out[k] = resolve(v, depth + 1);
    if (value._sd) {
      requireThat(Array.isArray(value._sd), 'SD_DIGESTS');
      for (const h of value._sd) {
        const d = lookup(h, 3);
        if (d) {
          requireThat(
            typeof d[1] === 'string' &&
              !['_sd', '...', '_sd_alg'].includes(d[1]) &&
              !Object.hasOwn(out, d[1]),
            'SD_OVERWRITE',
          );
          if (depth === 0) disclosedTopLevel.push(d[1]);
          out[d[1]] = resolve(d[2], depth + 1);
        }
      }
    }
    return out;
  }
  function lookup(h, n) {
    requireThat(typeof h === 'string' && !references.has(h), 'SD_DUPLICATE_DIGEST');
    references.add(h);
    const d = pending.get(h);
    if (d) {
      requireThat(d.length === n, 'SD_DISCLOSURE_TYPE');
      used.add(h);
    }
    return d;
  }
  const disclosedTopLevel = [];
  const claims = resolve(r.claims);
  requireThat(
    !Object.hasOwn(claims, 'aka_vcts') || Object.hasOwn(r.claims, 'aka_vcts'),
    'SD_FORMAT',
  );
  // Registered SD-JWT VC claims must not arrive through a top-level disclosure.
  requireThat(!disclosedTopLevel.some((name) => nonDisclosableClaims.includes(name)), 'SD_DISCLOSURE_NAMES');
  requireThat(used.size === pending.size, 'SD_UNREFERENCED_DISCLOSURE');
  if (requireKeyBinding || kb) {
    requireThat(kb && audience && nonce, 'KEY_BINDING_REQUIRED');
    const base = [issuerJWT, ...parts, ''].join('~'),
      k = verifyJWT(kb, importPublicJWK(r.claims.cnf.jwk), { typ: 'kb+jwt', audience, at, maxAge });
    requireThat(
      k.claims.nonce === nonce && k.claims.sd_hash === b64u(sha256(Buffer.from(base))),
      'SD_KEY_BINDING',
    );
    if (transactionData) {
      // OpenID4VP 1.0 B.3.3.1: an absent transaction_data_hashes_alg means sha-256. Every
      // transaction data object that lists algorithms must list the one used.
      const hashes = transactionData.map((t) => b64u(sha256(Buffer.from(t)))),
        algorithm = Object.hasOwn(k.claims, 'transaction_data_hashes_alg')
          ? k.claims.transaction_data_hashes_alg
          : 'sha-256',
        listed = transactionData.map(
          (t) => decodeJSON(unb64u(t)).transaction_data_hashes_alg,
        );
      requireThat(
        algorithm === 'sha-256' &&
          listed.every((a) => a === undefined || (Array.isArray(a) && a.includes('sha-256'))) &&
          JSON.stringify(k.claims.transaction_data_hashes) === JSON.stringify(hashes),
        'SD_TRANSACTION_BINDING',
      );
    }
  }
  return { claims, header: r.header, holderJWK: r.claims.cnf.jwk };
}
/** The credential with the disclosures of `claimNames`, without the proof of the holder. */
export function selectSDJWT(credential, claimNames) {
  const p = credential.split('~');
  requireThat(p.pop() === '', 'SD_ISSUANCE_FORM');
  const signed = p.shift(),
    selected = claimNames
      ? p.filter((d) => {
          const a = decodeJSON(unb64u(d));
          return a.length === 3 && claimNames.includes(a[1]);
        })
      : p;
  return [signed, ...selected, ''].join('~');
}
export function presentSDJWT(
  credential,
  holderKey,
  { audience, nonce, claimNames, transactionData },
) {
  const base = selectSDJWT(credential, claimNames);
  return (
    base +
    signJWS(
      {
        iat: now(),
        aud: audience,
        nonce,
        sd_hash: b64u(sha256(Buffer.from(base))),
        ...(transactionData
          ? {
              transaction_data_hashes_alg: 'sha-256',
              transaction_data_hashes: transactionData.map((t) => b64u(sha256(Buffer.from(t)))),
            }
          : {}),
      },
      holderKey,
      { typ: 'kb+jwt' },
    )
  );
}

export function dpopProof(privateKey, { method, url, accessToken, nonce, jti = b64u(random()) }) {
  const u = new URL(url);
  u.search = '';
  u.hash = '';
  return signJWS(
    {
      jti,
      htm: method.toUpperCase(),
      htu: u.href,
      iat: now(),
      ...(accessToken ? { ath: b64u(sha256(Buffer.from(accessToken))) } : {}),
      ...(nonce ? { nonce } : {}),
    },
    privateKey,
    { typ: 'dpop+jwt', jwk: publicJWK(crypto.createPublicKey(privateKey)) },
  );
}
export function verifyDPoP(
  token,
  { method, url, accessToken, nonce, expectedThumbprint, journal },
) {
  const h = decodeJWS(token).header,
    key = importPublicJWK(h.jwk),
    r = verifyJWT(token, key, { typ: 'dpop+jwt', maxAge: 120 }),
    c = r.claims,
    u = new URL(url);
  u.search = '';
  u.hash = '';
  requireThat(
    c.htm === method.toUpperCase() &&
      c.htu === u.href &&
      typeof c.jti === 'string' &&
      c.jti.length >= 16 &&
      (!nonce || c.nonce === nonce),
    'DPOP_BINDING',
  );
  if (accessToken) requireThat(c.ath === b64u(sha256(Buffer.from(accessToken))), 'DPOP_ATH');
  const jkt = thumbprint(h.jwk);
  if (expectedThumbprint) requireThat(jkt === expectedThumbprint, 'DPOP_KEY');
  requireThat(!journal.get('dpop', jkt + ':' + c.jti), 'DPOP_REPLAY');
  journal.put('dpop', jkt + ':' + c.jti, { expiresAt: now() + 120 });
  return jkt;
}
function concatKDF(shared, enc, apu, apv, length) {
  return sha256(
    Buffer.concat([
      uint(1, 4),
      shared,
      vector(Buffer.from(enc), 4),
      vector(apu, 4),
      vector(apv, 4),
      uint(length * 8, 4),
    ]),
  ).subarray(0, length);
}
export function encryptJWE(
  value,
  recipientJWK,
  { enc = 'A256GCM', apu = random(16), apv = Buffer.alloc(0), kid, classicalException } = {},
) {
  requireThat(
    ['A128GCM', 'A256GCM'].includes(enc) &&
      recipientJWK.kty === 'EC' &&
      recipientJWK.crv === 'P-256',
    'JWE_ALGORITHM',
  );
  // ECDH-ES P-256 is classical output; only a named exception (OpenID transport) reaches it.
  requireClassicalPrimitive('jose.encryptJWE', classicalException);
  const recipient = importPublicJWK(recipientJWK),
    ephemeral = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    shared = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient });
  const header = {
      alg: 'ECDH-ES',
      enc,
      epk: publicJWK(ephemeral.publicKey),
      apu: b64u(apu),
      apv: b64u(apv),
      ...(kid ? { kid } : {}),
    },
    protectedHeader = b64u(Buffer.from(JSON.stringify(header))),
    k = concatKDF(shared, enc, apu, apv, enc === 'A128GCM' ? 16 : 32);
  try {
    const e = seal(k, Buffer.from(JSON.stringify(value)), Buffer.from(protectedHeader));
    return [protectedHeader, '', b64u(e.nonce), b64u(e.ciphertext), b64u(e.tag)].join('.');
  } finally {
    k.fill(0);
    shared.fill(0);
  }
}
export function decryptJWE(token, privateKey, { expectedAPV, kid } = {}) {
  requireThat(typeof token === 'string' && token.length <= 4 * 1024 * 1024, 'JWE_SIZE');
  const a = token.split('.');
  requireThat(a.length === 5 && !a[1], 'JWE_STRUCTURE');
  const h = decodeJSON(unb64u(a[0]));
  requireThat(
    h.alg === 'ECDH-ES' &&
      ['A128GCM', 'A256GCM'].includes(h.enc) &&
      h.epk?.crv === 'P-256' &&
      !h.zip &&
      !h.crit &&
      (!kid || h.kid === kid),
    'JWE_HEADER',
  );
  const apu = unb64u(h.apu ?? ''),
    apv = unb64u(h.apv ?? '');
  if (expectedAPV) requireThat(equal(apv, expectedAPV), 'JWE_APV');
  const shared = crypto.diffieHellman({ privateKey, publicKey: importPublicJWK(h.epk) }),
    k = concatKDF(shared, h.enc, apu, apv, h.enc === 'A128GCM' ? 16 : 32);
  try {
    return decodeJSON(
      open(
        k,
        { nonce: unb64u(a[2]), ciphertext: unb64u(a[3]), tag: unb64u(a[4]) },
        Buffer.from(a[0]),
      ),
    );
  } finally {
    k.fill(0);
    shared.fill(0);
  }
}
