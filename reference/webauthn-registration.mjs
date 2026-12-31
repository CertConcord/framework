import { isUtf8 } from 'node:buffer';
import { decode as decodeISO } from './cose.mjs';
import { isSmallOrderKey } from './ed25519-order.mjs';
import { parseJSON } from './json.mjs';
import {
  ALG,
  requireThat,
  unb64u,
  b64u,
  sha256,
  equal,
  verify,
  spki,
  parseDER,
  oidText,
  oid,
  seq,
  bit,
  publicFromDER,
  publicFromJWK,
} from './core.mjs';
import { establishmentKeys, parseCertificate } from './pki.mjs';
import { VerificationError } from './verification-result.mjs';

const decoder = {
  decode: decodeISO,
  decodeMultiple(input) {
    const values = [];
    let offset = 0;
    while (offset < input.length) {
      const result = decodeISO(input.subarray(offset), { allowTrailing: true });
      values.push(result.value);
      offset += result.bytesRead;
    }
    return values;
  },
};
// The registered COSE signature algorithms for the key types OKP, EC2, RSA and AKP. HSS-LMS (-46) and
// WalnutDSA (-260) have key types of their own and are not told apart. Each algorithm has the key
// type and the curve of its COSE key, the code for a COSE key that does not fit, and a check of the
// native key. The curves of ES256, ES384, ES512 and EdDSA are those of WebAuthn 5.8.5.
const named = (curve) => (key) => key?.asymmetricKeyDetails?.namedCurve === curve,
  typed =
    (...types) =>
    (key) =>
      types.includes(key?.asymmetricKeyType),
  ec = (crv, curve) => ({ kty: 2, crv, code: 'COSE_EC', fits: named(curve) }),
  okp = (crv, type) => ({ kty: 1, crv, code: 'COSE_OKP', fits: typed(type) }),
  rsa = (...types) => ({ kty: 3, code: 'COSE_RSA', fits: typed(...types) }),
  // RFC 9964: `octets` is the length of the public key.
  akp = (type, octets) => ({ kty: 7, code: 'COSE_AKP', type, octets, fits: typed(type) }),
  registeredAlgorithms = new Map([
    [-7, ec(1, 'prime256v1')],
    [-9, ec(1, 'prime256v1')],
    [-35, ec(2, 'secp384r1')],
    [-51, ec(2, 'secp384r1')],
    [-36, ec(3, 'secp521r1')],
    [-52, ec(3, 'secp521r1')],
    [-47, ec(8, 'secp256k1')],
    [-265, ec(256, 'brainpoolP256r1')],
    [-266, ec(257, 'brainpoolP320r1')],
    [-267, ec(258, 'brainpoolP384r1')],
    [-268, ec(259, 'brainpoolP512r1')],
    [-8, okp(6, 'ed25519')],
    [-19, okp(6, 'ed25519')],
    [-53, okp(7, 'ed448')],
    [-37, rsa('rsa', 'rsa-pss')],
    [-38, rsa('rsa', 'rsa-pss')],
    [-39, rsa('rsa', 'rsa-pss')],
    [-257, rsa('rsa')],
    [-258, rsa('rsa')],
    [-259, rsa('rsa')],
    [-65535, rsa('rsa')],
    [-48, akp('ml-dsa-44', 1312)],
    [-49, akp('ml-dsa-65', 1952)],
    [-50, akp('ml-dsa-87', 2592)],
  ]),
  // By key type: x of OKP, x and y of EC2, n and e of RSA, pub of AKP.
  requiredMembers = { 1: [-2], 2: [-2, -3], 3: [-1, -2], 7: [-1] },
  supportedAlgorithms = new Set([-7, -8, -49, -50]);
/** Whether assertions and attestations of this key are verified. */
export const isSupportedKey = (key) =>
  [...supportedAlgorithms].some((algorithm) => registeredAlgorithms.get(algorithm).fits(key));
/** The error for a credential key whose algorithm is not supported: no signature was verified. */
export const unsupportedCredential = () =>
  new VerificationError('UNSUPPORTED_CREDENTIAL_ALGORITHM', 'UNSUPPORTED');
/** Whether this is a list of the COSE algorithms that a relying party asked for, or none was given. */
export const validCredentialAlgorithms = (list) =>
  list === undefined ||
  (Array.isArray(list) &&
    list.length > 0 &&
    new Set(list).size === list.length &&
    [...list].every(Number.isSafeInteger));
/**
 * Reads the public key of a credential. A key that does not fit its algorithm is wrong, also when
 * the algorithm is not supported: a member that its key type requires must be a byte string that is
 * not empty. Its length, and whether a point is on the curve, are checked for a supported algorithm.
 * An AKP key has the members kty, alg and pub and no others, because WebAuthn 6.5.1 allows no
 * optional parameter in a credential key.
 */
export function cosePublicKey(cose) {
  requireThat(cose instanceof Map, 'COSE_KEY');
  const get = (n) => cose.get(n),
    algorithm = get(3);
  requireThat(
    Number.isInteger(algorithm),
    get(1) === 7 ? 'COSE_AKP' : 'UNSUPPORTED_CREDENTIAL_ALGORITHM',
  );
  const { kty, crv, code, type, octets } = registeredAlgorithms.get(algorithm) ?? {};
  // RFC 9052 section 7 allows an integer or a text string.
  requireThat(Number.isInteger(get(1)) || typeof get(1) === 'string', code ?? 'COSE_KEY');
  requireThat(
    !code ||
      (get(1) === kty &&
        (crv === undefined || get(-1) === crv) &&
        requiredMembers[kty].every((n) => Buffer.isBuffer(get(n)) && get(n).length > 0)),
    code,
  );
  if (type)
    requireThat(
      cose.size === 3 && Buffer.isBuffer(get(-1)) && get(-1).length === octets,
      'COSE_AKP',
    );
  if (!supportedAlgorithms.has(algorithm)) throw unsupportedCredential();
  if (type) return publicFromDER(seq(seq(oid(ALG[type].oid)), bit(get(-1))));
  if (algorithm === -7) {
    requireThat(get(-2)?.length === 32 && get(-3)?.length === 32, 'COSE_EC');
    return publicFromJWK({ kty: 'EC', crv: 'P-256', x: b64u(get(-2)), y: b64u(get(-3)) });
  }
  requireThat(get(-2)?.length === 32, 'COSE_OKP');
  return publicFromJWK({ kty: 'OKP', crv: 'Ed25519', x: b64u(get(-2)) });
}
export function clientData(raw, { type, challenge, origin }) {
  const json = parseJSON(new TextDecoder('utf-8', { fatal: true }).decode(raw), { maxBytes: 8192 });
  requireThat(
    json !== null &&
      typeof json === 'object' &&
      !Array.isArray(json) &&
      json.type === type &&
      json.challenge === b64u(challenge) &&
      json.origin === origin &&
      (!Object.hasOwn(json, 'crossOrigin') || json.crossOrigin === false) &&
      !Object.hasOwn(json, 'topOrigin'),
    'WEBAUTHN_CLIENT_DATA',
  );
  return json;
}
export function authenticatorData(raw, { rpID, uv = true }) {
  requireThat(raw.length >= 37 && raw.length <= 65536, 'AUTHENTICATOR_DATA');
  requireThat(equal(raw.subarray(0, 32), sha256(Buffer.from(rpID))), 'RP_ID_HASH');
  const flags = raw[32];
  requireThat(flags & 1, 'USER_PRESENCE_REQUIRED');
  if (uv) requireThat(flags & 4, 'USER_VERIFICATION_REQUIRED');
  requireThat(!(flags & 16) || flags & 8, 'BACKUP_FLAGS');
  requireThat(!(flags & 0x22), 'RESERVED_AUTH_FLAGS');
  return {
    flags,
    counter: raw.readUInt32BE(33),
    backupEligible: !!(flags & 8),
    backedUp: !!(flags & 16),
  };
}
export function authenticatorExtensions(value) {
  requireThat(
    value instanceof Map && [...value.keys()].every((key) => typeof key === 'string'),
    'AUTHENTICATOR_EXTENSIONS',
  );
}
const AAGUID_OID = '1.3.6.1.4.1.45724.1.1.4';
/** Whether the AAGUID extension of an attestation certificate, if it is there, names this AAGUID. */
export function certificateNamesAAGUID(certificate, aaguid) {
  const extension = certificate.extensions.get(AAGUID_OID);
  if (!extension) return true;
  const value = parseDER(extension.value);
  return !extension.critical && value.tag === 4 && equal(value.value, aaguid);
}
/** The attestation certificate requirements of WebAuthn 8.2.1. The path check covers the rest. */
export function requirePackedCertificate(certificate, aaguid) {
  const attributes = parseDER(certificate.subject).children.flatMap((rdn) => rdn.children);
  const only = (oid, tag) => {
    const found = attributes.filter((a) => oidText(a.children[0]) === oid);
    const value = found[0]?.children[1];
    requireThat(
      found.length === 1 && value.tag === tag && value.value.length > 0 && isUtf8(value.value),
      'ATTESTATION_CERTIFICATE_SUBJECT',
    );
    return value.value.toString();
  };
  requireThat(/^[A-Za-z]{2}$/.test(only('2.5.4.6', 19)), 'ATTESTATION_CERTIFICATE_SUBJECT');
  only('2.5.4.10', 12);
  requireThat(
    only('2.5.4.11', 12) === 'Authenticator Attestation',
    'ATTESTATION_CERTIFICATE_SUBJECT',
  );
  only('2.5.4.3', 12);
  // An empty sequence is the only DER form of basicConstraints with cA false.
  const constraints = certificate.extensions.get('2.5.29.19');
  requireThat(
    constraints && equal(constraints.value, Buffer.from([0x30, 0])),
    'ATTESTATION_CERTIFICATE_CONSTRAINTS',
  );
  requireThat(certificateNamesAAGUID(certificate, aaguid), 'ATTESTATION_CERTIFICATE_AAGUID');
}
/** The syntax of a packed attestation statement, WebAuthn 8.2. */
export function packedStatement(statement) {
  requireThat(
    statement instanceof Map &&
      statement.size === (statement.has('x5c') ? 3 : 2) &&
      Number.isInteger(statement.get('alg')) &&
      Buffer.isBuffer(statement.get('sig')),
    'ATTESTATION_STATEMENT',
  );
  const chain = statement.get('x5c');
  requireThat(
    !statement.has('x5c') ||
      (Array.isArray(chain) &&
        chain.length > 0 &&
        chain.length <= 8 &&
        chain.every((c) => Buffer.isBuffer(c))),
    'ATTESTATION_CHAIN',
  );
  return { alg: statement.get('alg'), sig: statement.get('sig'), chain };
}
/**
 * Whether the signature of a packed statement can be verified. `alg` must be the one of the
 * credential in a self attestation, and one of the key in the certificate otherwise. A registered
 * algorithm that does not fit is wrong, also when it is not supported. A key of an unknown algorithm
 * does not show what fits.
 */
function packedAlgorithm(alg, certificate, credentialAlgorithm) {
  if (certificate?.keyFailure && !certificate.compositeKey) return false;
  const supported = supportedAlgorithms.has(alg);
  requireThat(
    certificate
      ? (registeredAlgorithms.get(alg)?.fits(certificate.publicKey) ??
          !establishmentKeys.test(certificate.publicKey?.asymmetricKeyType))
      : alg === credentialAlgorithm,
    supported ? 'ATTESTATION_ALGORITHM_MISMATCH' : 'ATTESTATION_ALGORITHM_UNSUPPORTED',
  );
  return supported;
}
/**
 * Reads a registration and checks everything except the path of an attestation certificate, so
 * `attestationVerified` is always false here. The caller must check `chain` before it says more. When
 * the algorithm of the credential or of the attestation is not supported, that is the result after
 * the other checks. `checkPath` then gets what is otherwise returned, without the public key of a
 * credential that is not supported. It refuses what is wrong or revoked in the path, or a missing
 * path that the caller needs, and `chain` is undefined without one.
 */
export function readRegistration(
  response,
  { challenge, origin, rpID, uv = true, pubKeyCredParams },
  checkPath,
) {
  if (typeof checkPath !== 'function') throw new TypeError('readRegistration needs checkPath');
  requireThat(validCredentialAlgorithms(pubKeyCredParams), 'WEBAUTHN_REGISTRATION_OPTIONS');
  requireThat(response.type === 'public-key' && response.id === response.rawId, 'CREDENTIAL_ID');
  const rawId = unb64u(response.rawId),
    client = unb64u(response.response.clientDataJSON);
  clientData(client, { type: 'webauthn.create', challenge, origin });
  const attestation = decoder.decode(unb64u(response.response.attestationObject));
  requireThat(attestation instanceof Map, 'ATTESTATION_OBJECT');
  const auth = Buffer.from(attestation.get('authData')),
    data = authenticatorData(auth, { rpID, uv });
  requireThat(data.flags & 64, 'ATTESTED_DATA_REQUIRED');
  requireThat(auth.length >= 55, 'ATTESTED_DATA');
  const len = auth.readUInt16BE(53);
  requireThat(
    len > 0 && len <= 1023 && 55 + len < auth.length && equal(auth.subarray(55, 55 + len), rawId),
    'ATTESTED_CREDENTIAL_ID',
  );
  const encodedKeys = decoder.decodeMultiple(auth.subarray(55 + len));
  requireThat(encodedKeys.length === (data.flags & 128 ? 2 : 1), 'ATTESTATION_TRAILING');
  let publicKey, unsupported;
  try {
    publicKey = cosePublicKey(encodedKeys[0]);
  } catch (error) {
    if (error.overall !== 'UNSUPPORTED') throw error;
    unsupported = error;
  }
  requireThat(!isSmallOrderKey(publicKey), 'COSE_OKP');
  requireThat(
    pubKeyCredParams === undefined || pubKeyCredParams.includes(encodedKeys[0].get(3)),
    'WEBAUTHN_CREDENTIAL_ALGORITHM_NOT_OFFERED',
  );
  const fmt = attestation.get('fmt'),
    statement = attestation.get('attStmt');
  if (data.flags & 128) authenticatorExtensions(encodedKeys[1]);
  let chain, certificate;
  if (fmt === 'none')
    requireThat(statement instanceof Map && statement.size === 0, 'NONE_ATTESTATION');
  else if (fmt === 'packed') {
    const packed = packedStatement(statement);
    chain = packed.chain;
    certificate = chain && parseCertificate(chain[0], { deferUnsupported: true });
    if (packedAlgorithm(packed.alg, certificate, encodedKeys[0].get(3)))
      requireThat(
        verify(
          Buffer.concat([auth, sha256(client)]),
          packed.sig,
          chain ? certificate.publicKey : publicKey,
        ),
        'ATTESTATION_SIGNATURE',
      );
    else
      unsupported ??=
        (!certificate?.compositeKey && certificate?.keyFailure) ||
        new VerificationError('ATTESTATION_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED');
  } else throw Error('UNSUPPORTED_ATTESTATION_FORMAT');
  const read = {
    ...(publicKey ? {} : { credentialKey: encodedKeys[0] }),
    chain,
    certificate,
    registration: {
      credentialID: rawId,
      publicKey,
      publicKeyDER: publicKey && spki(publicKey),
      aaguid: auth.subarray(37, 53),
      ...data,
      attestationVerified: false,
      attestationReason: chain ? 'NOT_ASSESSED' : fmt === 'none' ? 'NONE' : 'SELF',
      assurance: 'UNASSESSED',
      rpID,
      origin,
    },
  };
  if (!unsupported) return read;
  checkPath(read);
  throw unsupported;
}
