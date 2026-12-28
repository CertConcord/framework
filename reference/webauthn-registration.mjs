import { isUtf8 } from 'node:buffer';
import { decode as decodeISO } from './cose.mjs';
import { isSmallOrderKey } from './ed25519-order.mjs';
import { parseJSON } from './json.mjs';
import {
  requireThat,
  unb64u,
  b64u,
  sha256,
  equal,
  verify,
  spki,
  parseDER,
  oidText,
  publicFromJWK,
} from './core.mjs';
import { parseCertificate } from './pki.mjs';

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
export function cosePublicKey(cose) {
  requireThat(cose instanceof Map, 'COSE_KEY');
  const get = (n) => cose.get(n),
    algorithm = get(3);
  let jwk;
  if (algorithm === -7) {
    requireThat(
      get(1) === 2 && get(-1) === 1 && get(-2)?.length === 32 && get(-3)?.length === 32,
      'COSE_EC',
    );
    jwk = { kty: 'EC', crv: 'P-256', x: b64u(get(-2)), y: b64u(get(-3)) };
  } else if (algorithm === -8) {
    requireThat(get(1) === 1 && get(-1) === 6 && get(-2)?.length === 32, 'COSE_OKP');
    jwk = { kty: 'OKP', crv: 'Ed25519', x: b64u(get(-2)) };
  } else throw Error('UNSUPPORTED_CREDENTIAL_ALGORITHM');
  return publicFromJWK(jwk);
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
function packedAlgorithm(alg, key) {
  requireThat(alg === -7 || alg === -8, 'ATTESTATION_ALGORITHM_UNSUPPORTED');
  requireThat(
    alg === -7
      ? key?.asymmetricKeyDetails?.namedCurve === 'prime256v1'
      : key?.asymmetricKeyType === 'ed25519',
    'ATTESTATION_ALGORITHM_MISMATCH',
  );
}
/**
 * Reads a registration and checks everything except the path of an attestation certificate, so
 * `attestationVerified` is always false here. The caller must check `chain` before it says more.
 */
export function readRegistration(response, { challenge, origin, rpID, uv = true }) {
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
    len > 0 && 55 + len < auth.length && equal(auth.subarray(55, 55 + len), rawId),
    'ATTESTED_CREDENTIAL_ID',
  );
  const encodedKeys = decoder.decodeMultiple(auth.subarray(55 + len));
  requireThat(encodedKeys.length === (data.flags & 128 ? 2 : 1), 'ATTESTATION_TRAILING');
  const publicKey = cosePublicKey(encodedKeys[0]);
  requireThat(!isSmallOrderKey(publicKey), 'COSE_OKP');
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
    const verifier = chain ? certificate.publicKey : publicKey;
    packedAlgorithm(packed.alg, verifier);
    requireThat(
      verify(Buffer.concat([auth, sha256(client)]), packed.sig, verifier),
      'ATTESTATION_SIGNATURE',
    );
  } else throw Error('UNSUPPORTED_ATTESTATION_FORMAT');
  return {
    chain,
    certificate,
    registration: {
      credentialID: rawId,
      publicKey,
      publicKeyDER: spki(publicKey),
      aaguid: auth.subarray(37, 53),
      ...data,
      attestationVerified: false,
      attestationReason: chain ? 'NOT_ASSESSED' : fmt === 'none' ? 'NONE' : 'SELF',
      assurance: 'UNASSESSED',
      rpID,
      origin,
    },
  };
}
