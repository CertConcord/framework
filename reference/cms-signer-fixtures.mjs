// Test-only signers that no CertConcord CMS profile selects, or that the profiles refuse, and the
// means to put one into an existing certificate and CMS object. Keys are generated per run.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION } from './cms-signer-attributes.mjs';

const SHA3_512 = '2.16.840.1.101.3.4.2.10',
  NULL = Buffer.from('0500', 'hex'),
  RSA = 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
  OTHER = 'UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED',
  REFUSED = 'INVALID/CMS_ALGORITHM',
  rsa = (params) => ({ pair: ['rsa', { modulusLength: 2048 }], params }),
  ecdsa = (namedCurve) => ({
    pair: ['ec', { namedCurve }],
    algorithm: '1.2.840.10045.4.3.4',
  });

/** `correct` and `wrong` are the results of verifyCMS for a correct and a changed signature. */
export const cmsSigners = Object.fromEntries(
  Object.entries({
    'ML-DSA-44': {
      pair: ['ml-dsa-44'],
      algorithm: '2.16.840.1.101.3.4.3.17',
      hash: null,
      correct: RSA,
    },
    'SLH-DSA-SHA2-128f': {
      pair: ['slh-dsa-sha2-128f'],
      algorithm: '2.16.840.1.101.3.4.3.21',
      hash: null,
      correct: RSA,
    },
    'ML-DSA-87 with SHA3-512': {
      pair: ['ml-dsa-87'],
      algorithm: '2.16.840.1.101.3.4.3.19',
      hash: null,
      digest: 'sha3-512',
      digestOID: SHA3_512,
      correct: 'UNSUPPORTED/CMS_DIGEST_UNSUPPORTED',
    },
    RSA: {
      pair: ['rsa', { modulusLength: 2048 }],
      algorithm: '1.2.840.113549.1.1.13',
      params: NULL,
      correct: RSA,
    },
    DSA: {
      pair: ['dsa', { modulusLength: 2048, divisorLength: 256 }],
      algorithm: '2.16.840.1.101.3.4.3.4',
      correct: OTHER,
    },
    Ed448: { pair: ['ed448'], algorithm: '1.3.101.113', hash: null, correct: OTHER },
    secp256k1: { ...ecdsa('secp256k1'), correct: OTHER },
    // The verifier cannot compute SM3, so it does not see that the signature is wrong.
    'RSA with SM3': {
      ...rsa(NULL),
      algorithm: '1.2.840.113549.1.1.1',
      hash: 'sm3',
      digest: 'sm3',
      digestOID: '1.2.156.10197.1.401',
      correct: RSA,
      wrong: RSA,
    },
    'RSA with an identifier of SHA-1': {
      ...rsa(NULL),
      algorithm: '1.2.840.113549.1.1.5',
      correct: 'INVALID/CMS_SIGNATURE_ALGORITHM',
      wrong: 'INVALID/CMS_SIGNATURE_ALGORITHM',
    },
    'RSA with incomplete PSS parameters': {
      ...rsa(
        c.seq(c.der(0xa0, p.algID(p.OID.sha512)), c.der(0xa1, NULL), c.der(0xa2, c.integer(64))),
      ),
      algorithm: '1.2.840.113549.1.1.10',
      correct: 'INVALID/CMS_PSS_PARAMETERS',
      wrong: 'INVALID/CMS_PSS_PARAMETERS',
    },
    brainpoolP256r1: { ...ecdsa('brainpoolP256r1'), correct: OTHER },
    // verifyCMS refuses these before it checks their signature.
    'RSA key for PSS only': {
      pair: ['rsa-pss', { modulusLength: 2048 }],
      algorithm: '1.2.840.113549.1.1.10',
      correct: REFUSED,
      wrong: REFUSED,
    },
    'P-256 without a binding': { ...ecdsa('P-256'), correct: REFUSED, wrong: REFUSED },
    'P-384': { ...ecdsa('P-384'), correct: REFUSED, wrong: REFUSED },
    'P-521': { ...ecdsa('P-521'), correct: REFUSED, wrong: REFUSED },
    Ed25519: {
      pair: ['ed25519'],
      algorithm: '1.3.101.112',
      hash: null,
      correct: REFUSED,
      wrong: REFUSED,
    },
  }).map(([name, entry]) => [
    name,
    {
      hash: 'sha512',
      digest: 'sha512',
      digestOID: p.OID.sha512,
      wrong: 'INVALID/CMS_SIGNATURE',
      ...entry,
    },
  ]),
);

export const generateSigner = ({ pair }) => generateKeyPairSync(...pair);

/** The certificate with the subject key `spki`, signed again by `issuerKey`, an ML-DSA-87 key. */
export function certificateWithKey(certificate, spki, issuerKey) {
  const fields = c.parseDER(certificate).children[0].children.map((node) => node.raw);
  fields[2] = p.algID('ml-dsa-87');
  fields[6] = spki;
  const tbs = c.seq(...fields);
  return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, issuerKey));
}

/**
 * The CMS object with the signer `kind` under `certificate`. Its signed attributes are kept but
 * for the certificate reference and the digest of `content`. `wrong` changes the signature.
 */
export function resignCMS(cms, { kind, certificate, privateKey, publicKey, content, wrong }) {
  const root = c.parseDER(cms),
    signedData = root.children[1].children[0].children.map((node) => node.raw),
    signer = c.parseDER(signedData.at(-1)).children[0].children.map((node) => node.raw),
    fields = c.parseDER(certificate).children[0].children,
    values = {
      [p.OID.ess]: c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate))))),
      [p.OID.messageDigest]: c.octet(createHash(kind.digest).update(content).digest()),
    },
    attributes = c.set(
      ...c
        .parseDER(signer[3])
        .children.filter(
          (node) =>
            ![ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION].includes(
              c.oidText(node.children[0]),
            ),
        )
        .map((node) => {
          const id = c.oidText(node.children[0]);
          return values[id] ? p.attribute(id, values[id]) : node.raw;
        }),
    ),
    signature = sign(kind.hash, attributes, privateKey);
  if (wrong) signature[signature.length - 1] ^= 1;
  assert.equal(verify(kind.hash, attributes, publicKey, signature), !wrong);
  signer[1] = c.seq(fields[3].raw, fields[1].raw);
  signer[2] = p.algID(kind.digestOID);
  signer[3] = c.der(0xa0, c.parseDER(attributes).value);
  signer[4] = c.seq(c.oid(kind.algorithm), ...(kind.params ? [kind.params] : []));
  signer[5] = c.octet(signature);
  signedData[1] = c.set(p.algID(kind.digestOID));
  signedData[signedData.findIndex((raw) => raw[0] === 0xa0)] = c.der(0xa0, certificate);
  signedData[signedData.length - 1] = c.set(c.seq(...signer));
  return c.seq(root.children[0].raw, c.der(0xa0, c.seq(...signedData)));
}
