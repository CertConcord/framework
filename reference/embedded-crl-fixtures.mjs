// Synthetic EXTERNAL-RFC3161 timestamp authorities whose tokens carry CRLs of their issuer.
import { ECDH, generateKeyPairSync, sign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';

const algorithms = {
  ed25519: [c.seq(c.oid('1.3.101.112')), null],
  ec: [c.seq(c.oid('1.2.840.10045.4.3.2')), 'sha256'],
  'ml-dsa-87': [p.algID('ml-dsa-87'), null],
};
// id-MLDSA44-RSA2048-PSS-SHA256 of RFC 10073, which is not selected.
const COMPOSITE = c.seq(c.oid('1.3.6.1.5.5.7.6.37')),
  CLASSICAL = {
    rsa: c.seq(c.oid('1.2.840.113549.1.1.13'), c.der(5, Buffer.alloc(0))),
    ec: c.seq(c.oid('1.2.840.10045.4.3.4')),
  };
/** The SubjectPublicKeyInfo of a P-256 key with its point in the compressed form. */
function compressedKey(key) {
  const [algorithm, point] = c.parseDER(c.spki(key)).children;
  return c.seq(
    algorithm.raw,
    c.bit(
      ECDH.convertKey(point.value.subarray(1), 'prime256v1', undefined, undefined, 'compressed'),
    ),
  );
}
const defaultName = p.name('Synthetic embedded CRL issuer'),
  policy = '1.3.6.1.4.1.32473.91.2';

/** An issuer of TSA certificates and CRLs, under an ml-dsa-87, ec or ed25519 key. */
export function crlIssuer(type = 'ml-dsa-87', issuerName = defaultName) {
  const { publicKey, privateKey } =
      type === 'ec'
        ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
        : generateKeyPairSync(type),
    [algorithm, hash] = algorithms[type],
    signed = (tbs) => c.seq(tbs, algorithm, c.bit(sign(hash, tbs, privateKey)));
  return {
    name: issuerName,
    publicKey,
    algorithm,
    signed,
    /** Entries are { serial, revokedAt, reason, invalidity }. */
    crl(entries, { thisUpdate, extensions = [], damage = false, name = issuerName }) {
      const raw = signed(
        c.seq(
          c.integer(1),
          algorithm,
          name,
          p.generalizedTime(thisUpdate),
          p.generalizedTime(thisUpdate + 60),
          c.seq(
            ...entries.map(({ serial, revokedAt, reason, invalidity }) => {
              const list = [
                ...(reason === undefined
                  ? []
                  : [p.extension('2.5.29.21', c.der(10, Buffer.from([reason])))]),
                ...(invalidity === undefined
                  ? []
                  : [p.extension('2.5.29.24', p.generalizedTime(invalidity))]),
              ];
              return c.seq(
                c.integer(serial),
                p.generalizedTime(revokedAt),
                ...(list.length ? [c.seq(...list)] : []),
              );
            }),
          ),
          c.der(0xa0, c.seq(p.extension('2.5.29.20', c.integer(4)), ...extensions)),
        ),
      );
      if (damage) raw[raw.length - 1] ^= 1;
      return raw;
    },
  };
}

/** The same token with these records in SignedData.crls, which no signature covers. */
export function carry(token, records) {
  if (!records?.length) return token;
  const root = c.parseDER(token),
    fields = root.children[1].children[0].children.map((node) => node.raw);
  fields.splice(-1, 0, c.der(0xa1, Buffer.concat(records)));
  return c.seq(root.children[0].raw, c.der(0xa0, c.seq(...fields)));
}

/**
 * An authority with its own ML-DSA-65 key, or with `key` under another certificate. The issuer
 * signs the certificate, so a classical issuer gives a classical certificate signature. With
 * `composite` its key is one that cannot be read, of that algorithm identifier when it is one, and
 * its tokens have no signature to check. With
 * `compressed` the point of its P-256 key is in the compressed form.
 */
export function crlAuthority({
  issuer = crlIssuer(),
  key = c.generate('ml-dsa-65'),
  serial = 21,
  notBefore,
  notAfter,
  composite = false,
  compressed = false,
}) {
  const classical = CLASSICAL[key.publicKey.asymmetricKeyType],
    unread = composite === true ? COMPOSITE : composite;
  const [version, number, , ...rest] = c
    .parseDER(
      p.issueCertificate(
        {
          // issueCertificate makes none for a classical key, which takes this place below.
          publicKey: classical ? c.generate('ml-dsa-65').publicKey : key.publicKey,
          serial,
          issuer: issuer.name,
          subject: p.name('Synthetic embedded CRL timestamp authority'),
          profileID: 'CERTCONCORD-TSA-v1',
          notBefore,
          notAfter,
        },
        c.generate('ml-dsa-87').privateKey,
      ),
    )
    .children[0].children.map((node) => node.raw);
  if (classical) rest[3] = compressed ? compressedKey(key.publicKey) : c.spki(key.publicKey);
  if (unread) rest[3] = c.seq(unread, c.bit(c.random()));
  const certificate = issuer.signed(c.seq(version, number, issuer.algorithm, ...rest)),
    parsed = p.parseCertificate(certificate, { deferUnsupported: true });
  let tokenSerial = 1;
  const issue = (imprint, { at, hashOID = p.OID.sha512, accuracy = 0, crls, nonce, tsaName }) => {
    const info = c.seq(
        c.integer(1),
        c.oid(policy),
        c.seq(p.algID(hashOID), c.octet(imprint)),
        c.integer(tokenSerial++),
        p.generalizedTime(at),
        // null leaves the accuracy out.
        ...(accuracy === null ? [] : [c.seq(c.integer(accuracy))]),
        ...(nonce === undefined ? [] : [c.integer(nonce)]),
        ...(tsaName === undefined ? [] : [c.der(0xa0, tsaName)]),
      ),
      signed = c.set(
        p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
        p.attribute(p.OID.messageDigest, c.octet(c.sha512(info))),
        p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
      ),
      signer = c.seq(
        c.integer(1),
        c.seq(parsed.issuer, c.integer(parsed.serial)),
        p.algID(p.OID.sha512),
        c.der(0xa0, c.parseDER(signed).value),
        unread ? unread : (classical ?? c.seq(c.oid(c.ALG[key.publicKey.asymmetricKeyType].oid))),
        c.octet(sign(classical ? 'sha512' : null, signed, key.privateKey)),
      ),
      token = c.seq(
        c.oid(p.OID.signed),
        c.der(
          0xa0,
          c.seq(
            c.integer(3),
            c.set(p.algID(p.OID.sha512)),
            c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
            c.der(0xa0, certificate),
            c.set(signer),
          ),
        ),
      );
    return carry(token, crls);
  };
  return {
    issuer,
    key,
    serial,
    certificate,
    issue,
    /** A `tsa` callback of the evidence record functions. */
    tsa: (options) => async (imprint, hashOID) => issue(imprint, { ...options, hashOID }),
    trust: {
      certificate,
      issuerKey: issuer.publicKey,
      trustedIssuerName: Buffer.from(parsed.issuer),
      policy,
      signatureProfile: 'EXTERNAL-RFC3161',
    },
  };
}
