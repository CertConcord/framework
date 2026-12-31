// Synthetic timestamp fixtures for the post-quantum subset and the closed-profile
// classification. Keys are generated per run; no private key is written anywhere.
import { readFileSync } from 'node:fs';
import { X509Certificate, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { TimestampAuthority, timestampRequest, tokenFromResponse } from './timestamp.mjs';
import { ALGORITHM_PROTECTION } from './cms-signer-attributes.mjs';
import { classicalFixtureKey, fixtureKey } from './classical-fixtures.mjs';

const bytes = (item) => {
  const value = Buffer.from(item.der, 'base64');
  if (value.length !== item.bytes || c.sha256(value).toString('hex') !== item.sha256)
    throw Error('Fixture bytes differ from their recorded hash');
  return value;
};

/** The committed Labs synthetic tokens with their request bindings and pinned trust. */
export function labsTimestamps() {
  const vectors = JSON.parse(
    readFileSync(new URL('./vectors/timestamp-pq-subset.json', import.meta.url)),
  );
  const tokens = {};
  for (const [id, entry] of Object.entries(vectors.tokens)) {
    const certificate = bytes(entry.certificate);
    tokens[id] = {
      token: bytes(entry.token),
      certificate,
      issuerKey: new X509Certificate(bytes(entry.issuerCertificate)).publicKey,
      trustedIssuerName: Buffer.from(p.parseCertificate(certificate).issuer),
      policy: entry.policy,
      request: {
        imprint: Buffer.from(entry.imprint, 'hex'),
        hashOID: entry.hashOID,
        nonce: BigInt(entry.nonce),
        policy: entry.policy,
      },
      at: entry.receivedAt + 5,
    };
  }
  return { data: bytes(vectors.data), tokens };
}

/** Rebuild a token's only SignerInfo after `edit` changes its field list. */
export function rewriteSigner(token, edit, { certificates } = {}) {
  const root = c.parseDER(token),
    signedData = root.children[1].children[0].children,
    fields = signedData.at(-1).children[0].children.map((n) => n.raw);
  edit(fields);
  const middle = signedData.slice(0, -1).map((n) =>
    certificates && n.tag === 0xa0 ? c.der(0xa0, Buffer.concat(certificates)) : n.raw,
  );
  return c.seq(root.children[0].raw, c.der(0xa0, c.seq(...middle, c.set(c.seq(...fields)))));
}

/** An RFC 5035 IssuerSerial for `certificate`, optionally with another serial number. */
export function issuerSerial(certificate, serialDelta = 0n) {
  const parsed = p.parseCertificate(certificate);
  return c.seq(c.seq(c.der(0xa4, parsed.issuer)), c.integer(BigInt(parsed.serial) + serialDelta));
}

/**
 * Replace the ESS signing-certificate attribute of a selected-profile token with an
 * RFC 5035 ESSCertIDv2 (SHA-256 certHash by default, with IssuerSerial) and sign the new
 * signed attributes again. `sign` receives the DER SET to be signed.
 */
export function rfc5035Token(
  token,
  certificate,
  sign,
  { certHash = c.sha256(certificate), serial = issuerSerial(certificate), hashAlgorithm } = {},
) {
  return rewriteSigner(token, (fields) => {
    const attributes = c
      .parseDER(fields[3])
      .children.filter((n) => ![p.OID.ess, ALGORITHM_PROTECTION].includes(c.oidText(n.children[0])))
      .map((n) => n.raw);
    attributes.push(
      p.attribute(
        p.OID.ess,
        c.seq(c.seq(c.seq(...(hashAlgorithm ? [p.algID(hashAlgorithm)] : []), c.octet(certHash), serial))),
      ),
    );
    const signed = c.set(...attributes);
    fields[3] = c.der(0xa0, c.parseDER(signed).value);
    fields[5] = c.octet(sign(signed));
  });
}

/** A CERTCONCORD-PQ TSA with a fresh root, issuing selected-profile tokens. */
export function selectedTimestampAuthority({
  at,
  keyType = 'ml-dsa-65',
  profileID = 'CERTCONCORD-TSA-v1',
  policy = '1.3.6.1.4.1.32473.90.7',
  accuracySeconds = 1,
  clock = () => at,
  notAfter = at + 3600,
} = {}) {
  const root = c.generate('ml-dsa-87'),
    key = fixtureKey(keyType);
  const certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      serial: 7,
      issuer: p.name('Synthetic PQ subset TSA root'),
      subject: p.name('Synthetic PQ subset TSA'),
      profileID,
      notBefore: at - 600,
      notAfter,
    },
    root.privateKey,
  );
  const authority = new TimestampAuthority({
    certificate,
    privateKey: key.privateKey,
    policy,
    journal: { put() {} },
    clock,
    accuracySeconds,
  });
  return {
    root,
    key,
    certificate,
    policy,
    issue: (imprint, options = {}) =>
      tokenFromResponse(authority.issue(timestampRequest(imprint, { policy, ...options }).der)),
    trust: { certificate, issuerKey: root.publicKey, policy },
  };
}

/**
 * An RFC 3161 token signed with ML-DSA-44, which no CertConcord profile selects, in the
 * RFC 5035 shape. The certificate is issued by `tsa.root` under the TSA certificate profile.
 */
export function mldsa44Token(tsa, imprint, options = {}) {
  const key = generateKeyPairSync('ml-dsa-44'),
    template = c.parseDER(p.parseCertificate(tsa.certificate).tbs).children.map((n) => n.raw);
  template[6] = c.spki(key.publicKey);
  const tbs = c.seq(...template),
    certificate = p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, tsa.root.privateKey)),
    parsed = p.parseCertificate(certificate);
  const base = rewriteSigner(
    tsa.issue(imprint, options),
    (fields) => {
      fields[1] = c.seq(parsed.issuer, c.integer(parsed.serial));
      fields[4] = c.seq(c.oid('2.16.840.1.101.3.4.3.17'));
    },
    { certificates: [certificate] },
  );
  return {
    certificate,
    token: rfc5035Token(base, certificate, (signed) => cryptoSign(null, signed, key.privateKey)),
  };
}

/**
 * A classical EXTERNAL-RFC3161 TSA: ECDSA P-256 with SHA-256 under an ML-DSA-87 root,
 * RFC 5035 ESSCertIDv2 with the default SHA-256 certHash. Only for the subset tests.
 * `accuracySeconds: null` omits the accuracy field.
 */
export function classicalTimestampAuthority({
  clock = c.now,
  policy = '1.3.6.1.4.1.32473.90.8',
  accuracySeconds = 1,
  validity = {},
} = {}) {
  const root = c.generate('ml-dsa-87'),
    key = classicalFixtureKey('ec');
  const certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      serial: 11,
      issuer: p.name('Synthetic classical TSA root'),
      subject: p.name('Synthetic classical TSA'),
      profileID: 'CERTCONCORD-TSA-v1',
      ...validity,
    },
    root.privateKey,
  );
  const parsed = p.parseCertificate(certificate);
  let serial = 1n;
  const issue = (imprint, hashOID = p.OID.sha512) => {
    const info = c.seq(
      c.integer(1),
      c.oid(policy),
      c.seq(p.algID(hashOID), c.octet(imprint)),
      c.integer(serial++),
      p.generalizedTime(clock()),
      ...(accuracySeconds === null ? [] : [c.seq(c.integer(accuracySeconds))]),
    );
    const signed = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha256(info))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
    );
    const signer = c.seq(
      c.integer(1),
      c.seq(parsed.issuer, c.integer(parsed.serial)),
      p.algID(p.OID.sha256),
      c.der(0xa0, c.parseDER(signed).value),
      c.seq(c.oid('1.2.840.10045.4.3.2')),
      c.octet(cryptoSign('sha256', signed, key.privateKey)),
    );
    return c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(3),
          c.set(p.algID(p.OID.sha256)),
          c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
          c.der(0xa0, certificate),
          c.set(signer),
        ),
      ),
    );
  };
  return {
    root,
    key,
    certificate,
    issue,
    trust: {
      certificate,
      issuerKey: root.publicKey,
      trustedIssuerName: Buffer.from(parsed.issuer),
      policy,
      signatureProfile: 'EXTERNAL-RFC3161',
    },
  };
}
