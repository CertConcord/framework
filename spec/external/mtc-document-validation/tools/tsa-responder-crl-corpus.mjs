// Writes vectors/raw-tsa-responder-crl.json: OCSP responses about TSAs from delegated responders without id-pkix-ocsp-nocheck, and
// CRLs of the CA that show the responder's own status (RFC 6960 section 4.2.2.2.1, profile sections P1.2.7, P4.3 and P6.3), with
// tokens, evidence records and CAdES, PAdES, JAdES B-LTA and CAdES-E-ERS documents. Every signature is ML-DSA-87, except those of one
// SLH-DSA-SHA2-192s TSA CA, its signer and one responder. Every key is generated in memory and discarded; only public certificates,
// records and documents are written. The corpus is generated once and frozen.
// Usage: node tools/tsa-responder-crl-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const TYPE = 'ml-dsa-87';

// DER
const cat = (...parts) => Buffer.concat(parts);
const hex = value => Buffer.from(value, 'hex');
const tlv = (tag, ...parts) => {
  const value = cat(...parts), size = [];
  for (let n = value.length; n > 0; n = Math.floor(n / 256)) size.unshift(n & 255);
  return cat(Buffer.from(value.length < 128 ? [tag, value.length] : [tag, 128 | size.length, ...size]), value);
};
const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...[...parts].sort(Buffer.compare));
const octets = bytes => tlv(0x04, bytes);
const bits = (bytes, unused = 0) => tlv(0x03, Buffer.from([unused]), bytes);
const integer = value => {
  let digits = BigInt(value).toString(16);
  if (digits.length % 2) digits = `0${digits}`;
  const bytes = hex(digits);
  return tlv(0x02, bytes[0] & 0x80 ? cat(Buffer.from([0]), bytes) : bytes);
};
const oid = dotted => {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [a * 40 + b];
  for (const arc of rest) {
    const group = [arc % 128];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) group.unshift(128 | v % 128);
    out.push(...group);
  }
  return tlv(0x06, Buffer.from(out));
};
const uint = (value, width) => hex(BigInt(value).toString(16).padStart(2 * width, '0'));
const digest = (name, ...parts) => createHash(name).update(cat(...parts)).digest();
const sha256 = (...parts) => digest('sha256', ...parts), sha512 = (...parts) => digest('sha512', ...parts);
const hash = {sha256: [sha256, seq(oid('2.16.840.1.101.3.4.2.1'))], sha512: [sha512, seq(oid('2.16.840.1.101.3.4.2.3'))]};
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));
const item = bytes => ({bytes: bytes.length, sha256: sha256(bytes).toString('hex'), base64: bytes.toString('base64')});

const OID = {signedData: oid('1.2.840.113549.1.7.2'), data: oid('1.2.840.113549.1.7.1'), tstInfo: oid('1.2.840.113549.1.9.16.1.4'),
  contentType: oid('1.2.840.113549.1.9.3'), messageDigest: oid('1.2.840.113549.1.9.4'),
  signingCertificateV2: oid('1.2.840.113549.1.9.16.2.47'), signatureTimeStamp: oid('1.2.840.113549.1.9.16.2.14'),
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'), externalEvidence: oid('1.2.840.113549.1.9.16.2.50'),
  revocationValues: oid('1.2.840.113549.1.9.16.2.24'), riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
// RFC 9909 section 3: SLH-DSA-SHA2-192s without parameters; its public key has 48 bytes.
const SLH = {type: 'slh-dsa-sha2-192s', algorithm: seq(oid('2.16.840.1.101.3.4.3.22')), bytes: 48};
const key = ({type, algorithm, bytes} = {type: TYPE, algorithm: ALGORITHM, bytes: 2592}) => {
  const keys = generateKeyPairSync(type);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-87 public key has 2592 bytes.
  return {privateKey: keys.privateKey, spki, algorithm, bits: spki.subarray(-bytes)};
};
const signed = (tbs, k) => seq(tbs, k.algorithm, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, validity = VALIDITY) => signed(seq(VERSION, integer(serial), issuerKey.algorithm, issuer,
  validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC issuance: a superior, the CA representation with the MTC CA extension, and one standalone target.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/tsa-responder-crl.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('Synthetic responder CRL superior'), signerName = name('Responder CRL document signer');
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const ca = certify(2, superiorName, superiorKey, caName, caKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(SERIAL)))]);
const targetExtensions = tlv(0xa3, seq(keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)));
const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), targetExtensions);
const origin = Buffer.from(`${ARC}.0.1`);
const row = (id, arc, k) => {
  const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
    Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), leaf);
  const cosignature = sign(null, subtree, k.privateKey);
  return cat(Buffer.from([id.length]), id, uint(cosignature.length, 2), cosignature);
};
const rows = cat(row(CA_ID, ARC, caKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const target = seq(seq(VERSION, integer(SERIAL), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, targetExtensions), MTC_PROOF,
  bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

// The TSAs, each under its own CA. signature and archive are those of the documents; a, m and s are those of the tokens and the
// evidence records. The CA of s has an SLH-DSA key.
const POLICY = '1.3.6.1.4.1.55555.3161.34';
const authority = (label, serial, kind) => {
  const issuerKey = key(kind), issuerName = name(`Synthetic responder CRL ${label} TSA CA`), own = key();
  return {issuerKey, issuerName, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA), serial, own,
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic responder CRL ${label} TSA`), own,
      [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3401), archive: authority('archive', 3402), a: authority('a', 3411), m: authority('m', 3412), s: authority('s', 3413, SLH)};
let tokenSerial = 1;
const token = (id, covered, genTime, imprint, unsigned = []) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(1)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// Times in seconds. Every accuracy is one second. The responses are produced at status.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY, S = T + 25 * DAY;
const times = {signatureTimestamp: T, good: T + 61, revokedEarly: T + 150, archiveTimestamp: T + 200, record: T + 500, responderCrl: T + 600,
  recordRevoked: T + 700, evidenceRecord: T + 800, cryptoInfosRecord: T + 900, cryptoInfosResponderCrl: T + 910, chain: [T, T + 10 * DAY],
  before: T + 5 * DAY, after: T + 24 * DAY, status: S, receipt: S + 60, shortNotAfter: S + 1800, crl: S + 3600, known: S + DAY};

// The key-rollover signers of the CAs of m, s and archive.
const {a: A, m: M, s: E, archive: R1} = tsas;
const signerOf = (t, serial, extensions, kind) => {
  const k = key(kind);
  return {...t, issuerKey: k, certificate: certify(serial, t.issuerName, k, t.issuerName, k, extensions)};
};
const signers = {'m-signer': signerOf(M, 11, CA), 'm-signer-no-crl-sign': signerOf(M, 12, [CA[0], keyUsage(0x84, 2)]), 's-signer': signerOf(E, 13, CA, SLH),
  'archive-signer': signerOf(R1, 14, CA)};
const issuers = Object.fromEntries(Object.entries(signers).map(([id, x]) => [id, x.certificate]));

// Delegated responders (RFC 6960 section 4.2.2.2). Without more, one names a CRL distribution point and has no id-pkix-ocsp-nocheck.
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/tsa-responder.crl';
const POINT = extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false), NO_CHECK = extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false);
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7), OCSP_SIGNING = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
const CRITICAL = extension('1.3.6.1.4.1.55555.3161.99', seq());
const until = at => seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(stampText(at).slice(2))));
const responder = (t, serial, extensions = [LEAF, SIGNS, OCSP_SIGNING, POINT], {kind, notAfter, like} = {}) => {
  const k = like?.key ?? key(kind), subject = like?.name ?? name(`Synthetic responder CRL responder ${serial}`);
  const own = certify(serial, t.issuerName, t.issuerKey, subject, k, extensions, notAfter === undefined ? VALIDITY : until(notAfter));
  return {serial, key: k, name: subject, own, certificates: [own]};
};
const r = responder(M, 21), nocheck = responder(M, 22, [LEAF, SIGNS, OCSP_SIGNING, POINT, NO_CHECK], {like: r}), again = responder(M, 23, undefined, {like: r});
const signerR = responder(signers['m-signer'], 33), signerNoCrlSignR = responder(signers['m-signer-no-crl-sign'], 34);
const aR = responder(A, 35), sR = responder(E, 36), sSlhR = responder(E, 37, undefined, {kind: SLH}), sSignerR = responder(signers['s-signer'], 38);
const archiveR = responder(R1, 39), archiveSignerR = responder(signers['archive-signer'], 40);
const others = {short: responder(M, 24, undefined, {notAfter: times.shortNotAfter}), 'no-point': responder(M, 25, [LEAF, SIGNS, OCSP_SIGNING]),
  // RFC 9608 section 2: noRevAvail, a NULL.
  'no-rev-avail': responder(M, 26, [LEAF, SIGNS, OCSP_SIGNING, extension('2.5.29.56', hex('0500'), false)]),
  expired: responder(M, 27, undefined, {notAfter: S - 60}), 'no-digital-signature': responder(M, 28, [LEAF, keyUsage(0x40, 6), OCSP_SIGNING, POINT]),
  // privateKeyUsagePeriod with a notAfter before the response.
  'private-key-usage': responder(M, 29, [LEAF, SIGNS, OCSP_SIGNING, POINT, extension('2.5.29.16', seq(tlv(0x81, Buffer.from(stampText(S - 60)))), false)]),
  'no-eku': responder(M, 30, [LEAF, SIGNS, POINT]), ca: responder(M, 31, [CA[0], SIGNS, OCSP_SIGNING, POINT]),
  'critical-responder': responder(M, 32, [LEAF, SIGNS, OCSP_SIGNING, POINT, CRITICAL])};
const two = {...r, certificates: [r.own, nocheck.own]}, both = {...r, certificates: [r.own, again.own]};

// CRLs. An entry: {serial, at, reason, invalidity}; a null reason is absent. ANOTHER is no serial number of the corpus.
const ANOTHER = 9999, SUPERSEDED = 4;
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const listed = (serial, at = times.before, reason = SUPERSEDED, invalidity) => ({serial, at, reason, invalidity});
const entryOf = ({serial, at, reason, invalidity}) => {
  const extensions = [...(reason === null ? [] : [extension('2.5.29.21', enumerated(reason), false)]),
    ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(invalidity), false)])];
  return seq(integer(serial), time(at), ...(extensions.length ? [seq(...extensions)] : []));
};
const crl = (issuerName, k, issued, {entries = [listed(ANOTHER, T - DAY)], extensions = [], number = 1, flip = false} = {}) => {
  const tbs = seq(integer(1), k.algorithm, issuerName, time(issued), time(issued + WEEK), ...(entries.length ? [seq(...entries.map(entryOf))] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(number), false), ...extensions)));
  const value = sign(null, tbs, k.privateKey);
  if (flip) value[0] ^= 1;
  return seq(tbs, k.algorithm, bits(value));
};
const by = (t, options, issued = times.crl) => crl(t.issuerName, t.issuerKey, issued, options);
const lists = (t, ...entries) => by(t, {entries});
const directory = tlv(0xa4, M.issuerName);
// The responder is revoked after producedAt and before the receipt.
const LATER = S + 30, laterReasons = {'no-reason': null, unspecified: 0, 'key-compromise': 1, 'ca-compromise': 2, 'affiliation-changed': 3, superseded: 4,
  cessation: 5, hold: 6, 'privilege-withdrawn': 9, 'aa-compromise': 10};
const crls = {
  good: by(M), 'at-produced': by(M, {}, S), early: by(M, {}, S - 1), 'early-responder-revoked': by(M, {entries: [listed(r.serial)]}, S - 1),
  'at-known': by(M, {}, times.known), 'after-known': by(M, {}, times.known + 1),
  'responder-revoked-before': lists(M, listed(r.serial)), 'responder-revoked-at': lists(M, listed(r.serial, S)), 'responder-revoked-after': lists(M, listed(r.serial, S + 1)),
  'responder-held': lists(M, listed(r.serial, times.before, 6)), 'responder-compromise': lists(M, listed(r.serial, S + 600, 1, times.before)),
  'responder-invalidity-after': lists(M, listed(r.serial, S + 600, 1, S + 300)), 'nocheck-revoked-before': lists(M, listed(nocheck.serial)),
  duplicate: lists(M, listed(r.serial), listed(r.serial)), 'future-entry': lists(M, listed(ANOTHER, times.crl + 60)),
  // expiredCertsOnCRL (ITU-T X.509 (10/2019), id-ce 60).
  'expired-kept': by(M, {extensions: [extension('2.5.29.60', time(T), false)]}),
  'expired-kept-late': by(M, {extensions: [extension('2.5.29.60', time(times.shortNotAfter + 1), false)]}),
  'other-signer': crl(M.issuerName, key(), times.crl), 'bad-signature': by(M, {flip: true}),
  'issuing-distribution-point': by(M, {extensions: [extension('2.5.29.28', seq(uri(RESPONDER_URI)))]}),
  delta: by(M, {number: 2, extensions: [extension('2.5.29.27', integer(1))]}), 'critical-extension': by(M, {extensions: [CRITICAL]}),
  // ITU-T X.509 (10/2019) section 9.5.2: crlScope, and a toBeRevoked and a revokedGroups group that names certificates by a name subtree.
  'crl-scope': by(M, {extensions: [extension('2.5.29.44', seq(seq(tlv(0xa0, directory))), false)]}),
  'to-be-revoked-subtree': by(M, {extensions: [extension('2.5.29.58', seq(seq(time(times.crl + DAY), tlv(0xa2, seq(seq(directory))))), false)]}),
  'revoked-groups-subtree': by(M, {extensions: [extension('2.5.29.59', seq(seq(tlv(0xa3, tlv(0xa1, seq(seq(directory)))))), false)]}),
  'tsa-revoked-after': lists(M, listed(M.serial, times.after)), 'tsa-revoked-before': lists(M, listed(M.serial)),
  'tsa-and-responder-revoked-before': lists(M, listed(M.serial), listed(r.serial)), 'a-good': by(A),
  'signer-good': by(signers['m-signer']), 'signer-responder-revoked': lists(signers['m-signer'], listed(signerR.serial)),
  'signer-tsa-revoked-before': lists(signers['m-signer'], listed(M.serial)), 'signer-no-crl-sign-good': by(signers['m-signer-no-crl-sign']),
  // An authorityKeyIdentifier; the signer has no subjectKeyIdentifier.
  'signer-aki': by(signers['m-signer'], {extensions: [extension('2.5.29.35', seq(tlv(0x80, Buffer.alloc(20, 9))), false)]}),
  ...Object.fromEntries(Object.entries(laterReasons).map(([id, reason]) => [`later-${id}`, lists(M, listed(r.serial, LATER, reason))])),
  'later-invalidity': lists(M, listed(r.serial, S + 600, 1, LATER)), 'compromise-at-receipt': lists(M, listed(r.serial, times.receipt, 1)),
  'compromise-after-receipt': lists(M, listed(r.serial, times.receipt + 1, 1)), 'nocheck-later-key-compromise': lists(M, listed(nocheck.serial, LATER, 1)),
  'signer-later-key-compromise': lists(signers['m-signer'], listed(signerR.serial, LATER, 1)),
  // Entries after the receipt.
  ...Object.fromEntries([['key', 1], ['ca', 2], ['aa', 10]].flatMap(([id, reason]) => [[`undated-${id}-compromise`, lists(M, listed(r.serial, S + 600, reason))],
    [`dated-${id}-compromise`, lists(M, listed(r.serial, S + 600, reason, S + 300))]]).filter(([id]) => id !== 'dated-key-compromise')),
  'dated-no-reason': lists(M, listed(r.serial, S + 600, null, S + 300)), 'no-reason-invalidity-at-receipt': lists(M, listed(r.serial, S + 600, null, times.receipt)),
  'invalidity-at-receipt': lists(M, listed(r.serial, S + 600, 1, times.receipt)), 'invalidity-after-receipt': lists(M, listed(r.serial, S + 600, 1, times.receipt + 1)),
  'invalidity-after-revocation': lists(M, listed(r.serial, LATER, 1, S + 600)),
  ...Object.fromEntries(['no-reason', 'unspecified', 'hold', 'privilege-withdrawn'].map(id => [`after-receipt-${id}`, lists(M, listed(r.serial, S + 600, laterReasons[id]))])),
  's-good': by(E), 's-responder-revoked': lists(E, listed(sR.serial)),
  's-signer-good': by(signers['s-signer']), 's-signer-responder-revoked': lists(signers['s-signer'], listed(sSignerR.serial))
};

// OCSP responses about the TSA t, by its CA or by a responder (from). status: good, unknown, or {at, reason, invalidity}; a null reason is
// absent. The CertID names the CA key.
const ocsp = (t, status, {from, producedAt = S, serial = t.serial, thisUpdate = producedAt, extensions = [], flip = false} = {}) => {
  const k = from?.key ?? t.issuerKey;
  const certId = seq(hash.sha256[1], octets(sha256(t.issuerName)), octets(sha256(t.issuerKey.bits)), integer(serial));
  const certStatus = status === 'good' ? hex('8000') : status === 'unknown' ? hex('8200') :
    tlv(0xa1, time(status.at), ...(status.reason === null ? [] : [tlv(0xa0, enumerated(status.reason ?? SUPERSEDED))]));
  const single = seq(certId, certStatus, time(thisUpdate), tlv(0xa0, time(thisUpdate + WEEK)),
    ...(status.invalidity === undefined ? [] : [tlv(0xa1, seq(extension('2.5.29.24', time(status.invalidity), false)))]));
  const data = seq(tlv(0xa1, from?.name ?? t.issuerName), time(producedAt), seq(single), ...(extensions.length ? [tlv(0xa1, seq(...extensions))] : []));
  const value = sign(null, data, k.privateKey);
  if (flip) value[0] ^= 1;
  const basic = seq(data, k.algorithm, bits(value), ...(from ? [tlv(0xa0, seq(...from.certificates))] : []));
  return Object.assign(seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(basic)))), {basic});
};
const CESSATION = {at: times.after, reason: 5}, BEFORE = {at: times.before};
const pair = (id, t, from) => ({[`${id}-cessation`]: ocsp(t, CESSATION, {from}), [`${id}-revoked`]: ocsp(t, BEFORE, {from})});
const ofR = (status, options) => ocsp(M, status, {from: r, ...options});
const ocsps = {
  ...pair('r', M, r), 'r-good': ofR('good'), 'r-unknown': ofR('unknown'), 'r-hold-before': ofR({at: times.before, reason: 6}), 'r-hold': ofR({at: times.after, reason: 6}),
  'r-key-compromise': ofR({at: times.after, reason: 1}), 'r-no-reason': ofR({at: times.after, reason: null}), 'r-ca-compromise': ofR({at: times.after, reason: 2}),
  'r-token-after-revocation': ofR({at: T - DAY, reason: 5}), 'r-token-overlap': ofR({at: T + 1, reason: 5}),
  'r-invalidity-before-token': ofR({...CESSATION, invalidity: T - DAY}), 'r-critical-extension': ofR(CESSATION, {extensions: [CRITICAL]}),
  'r-other-certificate': ofR(CESSATION, {serial: ANOTHER}), 'r-this-update-after-produced': ofR(CESSATION, {thisUpdate: S + 30}), 'r-bad-signature': ofR(BEFORE, {flip: true}),
  ...Object.assign({}, ...Object.entries(others).map(([id, from]) => pair(id, M, from))),
  ...pair('nocheck', M, nocheck), ...pair('two', M, two), 'both-revoked': ocsp(M, BEFORE, {from: both}), 'own-cessation': ocsp(M, CESSATION),
  ...pair('signer', M, signerR), 'signer-good': ocsp(M, 'good', {from: signerR}), ...pair('signer-no-crl-sign', M, signerNoCrlSignR),
  'a-r-revoked': ocsp(A, {at: T - DAY}, {from: aR}), ...pair('s', E, sR), ...pair('s-slh-dsa', E, sSlhR), ...pair('s-signer', E, sSignerR)
};

// RFC 4998: one SHA-256 chain; each renewal timestamp covers the previous token.
const covered = Buffer.from('CertConcord synthetic object with delegated responders of TSA CAs\n', 'utf8');
const evidenceRecord = ids => {
  const chain = [];
  let subject = covered;
  ids.forEach((id, k) => { subject = token(id, subject, times.chain[k], 'sha256'); chain.push(seq(subject)); });
  return seq(integer(1), seq(hash.sha256[1]), seq(seq(...chain)));
};
const records = Object.fromEntries(['a,m', 'a,s'].map(id => [id, evidenceRecord(id.split(','))]));

// RFC 3161 section 2.4.2: a granted TimeStampResp over the covered object from each TSA of the retirement cases.
const responses = Object.fromEntries(['m', 's'].map(id => [id, seq(seq(integer(0)), token(id, covered, T, 'sha256'))]));

// The records added to the documents, about the archive TSA unless the name says otherwise.
const statusCrl = (issuerName, k, issued) => signed(seq(integer(1), k.algorithm, issuerName, time(issued), time(issued + WEEK)), k);
const statusOcsp = issued => {
  const certId = seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(SERIAL));
  const data = seq(tlv(0xa1, caName), time(issued), seq(seq(certId, hex('8000'), time(issued), tlv(0xa0, time(issued + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(signed(data, caKey)))));
};
const base = {crl: statusCrl(caName, caKey, times.good), ocsp: statusOcsp(times.good)};
const aboutArchive = (status, {from = archiveR, producedAt = times.record, extensions} = {}) => ({ocsp: ocsp(R1, status, {from, producedAt, extensions})});
const archiveCrl = (options, issued = times.responderCrl) => ({crl: by(R1, options, issued)});
const REVOKED = {at: times.revokedEarly}, archiveSigner = signers['archive-signer'];
const archiveSignerCrl = options => ({crl: by(archiveSigner, options, times.responderCrl)});
const common = {revoked: aboutArchive(REVOKED), 'revoked-crl-good': {...aboutArchive(REVOKED), ...archiveCrl()},
  'revoked-crl-responder-revoked': {...aboutArchive(REVOKED), ...archiveCrl({entries: [listed(archiveR.serial, times.revokedEarly)]})},
  'good-crl-good': {...aboutArchive('good'), ...archiveCrl()}};
const kinds = {...common, good: aboutArchive('good'),
  'good-crl-tsa-revoked-after': {...aboutArchive('good'), ...archiveCrl({entries: [listed(R1.serial, times.record + 50)]})},
  'critical-crl-good': {...aboutArchive('good', {extensions: [CRITICAL]}), ...archiveCrl()},
  'revoked-crl-critical': {...aboutArchive(REVOKED), ...archiveCrl({extensions: [CRITICAL]})},
  'revoked-crl-scope-and-good': [{...aboutArchive(REVOKED), ...archiveCrl({extensions: [extension('2.5.29.44', seq(seq(tlv(0xa0, tlv(0xa4, R1.issuerName)))), false)]})}, archiveCrl()],
  'signer-good-crl-good': {...aboutArchive('good', {from: archiveSignerR}), ...archiveSignerCrl()},
  'signer-good-crl-responder-revoked': {...aboutArchive('good', {from: archiveSignerR}), ...archiveSignerCrl({entries: [listed(archiveSignerR.serial, times.revokedEarly)]})},
  'signer-revoked-crl-good': {...aboutArchive(REVOKED, {from: archiveSignerR}), ...archiveSignerCrl()}
};
const certificates = [target, ca, tsas.signature.tsa, tsas.signature.issuer];

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const cms = (content, {certs, records = [], extra = []}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey);
    const value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const sorted = [...records].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(sorted.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certs].sort(Buffer.compare)), ...(sorted.length ? [tlv(0xa1, ...sorted)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};
const members = r => [...(r.crl ? [r.crl] : []), ...(r.ocsp ? [tlv(0xa1, OID.riOcsp, r.ocsp)] : [])];

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document with delegated responders of TSA CAs\n', 'utf8');
const cades = (later, {archived = true} = {}) => {
  const records = members(base), lt = cms(cadesDocument, {certs: certificates, records});
  if (!archived) return {lt, records, extra: []};
  const over = value => octets(sha512(value)), values = [over(cat(OID.signatureTimeStamp, lt.value))], extra = [];
  for (const [id, at] of [['archive', times.archiveTimestamp]]) {
    const index = seq(hash.sha512[1], seq(...[...certificates].sort(Buffer.compare).map(over)), seq(...[...records].sort(Buffer.compare).map(over)), seq(...values));
    const value = token(id, cat(OID.data, sha512(cadesDocument), ...lt.fields, index), at, 'sha512', [seq(OID.hashIndexV3, set(index))]);
    extra.push(seq(OID.archiveTimeStampV3, set(value)));
    values.push(over(cat(OID.archiveTimeStampV3, value)));
  }
  return {lt, records: [...records, ...[later ?? []].flat().flatMap(members)], extra};
};
const cadesBytes = ({lt, records, extra}, more = []) => cms(cadesDocument, {certs: certificates, records, extra: [...extra, ...more]}, lt).bytes;
// CAdES-E-ERS: one external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998). The ocspVals of
// RevocationValues are BasicOCSPResponse values.
const recordOver = (parts, {crl: list, ocsp: response}) => {
  const leaves = [sha256(cadesBytes(parts)), sha256(cadesDocument)].sort(Buffer.compare);
  const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), times.evidenceRecord, 'sha256'));
  const values = seq(...(list ? [tlv(0xa0, seq(list))] : []), tlv(0xa1, seq(response.basic)));
  return cadesBytes(parts, [seq(OID.externalEvidence, set(seq(integer(1), seq(hash.sha256[1]), tlv(0xa0, seq(OID.revocationValues, set(values))), seq(seq(stamp)))))]);
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964; a later record follows the arcTst in anyValData.
const jades = later => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const revocation = r => ({...(r.crl ? {crlVals: [b64(r.crl)]} : {}), ...(r.ocsp ? {ocspVals: [b64(r.ocsp)]} : {})});
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document with delegated responders of TSA CAs\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  const etsiU = [encode({sigTst: stamp('signature', signature, T, 'sha256')}), encode({tstVD: {xVals: values([tsas.signature.tsa, tsas.signature.issuer])}}),
    encode({xVals: values([ca])}), encode({rVals: revocation(base)})];
  etsiU.push(encode({arcTst: stamp('archive', `${payload}.${protectedHeader}.${signature}.${etsiU.join('')}`, times.archiveTimestamp, 'sha512')}));
  if (later) etsiU.push(encode({anyValData: {rVals: revocation(later)}}));
  return Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
};

// PAdES: a signed PDF 1.7 file, then incremental updates with the DSS, the document timestamp and the DSS with the later record.
const append = (bytes, objects, size) => {
  const prefix = bytes.toString('latin1'), previous = /startxref\n(\d+)\n%%EOF\n$/.exec(prefix)?.[1];
  let body = '';
  const offsets = [];
  for (const [number, object] of objects) {
    offsets.push([number, prefix.length + body.length]);
    body += `${number} 0 obj\n${object}\nendobj\n`;
  }
  const at = prefix.length + body.length;
  body += `xref\n${previous === undefined ? '0 1\n0000000000 65535 f \n' : ''}` +
    offsets.sort((a, b) => a[0] - b[0]).map(([n, o]) => `${n} 1\n${String(o).padStart(10, '0')} 00000 n \n`).join('') +
    `trailer\n<</Size ${size}/Root 1 0 R${previous === undefined ? '' : `/Prev ${previous}`}>>\nstartxref\n${at}\n%%EOF\n`;
  return Buffer.from(prefix + body, 'latin1');
};
const RANGE = '/ByteRange [0 0000000000 0000000000 0000000000]';
const reserved = size => Math.ceil((size + 64) / 1024) * 1024;
// Fills the last /ByteRange and /Contents of out with what make returns for the bytes outside /Contents.
const fill = (out, reserve, make) => {
  const text = out.toString('latin1'), empty = `/Contents<${'0'.repeat(2 * reserve)}>`;
  const a = text.lastIndexOf(empty) + 9, b = a + 2 * reserve + 2, digits = v => String(v).padStart(10, '0');
  out.write(`/ByteRange [0 ${digits(a)} ${digits(b)} ${digits(out.length - b)}]`, text.lastIndexOf(RANGE), 'latin1');
  const value = make(cat(out.subarray(0, a), out.subarray(b)));
  if (value.length > reserve) throw new Error('value exceeds /Contents');
  out.write(value.toString('hex'), a + 1, 'latin1');
  return out;
};
const stream = bytes => `<</Length ${bytes.length}>>\nstream\n${bytes.toString('latin1')}\nendstream`;
const catalog = (fields, dss) => `<</Type/Catalog/Pages 2 0 R/AcroForm<</Fields[${fields}]/SigFlags 3>>${dss ? `/DSS ${dss} 0 R` : ''}>>`;
const page = annotations => `<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Annots[${annotations}]>>`;
const widget = (label, value) => `<</Type/Annot/Subtype/Widget/FT/Sig/Rect[0 0 0 0]/F 132/P 3 0 R/T(${label})/V ${value} 0 R>>`;
const pades = later => {
  const signature = content => cms(content, {certs: [target]}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  out = fill(out, room, signature);
  out = append(out, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R]/OCSPs[15 0 R]>>'],
    ...[...certificates, base.crl, base.ocsp].map((bytes, i) => [10 + i, stream(bytes)])], 16);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), times.archiveTimestamp, 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18);
  out = fill(out, stampRoom, covered => token('archive', covered, times.archiveTimestamp, 'sha512'));
  if (!later) return out;
  return append(out, [[1, catalog('4 0 R 16 0 R', 18)], [18, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R]/CRLs[14 0 R' +
    `${later.crl ? ' 20 0 R' : ''}]/OCSPs[15 0 R 19 0 R]>>`], [19, stream(later.ocsp)], ...(later.crl ? [[20, stream(later.crl)]] : [])], later.crl ? 21 : 20);
};

const lt = cades(null, {archived: false});
const items = object => Object.fromEntries(Object.entries(object).map(([id, bytes]) => [id, item(bytes)]));
const each = (object, make) => items(Object.fromEntries(Object.entries(object).map(([id, more]) => [id, make(more)])));
const inRecord = status => aboutArchive(status, {producedAt: times.cryptoInfosRecord}), recordCrl = options => archiveCrl(options, times.cryptoInfosResponderCrl);
const LATE = {at: times.recordRevoked};
const documents = {cades: each(kinds, more => cadesBytes(cades(more))), pades: each(common, pades), jades: each(common, jades),
  'cades-e-ers': each({revoked: inRecord(LATE), 'revoked-crl-good': {...inRecord(LATE), ...recordCrl()},
    'revoked-crl-responder-revoked': {...inRecord(LATE), ...recordCrl({entries: [listed(archiveR.serial, times.recordRevoked)]})},
    'good-crl-good': {...inRecord('good'), ...recordCrl()}}, more => recordOver(lt, more))};
const corpus = {
  format: 'original-tsa-responder-crl-corpus-v1',
  description: 'OCSP responses about TSAs, most from delegated responders without id-pkix-ocsp-nocheck, and CRLs that show the status of the responder, signed by the CA of ' +
    'the TSA or its key-rollover signer. issuers holds the signers. A response is named by its responder and its status; two and both carry two certificates for one ' +
    'key, two with id-pkix-ocsp-nocheck in the second. Names that begin with a-, s- or signer- are about a, about s, or of the signer of m; the others are about m. ' +
    'responses are TimeStampResp messages at times.signatureTimestamp over the covered object. The evidence records chain RFC 3161 tokens of the TSAs their name lists, ' +
    'at times.chain, over that object. The OCSP responses are produced at times.status and most CRLs are issued at times.crl. The documents have one MTC issuance with a ' +
    'witness beside the CA, a signature timestamp and an archive timestamp, with the named response about the archive TSA (times.record) and CRL (times.responderCrl) added ' +
    'after it; in cades-e-ers they are in the cryptoInfos of an evidence record over a B-LT signature. Every signature is ML-DSA-87, except those of the ' +
    'SLH-DSA-SHA2-192s CA of s, its signer and one responder (RFC 9909, pure mode, empty context). Times are in seconds and every timestamp has one-second accuracy. ' +
    'Every key was generated in memory and discarded.',
  policyOid: POLICY, crlDistributionPoint: CRL_URI, responderCrlDistributionPoint: RESPONDER_URI, times, mtcPolicy, document: item(cadesDocument), covered: item(covered),
  certificates: {superior: item(superior), ca: item(ca), target: item(target)},
  tsas: Object.fromEntries(Object.entries(tsas).map(([id, t]) => [id, {tsa: item(t.tsa), issuer: item(t.issuer)}])),
  issuers: items(issuers), responses: items(responses), records: items(records), crls: items(crls), ocsps: items(ocsps), documents
};
writeFileSync(new URL('vectors/raw-tsa-responder-crl.json', root), `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.keys(records).length, 'records;', Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP;',
  Object.entries(documents).map(([f, d]) => `${f} ${Object.keys(d).length}`).join(', '));
