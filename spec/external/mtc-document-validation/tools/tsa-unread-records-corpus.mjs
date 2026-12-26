// Writes vectors/raw-tsa-unread-records.json: status records about TSAs that a key of the TSA's CA verifies and that cannot be
// assessed, or that say nothing about the TSA (profile section P6.3), with evidence records and with CAdES, PAdES and JAdES B-LTA
// and CAdES-E-ERS documents. Every signature is ML-DSA-87, except those of one SLH-DSA-SHA2-192s TSA CA. Every key is generated in
// memory and discarded; only public certificates, records and documents are written. The corpus is generated once and frozen.
// Usage: node tools/tsa-unread-records-corpus.mjs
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
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), issuerKey.algorithm, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The MTC issuance: a superior, the CA representation with the MTC CA extension, and one standalone target.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const CRL_URI = 'https://status.example.test/tsa-unread-records.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key();
const superiorName = name('Synthetic unread record superior'), signerName = name('Unread record document signer');
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const ca = certify(2, superiorName, superiorKey, caName, caKey,
  [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(SERIAL)))]);
const targetExtensions = tlv(0xa3, seq(keyUsage(0x80, 7),
  extension('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii')))))), false)));
const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), targetExtensions);
const origin = Buffer.from(`${ARC}.0.1`), cosigner = Buffer.from(ARC);
const subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, Buffer.alloc(8),
  Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), leaf);
const cosignature = sign(null, subtree, caKey.privateKey);
const row = cat(Buffer.from([CA_ID.length]), CA_ID, uint(cosignature.length, 2), cosignature);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const target = seq(seq(VERSION, integer(SERIAL), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, targetExtensions), MTC_PROOF,
  bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(row.length, 3), row)));
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};

// The TSAs, each under its own CA. signature, archive and second are those of the documents, a to d those of the evidence records;
// d is under the SLH-DSA CA.
const POLICY = '1.3.6.1.4.1.55555.3161.32';
const NO_CRL_SIGN = [CA[0], keyUsage(0x84, 2)];
const authority = (label, serial, kind) => {
  const issuerKey = key(kind), own = key(), issuerName = name(`Synthetic unread record ${label} TSA CA`);
  return {serial, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic unread record ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3201), archive: authority('archive', 3202), second: authority('second', 3203),
  a: authority('a', 3211), b: authority('b', 3212), c: authority('c', 3213), d: authority('d', 3214, SLH)};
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

// Times in seconds. Every accuracy is one second.
const T = 1796000000, DAY = 86400, WEEK = 7 * DAY;
const times = {signatureTimestamp: T, good: T + 61, archiveTimestamp: T + 200, secondArchiveTimestamp: T + 300, revoked: T + 400, record: T + 500,
  lateThisUpdate: T + 700, evidenceRecord: T + 800, cryptoInfosRevoked: T + 850, cryptoInfosRecord: T + 900,
  chain: [T, T + 10 * DAY, T + 20 * DAY], before: T + 5 * DAY, compromiseEarly: T + 7 * DAY, compromiseLate: T + 22 * DAY, after: T + 24 * DAY,
  status: T + 25 * DAY, afterCa: Date.UTC(2036, 0, 2) / 1000};

// Other certificates of the CAs of b and d, and the key-rollover signer of b.
const {a: A, b: B, d: E} = tsas;
const reissue = (t, serial, extensions) => certify(serial, t.issuerName, t.issuerKey, t.issuerName, t.issuerKey, extensions);
const signerOfB = key();
const issuers = {'b-no-crl-sign': reissue(B, 2, NO_CRL_SIGN),
  'b-private-key-usage-ended': reissue(B, 3, [...CA, extension('2.5.29.16', seq(tlv(0x81, Buffer.from(stampText(T + 23 * DAY)))), false)]),
  'd-no-crl-sign': reissue(E, 2, NO_CRL_SIGN),
  'd-no-digital-signature': reissue(E, 5, [CA[0], keyUsage(0x06, 1)]),
  'b-rollover-signer': certify(4, B.issuerName, signerOfB, B.issuerName, signerOfB, CA)};

// CRLs. An entry: {serial, at, reason, issuer: the certificateIssuer}. ANOTHER is no serial number of the corpus.
const ANOTHER = 9999, SUPERSEDED = 4;
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const entryOf = ({serial, at, reason, issuer}) => seq(integer(serial), time(at), seq(...(reason === undefined ? [] :
  [extension('2.5.29.21', enumerated(reason), false)]), ...(issuer ? [extension('2.5.29.29', seq(tlv(0xa4, issuer)))] : [])));
const crl = (issuerName, k, issued, {entries = [], extensions = [], next = issued + WEEK, parameters = false, flip = false} = {}) => {
  const inner = parameters ? seq(k.algorithm.subarray(2), hex('0500')) : k.algorithm;
  const tbs = seq(integer(1), inner, issuerName, time(issued), time(next), ...(entries.length ? [seq(...entries.map(entryOf))] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...extensions)));
  const value = sign(null, tbs, k.privateKey);
  if (flip) value[0] ^= 1;
  return seq(tbs, k.algorithm, bits(value));
};
const critical = extension('1.3.6.1.4.1.55555.3161.99', seq());
const partition = tag => extension('2.5.29.28', seq(tlv(tag, hex('ff'))));
const CA_ONLY = partition(0x82), INDIRECT = partition(0x84), ATTRIBUTES = partition(0x85), DELTA = extension('2.5.29.27', integer(1));
const scope = seq(seq(tlv(0xa0, tlv(0xa4, B.issuerName))));
const SCOPE = extension('2.5.29.44', scope, false), REFERRALS = extension('2.5.29.45', seq(tlv(0xa0, scope)));
const listed = (serial, at = times.after, reason = SUPERSEDED, issuer) => ({serial, at, reason, issuer});
const ofB = options => crl(B.issuerName, B.issuerKey, times.status, options);
const b = listed(B.serial), another = listed(ANOTHER);
const crls = {
  'critical-extension': ofB({entries: [b], extensions: [critical]}),
  'critical-extension-bad-signature': ofB({entries: [b], extensions: [critical], flip: true}),
  'critical-extension-another': ofB({entries: [another], extensions: [critical]}),
  'ca-certificates-only-tsa': ofB({entries: [b], extensions: [CA_ONLY]}), 'ca-certificates-only-another': ofB({entries: [another], extensions: [CA_ONLY]}),
  'indirect-tsa': ofB({entries: [b], extensions: [INDIRECT]}), 'indirect-another': ofB({entries: [another], extensions: [INDIRECT]}),
  'indirect-same-serial-other-issuer': ofB({entries: [listed(B.serial, times.after, SUPERSEDED, A.issuerName)], extensions: [INDIRECT]}),
  'indirect-tsa-named-issuer': ofB({entries: [listed(B.serial, times.after, SUPERSEDED, B.issuerName)], extensions: [INDIRECT]}),
  'next-update-before-tsa': ofB({entries: [b], next: times.status - 1}), 'next-update-before-another': ofB({entries: [another], next: times.status - 1}),
  'inner-parameters-tsa': ofB({entries: [b], parameters: true}), 'inner-parameters-another': ofB({entries: [another], parameters: true}),
  'plain-tsa': ofB({entries: [b]}), 'plain-another': ofB({entries: [another]}),
  'remove-from-crl-tsa': ofB({entries: [listed(B.serial, times.after, 8)], extensions: [DELTA]}),
  'remove-from-crl-another': ofB({entries: [listed(ANOTHER, times.after, 8)], extensions: [DELTA]}),
  'remove-from-crl-another-tsa-revoked': ofB({entries: [listed(ANOTHER, times.after, 8), b], extensions: [DELTA]}),
  'revocation-after-issue-tsa': ofB({entries: [listed(B.serial, times.status + DAY)]}),
  'revocation-after-issue-another': ofB({entries: [listed(ANOTHER, times.status + DAY)]}),
  'attribute-certificates-only': ofB({entries: [b], extensions: [ATTRIBUTES]}), 'status-referrals': ofB({entries: [b], extensions: [REFERRALS]}),
  'issuer-name-tsa': crl(A.issuerName, B.issuerKey, times.status, {entries: [b]}),
  'issuer-name-another': crl(A.issuerName, B.issuerKey, times.status, {entries: [another]}),
  'after-ca-end-tsa': crl(B.issuerName, B.issuerKey, times.afterCa, {entries: [b]}),
  'after-ca-end-another': crl(B.issuerName, B.issuerKey, times.afterCa, {entries: [another]}),
  'revoked-before': ofB({entries: [listed(B.serial, times.before)]}), 'crl-scope': ofB({entries: [b], extensions: [SCOPE]}),
  'reason-ca-compromise': ofB({entries: [listed(B.serial, times.before, 2)]}), 'hold-before': ofB({entries: [listed(B.serial, times.before, 6)]}),
  'rollover-signer-critical-extension': crl(B.issuerName, signerOfB, times.status, {entries: [b], extensions: [critical]}),
  'a-critical-extension': crl(A.issuerName, A.issuerKey, times.status, {entries: [listed(A.serial)], extensions: [critical]}),
  'a-compromise-late': crl(A.issuerName, A.issuerKey, times.status, {entries: [listed(A.serial, times.compromiseLate, 1)]}),
  'a-compromise-early': crl(A.issuerName, A.issuerKey, times.status, {entries: [listed(A.serial, times.compromiseEarly, 1)]}),
  'd-critical-extension': crl(E.issuerName, E.issuerKey, times.status, {entries: [listed(E.serial)], extensions: [critical]}),
  'd-plain-another': crl(E.issuerName, E.issuerKey, times.status, {entries: [another]}),
  'd-next-update-before-tsa': crl(E.issuerName, E.issuerKey, times.status, {entries: [listed(E.serial)], next: times.status - 1})
};

// Delegated responders of a CA (RFC 6960 section 4.2.2.2): two certificates of one key, one without id-kp-OCSPSigning, and one
// without digitalSignature.
const delegatesOf = t => {
  const own = key(), other = key(), third = key(), ocspSigning = extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false);
  const make = (serial, label, k, usage, bit = keyUsage(0x80, 7)) => certify(serial, t.issuerName, t.issuerKey, name(label), k, [extension('2.5.29.19', seq()), bit,
    ...usage, extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)]);
  const accepted = 'Synthetic unread record responder', refused = 'Synthetic unread record holder without OCSP signing',
    unsigning = 'Synthetic unread record responder without digital signature';
  return {accepted: {key: own, name: name(accepted), certificates: [make(21, accepted, own, [ocspSigning]), make(22, accepted, own, [ocspSigning])]},
    refused: {key: other, name: name(refused), certificates: [make(23, refused, other, [])]},
    unsigning: {key: third, name: name(unsigning), certificates: [make(24, unsigning, third, [ocspSigning], keyUsage(0x40, 6))]}};
};
// OCSP responses about a TSA. status: good, unknown, unreadable (a CertStatus tag that RFC 6960 does not define), or {at, reason}.
// before and after are further SingleResponses, {serial, status}; without a member it is that of the response. by: a delegate, else the CA; certs: how many of its certificates.
const ocsp = (t, producedAt, status, {serial = t.serial, thisUpdate = producedAt, critical: unknown = false, by, certs = 1, version, before = [],
  after = []} = {}) => {
  const k = by?.key ?? t.issuerKey, certId = n => seq(hash.sha256[1], octets(sha256(t.issuerName)), octets(sha256(t.issuerKey.bits)), integer(n));
  const certStatus = status => (status === 'good' ? hex('8000') : status === 'unknown' ? hex('8200') : status === 'unreadable' ? hex('8300') :
    tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason ?? SUPERSEDED))));
  const data = seq(...(version === undefined ? [] : [tlv(0xa0, integer(version))]), tlv(0xa1, by?.name ?? t.issuerName), time(producedAt),
    seq(...[...before, {}, ...after].map(s => seq(certId(s.serial ?? serial), certStatus(s.status ?? status), time(thisUpdate), tlv(0xa0, time(thisUpdate + WEEK))))), ...(unknown ? [tlv(0xa1, seq(critical))] : []));
  const basic = seq(data, k.algorithm, bits(sign(null, data, k.privateKey)), ...(by ? [tlv(0xa0, seq(...by.certificates.slice(0, certs)))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(basic))));
};
const {accepted, refused, unsigning} = delegatesOf(B), S = times.status, revoked = {at: times.after};
const ocsps = {
  good: ocsp(B, S, 'good'), 'revocation-after-this-update': ocsp(B, S, revoked, {thisUpdate: times.after - 60}),
  'this-update-after-produced': ocsp(B, S, revoked, {thisUpdate: S + 60}), 'good-this-update-after-produced': ocsp(B, S, 'good', {thisUpdate: S + 60}),
  'unknown-this-update-after-produced': ocsp(B, S, 'unknown', {thisUpdate: S + 60}),
  'critical-extension': ocsp(B, S, 'good', {critical: true}), 'critical-extension-another': ocsp(B, S, 'good', {critical: true, serial: ANOTHER}),
  'critical-extension-first-of-two': ocsp(B, S, 'good', {critical: true, after: [{serial: ANOTHER}]}),
  'critical-extension-last-of-two': ocsp(B, S, 'good', {critical: true, before: [{serial: ANOTHER}]}),
  'two-for-tsa-first-unread': ocsp(B, S, {at: S + DAY}, {after: [{status: 'good'}]}),
  'two-for-tsa-last-unread': ocsp(B, S, {at: S + DAY}, {before: [{status: 'good'}]}),
  'status-unreadable': ocsp(B, S, 'unreadable'), 'd-good': ocsp(E, S, 'good'),
  'delegated-critical-extension': ocsp(B, S, revoked, {by: accepted, critical: true}),
  'delegated-critical-extension-another': ocsp(B, S, revoked, {by: accepted, critical: true, serial: ANOTHER}),
  'delegated-good-this-update-after-produced': ocsp(B, S, 'good', {by: accepted, thisUpdate: S + 60}),
  'delegated-two-certificates': ocsp(B, S, revoked, {by: accepted, certs: 2}),
  'delegated-two-certificates-another': ocsp(B, S, revoked, {by: accepted, certs: 2, serial: ANOTHER}),
  'delegated-no-digital-signature': ocsp(B, S, revoked, {by: unsigning}),
  'delegated-not-authorized-critical-extension': ocsp(B, S, revoked, {by: refused, critical: true}),
  'delegated-not-authorized-malformed': ocsp(B, S, revoked, {by: refused, version: 5})
};

// RFC 4998: one SHA-256 chain; each renewal timestamp covers the previous token.
const covered = Buffer.from('CertConcord synthetic object under TSAs with unread status records\n', 'utf8');
const evidenceRecord = ids => {
  const chain = [];
  let subject = covered;
  ids.forEach((id, k) => { subject = token(id, subject, times.chain[k], 'sha256'); chain.push(seq(subject)); });
  return seq(integer(1), seq(hash.sha256[1]), seq(seq(...chain)));
};
const records = Object.fromEntries(['a,b', 'a,b,c', 'a,d', 'a,d,d'].map(id => [id, evidenceRecord(id.split(','))]));

// The records added to the documents, about the archive TSA unless the name says second.
const {archive: R1, second: R2} = tsas, own = delegatesOf(R1).accepted;
const lists = (t, entry = {}, options = {}) => crl(t.issuerName, t.issuerKey, times.record,
  {entries: [{...listed(t.serial, times.revoked), ...entry}], extensions: [critical], ...options});
const statusCrl = (issuerName, k, issued) => signed(seq(integer(1), k.algorithm, issuerName, time(issued), time(issued + WEEK)), k);
const statusOcsp = issued => {
  const certId = seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(SERIAL));
  const data = seq(tlv(0xa1, caName), time(issued), seq(seq(certId, hex('8000'), time(issued), tlv(0xa0, time(issued + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(signed(data, caKey)))));
};
const base = {crl: statusCrl(caName, caKey, times.good), ocsp: statusOcsp(times.good)};
const both = {'critical-extension': {crl: lists(R1)}, 'critical-extension-bad-signature': {crl: lists(R1, {}, {flip: true})}};
const kinds = {...both,
  'this-update-after-produced': {ocsp: ocsp(R1, times.record, {at: times.revoked}, {thisUpdate: times.lateThisUpdate})},
  'unknown-this-update-after-produced': {ocsp: ocsp(R1, times.record, 'unknown', {thisUpdate: times.lateThisUpdate})},
  'revocation-after-issue-another': {crl: lists(R1, {serial: ANOTHER, at: times.record + 1}, {extensions: []})},
  'ca-certificates-only-another': {crl: lists(R1, {serial: ANOTHER}, {extensions: [CA_ONLY]})},
  'ca-certificates-only-tsa': {crl: lists(R1, {}, {extensions: [CA_ONLY]})},
  'status-referrals': {crl: lists(R1, {}, {extensions: [REFERRALS]})}, 'attribute-certificates-only': {crl: lists(R1, {}, {extensions: [ATTRIBUTES]})},
  'indirect-same-serial-other-issuer': {crl: lists(R1, {issuer: R2.issuerName}, {extensions: [INDIRECT]})},
  'plain-another': {crl: lists(R1, {serial: ANOTHER}, {extensions: []})},
  'response-critical-extension': {ocsp: ocsp(R1, times.record, 'good', {critical: true, thisUpdate: times.lateThisUpdate})},
  'delegated-two-certificates': {ocsp: ocsp(R1, times.record, {at: times.revoked}, {by: own, certs: 2})},
  'second-critical-extension': {crl: lists(R2)}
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
  const members = [...records].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certs].sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};
const member = r => (r.crl ? r.crl : tlv(0xa1, OID.riOcsp, r.ocsp));

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3; two makes a second archive timestamp of another TSA.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document with unread TSA status records\n', 'utf8');
const cades = (later, {two = false, archived = true} = {}) => {
  const records = [base.crl, member({ocsp: base.ocsp})], lt = cms(cadesDocument, {certs: certificates, records});
  if (!archived) return {lt, records, extra: []};
  const over = value => octets(sha512(value)), values = [over(cat(OID.signatureTimeStamp, lt.value))], extra = [];
  for (const [id, at] of [['archive', times.archiveTimestamp], ...(two ? [['second', times.secondArchiveTimestamp]] : [])]) {
    const index = seq(hash.sha512[1], seq(...[...certificates].sort(Buffer.compare).map(over)), seq(...[...records].sort(Buffer.compare).map(over)), seq(...values));
    const value = token(id, cat(OID.data, sha512(cadesDocument), ...lt.fields, index), at, 'sha512', [seq(OID.hashIndexV3, set(index))]);
    extra.push(seq(OID.archiveTimeStampV3, set(value)));
    values.push(over(cat(OID.archiveTimeStampV3, value)));
  }
  return {lt, records: [...records, ...(later ? [member(later)] : [])], extra};
};
const cadesBytes = ({lt, records, extra}, more = []) => cms(cadesDocument, {certs: certificates, records, extra: [...extra, ...more]}, lt).bytes;
// CAdES-E-ERS: one external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998), with one or
// two parallel records; an unprotected one covers another ContentInfo.
const recordOver = (parts, cryptoInfos, {unprotected = false, attributes = [], at = times.evidenceRecord} = {}) => {
  const leaves = [sha256(cadesBytes(parts, attributes), Buffer.from(unprotected ? 'x' : '')), sha256(cadesDocument)].sort(Buffer.compare);
  const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), at, 'sha256'));
  const infos = cryptoInfos.length ? [tlv(0xa0, seq(OID.revocationValues, set(seq(tlv(0xa0, seq(...cryptoInfos))))))] : [];
  return seq(integer(1), seq(hash.sha256[1]), ...infos, seq(seq(stamp)));
};
const withRecords = (parts, make) => {
  const values = make(parts), sorted = [...values].sort(Buffer.compare);
  // The verifier reads the values in this order.
  if (values.some((v, i) => v !== sorted[i])) throw new Error('order of the parallel records');
  return cadesBytes(parts, [seq(OID.externalEvidence, set(...values))]);
};
// Two attributes; the second record covers the ContentInfo with the first.
const twoAttributes = (parts, first, second) => {
  const inner = seq(OID.externalEvidence, set(recordOver(parts, first)));
  return cadesBytes(parts, [inner, seq(OID.externalEvidence, set(recordOver(parts, second, {attributes: [inner], at: times.evidenceRecord + 30})))]);
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964; a later record follows the arcTst in anyValData.
const jades = later => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const revocation = r => ({...(r.crl ? {crlVals: [b64(r.crl)]} : {}), ...(r.ocsp ? {ocspVals: [b64(r.ocsp)]} : {})});
  const protectedHeader = encode({alg: 'ML-DSA-87', 'x5t#S256': sha256(target).toString('base64url'), x5c: [b64(target)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document with unread TSA status records\n', 'utf8').toString('base64url');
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
    `${later.crl ? ' 19 0 R' : ''}]/OCSPs[15 0 R${later.ocsp ? ' 19 0 R' : ''}]>>`], [19, stream(later.crl ?? later.ocsp)]], 20);
};

const lt = cades(null, {archived: false}), revokedInRecord = {at: times.cryptoInfosRevoked};
const inRecord = (options = {}) => crl(R1.issuerName, R1.issuerKey, times.cryptoInfosRecord, {entries: [{...listed(R1.serial), ...revokedInRecord}], extensions: [critical], ...options});
const plain = statusCrl(R1.issuerName, R1.issuerKey, times.cryptoInfosRecord),
  plainLater = statusCrl(R1.issuerName, R1.issuerKey, times.cryptoInfosRecord + 10), items = object => Object.fromEntries(Object.entries(object).map(([id, bytes]) => [id, item(bytes)]));
const documents = {
  cades: items(Object.fromEntries(Object.entries(kinds).map(([id, later]) => [id, cadesBytes(cades(later, {two: id.startsWith('second-')}))]))),
  pades: items(Object.fromEntries(Object.entries(both).map(([id, later]) => [id, pades(later)]))),
  jades: items(Object.fromEntries(Object.entries(both).map(([id, later]) => [id, jades(later)]))),
  'cades-e-ers': items({
    'critical-extension': withRecords(lt, parts => [recordOver(parts, [inRecord()])]),
    'critical-extension-bad-signature': withRecords(lt, parts => [recordOver(parts, [inRecord({flip: true})])]),
    'second-value-unprotected': withRecords(lt, parts => [recordOver(parts, [inRecord()]), recordOver(parts, [plain, inRecord()], {unprotected: true})]),
    'first-value-unread': withRecords(lt, parts => [recordOver(parts, [inRecord()]), recordOver(parts, [plain, plainLater])]),
    'first-attribute-unread': twoAttributes(lt, [inRecord()], [plain]), 'second-attribute-unread': twoAttributes(lt, [plain], [inRecord()]),
    'second-value-unread': withRecords(lt, parts => [recordOver(parts, []), recordOver(parts, [inRecord()])])})
};
// The one CRL whose reading depends on an unused archive TSA: a document with one archive timestamp and a CRL about the second TSA.
documents.cades['unused-archive-tsa'] = item(cadesBytes(cades(kinds['second-critical-extension'])));
const corpus = {
  format: 'original-tsa-unread-records-corpus-v1',
  description: 'Status records about TSAs that a key of the CA of the TSA, its key-rollover signer or a delegated responder signs. The evidence ' +
    'records chain RFC 3161 tokens of the TSAs their name lists, at times.chain, over the covered object; the CRLs and OCSP responses are issued at ' +
    'times.status by the CA of b, or of a or d when the name starts with it, and are given beside the evidence record. Unless the name says ' +
    'otherwise an entry revokes the TSA at times.after with reason superseded; another is a certificate outside the corpus. issuers holds other ' +
    'certificates of the CAs of b and d for the same key and name, and the key-rollover signer of b. The documents have one MTC issuance, a signature ' +
    'timestamp and an archive timestamp, with the named record added after it at times.record; in cades-e-ers the record is in the cryptoInfos ' +
    'of an evidence record over a B-LT signature, issued at times.cryptoInfosRecord. Every signature is ML-DSA-87, except those of the ' +
    'SLH-DSA-SHA2-192s CA of d (RFC 9909, pure mode, empty context). Times are in seconds and every timestamp has one-second accuracy. Every ' +
    'key was generated in memory and discarded.',
  policyOid: POLICY, crlDistributionPoint: CRL_URI, times, mtcPolicy, document: item(cadesDocument), covered: item(covered),
  certificates: {superior: item(superior), ca: item(ca), target: item(target)},
  tsas: Object.fromEntries(Object.entries(tsas).map(([id, t]) => [id, {tsa: item(t.tsa), issuer: item(t.issuer)}])),
  issuers: items(issuers), records: items(records), crls: items(crls), ocsps: items(ocsps), documents
};
writeFileSync(new URL('vectors/raw-tsa-unread-records.json', root), `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.keys(records).length, 'records;', Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP;',
  Object.entries(documents).map(([f, d]) => `${f} ${Object.keys(d).length}`).join(', '));
