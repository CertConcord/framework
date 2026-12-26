// Writes vectors/raw-ca-signing-use.json: OCSP responses that a TSA CA signs itself under CA certificates with and without
// digitalSignature (profile sections P4.3 and P6.3), and CRLs about a TSA that are refused as unsupported beside other records, with
// tokens, evidence records and CAdES, PAdES, JAdES B-LTA and CAdES-E-ERS documents. Every signature is ML-DSA-87, except those of
// one SLH-DSA-SHA2-192s TSA CA and its signer. Every key is generated in memory and discarded; only public certificates, records and
// documents are written. The corpus is generated once and frozen.
// Usage: node tools/ca-signing-use-corpus.mjs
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
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const CRL_URI = 'https://status.example.test/ca-signing-use.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), signerKey = key();
const superiorName = name('Synthetic CA signing use superior'), signerName = name('CA signing use document signer');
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

// The TSAs. signature, archive and second are those of the documents; a, m and s are those of the tokens and the evidence records.
// Each has its own CA; m-no-rev-avail and m-distribution-point are under that of m, and the CA of s has an SLH-DSA key.
const POLICY = '1.3.6.1.4.1.55555.3161.33';
const NO_CRL_SIGN = [CA[0], keyUsage(0x84, 2)], NO_DIGITAL_SIGNATURE = [CA[0], keyUsage(0x06, 1)], NO_KEY_USAGE = [CA[0]];
const tsaUnder = (authority, serial, label, more = []) => {
  const own = key();
  return {...authority, serial, own, tsa: certify(serial, authority.issuerName, authority.issuerKey, name(`Synthetic CA signing use ${label} TSA`), own,
    [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8'))), ...more])};
};
const authority = (label, serial, kind) => {
  const issuerKey = key(kind), issuerName = name(`Synthetic CA signing use ${label} TSA CA`);
  return tsaUnder({issuerKey, issuerName, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA)}, serial, label);
};
const tsas = {signature: authority('signature', 3301), archive: authority('archive', 3302), second: authority('second', 3303),
  a: authority('a', 3311), m: authority('m', 3312), s: authority('s', 3313, SLH)};
// RFC 9608 section 2: noRevAvail, a NULL.
tsas['m-no-rev-avail'] = tsaUnder(tsas.m, 3314, 'm no revocation', [extension('2.5.29.56', hex('0500'), false)]);
tsas['m-distribution-point'] = tsaUnder(tsas.m, 3315, 'm distribution point', [extension('2.5.29.31',
  seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('https://status.example.test/tsa-ca.crl', 'ascii')))))), false)]);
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
const times = {signatureTimestamp: T, good: T + 61, revokedEarly: T + 150, archiveTimestamp: T + 200, record: T + 500, recordRevoked: T + 700,
  evidenceRecord: T + 800, cryptoInfosRecord: T + 900, chain: [T, T + 10 * DAY], before: T + 5 * DAY, compromiseEarly: T + 7 * DAY,
  compromiseLate: T + 22 * DAY, after: T + 24 * DAY, status: T + 25 * DAY, receipt: T + 25 * DAY + 60, known: T + 25 * DAY + 120};

// Other certificates of the CAs for the same key and name, and the key-rollover signers of m and s.
const {a: A, m: M, s: E, archive: R1, second: R2} = tsas;
const reissue = (t, serial, extensions) => certify(serial, t.issuerName, t.issuerKey, t.issuerName, t.issuerKey, extensions);
const signerOf = (t, serial, extensions, kind) => {
  const k = key(kind);
  return {...t, issuerKey: k, certificate: certify(serial, t.issuerName, k, t.issuerName, k, extensions)};
};
const signers = {'m-signer': signerOf(M, 11, CA), 'm-signer-no-digital-signature': signerOf(M, 12, NO_DIGITAL_SIGNATURE),
  'm-signer-no-key-usage': signerOf(M, 13, NO_KEY_USAGE), 'm-signer-no-crl-sign': signerOf(M, 14, NO_CRL_SIGN),
  's-signer-no-digital-signature': signerOf(E, 15, NO_DIGITAL_SIGNATURE, SLH)};
const issuers = {'m-no-digital-signature': reissue(M, 2, NO_DIGITAL_SIGNATURE), 'm-no-key-usage': reissue(M, 3, NO_KEY_USAGE),
  'm-no-crl-sign': reissue(M, 4, NO_CRL_SIGN), 'a-no-digital-signature': reissue(A, 2, NO_DIGITAL_SIGNATURE),
  's-no-digital-signature': reissue(E, 2, NO_DIGITAL_SIGNATURE), 's-no-key-usage': reissue(E, 3, NO_KEY_USAGE),
  'archive-no-digital-signature': reissue(R1, 2, NO_DIGITAL_SIGNATURE),
  ...Object.fromEntries(Object.entries(signers).map(([id, x]) => [id, x.certificate]))};

// CRLs. An entry: {serial, at, reason}. ANOTHER is no serial number of the corpus.
const ANOTHER = 9999, SUPERSEDED = 4;
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const entryOf = ({serial, at, reason}) => seq(integer(serial), time(at), seq(...(reason === undefined ? [] :
  [extension('2.5.29.21', enumerated(reason), false)])));
const crl = (issuerName, k, issued, {entries = [], extensions = [], flip = false} = {}) => {
  const tbs = seq(integer(1), k.algorithm, issuerName, time(issued), time(issued + WEEK), ...(entries.length ? [seq(...entries.map(entryOf))] : []),
    tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...extensions)));
  const value = sign(null, tbs, k.privateKey);
  if (flip) value[0] ^= 1;
  return seq(tbs, k.algorithm, bits(value));
};
const critical = extension('1.3.6.1.4.1.55555.3161.99', seq());
const listed = (serial, at = times.before, reason = SUPERSEDED) => ({serial, at, reason});
// The four CRLs about the TSA t that are refused: ITU-T X.509 (10/2019) section 9.5.2 crlScope, a toBeRevoked and a revokedGroups group
// that names the certificates by a name subtree, and an entry with the reason cACompromise.
const four = (t, issued, at) => {
  const directory = tlv(0xa4, t.issuerName), to = (extensions, entries = []) => crl(t.issuerName, t.issuerKey, issued, {entries, extensions});
  return {'crl-scope': to([extension('2.5.29.44', seq(seq(tlv(0xa0, directory))), false)], [listed(t.serial, at)]),
    'to-be-revoked-subtree': to([extension('2.5.29.58', seq(seq(time(issued + DAY), tlv(0xa2, seq(seq(directory))))), false)]),
    'revoked-groups-subtree': to([extension('2.5.29.59', seq(seq(tlv(0xa3, tlv(0xa1, seq(seq(directory)))))), false)]),
    'reason-ca-compromise': to([], [listed(t.serial, at, 2)])};
};
const scoped = (t, options) => crl(t.issuerName, t.issuerKey, times.status, {entries: [listed(t.serial)],
  extensions: [extension('2.5.29.44', seq(seq(tlv(0xa0, tlv(0xa4, t.issuerName)))), false)], ...options});
const plainly = (t, ...entries) => crl(t.issuerName, t.issuerKey, times.status, {entries});
const fourOfA = four(A, times.status, times.before);
const crls = {...four(M, times.status, times.before), 'crl-scope-bad-signature': scoped(M, {flip: true}),
  'revoked-before': plainly(M, listed(M.serial)), another: plainly(M, listed(ANOTHER)), 'hold-before': plainly(M, listed(M.serial, times.before, 6)),
  'critical-extension': crl(M.issuerName, M.issuerKey, times.status, {entries: [listed(M.serial, times.after)], extensions: [critical]}),
  'a-crl-scope': fourOfA['crl-scope'], 'a-reason-ca-compromise': fourOfA['reason-ca-compromise'], 'a-revoked-before': plainly(A, listed(A.serial, T - DAY)),
  'a-compromise-late': plainly(A, listed(A.serial, times.compromiseLate, 1)), 'a-compromise-early': plainly(A, listed(A.serial, times.compromiseEarly, 1)),
  'signer-crl-scope': scoped(signers['m-signer']), 'signer-no-crl-sign-another': plainly(signers['m-signer-no-crl-sign'], listed(ANOTHER)),
  's-crl-scope': scoped(E), 's-revoked-before': plainly(E, listed(E.serial))};

// A delegated responder of the CA of m (RFC 6960 section 4.2.2.2).
const responderKey = key(), responderName = name('Synthetic CA signing use responder');
const responder = {key: responderKey, name: responderName, certificate: certify(21, M.issuerName, M.issuerKey, responderName, responderKey, [extension('2.5.29.19', seq()),
  keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)])};
// OCSP responses about the TSA t. status: good, unknown, or {at, reason}; a null reason is absent. The CertID names the CA key; the
// response is signed by that key, by the signer's key (signer), or by the delegate (by). twice: a second, equal SingleResponse.
const NONCE = extension('1.3.6.1.5.5.7.48.1.2', octets(Buffer.alloc(32, 7)), false);
const ocsp = (t, status, {producedAt = times.status, serial = t.serial, thisUpdate = producedAt, extensions = [], signer, by, twice = false, flip = false} = {}) => {
  const k = by?.key ?? signer?.issuerKey ?? t.issuerKey;
  const certId = seq(hash.sha256[1], octets(sha256(t.issuerName)), octets(sha256(t.issuerKey.bits)), integer(serial));
  const certStatus = status === 'good' ? hex('8000') : status === 'unknown' ? hex('8200') :
    tlv(0xa1, time(status.at), ...(status.reason === null ? [] : [tlv(0xa0, enumerated(status.reason ?? SUPERSEDED))]));
  const single = seq(certId, certStatus, time(thisUpdate), tlv(0xa0, time(thisUpdate + WEEK)));
  const data = seq(tlv(0xa1, by?.name ?? t.issuerName), time(producedAt), seq(single, ...(twice ? [single] : [])),
    ...(extensions.length ? [tlv(0xa1, seq(...extensions))] : []));
  const value = sign(null, data, k.privateKey);
  if (flip) value[0] ^= 1;
  const basic = seq(data, k.algorithm, bits(value), ...(by ? [tlv(0xa0, seq(by.certificate))] : []));
  return Object.assign(seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(basic)))), {basic});
};
const CESSATION = {at: times.after, reason: 5}, BEFORE = {at: times.before}, S = times.status;
const ocsps = {
  good: ocsp(M, 'good'), unknown: ocsp(M, 'unknown'), 'revoked-before': ocsp(M, BEFORE), 'revoked-before-bad-signature': ocsp(M, BEFORE, {flip: true}),
  'revoked-after': ocsp(M, {at: times.after}), 'hold-before': ocsp(M, {at: times.before, reason: 6}), 'critical-extension': ocsp(M, 'good', {extensions: [critical]}),
  'good-this-update-after-produced': ocsp(M, 'good', {thisUpdate: S + 60}), 'delegated-revoked-before': ocsp(M, BEFORE, {by: responder}),
  'a-compromise-late': ocsp(A, {at: times.compromiseLate, reason: 1}), 'a-compromise-early': ocsp(A, {at: times.compromiseEarly, reason: 1}),
  'signer-revoked-before': ocsp(M, BEFORE, {signer: signers['m-signer']}),
  'signer-no-digital-signature-good': ocsp(M, 'good', {signer: signers['m-signer-no-digital-signature']}),
  'signer-no-key-usage-good': ocsp(M, 'good', {signer: signers['m-signer-no-key-usage']}),
  's-revoked-before': ocsp(E, BEFORE), 's-good': ocsp(E, 'good'), 's-critical-extension': ocsp(E, 'good', {extensions: [critical]}),
  's-signer-no-digital-signature-good': ocsp(E, 'good', {signer: signers['s-signer-no-digital-signature']}),
  'retirement-cessation': ocsp(M, CESSATION), 'retirement-key-compromise': ocsp(M, {at: times.after, reason: 1}), 'retirement-good': ocsp(M, 'good'),
  'retirement-unknown': ocsp(M, 'unknown'), 'retirement-no-reason': ocsp(M, {at: times.after, reason: null}),
  'retirement-token-after-revocation': ocsp(M, {at: T - DAY, reason: 5}), 'retirement-this-update-after-produced': ocsp(M, CESSATION, {thisUpdate: S + 30}),
  'retirement-revocation-after-this-update': ocsp(M, CESSATION, {thisUpdate: times.after - 60}), 'retirement-other-certificate': ocsp(M, CESSATION, {serial: ANOTHER}),
  'retirement-duplicate': ocsp(M, CESSATION, {twice: true}), 'retirement-nonce': ocsp(M, CESSATION, {extensions: [NONCE]}),
  'retirement-hold': ocsp(M, {at: times.after, reason: 6}), 'retirement-critical-extension': ocsp(M, CESSATION, {extensions: [critical]}),
  'retirement-bad-signature': ocsp(M, CESSATION, {flip: true}), 'retirement-delegated-cessation': ocsp(M, CESSATION, {by: responder}),
  'retirement-no-rev-avail-good': ocsp(tsas['m-no-rev-avail'], 'good'), 'retirement-distribution-point-cessation': ocsp(tsas['m-distribution-point'], CESSATION),
  'retirement-signer-cessation': ocsp(M, CESSATION, {signer: signers['m-signer']}),
  'retirement-signer-no-digital-signature-cessation': ocsp(M, CESSATION, {signer: signers['m-signer-no-digital-signature']}),
  'retirement-signer-no-key-usage-cessation': ocsp(M, CESSATION, {signer: signers['m-signer-no-key-usage']}),
  'retirement-slh-dsa-cessation': ocsp(E, CESSATION)
};

// RFC 4998: one SHA-256 chain; each renewal timestamp covers the previous token.
const covered = Buffer.from('CertConcord synthetic object under TSA CAs with and without digitalSignature\n', 'utf8');
const evidenceRecord = ids => {
  const chain = [];
  let subject = covered;
  ids.forEach((id, k) => { subject = token(id, subject, times.chain[k], 'sha256'); chain.push(seq(subject)); });
  return seq(integer(1), seq(hash.sha256[1]), seq(seq(...chain)));
};
const records = Object.fromEntries(['a,m', 'a,s'].map(id => [id, evidenceRecord(id.split(','))]));

// RFC 3161 section 2.4.2: a granted TimeStampResp over the covered object from each TSA of the retirement cases.
const responses = Object.fromEntries(['m', 'm-no-rev-avail', 'm-distribution-point', 's'].map(id => [id, seq(seq(integer(0)), token(id, covered, T, 'sha256'))]));

// The records added to the documents, about the archive TSA unless the name says otherwise.
const statusCrl = (issuerName, k, issued) => signed(seq(integer(1), k.algorithm, issuerName, time(issued), time(issued + WEEK)), k);
const statusOcsp = issued => {
  const certId = seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(SERIAL));
  const data = seq(tlv(0xa1, caName), time(issued), seq(seq(certId, hex('8000'), time(issued), tlv(0xa0, time(issued + WEEK)))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(signed(data, caKey)))));
};
const base = {crl: statusCrl(caName, caKey, times.good), ocsp: statusOcsp(times.good)};
const fourOfArchive = four(R1, times.record, times.revokedEarly), signatureTsa = tsas.signature;
const byArchive = (status, producedAt = times.record) => ({ocsp: ocsp(R1, status, {producedAt})});
const both = {'crl-scope': {crl: fourOfArchive['crl-scope']}, 'ocsp-revoked': byArchive({at: times.revokedEarly}), 'ocsp-good': byArchive('good')};
const kinds = {...both, ...Object.fromEntries(Object.entries(fourOfArchive).map(([id, bytes]) => [id, {crl: bytes}])),
  'crl-scope-and-revoked': [{crl: fourOfArchive['crl-scope']}, {crl: crl(R1.issuerName, R1.issuerKey, times.record, {entries: [listed(R1.serial, times.revokedEarly)]})}],
  'second-crl-scope': {crl: four(R2, times.record, times.revokedEarly)['crl-scope']},
  'signature-crl-scope': {crl: four(signatureTsa, times.record, times.revokedEarly)['crl-scope']}
};
const certificates = [target, ca, tsas.signature.tsa, tsas.signature.issuer];

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const cms = (content, {certs, records = [], extra = [], version}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(target))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey);
    const value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(SERIAL)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = [...records].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(version ?? (members.some(m => m[0] === 0xa1) ? 5 : 1)), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certs].sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};
const member = r => (r.crl ? r.crl : tlv(0xa1, OID.riOcsp, r.ocsp));

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document under TSA CAs with and without digitalSignature\n', 'utf8');
const cades = (later, {archived = true} = {}) => {
  const records = [base.crl, member({ocsp: base.ocsp})], lt = cms(cadesDocument, {certs: certificates, records});
  if (!archived) return {lt, records, extra: []};
  const over = value => octets(sha512(value)), values = [over(cat(OID.signatureTimeStamp, lt.value))], extra = [];
  for (const [id, at] of [['archive', times.archiveTimestamp]]) {
    const index = seq(hash.sha512[1], seq(...[...certificates].sort(Buffer.compare).map(over)), seq(...[...records].sort(Buffer.compare).map(over)), seq(...values));
    const value = token(id, cat(OID.data, sha512(cadesDocument), ...lt.fields, index), at, 'sha512', [seq(OID.hashIndexV3, set(index))]);
    extra.push(seq(OID.archiveTimeStampV3, set(value)));
    values.push(over(cat(OID.archiveTimeStampV3, value)));
  }
  return {lt, records: [...records, ...[later ?? []].flat().map(member)], extra};
};
const cadesBytes = ({lt, records, extra}, more = [], version = undefined) => cms(cadesDocument, {certs: certificates, records, extra: [...extra, ...more], version}, lt).bytes;
// CAdES-E-ERS: one external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998), with one or
// two parallel records; an unprotected one covers another ContentInfo.
// The ocspVals of RevocationValues are BasicOCSPResponse values.
const recordOver = (parts, cryptoInfos, {unprotected = false, attributes = [], at = times.evidenceRecord, responses = []} = {}) => {
  const leaves = [sha256(cadesBytes(parts, attributes), Buffer.from(unprotected ? 'x' : '')), sha256(cadesDocument)].sort(Buffer.compare);
  const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), at, 'sha256'));
  const values = [...(cryptoInfos.length ? [tlv(0xa0, seq(...cryptoInfos))] : []), ...(responses.length ? [tlv(0xa1, seq(...responses.map(r => r.ocsp.basic)))] : [])];
  const infos = values.length ? [tlv(0xa0, seq(OID.revocationValues, set(seq(...values))))] : [];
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
  const payload = Buffer.from('CertConcord synthetic JAdES document under TSA CAs with and without digitalSignature\n', 'utf8').toString('base64url');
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

const lt = cades(null, {archived: false}), later = times.cryptoInfosRecord;
const items = object => Object.fromEntries(Object.entries(object).map(([id, bytes]) => [id, item(bytes)]));
const inRecord = four(R1, later, times.recordRevoked), plain = statusCrl(R1.issuerName, R1.issuerKey, later),
  plainLater = statusCrl(R1.issuerName, R1.issuerKey, later + 10);
const unread = crl(R1.issuerName, R1.issuerKey, later, {entries: [listed(R1.serial, later - 10)], extensions: [critical]});
const one = (cryptoInfos, options) => withRecords(lt, parts => [recordOver(parts, cryptoInfos, options)]);
const two = (first, second, options) => withRecords(lt, parts => [recordOver(parts, first), recordOver(parts, second, options)]);
const documents = {
  cades: items({...Object.fromEntries(Object.entries(kinds).map(([id, more]) => [id, cadesBytes(cades(more))])),
    'crl-scope-version': cadesBytes(cades(kinds['crl-scope']), [], 1)}),
  pades: items(Object.fromEntries(Object.entries(both).map(([id, more]) => [id, pades(more)]))),
  jades: items(Object.fromEntries(Object.entries(both).map(([id, more]) => [id, jades(more)]))),
  'cades-e-ers': items({...Object.fromEntries(Object.entries(inRecord).map(([id, bytes]) => [id, one([bytes])])),
    'ocsp-revoked': one([], {responses: [byArchive({at: times.recordRevoked}, later)]}), 'ocsp-good': one([], {responses: [byArchive('good', later)]}),
    'crl-scope-time-order': one([inRecord['crl-scope']], {at: T - 100}),
    'crl-scope-second-value-unprotected': two([inRecord['crl-scope']], [plain, inRecord['crl-scope']], {unprotected: true}),
    'first-value-crl-scope': two([inRecord['crl-scope']], [plain, plainLater]),
    'second-value-crl-scope': two([], [inRecord['crl-scope']]),
    'first-value-crl-scope-second-unread': two([inRecord['crl-scope']], [plain, unread]),
    'first-value-unread-second-crl-scope': two([unread], [plain, inRecord['crl-scope']]),
    'first-attribute-crl-scope': twoAttributes(lt, [inRecord['crl-scope']], [plain]), 'second-attribute-crl-scope': twoAttributes(lt, [plain], [inRecord['crl-scope']])})
};
const corpus = {
  format: 'original-ca-signing-use-corpus-v1',
  description: 'OCSP responses and CRLs about TSAs, signed by the CA of the TSA, its key-rollover signer or a delegated responder. issuers holds other ' +
    'certificates of the CAs for the same key and name, whose keyUsage lacks the named bit or which have no keyUsage, and the key-rollover signers; ' +
    'issuer of a TSA has digitalSignature, keyCertSign and cRLSign. Names without a TSA are about m; a CRL or response that begins with a-, s- or signer- is ' +
    'about a, about s, or about m and signed by a key-rollover signer. responses are TimeStampResp messages at times.signatureTimestamp over ' +
    'the covered object. The evidence records chain RFC 3161 tokens of the TSAs their name lists, at times.chain, over that object. The records are ' +
    'issued at times.status. The documents have one MTC issuance with a witness beside the CA, a signature timestamp and an archive timestamp, with the ' +
    'named record about the archive TSA added after it at times.record; in cades-e-ers the record is in the cryptoInfos of an evidence record over a ' +
    'B-LT signature, issued at times.cryptoInfosRecord. Every signature is ML-DSA-87, except those of the SLH-DSA-SHA2-192s CA of s and its signer ' +
    '(RFC 9909, pure mode, empty context). Times are in seconds and every timestamp has one-second accuracy. Every key was generated in memory and discarded.',
  policyOid: POLICY, crlDistributionPoint: CRL_URI, times, mtcPolicy, document: item(cadesDocument), covered: item(covered),
  certificates: {superior: item(superior), ca: item(ca), target: item(target)},
  tsas: Object.fromEntries(Object.entries(tsas).map(([id, t]) => [id, {tsa: item(t.tsa), issuer: item(t.issuer)}])),
  issuers: items(issuers), responses: items(responses), records: items(records), crls: items(crls), ocsps: items(ocsps), documents
};
writeFileSync(new URL('vectors/raw-ca-signing-use.json', root), `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.keys(records).length, 'records;', Object.keys(crls).length, 'CRLs;', Object.keys(ocsps).length, 'OCSP;',
  Object.entries(documents).map(([f, d]) => `${f} ${Object.keys(d).length}`).join(', '));
