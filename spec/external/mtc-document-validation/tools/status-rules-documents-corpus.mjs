// Writes vectors/raw-status-rules-documents.json: CAdES, PAdES and JAdES documents, evidence records and direct calls for the rules on
// status records of profile sections P1.2.11, P1.2.16 and P6.3. One TSA makes the signature timestamp and the archive timestamp. The
// certificates of its CA share one name and key: open, whose nameConstraints no name here meets; excluding and excludingToo, whose
// excluded base covers the name of the delegated responder; permitting, whose permitted base does not cover it; noCrlSign, without
// cRLSign; ended, whose privateKeyUsagePeriod, and past, whose validity ends at minute 99, before the records about the TSA; lateTime, with
// an octet above 0x7f in its notAfter; and unreadable, which does not parse. foreign has the name and another key. other is the CA certificate of a second TSA that has the
// same serial number. The caller pins one certificate for the signature entry and one for the archive or evidence entry. The signers:
// clean, with noRevAvail and with a critical freshestCRL. Times are minutes from the signature timestamp, whose upper bound is minute 30.
// Every signature is ML-DSA-44. Every key is generated in memory and discarded; only public certificates, documents and records are
// written. The corpus is generated once and frozen.
// Usage: node tools/status-rules-documents-corpus.mjs [crl-content | later-crl-content | passed-over-crls] [output file]
// With crl-content it writes vectors/raw-crl-content.json instead: CRLs that the CA of the TSA signed, most of which do not list the TSA
// and have a fault of their own, read under the certificates open, noCrlSign and ended.
// With later-crl-content it writes vectors/raw-later-crl-content.json: CRLs of the CA of the signing certificate or of the TSA, and OCSP responses,
// that a B-LTA document carries only after its archive timestamp, by scope and by content, and the same records in the archive TSA step.
// With passed-over-crls it writes vectors/raw-passed-over-crls.json: CRLs for every place that may pass one over. Its expected results are null unless
// the environment variable EXPECTED names a JSON file that gives one for each row id.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const CONTENT = process.argv[2] === 'crl-content', LATER_CONTENT = process.argv[2] === 'later-crl-content', PASSED = process.argv[2] === 'passed-over-crls';
const OUTPUT = process.argv[CONTENT || LATER_CONTENT || PASSED ? 3 : 2] ?? new URL(`../vectors/raw-${CONTENT ? 'crl-content' : LATER_CONTENT ? 'later-crl-content' : PASSED ? 'passed-over-crls' : 'status-rules-documents'}.json`, import.meta.url);
const TYPE = 'ml-dsa-44';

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
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'),
  riOcsp: oid('1.3.6.1.5.5.7.16.2'), ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-44 without parameters.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.17'));
const key = () => {
  const keys = generateKeyPairSync(TYPE);
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  // An ML-DSA-44 public key has 1312 bytes.
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-1312)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Times
const T = 1796000000, WEEK = 7 * 86400, ARCHIVED = 90, EVALUATED = 1440;
const at = minutes => T + 60 * minutes;

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// The certificates. A standalone MTC certificate is cosigned as its own one-entry subtree.
const FIRST = 1n << 48n, LAST = FIRST + 255n, CA_ID = hex('81fd5919'), ARC = 'oid/1.3.6.1.4.1.32473.25', WITNESS_ID = hex('81fd591a'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.26';
const CRL_URI = 'https://status.example.test/status-rules-documents.crl';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), signerKey = key(), responderKey = key(), otherKey = key(), witnessKey = key();
const superiorName = name('Status rules documents superior'), signerName = name('Status rules document signer');
const responderName = name('Status rules documents OCSP responder'), otherName = name('Status rules documents second OCSP responder');
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67')), origin = Buffer.from(`${ARC}.0.1`);
const mtc = (serial, subject, k, extensions, witnessed = false) => {
  const index = Number(serial - FIRST), fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  const rowOf = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), value = sign(null, cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(0, 8),
      Buffer.from([origin.length]), origin, uint(index, 8), uint(index + 1, 8), leaf), cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const row = cat(rowOf(CA_ID, ARC, caKey), ...(witnessed ? [rowOf(WITNESS_ID, WITNESS_ARC, witnessKey)] : []));
  return seq(seq(VERSION, integer(serial), MTC_PROOF, caName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(row.length, 3), row)));
};
const point = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii'))));
const responderExtensions = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false)];
// Its subtree has a second cosigner, which only the policy of an unproven row requires, without its key.
const responder = mtc(FIRST + 1n, responderName, responderKey, responderExtensions, true);
// A responder that no caller names; its response carries its certificate.
const other = mtc(FIRST + 2n, otherName, otherKey, responderExtensions);
const unnamedResponder = other;
const policy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const dns = text => tlv(0x82, Buffer.from(text, 'latin1'));
// The signers, one key and one serial. A noRevAvail certificate names no distribution point.
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)))]);
const crlPoints = extension('2.5.29.31', seq(seq(point)), false);
const signers = Object.fromEntries(Object.entries({clean: [crlPoints], noRevocation: [extension('2.5.29.56', hex('0500'), false)],
  freshest: [crlPoints, extension('2.5.29.46', seq(seq(point)))],
  ...(LATER_CONTENT ? {soa: [crlPoints, extension('2.5.29.50', hex('0500'), false)]} : {}),
  ...(PASSED ? {bare: [], delta: [crlPoints, extension('2.5.29.46', seq(seq(point)), false)]} : {})})
  .map(([id, more]) => [id, mtc(FIRST, signerName, signerKey, [keyUsage(0x80, 7), ...more])]));
// A landmark-relative certificate of the same key and serial number: the only entry of a tree whose checkpoint the CA signs directly.
const relativeSigner = () => {
  const fields = tlv(0xa3, seq(keyUsage(0x80, 7), crlPoints)), cosigner = Buffer.from(ARC), landmark = Buffer.from('1\n1 2100000000\n0 0\n', 'ascii');
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, signerName, ALGORITHM, octets(sha256(signerKey.spki)), fields);
  const checkpoint = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner, uint(T, 8), Buffer.from([origin.length]), origin, uint(0, 8), uint(1, 8), leaf);
  return {landmark, checkpoint, signature: sign(null, checkpoint, caKey.privateKey), leaf, der: seq(seq(VERSION, integer(FIRST), MTC_PROOF, caName, VALIDITY, signerName, signerKey.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(0, 3)))),
  policy: {...policy, representation: 'relative', landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf', landmarkPublicationSha256: sha256(landmark).toString('hex'), landmarkAdmittedAt: String(T),
    minimumTrustedTreeSize: '1', landmarkLogOrigin: `${ARC.slice(16)}.0.1`}};
};
const landmarkSigner = PASSED ? relativeSigner() : null;
if (PASSED) signers.relative = landmarkSigner.der;

// One TSA; its archive tokens state one second of accuracy.
const POLICY = '1.3.6.1.4.1.55555.3161.38';
const authority = (label, serial, accuracy) => {
  const issuerKey = key(), own = key(), issuerName = name(`Status rules documents ${label} TSA CA`);
  return {serial, accuracy, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Status rules documents ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const signatureTsa = authority('signature', 3801, 1800), otherTsa = authority('other', 3801, 1800), tsas = {signature: signatureTsa, archive: {...signatureTsa, accuracy: 1}};
const {issuerName, issuerKey} = signatureTsa, excluded = base => extension('2.5.29.30', seq(tlv(0xa1, seq(dns(base)))));
const lateValidity = (() => { const v = Buffer.from(VALIDITY); v[v.length - 13] |= 0x80; return v; })();
const tsaCas = {open: certify(2, issuerName, issuerKey, issuerName, issuerKey, [...CA, excluded('example.com')]),
  excluding: certify(3, issuerName, issuerKey, issuerName, issuerKey, [...CA, excluded('example.org')]),
  excludingToo: certify(6, issuerName, issuerKey, issuerName, issuerKey, [...CA, excluded('example.org')]),
  permitting: certify(7, issuerName, issuerKey, issuerName, issuerKey, [...CA, extension('2.5.29.30', seq(tlv(0xa0, seq(dns('example.com')))))]),
  noCrlSign: certify(4, issuerName, issuerKey, issuerName, issuerKey, [CA[0], keyUsage(0x84, 2)]),
  ended: certify(8, issuerName, issuerKey, issuerName, issuerKey, [...CA, extension('2.5.29.16', seq(tlv(0x81, Buffer.from(stampText(at(99)), 'latin1'))), false)]),
  past: signed(seq(VERSION, integer(9), ALGORITHM, issuerName, seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(stampText(at(99)).slice(2), 'latin1'))),
    issuerName, issuerKey.spki, tlv(0xa3, seq(...CA))), issuerKey),
  unreadable: Buffer.from('308203', 'hex'), other: otherTsa.issuer,
  foreign: certify(10, issuerName, otherKey, issuerName, otherKey, CA),
  lateTime: signed(seq(VERSION, integer(5), ALGORITHM, issuerName, lateValidity, issuerName, issuerKey.spki, tlv(0xa3, seq(...CA))), issuerKey)};
let tokenSerial = 1;
const token = (id, covered, genTime, imprint, unsigned = []) => {
  const a = tsas[id], [imprintOf, imprintAlgorithm] = hash[imprint];
  const info = seq(integer(1), oid(POLICY), seq(imprintAlgorithm, octets(imprintOf(covered))), integer(tokenSerial++), time(genTime), seq(integer(a.accuracy)));
  const attributes = set(seq(OID.contentType, set(OID.tstInfo)), seq(OID.messageDigest, set(octets(sha512(info)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(a.tsa))))))));
  const signerInfo = seq(integer(1), seq(a.issuerName, integer(a.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM,
    octets(sign(null, attributes, a.own.privateKey)), ...(unsigned.length ? [tlv(0xa1, ...unsigned)] : []));
  return seq(OID.signedData, tlv(0xa0, seq(integer(3), set(hash.sha512[1]), seq(OID.tstInfo, tlv(0xa0, octets(info))), tlv(0xa0, a.tsa), set(signerInfo))));
};

// Status records of the CA and of the two responders. Times are minutes from the signature timestamp.
const reasonCode = reason => tlv(0x0a, Buffer.from([reason])), SUPERSEDED = 4;
const crl = (issued, number, {entry} = {}) => signed(seq(integer(1), ALGORITHM, caName, time(at(issued)), time(at(issued) + WEEK),
  ...(entry ? [seq(seq(integer(FIRST), time(at(entry[0])), seq(extension('2.5.29.21', reasonCode(entry[1]), false))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(number), false)))), caKey);
const ocsp = (issued, status, by, signer, certs = [], about = {issuerName: caName, issuerKey: caKey, serial: FIRST}, {update = issued, until = update + 10080} = {}) => {
  const certId = seq(hash.sha256[1], octets(sha256(about.issuerName)), octets(sha256(about.issuerKey.bits)), integer(about.serial));
  const data = seq(tlv(0xa1, by), time(at(issued)), seq(seq(certId, status, time(at(update)), tlv(0xa0, time(at(until))))));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, signer.privateKey)),
    ...(certs.length ? [tlv(0xa0, seq(...certs))] : []))))));
};
const GOOD = hex('8000'), revoked = minutes => tlv(0xa1, time(at(minutes)), tlv(0xa0, reasonCode(SUPERSEDED)));
const shortCrl = (number, entry) => signed(seq(integer(1), ALGORITHM, caName, time(at(20)), time(at(600)),
  ...(entry ? [seq(seq(integer(FIRST), time(at(entry[0])), seq(extension('2.5.29.21', reasonCode(entry[1]), false))))] : []),
  tlv(0xa0, seq(extension('2.5.29.20', integer(number), false)))), caKey);
// CRLs of the TSA's CA about the TSA, issued at minute 100.
const tsaCrl = (entry, by = signatureTsa) => signed(seq(integer(1), ALGORITHM, by.issuerName, time(at(100)), time(at(100) + WEEK),
  ...(entry === undefined ? [] : [seq(seq(integer(signatureTsa.serial), time(at(entry)), seq(extension('2.5.29.21', reasonCode(SUPERSEDED), false))))]),
  tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), by.issuerKey);
const crls = {good: crl(0, 1), 'good-short': shortCrl(2), 'revoked-15-short': shortCrl(3, [15, SUPERSEDED]),
  'tsa-crl-good': tsaCrl(), 'tsa-crl-revoked-40': tsaCrl(40), 'tsa-crl-revoked-95': tsaCrl(95), 'other-crl-revoked-40': tsaCrl(40, otherTsa)};
const byCa = (issued, status, times) => ocsp(issued, status, caName, caKey, [], undefined, times);
const ocsps = {'responder-good': ocsp(0, GOOD, responderName, responderKey), 'ca-good': byCa(20, GOOD), 'ca-good-short': byCa(20, GOOD, {until: 600}),
  'ca-revoked-15-short': byCa(20, revoked(15), {until: 600}),
  'ca-revoked-25-short': byCa(26, revoked(25), {until: 600}), 'ca-revoked-60-short': byCa(70, revoked(60), {until: 600}),
  // The protected record of some B-LTA documents, and records added after their archive timestamp.
  'responder-revoked-60': ocsp(70, revoked(60), responderName, responderKey), 'responder-good-after': ocsp(20, GOOD, responderName, responderKey, [], undefined, {update: 21}),
  'later-good': byCa(100, GOOD), 'later-good-short': byCa(100, GOOD, {until: 600}), 'later-good-early': byCa(50, GOOD), 'later-good-early-short': byCa(50, GOOD, {until: 600}),
  'later-revoked-15': byCa(100, revoked(15)), 'later-revoked-60': byCa(100, revoked(60)),
  // thisUpdate one minute after producedAt.
  'ca-good-after': byCa(20, GOOD, {update: 21}), 'ca-unknown-after': byCa(20, hex('8200'), {update: 21}),
  // The same after the archive timestamp: made at minute 200 with a thisUpdate at minute 210, by the CA or by a responder no caller names.
  ...Object.fromEntries(Object.entries({good: GOOD, unknown: hex('8200'), 'revoked-15': revoked(15), 'revoked-60': revoked(60)}).flatMap(([id, status]) => [
    [`late-${id}`, byCa(200, status, {update: 210})],
    [`late-other-${id}`, ocsp(200, status, otherName, otherKey, [other], undefined, {update: 210})]])),
  'ca-revoked-15-after': byCa(20, revoked(15), {update: 21}), 'ca-revoked-60-after': byCa(70, revoked(60), {update: 71})};
// Responses about the TSA by a delegated responder of its CA, whose dNSName the certificate excluding covers.
const delegateKey = key(), rolloverKey = key(), delegateName = name('Status rules documents TSA OCSP responder');
const delegate = certify(3810, issuerName, issuerKey, delegateName, delegateKey, [extension('2.5.29.19', seq()), ...responderExtensions,
  extension('2.5.29.17', seq(dns('www.example.org')), false)]);
// The same name and key with a name that no base covers, so that open admits two delegates and excluding one.
const secondDelegate = certify(3811, issuerName, issuerKey, delegateName, delegateKey, [extension('2.5.29.19', seq()), ...responderExtensions,
  extension('2.5.29.17', seq(dns('www.example.net')), false)]);
for (const [id, status] of Object.entries({good: GOOD, 'revoked-40': revoked(40), 'revoked-95': revoked(95)}))
{
  ocsps[`tsa-ocsp-${id}`] = ocsp(100, status, delegateName, delegateKey, [delegate], signatureTsa);
  ocsps[`tsa-ocsp-two-${id}`] = ocsp(100, status, delegateName, delegateKey, [delegate, secondDelegate], signatureTsa);
  // The same signed by the CA itself.
  ocsps[`tsa-direct-${id}`] = ocsp(100, status, issuerName, issuerKey, [], signatureTsa);
}
// CRLs for crl-content, issued at minute 100. code: the code under the certificate open, null without effect; timeless: outside the scope of the TSA.
const UNKNOWN = (critical = true) => extension('1.3.6.1.4.1.32473.1', hex('0500'), critical);
const contentCrl = (extensions, {listed = false, next = time(at(100) + WEEK), entry = [], revoked: when = 40} = {}) => signed(seq(integer(1), ALGORITHM, issuerName, time(at(100)), next,
  seq(seq(integer(listed ? signatureTsa.serial : 999), time(at(when)), seq(extension('2.5.29.21', reasonCode(SUPERSEDED), false), ...entry))),
  tlv(0xa0, seq(...extensions))), issuerKey);
const crlNumber = extension('2.5.29.20', integer(1), false), scope = field => extension('2.5.29.28', seq(hex(field)));
const referrals = extension('2.5.29.45', seq(tlv(0xa0, issuerName))), lateNext = (() => { const v = time(at(100) + WEEK); v[v.length - 2] |= 0x80; return v; })();
const PARTITION = 'CRL_PARTITION_UNSUPPORTED', CRITICAL = 'CRL_CRITICAL_EXTENSION_UNSUPPORTED', MALFORMED = 'DER_MALFORMED';
const contents = Object.fromEntries(Object.entries({
  plain: [null, [crlNumber]], 'unknown-noncritical': [null, [crlNumber, UNKNOWN(false)]],
  referrals: [null, [crlNumber, referrals], {}, true], attributes: [null, [crlNumber, scope('8501ff')], {}, true],
  authorities: [null, [crlNumber, scope('8201ff')], {}, true], indirect: [null, [crlNumber, scope('8401ff')], {}, true],
  'referrals-listed': [null, [crlNumber, referrals], {listed: true}, true], future: [null, [crlNumber], {revoked: 200}],
  'future-scope-form': ['TSA_CRL_REVOCATION_AFTER_ISSUE', [crlNumber, scope('810100')], {revoked: 200}],
  'time-order': [null, [crlNumber], {next: time(at(100))}],
  unknown: [CRITICAL, [crlNumber, UNKNOWN()]], 'unknown-listed': [CRITICAL, [crlNumber, UNKNOWN()], {listed: true}],
  'unknown-referrals': ['CRL_STATUS_REFERRAL_UNSUPPORTED', [crlNumber, referrals, UNKNOWN()]],
  'unknown-attributes': [PARTITION, [crlNumber, scope('8501ff'), UNKNOWN()]], 'unknown-authorities': [PARTITION, [crlNumber, scope('8201ff'), UNKNOWN()]],
  'unknown-indirect': [PARTITION, [crlNumber, scope('8401ff'), UNKNOWN()]],
  'unknown-attribute-authorities': [PARTITION, [crlNumber, extension('2.5.29.63', seq()), UNKNOWN()]],
  'attribute-authorities': [null, [crlNumber, extension('2.5.29.63', seq())], {}, true],
  'unknown-time-order': ['CRL_TIME_UNSUPPORTED', [crlNumber, UNKNOWN()], {next: time(at(100))}],
  'unknown-entry': ['CRL_CRITICAL_ENTRY_EXTENSION_UNSUPPORTED', [crlNumber], {entry: [UNKNOWN()]}],
  'malformed-number': [MALFORMED, [extension('2.5.29.20', hex('0402'), false)]], 'malformed-scope': [MALFORMED, [crlNumber, scope('810101')]],
  'malformed-number-time-order': ['CRL_TIME_UNSUPPORTED', [extension('2.5.29.20', hex('0402'), false)], {next: time(at(100))}],
  'scope-form': [MALFORMED, [crlNumber, scope('810100')]], 'next-form': [MALFORMED, [crlNumber], {next: lateNext}]
}).map(([id, [code, extensions, options, timeless = false]]) => [id, {code, timeless, crl: contentCrl(extensions, options)}]));
const T1 = [tsas.signature.tsa, tsaCas.open];

// CMS signature over a detached document; the signature timestamp has a SHA-256 imprint.
const member = response => tlv(0xa1, OID.riOcsp, response);
const cms = ({signer, certs}, content, {records: carried = [], crls: lists = [], extra = [], only = false}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(content)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey), value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(FIRST)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = [...lists, ...carried.map(member)].sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...(only ? [signer] : [...certs]).sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};

// CAdES: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3. The B-LT document has no crls field.
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for the status rules\n', 'utf8');
const cades = (direct, delegated, response) => {
  const lt = cms(delegated, cadesDocument, {records: [response]}), over = value => octets(sha512(value));
  const index = seq(hash.sha512[1], seq(...[...delegated.certs].sort(Buffer.compare).map(over)), seq(over(member(response))),
    seq(octets(sha512(OID.signatureTimeStamp, lt.value))));
  const covered = cat(OID.data, sha512(cadesDocument), ...lt.fields, index);
  const archive = seq(OID.archiveTimeStampV3, set(token('archive', covered, at(ARCHIVED), 'sha512', [seq(OID.hashIndexV3, set(index))])));
  // CAdES-E-ERS: the external-evidence-records attribute over the ContentInfo without it and the document (RFC 4998). own: CRLs in
  // the cryptoInfos of the record.
  const ers = (list, own = []) => {
    const leaves = [sha256(cms(direct, cadesDocument, {crls: list}, lt).bytes), sha256(cadesDocument)].sort(Buffer.compare);
    const stamp = seq(tlv(0xa2, seq(...leaves.map(octets))), token('archive', cat(...leaves), at(ARCHIVED), 'sha256'));
    const record = seq(oid('1.2.840.113549.1.9.16.2.50'), set(seq(integer(1), seq(hash.sha256[1]),
      ...(own.length ? [tlv(0xa0, seq(oid('1.2.840.113549.1.9.16.2.24'), set(seq(tlv(0xa0, seq(...own))))))] : []), seq(seq(stamp)))));
    return cms(direct, cadesDocument, {crls: list, extra: [record]}, lt).bytes;
  };
  return {ers, lt: cms(direct, cadesDocument, {}, lt).bytes, lta: cms(delegated, cadesDocument, {records: [response], extra: [archive]}, lt).bytes};
};

// JAdES: ETSI TS 119 182-1, ML-DSA per RFC 9964.
const jades = (direct, delegated, response, stampCerts = T1) => {
  const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url'), b64 = bytes => bytes.toString('base64');
  const values = list => list.map(c => ({x509Cert: b64(c)}));
  const protectedHeader = encode({alg: 'ML-DSA-44', 'x5t#S256': sha256(direct.signer).toString('base64url'), x5c: [b64(direct.signer)], iat: T - 60});
  const payload = Buffer.from('CertConcord synthetic JAdES document for the status rules\n', 'utf8').toString('base64url');
  const signature = sign(null, Buffer.from(`${protectedHeader}.${payload}`, 'ascii'), signerKey.privateKey).toString('base64url');
  const stamp = (id, covered, at, imprint) => ({tstTokens: [{val: b64(token(id, Buffer.from(covered, 'ascii'), at, imprint))}]});
  const stamped = [encode({sigTst: stamp('signature', signature, T, 'sha256')}), encode({tstVD: {xVals: values(stampCerts)}})];
  const path = ({signer, certs}) => encode({xVals: values(certs.filter(c => c !== signer && !stampCerts.includes(c)))});
  const jws = etsiU => Buffer.from(JSON.stringify({payload, protected: protectedHeader, header: {etsiU}, signature}), 'utf8');
  const covered = [...stamped, path(delegated), encode({rVals: {ocspVals: [b64(response)]}})];
  return {lt: jws([...stamped, path(direct)]), lta: jws([...covered,
    encode({arcTst: stamp('archive', `${payload}.${protectedHeader}.${signature}.${covered.join('')}`, at(ARCHIVED), 'sha512')})])};
};

// PAdES: a signed PDF 1.7 file, then incremental updates with the DSS and the document timestamp.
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
const pades = (direct, delegated, response) => {
  const signature = content => cms(direct, content, {only: true}).bytes;
  const room = reserved(signature(Buffer.alloc(0)).length);
  let out = append(Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1'), [[1, catalog('4 0 R')], [2, '<</Type/Pages/Kids[3 0 R]/Count 1>>'],
    [3, page('4 0 R')], [4, widget('Signature1', 5)],
    [5, `<</Type/Sig/Filter/Adobe.PPKLite/SubFilter/ETSI.CAdES.detached/M(D:${stampText(T - 60)})${RANGE}/Contents<${'0'.repeat(2 * room)}>>>`]], 9);
  const lt = fill(out, room, signature);
  out = append(lt, [[1, catalog('4 0 R', 9)], [9, '<</Type/DSS/Certs[10 0 R 11 0 R 12 0 R 13 0 R 14 0 R]/CRLs[]/OCSPs[15 0 R]>>'],
    ...[...delegated.certs, response].map((bytes, i) => [10 + i, stream(bytes)])], 16);
  const stampRoom = reserved(token('archive', Buffer.alloc(0), at(ARCHIVED), 'sha512').length);
  out = append(out, [[1, catalog('4 0 R 16 0 R', 9)], [3, page('4 0 R 16 0 R')], [16, widget('DocTimeStamp16', 17)],
    [17, `<</Type/DocTimeStamp/Filter/Adobe.PPKLite/SubFilter/ETSI.RFC3161${RANGE}/Contents<${'0'.repeat(2 * stampRoom)}>>>`]], 18);
  return {lt, lta: fill(out, stampRoom, covered => token('archive', covered, at(ARCHIVED), 'sha512'))};
};

const formats = {cades, jades, pades};
const documents = {};
// A document carries the certificate of the TSA's CA that the signature entry pins.
for (const [signer, target] of Object.entries(signers)) for (const pinned of signer === 'clean' ? ['open', 'excluding', 'permitting', 'noCrlSign', 'ended'] : ['open']) {
  const stampCerts = [signatureTsa.tsa, tsaCas[pinned]], id = `${signer}-${pinned}`;
  const direct = {signer: target, certs: [target, ca, ...stampCerts]}, delegated = {signer: target, certs: [...direct.certs, responder]};
  for (const [format, make] of Object.entries(formats)) {
    const {lt, lta} = make(direct, delegated, ocsps['responder-good'], stampCerts);
    if (pinned === 'open') documents[`${id}-${format}-lt`] = lt;
    if (signer !== 'freshest') documents[`${id}-${format}-lta`] = lta;
    // B-LTA documents whose protected record is another one.
    if (signer !== 'freshest' && pinned === 'open') documents[`${id}-${format}-lta-revoked-60`] = make(direct, delegated, ocsps['responder-revoked-60'], stampCerts).lta;
    if (signer === 'clean' && pinned === 'open') documents[`${id}-${format}-lta-good-after`] = make(direct, delegated, ocsps['responder-good-after'], stampCerts).lta;
  }
  if (signer !== 'clean' || !['open', 'noCrlSign', ...(CONTENT ? ['ended'] : [])].includes(pinned)) continue;
  const {ers} = cades(direct, delegated, ocsps['responder-good']);
  for (const status of ['revoked-40', 'revoked-95']) documents[`${id}-cades-ers-crl-${status}`] = ers([crls.good], [crls[`tsa-crl-${status}`]]);
  if (CONTENT) for (const record of ['plain', 'unknown', 'unknown-listed']) documents[`${id}-cades-ers-content-${record}`] = ers([crls.good], [contents[record].crl]);
}

// An evidence record of two archive timestamps of the TSA, the second a renewal over the first (RFC 4998 section 5.2).
const evidenceObject = Buffer.from('Status rules evidence record object\n', 'utf8');
const first = token('archive', evidenceObject, at(ARCHIVED), 'sha256'), renewal = token('archive', first, at(ARCHIVED + 5), 'sha256');
const evidenceRecord = seq(integer(1), seq(hash.sha256[1]), seq(seq(seq(first), seq(renewal))));

// The rows. tsa: the certificate of the TSA's CA that the signature entry and the archive or evidence entry pin. A positive B-LTA result names the TSA status of the signature timestamp and of the
// archive timestamp, a positive result with an evidence record that of the signature timestamp.
const cases = [], LT = 'LT_BOUND_CLAIMS', TSA_REVOKED = 'REJECTED ARCHIVE_TSA_REVOKED';
const QUIET = 'NOT_REVOKED_IN_EVIDENCE', LATER_REVOKED = 'REVOKED_AFTER', LTA = `LTA_BOUND_CLAIMS ${QUIET}/${QUIET}`;
const LTA_AFTER = `LTA_BOUND_CLAIMS ${LATER_REVOKED}/${LATER_REVOKED}`, ERS_AFTER = `ERS_BOUND_CLAIMS ${LATER_REVOKED}`;
const row = (id, level, records, expected, more = {}) => cases.push({id, signer: 'clean', level, records, tsa: {signature: 'open', archive: 'open'},
  document: level, formats: Object.keys(formats), expected, ...more});
const pairs = (one, two) => [[one, two], [two, one], [two, two]], PAIRS = [['open', 'open'], ...pairs('open', 'excluding')];
for (const [signature, archive] of [...PAIRS, ...pairs('open', 'permitting')]) {
  const read = signature === 'open' || archive === 'open', tsa = {signature, archive}, pair = `${signature}-${archive}`;
  for (const [status, expected] of [['good', LTA], ['revoked-40', read ? TSA_REVOKED : LTA], ['revoked-95', read ? LTA_AFTER : LTA]])
    row(`delegate-${pair}-${status}`, 'lta', [`tsa-ocsp-${status}`], expected, {tsa});
}
// Two delegates of one name and key: a response is ambiguous where both are admitted and counts under a certificate that admits one.
const statusOf = {good: LTA, 'revoked-40': TSA_REVOKED, 'revoked-95': LTA_AFTER}, AMBIGUOUS = 'INDETERMINATE TSA_OCSP_RESPONDER';
for (const [signature, archive] of PAIRS) for (const status of Object.keys(statusOf))
  row(`two-delegates-${signature}-${archive}-${status}`, 'lta', [`tsa-ocsp-two-${status}`], signature === archive && archive === 'open' ? AMBIGUOUS : statusOf[status], {tsa: {signature, archive}});
const NO_CRL_SIGN = 'INDETERMINATE CRL_SIGNING_KEY_USAGE';
for (const [signature, archive] of pairs('open', 'noCrlSign')) {
  const read = signature === 'open' || archive === 'open', tsa = {signature, archive}, pair = `${signature}-${archive}`;
  for (const [status, expected] of [['good', LTA], ['revoked-40', read ? TSA_REVOKED : NO_CRL_SIGN], ['revoked-95', read ? LTA_AFTER : NO_CRL_SIGN]])
    row(`crl-${pair}-${status}`, 'lta', [`tsa-crl-${status}`], expected, {tsa});
  for (const status of ['revoked-40', 'revoked-95']) row(`ers-crl-${pair}-${status}`, 'ers', [],
    read ? status === 'revoked-40' ? TSA_REVOKED : ERS_AFTER : NO_CRL_SIGN, {tsa, formats: ['cades'], document: `ers-crl-${status}`});
}
// Faults of one CA certificate, not of the record: the end of its privateKeyUsagePeriod or of its validity before the record. A CRL that
// does not list the TSA shows nothing under such a certificate.
const FAULTS = {ended: 'PRIVATE_KEY_USAGE', past: 'CERT_TIME'};
const faultRows = (fault, make) => {
  for (const [a, b] of pairs('open', fault)) for (const [kind, prefix] of [['crl', 'CRL'], ['direct', 'OCSP']]) for (const status of ['good', 'revoked-40', 'revoked-95']) {
    const read = a === 'open' || b === 'open', silent = kind === 'crl' && status === 'good';
    make(`${fault}-${kind}-${a}-${b}-${status}`, a, b, `tsa-${kind}-${status}`, read || silent ? status : `INDETERMINATE ${prefix}_SIGNER_${FAULTS[fault]}`);
  }
};
faultRows('ended', (id, signature, archive, record, outcome) =>
  row(id, 'lta', [record], {good: LTA, 'revoked-40': TSA_REVOKED, 'revoked-95': LTA_AFTER}[outcome] ?? outcome, {tsa: {signature, archive}}));

// Records about the signer. A CRL is not tied to a noRevAvail certificate, which names no distribution point.
const NO_REVOCATION = 'INDETERMINATE TARGET_NO_REVOCATION_AVAILABLE', REVOKED = 'REJECTED CADES_LT_REVOKED', CONFLICT = 'REJECTED CADES_LT_STATUS_CONFLICT';
for (const signer of ['clean', 'noRevocation']) {
  const positive = result => signer === 'clean' ? result : NO_REVOCATION;
  for (const kind of ['crl', 'ocsp']) for (const [status, short] of [['good', ''], ['good', '-short'], ['revoked-15', '-short']]) {
    const record = `${kind === 'crl' ? '' : 'ca-'}${status}${short}`;
    row(`signer-${signer}-${kind}-${status}${short}`, 'lt', [record], status === 'revoked-15' && !(signer === 'noRevocation' && kind === 'crl')
      ? REVOKED : positive(LT), {signer});
  }
  // A good record of minute 20 beside a revocation: before it, after it and before the upper bound, and after the upper bound.
  for (const good of ['ca-good', 'ca-good-short']) for (const [revocation, expected] of [['ca-revoked-15-short', CONFLICT], ['ca-revoked-25-short', REVOKED],
    ['ca-revoked-60-short', positive(LT)]]) for (const records of [[good, revocation], [revocation, good]]) row(`signer-${signer}-${records.join('-and-')}`, 'lt', records, expected, {signer});
  // A protected good record, and records added after the archive timestamp.
  row(`signer-${signer}-protected-good`, 'lta', [], positive(LTA), {signer});
  for (const [later, expected] of [['later-good', positive(LTA)], ['later-good-short', positive(LTA)], ['later-revoked-15', REVOKED], ['later-revoked-60', positive(LTA)]])
    row(`signer-${signer}-protected-good-${later}`, 'lta', [later], expected, {signer});
  // A protected record of a revocation at minute 60: a later good record for a time after it contradicts it.
  row(`signer-${signer}-protected-revoked-60`, 'lta', [], LTA, {signer, document: 'lta-revoked-60'});
  for (const short of ['', '-short']) for (const [later, expected] of [['later-good', CONFLICT], ['later-good-early', LTA]])
    row(`signer-${signer}-protected-revoked-60-${later}${short}`, 'lta', [`${later}${short}`], expected, {signer, document: 'lta-revoked-60'});
}
// The refusal of a protected good record comes after the evaluation time and before the other faults of later records.
row('signer-noRevocation-protected-good-late-good-evaluated-before', 'lta', ['late-good'], 'REJECTED CADES_LT_EVALUATION_TIME', {signer: 'noRevocation', evaluatedMinutes: 150});
row('signer-noRevocation-protected-good-later-good-no-receipt', 'lta', ['later-good'], NO_REVOCATION, {signer: 'noRevocation', unknown: ['later-good']});
row('signer-noRevocation-protected-good-late-good-other-responder', 'lta', ['late-other-good'], NO_REVOCATION, {signer: 'noRevocation'});
row('signer-noRevocation-protected-good-unproven', 'lta', [], NO_REVOCATION, {signer: 'noRevocation', unproven: true});
// A critical freshestCRL is refused on a signer before its status is read.
for (const record of ['ca-good', 'ca-good-short']) row(`signer-freshest-${record}`, 'lt', [record], 'UNSUPPORTED SIGNER_CRITICAL_EXTENSION_UNSUPPORTED', {signer: 'freshest'});
const AFTER = 'REJECTED OCSP_THIS_UPDATE_AFTER_PRODUCED';
// A record after the archive timestamp only checks the others for a conflict, and its thisUpdate is not compared with its producedAt.
const LATER = {good: LTA, unknown: LTA, 'revoked-15': REVOKED, 'revoked-60': LTA};
const EVALUATION = 'REJECTED CADES_LT_EVALUATION_TIME', STATED = ['REJECTED CADES_LT_STATUS_RECEIPT', EVALUATION, EVALUATION, 'REJECTED CADES_LT_RESPONDER_PROOF'];
const LATER_EDGE = {good: STATED, unknown: [LTA, EVALUATION, EVALUATION, LTA], 'revoked-15': STATED, 'revoked-60': STATED};
for (const status of ['good', 'unknown', 'revoked-15', 'revoked-60']) {
  row(`time-${status}`, 'lt', [`ca-${status}-after`], AFTER);
  row(`time-${status}-beside-good`, 'lt', ['ca-good', `ca-${status}-after`], AFTER);
  row(`time-${status}-later`, 'lta', [`ca-${status}-after`], LATER[status]);
  // Without a receipt, with an evaluation time before the response was made or between that and its thisUpdate, and by the other responder.
  row(`late-${status}`, 'lta', [`late-${status}`], LATER[status]);
  row(`late-${status}-no-receipt`, 'lta', [`late-${status}`], LATER_EDGE[status][0], {unknown: [`late-${status}`]});
  row(`late-${status}-evaluated-before`, 'lta', [`late-${status}`], LATER_EDGE[status][1], {evaluatedMinutes: 150});
  row(`late-${status}-evaluated-between`, 'lta', [`late-${status}`], LATER_EDGE[status][2], {evaluatedMinutes: 205});
  row(`late-${status}-other-responder`, 'lta', [`late-other-${status}`], LATER_EDGE[status][3]);
}
// The issuance of the responder is proven, or open because the key of a required cosigner is missing (unproven).
row('protected-time-good', 'lta', [], AFTER, {document: 'lta-good-after'});
row('protected-time-good-unproven', 'lta', [], 'INDETERMINATE MTC_COSIGNER_KEY_UNAVAILABLE', {document: 'lta-good-after', unproven: true});
row('protected-good-unproven', 'lta', [], 'INDETERMINATE MTC_COSIGNER_KEY_UNAVAILABLE', {unproven: true});
// Direct calls. ers: the evidence record, whose two tokens the caller supplies with the CA certificates of cas; a positive result names the
// minute of the latest record that counts for the evaluation time.
const evidence = (id, cas, record, outcome) => cases.push({id: `evidence-${id}`, entry: 'ers', cas, records: [record],
  expected: {none: 'BOUND_CLAIMS latest none', good: 'BOUND_CLAIMS latest 100', 'revoked-40': TSA_REVOKED, 'revoked-95': 'INDETERMINATE ARCHIVE_TSA_REVOCATION_OVERLAP'}[outcome] ?? outcome});
for (const [a, b] of PAIRS) for (const status of ['good', 'revoked-40', 'revoked-95'])
  evidence(`${a}-${b}-${status}`, [a, b], `tsa-ocsp-${status}`, a === 'open' || b === 'open' ? status : 'none');
for (const fault of Object.keys(FAULTS)) faultRows(fault, (id, a, b, record, outcome) => evidence(id, [a, b], record, outcome));
for (const [a, b] of PAIRS) for (const status of ['good', 'revoked-40', 'revoked-95'])
  evidence(`two-delegates-${a}-${b}-${status}`, [a, b], `tsa-ocsp-two-${status}`, a === 'open' && b === 'open' ? AMBIGUOUS : status);
// chain: the archive TSA status step; signature and record are entries, archive the entries that archive timestamps used, unused those
// that none used. The result: the statuses of the signature timestamp and of each archive timestamp, the failure, whether the evidence
// record stands, and the minute of the latest record. The certificate lateTime is read and holds the status open unless a revocation
// is shown; a record is read when any entry of the TSA pins open or lateTime.
const chainExpected = ({signature, archive = [], record, unused = []}, status) => {
  const late = signature === 'lateTime', read = late || [signature, ...archive, record, ...unused].includes('open'), quiet = late ? 'UNREAD_RECORD' : null;
  const at = {good: [QUIET, QUIET], 'revoked-40': [LATER_REVOKED, 'REVOKED'], 'revoked-95': [LATER_REVOKED, LATER_REVOKED]}[read ? status : 'good'];
  const refused = read && status === 'revoked-40' && (archive.length > 0 || record !== undefined);
  return `${[signature === 'other' ? QUIET : quiet ?? at[0], ...archive.map(() => at[1] === 'REVOKED' ? at[1] : quiet ?? at[1])].join('/')} ${
    refused ? TSA_REVOKED : late ? 'INDETERMINATE DER_MALFORMED' : 'none'} ${record !== undefined && (refused || late) ? 'falls' : 'stands'} latest ${read ? 100 : 'none'}`;
};
for (const [id, entries] of Object.entries({
  'record-open': {signature: 'excluding', record: 'open'}, 'record-excluding': {signature: 'open', record: 'excluding'},
  'record-open-archive': {signature: 'excluding', archive: ['excluding'], record: 'open'},
  'record-excluding-archive': {signature: 'excluding', archive: ['open'], record: 'excluding'},
  'two-used': {signature: 'excluding', archive: ['excluding', 'open']}, 'two-used-other-order': {signature: 'excluding', archive: ['open', 'excluding']},
  'late-signature': {signature: 'lateTime', archive: ['open']}, 'late-signature-excluding': {signature: 'lateTime', archive: ['excluding']},
  // Three certificates, of which one shows the revocation, in each of the three places.
  'three-signature': {signature: 'open', archive: ['excluding'], record: 'excludingToo'},
  'three-archive': {signature: 'excluding', archive: ['open'], record: 'excludingToo'},
  'three-record': {signature: 'excluding', archive: ['excludingToo'], record: 'open'},
  'none-reads': {signature: 'excluding', archive: ['excluding'], record: 'excluding'},
  // An unused entry beside each kind of entry, beside an archive TSA that did not make the signature timestamp, and one that cannot be read.
  'unused-signature': {signature: 'excluding', unused: ['open']}, 'unused-two-used': {signature: 'excluding', archive: ['excluding', 'excludingToo'], unused: ['open']},
  'unused-record': {signature: 'excluding', record: 'excluding', unused: ['open']}, 'unused-archive-record': {signature: 'excluding', archive: ['excluding'], record: 'excludingToo', unused: ['open']},
  'unused-own-tsa': {signature: 'other', archive: ['excluding'], unused: ['open']}, 'two-used-own-tsa': {signature: 'other', archive: ['excluding', 'open']},
  'unused-unreadable': {signature: 'open', archive: ['excluding'], record: 'excluding', unused: ['unreadable']},
  'unused-unreadable-none-reads': {signature: 'excluding', archive: ['excluding'], record: 'excluding', unused: ['unreadable']}}))
  for (const status of ['good', 'revoked-40', 'revoked-95'])
    cases.push({id: `chain-${id}-${status}`, entry: 'chain', ...entries, records: [`tsa-ocsp-${status}`], expected: chainExpected(entries, status)});
// The first certificate has another key; of the others that of the accepted entry is read before that of the unused one.
for (const [accepted, unused, code] of [['noCrlSign', 'ended', 'CRL_SIGNING_KEY_USAGE'], ['ended', 'noCrlSign', 'CRL_SIGNER_PRIVATE_KEY_USAGE']]) {
  const order = {entry: 'chain', unused: [unused], records: ['tsa-crl-revoked-40']};
  cases.push({id: `chain-order-${accepted}-${unused}`, ...order, signature: accepted, archive: ['foreign'], expected: `UNREAD_RECORD/UNREAD_RECORD INDETERMINATE ${code} stands latest 100`},
    {id: `chain-order-own-tsa-${accepted}-${unused}`, ...order, signature: 'other', archive: ['foreign', accepted], expected: `${QUIET}/UNREAD_RECORD/UNREAD_RECORD INDETERMINATE ${code} stands latest 100`});
}
// The CRL of the other CA lists a serial number that both TSA certificates have.
cases.push({id: 'chain-other-crl-revoked-40', entry: 'chain', signature: 'other', archive: ['open'], record: 'open', records: ['other-crl-revoked-40'],
  expected: `${LATER_REVOKED}/${QUIET} none stands latest 100`});

// The rows of crl-content. codes: the code of each CRL under the certificates open, noCrlSign and ended; null for a CRL without effect.
// first: the certificate a CRL is read under first, whose code stands. Only a CRL that open reads and finds out of its scope gives no time.
const CERTS = ['open', 'noCrlSign', 'ended'], KEYS = {noCrlSign: 'CRL_SIGNING_KEY_USAGE', ended: 'CRL_SIGNER_PRIVATE_KEY_USAGE'};
const contentCode = (record, first) => record === 'referrals-listed' ? first === 'open' ? null : KEYS[first] : contents[record].code === null ? null : first === 'open' ? contents[record].code : KEYS[first];
const contentRows = () => {
  const three = CERTS.flatMap(a => CERTS.map(b => [a, b])), rows = [];
  const open = code => `INDETERMINATE ${code}`, some = ['plain', 'unknown', 'unknown-noncritical', 'referrals', 'attributes', 'unknown-listed'];
  for (const record of some) for (const [signature, archive] of three) {
    const code = contentCode(record, archive), tsa = {signature, archive};
    rows.push({id: `document-${record}-${signature}-${archive}`, signer: 'clean', level: 'lta', records: [`content-${record}`], tsa, document: 'lta',
      formats: Object.keys(formats), expected: code === null ? LTA : open(code)});
  }
  for (const record of ['plain', 'unknown', 'unknown-listed']) for (const [signature, archive] of three) {
    const code = contentCode(record, archive);
    rows.push({id: `ers-document-${record}-${signature}-${archive}`, signer: 'clean', level: 'ers', records: [], tsa: {signature, archive}, document: `ers-${record}`,
      formats: ['cades'], expected: code === null ? `ERS_BOUND_CLAIMS ${QUIET}` : open(code)});
    rows.push({id: `evidence-${record}-${signature}-${archive}`, entry: 'ers', cas: [signature, archive], records: [`content-${record}`],
      expected: contentCode(record, signature) === null ? 'BOUND_CLAIMS latest 100' : open(contentCode(record, signature))});
  }
  const chain = (id, record, entries, first) => {
    const code = contentCode(record, first), status = code === null ? QUIET : 'UNREAD_RECORD', timeless = contents[record].timeless && first === 'open';
    rows.push({id: `chain-${id}-${record}`, entry: 'chain', ...entries, records: [`content-${record}`],
      expected: `${[status, ...entries.archive.map(() => status)].join('/')} ${code === null ? 'none' : open(code)} stands latest ${timeless ? 'none' : 100}`});
  };
  // Two certificates, open of the archive entry first: a CRL out of the scope of the TSA gives no time, whatever the second one is.
  for (const record of [...Object.keys(contents).filter(id => contents[id].timeless), 'future', 'unknown']) for (const cert of ['noCrlSign', 'ended'])
    chain(`${cert}-open`, record, {signature: cert, archive: ['open']}, 'open');
  // Every CRL under one certificate, and some with an archive entry that no archive timestamp used.
  for (const record of Object.keys(contents)) for (const cert of CERTS) chain(cert, record, {signature: cert, archive: [cert]}, cert);
  for (const record of ['plain', 'unknown', 'unknown-listed']) for (const [used, unused] of three)
    if (used !== unused) chain(`${used}-unused-${unused}`, record, {signature: used, archive: [used], unused: [unused]}, used);
  return rows;
};
// The rows of passed-over-crls: one group for each place of the reference code that may pass a CRL over, or go on with another record after it.
// Each CRL exists with four contents: clean, with an unknown critical extension, and with an entry about another certificate that has one or cannot be read.
if (PASSED) {
  const uriScope = text => extension('2.5.29.28', seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'latin1')))))), groups = (id, ...fields) => extension(id, seq(seq(...fields)));
  const CONTENTS = ['clean', 'unknown', 'entry', 'broken'], REMOVE = 8, OTHER_ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.18'));
  const kindsOf = by => ({complete: {}, referrals: {ext: [extension('2.5.29.45', seq(tlv(0xa0, by.name)))]}, attributes: {ext: [scope('8501ff')]}, 'attribute-authorities': {ext: [extension('2.5.29.63', seq())]},
    authorities: {ext: [scope('8201ff')]}, indirect: {ext: [scope('8401ff')]}, reasons: {ext: [extension('2.5.29.28', seq(hex('83020640')))]}, 'other-point': {ext: [uriScope('http://other.example/other.crl')]},
    delta: {ext: [extension('2.5.29.27', integer(1))]}, 'delta-removed': {ext: [extension('2.5.29.27', integer(1))], reason: REMOVE}, removed: {reason: REMOVE},
    future: {when: 200}, 'time-order': {next: time(at(by.at))}, 'no-next': {next: null}, algorithm: {inner: OTHER_ALGORITHM}, 'other-name': {name: name('Status rules documents another CA')},
    'other-key': {key: otherKey}, 'other-name-and-key': {name: name('Status rules documents another CA'), key: otherKey},
    'crl-scope': {ext: [extension('2.5.29.44', seq(seq()))]}, groups: {ext: [groups('2.5.29.59', tlv(0xa3, seq(tlv(0x80, hex('03e7')), tlv(0x81, hex('03e8')))))]},
    'groups-modulus': {ext: [groups('2.5.29.59', tlv(0xa3, seq(tlv(0x80, hex('01')), integer(2))))]},
    'to-be-modulus': {ext: [groups('2.5.29.58', time(at(150)), tlv(0xa1, tlv(0x80, hex('01')), integer(2)))]}});
  const make = (by, kind, content, {listed = null, reason = SUPERSEDED, number = 1, ext = []} = {}) => {
    const k = kindsOf(by)[kind], other = content === 'broken' ? seq(integer(999)) : seq(integer(999), time(at(k.when ?? by.at - 85)),
      seq(extension('2.5.29.21', reasonCode(k.reason ?? SUPERSEDED), false), ...(content === 'entry' ? [UNKNOWN()] : [])));
    const list = listed === null ? [] : [seq(integer(listed), time(at(by.at - 85)), seq(extension('2.5.29.21', reasonCode(reason), false)))];
    return signed(seq(integer(1), k.inner ?? ALGORITHM, k.name ?? by.name, time(at(by.at)), ...(k.next === null ? [] : [k.next ?? time(at(by.at) + WEEK)]), seq(...list, other),
      tlv(0xa0, seq(extension('2.5.29.20', integer(number), false), ...(k.ext ?? []), ...ext, ...(content === 'unknown' ? [UNKNOWN()] : [])))), k.key ?? by.key);
  };
  const records = {}, rows = [], add = (id, bytes) => { records[id] = bytes; return id; };
  const both = (id, good) => [[id, [id]], [`${id}-and-good`, [id, good]], [`good-and-${id}`, [good, id]]];
  // later: CRLs of the CA of the signing certificate after the archive timestamp. The certificate bare names no distribution point, noRevocation has noRevAvail.
  const mtcCa = {name: caName, key: caKey, at: 100};
  const later = {clean: Object.keys(kindsOf(mtcCa)), bare: ['complete', 'referrals', 'authorities', 'delta', 'future', 'other-key'], noRevocation: ['complete', 'referrals', 'authorities', 'delta', 'future', 'other-key']};
  for (const kind of later.clean) for (const content of CONTENTS) add(`mtc-${kind}-${content}`, make(mtcCa, kind, content));
  for (const [signer, kinds] of Object.entries(later)) for (const kind of kinds) for (const content of CONTENTS) for (const [id, list] of both(`mtc-${kind}-${content}`, 'mtc-complete-clean')) {
    if (id.includes('good') && (signer !== 'clean' || id.includes('mtc-complete-clean'))) continue;
    rows.push({id: `later-${signer}-${id}`, group: 'later', branch: `${signer} ${kind}`, content, signer, level: 'lta', records: list, tsa: {signature: 'open', archive: 'open'},
      document: signer === 'clean' ? 'lta' : 'lta-revoked-60', formats: Object.keys(formats)});
  }
  // The same with a landmark-relative signing certificate.
  for (const kind of later.bare) for (const content of CONTENTS) rows.push({id: `later-relative-mtc-${kind}-${content}`, group: 'later', branch: `relative ${kind}`, content, signer: 'relative', relative: true, level: 'lta',
    records: [`mtc-${kind}-${content}`], tsa: {signature: 'open', archive: 'open'}, document: 'lta', formats: Object.keys(formats)});
  // paired: a base CRL and its delta, both protected, one of them with the content.
  const early = {name: caName, key: caKey, at: 0}, soon = {name: caName, key: caKey, at: 5}, base = [extension('2.5.29.27', integer(1))];
  add('base-clean', make(early, 'complete', 'clean'));
  add('pair-delta-clean', make(soon, 'complete', 'clean', {number: 2, ext: base}));
  for (const content of CONTENTS) {
    add(`base-${content}`, make(early, 'complete', content));
    add(`pair-delta-${content}`, make(soon, 'complete', content, {number: 2, ext: base}));
    for (const [part, list] of [['base', [`base-${content}`, 'pair-delta-clean']], ['delta', ['base-clean', `pair-delta-${content}`]], ['base alone', [`base-${content}`]]])
      rows.push({id: `paired-${part.replace(' ', '-')}-${content}`, group: 'paired', branch: part, content, signer: 'delta', deltaPoint: true, level: 'lt', records: list, tsa: {signature: 'open', archive: 'open'},
        document: 'lt', formats: Object.keys(formats)});
    if (content === 'broken') rows.push({id: 'paired-delta-extensions-broken', group: 'paired', branch: 'delta whose extensions cannot be read', content, signer: 'delta', deltaPoint: true, level: 'lt',
      records: ['base-clean', add('pair-delta-twice', make(soon, 'complete', 'clean', {number: 2, ext: [...base, ...base]}))], tsa: {signature: 'open', archive: 'open'}, document: 'lt', formats: Object.keys(formats)});
    rows.push({id: `protected-no-revocation-${content}`, group: 'paired', branch: 'protected CRL about noRevocation', content, signer: 'noRevocation', level: 'lt', records: [`base-${content}`],
      tsa: {signature: 'open', archive: 'open'}, document: 'lt', formats: Object.keys(formats)});
  }
  // archive: CRLs of the CA of the TSA, read under the certificates in cas; other-key is a CRL that no reading verifies.
  const tsaCa = {name: issuerName, key: issuerKey, at: 100}, rolledKey = key(), rolledTo = {name: issuerName, key: rolledKey, at: 100};
  for (const kind of Object.keys(kindsOf(tsaCa))) for (const content of CONTENTS) add(`tsa-${kind}-${content}`, make(tsaCa, kind, content));
  const under = [...Object.keys(kindsOf(tsaCa)).map(kind => [kind, 'open']), ...['noCrlSign', 'ended', 'past', 'unreadable'].map(cert => ['complete', cert])];
  for (const [kind, cert] of under) for (const content of CONTENTS) for (const [id, list] of both(`tsa-${kind}-${content}`, 'tsa-complete-clean')) {
    if (id.includes('good') && (cert !== 'open' || id.includes('tsa-complete-clean'))) continue;
    const row = {group: 'archive', branch: `${kind} under ${cert}`, content, records: list};
    rows.push({id: `archive-${cert}-${id}`, ...row, entry: 'chain', signature: cert, archive: [cert]});
    if (['open', 'noCrlSign', 'ended'].includes(cert)) rows.push({id: `archive-document-${cert}-${id}`, ...row, signer: 'clean', level: 'lta', tsa: {signature: cert, archive: cert}, document: 'lta', formats: Object.keys(formats)});
  }
  for (const content of CONTENTS) rows.push({id: `archive-unused-unreadable-${content}`, group: 'archive', branch: 'unused certificate that cannot be read', content, entry: 'chain', signature: 'open', archive: ['open'],
    unused: ['unreadable'], records: [`tsa-other-key-${content}`]});
  // rolled: the same step with a new key of the CA of the TSA, with and without cRLSign.
  const plain = certify(11, issuerName, issuerKey, issuerName, issuerKey, CA), rolled = {rolled: certify(12, issuerName, issuerKey, issuerName, rolledKey, CA),
    'rolled-no-crl-sign': certify(13, issuerName, issuerKey, issuerName, rolledKey, [CA[0], keyUsage(0x84, 2)])};
  for (const kind of ['complete', 'referrals', 'authorities', 'other-name', 'future']) for (const content of CONTENTS) {
    add(`rolled-${kind}-${content}`, make(rolledTo, kind, content));
    for (const signer of Object.keys(rolled)) rows.push({id: `${signer}-${kind}-${content}`, group: 'rolled', branch: `${kind} under ${signer}`, content, entry: 'rolled', signer, records: [`rolled-${kind}-${content}`]});
  }
  // delegate: a response about the TSA by a delegate without id-pkix-ocsp-nocheck, whose status only a CRL shows.
  const plainDelegate = (serial, ext = []) => certify(serial, issuerName, issuerKey, delegateName, delegateKey, [extension('2.5.29.19', seq()), ...responderExtensions.slice(0, 2), ...ext]);
  const pointed = plainDelegate(3814, [crlPoints]);
  ocsps['tsa-ocsp-checked-revoked-40'] = ocsp(100, revoked(40), delegateName, delegateKey, [pointed], signatureTsa);
  for (const kind of ['complete', 'referrals', 'authorities', 'other-key']) for (const content of CONTENTS) for (const [id, list] of both(`tsa-${kind}-${content}`, 'tsa-complete-clean'))
    rows.push({id: `delegate-${id}`, group: 'delegate', branch: kind, content, entry: 'chain', signature: 'open', archive: ['open'], records: ['tsa-ocsp-checked-revoked-40', ...list]});
  for (const content of CONTENTS) add(`tsa-lists-delegate-${content}`, make(tsaCa, 'complete', content, {listed: 3814, reason: 1}));
  for (const content of CONTENTS) for (const [id, list] of both(`tsa-lists-delegate-${content}`, 'tsa-complete-clean'))
    rows.push({id: `delegate-${id}`, group: 'delegate', branch: 'lists the delegate', content, entry: 'chain', signature: 'open', archive: ['open'], records: ['tsa-ocsp-checked-revoked-40', ...list]});
  // history: publication heads with the CRL alone and beside a good one. The targets of the CA of the TSA are ordinary certificates.
  const ordinary = {name: issuerName, key: issuerKey, at: 100}, shortValidity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(stampText(at(99)).slice(2), 'latin1')));
  const targetOf = (serial, more, validity = VALIDITY) => signed(seq(VERSION, integer(serial), ALGORITHM, issuerName, validity, signerName, signerKey.spki, tlv(0xa3, seq(keyUsage(0x80, 7), ...more))), issuerKey);
  const targets = {ordinary: targetOf(700, [crlPoints, extension('2.5.29.46', seq(seq(point)), false)]), short: targetOf(701, [crlPoints], shortValidity),
    fresh: targetOf(702, [crlPoints, extension('2.5.29.46', seq(seq(point)))]), 'no-revocation': targetOf(703, [extension('2.5.29.56', hex('0500'), false)]),
    // Its distribution point names an indirect CRL issuer.
    indirect: targetOf(704, [extension('2.5.29.31', seq(seq(point, tlv(0xa2, tlv(0xa4, name('Status rules documents CRL issuer'))))), false)])};
  const crlIssuer = {name: name('Status rules documents CRL issuer'), key: rolledKey, at: 100}, crlIssuerDer = certify(705, issuerName, issuerKey, crlIssuer.name, rolledKey, [keyUsage(0x02, 1)]);
  const indirectScope = [extension('2.5.29.28', seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'latin1')))), hex('8401ff')))];
  // The name of the CA in a TeletexString with an octet above 0x7f cannot be compared.
  const formName = Buffer.from(issuerName), text = formName.findIndex((octet, i) => octet === 0x0c && i > 8);
  formName[text] = 0x14;
  formName[text + 5] = 0xe9;
  for (const content of CONTENTS) for (const [id, k] of [['name-form', issuerKey], ['name-form-other-key', otherKey]]) add(`tsa-${id}-${content}`, make({...ordinary, name: formName, key: k}, 'complete', content));
  for (const kind of ['complete', 'other-name', 'delta', 'future']) for (const content of CONTENTS) add(`indirect-${kind}-${content}`, make(crlIssuer, kind, content, {ext: indirectScope}));
  const heads = {}, logKey = key(), monitorKey = key(), logId = 'passed-over-crls-log', monitorId = 'passed-over-crls-monitor';
  const head = entryIds => {
    const leaves = entryIds.map(id => sha256(hex('00'), records[id])), root = leaves.length === 1 ? leaves[0] : sha256(hex('01'), ...leaves);
    const record = (domain, value, k) => { const raw = Buffer.from(JSON.stringify(value), 'utf8');
      return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'latin1'), raw), k.privateKey).toString('base64')}}; };
    const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256: root.toString('hex'), issuedAt: at(EVALUATED)}, logKey);
    return {entryIds, anchor: {treeSize: 0, rootSha256: sha256(Buffer.alloc(0)).toString('hex')}, proofHex: '', head: published.item,
      monitor: record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: at(EVALUATED)}, monitorKey).item};
  };
  const history = (target, stem, kinds, signer) => {
    for (const kind of kinds) for (const content of CONTENTS) for (const [id, list] of both(`${stem}-${kind}-${content}`, `${stem === 'rolled' ? 'tsa' : stem}-complete-clean`)) {
      if (list[0] === list[1]) continue;
      heads[list.join('--')] ??= head(list);
      rows.push({id: `history-${target}${signer ? `-${signer}` : ''}-${id}`, group: 'history', branch: `${target}${signer ? ` with ${signer}` : ''}: ${stem} ${kind}`, content, entry: 'history', target, ...(signer ? {signer} : {}), head: list.join('--'), records: list});
    }
  };
  const LOGGED = ['complete', 'referrals', 'authorities', 'other-point', 'delta', 'future', 'other-name', 'other-key', 'other-name-and-key'];
  history('clean-signer', 'mtc', LOGGED);
  history('noRevocation-signer', 'mtc', ['complete', 'authorities']);
  history('ordinary', 'tsa', [...LOGGED, 'name-form', 'name-form-other-key']);
  history('ordinary', 'tsa', ['complete', 'other-name', 'other-key', 'name-form-other-key'], 'rolled');
  history('ordinary', 'rolled', ['complete', 'referrals', 'other-name'], 'rolled');
  for (const target of ['short', 'fresh', 'no-revocation']) history(target, 'tsa', ['complete', 'authorities']);
  history('indirect', 'indirect', ['complete', 'other-name', 'delta', 'future']);
  // The same for a target of the MTC CA, whose CRL issuer and its new key are certificates of that CA.
  const mtcIssuerName = name('Status rules documents MTC CRL issuer'), mtcIssuerKeys = [key(), key()], cRLSign = [keyUsage(0x02, 1)];
  targets['mtc-indirect'] = mtc(FIRST + 3n, signerName, signerKey, [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(point, tlv(0xa2, tlv(0xa4, mtcIssuerName)))), false)]);
  const mtcIssuers = Object.fromEntries(['mtc-crl-issuer', 'mtc-crl-issuer-new-key'].map((id, i) => [id, mtc(FIRST + 4n + BigInt(i), mtcIssuerName, mtcIssuerKeys[i], cRLSign)]));
  for (const [i, stem] of ['mtc-indirect', 'mtc-indirect-new-key'].entries()) for (const kind of ['complete', 'other-name', 'delta', 'future']) for (const content of CONTENTS)
    add(`${stem}-${kind}-${content}`, make({name: mtcIssuerName, key: mtcIssuerKeys[i], at: 100}, kind, content, {ext: indirectScope}));
  for (const stem of ['mtc-indirect', 'mtc-indirect-new-key']) history('mtc-indirect', stem, ['complete', 'other-name', 'delta', 'future'], stem === 'mtc-indirect' ? undefined : 'mtc-crl-issuer-new-key');
  // status: one direct call that reads two CRLs, or a CRL that shows the status of a delegate.
  const second = {...ordinary, at: 105}, some = flags => extension('2.5.29.28', seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'latin1')))), hex(flags)));
  for (const content of CONTENTS) {
    add(`ordinary-delta-${content}`, make(second, 'complete', content, {number: 2, ext: base}));
    add(`rolled-delta-${content}`, make({...second, key: rolledKey}, 'complete', content, {number: 2, ext: base}));
    add(`first-reasons-${content}`, make(ordinary, 'complete', content, {ext: [some('83020640')]}));
    add(`other-reasons-${content}`, make(ordinary, 'complete', content, {ext: [some('8303073f80')]}));
  }
  ocsps['ordinary-ocsp'] = ocsp(100, GOOD, delegateName, delegateKey, [pointed], {issuerName, issuerKey, serial: 700});
  ocsps['tsa-ocsp-pointed'] = ocsp(100, revoked(95), delegateName, delegateKey, [pointed], signatureTsa);
  const status = (id, branch, content, list, more = {}) => rows.push({id: `status-${id}-${content}`, group: 'status', branch, content, entry: 'status', target: 'ordinary', records: list, ...more});
  for (const content of CONTENTS) {
    const x = `tsa-complete-${content}`, clean = 'tsa-complete-clean';
    status('base', 'base of a pair', content, [x], {delta: 'ordinary-delta-clean'});
    status('delta', 'delta of a pair', content, [clean], {delta: `ordinary-delta-${content}`});
    status('rolled-delta', 'delta of the new key', content, [clean], {delta: `rolled-delta-${content}`, signer: 'rolled'});
    status('first-reasons', 'first reason part', content, [`first-reasons-${content}`], {part: 'other-reasons-clean'});
    status('other-reasons', 'second reason part', content, ['first-reasons-clean'], {part: `other-reasons-${content}`});
    status('responder', 'CRL about a delegate', content, ['ordinary-ocsp'], {responder: x});
    status('responder-authorities', 'CRL about a delegate, authorities', content, ['ordinary-ocsp'], {responder: `tsa-authorities-${content}`});
    status('responder-other-key', 'CRL about a delegate, another key', content, ['ordinary-ocsp'], {responder: `tsa-other-key-${content}`});
    for (const target of ['short', 'fresh', 'no-revocation']) status(target, `CRL about ${target}`, content, [x], {target});
  }
  // retirement: the CRL or the delta that shows the revocation of the TSA, and the CRL about the delegate of a response that shows it.
  const freshTsa = certify(3801, issuerName, issuerKey, name('Status rules documents signature TSA'), signatureTsa.own, [extension('2.5.29.19', seq()), keyUsage(0x80, 7),
    extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8'))), extension('2.5.29.46', seq(seq(point)), false)]);
  tsas.fresh = {...signatureTsa, tsa: freshTsa};
  const covered = Buffer.from('Status rules passed-over object\n', 'utf8'), response = seq(seq(integer(0)), token('fresh', covered, T, 'sha256'));
  const listed = {listed: 3801}, lists = by => content => make(by, 'complete', content, listed);
  for (const content of CONTENTS) {
    add(`tsa-revoked-${content}`, lists(tsaCa)(content));
    add(`rolled-revoked-${content}`, lists(rolledTo)(content));
    add(`revoked-delta-${content}`, make({...tsaCa, at: 105}, 'complete', content, {number: 2, ext: base, ...listed}));
    for (const [id, more] of Object.entries({complete: {crl: `tsa-revoked-${content}`}, rolled: {crl: `rolled-revoked-${content}`, signer: 'rolled'}, base: {crl: `tsa-complete-${content}`, delta: 'revoked-delta-clean'},
      delta: {crl: 'tsa-complete-clean', delta: `revoked-delta-${content}`}, responder: {ocsp: 'tsa-ocsp-pointed', responder: `tsa-complete-${content}`}}))
      rows.push({id: `retirement-${id}-${content}`, group: 'retirement', branch: id, content, entry: 'retirement', records: [], ...more});
  }
  // closure: the outer entries of retirement, one inventory and several monitors, or a chain of two inventories. The CRL is the retained status
  // record, whose bytes these entries bind and do not read, or it is in the evidence record that preserves the document.
  const inventoryKey = key(), archiveKey = key(), nextMonitor = key(), closureHead = head(['tsa-complete-clean']), CHECK = at(EVALUATED) + 600, evidences = {}, closures = {};
  heads.closure = closureHead;
  const evidenceStamp = token('archive', evidenceObject, at(ARCHIVED), 'sha256');
  for (const content of CONTENTS) evidences[content] = seq(integer(1), seq(hash.sha256[1]), tlv(0xa0, seq(oid('1.2.840.113549.1.9.16.2.24'), set(seq(tlv(0xa0, seq(records[`tsa-complete-${content}`])))))), seq(seq(seq(evidenceStamp))));
  const REQUIRED = {'authority-history': 'authority-history', document: 'original-document', 'document-signature': 'detached-signature', 'historical-status': 'historical-status', 'mtc-certificate': 'mtc-certificate',
    'preservation-evidence': 'preservation-evidence'};
  const original = x => cat(Buffer.from(x.rawBase64, 'base64'), Buffer.from(x.signatureBase64, 'base64'));
  const statement = (domain, value, k) => { const raw = Buffer.from(JSON.stringify(value), 'utf8'); return {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'latin1'), raw), k.privateKey).toString('base64')}; };
  for (const [place, stem] of [['status', 'the retained status record'], ['evidence', 'the evidence record']]) for (const content of CONTENTS) {
    const objects = {'authority-history': 'cades-document', document: 'evidence-object', 'document-signature': 'timestamp-response', 'historical-status': `record-tsa-complete-${place === 'status' ? content : 'clean'}`,
      'mtc-certificate': 'clean-signer', 'preservation-evidence': `evidence-${place === 'evidence' ? content : 'clean'}`};
    const bytesOf = {'authority-history': cadesDocument, document: evidenceObject, 'document-signature': response, 'historical-status': records[objects['historical-status'].slice(7)],
      'mtc-certificate': signers.clean, 'preservation-evidence': evidences[place === 'evidence' ? content : 'clean'],
      'publication-head': original(closureHead.head), 'monitor-observation': original(closureHead.monitor), 'consistency-proof': Buffer.alloc(0), 'log-entry:0': records['tsa-complete-clean']};
    const roles = {...REQUIRED, 'publication-head': 'publication-head', 'monitor-observation': 'monitor-observation', 'consistency-proof': 'consistency-proof', 'log-entry:0': 'publication-entry'};
    const items = Object.keys(roles).sort().map(id => ({id, role: roles[id], sha256: sha256(bytesOf[id]).toString('hex'), retainThrough: CHECK + WEEK}));
    const common = {profileId: 'documents:v1', issuerId: 'mtc-ca:status-rules', logId, retiredAt: at(EVALUATED), documentThrough: CHECK + WEEK};
    const headSha256 = sha256(Buffer.from(closureHead.head.rawBase64, 'base64')).toString('hex');
    const one = statement('MTC-DV-RETIREMENT-MANIFEST-v1\0', {version: 1, ...common, declaredAt: CHECK - 60, claimedFinalHeadSha256: headSha256, items}, inventoryKey);
    const link = (sequence, previous) => statement('MTC-DV-RETIREMENT-MANIFEST-v2\0', {version: 2, ...common, declaredAt: CHECK - 60 + sequence, claimedFinalHeadSha256: headSha256, sequence,
      previousInventorySha256: previous && sha256(Buffer.from(previous.rawBase64, 'base64')).toString('hex'), items}, inventoryKey);
    const start = link(0, null);
    closures[`${place}-${content}`] = {objects, manifest: one, chain: [start, link(1, start)],
      receipts: Object.fromEntries(items.map(x => [x.id, statement('MTC-DV-ARCHIVE-RETRIEVAL-v1\0', {version: 1, archiveId: 'archive:status-rules', itemId: x.id, sha256: x.sha256, observedAt: CHECK}, archiveKey)]))};
    for (const outer of ['monitors', 'chain']) rows.push({id: `closure-${outer}-${place}-${content}`, group: 'closure', branch: `${outer}: ${stem}`, content, entry: 'closure', outer, closure: `${place}-${content}`, records: []});
  }
  const closure = {checkAt: CHECK, secondMonitor: {monitorId: 'passed-over-crls-second-monitor', monitorPublicKeySpkiBase64: nextMonitor.spki.toString('base64')}, items: closures,
    policy: {profileId: 'documents:v1', issuerId: 'mtc-ca:status-rules', retiredAt: at(EVALUATED), documentThrough: CHECK + WEEK, archiveId: 'archive:status-rules', inventoryPublicKeySpkiBase64: inventoryKey.spki.toString('base64'),
      archivePublicKeySpkiBase64: archiveKey.spki.toString('base64'), publicationAnchor: closureHead.anchor, required: Object.entries(REQUIRED).map(([id, role]) => ({id, role}))}};
  const relative = {policy: landmarkSigner.policy, landmarkPublication: 'landmark', checkpoint: 'landmark-checkpoint', checkpointSignature: 'landmark-checkpoint-signature', rootHashHex: landmarkSigner.leaf.toString('hex')};
  const kept = {'cades-document': cadesDocument, responder, ca, tsa: signatureTsa.tsa, plain, ...rolled, ...mtcIssuers, landmark: landmarkSigner.landmark, 'landmark-checkpoint': landmarkSigner.checkpoint,
    'landmark-checkpoint-signature': landmarkSigner.signature, 'evidence-object': evidenceObject, ...Object.fromEntries(Object.entries(evidences).map(([id, der]) => [`evidence-${id}`, der])), 'crl-issuer': crlIssuerDer, 'pointed-delegate': pointed, 'fresh-tsa': freshTsa, 'timestamp-response': response, 'timestamp-covered': covered,
    ...Object.fromEntries(Object.entries(signers).map(([id, der]) => [`${id}-signer`, der])), ...targets,
    ...Object.fromEntries(['open', 'noCrlSign', 'ended', 'past', 'unreadable'].map(id => [`tsa-ca-${id}`, tsaCas[id]])),
    ...Object.fromEntries([...Object.entries(records), ...['responder-good', 'tsa-ocsp-checked-revoked-40', 'ordinary-ocsp', 'tsa-ocsp-pointed'].map(id => [id, ocsps[id]])].map(([id, bytes]) => [`record-${id}`, bytes]))};
  for (const r of rows) for (const f of r.formats ?? []) { const id = `${r.signer}-${r.tsa.signature}-${f}-${r.document}`; kept[id] = documents[id]; }
  const fixed = process.env.EXPECTED ? JSON.parse(readFileSync(process.env.EXPECTED, 'utf8')) : {};
  writeFileSync(OUTPUT, `${JSON.stringify({format: 'passed-over-crls-v1', sourceId: 'status-rules-documents-source', policyOid: POLICY, crlDistributionPoint: CRL_URI,
    times: {signatureTimestamp: T, evaluatedMinutes: EVALUATED}, mtcPolicy: policy, ocsp: ['responder-good', 'tsa-ocsp-checked-revoked-40', 'ordinary-ocsp', 'tsa-ocsp-pointed'],
    publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'), monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads, relative, closure,
    rows: rows.map(r => ({...r, expected: fixed[r.id] ?? null})),
    objects: Object.fromEntries(Object.entries(kept).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
  process.exit();
}
// The rows of later-crl-content: each kind of CRL with each content, alone and beside a good or a revoked CRL in both orders. All were issued at
// minute 100 and are read by their own code when their content has a fault; without one, only the kind complete makes a statement.
if (LATER_CONTENT) {
  const point = extension('2.5.29.28', seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from('http://other.example/other.crl', 'latin1'))))));
  const KINDS = {complete: [], referrals: [extension('2.5.29.45', seq(tlv(0xa0, caName)))], attributes: [scope('8501ff')], authorities: [scope('8201ff')], indirect: [scope('8401ff')],
    delta: [extension('2.5.29.27', integer(1))], 'other-point': [point], future: []};
  const MALFORMED_NUMBER = extension('2.5.29.20', hex('0402'), false), CONTENTS = {clean: [crlNumber], unknown: [crlNumber, UNKNOWN()], 'unknown-noncritical': [crlNumber, UNKNOWN(false)], malformed: [MALFORMED_NUMBER]};
  const laterCrl = (kind, extensions, listed, next = time(at(100) + WEEK)) => signed(seq(integer(1), ALGORITHM, caName, time(at(100)), next,
    seq(...[...(listed ? [[FIRST, 15]] : []), [999, kind === 'future' ? 200 : 15]].map(([serial, when]) => seq(integer(serial), time(at(when)), seq(extension('2.5.29.21', reasonCode(SUPERSEDED), false))))),
    tlv(0xa0, seq(...KINDS[kind], ...extensions))), caKey);
  const records = {}, rows = [], REFERRAL = 'UNSUPPORTED CRL_STATUS_REFERRAL_UNSUPPORTED', LIMITED = `UNSUPPORTED ${PARTITION}`;
  for (const kind of Object.keys(KINDS)) for (const [content, extensions] of Object.entries(CONTENTS)) records[`${kind}-${content}`] = laterCrl(kind, extensions, false);
  for (const kind of Object.keys(KINDS)) records[`${kind}-unknown-listed`] = laterCrl(kind, CONTENTS.unknown, true);
  // A flag written 00 beside a distribution point, and a nextUpdate with an octet above 0x7f.
  const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'latin1')))), flagged = text => extension('2.5.29.28', seq(uri(text), hex('810100')));
  const FORMS = {'other-point-scope-form': MALFORMED, 'future-scope-form': MALFORMED, 'delta-next-form': MALFORMED};
  records['other-point-scope-form'] = laterCrl('complete', [crlNumber, flagged('http://other.example/other.crl')], false);
  records['future-scope-form'] = laterCrl('future', [crlNumber, flagged(CRL_URI)], false);
  records['delta-next-form'] = laterCrl('delta', [crlNumber], false, lateNext);
  records['complete-clean-listed'] = laterCrl('complete', CONTENTS.clean, true);
  const own = (kind, content) => content === 'clean' || content === 'unknown-noncritical' ? LTA : ['attributes', 'authorities', 'indirect'].includes(kind) ? LIMITED
    : content === 'malformed' ? `REJECTED ${MALFORMED}` : kind === 'referrals' ? REFERRAL : `UNSUPPORTED ${CRITICAL}`;
  const later = (id, list, expected, more = {}) => rows.push({id, signer: 'clean', level: 'lta', records: list, tsa: {signature: 'open', archive: 'open'}, document: 'lta',
    formats: Object.keys(formats), expected, ...more});
  for (const kind of Object.keys(KINDS)) {
    for (const content of Object.keys(CONTENTS)) {
      const id = `${kind}-${content}`, good = kind === 'complete' && own(kind, content) === LTA;
      later(id, [id], own(kind, content));
      if (kind !== 'complete') later(`${id}-no-receipt`, [id], own(kind, content), {unknown: [id]});
      if (id !== 'complete-clean') for (const list of [[id, 'complete-clean'], ['complete-clean', id]]) later(list.join('-and-'), list, own(kind, content));
      for (const list of [[id, 'complete-clean-listed'], ['complete-clean-listed', id]]) later(list.join('-and-'), list, good ? CONFLICT : REVOKED);
    }
    later(`${kind}-unknown-listed`, [`${kind}-unknown-listed`], own(kind, 'unknown'));
  }
  for (const [id, code] of Object.entries(FORMS)) {
    for (const list of [[id], [id, 'complete-clean'], ['complete-clean', id]]) later(list.join('-and-'), list, `REJECTED ${code}`);
    for (const list of [[id, 'complete-clean-listed'], ['complete-clean-listed', id]]) later(list.join('-and-'), list, REVOKED);
  }
  // Faults of the form of a complete CRL or a delta CRL that lists the certificate it speaks about at minute 95, or does not list it: for the
  // signing certificate and for that of the TSA. The number 0 and an onlySomeReasons that can be read are no fault.
  const high = bytes => { const b = Buffer.from(bytes); b[b.length - 2] |= 0x80; return b; }, other = uri('http://other.example/other.crl'), idp = (...fields) => ({ext: [extension('2.5.29.28', seq(...fields))]});
  const FAULTS = {'next-byte': {next: high}, 'entry-byte': {entry: high}, 'expired-byte': {ext: [extension('2.5.29.60', high(time(at(-9000))), false)]},
    'flag-false': idp(hex('810100')), 'uri-byte': idp(uri('http://other.example/\u00e9.crl')), 'idp-empty': idp(), 'reasons-empty': idp(hex('8300')), 'reasons-padded': idp(hex('83020701')), 'point-broken': idp(hex('a002a005')),
    'reasons-twice': idp(hex('83020640'), hex('8300')), 'point-twice': idp(other, other), 'reasons-before-point': idp(hex('83020640'), other), 'user-and-ca': idp(hex('8101ff'), hex('8201ff')),
    'name-tag': idp(tlv(0xa0, tlv(0xa0, tlv(0x8e, Buffer.from('http://other.example/other.crl'))))), 'other-name-form': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, hex('3000'))))), 'other-name-short': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'))))), 'other-name-value': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'), hex('0500'))))), 'directory-name-rdn': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(hex('0500')))))), 'directory-name-attribute': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(set(seq(oid('2.5.4.3')))))))), 'directory-name-rdn-sequence': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(seq(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from('Other'))))))))), 'other-name-third': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'), tlv(0xa0, hex('0500')), hex('0500'))))), 'other-name-value-tag': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'), tlv(0xa1, hex('0500')))))), 'directory-name-second-rdn': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from('Other')))), hex('0500')))))), 'directory-name-second-attribute': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from('Other'))), seq(oid('2.5.4.10')))))))),
    'directory-name-type': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(set(seq(integer(1), tlv(0x0c, Buffer.from('Other'))))))))), 'directory-name-attribute-set': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(set(tlv(0x31, oid('2.5.4.3'), tlv(0x0c, Buffer.from('Other'))))))))), 'other-name-type': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, integer(1), tlv(0xa0, hex('0500')))))), 'other-name-no-value': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'), tlv(0xa0))))), 'directory-name-empty-rdn': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, seq(set()))))), 'other-name-values': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'), tlv(0xa0, hex('05000500')))))), 'directory-name-form': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, hex('0500'))))), 'relative-name-form': idp(tlv(0xa0, tlv(0xa1, seq(oid('2.5.4.3'))))),
    'number-negative': {number: hex('0201ff')}};
  const SOUND = {'other-name': idp(tlv(0xa0, tlv(0xa0, tlv(0xa0, oid('1.2.3.4'), tlv(0xa0, hex('0500')))))), 'directory-name': idp(tlv(0xa0, tlv(0xa0, tlv(0xa4, issuerName)))), 'relative-name': idp(tlv(0xa0, tlv(0xa1, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from('point')))))), reasons: idp(hex('83020640')), 'number-long': {number: tlv(0x02, Buffer.alloc(20, 1))}, 'delta-zero': {base: hex('020100')}};
  const formCrl = (by, {next = b => b, entry = b => b, ext = [], number = integer(2), base = null}, delta, target) => signed(seq(integer(1), ALGORITHM, by.name, time(at(100)), next(time(at(100) + WEEK)),
    seq(...(target === null ? [] : [seq(integer(target), time(at(95)), seq(extension('2.5.29.21', reasonCode(SUPERSEDED), false)))]), seq(integer(999), entry(time(at(15))))),
    tlv(0xa0, seq(extension('2.5.29.20', number, false), ...(delta || base ? [extension('2.5.29.27', base ?? integer(1))] : []), ...ext))), by.key);
  const SIDES = {signer: [{name: caName, key: caKey}, FIRST], tsa: [{name: issuerName, key: issuerKey}, 3801]}, OPEN = `INDETERMINATE ${MALFORMED}`;
  const aboutTsa = (id, list, status, expected, seen = 100) => { rows.push({id: `chain-${id}`, entry: 'chain', signature: 'open', archive: ['open'], records: list, expected: `${status}/${status} ${expected} stands latest ${seen}`}); };
  for (const [side, [by, serial]] of Object.entries(SIDES)) for (const delta of [false, true]) for (const target of [null, serial]) for (const [fault, form] of Object.entries({...FAULTS, ...SOUND})) {
    if (fault === 'delta-zero' && delta) continue;
    const id = `${side}-${delta ? 'delta' : 'complete'}-${fault}-${target === null ? 'absent' : 'listed'}`, faulty = Object.hasOwn(FAULTS, fault), limited = fault === 'user-and-ca';
    records[id] = formCrl(by, form, delta, target);
    if (side === 'signer') {
      // A listing at minute 95 contradicts a good record of minute 100. The base number 0 is refused where the delta is read for its listing.
      // One limited to CA certificates is refused for its scope before its listing is read.
      const alone = limited ? LIMITED : faulty || (fault === 'delta-zero' && target !== null) ? `REJECTED ${MALFORMED}` : LTA;
      later(id, [id], alone);
      const beside = target === null || limited || ['delta-zero', 'number-negative'].includes(fault) ? alone : CONFLICT;
      if (!delta) for (const list of [[id, 'complete-clean'], ['complete-clean', id]]) later(list.join('-and-'), list, beside);
    } else {
      const unread = faulty || fault === 'delta-zero', open = limited ? `INDETERMINATE ${PARTITION}` : OPEN, status = unread ? 'UNREAD_RECORD' : target === null ? QUIET : LATER_REVOKED;
      aboutTsa(id, [id], status, unread ? open : 'none');
      if (!delta) later(`document-${id}`, [id], unread ? open : target === null ? LTA : LTA_AFTER);
    }
  }
  // The same faults in a CRL limited to certificates of another kind.
  for (const [kind, flag] of [['attributes', '8501ff'], ['authorities', '8201ff'], ['indirect', '8401ff']]) for (const [fault, fields] of Object.entries({'reasons-empty': [hex('8300')], 'point-broken': [hex('a002a005')], 'point-late': null,
    'user-too': kind === 'indirect' ? undefined : [hex('8101ff')], 'number-zero': [], 'flag-false': kind === 'authorities' ? undefined : [hex('810100')]})) {
    if (fields === undefined) continue;
    const parts = fields === null ? [hex(flag), other] : [...fields, hex(flag)].sort((x, y) => (x[0] & 0x1f) - (y[0] & 0x1f)), sound = fault === 'number-zero';
    for (const [side, [by]] of Object.entries(SIDES)) {
      const id = `${side}-${kind}-${fault}`;
      records[id] = formCrl(by, {...idp(...parts), ...(sound ? {number: hex('020100')} : {})}, false, null);
      if (side === 'signer') later(id, [id], sound ? LTA : LIMITED);
      else aboutTsa(id, [id], sound ? QUIET : 'UNREAD_RECORD', sound ? 'none' : `INDETERMINATE ${PARTITION}`, sound ? 'none' : 100);
    }
  }
  // A crlScope beside another limit: its statement is not evaluated, so the CRL is never passed over.
  for (const [kind, extensions] of Object.entries({referrals: [extension('2.5.29.45', seq(tlv(0xa0, caName)))], attributes: [scope('8501ff')], 'attribute-authorities': [extension('2.5.29.63', seq())], authorities: [scope('8201ff')]}))
    for (const [side, [by]] of Object.entries(SIDES)) {
      const id = `${side}-${kind}-crl-scope`, code = kind === 'referrals' ? REFERRAL.split(' ')[1] : PARTITION;
      records[id] = formCrl(by, {ext: [...extensions, extension('2.5.29.44', seq(seq()))]}, false, null);
      if (side === 'signer') later(id, [id], `UNSUPPORTED ${code}`); else aboutTsa(id, [id], 'UNREAD_RECORD', `INDETERMINATE ${code}`);
    }
  // The form of the scope extension of attribute authorities. Its last four fields have defaults, which are not written; a field of a later edition is not read.
  for (const [form, fields] of Object.entries({sound: [hex('840100')], 'sound-point-and-reasons': [other, hex('81020640'), hex('8201ff'), hex('830100'), hex('840100'), hex('850100')], 'indirect-default': [hex('820100')], 'users-default': [hex('8301ff')],
    'authorities-default': [hex('8401ff')], 'soa-default': [hex('8501ff')], 'reasons-empty': [hex('8100')], 'reasons-padded': [hex('81020701')], 'later-field': [hex('860100')], 'flag-constructed': [hex('a3023000')], order: [hex('840100'), hex('830100')],
    'point-byte': [uri('http://other.example/\u00e9.crl')], 'point-form': [hex('a002a005')]})) for (const [side, [by]] of Object.entries(SIDES)) {
    const id = `${side}-attribute-authorities-${form}`, faulty = !form.startsWith('sound');
    records[id] = formCrl(by, {ext: [extension('2.5.29.63', seq(...fields))]}, false, null);
    if (side === 'signer') later(id, [id], faulty ? LIMITED : LTA);
    else aboutTsa(id, [id], faulty ? 'UNREAD_RECORD' : QUIET, faulty ? `INDETERMINATE ${PARTITION}` : 'none', faulty ? 100 : 'none');
  }
  // Both scope extensions: the CRL covers public-key certificates too unless its issuingDistributionPoint is limited to attribute certificates (X.509 annex L.1), so
  // an entry with the serial number of the certificate leaves the status open. Alone, the second covers only a public-key certificate with sOAIdentifier.
  const AA = (...x) => extension('2.5.29.63', seq(...x)), USERS = scope('8101ff');
  const PAIRS = {'users-and-aa': [[USERS, AA()], true], 'aa-and-users': [[AA(), USERS], true], 'users-and-aa-without-users': [[USERS, AA(hex('830100'))], true], 'attributes-and-aa': [[scope('8501ff'), AA()], false],
    'aa-and-attributes': [[AA(), scope('8501ff')], false], 'aa-alone': [[AA()], false], 'aa-alone-without-soa': [[AA(hex('850100'))], false]};
  const listedCrl = (by, exts, target, when) => signed(seq(integer(1), ALGORITHM, by.name, time(at(100)), time(at(100) + WEEK),
    seq(...(when === null ? [] : [seq(integer(target), time(at(when)), seq(extension('2.5.29.21', reasonCode(1), false)))]), seq(integer(999), time(at(15)))), tlv(0xa0, seq(extension('2.5.29.20', integer(2), false), ...exts))), by.key);
  for (const [pair, [exts, covers]] of Object.entries(PAIRS)) for (const [when, minute] of Object.entries({absent: null, 'listed-15': 15, 'listed-95': 95})) for (const [side, [by, serial]] of Object.entries(SIDES)) {
    const id = `${side}-${pair}-${when}`, named = minute !== null;
    records[id] = listedCrl(by, exts, serial, minute);
    if (side === 'signer') {
      later(id, [id], covers && named ? LIMITED : LTA);
      if (pair.startsWith('aa-alone')) later(`soa-${id}`, [id], pair === 'aa-alone' && named ? LIMITED : LTA, {signer: 'soa'});
    } else {
      const about = (prefix, ca, open) => rows.push({id: `chain-${prefix}${id}`, entry: 'chain', signature: ca, archive: [ca], records: [id],
        expected: `${open ? 'UNREAD_RECORD/UNREAD_RECORD' : `${QUIET}/${QUIET}`} ${open ? `INDETERMINATE ${PARTITION}` : 'none'} stands latest ${open ? 100 : 'none'}`});
      about('', 'open', covers && named);
      if (pair.startsWith('aa-alone')) about('soa-', 'other', pair === 'aa-alone' && named);
    }
  }
  // A conflict of two records decides before the fault of a third one, wherever that stands.
  for (const third of ['signer-complete-idp-empty-absent', 'signer-attributes-reasons-empty', 'signer-complete-number-negative-listed']) for (const at of [0, 1, 2]) {
    const list = ['signer-complete-reasons-listed', 'complete-clean']; list.splice(at, 0, third);
    later(`conflict-${third}-${at}`, list, CONFLICT);
  }
  // OCSP responses of the CA and of an accepted delegate: revoked at minute 95, unknown, or about another certificate only, which does not decide, and revoked
  // at minute 15, which decides where the response can be read for it.
  const responses = [], NEXT = tlv(0xa0, time(at(20000))), list = (...e) => tlv(0xa1, seq(...e)), UNKNOWN_CODE = 'OCSP_CRITICAL_EXTENSION_UNSUPPORTED';
  const RESPONSES = {sound: {}, 'critical-response': {all: list(UNKNOWN())}, 'critical-own': {own: {ext: list(UNKNOWN())}}, 'critical-other': {other: {ext: list(UNKNOWN())}}, 'extensions-empty': {all: list()},
    'extensions-twice': {all: list(...[0, 1].map(() => extension('1.2.3.4', hex('0500'), false)))}, 'nonce-form': {all: list(extension('1.3.6.1.5.5.7.48.1.2', hex('0500'), false))}, 'other-extension': {other: {ext: list(seq(oid('1.2.3.4')))}},
    'other-status': {other: {status: hex('8300')}}, 'other-this-byte': {other: {update: high(time(at(100)))}}, 'other-next-byte': {other: {next: tlv(0xa0, high(time(at(20000))))}}, 'other-revoked-byte': {other: {status: tlv(0xa1, high(time(at(60))))}},
    'responder-form': {head: x => tlv(0xa1, hex('0500'))}, 'responder-tag': {head: x => tlv(0xa3, x.subarray(0))}, 'produced-byte': {at: high}, 'produced-cut': {at: t => tlv(0x18, t.subarray(2, t.length - 1))}, 'extra-field': {tail: [hex('0500')]},
    'own-next-byte': {own: {next: tlv(0xa0, high(time(at(20000))))}}, 'own-invalidity-byte': {own: {ext: list(extension('2.5.29.24', high(time(at(60))), false))}}};
  const DELEGATES = {signer: {name: responderName, key: responderKey, certs: []}, tsa: {name: delegateName, key: delegateKey, certs: [tlv(0xa0, seq(delegate))]}};
  for (const [side, [by, serial]] of Object.entries(SIDES)) for (const from of ['', 'delegate-']) for (const mode of ['revoked', 'revoked-15', 'unknown', 'other']) for (const [fault, form] of Object.entries(RESPONSES)) {
    const signer = from ? DELEGATES[side] : {...by, certs: []};
    if (mode === 'other' && form.own) continue;
    const single = (n, status, o = {}) => seq(seq(hash.sha256[1], octets(sha256(by.name)), octets(sha256(by.key.bits)), integer(n)), o.status ?? status, o.update ?? time(at(100)), o.next ?? NEXT, ...(o.ext ? [o.ext] : []));
    const same = x => x, data = seq((form.head ?? (x => tlv(0xa1, x)))(signer.name), (form.at ?? same)(time(at(100))), seq(...(mode === 'other' ? [] : [single(serial, mode === 'unknown' ? hex('8200') : tlv(0xa1, time(at(mode === 'revoked' ? 95 : 15)), tlv(0xa0, reasonCode(SUPERSEDED))), form.own)]), single(999, GOOD, form.other)), ...(form.all ? [form.all] : []), ...(form.tail ?? []));
    const id = `${side}-${from}response-${mode}-${fault}`, code = fault === 'sound' ? null : fault.startsWith('critical') ? UNKNOWN_CODE : fault === 'other-status' ? 'OCSP_STATUS_UNSUPPORTED' : fault === 'responder-tag' ? 'OCSP_RESPONDER_ID_UNSUPPORTED' : fault === 'produced-cut' ? 'DER_UNSUPPORTED' : MALFORMED, outer = ['responder-form', 'responder-tag', 'produced-byte', 'produced-cut', 'extra-field'].includes(fault), held = fault.endsWith('-byte') && !outer && mode === 'other';
    records[id] = seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, signer.key.privateKey)), ...signer.certs)))));
    responses.push(id);
    const read = code === null || (fault.endsWith('-byte') && !outer);
    if (mode === 'revoked-15' && read) {
      if (side === 'signer') later(id, [id], REVOKED); else rows.push({id: `chain-${id}`, entry: 'chain', signature: 'open', archive: ['open'], records: [id], expected: `REVOCATION_OVERLAP/REVOKED ${TSA_REVOKED} stands latest 100`});
      continue;
    }
    // The held time of another SingleResponse leaves a response without one for the certificate: its first refusal stands.
    if (side === 'signer' && mode === 'revoked') {
      // The revocation at minute 95 contradicts a good record of minute 100 where the response can be read for it, which an unknown critical
      // extension prevents.
      for (const pair of [[id, 'complete-clean'], ['complete-clean', id]]) later(pair.join('-and-'), pair, read ? CONFLICT : `${code === MALFORMED ? 'REJECTED' : 'UNSUPPORTED'} ${code}`);
    }
    if (side === 'signer') later(id, [id], code === null ? LTA : held ? 'REJECTED OCSP_TARGET_NOT_FOUND' : `${code === MALFORMED ? 'REJECTED' : 'UNSUPPORTED'} ${code}`);
    else aboutTsa(id, [id], code === null ? (mode === 'revoked' ? LATER_REVOKED : QUIET) : 'UNREAD_RECORD', code === null ? 'none' : `INDETERMINATE ${held ? 'OCSP_TARGET_NOT_FOUND' : code}`, code === null && mode === 'other' || fault.startsWith('produced-') || (outer && from && !fault.startsWith('responder-')) ? 'none' : 100);
  }
  // A response without a SingleResponse.
  for (const [side, [by]] of Object.entries(SIDES)) for (const [from, signer] of [['', {...by, certs: []}], ['delegate-', DELEGATES[side]]]) {
    const id = `${side}-${from}response-empty`, data = seq(tlv(0xa1, signer.name), time(at(100)), seq());
    records[id] = seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, signer.key.privateKey)), ...signer.certs)))));
    responses.push(id);
    if (side === 'signer') later(id, [id], 'REJECTED OCSP_EMPTY_RESPONSE'); else aboutTsa(id, [id], 'UNREAD_RECORD', 'INDETERMINATE OCSP_EMPTY_RESPONSE', 100);
  }
  // Responses of carried delegates with a fault of the fields before the list of responses, or after it. The delegate is judged as for a sound response, at producedAt or, where that
  // cannot be read, at the first moment at which it could sign, and the faulty response leaves the status open only where the sound one, first in each group, has an effect.
  // earliest: whether the delegate serves at that moment, sound: whether it does at minute 100; crl: the minute of the CRL that shows its status.
  {
    const role = responderExtensions.slice(0, 2), noCheck = responderExtensions[2], basic = extension('2.5.29.19', seq()), utc = m => tlv(0x17, Buffer.from(stampText(at(m)).slice(2), 'latin1'));
    const issue = (serial, extensions, {subject = delegateName, own = delegateKey, by = signatureTsa, validity = VALIDITY, spki = own.spki} = {}) =>
      signed(seq(VERSION, integer(serial), ALGORITHM, by.issuerName, validity, subject, spki, tlv(0xa3, seq(...extensions))), by.issuerKey);
    const statusCrl = (issued, serial, minute, reason, own = issuerKey) => signed(seq(integer(1), ALGORITHM, issuerName, time(at(issued)), time(at(issued) + WEEK),
      seq(seq(integer(serial), time(at(minute)), seq(extension('2.5.29.21', reasonCode(reason), false)))), tlv(0xa0, seq(extension('2.5.29.20', integer(1), false)))), own);
    const privateName = name('Status rules documents responder \ue000'), checked = issue(3830, [basic, ...role, crlPoints]), badPoint = generateKeyPairSync('ec', {namedCurve: 'P-256'}).publicKey.export({format: 'der', type: 'spki'});
    // The hybrid form of a point, which certificate() marks.
    badPoint[badPoint.length - 65] = 6 | badPoint[badPoint.length - 1] & 1;
    Object.assign(records, {'delegate-good': statusCrl(110, 999, 15, 4), 'delegate-revoked-50': statusCrl(110, 3830, 50, 4), 'delegate-revoked-105': statusCrl(110, 3830, 105, 4),
      'delegate-hold-50': statusCrl(110, 3830, 50, 6), 'delegate-good-90': statusCrl(90, 999, 15, 4), 'delegate-good-rollover': statusCrl(110, 999, 15, 4, rolloverKey)});
    const SERVES = {sound: true, earliest: true}, NEVER = {sound: false, earliest: false}, FIRST_ONLY = {sound: false, earliest: true};
    const KINDS = {'no-check': {certs: [delegate], ...SERVES}, 'crl-good': {certs: [checked], crl: 'delegate-good', at: 110, ...SERVES}, 'crl-revoked-before': {certs: [checked], crl: 'delegate-revoked-50', at: 110, ...FIRST_ONLY},
      'crl-revoked-after': {certs: [checked], crl: 'delegate-revoked-105', at: 110, ...SERVES}, 'crl-hold-before': {certs: [checked], crl: 'delegate-hold-50', at: 110, ...FIRST_ONLY},
      'crl-older': {certs: [checked], crl: 'delegate-good-90', at: 90, ...FIRST_ONLY}, 'no-crl': {certs: [checked], ...NEVER}, 'no-role': {certs: [issue(3831, [basic, role[0], noCheck])], ...NEVER},
      'other-ca': {certs: [issue(3832, [basic, ...responderExtensions], {by: otherTsa})], ...NEVER}, 'wrong-signature': {certs: [delegate], signer: otherKey, ...NEVER}, 'names-the-ca': {certs: [delegate], id: issuerName, ...NEVER},
      'ended-before': {certs: [issue(3833, [basic, ...responderExtensions], {validity: seq(utc(-1000), utc(50))})], ...FIRST_ONLY},
      // The certificate of the CA begins after the end of the delegate; producedAt is not compared with it.
      'renewed-ca': {certs: [issue(3838, [basic, ...responderExtensions], {validity: seq(utc(-1000), utc(50))})], ca: 'renewed', ...FIRST_ONLY},
      'renewed-ca-in-time': {certs: [issue(3838, [basic, ...responderExtensions], {validity: seq(utc(-1000), utc(50))})], ca: 'renewed', when: 40, states: ['revoked-15'], ...SERVES},
      // An admitted rollover signer whose certificate begins at minute 200 issued the delegate, which ends at minute 150.
      'later-rollover': {certs: [issue(3839, [basic, ...responderExtensions], {by: {issuerName, issuerKey: rolloverKey}, validity: seq(utc(-1000), utc(150))})], rollover: 'rollover-signer', ...SERVES},
      // The status of the delegate is in a CRL that only the rollover signer proves, so its time counts with the response alone.
      'rollover-crl': {certs: [issue(3840, [basic, ...role, crlPoints], {by: {issuerName, issuerKey: rolloverKey}})], crl: 'delegate-good-rollover', rollover: 'rollover-signer-valid', time: 110, ...SERVES},
      'key-period': {certs: [issue(3834, [basic, ...responderExtensions, extension('2.5.29.16', seq(tlv(0x80, Buffer.from(stampText(at(60)), 'latin1'))), false)])], ...SERVES},
      'marked-key': {certs: [issue(3835, [basic, ...responderExtensions], {spki: badPoint})], always: 'CERT_MALFORMED', silent: true}, 'name-form': {certs: [issue(3836, [basic, ...responderExtensions], {subject: privateName})], id: privateName, ca: 'named', always: 'RESPONDER_NAME_FORM_UNSUPPORTED'},
      'two-of-one-key': {certs: [delegate, secondDelegate], both: true, ...SERVES}, 'second-without-role': {certs: [issue(3837, [basic, role[0], noCheck]), delegate], ...SERVES}};
    // code, whether producedAt can be read, and whether the response gives its time.
    const FAULTY = {sound: {}, version: {code: 'OCSP_VERSION_UNSUPPORTED', first: [tlv(0xa0, integer(1))], readable: true}, 'responder-form': {code: MALFORMED, id: tlv(0xa1, hex('0500')), readable: true, gives: true},
      'version-and-responder': {code: 'OCSP_VERSION_UNSUPPORTED', first: [tlv(0xa0, integer(1))], id: tlv(0xa1, hex('0500')), readable: true}, 'produced-byte': {code: MALFORMED, at: high}, 'produced-cut': {code: 'DER_UNSUPPORTED', at: t => tlv(0x18, t.subarray(2, t.length - 1))}, 'extra-field': {code: MALFORMED, last: [hex('0500')], readable: true}, 'list-tag': {code: MALFORMED, list: x => { const b = Buffer.from(x); b[0] = 0x31; return b; }, readable: true, gives: true}};
    const STATES = {'revoked-95': tlv(0xa1, time(at(95)), tlv(0xa0, reasonCode(4))), 'revoked-15': tlv(0xa1, time(at(15)), tlv(0xa0, reasonCode(4))), good: hex('8000'), unknown: hex('8200'), other: null};
    const expected = (kind, fault, state, crlAt, otherAt) => {
      const f = FAULTY[fault], sound = fault === 'sound', known = Math.max(crlAt ?? -1, otherAt ?? -1), latest = given => [given ? kind.time ?? kind.when ?? 100 : -1, known].reduce((a, b) => Math.max(a, b));
      const say = (status, failure, given) => `${status} ${failure} stands latest ${latest(given) < 0 ? 'none' : latest(given)}`, open = (code, given) => say('UNREAD_RECORD/UNREAD_RECORD', `INDETERMINATE ${code}`, given);
      if (kind.always) return open(kind.always, !kind.silent && (sound || !!f.gives));
      if (!(sound || f.readable ? kind.sound : kind.earliest) || (kind.id === issuerName && !f.id)) return say(`${QUIET}/${QUIET}`, 'none', false);
      if (!sound) return open(f.code, !!f.gives);
      if (kind.both) return open('TSA_OCSP_RESPONDER', true);
      return state === 'revoked-15' ? say('REVOCATION_OVERLAP/REVOKED', TSA_REVOKED, true) : state === 'revoked-95' ? say(`${LATER_REVOKED}/${LATER_REVOKED}`, 'none', true) : say(`${QUIET}/${QUIET}`, 'none', state !== 'other');
    };
    for (const [k, kind] of Object.entries(KINDS)) for (const [fault, f] of Object.entries(FAULTY)) for (const state of k === 'no-check' ? Object.keys(STATES) : kind.states ?? ['revoked-95', 'revoked-15']) {
      const when = time(at(kind.when ?? 100));
      const single = (n, status) => seq(seq(hash.sha256[1], octets(sha256(issuerName)), octets(sha256(issuerKey.bits)), integer(n)), status, when, NEXT);
      const data = seq(...(f.first ?? []), f.id ?? tlv(0xa1, kind.id ?? delegateName), (f.at ?? (t => t))(when), (f.list ?? (x => x))(seq(...(state === 'other' ? [single(999, hex('8000'))] : [single(signatureTsa.serial, STATES[state])]))), ...(f.last ?? []));
      const id = `delegate-${k}-${state}-${fault}`, ca = kind.ca ?? 'open';
      records[id] = seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, (kind.signer ?? delegateKey).privateKey)), tlv(0xa0, seq(...kind.certs)))))));
      responses.push(id);
      const chain = (more, list, otherAt) => rows.push({id: `chain-${id}${more}`, entry: 'chain', signature: ca, archive: [ca], ...(kind.rollover ? {ocspSigner: kind.rollover} : {}), records: list, expected: expected(kind.id === issuerName && f.id ? {...kind, sound: true} : kind, fault, state, kind.at, otherAt)});
      chain('', [id, ...(kind.crl ? [kind.crl] : [])]);
      if (k !== 'no-check') continue;
      chain('-then-good', [id, 'tsa-ocsp-good'], 100);
      chain('-after-good', ['tsa-ocsp-good', id], 100);
      rows.push({id: `evidence-${id}`, entry: 'ers', cas: ['open', 'open'], records: [id], expected: fault !== 'sound' ? `INDETERMINATE ${f.code}` : state === 'revoked-15' ? TSA_REVOKED :
        state === 'revoked-95' ? 'INDETERMINATE ARCHIVE_TSA_REVOCATION_OVERLAP' : `BOUND_CLAIMS latest ${state === 'other' ? 'none' : 100}`});
    }
    records['tsa-ocsp-good'] = ocsps['tsa-ocsp-good'];
    responses.push('tsa-ocsp-good');
  }
  const rollover = signed(seq(VERSION, integer(13), ALGORITHM, issuerName, seq(tlv(0x17, Buffer.from(stampText(at(200)).slice(2), 'latin1')), tlv(0x17, Buffer.from('360101000000Z'))), issuerName, rolloverKey.spki, tlv(0xa3, seq(...CA))), issuerKey);
  const rolloverValid = certify(14, issuerName, issuerKey, issuerName, rolloverKey, CA);
  const named = certify(11, issuerName, issuerKey, issuerName, issuerKey, [...CA, extension('2.5.29.30', seq(tlv(0xa1, seq(tlv(0xa4, name('Status rules documents excluded'))))))]);
  // A responder that the caller did not give and that the response carries: its response cannot be assessed, also when its responderID cannot be read.
  for (const [id, head] of [['sound', tlv(0xa1, otherName)], ['responder-tag', tlv(0xa3, otherName)], ['responder-form', tlv(0xa1, hex('0500'))]]) {
    const data = seq(head, time(at(100)), seq(seq(seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(FIRST)), tlv(0xa1, time(at(15)), tlv(0xa0, reasonCode(SUPERSEDED))), time(at(100)), NEXT)));
    records[`unnamed-responder-${id}`] = seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, bits(sign(null, data, otherKey.privateKey)), tlv(0xa0, seq(unnamedResponder)))))));
    responses.push(`unnamed-responder-${id}`);
    later(`unnamed-responder-${id}`, [`unnamed-responder-${id}`], 'REJECTED CADES_LT_RESPONDER_PROOF');
  }
  const renewed = signed(seq(VERSION, integer(12), ALGORITHM, issuerName, seq(tlv(0x17, Buffer.from(stampText(at(60)).slice(2), 'latin1')), tlv(0x17, Buffer.from('360101000000Z'))), issuerName, issuerKey.spki, tlv(0xa3, seq(...CA))), issuerKey);
  const kept = {'tsa-ca-named': named, 'tsa-ca-renewed': renewed, 'rollover-signer': rollover, 'rollover-signer-valid': rolloverValid, 'evidence-record': evidenceRecord, 'evidence-object': evidenceObject, 'cades-document': cadesDocument, responder, ca, tsa: signatureTsa.tsa, 'clean-signer': signers.clean, 'soa-signer': signers.soa, 'tsa-ca-open': tsaCas.open,
    // The TSA certificate with sOAIdentifier, which only direct calls of the archive TSA step read, under the same CA certificate.
    'other-tsa': certify(3801, issuerName, issuerKey, name('Status rules documents TSA with sOAIdentifier'), signatureTsa.own, [extension('2.5.29.19', seq()), keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8'))), extension('2.5.29.50', hex('0500'), false)]), 'tsa-ca-other': tsaCas.open,
    'record-responder-good': ocsps['responder-good'], ...Object.fromEntries(Object.entries(records).map(([id, bytes]) => [`record-${id}`, bytes])),
    ...Object.fromEntries(['clean', 'soa'].flatMap(s => Object.keys(formats).map(f => [`${s}-open-${f}-lta`, documents[`${s}-open-${f}-lta`]])))};
  writeFileSync(OUTPUT, `${JSON.stringify({format: 'later-crl-content-v1', sourceId: 'status-rules-documents-source', policyOid: POLICY,
    crlDistributionPoint: CRL_URI, times: {signatureTimestamp: T, evaluatedMinutes: EVALUATED}, mtcPolicy: policy, ocsp: ['responder-good', ...responses], rows,
    objects: Object.fromEntries(Object.entries(kept).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
  process.exit();
}
if (CONTENT) {
  const kept = {'cades-document': cadesDocument, responder, ca, tsa: signatureTsa.tsa, 'evidence-object': evidenceObject, 'evidence-record': evidenceRecord,
    'clean-signer': signers.clean, ...Object.fromEntries(CERTS.map(id => [`tsa-ca-${id}`, tsaCas[id]])),
    ...Object.fromEntries(Object.entries({'responder-good': ocsps['responder-good'], ...Object.fromEntries(Object.entries(contents).map(([id, c]) => [`content-${id}`, c.crl]))})
      .map(([id, bytes]) => [`record-${id}`, bytes])),
    ...Object.fromEntries(Object.entries(documents).filter(([id]) => CERTS.some(c => Object.keys(formats).some(f => id === `clean-${c}-${f}-lta`)) || id.includes('-ers-content-'))
      .map(([id, bytes]) => [id.replace('-ers-content-', '-ers-'), bytes]))};
  writeFileSync(OUTPUT, `${JSON.stringify({format: 'crl-content-v1', sourceId: 'status-rules-documents-source', policyOid: POLICY,
    crlDistributionPoint: CRL_URI, times: {signatureTimestamp: T, evaluatedMinutes: EVALUATED}, mtcPolicy: policy, ocsp: ['responder-good'], rows: contentRows(),
    objects: Object.fromEntries(Object.entries(kept).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
  process.exit();
}

const objects = {'cades-document': cadesDocument, responder, ca, 'tsa': signatureTsa.tsa, 'other-tsa': otherTsa.tsa, 'evidence-object': evidenceObject, 'evidence-record': evidenceRecord,
  ...Object.fromEntries(Object.entries(signers).map(([id, bytes]) => [`${id}-signer`, bytes])),
  ...Object.fromEntries(Object.entries(tsaCas).map(([id, bytes]) => [`tsa-ca-${id}`, bytes])),
  ...Object.fromEntries(Object.entries({...crls, ...ocsps}).map(([id, bytes]) => [`record-${id}`, bytes])), ...documents};
writeFileSync(OUTPUT, `${JSON.stringify({format: 'status-rules-documents-v1', sourceId: 'status-rules-documents-source', policyOid: POLICY,
  crlDistributionPoint: CRL_URI, times: {signatureTimestamp: T, evaluatedMinutes: EVALUATED}, mtcPolicy: policy, ocsp: Object.keys(ocsps), rows: cases,
  objects: Object.fromEntries(Object.entries(objects).map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 1)}\n`);
