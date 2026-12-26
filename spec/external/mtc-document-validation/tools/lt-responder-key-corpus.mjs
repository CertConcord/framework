// Writes vectors/raw-lt-responder-key.json: certificates of one MTC delegate key under one MTC CA, policies whose revoked ranges list
// some of them, CRLs of the CA that list some of them, responses that key signs, B-LTA CAdES documents and monitored heads (profile
// section P1.2.7, same-key certificates of an MTC delegate). Every signature is ML-DSA-87. Every key is generated in memory and
// discarded; only public certificates, policies, documents and records are written. The corpus is generated once and frozen.
// Usage: node tools/lt-responder-key-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {children, one, raw} from '../reference/der.mjs';
import {assessRawMtcIssuance} from '../reference/raw-mtc-issuance.mjs';
import {assessRawMtcRelativeIssuance} from '../reference/raw-mtc-relative.mjs';

const root = new URL('../', import.meta.url);
const OUTPUT = process.argv[2] ?? new URL('vectors/raw-lt-responder-key.json', root);
const load = name => JSON.parse(readFileSync(new URL(`vectors/${name}`, root)));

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
  archiveTimeStampV3: oid('0.4.0.1733.2.4'), hashIndexV3: oid('0.4.0.19122.1.5'), riOcsp: oid('1.3.6.1.5.5.7.16.2'),
  ocspBasic: oid('1.3.6.1.5.5.7.48.1.1')};
// RFC 9881 section 2 and RFC 9882: ML-DSA-87 without parameters; its public key has 2592 bytes and a signature 4627.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const VALIDITY = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  VALIDITY, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);

// Two MTC CAs under one superior. The first has a standalone log 1 and a relative log 2; every standalone certificate of it holds
// a CA cosignature and a cosignature row of the mirror MIRROR_ID, whose bytes no key verifies (a policy that lists the mirror
// without a key reads it as unavailable). The second CA (OTHER_ID) issues one certificate of the delegate key.
const FIRST = 1n << 48n, SECOND = 2n << 48n, LAST = SECOND + 255n, ARC = 'oid/1.3.6.1.4.1.32473.24';
const CA_ID = hex('81fd5918'), OTHER_ID = hex('81fd5919'), MIRROR_ID = hex('6d697272');
const CRL_URI = 'https://status.example.test/lt-responder-key.crl';
const caNameOf = id => seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, id))));
const caName = caNameOf(CA_ID), otherCaName = caNameOf(OTHER_ID);
// A copy of an MTC certificate with byte i from the end of its signature value (the proof) changed.
const changedProof = (der, i) => { const copy = Buffer.from(der); copy[copy.length - 1 - i] ^= 0x01; return copy; };
const superiorKey = key(), caKey = key(), otherCaKey = key(), signerKey = key(), K = key(), xKey = key(), K2 = key();
const superiorName = name('Synthetic LT responder key superior'), signerName = name('LT responder key document signer');
const responderName = name('LT responder key OCSP responder'), xName = name('LT responder key other responder');
const secondName = name('LT responder key second OCSP responder');
const serialRange = extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(FIRST), integer(LAST)));
const superior = certify(1, superiorName, superiorKey, superiorName, superiorKey, CA);
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, serialRange]);
const otherCa = certify(3, superiorName, superiorKey, otherCaName, otherCaKey, [...CA, serialRange]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
// The cosigner name and log origin follow the CA ID as a relative OID: 81fd5918 is 32473.24, 81fd5919 is 32473.25.
const statement = (log, start, end, top, at = 0, arc = ARC) => {
  const cosigner = Buffer.from(arc), origin = Buffer.from(`${arc}.0.${log}`);
  return cat(LABEL, Buffer.from([cosigner.length]), cosigner, uint(at, 8), Buffer.from([origin.length]), origin, uint(start, 8), uint(end, 8), top);
};
const row = (id, signature) => cat(Buffer.from([id.length]), id, uint(signature.length, 2), signature);
const MIRROR_BYTES = Buffer.alloc(4627, 0x5a);
// alter: one byte of the CA cosignature changed.
const mtc = (serial, subject, k, extensions, {issuerName = caName, issuerId = CA_ID, issuerKey = caKey, arc = ARC, alter = false} = {}) => {
  const log = Number(serial >> 48n), index = Number(serial & (FIRST - 1n)), relative = log === 2, fields = tlv(0xa3, seq(...extensions));
  const leaf = sha256(hex('00'), hex('00000001'), VERSION, issuerName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), fields);
  let rows = Buffer.alloc(0);
  if (!relative) {
    const signature = sign(null, statement(log, index, index + 1, leaf, 0, arc), issuerKey.privateKey);
    if (alter) signature[100] ^= 1;
    // Rows in increasing cosigner ID order: the mirror ID 6d697272 sorts before both CA IDs.
    rows = cat(row(MIRROR_ID, MIRROR_BYTES), row(issuerId, signature));
  }
  return {leaf, serial, index, der: seq(seq(VERSION, integer(serial), MTC_PROOF, issuerName, VALIDITY, subject, k.spki, fields), MTC_PROOF,
    bits(cat(uint(0, 2), uint(index, 6), uint(index + 1, 6), uint(0, 2), uint(rows.length, 3), rows)))};
};
const point = tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(CRL_URI, 'ascii'))));
const targetExtensions = [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(point)), false)];
const RESPONDER = [keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false),
  extension('1.3.6.1.5.5.7.48.1.5', hex('0500'), false), extension('2.5.29.31', seq(seq(point)), false)];
const NO_USE = [keyUsage(0x80, 7), extension('2.5.29.31', seq(seq(point)), false)];
const ofK = (serial, options) => mtc(serial, responderName, K, RESPONDER, options);
// The delegate A and the other certificates of its key K; X is a certificate of another key; F0 and Tr fill log 2.
const c = {target: mtc(FIRST, signerName, signerKey, targetExtensions), a: ofK(FIRST + 1n), b: ofK(FIRST + 4n), c: ofK(FIRST + 5n),
  e: ofK(FIRST + 6n), bf: ofK(FIRST + 7n, {alter: true}), bn: mtc(FIRST + 8n, responderName, K, NO_USE),
  ...Object.fromEntries(Array.from({length: 16}, (_, i) => [`j${i + 1}`, ofK(FIRST + 9n + BigInt(i))])),
  x: mtc(FIRST + 30n, xName, xKey, RESPONDER),
  bo: ofK(FIRST + 4n, {issuerName: otherCaName, issuerId: OTHER_ID, issuerKey: otherCaKey, arc: 'oid/1.3.6.1.4.1.32473.25'}),
  f0: mtc(SECOND, xName, xKey, RESPONDER), br: ofK(SECOND + 1n), tr: mtc(SECOND + 2n, signerName, signerKey, targetExtensions),
  cr: ofK(SECOND + 3n),
  // The second delegate key K2: the delegate d and a relative certificate dr of K2 outside the log 2 tree, which no proof binds.
  d: mtc(FIRST + 40n, secondName, K2, RESPONDER), dr: mtc(SECOND + 5n, secondName, K2, RESPONDER)};
// bx: an X.509 certificate of K that the MTC CA signs with its own key; bxm: a certificate of K whose TBS and outer signature
// algorithm are the MTC proof algorithm but whose signature value, 00 ff, is no MTC proof.
const X509_SERIAL = (3n << 48n) + 1n, OUTER_SERIAL = (3n << 48n) + 2n;
c.bx = {serial: X509_SERIAL, der: certify(X509_SERIAL, caName, caKey, responderName, K, RESPONDER)};
c.bxm = {serial: OUTER_SERIAL, der: seq(seq(VERSION, integer(OUTER_SERIAL), MTC_PROOF, caName, VALIDITY, responderName, K.spki,
  tlv(0xa3, seq(...RESPONDER))), MTC_PROOF, bits(hex('00ff')))};

// Policies. P lists the CA alone; the others add revoked ranges ([serial, serial + 1)), PBm a mirror without a key.
const span = (...serials) => serials.map(s => ({start: String(s), end: String(s + 1n)}));
const P = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(FIRST), maxSerial: String(LAST),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')}],
  requiredRoles: ['ca'], revokedRanges: []};
const PB = {...P, revokedRanges: span(c.b.serial, c.bf.serial, c.bn.serial, c.x.serial, c.br.serial)};
const PBm = {...PB, cosigners: [...P.cosigners, {idHex: MIRROR_ID.toString('hex'), role: 'mirror'}]};
const policies = {P, PB, PC: {...P, revokedRanges: span(c.c.serial)}, PT: {...P, revokedRanges: span(c.target.serial)},
  PA: {...P, revokedRanges: span(c.a.serial)}, PB2: {...PB, revokedRanges: [...PB.revokedRanges, ...span(c.dr.serial)]}, PBm, 'PBm-mirror-required': {...PBm, requiredRoles: ['ca', 'mirror']},
  PO: {...P, caIdHex: OTHER_ID.toString('hex'), cosigners: [{idHex: OTHER_ID.toString('hex'), role: 'ca',
    publicKeySpkiBase64: otherCaKey.spki.toString('base64')}], revokedRanges: span(c.bo.serial)}};

// Log 2 holds four entries, and its landmarks are at the tree sizes 1 to 4, so each entry is its own landmark subtree. One
// checkpoint of size 4 serves every relative certificate; its subtree consistency proof is the entry's audit path.
const T = 1796000000;
const branch = (left, right) => sha256(hex('01'), left, right);
const leaves = [c.f0, c.br, c.tr, c.cr].map(x => x.leaf);
const top = branch(branch(leaves[0], leaves[1]), branch(leaves[2], leaves[3]));
const audit = index => index < 2 ? [leaves[1 - index], branch(leaves[2], leaves[3])] : [leaves[5 - index], branch(leaves[0], leaves[1])];
const landmark = Buffer.from('4\n4 2100000000\n3 2100000000\n2 2100000000\n1 2100000000\n0 0\n', 'ascii');
const checkpoint = statement(2, 0, 4, top, T);
const RP = {...P, representation: 'relative', landmarkPublicationFormat: 'mtc-08-section-6.4.3-lf',
  landmarkPublicationSha256: sha256(landmark).toString('hex'), landmarkAdmittedAt: String(T), minimumTrustedTreeSize: '1',
  landmarkLogOrigin: `${ARC.slice(16)}.0.2`};
const relativeInputs = x => ({policy: RP, landmarkPublication: item(landmark), referenceCheckpoint: {treeSize: 4,
  rootHashHex: top.toString('hex')}, checkpointSignatures: [{idHex: CA_ID.toString('hex'), message: item(checkpoint),
  signature: item(sign(null, checkpoint, caKey.privateKey))}], subtreeConsistencyProofHex: cat(...audit(x.index)).toString('hex')});
const relative = {br: relativeInputs(c.br), cr: relativeInputs(c.cr)};

// Status records. Times in seconds; every accuracy is one second.
const times = {signatureTimestamp: T, baseRecord: T - 1, revokedAt: T - 10, archiveTimestamp: T + 200, laterRecord: T + 500,
  evaluation: T + 1000, head: T + 900};
const WEEK = 7 * 86400;
const crl = (entries = []) => signed(seq(integer(1), ALGORITHM, caName, time(times.laterRecord), time(times.laterRecord + WEEK),
  ...(entries.length ? [seq(...entries.map(({serial, at = times.revokedAt, reason}) => seq(integer(serial), time(at),
    ...(reason === undefined ? [] : [seq(extension('2.5.29.21', tlv(0x0a, Buffer.from([reason])), false))]))))] : [])), caKey);
const single = (issued, status, serial = FIRST) => seq(seq(hash.sha256[1], octets(sha256(caName)), octets(sha256(caKey.bits)), integer(serial)),
  status, time(issued), tlv(0xa0, time(issued + WEEK)));
const GOOD = hex('8000'), REVOKED = tlv(0xa1, time(times.revokedAt));
const ocsp = (issued, status, {by = responderName, signer = K, certs = []} = {}) => {
  const data = seq(tlv(0xa1, by), time(issued), seq(single(issued, status))), signature = bits(sign(null, data, signer.privateKey));
  return seq(hex('0a0100'), tlv(0xa0, seq(OID.ocspBasic, octets(seq(data, ALGORITHM, signature, ...(certs.length ? [tlv(0xa0, seq(...certs))] : []))))));
};
const B0 = times.baseRecord, byCa = certs => ({by: caName, signer: caKey, certs});
const records = {
  'ocsp-good': ocsp(B0, GOOD), 'ocsp-good-2': ocsp(B0 + 1, GOOD), 'ocsp-revoked': ocsp(B0, REVOKED), 'ocsp-carrying-b': ocsp(B0, GOOD, {certs: [c.b.der]}),
  'ocsp-carrying-bo': ocsp(B0, GOOD, {certs: [c.bo.der]}), 'ocsp-carrying-br': ocsp(B0, GOOD, {certs: [c.br.der]}), 'ocsp-carrying-bxm': ocsp(B0, GOOD, {certs: [c.bxm.der]}),
  'ca-ocsp-carrying-b': ocsp(B0, GOOD, byCa([c.b.der])), 'ca-ocsp-carrying-br': ocsp(B0, GOOD, byCa([c.br.der])),
  'ocsp-good-k2': ocsp(B0, GOOD, {by: secondName, signer: K2}),
  // a and e have one key and one name: each of these records carries the certificate that signs it.
  'ocsp-carrying-e': ocsp(B0, GOOD, {certs: [c.e.der]}), 'ocsp-carrying-a-2': ocsp(B0 + 1, GOOD, {certs: [c.a.der]}),
  'ocsp-carrying-a': ocsp(B0, GOOD, {certs: [c.a.der]}), 'ocsp-carrying-e-2': ocsp(B0 + 1, GOOD, {certs: [c.e.der]}),
  // 200 copies of b, each with one other byte of its proof changed, so none is proven, then b itself.
  'ca-ocsp-carrying-junk-b': ocsp(B0, GOOD, byCa([...Array.from({length: 200}, (_, i) => changedProof(c.b.der, i)), c.b.der])), 'ca-ocsp-carrying-br-dr': ocsp(B0, GOOD, byCa([c.br.der, c.dr.der])),
  'later-carrying-b': ocsp(times.laterRecord, GOOD, {certs: [c.b.der]}), 'later-carrying-bo': ocsp(times.laterRecord, GOOD, {certs: [c.bo.der]}),
  'crl-good': crl(), 'crl-a': crl([{serial: c.a.serial}]), 'crl-b': crl([{serial: c.b.serial}]),
  'crl-b-superseded': crl([{serial: c.b.serial, reason: 4}]), 'crl-e-later': crl([{serial: c.e.serial, at: B0 + 60}]),
  'crl-bx-key': crl([{serial: c.bx.serial, reason: 1}]), 'crl-bxm-key': crl([{serial: c.bxm.serial, reason: 1}]),
  'crl-br': crl([{serial: c.br.serial}]), 'crl-br-superseded': crl([{serial: c.br.serial, reason: 4}]),
  'crl-direct': signed(seq(integer(1), ALGORITHM, caName, time(B0), time(B0 + WEEK)), caKey)};

// Two TSAs, each under its own CA: one for the signature timestamp, one for the archive evidence.
const POLICY = '1.3.6.1.4.1.55555.3161.33';
const authority = (label, serial) => {
  const issuerKey = key(), own = key(), issuerName = name(`Synthetic LT responder key ${label} TSA CA`);
  return {serial, issuerKey, issuerName, own, issuer: certify(1, issuerName, issuerKey, issuerName, issuerKey, CA),
    tsa: certify(serial, issuerName, issuerKey, name(`Synthetic LT responder key ${label} TSA`), own, [extension('2.5.29.19', seq()),
      keyUsage(0x80, 7), extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.8')))])};
};
const tsas = {signature: authority('signature', 3301), archive: authority('archive', 3302)};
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

// CAdES B-LTA: EN 319 122-1 clause 5.5.3, archive-time-stamp-v3 with ats-hash-index-v3; later records follow the index.
const T1 = [tsas.signature.tsa, tsas.signature.issuer];
const member = r => (r.kind === 'CRL' ? r.bytes : tlv(0xa1, OID.riOcsp, r.bytes));
const cadesDocument = Buffer.from('CertConcord synthetic CAdES document for LT responder key checks\n', 'utf8');
const cms = ({signer, certs}, {records: carried = [], extra = []}, reuse) => {
  const attributes = set(seq(OID.contentType, set(OID.data)), seq(OID.messageDigest, set(octets(sha512(cadesDocument)))),
    seq(OID.signingCertificateV2, set(seq(seq(seq(octets(sha256(signer.der))))))));
  const s = reuse ?? (() => {
    const signature = sign(null, attributes, signerKey.privateKey), value = token('signature', signature, T, 'sha256');
    return {signature, value, stamp: seq(OID.signatureTimeStamp, set(value))};
  })();
  const fields = [integer(1), seq(caName, integer(signer.serial)), hash.sha512[1], cat(hex('a0'), attributes.subarray(1)), ALGORITHM, octets(s.signature)];
  const members = carried.map(member).sort(Buffer.compare);
  const bytes = seq(OID.signedData, tlv(0xa0, seq(integer(members.some(m => m[0] === 0xa1) ? 5 : 1), set(hash.sha512[1]), seq(OID.data),
    tlv(0xa0, ...[...certs].sort(Buffer.compare)), ...(members.length ? [tlv(0xa1, ...members)] : []),
    set(seq(...fields, tlv(0xa1, ...[s.stamp, ...extra].sort(Buffer.compare)))))));
  return {...s, bytes, fields};
};
const cades = (base, later = []) => {
  const lt = cms(base, {records: [base.record]}), over = value => octets(sha512(value));
  const index = seq(hash.sha512[1], seq(...[...base.certs].sort(Buffer.compare).map(over)), seq(over(member(base.record))),
    seq(octets(sha512(OID.signatureTimeStamp, lt.value))));
  const covered = cat(OID.data, sha512(cadesDocument), ...lt.fields, index);
  const archive = seq(OID.archiveTimeStampV3, set(token('archive', covered, times.archiveTimestamp, 'sha512', [seq(OID.hashIndexV3, set(index))])));
  return cms(base, {records: [base.record, ...later], extra: [archive]}, lt).bytes;
};
const R = id => ({kind: id.includes('crl') ? 'CRL' : 'OCSP', bytes: records[id]});
const bases = {delegated: {signer: c.target, certs: [c.target.der, ca, ...T1, c.a.der], record: R('ocsp-good')},
  'delegated-b': {signer: c.target, certs: [c.target.der, ca, ...T1, c.b.der], record: R('ocsp-good')},
  'delegated-carrying-br': {signer: c.target, certs: [c.target.der, ca, ...T1, c.a.der], record: R('ocsp-carrying-br')},
  direct: {signer: c.target, certs: [c.target.der, ca, ...T1], record: R('crl-direct')}};
const documents = {delegated: cades(bases.delegated), 'delegated-b': cades(bases['delegated-b']), direct: cades(bases.direct),
  'delegated-carrying-br': cades(bases['delegated-carrying-br']),
  'delegated-later-carrying-b': cades(bases.delegated, [R('later-carrying-b')]),
  'delegated-later-carrying-bo': cades(bases.delegated, [R('later-carrying-bo')])};

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys: the good response of A, then a response of the CA
// that carries a certificate of the key.
const logKey = key(), monitorKey = key(), logId = 'lt-responder-key-log', monitorId = 'lt-responder-key-monitor';
// RFC 9162 section 2.1.1: the left subtree holds the largest power of two below the size.
const treeHash = list => {
  if (list.length === 1) return list[0];
  let k = 1;
  while (k * 2 < list.length) k *= 2;
  return branch(treeHash(list.slice(0, k)), treeHash(list.slice(k)));
};
const head = entryIds => {
  const top2 = treeHash(entryIds.map(id => sha256(hex('00'), records[id])));
  const record = (domain, value, k) => {
    const bytes = Buffer.from(JSON.stringify(value), 'utf8');
    return {bytes, item: {rawBase64: bytes.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), bytes), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: entryIds.length, rootSha256: top2.toString('hex'), issuedAt: times.head}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.bytes).toString('hex'),
    observedAt: times.head}, monitorKey);
  return {entryIds, anchor: {treeSize: 0, rootSha256: sha256().toString('hex')}, proofHex: '', head: published.item, monitor: monitor.item};
};
const heads = {'good-then-ca-carrying-b': head(['ocsp-good', 'ca-ocsp-carrying-b']),
  'good-then-ca-carrying-br': head(['ocsp-good', 'ca-ocsp-carrying-br']),
  'two-keys': head(['ocsp-good', 'ocsp-good-k2', 'ca-ocsp-carrying-br-dr', 'ca-ocsp-carrying-br']),
  'repeat': head(['ocsp-good', 'ca-ocsp-carrying-br', 'ca-ocsp-carrying-br-dr']),
  'repeat-across': head(['ocsp-good', 'ocsp-good-2', 'ca-ocsp-carrying-br']),
  'junk-then-b': head(['ocsp-good', 'ca-ocsp-carrying-junk-b']),
  'e-then-a-then-b': head(['ocsp-carrying-e', 'ocsp-carrying-a-2', 'ca-ocsp-carrying-b']),
  'a-then-e-then-b': head(['ocsp-carrying-a', 'ocsp-carrying-e-2', 'ca-ocsp-carrying-b'])};

// The LDP row: the relative responder of the LDP status corpus with another serial. No proof binds it; under an LDP target a
// relative certificate of the key is never proven, so only its key, issuer and form are read.
const ldpCases = load('raw-ldp-relative-responder-cases.json'), ldpSource = load(ldpCases.statusCorpus);
const ldpResponder = Buffer.from(ldpSource.objects['responder-relative'].derBase64, 'base64');
const reSerial = (der, serial) => {
  const parts = children(one(der, 0x30)), tbs = children(parts[0]);
  return seq(seq(raw(tbs[0]), integer(serial), ...tbs.slice(2).map(raw)), raw(parts[1]), raw(parts[2]));
};
const ldpSerialOf = der => BigInt(`0x${raw(children(children(one(der, 0x30))[0])[1]).subarray(2).toString('hex')}`);
const ldpOtherSerial = ldpSerialOf(ldpResponder) + 1n;
const ldpOther = reSerial(ldpResponder, ldpOtherSerial);

// Checks of the construction before anything is written.
const check = (label, value, expected) => { if (value !== expected) throw new Error(`${label}: ${value}, expected ${expected}`); };
const issuance = (x, policy) => assessRawMtcIssuance({certificateDer: x.der, policy});
for (const id of ['target', 'a', 'b', 'c', 'e', 'bn', 'j1', 'j16', 'x', 'd']) check(id, issuance(c[id], P).decision, 'ISSUANCE_PROVEN');
check('bf', issuance(c.bf, P).decision, 'REJECTED');
check('b under PBm', issuance(c.b, {...PBm, revokedRanges: []}).decision, 'ISSUANCE_PROVEN');
check('b under PBm-mirror-required', issuance(c.b, {...policies['PBm-mirror-required'], revokedRanges: []}).reason, 'MTC_COSIGNER_KEY_UNAVAILABLE');
check('bo', issuance(c.bo, {...policies.PO, revokedRanges: []}).decision, 'ISSUANCE_PROVEN');
for (const id of ['br', 'cr']) {
  const r = relative[id];
  check(id, assessRawMtcRelativeIssuance({certificateDer: c[id].der, policy: r.policy, landmarkPublication: landmark,
    referenceCheckpoint: {treeSize: 4, rootHash: top}, checkpointSignatures: r.checkpointSignatures.map(s => ({idHex: s.idHex,
      message: Buffer.from(s.message.base64, 'base64'), signature: Buffer.from(s.signature.base64, 'base64')})),
    subtreeConsistencyProof: hex(r.subtreeConsistencyProofHex)}).decision, 'RELATIVE_ISSUANCE_BOUND');
}
check('ldp other serial', ldpSerialOf(ldpOther), ldpOtherSerial);

const corpus = {
  format: 'original-lt-responder-key-corpus-v1',
  description: 'Certificates of one MTC delegate key K under one MTC CA (CA ID 81fd5918, standalone log 1, relative log 2): a is the ' +
    'delegate; b, c, e, j1 to j16 and the relative br and cr are other certificates of K; bf has one altered byte in its CA ' +
    'cosignature; bn lacks the OCSP signing use; bo is a certificate of K of a second MTC CA (81fd5919); x is a certificate of ' +
    'another key; bx is an X.509 certificate of K signed by the CA; bxm is a certificate of K whose outer algorithm is the MTC proof but whose signature value is no proof; d is a second delegate with another key K2 and dr a relative certificate of K2 that no proof binds. Every standalone certificate of the first CA holds a mirror cosignature row that no key verifies. policies are ' +
    'the policies of the cases; relative holds the relative inputs of br and cr. records: responses of K naming a, issued at ' +
    'baseRecord or laterRecord and carrying the named certificate, responses of the CA, and CRLs of the CA issued at laterRecord ' +
    'whose entries take effect at revokedAt unless stated. documents are B-LTA CAdES documents; heads are monitored heads of a ' +
    'response of K and a response of the CA. ldp holds a copy of the relative responder of the LDP status corpus with another serial. ' +
    'Every signature is ML-DSA-87 and every key was generated in memory and discarded.',
  policyOid: POLICY, crlDistributionPoint: CRL_URI, times, policies, document: item(cadesDocument),
  certificates: {superior: item(superior), ca: item(ca), 'other-ca': item(otherCa),
    ...Object.fromEntries(Object.entries(c).map(([id, x]) => [id, {...item(x.der), serial: String(x.serial)}]))},
  relative, tsas: Object.fromEntries(Object.entries(tsas).map(([id, a]) => [id, {tsa: item(a.tsa), issuer: item(a.issuer)}])),
  records: Object.fromEntries(Object.entries(records).map(([id, bytes]) => [id, {kind: id.includes('crl') ? 'CRL' : 'OCSP', ...item(bytes)}])),
  documents: Object.fromEntries(Object.entries(documents).map(([id, bytes]) => [id, item(bytes)])),
  history: {publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  ldp: {casesCorpus: 'raw-ldp-relative-responder-cases.json', responderSha256: sha256(ldpResponder).toString('hex'),
    otherSerial: String(ldpOtherSerial), other: item(ldpOther)}
};
writeFileSync(OUTPUT, `${JSON.stringify(corpus, null, 1)}\n`);
console.log(Object.entries(documents).map(([id, d]) => `${id} ${d.length}`).join('\n'));
