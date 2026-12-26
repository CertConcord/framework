// Writes vectors/raw-later-responder-revocation.json: OCSP responses from delegated responders without id-pkix-ocsp-nocheck, for an
// ordinary target and an MTC target, CRLs of the CA that list the responder with a time after producedAt (profile section P1.2.7), and
// monitored heads that hold such responses (section P2.3). Every signature is ML-DSA-87. Every key is generated in memory and
// discarded; only public certificates and records are written. The corpus is generated once and frozen.
// Usage: node tools/later-responder-revocation-corpus.mjs
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);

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
const enumerated = value => tlv(0x0a, Buffer.from([value]));
const sha256 = (...parts) => createHash('sha256').update(cat(...parts)).digest();
const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
const stampText = seconds => `${new Date(seconds * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`;
const time = seconds => tlv(0x18, Buffer.from(stampText(seconds)));

// RFC 9881 section 2: ML-DSA-87 without parameters; its public key has 2592 bytes.
const ALGORITHM = seq(oid('2.16.840.1.101.3.4.3.19'));
const key = () => {
  const keys = generateKeyPairSync('ml-dsa-87');
  const spki = keys.publicKey.export({format: 'der', type: 'spki'});
  return {privateKey: keys.privateKey, spki, bits: spki.subarray(-2592)};
};
const signed = (tbs, k) => seq(tbs, ALGORITHM, bits(sign(null, tbs, k.privateKey)));

// Certificates
const VERSION = tlv(0xa0, integer(2));
const until = text => seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from(text)));
const VALIDITY = until('360101000000Z');
const name = label => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(label, 'utf8')))));
const extension = (id, value, critical = true) => seq(oid(id), ...(critical ? [hex('0101ff')] : []), octets(value));
const keyUsage = (byte, unused) => extension('2.5.29.15', bits(Buffer.from([byte]), unused));
const CA = [extension('2.5.29.19', seq(hex('0101ff'))), keyUsage(0x86, 1)];
const certify = (serial, issuer, issuerKey, subject, subjectKey, extensions, validity = VALIDITY) => signed(seq(VERSION, integer(serial), ALGORITHM, issuer,
  validity, subject, subjectKey.spki, tlv(0xa3, seq(...extensions))), issuerKey);
const uri = text => tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(text, 'ascii'))));
const RESPONDER_URI = 'https://status.example.test/later-responder-revocation.crl';
// A delegated responder (RFC 6960 section 4.2.2.2) that names a CRL distribution point and has no id-pkix-ocsp-nocheck.
const LEAF = extension('2.5.29.19', seq()), SIGNS = keyUsage(0x80, 7);
const RESPONDER = [LEAF, SIGNS, extension('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.9')), false), extension('2.5.29.31', seq(seq(uri(RESPONDER_URI))), false)];

// Times in seconds. The responses are produced at S unless stated otherwise; every other time is an offset from S.
const S = 1798000000, DAY = 86400, WEEK = 7 * DAY;
const SHORT_END = S + 1800;

// The ordinary target, its CA, a responder of each CA key, and a responder whose certificate ends half an hour after S.
const cName = name('Later responder revocation CA'), cKey = key(), cNew = key();
const ordinary = {issuerName: cName, issuerKey: cKey, serial: 7001n};
const issuer = certify(1, cName, cKey, cName, cKey, CA), signer = certify(2, cName, cNew, cName, cNew, CA);
const responderOf = (serial, issuerKey, validity) => {
  const k = key(), subject = name(`Later responder revocation responder ${serial}`);
  return {serial, key: k, name: subject, certificate: certify(serial, cName, issuerKey, subject, k, RESPONDER, validity)};
};
const responders = {ordinary: responderOf(21, cKey), 'ordinary-short': responderOf(22, cKey, until(stampText(SHORT_END).slice(2))), 'ordinary-new-key': responderOf(23, cNew)};
const ordinaryTarget = certify(ordinary.serial, cName, cKey, name('Later responder revocation document signer'), key(), [LEAF, SIGNS]);

// The MTC issuance: a superior, the CA representation with the MTC CA extension, and two standalone certificates, each the only entry
// of its log: the target in log 1 and the responder in log 2.
const SERIAL = 1n << 48n, CA_ID = hex('81fd5917'), ARC = 'oid/1.3.6.1.4.1.32473.23';
const WITNESS_ID = hex('81fd5918'), WITNESS_ARC = 'oid/1.3.6.1.4.1.32473.24';
const caName = seq(set(seq(oid('1.3.6.1.5.5.7.25.3'), tlv(0x0d, CA_ID))));
const superiorKey = key(), caKey = key(), witnessKey = key(), superiorName = name('Later responder revocation superior');
const ca = certify(2, superiorName, superiorKey, caName, caKey, [...CA, extension('1.3.6.1.5.5.7.1.38', seq(ALGORITHM, integer(SERIAL), integer(2n * SERIAL)))]);
const MTC_PROOF = seq(oid('1.3.6.1.5.5.7.6.67'));
const mtcCertificate = (log, subject, k, extensionList) => {
  const extensions = tlv(0xa3, seq(...extensionList)), origin = Buffer.from(`${ARC}.0.${log}`);
  const entry = sha256(hex('00'), hex('00000001'), VERSION, caName, VALIDITY, subject, ALGORITHM, octets(sha256(k.spki)), extensions);
  const row = (id, arc, cosignerKey) => {
    const cosigner = Buffer.from(arc), subtree = cat(Buffer.from('subtree/v1\n\0', 'ascii'), Buffer.from([cosigner.length]), cosigner,
      Buffer.alloc(8), Buffer.from([origin.length]), origin, Buffer.alloc(8), uint(1, 8), entry);
    const value = sign(null, subtree, cosignerKey.privateKey);
    return cat(Buffer.from([id.length]), id, uint(value.length, 2), value);
  };
  const rows = cat(row(CA_ID, ARC, caKey), row(WITNESS_ID, WITNESS_ARC, witnessKey));
  return seq(seq(VERSION, integer(BigInt(log) << 48n), MTC_PROOF, caName, VALIDITY, subject, k.spki, extensions), MTC_PROOF,
    bits(cat(uint(0, 2), uint(0, 6), uint(1, 6), uint(0, 2), uint(rows.length, 3), rows)));
};
const mtc = {issuerName: caName, issuerKey: caKey, serial: SERIAL};
const mtcTarget = mtcCertificate(1, name('Later responder revocation MTC signer'), key(), [SIGNS]);
const mKey = key(), mName = name('Later responder revocation MTC responder');
responders.mtc = {serial: 2n * SERIAL, key: mKey, name: mName, certificate: mtcCertificate(2, mName, mKey, RESPONDER)};
const mtcPolicy = {mtcRevision: '09', logHash: 'sha256', representation: 'standalone', minSerial: String(SERIAL), maxSerial: String(2n * SERIAL),
  caIdHex: CA_ID.toString('hex'), cosigners: [{idHex: CA_ID.toString('hex'), role: 'ca', publicKeySpkiBase64: caKey.spki.toString('base64')},
    {idHex: WITNESS_ID.toString('hex'), role: 'witness', publicKeySpkiBase64: witnessKey.spki.toString('base64')}],
  requiredRoles: ['ca', 'witness'], revokedRanges: []};

// OCSP responses about the target of t, by its CA or by a responder (from). status: good, unknown or {at, reason}.
const ocsp = (t, from, status, {producedAt = S, next = producedAt + WEEK} = {}) => {
  const certId = seq(SHA256, octets(sha256(t.issuerName)), octets(sha256(t.issuerKey.bits)), integer(t.serial));
  const certStatus = status === 'good' ? hex('8000') : status === 'unknown' ? hex('8200') : tlv(0xa1, time(status.at), tlv(0xa0, enumerated(status.reason)));
  const data = seq(tlv(0xa1, from?.name ?? t.issuerName), time(producedAt),
    seq(seq(certId, certStatus, time(producedAt), ...(next === null ? [] : [tlv(0xa0, time(next))]))));
  const basic = seq(data, ALGORITHM, bits(sign(null, data, (from?.key ?? t.issuerKey).privateKey)), ...(from ? [tlv(0xa0, seq(from.certificate))] : []));
  return seq(hex('0a0100'), tlv(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octets(basic))));
};
const REVOKED = {at: S - DAY, reason: 4}, LATE = S + DAY + 600;
const responses = (t, from) => ({good: ocsp(t, from, 'good'), 'good-no-next-update': ocsp(t, from, 'good', {next: null}), unknown: ocsp(t, from, 'unknown'),
  hold: ocsp(t, from, {at: S - DAY, reason: 6}), revoked: ocsp(t, from, REVOKED), 'revoked-later': ocsp(t, from, REVOKED, {producedAt: S + 600}),
  'good-late': ocsp(t, from, 'good', {producedAt: LATE}), 'good-by-ca': ocsp(t, null, 'good')});

// CRLs of the CA. An entry: [serial, time, reason, invalidityDate]; a null reason is absent. ANOTHER is no serial number of the corpus.
const ANOTHER = 9999;
const crl = (t, issued, entries, extensions = []) => signed(seq(integer(1), ALGORITHM, t.issuerName, time(issued), time(issued + WEEK),
  seq(...entries.map(([serial, at, reason = 4, invalidity]) => {
    const list = [...(reason === null ? [] : [extension('2.5.29.21', enumerated(reason), false)]),
      ...(invalidity === undefined ? [] : [extension('2.5.29.24', time(invalidity), false)])];
    return seq(integer(serial), time(at), ...(list.length ? [seq(...list)] : []));
  })), tlv(0xa0, seq(extension('2.5.29.20', integer(1), false), ...extensions))), t.issuerKey);
const REASONS = {'no-reason': null, unspecified: 0, 'key-compromise': 1, 'ca-compromise': 2, 'affiliation-changed': 3, superseded: 4,
  cessation: 5, hold: 6, 'privilege-withdrawn': 9, 'aa-compromise': 10};
const ISSUED = S + 3600, LATER = S + 1800, INVALID = S + 600, other = [ANOTHER, S - DAY];
const lists = (t, {serial}) => {
  const listing = (...entry) => crl(t, ISSUED, [[serial, ...entry]]);
  return {clean: crl(t, ISSUED, [other]),
    ...Object.fromEntries(Object.entries(REASONS).map(([id, reason]) => [`later-${id}`, listing(LATER, reason)])),
    ...Object.fromEntries(['no-reason', 'unspecified', 'key-compromise', 'ca-compromise', 'superseded', 'aa-compromise'].map(id =>
      [`dated-${id}`, listing(LATER, REASONS[id], INVALID)])),
    'invalidity-after-revocation': listing(LATER, 1, S + 2400), 'invalidity-before-produced': listing(LATER, 1, S - 600),
    'invalidity-before-produced-superseded': listing(LATER, 4, S - 600), 'compromise-before-produced': listing(S - 600, 1),
    'other-then-responder': crl(t, ISSUED, [other, [serial, LATER, 1]]), 'responder-then-other': crl(t, ISSUED, [[serial, LATER, 1], other]),
    'at-known': crl(t, S + DAY, [other]), 'after-known': crl(t, S + DAY + 1, [other]),
    'at-evaluated': crl(t, S + 2 * DAY, [other]), 'after-evaluated': crl(t, S + 2 * DAY + 1, [other]),
    'entry-at-issue': crl(t, ISSUED, [[ANOTHER, ISSUED]]), 'future-entry-first': crl(t, ISSUED, [[ANOTHER, ISSUED + 1], other]),
    'future-entry-last': crl(t, ISSUED, [other, [ANOTHER, ISSUED + 1]]), 'future-entry-of-responder': listing(ISSUED + 1),
    'late-key-compromise': crl(t, LATE + 2400, [[serial, LATE + 1200, 1]]), 'late-superseded': crl(t, LATE + 2400, [[serial, LATE + 1200, 4]])};
};
// expiredCertsOnCRL (ITU-T X.509 (10/2019), id-ce 60).
const kept = at => crl(ordinary, ISSUED, [other], [extension('2.5.29.60', time(at), false)]);
const newKey = {...ordinary, issuerKey: cNew};
const prefixed = (prefix, group) => Object.entries(group).map(([id, bytes]) => [`${prefix}-${id}`, bytes]);
const objects = new Map([['ordinary-target', ordinaryTarget], ['ordinary-issuer', issuer], ['ordinary-signer', signer], ['mtc-target', mtcTarget], ['mtc-issuer', ca],
  ...Object.entries(responders).map(([id, r]) => [`${id}-responder`, r.certificate]),
  ...prefixed('ordinary-ocsp', responses(ordinary, responders.ordinary)), ...prefixed('mtc-ocsp', responses(mtc, responders.mtc)),
  ['ordinary-ocsp-good-short', ocsp(ordinary, responders['ordinary-short'], 'good')], ['ordinary-ocsp-good-new-key', ocsp(ordinary, responders['ordinary-new-key'], 'good')],
  ...prefixed('ordinary-crl', lists(ordinary, responders.ordinary)), ...prefixed('mtc-crl', lists(mtc, responders.mtc)),
  ['ordinary-crl-kept-before-end', kept(S)], ['ordinary-crl-kept-at-end', kept(SHORT_END)], ['ordinary-crl-kept-after-end', kept(SHORT_END + 1)],
  ['ordinary-crl-new-key-clean', crl(newKey, ISSUED, [other])],
  ['ordinary-crl-new-key-later-key-compromise', crl(newKey, ISSUED, [[responders['ordinary-new-key'].serial, LATER, 1]])]]);

// Monitored heads (profile section P2.1) with ML-DSA-87 log and monitor keys.
const logKey = key(), monitorKey = key(), logId = 'later-responder-revocation-log', monitorId = 'later-responder-revocation-monitor';
const branch = (left, right) => sha256(hex('01'), left, right);
const head = (entryIds, issuedAt, anchorSize = 0) => {
  const leaves = entryIds.map(id => sha256(hex('00'), objects.get(id)));
  const top = leaves.length === 1 ? leaves[0] : branch(...leaves);
  const record = (domain, value, k) => {
    const raw = Buffer.from(JSON.stringify(value), 'utf8');
    return {raw, item: {rawBase64: raw.toString('base64'), signatureBase64: sign(null, cat(Buffer.from(domain, 'ascii'), raw), k.privateKey).toString('base64')}};
  };
  const published = record('MTC-DV-PUBLICATION-HEAD-v1\0', {version: 1, logId, treeSize: leaves.length, rootSha256: top.toString('hex'), issuedAt}, logKey);
  const monitor = record('MTC-DV-PUBLICATION-MONITOR-v1\0', {version: 1, monitorId, logId, headSha256: sha256(published.raw).toString('hex'), observedAt: issuedAt}, monitorKey);
  // One or two entries: the consistency proof from one entry to two is the second leaf.
  return {entryIds, anchor: {treeSize: anchorSize, rootSha256: (anchorSize ? leaves[0] : sha256()).toString('hex')},
    proofHex: anchorSize ? leaves[1].toString('hex') : '', head: published.item, monitor: monitor.item};
};
const HEAD = S + DAY;
const heads = Object.fromEntries(['ordinary', 'mtc'].flatMap(p => {
  const id = x => `${p}-ocsp-${x}`;
  return [...['good', 'revoked', 'unknown', 'good-by-ca'].map(x => [`${p}-${x}`, head([id(x)], HEAD)]),
    [`${p}-good-then-revoked`, head([id('good'), id('revoked-later')], HEAD)], [`${p}-revoked-then-good`, head([id('revoked-later'), id('good')], HEAD)],
    [`${p}-added-good`, head([id('good-by-ca'), id('good-late')], HEAD + 3600, 1)]];
}));

writeFileSync(new URL('vectors/raw-later-responder-revocation.json', root), `${JSON.stringify({format: 'later-responder-revocation-v1', sourceId: 'later-responder-revocation-source',
  distributionPoint: RESPONDER_URI, producedAt: S, mtcPolicy,
  history: {headObservedAt: HEAD, publicationPolicy: {logId, monitorId, logPublicKeySpkiBase64: logKey.spki.toString('base64'),
    monitorPublicKeySpkiBase64: monitorKey.spki.toString('base64')}, heads},
  objects: Object.fromEntries([...objects].map(([id, bytes]) => [id, {bytes: bytes.length, sha256: sha256(bytes).toString('hex'), derBase64: bytes.toString('base64')}]))}, null, 2)}\n`);
