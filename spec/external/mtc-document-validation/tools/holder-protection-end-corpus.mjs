// Generates vectors/raw-holder-protection-end.json (profile P5.5). The cases are vectors/raw-holder-protection-end-cases.json.
// The ML-DSA-87 keys of the three TSAs and their CAs are made in memory for this corpus only; their private keys are never
// written and no key store is read. ML-DSA signatures are hedged, so a second run gives other bytes: the corpus is
// generated once and frozen, and the test checks its recorded sizes and digests.
//
// The entry, inclusion path, checkpoint, document and blinding value are those of the main holder of
// vectors/raw-holder-evidence.json, read and not copied. The certificate of TSA "tsa" and the CA certificate of TSA "ca"
// end at END, 2035-01-01T00:00:00Z; every other certificate ends in 2046.
//
// Usage: node tools/holder-protection-end-corpus.mjs [output file]
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {children, one, raw} from '../reference/der.mjs';

const root = join(import.meta.dirname, '..');
const frozen = JSON.parse(readFileSync(join(root, 'vectors', 'raw-holder-evidence.json'), 'utf8')).holders.main;
const H = (alg, b) => createHash(alg).update(b).digest();
const sha = b => H('sha256', b).toString('hex');
const tlv = (tag, value) => { const n = value.length; const len = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255]
  : [0x83, n >> 16, (n >> 8) & 255, n & 255]; return Buffer.concat([Buffer.from([tag, ...len]), value]); };
const seq = (...v) => tlv(0x30, Buffer.concat(v)), set = (...v) => tlv(0x31, Buffer.concat(v));
const hex = h => Buffer.from(h, 'hex');
const num = n => { let h = BigInt(n).toString(16); if (h.length % 2) h = '0' + h; let b = Buffer.from(h, 'hex');
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return tlv(0x02, b); };
const octet = b => tlv(0x04, b);
const bit = b => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const O = {sha256: hex('0609608648016503040201'), sha512: hex('0609608648016503040203'),
  signedData: hex('06092a864886f70d010702'), tstInfo: hex('060b2a864886f70d0109100104'), contentType: hex('06092a864886f70d010903'),
  messageDigest: hex('06092a864886f70d010904'), signingCertificateV2: hex('060b2a864886f70d010910022f'),
  mlDsa87: hex('0609608648016503040313'), policy: hex('060b2b0601040183b20398590b')};
const ML87 = seq(O.mlDsa87);
const name = label => seq(set(seq(hex('0603550403'), tlv(0x0c, Buffer.from(label)))));
const ext = (o, v) => seq(hex(o), hex('0101ff'), octet(hex(v)));
const FROM = '260101000000Z', END = '350101000000Z', LONG = '460101000000Z';
// A TSA under its own CA, each certificate with its own end.
const authority = (label, caUntil, tsaUntil) => {
  const caKey = generateKeyPairSync('ml-dsa-87'), key = generateKeyPairSync('ml-dsa-87');
  const caName = name(`Holder protection end ML-DSA-87 TSA CA ${label}`);
  const issue = (serial, subject, subjectKey, until, extensions) => {
    const validity = seq(tlv(0x17, Buffer.from(FROM)), tlv(0x17, Buffer.from(until)));
    const tbs = seq(hex('a003020102'), num(serial), ML87, caName, validity, subject,
      subjectKey.publicKey.export({type: 'spki', format: 'der'}), tlv(0xa3, seq(...extensions)));
    return seq(tbs, ML87, bit(sign(null, tbs, caKey.privateKey)));
  };
  const issuer = issue(1, caName, caKey, caUntil, [ext('0603551d13', '30030101ff'), ext('0603551d0f', '03020106')]);
  const cert = issue(2, name(`Holder protection end ML-DSA-87 TSA ${label}`), key, tsaUntil,
    [ext('0603551d13', '3000'), ext('0603551d0f', '03020780'), ext('0603551d25', '300a06082b06010505070308')]);
  return {issuer, cert, key, tbs: children(children(one(cert, 0x30))[0])};
};
const tsas = {tsa: authority('tsa', LONG, END), ca: authority('ca', END, LONG), long: authority('long', LONG, LONG)};

// TSTInfo accuracy is one second, so a token's claimed upper bound is its genTime plus one second.
let serial = 0x48460000;
const token = (covered, imprint, [label, time]) => {
  const tsa = tsas[label];
  const info = seq(num(1), O.policy, seq(seq(O[imprint]), octet(H(imprint, covered))), num(serial++), tlv(0x18, Buffer.from(time)), seq(num(1)));
  const attrs = [seq(O.contentType, set(O.tstInfo)), seq(O.messageDigest, set(octet(H('sha512', info)))),
    seq(O.signingCertificateV2, set(seq(seq(seq(octet(H('sha256', tsa.cert)))))))].sort(Buffer.compare);
  const signedSet = set(...attrs);
  const signerInfo = seq(num(1), seq(raw(tsa.tbs[3]), raw(tsa.tbs[1])), seq(O.sha512),
    Buffer.concat([Buffer.from([0xa0]), signedSet.subarray(1)]), ML87, octet(sign(null, signedSet, tsa.key.privateKey)));
  return seq(O.signedData, tlv(0xa0, seq(num(3), set(seq(O.sha512)), seq(O.tstInfo, tlv(0xa0, octet(info))), tlv(0xa0, tsa.cert), set(signerInfo))));
};
const b64 = item => Buffer.from(item.base64, 'base64');
const item = bytes => ({base64: bytes.toString('base64'), bytes: bytes.length, sha256: sha(bytes)});
const [entry, proof, checkpoint, document, blinding] = ['entry', 'proof', 'checkpoint', 'document', 'blinding'].map(k => b64(frozen[k]));

// One SHA-512 chain over the rebinding object, entry, proof and checkpoint as one group (RFC 4998 section 4.3); every
// later timestamp covers the one before (section 5.2).
const group = stamps => {
  const leaves = [Buffer.concat([blinding, document]), entry, proof, checkpoint].map(b => H('sha512', b)).sort(Buffer.compare);
  const algorithm = tlv(0xa0, O.sha512);
  let previous = token(Buffer.concat(leaves), 'sha512', stamps[0]);
  const chain = [seq(algorithm, tlv(0xa2, seq(...leaves.map(octet))), previous)];
  for (const stamp of stamps.slice(1)) {
    previous = token(previous, 'sha512', stamp);
    chain.push(seq(algorithm, previous));
  }
  return seq(num(1), seq(seq(O.sha512)), seq(seq(...chain)));
};
// One object under a chain of the given hash and then a SHA-512 chain, whose first timestamp covers the object and the chain
// before it (RFC 4998 section 5.3).
const rechained = (object, first, second, alg = 'sha256') => {
  const named = alg === 'sha256' ? [] : [tlv(0xa0, O[alg])];
  const chain = seq(seq(...named, token(object, alg, first)));
  const covered = Buffer.concat([H('sha512', object), H('sha512', seq(chain))]);
  return seq(num(1), seq(...[...new Set([alg, 'sha512'])].map(a => seq(O[a]))), seq(chain, seq(seq(tlv(0xa0, O.sha512), token(covered, 'sha512', second)))));
};

const IN_TIME = '20290601000000Z', AT_END = '20341231235959Z', NEXT = '20341231235959.000001Z', LATE = '20350101000000Z';
const groups = {
  'tsa': [[['tsa', IN_TIME]], 'one timestamp; the TSA certificate ends at END'],
  'ca': [[['ca', IN_TIME]], 'one timestamp; the CA certificate of the TSA ends at END'],
  'long': [[['long', IN_TIME]], 'one timestamp; both certificates end in 2046'],
  'tsa-renewed-at-end': [[['tsa', IN_TIME], ['long', AT_END]], 'tsa, renewed with the claimed upper bound END'],
  'tsa-renewed-next-microsecond': [[['tsa', IN_TIME], ['long', NEXT]], 'tsa, renewed with the claimed upper bound one microsecond after END'],
  'tsa-renewed-late': [[['tsa', IN_TIME], ['long', LATE]], 'tsa, renewed with the claimed upper bound one second after END'],
  'ca-renewed-at-end': [[['ca', IN_TIME], ['long', AT_END]], 'ca, renewed with the claimed upper bound END'],
  'ca-renewed-late': [[['ca', IN_TIME], ['long', LATE]], 'ca, renewed with the claimed upper bound one second after END'],
  'long-renewed-by-tsa': [[['long', IN_TIME], ['tsa', '20340601000000Z']], 'long, renewed by the TSA whose certificate ends at END'],
  'long-tsa-last-second-renewed-later': [[['long', IN_TIME], ['tsa', LATE], ['long', '20350102000000Z']],
    'the second timestamp has genTime END and a claimed upper bound one second after it; the third is a day later'],
  'long-tsa-last-second-renewed-by-end': [[['long', IN_TIME], ['tsa', LATE], ['long', AT_END]],
    'the second timestamp has genTime END and a claimed upper bound one second after it; the third has the claimed upper bound END'],
};
const records = {};
for (const [id, [stamps, description]] of Object.entries(groups))
  records[id] = {description, timestamps: [stamps.map(([label]) => label)], ...item(group(stamps))};
for (const [id, object] of Object.entries({entry, proof, checkpoint}))
  records[`tsa-rechained-${id}`] = {description: `the ${id} alone: a SHA-256 chain by long, then a SHA-512 chain by tsa`,
    timestamps: [['long'], ['tsa']], ...item(rechained(object, ['long', '20290301000000Z'], ['tsa', IN_TIME]))};
for (const [when, time, text] of [['at-end', AT_END, 'END'], ['late', LATE, 'one second after END']]) for (const [id, object] of Object.entries({entry, proof, checkpoint}))
  records[`tsa-chain-renewed-${when}-${id}`] = {description: `the ${id} alone: a SHA-512 chain by tsa, then a SHA-512 chain by long with the claimed upper bound ${text}`,
    timestamps: [['tsa'], ['long']], ...item(rechained(object, ['tsa', IN_TIME], ['long', time], 'sha512'))};

const corpus = {
  format: 'original-holder-protection-end-corpus-v1',
  description: 'P5.5 records of the main holder of vectors/raw-holder-evidence.json from three ML-DSA-87 TSAs, each under its own CA: the certificate of tsa and the CA certificate of ca end at the end second, every other certificate ends in 2046. Each record names the TSA of each timestamp.',
  holder: 'vectors/raw-holder-evidence.json holders.main',
  end: Date.UTC(2035, 0, 1) / 1000,
  tsas: Object.fromEntries(Object.entries(tsas).map(([label, tsa]) => [label, {issuer: item(tsa.issuer), tsa: item(tsa.cert),
    policy: {issuerSha256: sha(tsa.issuer), tsaSha256: sha(tsa.cert), policyOid: '1.3.6.1.4.1.55555.3161.11', maxAccuracyMicros: 2000000}}])),
  records,
};
const output = process.argv[2] ?? join(root, 'vectors', 'raw-holder-protection-end.json');
writeFileSync(output, JSON.stringify(corpus, null, 2) + '\n');
console.log('records', Object.keys(records).length);
