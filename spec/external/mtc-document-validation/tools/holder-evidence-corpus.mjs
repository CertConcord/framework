// Generates vectors/raw-holder-evidence.json (profile P5.5). The cases are vectors/raw-holder-evidence-cases.json.
// The ML-DSA-87 keys of the two TSAs, their CAs and the test log are made in memory for this corpus only; their private keys
// are never written and no key store is read. ML-DSA signatures are hedged, so a second run gives other bytes: the
// corpus is generated once and frozen, and the test checks its recorded sizes and digests.
//
// Two holders. The main holder kept an entry of a small new log: three entries under the RFC 9162 SHA-256 tree, the
// entry at index 1 carrying the commitment to a synthetic document, its inclusion path, and a profile section P2.1
// signed head by an ML-DSA-87 log key as checkpoint. No classical signature is made. The relative holder kept the
// frozen bytes of vectors/raw-mtc-relative.json unchanged: the relative certificate, its empty subtree proof and the
// Ed25519 checkpoint signatures; that entry holds no commitment, so it comes with no document. The facts of each
// holder are written here from the bytes, and the test derives them again.
//
// Usage: node tools/holder-evidence-corpus.mjs
import {createHash, createHmac, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {children, one, raw} from '../reference/der.mjs';

const root = join(import.meta.dirname, '..');
const load = name => JSON.parse(readFileSync(join(root, 'vectors', name), 'utf8'));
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
// Two independent TSAs, each under its own CA: A valid 2026 to 2036, B valid 2034 to 2046. The verifier's policy
// holds a timestamp protected until its TSA certificate ends.
const authority = (label, from, to) => {
  const validity = seq(tlv(0x17, Buffer.from(from + '0101000000Z')), tlv(0x17, Buffer.from(to + '0101000000Z')));
  const caKey = generateKeyPairSync('ml-dsa-87'), key = generateKeyPairSync('ml-dsa-87');
  const caName = name(`Holder evidence ML-DSA-87 TSA CA ${label}`);
  const issue = (serial, subject, subjectKey, extensions) => {
    const tbs = seq(hex('a003020102'), num(serial), ML87, caName, validity, subject,
      subjectKey.publicKey.export({type: 'spki', format: 'der'}), tlv(0xa3, seq(...extensions)));
    return seq(tbs, ML87, bit(sign(null, tbs, caKey.privateKey)));
  };
  const issuer = issue(1, caName, caKey, [ext('0603551d13', '30030101ff'), ext('0603551d0f', '03020106')]);
  const cert = issue(2, name(`Holder evidence ML-DSA-87 TSA ${label}`), key,
    [ext('0603551d13', '3000'), ext('0603551d0f', '03020780'), ext('0603551d25', '300a06082b06010505070308')]);
  return {issuer, cert, key, tbs: children(children(one(cert, 0x30))[0]),
    protectedUntil: Date.UTC(2000 + Number(to), 0, 1) / 1000};
};
const tsas = {A: authority('A', '26', '36'), B: authority('B', '34', '46')};

// TSTInfo accuracy is one second, so a token's claimed upper bound is its genTime plus one second.
let serial = 0x48450000;
const token = (covered, imprint, time, tsa) => {
  const info = seq(num(1), O.policy, seq(seq(O[imprint]), octet(H(imprint, covered))), num(serial++), tlv(0x18, Buffer.from(time)), seq(num(1)));
  const attrs = [seq(O.contentType, set(O.tstInfo)), seq(O.messageDigest, set(octet(H('sha512', info)))),
    seq(O.signingCertificateV2, set(seq(seq(seq(octet(H('sha256', tsa.cert)))))))].sort(Buffer.compare);
  const signedSet = set(...attrs);
  const signerInfo = seq(num(1), seq(raw(tsa.tbs[3]), raw(tsa.tbs[1])), seq(O.sha512),
    Buffer.concat([Buffer.from([0xa0]), signedSet.subarray(1)]), ML87, octet(sign(null, signedSet, tsa.key.privateKey)));
  return seq(O.signedData, tlv(0xa0, seq(num(3), set(seq(O.sha512)), seq(O.tstInfo, tlv(0xa0, octet(info))), tlv(0xa0, tsa.cert), set(signerInfo))));
};
// One single-chain record whose first ArchiveTimeStamp, by TSA A, has a one-level reduced hash tree over the hashes
// of object and members (RFC 4998 section 4.3), sorted. Each renewal [tsa, time] appends an ArchiveTimeStamp
// without a tree over the hash of the previous timestamp (section 5.2). An ArchiveTimeStamp names its algorithm
// unless it is SHA-256.
const groupRecord = (alg, objects, time, renewals = []) => {
  const named = alg === 'sha256' ? [] : [tlv(0xa0, O[alg])];
  const leaves = objects.map(item => H(alg, item)).sort(Buffer.compare);
  let previous = token(Buffer.concat(leaves), alg, time, tsas.A);
  const stamps = [seq(...named, tlv(0xa2, seq(...leaves.map(octet))), previous)];
  for (const [label, at] of renewals) {
    previous = token(previous, alg, at, tsas[label]);
    stamps.push(seq(...named, previous));
  }
  return seq(num(1), seq(seq(O[alg])), seq(seq(...stamps)));
};

import {assessRawMtcRelativeIssuance} from '../reference/raw-mtc-relative.mjs';

const b64 = item => Buffer.from(item.base64, 'base64');
const item = bytes => ({base64: bytes.toString('base64'), bytes: bytes.length, sha256: sha(bytes)});
const document = Buffer.from('CertConcord synthetic document kept by its holder for P5.5\n', 'utf8');
// A fixed test blinding value: the SHA-256 of a label. A real blinding value is secret and random.
const blinding = H('sha256', Buffer.from('CertConcord holder test blinding value', 'utf8'));
const commitment = createHmac('sha384', blinding).update(H('sha256', document)).digest();
const entry = Buffer.concat([Buffer.from('holder-entry-v1\n', 'ascii'), commitment, Buffer.from('\n', 'ascii')]);
const rebind = Buffer.concat([blinding, document]);
const rebindDigest = Buffer.concat([blinding, H('sha256', document)]);

// The main log (RFC 9162 section 2.1): leaf hash SHA-256(0x00 || entry), node hash SHA-256(0x01 || left || right).
const logEntries = [Buffer.from('CertConcord holder test log entry 0\n', 'ascii'), entry,
  Buffer.from('CertConcord holder test log entry 2\n', 'ascii')];
const leaf = bytes => H('sha256', Buffer.concat([Buffer.from([0]), bytes]));
const node = (l, r) => H('sha256', Buffer.concat([Buffer.from([1]), l, r]));
const leaves = logEntries.map(leaf);
const logRoot = node(node(leaves[0], leaves[1]), leaves[2]);
// The inclusion path of index 1 in a tree of size 3, sibling hashes concatenated in path order.
const proof = Buffer.concat([leaves[0], leaves[2]]);
const logKey = generateKeyPairSync('ml-dsa-87');
const logId = 'certconcord-holder-test-log';
const headRaw = Buffer.from(JSON.stringify({version: 1, logId, treeSize: 3, rootSha256: logRoot.toString('hex'),
  issuedAt: 1790000000}), 'utf8');
const headSignature = sign(null, Buffer.concat([Buffer.from('MTC-DV-PUBLICATION-HEAD-v1\0', 'ascii'), headRaw]),
  logKey.privateKey);
// The profile section P5.1 publication-head item layout: the head JSON followed by its signature.
const checkpoint = Buffer.concat([headRaw, headSignature]);

// The relative holder: frozen bytes, and facts from the existing relative issuance check of them.
const relative = load('raw-mtc-relative.json');
const roles = ['ca', 'mirror'];
const relativeEntry = b64(relative.objects['relative-one']);
const relativeProof = Buffer.from(relative.subtreeProofHex, 'hex');
const relativeCheckpoint = Buffer.concat(roles.flatMap(role =>
  [b64(relative.checkpoints[role].message), b64(relative.checkpoints[role].signature)]));
const relativeResult = assessRawMtcRelativeIssuance({certificateDer: relativeEntry, policy: relative.policy,
  landmarkPublication: b64(relative.publication), subtreeConsistencyProof: relativeProof,
  checkpointSignatures: roles.map(role => ({idHex: relative.checkpoints[role].idHex,
    message: b64(relative.checkpoints[role].message), signature: b64(relative.checkpoints[role].signature)}))});
if (relativeResult.decision !== 'RELATIVE_ISSUANCE_BOUND') throw new Error('relative corpus does not verify');
const ed = relativeCheckpoint, ml = checkpoint;

const records = {
  'relative-group-in-time': ['sha256', [relativeEntry, relativeProof, ed], '20261101000000Z',
    'SHA-256 group over the relative entry, its proof and its Ed25519 checkpoint, before the Ed25519 deadline'],
  'relative-group-deadline-second': ['sha256', [relativeEntry, relativeProof, ed], '20261201235959Z',
    'as relative-group-in-time with the claimed upper bound at the Ed25519 deadline second'],
  'main-group-sha512': ['sha512', [entry, proof, ml], '20290601000000Z',
    'SHA-512 group over the main entry, proof and checkpoint, made by an archive without the document'],
  'main-group-sha256': ['sha256', [entry, proof, ml], '20290601000000Z',
    'SHA-256 group over the main entry, proof and checkpoint, made before SHA-256 ends'],
  'rebind-full': ['sha512', [rebind, entry, proof, ml], '20290601000000Z',
    'SHA-512 rebinding: blinding value and document as one object, with entry, proof and checkpoint'],
  'rebind-deadline-second': ['sha512', [rebind, entry, proof, ml], '20291231235959Z',
    'as rebind-full with the claimed upper bound at the SHA-256 deadline second'],
  'rebind-old-digest': ['sha512', [rebindDigest, entry, proof, ml], '20290601000000Z',
    'as rebind-full over the blinding value and the SHA-256 digest of the document'],
  'rebind-entry-only': ['sha512', [rebind, entry], '20290601000000Z',
    'SHA-512 rebinding of the document object with the entry only'],
  'rebind-renewed-in-time': ['sha512', [rebind, entry, proof, ml], '20290601000000Z',
    'as rebind-full, its timestamp renewed by TSA B before the protection of TSA A ends', [['B', '20350601000000Z']]],
  'rebind-renewed-late': ['sha512', [rebind, entry, proof, ml], '20290601000000Z',
    'as rebind-full, its timestamp renewed by TSA B after the protection of TSA A ended', [['B', '20360601000000Z']]],
  'rebind-future': ['sha512', [rebind, entry, proof, ml], '20310601000000Z',
    'as rebind-full with a genTime after the evaluation time of its case'],
};
const out = {};
for (const [id, [alg, objects, time, description, renewals = []]] of Object.entries(records))
  out[id] = {description, timestamps: [['A', ...renewals.map(([label]) => label)]],
    ...item(groupRecord(alg, objects, time, renewals))};
// A rebinding whose TSA signature has one byte changed: the record is rejected and supports nothing.
{
  const bytes = b64(out['rebind-full']);
  bytes[bytes.length - 1] ^= 1;
  out['rebind-corrupted-signature'] = {description: 'rebind-full with the last byte of the TSA signature changed',
    timestamps: [['A']], ...item(bytes)};
}
const corpus = {
  format: 'original-holder-evidence-corpus-v1',
  description: 'P5.5 holders with RFC 4998 records from two independent ML-DSA-87 TSAs; each record names the TSA of each timestamp. The main holder kept an entry, inclusion path and ML-DSA-87 signed head of a new three-entry log, and the document and blinding value its commitment names. The relative holder kept the frozen relative certificate, subtree proof and Ed25519 checkpoint signatures.',
  commitment: {scheme: 'hmac-sha384-sha256', offset: 16, length: 48},
  tsas: Object.fromEntries(Object.entries(tsas).map(([label, tsa]) => [label, {issuer: item(tsa.issuer), tsa: item(tsa.cert),
    protectedUntil: tsa.protectedUntil, policy: {issuerSha256: sha(tsa.issuer), tsaSha256: sha(tsa.cert),
      policyOid: '1.3.6.1.4.1.55555.3161.11', maxAccuracyMicros: 2000000}}])),
  holders: {
    main: {entry: item(entry), proof: item(proof), checkpoint: item(checkpoint), document: item(document), blinding: item(blinding),
      log: {logId, entryIndex: 1, treeSize: 3, headBytes: headRaw.length,
        logPublicKeySpkiBase64: logKey.publicKey.export({type: 'spki', format: 'der'}).toString('base64'),
        entries: logEntries.map(item), layout: 'proof: RFC 9162 inclusion path, sibling hashes concatenated; checkpoint: profile section P2.1 head JSON followed by its ML-DSA-87 signature'}},
    relative: {entry: item(relativeEntry), proof: item(relativeProof), checkpoint: item(relativeCheckpoint),
      source: 'vectors/raw-mtc-relative.json relative-one, subtreeProofHex, checkpoints ca and mirror',
      layout: 'checkpoint: for each of ca and mirror, the message followed by the signature'},
  },
  facts: {
    main: {proofVerified: true, entrySha256: sha(entry), hashes: ['sha256'], classicalSignatures: []},
    mainProofAltered: {proofVerified: false, entrySha256: sha(entry), hashes: ['sha256'], classicalSignatures: []},
    relative: {proofVerified: true, entrySha256: sha(relativeEntry), hashes: ['sha256'],
      classicalSignatures: relativeResult.classicalSignatures},
  },
  records: out,
};
writeFileSync(join(root, 'vectors', 'raw-holder-evidence.json'), JSON.stringify(corpus, null, 2) + '\n');
console.log('entry', entry.length, 'proof', proof.length, 'checkpoint', checkpoint.length, 'records', Object.keys(out).length,
  'relative classical', relativeResult.classicalSignatures.length);
