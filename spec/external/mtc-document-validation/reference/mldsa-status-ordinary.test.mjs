import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {certificate} from './cert-der.mjs';
import {COMPOSITE_ALGORITHMS, compositeMessage} from './composite-mldsa.mjs';
import {crlSignedBy, parseCrl} from './crl-der.mjs';
import {ocspSignedBy, parseOcsp} from './ocsp-der.mjs';
import {assessRawStatus} from './raw-status.mjs';

// ML-DSA and composite ML-DSA CRL and OCSP signers on the ordinary status path, with every certificate, CRL and OCSP
// response made in memory here and never stored. The CA certificates are signed by an ML-DSA-87 root. Only the cases
// listed in testKeyException sign with a composite or classical key, and a test compares that with the list.
const {cases, testKeyException} = JSON.parse(readFileSync(new URL('../vectors/raw-mldsa-status-ordinary-cases.json', import.meta.url), 'utf8'));
const tlv = (tag, value) => { const n = value.length; return Buffer.concat([Buffer.from([tag]),
  n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : n < 65536 ? Buffer.from([0x82, n >> 8, n & 255])
    : Buffer.from([0x83, n >> 16, (n >> 8) & 255, n & 255]), value]); };
const seq = (...v) => tlv(0x30, Buffer.concat(v));
const bit = b => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const hex = h => Buffer.from(h, 'hex');
const octet = b => tlv(0x04, b);
const gt = s => tlv(0x18, Buffer.from(s));
const utc = s => tlv(0x17, Buffer.from(s));
const sha = (alg, b) => createHash(alg).update(b).digest();
const flip = (bytes, at) => { const b = Buffer.from(bytes); b[at < 0 ? b.length + at : at] ^= 1; return b; };
const ext = (o, v, critical = false) => seq(hex(o), ...(critical ? [hex('0101ff')] : []), octet(v));
const name = label => seq(tlv(0x31, seq(hex('0603550403'), tlv(0x0c, Buffer.from(label)))));
const validity = seq(utc('260101000000Z'), utc('360101000000Z'));
const URI = 'http://crl.example/ordinary.crl';
const distributionPoints = (uri, reasons) => seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(uri)))),
  ...(reasons ? [tlv(0x81, reasons)] : [])));
const ID = {
  'ml-dsa-44': seq(hex('0609608648016503040311')), 'ml-dsa-65': seq(hex('0609608648016503040312')),
  'ml-dsa-87': seq(hex('0609608648016503040313')), ecdsaSha256: seq(hex('06082a8648ce3d040302')),
  sha1: seq(hex('06052b0e03021a'), hex('0500')),
};
const withNull = node => seq(node.subarray(2), hex('0500'));

// Which case is signing with a composite or classical key.
let current = null;
const signedBy = new Set();
const signing = () => { assert.ok(current, 'a composite or classical signature outside a listed case'); signedBy.add(current); };

const composite = label => Object.values(COMPOSITE_ALGORITHMS).find(a => a.name === label);
function compositeSigner(label) {
  const algorithm = composite(label);
  const ml = generateKeyPairSync(algorithm.mlDsa);
  const t = algorithm.traditional;
  const trad = t.kind === 'ec' ? generateKeyPairSync('ec', {namedCurve: t.curve}) : generateKeyPairSync('ed25519');
  const jwk = trad.publicKey.export({format: 'jwk'});
  const tradPublic = t.kind === 'ec'
    ? Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]) : Buffer.from(jwk.x, 'base64url');
  const mlSpki = ml.publicKey.export({type: 'spki', format: 'der'});
  const mlRaw = mlSpki.subarray(mlSpki.length - {44: 1312, 65: 1952, 87: 2592}[algorithm.mlDsa.slice(-2)]);
  const identifier = hex(algorithm.identifierHex);
  return {identifier, spki: seq(identifier, bit(Buffer.concat([mlRaw, tradPublic]))), sign: data => {
    signing();
    const message = compositeMessage(algorithm, data);
    const tradSignature = t.kind === 'ed25519' ? sign(null, message, trad.privateKey) : sign(t.digest, message, trad.privateKey);
    return Buffer.concat([sign(null, message, {key: ml.privateKey, context: Buffer.from(algorithm.label, 'ascii')}), tradSignature]);
  }};
}
function mlDsaSigner(type) {
  const key = generateKeyPairSync(type);
  return {identifier: ID[type], spki: key.publicKey.export({type: 'spki', format: 'der'}), sign: data => sign(null, data, key.privateKey)};
}
function ecdsaSigner() {
  const key = generateKeyPairSync('ec', {namedCurve: 'P-256'});
  return {identifier: ID.ecdsaSha256, spki: key.publicKey.export({type: 'spki', format: 'der'}),
    sign: data => { signing(); return sign('sha256', data, key.privateKey); }};
}

let serial = 0x10;
const issue = (issuerName, issuer, subjectName, spki, extensions) => {
  const tbs = seq(hex('a003020102'), tlv(0x02, Buffer.from([serial++])), issuer.identifier, issuerName, validity, subjectName, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, issuer.identifier, bit(issuer.sign(tbs)));
};
const rootName = name('Ordinary status root'), caName = name('Ordinary status CA');
const root = mlDsaSigner('ml-dsa-87');
const CA_EXTENSIONS = [ext('0603551d13', seq(hex('0101ff')), true), ext('0603551d0f', hex('03020186'), true)];
const RESPONDER_EXTENSIONS = [ext('0603551d13', seq(), true), ext('0603551d0f', hex('03020780'), true),
  ext('0603551d25', seq(hex('06082b06010505070309'))), ext('06092b0601050507300105', hex('0500'))];
// One CA per signer, of one name; its target is signed by it and names URI as its distribution point.
const authority = signer => {
  const der = issue(rootName, root, caName, signer.spki, CA_EXTENSIONS);
  const target = issue(caName, signer, name('Ordinary status target'), mlDsaSigner('ml-dsa-44').spki,
    [ext('0603551d13', seq(), true), ext('0603551d0f', hex('03020780'), true), ext('0603551d1f', distributionPoints(URI))]);
  return {signer, der, target, serial: certificate(target).serial};
};

// A complete CRL of the CA's name signed by `signer` under `identifier`, listing `revoked` serials, with an optional
// issuing distribution point.
function crl(signer, {identifier = signer.identifier, revoked = [], idp = null} = {}) {
  const entries = revoked.length ? [seq(...revoked.map(s => seq(tlv(0x02, hex(s)), utc('260515000000Z'))))] : [];
  const extensions = [ext('0603551d14', tlv(0x02, Buffer.from([1]))), ...(idp ? [ext('0603551d1c', idp, true)] : [])];
  const tbs = seq(hex('020101'), identifier, caName, utc('260601000000Z'), utc('260701000000Z'), ...entries, tlv(0xa0, seq(...extensions)));
  return seq(tbs, identifier, bit(signer.sign(tbs)));
}
// A successful BasicOCSPResponse for the target, good, signed by `signer` whose certificate subject is responderName.
function ocsp(ca, signer, {identifier = signer.identifier, responderName = caName, certs = []} = {}) {
  const issuer = certificate(ca.der);
  const certId = seq(ID.sha1, octet(sha('sha1', issuer.subject)), octet(sha('sha1', issuer.publicKeyBits)), tlv(0x02, hex(ca.serial)));
  const single = seq(certId, hex('8000'), gt('20260601000000Z'), tlv(0xa0, gt('20260701000000Z')));
  const data = seq(tlv(0xa1, responderName), gt('20260601000000Z'), seq(single));
  const basic = seq(data, identifier, bit(signer.sign(data)), ...(certs.length ? [tlv(0xa0, seq(...certs))] : []));
  return seq(tlv(0x0a, Buffer.from([0])), tlv(0xa0, seq(hex('06092b0601050507300101'), octet(basic))));
}
const at = Date.UTC(2026, 5, 1, 6) / 1000, knownAt = Date.UTC(2026, 5, 2) / 1000;
const digest = b => sha('sha256', b).toString('hex');
const status = (kind, ca, recordDer, slots = {}, policy = {}) => {
  const r = assessRawStatus({kind, recordDer, targetDer: ca.target, issuerDer: ca.der, stateAt: at, knownAt, ...slots,
    policy: {issuerSha256: digest(ca.der), sourceId: 's', compromiseMode: 'revocation-time-only',
      ...(kind === 'CRL' ? {crlDistributionPoint: URI} : {}), ...policy},
    admittedReceipt: {recordSha256: digest(recordDer), observedAt: Date.UTC(2026, 5, 1, 12) / 1000, sourceId: 's'}});
  return r.reasons.length ? `${r.decision} ${r.reasons[0]}` : `${r.decision} ${r.status}`;
};
const outcome = f => {
  try { const r = f(); return r === true ? 'SIGNED_BY' : r === false ? 'NOT_SIGNED_BY' : r; }
  catch (e) { if (e.code && !e.code.startsWith('ERR_')) return `THROWS ${e.code}`; throw e; }
};
const computed = {};
const run = (id, f) => { current = id; try { computed[id] = outcome(f); } finally { current = null; } };

// Pure ML-DSA CAs, made outside any case: their signatures are post-quantum.
const ml = Object.fromEntries(['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'].map(t => [t, authority(mlDsaSigner(t))]));
for (const t of Object.keys(ml)) {
  run(`ordinary-crl-${t}`, () => status('CRL', ml[t], crl(ml[t].signer)));
  run(`ordinary-ocsp-${t}`, () => status('OCSP', ml[t], ocsp(ml[t], ml[t].signer)));
}
const ca65 = ml['ml-dsa-65'];
run('ordinary-crl-ml-dsa-65-revoked', () => status('CRL', ca65, crl(ca65.signer, {revoked: [ca65.serial]})));
run('ordinary-crl-ml-dsa-65-parameters', () => status('CRL', ca65, crl(ca65.signer, {identifier: withNull(ID['ml-dsa-65'])})));
run('ordinary-crl-ml-dsa-65-other-parameter-set', () => status('CRL', ca65, crl(ca65.signer, {identifier: ID['ml-dsa-87']})));
run('ordinary-crl-ml-dsa-65-altered', () => status('CRL', ca65, flip(crl(ca65.signer), -10)));
// A CRL limited to keyCompromise (onlySomeReasons): still read as a reason partition on the ordinary path.
run('ordinary-crl-ml-dsa-65-reason-partition', () => status('CRL', ca65, crl(ca65.signer,
  {idp: seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(URI)))), tlv(0x83, hex('0640')))})));
run('ordinary-ocsp-ml-dsa-65-parameters', () => status('OCSP', ca65, ocsp(ca65, ca65.signer, {identifier: withNull(ID['ml-dsa-65'])})));
run('ordinary-ocsp-ml-dsa-65-other-parameter-set', () => status('OCSP', ca65, ocsp(ca65, ca65.signer, {identifier: ID['ml-dsa-44']})));
run('ordinary-ocsp-ml-dsa-65-altered', () => status('OCSP', ca65, flip(ocsp(ca65, ca65.signer), -10)));
// A delegated responder with an ML-DSA-87 key, issued by the ML-DSA-65 CA, and a new-key CRL signer after a rollover.
const responderKey = mlDsaSigner('ml-dsa-87'), responderName = name('Ordinary status responder');
const responder = issue(caName, ca65.signer, responderName, responderKey.spki, RESPONDER_EXTENSIONS);
run('ordinary-ocsp-ml-dsa-87-delegated-responder', () => status('OCSP', ca65,
  ocsp(ca65, responderKey, {responderName, certs: [responder]}), {responderDer: responder}));
// The altered controls carry no certificates, so the changed byte lies in the response signature.
run('ordinary-ocsp-ml-dsa-87-delegated-responder-altered', () => status('OCSP', ca65,
  flip(ocsp(ca65, responderKey, {responderName}), -10), {responderDer: responder}));
const newKey = mlDsaSigner('ml-dsa-87');
const crlSigner = issue(rootName, root, caName, newKey.spki, CA_EXTENSIONS);
run('ordinary-crl-ml-dsa-87-new-key-signer', () => status('CRL', ca65, crl(newKey), {crlSignerDer: crlSigner},
  {crlSignerSha256: digest(crlSigner)}));

// Composite ML-DSA CAs: each case makes its own CA, which signs the target certificate and the record. A case that
// reuses another case's bytes signs nothing.
const P384 = 'id-MLDSA87-ECDSA-P384-SHA512';
const made = {};
run('ordinary-crl-composite-mldsa87-p384', () => {
  const ca = made.crl = authority(compositeSigner(P384));
  made.crlRecord = crl(ca.signer);
  return status('CRL', ca, made.crlRecord);
});
run('ordinary-ocsp-composite-mldsa87-p384', () => {
  const ca = made.ocsp = authority(compositeSigner(P384));
  made.ocspRecord = ocsp(ca, ca.signer);
  return status('OCSP', ca, made.ocspRecord);
});
run('ordinary-ocsp-composite-mldsa44-ed25519', () => {
  const ca = authority(compositeSigner('id-MLDSA44-Ed25519-SHA512'));
  return status('OCSP', ca, ocsp(ca, ca.signer));
});
run('ordinary-ocsp-composite-other-identifier', () => {
  const ca = authority(compositeSigner(P384));
  return status('OCSP', ca, ocsp(ca, ca.signer, {identifier: hex(composite('id-MLDSA65-ECDSA-P384-SHA512').identifierHex)}));
});
// A delegated responder with a composite key, issued by the ML-DSA-65 CA.
run('ordinary-ocsp-composite-delegated-responder', () => {
  const key = compositeSigner(P384), subject = name('Ordinary status composite responder');
  const der = made.compositeResponder = issue(caName, ca65.signer, subject, key.spki, RESPONDER_EXTENSIONS);
  made.compositeAltered = flip(ocsp(ca65, key, {responderName: subject}), -10);
  return status('OCSP', ca65, ocsp(ca65, key, {responderName: subject, certs: [der]}), {responderDer: der});
});
run('ordinary-ocsp-composite-delegated-responder-altered', () => status('OCSP', ca65, made.compositeAltered,
  {responderDer: made.compositeResponder}));
run('ordinary-ocsp-composite-altered', () => status('OCSP', made.ocsp, flip(made.ocspRecord, -10)));
run('ordinary-crl-composite-altered', () => status('CRL', made.crl, flip(made.crlRecord, -10)));
run('ocsp-composite-signed-by-ordinary-path', () => ocspSignedBy(made.ocspRecord, made.ocsp.der));
run('ocsp-composite-signed-by-altered', () => ocspSignedBy(flip(made.ocspRecord, -10), made.ocsp.der));
run('ocsp-composite-signed-by-direct-mtc-ca', () => ocspSignedBy(made.ocspRecord, made.ocsp.der, {directMtcCa: true}));
run('ocsp-composite-direct-mtc-ca', () => { parseOcsp({recordDer: made.ocspRecord, target: certificate(made.ocsp.target),
  issuer: certificate(made.ocsp.der), directMtcCa: true}); return 'PARSED'; });
run('crl-composite-signed-by-ordinary-path', () => crlSignedBy(made.crlRecord, certificate(made.crl.der)));

// ECDSA P-256 is a section 4.1 profile of the TSA paths only: refused on the ordinary path, read on a TSA path.
run('ordinary-crl-ecdsa-p256', () => {
  const ca = made.ec = authority(ecdsaSigner());
  made.ecCrl = crl(ca.signer);
  made.ecOcsp = ocsp(ca, ca.signer);
  return status('CRL', ca, made.ecCrl);
});
run('ordinary-ocsp-ecdsa-p256', () => status('OCSP', made.ec, made.ecOcsp));
run('crl-ecdsa-p256-signed-by-ordinary-path', () => crlSignedBy(made.ecCrl, certificate(made.ec.der)));
run('crl-ecdsa-p256-signed-by-tsa-path', () => crlSignedBy(made.ecCrl, certificate(made.ec.der), {mlDsaIssuer: true}));
run('ocsp-ecdsa-p256-signed-by-ordinary-path', () => ocspSignedBy(made.ecOcsp, made.ec.der));
run('ocsp-ecdsa-p256-signed-by-tsa-path', () => ocspSignedBy(made.ecOcsp, made.ec.der, {mlDsaIssuer: true}));
run('crl-ecdsa-p256-parsed-on-tsa-path', () => { parseCrl({recordDer: made.ecCrl, target: certificate(made.ec.target),
  issuer: certificate(made.ec.der), mlDsaIssuer: true}); return 'PARSED'; });

// A delegated responder's own status from its issuer's CRL (RFC 6960 section 4.2.2.2.1) is read under the
// ordinary path's algorithms on every path: RSA with SHA-256, ML-DSA and composite ML-DSA, never a section 4.1 profile.
const RESPONDER_URI = 'http://crl.example/responder.crl';
const statusResponder = (ca, subject) => {
  const key = mlDsaSigner('ml-dsa-87');
  const der = issue(caName, ca.signer, subject, key.spki, [...RESPONDER_EXTENSIONS.slice(0, 3),
    ext('0603551d1f', distributionPoints(RESPONDER_URI))]);
  return {key, der, subject, record: ocsp(ca, key, {responderName: subject, certs: [der]}), crl: crl(ca.signer)};
};
const byCrl = (ca, r) => status('OCSP', ca, r.record, {responderDer: r.der, responderCrlDer: r.crl},
  {responderCrlSha256: digest(r.crl), responderCrlDistributionPoint: RESPONDER_URI});
const mlResponder = statusResponder(ca65, name('Ordinary status CRL-checked responder'));
run('ordinary-ocsp-responder-status-by-ml-dsa-65-crl', () => byCrl(ca65, mlResponder));
run('ordinary-ocsp-responder-status-by-ml-dsa-65-crl-altered', () => byCrl(ca65, {...mlResponder, crl: flip(mlResponder.crl, -10)}));
run('ordinary-ocsp-responder-status-by-ecdsa-p256-crl', () => byCrl(made.ec, made.ecResponder =
  statusResponder(made.ec, name('Ordinary status ECDSA-issued responder'))));
// On a TSA path the responder CRL keeps the ordinary admission: ML-DSA is read, the section 4.1 profiles are not.
const onTsaPath = (ca, r) => {
  parseOcsp({recordDer: r.record, target: certificate(ca.target), issuer: certificate(ca.der), responderDer: r.der,
    mlDsaIssuer: true, responderCrl: {der: r.crl, distributionPoint: RESPONDER_URI, compromiseMode: 'revocation-time-only'}});
  return 'PARSED';
};
run('tsa-path-ocsp-responder-status-by-ml-dsa-65-crl', () => onTsaPath(ca65, mlResponder));
run('tsa-path-ocsp-responder-status-by-ecdsa-p256-crl', () => onTsaPath(made.ec, made.ecResponder));

test('exactly the listed cases sign with a composite or classical key', () => {
  assert.deepEqual([...signedBy].sort(), testKeyException.map(x => x.id).sort());
  for (const x of testKeyException) assert.ok(typeof x.reason === 'string' && x.reason.length > 20, x.id);
});
test('every case has a computed result', () => assert.deepEqual(Object.keys(computed).sort(), cases.map(c => c.id).sort()));
for (const c of cases) test(c.id, () => assert.equal(computed[c.id], c.expected));
