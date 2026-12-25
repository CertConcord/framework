import test from 'node:test';
import assert from 'node:assert/strict';
import {constants, createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {CLASSICAL_DEADLINES, certificate, classicalEntry, reportClassical, x509Verified} from './cert-der.mjs';
import {COMPOSITE_ALGORITHMS, compositeMessage, compositePublicKey, compositeVerify} from './composite-mldsa.mjs';
import {crlSignedBy, parseCrl} from './crl-der.mjs';
import {bitString, children, one, raw} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), 'utf8'));
const corpus = load('raw-mtc-composite-mldsa.json');
const {cases, testKeyException} = load('raw-mtc-composite-mldsa-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const m = b64(corpus.m);

const tlv = (tag, value) => { const n = value.length; return Buffer.concat([Buffer.from([tag]),
  n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : n < 65536 ? Buffer.from([0x82, n >> 8, n & 255])
    : Buffer.from([0x83, n >> 16, (n >> 8) & 255, n & 255]), value]); };
const seq = (...v) => tlv(0x30, Buffer.concat(v));
const bit = b => tlv(0x03, Buffer.concat([Buffer.from([0]), b]));
const hex = h => Buffer.from(h, 'hex');
const flip = (bytes, at) => { const b = Buffer.from(bytes); b[at < 0 ? b.length + at : at] ^= 1; return b; };
const outcome = f => {
  try { const r = f(); return r === true ? 'SIGNED_BY' : r === false ? 'NOT_SIGNED_BY' : r; }
  catch (e) {
    if (e.code && !e.code.startsWith('ERR_')) return `THROWS ${e.code}`;
    if (/composite ML-DSA combination not supported/.test(e.message)) return 'THROWS UNSUPPORTED';
    throw e;
  }
};
const composite = name => Object.values(COMPOSITE_ALGORITHMS).find(a => a.name === name);
const identifier = a => hex(a.identifierHex);
const withParameters = a => seq(hex(a.identifierHex.slice(4)), hex('0500'));
const MLDSA87 = seq(hex('0609608648016503040313'));
const P384_ECDSA = seq(hex('06082a8648ce3d040303'));
const computed = {};

// RFC 10073 Appendix E, verified with the empty ctx that X.509 uses.
const spkiOf = x5c => certificate(x5c).spkiDer;
for (const t of corpus.tests) {
  const base = `composite-${t.tcId.slice(3).toLowerCase()}`;
  const x5c = b64(t.x5c), s = b64(t.s);
  const unsupported = r => r.replace('THROWS UNSUPPORTED', 'UNSUPPORTED');
  computed[`${base}-signature`] = unsupported(outcome(() =>
    compositeVerify(compositePublicKey(spkiOf(x5c), 'UNSUPPORTED'), m, s) ? 'VALID' : 'INVALID'));
  computed[`${base}-certificate`] = unsupported(outcome(() =>
    x509Verified('certificate', certificate(x5c), certificate(x5c)) ? 'VALID' : 'INVALID'));
  if (!COMPOSITE_ALGORITHMS[t.oid].supported) continue;
  const key = compositePublicKey(spkiOf(x5c), 'UNSUPPORTED');
  const check = sig => compositeVerify(key, m, sig) ? 'VALID' : 'INVALID';
  computed[`${base}-context-signature`] = check(b64(t.sWithContext));
  computed[`${base}-altered-mldsa`] = check(flip(s, 0));
  // The last byte of an RSA or Ed25519 signature, or the last byte of the ECDSA s value.
  computed[`${base}-altered-traditional`] = check(flip(s, -1));
  computed[`${base}-truncated`] = check(s.subarray(0, s.length - 1));
  computed[`${base}-extended`] = check(Buffer.concat([s, Buffer.from([0])]));
}

test('composite corpus names RFC 10073 Appendix E and carries no private key', () => {
  assert.equal(corpus.format, 'original-mtc-composite-mldsa-corpus-v1');
  assert.equal(corpus.source.document, 'RFC 10073');
  assert.equal(corpus.tests.length, 18);
  for (const t of [...corpus.tests, corpus.pureMlDsa87]) {
    assert.deepEqual(Object.keys(t).sort(), ['oid', 'pk', 's', 'sWithContext', 'tcId', 'x5c', 'x5cSha256',
      ...(t === corpus.pureMlDsa87 ? [] : ['label'])].sort());
    assert.equal(createHash('sha256').update(b64(t.x5c)).digest('hex'), t.x5cSha256);
    // The raw public key of the vector is the subjectPublicKey of its certificate.
    assert.ok(b64(t.pk).equals(Buffer.from(certificate(b64(t.x5c)).publicKeyBits)));
  }
  for (const t of corpus.tests) assert.equal(COMPOSITE_ALGORITHMS[t.oid].name, t.tcId);
  assert.deepEqual(Object.values(COMPOSITE_ALGORITHMS).filter(a => !a.supported).map(a => a.name),
    ['id-MLDSA65-ECDSA-brainpoolP256r1-SHA512', 'id-MLDSA87-ECDSA-brainpoolP384r1-SHA512', 'id-MLDSA87-Ed448-SHAKE256']);
  // The Labels are those of RFC 10073 section 6, which for brainpool differ from the names.
  for (const t of corpus.tests) assert.equal(COMPOSITE_ALGORITHMS[t.oid].label, t.label);
});

// Cases built from the Appendix E vector of MLDSA87-ECDSA-P384-SHA512 without signing anything. A certificate rebuilt
// here keeps the vector's signature value, which then no longer verifies; the cases fail before or at verification.
const p384Vector = corpus.tests.find(t => t.tcId === 'id-MLDSA87-ECDSA-P384-SHA512');
const vectorDer = b64(p384Vector.x5c), vectorS = b64(p384Vector.s), vectorCtx = b64(p384Vector.sWithContext);
const ML87 = 4627, ML87_KEY = 2592;
const vectorKey = compositePublicKey(spkiOf(vectorDer), 'UNSUPPORTED');
const parts = children(one(vectorDer, 0x30));
const tbsFields = children(parts[0]).map(raw);
const at = children(parts[0])[0].tag === 0xa0 ? 1 : 0;
const vectorSignature = bitString(parts[2]).bytes;
// Rebuilds the vector certificate with some TBSCertificate fields, its outer algorithm or its signature replaced.
function rebuild({inner, outer = inner, spki, extensions, signature = vectorSignature} = {}) {
  const fields = [...tbsFields];
  if (inner) fields[at + 1] = inner;
  if (spki) fields[at + 5] = spki;
  if (extensions) fields.splice(at + 6, fields.length - at - 6, tlv(0xa3, seq(...extensions)));
  return seq(seq(...fields), outer ?? raw(parts[1]), bit(signature));
}
const vectorKeyBits = Buffer.from(certificate(vectorDer).publicKeyBits);
const ext = (o, v, c = false) => seq(hex(o), ...(c ? [hex('0101ff')] : []), tlv(0x04, v));
const keyUsage = bits => [ext('0603551d0f', hex(bits), true)];
const verified = (targetDer, issuerDer) => outcome(() => x509Verified('certificate', certificate(targetDer), certificate(issuerDer)));
const parsedCertificate = der => outcome(() => { certificate(der); return 'PARSED'; });
const check87 = sig => compositeVerify(vectorKey, m, sig) ? 'VALID' : 'INVALID';
computed['composite-appendix-halves-exchanged'] = check87(Buffer.concat([vectorS.subarray(0, ML87), vectorCtx.subarray(ML87)]));
computed['composite-appendix-mldsa-half-truncated'] = check87(Buffer.concat([vectorS.subarray(1, ML87), vectorS.subarray(ML87)]));
// A component key alone: an issuer holding only the ML-DSA or only the P-384 component, and the vector's certificate
// relabelled as signed by that component alone, with that half of the composite signature.
const mlOnlyIssuer = rebuild({spki: seq(MLDSA87, bit(vectorKeyBits.subarray(0, ML87_KEY)))});
const p384Spki = seq(seq(hex('06072a8648ce3d0201'), hex('06052b81040022')), bit(vectorKeyBits.subarray(ML87_KEY)));
const p384OnlyIssuer = rebuild({spki: p384Spki, inner: P384_ECDSA});
computed['composite-appendix-mldsa-half-alone'] =
  verified(rebuild({inner: MLDSA87, signature: vectorSignature.subarray(0, ML87)}), mlOnlyIssuer);
computed['composite-appendix-traditional-half-alone'] =
  verified(rebuild({inner: P384_ECDSA, signature: vectorSignature.subarray(ML87)}), p384OnlyIssuer);
computed['composite-appendix-composite-key-plain-mldsa'] = verified(b64(corpus.pureMlDsa87.x5c), vectorDer);
const p384 = composite('id-MLDSA87-ECDSA-P384-SHA512');
computed['composite-appendix-certificate-identifier-parameters'] = parsedCertificate(rebuild({inner: withParameters(p384)}));
computed['composite-appendix-certificate-signature-fields-differ'] =
  parsedCertificate(rebuild({outer: identifier(composite('id-MLDSA65-ECDSA-P384-SHA512'))}));
computed['composite-appendix-certificate-key-parameters'] =
  parsedCertificate(rebuild({spki: seq(withParameters(p384), bit(vectorKeyBits))}));
computed['composite-appendix-certificate-key-usage-encipherment'] = parsedCertificate(rebuild({extensions: keyUsage('030205a0')}));
computed['composite-appendix-certificate-key-usage-agreement-only'] = parsedCertificate(rebuild({extensions: keyUsage('03020308')}));
computed['composite-appendix-certificate-key-usage-signature'] = parsedCertificate(rebuild({extensions: keyUsage('03020780')}));
// Keys of a supported combination that do not decode: the RSA3072 combination .41 with the ML-DSA-65 key of its vector
// and the 2048-bit RSA key of the .37 vector; a P-384 point with prefix 06; a compressed P-384 point.
const decoded = spki => outcome(() => { compositePublicKey(spki, 'UNSUPPORTED'); return 'PARSED'; });
const keyOf = name => Buffer.from(certificate(b64(corpus.tests.find(t => t.tcId === name).x5c)).publicKeyBits);
computed['composite-appendix-key-rsa-size-mismatch'] = decoded(seq(identifier(composite('id-MLDSA65-RSA3072-PSS-SHA512')),
  bit(Buffer.concat([keyOf('id-MLDSA65-RSA3072-PSS-SHA512').subarray(0, 1952), keyOf('id-MLDSA44-RSA2048-PSS-SHA256').subarray(1312)]))));
const withPoint = point => seq(identifier(composite('id-MLDSA87-ECDSA-P384-SHA512')), bit(Buffer.concat([vectorKeyBits.subarray(0, ML87_KEY), point])));
const vectorPoint = vectorKeyBits.subarray(ML87_KEY);
computed['composite-appendix-key-point-prefix-06'] = decoded(withPoint(Buffer.concat([Buffer.from([6]), vectorPoint.subarray(1)])));
computed['composite-appendix-key-compressed-point'] =
  decoded(withPoint(Buffer.concat([Buffer.from([2 + (vectorPoint[96] & 1)]), vectorPoint.subarray(1, 49)])));
// A verified certificate signature is reported with its algorithm and role.
const reported = r => r.compositeSignatures.map(x => `${x.algorithm} ${x.role}`).join(', ');
computed['composite-appendix-certificate-signature-reported'] = reported(reportClassical(() => {
  assert.ok(x509Verified('certificate', certificate(vectorDer), certificate(vectorDer)));
  return {decision: 'GOOD'};
}));
computed['composite-appendix-certificate-malformed-issuer-key'] =
  verified(vectorDer, rebuild({spki: seq(identifier(p384), bit(vectorKeyBits.subarray(0, vectorKeyBits.length - 1)))}));

// Composite keys made in memory at test time. Only the cases listed in testKeyException may sign with them, or with
// a classical key; `signing` records which case does, and a test compares that with the list.
let current = null;
const signedBy = new Set();
const signing = () => { assert.ok(current, 'a composite or classical signature outside a listed case'); signedBy.add(current); };
const run = (id, f) => { current = id; try { computed[id] = f(); } finally { current = null; } };
const mlRaw = (pair, length) => { const d = pair.publicKey.export({type: 'spki', format: 'der'}); return d.subarray(d.length - length); };
function compositeKeyPair(name) {
  const algorithm = composite(name);
  const ml = generateKeyPairSync(algorithm.mlDsa);
  const t = algorithm.traditional;
  let trad, tradPublic;
  if (t.kind === 'ec') {
    trad = generateKeyPairSync('ec', {namedCurve: t.curve});
    const jwk = trad.publicKey.export({format: 'jwk'});
    tradPublic = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  } else if (t.kind === 'ed25519') {
    trad = generateKeyPairSync('ed25519');
    tradPublic = Buffer.from(trad.publicKey.export({format: 'jwk'}).x, 'base64url');
  } else {
    trad = generateKeyPairSync('rsa', {modulusLength: t.bits});
    tradPublic = trad.publicKey.export({type: 'pkcs1', format: 'der'});
  }
  const publicKey = Buffer.concat([mlRaw(ml, {44: 1312, 65: 1952, 87: 2592}[algorithm.mlDsa.slice(-2)]), tradPublic]);
  return {algorithm, ml, trad, publicKey, spki: seq(identifier(algorithm), bit(publicKey))};
}
function compositeSign(pair, data, {label = pair.algorithm.label, preHash = pair.algorithm.preHash,
  saltLength = pair.algorithm.traditional.saltLength} = {}) {
  signing();
  const message = compositeMessage({...pair.algorithm, label, preHash}, data);
  const t = pair.algorithm.traditional;
  const mlSignature = sign(null, message, {key: pair.ml.privateKey, context: Buffer.from(label, 'ascii')});
  const tradSignature = t.kind === 'ed25519' ? sign(null, message, pair.trad.privateKey)
    : t.kind === 'ec' ? sign(t.digest, message, pair.trad.privateKey)
    : sign(t.digest, message, t.saltLength === undefined ? pair.trad.privateKey :
      {key: pair.trad.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength});
  return {mlSignature, tradSignature, value: Buffer.concat([mlSignature, tradSignature])};
}

const name = label => seq(tlv(0x31, seq(hex('0603550403'), tlv(0x0c, Buffer.from(label)))));
const validity = seq(tlv(0x17, Buffer.from('260101000000Z')), tlv(0x17, Buffer.from('360101000000Z')));
const CA_EXTENSIONS = (usage = '03020106') => [ext('0603551d13', seq(hex('0101ff')), true), ext('0603551d0f', hex(usage), true)];
let serial = 2;
function issue({issuerName, subjectName, spki, extensions, inner, signer}) {
  const tbs = seq(hex('a003020102'), tlv(0x02, Buffer.from([serial++])), inner, issuerName, validity, subjectName, spki,
    tlv(0xa3, seq(...extensions)));
  return seq(tbs, inner, bit(signer(tbs)));
}
// ML-DSA signatures of CA certificates are post-quantum and outside the exception.
const mldsaSigner = pair => data => sign(null, data, pair.privateKey);
const compositeSigner = pair => data => compositeSign(pair, data).value;
const root = generateKeyPairSync('ml-dsa-87');
const rootName = name('Composite root'), caName = name('Composite CA');
const rootDer = issue({issuerName: rootName, subjectName: rootName, spki: root.publicKey.export({type: 'spki', format: 'der'}),
  extensions: CA_EXTENSIONS(), inner: MLDSA87, signer: mldsaSigner(root)});
const pairP384 = compositeKeyPair('id-MLDSA87-ECDSA-P384-SHA512');
const pairEd = compositeKeyPair('id-MLDSA44-Ed25519-SHA512');
const pairPss = compositeKeyPair('id-MLDSA44-RSA2048-PSS-SHA256');
const compositeCa = (spki, usage = '03020106') => issue({issuerName: rootName, subjectName: caName, spki,
  extensions: CA_EXTENSIONS(usage), inner: MLDSA87, signer: mldsaSigner(root)});
const caDer = compositeCa(pairP384.spki);
// The CRL target: an ML-DSA-44 certificate of the CA's name, signed by the root, so nothing composite signs it.
const targetDer = issue({issuerName: caName, subjectName: name('Composite target'),
  spki: generateKeyPairSync('ml-dsa-44').publicKey.export({type: 'spki', format: 'der'}),
  extensions: [ext('0603551d13', seq(), true)], inner: MLDSA87, signer: mldsaSigner(root)});
// A complete CRL without entries or extensions under `algorithm`, signed by `signer`, or with an 8-byte zero signature.
function crl(algorithmNode, signer = null) {
  const tbs = seq(hex('020101'), algorithmNode, caName, tlv(0x17, Buffer.from('260601000000Z')),
    tlv(0x17, Buffer.from('260701000000Z')));
  return seq(tbs, algorithmNode, bit(signer ? signer(tbs) : Buffer.alloc(8)));
}
const parsed = (recordDer, issuerDer, options = {mlDsaIssuer: true}) => outcome(() => {
  parseCrl({recordDer, target: certificate(targetDer), issuer: certificate(issuerDer), allowNoDistributionPoint: true, ...options});
  return 'PARSED';
});
const inMemory = (pair, sig, data) => compositeVerify(compositePublicKey(pair.spki, 'UNSUPPORTED'), data, sig) ? 'VALID' : 'INVALID';

// Not SUF-CMA (RFC 10073 section 9.2.2): two signatures of one message exchange halves into a third valid value.
run('composite-memory-halves-exchanged-same-message', () => {
  const a = compositeSign(pairP384, m), b = compositeSign(pairP384, m);
  assert.ok(!a.value.equals(b.value));
  return inMemory(pairP384, Buffer.concat([a.mlSignature, b.tradSignature]), m);
});
run('composite-memory-wrong-label', () => inMemory(pairP384,
  compositeSign(pairP384, m, {label: composite('id-MLDSA65-ECDSA-P384-SHA512').label}).value, m));
run('composite-memory-wrong-pre-hash', () => inMemory(pairP384, compositeSign(pairP384, m, {preHash: 'sha384'}).value, m));
run('composite-memory-wrong-pss-salt-length', () => inMemory(pairPss, compositeSign(pairPss, m, {saltLength: 20}).value, m));
run('composite-memory-crl-p384', () => parsed(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), caDer));
run('composite-memory-crl-ed25519', () =>
  parsed(crl(identifier(pairEd.algorithm), compositeSigner(pairEd)), compositeCa(pairEd.spki)));
run('composite-memory-crl-rsa-pss', () =>
  parsed(crl(identifier(pairPss.algorithm), compositeSigner(pairPss)), compositeCa(pairPss.spki)));
run('composite-memory-crl-altered', () => parsed(flip(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), -100), caDer));
run('composite-memory-crl-signed-by', () => outcome(() =>
  crlSignedBy(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), certificate(caDer), {mlDsaIssuer: true})));
run('composite-memory-crl-signed-by-altered', () => outcome(() =>
  crlSignedBy(flip(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), -100), certificate(caDer), {mlDsaIssuer: true})));
// Validly signed CRLs that crlSignedBy refuses for their identifier or the direct MTC CA path, and reads on the
// ordinary path.
run('composite-memory-crl-signed-by-identifier-parameters', () => outcome(() =>
  crlSignedBy(crl(withParameters(pairP384.algorithm), compositeSigner(pairP384)), certificate(caDer), {mlDsaIssuer: true})));
run('composite-memory-crl-signed-by-direct-mtc-ca', () => outcome(() =>
  crlSignedBy(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), certificate(caDer), {directMtcCa: true, mlDsaIssuer: true})));
run('composite-memory-crl-signed-by-ordinary-path', () => outcome(() =>
  crlSignedBy(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), certificate(caDer))));
run('composite-memory-crl-signed-by-reported', () => reported(reportClassical(() => {
  assert.ok(crlSignedBy(crl(identifier(pairP384.algorithm), compositeSigner(pairP384)), certificate(caDer), {mlDsaIssuer: true}));
  return {decision: 'GOOD'};
})));

// CRLs refused before their signature is read: unsigned.
const ed448 = composite('id-MLDSA87-Ed448-SHAKE256');
computed['composite-unsigned-crl-plain-mldsa-algorithm'] = parsed(crl(MLDSA87), caDer);
computed['composite-unsigned-crl-identifier-parameters'] = parsed(crl(withParameters(pairP384.algorithm)), caDer);
computed['composite-unsigned-crl-other-composite-algorithm'] = parsed(crl(identifier(composite('id-MLDSA65-ECDSA-P384-SHA512'))), caDer);
computed['composite-unsigned-crl-ed448-issuer'] =
  parsed(crl(identifier(ed448)), compositeCa(seq(identifier(ed448), bit(Buffer.alloc(2592 + 57, 1)))));
computed['composite-unsigned-crl-malformed-issuer-key'] = parsed(crl(identifier(pairP384.algorithm)),
  compositeCa(seq(identifier(pairP384.algorithm), bit(pairP384.publicKey.subarray(0, pairP384.publicKey.length - 1)))));
computed['composite-unsigned-crl-no-crl-sign'] = parsed(crl(identifier(pairP384.algorithm)), compositeCa(pairP384.spki, '03020780'));
computed['composite-unsigned-crl-ordinary-path'] = parsed(crl(identifier(pairP384.algorithm)), caDer, {});
computed['composite-unsigned-crl-direct-mtc-ca'] = parsed(crl(identifier(pairP384.algorithm)), caDer, {directMtcCa: true});

// Before and after the deadline of the traditional component (ECDSA P-384). The composite CRL counts on its ML-DSA
// component and needs no coverage; a CA certificate that rests only on a classical signature gives nothing after its
// deadline.
const deadline = CLASSICAL_DEADLINES['ecdsa-p384'];
const classicalRoot = generateKeyPairSync('ec', {namedCurve: 'P-384'});
const classicalSigner = data => { signing(); return sign('sha384', data, classicalRoot.privateKey); };
const status = (stateTime, classical) => {
  const rootCert = classical ? issue({issuerName: rootName, subjectName: rootName,
    spki: classicalRoot.publicKey.export({type: 'spki', format: 'der'}), extensions: CA_EXTENSIONS(), inner: P384_ECDSA,
    signer: classicalSigner}) : rootDer;
  const ca = classical ? issue({issuerName: rootName, subjectName: caName, spki: pairP384.spki, extensions: CA_EXTENSIONS(),
    inner: P384_ECDSA, signer: classicalSigner}) : caDer;
  const record = crl(identifier(pairP384.algorithm), compositeSigner(pairP384));
  return classicalEntry('STATUS', stateTime, {}, () => {
    if (!x509Verified('crl-issuer-certificate', certificate(ca), certificate(rootCert))) return {decision: 'REJECTED'};
    parseCrl({recordDer: record, target: certificate(targetDer), issuer: certificate(ca), mlDsaIssuer: true,
      allowNoDistributionPoint: true});
    return {decision: 'GOOD'};
  });
};
const label = r => r.reason ? `${r.decision} ${r.reason}` : r.decision;
const results = {};
// Without a state time the entry reports its signatures and decides no deadline.
run('composite-memory-no-state-time', () => label(results['composite-memory-no-state-time'] = status(undefined, false)));
for (const [id, time, classical] of [['before', deadline - 1, false], ['after', deadline, false]].map(([w, t, c]) =>
  [`composite-memory-deadline-mldsa-root-${w}`, t, c]).concat([['before', deadline - 1], ['after', deadline]].map(([w, t]) =>
  [`composite-memory-deadline-classical-root-${w}`, t, true])))
  run(id, () => label(results[id] = status(time, classical)));

test('a positive result names the composite algorithm and its ML-DSA parameter set, and no classical signature', () => {
  for (const after of ['composite-memory-deadline-mldsa-root-after', 'composite-memory-no-state-time'].map(id => results[id])) {
  assert.deepEqual(after.compositeSignatures.map(r => [r.algorithm, r.role, r.mlDsa, r.classicalComponent]),
    [['id-MLDSA87-ECDSA-P384-SHA512', 'crl', 'ml-dsa-87', 'ecdsa-p384']]);
  assert.equal(after.compositeSignatures[0].certificateHash, createHash('sha256').update(caDer).digest('hex'));
  assert.equal(after.classicalSignatures, undefined);
  }
});

test('exactly the listed cases sign in memory under the test-key exception', () => {
  assert.deepEqual([...signedBy].sort(), testKeyException.map(x => x.id).sort());
  for (const x of testKeyException) assert.ok(typeof x.reason === 'string' && x.reason.length > 20, x.id);
});
test('every case has a computed result', () => {
  assert.deepEqual(Object.keys(computed).sort(), cases.map(c => c.id).sort());
});
for (const c of cases) test(c.id, () => assert.equal(computed[c.id], c.expected));
