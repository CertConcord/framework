import {ECDH, X509Certificate, createHash, createPublicKey, verify} from 'node:crypto';
import {types} from 'node:util';
import {DerError, bitString, children, content, expect, extensions, encodedTime, heldTime,
  one, oid, positiveInteger, raw, sevenBit, sevenBitFault} from './der.mjs';
import {ISSUER_EXTENSIONS, SUBJECT_EXTENSIONS, pinnedLink, subjectPolicies} from './pinned-constraints.mjs';
import {compositeAlgorithm, compositeKeyUsageAllowed, compositePublicKey, compositeVerify,
  exactCompositeIdentifier} from './composite-mldsa.mjs';

const bad = code => { throw new DerError(code); };
const OID = {
  basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15',
  extendedKeyUsage: '2.5.29.37',
  ocspSigning: '1.3.6.1.5.5.7.3.9',
  ocspNoCheck: '1.3.6.1.5.5.7.48.1.5',
  crlDistributionPoints: '2.5.29.31',
  freshestCrl: '2.5.29.46',
  mtcCaSha256: '1.3.6.1.5.5.7.1.38'
};

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');

// MTC CA, cosigner and document-signer algorithms: the key type, its signature
// AlgorithmIdentifier without parameters (RFC 8410, RFC 9881), its JOSE alg
// (RFC 9864, RFC 9964) and the exact signature length (RFC 8032, FIPS 204 pure
// with the empty context).
export const MTC_ALGORITHMS = Object.freeze({
  'ed25519': Object.freeze({oid: '1.3.101.112', identifierHex: '300506032b6570', joseAlg: 'Ed25519', signatureLength: 64}),
  'ml-dsa-44': Object.freeze({oid: '2.16.840.1.101.3.4.3.17', identifierHex: '300b0609608648016503040311', joseAlg: 'ML-DSA-44', signatureLength: 2420}),
  'ml-dsa-65': Object.freeze({oid: '2.16.840.1.101.3.4.3.18', identifierHex: '300b0609608648016503040312', joseAlg: 'ML-DSA-65', signatureLength: 3309}),
  'ml-dsa-87': Object.freeze({oid: '2.16.840.1.101.3.4.3.19', identifierHex: '300b0609608648016503040313', joseAlg: 'ML-DSA-87', signatureLength: 4627})
});

// SLH-DSA (FIPS 205) pure parameter sets a caller may admit: the 192 and 256 sets of ETSI TS 119 312 V2.2.1 Table 3.2,
// each with its RFC 9909 section 3 identifier, without parameters, and the one digest RFC 9814 section 4 pairs with it
// in CMS. SLH-DSA is not classical, but no path admits it unless its caller passes the SLH-DSA option.
const slhDsaSet = (n, digest) => Object.freeze({oid: `2.16.840.1.101.3.4.3.${n}`, digest,
  identifier: Buffer.from(`300b06096086480165030403${n.toString(16)}`, 'hex')});
export const SLH_DSA_SETS = Object.freeze({
  'slh-dsa-sha2-192s': slhDsaSet(22, 'sha512'), 'slh-dsa-sha2-192f': slhDsaSet(23, 'sha512'),
  'slh-dsa-sha2-256s': slhDsaSet(24, 'sha512'), 'slh-dsa-sha2-256f': slhDsaSet(25, 'sha512'),
  'slh-dsa-shake-192s': slhDsaSet(28, 'shake256'), 'slh-dsa-shake-192f': slhDsaSet(29, 'shake256'),
  'slh-dsa-shake-256s': slhDsaSet(30, 'shake256'), 'slh-dsa-shake-256f': slhDsaSet(31, 'shake256')});
const SLH_DSA_BY_OID = new Map(Object.values(SLH_DSA_SETS).map(set => [set.oid, set]));
// RFC 9909 section 3: id-hash-slh-dsa-*, sigAlgs 35 to 46.
const HASH_SLH_DSA_OIDS = new Set(Array.from({length: 12}, (_, i) => `2.16.840.1.101.3.4.3.${35 + i}`));
const slhDsaKey = key => typeof key?.asymmetricKeyType === 'string' && key.asymmetricKeyType.startsWith('slh-dsa-');
// RFC 9909 section 6: keyUsage bits an SLH-DSA key's certificate must not assert (keyEncipherment, dataEncipherment,
// keyAgreement, encipherOnly; decipherOnly in the second byte).
export const slhDsaForbiddenUsage = bits => (bits[0] & 0x39) !== 0 || ((bits[1] ?? 0) & 0x80) !== 0;

// Classical signature deadlines (PQ-first S2: profile.md, Classical signatures; seconds since the epoch). A classical signature verified for a
// conclusion counts at a state time before its algorithm's deadline. At or after the deadline it counts only
// when the caller's classicalCoverage callback shows post-quantum evidence of the signature bound strictly
// before the deadline. Each algorithm has a tier: tier A (Ed25519, ECDSA P-256)
// defaults to 2026-12-02T00:00:00Z and tier B (ECDSA P-384 and P-521, RSA of any length) to
// 2027-03-15T00:00:00Z. A relying party configures other deadlines per evaluation through classicalDeadlines,
// whose keys must be keys of CLASSICAL_DEADLINES and whose values must be non-negative safe integers (otherwise
// MTC_CLASSICAL_DEADLINE_CONFIG). Every entry of this component turns signatures into evidence, so no entry is
// exempt from its deadline.
export const CLASSICAL_TIER_DEADLINES = Object.freeze({A: 1796169600, B: 1805068800});
export const CLASSICAL_TIERS = Object.freeze({
  'ed25519': 'A',
  'ecdsa-p256': 'A',
  'ecdsa-p384': 'B',
  'ecdsa-p521': 'B',
  'rsa': 'B'
});
export const classicalDefaultDeadline = algorithm => CLASSICAL_TIER_DEADLINES[CLASSICAL_TIERS[algorithm]];
export const CLASSICAL_DEADLINES = Object.freeze(Object.fromEntries(Object.keys(CLASSICAL_TIERS)
  .map(algorithm => [algorithm, classicalDefaultDeadline(algorithm)])));
// The S2 configuration errors are thrown DerErrors, the INVALID form of this component, raised before any
// evidence is read. A plain object is one whose prototype is Object.prototype or null and that is neither a
// proxy nor an array.
const CONFIG = 'MTC_CLASSICAL_DEADLINE_CONFIG';
const plainRecord = value => value !== null && typeof value === 'object' && !types.isProxy(value) &&
  !Array.isArray(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value));
// Reads a classicalDeadlines configuration once and returns a frozen snapshot. Every own key, string or symbol,
// must name a table entry and be an enumerable own data property whose value is a non-negative safe integer.
// Anything else is MTC_CLASSICAL_DEADLINE_CONFIG, never a missing-coverage result and never ignored.
export function checkClassicalDeadlines(overrides) {
  if (overrides === undefined) return undefined;
  if (!plainRecord(overrides)) throw new DerError(CONFIG);
  const snapshot = Object.create(null);
  for (const key of Reflect.ownKeys(overrides)) {
    const property = Object.getOwnPropertyDescriptor(overrides, key);
    if (!(typeof key === 'string' && Object.hasOwn(CLASSICAL_DEADLINES, key) && property.enumerable &&
      Object.hasOwn(property, 'value') && Number.isSafeInteger(property.value) && property.value >= 0))
      throw new DerError(CONFIG);
    snapshot[key] = property.value;
  }
  return Object.freeze(snapshot);
}
// A classicalCoverage that is given and is not a function is MTC_CLASSICAL_DEADLINE_CONFIG.
export function checkClassicalCoverage(coverage) {
  if (coverage !== undefined && typeof coverage !== 'function') throw new DerError(CONFIG);
  return coverage;
}

// The classical algorithm name of a verifying key, or null for a post-quantum (ML-DSA) key. Every other key
// type is classical. RSA of any length, an RSA-PSS key included, is 'rsa'; a key outside CLASSICAL_DEADLINES
// keeps a name that is not a table key ('ecdsa-other', 'ed448', 'dsa').
export function classicalAlgorithm(key) {
  const type = key?.asymmetricKeyType;
  if (typeof type !== 'string' || type.startsWith('ml-dsa-') || type.startsWith('slh-dsa-')) return null;
  if (type === 'rsa-pss') return 'rsa';
  if (type === 'ec') {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    return curve === 'prime256v1' ? 'ecdsa-p256' : curve === 'secp384r1' ? 'ecdsa-p384' :
      curve === 'secp521r1' ? 'ecdsa-p521' : 'ecdsa-other';
  }
  return type;
}
// A classical algorithm outside the deadline table is not admitted at any state time, and not by an entry without
// one: UNSUPPORTED, thrown as MTC_CLASSICAL_ALGORITHM_UNSUPPORTED. It is refused before the signature is verified.
export const CLASSICAL_ALGORITHM_UNSUPPORTED = 'MTC_CLASSICAL_ALGORITHM_UNSUPPORTED';
export function assertClassicalSupported(key) {
  // An SLH-DSA key is refused here, with the code it had before any path admitted SLH-DSA; only x509Verified with
  // the SLH-DSA option verifies one, and it does not come here.
  if (slhDsaKey(key)) bad(CLASSICAL_ALGORITHM_UNSUPPORTED);
  const algorithm = classicalAlgorithm(key);
  if (algorithm !== null && !Object.hasOwn(CLASSICAL_DEADLINES, algorithm)) bad(CLASSICAL_ALGORITHM_UNSUPPORTED);
}

// Every evaluation scope open while a classical signature verifies records it. A raw function reports the
// records of its own scope; an entry with a state time passes each record through classicalAdmitted.
const classicalScopes = [];
let classicalObserver = null;
export function observeClassical(observer) { classicalObserver = observer; }
// certificate: the parsed certificate whose key verified the signature; absent for a bare key. Its record then
// carries certificateHash, the lower-case hex SHA-256 of that certificate's DER. Every record carries the
// algorithm's classicalTier.
export function noteClassical(key, role, signature, certificate) {
  assertClassicalSupported(key);
  const algorithm = classicalAlgorithm(key);
  if (algorithm === null) return;
  const entry = {algorithm, classicalTier: CLASSICAL_TIERS[algorithm], role,
    signatureHash: createHash('sha256').update(signature).digest('hex'),
    ...(certificate ? {certificateHash: createHash('sha256').update(certificate.encoded).digest('hex')} : {})};
  for (const scope of classicalScopes) scope.records.push(entry);
  classicalObserver?.({event: 'note', gated: classicalScopes.some(scope => scope.gated), ...entry});
}
// crypto.verify that records a classical signature once it verifies.
export function verifyNoted(role, algorithm, data, key, signature, certificate) {
  assertClassicalSupported(key);
  const ok = verify(algorithm, data, key, signature);
  if (ok) noteClassical(key, role, signature, certificate);
  return ok;
}
// A composite ML-DSA signature (RFC 10073) that verified. It is not a classical signature: both components verify at
// every state time, and the ML-DSA component carries it after the traditional algorithm's deadline, so no coverage is
// asked for. The record names the composite algorithm in the result, as compositeSignatures.
export function noteComposite(algorithm, role, signature, certificate) {
  const entry = {algorithm: algorithm.name, oid: algorithm.oid, mlDsa: algorithm.mlDsa,
    classicalComponent: algorithm.classicalComponent, role,
    signatureHash: createHash('sha256').update(signature).digest('hex'),
    ...(certificate ? {certificateHash: createHash('sha256').update(certificate.encoded).digest('hex')} : {})};
  for (const scope of classicalScopes) scope.composites.push(entry);
}
// The composite key of a certificate, or null when its key is not in the composite arc. A combination outside the
// supported set is the caller's unsupported code; a key of a supported combination that does not decode exactly is
// CERT_MALFORMED, or the DER code of its traditional part when that part cannot be read as DER.
export const compositeCertificateKey = (cert, unsupported) => compositePublicKey(cert.spkiDer, unsupported);
// Thrown as a plain error, so that each caller of x509Verified maps it to its own unsupported code.
const COMPOSITE_UNSUPPORTED = 'composite ML-DSA combination not supported';
// X509Certificate.verify that records the issuer's classical signature over the certificate. An issuer with a composite
// key verifies the certificate only under its own composite algorithm, named in both signature fields.
// admitSlhDsa: only tsaAuthority passes it, for a TSA policy that sets admitSlhDsa. Without it an SLH-DSA issuer key is
// refused by assertClassicalSupported, as on every other path.
export function x509Verified(role, cert, issuer, {admitSlhDsa = false} = {}) {
  // RFC 9925 section 4: an unsigned certificate (whose form certificate() has checked) is never verified by a key.
  if (outerSignatureAlgorithm(cert.encoded).equals(UNSIGNED_IDENTIFIER)) return false;
  if (admitSlhDsa === true) {
    const verified = slhDsaVerified(cert, issuer);
    if (verified !== null) return verified;
  }
  let composite;
  try { composite = compositeCertificateKey(issuer, COMPOSITE_UNSUPPORTED); }
  catch (error) {
    if (error instanceof DerError && error.code === COMPOSITE_UNSUPPORTED) throw new Error(COMPOSITE_UNSUPPORTED);
    throw error;
  }
  if (composite) {
    const parts = children(one(cert.encoded, 0x30));
    const signature = bitString(parts[2]);
    if (!exactCompositeIdentifier(parts[1], composite.algorithm) || signature.unused !== 0) return false;
    const ok = compositeVerify(composite, raw(parts[0]), signature.bytes);
    if (ok) noteComposite(composite.algorithm, role, signature.bytes, issuer);
    return ok;
  }
  const issuerKey = certificatePublicKey(issuer);
  assertClassicalSupported(issuerKey);
  const ok = cert.x509.verify(issuerKey);
  if (ok) noteClassical(issuerKey, role, bitString(children(one(cert.encoded, 0x30))[2]).bytes, issuer);
  return ok;
}
// A certificate whose issuer key is one of SLH_DSA_SETS: null for any other issuer key, which takes the general path.
// RFC 9909 section 5: the key's AlgorithmIdentifier is the exact identifier (else CERT_MALFORMED). RFC 5280 section
// 4.1.1.2 and RFC 9909 sections 3 and 4: both signature fields are equal (else CERT_MALFORMED); an SLH-DSA identifier
// there has no parameters (else CERT_MALFORMED); a HashSLH-DSA one is TARGET_SIGNATURE_UNSUPPORTED; one naming another
// algorithm or set than the issuer key does not verify. RFC 9909 section 6 bounds the issuer's keyUsage
// (ISSUER_USAGE_UNPROVEN). The signature is pure SLH-DSA over the TBSCertificate with the empty context.
function slhDsaVerified(cert, issuer) {
  const [keyAlgorithm] = children(one(issuer.spkiDer, 0x30));
  const set = SLH_DSA_BY_OID.get(algorithmOid(keyAlgorithm));
  if (!set) return null;
  if (!raw(keyAlgorithm).equals(set.identifier)) bad('CERT_MALFORMED');
  const parts = children(one(cert.encoded, 0x30));
  const tbs = children(parts[0]);
  const inner = tbs[tbs[0].tag === 0xa0 ? 2 : 1];
  if (!raw(parts[1]).equals(raw(inner))) bad('CERT_MALFORMED');
  const named = algorithmOid(parts[1]);
  if (HASH_SLH_DSA_OIDS.has(named)) bad('TARGET_SIGNATURE_UNSUPPORTED');
  const namedSet = SLH_DSA_BY_OID.get(named);
  if (namedSet && !raw(parts[1]).equals(namedSet.identifier)) bad('CERT_MALFORMED');
  const usage = issuer.extensions.get(OID.keyUsage);
  if (usage && slhDsaForbiddenUsage(bitString(one(usage.value, 0x03)).bytes)) bad('ISSUER_USAGE_UNPROVEN');
  const signature = bitString(parts[2]);
  if (namedSet !== set || signature.unused !== 0) return false;
  return verify(null, raw(parts[0]), certificatePublicKey(issuer), signature.bytes);
}
// The SLH_DSA_SETS entry of a certificate whose key is one of the eight sets under its exact RFC 9909 section 5
// identifier, or null for any other key.
export function slhDsaKeySet(cert) {
  const [keyAlgorithm] = children(one(cert.spkiDer, 0x30));
  const set = SLH_DSA_BY_OID.get(algorithmOid(keyAlgorithm));
  return set && raw(keyAlgorithm).equals(set.identifier) ? set : null;
}
export function collectClassical(fn, gated = false) {
  const scope = {records: [], composites: [], gated};
  classicalScopes.push(scope);
  try { return {result: fn(), records: scope.records, composites: scope.composites}; }
  finally { classicalScopes.splice(classicalScopes.lastIndexOf(scope), 1); }
}

// The single S2 decision for one classical signature at one state time (seconds).
export function classicalAdmitted({algorithm, role, signatureHash, certificateHash, stateTime, policy}) {
  classicalObserver?.({event: 'decide', algorithm, role, signatureHash});
  const overrides = checkClassicalDeadlines(policy?.classicalDeadlines);
  const coverage = checkClassicalCoverage(policy?.classicalCoverage);
  if (!Object.hasOwn(CLASSICAL_DEADLINES, algorithm)) bad(CLASSICAL_ALGORITHM_UNSUPPORTED);
  const deadline = overrides && Object.hasOwn(overrides, algorithm) ? overrides[algorithm] : CLASSICAL_DEADLINES[algorithm];
  if (stateTime < deadline) return {admitted: true, basis: 'before-deadline', deadline};
  if (coverage === undefined) return {admitted: false, basis: 'no-coverage', deadline};
  let cover;
  // The callback receives the SHA-256 hex of the signature value bytes and, for a key taken from a certificate,
  // certificateHash, the SHA-256 hex of that certificate's DER (no such field for a bare key). It returns
  // {coverUpperBound}, or undefined when it has no coverage. A callback that throws supplies no coverage.
  const query = {algorithm, role, signatureHash, ...(certificateHash === undefined ? {} : {certificateHash}), deadline};
  try { cover = coverage(Object.freeze(query)); }
  catch { return {admitted: false, basis: 'coverage-error', deadline}; }
  if (cover === undefined) return {admitted: false, basis: 'no-coverage', deadline};
  // Any other answer must be a plain object whose own keys, string or symbol, are exactly coverUpperBound, held
  // as an enumerable data property (a getter is never called) whose value is a finite non-negative number of
  // seconds; else MTC_CLASSICAL_COVERAGE_DECISION.
  const keys = plainRecord(cover) ? Reflect.ownKeys(cover) : [];
  const field = keys.length === 1 && keys[0] === 'coverUpperBound' ?
    Object.getOwnPropertyDescriptor(cover, 'coverUpperBound') : undefined;
  const upper = field?.enumerable && Object.hasOwn(field, 'value') ? field.value : undefined;
  if (typeof upper !== 'number' || !Number.isFinite(upper) || upper < 0)
    throw new DerError('MTC_CLASSICAL_COVERAGE_DECISION');
  if (!(upper < deadline)) return {admitted: false, basis: 'not-covered', deadline};
  return {admitted: true, basis: 'covered', deadline, coverUpperBound: upper};
}

// Runs an entry that has a state time (seconds) and applies classicalAdmitted to every classical signature
// it verified, including one beyond what a quorum needs (an MTC entry verifies every admitted cosigner present).
// A positive conclusion becomes deny('<prefix>_CLASSICAL_DEADLINE_NO_POE', result) when any of them is not
// admitted; other conclusions stand. A caller that wants a post-quantum-only conclusion at or after a deadline
// admits no classical cosigner or classical key for that evaluation.
const uniqueRecords = records => [...new Map(records.map(r =>
  [`${r.algorithm} ${r.role} ${r.signatureHash} ${r.certificateHash ?? ''}`, r])).values()];
// A raw function without a state time reports every classical signature it verified. That list alone never
// makes a conclusion acceptable at or after a deadline: a caller with a state time applies classicalAdmitted.
// Added in place, so properties a caller reads from the raw result stay as they were.
const attach = (result, name, list) => {
  if (list.length && result && typeof result === 'object' && Object.isExtensible(result))
    Object.defineProperty(result, name, {value: list, enumerable: true, configurable: true, writable: true});
  return result;
};
const uniqueComposites = list => [...new Map(list.map(r =>
  [`${r.algorithm} ${r.role} ${r.signatureHash} ${r.certificateHash ?? ''}`, r])).values()];
export function reportClassical(fn) {
  const {result, records, composites} = collectClassical(fn);
  attach(result, 'classicalSignatures', uniqueRecords(records));
  return attach(result, 'compositeSignatures', uniqueComposites(composites));
}
export const classicalPositive = result => !!result &&
  !['REJECTED', 'INDETERMINATE', 'UNSUPPORTED', 'OUT_OF_SCOPE'].includes(result.decision);
export const classicalDeny = (code, result, reasonObjects = false) => ({...result, decision: 'INDETERMINATE',
  reason: code, ...(Array.isArray(result.reasons) ? {reasons: [reasonObjects ? {code} : code]} : {})});
// Wraps an entry: with a state time it gates, without one (stateTime undefined) it reports. Entries whose
// reasons are objects pass reasonObjects.
export function classicalEntry(prefix, stateTime, policy, fn, {reasonObjects = false} = {}) {
  // One snapshot of the configuration, taken before the entry runs, is what classicalAdmitted reads.
  const classicalDeadlines = checkClassicalDeadlines(policy?.classicalDeadlines);
  const classicalCoverage = checkClassicalCoverage(policy?.classicalCoverage);
  if (stateTime === undefined) return reportClassical(fn);
  const snapshot = Object.freeze({classicalDeadlines, classicalCoverage});
  return gateClassical({prefix, stateTime, policy: snapshot, positive: classicalPositive,
    deny: (code, result) => classicalDeny(code, result, reasonObjects)}, fn);
}
export function gateClassical({prefix, stateTime, policy, positive, deny}, fn) {
  const {result: outcome, records, composites} = collectClassical(fn, true);
  // A composite signature needs no deadline decision; a positive result names its algorithm.
  const result = positive(outcome) ? attach(outcome, 'compositeSignatures', uniqueComposites(composites)) : outcome;
  if (!records.length || !positive(result)) return result;
  const code = `${prefix}_CLASSICAL_DEADLINE_NO_POE`;
  if (!Number.isSafeInteger(stateTime) || stateTime < 0) return deny(code, result);
  // Every record is decided, so the result does not depend on the order the signatures verified in.
  const refused = uniqueRecords(records).filter(record => !classicalAdmitted({...record, stateTime, policy}).admitted);
  return refused.length ? deny(code, result) : result;
}

// noRevAvail (RFC 9608, id-ce 56): the issuer publishes no revocation information for the certificate, so no
// CRL or OCSP response can show that it is not revoked. It is read whatever its criticality, which RFC 9608 requires to be
// FALSE. Its value is NULL. With cRLDistributionPoints, freshestCRL, an id-ad-ocsp accessMethod or cA TRUE the relying
// party "MUST consider the certificate invalid" (RFC 9608 section 3): <role>_NO_REVOCATION_CONFLICT.
// A basicConstraints value whose cA cannot be read (basicConstraintsValue) does not end the step here: the result is
// {noRevocation: true, form: 'DER_MALFORMED'}, and the caller reports the form after its revocation step, so a proven
// revocation still decides. A readable cA TRUE is the conflict at once, as before.
export function noRevocationAvailable(cert, role) {
  const extension = cert.extensions.get('2.5.29.56');
  if (!extension) return false;
  if (!Buffer.from(extension.value).equals(Buffer.from('0500', 'hex'))) bad('DER_MALFORMED');
  let ca = false, form = null;
  try { ca = basicConstraintsValue(cert).ca; }
  catch (error) { if (!(error instanceof DerError)) throw error; form = 'DER_MALFORMED'; }
  const access = cert.extensions.get('1.3.6.1.5.5.7.1.1');
  const ocsp = !!access && children(one(access.value, 0x30)).some(d => oid(children(expect(d, 0x30))[0]) === '1.3.6.1.5.5.7.48.1');
  if (ca || ocsp || cert.extensions.has('2.5.29.31') || cert.extensions.has('2.5.29.46')) bad(`${role}_NO_REVOCATION_CONFLICT`);
  return form ? {noRevocation: true, form} : true;
}

// privateKeyUsagePeriod (X.509 (10/2019) section 9.2.2.5, id-ce 16): notBefore [0] and notAfter [1], GeneralizedTime, at
// least one present and nothing after them (DER_MALFORMED otherwise), bound when the private key may sign; a notBefore after
// the notAfter leaves no time inside the period. X.509 says it "shall always be flagged as
// non-critical"; a critical copy stays refused by the critical-extension rule of the certificate's role, which runs first.
// Returns null when absent, else {notBefore, notAfter} in seconds (either may be null).
export function privateKeyUsagePeriod(cert) {
  const extension = cert.extensions.get('2.5.29.16');
  if (!extension) return null;
  const fields = children(one(extension.value, 0x30));
  let at = 0, notBefore = null, notAfter = null;
  // A time with an octet above 0x7f is the certificate's form mark (certificate() versionFault), so it is read here as
  // before, with bit 7 cleared (der.mjs heldTime); the role check refuses the mark.
  if (fields[at]?.tag === 0x80) notBefore = heldTime({...fields[at++], tag: 0x18}).time;
  if (fields[at]?.tag === 0x81) notAfter = heldTime({...fields[at++], tag: 0x18}).time;
  if (at !== fields.length || (notBefore === null && notAfter === null)) bad('DER_MALFORMED');
  return {notBefore, notAfter};
}
// Whether a privateKeyUsagePeriod time has a content octet above 0x7f (der.mjs sevenBit), read by structure only: a value
// that cannot be read this far has no such fault here and is refused where the period is read.
function keyUsagePeriodFault(ext) {
  const extension = ext.get('2.5.29.16');
  if (!extension) return false;
  try {
    for (const f of children(one(extension.value, 0x30))) if ([0x80, 0x81].includes(f.tag)) sevenBit(content(f));
    return false;
  } catch (error) {
    if (sevenBitFault(error)) return true;
    if (error instanceof DerError) return false;
    throw error;
  }
}
// Whether a signing time lies outside the certificate's private key usage period.
export const outsideKeyUsage = (cert, at) => {
  const period = privateKeyUsagePeriod(cert);
  return !!period && ((period.notBefore !== null && at < period.notBefore) || (period.notAfter !== null && at > period.notAfter));
};

// The basicConstraints value (RFC 5280 section 4.2.1.9): a SEQUENCE of an optional cA BOOLEAN and an optional
// pathLenConstraint INTEGER, in that order. The cA DEFAULT FALSE is never written in DER (X.690 (02/2021) section 11.5) and a
// DER TRUE is the one octet ff (section 11.1), so a written BOOLEAN other than 01 01 ff, two BOOLEANs, an INTEGER before the
// BOOLEAN, any other field, a negative or non-minimal INTEGER, or a value that is not a SEQUENCE is DER_MALFORMED. Returns
// {present, ca, pathLen}; a pathLenConstraint alone asserts no cA. Every role check that reads cA reads it here.
export function basicConstraintsValue(cert) {
  const basic = cert.extensions.get(OID.basicConstraints);
  if (!basic) return {present: false, ca: false, pathLen: null};
  let ca = false, pathLen = null;
  try {
    const fields = children(one(basic.value, 0x30));
    let at = 0;
    if (fields[at]?.tag === 0x01) {
      const value = content(fields[at++]);
      if (value.length !== 1 || value[0] !== 0xff) bad('DER_MALFORMED');
      ca = true;
    }
    if (fields[at]?.tag === 0x02) {
      const value = content(fields[at++]);
      if (!value.length || value[0] & 0x80 || (value.length > 1 && value[0] === 0 && !(value[1] & 0x80))) bad('DER_MALFORMED');
      pathLen = BigInt(`0x${value.toString('hex')}`);
    }
    if (at !== fields.length) bad('DER_MALFORMED');
  } catch (error) {
    if (error instanceof DerError) bad('DER_MALFORMED');
    throw error;
  }
  return {present: true, ca, pathLen};
}

// The version mark of certificate(): every versionFault is DER_MALFORMED at the role check that relies on the
// certificate.
export function assertVersionForm(cert) {
  if (cert.versionFault) bad('DER_MALFORMED');
}

// Whether a certificate has a form fault this reference holds back for a carried delegate: a versionFault or a
// basicConstraints value whose cA cannot be read. Returns 'DER_MALFORMED' or null.
export function formFault(cert) {
  if (cert.versionFault) return 'DER_MALFORMED';
  try { basicConstraintsValue(cert); }
  catch (error) { if (error instanceof DerError) return 'DER_MALFORMED'; throw error; }
  return null;
}

// For a role that admits a form fault (the archive path): a value whose cA cannot be read is present and asserts no cA.
function readableBasicConstraints(cert) {
  try { return basicConstraintsValue(cert); }
  catch (error) { if (error instanceof DerError) return {present: true, ca: false, pathLen: null}; throw error; }
}

// Section 6 (EN 319 102-1 V1.4.1 section 5.5.4 step 4): the signature exists by the signature timestamp's proven upper
// bound U (microseconds). U before the signing certificate's notBefore, or before the start of its privateKeyUsagePeriod,
// proves the signature was made before then (REJECTED).
export function assertSignerStarted(cert, upperMicros) {
  const at = BigInt(upperMicros), period = privateKeyUsagePeriod(cert);
  if (at < BigInt(cert.validFrom) * 1000000n) bad('SIGNER_CERT_NOT_YET_VALID');
  if (period?.notBefore != null && at < BigInt(period.notBefore) * 1000000n) bad('SIGNER_PRIVATE_KEY_USAGE_NOT_STARTED');
}

// U after notAfter, or after the end of the privateKeyUsagePeriod, leaves the signature possibly made after it
// (INDETERMINATE); U equal to notAfter passes.
export function assertSignerCovered(cert, upperMicros) {
  const at = BigInt(upperMicros), period = privateKeyUsagePeriod(cert);
  if (at > BigInt(cert.validUntil) * 1000000n) bad('SIGNER_CERT_OUT_OF_BOUNDS');
  if (period?.notAfter != null && at > BigInt(period.notAfter) * 1000000n) bad('SIGNER_PRIVATE_KEY_USAGE_UNPROVEN');
}

// Section 6 (EN 319 102-1 V1.4.1 section 5.5.4 step 5): with a time-stamp delay constraint, the claimed signing time
// (seconds) plus the delay must be after the signature timestamp's proven upper bound; without a claimed signing time
// the constraint cannot be met. Both are INDETERMINATE.
export function assertTimestampDelay(claimedSeconds, delaySeconds, upperMicros) {
  if (claimedSeconds === undefined) bad('TIMESTAMP_DELAY_SIGNING_TIME_MISSING');
  if ((BigInt(claimedSeconds) + BigInt(delaySeconds)) * 1000000n <= BigInt(upperMicros)) bad('TIMESTAMP_DELAY_EXCEEDED');
}

// The ML-DSA rows of MTC_ALGORITHMS: OID to the exact AlgorithmIdentifier bytes.
const ML_DSA_IDENTIFIERS = new Map(Object.entries(MTC_ALGORITHMS).filter(([type]) => type.startsWith('ml-dsa-'))
  .map(([, a]) => [a.oid, Buffer.from(a.identifierHex, 'hex')]));
// RFC 9925 id-alg-unsigned (1.3.6.1.5.5.7.6.36), its AlgorithmIdentifier without parameters, and the zero-length
// BIT STRING that stands in for the signature.
const UNSIGNED_OID = '1.3.6.1.5.5.7.6.36';
const UNSIGNED_IDENTIFIER = Buffer.from('300a06082b06010505070624', 'hex');
const EMPTY_BIT_STRING = Buffer.from('030100', 'hex');
const KEY_OID = {ed25519: '1.3.101.112', rsa: '1.2.840.113549.1.1.1', ec: '1.2.840.10045.2.1'};
const IMPLEMENTED_CURVES = new Set(['1.2.840.10045.3.1.7', '1.3.132.0.34', '1.3.132.0.35']);
// The key of a certificate, read where it is used. A key of an implemented algorithm (Ed25519, ML-DSA-44, 65 or 87,
// RSA, EC on P-256, P-384 or P-521) that cannot be decoded is CERT_MALFORMED; any other key is the caller's
// unsupported-algorithm code. No OpenSSL decoding error leaves an entry because of a certificate key.
export function certificateKey(cert, unsupported) {
  if (cert.keyFault) bad('CERT_MALFORMED');
  let key;
  try { key = cert.x509.publicKey; }
  catch {
    let implemented = false;
    try {
      const [algorithmNode] = children(one(cert.spkiDer, 0x30));
      const id = algorithmOid(algorithmNode);
      const fields = children(algorithmNode);
      implemented = id === KEY_OID.ed25519 || id === KEY_OID.rsa || ML_DSA_IDENTIFIERS.has(id) ||
        (id === KEY_OID.ec && fields[1]?.tag === 0x06 && IMPLEMENTED_CURVES.has(oid(fields[1])));
    } catch {}
    bad(implemented ? 'CERT_MALFORMED' : unsupported);
  }
  return rsaIdentifierChecked(key, cert.spkiDer, unsupported);
}
const algorithmOid = node => {
  try { const [first] = children(node); return first?.tag === 0x06 ? oid(first) : null; } catch { return null; }
};

// The validity of a certificate as the status history uses it, in seconds, from the two validity times. Of the rest of the
// certificate only the DER structure down to the validity is walked; no other field is read or refused (a wrong
// privateKeyUsagePeriod, or anything else certificate() refuses, leaves it as it is). For each time:
// - a time read in its strict form (encodedTime) is that time;
// - a time with an octet above 0x7f is its held time (der.mjs heldTime, bit 7 cleared), as certificate() reads it, so that the
//   target is held (profile section P1.2.20); one that even then cannot be read is NaN;
// - any other time (a form encodedTime does not support, or a structure that cannot be walked) is the platform's (platform, an
//   X509Certificate of the same bytes): its date when its text is a date, else NaN. Whether the platform reads the time is
//   judged by its text, never by its date, which differs between Node.js versions for a time it cannot read. The platform is
//   only asked in this last case.
// A NaN leaves the history input unreadable where the history uses that time.
export function validityTimes(bytes, platform) {
  const fallback = (text, date) => {
    if (!platform) return NaN;
    const t = text();
    return Number.isNaN(Date.parse(t)) ? NaN : Math.floor(date().getTime() / 1000);
  };
  let validity = null;
  try {
    const tbs = children(expect(children(one(Buffer.from(bytes), 0x30))[0], 0x30));
    validity = children(expect(tbs[tbs[0]?.tag === 0xa0 ? 4 : 3], 0x30));
    if (validity.length !== 2) validity = null;
  } catch {}
  const time = (i, text, date) => {
    if (!validity) return fallback(text, date);
    try { return encodedTime(validity[i]); }
    catch (error) {
      if (!sevenBitFault(error)) return fallback(text, date);
      try { return heldTime(validity[i]).time; } catch { return NaN; }
    }
  };
  return {notBefore: time(0, () => platform.validFrom, () => platform.validFromDate),
    notAfter: time(1, () => platform.validTo, () => platform.validToDate)};
}

export function certificate(bytes) {
  const encoded = Buffer.from(bytes);
  const parts = children(one(encoded, 0x30));
  if (parts.length !== 3) bad('DER_MALFORMED');
  const tbs = children(expect(parts[0], 0x30));
  let at = 0;
  // The version is not refused here: it is marked (versionFault) and refused with DER_MALFORMED at the role check, so that a
  // proven revocation of a target or of a key still decides first. A [0] that does not hold one INTEGER cannot be read.
  let written = null;
  if (tbs[at]?.tag === 0xa0) {
    const version = children(tbs[at++]);
    if (version.length !== 1) bad('DER_MALFORMED');
    const value = content(expect(version[0], 0x02));
    written = value.length === 1 ? value[0] : -1;
  }
  if (tbs.length < at + 6) bad('DER_MALFORMED');
  const serial = positiveInteger(tbs[at++]);
  const innerAlgorithm = expect(tbs[at++], 0x30); // TBSCertificate signature algorithm
  const issuer = raw(expect(tbs[at++], 0x30));
  const validity = children(expect(tbs[at++], 0x30));
  if (validity.length !== 2) bad('DER_MALFORMED');
  // A validity time with an octet above 0x7f is a form fault of the certificate (profile section P1.2.20), marked with the
  // version mark below and refused at the role check, so that a proven revocation still decides; while it is held the time
  // is read as before, with bit 7 cleared (der.mjs heldTime).
  const from = heldTime(validity[0]), until = heldTime(validity[1]);
  const validFrom = from.time, validUntil = until.time;
  const timeFault = from.fault ?? until.fault;
  if (validUntil <= validFrom) bad('DER_MALFORMED');
  const subject = raw(expect(tbs[at++], 0x30));
  const spkiValue = expect(tbs[at++], 0x30);
  const spki = children(spkiValue);
  if (spki.length !== 2) bad('DER_MALFORMED');
  const publicKeyBits = bitString(spki[1]);
  if (publicKeyBits.unused !== 0) bad('DER_UNSUPPORTED');
  let ext = new Map();
  let sawExtensions = false;
  for (; at < tbs.length; at++) {
    if (tbs[at].tag !== 0xa3 || sawExtensions) bad('DER_UNSUPPORTED');
    sawExtensions = true;
    const wrapper = children(tbs[at]);
    if (wrapper.length !== 1) bad('DER_MALFORMED');
    ext = extensions(wrapper[0]);
  }
  // null for v3, and for a true v1: the version omitted and no extensions (RFC 5280 section 4.1.2.1). A written v1 is not
  // DER (X.690 (02/2021) section 11.5); a certificate with extensions is v3 in this project.
  const versionFault = written === 2 ? null : written === 0 ? 'v1-written'
    : written === 1 ? (sawExtensions ? 'v2-extensions' : 'v2') : written !== null ? 'other'
    : sawExtensions ? 'omitted-extensions' : null;
  // The time form fault (validity above, or a privateKeyUsagePeriod time) rides on the same mark: every role check that
  // refuses a versionFault refuses it, and every reading that holds a versionFault holds it.
  const timeMark = timeFault || keyUsagePeriodFault(ext) ? 'DER_MALFORMED' : null;
  const formMark = versionFault ?? (timeMark ? 'time-octet' : null);
  let x509;
  try { x509 = new X509Certificate(encoded); }
  catch { bad('CERT_MALFORMED'); }
  // RFC 9881 sections 2 and 3: an ML-DSA AlgorithmIdentifier has no parameters, in either signature field and in the
  // SubjectPublicKeyInfo. When either signature field names ML-DSA, both are its exact identifier and equal
  // (RFC 5280 section 4.1.1.2). Other algorithms are left to OpenSSL, which compares the two fields when it verifies.
  const fields = [parts[1], innerAlgorithm];
  if (fields.some(f => ML_DSA_IDENTIFIERS.has(algorithmOid(f))) &&
      !(raw(parts[1]).equals(raw(innerAlgorithm)) && raw(parts[1]).equals(ML_DSA_IDENTIFIERS.get(algorithmOid(parts[1])) ?? Buffer.alloc(0))))
    bad('CERT_MALFORMED');
  // RFC 9925 section 3.1: when either signature field names id-alg-unsigned, both are its exact identifier, without
  // parameters, and the signature value is a BIT STRING of length zero. Such a certificate carries no signature, so
  // no key verifies it (section 4); it can only be admitted by its hash.
  if (fields.some(f => algorithmOid(f) === UNSIGNED_OID) &&
      !(raw(parts[1]).equals(UNSIGNED_IDENTIFIER) && raw(innerAlgorithm).equals(UNSIGNED_IDENTIFIER) &&
        raw(parts[2]).equals(EMPTY_BIT_STRING)))
    bad('CERT_MALFORMED');
  const keyAlgorithm = ML_DSA_IDENTIFIERS.get(algorithmOid(spki[0]));
  if (keyAlgorithm && !raw(spki[0]).equals(keyAlgorithm)) bad('CERT_MALFORMED');
  // RFC 8410 section 3: an Ed25519 key has no parameters. RFC 5480 section 2.1.1: an id-ecPublicKey key names its
  // curve by OID; explicit curve parameters are refused. RSA parameters are not read (profile section P6.1).
  const keyFields = children(spki[0]);
  const keyOid = algorithmOid(spki[0]);
  if (keyOid === KEY_OID.ed25519 && keyFields.length !== 1) bad('CERT_MALFORMED');
  if (keyOid === KEY_OID.ec && (keyFields.length !== 2 || keyFields[1].tag !== 0x06)) bad('CERT_MALFORMED');
  const keyFault = keyOid === KEY_OID.ec ? ecPointFault(oid(keyFields[1]), publicKeyBits.bytes)
    : RSA_KEY_OIDS.has(keyOid) ? rsaKeyFault(publicKeyBits.bytes) : null;
  // RFC 10073 section 6: a supported composite ML-DSA identifier has no parameters, in the SubjectPublicKeyInfo and
  // in the signature fields, which then name the same algorithm (RFC 5280 section 4.1.1.2). Section 5.2: a composite
  // key's keyUsage, when present, allows a signature use and no encryption or key agreement use.
  const supportedComposite = node => { const a = compositeAlgorithm(node); return a?.supported ? a : null; };
  const signatureComposite = fields.map(supportedComposite);
  if (signatureComposite.some(Boolean) && !(raw(parts[1]).equals(raw(innerAlgorithm)) &&
      exactCompositeIdentifier(parts[1], signatureComposite[0] ?? signatureComposite[1])))
    bad('CERT_MALFORMED');
  const keyComposite = supportedComposite(spki[0]);
  if (keyComposite && !exactCompositeIdentifier(spki[0], keyComposite)) bad('CERT_MALFORMED');
  const usage = ext.get(OID.keyUsage);
  if (keyComposite && usage && !compositeKeyUsageAllowed(bitString(one(usage.value, 0x03)).bytes)) bad('CERT_MALFORMED');
  return {encoded, sha256: digest(encoded), serial, issuer, subject,
    publicKeyBits: publicKeyBits.bytes, spkiDer: raw(spkiValue),
    validFrom, validUntil,
    extensions: ext, x509, versionFault: formMark, timeFault: timeMark, keyFault};
}

// The point of an id-ecPublicKey key (RFC 5480 section 2.2; the point at infinity is no valid key, SEC 1 version 2.0 section
// 3.2.2): on P-256, P-384 and P-521 the uncompressed form, 04 and both coordinates of L octets, or the compressed form, 02 or 03
// and x; on another named curve a value that is not empty and whose first octet is not 00 (the point at infinity and any value
// that begins as it does). Returns
// 'ec-point' or null. certificate() marks the fault (keyFault) and does not refuse it, so that a reading which never uses the
// key, such as the status of the certificate, still decides; certificatePublicKey refuses it before the key is used.
const EC_POINT_OCTETS = {'1.2.840.10045.3.1.7': 32, '1.3.132.0.34': 48, '1.3.132.0.35': 66};
function ecPointFault(curve, point) {
  const size = EC_POINT_OCTETS[curve];
  if (size === undefined) return point.length === 0 || point[0] === 0 ? 'ec-point' : null;
  const form = point[0];
  return (form === 4 && point.length === 1 + 2 * size) || ((form === 2 || form === 3) && point.length === 1 + size) ? null : 'ec-point';
}

// The key mark of a certificate's DER read from its SubjectPublicKeyInfo alone, for a reading that does not parse the
// certificate with certificate(): 'ec-point' or 'rsa-key' as certificate() would mark it, 'unread' when the certificate's outer DER, its
// SubjectPublicKeyInfo (two fields, a BIT STRING without unused bits) or an EC key's parameters (exactly a named curve OID)
// cannot be read strictly, else null.
export function spkiKeyFault(certificateDer) {
  try {
    const outer = children(one(Buffer.from(certificateDer), 0x30)), [tbsNode] = outer;
    if (outer.length !== 3 || tbsNode?.tag !== 0x30) return 'unread';
    const tbs = children(tbsNode), spkiNode = tbs[tbs[0]?.tag === 0xa0 ? 6 : 5];
    if (spkiNode?.tag !== 0x30) return 'unread';
    const spki = children(spkiNode), [algorithmNode, keyBits] = spki;
    if (spki.length !== 2 || algorithmNode?.tag !== 0x30 || keyBits?.tag !== 0x03) return 'unread';
    const bits = content(keyBits);
    if (bits.length === 0 || bits[0] !== 0) return 'unread';
    const fields = children(algorithmNode);
    if (fields[0]?.tag !== 0x06) return 'unread';
    if (RSA_KEY_OIDS.has(oid(fields[0]))) return rsaKeyFault(bits.subarray(1));
    if (oid(fields[0]) !== KEY_OID.ec) return null;
    if (fields.length !== 2 || fields[1].tag !== 0x06) return 'unread';
    return ecPointFault(oid(fields[1]), bits.subarray(1));
  } catch (error) { if (error instanceof DerError) return 'unread'; throw error; }
}

// Whether a candidate whose key certificate() marked holds the same EC point as a responder's key: only the hybrid form (06 or
// 07 and both coordinates) on P-256, P-384 or P-521, with the same AlgorithmIdentifier bytes, against an uncompressed key with
// the same x and y, or a compressed key with the same x and the parity of y. The prefix bit of the hybrid octet is not read.
// No key object is made; the key is used for nothing else.
export function samePointMarked(candidate, responder) {
  if (!candidate.keyFault || responder.keyFault) return false;
  const point = cert => {
    const [algorithm, key] = children(one(cert.spkiDer, 0x30));
    const fields = children(algorithm);
    return {algorithm: raw(algorithm), curve: fields[1]?.tag === 0x06 ? oid(fields[1]) : null, bytes: bitString(key).bytes};
  };
  const a = point(candidate), b = point(responder);
  const size = EC_POINT_OCTETS[a.curve];
  if (size === undefined || !a.algorithm.equals(b.algorithm)) return false;
  if ((a.bytes[0] !== 6 && a.bytes[0] !== 7) || a.bytes.length !== 1 + 2 * size) return false;
  const x = a.bytes.subarray(1, 1 + size), y = a.bytes.subarray(1 + size);
  if (b.bytes[0] === 4 && b.bytes.length === 1 + 2 * size) return x.equals(b.bytes.subarray(1, 1 + size)) && y.equals(b.bytes.subarray(1 + size));
  if ((b.bytes[0] === 2 || b.bytes[0] === 3) && b.bytes.length === 1 + size)
    return x.equals(b.bytes.subarray(1)) && (y[size - 1] & 1) === b.bytes[0] - 2;
  return false;
}

// The key of a certificate for a signature check: CERT_MALFORMED for a key that certificate() marked (keyFault), before any
// key object exists. Every reading of a certificate's key goes through this function or certificateKey.
export function certificatePublicKey(cert) {
  if (cert.keyFault) bad('CERT_MALFORMED');
  return rsaIdentifierChecked(cert.x509.publicKey, cert.spkiDer, CLASSICAL_ALGORITHM_UNSUPPORTED);
}

// A text that is the same for two certificates that hold the same public key: for an EC key the curve and both coordinates,
// whatever form the point has, the hybrid form (06 or 07, as in samePointMarked) on P-256, P-384 and P-521 included; for an RSA key
// under any of its identifiers the modulus, since who knows one private key of a modulus can compute every other one; for every
// other key the bits of its SubjectPublicKeyInfo. An EC key that
// the platform does not read is compared by its bits. null for any other key that certificate() marked, which is not compared.
export function publicKeyIdentity(cert) {
  const bits = cert.publicKeyBits, [algorithm] = children(one(cert.spkiDer, 0x30)), fields = children(algorithm);
  const curve = algorithmOid(algorithm) === KEY_OID.ec && fields[1]?.tag === 0x06 ? oid(fields[1]) : null, size = EC_POINT_OCTETS[curve];
  if (size !== undefined && [4, 6, 7].includes(bits[0]) && bits.length === 1 + 2 * size) return `${curve} 04${bits.subarray(1).toString('hex')}`;
  if (cert.keyFault) return null;
  if (RSA_KEY_OIDS.has(algorithmOid(algorithm))) return `RSA ${positiveInteger(children(one(bits, 0x30))[0])}`;
  if (curve !== null) {
    try {
      const {namedCurve} = certificatePublicKey(cert).asymmetricKeyDetails;
      return `${curve} ${ECDH.convertKey(bits, namedCurve, undefined, 'hex', 'uncompressed')}`;
    } catch {}
  }
  return bits.toString('hex');
}

// RSA public keys (RFC 8017 section 3.1, RFC 4055 section 1.2). A key is RSA under rsaEncryption, id-RSASSA-PSS or the X.500
// identifier 2.5.8.1.1, which the platform also reads as RSA; their parameters are not read (profile section P6.1). A key the
// platform reads as RSA under any other identifier is an algorithm this profile does not know. The RSAPublicKey is a
// SEQUENCE of two positive INTEGERs in their shortest form and nothing more, the modulus n and the public exponent e, where e
// is odd, at least 3 and less than n. These rules do not make a short modulus safe: no modulus length is required here.
const RSA_KEY_OIDS = new Set(['1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10', '2.5.8.1.1']);
// 'rsa-key' when the RSAPublicKey of a key under one of those identifiers breaks a rule, else null. key: the BIT STRING's
// bytes. Read without a key object.
function rsaKeyFault(key) {
  try {
    const parts = children(one(key, 0x30));
    if (parts.length !== 2) return 'rsa-key';
    const n = BigInt(`0x${positiveInteger(parts[0])}`), e = BigInt(`0x${positiveInteger(parts[1])}`);
    return e % 2n === 1n && e >= 3n && e < n ? null : 'rsa-key';
  } catch (error) { if (error instanceof DerError) return 'rsa-key'; throw error; }
}
// A key that the platform reads as RSA under an identifier other than those three is unsupported. No such identifier is known
// to reach this check today; it stays so that a platform that reads one more cannot bring in an unchecked key.
function rsaIdentifierChecked(key, spkiDer, unsupported) {
  if (key.asymmetricKeyType !== 'rsa' && key.asymmetricKeyType !== 'rsa-pss') return key;
  const [algorithmNode] = children(one(Buffer.from(spkiDer), 0x30));
  if (!RSA_KEY_OIDS.has(algorithmOid(algorithmNode))) bad(unsupported);
  return key;
}
// Every key import of a SubjectPublicKeyInfo outside a certificate: the platform's key, after the RSA rules above. A key under
// one of the RSA identifiers in a SubjectPublicKeyInfo of two DER fields is checked before the platform reads it, so that a key
// that breaks the rules throws CERT_MALFORMED whatever the platform would say. A key the platform reads as RSA under another
// identifier throws unsupported, and one whose DER this reader cannot walk throws that DER error. The caller maps a throw to its
// own code as it maps the platform's refusal.
export function subjectPublicKey(spkiDer, unsupported = CLASSICAL_ALGORITHM_UNSUPPORTED) {
  let fields = null, unreadable = null;
  try { fields = children(one(Buffer.from(spkiDer), 0x30)); } catch (error) { if (!(error instanceof DerError)) throw error; unreadable = error; }
  if (fields?.length === 2 && RSA_KEY_OIDS.has(algorithmOid(fields[0]))) {
    let bits;
    try { bits = bitString(fields[1]); } catch (error) { if (error instanceof DerError) bad('CERT_MALFORMED'); throw error; }
    if (bits.unused !== 0 || rsaKeyFault(bits.bytes)) bad('CERT_MALFORMED');
  }
  const key = createPublicKey({key: spkiDer, format: 'der', type: 'spki'});
  if (key.asymmetricKeyType === 'rsa' || key.asymmetricKeyType === 'rsa-pss') {
    // A SubjectPublicKeyInfo the platform reads as RSA but whose DER this reader cannot walk keeps that DER error.
    if (unreadable) throw unreadable;
    if (fields.length !== 2 || !RSA_KEY_OIDS.has(algorithmOid(fields[0]))) bad(unsupported);
  }
  return key;
}

// RFC 5280 section 4.2: a certificate whose key this draft relies on is rejected when it marks
// critical an extension the reference does not process for that role. Non-critical unknown
// extensions are ignored.
export function rejectUnprocessedCritical(cert, processed, code) {
  for (const [id, extension] of cert.extensions)
    if (extension.critical && !processed.includes(id)) bad(code);
}

// afterExpiry (documents, section 6.2): a state time after a notAfter is not refused here; the document entry decides it.
function issuerConstraints(target, issuer, stateAt, afterExpiry = false) {
  if (stateAt < issuer.validFrom || (!afterExpiry && stateAt > issuer.validUntil))
    bad('ISSUER_CERT_TIME');
  if (stateAt < target.validFrom || (!afterExpiry && stateAt > target.validUntil))
    bad('TARGET_TIME_OUTSIDE_CERTIFICATE');
  if (!basicConstraintsValue(issuer).ca) bad('ISSUER_CA_UNPROVEN');
  const usage = issuer.extensions.get(OID.keyUsage);
  if (!usage) bad('ISSUER_USAGE_UNPROVEN');
  const bits = bitString(one(usage.value, 0x03)).bytes;
  if (!bits.length || !(bits[0] & 0x04))
    bad('ISSUER_USAGE_UNPROVEN');
  return bits[0];
}

// Section 6: the document signing certificate. It may mark critical keyUsage,
// basicConstraints, cRLDistributionPoints and extendedKeyUsage (RFC 5280 section 4.2);
// keyUsage must allow digitalSignature or nonRepudiation when present, and the signer must not be a CA.
const DOCUMENT_SIGNING = '1.3.6.1.5.5.7.3.36';

// Key usage a certificate of a role that must not be a CA may not assert, given its keyUsage bytes. RFC 9881 section 5
// forbids keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and decipherOnly for an ML-DSA key; RFC 5280
// sections 4.2.1.3 and 4.2.1.9 allow keyCertSign only with cA TRUE, for any key. The callers have already rejected
// a certificate that asserts cA, so its own code stays first.
export function notCaKeyUsage(cert, bits) {
  let type = null;
  try { type = certificatePublicKey(cert).asymmetricKeyType; } catch {}
  const mlDsa = typeof type === 'string' && type.startsWith('ml-dsa');
  return (mlDsa && ((bits[0] & 0x39) !== 0 || ((bits[1] ?? 0) & 0x80) !== 0)) || (bits[0] & 0x04) !== 0;
}

// The caller has refused the signer's version fault from its issuance (assessMtcSignerIssuance formFault).
export function signerConstraints(cert) {
  rejectUnprocessedCritical(cert, [OID.keyUsage, OID.basicConstraints, OID.crlDistributionPoints, OID.extendedKeyUsage,
    ...SUBJECT_EXTENSIONS], 'SIGNER_CRITICAL_EXTENSION_UNSUPPORTED');
  subjectPolicies(cert, 'SIGNER');
  const usage = cert.extensions.get(OID.keyUsage);
  if (usage) {
    const bits = bitString(one(usage.value, 0x03)).bytes;
    if (!bits.length || !(bits[0] & 0xc0)) bad('SIGNER_KEY_USAGE');
  }
  if (basicConstraintsValue(cert).ca) bad('SIGNER_CA_CONSTRAINT');
  if (usage && notCaKeyUsage(cert, bitString(one(usage.value, 0x03)).bytes)) bad('SIGNER_KEY_USAGE');
  // RFC 5280 section 4.2.1.12: when present, the key serves only the purposes listed; RFC 9336 section 4, permitted
  // KeyPurposeId: id-kp-documentSigning (1.3.6.1.5.5.7.3.36), critical or not. An absent extension restricts nothing.
  const eku = cert.extensions.get(OID.extendedKeyUsage);
  if (eku) {
    const purposes = children(one(eku.value, 0x30));
    if (!purposes.length) bad('DER_MALFORMED');
    // Decode every KeyPurposeId before deciding whether the permitted one is present.
    const purposeIds = purposes.map(oid);
    if (!purposeIds.includes(DOCUMENT_SIGNING)) bad('SIGNER_EXTENDED_KEY_USAGE');
  }
}

// link: the code prefix of the issued certificate for the pinned-link rules. holdForm: a name constraints fault of the link is
// passed to it and not refused (pinnedLink).
export function admittedIssuer(target, issuer, expectedSha256, stateAt,
  criticalCode = 'ISSUER_CRITICAL_EXTENSION_UNSUPPORTED', link = 'ISSUER', {admitSlhDsa = false, holdForm = null} = {}) {
  assertVersionForm(issuer);
  if (issuer.sha256 !== expectedSha256) bad('ISSUER_NOT_ADMITTED');
  if (!target.issuer.equals(issuer.subject)) bad('TARGET_ISSUER_MISMATCH');
  try { if (!x509Verified('certificate', target, issuer, {admitSlhDsa})) bad('TARGET_ISSUER_MISMATCH'); }
  catch (error) {
    if (error instanceof DerError) throw error;
    bad('TARGET_SIGNATURE_UNSUPPORTED');
  }
  issuerConstraints(target, issuer, stateAt);
  rejectUnprocessedCritical(issuer, [OID.basicConstraints, OID.keyUsage, ...ISSUER_EXTENSIONS], criticalCode);
  // A CA certificate never carries noRevAvail (RFC 9608 section 3): ISSUER_ or TIMESTAMP_ISSUER_NO_REVOCATION_CONFLICT.
  if (issuer.extensions.has('2.5.29.56')) bad(criticalCode.replace('CRITICAL_EXTENSION_UNSUPPORTED', 'NO_REVOCATION_CONFLICT'));
  pinnedLink(issuer, target, link, {holdForm});
}

// The caller has already verified the exact target's MTCProof. This checks the
// separately admitted CA representation; its superior certificate path remains
// an external trust input. holdForm: as for admittedIssuer.
export function admittedMtcIssuer(target, issuer, expectedSha256, stateAt,
  {caName, caSpki, minSerial, maxSerial, afterExpiry = false, holdForm = null}) {
  assertVersionForm(issuer);
  if (issuer.sha256 !== expectedSha256) bad('ISSUER_NOT_ADMITTED');
  if (!target.issuer.equals(issuer.subject) || !issuer.subject.equals(caName))
    bad('MTC_CA_NAME');
  const usage = issuerConstraints(target, issuer, stateAt, afterExpiry);
  rejectUnprocessedCritical(issuer, [OID.basicConstraints, OID.keyUsage, OID.mtcCaSha256, ...ISSUER_EXTENSIONS],
    'MTC_CA_CRITICAL_EXTENSION_UNSUPPORTED');
  if (issuer.extensions.has('2.5.29.56')) bad('MTC_CA_NO_REVOCATION_CONFLICT');
  // The pinned MTC CA representation over the MTC certificate it stands for.
  pinnedLink(issuer, target, 'MTC_TARGET', {holdForm});
  if (!issuer.spkiDer.equals(caSpki))
    bad('MTC_CA_KEY');
  const extension = issuer.extensions.get(OID.mtcCaSha256);
  if (!extension || !extension.critical) bad('MTC_CA_EXTENSION');
  const fields = children(one(extension.value, 0x30));
  // sigAlg is the CA cosigner's algorithm (MTC -08 sections 5.3.3 and 5.5).
  const algorithm = MTC_ALGORITHMS[certificateKey(issuer, 'MTC_CA_EXTENSION').asymmetricKeyType];
  if (fields.length !== 3 || !algorithm || !raw(fields[0]).equals(Buffer.from(algorithm.identifierHex, 'hex')))
    bad('MTC_CA_EXTENSION');
  const lower = BigInt(`0x${positiveInteger(fields[1])}`);
  const upper = BigInt(`0x${positiveInteger(fields[2])}`);
  if (lower < (1n << 48n) || upper > (1n << 64n) - 1n || lower > upper ||
      lower !== minSerial || upper !== maxSerial)
    bad('MTC_CA_RANGE');
  return usage;
}

// statusChecked: the responder's own status was shown by the CA's CRL (RFC 6960 section 4.2.2.2.1), so
// id-pkix-ocsp-nocheck is not required.
// admitSlhDsa: only the TSA retirement OCSP source passes it, when the delegate's issuer is the admitted SLH-DSA TSA CA.
// formAdmitted: only the archive path (archive-tsa-status.mjs) passes it, where a response of a delegate with a version or
// cA form fault counts as that of a right delegate, since it can only take a positive result away; a readable cA TRUE
// still refuses.
// deferNameForm (the archive TSA status step only): a delegate whose directoryName cannot be compared with the issuer's name
// constraints is reported after every other check of its role (RESPONDER_NAME_FORM_UNSUPPORTED is returned, else null); a delegate
// whose only violation is a name covered by an empty excluded base is held (RESPONDER_NAME_CONSTRAINTS is returned).
// holdNameForm (ordinary status, the status history and TSA retirement): a name constraints fault of the delegate's link is passed to it and not refused
// (pinnedLink holdForm).
export function admittedResponder(responder, issuer, producedAt, statusChecked = false, {admitSlhDsa = false, formAdmitted = false,
  deferNameForm = false, holdNameForm = null} = {}) {
  if (!formAdmitted) assertVersionForm(responder);
  if (!responder.issuer.equals(issuer.subject)) bad('RESPONDER_NOT_DELEGATED');
  try { if (!x509Verified('responder-certificate', responder, issuer, {admitSlhDsa})) bad('RESPONDER_NOT_DELEGATED'); }
  catch (error) {
    if (error instanceof DerError) throw error;
    bad('RESPONDER_CERT_SIGNATURE_UNSUPPORTED');
  }
  if (producedAt < responder.validFrom || producedAt > responder.validUntil)
    bad('RESPONDER_CERT_TIME');
  rejectUnprocessedCritical(responder, [OID.basicConstraints, OID.keyUsage, OID.extendedKeyUsage, OID.ocspNoCheck,
    ...SUBJECT_EXTENSIONS], 'RESPONDER_CRITICAL_EXTENSION_UNSUPPORTED');
  // The responder signs at producedAt, which must lie in its private key usage period (X.509 section 9.2.2.5).
  if (outsideKeyUsage(responder, producedAt)) bad('RESPONDER_PRIVATE_KEY_USAGE');
  // The issuer was admitted for its own role; the link rules also bind its delegate.
  const nameForm = pinnedLink(issuer, responder, 'RESPONDER', {deferNameForm, holdForm: holdNameForm});
  const basic = formAdmitted ? readableBasicConstraints(responder) : basicConstraintsValue(responder);
  if (!basic.present || basic.ca) bad('RESPONDER_CA_CONSTRAINT');
  const usage = responder.extensions.get(OID.keyUsage);
  if (!usage || !(bitString(one(usage.value, 0x03)).bytes[0] & 0x80))
    bad('RESPONDER_USAGE');
  if (notCaKeyUsage(responder, bitString(one(usage.value, 0x03)).bytes)) bad('RESPONDER_USAGE');
  const eku = responder.extensions.get(OID.extendedKeyUsage);
  if (!eku) bad('RESPONDER_EKU');
  const identifiers = children(one(eku.value, 0x30));
  // A small local OID decoder avoids accepting an extension only by its text.
  const ocspSigningDer = Buffer.from('06082b06010505070309', 'hex');
  if (!identifiers.some(id => raw(id).equals(ocspSigningDer))) bad('RESPONDER_EKU');
  if (!statusChecked && !hasOcspNoCheck(responder)) bad('RESPONDER_REVOCATION_UNRESOLVED');
  return nameForm;
}

// id-pkix-ocsp-nocheck with its one value, NULL (RFC 6960 section 4.2.2.2.1).
export function hasOcspNoCheck(cert) {
  const noCheck = cert.extensions.get(OID.ocspNoCheck);
  return !!noCheck && noCheck.value.equals(Buffer.from('0500', 'hex'));
}

// The outer signatureAlgorithm of a certificate, as its DER bytes.
export function outerSignatureAlgorithm(bytes) {
  const parts = children(one(Buffer.from(bytes), 0x30));
  if (parts.length !== 3) bad('DER_MALFORMED');
  return Buffer.from(raw(expect(parts[1], 0x30)));
}

// Section 3.2 delegated responder on the direct MTC path. Its certificate is an MTC certificate of the
// same CA, proven by its MTCProof before this runs, as MTC -08 section 5.4 forbids a cosigner key from
// signing a TBSCertificate. It is not a CA, its keyUsage allows digitalSignature, its EKU includes
// id-kp-OCSPSigning (others may also appear), and it carries id-pkix-ocsp-nocheck: checking the responder's
// own status would need a recursive status check, so without nocheck the record is unsupported here.
export function admittedMtcResponder(responder, issuer, producedAt, statusChecked = false) {
  assertVersionForm(responder);
  if (!responder.issuer.equals(issuer.subject)) bad('RESPONDER_NOT_DELEGATED');
  if (producedAt < responder.validFrom || producedAt > responder.validUntil)
    bad('RESPONDER_CERT_TIME');
  rejectUnprocessedCritical(responder, [OID.basicConstraints, OID.keyUsage, OID.extendedKeyUsage, OID.ocspNoCheck],
    'RESPONDER_CRITICAL_EXTENSION_UNSUPPORTED');
  // The responder signs at producedAt, which must lie in its private key usage period (X.509 section 9.2.2.5).
  if (outsideKeyUsage(responder, producedAt)) bad('RESPONDER_PRIVATE_KEY_USAGE');
  if (basicConstraintsValue(responder).ca) bad('RESPONDER_CA_CONSTRAINT');
  const usage = responder.extensions.get(OID.keyUsage);
  if (!usage || !(bitString(one(usage.value, 0x03)).bytes[0] & 0x80))
    bad('RESPONDER_USAGE');
  if (notCaKeyUsage(responder, bitString(one(usage.value, 0x03)).bytes)) bad('RESPONDER_USAGE');
  const eku = responder.extensions.get(OID.extendedKeyUsage);
  if (!eku) bad('RESPONDER_EKU');
  const ocspSigningDer = Buffer.from('06082b06010505070309', 'hex');
  if (!children(one(eku.value, 0x30)).some(id => raw(id).equals(ocspSigningDer))) bad('RESPONDER_EKU');
  const noCheck = responder.extensions.get(OID.ocspNoCheck);
  if (!statusChecked && (!noCheck || !noCheck.value.equals(Buffer.from('0500', 'hex'))))
    bad('OCSP_RESPONDER_NOCHECK_UNSUPPORTED');
}

// Section 4.1 signature profiles for TSA-path status records (the mlDsaIssuer option of the
// CRL and OCSP parsers): RSA PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512 (NULL or absent
// parameters, RFC 4055 section 5), ECDSA P-256 with SHA-256 or P-384 with SHA-384
// (parameters absent) with a strict DER ECDSA-Sig-Value. Returns the digest name, or null when
// the key and AlgorithmIdentifier are not an admitted pair.
const CLASSIC = {'1.2.840.113549.1.1.11': {key: 'rsa', digest: 'sha256'},
  '1.2.840.113549.1.1.12': {key: 'rsa', digest: 'sha384'}, '1.2.840.113549.1.1.13': {key: 'rsa', digest: 'sha512'},
  '1.2.840.10045.4.3.2': {key: 'ec', digest: 'sha256', curve: 'prime256v1'},
  '1.2.840.10045.4.3.3': {key: 'ec', digest: 'sha384', curve: 'secp384r1'}};
export function classicSignatureProfile(key, algorithmNode) {
  const fields = children(expect(algorithmNode, 0x30));
  const entry = CLASSIC[oid(fields[0])];
  if (!entry || key.asymmetricKeyType !== entry.key) return null;
  if (entry.key === 'ec') {
    if (fields.length !== 1 || key.asymmetricKeyDetails?.namedCurve !== entry.curve) return null;
  } else if (fields.length > 2 || (fields.length === 2 && !raw(fields[1]).equals(Buffer.from('0500', 'hex')))) return null;
  return {digest: entry.digest, ecdsa: entry.key === 'ec'};
}
export function strictEcdsaSignature(signature) {
  const fields = children(one(signature, 0x30));
  if (fields.length !== 2) bad('DER_MALFORMED');
  for (const field of fields) {
    const v = content(expect(field, 0x02));
    if (!v.length || v[0] & 0x80 || (v.length > 1 && v[0] === 0 && !(v[1] & 0x80))) bad('DER_MALFORMED');
  }
}

export {OID};
