import {createHash, createPublicKey, verify} from 'node:crypto';
import {DerError, bitString, children, expect, one, positiveInteger, raw} from './der.mjs';
import {MTC_ALGORITHMS, certificate, formFault, verifyNoted, reportClassical} from './cert-der.mjs';

// A bounded certificate-signature check for the selected MTC 07, 08 and 09
// wire definitions. It does not perform PKIX path, status,
// document-signature, time, or archive validation.
const MTC_REVISIONS = new Set(['07', '08', '09']);
// Revision 09 does not define a landmark publication syntax. A revision 09
// policy names one of two values for the same exact LF grammar: the grammar
// published in MTC 08 section 6.4.3, or C2SP mtc-tlog v0.2.0, which now
// defines it. Neither is a default, and a relative policy of revision 07 or
// 08, which defines the grammar itself, may not name the mtc-tlog value.
// A standalone policy never reads the field.
export const MTC_LANDMARK_FORMAT_08 = 'mtc-08-section-6.4.3-lf';
export const MTC_LANDMARK_FORMAT_TLOG = 'c2sp-mtc-tlog-v0.2.0-landmarks';
const MTC_LANDMARK_FORMATS_09 = new Set([MTC_LANDMARK_FORMAT_08, MTC_LANDMARK_FORMAT_TLOG]);
const MTC_ALGORITHM = Buffer.from('300a06082b06010505070643', 'hex');
const CA_NAME_OID = Buffer.from('06082b06010505071903', 'hex');
const LABEL = Buffer.from('subtree/v1\n\0', 'ascii');
// Admitted cosigner algorithms and their exact signature lengths: ML-DSA-44, -65 and -87 (FIPS 204, pure,
// empty context), and Ed25519 (RFC 8032), which a caller with a state time admits only under the classical
// deadline (cert-der.mjs).
export const MTC_SIGNATURE_LENGTHS = Object.freeze(Object.fromEntries(
  Object.entries(MTC_ALGORITHMS).map(([type, item]) => [type, item.signatureLength])));
const fail = code => { throw new DerError(code); };
const hash = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const hex = value => typeof value === 'string' && /^(?:[a-f0-9]{2})+$/.test(value);
const decimal = value => typeof value === 'string' && /^(?:0|[1-9][0-9]*)$/.test(value);
const seconds = value => decimal(value) && value.length <= 20 && BigInt(value) < (1n << 64n);

export function relativeOid(bytes, errorCode = 'MTC_POLICY') {
  if (!bytes.length || bytes.length > 32) fail(errorCode);
  const arcs = [];
  let value = 0n;
  let first = true;
  for (const byte of bytes) {
    if (first && byte === 0x80) fail(errorCode);
    value = (value << 7n) | BigInt(byte & 0x7f);
    first = false;
    if (!(byte & 0x80)) {
      arcs.push(value.toString());
      value = 0n;
      first = true;
    }
  }
  if (!first) fail(errorCode);
  return arcs.join('.');
}

export function deriveMtcLogId(caId, logNumber) {
  if (!Buffer.isBuffer(caId) ||
      !Number.isInteger(logNumber) || logNumber < 1 || logNumber > 65535)
    fail('MTC_POLICY');
  const arcs = relativeOid(caId);
  let number = BigInt(logNumber);
  const encodedNumber = [Number(number & 127n)];
  while (number > 127n) {
    number >>= 7n;
    encodedNumber.unshift(0x80 | Number(number & 127n));
  }
  const binary = Buffer.concat([caId, Buffer.from([0, ...encodedNumber])]);
  if (binary.length > 32) fail('MTC_POLICY');
  return {binary, origin: `${arcs}.0.${logNumber}`};
}

export function mtcCaName(caId) {
  const value = Buffer.concat([Buffer.from([0x0d, caId.length]), caId]);
  const attribute = Buffer.concat([CA_NAME_OID, value]);
  const sequence = Buffer.concat([Buffer.from([0x30, attribute.length]), attribute]);
  const set = Buffer.concat([Buffer.from([0x31, sequence.length]), sequence]);
  return Buffer.concat([Buffer.from([0x30, set.length]), set]);
}

// The INDETERMINATE reasons of an issuance proof that passes every other check. The first two: the quorum needs a
// cosignature of a member whose key the policy does not state for its keyStateTime, in a standalone certificate or in
// a checkpoint. The third: more operators count as failed than the policy assumes.
export const MTC_ISSUANCE_OPEN = Object.freeze(['MTC_COSIGNER_KEY_UNAVAILABLE', 'MTC_CHECKPOINT_KEY_UNAVAILABLE',
  'MTC_OPERATOR_FAILURE_BOUND']);

// What can be checked of a cosignature without its key: some admitted algorithm has this length.
export function checkCosignatureLength(cosigner, value, code) {
  if (cosigner.key ? value.length !== MTC_SIGNATURE_LENGTHS[cosigner.algorithm]
    : !Object.values(MTC_SIGNATURE_LENGTHS).includes(value.length)) fail(code);
}

// The optional quorum over independent operators: independentThreshold operators must have
// signed and at most failureBound of them are assumed to fail. Both are given or neither.
// The CA's operator is not independent of the CA, so none of its cosigners count.
function operatorQuorum(cosigners, caIdHex, threshold, bound, evidence) {
  if (threshold === undefined && bound === undefined) {
    if (evidence !== undefined || [...cosigners.values()].some(c => c.compromisedAt !== undefined)) fail('MTC_POLICY');
    return null;
  }
  const caOperator = cosigners.get(caIdHex).operatorId, operators = new Set(), keyRows = new Map();
  for (const {operatorId, key, compromisedAt} of cosigners.values()) {
    if (operatorId === undefined) fail('MTC_POLICY');
    // The CA's operator is not counted, so its compromise is not a question of the failure bound.
    if (compromisedAt !== undefined && operatorId === caOperator) fail('MTC_POLICY');
    // One key is one signer, so it cannot stand for two operators, whatever its validity period. A compromise is a
    // fact about the key, so every row with that key states the same time.
    if (key) {
      const spki = key.export({format: 'der', type: 'spki'}).toString('base64');
      const row = keyRows.get(spki) ?? {operatorId, compromisedAt};
      if (row.operatorId !== operatorId || row.compromisedAt !== compromisedAt) fail('MTC_POLICY');
      keyRows.set(spki, row);
    }
    if (operatorId !== caOperator) operators.add(operatorId);
  }
  if (!Number.isSafeInteger(threshold) || !Number.isSafeInteger(bound) ||
      bound < 0 || threshold <= bound || threshold > operators.size) fail('MTC_POLICY');
  return {threshold, bound, operators, evidence: timeEvidence(evidence)};
}

// Upper bounds in whole seconds for the time a cosignature existed, by the SHA-256 of its signature value. The caller
// has verified each bound and rounded it up.
function timeEvidence(rows = []) {
  if (!Array.isArray(rows)) fail('MTC_POLICY');
  const bounds = new Map();
  for (const row of rows) {
    if (!row || typeof row.signatureHash !== 'string' || !/^[a-f0-9]{64}$/.test(row.signatureHash) ||
        !seconds(row.upperBound) || bounds.has(row.signatureHash)) fail('MTC_POLICY');
    bounds.set(row.signatureHash, BigInt(row.upperBound));
  }
  return bounds;
}

// The independent operators that count as failed because a key of theirs was compromised. verified lists the verified
// cosignatures as {idHex, signature}. An operator does not count as failed when
// - a verified cosignature of its own is by a key that is not compromised or existed before that key's compromise, or
// - the threshold was reached by cosignatures that all existed before the operator's first compromise.
// A time equal to the compromise is not before it.
function failedOperators({cosigners, operatorQuorum: quorum}, verified) {
  const first = new Map(), sound = new Set(), earliest = new Map();
  for (const {operatorId, compromisedAt: at} of cosigners.values())
    if (at !== undefined && !(first.get(operatorId) <= at)) first.set(operatorId, at);
  for (const {idHex, signature} of verified) {
    const {operatorId, compromisedAt: at} = cosigners.get(idHex);
    if (!quorum.operators.has(operatorId)) continue;
    const bound = quorum.evidence.get(hash(signature).toString('hex'));
    if (at === undefined || bound < at) sound.add(operatorId);
    if (bound !== undefined && !(earliest.get(operatorId) <= bound)) earliest.set(operatorId, bound);
  }
  return [...first].filter(([operatorId, at]) => !sound.has(operatorId) &&
    [...earliest.values()].filter(bound => bound < at).length < quorum.threshold).map(([operatorId]) => operatorId).sort();
}

// What an issuance result says about operators, and whether their failures leave it open.
export function operatorReport(admitted, verified) {
  if (!admitted.operatorQuorum) return {exceeded: false, report: {}};
  const failed = failedOperators(admitted, verified);
  return {exceeded: failed.length > admitted.operatorQuorum.bound,
    report: {independentOperators: countedOperators(admitted, verified.map(v => v.idHex)),
      ...([...admitted.cosigners.values()].some(c => c.compromisedAt !== undefined) ? {failedOperators: failed} : {})}};
}

// The independent operators among the given cosigner IDs, once each.
export function countedOperators(admitted, idHexes) {
  const counted = new Set();
  for (const idHex of idHexes) {
    const operatorId = admitted.cosigners.get(idHex)?.operatorId;
    if (admitted.operatorQuorum?.operators.has(operatorId)) counted.add(operatorId);
  }
  return [...counted].sort();
}

// Every required role and, when the policy states one, the operator threshold.
export function cosignerQuorumMet(admitted, idHexes) {
  const roles = new Set(idHexes.map(idHex => admitted.cosigners.get(idHex)?.role));
  return admitted.requiredRoles.every(role => roles.has(role)) && (!admitted.operatorQuorum ||
    countedOperators(admitted, idHexes).length >= admitted.operatorQuorum.threshold);
}

export function admittedPolicy(policy, representation = 'standalone') {
  const mtcRevision = policy?.mtcRevision;
  if (!policy || typeof mtcRevision !== 'string' ||
      typeof policy.logHash !== 'string' ||
      policy.representation !== representation ||
      !hex(policy.caIdHex) || !Array.isArray(policy.cosigners) ||
      !Array.isArray(policy.requiredRoles) || !Array.isArray(policy.revokedRanges) ||
      !decimal(policy.minSerial) || !decimal(policy.maxSerial))
    fail('MTC_POLICY');
  if (!MTC_REVISIONS.has(mtcRevision) || policy.logHash !== 'sha256')
    fail('MTC_UNSUPPORTED');
  const relative09 = mtcRevision === '09' && representation === 'relative';
  const landmarkPublicationFormat = relative09 ? policy.landmarkPublicationFormat : null;
  if (relative09 && !MTC_LANDMARK_FORMATS_09.has(landmarkPublicationFormat))
    fail('MTC_POLICY');
  if (representation === 'relative' && !relative09 &&
      policy.landmarkPublicationFormat === MTC_LANDMARK_FORMAT_TLOG)
    fail('MTC_POLICY');
  const minSerial = BigInt(policy.minSerial);
  const maxSerial = BigInt(policy.maxSerial);
  if (minSerial < (1n << 48n) || maxSerial > (1n << 64n) - 1n ||
      minSerial > maxSerial) fail('MTC_POLICY');
  const caId = Buffer.from(policy.caIdHex, 'hex');
  relativeOid(caId);
  // Seconds, stated by the caller; required once any key has a validity period.
  const keyStateTime = policy.keyStateTime;
  if (keyStateTime !== undefined && !seconds(keyStateTime)) fail('MTC_POLICY');
  const cosigners = new Map();
  for (const entry of policy.cosigners) {
    if (!entry || !hex(entry.idHex) || typeof entry.role !== 'string' ||
        !/^[a-z][a-z0-9-]*$/.test(entry.role) ||
        cosigners.has(entry.idHex)) fail('MTC_POLICY');
    const operatorId = entry.operatorId;
    if (operatorId !== undefined && (typeof operatorId !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(operatorId)))
      fail('MTC_POLICY');
    const id = Buffer.from(entry.idHex, 'hex');
    const name = relativeOid(id);
    if ((entry.role === 'ca') !== (entry.idHex === policy.caIdHex)) fail('MTC_POLICY');
    const {publicKeySpkiBase64, keyNotBefore, keyNotAfter} = entry;
    if (entry.compromisedAt !== undefined && !seconds(entry.compromisedAt)) fail('MTC_POLICY');
    const compromisedAt = entry.compromisedAt === undefined ? undefined : BigInt(entry.compromisedAt);
    // Both ends are inclusive.
    const limited = keyNotBefore !== undefined || keyNotAfter !== undefined;
    if (limited && (keyStateTime === undefined || !seconds(keyNotBefore) || !seconds(keyNotAfter) ||
        BigInt(keyNotBefore) > BigInt(keyNotAfter))) fail('MTC_POLICY');
    // A member other than the CA may be listed without a key. It is then unavailable.
    if (publicKeySpkiBase64 === undefined) {
      if (entry.role === 'ca' || limited) fail('MTC_POLICY');
      cosigners.set(entry.idHex, {role: entry.role, key: null, name, algorithm: null, operatorId, compromisedAt, available: false});
      continue;
    }
    if (typeof publicKeySpkiBase64 !== 'string' ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(publicKeySpkiBase64)) fail('MTC_POLICY');
    const available = !limited || (BigInt(keyNotBefore) <= BigInt(keyStateTime) && BigInt(keyStateTime) <= BigInt(keyNotAfter));
    const spki = Buffer.from(publicKeySpkiBase64, 'base64');
    let key;
    try { key = createPublicKey({key: spki, format: 'der', type: 'spki'}); }
    catch { fail('MTC_POLICY'); }
    // The SPKI must be the canonical encoding without parameters.
    if (!Object.hasOwn(MTC_SIGNATURE_LENGTHS, key.asymmetricKeyType) ||
        !key.export({format: 'der', type: 'spki'}).equals(spki)) fail('MTC_POLICY');
    cosigners.set(entry.idHex, {role: entry.role, key, name, algorithm: key.asymmetricKeyType, operatorId, compromisedAt, available});
  }
  if (!cosigners.has(policy.caIdHex) ||
      !policy.requiredRoles.includes('ca') ||
      new Set(policy.requiredRoles).size !== policy.requiredRoles.length ||
      !policy.requiredRoles.every(role =>
        typeof role === 'string' && [...cosigners.values()].some(x => x.role === role)))
    fail('MTC_POLICY');
  const quorum = operatorQuorum(cosigners, policy.caIdHex, policy.independentThreshold, policy.failureBound,
    policy.cosignatureTimeEvidence);
  const revokedRanges = policy.revokedRanges.map(range => {
    if (!range || !decimal(range.start) || !decimal(range.end))
      fail('MTC_POLICY');
    const start = BigInt(range.start), end = BigInt(range.end);
    if (start < 0n || end > (1n << 64n) || start >= end) fail('MTC_POLICY');
    return {start, end};
  });
  return {mtcRevision,
    landmarkPublicationFormat: landmarkPublicationFormat ?? null,
    caId, cosigners, operatorQuorum: quorum, keyStateTime,
    requiredRoles: policy.requiredRoles.slice(), minSerial, maxSerial, revokedRanges};
}

function certificateParts(der, caId) {
  const certificate = children(one(der, 0x30));
  if (certificate.length !== 3 ||
      !raw(expect(certificate[1], 0x30)).equals(MTC_ALGORITHM))
    fail('MTC_CERTIFICATE');
  const signature = bitString(certificate[2]);
  if (signature.unused !== 0) fail('MTC_PROOF_ENCODING');
  const fields = children(expect(certificate[0], 0x30));
  let at = 0;
  const copied = [];
  // The written version is copied as it is: certificate() has read its structure, and a version other than v3 is its mark
  // (versionFault), which the issuance entries and the role checks refuse, not the issuance judgement.
  if (fields[at]?.tag === 0xa0) copied.push(raw(fields[at++]));
  if (fields.length < at + 6) fail('MTC_CERTIFICATE');
  const serial = BigInt(`0x${positiveInteger(fields[at++])}`);
  if (!raw(expect(fields[at++], 0x30)).equals(MTC_ALGORITHM))
    fail('MTC_CERTIFICATE');
  const issuer = raw(expect(fields[at++], 0x30));
  if (!issuer.equals(mtcCaName(caId))) fail('MTC_ISSUER');
  const validity = raw(expect(fields[at++], 0x30));
  const subject = raw(expect(fields[at++], 0x30));
  const spki = fields[at++];
  const spkiFields = children(expect(spki, 0x30));
  if (spkiFields.length !== 2 ||
      bitString(spkiFields[1]).unused !== 0) fail('MTC_CERTIFICATE');
  const algorithm = raw(expect(spkiFields[0], 0x30));
  copied.push(issuer, validity, subject, algorithm,
    Buffer.from([0x04, 0x20]), hash(raw(spki)));
  for (const tag of [0x81, 0x82, 0xa3]) {
    if (fields[at]?.tag === tag) {
      if (tag === 0xa3) {
        const wrapper = children(fields[at]);
        if (wrapper.length !== 1 || wrapper[0].tag !== 0x30)
          fail('MTC_CERTIFICATE');
      }
      copied.push(raw(fields[at++]));
    }
  }
  if (at !== fields.length) fail('MTC_CERTIFICATE');
  return {serial, signature: signature.bytes, logEntryContents: Buffer.concat(copied)};
}

function proof(bytes) {
  let at = 0;
  const take = length => {
    if (length < 0 || at + length > bytes.length) fail('MTC_PROOF_ENCODING');
    const result = bytes.subarray(at, at + length);
    at += length;
    return result;
  };
  const u16 = () => take(2).readUInt16BE();
  const u24 = () => { const data = take(3); return data.readUIntBE(0, 3); };
  const u48 = () => take(6).readUIntBE(0, 6);
  const extensions = take(u16());
  for (let e = 0, last = -1; e < extensions.length;) {
    if (e + 4 > extensions.length) fail('MTC_PROOF_ENCODING');
    const type = extensions.readUInt16BE(e);
    const length = extensions.readUInt16BE(e + 2);
    if (type <= last || e + 4 + length > extensions.length)
      fail('MTC_PROOF_ENCODING');
    e += 4 + length;
    last = type;
  }
  const start = u48(), end = u48();
  const path = take(u16());
  if (path.length % 32) fail('MTC_PROOF_ENCODING');
  const signaturesLength = u24();
  const signaturesEnd = at + signaturesLength;
  if (signaturesEnd !== bytes.length) fail('MTC_PROOF_ENCODING');
  const signatures = [];
  let previous = null;
  while (at < signaturesEnd) {
    const id = take(take(1)[0]);
    if (!id.length || id.length > 32 ||
        (previous && (id.length < previous.length ||
          (id.length === previous.length && Buffer.compare(id, previous) <= 0))))
      fail('MTC_PROOF_ENCODING');
    relativeOid(id, 'MTC_PROOF_ENCODING');
    signatures.push({id, value: take(u16())});
    previous = id;
  }
  return {extensions: Buffer.concat([Buffer.from([extensions.length >> 8,
    extensions.length & 255]), extensions]), start, end, path, signatures};
}

export function evaluateMtcSubtreeProof(leaf, index, start, end, path) {
  if (!Buffer.isBuffer(leaf) || leaf.length !== 32 ||
      !Buffer.isBuffer(path) || path.length % 32 !== 0 ||
      ![index, start, end].every(x => Number.isSafeInteger(x) &&
        x >= 0 && x < 2 ** 48)) fail('MTC_PATH');
  const size = end - start;
  let alignment = 1;
  while (alignment < size) alignment *= 2;
  if (size < 1 || index < start || index >= end ||
      start % alignment !== 0)
    fail('MTC_SUBTREE');
  let fn = index - start, sn = size - 1, root = leaf;
  for (let at = 0; at < path.length; at += 32) {
    if (sn === 0) fail('MTC_PATH');
    const peer = path.subarray(at, at + 32);
    if (fn % 2 === 1 || fn === sn) {
      root = hash(Buffer.from([1]), peer, root);
      while (fn % 2 === 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else root = hash(Buffer.from([1]), root, peer);
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  if (sn !== 0) fail('MTC_PATH');
  return root;
}

function cosignedSubtree(name, origin, start, end, root) {
  const signer = Buffer.from(`oid/1.3.6.1.4.1.${name}`, 'ascii');
  const log = Buffer.from(`oid/1.3.6.1.4.1.${origin}`, 'ascii');
  if (!signer.length || signer.length > 255 || !log.length || log.length > 255)
    fail('MTC_POLICY');
  const bounds = Buffer.alloc(24);
  bounds.writeBigUInt64BE(BigInt(start), 8);
  bounds.writeBigUInt64BE(BigInt(end), 16);
  return Buffer.concat([LABEL, Buffer.from([signer.length]), signer,
    bounds.subarray(0, 8), Buffer.from([log.length]), log,
    bounds.subarray(8), root]);
}

function rawMtcCertificateCandidate(certificateDer, admitted) {
  const x509 = certificate(certificateDer);
  const cert = certificateParts(certificateDer, admitted.caId);
  if (cert.serial < admitted.minSerial || cert.serial > admitted.maxSerial ||
      admitted.revokedRanges.some(({start, end}) => start <= cert.serial && cert.serial < end))
    fail('MTC_SERIAL');
  const logNumber = cert.serial >> 48n;
  if (logNumber === 0n) fail('MTC_SERIAL');
  const logId = deriveMtcLogId(admitted.caId, Number(logNumber));
  const index = Number(cert.serial & ((1n << 48n) - 1n));
  const parsed = proof(cert.signature);
  const entry = Buffer.concat([parsed.extensions, Buffer.from([0, 1]),
    cert.logEntryContents]);
  if (entry.length > 65535) fail('MTC_LOG_ENTRY');
  const leaf = hash(Buffer.from([0]), entry);
  const root = evaluateMtcSubtreeProof(leaf, index, parsed.start,
    parsed.end, parsed.path);
  return {logNumber: Number(logNumber), logId, index, parsed, root,
    certificateNotAfter: x509.validUntil};
}

// The form an MTC certificate's own MTCProof takes: 'standalone' when it carries cosignatures, 'relative'
// when it carries none (section 3.5), or null for a certificate that is not in MTC form or whose proof does not
// parse. The form only routes the certificate to the input that may prove it; it proves nothing.
export function mtcProofForm(certificateDer) {
  try {
    const certificate = children(one(Buffer.from(certificateDer), 0x30));
    if (certificate.length !== 3 || !raw(expect(certificate[1], 0x30)).equals(MTC_ALGORITHM)) return null;
    const signature = bitString(certificate[2]);
    if (signature.unused !== 0) return null;
    return proof(signature.bytes).signatures.length ? 'standalone' : 'relative';
  } catch {
    return null;
  }
}

// This helper returns untrusted inputs to the relative-provenance verifier.
// A candidate root never establishes CA certification by itself.
export function parseRawMtcCertificateCandidate({certificateDer, policy}) {
  if (!Buffer.isBuffer(certificateDer)) fail('MTC_INPUT');
  const admitted = admittedPolicy(policy, 'relative');
  const certificateSha256 = hash(certificateDer).toString('hex');
  return {admitted, certificateSha256,
    ...rawMtcCertificateCandidate(certificateDer, admitted)};
}

function assessRawMtcIssuance_unchecked({certificateDer, policy}) {
  if (!Buffer.isBuffer(certificateDer)) fail('MTC_INPUT');
  const admitted = admittedPolicy(policy);
  const certificateSha256 = hash(certificateDer).toString('hex');
  try {
    const {logNumber, logId, index, parsed, root} =
      rawMtcCertificateCandidate(certificateDer, admitted);
    const roles = new Set(), cosignatures = [], unavailable = [], verified = [];
    for (const signature of parsed.signatures) {
      const idHex = signature.id.toString('hex');
      const cosigner = admitted.cosigners.get(idHex);
      if (!cosigner) continue;
      // The admitted key fixes the signature length.
      checkCosignatureLength(cosigner, signature.value, 'MTC_SIGNATURE');
      if (!cosigner.available) {
        unavailable.push(idHex);
        continue;
      }
      const message = cosignedSubtree(cosigner.name,
        logId.origin, parsed.start, parsed.end, root);
      // No context argument: pure ML-DSA verifies with the empty context.
      if (verifyNoted(`cosigner-${cosigner.role}`, null, message, cosigner.key, signature.value)) {
        roles.add(cosigner.role);
        verified.push({idHex, signature: signature.value});
        cosignatures.push({cosignerIdHex: idHex, role: cosigner.role, algorithm: cosigner.algorithm});
      }
    }
    const signers = cosignatures.map(item => item.cosignerIdHex);
    if (!cosignerQuorumMet(admitted, signers))
      fail(cosignerQuorumMet(admitted, [...signers, ...unavailable]) ? 'MTC_COSIGNER_KEY_UNAVAILABLE' : 'MTC_COSIGNER_QUORUM');
    const {exceeded, report} = operatorReport(admitted, verified);
    if (exceeded) fail('MTC_OPERATOR_FAILURE_BOUND');
    return {decision: 'ISSUANCE_PROVEN', reason: null, certificateSha256,
      mtcRevision: admitted.mtcRevision, logNumber, index, start: parsed.start, end: parsed.end,
      subtreeSha256: root.toString('hex'), admittedRoles: [...roles].sort(), cosignatures,
      ...(admitted.keyStateTime === undefined ? {} : {keyStateTime: admitted.keyStateTime}),
      ...report};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: MTC_ISSUANCE_OPEN.includes(error.code) ? 'INDETERMINATE' : error.code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : 'REJECTED',
      reason: error.code, certificateSha256};
  }
}

// The form fault of a certificate, or null: its version fault (certificate() versionFault) or a basicConstraints value that
// cannot be read (cert-der.mjs formFault), both DER_MALFORMED; a certificate that does not parse has none here, and its
// issuance entry refuses it.
export function formFaultOf(certificateDer) {
  if (!Buffer.isBuffer(certificateDer)) return null;
  try { return formFault(certificate(certificateDer)); } catch (error) { if (!(error instanceof DerError)) throw error; return null; }
}

// The *BeforeFormCheck entries judge the issuance only, and their result is not a conclusion: it carries formFault, the form
// fault of the certificate or null, which the caller reports before it uses the result. The status entries hold it behind a
// proven revocation; the signature entries refuse it at the signer step (profile section P1.2.19).
export function heldForm(result, certificateDer) {
  return result && {...result, formFault: formFaultOf(certificateDer)};
}

// The conclusion of an issuance entry from such a result: REJECTED DER_MALFORMED for a form fault, as the version refused the
// certificate before any other check when certificate() threw for it, and otherwise the result without formFault.
export function withFormMark(result) {
  if (!result) return result;
  const {formFault: fault, ...rest} = result;
  return fault ? {decision: 'REJECTED', reason: 'DER_MALFORMED', certificateSha256: rest.certificateSha256} : rest;
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawMtcIssuance(input) {
  return withFormMark(assessRawMtcIssuanceBeforeFormCheck(input));
}

export function assessRawMtcIssuanceBeforeFormCheck(input) {
  return heldForm(reportClassical(() => assessRawMtcIssuance_unchecked(input)), input?.certificateDer);
}
