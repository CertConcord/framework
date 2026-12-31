import {createHash, verify} from 'node:crypto';
import {DerError, children, content, expect, least, one, oid, positiveInteger, raw, smallInteger} from './der.mjs';
import {MTC_ISSUANCE_OPEN, mtcProofForm} from './raw-mtc-issuance.mjs';
import {MTC_ALGORITHMS, assertSignerCovered, assertSignerStarted, assertTimestampDelay, certificate, privateKeyUsagePeriod,
  signerConstraints, subjectPublicKey, verifyNoted, classicalEntry, formFault} from './cert-der.mjs';
import {assessMtcSignerIssuance, captureMtcSignerRelative} from './raw-mtc-relative.mjs';
import {archiveAuthorities, assessRawTimestampToken, assessRawTimestampTokenHeld, selectTimestampAuthority,
  tokenImprintAlgorithm} from './raw-timestamp.mjs';
import {RESPONDER_KEY_CERTIFICATE_UNDECIDED, isHold, mtcStatusForDocument, statementTime} from './raw-status.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';
import {ocspAbout, ocspCertificates, ocspContentFault, ocspSignedBy, unreadOcsp} from './ocsp-der.mjs';
import {crlContentFault, crlMayNameTarget, crlSignedBy, isDeltaCrl, unreadCrl} from './crl-der.mjs';
import {assessRawErsHeld} from './raw-ers.mjs';
import {assertTsaCertificatesCovered, chainTsaStatus, heldArchiveOutcome, heldSignerOutcome} from './archive-tsa-status.mjs';

const OID = {
  signedData: '1.2.840.113549.1.7.2', data: '1.2.840.113549.1.7.1',
  contentType: '1.2.840.113549.1.9.3', messageDigest: '1.2.840.113549.1.9.4',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  signatureTimeStamp: '1.2.840.113549.1.9.16.2.14',
  archiveTimestampV3: '0.4.0.1733.2.4', archiveTimestampV2: '1.2.840.113549.1.9.16.2.48',
  longTermValidation: '0.4.0.1733.2.2', sha1: '1.3.14.3.2.26',
  erInternal: '1.2.840.113549.1.9.16.2.49', erExternal: '1.2.840.113549.1.9.16.2.50',
  certificateValues: '1.2.840.113549.1.9.16.2.23', revocationValues: '1.2.840.113549.1.9.16.2.24',
  sha256: '2.16.840.1.101.3.4.2.1', sha384: '2.16.840.1.101.3.4.2.2', sha512: '2.16.840.1.101.3.4.2.3'
};
const fail = code => { throw new DerError(code); };
const digest = (alg, bytes) => createHash(alg).update(bytes).digest();

// The hashAlgorithm of an ESSCertIDv2 (RFC 5035). Absent is SHA-256. The SHA-2 identifiers may carry NULL parameters
// or none (RFC 5754 section 2), but id-sha256 without parameters equals the DEFAULT, which DER omits.
function essHashAlgorithm(node) {
  const fields = children(expect(node, 0x30));
  if (fields.length < 1 || fields.length > 2 ||
      (fields.length === 2 && !Buffer.from(raw(fields[1])).equals(Buffer.from([5, 0])))) fail('CADES_ALGORITHM');
  const name = new Map([[OID.sha256, 'sha256'], [OID.sha384, 'sha384'], [OID.sha512, 'sha512']]).get(oid(fields[0]));
  if (!name || (name === 'sha256' && fields.length === 1)) fail('CADES_ALGORITHM');
  return name;
}

function algorithm(node, expected) {
  const fields = children(expect(node, 0x30));
  if (fields.length !== 1 || oid(fields[0]) !== expected) fail('CADES_ALGORITHM');
}

function signedAttributes(node) {
  const attributes = children(node);
  const found = new Map();
  let previous = null;
  for (const attribute of attributes) {
    const encoded = raw(attribute);
    if (previous && Buffer.compare(previous, encoded) >= 0) fail('CADES_ATTRIBUTE_ORDER');
    previous = encoded;
    const fields = children(expect(attribute, 0x30));
    if (fields.length !== 2) fail('CADES_ATTRIBUTE');
    const type = oid(fields[0]);
    const values = children(expect(fields[1], 0x31));
    if (found.has(type) || values.length !== 1) fail('CADES_ATTRIBUTE');
    found.set(type, values[0]);
  }
  for (const type of found.keys())
    if (![OID.contentType, OID.messageDigest, OID.signingCertificateV2].includes(type))
      fail('CADES_ATTRIBUTE_UNSUPPORTED');
  return found;
}

const TIME_ONLY = ['STATUS_INTERVAL_NOT_COVERED', 'REVOCATION_AFTER_STATE_TIME'];
// A record issued after the end of the signing certificate that does not show that it still covers it (section P1.2.8).
export const STATUS_AFTER_EXPIRY = ['CRL_TARGET_EXPIRED_BEFORE_CRL', 'OCSP_TARGET_EXPIRED_BEFORE_RESPONSE'];
// A good record about a target of which no good record, or not this one, shows that it is not revoked (section P1.2.11).
const GOOD_REFUSED = ['TARGET_NO_REVOCATION_AVAILABLE', 'CRL_FRESHEST_REQUIRED'];
const HOLD = ['CRL_CERTIFICATE_ON_HOLD', 'OCSP_CERTIFICATE_ON_HOLD'];
const RI_OCSP_RESPONSE = '1.3.6.1.5.5.7.16.2';
// The codes without the suffix _UNSUPPORTED that leave the result open; every other code rejects.
const INDETERMINATE = [...MTC_ISSUANCE_OPEN, RESPONDER_KEY_CERTIFICATE_UNDECIDED, 'ARCHIVE_TSA_COMPROMISED', 'ARCHIVE_TSA_REVOCATION_OVERLAP', 'ARCHIVE_TSA_ON_HOLD', 'ARCHIVE_TSA_HOLD_OVERLAP',
  'CADES_LT_CERTIFICATE_ON_HOLD', 'CRL_REVOKED_GROUP_TIME_UNKNOWN', 'TARGET_NO_REVOCATION_AVAILABLE',
  'SIGNER_CERT_OUT_OF_BOUNDS', 'REVOCATION_ISSUER_OUT_OF_BOUNDS', 'TSA_CERT_OUT_OF_BOUNDS', ...STATUS_AFTER_EXPIRY,
  'SIGNER_PRIVATE_KEY_USAGE_UNPROVEN',
  'TIMESTAMP_DELAY_SIGNING_TIME_MISSING', 'TIMESTAMP_DELAY_EXCEEDED'];
export const decisionOf = code => code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : INDETERMINATE.includes(code) ? 'INDETERMINATE' : 'REJECTED';
const RECEIPT_CODES = ['CADES_LT_STATUS_RECEIPT', 'RECEIPT_RECORD_MISMATCH', 'SOURCE_NOT_ADMITTED', 'RECEIPT_BEFORE_RECORD',
  'RECORD_NOT_YET_KNOWN'];

// DER SET OF members in ascending order; equal neighbours are duplicates.
function derSetMembers(nodes, duplicate, order) {
  let previous = null;
  return nodes.map(node => {
    const encoded = Buffer.from(raw(node));
    const compared = previous ? Buffer.compare(previous, encoded) : -1;
    if (compared === 0) fail(duplicate);
    if (compared > 0) fail(order);
    previous = encoded;
    return encoded;
  });
}

// At B-LT the only unsigned attribute is the signature timestamp; the legacy
// certificate-values and revocation-values attributes shall not be present
// (EN 319 122-1 V1.3.1, clause 6.3, table 1).
// With section 6.3 admitted, archive-time-stamp-v3 attributes may follow; the
// deprecated archive-time-stamp (ATSv2) and long-term-validation attributes
// (EN 319 122-1 V1.3.1 annex A.2) reject.
function longTermUnsigned(nodes, admitArchive, admitEvidence) {
  derSetMembers(nodes, 'CADES_ATTRIBUTE_DUPLICATE', 'CADES_ATTRIBUTE_ORDER');
  let token = null;
  const values = [];
  for (const attribute of nodes) {
    const fields = children(expect(attribute, 0x30));
    if (fields.length !== 2) fail('CADES_ATTRIBUTE');
    const type = oid(fields[0]);
    const items = children(expect(fields[1], 0x31));
    if (type === OID.certificateValues || type === OID.revocationValues) fail('CADES_LT_LEGACY_ATTRIBUTE');
    if (admitArchive && (type === OID.archiveTimestampV2 || type === OID.longTermValidation))
      fail('CADES_LTA_LEGACY_ATTRIBUTE');
    if (admitEvidence && type === OID.erInternal) fail('CADES_ERS_INTERNAL');
    if (admitEvidence && type === OID.erExternal) {
      // TS 119 122-3 V1.2.1 clause 5.1 NOTE 3: up to four parallel values.
      if (items.length > 4) fail('CADES_ERS_VALUES_UNSUPPORTED');
      const tokens = items.map(item => Buffer.from(raw(item)));
      if (tokens.some((t, i) => tokens.findIndex(u => u.equals(t)) !== i)) fail('CADES_ERS_DUPLICATE_VALUE');
      values.push({evidence: true, attribute, tokens});
      continue;
    }
    if (admitArchive && type === OID.archiveTimestampV3) {
      if (items.length !== 1) fail('CADES_LTA_ATTRIBUTE');
    } else {
      if (type !== OID.signatureTimeStamp) fail('CADES_UNSIGNED_ATTRIBUTE');
      if (token || items.length !== 1) fail('CADES_TIMESTAMP_ATTRIBUTE');
      token = Buffer.from(raw(items[0]));
    }
    // Section 6.3 hashes attrType || AttributeValue for every value, in SET order.
    for (const item of items) values.push({archive: type === OID.archiveTimestampV3,
      token: Buffer.from(raw(item)), hashed: Buffer.concat([raw(fields[0]), raw(item)])});
  }
  if (!token) fail('CADES_LT_TIMESTAMP_MISSING');
  return {token, values};
}

// Returns the ats-hash-index-v3 value carried on the archive token's SignerInfo,
// or an empty buffer when there is none; section 4.1 then decides its cardinality.
function carriedHashIndex(tokenDer) {
  const sd = children(children(expect(children(one(tokenDer, 0x30))[1], 0xa0))[0]);
  const signerInfos = children(expect(sd[sd.length - 1], 0x31));
  const fields = signerInfos.length ? children(signerInfos[0]) : [];
  const last = fields[fields.length - 1];
  if (!last || raw(last)[0] !== 0xa1) return Buffer.alloc(0);
  const first = children(last)[0];
  const value = first && children(children(first)[1] ?? first)[0];
  return value ? Buffer.from(raw(value)) : Buffer.alloc(0);
}

// hashIndAlgorithm is the archive token's imprint algorithm (clause 5.5.2).
function hashIndex(der, algorithm) {
  const fields = children(one(der, 0x30));
  if (fields.length !== 4) fail('CADES_LTA_HASH_INDEX');
  const algorithmFields = children(expect(fields[0], 0x30));
  const name = oid(algorithmFields[0]);
  if (name === OID.sha1) fail('CADES_LTA_HASH_ALGORITHM_UNSUPPORTED');
  if (algorithmFields.length !== 1 || name !== OID[algorithm]) fail('CADES_LTA_HASH_ALGORITHM');
  const list = node => children(expect(node, 0x30)).map(x => Buffer.from(content(expect(x, 0x04))).toString('hex'));
  return {algorithm, certificates: list(fields[1]), crls: list(fields[2]), unsigned: list(fields[3])};
}

// Entries must name exactly the present elements, in their order.
function compareIndex(entries, present) {
  const named = new Set(entries), found = new Set(present);
  if (entries.some(e => !found.has(e))) fail('CADES_LTA_INDEX_UNKNOWN');
  if (present.some(e => !named.has(e)) || entries.length !== present.length) fail('CADES_LTA_UNPROTECTED');
  if (entries.some((e, i) => e !== present[i])) fail('CADES_LTA_INDEX_ORDER');
}

// Certificates and status records may be added between and after archive
// timestamps (clause 5.5.2: an index lists the elements present when it was
// made). Each index names present elements in their order and keeps every
// element the index before it named. Returns the element positions.
function grownIndex(entries, nodes, algorithm, previous) {
  const places = new Map();
  nodes.forEach((n, i) => { const hash = digest(algorithm, raw(n)).toString('hex'); if (!places.has(hash)) places.set(hash, i); });
  const positions = entries.map(e => places.get(e) ?? fail('CADES_LTA_INDEX_UNKNOWN'));
  if (positions.some((p, i) => i && p <= positions[i - 1])) fail('CADES_LTA_INDEX_ORDER');
  const named = new Set(positions);
  if (previous && previous.some(p => !named.has(p))) fail('CADES_LTA_INDEX_SHRINKS');
  return positions;
}

// Removes one node and re-encodes only the lengths of its ancestors, as RFC 4998
// appendix A requires for the evidence-records attribute; all other bytes stay.
function withoutNodes(ancestors, targets) {
  const encode = (tag, inner) => {
    const n = inner.length;
    if (n >= 0x1000000) fail('CADES_ERS_LENGTH_UNSUPPORTED');
    const length = n < 128 ? [n] : n < 256 ? [0x81, n] : n < 65536 ? [0x82, n >> 8, n & 255]
      : [0x83, n >> 16, (n >> 8) & 255, n & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), inner]);
  };
  // The innermost ancestor loses every target child; outer ancestors get new lengths.
  const parents = [...ancestors].reverse();
  const innermost = parents[0];
  const kept = [];
  let at = innermost.valueStart;
  for (const t of [...targets].sort((a, b) => a.start - b.start)) {
    kept.push(innermost.bytes.subarray(at, t.start));
    at = t.end;
  }
  kept.push(innermost.bytes.subarray(at, innermost.end));
  let replacement = encode(innermost.tag, Buffer.concat(kept)), child = innermost;
  for (const parent of parents.slice(1)) {
    replacement = encode(parent.tag, Buffer.concat([parent.bytes.subarray(parent.valueStart, child.start), replacement,
      parent.bytes.subarray(child.end, parent.end)]));
    child = parent;
  }
  return replacement;
}

// The first data group of an EvidenceRecord's initial ArchiveTimeStamp, or null.
function firstGroup(token) {
  try {
    const record = children(one(token, 0x30));
    const stamp = children(children(children(record[record.length - 1])[0])[0]);
    const tree = stamp.find(f => raw(f)[0] === 0xa2);
    return tree ? children(children(tree)[0]).map(h => Buffer.from(content(h)).toString('hex')) : null;
  } catch (error) {
    if (error instanceof DerError) return null;
    throw error;
  }
}

// Section 6.4. One external-evidence-records attribute (ETSI TS 119 122-3 V1.2.1
// clause 5.3) holds a section 4.2 EvidenceRecord whose first data group holds
// the SHA-256 of the ContentInfo without that attribute and of the document.
// The status of its TSA is judged later, with every other timestamp of the document.
// held: a form fault of the record's TSA certificate is kept in held.form; such a record's first timestamp bounds nothing else.
function evidenceBinding({entry, contentInfo, documentDer, evidence, held}) {
  const record = children(one(entry.token, 0x30));
  const chains = children(record[record.length - 1]);
  const timestampEvidence = chains.map(chain => children(chain).map(() => evidence));
  const hold = {form: null};
  const result = assessRawErsHeld({evidenceDer: entry.token, objectDer: contentInfo, timestampEvidence,
    alsoBoundDer: [documentDer]}, hold, false);
  held.form ??= hold.form;
  if (result.decision !== 'BOUND_CLAIMS')
    fail(result.reasons[0] === 'ERS_TREE_BINDING' ? 'CADES_ERS_UNPROTECTED' : result.reasons[0]);
  const first = result.observations[0], last = result.observations[result.observations.length - 1];
  return {lowerMicros: 2n * BigInt(first.genTimeMicros) - BigInt(first.claimedUpperBoundMicros),
    upperMicros: last.claimedUpperBoundMicros, stamps: result.observations.length,
    // The first timestamp covers what came before; the last one bounds the record's own end.
    firstUpperMicros: BigInt(first.claimedUpperBoundMicros),
    lastLowerMicros: 2n * BigInt(last.genTimeMicros) - BigInt(last.claimedUpperBoundMicros),
    evidenceSha256: result.evidenceSha256, timing: result.timing, infos: result.infos,
    held: hold.form !== null};
}

// Section 6.4 with several attributes (TS 119 122-3 V1.2.1 clause 5.1, RFC 4998
// appendix A). Step k: exactly one unordered attribute binds the ContentInfo that
// keeps the k-1 attributes already ordered and removes the others. No binding
// attribute rejects as unprotected; more than one rejects as ambiguous order.
function evidenceChain({entries, ancestors, documentDer, evidence, held}) {
  if (entries.length > 8) fail('CADES_ERS_ATTRIBUTES_UNSUPPORTED');
  const results = [];
  let remaining = [...entries], previousLower = null;
  while (remaining.length) {
    const contentInfo = withoutNodes(ancestors, remaining.map(e => e.attribute));
    const hash = digest('sha256', contentInfo).toString('hex');
    // An attribute binds only if every one of its parallel values binds; a partly
    // binding attribute never binds, so its step finds no attribute (unprotected).
    const bound = e => e.tokens.filter(t => firstGroup(t)?.includes(hash)).length;
    const binding = entries.length === 1 ? remaining : remaining.filter(e => bound(e) === e.tokens.length);
    if (!binding.length) fail('CADES_ERS_UNPROTECTED');
    if (binding.length > 1) fail('CADES_ERS_ORDER');
    // Every parallel value is verified. It covers the attributes before it, so its upper
    // bound must not precede the latest lower bound of the attribute before it.
    const values = binding[0].tokens.map(token =>
      evidenceBinding({entry: {...binding[0], token}, contentInfo, documentDer, evidence, held}));
    if (previousLower !== null && values.some(v => v.firstUpperMicros < previousLower)) fail('CADES_ERS_TIME_ORDER');
    const uppers = values.map(v => BigInt(v.upperMicros));
    const minUpper = uppers.reduce((a, b) => (b < a ? b : a)), maxUpper = uppers.reduce((a, b) => (b > a ? b : a));
    previousLower = values.map(v => v.lastLowerMicros).reduce((a, b) => (b > a ? b : a));
    results.push({...values[0], lowerMicros: values.map(v => v.lowerMicros).reduce((a, b) => (b < a ? b : a)),
      upperMicros: minUpper.toString(), maxUpperMicros: maxUpper.toString(), values});
    remaining = remaining.filter(e => e !== binding[0]);
  }
  return results;
}

// Section 6.3. Each archive-time-stamp-v3 is a section 4.1 signed claim over the
// clause 5.5.3 input of EN 319 122-1 V1.3.1; its ats-hash-index-v3 covers every
// certificate, status record and unsigned value present when it was made. The
// archive timestamps form one chain, each covering all earlier ones, and each
// lower bound is no earlier than the upper bound before it. Each archive timestamp
// hashes with its imprint algorithm, SHA-256 or SHA-512, and is not weaker than
// the one before it.
function archiveChain({values, certificatesNode, crlsNode, contentTypeDer, documentDer, signerFields,
  admitted, signatureStamp, held}) {
  const h = (algorithm, bytes) => digest(algorithm, bytes).toString('hex');
  // Added elements are SET OF members like the others: distinct and in DER order.
  if (!certificatesNode) fail('CADES_LT_CERTIFICATES');
  derSetMembers(children(certificatesNode), 'CADES_LT_CERTIFICATES', 'CADES_LT_CERTIFICATE_ORDER');
  revocationRecords(crlsNode);
  const hashed = values.filter(v => !v.evidence);
  const archives = hashed.filter(v => v.archive);
  if (!archives.length) fail('CADES_LTA_ARCHIVE_MISSING');
  const checked = archives.map(entry => {
    const algorithm = tokenImprintAlgorithm(entry.token) ?? 'sha256';
    const indexDer = carriedHashIndex(entry.token);
    const prefix = Buffer.concat([contentTypeDer, digest(algorithm, documentDer), ...signerFields]);
    // The token verifies only under the admitted TSA its sid names.
    const at = selectTimestampAuthority(entry.token, admitted);
    if (at < 0) fail('TIMESTAMP_SIGNER_MISMATCH');
    const archive = admitted[at];
    // A form fault of the archive TSA certificate is held (profile section P1.2.19).
    const hold = {form: null};
    const stamp = assessRawTimestampTokenHeld({tokenDer: entry.token, coveredDer: Buffer.concat([prefix, indexDer]),
      tsaDer: archive.tsaDer, issuerDer: archive.issuerDer, policy: archive.policy, admitAtsHashIndex: true,
      imprintAlgorithm: algorithm}, hold);
    held.form ??= hold.form;
    if (stamp.decision !== 'SIGNED_CLAIM') fail(stamp.reasons[0] ?? 'CADES_LTA_TIMESTAMP');
    const index = hashIndex(indexDer, algorithm);
    const covers = archives.filter(other => other !== entry && index.unsigned.includes(h(algorithm, other.hashed)));
    return {entry, stamp, index, covers, tsa: at, held: hold.form !== null};
  });
  checked.sort((a, b) => a.covers.length - b.covers.length);
  let previousLower = BigInt(signatureStamp.genTimeMicros) - BigInt(signatureStamp.accuracyMicros);
  const RANK = {sha256: 0, sha512: 1};
  // Ordered by how many other archive timestamps each covers; the unsigned index
  // comparison then requires every earlier one and none of the later ones.
  const stamps = checked.map((item, position) => {
    const algorithm = item.index.algorithm;
    if (position > 0 && RANK[algorithm] < RANK[checked[position - 1].index.algorithm])
      fail('CADES_LTA_ALGORITHM_DOWNGRADE');
    const later = new Set(checked.slice(position).map(x => x.entry));
    item.certificates = grownIndex(item.index.certificates, children(certificatesNode), algorithm,
      checked[position - 1]?.certificates);
    item.crls = grownIndex(item.index.crls, children(crlsNode), algorithm, checked[position - 1]?.crls);
    compareIndex(item.index.unsigned, hashed.filter(v => !later.has(v)).map(v => h(algorithm, v.hashed)));
    const lower = BigInt(item.stamp.genTimeMicros) - BigInt(item.stamp.accuracyMicros);
    // The index covers every earlier archive timestamp, so only an upper bound before the previous
    // lower bound contradicts the order.
    if (BigInt(item.stamp.claimedUpperBoundMicros) < previousLower) fail('CADES_LTA_TIME_ORDER');
    item.lowerMicros = lower;
    previousLower = lower;
    return {genTime: item.stamp.genTime, claimedUpperBoundMicros: item.stamp.claimedUpperBoundMicros,
      accuracySource: item.stamp.accuracySource,
      tsaSha256: item.stamp.tsaSha256};
  });
  // Elements the last index does not name were added after it: allowed, unprotected.
  const last = checked[checked.length - 1];
  return {stamps, first: {certificates: checked[0].certificates, crls: checked[0].crls},
    timing: checked.map(item => ({tsa: item.tsa, lowerMicros: item.lowerMicros,
      upperMicros: BigInt(item.stamp.claimedUpperBoundMicros), held: item.held})),
    trailing: {certificates: children(certificatesNode).length - last.certificates.length,
      statusRecords: children(crlsNode).length - last.crls.length}};
}

// RevocationInfoChoices: a CRL is a CertificateList; an OCSP response is
// OtherRevocationInfoFormat [1] with id-ri-ocsp-response (RFC 5940).
function revocationRecords(node) {
  if (!node) fail('CADES_LT_REVOCATION_VALUES');
  const members = children(node);
  if (!members.length) fail('CADES_LT_REVOCATION_VALUES');
  derSetMembers(members, 'CADES_LT_REVOCATION_VALUES', 'CADES_LT_REVOCATION_ORDER');
  return members.map(member => {
    const tag = raw(member)[0];
    if (tag === 0x30) return {kind: 'CRL', bytes: Buffer.from(raw(member))};
    if (tag !== 0xa1) fail('CADES_LT_REVOCATION_FORMAT_UNSUPPORTED');
    const fields = children(member);
    if (fields.length !== 2 || oid(fields[0]) !== RI_OCSP_RESPONSE)
      fail('CADES_LT_REVOCATION_FORMAT_UNSUPPORTED');
    return {kind: 'OCSP', bytes: Buffer.from(raw(fields[1]))};
  });
}

// Section 6.2. SignedData.certificates holds exactly the retained certificate,
// the admitted CA representation and the admitted TSA certificate and issuer;
// each record in SignedData.crls goes through the section 3.2 MTC target
// path. The state time is the timestamp upper bound and no record may be
// issued before the timestamp lower bound. With section 6.3, first holds the
// positions the first archive index names: the certificate set is checked on
// those, and a record added later goes through these checks only when it is proven
// to come from the MTC CA or its responder; other added data is outside section 6.2.
function longTerm({certificatesNode, crlsNode, lt, timestamp, certificateDer, stamp, first, held}) {
  if (!certificatesNode) fail('CADES_LT_CERTIFICATES');
  const all = derSetMembers(children(certificatesNode), 'CADES_LT_CERTIFICATES',
    'CADES_LT_CERTIFICATE_ORDER');
  const records = revocationRecords(crlsNode), firstRecords = new Set(first?.crls);
  const result = longTermValues({carried: first ? first.certificates.map(i => all[i]) : all,
    records: first ? records.filter((_, i) => firstRecords.has(i)) : records,
    laterRecords: first ? records.filter((_, i) => !firstRecords.has(i)) : [],
    lt, timestamp, certificateDer, stamp}, held);
  // RFC 5652 section 5.1 counts every entry of crls.
  return {...result, otherRevocationInfo: records.some(r => r.kind === 'OCSP')};
}

// Whether a status record names the MTC CA: a CRL by its issuer name, an OCSP
// response by the issuerNameHash of its first CertID. A record that does not parse counts as one.
// The name proves nothing; it decides only which unproven later records the result counts.
function namesCa({kind, bytes}, caDer) {
  try {
    const subject = certificate(caDer).subject;
    if (kind === 'CRL') {
      const tbs = children(expect(children(one(bytes, 0x30))[0], 0x30));
      const at = raw(tbs[0])[0] === 0x02 ? 1 : 0;
      return Buffer.from(raw(expect(tbs[at + 1], 0x30))).equals(subject);
    }
    const response = children(one(bytes, 0x30));
    const responseBytes = children(expect(children(expect(response[1], 0xa0))[0], 0x30));
    const basic = children(one(content(expect(responseBytes[1], 0x04)), 0x30));
    const tbs = children(expect(basic[0], 0x30));
    const at = raw(tbs[0])[0] === 0xa0 ? 1 : 0;
    const single = children(expect(children(expect(tbs[at + 2], 0x30))[0], 0x30));
    const certId = children(expect(single[0], 0x30));
    const name = {[OID.sha256]: 'sha256', [OID.sha512]: 'sha512', [OID.sha1]: 'sha1'}[oid(children(certId[0])[0])];
    return !name || Buffer.from(content(expect(certId[1], 0x04))).equals(digest(name, subject));
  } catch (error) {
    if (error instanceof DerError || error instanceof TypeError) return true;
    throw error;
  }
}

// Section 6.2: evidence in the document that is later than the application's evaluation time leaves no positive result.
// uppers are proven upper bounds of its timestamps (microseconds), records the issue times of authenticated status
// records (seconds or null). An evaluation time equal to either passes.
export function assertEvaluationTime(evaluatedAt, {uppers = [], records = []}) {
  const at = BigInt(evaluatedAt) * 1000000n;
  if (uppers.some(u => BigInt(u) > at) || records.some(r => r !== null && r > evaluatedAt)) fail('CADES_LT_EVALUATION_TIME');
}

// Section 6.2, after every REJECTED check: whether the protected status records still show the state of the signing
// certificate. A record that does not count as good leaves the result open. After the end of the MTC CA certificate, or of the
// certificate of the delegated responder that signed a record, evidence must prove that the records and the certificates
// existed by that end: archiveUpperMicros, null for none.
export function assertStatusCovered(longTerm, evaluatedAt, archiveUpperMicros) {
  const {statusNotAfter, open} = longTerm.validity;
  delete longTerm.validity;
  if (open) fail(open);
  if (evaluatedAt > statusNotAfter && (archiveUpperMicros === null || archiveUpperMicros > BigInt(statusNotAfter) * 1000000n))
    fail('REVOCATION_ISSUER_OUT_OF_BOUNDS');
}

// None for a record of a delegate whose own issuance is open: it is not authenticated.
const issuedTimes = result => result.issuanceOpenFor === 'DELEGATE' ? []
  : [result.producedAt, result.thisUpdate].filter(Number.isSafeInteger);

// The section 6.2 checks on carried certificates and status records, shared
// with the section 6.5 DSS. stamp is the admitted signature timestamp result.
// The proof rests on records (the protected set when archive timestamps exist).
// A record among laterRecords counts when a verified signature proves that it comes from the MTC CA or its responder. One that
// shows revocation by the upper bound, contradicts the proof, or cannot be assessed leaves no positive result, unless it
// makes no usable statement about the certificate (withoutStatement). A record whose signer remains unresolved follows the attribution rule.
// A name constraints fault of the signer's own link is held (profile section P1.2.19): the values are read as for the same signer
// without it, and a code that rejects them stands. Otherwise the fault's code is the result, at once when the values give none; when
// they do, it goes to held.signer and the entry reports it after its later checks (heldSignerOutcome). Without held it is thrown.
function longTermValues(input, held) {
  const hold = {form: null};
  let result;
  try { result = readLongTermValues(input, hold); } catch (error) {
    if (hold.form === null || !(error instanceof DerError) || decisionOf(error.code) === 'REJECTED') throw error;
  }
  if (hold.form !== null && (result === undefined || !held)) fail(hold.form);
  if (hold.form !== null) held.signer = hold.form;
  return result;
}
function readLongTermValues({carried, records: carriedRecords, laterRecords = [], lt, timestamp, certificateDer, stamp}, hold) {
  const suppliedResponder = lt.responderDer;
  const responderRelative = lt.responderRelative;
  const responderMtcPolicy = lt.responderMtcPolicy;
  const responderDer = suppliedResponder === undefined ? undefined :
    snapshotMtcBuffer(suppliedResponder, 'CADES_LT_CERTIFICATES');
  if (responderDer === undefined ?
      responderRelative !== undefined || responderMtcPolicy !== undefined :
      (responderRelative === undefined) === (responderMtcPolicy === undefined))
    fail('CADES_LT_RESPONDER_PROOF');
  // The status of the caller's responder by its key (profile section P1.2.7): a responder CRL admitted by
  // statusPolicy.responderCrlSha256 and the other certificates of its key, under the input checks of the MTC status entry.
  // Without the caller's responder either member is refused as the status entry refuses it: an input error that ends the call.
  const suppliedResponderCrl = lt.responderCrlDer, suppliedKeyCertificates = lt.responderKeyCertificates;
  if (responderDer === undefined && (suppliedResponderCrl !== undefined || suppliedKeyCertificates !== undefined))
    throw Object.assign(new Error('RAW_STATUS_INPUT'), {code: 'RAW_STATUS_INPUT'});
  const responderCrlDer = suppliedResponderCrl === undefined ? undefined : snapshotMtcBuffer(suppliedResponderCrl, 'RAW_STATUS_INPUT');
  const responderKeyCertificates = Array.isArray(suppliedKeyCertificates) ? [...suppliedKeyCertificates] : suppliedKeyCertificates;
  const required = [certificateDer, lt.issuerDer, timestamp.tsaDer, timestamp.issuerDer,
    ...(responderDer === undefined ? [] : [responderDer])];
  if (required.some((item, index) => required.findIndex(candidate => candidate.equals(item)) !== index))
    fail('CADES_LT_CERTIFICATES');
  // Equal length and every required certificate present also excludes duplicates.
  if (carried.length !== required.length || !required.every(r => carried.some(c => c.equals(r))))
    fail('CADES_LT_CERTIFICATES');
  if (!carriedRecords.length) fail('CADES_LT_REVOCATION_VALUES');
  const micros = seconds => BigInt(seconds) * 1000000n;
  const lower = BigInt(stamp.genTimeMicros) - BigInt(stamp.accuracyMicros);
  const upper = BigInt(stamp.claimedUpperBoundMicros);
  assertEvaluationTime(lt.evaluatedAt, {uppers: [upper]});
  // negative: a conflict record read as negative evidence (section 6.3 principle).
  // delta: a carried delta CRL combined with this base CRL.
  let admittedReceipts;
  if (responderDer !== undefined) {
    try { admittedReceipts = structuredClone(lt.statusReceipts); }
    catch { fail('CADES_LT_STATUS_RECEIPT'); }
    if (!admittedReceipts || Array.isArray(admittedReceipts) || typeof admittedReceipts !== 'object')
      fail('CADES_LT_STATUS_RECEIPT');
  }
  const receiptFor = (bytes, later = false) => {
    const recordSha256 = digest('sha256', bytes).toString('hex');
    if (admittedReceipts) {
      const receipt = admittedReceipts[recordSha256];
      // Of a later record the signature is checked first (RECEIPT_MISSING).
      if (!receipt && !later) fail('CADES_LT_STATUS_RECEIPT');
      return receipt;
    }
    return {recordSha256, observedAt: lt.evaluatedAt, sourceId: lt.statusPolicy.sourceId};
  };
  // An issuance that lacks only a cosigner key leaves the records' conclusion open, so the checks go on and
  // the caller reports the code after them.
  let issuanceOpen = null;
  // Issue times of the records whose signature verified, GOOD or not.
  const issueTimes = [];
  const evaluate = (record, negative) => {
    const result = evaluateRecord(record, negative);
    for (const time of issuedTimes(result)) issueTimes.push(time);
    if (!result.issuanceOpenFor) return result;
    issuanceOpen ??= result.reasons[0];
    return {...result, reasons: result.reasons.slice(1)};
  };
  const mtcCa = certificate(lt.issuerDer);
  const caPath = lt.relative !== undefined || lt.mtcPolicy !== undefined ? {directMtcCa: true} : {};
  // carried: a responder certificate that a later OCSP response carries, with the policy that proves it.
  const evaluateRecord = ({kind, bytes, delta, later, carried: own}, negative = false, onAttribution) => mtcStatusForDocument({kind, recordDer: bytes,
    targetDer: certificateDer, negativeEvidence: negative,
    issuerDer: lt.issuerDer, stateAt: lt.evaluatedAt, knownAt: lt.evaluatedAt,
    ...(lt.relative ? {relative: lt.relative} : {mtcPolicy: lt.mtcPolicy}), policy: lt.statusPolicy,
    admittedReceipt: receiptFor(bytes, later),
    ...(own ? {responderDer: own.der, responderMtcPolicy: own.mtcPolicy} : kind === 'OCSP' && responderDer !== undefined &&
      !ocspSignedBy(bytes, lt.issuerDer, caPath) ? {
      responderDer,
      ...(responderRelative === undefined ? {} : {responderRelative}),
      ...(responderMtcPolicy === undefined ? {} : {responderMtcPolicy}),
      ...(responderCrlDer === undefined ? {} : {responderCrlDer}),
      ...(responderKeyCertificates === undefined ? {} : {responderKeyCertificates})} : {}),
    ...(delta ? {deltaDer: delta, admittedDeltaReceipt: receiptFor(delta)} : {})}, hold, {conflictOnly: later === true, onAttribution});
  let goodRefused = null;
  const assess = (record, {negative = false, evaluated} = {}) => {
    const {kind, bytes} = record;
    const result = evaluated ?? evaluate(record, negative);
    const unproven = result.issuanceOpenFor === 'DELEGATE';
    // Before the reasons of a record that the receipt rule refuses because it is issued after the evaluation time.
    assertEvaluationTime(lt.evaluatedAt, {records: issuedTimes(result)});
    // Two different reasons in an unproven record have no effect, like its status.
    if (unproven && result.reasons[0] === 'OCSP_REASON_CONFLICT') result.reasons = [];
    // Several statements of one record about the certificate, or of a base CRL and its delta: each is compared with the upper
    // bound, so none hides another.
    const at = s => statementTime(s, lt.statusPolicy.compromiseMode);
    const several = result.baseStatements ? [result, ...result.baseStatements] : result.statements ?? [];
    const revocations = several.filter(s => !isHold(s)).map(at), holds = several.filter(isHold).map(at);
    const revokedInTime = revocations.some(t => micros(t) <= upper);
    // A hold at or before the upper bound may cover the signing time, released or not.
    const hold = holds.length ? least(holds) : HOLD.includes(result.reasons[0]) ? result.holdTime : result.releasedHold?.holdTime;
    const holdInTime = hold !== undefined && micros(hold) <= upper;
    if (holdInTime && !unproven && !revokedInTime) fail('CADES_LT_CERTIFICATE_ON_HOLD');
    if (HOLD.includes(result.reasons[0]) && !revocations.length) result.status = 'GOOD';
    // A record that lists the certificate beside a statement whose issuer cannot be compared (nameFormNeighbour, whatever
    // that statement's time) shows a revocation at or before the upper bound or nothing: before the time comparison below,
    // without such a revocation it is refused.
    const listedInTime = revokedInTime || (!several.length && result.status === 'REVOKED' && !isHold(result) && micros(at(result)) <= upper);
    if (result.nameFormNeighbour && !listedInTime) fail('CRL_ISSUER_NAME_FORM_UNSUPPORTED');
    // The refusal of a protected good record waits until every record is read: a conflict or a revocation decides first.
    // So does a protected CRL about a noRevAvail target, which names no distribution point: no such CRL is in scope, and it states nothing.
    // A later CRL is not held back: its second reading below takes a revocation that it lists.
    // A CRL with announcements after the upper bound alone must pass the checks of a good record; a fault of its form refuses at once,
    // as it does for a good record.
    const goodCode = !negative && !record.later && !listedInTime ? result.goodRecordCode : undefined;
    const code = goodCode ?? result.reasons[0];
    const unscoped = !record.later && result.status === undefined && code === 'TARGET_NO_REVOCATION_AVAILABLE';
    const refused = unscoped || ((goodCode !== undefined || result.status === 'GOOD') && GOOD_REFUSED.includes(code));
    if (refused) goodRefused ??= code;
    if (unscoped) return {kind, status: 'UNPROVEN'};
    const expired = !record.later && STATUS_AFTER_EXPIRY.includes(code);
    if (!HOLD.includes(code) && !expired && !refused && code !== undefined && !TIME_ONLY.includes(code))
      fail(code === 'RECEIPT_MISSING' ? 'CADES_LT_STATUS_RECEIPT' : code);
    const issuedAt = kind === 'OCSP' ? result.producedAt : result.baseThisUpdate ?? result.thisUpdate;
    if (micros(issuedAt) < lower && !negative) fail('CADES_LT_STATUS_BEFORE_TIMESTAMP');
    const effective = result.status !== 'REVOKED' ? null : revocations.length ? least(revocations) : at(result);
    // A record whose only revocations are announced, with or without a hold, is a good record for the time before the first of them.
    // A later record that covers no expired certificate is none, except beside a hold: a hold is read before that rule.
    const goodAt = !negative && result.announcedOnly && result.status === 'REVOKED' && effective > result.thisUpdate &&
      (!record.later || result.goodRecordCode === undefined || (holds.length && STATUS_AFTER_EXPIRY.includes(result.goodRecordCode))) ?
        result.thisUpdate : undefined;
    // A record that holds the certificate in a group alone passes the checks below first, and keeps its time for the conflict check.
    if (expired && !result.heldInGroup) return {kind, status: 'UNPROVEN', open: code, signerSha256: result.signerSha256,
      ...(goodCode !== undefined && effective !== null ? {conflictRevocationAt: effective} : {})};
    if (result.status !== 'GOOD' && result.status !== 'REVOKED') fail('CADES_LT_STATUS_UNKNOWN');
    // A record of a delegate whose own issuance is open shows neither GOOD nor REVOKED.
    if (unproven) return {kind, status: 'UNPROVEN', signerSha256: result.signerSha256};
    // A delegated responder's good response from after the end of the CA lacks the CA's authority; a revocation counts.
    if (result.status === 'GOOD' && kind === 'OCSP' && result.signerSha256 !== mtcCa.sha256 && issuedAt > mtcCa.validUntil)
      return {kind, status: 'UNPROVEN', open: 'REVOCATION_ISSUER_OUT_OF_BOUNDS', signerSha256: result.signerSha256};
    // An upper-bound revokedGroups time after the upper bound cannot show the signature preceded the revocation.
    if (several.length ? !revokedInTime && several.some(s => s.timeBound && micros(at(s)) > upper) :
        result.revocationTimeBound && (effective !== null ? micros(effective) > upper : hold !== undefined))
      fail('CRL_REVOKED_GROUP_TIME_UNKNOWN');
    if (expired) return {kind, status: 'UNPROVEN', open: code, goodAt: goodAt ?? (result.status === 'GOOD' ? result.thisUpdate : []),
      ...(effective !== null ? {conflictRevocationAt: effective} : {})};
    return {kind, status: result.status, issuedAt, thisUpdate: result.thisUpdate,
      ...(kind === 'OCSP' ? {signerSha256: result.signerSha256} : {}),
      effectiveRevocationAt: effective, recordSha256: digest('sha256', bytes).toString('hex'), ...(goodAt === undefined ? {} : {goodAt}),
      ...(record.delta ? {deltaSha256: result.deltaSha256, crlNumber: result.crlNumber,
        deltaCrlNumber: result.deltaCrlNumber, baseCrlNumber: result.baseCrlNumber} : {})};
  };
  // Protected records keep every rule; the flag is never taken from map's index argument.
  const assessedRecords = pairDeltas(carriedRecords, evaluate).map(r => assess(r, {evaluated: r.evaluated}));
  if (responderDer !== undefined && !assessedRecords.some(r =>
      r.kind === 'OCSP' && r.signerSha256 === digest('sha256', responderDer).toString('hex')))
    fail('CADES_LT_RESPONDER_PROOF');
  const open = STATUS_AFTER_EXPIRY.concat('REVOCATION_ISSUER_OUT_OF_BOUNDS').find(c => assessedRecords.some(r => r.open === c)) ?? null;
  const records = assessedRecords.map(({signerSha256, open: _, conflictRevocationAt, goodAt, ...record}) => record);
  // What proves a later record: the CA key ('CA'), the caller's responder ('RESPONDER'), or a responder certificate in the
  // response that a standalone policy of the caller proves, authorized for OCSP; null for none. The issuance and the role are
  // checked before the signature, so a response that anyone can add leaves no classical signature in the result.
  const authorityOf = record => {
    const {kind, bytes} = record;
    if (kind === 'CRL') return crlSignedBy(bytes, certificate(lt.issuerDer), caPath) ? 'CA' : null;
    if (ocspSignedBy(bytes, lt.issuerDer, caPath)) return 'CA';
    if (responderDer !== undefined && ocspSignedBy(bytes, responderDer, caPath)) return 'RESPONDER';
    // held: the refusal of a response whose responder is not proven but not excluded either; a proven one comes first.
    let held = null;
    for (const der of ocspCertificates(bytes, true)) {
      if (mtcProofForm(der) !== 'standalone') continue;
      for (const mtcPolicy of [lt.mtcPolicy, responderMtcPolicy]) {
        if (mtcPolicy === undefined) continue;
        const proof = assessMtcSignerIssuance({certificateDer: der, mtcPolicy});
        if (!proof.proven && !MTC_ISSUANCE_OPEN.includes(proof.result.reason)) continue;
        const own = {der, mtcPolicy};
        const {reasons, issuanceOpenFor} = evaluateRecord({...record, carried: own});
        // The first reason of a target whose issuance is open is about the target.
        const code = reasons[issuanceOpenFor ? 1 : 0] ?? '';
        // A responderID that cannot be read is a fault of the response and not of its responder.
        if (!/^(MTC_|RESPONDER_|OCSP_RESPONDER_(?!ID_UNSUPPORTED)|OCSP_SIGNER_)/.test(code) && ocspSignedBy(bytes, der, caPath)) {
          if (proof.proven && !proof.formFault) return own;
          // A form fault of the certificate, or an issuance that lacks only a cosigner key, does not show that the CA did not
          // authorize this responder: its response is unread unless it says nothing about the certificate.
          const about = ocspAbout(bytes, certificate(certificateDer), mtcCa);
          if (!about.silent && !about.unknown) held ??= {fault: {code: proof.proven ? 'CADES_LT_RESPONDER_PROOF' : reasons[0], at: null}};
          continue;
        }
        let fault;
        evaluateRecord({...record, carried: own}, false, result => { fault = result; });
        if (fault) held ??= {fault};
      }
    }
    return held;
  };
  // The closed list of proven later records without a usable statement about the certificate: they need no receipt and
  // count at most for the evaluation time, and not even for that when they refer elsewhere or are limited to other
  // certificates. Any other record that cannot be assessed leaves no positive result, and so does a CRL whose own content
  // has a fault (crlContentFault), whatever its scope.
  const withoutStatement = ({kind, bytes}, result) => {
    const code = result.reasons[0];
    if (kind === 'OCSP') return code === 'OCSP_TARGET_NOT_FOUND' || result.status === 'UNKNOWN';
    return ['CRL_STATUS_REFERRAL_UNSUPPORTED', 'CRL_PARTITION_UNSUPPORTED', 'CRL_TARGET_SCOPE_UNPROVEN',
      'CRL_DISTRIBUTION_NOT_ADMITTED', 'CRL_DELTA_UNSUPPORTED', 'CRL_REVOCATION_AFTER_ISSUE'].includes(code) &&
      !crlMayNameTarget(bytes, certificate(certificateDer), {groupsAt: code === 'CRL_STATUS_REFERRAL_UNSUPPORTED' ? lt.evaluatedAt : undefined}) &&
      crlContentFault(bytes, mtcCa.subject) === null;
  };
  const conflicting = [], failures = [];
  let unauthenticatedLaterRecords = 0;
  for (const carriedRecord of laterRecords) {
    const record = {...carriedRecord, later: true};
    const authority = authorityOf(record);
    if (authority?.fault) {
      failures.push(authority.fault.code);
      if (authority.fault.at !== null) issueTimes.push(authority.fault.at);
      continue;
    }
    if (authority === null) {
      const target = certificate(certificateDer);
      const {kind, bytes} = record;
      let fault = kind === 'CRL' ? unreadCrl(bytes, target, mtcCa, caPath) : unreadOcsp(bytes, target, mtcCa, mtcCa, caPath);
      if (!fault && kind === 'OCSP' && responderDer !== undefined)
        evaluateRecord(record, false, result => { fault = result; });
      if (fault) {
        failures.push(fault.code);
        if (fault.at !== null) issueTimes.push(fault.at);
      } else if (namesCa(record, lt.issuerDer)) unauthenticatedLaterRecords++;
      continue;
    }
    const evaluated = evaluate(typeof authority === 'string' ? record : {...record, carried: authority});
    // The record of a responder whose own issuance is open is not proven either; evaluate has kept that code for the result.
    if (evaluated.issuanceOpenFor === 'DELEGATE') {
      if (namesCa(record, lt.issuerDer)) unauthenticatedLaterRecords++;
      continue;
    }
    if (withoutStatement(record, evaluated)) {
      // A CRL that only a rule protecting a positive conclusion refuses still shows its issue time.
      if (record.kind === 'CRL' && !issuedTimes(evaluated).length) evaluate(record, true);
      continue;
    }
    // The caller did not give this responder, so its record is not assessed.
    if (typeof authority !== 'string') { failures.push('CADES_LT_RESPONDER_PROOF'); continue; }
    try {
      conflicting.push(assess(record, {evaluated}));
      // An announcement does not hide a fault of the record's own content.
      const fault = !evaluated.announcedOnly ? null : crlContentFault(record.bytes, certificate(lt.issuerDer).subject);
      if (fault !== null) failures.push(fault);
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      // A revocation statement still counts when only rules that protect a positive
      // conclusion failed; a GOOD record must pass every rule. A record that fails this reading too gives its code.
      try {
        const statement = assess(record, {negative: true});
        if (statement.status === 'REVOKED') conflicting.push(statement);
        // A record whose own content has a fault shows nothing but the revocation it states: without one that decides, its code stands.
        const fault = record.kind === 'CRL' ? crlContentFault(record.bytes, certificate(lt.issuerDer).subject) : ocspContentFault(record.bytes);
        if (fault !== null) failures.push(fault);
      } catch (again) {
        if (!(again instanceof DerError)) throw again;
        failures.push(again.code);
      }
    }
  }
  const all = [...records, ...conflicting];
  const revoked = all.filter(r => r.status === 'REVOKED').map(r => r.effectiveRevocationAt);
  for (const r of assessedRecords)
    if (r.conflictRevocationAt !== undefined) revoked.push(r.conflictRevocationAt);
  // A GOOD record for a time at or after a carried revocation contradicts it.
  const goods = [...assessedRecords, ...conflicting].flatMap(r => r.goodAt ?? (r.status === 'GOOD' ? r.thisUpdate : []));
  if (goods.some(good => revoked.some(at => good >= at))) fail('CADES_LT_STATUS_CONFLICT');
  if (revoked.some(at => micros(at) <= upper)) fail('CADES_LT_REVOKED');
  assertEvaluationTime(lt.evaluatedAt, {records: issueTimes});
  if (goodRefused !== null) fail(goodRefused);
  // The other failures of later records: receipts, a responder that was not given, and any other code that rejects come before
  // the codes that leave the result open; within each group the order in the document decides.
  const failure = failures.find(c => RECEIPT_CODES.includes(c)) ?? failures.find(c => c === 'CADES_LT_RESPONDER_PROOF') ??
    failures.find(c => decisionOf(c) === 'REJECTED') ?? failures[0];
  if (failure !== undefined) fail(failure);
  // A given responder signed at least one of the records.
  const statusNotAfter = responderDer === undefined ? mtcCa.validUntil : Math.min(mtcCa.validUntil, certificate(responderDer).validUntil);
  return {stateAtMicros: upper.toString(), statusRecords: records, validity: {statusNotAfter, open},
    ...(laterRecords.length ? {conflictCheckedRecords: conflicting.length, unauthenticatedLaterRecords} : {}),
    ...(issuanceOpen ? {issuanceOpen} : {}),
    otherRevocationInfo: records.some(r => r.kind === 'OCSP')};
}

// Section 6.2: a carried delta CRL is used only with exactly one carried complete CRL
// that pairs with it (RFC 5280 sections 5.2.4 and 6.3.3), the pair standing as one record; with no
// such base, or more than one, the delta stays unsupported. A base that pairs and then fails a
// rule of its own or of the pair counts as that one base, and its result stands.
function pairDeltas(records, evaluate) {
  const deltas = records.filter(r => r.kind === 'CRL' && isDeltaCrl(r.bytes));
  if (!deltas.length) return records;
  const bases = records.filter(r => r.kind === 'CRL' && !deltas.includes(r));
  const used = new Set();
  const paired = deltas.map(delta => {
    const tried = bases.map(base => ({base, evaluated: evaluate({...base, delta: delta.bytes})}))
      .filter(x => x.evaluated.reasons[0] !== 'CRL_DELTA_UNSUPPORTED');
    if (tried.length !== 1) fail('CRL_DELTA_UNSUPPORTED');
    used.add(tried[0].base);
    return {...tried[0].base, delta: delta.bytes, evaluated: tried[0].evaluated};
  });
  return [...records.filter(r => !deltas.includes(r) && !used.has(r)), ...paired];
}

// Binds a detached CMS signature (RFC 5652; Ed25519 per RFC 8419 or ML-DSA per RFC 9882) and its
// optional signature timestamp to one retained standalone MTC certificate.
// MTC issuance comes from section 3.4; status, authority, history and
// preservation stay with their own sections.
function assessCadesMtcSignature_unchecked(input) {
  return cadesSignature(input, false);
}

// For PAdES, which decides the signer's upper-bound times itself after its own checks.
function assessCadesForPdf_unchecked(input) {
  return cadesSignature(input, true);
}

// A form fault of an archive or evidence record TSA certificate is held through the token and archive TSA status steps and
// reported here (profile section P1.2.19).
function cadesSignature(input, deferCoverage) {
  const held = {form: null};
  return heldArchiveOutcome(heldSignerOutcome(cadesSignatureHeld(input, deferCoverage, held), held.signer), held.form);
}

function cadesSignatureHeld({signedDataDer, documentDer, certificateDer, mtcPolicy, relative,
  timestamp, lt, archive, evidence, timestampDelaySeconds}, deferCoverage, held) {
  if (![signedDataDer, documentDer, certificateDer].every(Buffer.isBuffer)) fail('CADES_INPUT');
  if (timestampDelaySeconds !== undefined && (timestamp === undefined || !Number.isSafeInteger(timestampDelaySeconds) ||
      timestampDelaySeconds < 0)) fail('CADES_INPUT');
  const capturedRelative = captureMtcSignerRelative(relative);
  // A C2SP note proves the signer at B-B and B-T only.
  if (capturedRelative.mixed || (capturedRelative.note && lt !== undefined)) fail('CADES_INPUT');
  relative = capturedRelative.relative;
  // A landmark-relative signing certificate's status uses the same section 3.5 inputs:
  // lt.mtcPolicy is then not given.
  if (relative !== undefined && lt !== undefined) {
    if (!lt || lt.mtcPolicy !== undefined) fail('CADES_INPUT');
    lt = {...lt, relative};
  }
  if (lt !== undefined && (timestamp === undefined || !lt || !Buffer.isBuffer(lt.issuerDer) ||
      !Number.isSafeInteger(lt.evaluatedAt) || lt.evaluatedAt < 0 || !lt.statusPolicy ||
      typeof lt.statusPolicy.sourceId !== 'string')) fail('CADES_INPUT');
  // The archive admission is one TSA or an array of one to four distinct TSAs.
  const admitted = archive === undefined ? null : archiveAuthorities(archive);
  if (archive !== undefined && (lt === undefined || !admitted)) fail('CADES_INPUT');
  if (evidence !== undefined && (lt === undefined || !evidence || !Buffer.isBuffer(evidence.tsaDer) ||
      !Buffer.isBuffer(evidence.issuerDer) || !evidence.policy)) fail('CADES_INPUT');
  const signedDataSha256 = digest('sha256', signedDataDer).toString('hex');
  const signer = assessMtcSignerIssuance({certificateDer, mtcPolicy, relative});
  if (!signer) fail('CADES_INPUT');
  const issuance = signer.result;
  try {
    // An unavailable cosigner key leaves the issuance open, but a definite failure of the
    // document comes first. It is reported after every REJECTED check.
    let issuanceOpen = !signer.proven && MTC_ISSUANCE_OPEN.includes(issuance.reason) ? issuance.reason : null;
    if (!signer.proven && !issuanceOpen) fail(issuance.reason);
    // The signer's form fault is refused at the signer step, before its status is read (profile section P1.2.19).
    if (signer.formFault) fail('DER_MALFORMED');
    const cert = certificate(certificateDer);
    signerConstraints(cert);
    // Reported; with a signature timestamp also decided below.
    const keyUsagePeriod = privateKeyUsagePeriod(cert);
    const info0 = one(signedDataDer, 0x30);
    const info = children(info0);
    if (info.length !== 2 || oid(info[0]) !== OID.signedData) fail('CADES_STRUCTURE');
    const sdNode = children(expect(info[1], 0xa0))[0];
    const sd = children(sdNode);
    let at = 0;
    const version = smallInteger(sd[at++]);
    if (version !== 1 && !(lt !== undefined && version === 5)) fail('CADES_STRUCTURE');
    const digestAlgorithms = children(expect(sd[at++], 0x31));
    if (digestAlgorithms.length !== 1) fail('CADES_ALGORITHM');
    algorithm(digestAlgorithms[0], OID.sha512);
    const encap = children(expect(sd[at++], 0x30));
    if (encap.length !== 1 || oid(encap[0]) !== OID.data) fail('CADES_DETACHED_CONTENT');
    const certificatesNode = sd[at] && raw(sd[at])[0] === 0xa0 ? sd[at++] : null;
    const crlsNode = sd[at] && raw(sd[at])[0] === 0xa1 ? sd[at++] : null;
    if (crlsNode && lt === undefined) fail('CADES_STRUCTURE');
    const signerInfosNode = expect(sd[at++], 0x31);
    const signerInfos = children(signerInfosNode);
    if (at !== sd.length || signerInfos.length !== 1) fail('CADES_STRUCTURE');
    const si = children(expect(signerInfos[0], 0x30));
    if (smallInteger(si[0]) !== 1) fail('CADES_STRUCTURE');
    const sid = children(expect(si[1], 0x30));
    if (sid.length !== 2 || !raw(sid[0]).equals(cert.issuer) || positiveInteger(sid[1]) !== cert.serial)
      fail('CADES_SIGNER_IDENTIFIER');
    algorithm(si[2], OID.sha512);
    const attributesNode = expect(si[3], 0xa0);
    const attributes = signedAttributes(attributesNode);
    // The signer's algorithm follows the signing certificate's key: Ed25519
    // (RFC 8419) or ML-DSA-44/87 (RFC 9882), parameters absent.
    // A key the platform cannot parse is outside the algorithm table.
    // A key certificate() marks (keyFault) is outside the table too, before a key object exists.
    if (cert.keyFault) fail('CADES_ALGORITHM');
    let key;
    try { key = subjectPublicKey(cert.spkiDer); }
    catch { fail('CADES_ALGORITHM'); }
    const signerAlgorithm = MTC_ALGORITHMS[key.asymmetricKeyType];
    if (!signerAlgorithm) fail('CADES_ALGORITHM');
    algorithm(si[4], signerAlgorithm.oid);
    const signature = Buffer.from(content(expect(si[5], 0x04)));
    const unsigned = si[6] ? children(expect(si[6], 0xa1)) : [];
    if (si.length > 7) fail('CADES_STRUCTURE');

    const contentType = attributes.get(OID.contentType);
    if (!contentType || oid(contentType) !== OID.data) fail('CADES_CONTENT_TYPE');
    const messageDigest = attributes.get(OID.messageDigest);
    if (!messageDigest || !Buffer.from(content(expect(messageDigest, 0x04)))
      .equals(digest('sha512', documentDer))) fail('CADES_MESSAGE_DIGEST');
    const ess = attributes.get(OID.signingCertificateV2);
    if (!ess) fail('CADES_SIGNING_CERTIFICATE');
    const essCerts = children(children(expect(ess, 0x30))[0]);
    const first = children(expect(essCerts[0], 0x30));
    let field = 0;
    const essHash = raw(first[field])[0] === 0x30 ? essHashAlgorithm(first[field++]) : 'sha256';
    if (!Buffer.from(content(expect(first[field++], 0x04))).equals(digest(essHash, certificateDer)))
      fail('CADES_SIGNING_CERTIFICATE');
    if (first[field]) {
      const issuerSerial = children(expect(first[field++], 0x30));
      const names = children(expect(issuerSerial[0], 0x30));
      if (issuerSerial.length !== 2 || names.length !== 1 ||
          !Buffer.from(content(expect(names[0], 0xa4))).equals(cert.issuer) ||
          positiveInteger(issuerSerial[1]) !== cert.serial) fail('CADES_SIGNING_CERTIFICATE');
    }
    if (field !== first.length) fail('CADES_SIGNING_CERTIFICATE');

    const signed = Buffer.from(raw(attributesNode));
    signed[0] = 0x31;
    // Pure signature over the DER SignedAttributes; no context for ML-DSA.
    if (!verifyNoted('document-signer', null, signed, key, signature, cert)) fail('CADES_SIGNATURE');

    let timestampResult = null, longTermResult = null, archiveResult = null, recordResult = null, signatureTsaStatus = null, tsaCheck = null;
    if (lt !== undefined) {
      const {token, values} = longTermUnsigned(unsigned, archive !== undefined, evidence !== undefined);
      timestampResult = assessRawTimestampToken({tokenDer: token, coveredDer: signature,
        tsaDer: timestamp.tsaDer, issuerDer: timestamp.issuerDer, policy: timestamp.policy});
      if (timestampResult.decision !== 'SIGNED_CLAIM')
        fail(timestampResult.reasons[0] ?? 'CADES_TIMESTAMP');
      assertSignerStarted(cert, timestampResult.claimedUpperBoundMicros);
      // Without section 6.3 the section 6.2 checks come first, as before.
      if (archive === undefined) longTermResult = longTerm({certificatesNode, crlsNode, lt, timestamp, certificateDer,
        stamp: timestampResult, held});
      const recordEntries = values.filter(v => v.evidence);
      if (evidence !== undefined && !recordEntries.length) fail('CADES_ERS_MISSING');
      // The evidence records bind before the section 6.3 chain, so an archive timestamp
      // added after a record rejects as unprotected.
      const evidenceResults = recordEntries.length ? evidenceChain({entries: recordEntries,
        ancestors: [info0, info[1], sdNode, signerInfosNode, signerInfos[0], si[6]], documentDer, evidence, held}) : null;
      // The section 6.3 chain names what was present at the first archive timestamp,
      // which the section 6.2 checks then use.
      if (archive !== undefined) {
        archiveResult = archiveChain({values, certificatesNode, crlsNode, contentTypeDer: Buffer.from(raw(encap[0])),
          documentDer, signerFields: si.slice(0, 6).map(f => Buffer.from(raw(f))), admitted,
          signatureStamp: timestampResult, held});
        longTermResult = longTerm({certificatesNode, crlsNode, lt, timestamp, certificateDer,
          stamp: timestampResult, first: archiveResult.first, held});
      }
      if (evidenceResults) {
        // The first record binds the signature with its timestamps, so only an upper bound before the
        // latest timestamp's lower bound contradicts the order.
        const before = archiveResult ? archiveResult.timing[archiveResult.timing.length - 1].lowerMicros
          : BigInt(timestampResult.genTimeMicros) - BigInt(timestampResult.accuracyMicros);
        if (evidenceResults[0].values.some(v => v.firstUpperMicros < before)) fail('CADES_ERS_TIME_ORDER');
      }
      if (archiveResult || evidenceResults) {
        // TSA revocation evidence among the CRLs and OCSP responses of SignedData.crls and of every cryptoInfos, used only
        // negatively and for its time: one check of the signature timestamp, the archive timestamps and the evidence records.
        const values = (evidenceResults ?? []).flatMap(r => r.values), infos = kind => values.flatMap(v => v.infos[kind]);
        tsaCheck = chainTsaStatus({evaluatedAt: lt.evaluatedAt, admitted: admitted ?? [], stamps: archiveResult?.timing ?? [],
          ...(evidenceResults ? {record: {entry: evidence, stamps: evidenceResults.flatMap((r, attribute) => r.values.flatMap((v, value) =>
            v.timing.map(t => ({...t, attribute, value}))))}} : {}),
          signature: {...timestamp, lowerMicros: BigInt(timestampResult.genTimeMicros) - BigInt(timestampResult.accuracyMicros),
            upperMicros: BigInt(timestampResult.claimedUpperBoundMicros)},
          crls: [...infos('crls'), ...revocationRecords(crlsNode).filter(r => r.kind === 'CRL').map(r => r.bytes)],
          ocsps: [...infos('ocsps'), ...revocationRecords(crlsNode).filter(r => r.kind === 'OCSP').map(r => r.bytes)]});
        if (tsaCheck.failure?.decision === 'REJECTED') fail(tsaCheck.failure.code);
        assertEvaluationTime(lt.evaluatedAt, {uppers: [...(archiveResult?.timing ?? []).map(t => t.upperMicros),
          ...(evidenceResults ?? []).map(r => r.maxUpperMicros)], records: [tsaCheck.latestRecordAt]});
        signatureTsaStatus = tsaCheck.signatureStatus;
        archiveResult?.stamps.forEach((stamp, k) => Object.assign(stamp, tsaCheck.statuses[k]));
        recordResult = evidenceResults;
      }
      // RFC 5652 section 5.1: version 5 exactly when crls holds an other entry.
      if (version !== (longTermResult.otherRevocationInfo ? 5 : 1)) fail('CADES_STRUCTURE');
      delete longTermResult.otherRevocationInfo;
      issuanceOpen ??= longTermResult.issuanceOpen ?? null;
    } else if (timestamp !== undefined) {
      const tokens = unsigned.filter(a => oid(children(a)[0]) === OID.signatureTimeStamp);
      if (tokens.length !== 1 || unsigned.length !== 1) fail('CADES_TIMESTAMP_ATTRIBUTE');
      const values = children(expect(children(tokens[0])[1], 0x31));
      if (values.length !== 1) fail('CADES_TIMESTAMP_ATTRIBUTE');
      timestampResult = assessRawTimestampToken({tokenDer: Buffer.from(raw(values[0])),
        coveredDer: signature, tsaDer: timestamp.tsaDer, issuerDer: timestamp.issuerDer,
        policy: timestamp.policy});
      if (timestampResult.decision !== 'SIGNED_CLAIM')
        fail(timestampResult.reasons[0] ?? 'CADES_TIMESTAMP');
      assertSignerStarted(cert, timestampResult.claimedUpperBoundMicros);
    } else if (unsigned.length) fail('CADES_UNSIGNED_ATTRIBUTE');
    // An unsupported record about a TSA, after every REJECTED check and before an INDETERMINATE result.
    if (tsaCheck?.failure?.decision === 'UNSUPPORTED') fail(tsaCheck.failure.code);
    // PAdES has its own later checks and reports it after them.
    if (issuanceOpen && !deferCoverage) fail(issuanceOpen);
    // After every REJECTED check; without a signature timestamp (B-B) the validity is only reported.
    if (timestampResult && !deferCoverage) assertSignerCovered(cert, timestampResult.claimedUpperBoundMicros);
    // The first archive timestamp that is still supported, or else the first timestamp of the first evidence record; a record
    // whose TSA certificate form fault is held bounds nothing.
    const recordUpperMicros = recordResult?.[0].values.filter(v => !v.held).map(v => v.firstUpperMicros)
      .reduce((a, b) => (a === null || b > a ? b : a), null) ?? null;
    // Nor does a record while the status of a TSA of its timestamps is open.
    if (longTermResult) assertStatusCovered(longTermResult, lt.evaluatedAt, tsaCheck?.firstSupportedUpperMicros ??
      (tsaCheck?.recordStands ? recordUpperMicros : null));
    // Section 6.1 admits no signing-time attribute, so a time-stamp delay constraint cannot be met.
    if (timestampDelaySeconds !== undefined)
      assertTimestampDelay(undefined, timestampDelaySeconds, timestampResult.claimedUpperBoundMicros);
    // An unsupported claim leaves the result indeterminate. The existence time falls back to the newest archive timestamp still
    // supported; with evidence records it is theirs when all their timestamps stand, and there is none otherwise.
    const unsupported = tsaCheck?.failure;
    if (unsupported && !tsaCheck.recordStands) return {decision: 'INDETERMINATE', reason: unsupported.code, signedDataSha256};
    // PAdES checks its own timestamps. Every evidence record has the same TSA, so a renewal cannot cover the end of that TSA.
    if (longTermResult && !unsupported) assertTsaCertificatesCovered(lt.evaluatedAt, [
      {authorities: [timestamp], upperMicros: BigInt(timestampResult.claimedUpperBoundMicros)},
      ...(archiveResult?.timing ?? []).map(t => ({authorities: [admitted[t.tsa]], upperMicros: t.upperMicros})),
      ...(recordResult ? [{authorities: [evidence], upperMicros: recordUpperMicros}] : [])]);
    const newest = tsaCheck?.newestSupported;
    return {decision: unsupported ? 'INDETERMINATE' : recordResult ? 'CADES_ERS_BOUND_CLAIMS'
      : archiveResult ? 'CADES_LTA_BOUND_CLAIMS' : longTermResult ? 'CADES_LT_BOUND_CLAIMS'
      : 'CADES_BOUND_CLAIMS', reason: unsupported ? unsupported.code : null,
      ...(issuanceOpen ? {issuanceOpen} : {}), signedDataSha256,
      certificateSha256: cert.sha256, mtcRevision: issuance.mtcRevision, ...signer.details,
      signerCertificateValidity: {notBefore: cert.validFrom, notAfter: cert.validUntil},
      ...(keyUsagePeriod ? {signerPrivateKeyUsagePeriod: keyUsagePeriod} : {}),
      signatureSha256: digest('sha256', signature).toString('hex'),
      timestamp: timestampResult && {genTime: timestampResult.genTime,
        genTimeMicros: timestampResult.genTimeMicros, accuracyMicros: timestampResult.accuracyMicros,
        claimedUpperBoundMicros: timestampResult.claimedUpperBoundMicros, accuracySource: timestampResult.accuracySource,
        ...(signatureTsaStatus ?? {})},
      ...(longTermResult ? {longTerm: longTermResult} : {}),
      ...(archiveResult ? {archiveTimestamps: archiveResult.stamps, unprotectedValidationData: archiveResult.trailing,
        ...(newest >= 0 ? {existenceAtMicros: archiveResult.stamps[newest].claimedUpperBoundMicros} : {})} : {}),
      ...(recordResult ? {evidenceRecords: recordResult.map(r => ({evidenceSha256: r.evidenceSha256, stamps: r.stamps,
        firstLowerBoundMicros: r.lowerMicros.toString(), lastUpperBoundMicros: r.upperMicros,
        maxLastUpperBoundMicros: r.maxUpperMicros, values: r.values.map(v => ({evidenceSha256: v.evidenceSha256,
          stamps: v.stamps, lastUpperBoundMicros: v.upperMicros}))})),
        existenceAtMicros: recordResult[recordResult.length - 1].upperMicros} : {})};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    // An evidence-record TSA status that leaves the newest claim unsupported is indeterminate.
    return {decision: decisionOf(error.code), reason: error.code, signedDataSha256};
  }
}

// Section 6.5 applies the section 6.2 value checks to DSS certificates and
// status records. Returns the long-term result or throws a DerError.
export function assessLongTermValues({carried, records, laterRecords, lt, timestamp, certificateDer, stamp}, held) {
  // The signer's form fault (its version, or a basicConstraints value that cannot be read) is refused before its status is
  // read, as at the signer step of the signature entries (profile section P1.2.19); a revocation of the signer after the
  // stamp does not make the values usable. A certificate that does not parse is left to the steps below.
  let fault = null;
  try { fault = formFault(certificate(certificateDer)); } catch (error) { if (!(error instanceof DerError)) throw error; }
  if (fault) fail(fault);
  const result = longTermValues({carried, records, laterRecords, lt, timestamp, certificateDer, stamp}, held);
  delete result.otherRevocationInfo;
  return result;
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessCadesMtcSignature(input) {
  return classicalEntry('CADES', input?.lt?.evaluatedAt, input, () => assessCadesMtcSignature_unchecked(input));
}

// The CAdES entry before its held outcome (profile section P1.2.19): a held archive or evidence record TSA form fault is in
// held.form and a held name constraints fault of the signer in held.signer, and the result is the one the entry would give
// without that report, for tests of the steps. Its result is not a conclusion; no module imports it.
export function assessCadesMtcSignatureHeld(input, held) {
  if (!held || typeof held !== 'object') throw new TypeError('assessCadesMtcSignatureHeld needs a held object');
  return classicalEntry('CADES', input?.lt?.evaluatedAt, input, () => cadesSignatureHeld(input, false, held));
}
export function assessCadesForPdf(input) {
  return classicalEntry('CADES', input?.lt?.evaluatedAt, input, () => assessCadesForPdf_unchecked(input));
}
