import {
  requireThat,
  sha256,
  equal,
  bytes,
  seq,
  octet,
  parseDER,
  publicFromDER,
  oid,
  oidText,
  relativeOidText,
  integer,
  sign,
  verify,
  b64u,
  now,
  sha512,
  H,
} from './core.mjs';
import {
  OID,
  RRA,
  profiles,
  algID,
  anchorName,
  trustAnchorID,
  tbsCertificate,
  certificateFromTBS,
  parseCertificate,
  parseCertificateTime,
  validateKeyUsage,
  subjectKeyFailure,
} from './pki.mjs';
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { IndexedMerkleLog } from './storage/merkle.mjs';
import { VerificationError } from './verification-result.mjs';
import { reportingFaults } from './no-revocation.mjs';

// DTI draft-03 section 20: published implementation limits. Input beyond either is
// UNSUPPORTED with a reason naming the limit, never INVALID.
export const MTC_PROOF_LIMIT = 2 * 1024 * 1024;
export const MTC_CERTIFICATE_LIMIT = 4 * 1024 * 1024;
const unsupported = (code) => new VerificationError(code, 'UNSUPPORTED', 'transparency');

// DTI draft-03 section 18: CA and mirror cosigners admit ML-DSA-87 only, decided from the
// SPKI algorithm identifier before any signature verification. A relying party also verifies
// ML-DSA-44 cosigners (C2SP mtc-tlog v0.2.0 "Cosigners" requires ML-DSA-44 output); this
// reference CA never signs with ML-DSA-44, so only verifyMTC passes { verifyOnly: true }.
const ML_DSA_87 = '2.16.840.1.101.3.4.3.19',
  ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
// FIPS 204 public keys: ML-DSA-87 2592 octets, ML-DSA-44 1312 octets (RFC 9881 section 4),
// each after the BIT STRING unused-bits octet.
const COSIGNER_KEY_BITS = new Map([
  [ML_DSA_87, 2593],
  [ML_DSA_44, 1313],
]);
export function requireMTCCosignerKey(publicKey, { verifyOnly = false } = {}) {
  let der;
  try {
    der = Buffer.isBuffer(publicKey)
      ? publicKey
      : publicKey.export({ type: 'spki', format: 'der' });
  } catch {
    requireThat(false, 'MTC_COSIGNER_SPKI');
  }
  let algorithm, keyBits;
  try {
    const node = parseDER(der);
    requireThat(
      node.tag === 0x30 &&
        node.raw.length === der.length &&
        node.children?.length === 2 &&
        node.children[0].tag === 0x30 &&
        [1, 2].includes(node.children[0].children?.length) &&
        node.children[0].children[0].tag === 6 &&
        node.children[1].tag === 3 &&
        node.children[1].value.length > 0 &&
        node.children[1].value[0] === 0,
      'MTC_COSIGNER_SPKI',
    );
    algorithm = node.children[0];
    keyBits = node.children[1].value;
  } catch {
    requireThat(false, 'MTC_COSIGNER_SPKI');
  }
  const oid = oidText(algorithm.children[0]);
  if (
    !(oid === ML_DSA_87 || (verifyOnly && oid === ML_DSA_44)) ||
    algorithm.children.length !== 1
  )
    throw unsupported('MTC_COSIGNER_ALGORITHM');
  requireThat(keyBits.length === COSIGNER_KEY_BITS.get(oid), 'MTC_COSIGNER_SPKI');
  return der;
}
/** The configured CA key and every configured mirror key, as one policy decision. */
export function requireMTCCosignerKeys(caPublicKey, members, options) {
  requireMTCCosignerKey(caPublicKey, options);
  for (const member of members) requireMTCCosignerKey(member.publicKey, options);
}
// Rules the selected MTC Document Validation component defines for a cosigner policy and this
// verifier does not apply. A policy that states one asks for more than `threshold` operators
// can show, so the policy is UNSUPPORTED; ignoring the rule would report a result without it.
const UNAPPLIED_POLICY_RULES = [
  'independentThreshold',
  'failureBound',
  'keyStateTime',
  'cosignatureTimeEvidence',
];
const UNAPPLIED_MEMBER_RULES = ['operatorId', 'keyNotBefore', 'keyNotAfter', 'compromisedAt'];
/** Refuses a cosigner policy, or a member of it, that states a rule this verifier does not apply. */
export function requireAppliedCosignerRules(policy, members) {
  const states = (value, names) => names.some((name) => value?.[name] !== undefined);
  if (
    states(policy, UNAPPLIED_POLICY_RULES) ||
    members.some((member) => states(member, UNAPPLIED_MEMBER_RULES))
  )
    throw unsupported('MTC_COSIGNER_RULE_UNSUPPORTED');
}
// ML-DSA-44 is outside the core signing table, which this reference uses to sign. A verify-only
// ML-DSA-44 cosignature is a pure ML-DSA signature with the empty context: 2420 octets.
function verifyCosignature(message, signature, publicKey) {
  const key = Buffer.isBuffer(publicKey)
    ? publicFromDER(publicKey)
    : publicKey;
  if (key.asymmetricKeyType !== 'ml-dsa-44') return verify(message, signature, publicKey);
  return signature.length === 2420 && cryptoVerify(null, message, key, signature);
}

// DTI draft-03 section 21: cache scope hashes are SHA-512 commitments. A hash that is
// present must be a 64-byte Buffer; the cache path requires both.
export function requireScopeHash(value, { required = false } = {}) {
  if (value === undefined && !required) return;
  requireThat(Buffer.isBuffer(value) && value.length === 64, 'MTC_POLICY');
}

// Safe Number or BigInt, normalized to BigInt; anything else is not an integer.
const integerValue = (value) =>
  typeof value === 'bigint'
    ? value
    : Number.isSafeInteger(value)
      ? BigInt(value)
      : undefined;
function requireRevokedRanges(revokedRanges) {
  requireThat(Array.isArray(revokedRanges), 'MTC_POLICY');
  return revokedRanges.map((r) => {
    const logNumber = integerValue(r?.logNumber),
      start = integerValue(r?.start),
      end = integerValue(r?.end);
    requireThat(
      logNumber !== undefined &&
        start !== undefined &&
        end !== undefined &&
        logNumber >= 0n &&
        start >= 0n &&
        end >= start,
      'MTC_POLICY',
    );
    return { logNumber, start, end };
  });
}

export function uint(value, width) {
  let n = BigInt(value);
  requireThat(n >= 0n && n < 1n << BigInt(width * 8), 'TLS_UINT_RANGE');
  const b = Buffer.alloc(width);
  for (let i = width - 1; i >= 0; i--) {
    b[i] = Number(n & 255n);
    n >>= 8n;
  }
  return b;
}
export const vector = (b, width) => Buffer.concat([uint(b.length, width), b]);
export function validSubtree(start, end) {
  start = BigInt(start);
  end = BigInt(end);
  if (start < 0n || end < start || end > 0xffffffffffffffffn) return false;
  let ceil = 1n;
  while (ceil < end - start) ceil <<= 1n;
  return start % ceil === 0n;
}
export const leafHash = (entry) => sha256(Buffer.concat([Buffer.from([0]), entry]));
export const nodeHash = (left, right) => sha256(Buffer.concat([Buffer.from([1]), left, right]));
const split = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
export function treeHash(entries) {
  if (!entries.length) return sha256(Buffer.alloc(0));
  if (entries.length === 1) return leafHash(entries[0]);
  const k = split(entries.length);
  return nodeHash(treeHash(entries.slice(0, k)), treeHash(entries.slice(k)));
}
export function inclusionProof(entries, index, start = 0, end = entries.length) {
  requireThat(
    validSubtree(start, end) && index >= start && index < end && end <= entries.length,
    'SUBTREE_RANGE',
  );
  function walk(a, i) {
    if (a.length === 1) return [];
    const k = split(a.length);
    return i < k
      ? [...walk(a.slice(0, k), i), treeHash(a.slice(k))]
      : [...walk(a.slice(k), i - k), treeHash(a.slice(0, k))];
  }
  return walk(entries.slice(start, end), index - start);
}
export function evaluateInclusion(entryHash, index, start, end, proof) {
  let fn = BigInt(index) - BigInt(start),
    sn = BigInt(end) - BigInt(start) - 1n;
  requireThat(
    validSubtree(start, end) &&
      fn >= 0n &&
      fn <= sn &&
      entryHash.length === 32 &&
      proof.length <= 64,
    'SUBTREE_RANGE',
  );
  let r = entryHash;
  for (const p of proof) {
    requireThat(sn !== 0n && p.length === 32, 'INCLUSION_LENGTH');
    if (fn & 1n || fn === sn) {
      r = nodeHash(p, r);
      while (!(fn & 1n)) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else r = nodeHash(r, p);
    fn >>= 1n;
    sn >>= 1n;
  }
  requireThat(sn === 0n, 'INCLUSION_SHORT');
  return r;
}
export function consistencyProof(entries, start, end) {
  requireThat(validSubtree(start, end) && end <= entries.length, 'SUBTREE_RANGE');
  if (start === end) return [];
  function sub(a, s, e, b) {
    const n = a.length;
    if (s === 0 && e === n) return b ? [] : [treeHash(a)];
    const k = split(n);
    if (e <= k) return [...sub(a.slice(0, k), s, e, b), treeHash(a.slice(k))];
    if (s >= k) return [...sub(a.slice(k), s - k, e - k, b), treeHash(a.slice(0, k))];
    requireThat(s === 0, 'SUBTREE_ALIGNMENT');
    return [...sub(a.slice(k), 0, e - k, false), treeHash(a.slice(0, k))];
  }
  return sub(entries, start, end, true);
}
// Hash compatibility is conditional on the supplied range and tree size. Callers
// must authenticate size/root separately; this primitive does not prove an exact
// leaf count or entry availability. An empty-range proof is vacuous.
export function verifyConsistency({ start, end, size, node, root, proof }) {
  start = BigInt(start);
  end = BigInt(end);
  size = BigInt(size);
  requireThat(validSubtree(start, end) && end <= size && proof.length <= 128, 'CONSISTENCY_RANGE');
  proof = [...proof];
  const empty = sha256(Buffer.alloc(0));
  if (start === end) {
    // MTC section 4.4.3 step 2: an empty tree (size 0) also requires root == HASH().
    requireThat(
      !proof.length && equal(node, empty) && (size !== 0n || equal(root, empty)),
      'EMPTY_CONSISTENCY',
    );
    return true;
  }
  let fn = start,
    sn = end - 1n,
    tn = size - 1n;
  if (sn === tn) {
    while (fn !== sn) {
      fn >>= 1n;
      sn >>= 1n;
      tn >>= 1n;
    }
  } else {
    while (fn !== sn && sn & 1n) {
      fn >>= 1n;
      sn >>= 1n;
      tn >>= 1n;
    }
  }
  let fr, sr;
  if (fn === sn) fr = sr = node;
  else {
    requireThat(proof.length > 0, 'CONSISTENCY_SHORT');
    fr = sr = proof.shift();
    requireThat(fr?.length === 32, 'CONSISTENCY_LENGTH');
  }
  for (const c of proof) {
    requireThat(tn !== 0n && c.length === 32, 'CONSISTENCY_LENGTH');
    if (sn & 1n || sn === tn) {
      if (fn < sn) fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (!(sn & 1n)) {
        fn >>= 1n;
        sn >>= 1n;
        tn >>= 1n;
      }
    } else sr = nodeHash(sr, c);
    fn >>= 1n;
    sn >>= 1n;
    tn >>= 1n;
  }
  requireThat(tn === 0n && equal(fr, node) && equal(sr, root), 'CONSISTENCY_HASH');
  return true;
}
export function coverInterval(start, end) {
  start = BigInt(start);
  end = BigInt(end);
  requireThat(start >= 0n && end >= start && end <= 0xffffffffffffffffn, 'INTERVAL');
  if (end - start <= 1n)
    return [
      [start, end],
      [end, end],
    ];
  const bits = (n) => (n === 0n ? 0n : BigInt(n.toString(2).length)),
    last = end - 1n,
    split = bits(start ^ last) - 1n,
    mask = (1n << split) - 1n,
    mid = last & ~mask,
    leftSplit = bits(~start & mask),
    leftStart = start & ~((1n << leftSplit) - 1n);
  return [
    [leftStart, mid],
    [mid, end],
  ];
}
// The proof wire codec also handles unknown identities; configured identities
// and real signers use the narrower TrustAnchorID contract.
export const anchorBytes = (id) => parseDER(oid(id, true)).value;
export function mtcLogID(caID, logNumber) {
  trustAnchorID(caID);
  requireThat(Number.isInteger(logNumber) && logNumber >= 1 && logNumber <= 65535, 'MTC_SERIAL');
  const id = caID + '.0.' + logNumber;
  trustAnchorID(id);
  return id;
}
// MTC -09 editor's copy (#384): the landmark and landmark-group IDs {caID 1 N L} and
// {caID 2 N L} are trust anchor IDs, so a CA ID must leave room for them within 32 octets.
// Landmark numbers stay below 2^48 (C2SP mtc-tlog v0.2.0 "Landmarks"), so the check uses
// the largest one a log can publish and fails at configuration, not at a later landmark.
export const MAX_LANDMARK_NUMBER = (1n << 48n) - 1n;
export function mtcLandmarkIDs(caID, logNumber) {
  mtcLogID(caID, logNumber);
  return [1, 2].map((arc) => {
    const id = `${caID}.${arc}.${logNumber}.${MAX_LANDMARK_NUMBER}`;
    trustAnchorID(id);
    return id;
  });
}
export function cosignedMessage({ cosignerID, caID, logNumber, start, end, root, timestamp = 0 }) {
  trustAnchorID(cosignerID);
  const logID = mtcLogID(caID, logNumber);
  requireThat(
    validSubtree(start, end) && root.length === 32 && (!timestamp || BigInt(start) === 0n),
    'COSIGNATURE_RANGE',
  );
  const cn = Buffer.from(`oid/1.3.6.1.4.1.${cosignerID}`),
    ln = Buffer.from(`oid/1.3.6.1.4.1.${logID}`);
  requireThat(cn.length > 0 && ln.length > 0, 'COSIGNATURE_NAME');
  return Buffer.concat([
    Buffer.from('subtree/v1\n\0'),
    vector(cn, 1),
    uint(timestamp, 8),
    vector(ln, 1),
    uint(start, 8),
    uint(end, 8),
    root,
  ]);
}
function validatedExtensions(value) {
  const extensions = bytes(value);
  let e = 0,
    last = -1;
  while (e < extensions.length) {
    requireThat(e + 4 <= extensions.length, 'MTC_EXTENSION');
    const t = extensions.readUInt16BE(e),
      n = extensions.readUInt16BE(e + 2);
    requireThat(t > last && e + 4 + n <= extensions.length, 'MTC_EXTENSION_ORDER');
    last = t;
    e += 4 + n;
  }
  return extensions;
}
export function encodeProof({
  extensions = Buffer.alloc(0),
  start,
  end,
  inclusion,
  signatures = [],
}) {
  requireThat(
    validSubtree(start, end) && inclusion.every((h) => h.length === 32),
    'MTC_PROOF_RANGE',
  );
  const encodedExtensions = validatedExtensions(extensions),
    ss = signatures
      .map((s) => ({ id: anchorBytes(s.cosignerID), signature: s.signature }))
      .sort((a, b) => a.id.length - b.id.length || Buffer.compare(a.id, b.id));
  for (let i = 1; i < ss.length; i++)
    requireThat(!equal(ss[i - 1].id, ss[i].id), 'DUPLICATE_COSIGNER');
  return Buffer.concat([
    vector(encodedExtensions, 2),
    uint(start, 6),
    uint(end, 6),
    vector(Buffer.concat(inclusion), 2),
    vector(
      Buffer.concat(ss.map((s) => Buffer.concat([vector(s.id, 1), vector(s.signature, 2)]))),
      3,
    ),
  ]);
}
export function decodeProof(input) {
  const b = bytes(input);
  if (b.length > MTC_PROOF_LIMIT) throw unsupported('MTC_PROOF_SIZE_LIMIT');
  let p = 0;
  const read = (n) => {
    requireThat(p + n <= b.length, 'MTC_TRUNCATION');
    return b.subarray(p, (p += n));
  };
  const number = (n) => {
    let v = 0n;
    for (const x of read(n)) v = (v << 8n) | BigInt(x);
    return v;
  };
  const vec = (n) => read(Number(number(n)));
  const extensions = vec(2),
    start = number(6),
    end = number(6),
    v = vec(2);
  requireThat(v.length % 32 === 0, 'MTC_INCLUSION_SIZE');
  const inclusion = [];
  for (let i = 0; i < v.length; i += 32) inclusion.push(v.subarray(i, i + 32));
  const signatureLength = Number(number(3)),
    stop = p + signatureLength;
  requireThat(stop === b.length, 'MTC_SIGNATURES_LENGTH');
  const signatures = [];
  let previous;
  while (p < stop) {
    const id = vec(1),
      signature = vec(2);
    // MTC -09 editor's copy (4966b4f1): cosigner_id is TrustAnchorID<1..32>, aligned with the
    // 32-octet limit of the Trust Anchor IDs draft. A longer identifier is a malformed proof.
    requireThat(id.length <= 32, 'MTC_TRUST_ANCHOR_ID_LENGTH');
    requireThat(
      id.length > 0 &&
        (!previous ||
          previous.length < id.length ||
          (previous.length === id.length && Buffer.compare(previous, id) < 0)),
      'MTC_COSIGNER_ORDER',
    );
    const cosignerID = relativeOidText({ tag: 13, value: id });
    signatures.push({ cosignerID, signature });
    previous = id;
  }
  requireThat(validSubtree(start, end) && p === stop, 'MTC_PROOF_RANGE');
  validatedExtensions(extensions);
  return { extensions, start, end, inclusion, signatures };
}
/**
 * MTC -09 section 5.4: a CA MUST NOT sign a subtree containing an entry whose type or
 * extension_type it does not recognize. This CA recognizes null_entry and
 * tbs_cert_entry with well-formed DER fields, and no entry extension types, including the
 * reserved GREASE values, which it never emits.
 */
export function requireRecognizedLogEntry(entry) {
  requireThat(Buffer.isBuffer(entry) && entry.length >= 4 && entry.length <= 65535, 'MTC_ENTRY_UNRECOGNIZED');
  requireThat(entry.readUInt16BE(0) === 0, 'MTC_ENTRY_UNRECOGNIZED');
  const type = entry.readUInt16BE(2),
    data = entry.subarray(4);
  if (type === 0) requireThat(data.length === 0, 'MTC_ENTRY_UNRECOGNIZED');
  else {
    requireThat(type === 1 && data.length > 0, 'MTC_ENTRY_UNRECOGNIZED');
    try {
      parseDER(seq(data));
    } catch {
      requireThat(false, 'MTC_ENTRY_UNRECOGNIZED');
    }
  }
  return entry;
}
export function logEntryFromTBS(tbs, extensions = Buffer.alloc(0)) {
  const t = parseDER(tbs).children;
  requireThat(equal(t[2].raw, algID(OID.mtc)), 'MTC_ALGORITHM');
  const pk = t[6];
  const entry = Buffer.concat([
    vector(validatedExtensions(extensions), 2),
    uint(1, 2),
    t[0].raw,
    t[3].raw,
    t[4].raw,
    t[5].raw,
    pk.children[0].raw,
    octet(sha256(pk.raw)),
    ...t.slice(7).map((n) => n.raw),
  ]);
  requireThat(entry.length <= 65535, 'MTC_ENTRY_SIZE');
  return entry;
}
/** The notAfter of a recognized tbs_cert_entry, read from the entry bytes; null_entry has none. */
export function logEntryNotAfter(entry) {
  requireRecognizedLogEntry(entry);
  const extensions = entry.readUInt16BE(0),
    type = entry.readUInt16BE(2 + extensions);
  if (type === 0) return undefined;
  const fields = parseDER(seq(entry.subarray(4 + extensions))).children,
    validity = fields[2];
  requireThat(validity?.tag === 0x30 && validity.children?.length === 2, 'MTC_ENTRY_UNRECOGNIZED');
  return parseCertificateTime(validity.children[1]);
}
// Subject keys each MTC profile admits; checked at RA approval, TBS creation and verification.
// Verification leaves a key type that no signature profile selects to subjectKeyFailure.
export function requireMTCSubjectKey(profileID, publicKey) {
  if (profileID === 'CERTCONCORD-PERSON-SIGN-v1')
    requireThat(
      ['ml-dsa-65', 'ml-dsa-87'].includes(publicKey?.asymmetricKeyType),
      'MTC_DOCUMENT_KEY_ALGORITHM',
    );
  if (profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1')
    requireThat(
      publicKey?.asymmetricKeyType === 'ec' &&
        publicKey.asymmetricKeyDetails?.namedCurve === 'prime256v1',
      'PASSKEY_CERTIFICATE_BINDING',
    );
}
const mtcCriticalExtensions = new Set([
  '2.5.29.19',
  '2.5.29.15',
  '2.5.29.14',
  '2.5.29.35',
  '2.5.29.37',
  ...Object.values(RRA),
]);
function requireSelectedSubjectKey(profileID, certificate) {
  if (profileID && subjectKeyFailure(profileID, certificate))
    throw new VerificationError('CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED', 'UNSUPPORTED', 'integrity');
}
const parseTBS = (tbs) => parseCertificate(certificateFromTBS(tbs, OID.mtc, Buffer.alloc(0)));
/**
 * The one structural check of an MTC TBSCertificate. verifyMTC applies it to every
 * certificate; createMTCTBS, issueMTC and landmarkRelativeCertificate apply it before a log
 * entry, proof or cosignature exists, so issuance admits only what verification accepts.
 * Optional inputs add their checks: `caID` the issuer name, `profileID` the profile rules,
 * `entries` and `index` the binding of the TBS to the logged entry. A subject key that the
 * profile does not select is UNSUPPORTED; `deferUnsupported` leaves that to the caller. A
 * certificate that contradicts itself about revocation is refused last, or noted with `hold`.
 */
export function requireMTCTBS(certificate, options, hold) {
  return reportingFaults(hold, (hold) => checkedMTCTBS(certificate, options, hold));
}
function checkedMTCTBS(
  certificate,
  { caID, profileID, entries, index, deferUnsupported = false } = {},
  hold,
) {
  const c = Buffer.isBuffer(certificate) ? parseTBS(certificate) : certificate;
  hold(c.extensions, 'MTC', { malformed: 'MTC_CERTIFICATE_PROFILE', place: 'LEAF' });
  requireThat(
    (caID === undefined || equal(c.issuer, anchorName(caID))) &&
      c.algorithm === OID.mtc &&
      equal(c.algorithmRaw, algID(OID.mtc)),
    'MTC_ISSUER',
  );
  requireThat(equal(c.extensions.get('2.5.29.19')?.value, seq()), 'MTC_CA_NOT_ALLOWED');
  for (const [id, e] of c.extensions)
    requireThat(!e.critical || mtcCriticalExtensions.has(id), 'MTC_UNKNOWN_CRITICAL_EXTENSION');
  if (c.extensions.has('2.5.29.15'))
    validateKeyUsage(c.extensions.get('2.5.29.15'), undefined, 'MTC_CERTIFICATE_PROFILE');
  if (profileID) {
    const keyFailure = subjectKeyFailure(profileID, c);
    if (!deferUnsupported || keyFailure !== 'UNSUPPORTED')
      requireMTCSubjectKey(profileID, c.publicKey);
    if (profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1')
      requireThat(
        c.extensions.get(RRA['id-pe-certconcordPasskeyBinding'])?.critical,
        'PASSKEY_CERTIFICATE_BINDING',
      );
    const p = profiles[profileID];
    requireThat(
      p && equal(c.extensions.get('2.5.29.37')?.value, seq(oid(p.eku))),
      'MTC_CERTIFICATE_PROFILE',
    );
    validateKeyUsage(c.extensions.get('2.5.29.15'), p.ku, 'MTC_CERTIFICATE_PROFILE');
    requireThat(keyFailure !== 'INVALID', 'CERTIFICATE_PROFILE_KEY_ALGORITHM');
    if (!deferUnsupported) requireSelectedSubjectKey(profileID, c);
  }
  if (entries !== undefined)
    requireThat(
      Array.isArray(entries) && equal(logEntryFromTBS(c.tbs), entries[index]),
      'MTC_ENTRY_BINDING',
    );
  return c;
}
export function createMTCTBS(options, { caID, logNumber, index }) {
  requireThat(
    Number.isInteger(logNumber) &&
      logNumber >= 1 &&
      logNumber <= 65535 &&
      BigInt(index) >= 0n &&
      BigInt(index) < 1n << 48n,
    'MTC_SERIAL',
  );
  mtcLogID(caID, logNumber);
  const tbs = tbsCertificate({
    ...options,
    issuer: anchorName(caID),
    serial: (BigInt(logNumber) << 48n) | BigInt(index),
    signatureAlgorithm: OID.mtc,
  });
  requireMTCTBS(tbs, { caID, profileID: options.profileID ?? 'CERTCONCORD-PERSON-SIGN-v1' });
  return tbs;
}
export function issueMTC(
  tbs,
  { entries, index, caID, logNumber, cosigners, start = 0, end = entries.length, profileID },
) {
  mtcLogID(caID, logNumber);
  for (const cosigner of cosigners) trustAnchorID(cosigner.id);
  const { root, inclusion } = reportingFaults(undefined, (hold) => {
    const { serial } = requireMTCTBS(tbs, { caID, profileID, entries, index }, hold);
    requireThat(serial === ((BigInt(logNumber) << 48n) | BigInt(index)), 'MTC_SERIAL');
    entries.slice(start, end).forEach(requireRecognizedLogEntry);
    return {
      root: treeHash(entries.slice(start, end)),
      inclusion: inclusionProof(entries, index, start, end),
    };
  });
  // No signature is made unless every key is one that verifyMTC admits for a CA.
  const signers = cosigners.map(({ id, privateKey }) => {
    requireMTCCosignerKey(createPublicKey(privateKey));
    return { id, privateKey };
  });
  const signatures = signers.map(({ id, privateKey }) => ({
    cosignerID: id,
    signature: sign(
      cosignedMessage({ cosignerID: id, caID, logNumber, start, end, root }),
      privateKey,
    ),
  }));
  return certificateFromTBS(tbs, OID.mtc, encodeProof({ start, end, inclusion, signatures }));
}
/**
 * Verify one certificate under the relying party's log, cosigner and revocation inputs. A
 * certificate that contradicts itself about revocation is refused after every other check, a
 * revoked serial number included, or noted with the `hold` of a caller that reports it.
 */
export function verifyMTC(raw, options, hold) {
  return reportingFaults(hold, (hold) => verifiedMTC(raw, options, hold));
}
function verifiedMTC(
  raw,
  {
    caID,
    caPublicKey,
    members,
    threshold,
    at = now(),
    // Required (MTC -09 section 7.5): a relying party states its revoked serial ranges, even when
    // the list is empty. A missing list is MTC_POLICY, like any other malformed trust input.
    revokedRanges,
    trustedSubtrees = [],
    policyHash,
    membershipEpoch,
    rtmHash,
    mode = 'LIVE',
    profileID,
    ...rules
  },
  hold,
) {
  // An empty member list, or an integer threshold above the member count, is a cosigner policy
  // that no member set can satisfy. It is missing relying-party trust input, reported after the
  // structural checks of the policy; any other malformed threshold or member list is MTC_POLICY.
  const unreachable =
    Array.isArray(members) && Number.isSafeInteger(threshold) && threshold > members.length;
  requireThat(
    threshold > 0 &&
      (threshold <= members.length || unreachable) &&
      typeof at === 'number' && Number.isFinite(at) &&
      at >= 0 && at <= Number.MAX_SAFE_INTEGER &&
      Number.isSafeInteger(membershipEpoch) &&
      Array.isArray(trustedSubtrees),
    'MTC_POLICY',
  );
  // The standalone path does not need the scope hashes; the cache path is scoped by them.
  const cachePath = trustedSubtrees.length > 0;
  requireScopeHash(policyHash, { required: cachePath });
  requireScopeHash(rtmHash, { required: cachePath });
  const ranges = requireRevokedRanges(revokedRanges),
    subtrees = trustedSubtrees.map((s) => {
      const logNumber = integerValue(s?.logNumber),
        start = integerValue(s?.start),
        end = integerValue(s?.end),
        epoch = integerValue(s?.membershipEpoch);
      requireThat(
        logNumber !== undefined && start !== undefined && end !== undefined && epoch !== undefined,
        'MTC_POLICY',
      );
      requireScopeHash(s.policyHash, { required: true });
      requireScopeHash(s.rtmHash, { required: true });
      return { entry: s, logNumber, start, end, epoch };
    });
  trustAnchorID(caID);
  for (const member of members) trustAnchorID(member.id);
  requireMTCCosignerKeys(caPublicKey, members, { verifyOnly: true });
  requireAppliedCosignerRules(rules, members);
  if (unreachable)
    throw new VerificationError('MTC_INDEPENDENT_POLICY_REQUIRED', 'INDETERMINATE', 'transparency');
  if (bytes(raw).length > MTC_CERTIFICATE_LIMIT) throw unsupported('MTC_CERTIFICATE_SIZE_LIMIT');
  const c = parseCertificate(raw);
  requireMTCTBS(c, { caID, profileID, deferUnsupported: true }, hold);
  requireThat(
    c.serial > 0n && c.serial <= 0xffffffffffffffffn && at >= c.notBefore && at <= c.notAfter,
    'MTC_SERIAL_OR_TIME',
  );
  const logNumber = Number(c.serial >> 48n),
    index = c.serial & ((1n << 48n) - 1n);
  requireThat(
    logNumber > 0 &&
      !ranges.some(
        (r) => r.logNumber === BigInt(logNumber) && index >= r.start && index < r.end,
      ),
    'MTC_REVOKED',
  );
  mtcLogID(caID, logNumber);
  const proof = decodeProof(c.signature),
    entry = logEntryFromTBS(c.tbs, proof.extensions),
    root = evaluateInclusion(leafHash(entry), index, proof.start, proof.end, proof.inclusion);
  const cache = subtrees.find(
    (s) =>
      s.entry.caID === caID &&
      s.logNumber === BigInt(logNumber) &&
      s.start === proof.start &&
      s.end === proof.end &&
      s.epoch === BigInt(membershipEpoch) &&
      s.entry.mode === mode &&
      equal(s.entry.policyHash, policyHash) &&
      equal(s.entry.rtmHash, rtmHash),
  )?.entry;
  if (cache) {
    // A cache window is half-open: validFrom <= at < expiresAt. LandmarkStore converts the
    // inclusive landmark expiry E (active while E >= at) to the exclusive end E + 1.
    requireThat(
      Number.isSafeInteger(cache.validFrom) &&
        Number.isSafeInteger(cache.expiresAt) &&
        cache.validFrom <= at &&
        at < cache.expiresAt,
      'MTC_CACHE_FRESHNESS',
    );
    requireThat(equal(cache.root, root), 'MTC_CACHED_ROOT');
    requireSelectedSubjectKey(profileID, c);
    return { certificate: c, root, mode: 'LANDMARK' };
  }
  let ca = false,
    invalidCarriedCosigners = 0;
  const operators = new Set(),
    keys = new Set(),
    caKeyDER = caPublicKey.export({ type: 'spki', format: 'der' }),
    verifiedCosigners = [];
  for (const s of proof.signatures) {
    const member =
      s.cosignerID === caID
        ? { publicKey: caPublicKey, operatorID: 'CA' }
        : members.find((m) => m.id === s.cosignerID);
    if (!member) continue;
    // A recognized mirror whose configured key repeats another carried mirror's key or is the
    // CA key always rejects. The rule is independent of the signature and its algorithm, so it
    // is checked before the signature and is reported whether or not that signature verifies.
    const memberKeyDER =
      s.cosignerID === caID ? undefined : member.publicKey.export({ type: 'spki', format: 'der' });
    if (memberKeyDER) {
      const key = b64u(sha512(memberKeyDER));
      requireThat(!keys.has(key) && !equal(memberKeyDER, caKeyDER), 'MTC_DUPLICATE_KEY');
      keys.add(key);
    }
    // MTC -09 section 7.2 step 12 needs a sufficient set of valid signatures. A recognized
    // cosigner's failing signature is not counted and cannot veto that set (COMMON 135).
    if (
      !verifyCosignature(
        cosignedMessage({
          cosignerID: s.cosignerID,
          caID,
          logNumber,
          start: proof.start,
          end: proof.end,
          root,
        }),
        s.signature,
        member.publicKey,
      )
    ) {
      invalidCarriedCosigners++;
      continue;
    }
    if (s.cosignerID === caID) ca = true;
    else {
      operators.add(member.operatorID);
      verifiedCosigners.push({
        id: member.id,
        operatorID: member.operatorID,
        publicKeyDER: memberKeyDER,
      });
    }
  }
  // Without a sufficient valid set, a failing carried signature remains the reported cause.
  requireThat(
    ca && operators.size >= threshold,
    invalidCarriedCosigners ? 'MTC_COSIGNATURE' : 'MTC_QUORUM',
  );
  requireSelectedSubjectKey(profileID, c);
  return { certificate: c, root, mode: 'STANDALONE', verifiedCosigners, invalidCarriedCosigners };
}
export class Mirror {
  constructor({ journal, id, privateKey }) {
    trustAnchorID(id);
    Object.assign(this, { journal, id, privateKey });
  }
  get publicKey() {
    return createPublicKey(this.privateKey);
  }
  store(origin) {
    trustAnchorID(this.id);
    trustAnchorID(origin);
    requireThat(!this.journal.get('mirror', origin)?.value.entries, 'LOG_MIGRATION_REQUIRED');
    return new IndexedMerkleLog(this.journal, 'mtc-mirror:' + origin);
  }
  cosignSubtree({ caID, logNumber, start, end }) {
    const store = this.store(mtcLogID(caID, logNumber));
    requireThat(
      validSubtree(start, end) && start >= 0 && end <= store.head().size,
      'MIRROR_SUBTREE_UNAVAILABLE',
    );
    const root = store.root(Number(end), Number(start));
    return {
      cosignerID: this.id,
      signature: sign(
        cosignedMessage({ cosignerID: this.id, caID, logNumber, start, end, root }),
        this.privateKey,
      ),
    };
  }
  cosign({ caID, logNumber, entries, source, size = entries?.length }) {
    const origin = mtcLogID(caID, logNumber),
      store = this.store(origin);
    const root = this.journal.transaction(() => {
      const old = store.head().size;
      requireThat(Number.isSafeInteger(size) && size >= old, 'MIRROR_FORK');
      const prefix = source ? source.root(old) : treeHash(entries.slice(0, old));
      requireThat(equal(prefix, store.root(old)), 'MIRROR_FORK');
      for (let at = old; at < size; at += 256) {
        const batch = source
          ? source.entries(at, Math.min(size, at + 256))
          : entries.slice(at, at + 256);
        for (const [i, entry] of batch.entries())
          requireThat(store.append(entry, String(at + i)) === at + i, 'MIRROR_INDEX');
      }
      const root = store.root(size);
      requireThat(equal(root, source ? source.root(size) : treeHash(entries)), 'MIRROR_ROOT');
      return root;
    });
    return {
      cosignerID: this.id,
      signature: sign(
        cosignedMessage({
          cosignerID: this.id,
          caID,
          logNumber,
          start: 0,
          end: size,
          root,
        }),
        this.privateKey,
      ),
    };
  }
}
