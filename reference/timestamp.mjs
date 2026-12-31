import {
  seq,
  oid,
  octet,
  integer,
  der,
  parseDER,
  intValue,
  oidText,
  requireThat,
  random,
  sha256,
  sha512,
  equal,
  now,
} from './core.mjs';
import {
  certificateSignedBy,
  isEndEntity,
  algID,
  OID,
  generalizedTime,
  signCMS,
  verifyCMS,
  attribute,
  parseCertificate,
  validateKeyUsage,
  compositeSignatureAlgorithms,
} from './pki.mjs';
import { carriedRevocationRecords, verifyExternalCMS } from './external-cms.mjs';
import { embeddedRevocation } from './embedded-crl.mjs';
import { readBody } from './transport.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';
import { reportingFaults } from './no-revocation.mjs';
import { postQuantumSubsetKey, postQuantumSubsetSelected } from './post-quantum-subset.mjs';
const hashes = { [OID.sha256]: sha256, [OID.sha512]: sha512 };

// The post-quantum subset is selected as `postQuantumSubset` on a timestamp trust entry beside
// `signatureProfile`. It is verifier configuration, never signed evidence.
export { POST_QUANTUM_SUBSET } from './post-quantum-subset.mjs';
// CERTCONCORD-PQ failures by which a token that follows RFC 3161, RFC 5035 and RFC 5280 can
// lie outside the closed CMS and CERTCONCORD-TSA-v1 certificate profile without being forged.
// CERTIFICATE_EKU and CERTIFICATE_SIGNATURE are not profile shape and stay INVALID.
const profileShapeCodes = new Set([
  'CMS_SIGNERS',
  'ESS_CERTIFICATE_BINDING',
  'CA_NOT_ALLOWED',
  'CERTIFICATE_KEY_USAGE',
  'CERTIFICATE_ALGORITHM',
  'CMS_ALGORITHM',
]);
const profileShapeFailure = (error) =>
  profileShapeCodes.has(error?.code) && verificationOutcome(error).overall === 'INVALID';

/**
 * The one signer classification for timestamp tokens, shared by the closed-profile fallback
 * and the post-quantum subset. `external` is the result of verifyExternalTimestampToken under
 * the relying party's pinned certificate, issuer key and issuer name: the error it raised, or
 * undefined when it accepted the token. `selected` is the CERTCONCORD-PQ profile-shape failure
 * being classified, if any. Returns the error to report, or undefined.
 */
function classifyTimestampSignature({ selected, external, certificate, subset = false }) {
  if (selected) {
    // An external INVALID or INDETERMINATE result keeps the original code and outcome.
    const outcome = external === undefined ? undefined : verificationOutcome(external);
    if (outcome && outcome.overall !== 'UNSUPPORTED') return selected;
    const error = new VerificationError('TSA_SIGNATURE_PROFILE_NOT_SELECTED', 'UNSUPPORTED', 'time');
    if (outcome) error.externalReason = outcome.reason;
    return error;
  }
  if (external !== undefined) return external;
  // Reached only after every algorithm-independent check and the signature itself passed.
  if (subset && !postQuantumSubsetKey(parseCertificate(certificate).publicKey))
    return new VerificationError('PQ_SUBSET_CLASSICAL_TIMESTAMP', 'UNSUPPORTED', 'time');
}

// A CERTCONCORD-PQ profile-shape failure is verified again by the external RFC 3161 verifier
// with the same pinned certificate, issuer key and trusted issuer name. Without a configured
// name, the pinned certificate's own issuer name is the trusted name; the issuer key still
// has to verify the certificate signature. Trust is never relaxed.
// Returns { failure, info }. For TSA_SIGNATURE_PROFILE_NOT_SELECTED, info is the TSTInfo
// that the external verifier read under that trust.
function outsideSelectedProfile(error, token, options, known, hold) {
  const { certificate, issuerKey, certReq, trustedIssuerName } = options;
  if (
    !profileShapeFailure(error) ||
    !Buffer.isBuffer(certificate) ||
    !issuerKey ||
    (certReq !== undefined && certReq !== true)
  )
    return { failure: error };
  let external, info;
  try {
    ({ info, finishFailure: external } = externalToken(
      token,
      {
        ...options,
        trustedIssuerName:
          trustedIssuerName ??
          Buffer.from(parseCertificate(certificate, { deferUnsupported: true }).issuer),
      },
      known,
      hold,
    ));
  } catch (failure) {
    external = failure;
  }
  const failure = classifyTimestampSignature({ selected: error, external });
  if (failure.code === 'TSA_SIGNATURE_PROFILE_NOT_SELECTED' && info === undefined)
    // The external verifier passed every check but the signature algorithm, which it defers.
    info = timestampTokenInfo(token, { certificate, signatureProfile: 'EXTERNAL-RFC3161' });
  return { failure, info };
}

function embeddedCertificates(token) {
  try {
    const signedData = parseDER(token).children[1].children[0].children,
      unique = new Map();
    for (const node of signedData.find((n) => n.tag === 0xa0)?.children ?? [])
      unique.set(node.raw.toString('hex'), node.raw);
    return [...unique.values()].slice(0, 16);
  } catch {
    return [];
  }
}

/**
 * Read a token's signed content after a CERTCONCORD-PQ read failed only on profile shape, so
 * that a caller can select a hash or an instant before verifyTimestampToken classifies the
 * token. The external CMS verifier reads it under the given certificate or, without one,
 * under one of the token's own certificates. This is not a timestamp verification. Any other
 * failure, or a token the external reader also rejects, raises the original error.
 */
export function readTimestampOutsideProfile(error, token, certificate) {
  if (!profileShapeFailure(error)) throw error;
  for (const candidate of certificate === undefined ? embeddedCertificates(token) : [certificate])
    try {
      return verifyExternalCMS(token, {
        certificate: candidate,
        expectedContentType: OID.tstInfo,
        deferUnsupported: true,
      });
    } catch {
      // Try the next certificate; the original error is raised if none reads the token.
    }
  throw error;
}
// A caller can give the nonce as a safe integer or as a BigInt.
const sameNonce = (received, expected) =>
  received === (Number.isSafeInteger(expected) ? BigInt(expected) : expected);
export function timestampRequest(
  imprint,
  {
    hashOID = OID.sha512,
    policy,
    nonce = BigInt('0x' + random(16).toString('hex')),
    certReq = true,
  } = {},
) {
  requireThat(
    hashes[hashOID] && imprint.length === hashes[hashOID](Buffer.alloc(0)).length,
    'TSA_IMPRINT',
  );
  requireThat(typeof certReq === 'boolean', 'TSA_CERT_REQ');
  // The value that a token is compared with has the type that the parser gives.
  if (Number.isSafeInteger(nonce)) nonce = BigInt(nonce);
  return {
    der: seq(
      integer(1),
      seq(algID(hashOID), octet(imprint)),
      ...(policy ? [oid(policy)] : []),
      integer(nonce),
      ...(certReq ? [der(1, Buffer.from([255]))] : []),
    ),
    imprint,
    hashOID,
    policy,
    nonce,
    certReq,
  };
}
export function parseTimestampRequest(raw) {
  const root = parseDER(raw);
  requireThat(root.tag === 0x30, 'TSA_REQUEST_STRUCTURE');
  const a = root.children;
  requireThat(a?.length >= 2 && intValue(a[0]) === 1n, 'TSA_VERSION');
  requireThat(
    a[1].tag === 0x30 &&
      a[1].children?.length === 2 &&
      a[1].children[0].children?.[0]?.tag === 6 &&
      a[1].children[1].tag === 4,
    'TSA_MESSAGE_IMPRINT',
  );
  const hashOID = oidText(a[1].children[0].children[0]),
    imprint = a[1].children[1].value;
  requireThat(
    hashes[hashOID] &&
      equal(a[1].children[0].raw, algID(hashOID)) &&
      imprint.length === hashes[hashOID](Buffer.alloc(0)).length,
    'TSA_HASH',
  );
  let policy,
    nonce,
    certReq = false,
    previous = -1;
  for (const n of a.slice(2)) {
    if (n.tag === 6) {
      requireThat(!policy, 'TSA_DUPLICATE_POLICY');
      policy = oidText(n);
    } else if (n.tag === 2) {
      requireThat(nonce === undefined, 'TSA_DUPLICATE_NONCE');
      nonce = intValue(n);
    } else if (n.tag === 1) {
      requireThat(!certReq && equal(n.raw, Buffer.from('0101ff', 'hex')), 'TSA_CERT_REQ');
      certReq = true;
    } else throw Error('TSA_UNSUPPORTED_EXTENSION');
    const rank = [6, 2, 1].indexOf(n.tag);
    requireThat(rank > previous, 'TSA_FIELD_ORDER');
    previous = rank;
  }
  return { hashOID, imprint, policy, nonce, certReq };
}
export class TimestampAuthority {
  constructor({ certificate, privateKey, policy, journal, clock = now, accuracySeconds = 1 }) {
    requireThat(Number.isSafeInteger(accuracySeconds) && accuracySeconds >= 0, 'TST_ACCURACY');
    Object.assign(this, { certificate, privateKey, policy, journal, clock, accuracySeconds });
  }
  issue(requestDER) {
    const r = parseTimestampRequest(requestDER);
    requireThat(!r.policy || r.policy === this.policy, 'unacceptedPolicy');
    const serial = BigInt('0x' + random(20).toString('hex')),
      genTime = this.clock();
    this.journal.put('tsa-serial', serial.toString(), { genTime });
    const info = seq(
      integer(1),
      oid(this.policy),
      seq(algID(r.hashOID), octet(r.imprint)),
      integer(serial),
      generalizedTime(genTime),
      seq(integer(this.accuracySeconds)),
      ...(r.nonce !== undefined ? [integer(r.nonce)] : []),
    );
    const token = signCMS(
      {
        content: info,
        contentType: OID.tstInfo,
        certificate: this.certificate,
        includeCertificate: r.certReq,
      },
      this.privateKey,
    );
    return seq(seq(integer(0)), token);
  }
}
export function tokenFromResponse(response) {
  const root = parseDER(response),
    a = root.children;
  requireThat(root.tag === 0x30 && a[0]?.tag === 0x30 && a[0].children[0]?.tag === 2, 'TSA_RESPONSE_STRUCTURE');
  requireThat(a.length === 2 && [0n, 1n].includes(intValue(a[0].children[0])), 'TSA_REJECTED');
  // Failure information, RFC 3161 section 2.4.2, belongs to a response without a token.
  const [, ...details] = a[0].children;
  requireThat(!details.some((n) => n.tag === 3), 'TSA_REJECTED');
  requireThat(
    a[1].tag === 0x30 && (!details.length || (details.length === 1 && details[0].tag === 0x30)),
    'TSA_RESPONSE_STRUCTURE',
  );
  return a[1].raw;
}
// Project integer microseconds outward to binary64 seconds. Comparing the exact
// binary value avoids moving already-exact endpoints or rounding an interval inward.
export function intervalBound(microseconds, direction) {
  const value = Number(microseconds + 'e-6'),
    view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, value);
  const bits = view.getBigUint64(0),
    exponent = Number((bits >> 52n) & 2047n),
    mantissa = (bits & ((1n << 52n) - 1n)) + (exponent === 0 ? 0n : 1n << 52n),
    shift = exponent === 0 ? -1074 : exponent - 1075;
  let binary = (bits >> 63n ? -mantissa : mantissa) * 1000000n,
    exact = microseconds;
  if (shift < 0) exact <<= BigInt(-shift);
  else binary <<= BigInt(shift);
  if ((direction > 0 && binary < exact) || (direction < 0 && binary > exact)) {
    if (value === 0) return direction * Number.MIN_VALUE;
    view.setBigUint64(0, bits + BigInt(value > 0 ? direction : -direction));
    return view.getFloat64(0);
  }
  return value;
}

export function parseTSTInfo(raw) {
  const root = parseDER(raw),
    a = root.children;
  requireThat(root.tag === 0x30, 'TST_STRUCTURE');
  requireThat(a?.length >= 5 && intValue(a[0]) === 1n, 'TST_VERSION');
  requireThat(
    a[2].tag === 0x30 &&
      a[2].children.length === 2 &&
      a[2].children[0].children?.[0]?.tag === 6 &&
      a[2].children[1].tag === 4,
    'TST_MESSAGE_IMPRINT',
  );
  const policy = oidText(a[1]),
    hashOID = oidText(a[2].children[0].children[0]),
    imprint = a[2].children[1].value;
  requireThat(
    hashes[hashOID] &&
      (equal(a[2].children[0].raw, algID(hashOID)) ||
        equal(a[2].children[0].raw, seq(oid(hashOID), der(5, Buffer.alloc(0))))) &&
      imprint.length === hashes[hashOID](Buffer.alloc(0)).length,
    'TST_HASH',
  );
  const time = a[4].value.toString('latin1'),
    match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/.exec(time);
  requireThat(a[4].tag === 24 && match, 'TST_TIME');
  const whole = `${match[1]}-${match[2]}-${match[3]}T${match[4]}:${match[5]}:${match[6]}`,
    milliseconds = Date.parse(`${whole}.000Z`),
    fraction = match[7]?.slice(1) ?? '';
  requireThat(
    Number.isFinite(milliseconds) &&
      new Date(milliseconds).toISOString() === `${whole}.000Z` &&
      !fraction.endsWith('0'),
    'TST_TIME',
  );
  if (fraction.length > 3)
    throw new VerificationError('TST_TIME_PRECISION_UNSUPPORTED', 'UNSUPPORTED', 'time');
  const timeMillis = milliseconds + Number(fraction.padEnd(3, '0')),
    genTime = timeMillis / 1000,
    timeMicros = BigInt(timeMillis) * 1000n;
  let nonce, accuracyMicros, tsaName, extensions;
  const optionalTags = new Set();
  let previousOptional = -1;
  for (const n of a.slice(5)) {
    requireThat(!optionalTags.has(n.tag), 'TST_DUPLICATE_FIELD');
    optionalTags.add(n.tag);
    const rank = [0x30, 0x01, 0x02, 0xa0, 0xa1].indexOf(n.tag);
    requireThat(rank < 0 || rank > previousOptional, 'TST_FIELD_ORDER');
    if (rank >= 0) previousOptional = rank;
    if (n.tag === 48) {
      accuracyMicros = 0n;
      let previous = -1;
      for (const t of n.children) {
        const rank = [2, 0x80, 0x81].indexOf(t.tag);
        requireThat(rank > previous, 'TST_ACCURACY');
        previous = rank;
        if (t.tag === 2) {
          const seconds = Number(intValue(t));
          requireThat(Number.isSafeInteger(seconds) && seconds >= 0, 'TST_ACCURACY');
          accuracyMicros += BigInt(seconds) * 1000000n;
        } else if ([0x80, 0x81].includes(t.tag)) {
          const v = intValue({ tag: 2, value: t.value });
          // DER gives a value of 128 and above a second octet, and no smaller one.
          requireThat(
            v >= 1n && v <= 999n && t.value.length === (v < 128n ? 1 : 2),
            'TST_ACCURACY',
          );
          accuracyMicros += v * (t.tag === 0x80 ? 1000n : 1n);
        } else throw Error('TST_ACCURACY');
      }
    } else if (n.tag === 2) nonce = intValue(n);
    else if (n.tag === 1) requireThat(equal(n.raw, Buffer.from('0101ff', 'hex')), 'TST_ORDERING');
    else if (n.tag === 0xa0) tsaName = Buffer.from(n.raw);
    else if (n.tag === 0xa1) extensions = tstExtensions(n);
    else throw Error('TST_UNSUPPORTED_EXTENSION');
  }
  return {
    policy,
    hashOID,
    imprint,
    serial: intValue(a[3]),
    genTime,
    genTimeMicros: timeMicros.toString(),
    accuracy: accuracyMicros === undefined ? undefined : Number(accuracyMicros + 'e-6'),
    accuracyMicros: accuracyMicros?.toString(),
    nonce,
    poeLowerBound:
      accuracyMicros === undefined ? undefined : intervalBound(timeMicros - accuracyMicros, -1),
    poeUpperBound:
      accuracyMicros === undefined ? undefined : intervalBound(timeMicros + accuracyMicros, 1),
    ...(tsaName ? { tsaName } : {}),
    ...(extensions ? { extensions } : {}),
  };
}
// RFC 3161 [1] IMPLICIT Extensions: a non-empty SEQUENCE of Extension with
// distinct OIDs and a DER critical flag. No TSTInfo extension is selected, so a
// well-formed field is reported only after the token's other checks have run.
function tstExtensions(field) {
  const list = field.children;
  requireThat(list?.length > 0, 'TST_EXTENSIONS');
  const ids = [];
  for (const extension of list) {
    const parts = extension.children;
    requireThat(
      extension.tag === 0x30 &&
        (parts?.length === 2 || parts?.length === 3) &&
        parts[0].tag === 6 &&
        parts.at(-1).tag === 4 &&
        (parts.length === 2 || equal(parts[1].raw, Buffer.from('0101ff', 'hex'))),
      'TST_EXTENSIONS',
    );
    const id = oidText(parts[0]);
    requireThat(!ids.includes(id), 'TST_EXTENSIONS');
    ids.push(id);
  }
  return ids;
}
function verifyTSAName(info, certificate) {
  if (!info.tsaName) return;
  const field = parseDER(info.tsaName);
  requireThat(field.children?.length === 1, 'TSA_NAME_ENCODING');
  const name = field.children[0];
  requireThat(
    [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88].includes(name.tag),
    'TSA_NAME_ENCODING',
  );
  if (name.tag !== 0xa4) throw new VerificationError('TSA_NAME_UNSUPPORTED', 'UNSUPPORTED', 'time');
  const directoryName = (node) => {
    requireThat(
      node.children?.length === 1 &&
        node.children[0].tag === 0x30 &&
        node.children[0].children.length > 0,
      'TSA_NAME_ENCODING',
    );
    const value = node.children[0];
    for (const rdn of value.children) {
      requireThat(rdn.tag === 0x31 && rdn.children.length > 0, 'TSA_NAME_ENCODING');
      for (const attribute of rdn.children) {
        requireThat(
          attribute.tag === 0x30 &&
            attribute.children.length === 2 &&
            attribute.children[0].tag === 6,
          'TSA_NAME_ENCODING',
        );
        oidText(attribute.children[0]);
      }
    }
    return value.raw;
  };
  const expected = directoryName(name),
    fields = parseDER(certificate).children[0].children,
    offset = fields[0].tag === 0xa0 ? 1 : 0,
    names = [fields[offset + 4].raw],
    extensions = fields.find((node) => node.tag === 0xa3)?.children[0].children ?? [],
    alternatives = extensions.filter((node) => oidText(node.children[0]) === '2.5.29.17');
  requireThat(alternatives.length <= 1, 'TSA_CERTIFICATE_NAME_ENCODING');
  if (alternatives.length) {
    const encoded = alternatives[0].children.at(-1);
    requireThat(encoded.tag === 4, 'TSA_CERTIFICATE_NAME_ENCODING');
    const san = parseDER(encoded.value);
    requireThat(san.tag === 0x30 && san.children.length > 0, 'TSA_CERTIFICATE_NAME_ENCODING');
    for (const alternative of san.children) {
      requireThat(
        [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88].includes(alternative.tag),
        'TSA_CERTIFICATE_NAME_ENCODING',
      );
      if (alternative.tag === 0xa4) names.push(directoryName(alternative));
    }
  }
  // This selected subset compares the original DER; it does not normalize DNs.
  requireThat(
    names.some((value) => equal(value, expected)),
    'TSA_NAME_BINDING',
  );
}

// Final checks in INVALID, UNSUPPORTED, INDETERMINATE order: a known interval
// that reaches revocation fails first, then unselected extensions, then a
// revocation comparison that needs the absent accuracy.
function rejectKnownRevocation(info, revokedAt) {
  if (revokedAt !== Infinity && info.accuracy !== undefined)
    requireThat(info.poeUpperBound < revokedAt, 'TSA_TIME_OR_REVOCATION');
}

// An external UNSUPPORTED result raised only for an unselected signature algorithm, after every
// other check of the token passed, mapped to the TSTInfo those checks authenticated except for
// the signature itself.
const deferredSignatureAlgorithm = new WeakMap();
// What the CRLs in a token show, for an error that was raised after they were read. An error from
// before, such as an unsupported name, says nothing about them.
const shownRevocation = new WeakMap(),
  nothingShown = () => ({ revokedAt: Infinity }),
  shownBy = (error) => shownRevocation.get(error) ?? nothingShown;
const isInvalid = (error) => verificationOutcome(error).overall === 'INVALID';
/** The INVALID failure that the CRLs in a token show, or else `failure`. */
const revokedOr = (revocation, failure) => {
  const { failure: revoked } = revocation();
  return revoked && isInvalid(revoked) ? revoked : failure;
};

/**
 * The key of a TSA as { publicKey, from }, when a CRL inside this token, which has to be verified
 * elsewhere, puts it in doubt for what was made at `from` or later, or undefined. `trust` is the
 * trust entry of the token, and `known` has the time `at` and the deadlines `policy`.
 */
export function timestampKeyInDoubt(token, trust, known) {
  if (trust.signatureProfile !== 'EXTERNAL-RFC3161') return undefined;
  const { publicKey, serial } = parseCertificate(trust.certificate, { deferUnsupported: true }),
    { keyAtRiskFrom: from } = embeddedRevocation({
      crls: carriedRevocationRecords(token).crls,
      serial,
      issuerName: trust.trustedIssuerName,
      issuerKey: trust.issuerKey,
      info: timestampTokenInfo(token, trust),
      revokedAt: trust.revokedAt ?? Infinity,
      ...known,
    })();
  return from === undefined ? undefined : { publicKey, from };
}

/**
 * The query to the status source of a TSA about the upper bound of a verified token, or about its own
 * time without accuracy. `unevaluatedRevocation` has copies of the revocation records that the token
 * carries, if any. This verifier uses only the CRLs among them that list the certificate of the TSA.
 */
export function timestampStatusQuery(certificate, info, token, knowledgeTime) {
  const unevaluatedRevocation = carriedRevocationRecords(token);
  return {
    certificate,
    genTime: info.genTime,
    stateTime: info.poeUpperBound ?? info.genTime,
    knowledgeTime,
    ...(unevaluatedRevocation ? { unevaluatedRevocation } : {}),
  };
}

/**
 * How many revocation records of each kind a token carries in SignedData.crls, or undefined when
 * it carries none. `error` is what its verification raised, if anything: a token that it finds
 * INVALID gets no mark.
 */
function unevaluatedRevocationCounts(token, error) {
  if (error !== undefined && verificationOutcome(error).overall === 'INVALID') return undefined;
  const carried = carriedRevocationRecords(token);
  return (
    carried && {
      crls: carried.crls.length,
      ocsp: carried.ocsp.length,
      other: carried.other.length,
    }
  );
}

/**
 * Runs the evaluation of a token and gives `note` the mark of the token, or undefined. A caller
 * that returns a result for a later failure, or for one that leaves the token INDETERMINATE or
 * UNSUPPORTED, keeps the mark this way.
 */
export function notingRevocation(token, note, evaluate) {
  let value;
  try {
    value = evaluate();
  } catch (error) {
    note(unevaluatedRevocationCounts(token, error));
    throw error;
  }
  note(unevaluatedRevocationCounts(token));
  return value;
}

// The list of marked timestamps that an evidence record function had when it raised an error. An
// error has no such field of its own: a caller that turns it into a result asks here.
const failureMarks = new WeakMap();
export const failureMark = (error) => failureMarks.get(error);

/**
 * Runs an action. An error that it raises carries the list that `mark` returns, or none. A raised
 * value that is not an object cannot carry one and stays as it is.
 */
export function markingFailure(mark, action) {
  try {
    return action();
  } catch (error) {
    if (Object(error) === error) {
      const list = mark(error);
      if (list) failureMarks.set(error, list);
      else failureMarks.delete(error);
    }
    throw error;
  }
}

function finishTimestamp(info, revokedAt) {
  rejectKnownRevocation(info, revokedAt);
  if (info.extensions)
    return new VerificationError('TSA_EXTENSIONS_UNSUPPORTED', 'UNSUPPORTED', 'time');
  if (revokedAt !== Infinity && info.accuracy === undefined)
    return new VerificationError('TSA_ACCURACY_REQUIRED', 'INDETERMINATE', 'time');
}

/**
 * Read TSTInfo under the selected TSA certificate and signature profile, as
 * verifyTimestampToken does before its binding checks. The result only selects an
 * evaluation instant; callers must still verify the token with verifyTimestampToken.
 */
export function timestampTokenInfo(token, { certificate, signatureProfile = 'CERTCONCORD-PQ' }) {
  if (signatureProfile === 'EXTERNAL-RFC3161')
    return parseTSTInfo(verifyExternalCMS(token, {
      certificate,
      expectedContentType: OID.tstInfo,
      deferUnsupported: true,
    }).content);
  requireThat(signatureProfile === 'CERTCONCORD-PQ', 'TSA_SIGNATURE_PROFILE');
  let read;
  try {
    read = verifyCMS(token, {
      expectedCertificate: certificate,
      allowExternalCertificate: true,
      expectedContentType: OID.tstInfo,
      deferUnsupported: true,
      refuseClassicalSigner: true,
    });
  } catch (error) {
    read = readTimestampOutsideProfile(error, token, certificate);
  }
  return parseTSTInfo(read.content);
}

/**
 * Verify a token as verifyTimestampToken does, but return a post-quantum subset failure instead of
 * raising it, so that a caller can finish its own algorithm-independent checks first: INVALID still
 * outranks it, and it outranks INDETERMINATE.
 * Returns { info, subsetFailure, revocation }, or { info, profileFailure, revocation } as below.
 *
 * `revocation` judges the token by the CRLs that it carries, see embeddedRevocation. The caller
 * calls it with its own evidence of when the token existed, reports its `failure`, and treats its
 * `revokedAt` as one that is configured. A failure that is INVALID without such evidence, and
 * without the coverage source of the relying party, is raised here. The caller asks that source,
 * because it may have evidence of its own: the `failure` can still be INVALID. `known` has the time
 * and the deadlines of the caller: `at`, by default that of the options, and `policy`.
 *
 * With `collectProfileFailure`, a token outside the selected CERTCONCORD-PQ profile that the
 * external verifier accepts, or rejects only for its signature algorithm, and one whose TSA key has
 * an unknown algorithm are returned as
 * { info, profileFailure, revocation } instead of raising TSA_SIGNATURE_PROFILE_NOT_SELECTED, so that an
 * evidence-record walk can verify its later layers first. Under EXTERNAL-RFC3161, a token whose
 * only failure is an unselected signature algorithm is returned the same way, with that
 * UNSUPPORTED result as profileFailure.
 *
 * A TSA certificate that contradicts itself about revocation is refused after every other check of
 * the token, or noted with the `hold` of a caller that reports it after its own status checks.
 */
export function evaluateTimestampToken(token, options, selection, hold) {
  return reportingFaults(hold, (hold) => evaluatedToken(token, options, selection, hold));
}
function evaluatedToken(token, options, { collectProfileFailure = false, known } = {}, hold) {
  const { signatureProfile = 'CERTCONCORD-PQ', postQuantumSubset, certificate } = options;
  const subset = postQuantumSubsetSelected(postQuantumSubset, 'TSA_POST_QUANTUM_SUBSET');
  let info, finishFailure,
    external,
    // The selected profile refuses a token with CRLs before it reads them.
    revocation = nothingShown;
  if (signatureProfile === 'EXTERNAL-RFC3161') {
    try {
      ({ info, revocation, finishFailure } = externalToken(token, options, known, hold));
    } catch (error) {
      if (collectProfileFailure && deferredSignatureAlgorithm.has(error))
        return {
          info: deferredSignatureAlgorithm.get(error),
          profileFailure: error,
          revocation: shownBy(error),
        };
      external = error;
      revocation = shownBy(error);
    }
  } else {
    requireThat(signatureProfile === 'CERTCONCORD-PQ', 'TSA_SIGNATURE_PROFILE');
    try {
      ({ info, finishFailure } = verifySelectedTimestampToken(token, options, hold));
    } catch (error) {
      if (collectProfileFailure && deferredSignatureAlgorithm.has(error))
        return { info: deferredSignatureAlgorithm.get(error), profileFailure: error, revocation };
      const outside = outsideSelectedProfile(error, token, options, known, hold),
        { failure } = outside;
      if (collectProfileFailure && failure.code === 'TSA_SIGNATURE_PROFILE_NOT_SELECTED')
        return { info: outside.info, profileFailure: failure, revocation };
      throw failure;
    }
  }
  const failure = classifyTimestampSignature({ external, certificate, subset });
  if (finishFailure) {
    if (failure && isInvalid(failure)) throw failure;
    if (failure && finishFailure.overall === 'INDETERMINATE' &&
        !(collectProfileFailure && failure.code === 'PQ_SUBSET_CLASSICAL_TIMESTAMP'))
      finishFailure = failure;
    throw revokedOr(revocation, finishFailure);
  }
  if (failure?.code === 'PQ_SUBSET_CLASSICAL_TIMESTAMP')
    return { info, subsetFailure: failure, revocation };
  if (failure) throw isInvalid(failure) ? failure : revokedOr(revocation, failure);
  return { info, revocation };
}

export function verifyTimestampToken(token, options, hold, known) {
  return reportingFaults(hold, (hold) => {
    const { info, subsetFailure, revocation } = evaluateTimestampToken(
      token,
      options,
      { known },
      hold,
    );
    if (subsetFailure) throw revokedOr(revocation, subsetFailure);
    return unlessRevoked(info, revocation);
  });
}

function verifySelectedTimestampToken(
  token,
  {
    imprint,
    hashOID = OID.sha512,
    nonce,
    certReq,
    policy,
    certificate,
    issuerKey,
    at = now(),
    maxFutureSkew = 30,
    revokedAt = Infinity,
  },
  hold,
) {
  // An unselected signature algorithm is reported only after the request binding, time,
  // TSA certificate and revocation checks, so a token that fails one of them stays INVALID.
  const initial = verifyCMS(token, {
      expectedCertificate: certificate,
      allowExternalCertificate: true,
      expectedContentType: OID.tstInfo,
      deferUnsupported: true,
      refuseClassicalSigner: true,
    }),
    info = parseTSTInfo(initial.content);
  if (certReq !== undefined)
    requireThat(
      typeof certReq === 'boolean' && initial.certificateEmbedded === certReq,
      'TSA_CERT_REQ_RESPONSE',
    );
  verifyTSAName(info, initial.certificate);
  requireThat(
    info.hashOID === hashOID &&
      equal(info.imprint, imprint) &&
      (nonce === undefined || sameNonce(info.nonce, nonce)) &&
      (!policy || info.policy === policy),
    'TSA_REQUEST_BINDING',
  );
  requireThat(
    (revokedAt === Infinity || Number.isFinite(revokedAt)) &&
      info.genTime <= at + maxFutureSkew &&
      info.genTime < revokedAt,
    'TSA_TIME_OR_REVOCATION',
  );
  requireThat(certificate && issuerKey, 'TSA_TRUST_REQUIRED');
  const checked = verifyCMS(
    token,
    {
      expectedCertificate: certificate,
      allowExternalCertificate: true,
      expectedContentType: OID.tstInfo,
      issuerKey,
      at: info.genTime,
      profileID: 'CERTCONCORD-TSA-v1',
      deferUnsupported: true,
    },
    hold,
  );
  rejectKnownRevocation(info, revokedAt);
  if (checked.unsupported) {
    const error = new VerificationError(checked.unsupported, 'UNSUPPORTED');
    if (checked.cert.keyFailure) deferredSignatureAlgorithm.set(error, info);
    throw error;
  }
  return { info, finishFailure: finishTimestamp(info, revokedAt) };
}
export async function requestTimestamp(
  imprint,
  {
    endpoint,
    hashOID = OID.sha512,
    policy,
    nonce,
    certReq = true,
    fetchImpl = fetch,
    authorization,
    ...trust
  },
) {
  const request = timestampRequest(imprint, { hashOID, policy, nonce, certReq });
  requireThat(new URL(endpoint).protocol === 'https:', 'TSA_HTTPS_REQUIRED');
  const response = await fetchImpl(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/timestamp-query',
      accept: 'application/timestamp-reply',
      ...(authorization ? { authorization } : {}),
    },
    body: request.der,
    redirect: 'error',
    signal: AbortSignal.timeout(15000),
  });
  requireThat(
    response.ok &&
      response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() ===
        'application/timestamp-reply',
    'TSA_HTTP',
  );
  const raw = await readBody(response.body, { maxBytes: 1048576 });
  requireThat(raw.length <= 1048576, 'TSA_RESPONSE_SIZE');
  const token = tokenFromResponse(raw);
  const { unevaluatedRevocation } = verifyTimestampToken(token, { ...trust, ...request });
  // The result is the token itself, so the mark is a property of the returned Buffer. A copy of
  // the bytes does not carry it; verifying the token again reports it again.
  if (unevaluatedRevocation) token.unevaluatedRevocation = unevaluatedRevocation;
  return token;
}
export function cmsTimestampAttribute(token) {
  return attribute(OID.timestamp, token);
}
export function verifyExternalTimestampToken(token, options, hold) {
  return reportingFaults(hold, (hold) => {
    const { info, revocation, finishFailure } = externalToken(token, options, {}, hold);
    if (finishFailure) throw revokedOr(revocation, finishFailure);
    return unlessRevoked(info, revocation);
  });
}
// A token on its own: nothing else shows when it existed.
function unlessRevoked(info, revocation) {
  const { failure } = revocation();
  if (failure) throw failure;
  return info;
}
const externalToken = (token, options, known, hold) =>
  reportingFaults(hold, (hold) => externalTokenInfo(token, options, known, hold));
function externalTokenInfo(
  token,
  {
    imprint,
    hashOID = OID.sha512,
    nonce,
    policy,
    certificate,
    issuerKey,
    trustedIssuerName,
    at = now(),
    maxFutureSkew = 30,
    revokedAt = Infinity,
    signatureProfile = 'CERTCONCORD-PQ',
  },
  { at: knownAt = at, policy: deadlines } = {},
  hold,
) {
  // As in the selected profile, an unselected signature algorithm is reported last.
  const result = verifyExternalCMS(token, {
      certificate,
      expectedContentType: OID.tstInfo,
      deferUnsupported: true,
    }),
    info = parseTSTInfo(result.content),
    cert = result.x509,
    carried = unevaluatedRevocationCounts(token);
  // The mark reaches the final result of every caller. It says that a good status does not follow
  // from these records: only a CRL that lists the certificate as revoked is used, below.
  if (carried) info.unevaluatedRevocation = carried;
  verifyTSAName(info, result.certificate);
  requireThat(
    info.hashOID === hashOID &&
      equal(info.imprint, imprint) &&
      (nonce === undefined || sameNonce(info.nonce, nonce)) &&
      (!policy || info.policy === policy),
    'TSA_REQUEST_BINDING',
  );
  requireThat(
    (revokedAt === Infinity || Number.isFinite(revokedAt)) &&
      info.genTime <= at + maxFutureSkew &&
      info.genTime < revokedAt &&
      info.genTime * 1000 >= Date.parse(cert.validFrom) &&
      info.genTime * 1000 < Date.parse(cert.validTo),
    'TSA_TIME_OR_REVOCATION',
  );
  requireThat(certificate && issuerKey && Buffer.isBuffer(trustedIssuerName), 'TSA_TRUST_REQUIRED');
  const anchorName = parseDER(trustedIssuerName),
    parsedCertificate = parseCertificate(certificate, { deferUnsupported: true }),
    compositeSignature = compositeSignatureAlgorithms.has(parsedCertificate.algorithm);
  hold(parsedCertificate.extensions, 'TSA', { place: 'LEAF' });
  requireThat(
    anchorName.tag === 0x30 && anchorName.children?.length > 0 &&
      equal(anchorName.raw, trustedIssuerName) &&
      equal(parsedCertificate.issuer, trustedIssuerName),
    'TSA_ISSUER_NAME',
  );
  const processedCritical = new Set(['2.5.29.19', '2.5.29.15', '2.5.29.37']);
  for (const [id, extension] of parsedCertificate.extensions)
    requireThat(!extension.critical || processedCritical.has(id), 'TSA_UNKNOWN_CRITICAL_EXTENSION');
  const usage = validateKeyUsage(
    parsedCertificate.extensions.get('2.5.29.15'), undefined, 'TSA_KEY_USAGE',
  );
  requireThat((usage[0] & 0xc0) !== 0, 'TSA_KEY_USAGE');
  requireThat(
    !cert.ca &&
      isEndEntity(parsedCertificate.extensions) &&
      cert.keyUsage?.length === 1 &&
      cert.keyUsage[0] === '1.3.6.1.5.5.7.3.8' &&
      (compositeSignature || certificateSignedBy(cert, issuerKey)),
    'TSA_TRUST_OR_EKU',
  );
  const t = parseDER(certificate).children[0].children,
    extensions = t.find((n) => n.tag === 0xa3)?.children[0].children,
    eku = extensions?.find((n) => oidText(n.children[0]) === '2.5.29.37');
  requireThat(
    eku?.children.length === 3 && equal(eku.children[1].raw, Buffer.from('0101ff', 'hex')),
    'TSA_EKU_NOT_CRITICAL',
  );
  rejectKnownRevocation(info, revokedAt);
  const revocation = embeddedRevocation({
      crls: carried?.crls ? carriedRevocationRecords(token).crls : [],
      serial: parsedCertificate.serial,
      issuerName: trustedIssuerName,
      issuerKey,
      info,
      revokedAt,
      at: knownAt,
      policy: deadlines,
    }),
    // Whether the caller has evidence that covers the CRL is not known here.
    { failure } = revocation({ ask: false });
  if (failure && isInvalid(failure)) throw failure;
  const unsupported =
    result.unsupported ??
    (compositeSignature ? 'CERTIFICATE_SIGNATURE_ALGORITHM_UNSUPPORTED' : undefined);
  if (unsupported) {
    const error = new VerificationError(unsupported, 'UNSUPPORTED');
    deferredSignatureAlgorithm.set(error, info);
    shownRevocation.set(error, revocation);
    throw error;
  }
  return { info, revocation, finishFailure: finishTimestamp(info, revokedAt) };
}
