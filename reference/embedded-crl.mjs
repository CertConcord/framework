import { ProtocolError, equal, intValue, oidText, parseDER, requireThat } from './core.mjs';
import {
  UNSUPPORTED_CLASSICAL_ALGORITHM,
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  classicalSignatureCounts,
} from './classical-deadline.mjs';
import { checkSignature } from './signature-algorithms.mjs';
import { VerificationError } from './verification-result.mjs';
import { sameDistinguishedName } from './x509-name.mjs';

// RFC 3161 section 4: with one of these explicit reasons (unspecified, affiliationChanged,
// superseded, cessationOfOperation) a token from before the revocation stays valid. With another
// reason or none, every token under the key is in doubt.
const KEY_NOT_AT_RISK = [0, 3, 4, 5],
  CERTIFICATE_HOLD = 6,
  REMOVE_FROM_CRL = 8,
  REASONS = [0, 1, 2, 3, 4, 5, 6, 8, 9, 10];
// cRLNumber, authorityKeyIdentifier and issuingDistributionPoint. A CRL with another critical
// extension is not used (RFC 5280 section 5.2).
const READ_EXTENSIONS = ['2.5.29.20', '2.5.29.35', '2.5.29.28'];
// deltaCRLIndicator, and the X.509 extensions crlScope, statusReferrals and
// aAissuingDistributionPoint, which change what the entries are about.
const OTHER_SCOPE = ['2.5.29.27', '2.5.29.44', '2.5.29.45', '2.5.29.63'];
const READ_ENTRY_EXTENSIONS = ['2.5.29.21', '2.5.29.24'],
  CERTIFICATE_ISSUER = '2.5.29.29';

const need = (condition) => requireThat(condition, 'EMBEDDED_CRL');

/** UTCTime or GeneralizedTime in the forms of RFC 5280 section 4.1.2.5, in seconds. */
function time(node) {
  const text = node.value.toString('latin1');
  need((node.tag === 23 && /^\d{12}Z$/.test(text)) || (node.tag === 24 && /^\d{14}Z$/.test(text)));
  const full = node.tag === 24 ? text : (Number(text.slice(0, 2)) >= 50 ? '19' : '20') + text,
    iso = full.replace(/^(....)(..)(..)(..)(..)(..)Z$/, '$1-$2-$3T$4:$5:$6.000Z'),
    milliseconds = Date.parse(iso);
  need(Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === iso);
  return milliseconds / 1000;
}
function extensions(node) {
  const list = new Map();
  need(node.tag === 0x30 && node.children.length > 0);
  for (const { tag, children } of node.children) {
    need(tag === 0x30 && [2, 3].includes(children.length) && children.at(-1).tag === 4);
    const id = oidText(children[0]),
      critical = children.length === 3;
    need(!list.has(id));
    need(!critical || (children[1].tag === 1 && children[1].value.length === 1));
    list.set(id, {
      critical: critical && children[1].value[0] !== 0,
      value: parseDER(children.at(-1).value),
    });
  }
  return list;
}

/**
 * Whether the entries of a CRL with this issuingDistributionPoint are about end entity certificates
 * of its issuer. The distribution point is not compared with the certificate: a serial number is
 * unique for an issuer, so an entry names the certificate whatever the name of the CRL is.
 */
function coversEndEntities({ tag, children }) {
  need(tag === 0x30 && children.length > 0);
  const flags = new Map();
  let last = 0x7f;
  for (const field of children) {
    const number = field.tag & 0x1f;
    need((field.tag & 0xc0) === 0x80 && number <= 5 && number > last - 0x80);
    last = 0x80 + number;
    if (number === 0) need(field.tag === 0xa0 && field.children.length === 1);
    // onlySomeReasons: an entry still revokes, and the absence of one says nothing.
    else if (number === 3) need(field.tag === 0x83 && field.value.length > 1);
    else {
      need(field.tag === last && field.value.length === 1);
      flags.set(number, field.value[0] !== 0);
    }
  }
  // Two of the three kinds at once contradict each other. Such a pair always has CA or attribute
  // certificates, so it needs no check of its own.
  const [ca, indirect, attribute] = [2, 4, 5].map((number) => flags.get(number) ?? false);
  return !ca && !indirect && !attribute;
}

/** The entries of one CRL for the certificate, or none when the CRL is not used. */
function entriesOf(raw, { serial, issuerName, issuerKey }) {
  const root = parseDER(raw),
    [tbs, algorithm, signature] = root.children ?? [];
  need(root.tag === 0x30 && root.children.length === 3 && tbs.tag === 0x30);
  need(signature.tag === 3 && signature.value.length > 1 && signature.value[0] === 0);
  const fields = [...tbs.children];
  if (fields[0]?.tag === 2) need(intValue(fields.shift()) === 1n);
  const [inner, issuer, issued] = fields.splice(0, 3);
  need(issued && equal(inner.raw, algorithm.raw) && issuer.tag === 0x30);
  let another = false;
  try {
    another = !sameDistinguishedName(issuer.raw, issuerName);
  } catch {
    // A name that cannot be compared does not show another issuer: the signature decides.
  }
  if (another) return [];
  const thisUpdate = time(issued);
  if ([23, 24].includes(fields[0]?.tag)) time(fields.shift());
  const list = fields[0]?.tag === 0x30 ? fields.shift().children : [];
  if (
    !list.some((entry) => entry.children?.[0]?.tag === 2 && intValue(entry.children[0]) === serial)
  )
    return [];
  if (fields.length) {
    const [field] = fields.splice(0, 1);
    need(field.tag === 0xa0 && field.children.length === 1);
    const all = extensions(field.children[0]),
      point = all.get('2.5.29.28');
    for (const [id, { critical }] of all)
      if (OTHER_SCOPE.includes(id) || (critical && !READ_EXTENSIONS.includes(id))) return [];
    if (point && !coversEndEntities(point.value)) return [];
  }
  need(fields.length === 0);
  const found = [];
  for (const { tag, children } of list) {
    need(tag === 0x30 && [2, 3].includes(children.length) && children[0].tag === 2);
    const all = children[2] ? extensions(children[2]) : new Map();
    // An entry with certificateIssuer, and each one after it, can name a certificate of another
    // issuer. A critical entry extension that is not read stops the use of the whole CRL.
    for (const [id, { critical }] of all)
      if (id === CERTIFICATE_ISSUER || (critical && !READ_ENTRY_EXTENSIONS.includes(id))) return [];
    if (intValue(children[0]) !== serial) continue;
    const code = all.get('2.5.29.21')?.value,
      invalidity = all.get('2.5.29.24')?.value,
      revocationTime = time(children[1]),
      reason = code?.value[0];
    need(!code || (code.tag === 10 && code.value.length === 1 && REASONS.includes(reason)));
    need(!invalidity || invalidity.tag === 24);
    if (reason === REMOVE_FROM_CRL) continue;
    found.push({
      thisUpdate,
      hold: reason === CERTIFICATE_HOLD,
      keyAtRisk: !KEY_NOT_AT_RISK.includes(reason),
      effectiveTime: Math.min(revocationTime, invalidity ? time(invalidity) : Infinity),
    });
  }
  // The signature is checked last: only a CRL that names the certificate is worth it.
  if (!found.length) return [];
  const value = signature.value.subarray(1);
  if (checkSignature(algorithm, tbs.raw, value, issuerKey) !== 'SOUND') return [];
  return found.map((entry) => ({ ...entry, signature: Buffer.from(value) }));
}

/**
 * What the CRLs of a timestamp token show against its TSA certificate: one element for each entry
 * of a sound CRL of the certificate's issuer. A record that is not used, or that cannot be read,
 * shows nothing. The absence of an entry shows nothing either: a CRL in the token is outside its
 * signature and can be left out.
 *
 * The issuer is a name and a key. Without its certificate, the keyUsage cRLSign is not checked.
 */
export function embeddedRevocations(crls, certificate) {
  return crls.flatMap((raw) => {
    try {
      return entriesOf(raw, certificate);
    } catch {
      return [];
    }
  });
}

const indeterminate = (code) => new VerificationError(code, 'INDETERMINATE', 'time');
const earliest = (entries) => Math.min(...entries.map((entry) => entry.effectiveTime));

/**
 * Judges a token by the CRLs that it carries. `info` is its TSTInfo, `revokedAt` the revocation time
 * that the relying party has set, `at` the time of what is known and `policy` the deadlines of
 * classical signatures. Returns a function of the evidence that a caller has about the token bytes,
 * and so about the CRLs in them:
 *
 * - `existedBy(from)`, the earliest time in seconds by which other evidence proves that they existed,
 *   or undefined. It is called when the key is in doubt for what was made at `from` or later.
 *   Evidence under that key is none.
 * - `cover`, the exact upper bound of post-quantum evidence over them, as for
 *   classicalSignatureCounts.
 * - `at`, for the judgement at another time.
 * - `ask`, false when the coverage source of the relying party is not to be asked.
 *
 * The function returns { failure, revokedAt, keyAtRiskFrom }: the error to report, if any, the
 * earliest effective time of a revocation that is not a hold, or Infinity, and the time from which
 * the key is in doubt, or undefined. A CRL issued after `at` is not known yet. A classical CRL
 * signature counts under the same deadline as that of the token. More evidence can only add entries
 * that count, so an INVALID failure without any stays INVALID.
 */
export function embeddedRevocation({
  crls,
  issuerKey,
  info,
  revokedAt,
  at,
  policy,
  ...certificate
}) {
  const entries = embeddedRevocations(crls, { issuerKey, ...certificate });
  if (!entries.length) return () => ({ revokedAt: Infinity });
  const algorithm = classicalKeyAlgorithm(issuerKey),
    deadlines = policy ?? classicalDeadlinePolicy();
  return ({ existedBy = () => undefined, cover, at: time = at, ask = true } = {}) => {
    const known = entries.filter((entry) => entry.thisUpdate <= time),
      counted = known.filter(
        ({ signature }) =>
          algorithm !== UNSUPPORTED_CLASSICAL_ALGORITHM &&
          classicalSignatureCounts(
            { algorithm, role: 'TSA_REVOCATION_LIST', signature, cover },
            { at: time, policy: ask ? deadlines : { ...deadlines, coverage: undefined } },
          ),
      ),
      ended = counted.filter((entry) => !entry.hold),
      held = counted.filter((entry) => entry.hold),
      end = earliest(ended),
      keyAtRiskFrom = ended.some((entry) => entry.keyAtRisk) ? Math.min(end, revokedAt) : undefined,
      // Without accuracy the token is at or after its genTime, with no known upper bound.
      bounded = info.accuracy !== undefined,
      upper = bounded ? info.poeUpperBound : info.genTime;
    const failure = () => {
      if (upper >= end) return new ProtocolError('TSA_TIME_OR_REVOCATION');
      if (ended.length && !bounded) return indeterminate('TSA_ACCURACY_REQUIRED');
      if (keyAtRiskFrom !== undefined && !(existedBy(keyAtRiskFrom) < keyAtRiskFrom))
        return indeterminate('TSA_REVOKED_NO_POE');
      if (upper >= earliest(held)) return indeterminate('TSA_CERTIFICATE_ON_HOLD');
      if (held.length && !bounded) return indeterminate('TSA_ACCURACY_REQUIRED');
      if (counted.length < known.length)
        return indeterminate('TSA_REVOCATION_AUTHENTICITY_UNPROVEN');
      return undefined;
    };
    return { failure: failure(), revokedAt: end, keyAtRiskFrom };
  };
}
