import { assertPreservationLifetimesMicros } from './vendor/mtc-document-validation/lifetimes.mjs';
// Unix seconds to decimal microseconds for an exclusive deadline. A fractional cutoff, such as
// a revocation time, rounds down to the microsecond, so it never moves later and never extends
// protection; anything else is left for the lifetime rules to reject.
const untilMicros = (seconds) =>
  Number.isSafeInteger(seconds)
    ? (BigInt(seconds) * 1000000n).toString()
    : Number.isFinite(seconds) && seconds > 0
      ? BigInt(Math.floor(seconds * 1e6)).toString()
      : null;
import { DOMParser } from '@xmldom/xmldom';
import { C14nCanonicalization } from 'xml-crypto';
import {
  ProtocolError,
  seq,
  oid,
  octet,
  integer,
  der,
  parseDER,
  intValue,
  oidText,
  requireThat,
  sha256,
  sha512,
  equal,
} from './core.mjs';
import { publicKeyIdentity } from './authority-history.mjs';
import { algID, OID, parseCertificate } from './pki.mjs';
import { POST_QUANTUM_SUBSET, postQuantumSubsetKey } from './post-quantum-subset.mjs';
import { saysRevoked, statusSource } from './status-result.mjs';
import { reportingFaults } from './no-revocation.mjs';
import { VerificationError, verificationOutcome } from './verification-result.mjs';
import {
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  classicalAlgorithmFailure,
  classicalSignatureCounts,
  cmsSignatureValue,
  timestampUpperMicros,
} from './classical-deadline.mjs';

const hashes = { [OID.sha256]: sha256, [OID.sha512]: sha512 };
export {
  timestampRequest,
  parseTimestampRequest,
  TimestampAuthority,
  tokenFromResponse,
  parseTSTInfo,
  verifyTimestampToken,
  requestTimestamp,
  cmsTimestampAttribute,
  verifyExternalTimestampToken,
} from './timestamp.mjs';
import {
  evaluateTimestampToken,
  markingFailure,
  notingRevocation,
  timestampKeyInDoubt,
  timestampStatusQuery,
  timestampTokenInfo,
  parseTSTInfo,
} from './timestamp.mjs';

// A classical token under the post-quantum subset, an intact token outside the selected
// CERTCONCORD-PQ profile, and an EXTERNAL-RFC3161 token whose only failure is an unselected
// signature algorithm, are collected here in layer order and reported only after every later
// layer and the record's other checks, in INVALID, UNSUPPORTED, INDETERMINATE order.
// A TSA certificate that contradicts itself about revocation is noted with `hold`, and every
// record function reports it after all layers, so a revocation in another layer comes first.
// `layers` gets what the CRLs in the token show, for judgedLayers.
function timestampLayer(token, options, { subsetFailures, layers, known }, hold) {
  const { info, subsetFailure, profileFailure, revocation } = evaluateTimestampToken(
    token,
    options,
    { collectProfileFailure: true, known },
    hold,
  );
  if (profileFailure) subsetFailures.push(profileFailure);
  if (subsetFailure) subsetFailures.push(subsetFailure);
  const { publicKey } = parseCertificate(options.certificate, { deferUnsupported: true });
  layers.push(revocableLayer(info, publicKey, profileFailure, revocation));
  return info;
}
// Read when a key is in doubt, and once for each layer.
function keyIdentity(publicKey) {
  let identity;
  return () => (identity ??= publicKey ? publicKeyIdentity(publicKey) : UNREADABLE);
}
const UNREADABLE = 'unreadable';
const revocableLayer = (info, publicKey, profileFailure, revocation) => ({
  revocation,
  key: keyIdentity(publicKey),
  hasKey: Boolean(publicKey),
  poeUpperBound: info.poeUpperBound,
  // Coverage needs only a post-quantum TSA key inside the selected profile; the subset selection
  // is a separate relying-party choice.
  postQuantumCover:
    !profileFailure && publicKey && postQuantumSubsetKey(publicKey)
      ? timestampUpperMicros(info)
      : undefined,
});
// For each layer the earliest bound that `bound` gives among it and the later ones, so that the
// element after a layer is what covers it. Under RFC 4998 section 5.3 each layer covers every
// earlier layer and the data, and accuracy intervals may overlap, so a later layer can carry an
// earlier upper bound than the layer before it. Every later layer that qualifies is therefore a
// cover, and the earliest bound is the one proven.
function earliestFrom(layers, bound) {
  const earliest = Array(layers.length + 1).fill(undefined);
  for (let index = layers.length - 1; index >= 0; index--)
    earliest[index] = earlier(bound(layers[index]), earliest[index + 1]);
  return earliest;
}
const earlier = (a, b) => (b === undefined || a < b ? a : b);
/**
 * What the CRLs inside the tokens of one record show. A later layer covers the whole earlier token,
 * its CRLs included. Returns `judged`, with { failure, revokedAt } for each layer; `proves`, the
 * layers that prove something; `existedBy`, the earliest upper bound in seconds among these, or
 * Infinity; and `cover`, the earliest exact one of a post-quantum layer among them, or undefined.
 *
 * The CRLs in a token are read for its own TSA certificate only. When one lists the certificate of
 * another layer, that entry is not used: the relying party has to give it with `status` or
 * `revokedAt`.
 *
 * A layer proves something when no CRL of the record puts its key in doubt, or when a later layer
 * that proves something is from before that. The layers are therefore read from the last one to the
 * first. The first bound of every such proof is under a key that is not in doubt, so a key in doubt
 * never proves anything for itself, and two of them never prove each other. For a doubt a CRL counts
 * with any later post-quantum layer; for its own token only one that proves something covers it.
 *
 * The status source of the relying party counts in the same way. It is asked for the time by which a
 * layer is proven to have existed, and a layer whose key it knows to be revoked by then proves
 * nothing and has that failure, also in `status`. A revocation concerns the key, so what one source
 * knows counts for every layer under that key, whichever certificate and source that layer has.
 *
 * `at` selects what is known at another time, when only a layer with an upper bound by then proves
 * something. `doubts` has what else knows something about a key, as { publicKey, from, against }:
 * `from(at)` is the time from which a CRL puts it in doubt, and `against` that of statusSource.
 * `knowledgeTime` is the time for these without `at`.
 */
function judgedLayers(layers, { at, doubts = [], knowledgeTime } = {}) {
  // The earliest time from which each key is in doubt. A key that cannot be read may be any of
  // them, so a doubt about it counts for every key, and a doubt about any key counts for it.
  const inDoubt = new Map(),
    doubt = (key, from) => inDoubt.set(key, Math.min(from, inDoubt.get(key) ?? Infinity)),
    doubtFrom = (key) =>
      key === UNREADABLE
        ? Math.min(...inDoubt.values())
        : Math.min(...[key, UNREADABLE].map((known) => inDoubt.get(known) ?? Infinity));
  // The status sources of the layers and of `doubts`, each with its key. One counts for every other
  // layer under that key, also when both are for the same certificate.
  const sources = new Map(),
    // The key of a certificate is read once.
    certified = new Map();
  for (const { key, status } of layers) {
    if (!status) continue;
    const id = status.certificate.toString('base64');
    if (!certified.has(id)) certified.set(id, key);
    sources.set(status.against, certified.get(id));
  }
  for (const { publicKey, from, against } of doubts) {
    const key = keyIdentity(publicKey),
      doubtedFrom = from?.(at ?? knowledgeTime);
    if (doubtedFrom !== undefined) doubt(key(), doubtedFrom);
    if (against && !sources.has(against)) sources.set(against, key);
  }
  const elsewhere = (own, time) => {
    let failure;
    for (const [against, key] of sources) {
      const requested = sources.get(own);
      if (against === own || (key !== requested && !sameKey(key(), requested()))) continue;
      const known = against(time, at);
      if (known?.overall === 'INVALID') return known;
      failure ??= known;
    }
    return failure;
  };
  // Without accuracy a layer has no upper bound.
  const statusFailures = (layer) => {
    if (!layer.status) return [];
    const { revokedBy, against } = layer.status,
      later = elsewhere(against, existedBy);
    return [
      revokedBy(existedBy, at),
      elsewhere(against, layer.poeUpperBound),
      later?.overall === 'INVALID'
        ? new VerificationError('TSA_REVOKED_NO_POE', 'INDETERMINATE', 'time')
        : later,
    ].filter(Boolean);
  };
  const covers = earliestFrom(layers, (layer) => layer.postQuantumCover);
  for (const [index, layer] of layers.entries()) {
    const { keyAtRiskFrom } = layer.revocation({ at, cover: covers[index + 1] });
    if (keyAtRiskFrom !== undefined) doubt(layer.key(), keyAtRiskFrom);
  }
  const proves = new Set(),
    judged = [];
  let existedBy = Infinity,
    cover;
  for (const [index, layer] of [...layers.entries()].reverse()) {
    const shown = layer.revocation({ at, existedBy: () => existedBy, cover }),
      status = statusFailures(layer);
    judged[index] = { ...shown, failure: worst([shown.failure, ...status]), status };
    const from = inDoubt.size ? doubtFrom(layer.key()) : Infinity,
      doubted = from !== Infinity && !(existedBy < from);
    if (doubted) judged[index].doubted = true;
    if (layer.hasKey && layer.poeUpperBound <= (at ?? Number.MAX_VALUE) && !doubted && !status.length) {
      proves.add(layer);
      existedBy = Math.min(existedBy, layer.poeUpperBound);
      cover = earlier(layer.postQuantumCover, cover);
    }
  }
  return { judged, proves, existedBy, cover };
}
/** Whether two keys are known to be the same. */
const sameKey = (a, b) => a !== UNREADABLE && a === b;
const worst = (failures) =>
  ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']
    .map((overall) => failuresWith(overall, failures)[0])
    .find(Boolean);
/**
 * For a caller with a token inside the data of the record, at a time of what is known and with
 * further `doubts`: `provenBy(time, doubts)` gives { existedBy, coverMicros }, which are `existedBy`
 * and `cover` of judgedLayers; and `firstFailure(time, doubts)` what the CRLs show against the first
 * timestamp. `firstRevoked(time, doubts)` is the revocation that the status sources know then against
 * the key of the first timestamp, at its upper bound or by the time by which it is proven, and
 * `firstDoubted(time, doubts)` whether a CRL puts that key in doubt and nothing proves the timestamp
 * from before that.
 */
const atAnotherTime = (layers) => {
  // A layer inside one that is known by then is known too, also when its own upper bound is later.
  const bounds = earliestFrom(layers, (layer) => layer.poeUpperBound),
    known = (time) => layers.filter((_, index) => bounds[index] <= time),
    first = (time, doubts) =>
      judgedLayers([layers[0], ...known(time).filter((layer) => layer !== layers[0])], {
        at: time,
        doubts,
      }).judged[0];
  const revocation = (judged) =>
    worst(
      judged
        .flatMap(({ status }) => status)
        .filter((failure) => saysRevoked(failure, 'ERS_TSA_STATUS')),
    );
  return {
    provenBy(time, doubts) {
      const { existedBy, cover } = judgedLayers(known(time), { at: time, doubts });
      return { existedBy, coverMicros: cover };
    },
    firstFailure: (time, doubts) => first(time, doubts).failure,
    firstRevoked: (time, doubts) => revocation([first(time, doubts)]),
    firstDoubted: (time, doubts) => first(time, doubts).doubted === true,
  };
};
/**
 * What a layer tells other records and tokens: its status source, and with `from(at)` the time from
 * which a CRL in its token puts the key in doubt, as far as the record is known at `at`.
 */
const toldByLayer = (layers, layer, publicKey) => ({
  publicKey,
  ...layer.status,
  from(at) {
    const read = layers.filter((other) => other.revocation),
      bounds = earliestFrom(read, (other) => other.poeUpperBound),
      known = read.filter((_, index) => bounds[index] <= at),
      index = known.indexOf(layer);
    if (index < 0) return undefined;
    const cover = earliestFrom(known, (other) => other.postQuantumCover)[index + 1];
    return layer.revocation({ at, cover }).keyAtRiskFrom;
  },
});
/**
 * The same for a token that is refused after it was read, for example because its own CRL lists its
 * certificate, or because it has no accuracy. Its time is then the one in the token. An RSA signature
 * over a digest that cannot be computed was not verified. What cannot be read tells nothing.
 */
const toldByRefused = (token, trust, policy, knowledgeTime) => {
  const read = (evaluate) => {
    try {
      return evaluate();
    } catch {
      return undefined;
    }
  };
  const { publicKey, notBefore } =
      read(() => parseCertificate(trust.certificate, { deferUnsupported: true })) ?? {},
    info = read(() => timestampTokenInfo(token, trust));
  // Nothing can be said about a key that cannot be compared.
  if (!publicKey || !info) return [];
  const query = timestampStatusQuery(trust.certificate, info, token, knowledgeTime),
    { postQuantumSubset } = trust;
  return [
    {
      publicKey,
      ...statusSource(trust.status, query, 'ERS_TSA_STATUS', { notBefore, postQuantumSubset }),
      from: (at) =>
        query.stateTime <= at
          ? read(() => timestampKeyInDoubt(token, trust, { at, policy })?.from)
          : undefined,
    },
  ];
};
const failuresWith = (overall, failures) =>
  failures.filter((error) => error && verificationOutcome(error).overall === overall);
const layerFailures = (layers, options) =>
  judgedLayers(layers, options).judged.map(({ failure }) => failure);
// Under the subset a key that is known to be classical covers nothing, whatever else is known.
function classicalUnderSubset({ certificate, postQuantumSubset } = {}) {
  if (postQuantumSubset !== POST_QUANTUM_SUBSET) return undefined;
  let publicKey;
  try {
    ({ publicKey } = parseCertificate(certificate, { deferUnsupported: true }));
  } catch {
    return undefined;
  }
  return publicKey && !postQuantumSubsetKey(publicKey)
    ? new VerificationError('PQ_SUBSET_CLASSICAL_TIMESTAMP', 'UNSUPPORTED', 'time')
    : undefined;
}
// A kept layer contributes its stated time to order checks and supplies no protection. `trust`
// gives the options under which it was checked.
function retainTimestamp(token, layer, check, trust) {
  try {
    return check();
  } catch (error) {
    if (verificationOutcome(error).overall === 'INVALID') throw error;
    layer.kept = error;
    layer.classical = classicalUnderSubset(trust());
    try {
      return parseTSTInfo(statedContent(token));
    } catch {
      return undefined;
    }
  }
}

function integrityLayer(token, options, collected, hold) {
  const layer = {};
  const info = retainTimestamp(
    token,
    layer,
    () => timestampLayer(token, options, collected, hold),
    () => options,
  );
  if (layer.kept) {
    collected.kept.push(layer.kept);
    if (layer.classical) collected.subsetFailures.push(layer.classical);
  }
  return info;
}

function integrityFailures({ layers, subsetFailures, kept }, unsupported = []) {
  const failure = worst([
    ...kept, ...unsupportedFailures(unsupported), ...subsetFailures,
    ...layerFailures(layers),
  ]);
  if (failure) throw failure;
}

// RFC 4998 optional fields outside the selected profile. A grammatically valid record that
// uses one is UNSUPPORTED after every checkable token and hash chain has been verified.
const unsupportedRecordFields = {
  0xa0: 'ERS_CRYPTO_INFOS_UNSUPPORTED',
  0xa1: 'ERS_ENCRYPTION_INFO_UNSUPPORTED',
};
function validOID(node) {
  if (node?.tag !== 6) return false;
  try {
    oidText(node);
    return true;
  } catch {
    return false;
  }
}
function parseERS(raw) {
  const root = parseDER(raw),
    a = root.children;
  requireThat(
    root.tag === 48 &&
      a?.length >= 3 &&
      a.length <= 5 &&
      intValue(a[0]) === 1n &&
      a[1].tag === 48 &&
      a.at(-1).tag === 48,
    'ERS_STRUCTURE',
  );
  // version, digestAlgorithms, cryptoInfos [0] OPTIONAL, encryptionInfo [1] OPTIONAL,
  // archiveTimeStampSequence: optional fields appear once each, in tag order.
  const unsupported = [];
  let previousTag = -1;
  for (const field of a.slice(2, -1)) {
    requireThat(
      Object.hasOwn(unsupportedRecordFields, field.tag) &&
        field.tag > previousTag &&
        Array.isArray(field.children),
      'ERS_STRUCTURE',
    );
    previousTag = field.tag;
    if (field.tag === 0xa0)
      // CryptoInfos ::= SEQUENCE SIZE (1..MAX) OF Attribute, IMPLICIT [0];
      // Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF ANY }.
      requireThat(
        field.children.length > 0 &&
          field.children.every(
            (attribute) =>
              attribute.tag === 48 &&
              attribute.children?.length === 2 &&
              validOID(attribute.children[0]) &&
              attribute.children[1].tag === 0x31 &&
              Array.isArray(attribute.children[1].children),
          ),
        'ERS_CRYPTO_INFOS_STRUCTURE',
      );
    else
      // EncryptionInfo ::= SEQUENCE { encryptionInfoType OBJECT IDENTIFIER,
      //   encryptionInfoValue ANY DEFINED BY encryptionInfoType }, IMPLICIT [1].
      requireThat(
        field.children.length === 2 && validOID(field.children[0]),
        'ERS_ENCRYPTION_INFO_STRUCTURE',
      );
    unsupported.push(unsupportedRecordFields[field.tag]);
  }
  const algorithms = a[1].children.map((n) => {
    requireThat(
      n.tag === 48 && n.children?.length === 1 && n.children[0].tag === 6,
      'ERS_ALGORITHM_ENCODING',
    );
    return oidText(n.children[0]);
  });
  requireThat(
    algorithms.length > 0 &&
      new Set(algorithms).size === algorithms.length &&
      algorithms.every((a) => hashes[a]),
    'ERS_ALGORITHMS',
  );
  const chains = a.at(-1).children;
  requireThat(chains.length > 0 && chains.length <= 64, 'ERS_CHAIN_LIMIT');
  requireThat(
    chains.every((c) => c.tag === 48 && c.children.length > 0 && c.children.length <= 64),
    'ERS_STAMP_LIMIT',
  );
  return { algorithms, chains, unsupported };
}
const ersEncode = (algorithms, chains) =>
  seq(integer(1), seq(...algorithms.map(algID)), seq(...chains));
function atsParts(n) {
  const a = n.children;
  requireThat(n.tag === 48 && a?.length >= 1 && a.length <= 4, 'ERS_ATS_STRUCTURE');
  let hashOID,
    reduced,
    attributes = false,
    previousTag = -1;
  for (const x of a.slice(0, -1)) {
    requireThat(x.tag > previousTag, 'ERS_ATS_ORDER');
    previousTag = x.tag;
    if (x.tag === 0xa0) {
      requireThat(!hashOID, 'ERS_DUPLICATE_ALGORITHM');
      requireThat(x.children.length === 1 && x.children[0].tag === 6, 'ERS_ALGORITHM_ENCODING');
      hashOID = oidText(x.children[0]);
    } else if (x.tag === 0xa2) {
      requireThat(!reduced, 'ERS_DUPLICATE_TREE');
      requireThat(x.children.length > 0, 'ERS_TREE_STRUCTURE');
      reduced = x.children.map((s) => {
        requireThat(s.tag === 48 && s.children.length > 0, 'ERS_TREE_STRUCTURE');
        return s.children.map((o) => {
          requireThat(o.tag === 4, 'ERS_HASH_TYPE');
          return o.value;
        });
      });
    } else if (x.tag === 0xa1) {
      // attributes [1] Attributes OPTIONAL: grammatically checked, then reported UNSUPPORTED.
      requireThat(x.children?.length > 0 && x.children.every((v) => v.tag === 48),
        'ERS_ATTRIBUTES_STRUCTURE');
      attributes = true;
    } else requireThat(false, 'ERS_ATS_STRUCTURE');
  }
  const token = a.at(-1).raw;
  // RFC 4998 section 4.1: an omitted digestAlgorithm is the one of the timestamp token.
  hashOID ??= statedImprint(token)?.hashOID;
  return { hashOID, reduced, token, attributes };
}
// The encapsulated TSTInfo bytes, without authenticating the token.
function statedContent(token) {
  try {
    const root = parseDER(token),
      [type, wrapped] = root.children;
    if (
      root.tag !== 0x30 ||
      root.children.length !== 2 ||
      oidText(type) !== OID.signed ||
      wrapped.tag !== 0xa0 ||
      wrapped.children.length !== 1 ||
      wrapped.children[0].tag !== 0x30
    )
      return undefined;
    const encapsulated = wrapped.children[0].children[2],
      [contentType, content] = encapsulated.children;
    if (
      encapsulated.tag !== 0x30 ||
      encapsulated.children.length !== 2 ||
      oidText(contentType) !== OID.tstInfo ||
      content.tag !== 0xa0 ||
      content.children.length !== 1 ||
      content.children[0].tag !== 4
    )
      return undefined;
    return content.children[0].value;
  } catch {
    return undefined;
  }
}
// The message imprint that a token states, or undefined when its structure does not show one. No
// signature, certificate or profile is checked here: the value only selects the hash algorithm of
// an ArchiveTimeStamp that omits it, and the reading of a hash renewal. The verification of the
// token that follows compares both with the token again and decides the result.
function statedImprint(token) {
  try {
    // Only the messageImprint of the TSTInfo is read; its other fields decide nothing here.
    const stated = parseDER(statedContent(token)).children[2],
      hashOID = oidText(stated.children[0].children[0]),
      imprint = stated.children[1];
    if (!hashes[hashOID] || imprint.tag !== 4) return undefined;
    return { hashOID, imprint: imprint.value };
  } catch {
    return undefined;
  }
}
// Hash renewal input. RFC 4998 section 5.2 step 4 concatenates H(data) then H(S), and DER
// renewal generates that order. RFC 6283 section 4.2.2 item 6 sorts the two digests, and XMLERS
// renewal generates that order. Verification accepts either order in both encodings; both bind
// the same two digests. The sorted reading is tried first, and equal values report it.
const RENEWAL_ORDERS = ['sorted', 'data-then-chain'];
function renewalPairs(dataHash, sequenceHash) {
  return [[dataHash, sequenceHash].sort(Buffer.compare), [dataHash, sequenceHash]];
}
function renewedImprint(h, data, chains) {
  return h(Buffer.concat(renewalPairs(h(data), h(seq(...chains)))[1]));
}
// Hash-renewal readings, reported only when one renewal matched the data-then-chain reading.
const renewalOrderField = (orders) =>
  orders.includes(RENEWAL_ORDERS[1]) ? { renewalOrders: orders } : {};
export async function createERS(data, { tsa, hashOID = OID.sha512 }) {
  requireThat(hashes[hashOID], 'ERS_HASH');
  const token = await tsa(hashes[hashOID](data), hashOID);
  return ersEncode([hashOID], [seq(seq(der(0xa0, parseDER(algID(hashOID)).value), token))]);
}
export async function renewERS(raw, data, { tsa, hashRenewal = false, hashOID = OID.sha512 }) {
  const e = parseERS(raw),
    chains = e.chains.map((n) => n.raw),
    last = e.chains.at(-1).children.at(-1),
    lastParts = atsParts(last);
  const unsupported = [
    ...e.unsupported,
    ...(e.chains.some((chain) => chain.children.some((n) => atsParts(n).attributes))
      ? ['ERS_ATS_ATTRIBUTES_UNSUPPORTED'] : []),
  ];
  if (unsupported.length) throw new VerificationError(unsupported[0], 'UNSUPPORTED');
  let imprint;
  if (hashRenewal) {
    requireThat(hashes[hashOID], 'ERS_HASH');
    const h = hashes[hashOID];
    imprint = renewedImprint(h, data, chains);
    const token = await tsa(imprint, hashOID);
    chains.push(seq(seq(der(0xa0, parseDER(algID(hashOID)).value), token)));
  } else {
    hashOID = lastParts.hashOID;
    requireThat(hashes[hashOID], 'ERS_HASH');
    imprint = hashes[hashOID](lastParts.token);
    const token = await tsa(imprint, hashOID);
    chains[chains.length - 1] = seq(
      ...e.chains.at(-1).children.map((n) => n.raw),
      seq(der(0xa0, parseDER(algID(hashOID)).value), token),
    );
  }
  return ersEncode([...new Set([...e.algorithms, hashOID])], chains);
}
// Each archive timestamp covers the previous one's hash (RFC 4998 sections 5.1 and 5.3), so
// the structure orders them and overlapping accuracy intervals are consistent (RFC 3161
// section 2.4.2). Only a timestamp whose interval ends before the previous one begins
// contradicts that order. A token without accuracy is its exact genTime.
function orderInterval(record) {
  const at = BigInt(record.genTimeMicros),
    accuracy = BigInt(record.accuracyMicros ?? 0);
  return { lower: at - accuracy, upper: at + accuracy };
}
const contradictsOrder = (previous, next) =>
  previous !== undefined && orderInterval(next).upper < orderInterval(previous).lower;
function walkERS(raw, data, verifyToken) {
  const e = parseERS(raw);
  let previous, latest;
  const records = [],
    renewalOrders = [],
    unsupported = [...e.unsupported];
  const reduce = (reduced, h, start) => {
    let expected = start;
    for (const [index, level] of (reduced ?? []).entries()) {
      requireThat(
        level.every((x) => x.length === expected.length) &&
          (index > 0 || level.some((x) => equal(x, expected))),
        'ERS_TREE_MEMBERSHIP',
      );
      const sorted = [...level, ...(index > 0 ? [expected] : [])].sort(Buffer.compare);
      expected = sorted.length === 1 ? sorted[0] : h(Buffer.concat(sorted));
    }
    return expected;
  };
  for (let i = 0; i < e.chains.length; i++) {
    const chain = e.chains[i];
    let chainHash;
    for (let k = 0; k < chain.children.length; k++) {
      const a = atsParts(chain.children[k]),
        // A token that does not show its imprint fails its own verification below, which gives
        // the reason. Any listed algorithm leads there.
        hashOID = a.hashOID ?? chainHash ?? e.algorithms[0],
        h = hashes[hashOID];
      requireThat(
        h && e.algorithms.includes(hashOID) && (!chainHash || chainHash === hashOID),
        'ERS_HASH_CHANGE',
      );
      chainHash = hashOID;
      if (a.attributes && !unsupported.includes('ERS_ATS_ATTRIBUTES_UNSUPPORTED'))
        unsupported.push('ERS_ATS_ATTRIBUTES_UNSUPPORTED');
      let expected;
      if (k > 0) expected = reduce(a.reduced, h, h(atsParts(chain.children[k - 1]).token));
      else if (i === 0) expected = reduce(a.reduced, h, h(data));
      else {
        const sequenceHash = h(seq(...e.chains.slice(0, i).map((n) => n.raw))),
          // Without a stated imprint the sorted reading stands, and the token decides.
          imprint = statedImprint(a.token)?.imprint;
        const readings = renewalPairs(h(data), sequenceHash).map((pair, index) => {
          try {
            return [RENEWAL_ORDERS[index], reduce(a.reduced, h, h(Buffer.concat(pair)))];
          } catch {
            return [RENEWAL_ORDERS[index]];
          }
        });
        const [order, value] = readings.find(([, v]) => v && imprint && equal(v, imprint)) ?? [
          RENEWAL_ORDERS[0],
          reduce(a.reduced, h, h(Buffer.concat(renewalPairs(h(data), sequenceHash)[0]))),
        ];
        renewalOrders.push(order);
        expected = value;
      }
      latest = verifyToken(a.token, { imprint: expected, hashOID }, { chain: i, timestamp: k });
      requireThat(!latest || !contradictsOrder(previous, latest), 'ERS_TIME_ORDER');
      if (latest) previous = latest;
      records.push({ ...latest, chain: i, hashOID });
    }
  }
  return { chains: e.chains.length, records, unsupported, renewalOrders };
}
// The timestamps of one record whose tokens carry revocation records, by chain and position in the
// chain, both from zero. Only a CRL that lists the TSA is used. `field` is absent when no token
// carries any. `keep` lets an error that follows carry the list, for a caller that returns a result.
function carriedRevocation() {
  const places = new Map(),
    list = () => (places.size ? [...places.values()] : undefined);
  return {
    evaluate({ chain, timestamp }, token, action) {
      const key = chain + ':' + timestamp,
        note = (mark) =>
          mark ? places.set(key, { chain, timestamp, ...mark }) : places.delete(key);
      return notingRevocation(token, note, action);
    },
    field: () => (places.size ? { unevaluatedRevocation: list() } : {}),
    keep: (action) => markingFailure(list, action),
  };
}
const unsupportedFailures = (codes = []) =>
  codes.map((code) => new VerificationError(code, 'UNSUPPORTED'));
export function verifyERS(raw, data, trust) {
  return reportingFaults(undefined, (hold) => ersIntegrity(raw, data, trust, hold));
}
function ersIntegrity(raw, data, trust, hold) {
  const collected = { subsetFailures: [], layers: [], kept: [] },
    carried = carriedRevocation();
  const { chains, records, unsupported, renewalOrders } = walkERS(raw, data, (token, binding, place) =>
    carried.evaluate(place, token, () =>
      integrityLayer(token, { ...trust, ...binding }, collected, hold),
    ),
  );
  integrityFailures(collected, unsupported);
  return {
    chains,
    poeUpperBound: records.at(-1).poeUpperBound,
    integrity: 'VALID',
    preservation: 'NOT_EVALUATED',
    ...renewalOrderField(renewalOrders),
    ...carried.field(),
  };
}

/**
 * Authenticate only the original complete-data proof at its exact upper bound. What became known later,
 * a revocation of the TSA key included, is not in the result; verifyERSPreservation answers for a later
 * time.
 */
export function verifyERSOriginalProof(raw, data, policy, hold) {
  return evaluateERSOriginalProof(raw, data, policy, hold).result;
}

/**
 * verifyERSOriginalProof, also returning `countsAt(time)`: whether this first timestamp still
 * counts at a later time without any other layer. The time is before the end of its TSA
 * certificate, its `validUntil`, its `revokedAt`, the end of its hash algorithm and a revocation
 * that a CRL in the token shows by then, and a classical signature counts under the deadlines and
 * the coverage source of the relying party. `provenBy` and `firstFailure` are as for
 * evaluateERSPreservation, for the first timestamp alone.
 */
export function evaluateERSOriginalProof(raw, data, policy, hold) {
  const carried = carriedRevocation();
  return carried.keep(() =>
    reportingFaults(hold, (hold) => originalProof(raw, data, policy, carried, hold)),
  );
}

function originalProof(
  raw,
  data,
  { dataValidUntil, hashValidUntil, resolveTimestamp, classicalDeadlines, classicalCoverage },
  carried,
  hold,
) {
  const deadline = (value) => Number.isSafeInteger(value) && value > 0;
  requireThat(
    deadline(dataValidUntil) && hashValidUntil && typeof resolveTimestamp === 'function',
    'ERS_PRESERVATION_POLICY',
  );
  const s2 = classicalDeadlinePolicy({ classicalDeadlines, classicalCoverage });
  const parsed = parseERS(raw),
    first = parsed.chains[0].children[0],
    parts = atsParts(first);
  const resolve = (token) => {
    try {
      return resolveTimestamp(Buffer.from(token));
    } catch (error) {
      // A decision about the selected TSA stays. Whatever leaves the selection open is one reason.
      if (error instanceof VerificationError && ['INVALID', 'UNSUPPORTED'].includes(error.overall))
        throw error;
      throw new VerificationError('ERS_TSA_TRUST_UNAVAILABLE', 'INDETERMINATE', 'time');
    }
  };
  // This candidate only selects the evaluation instant. It is never exposed until
  // the selected TSA, original imprint, complete interval and status all pass.
  // Read it under the selected TSA so certReq=false and external profiles work.
  const selected = resolve(parts.token);
  if (!Buffer.isBuffer(selected?.certificate))
    throw new VerificationError('ERS_TSA_TRUST_REQUIRED', 'INDETERMINATE', 'time');
  const candidate = carried.evaluate({ chain: 0, timestamp: 0 }, parts.token, () =>
    timestampTokenInfo(parts.token, selected),
  );
  if (!Number.isFinite(candidate.poeUpperBound) || !Number.isFinite(candidate.accuracy))
    throw new VerificationError('ERS_ACCURACY_REQUIRED', 'INDETERMINATE', 'time');
  const P = candidate.poeUpperBound,
    failures = [],
    subsetFailures = [],
    layers = [];
  let countsAt;
  failures.push(...unsupportedFailures(parsed.unsupported));
  const { records, unsupported: firstUnsupported } = walkERS(
    ersEncode(parsed.algorithms, [seq(first.raw)]),
    data,
    (token, binding, place) => {
      const trust = resolve(token);
      if (!(
        trust?.certificate &&
        trust.issuerKey &&
        typeof trust.policy === 'string' &&
        trust.policy.length > 0 &&
        deadline(trust.validUntil) &&
        typeof trust.status === 'function'
      ))
        throw new VerificationError('ERS_TSA_TRUST_REQUIRED', 'INDETERMINATE', 'time');
      const info = carried.evaluate(place, token, () =>
        timestampLayer(
          token,
          { ...trust, ...binding, at: P, maxFutureSkew: 0 },
          { subsetFailures, layers, known: { policy: s2 } },
          hold,
        ),
      );
      const cert = parseCertificate(trust.certificate, { deferUnsupported: true }),
        [{ revocation }] = layers,
        { failure: revoked } = revocation();
      requireThat(
        info.poeUpperBound === P &&
          info.accuracy >= 0 &&
          info.poeLowerBound >= cert.notBefore &&
          P < cert.notAfter,
        'ERS_TIMESTAMP_INTERVAL',
      );
      const query = timestampStatusQuery(trust.certificate, info, token, P);
      layers[0].status = statusSource(trust.status, query, 'ERS_TSA_STATUS', {
        notBefore: cert.notBefore,
        postQuantumSubset: trust.postQuantumSubset,
      });
      const refused = layers[0].status.atBound();
      if (refused) failures.push(refused);
      if (revoked) failures.push(revoked);
      const validUntil = Math.min(cert.notAfter, trust.validUntil, trust.revokedAt ?? Infinity);
      for (const [condition, code] of [
        [P < validUntil, 'ERS_TIMESTAMP_LIFETIME'],
        [P < dataValidUntil, 'ERS_INITIAL_PROOF_LATE'],
      ])
        if (!condition) failures.push(new ProtocolError(code));
      if (!deadline(hashValidUntil[binding.hashOID]))
        failures.push(new VerificationError('ERS_HASH_LIFETIME_REQUIRED', 'INDETERMINATE', 'time'));
      else if (!(P < hashValidUntil[binding.hashOID]))
        failures.push(new ProtocolError('ERS_HASH_EXPIRED'));
      // S2 at the evaluation instant P. Only the original layer is evaluated here, so a
      // classical TSA has no covering layer and only the relying party's coverage source
      // can show that the token existed before its algorithm deadline.
      const original = {
        algorithm: classicalKeyAlgorithm(cert.publicKey),
        role: 'ERS_TIMESTAMP',
        signature: () => cmsSignatureValue(token),
        certificate: trust.certificate,
      };
      const unsupportedAlgorithm = cert.keyFailure ?? classicalAlgorithmFailure([original]);
      if (unsupportedAlgorithm) failures.push(unsupportedAlgorithm);
      else if (!classicalSignatureCounts(original, { at: P, policy: s2 }))
        failures.push(new VerificationError('CLASSICAL_DEADLINE_NO_POE', 'INDETERMINATE', 'time'));
      countsAt = (time) => {
        // A CRL in the token can have been issued after P.
        const { failure, revokedAt } = revocation({ at: time });
        return (
          !failure &&
          time < Math.min(validUntil, revokedAt) &&
          time < hashValidUntil[binding.hashOID] &&
          classicalSignatureCounts(original, { at: time, policy: s2 })
        );
      };
      return info;
    },
  );
  failures.push(
    ...unsupportedFailures(firstUnsupported.filter((code) => !parsed.unsupported.includes(code))),
    ...subsetFailures,
  );
  for (const overall of ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']) {
    const failure = failures.find((error) => verificationOutcome(error).overall === overall);
    if (failure) throw failure;
  }
  const result = {
    integrity: 'VALID',
    proofOfExistenceUpperBound: records[0].poeUpperBound,
    verifiedAt: P,
    preservation: 'ORIGINAL_PROOF_ONLY',
    ...carried.field(),
  };
  return { result, countsAt, ...atAnotherTime(layers) };
}

/** Evaluate preservation under externally supplied authority and security lifetimes. */
export function verifyERSPreservation(raw, data, policy, hold) {
  return verifyPreservation(walkERS, raw, data, policy, hold).result;
}

/**
 * verifyERSPreservation, also returning `postQuantumCoverMicros`: the earliest exact upper
 * bound, in integer microseconds, among the layers whose TSA key is ML-DSA-65 or ML-DSA-87 and
 * that are inside the selected profile, and that prove something, see judgedLayers. Every layer
 * covers the data, so that bound is post-quantum proof of existence of the data and of every
 * signature value inside it. It is undefined when no such layer exists. Also returned are
 * the functions of atAnotherTime. `doubts` has what is known outside the record about the keys,
 * see judgedLayers. `registered` is a list that gets what each layer tells about its key, also
 * when the record fails.
 */
export function evaluateERSPreservation(raw, data, policy, hold, doubts, registered) {
  return verifyPreservation(walkERS, raw, data, policy, hold, doubts, registered);
}

/** The result of evaluateERSPreservation, when something proves the data. */
export function requireProof(result) {
  if (result.proofOfExistenceUpperBound < Infinity) return result;
  return markingFailure(
    () => result.unevaluatedRevocation,
    () => {
      throw new VerificationError('TSA_REVOKED_NO_POE', 'INDETERMINATE', 'time');
    },
  );
}

function verifyPreservation(walk, raw, data, policy, hold, doubts, registered) {
  const carried = carriedRevocation();
  return carried.keep(() =>
    reportingFaults(hold, (hold) =>
      preservationResult(walk, raw, data, policy, carried, hold, doubts, registered),
    ),
  );
}

// The hash of a chain has to last until the first timestamp of the next chain, or until `at` in the
// last one, whatever the refused layers show. When that first timestamp is refused, its time is
// unknown, but it covers the ones before it and is not from before them.
function checkHashRenewals(records, layers, { at, hashValidUntil }) {
  let earliest = 0n;
  for (const [index, { chain, hashOID, genTimeMicros, accuracyMicros }] of records.entries()) {
    if (!layers[index].kept) {
      const from = BigInt(genTimeMicros) - BigInt(accuracyMicros);
      if (from > earliest) earliest = from;
    }
    const next = records[index + 1];
    if (next?.chain === chain) continue;
    const needed = !next
        ? BigInt(untilMicros(at))
        : layers[index + 1].kept
          ? earliest
          : BigInt(next.genTimeMicros) + BigInt(next.accuracyMicros),
      until = Object.hasOwn(hashValidUntil, hashOID) ? untilMicros(hashValidUntil[hashOID]) : null;
    // A lifetime that is not given or is no time is missing, which the runs report.
    if (until > 0) requireThat(needed < BigInt(until), 'ERS_HASH_RENEWAL_LATE');
  }
}

// The component receives exact bounds for each continuous run of admitted layers.
function checkPreservationRuns(records, layers, revocation, policy, failures) {
  const { at, dataValidUntil, hashValidUntil } = policy;
  const deadlines = typeof hashValidUntil === 'object' && !Array.isArray(hashValidUntil)
    ? Object.fromEntries(Object.entries(hashValidUntil).map(([oid, until]) => [oid, untilMicros(until)]))
    : hashValidUntil;
  for (let start = 0; start < records.length;) {
    if (layers[start].kept) {
      start++;
      continue;
    }
    let end = start + 1;
    while (end < records.length && !layers[end].kept) end++;
    const firstChain = records[start].chain,
      run = records.slice(start, end).map((r, index) => {
        const layer = layers[start + index],
          { revokedAt, doubted } = revocation.get(layer);
        return {
          chain: r.chain - firstChain,
          hashOID: r.hashOID,
          genTimeMicros: r.genTimeMicros,
          accuracyMicros: r.accuracyMicros,
          poeUpperBoundMicros: (BigInt(r.genTimeMicros) + BigInt(r.accuracyMicros)).toString(),
          validUntilMicros: untilMicros(Math.min(r.validUntil, doubted && !layer.hasKey ? Infinity : revokedAt)),
        };
      });
    const last = run.at(-1);
    let atMicros = untilMicros(at), hashValidUntilMicros = deadlines;
    if (end < records.length) {
      atMicros = last.poeUpperBoundMicros;
      // A preceding interval can end later than the last interval of the run.
      for (const { poeUpperBoundMicros } of run)
        if (BigInt(poeUpperBoundMicros) > BigInt(atMicros)) atMicros = poeUpperBoundMicros;
      const openEnd = (BigInt(atMicros) + 1n).toString();
      if (last.validUntilMicros !== null && BigInt(last.validUntilMicros) > BigInt(last.poeUpperBoundMicros))
        last.validUntilMicros = openEnd;
      // The next hash renewal is unknown. Keep the requirement for an assessed hash lifetime.
      if (typeof deadlines === 'object' && !Array.isArray(deadlines)) {
        const hashEnd = deadlines[last.hashOID];
        hashValidUntilMicros = { ...deadlines, ':open-chain': hashEnd && BigInt(hashEnd) > 0n ? openEnd : hashEnd };
        for (const fact of run)
          if (fact.chain === last.chain) fact.hashOID = ':open-chain';
      }
    }
    const assess = (hashes) =>
      assertPreservationLifetimesMicros(run, {
        atMicros,
        dataValidUntilMicros: start === 0
          ? untilMicros(dataValidUntil)
          : (BigInt(run[0].poeUpperBoundMicros) + 1n).toString(),
        hashValidUntilMicros: hashes,
      }, (code) => requireThat(false, code));
    try {
      assess(hashValidUntilMicros);
    } catch (error) {
      if (error.code !== 'ERS_HASH_LIFETIME_REQUIRED') throw error;
      // The lifetimes that are known are checked with the unknown ones open, because one of them
      // can have ended already.
      const open = (run.reduce((latest, { poeUpperBoundMicros: upper }) =>
        BigInt(upper) > latest ? BigInt(upper) : latest, BigInt(atMicros)) + 1n).toString();
      assess(Object.fromEntries(run.map(({ hashOID }) => {
        const until = Object.hasOwn(hashValidUntilMicros, hashOID) ? hashValidUntilMicros[hashOID] : undefined;
        return [hashOID, until && BigInt(until) > 0n ? until : open];
      })));
      failures.push(new VerificationError(error.code, 'INDETERMINATE', 'time'));
    }
    start = end;
  }
}

function preservationResult(
  walk,
  raw,
  data,
  { at, dataValidUntil, hashValidUntil, resolveTimestamp, classicalDeadlines, classicalCoverage },
  carried,
  hold,
  doubts,
  registered,
) {
  const deadline = (v) => Number.isSafeInteger(v) && v > 0;
  requireThat(
    Number.isSafeInteger(at) &&
      at >= 0 &&
      deadline(dataValidUntil) &&
      hashValidUntil &&
      typeof resolveTimestamp === 'function',
    'ERS_PRESERVATION_POLICY',
  );
  const s2 = classicalDeadlinePolicy({ classicalDeadlines, classicalCoverage });
  const failures = [],
    layers = [],
    admitted = [],
    refusedSources = [];
  let verified,
    judgement,
    walked = false;
  try {
    const verifyLayer = (token, binding, place, layer) => {
      const trust = (layer.trust = resolveTimestamp(Buffer.from(token)));
      if (!(
        trust?.certificate &&
          trust.issuerKey &&
          typeof trust.policy === 'string' &&
          trust.policy.length > 0 &&
          deadline(trust.validUntil) &&
          typeof trust.status === 'function'
      ))
        throw new VerificationError('ERS_TSA_TRUST_REQUIRED', 'INDETERMINATE', 'time');
      const read = () => {
        const { info, subsetFailure, profileFailure, revocation } = carried.evaluate(
            place,
            token,
            () =>
              evaluateTimestampToken(
                token,
                { ...trust, ...binding, at, maxFutureSkew: 0 },
                { collectProfileFailure: true, known: { policy: s2 } },
                hold,
              ),
          ),
          cert = parseCertificate(trust.certificate, { deferUnsupported: true });
        layer.profileFailure = cert.keyFailure ?? profileFailure;
        if (!(Number.isFinite(info.accuracy) && info.accuracy >= 0 && Number.isFinite(info.poeUpperBound)))
          throw new VerificationError('ERS_ACCURACY_REQUIRED', 'INDETERMINATE', 'time');
        Object.assign(layer, revocableLayer(info, cert.publicKey, profileFailure, revocation));
        layer.classical = subsetFailure;
        requireThat(
          info.poeLowerBound >= cert.notBefore &&
            info.poeUpperBound < cert.notAfter &&
            info.poeUpperBound <= at,
          'ERS_TIMESTAMP_INTERVAL',
        );
        return { info, cert, subsetFailure, profileFailure };
      };
      let evaluated;
      try {
        evaluated = read();
      } catch (error) {
        const sources = toldByRefused(token, trust, s2, at);
        registered?.push(...sources);
        if (verificationOutcome(error).overall !== 'INVALID') refusedSources.push(...sources);
        throw error;
      }
      const { info, cert, subsetFailure, profileFailure } = evaluated,
        query = timestampStatusQuery(trust.certificate, info, token, at);
      layer.status = statusSource(trust.status, query, 'ERS_TSA_STATUS', {
        notBefore: cert.notBefore,
        postQuantumSubset: trust.postQuantumSubset,
      });
      admitted.push(layer);
      registered?.push(toldByLayer(admitted, layer, cert.publicKey));
      // Continue checking the remaining signed tokens and protection intervals.
      // Missing status cannot conceal an independently provable invalid record.
      const refused = layer.status.atBound();
      if (refused) failures.push(refused);
      const validUntil = Math.min(cert.notAfter, trust.validUntil, trust.revokedAt ?? Infinity);
      requireThat(info.poeUpperBound < validUntil, 'ERS_TIMESTAMP_LIFETIME');
      // A layer under the subset whose TSA key is ML-DSA-65 or ML-DSA-87 and that is inside
      // the selected profile covers every earlier layer at its own upper bound.
      layer.postQuantum =
        !subsetFailure &&
        !profileFailure &&
        trust.postQuantumSubset === POST_QUANTUM_SUBSET &&
        postQuantumSubsetKey(cert.publicKey);
      // S2 inputs.
      layer.algorithm = classicalKeyAlgorithm(cert.publicKey);
      layer.signature = () => cmsSignatureValue(token);
      layer.certificate = trust.certificate;
      return { ...info, validUntil };
    };
    verified = walk(raw, data, (token, binding, place) => {
      const layer = {};
      layers.push(layer);
      return retainTimestamp(
        token,
        layer,
        () => verifyLayer(token, binding, place, layer),
        () => layer.trust,
      );
    });
    walked = true;
    // Coverage by a later layer can be what makes a CRL count. Its reason comes before the one of
    // the lifetimes.
    judgement = judgedLayers(admitted, { doubts: [...(doubts ?? []), ...refusedSources], knowledgeTime: at });
    const [revoked] = failuresWith(
      'INVALID',
      judgement.judged.map(({ failure }) => failure),
    );
    if (revoked) throw revoked;
    // A direct revocation was checked above. A key in doubt that cannot be read
    // has no proven time interval to shorten by its revocation deadline.
    const revocation = new Map(admitted.map((layer, index) => [layer, judgement.judged[index]]));
    checkPreservationRuns(verified.records, layers, revocation, {
      at, dataValidUntil, hashValidUntil,
    }, failures);
    checkHashRenewals(verified.records, layers, { at, hashValidUntil });
    failures.push(...unsupportedFailures(verified.unsupported));
  } catch (error) {
    const missing =
      error instanceof ProtocolError &&
      error.code === 'ERS_HASH_LIFETIME_REQUIRED';
    failures.unshift(missing ? new VerificationError(error.code, 'INDETERMINATE', 'time') : error);
  }
  const { judged, proves, existedBy } =
      judgement ??
      judgedLayers(
        admitted,
        { doubts, knowledgeTime: at },
      ),
    shown = judged.map(({ failure }) => failure);
  failures.push(...(walked ? shown.filter(Boolean) : failuresWith('INVALID', shown)));
  // A classical layer that a later post-quantum layer covers does not fail the preservation
  // result. The record's existence is then proven at the earliest upper bound T_r among the
  // covering layers after the last classical layer: every later layer is post-quantum, and the
  // lifetime rule chains them. A later kept layer leaves coverage undetermined. A layer under
  // a key in doubt covers nothing unless it is proven itself.
  const covered = earliestFrom(layers, (layer) =>
      layer.postQuantum && proves.has(layer) ? layer.poeUpperBound : undefined,
    ),
    coveredAt = (index) => covered[index + 1],
    lastKept = layers.findLastIndex((layer) => layer.kept);
  for (const [index, layer] of layers.entries()) {
    if (layer.profileFailure) failures.push(layer.profileFailure);
    const undetermined = index < lastKept || (!walked && index < layers.length - 1);
    if (layer.classical && !undetermined && coveredAt(index) === undefined)
      failures.push(layer.classical);
  }
  // S2 at the validation time `at`: a classical layer counts only if a later post-quantum
  // layer, which covers its signature value, has an exact upper bound before the deadline, or
  // the relying party's coverage source shows one. The cover is the earliest exact bound among
  // all later post-quantum layers. Evaluated once the walk has completed.
  const postQuantumCovers = earliestFrom(layers, (layer) =>
      proves.has(layer) ? layer.postQuantumCover : undefined,
    ),
    postQuantumCover = (index) => postQuantumCovers[index + 1];
  const unsupportedAlgorithm = walked ? classicalAlgorithmFailure(admitted) : undefined;
  if (unsupportedAlgorithm) failures.push(unsupportedAlgorithm);
  else if (
    walked &&
    !layers.every((layer, index) =>
      layer.kept || index < lastKept || classicalSignatureCounts(
        {
          algorithm: layer.algorithm,
          role: 'ERS_TIMESTAMP',
          signature: layer.signature,
          certificate: layer.certificate,
          cover: postQuantumCover(index),
        },
        { at, policy: s2 },
      ),
    )
  )
    failures.push(new VerificationError('CLASSICAL_DEADLINE_NO_POE', 'INDETERMINATE', 'time'));
  failures.unshift(...layers.flatMap(({ kept }) => kept ? [kept] : []));
  // By position: resolveTimestamp can raise a value such as null.
  for (const overall of ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']) {
    const index = failures.findIndex((error) => verificationOutcome(error).overall === overall);
    if (index >= 0) throw failures[index];
  }
  const { chains, records } = verified,
    lastClassical = layers.findLastIndex((layer) => layer.classical);
  // With no classical layer every verified layer counts, and each covers the data under RFC
  // 4998 section 5.3. Accuracy intervals may overlap, so a renewal can carry an earlier upper
  // bound than the first layer; the earliest bound is the one proven. When a CRL outside the record
  // puts every key in doubt, nothing is, and the bound is Infinity: see requireProof.
  const result = {
    chains,
    timestamps: records.length,
    integrity: 'VALID',
    preservation: 'VALID',
    proofOfExistenceUpperBound: lastClassical < 0 ? existedBy : coveredAt(lastClassical),
    latestRenewalUpperBound: records.at(-1).poeUpperBound,
    verifiedAt: at,
    ...renewalOrderField(verified.renewalOrders),
    ...carried.field(),
  };
  return {
    result,
    postQuantumCoverMicros: postQuantumCover(-1),
    ...atAnotherTime(layers),
  };
}

const XMLNS = 'urn:ietf:params:xml:ns:ers',
  C14N = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315',
  XMLHASH = {
    [OID.sha256]: 'http://www.w3.org/2001/04/xmlenc#sha256',
    [OID.sha512]: 'http://www.w3.org/2001/04/xmlenc#sha512',
  };
function xmlDocument(xml) {
  requireThat(
    typeof xml === 'string' && xml.length <= 16 * 1024 * 1024 && !/<!DOCTYPE|<!ENTITY/i.test(xml),
    'XML_EXTERNAL_ENTITY_OR_SIZE',
  );
  const errors = [];
  const d = new DOMParser({ onError: (_level, message) => errors.push(message) }).parseFromString(
    xml,
    'application/xml',
  );
  requireThat(!errors.length && d.documentElement.namespaceURI === XMLNS, 'XML_PARSE_OR_NAMESPACE');
  // Canonical XML 1.0 section 2.1 also forbids unused relative namespace declarations.
  for (const node of Array.from(d.getElementsByTagName('*')))
    for (const attribute of Array.from(node.attributes))
      if (attribute.namespaceURI === 'http://www.w3.org/2000/xmlns/' && attribute.value)
        requireThat(/^[A-Za-z][A-Za-z0-9+.-]*:/.test(attribute.value), 'XMLERS_RELATIVE_NAMESPACE');
  return d;
}
// xs:base64Binary with its padding (RFC 6283 sections 3.1.2 and 3.1.3). White space can break the
// text into lines. Buffer.from alone ignores every other character.
function base64Text(node) {
  const text = node.textContent.replace(/[ \t\r\n]/g, ''),
    value = Buffer.from(text, 'base64');
  requireThat(value.toString('base64') === text, 'XMLERS_BASE64');
  return value;
}
const children = (node) => Array.from(node.childNodes).filter((n) => n.nodeType === 1);
function child(node, name) {
  const matches = children(node).filter((n) => n.namespaceURI === XMLNS && n.localName === name);
  requireThat(matches.length === 1, 'XML_CARDINALITY_' + name);
  return matches[0];
}
function canonical(node) {
  const copy = node.cloneNode(true);
  copy.setAttribute('xmlns', XMLNS);
  return Buffer.from(new C14nCanonicalization().process(copy, {}));
}
function tokenXML(token) {
  const encoded = token.toString('base64');
  return `<TimeStamp><TimeStampToken Type="RFC3161">${encoded}</TimeStampToken></TimeStamp>`;
}
function atsXML(token, order, tree = '') {
  return `<ArchiveTimeStamp Order="${order}">${tree}${tokenXML(token)}</ArchiveTimeStamp>`;
}
function chainXML(content, order, hashOID) {
  return (
    `<ArchiveTimeStampChain Order="${order}"><DigestMethod Algorithm="${XMLHASH[hashOID]}"/>` +
    `<CanonicalizationMethod Algorithm="${C14N}"/>${content}</ArchiveTimeStampChain>`
  );
}
export async function createXMLERS(data, { tsa, hashOID = OID.sha512 }) {
  requireThat(hashes[hashOID], 'XMLERS_HASH');
  const token = await tsa(hashes[hashOID](data), hashOID);
  const chain = chainXML(atsXML(token, 1), 1, hashOID);
  return (
    `<EvidenceRecord xmlns="${XMLNS}" Version="1.0">` +
    `<ArchiveTimeStampSequence>${chain}</ArchiveTimeStampSequence></EvidenceRecord>`
  );
}
export async function renewXMLERS(xml, data, { tsa, hashRenewal = false, hashOID = OID.sha512 }) {
  const doc = xmlDocument(xml),
    sequence = child(doc.documentElement, 'ArchiveTimeStampSequence'),
    chains = children(sequence),
    last = chains.at(-1),
    stamps = children(last).filter((n) => n.localName === 'ArchiveTimeStamp');
  let addition;
  if (hashRenewal) {
    const h = hashes[hashOID];
    requireThat(h, 'XMLERS_HASH');
    const values = renewalPairs(h(data), h(canonical(sequence)))[0],
      imprint = h(Buffer.concat(values)),
      token = await tsa(imprint, hashOID),
      digests = values.map((v) => `<DigestValue>${v.toString('base64')}</DigestValue>`).join(''),
      tree = `<HashTree><Sequence Order="1">${digests}</Sequence></HashTree>`;
    addition = chainXML(atsXML(token, 1, tree), chains.length + 1, hashOID);
    const fragment = xmlDocument(`<EvidenceRecord xmlns="${XMLNS}">${addition}</EvidenceRecord>`);
    sequence.appendChild(doc.importNode(fragment.documentElement.firstChild, true));
  } else {
    const uri = child(last, 'DigestMethod').getAttribute('Algorithm');
    hashOID = Object.keys(XMLHASH).find((k) => XMLHASH[k] === uri);
    requireThat(hashOID, 'XMLERS_HASH');
    const token = await tsa(hashes[hashOID](canonical(child(stamps.at(-1), 'TimeStamp'))), hashOID),
      fragment = xmlDocument(
        `<EvidenceRecord xmlns="${XMLNS}">${atsXML(token, stamps.length + 1)}</EvidenceRecord>`,
      );
    last.appendChild(doc.importNode(fragment.documentElement.firstChild, true));
  }
  return doc.toString();
}
function walkXMLERS(xml, data, verifyToken) {
  const doc = xmlDocument(xml),
    root = doc.documentElement;
  requireThat(
    Array.from(root.getElementsByTagName('*')).every((node) => node.namespaceURI === XMLNS),
    'XMLERS_NAMESPACE',
  );
  requireThat(
    root.localName === 'EvidenceRecord' &&
      root.getAttribute('Version') === '1.0' &&
      children(root).length === 1,
    'XMLERS_STRUCTURE',
  );
  const sequence = child(root, 'ArchiveTimeStampSequence'),
    chains = children(sequence);
  requireThat(chains.length > 0 && chains.length <= 64, 'XMLERS_LIMIT');
  let latest, previous;
  const records = [],
    renewalOrders = [];
  for (let i = 0; i < chains.length; i++) {
    const chain = chains[i];
    requireThat(
      chain.localName === 'ArchiveTimeStampChain' && chain.getAttribute('Order') === String(i + 1),
      'XMLERS_ORDER',
    );
    const hashOID = Object.keys(XMLHASH).find(
      (k) => XMLHASH[k] === child(chain, 'DigestMethod').getAttribute('Algorithm'),
    );
    requireThat(
      hashOID && child(chain, 'CanonicalizationMethod').getAttribute('Algorithm') === C14N,
      'XMLERS_ALGORITHM',
    );
    const h = hashes[hashOID],
      stamps = children(chain).filter((n) => n.localName === 'ArchiveTimeStamp');
    requireThat(stamps.length <= 64, 'XMLERS_STAMP_LIMIT');
    requireThat(
      stamps.length > 0 && children(chain).length === stamps.length + 2,
      'XMLERS_CHILDREN',
    );
    for (let j = 0; j < stamps.length; j++) {
      const ats = stamps[j];
      requireThat(ats.getAttribute('Order') === String(j + 1), 'XMLERS_ORDER');
      let expected,
        required = [];
      if (j > 0) expected = h(canonical(child(stamps[j - 1], 'TimeStamp')));
      else if (i === 0) expected = h(data);
      else {
        // Profile rule: the renewal input is the sequence holding every child node,
        // character data included, that precedes this chain in document order. The
        // renewer appends after the last existing node, so this is the sequence it hashed.
        const preceding = sequence.cloneNode(false);
        for (const node of Array.from(sequence.childNodes)) {
          if (node === chain) break;
          preceding.appendChild(node.cloneNode(true));
        }
        // The first HashTree level lists the pair in the order that was hashed: sorted, or
        // H(data) then H(sequence). Equal listings select the sorted reading.
        required = renewalPairs(h(data), h(canonical(preceding)));
        expected = h(Buffer.concat(required[0]));
      }
      const trees = children(ats).filter((n) => n.localName === 'HashTree');
      requireThat(
        trees.length <= 1 && children(ats).length === 1 + trees.length,
        'XMLERS_ATS_CHILDREN',
      );
      if (trees.length) {
        const levels = children(trees[0]);
        requireThat(levels.length > 0, 'XMLERS_TREE_STRUCTURE');
        for (let n = 0; n < levels.length; n++) {
          const level = levels[n];
          requireThat(
            level.localName === 'Sequence' && level.getAttribute('Order') === String(n + 1),
            'XMLERS_TREE_ORDER',
          );
          const values = children(level).map((v) => {
            requireThat(v.localName === 'DigestValue', 'XMLERS_DIGEST');
            return base64Text(v);
          });
          requireThat(
            values.length > 0 && values.every((v) => v.length === h(Buffer.alloc(0)).length),
            'XMLERS_DIGEST_LENGTH',
          );
          if (i > 0 && j === 0 && n === 0) {
            const index = required.findIndex(
              (pair) => values.length === 2 && values.every((v, k) => equal(v, pair[k])),
            );
            requireThat(index >= 0, 'XMLERS_RENEWAL_DATA');
            renewalOrders.push(RENEWAL_ORDERS[index]);
            expected = h(Buffer.concat(required[index]));
            continue;
          }
          requireThat(
            values.some((v) => equal(v, expected)),
            'XMLERS_TREE_MEMBERSHIP',
          );
          expected =
            values.length === 1 ? values[0] : h(Buffer.concat([...values].sort(Buffer.compare)));
        }
      } else requireThat(!required.length, 'XMLERS_RENEWAL_TREE');
      const timeStamp = child(ats, 'TimeStamp'),
        token = child(timeStamp, 'TimeStampToken');
      requireThat(
        token.getAttribute('Type') === 'RFC3161' &&
          children(timeStamp).length === 1 &&
          children(token).length === 0,
        'XMLERS_TIMESTAMP',
      );
      latest = verifyToken(
        base64Text(token),
        { imprint: expected, hashOID },
        { chain: i, timestamp: j },
      );
      requireThat(!latest || !contradictsOrder(previous, latest), 'XMLERS_TIME_ORDER');
      if (latest) previous = latest;
      records.push({ ...latest, chain: i, hashOID });
    }
  }
  return { chains: chains.length, records, renewalOrders };
}

export function verifyXMLERS(xml, data, trust) {
  return reportingFaults(undefined, (hold) => xmlersIntegrity(xml, data, trust, hold));
}
function xmlersIntegrity(xml, data, trust, hold) {
  const collected = { subsetFailures: [], layers: [], kept: [] },
    carried = carriedRevocation();
  const { chains, records, renewalOrders } = walkXMLERS(xml, data, (token, binding, place) =>
    carried.evaluate(place, token, () =>
      integrityLayer(token, { ...trust, ...binding }, collected, hold),
    ),
  );
  integrityFailures(collected);
  return {
    chains,
    poeUpperBound: records.at(-1).poeUpperBound,
    integrity: 'VALID',
    preservation: 'NOT_EVALUATED',
    ...renewalOrderField(renewalOrders),
    ...carried.field(),
  };
}

/** Apply the same external preservation policy to the selected XMLERS encoding. */
export function verifyXMLERSPreservation(xml, data, policy) {
  return verifyPreservation(walkXMLERS, xml, data, policy).result;
}
