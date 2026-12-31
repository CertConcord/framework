import { types } from 'node:util';
import { createPublicKey } from 'node:crypto';
import { ProtocolError, requireThat, now, equal, H, D, sign, verify, b64u, keyID, publicFromDER } from './core.mjs';
import { signCMS } from './pki.mjs';
import { readControl } from './state.mjs';
import { requireAuthority } from './authority-history.mjs';
import {
  coverInterval,
  treeHash,
  cosignedMessage,
  requireRecognizedLogEntry,
  requireScopeHash,
  requireMTCCosignerKey,
  requireMTCCosignerKeys,
  logEntryNotAfter,
  mtcLandmarkIDs,
  requireAppliedCosignerRules,
} from './mtc.mjs';
import { landmarkRelativeCertificate } from './transparency.mjs';

function parseLandmarkSequence(text, { at = now(), maxActive = 1024 } = {}) {
  requireThat(Number.isSafeInteger(maxActive) && maxActive > 0, 'LANDMARK_COUNT');
  requireLandmarkTime(at);
  requireThat(
    typeof text === 'string' &&
      text.length <= 128 * 1024 &&
      // Each number has at most 20 digits before any BigInt conversion.
      /^(0|[1-9][0-9]{0,19})\n(?:(0|[1-9][0-9]{0,19}) (0|[1-9][0-9]{0,19})\n)+$/.test(text),
    'LANDMARK_TEXT',
  );
  const lines = text.trimEnd().split('\n'),
    latest = BigInt(lines.shift());
  requireThat(
    latest < 1n << 48n &&
      BigInt(lines.length) <= latest + 1n,
    'LANDMARK_COUNT',
  );
  const values = lines.map((l, i) => {
    const [size, expiry] = l.split(' ').map(BigInt);
    requireThat(size < 1n << 48n && expiry <= BigInt(Number.MAX_SAFE_INTEGER), 'LANDMARK_RANGE');
    return { number: latest - BigInt(i), size, expiry };
  });
  for (let i = 0; i < values.length; i++) {
    const v = values[i],
      next = values[i + 1];
    if (v.number === 0n) requireThat(v.size === 0n && v.expiry === 0n, 'LANDMARK_GENESIS');
    if (next) requireThat(v.size > next.size && v.expiry >= next.expiry, 'LANDMARK_ORDER');
  }
  // C2SP mtc-tlog v0.2.0 "Landmarks" (the format MTC -08 section 6.4.3 carried): the
  // document needs at least one expiration time before the current time. A decoder processes only the prefix that ends at the first expired line;
  // landmarks that expired after publication follow it. An expiry equal to `at` is active.
  // MTC -09 section 6.4.1: landmark zero is never active, so it always ends the prefix,
  // even at time 0 when its zero expiry is not yet in the past.
  const end = values.findIndex((v) => v.number === 0n || !active(v.expiry, at));
  requireThat(end >= 0, 'LANDMARK_EXPIRED_PREDECESSOR');
  const all = values.slice(0, end + 1);
  // Retain the oldest bounded active prefix and its expired predecessor. The signed
  // text is still parsed and ordered in full before the newest overflow is ignored.
  return { all, selected: all.slice(Math.max(0, end - maxActive)) };
}
export function parseLandmarks(text, options) {
  return parseLandmarkSequence(text, options).selected;
}
// Landmark expiries are safe integer seconds; at may be between two such seconds.
const requireLandmarkTime = (at) => requireThat(
  typeof at === 'number' && Number.isFinite(at) && at >= 0 && at <= Number.MAX_SAFE_INTEGER,
  'LANDMARK_TIME',
);
// A landmark is active through its exact integer-second expiration instant.
const active = (expiry, at) => Number(expiry) >= at;

const requireCoveredExpiry = (entries, expiry) => {
  for (const entry of entries) {
    const notAfter = logEntryNotAfter(entry);
    requireThat(notAfter === undefined || notAfter <= expiry, 'LANDMARK_EXPIRY');
  }
};

// The identifier and the key of each mirror, read once. A store refuses a distribution in which
// two mirrors, or a mirror and the CA, share one of them.
function mirrorKeys(mirrors, caID, caPublicKey) {
  requireThat(typeof mirrors?.[Symbol.iterator] === 'function', 'LANDMARK_MIRROR');
  const used = new Set([caID, b64u(keyID(caPublicKey))]);
  return Array.from(mirrors, (mirror) => {
    const id = mirror?.id, publicKey = mirror?.publicKey;
    requireThat(typeof id === 'string' && publicKey?.type === 'public' &&
      typeof mirror.cosignSubtree === 'function', 'LANDMARK_MIRROR');
    requireMTCCosignerKey(publicKey);
    for (const value of [id, b64u(keyID(publicKey))]) {
      requireThat(!used.has(value), 'LANDMARK_KEY_INDEPENDENCE');
      used.add(value);
    }
    return { mirror, id, publicKey };
  });
}
function requireMirrorCosignature(result, { id, publicKey }, context) {
  const signature = result?.signature;
  if (result?.cosignerID === id && types.isUint8Array(signature) &&
    verify(cosignedMessage({ ...context, cosignerID: id }), signature, publicKey))
    return { cosignerID: id, signature: Buffer.from(signature) };
  throw Object.assign(new ProtocolError('LANDMARK_MIRROR_COSIGNATURE'), { cosignerID: id });
}

export class LandmarkPublisher {
  #publishedWindow;

  constructor({
    journal,
    caID,
    logNumber,
    caKey,
    certificate,
    mirrors,
    policyHash,
    rtmHash,
    membershipEpoch,
  }) {
    mtcLandmarkIDs(caID, logNumber);
    Object.assign(this, {
      journal,
      caID,
      logNumber,
      caKey,
      certificate,
      // An iterator can be read only once, and every publication needs all mirrors.
      mirrors: typeof mirrors?.[Symbol.iterator] === 'function' ? [...mirrors] : mirrors,
      policyHash,
      rtmHash,
      membershipEpoch,
    });
    this.id = caID + ':' + logNumber;
  }
  allocate(entries, { expiresAt }) {
    requireThat(
      Array.isArray(entries) && entries.length > 0 && Number.isSafeInteger(expiresAt),
      'LANDMARK_EXPIRY',
    );
    return this.journal.transaction(() => {
      const row = this.journal.get('landmarks', this.id),
        sequence = row?.value.sequence ?? [{ number: 0, size: 0, expiry: 0 }],
        last = sequence.at(-1);
      requireThat(entries.length > last.size && expiresAt >= last.expiry, 'LANDMARK_ALLOCATION');
      // MTC -09 section 6.4.1: a landmark expires no earlier than every certificate it covers.
      // Each notAfter is read from the logged entry bytes, not taken from the caller.
      requireCoveredExpiry(entries.slice(Number(last.size)), expiresAt);
      const next = { number: last.number + 1, size: entries.length, expiry: expiresAt };
      // The root binds publication to these entries.
      sequence.push({ ...next, root: treeHash(entries) });
      this.journal.put('landmarks', this.id, { sequence }, row?.revision ?? -1);
      return next;
    });
  }
  async publish(entries) {
    requireScopeHash(this.policyHash, { required: true });
    requireScopeHash(this.rtmHash, { required: true });
    requireMTCCosignerKey(createPublicKey(this.caKey));
    const mirrors = mirrorKeys(this.mirrors, this.caID, createPublicKey(this.caKey));
    const sequence = this.journal.get('landmarks', this.id)?.value.sequence;
    requireThat(
      sequence?.length > 1 && sequence.at(-1).size <= entries.length,
      'LANDMARK_SEQUENCE',
    );
    const at = now(),
      live = sequence.filter((s) => s.number > 0 && active(s.expiry, at)).slice(0, 1024),
      // The signed newest number is the last selected active landmark. A newer
      // allocated landmark is not published until an older one expires.
      first = live[0]?.number ?? sequence.length,
      last = live.at(-1)?.number ?? sequence.at(-1).number,
      published = sequence.slice(Math.max(0, first - 1), last + 1).reverse(),
      text =
        last +
        '\n' +
        published.map((s) => s.size + ' ' + s.expiry + '\n').join(''),
      subtrees = [];
    parseLandmarks(text, { at });
    for (const l of live) {
      const previous = sequence[l.number - 1];
      requireCoveredExpiry(entries.slice(Number(previous.size), Number(l.size)), l.expiry);
      requireThat(!l.root || equal(treeHash(entries.slice(0, Number(l.size))), l.root), 'LANDMARK_SEQUENCE');
      for (const [s, e] of coverInterval(previous.size, l.size)) {
        if (s === e) continue;
        const start = Number(s),
          end = Number(e);
        entries.slice(start, end).forEach(requireRecognizedLogEntry);
        const root = treeHash(entries.slice(start, end)),
          context = { caID: this.caID, logNumber: this.logNumber, start, end, root },
          signatures = [];
        for (const item of mirrors)
          signatures.push(
            requireMirrorCosignature(
              await item.mirror.cosignSubtree({ ...context, root: Buffer.from(root) }), item, context),
          );
        subtrees.push({ landmark: l.number, start, end, root, expiresAt: l.expiry, signatures });
      }
    }
    // The CA signs only after every mirror has answered correctly.
    for (const { start, end, root, signatures } of subtrees)
      signatures.unshift({
        cosignerID: this.caID,
        signature: sign(
          cosignedMessage({ caID: this.caID, logNumber: this.logNumber, start, end, root, cosignerID: this.caID }),
          this.caKey,
        ),
      });
    const statement = {
      schemaVersion: 1,
      adapterID: 'certconcord-mtc-landmarks-v1',
      caID: this.caID,
      logNumber: this.logNumber,
      sequence: text,
      subtrees,
      policyHash: this.policyHash,
      rtmHash: this.rtmHash,
      membershipEpoch: this.membershipEpoch,
      issuedAt: at,
      // The signed window is half-open and ends at E + 1 for the earliest active landmark
      // expiry E: that landmark is active through E, so a store accepts the whole published
      // prefix throughout the window and no later (mtc-tlog v0.2.0 "Landmarks"). The signed
      // CMS distribution is this Framework's way of publishing landmarks (MTC -09 section 6.4.3);
      // the mtc-tlog URL and content type do not apply to it.
      expiresAt: Math.min(at + 300, live[0] ? live[0].expiry + 1 : Infinity),
    };
    const signed = signCMS(
      { content: D('LandmarkDistribution', statement), certificate: this.certificate },
      this.caKey,
    );
    // A relative certificate may omit subtree cosignatures only while its covering
    // landmark appears in a distribution this publisher has completed signing.
    this.#publishedWindow = Object.freeze({ first, last, issuedAt: statement.issuedAt, expiresAt: statement.expiresAt });
    return signed;
  }
  relative(tbs, { entries, index }) {
    // The covering landmark is the first whose tree size exceeds the index; only that
    // landmark's subtrees contain it, so an expired one leaves no relative certificate.
    const seq = this.journal.get('landmarks', this.id)?.value.sequence,
      l = seq?.find((s) => s.size > index);
    const window = this.#publishedWindow,
      at = now();
    requireThat(l && l.number > 0 && active(l.expiry, at) &&
      window && window.issuedAt <= at && at < window.expiresAt &&
      l.number >= window.first && l.number <= window.last, 'LANDMARK_UNAVAILABLE');
    const range = coverInterval(seq[l.number - 1].size, l.size).find(
      ([s, e]) => BigInt(index) >= s && BigInt(index) < e,
    );
    return landmarkRelativeCertificate(tbs, {
      caID: this.caID,
      entries,
      index,
      start: Number(range[0]),
      end: Number(range[1]),
    });
  }
}

// The order of the records in a distribution carries no meaning, so the digest of a landmark
// is taken over its subtrees in ascending order of start.
const subtreeDigest = (subtrees) =>
  subtrees.length
    ? H(
        'LandmarkSubtrees',
        subtrees
          .map((t) => ({ start: BigInt(t.start), end: BigInt(t.end), root: t.root }))
          .sort((a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : 0)),
      )
    : undefined;

const copyCosignerKey = (publicKey) => {
  if (Buffer.isBuffer(publicKey)) return Buffer.from(publicKey);
  let der;
  try {
    der = Buffer.from(publicKey.export({ type: 'spki', format: 'der' }));
    return publicFromDER(der);
  } catch {
    requireThat(false, 'MTC_COSIGNER_SPKI');
  }
};

export class LandmarkStore {
  #rtmHash;
  #policyHash;
  #members;
  #caPublicKey;
  #certificate;
  #trustDomainID;
  #authorityResolver;

  constructor({
    journal,
    certificate,
    trustDomainID,
    authorityResolver,
    caID,
    logNumber,
    caPublicKey,
    members,
    threshold,
    policyHash,
    rtmHash,
    membershipEpoch,
    ...rules
  }) {
    // The distribution certificate is a mandatory pin; it is never read from a distribution.
    // Each accepted distribution also resolves that certificate as the CA's ISSUER authority.
    requireThat(
      Buffer.isBuffer(certificate) &&
        Buffer.isBuffer(trustDomainID) &&
        trustDomainID.length === 32 &&
        typeof authorityResolver === 'function',
      'CONTROL_TRUST_REQUIRED',
    );
    mtcLandmarkIDs(caID, logNumber);
    this.#trustDomainID = Buffer.from(trustDomainID);
    this.#authorityResolver = authorityResolver;
    this.journal = journal;
    // Keep the selected identity and quorum fixed for this verifier instance.
    Object.defineProperties(this, {
      caID: { value: caID, enumerable: true },
      logNumber: { value: logNumber, enumerable: true },
      threshold: { value: threshold, enumerable: true },
      membershipEpoch: { value: membershipEpoch, enumerable: true },
      id: { value: caID + ':' + logNumber, enumerable: true },
    });
    this.#certificate = Buffer.from(certificate);
    this.#caPublicKey = copyCosignerKey(caPublicKey);
    requireThat(Array.isArray(members) && members.every((member) =>
      typeof member?.id === 'string' && typeof member?.operatorID === 'string'), 'MTC_POLICY');
    requireAppliedCosignerRules(rules, members);
    this.#members = Object.freeze(members.map((member) => Object.freeze({
      id: member.id,
      operatorID: member.operatorID,
      publicKey: copyCosignerKey(member.publicKey),
    })));
    requireScopeHash(policyHash, { required: true });
    requireScopeHash(rtmHash, { required: true });
    this.#policyHash = Buffer.from(policyHash);
    this.#rtmHash = Buffer.from(rtmHash);
  }
  get members() {
    return this.#members.map((member) => ({
      id: member.id,
      operatorID: member.operatorID,
      publicKey: copyCosignerKey(member.publicKey),
    }));
  }
  get certificate() {
    return Buffer.from(this.#certificate);
  }
  get caPublicKey() {
    return copyCosignerKey(this.#caPublicKey);
  }
  get policyHash() {
    return Buffer.from(this.#policyHash);
  }
  get rtmHash() {
    return Buffer.from(this.#rtmHash);
  }
  accept(envelope, { mode = 'LIVE', at = now(), priorAcceptedDistribution } = {}) {
    requireLandmarkTime(at);
    requireScopeHash(this.#policyHash, { required: true });
    requireScopeHash(this.#rtmHash, { required: true });
    requireMTCCosignerKeys(this.#caPublicKey, this.#members);
    const s = readControl(envelope, 'LandmarkDistribution', this.#certificate);
    // Role, status and revocation of the pinned distribution signer at the acceptance time.
    requireAuthority(this.#authorityResolver, {
      certificate: this.#certificate,
      role: 'ISSUER',
      scope: { trustDomainID: this.#trustDomainID, issuerID: this.caID, representation: 'MTC' },
      stateTime: Math.floor(at),
      knowledgeTime: Math.floor(at),
    });
    requireThat(
      s.adapterID === 'certconcord-mtc-landmarks-v1' &&
        s.schemaVersion === 1 &&
        s.caID === this.caID &&
        s.logNumber === this.logNumber &&
        s.membershipEpoch === this.membershipEpoch &&
        equal(s.policyHash, this.#policyHash) &&
        equal(s.rtmHash, this.#rtmHash) &&
        Number.isSafeInteger(s.issuedAt) && s.issuedAt >= 0 &&
        Number.isSafeInteger(s.expiresAt) && s.expiresAt >= 0 &&
        s.issuedAt <= at &&
        s.expiresAt > at,
      'LANDMARK_POLICY',
    );
    const { all, selected: sequence } = parseLandmarkSequence(s.sequence, { at });
    const rangesFor = (values) => {
      const ranges = [];
      for (let i = 0; i < values.length - 1; i++)
        for (const [start, end] of coverInterval(values[i + 1].size, values[i].size))
          if (start !== end) ranges.push({
            landmark: Number(values[i].number), start, end, expiry: values[i].expiry,
          });
      return ranges;
    };
    const allRanges = rangesFor(all), ranges = rangesFor(sequence);
    requireThat(
      Array.isArray(s.subtrees) &&
        s.subtrees.every((t) => Number.isSafeInteger(t?.expiresAt) && t.expiresAt >= s.issuedAt),
      'LANDMARK_SUBTREES',
    );
    // Validate the structure of every active signed subtree, including an omitted
    // newest suffix. Signatures and durable roots are accepted only for the prefix.
    const allCurrent = s.subtrees.filter((t) => active(t.expiresAt, at));
    requireThat(allRanges.length === allCurrent.length, 'LANDMARK_SUBTREES');
    const byRange = new Map();
    for (const t of allCurrent) {
      requireThat(
        Number.isSafeInteger(t.landmark) && Number.isSafeInteger(t.start) &&
          Number.isSafeInteger(t.end) && t.root?.length === 32 &&
          Array.isArray(t.signatures),
        'LANDMARK_SUBTREE',
      );
      const key = `${t.landmark}:${t.start}:${t.end}`;
      requireThat(!byRange.has(key), 'LANDMARK_SUBTREE');
      byRange.set(key, t);
    }
    for (const x of allRanges) {
      const t = byRange.get(`${x.landmark}:${x.start}:${x.end}`);
      requireThat(t && BigInt(t.expiresAt) === x.expiry, 'LANDMARK_SUBTREE');
    }
    const selectedNumbers = new Set(sequence.slice(0, -1).map((v) => Number(v.number)));
    const current = allCurrent.filter((t) => selectedNumbers.has(t.landmark));
    requireThat(ranges.length === current.length, 'LANDMARK_SUBTREES');
    const invalidCarried = new Map();
    for (let i = 0; i < ranges.length; i++) {
      const x = ranges[i],
        t = byRange.get(`${x.landmark}:${x.start}:${x.end}`);
      const good = new Set(),
        keys = new Set(),
        ids = new Set();
      let ca = false,
        invalid = 0;
      for (const sig of t.signatures) {
        const m =
          sig.cosignerID === this.caID
            ? { publicKey: this.#caPublicKey, operatorID: 'CA' }
            : this.#members.find((m) => m.id === sig.cosignerID);
        if (!m) continue;
        requireThat(!ids.has(sig.cosignerID), 'LANDMARK_KEY_INDEPENDENCE');
        ids.add(sig.cosignerID);
        // A mirror key that repeats another carried mirror's key or is the CA key always
        // rejects. The rule is independent of the signature and its algorithm, so it is
        // checked before the signature and reported whether or not that signature verifies.
        if (sig.cosignerID !== this.caID) {
          const key = b64u(keyID(m.publicKey));
          requireThat(
            !keys.has(key) && !equal(keyID(m.publicKey), keyID(this.#caPublicKey)),
            'LANDMARK_KEY_INDEPENDENCE',
          );
          keys.add(key);
        }
        // As for standalone proofs, a recognized cosigner's failing signature is not
        // counted and cannot veto an otherwise sufficient valid set (COMMON 135).
        if (
          !verify(
            cosignedMessage({
              cosignerID: sig.cosignerID,
              caID: this.caID,
              logNumber: this.logNumber,
              start: t.start,
              end: t.end,
              root: t.root,
            }),
            sig.signature,
            m.publicKey,
          )
        ) {
          invalid++;
          continue;
        }
        if (sig.cosignerID === this.caID) ca = true;
        else good.add(m.operatorID);
      }
      requireThat(
        ca && good.size >= this.threshold,
        invalid ? 'LANDMARK_SIGNATURE' : 'LANDMARK_QUORUM',
      );
      invalidCarried.set(t, invalid);
    }
    requireThat(['LIVE', 'HISTORICAL'].includes(mode), 'LANDMARK_MODE');
    // COMMON draft-03 section 7 and DTI section 22: a landmark number fixes its size, expiry
    // and subtree roots. The stored digest is per landmark, over its subtree roots; the whole
    // statement changes its window and signatures with every honest republication.
    const landmarks = sequence.map((entry) => {
      const subtrees = current.filter((t) => BigInt(t.landmark) === entry.number);
      const digest = subtreeDigest(subtrees);
      return { number: entry.number, size: entry.size, expiry: entry.expiry, digest };
    });
    if (mode === 'LIVE')
      this.journal.transaction(() => {
        const old = this.journal.get('landmark-store', this.id);
        let storedSource = old?.value.landmarks ?? [];
        if (old && old.value.landmarks === undefined) {
          requireThat(priorAcceptedDistribution !== undefined, 'LANDMARK_MIGRATION_REQUIRED');
          const priorStatement = readControl(
            priorAcceptedDistribution, 'LandmarkDistribution', this.#certificate,
          );
          requireThat(
            equal(H('LandmarkDistribution', priorStatement), old.value.hash) &&
              Number.isSafeInteger(priorStatement.issuedAt) && priorStatement.issuedAt >= 0 &&
              Array.isArray(old.value.sequence),
            'LANDMARK_MIGRATION_PROOF',
          );
          // Validate the authenticated predecessor under the selected policy at its signed
          // issue time. Migration never makes the first new distribution the old root.
          this.accept(priorAcceptedDistribution, {
            mode: 'HISTORICAL', at: priorStatement.issuedAt,
          });
          const priorSequence = parseLandmarks(priorStatement.sequence, {
            at: priorStatement.issuedAt,
          });
          requireThat(
            old.value.sequence.length === priorSequence.length &&
              BigInt(old.value.number) === priorSequence[0].number &&
              old.value.sequence.every((entry, index) => {
                const prior = priorSequence[index];
                return prior && BigInt(entry.number) === prior.number &&
                  BigInt(entry.size) === prior.size && BigInt(entry.expiry) === prior.expiry;
              }),
            'LANDMARK_MIGRATION_PROOF',
          );
          const priorSubtrees = priorStatement.subtrees.filter(
            (entry) => active(entry.expiresAt, priorStatement.issuedAt),
          );
          storedSource = old.value.sequence.map((entry) => {
            const subtrees = priorSubtrees.filter(
              (subtree) => BigInt(subtree.landmark) === BigInt(entry.number),
            );
            const digest = subtreeDigest(subtrees);
            return digest ? { ...entry, digest } : entry;
          });
        }
        // The journal returns small integers as Number: compare every value as BigInt.
        const stored = storedSource.map((v) => ({
          number: BigInt(v.number),
          size: BigInt(v.size),
          expiry: BigInt(v.expiry),
          digest: v.digest,
        }));
        if (old) {
          requireThat(sequence[0].number >= BigInt(old.value.number), 'LANDMARK_ROLLBACK');
          for (const entry of landmarks) {
            const prior = stored.find((v) => v.number === entry.number);
            if (prior)
              requireThat(
                prior.size === entry.size &&
                  prior.expiry === entry.expiry &&
                  (!prior.digest || !entry.digest || equal(prior.digest, entry.digest)),
                'LANDMARK_FORK',
              );
          }
        }
        this.journal.put(
          'landmark-store',
          this.id,
          {
            number: sequence[0].number,
            sequence,
            landmarks: landmarks.map(({ digest, ...entry }) => {
              digest ??= stored.find((v) => v.number === entry.number)?.digest;
              return digest ? { ...entry, digest } : entry;
            }),
            hash: H('LandmarkDistribution', s),
          },
          old?.revision ?? -1,
        );
      });
    return current.map((t) => ({
      caID: this.caID,
      logNumber: this.logNumber,
      start: t.start,
      end: t.end,
      root: t.root,
      membershipEpoch: this.membershipEpoch,
      policyHash: Buffer.from(this.#policyHash),
      rtmHash: Buffer.from(this.#rtmHash),
      mode,
      validFrom: s.issuedAt,
      // The landmark is active through its expiry E and a cache window is half-open, so the
      // entry ends at E + 1; verifyMTC requires at < expiresAt.
      expiresAt: Math.min(t.expiresAt + 1, s.expiresAt),
      invalidCarriedCosigners: invalidCarried.get(t),
    }));
  }
}
