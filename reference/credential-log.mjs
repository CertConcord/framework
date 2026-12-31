import { H, D, b64u, dcbor, equal, requireThat, keyID, spki, now } from './core.mjs';
import { evaluateInclusion, leafHash } from './mtc.mjs';
import { witnessRequest, verifyNote } from './transparency.mjs';
import { IndexedMerkleLog, requireLogMigration } from './storage/merkle.mjs';
import {
  checkpointBody,
  noteSignature,
  indexedMirrorUpload,
  parseCheckpoint,
} from './transparency.mjs';
import { VerificationError } from './verification-result.mjs';
import {
  POST_QUANTUM_SUBSET_MIRROR_SCHEME,
  postQuantumSubsetSelected,
} from './post-quantum-subset.mjs';
import {
  classicalDeadlinePolicy,
  classicalKeyAlgorithm,
  classicalAlgorithmFailure,
  classicalSignatureCounts,
} from './classical-deadline.mjs';

// The id of a reservation's reference row carries the whole reference, so that listing ids is
// enough to know every reserved status index.
const statusReferenceID = (key, { status }) =>
  status?.status_list && JSON.stringify([key, status.status_list.idx, status.status_list.uri]);

// The answer of a retention callback. An asynchronous one cannot be awaited inside the journal
// transaction, so a promise is a wrong parameter and not an answer.
function isTrue(answer) {
  if (typeof answer?.then === 'function') {
    Promise.resolve(answer).catch(() => {});
    requireThat(false, 'RETENTION_PARAMETERS');
  }
  return answer === true;
}

// Native mdoc entries have their own domain; they are not draft-07 TBSCertificateLogEntry values.
// The log signs new checkpoints only with ML-DSA-87 (scheme mldsa87-log, key name = origin).
// An Ed25519 log key (ed25519-log) is verify-only: existing checkpoints still verify, but this
// class refuses to sign with one.
export class CredentialLog {
  constructor({ journal, log, mirrors, maxEntries = 2 ** 40, maxBytes = Number.MAX_SAFE_INTEGER }) {
    if (log?.scheme === 'ed25519-log')
      throw new VerificationError('CREDENTIAL_LOG_CLASSICAL_SIGNING', 'UNSUPPORTED', 'transparency');
    requireThat(
      log?.scheme === 'mldsa87-log' &&
        typeof log.name === 'string' &&
        log.privateKey?.asymmetricKeyType === 'ml-dsa-87',
      'CREDENTIAL_LOG_KEY',
    );
    Object.assign(this, { journal, log, mirrors, maxEntries, maxBytes });
    requireLogMigration(journal, {
      namespace: 'credential-log',
      id: log.name,
      origin: 'credential:' + log.name,
    });
    this.store = new IndexedMerkleLog(journal, 'credential:' + log.name, { maxEntries, maxBytes });
  }
  /** The entry an earlier issuance attempt reserved under key, if any. */
  reservation(key) {
    return this.journal.get('credential-reservation:' + this.log.name, key)?.value;
  }
  // The status references of every stored reservation, expired or not. The transaction waits for
  // an append whose commit is still in progress, for example after its caller lost the database
  // connection. References are read from the ids of the reference rows, two list calls in all;
  // only a reservation of an earlier release, which has no reference row, is read itself.
  reservedStatus() {
    const ns = 'credential-reservation:' + this.log.name;
    return this.journal.transaction(() => {
      const keys = new Set(this.journal.list(ns).map(({ id }) => id)),
        references = [];
      for (const { id } of this.journal.list(ns + ':status')) {
        const [key, idx, uri] = JSON.parse(id);
        if (keys.delete(key)) references.push({ uri, idx });
      }
      for (const key of keys) {
        const reference = this.journal.get(ns, key)?.value.status?.status_list;
        if (reference) references.push(reference);
      }
      return references;
    });
  }
  // Retention. A reservation serves only a retry of an undelivered issuance. It is deleted once
  // delivered(value) returns true, the issuer recorded the delivery, or once value.expiresAt (the offer
  // expiry) has passed; a reservation without expiresAt goes when its credential expires.
  purgeReservations({ at = now(), limit = 1000, delivered = () => false } = {}) {
    requireThat(
      Number.isSafeInteger(at) && at >= 0 && Number.isSafeInteger(limit) && limit > 0,
      'RETENTION_PARAMETERS',
    );
    const ns = 'credential-reservation:' + this.log.name;
    let count = 0;
    for (const { id } of this.journal.list(ns)) {
      if (count === limit) break;
      this.journal.transaction(() => {
        const row = this.journal.get(ns, id);
        if (!row || !((row.value.expiresAt ?? row.value.validUntil) <= at || isTrue(delivered(row.value))))
          return;
        this.journal.delete(ns, id, row.revision);
        const reference = statusReferenceID(id, row.value),
          referenceRow = reference && this.journal.get(ns + ':status', reference);
        if (referenceRow) this.journal.delete(ns + ':status', reference, referenceRow.revision);
        count++;
      });
    }
    return count;
  }
  // A reservation commits with the entry it names, in this journal. A retry that rebuilds the
  // same entry under the same key reuses its index; a different entry under the key fails.
  append(entry, { reservation } = {}) {
    const id = b64u(H('CredentialLogEntry', entry));
    const index = this.journal.transaction(() => {
        // An instance started before a rollback must not append over the old release's entries.
        requireLogMigration(this.journal, {
          namespace: 'credential-log',
          id: this.log.name,
          origin: 'credential:' + this.log.name,
        });
        if (reservation) {
          const ns = 'credential-reservation:' + this.log.name,
            old = this.journal.get(ns, reservation.key);
          if (old) requireThat(old.value.entryID === id, 'CREDENTIAL_LOG_RESERVATION');
          else {
            this.journal.put(ns, reservation.key, { ...reservation.value, entryID: id });
            const reference = statusReferenceID(reservation.key, reservation.value);
            if (reference) this.journal.put(ns + ':status', reference, {});
          }
        }
        return this.store.append(D('PersonalMdocLogEntry', entry), id);
      }),
      size = this.store.head().size,
      body = checkpointBody(this.log.name, size, this.store.root(size)),
      checkpoint = body + '\n' + noteSignature(body, this.log),
      receipts = [];
    for (const peer of this.mirrors) {
      try {
        // A mirror can use the journal of a caller that appends in a transaction. A read that fails
        // ends the transaction that it is in, so each one has its own.
        const { service } = peer,
          { journal } = service,
          read = (fn) => journal.transaction(fn);
        const old = read(() => journal.get('mirror-pending', this.log.name))?.value;
        const q = service.addCheckpoint(
          witnessRequest(
            old?.size ?? 0,
            old ? this.store.consistency(0, Number(old.size), size) : [],
            checkpoint,
          ),
        );
        requireThat(q.status === 200, 'CREDENTIAL_LOG_CHECKPOINT');
        // A mirror that has all entries gets an upload without any: it completes a checkpoint that
        // was interrupted, renews a line of an earlier key and otherwise returns the stored line.
        // Another process can have stored later entries already.
        let at = Math.min(size, read(() => service.storedSize(this.log.name)));
        do {
          const upload = service.addEntries(
            indexedMirrorUpload(this.log.name, this.store, at, size),
          );
          at = Math.min(size, (Math.floor(at / 256) + 1) * 256);
          requireThat(upload.status === (at < size ? 202 : 200), 'CREDENTIAL_LOG_MIRROR');
        } while (at < size);
        // The mirror may have cosigned the checkpoint of a later append by now.
        const note = read(() => service.checkpoint(this.log.name));
        requireThat(parseCheckpoint(note).body === body, 'CREDENTIAL_LOG_CHECKPOINT');
        receipts.push({ operatorID: peer.operatorID, note });
      } catch {
        /* An unavailable mirror contributes no receipt; the caller enforces the quorum. */
      }
    }
    return {
      schemaVersion: 1,
      adapterID: 'certconcord-mdoc-issuance-log-v1',
      entry: D('PersonalMdocLogEntry', entry),
      index,
      size,
      root: this.store.root(size),
      path: this.store.inclusion(index, size),
      checkpoint,
      receipts,
    };
  }
}

/**
 * Read `countMlDsa44` of the credential-log trust: whether ML-DSA-44 mirror cosignatures count
 * toward the threshold. It is verifier configuration, never evidence. Absent is false.
 */
export function mlDsa44Counted(value) {
  requireThat(value === undefined || typeof value === 'boolean', 'CREDENTIAL_LOG_ML_DSA_44_OPTION');
  return value === true;
}
/**
 * For an issuer, before it writes to its log: the option is valid, and the configured mirrors that
 * count can reach the threshold.
 */
export function requireCountableThreshold({ members, threshold, countMlDsa44 }) {
  const countSmall = mlDsa44Counted(countMlDsa44);
  if (!Array.isArray(members) || members.length < threshold) return;
  if (members.filter(({ scheme }) => countSmall || scheme !== 'mldsa44-cosign').length < threshold)
    throw new VerificationError('CREDENTIAL_LOG_MIRROR_ALGORITHM', 'UNSUPPORTED', 'transparency');
}

/**
 * Verify a credential-log proof, but return a threshold that is reached only with uncounted
 * mirrors as `countFailure` instead of raising it, so that a caller can report an INVALID result
 * first.
 * A cosignature of a mirror that is not counted is still verified. An ML-DSA-44 mirror counts
 * only with `countMlDsa44`; without it the mirror is in `result.uncountedMirrors`, and a proof
 * that misses the threshold without such mirrors is UNSUPPORTED CREDENTIAL_LOG_MIRROR_ALGORITHM. With `postQuantumSubset` selected on the credential-log trust, only mirror cosignatures
 * under CERTCONCORD-MLDSA87-SUBTREE-v1 count toward the threshold. Every mirror cosignature is
 * still verified first, and a proof that misses the threshold with all mirrors counted keeps
 * INVALID CREDENTIAL_LOG_QUORUM. One that reaches it only with other mirrors counted, classical or ML-DSA-44, is
 * UNSUPPORTED PQ_SUBSET_TRANSPARENCY_THRESHOLD. A verify-only Ed25519 log key (ed25519-log) is
 * a declared classical dependency that carries no part of the claim and is not restricted.
 * Returns { result, classical, subsetMirrors, countFailure }; subsetMirrors is present under
 * the subset, whose failure comes first.
 */
export function evaluateCredentialLog(
  proof,
  expectedEntry,
  { log, members, threshold, knowledgeTime = now(), postQuantumSubset, countMlDsa44 },
) {
  const countSmall = mlDsa44Counted(countMlDsa44);
  const subset = postQuantumSubsetSelected(
    postQuantumSubset,
    'CREDENTIAL_LOG_POST_QUANTUM_SUBSET',
  );
  // The threshold is an integer from 1 to the member count, and each member has its own
  // operator ID: receipts are matched to members by operator ID.
  requireThat(
    proof.schemaVersion === 1 &&
      proof.adapterID === 'certconcord-mdoc-issuance-log-v1' &&
      Array.isArray(members) &&
      new Set(members.map((m) => m?.operatorID)).size === members.length &&
      Number.isSafeInteger(threshold) &&
      threshold > 0 &&
      threshold <= members.length &&
      Number.isSafeInteger(proof.index) &&
      Number.isSafeInteger(proof.size) &&
      proof.index >= 0 &&
      proof.index < proof.size &&
      equal(proof.entry, D('PersonalMdocLogEntry', expectedEntry)),
    'CREDENTIAL_LOG_ENTRY',
  );
  const logSignatures = [];
  const cp = verifyNote(proof.checkpoint, log, { knowledgeTime, verified: logSignatures });
  requireThat(
    cp.origin === log.name &&
      cp.size === BigInt(proof.size) &&
      equal(cp.root, proof.root) &&
      equal(
        evaluateInclusion(leafHash(proof.entry), proof.index, 0, proof.size, proof.path),
        proof.root,
      ),
    'CREDENTIAL_LOG_INCLUSION',
  );
  const operators = new Set(),
    subsetOperators = new Set(),
    keys = new Set(),
    counted = new Set(),
    verifiedMirrors = [],
    uncountedMirrors = [],
    subsetMirrors = [],
    postQuantumOperators = new Set(),
    classicalMirrors = [];
  for (const receipt of proof.receipts) {
    const member = members.find((m) => m.operatorID === receipt.operatorID);
    if (!member) continue;
    const mirrorSignatures = [],
      signed = verifyNote(receipt.note, member, { knowledgeTime, verified: mirrorSignatures }),
      id = b64u(keyID(member.publicKey));
    requireThat(
      signed.origin === cp.origin &&
        signed.size === cp.size &&
        equal(signed.root, cp.root) &&
        !keys.has(id) &&
        !equal(keyID(member.publicKey), keyID(log.publicKey)),
      'CREDENTIAL_LOG_MIRROR_PROOF',
    );
    keys.add(id);
    operators.add(member.operatorID);
    const mirror = { operatorID: member.operatorID, publicKeyDER: spki(member.publicKey) };
    if (member.scheme === 'mldsa44-cosign' && !countSmall) {
      uncountedMirrors.push({ ...mirror, reason: 'ML_DSA_44_NOT_COUNTED' });
      continue;
    }
    counted.add(member.operatorID);
    const algorithm = classicalKeyAlgorithm(member.publicKey);
    if (algorithm)
      classicalMirrors.push({
        operatorID: member.operatorID,
        algorithm,
        role: 'CREDENTIAL_LOG_MIRROR',
        signature: mirrorSignatures[0],
      });
    else postQuantumOperators.add(member.operatorID);
    verifiedMirrors.push(mirror);
    if (member.scheme === POST_QUANTUM_SUBSET_MIRROR_SCHEME) {
      subsetOperators.add(member.operatorID);
      subsetMirrors.push(mirror);
    }
  }
  requireThat(operators.size >= threshold, 'CREDENTIAL_LOG_QUORUM');
  const result = {
    status: 'VALID',
    operatorCount: counted.size,
    logPublicKeyDER: spki(log.publicKey),
    verifiedMirrors,
    ...(uncountedMirrors.length ? { uncountedMirrors } : {}),
    ...(countSmall ? { mlDsa44Counted: true } : {}),
  };
  const shortOf = (set, code) =>
    set.size < threshold ? new VerificationError(code, 'UNSUPPORTED', 'transparency') : undefined;
  // S2 inputs: the classical signatures this proof relies on. The caller evaluates them at its
  // validation time, with the coverage it can derive, through credentialLogClassicalFailure.
  const classical = Object.freeze({
    checkpoint: {
      algorithm: classicalKeyAlgorithm(log.publicKey),
      role: 'CREDENTIAL_LOG_CHECKPOINT',
      signature: logSignatures[0],
    },
    mirrors: classicalMirrors,
    postQuantumOperators,
    threshold,
  });
  if (!subset)
    return {
      result,
      classical,
      countFailure: shortOf(counted, 'CREDENTIAL_LOG_MIRROR_ALGORITHM'),
    };
  return {
    result,
    classical,
    subsetMirrors,
    // Every mirror of the subset is counted, so this covers a threshold missed without ML-DSA-44.
    countFailure: shortOf(subsetOperators, 'PQ_SUBSET_TRANSPARENCY_THRESHOLD'),
  };
}

/**
 * The authority quorums over the mirrors of a verified proof. The first has every mirror, whatever
 * its algorithm. When it includes mirrors that do not count, the counted ones have to reach the
 * threshold again, and with the post-quantum subset its mirrors do.
 */
export function credentialLogAuthorityQuorums({ result, subsetMirrors, countFailure }, quorum) {
  const { verifiedMirrors, uncountedMirrors = [] } = result,
    every = {
      ...quorum,
      members: [
        ...verifiedMirrors,
        ...uncountedMirrors.map(({ operatorID, publicKeyDER }) => ({ operatorID, publicKeyDER })),
      ],
    };
  if (countFailure) return [every];
  if (subsetMirrors) return [every, { ...quorum, members: subsetMirrors, postQuantumSubset: true }];
  if (uncountedMirrors.length)
    return [every, { ...quorum, members: verifiedMirrors, countedMirrors: true }];
  return [every];
}

/**
 * S2 for a verified credential-log proof at validation time `at`. An Ed25519 log checkpoint
 * signature (ed25519-log, verify-only) counts only with coverage; an ML-DSA-87 one needs none. A classical mirror cosignature without coverage is
 * not counted; if the mirror threshold is then missed, the proof has no proof of existence
 * before the deadline. `cover` is post-quantum evidence over the proof, in exact microseconds.
 * Returns INDETERMINATE/CLASSICAL_DEADLINE_NO_POE in the transparency dimension, or undefined.
 */
export function credentialLogClassicalFailure(classical, { at, policy, cover }) {
  requireThat(Number.isFinite(at), 'CLASSICAL_DEADLINE_TIME');
  const unsupported = classicalAlgorithmFailure([classical.checkpoint, ...classical.mirrors]);
  if (unsupported) return unsupported;
  const counts = (entry) => classicalSignatureCounts({ ...entry, cover }, { at, policy });
  const counted = new Set(classical.postQuantumOperators);
  for (const mirror of classical.mirrors) if (counts(mirror)) counted.add(mirror.operatorID);
  if (counts(classical.checkpoint) && counted.size >= classical.threshold) return undefined;
  return new VerificationError('CLASSICAL_DEADLINE_NO_POE', 'INDETERMINATE', 'transparency');
}

export function verifyCredentialLog(proof, expectedEntry, trust) {
  const policy = classicalDeadlinePolicy(trust);
  const { result, countFailure, classical } = evaluateCredentialLog(proof, expectedEntry, trust);
  if (countFailure) throw countFailure;
  const classicalFailure = credentialLogClassicalFailure(classical, {
    at: trust.knowledgeTime ?? now(),
    policy,
  });
  if (classicalFailure) throw classicalFailure;
  return result;
}
