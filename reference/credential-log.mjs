import { H, D, b64u, dcbor, equal, requireThat, keyID, spki, now } from './core.mjs';
import { evaluateInclusion, leafHash } from './mtc.mjs';
import { witnessRequest, verifyNote } from './transparency.mjs';
import { IndexedMerkleLog, requireLogMigration } from './storage/merkle.mjs';
import { checkpointBody, noteSignature, indexedMirrorUpload } from './transparency.mjs';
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
  // delivered(value) says the issuer recorded the delivery, or once value.expiresAt (the offer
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
        if (!row || !((row.value.expiresAt ?? row.value.validUntil) <= at || delivered(row.value)))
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
        const old = peer.service.journal.get('mirror-pending', this.log.name)?.value;
        const q = peer.service.addCheckpoint(
          witnessRequest(
            old?.size ?? 0,
            old ? this.store.consistency(0, Number(old.size), size) : [],
            checkpoint,
          ),
        );
        requireThat(q.status === 200, 'CREDENTIAL_LOG_CHECKPOINT');
        const stored = peer.service.storedSize(this.log.name);
        for (let at = stored; at < size; at = Math.min(size, (Math.floor(at / 256) + 1) * 256)) {
          const upload = peer.service.addEntries(
            indexedMirrorUpload(this.log.name, this.store, at, size),
          );
          requireThat([200, 202].includes(upload.status), 'CREDENTIAL_LOG_MIRROR');
        }
        receipts.push({
          operatorID: peer.operatorID,
          note: peer.service.checkpoint(this.log.name),
        });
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
 * Verify a credential-log proof, but return a post-quantum subset failure instead of raising
 * it. With `postQuantumSubset` selected on the credential-log trust, only mirror cosignatures
 * under CERTCONCORD-MLDSA87-SUBTREE-v1 count toward the threshold. Every mirror cosignature is
 * still verified first, and a proof that misses the threshold with all mirrors counted keeps
 * INVALID CREDENTIAL_LOG_QUORUM. One that reaches it only with other mirrors counted, classical or ML-DSA-44, is
 * UNSUPPORTED PQ_SUBSET_TRANSPARENCY_THRESHOLD. A verify-only Ed25519 log key (ed25519-log) is
 * a declared classical dependency that carries no part of the claim and is not restricted.
 * Returns { result, subsetMirrors, subsetFailure }; subsetMirrors is present under the subset.
 */
export function evaluateCredentialLog(
  proof,
  expectedEntry,
  { log, members, threshold, knowledgeTime = now(), postQuantumSubset },
) {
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
    verifiedMirrors = [],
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
    const algorithm = classicalKeyAlgorithm(member.publicKey);
    if (algorithm)
      classicalMirrors.push({
        operatorID: member.operatorID,
        algorithm,
        role: 'CREDENTIAL_LOG_MIRROR',
        signature: mirrorSignatures[0],
      });
    else postQuantumOperators.add(member.operatorID);
    const mirror = { operatorID: member.operatorID, publicKeyDER: spki(member.publicKey) };
    verifiedMirrors.push(mirror);
    if (member.scheme === POST_QUANTUM_SUBSET_MIRROR_SCHEME) {
      subsetOperators.add(member.operatorID);
      subsetMirrors.push(mirror);
    }
  }
  requireThat(operators.size >= threshold, 'CREDENTIAL_LOG_QUORUM');
  const result = {
    status: 'VALID',
    operatorCount: operators.size,
    logPublicKeyDER: spki(log.publicKey),
    verifiedMirrors,
  };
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
  if (!subset) return { result, classical };
  return {
    result,
    classical,
    subsetMirrors,
    ...(subsetOperators.size < threshold
      ? {
          subsetFailure: new VerificationError(
            'PQ_SUBSET_TRANSPARENCY_THRESHOLD',
            'UNSUPPORTED',
            'transparency',
          ),
        }
      : {}),
  };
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
  const { result, subsetFailure, classical } = evaluateCredentialLog(proof, expectedEntry, trust);
  if (subsetFailure) throw subsetFailure;
  const classicalFailure = credentialLogClassicalFailure(classical, {
    at: trust.knowledgeTime ?? now(),
    policy,
  });
  if (classicalFailure) throw classicalFailure;
  return result;
}
