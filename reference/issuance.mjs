import { createPublicKey } from 'node:crypto';
import {
  H,
  D,
  sha512,
  equal,
  requireThat,
  now,
  b64u,
  octet,
  sign,
  verify,
  dcbor,
  decodeCBOR,
} from './core.mjs';
import {
  snapshotIssuanceScope,
  issuanceRequestID,
  issuanceAuthorityScope,
  requireIssuanceAuthority,
} from './enrollment-scope.mjs';
import { requireAuthorityQuorum } from './control-authority.mjs';
import { verifyCSR } from './enrollment.mjs';
import { readControl } from './state.mjs';
import { reportingConstraints } from './no-revocation.mjs';
import {
  RRA,
  OID,
  extension,
  certificateFromTBS,
  parseCertificate,
  trustAnchorID,
} from './pki.mjs';
import { IndexedMerkleLog, requireLogMigration } from './storage/merkle.mjs';
import { AuthorityError } from './authority-history.mjs';
import {
  createMTCTBS,
  logEntryFromTBS,
  requireRecognizedLogEntry,
  cosignedMessage,
  encodeProof,
  verifyMTC,
  mtcLogID,
  requireMTCSubjectKey,
  requireMTCCosignerKeys,
  requireScopeHash,
  requireAppliedCosignerRules,
} from './mtc.mjs';

// Failures after log.append that a retry cannot change, all on the CA side: the shared TBS and
// profile check, the subject key, the entry binding, and a CA cosignature that the CA's own key
// does not verify. A mirror's missing or invalid cosignature is a mirror fault that a retry
// can cure, so a quorum short for that reason keeps the request APPENDED.
const voidingFailures = new Set([
  'MTC_ISSUER',
  'MTC_CA_NOT_ALLOWED',
  'MTC_UNKNOWN_CRITICAL_EXTENSION',
  'MTC_CERTIFICATE_PROFILE',
  'MTC_NO_REVOCATION_CONFLICT',
  'MTC_CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
  'MTC_DOCUMENT_KEY_ALGORITHM',
  'CERTIFICATE_PROFILE_KEY_ALGORITHM',
  'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED',
  'PASSKEY_CERTIFICATE_BINDING',
  'DUPLICATE_EXTENSION',
  'MTC_ENTRY_BINDING',
  'MTC_CA_COSIGNATURE',
]);
// Refusals of the request itself after append: a definitive authority decision (INVALID) or
// a request the issuer policy or the key binding no longer admits. Without a void, any later
// CA-signed subtree covers the leaf and its subject can assemble a certificate from public
// material. An unavailable or unsupported authority answer is not a refusal and keeps the
// request APPENDED, as does a cosigner quorum failure, which a retry with other mirrors cures.
const requestRefusals = new Set([
  'ISSUANCE_AUTHORIZATION',
  'MTC_REGISTRATION_AUTHORITY',
  'PASSKEY_ADMISSION_REQUIRED',
  'PASSKEY_RA_BINDING',
  'PASSKEY_BINDING_INACTIVE',
  'PASSKEY_PARENT_INACTIVE',
  'PASSKEY_ATTESTATION_POLICY_CHANGED',
  'PASSKEY_ISSUANCE_ALREADY_ACTIVE',
  'PASSKEY_ISSUANCE_BINDING',
  // The stored attestation of the binding does not change, so a retry gets the same answer.
  'KEY_ATTESTATION_CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
]);
const refusesRequest = (error) =>
  error instanceof AuthorityError ? error.overall === 'INVALID' : requestRefusals.has(error?.code);
const refusedAfterAppend = new WeakSet();
export class MTCIssuer {
  constructor({
    journal,
    raCertificate,
    caID,
    logNumber,
    privateKey,
    policyHash,
    rtmHash,
    membershipEpoch,
    members,
    threshold,
    mirrors,
    allowedProfiles,
    maxEntries = 2 ** 40,
    maxLogBytes = Number.MAX_SAFE_INTEGER,
    keyBindings,
    validatePossessionCertificate,
    issuanceScope,
    authorityResolver,
    issuerCertificate,
    ...rules
  }) {
    const origin = mtcLogID(caID, logNumber);
    for (const member of members) trustAnchorID(member.id);
    requireAppliedCosignerRules(rules, members);
    requireThat(mirrors.length >= threshold, 'MTC_MIRRORS');
    Object.assign(this, {
      journal,
      raCertificate,
      caID,
      logNumber,
      privateKey,
      policyHash,
      rtmHash,
      membershipEpoch,
      members,
      threshold,
      mirrors,
      allowedProfiles,
      maxEntries,
      maxLogBytes,
      keyBindings,
      validatePossessionCertificate,
      issuanceScope: snapshotIssuanceScope(issuanceScope),
      authorityResolver,
      issuerCertificate,
    });
    requireThat(
      this.issuanceScope.representation === 'MTC' && this.issuanceScope.issuerID === caID,
      'ISSUANCE_SCOPE',
    );
    requireLogMigration(journal, { namespace: 'mtc-log', id: origin, origin: 'mtc:' + origin });
    this.log = new IndexedMerkleLog(journal, 'mtc:' + origin, {
      maxEntries,
      maxBytes: maxLogBytes,
    });
  }
  async issue({ csr, rar }) {
    mtcLogID(this.caID, this.logNumber);
    for (const member of this.members) trustAnchorID(member.id);
    ({ csr, rar } = decodeCBOR(dcbor({ csr, rar })));
    const a = readControl(rar, 'RegistrationAuthorization', this.raCertificate),
      q = verifyCSR(csr, { validatePossessionCertificate: this.validatePossessionCertificate }),
      id = issuanceRequestID(a),
      origin = this.caID + '.0.' + this.logNumber;
    // DTI section 16: an incomplete transaction is reconciled by its stored commitments.
    // A retry of the exact stored request checks approval freshness when it was consumed;
    // a new allocation still needs a fresh approval. Authority uses current knowledge.
    const stored = this.journal.get('mtc-issuance', id)?.value,
      reconciling = Boolean(stored && equal(stored.rarHash, sha512(rar)));
    requireThat(stored?.state !== 'VOIDED' || !reconciling, 'MTC_ISSUANCE_VOIDED');
    const committed = reconciling ? { committedAt: stored.appendedAt ?? a.issuedAt } : {};
    const admit = () => {
      requireIssuanceAuthority(a, this, now(), committed);
      requireThat(
        a.schemaVersion === 2 &&
          a.issuedAt <= now() &&
          (reconciling || a.expiresAt > now()) &&
          equal(a.policyHash, this.policyHash) &&
          this.allowedProfiles.includes(a.profileID) &&
          equal(a.csrHash, sha512(csr)) &&
          equal(a.spkiHash, sha512(q.spki)) &&
          a.possessionMode === q.possessionMode,
        'MTC_REGISTRATION_AUTHORITY',
      );
      requireThat(
        a.profileID !== 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1' ||
          (this.keyBindings && a.keyBindingID),
        'PASSKEY_ADMISSION_REQUIRED',
      );
      if (a.profileID !== 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1') return null;
      return reportingConstraints(undefined, (hold) => {
        const admitted = this.keyBindings.forIssuance(a.keyBindingID, { ...a, csr }, hold);
        requireThat(equal(admitted.hash, a.keyBindingHash), 'PASSKEY_RA_BINDING');
        return admitted;
      });
    };
    let admission;
    try {
      admission = admit();
    } catch (error) {
      // A refused reconciliation of an appended request voids it (DTI section 16).
      if (reconciling && stored.state === 'APPENDED' && refusesRequest(error))
        this.#voidRefused(id, error);
      throw error;
    }
    requireMTCCosignerKeys(createPublicKey(this.privateKey), this.members);
    let issuance = this.journal.transaction(() => {
      const old = this.journal.get('mtc-issuance', id);
      if (old) {
        requireThat(equal(old.value.rarHash, sha512(rar)), 'MTC_ISSUANCE_CONFLICT');
        return old.value;
      }
      // Everything the verifier rejects for this profile is refused before log.append: the
      // subject key here, the whole TBS in createMTCTBS (MTC -09 section 5.4). A stored request
      // is checked again on its certification path instead.
      requireMTCSubjectKey(a.profileID, q.publicKey);
      const index = this.log.head().size,
        tbs = createMTCTBS(
          {
            publicKey: q.publicKey,
            subject: q.subject,
            profileID: a.profileID,
            ...(admission
              ? { notAfter: Math.min(now() + 86400, admission.binding.expiresAt) }
              : {}),
            extraExtensions: [
              extension(
                RRA['id-pe-certconcordAuthorizationID'],
                octet(H('RegistrationAuthorization', a)),
              ),
              extension(
                RRA['id-pe-certconcordKeyAssurance'],
                octet(
                  D(
                    'KeyAssurance',
                    admission?.assurance ?? { level: 'KAL1', custody: 'UNASSESSED' },
                  ),
                ),
              ),
              ...(admission
                ? [extension(RRA['id-pe-certconcordPasskeyBinding'], octet(admission.hash), true)]
                : []),
            ],
          },
          { caID: this.caID, logNumber: this.logNumber, index },
        ),
        entry = requireRecognizedLogEntry(logEntryFromTBS(tbs));
      // An instance started before a rollback must not append over the old release's entries.
      requireLogMigration(this.journal, {
        namespace: 'mtc-log',
        id: origin,
        origin: 'mtc:' + origin,
      });
      // An instance started before a rotation must not allocate in the closed log, and a log
      // other than the active one is opened only by rotation.
      if (!this.#requireOpenLog())
        this.journal.put(
          'mtc-log-rotation',
          this.caID,
          { issuanceScope: this.issuanceScope, logNumber: this.logNumber, openedAt: now() },
          -1,
        );
      // The CA later signs every logged entry; it logs only entries it recognizes (-08 5.4).
      requireThat(this.log.append(entry, id) === index, 'MTC_LOG_INDEX');
      const value = { state: 'APPENDED', tbs, index, rarHash: sha512(rar), profileID: a.profileID,
        appendedAt: now() };
      this.journal.put('mtc-issuance', id, value);
      return value;
    });
    const verifyCosigners = (certificate) => {
      const at = now(),
        proof = verifyMTC(certificate, {
          caID: this.caID,
          caPublicKey: createPublicKey(this.privateKey),
          members: this.members,
          threshold: this.threshold,
          policyHash: this.policyHash,
          rtmHash: this.rtmHash,
          membershipEpoch: this.membershipEpoch,
          profileID: issuance.profileID,
          // The issuer checks its own new certificate; it is not a relying-party revocation view.
          revokedRanges: [],
          at,
        });
      requireAuthorityQuorum(this.authorityResolver, {
        members: proof.verifiedCosigners,
        threshold: this.threshold,
        role: 'COSIGNER',
        scope: issuanceAuthorityScope(a),
        stateTime: at,
        knowledgeTime: at,
      });
    };
    if (issuance.state === 'CERTIFIED') {
      verifyCosigners(issuance.certificate);
      return issuance.certificate;
    }
    try {
      // The approval was consumed when the entry was appended. Mirrors that answer after it has
      // expired do not void the request, on the first completion as on a retry.
      return await this.#certify(issuance, {
        id,
        a,
        csr,
        admission,
        committed: { committedAt: issuance.appendedAt ?? a.issuedAt },
        verifyCosigners,
      });
    } catch (error) {
      // DTI section 16: a deterministic failure after log.append converges to VOIDED in its
      // own transaction, so the leaf is distributed as a revoked range. A transient failure
      // (an unavailable cosigner, a timeout, I/O) keeps the request APPENDED; a retry
      // reconciles it at the same index without a second append. The failure is reported.
      if (voidingFailures.has(error?.code) || refusedAfterAppend.has(error))
        this.#voidRefused(id, error);
      throw error;
    }
  }
  #voidRefused(id, error) {
    try {
      this.voidIssuance(id, {
        reason: typeof error?.code === 'string' && error.code ? error.code : 'ISSUANCE_FAILURE',
      });
    } catch {
      // The row stays APPENDED and is reconciled or voided later.
    }
  }
  /** The CA's own cosignature over a cosigned subtree message. */
  caCosignature(message) {
    return sign(message, this.privateKey);
  }
  async #certify(issuance, { id, a, csr, admission, committed, verifyCosigners }) {
    const size = this.log.head().size;
    // MTC -09 section 5.4: check every entry in the signed range, whichever path wrote it.
    for (let i = 0; i < size; i++) requireRecognizedLogEntry(this.log.entry(i));
    const root = this.log.root(size),
      params = { caID: this.caID, logNumber: this.logNumber, start: 0, end: size, root },
      message = cosignedMessage({ ...params, cosignerID: this.caID }),
      caSignature = this.caCosignature(message);
    // The CA checks its own cosignature before any mirror is asked; a failure here is a
    // CA-side deterministic failure and voids the request.
    requireThat(
      Buffer.isBuffer(caSignature) && verify(message, caSignature, createPublicKey(this.privateKey)),
      'MTC_CA_COSIGNATURE',
    );
    const signatures = [{ cosignerID: this.caID, signature: caSignature }];
    const responses = await Promise.allSettled(
      // async: a synchronous throw is a mirror that did not answer, like a rejection.
      this.mirrors.map(async (m) =>
        m.cosign({ caID: this.caID, logNumber: this.logNumber, source: this.log, size }),
      ),
    );
    for (const r of responses) if (r.status === 'fulfilled') signatures.push(r.value);
    const certificate = certificateFromTBS(
      issuance.tbs,
      OID.mtc,
      encodeProof({
        start: 0,
        end: size,
        inclusion: this.log.inclusion(issuance.index, size),
        signatures,
      }),
    );
    verifyCosigners(certificate);
    return this.journal.transaction(() => {
      try {
        requireIssuanceAuthority(a, this, now(), committed);
        if (admission) this.keyBindings.forIssuance(a.keyBindingID, { ...a, csr });
      } catch (error) {
        if (refusesRequest(error)) refusedAfterAppend.add(error);
        throw error;
      }
      const old = this.journal.get('mtc-issuance', id);
      if (old.value.state === 'CERTIFIED') return old.value.certificate;
      requireThat(old.value.state === 'APPENDED', 'MTC_ISSUANCE_VOIDED');
      this.journal.put(
        'mtc-issuance',
        id,
        { ...old.value, state: 'CERTIFIED', certificate },
        old.revision,
      );
      return certificate;
    });
  }
  /**
   * Converge an appended, uncertified request to VOIDED instead of completing it. Its
   * leaf stays in the log, so any later CA-signed subtree still covers it; the
   * revocation range keeps such an assembled certificate from verifying.
   */
  voidIssuance(id, { reason = 'UNCOMPLETED' } = {}) {
    requireThat(typeof id === 'string' && typeof reason === 'string', 'MTC_ISSUANCE_ID');
    return this.journal.transaction(() => {
      const old = this.journal.get('mtc-issuance', id);
      requireThat(old, 'MTC_ISSUANCE_MISSING');
      if (old.value.state === 'VOIDED') return old.value;
      requireThat(old.value.state === 'APPENDED', 'MTC_ISSUANCE_STATE');
      requireThat(
        old.value.index < this.log.head().size &&
          equal(this.log.entry(old.value.index), logEntryFromTBS(old.value.tbs)),
        'MTC_ISSUANCE_LOG',
      );
      const value = { ...old.value, state: 'VOIDED', reason, voidedAt: now(), logNumber: this.logNumber };
      this.journal.put('mtc-issuance', id, value, old.revision);
      return value;
    });
  }
  // DTI section 41: a CA has one active log. The first allocation records it with the issuance
  // scope, and only a rotation changes it, so another log number cannot start allocating beside
  // it. A closed log allocates no index; after a rotation the opened log allocates only under the
  // issuance scope and policy that the rotation committed. Returns whether a record exists.
  #requireOpenLog() {
    requireThat(
      !this.journal.get('mtc-log-terminal', mtcLogID(this.caID, this.logNumber)),
      'MTC_LOG_CLOSED',
    );
    const active = this.journal.get('mtc-log-rotation', this.caID)?.value;
    if (!active) return false;
    requireThat(equal(dcbor(active.issuanceScope), dcbor(this.issuanceScope)), 'ISSUANCE_SCOPE');
    requireThat(
      active.logNumber === this.logNumber &&
        (!active.predecessor ||
          (equal(active.policyHash, this.policyHash) &&
            equal(active.rtmHash, this.rtmHash) &&
            active.membershipEpoch === this.membershipEpoch)),
      'MTC_LOG_ROTATION',
    );
    return true;
  }
  /**
   * Rotate to log `logNumber` (DTI section 41). One transaction records this log's terminal
   * checkpoint (size and root) and the successor's initial state with the governing policy;
   * the policy defaults to this issuer's. This log then allocates no index, while requests
   * already appended in it can still be certified or voided. Returns the terminal checkpoint.
   */
  rotate({
    logNumber,
    policyHash = this.policyHash,
    rtmHash = this.rtmHash,
    membershipEpoch = this.membershipEpoch,
  } = {}) {
    const origin = mtcLogID(this.caID, this.logNumber);
    mtcLogID(this.caID, logNumber);
    requireScopeHash(policyHash, { required: true });
    requireScopeHash(rtmHash, { required: true });
    requireThat(
      logNumber > this.logNumber && Number.isSafeInteger(membershipEpoch),
      'MTC_LOG_ROTATION',
    );
    return this.journal.transaction(() => {
      this.#requireOpenLog();
      const size = this.log.head().size,
        terminal = {
          caID: this.caID,
          logNumber: this.logNumber,
          size,
          root: this.log.root(size),
          successorLogNumber: logNumber,
          closedAt: now(),
        },
        old = this.journal.get('mtc-log-rotation', this.caID);
      this.journal.put('mtc-log-terminal', origin, terminal, -1);
      this.journal.put(
        'mtc-log-rotation',
        this.caID,
        {
          issuanceScope: this.issuanceScope,
          logNumber,
          predecessor: { logNumber: this.logNumber, size, root: terminal.root },
          policyHash,
          rtmHash,
          membershipEpoch,
          rotatedAt: terminal.closedAt,
        },
        old?.revision ?? -1,
      );
      return terminal;
    });
  }
  /** Leaf ranges of voided requests, for verifier revokedRanges distribution. */
  revokedRanges() {
    return this.journal
      .list('mtc-issuance')
      .map((row) => this.journal.get('mtc-issuance', row.id).value)
      .filter((value) => value.state === 'VOIDED' && value.logNumber === this.logNumber)
      .map((value) => ({ logNumber: this.logNumber, start: value.index, end: value.index + 1 }))
      .sort((a, b) => a.start - b.start);
  }
}
