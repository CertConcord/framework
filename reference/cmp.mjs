import { createPublicKey } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import {
  ProtocolError,
  seq,
  der,
  integer,
  octet,
  bit,
  oid,
  parseDER,
  intValue,
  oidText,
  sign,
  verify,
  equal,
  random,
  sha256,
  sha512,
  spki,
  now,
  b64u,
  requireThat,
} from './core.mjs';
import { algID, OID, parseCertificate, generalizedTime, validateCertificate } from './pki.mjs';
import { verifyCSR } from './enrollment.mjs';
import { reportingConstraints } from './no-revocation.mjs';
import { requestBytes } from './transport.mjs';

const PROFILE = '1.3.6.1.5.5.7.4.21';
const MINUS_ONE = der(2, Buffer.from([255]));
// The content of the bodies that this adapter selects: cp, p10cr, pkiconf and certConf (RFC 9810 section 5.1.2).
const BODY_CONTENT = new Map([
  [3, 0x30],
  [4, 0x30],
  [19, 5],
  [24, 0x30],
]);
const explicit = (tag, body) => der(0xa0 + tag, body);
const directoryName = (name) => explicit(4, name);

function protectionKeyID(privateKey, senderCertificate) {
  const publicKey = spki(createPublicKey(privateKey));
  if (senderCertificate !== undefined) {
    const certificate = parseCertificate(senderCertificate);
    requireThat(equal(spki(certificate.publicKey), publicKey), 'CMP_SENDER_CERTIFICATE');
    const ski = certificate.extensions.get('2.5.29.14');
    if (ski) {
      const value = parseDER(ski.value);
      requireThat(value.tag === 4 && value.value.length, 'CMP_SENDER_KID');
      return value.value;
    }
  }
  return sha256(publicKey);
}

export function protectCMP({
  sender,
  recipient,
  privateKey,
  senderCertificate,
  transactionID = random(),
  senderNonce = random(),
  recipNonce,
  bodyTag,
  body,
  profile,
  messageTime = now(),
}) {
  requireThat(
    transactionID.length === 32 &&
      senderNonce.length === 32 &&
      (!recipNonce || recipNonce.length === 32),
    'CMP_NONCE_LENGTH',
  );
  const header = seq(
    integer(3),
    directoryName(sender),
    directoryName(recipient),
    explicit(0, generalizedTime(messageTime)),
    explicit(1, algID(privateKey.asymmetricKeyType)),
    explicit(2, octet(protectionKeyID(privateKey, senderCertificate))),
    explicit(4, octet(transactionID)),
    explicit(5, octet(senderNonce)),
    ...(recipNonce ? [explicit(6, octet(recipNonce))] : []),
    ...(profile ? [explicit(8, seq(seq(oid(PROFILE), seq(der(12, Buffer.from(profile))))))] : []),
  );
  const wrappedBody = explicit(bodyTag, body),
    tbs = seq(header, wrappedBody);
  return seq(
    header,
    wrappedBody,
    explicit(0, bit(sign(tbs, privateKey, { primitive: 'cmp.protect' }))),
  );
}

export function verifyCMP(
  raw,
  { sender, recipient, publicKey, transactionID, recipNonce, at = now(), maxAge = 120 },
) {
  const root = parseDER(raw);
  requireThat(
    root.tag === 48 && root.children.length === 3 && root.children[0].tag === 48,
    'CMP_MESSAGE',
  );
  const [header, body, protection] = root.children,
    h = header.children;
  requireThat(
    h.length >= 3 &&
      intValue(h[0]) === 3n &&
      equal(h[1].raw, directoryName(sender)) &&
      equal(h[2].raw, directoryName(recipient)),
    'CMP_ADDRESS_OR_VERSION',
  );
  const f = new Map();
  let last = -1;
  for (const n of h.slice(3)) {
    requireThat(
      n.tag >= 0xa0 && n.tag <= 0xa8 && n.tag > last && n.children.length === 1,
      'CMP_HEADER',
    );
    last = n.tag;
    f.set(n.tag - 0xa0, n.children[0]);
  }
  requireThat(
    equal(f.get(1)?.raw, algID(publicKey.asymmetricKeyType)) &&
      protection.tag === 0xa0 &&
      protection.children.length === 1 &&
      protection.children[0].tag === 3 &&
      protection.children[0].value[0] === 0,
    'CMP_PROTECTION_ALGORITHM',
  );
  requireThat(
    verify(seq(header.raw, body.raw), protection.children[0].value.subarray(1), publicKey),
    'CMP_SIGNATURE',
  );
  const time = f.get(0)?.value.toString('ascii');
  requireThat(/^\d{14}Z$/.test(time ?? ''), 'CMP_TIME');
  const timestamp =
    Date.parse(
      `${time.slice(0, 4)}-${time.slice(4, 6)}-${time.slice(6, 8)}T${time.slice(8, 10)}:${time.slice(10, 12)}:${time.slice(12, 14)}Z`,
    ) / 1000;
  requireThat(
    Number.isFinite(timestamp) &&
      Math.abs(at - timestamp) <= maxAge &&
      equal(f.get(0).raw, generalizedTime(timestamp)),
    'CMP_TIME',
  );
  const tx = f.get(4)?.value,
    nonce = f.get(5)?.value,
    recipientNonce = f.get(6)?.value;
  requireThat(
    f.get(4)?.tag === 4 && f.get(5)?.tag === 4 && tx.length === 32 && nonce.length === 32,
    'CMP_NONCES',
  );
  if (transactionID) requireThat(equal(tx, transactionID), 'CMP_TRANSACTION');
  if (recipNonce) requireThat(equal(recipientNonce, recipNonce), 'CMP_RECIPIENT_NONCE');
  const info = f.get(8);
  let profile;
  if (info) {
    const [type, value] = info.children?.[0]?.children ?? [];
    requireThat(
      info.children?.length === 1 && value && type.tag === 6 && oidText(type) === PROFILE,
      'CMP_GENERAL_INFO',
    );
    const names = value.children;
    requireThat(names?.length === 1 && names[0].tag === 12, 'CMP_PROFILE');
    requireThat(isUtf8(names[0].value), 'CMP_PROFILE');
    profile = names[0].value.toString('utf8');
  }
  requireThat(body.tag >= 0xa0 && body.tag <= 0xba && body.children.length === 1, 'CMP_BODY');
  const content = BODY_CONTENT.get(body.tag - 0xa0);
  requireThat(
    content === undefined ||
      (body.children[0].tag === content && (content !== 5 || body.children[0].value.length === 0)),
    'CMP_BODY',
  );
  return {
    bodyTag: body.tag - 0xa0,
    body: body.children[0],
    transactionID: tx,
    senderNonce: nonce,
    recipNonce: recipientNonce,
    profile,
  };
}

// The RRA CMP adapter selects p10cr with pinned signature protection and explicit confirmation.
// Identity approval and issuance remain mandatory independent policy callbacks.
export class CMPService {
  constructor({
    journal,
    privateKey,
    senderCertificate,
    sender,
    clientName,
    clientPublicKey,
    profiles,
    authorize,
    issue,
    rejectCertificate = async () => {
      throw Error('CMP_REJECTION_HANDLER_REQUIRED');
    },
  }) {
    requireThat(
      typeof authorize === 'function' && typeof issue === 'function',
      'CMP_POLICY_REQUIRED',
    );
    // A certificate that does not fit the key is refused before a request is approved.
    if (senderCertificate !== undefined) protectionKeyID(privateKey, senderCertificate);
    Object.assign(this, {
      journal,
      privateKey,
      senderCertificate,
      sender,
      clientName,
      clientPublicKey,
      profiles,
      authorize,
      issue,
      rejectCertificate,
    });
  }
  async handle(raw) {
    const message = verifyCMP(raw, {
        sender: this.clientName,
        recipient: this.sender,
        publicKey: this.clientPublicKey,
      }),
      id = b64u(message.transactionID),
      old = this.journal.get('cmp', id),
      hash = sha512(raw);
    if (old && equal(old.value.lastRequestHash, hash) && old.value.response)
      return old.value.response;
    const reply = (tag, body, nonce = random()) =>
      protectCMP({
        sender: this.sender,
        recipient: this.clientName,
        privateKey: this.privateKey,
        senderCertificate: this.senderCertificate,
        transactionID: message.transactionID,
        senderNonce: nonce,
        recipNonce: message.senderNonce,
        bodyTag: tag,
        body,
      });
    if (message.bodyTag === 4) {
      requireThat(
        !old && !message.recipNonce && this.profiles.includes(message.profile),
        'CMP_INITIAL_STATE',
      );
      const csr = message.body.raw,
        parsed = verifyCSR(csr);
      this.journal.put('cmp', id, {
        state: 'PROCESSING',
        lastRequestHash: hash,
        expiresAt: now() + 300,
      });
      const approval = await this.authorize({
        csr,
        profile: message.profile,
        clientName: this.clientName,
        transactionID: message.transactionID,
      });
      requireThat(approval, 'CMP_RA_DENIED');
      // Record the issuance attempt first: if the issuer or this process fails before the
      // certificate is recorded, expire() still hands the attempt to the rejection handler.
      const pending = {
        state: 'PENDING_ISSUE',
        lastRequestHash: hash,
        csr,
        profile: message.profile,
        expiresAt: now() + 300,
      };
      const revision = this.journal.put('cmp', id, pending, 0);
      const certificate = await this.issue({ csr, approval, profile: message.profile });
      let response;
      try {
        const issued = parseCertificate(certificate);
        requireThat(
          equal(issued.spki, parsed.spki) && equal(issued.subject, parsed.subject),
          'CMP_ISSUED_BINDING',
        );
        const nonce = random(),
          body = seq(seq(seq(MINUS_ONE, seq(integer(0)), seq(explicit(0, certificate))))),
          expiresAt = now() + 300;
        response = reply(3, body, nonce);
        this.journal.put(
          'cmp',
          id,
          {
            state: 'AWAITING_CONFIRMATION',
            lastRequestHash: hash,
            response,
            certificate,
            nonce,
            expiresAt,
          },
          revision,
        );
        return response;
      } catch (error) {
        if (response) {
          const stored = this.#completed(id, Buffer.from(certificate));
          if (stored === undefined) throw error;
          if (stored) return response;
        }
        await this.#revokeUnconfirmed(id, pending, certificate, error);
        throw error;
      }
    }
    requireThat(
      message.bodyTag === 24 &&
        old?.value.state === 'AWAITING_CONFIRMATION' &&
        old.value.expiresAt > now() &&
        equal(message.recipNonce, old.value.nonce),
      'CMP_CONFIRM_STATE',
    );
    const confirmations = message.body.children;
    let accepted = false;
    if (confirmations.length) {
      requireThat(confirmations.length === 1, 'CMP_CONFIRM_COUNT');
      // CertStatus: certHash, certReqId, optional statusInfo, hashAlg.
      const c = confirmations[0].children,
        statusInfo = c?.length === 4 ? c[2] : undefined;
      requireThat(
        [3, 4].includes(c?.length) &&
          c[0].tag === 4 &&
          equal(c[1].raw, MINUS_ONE) &&
          equal(c.at(-1).raw, explicit(0, algID(OID.sha512))) &&
          equal(c[0].value, sha512(old.value.certificate)),
        'CMP_CONFIRM_HASH',
      );
      accepted = !statusInfo || confirmationStatus(statusInfo) === 0n;
    }
    if (!accepted) await this.rejectCertificate(old.value.certificate);
    const response = reply(19, der(5, Buffer.alloc(0)));
    this.journal.put(
      'cmp',
      id,
      { ...old.value, state: accepted ? 'CONFIRMED' : 'REJECTED', lastRequestHash: hash, response },
      old.revision,
    );
    return response;
  }
  // A certificate returned for a request that does not complete is recorded before it is
  // handed to the rejection handler, so a handler failure leaves it for expire(). The transaction
  // may have expired in the meantime, and the handler then knows the request only. It gets the
  // certificate also when the record cannot be written: nothing else names it then.
  async #revokeUnconfirmed(id, pending, certificate, error) {
    const produced = certificate instanceof Uint8Array ? Buffer.from(certificate) : undefined,
      row = { ...pending, ...(produced ? { certificate: produced } : {}), state: 'REVOKING' },
      revision = this.#record(id, row);
    try {
      await this.rejectCertificate(row.certificate, { transactionID: id, csr: pending.csr });
    } catch {
      if (produced && revision === undefined && this.#record(id, row) === undefined)
        throw Object.assign(new ProtocolError('CMP_ISSUANCE_UNRECORDED'), { cause: error });
      return;
    }
    this.#record(id, { ...row, state: 'REJECTED' }, revision);
  }
  // A peer can have changed the state of a completed row since then. An unreadable row leaves the
  // outcome of the write unknown.
  #completed(id, certificate) {
    try {
      const row = this.journal.get('cmp', id);
      return Boolean(row?.value.response) && equal(row.value.certificate, certificate);
    } catch {
      return undefined;
    }
  }
  // Only the row of this request is changed. The error of the request is the one to report, not a
  // second one of the journal.
  #record(id, value, revision) {
    try {
      if (revision === undefined) {
        const row = this.journal.get('cmp', id);
        if (
          !['PENDING_ISSUE', 'REVOKING', 'EXPIRED'].includes(row?.value.state) ||
          !equal(row.value.csr, value.csr)
        )
          return;
        revision = row.revision;
      }
      return this.journal.put('cmp', id, value, revision);
    } catch {}
  }
  async expire() {
    const failures = [];
    for (const { id } of this.journal.list('cmp')) {
      try {
        const row = this.journal.get('cmp', id);
        if (!row) continue;
        const { state, expiresAt, certificate, csr } = row.value;
        if (expiresAt > now()) continue;
        if (['AWAITING_CONFIRMATION', 'PENDING_ISSUE', 'REVOKING'].includes(state)) {
          // PENDING_ISSUE has no recorded certificate: the handler receives the request so the
          // issuer can revoke whatever it issued for it. The row is taken first, so an issuance that
          // is still running cannot complete it.
          const revision = this.journal.put(
            'cmp',
            id,
            { ...row.value, state: 'REVOKING' },
            row.revision,
          );
          await this.rejectCertificate(certificate, { transactionID: id, csr });
          if (this.journal.get('cmp', id)?.revision === revision)
            this.journal.put('cmp', id, { ...row.value, state: 'EXPIRED' }, revision);
        } else if (state === 'PROCESSING')
          this.journal.put('cmp', id, { ...row.value, state: 'EXPIRED' }, row.revision);
      } catch (error) {
        failures.push(error);
      }
    }
    if (failures.length) throw failures[0];
  }
}

// PKIStatusInfo: status, optional statusString, optional failInfo. A certificate is accepted
// only with status accepted (0); rejection (2) revokes it.
function confirmationStatus(node) {
  const [status, ...rest] = node.tag === 0x30 ? node.children : [];
  requireThat(status?.tag === 2 && rest.length <= 2, 'CMP_CONFIRM_STATUS');
  const value = intValue(status);
  requireThat(value === 0n || value === 2n, 'CMP_CONFIRM_STATUS');
  let i = 0;
  if (rest[i]?.tag === 0x30) {
    requireThat(
      rest[i].children.length > 0 && rest[i].children.every((n) => n.tag === 12),
      'CMP_CONFIRM_STATUS',
    );
    i++;
  }
  if (rest[i]?.tag === 3) i++;
  requireThat(i === rest.length, 'CMP_CONFIRM_STATUS');
  return value;
}

export class CMPClient {
  constructor({
    url,
    privateKey,
    senderCertificate,
    sender,
    recipient,
    serverPublicKey,
    issuerPublicKey,
    allowLoopback = false,
  }) {
    Object.assign(this, {
      url,
      privateKey,
      senderCertificate,
      sender,
      recipient,
      serverPublicKey,
      issuerPublicKey,
      allowLoopback,
    });
  }
  async post(bytes) {
    const r = await requestBytes(this.url, {
      method: 'POST',
      headers: { 'content-type': 'application/pkixcmp' },
      body: bytes,
      allowLoopback: this.allowLoopback,
    });
    requireThat(
      r.status === 200 && r.headers.get('content-type')?.split(';')[0] === 'application/pkixcmp',
      'CMP_HTTP',
    );
    return r.body;
  }
  async enroll({ csr, profile }) {
    const transactionID = random(),
      senderNonce = random(),
      request = protectCMP({ ...this, transactionID, senderNonce, bodyTag: 4, body: csr, profile });
    const response = verifyCMP(await this.post(request), {
      sender: this.recipient,
      recipient: this.sender,
      publicKey: this.serverPublicKey,
      transactionID,
      recipNonce: senderNonce,
    });
    requireThat(response.bodyTag === 3, 'CMP_RESPONSE_TYPE');
    requireThat(
      response.body.children.length === 1 && response.body.children[0].children?.length === 1,
      'CMP_RESPONSE_COUNT',
    );
    const c = response.body.children[0].children[0].children;
    requireThat(
      c?.length === 3 &&
        equal(c[0].raw, MINUS_ONE) &&
        c[1].children?.[0]?.tag === 2 &&
        intValue(c[1].children[0]) === 0n &&
        c[2].children?.length === 1 &&
        c[2].children[0].tag === 0xa0 &&
        c[2].children[0].children.length === 1,
      'CMP_CERTIFICATE_RESPONSE',
    );
    const certificate = c[2].children[0].children[0].raw;
    const confirm = async (statusInfo) => {
      const confirmNonce = random(),
        confirmation = protectCMP({
          ...this,
          transactionID,
          senderNonce: confirmNonce,
          recipNonce: response.senderNonce,
          bodyTag: 24,
          body: seq(
            seq(
              octet(sha512(certificate)),
              MINUS_ONE,
              ...(statusInfo ? [statusInfo] : []),
              explicit(0, algID(OID.sha512)),
            ),
          ),
        });
      const ack = verifyCMP(await this.post(confirmation), {
        sender: this.recipient,
        recipient: this.sender,
        publicKey: this.serverPublicKey,
        transactionID,
        recipNonce: confirmNonce,
      });
      requireThat(
        ack.bodyTag === 19 && equal(ack.body.raw, der(5, Buffer.alloc(0))),
        'CMP_CONFIRM_ACK',
      );
    };
    try {
      reportingConstraints(undefined, (hold) => {
        const cert = validateCertificate(
            certificate,
            this.issuerPublicKey,
            { profileID: profile },
            hold,
          ),
          requested = verifyCSR(csr);
        requireThat(
          equal(cert.spki, requested.spki) && equal(cert.subject, requested.subject),
          'CMP_CERTIFICATE_BINDING',
        );
      });
    } catch (error) {
      // RFC 9810 section 5.3.18: reject the certificate explicitly so the RA revokes it.
      await confirm(seq(integer(2))).catch(() => {});
      throw error;
    }
    await confirm();
    return certificate;
  }
}
