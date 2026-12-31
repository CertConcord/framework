import {
  seq,
  set,
  oid,
  octet,
  bit,
  integer,
  der,
  parseDER,
  oidText,
  intValue,
  spki,
  publicFromDER,
  sign,
  verify,
  equal,
  requireThat,
  now,
  D,
  H,
  sha512,
  keyID,
  b64u,
  random,
  dcbor,
  decodeCBOR,
} from './core.mjs';
import {
  algID,
  attribute,
  signCMS,
  parseCertificate,
  issueCertificate,
  sameName,
  extension,
  RRA,
} from './pki.mjs';
import { readControl } from './state.mjs';
import { reportingConstraints } from './no-revocation.mjs';
import { kemChallenge } from './protection.mjs';
import { requireMTCSubjectKey } from './mtc.mjs';
import { snapshotIssuanceScope, issuanceRequestID, requireIssuanceAuthority } from './enrollment-scope.mjs';
const snapshot = (value) => decodeCBOR(dcbor(value));

function approvalCSR(parsed) {
  return {
    ...snapshot({
      subject: parsed.subject,
      spki: parsed.spki,
      possessionMode: parsed.possessionMode,
      requestHash: parsed.requestHash,
    }),
    publicKey: publicFromDER(parsed.spki),
    attributes: new Map([...parsed.attributes].map(([id, value]) => [id, parseDER(value.raw)])),
  };
}

export const possessionOID = '1.3.6.1.4.1.22112.2.1';
// DOCUMENT section 5.1: the RA accepts a challenge valid for at most this many seconds.
export const KEM_POSSESSION_MAX_LIFETIME = 120;
const kemAnswerHash = (answer) =>
  H('KEMPossessionAnswer', Buffer.isBuffer(answer) ? answer : Buffer.alloc(0));
export class KEMPossessionService {
  constructor({ journal, audience }) {
    Object.assign(this, { journal, audience });
  }
  challenge(publicKey, { subjectID, lifetime = KEM_POSSESSION_MAX_LIFETIME }) {
    requireThat(Number.isSafeInteger(lifetime) && lifetime > 0 && lifetime <= KEM_POSSESSION_MAX_LIFETIME, 'KEM_POP_LIFETIME');
    const createdAt = now(),
      result = kemChallenge(publicKey, {
        subjectID,
        audience: this.audience,
        expiresAt: createdAt + lifetime,
      }),
      id = b64u(result.challenge.context.requestID);
    // The row holds only a hash of the answer, so a reader of the journal cannot answer for
    // the key holder.
    const expectedHash = kemAnswerHash(result.expected);
    result.expected.fill(0);
    this.journal.put('kem-pop', id, {
      context: result.challenge.context,
      spki: spki(publicKey),
      expectedHash,
      createdAt,
      used: false,
    });
    return result.challenge;
  }
  verify(requestID, response, { subjectID, publicKey }) {
    return this.journal.transaction(() => {
      const id = b64u(requestID),
        r = this.journal.get('kem-pop', id);
      // The lifetime is measured from the RA's own recorded creation time; a row
      // without one cannot show its lifetime and is rejected.
      requireThat(
        !r ||
          (Number.isSafeInteger(r.value.createdAt) &&
            r.value.context.expiresAt - r.value.createdAt <= KEM_POSSESSION_MAX_LIFETIME),
        'KEM_POP_LIFETIME',
      );
      requireThat(
        r &&
          !r.value.used &&
          r.value.context.expiresAt > now() &&
          r.value.context.audience === this.audience &&
          equal(r.value.context.subjectID, subjectID) &&
          equal(r.value.spki, spki(publicKey)) &&
          equal(r.value.expectedHash, kemAnswerHash(response)),
        'KEM_POP_INVALID_OR_REPLAY',
      );
      this.journal.put(
        'kem-pop',
        id,
        { context: r.value.context, spki: r.value.spki, createdAt: r.value.createdAt, used: true },
        r.revision,
      );
      return {
        possessionMode: 'DIRECT_PROOF',
        requestID,
        subjectID,
        keyID: keyID(publicKey),
        evidenceHash: H('KEMPossessionEvidence', { context: r.value.context, response }),
      };
    });
  }
}
export function createCSR({
  subject,
  publicKey,
  privateKey,
  attributes = [],
  possessionCertificate,
}) {
  if (possessionCertificate) {
    const c = parseCertificate(possessionCertificate);
    attributes = [
      ...attributes,
      attribute(possessionOID, seq(seq(c.issuer, integer(c.serial)), possessionCertificate)),
    ];
  }
  const info = seq(
    integer(0),
    subject,
    spki(publicKey),
    der(0xa0, parseDER(set(...attributes)).value),
  );
  return seq(
    info,
    algID(privateKey.asymmetricKeyType),
    bit(sign(info, privateKey, { primitive: 'enrollment.createCSR' })),
  );
}
export function prepareCSR({ subject, publicKey, attributes = [] }) {
  const info = seq(
    integer(0),
    subject,
    spki(publicKey),
    der(0xa0, parseDER(set(...attributes)).value),
  );
  return { info, publicKey, algorithm: algID(publicKey.asymmetricKeyType) };
}
export function completeCSR(prepared, signature) {
  requireThat(verify(prepared.info, signature, prepared.publicKey), 'CSR_SIGNATURE');
  const csr = seq(prepared.info, prepared.algorithm, bit(signature));
  verifyCSR(csr);
  return csr;
}
// RFC 2986 section 4.1 and RFC 5280 section 4.2: a list of extensions with one instance of each. Every
// reader of the list relies on it, because each of them looks for the first extension with its name.
// A critical field is written only when it is true. The other attribute carries such a list too and is
// not read here, while an issuer that gets the request can read it.
const extensionRequest = '1.2.840.113549.1.9.14',
  otherExtensionRequest = '1.3.6.1.4.1.311.2.1.14';
function requireExtensionRequest(attributes) {
  requireThat(!attributes.has(otherExtensionRequest), 'CSR_EXTENSION_REQUEST');
  const list = attributes.get(extensionRequest);
  if (!list) return;
  requireThat(
    list.tag === 0x30 &&
      list.children.every(
        ({ tag, children }) =>
          tag === 0x30 &&
          [2, 3].includes(children.length) &&
          children[0].tag === 6 &&
          (children.length === 2 ||
            (children[1].tag === 1 && equal(children[1].value, Buffer.of(0xff)))) &&
          children.at(-1).tag === 4,
      ),
    'CSR_EXTENSION_REQUEST',
  );
  const names = list.children.map(({ children }) => oidText(children[0]));
  requireThat(new Set(names).size === names.length, 'CSR_EXTENSION_REQUEST');
}
export function verifyCSR(
  raw,
  { validatePossessionCertificate, expectedSubject, expectedSPKI } = {},
) {
  const r = parseDER(raw);
  requireThat(r.tag === 0x30 && r.children.length === 3, 'CSR_STRUCTURE');
  const [info, algorithm, signature] = r.children;
  requireThat(
    info.tag === 0x30 &&
      info.children.length === 4 &&
      intValue(info.children[0]) === 0n &&
      algorithm.tag === 0x30 &&
      signature.tag === 3,
    'CSR_STRUCTURE',
  );
  const [_, subject, pub, attributes] = info.children,
    publicKey = publicFromDER(pub.raw),
    attrs = new Map();
  requireThat(subject.tag === 0x30, 'CSR_SUBJECT_STRUCTURE');
  for (const rdn of subject.children) {
    requireThat(rdn.tag === 0x31 && rdn.children.length > 0, 'CSR_SUBJECT_STRUCTURE');
    for (const a of rdn.children) {
      requireThat(
        a.tag === 0x30 && a.children.length === 2 && a.children[0].tag === 6,
        'CSR_SUBJECT_STRUCTURE',
      );
      oidText(a.children[0]);
    }
  }
  requireThat(attributes.tag === 0xa0, 'CSR_ATTRIBUTES');
  parseDER(der(0x31, attributes.value));
  for (const a of attributes.children) {
    requireThat(
      a.tag === 0x30 &&
        a.children.length === 2 &&
        a.children[0].tag === 6 &&
        a.children[1].tag === 0x31,
      'CSR_ATTRIBUTE_STRUCTURE',
    );
    const id = oidText(a.children[0]);
    requireThat(!attrs.has(id) && a.children[1].children.length === 1, 'CSR_DUPLICATE_ATTRIBUTE');
    attrs.set(id, a.children[1].children[0]);
  }
  requireExtensionRequest(attrs);
  let signingKey = publicKey,
    mode = 'DIRECT_SIGNATURE';
  if (attrs.has(possessionOID)) {
    requireThat(
      publicKey.asymmetricKeyType.startsWith('ml-kem-') &&
        typeof validatePossessionCertificate === 'function',
      'CSR_POSSESSION_POLICY',
    );
    const statement = attrs.get(possessionOID);
    requireThat(statement.children.length === 2, 'CSR_POSSESSION_CERTIFICATE_REQUIRED');
    const rawCert = statement.children[1].raw;
    requireThat(validatePossessionCertificate(rawCert) === true, 'CSR_POSSESSION_TRUST');
    const cert = parseCertificate(rawCert);
    requireThat(
      equal(statement.children[0].raw, seq(cert.issuer, integer(cert.serial))),
      'CSR_POSSESSION_SIGNER',
    );
    requireThat(equal(cert.subject, subject.raw), 'CSR_POSSESSION_SUBJECT');
    const san = attrs.get(extensionRequest);
    if (san) {
      const requestedSAN = san.children.find((e) => oidText(e.children[0]) === '2.5.29.17');
      if (requestedSAN)
        requireThat(
          equal(requestedSAN.children.at(-1).value, cert.extensions.get('2.5.29.17')?.value),
          'CSR_POSSESSION_SAN',
        );
    }
    signingKey = cert.publicKey;
    mode = 'SIGNED_STATEMENT';
  }
  requireThat(
    equal(algorithm.raw, algID(signingKey.asymmetricKeyType)) &&
      signature.value[0] === 0 &&
      verify(info.raw, signature.value.subarray(1), signingKey),
    'CSR_SIGNATURE',
  );
  if (expectedSubject) requireThat(equal(subject.raw, expectedSubject), 'CSR_SUBJECT');
  if (expectedSPKI) requireThat(equal(pub.raw, expectedSPKI), 'CSR_SPKI');
  return {
    subject: subject.raw,
    spki: pub.raw,
    publicKey,
    attributes: attrs,
    possessionMode: mode,
    requestHash: sha512(raw),
  };
}
export function issueRAR(request, { privateKey, certificate }) {
  snapshotIssuanceScope(request.issuanceScope);
  requireThat(
    request.schemaVersion === 2 &&
      request.expiresAt > now() &&
      request.expiresAt - now() <= 300 &&
      request.requestID.length === 32 &&
      request.subjectID.length === 32 &&
      request.spkiHash.length === 64 &&
      request.policyHash.length === 64,
    'RAR_FIELDS',
  );
  return signCMS({ content: D('RegistrationAuthorization', request), certificate }, privateKey);
}
export class RegistrationAuthority {
  constructor({ journal, certificate, privateKey, approve, keyBindings, kemPossession }) {
    requireThat(typeof approve === 'function', 'RA_POLICY_REQUIRED');
    Object.assign(this, { journal, certificate, privateKey, approve, keyBindings, kemPossession });
  }
  async authorize({
    csr,
    subjectID,
    profileID,
    policyHash,
    identityEvidenceHash,
    validatePossessionCertificate,
    keyBindingID,
    kemProof,
    issuanceScope,
  }) {
    // Own the request before invoking any policy or admission callback. Callback views
    // are separate values: freezing an object does not freeze the bytes in its Buffers.
    ({ csr, subjectID, profileID, policyHash, identityEvidenceHash, keyBindingID, kemProof, issuanceScope } =
      snapshot({
        csr,
        subjectID,
        profileID,
        policyHash,
        identityEvidenceHash,
        issuanceScope: snapshotIssuanceScope(issuanceScope),
        ...(keyBindingID !== undefined ? { keyBindingID } : {}),
        ...(kemProof !== undefined ? { kemProof } : {}),
      }));
    requireThat(
      profileID !== 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1' || (this.keyBindings && keyBindingID),
      'PASSKEY_ADMISSION_REQUIRED',
    );
    const admission =
      profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1'
        ? snapshot(
            this.keyBindings.forIssuance(
              snapshot(keyBindingID),
              snapshot({
                csr,
                subjectID,
                profileID,
                policyHash,
                identityEvidenceHash,
              }),
            ),
          )
        : null;
    const parsed = verifyCSR(csr, {
      validatePossessionCertificate: validatePossessionCertificate
        ? (certificate) => validatePossessionCertificate(Buffer.from(certificate))
        : undefined,
    });
    // An MTC request is approved only for a subject key its profile admits, so no RAR can
    // lead the CA to log an entry its verifier rejects.
    if (issuanceScope.representation === 'MTC')
      requireMTCSubjectKey(profileID, publicFromDER(parsed.spki));
    let possession;
    if (profileID === 'CERTCONCORD-DOC-ENC-v1') {
      requireThat(this.kemPossession && kemProof, 'RA_KEM_POSSESSION_REQUIRED');
      possession = snapshot(
        this.kemPossession.verify(Buffer.from(kemProof.requestID), Buffer.from(kemProof.response), {
          subjectID: Buffer.from(subjectID),
          publicKey: publicFromDER(parsed.spki),
        }),
      );
    }
    const decision = await this.approve({
      ...snapshot({ subjectID, profileID, policyHash, identityEvidenceHash, issuanceScope }),
      csr: approvalCSR(parsed),
      ...(admission ? { keyBinding: snapshot(admission.binding) } : {}),
    });
    requireThat(decision?.approved === true, 'RA_DENIED');
    const request = {
      schemaVersion: 2,
      requestID: random(),
      subjectID,
      profileID,
      policyHash,
      identityEvidenceHash,
      issuanceScope,
      spkiHash: sha512(parsed.spki),
      csrHash: sha512(csr),
      possessionMode: parsed.possessionMode,
      issuedAt: now(),
      expiresAt: now() + 120,
      ...(possession ? { kemPossessionEvidenceHash: possession.evidenceHash } : {}),
      ...(admission
        ? { keyBindingID: admission.binding.bindingID, keyBindingHash: admission.hash }
        : {}),
    };
    return issueRAR(request, this);
  }
}
export class AuthorizedIssuer {
  constructor({
    journal,
    raCertificate,
    privateKey,
    issuer,
    policyHash,
    allowedProfiles,
    validatePossessionCertificate,
    approvedExtensions = () => [],
    keyAssurance = { level: 'KAL1', custody: 'SOFTWARE' },
    keyBindings,
    issuanceScope,
    authorityResolver,
    issuerCertificate,
  }) {
    Object.assign(this, {
      journal,
      raCertificate,
      privateKey,
      issuer,
      policyHash,
      allowedProfiles,
      validatePossessionCertificate,
      approvedExtensions,
      keyAssurance,
      keyBindings,
      issuanceScope: snapshotIssuanceScope(issuanceScope),
      authorityResolver,
      issuerCertificate,
    });
    requireThat(this.issuanceScope.representation === 'X509', 'ISSUANCE_SCOPE');
  }
  issue({ csr, rar }) {
    const r = readControl(rar, 'RegistrationAuthorization', this.raCertificate),
      p = verifyCSR(csr, { validatePossessionCertificate: this.validatePossessionCertificate });
    // DTI section 13: an identical retry of a durably issued request returns that result. Its
    // RAR was checked against the decision interval when it was consumed, so the retry is not
    // refused after expiry; the RA's authority still uses current knowledge.
    const stored = this.journal.get('issuance', issuanceRequestID(r))?.value,
      reconciling = Boolean(stored && equal(stored.rarHash, sha512(rar)));
    requireIssuanceAuthority(r, this, now(), reconciling ? { committedAt: r.issuedAt } : {});
    requireThat(
      r.schemaVersion === 2 &&
        (reconciling || r.expiresAt > now()) &&
        r.issuedAt <= now() &&
        r.expiresAt - r.issuedAt <= 300 &&
        equal(r.policyHash, this.policyHash) &&
        this.allowedProfiles.includes(r.profileID) &&
        equal(r.spkiHash, sha512(p.spki)) &&
        equal(r.csrHash, sha512(csr)) &&
        r.possessionMode === p.possessionMode,
      'ISSUANCE_AUTHORIZATION',
    );
    requireThat(
      r.profileID !== 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1' || (this.keyBindings && r.keyBindingID),
      'PASSKEY_ADMISSION_REQUIRED',
    );
    const admission =
      r.profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1'
        ? reportingConstraints(undefined, (hold) => {
            const admitted = this.keyBindings.forIssuance(r.keyBindingID, { ...r, csr }, hold);
            requireThat(equal(admitted.hash, r.keyBindingHash), 'PASSKEY_RA_BINDING');
            return admitted;
          })
        : null;
    return this.journal.transaction(() => {
      const id = issuanceRequestID(r),
        prior = this.journal.get('issuance', id);
      if (prior) {
        requireThat(equal(prior.value.rarHash, sha512(rar)), 'ISSUANCE_CONFLICT');
        return prior.value.certificate;
      }
      const serial = BigInt('0x' + random(16).toString('hex')),
        extraExtensions = [
          extension(RRA['id-pe-certconcordAuthorizationID'], octet(H('RegistrationAuthorization', r))),
          extension(
            RRA['id-pe-certconcordKeyAssurance'],
            octet(D('KeyAssurance', admission?.assurance ?? this.keyAssurance)),
          ),
          ...(admission
            ? [extension(RRA['id-pe-certconcordPasskeyBinding'], octet(admission.hash), true)]
            : []),
          ...this.approvedExtensions(p, r),
        ],
        certificate = issueCertificate(
          {
            publicKey: p.publicKey,
            subject: p.subject,
            issuer: this.issuer,
            // The certificate of the issuing role can have another name than the issuer.
            issuerCertificate:
              this.issuerCertificate &&
              sameName(parseCertificate(this.issuerCertificate).subject, this.issuer)
                ? this.issuerCertificate
                : undefined,
            serial,
            profileID: r.profileID,
            extraExtensions,
            ...(admission
              ? { notAfter: Math.min(now() + 86400, admission.binding.expiresAt) }
              : {}),
          },
          this.privateKey,
        );
      parseCertificate(certificate);
      this.journal.put('issuance', id, { rarHash: sha512(rar), certificate });
      return certificate;
    });
  }
}
