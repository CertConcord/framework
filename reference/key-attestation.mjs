import { X509Certificate, verify as cryptoVerify } from 'node:crypto';
import {
  D,
  H,
  sha256,
  keyID,
  equal,
  requireThat,
  now,
  parseDER,
  intValue,
  spki,
  b64u,
  certificateFromDER,
  PublicKeyAlgorithmError,
  ProtocolError,
  publicFromJWK,
} from './core.mjs';
import {
  certificateSignedBy,
  issuingRoots,
  namesIssuer,
  pathRoot,
  sameName,
  unreadableIssuers,
  isEndEntity,
  parseCertificate,
  validateKeyUsage,
} from './pki.mjs';
import { noteFaults as notePathFaults, reportingConstraints, reportingFaults } from './no-revocation.mjs';
import { p1363ToDER } from './ecdsa.mjs';
import { decodeJSON } from './json.mjs';
import { authorizations, number, readAttestationDER, typed } from './attestation-der.mjs';

export { readAttestationDER };

export const ANDROID_KEY_OID = '1.3.6.1.4.1.11129.2.1.17';
export const APPLE_NONCE_OID = '1.2.840.113635.100.8.11.1';
const criticalOIDs = new Set(['2.5.29.19', '2.5.29.15', '2.5.29.37']);
const fail = (condition, suffix) => requireThat(condition, 'KEY_ATTESTATION_' + suffix);

const numbers = (node) => typed(node, 17).children.map((n) => number(n));
const octets = (node) => typed(node, 4).value;

// Android, Apple and PSCP attestation use `strict`. WebAuthn 8.2.1 does not require keyUsage in a
// leaf, and a trust anchor is an installed key and name: RFC 5280 does not require its extensions.
const strict = Object.freeze({
  leafKeyUsage: true,
  anchorKeyUsage: true,
  criticalAnchorConstraints: true,
});
const webauthn = Object.freeze({
  leafKeyUsage: false,
  anchorKeyUsage: false,
  criticalAnchorConstraints: false,
});
const trustAnchors = (roots) =>
  roots.map((b) => (b instanceof X509Certificate ? b : certificateFromDER(b)));
const issuedBy = (cert, issuer) =>
  cert.checkIssued(issuer) && certificateSignedBy(cert, issuer.publicKey);
function unreadableAttestationIssuers(cert, roots) {
  return unreadableIssuers(roots, (root) => namesIssuer(cert, root), (parsed) => {
    const authorityID = parseCertificate(cert.raw, { deferUnsupported: true }).extensions.get('2.5.29.35');
    const fields = authorityID ? parseDER(authorityID.value).children ?? [] : [];
    const key = fields.find(({ tag }) => tag === 0x80),
      names = fields.find(({ tag }) => tag === 0xa1)?.children.filter(({ tag }) => tag === 0xa4) ?? [],
      number = fields.find(({ tag }) => tag === 0x82),
      ski = parsed.extensions.get('2.5.29.14');
    return (!key || !ski || equal(key.value, parseDER(ski.value).value)) &&
      (!number || intValue({ tag: 2, value: number.value }) === parsed.serial) &&
      (!names.length || names.some(({ children }) => children[0] && sameName(children[0].raw, parsed.issuer)));
  });
}
function distinctCertificates(chain, x5c) {
  // The evidence hash covers the submitted bytes, so each entry must be exactly one certificate.
  fail(
    chain.every((c, i) => equal(c.raw, x5c[i])),
    'CHAIN_ENCODING',
  );
  fail(new Set(chain.map((c) => c.fingerprint256)).size === chain.length, 'CHAIN_LOOP');
}
// The path constraints of `anchor` are not read.
const noteFaults = (chain, hold, anchor) => {
  for (const [i, cert] of chain.entries())
    hold(parseCertificate(cert.raw, { deferUnsupported: true }).extensions, 'KEY_ATTESTATION', {
      place: cert === anchor ? undefined : i === 0 ? 'LEAF' : 'CA',
    });
};
const currentStatus = (s, at) =>
  s?.status === 'GOOD' &&
  s.checkedAt <= at &&
  at - s.checkedAt <= 86400 &&
  s.nextUpdate > at &&
  Buffer.isBuffer(s.evidenceHash) &&
  s.evidenceHash.length === 64;
/** Checks the certificates of a path, leaf first, and returns the earliest end of their validity. */
function checkPath(chain, at, rules, keyFailures, visit, selected) {
  let expiry = Infinity;
  let nonSelfIssuedCAsBelow = 0;
  for (let i = 0; i < chain.length; i++) {
    const cert = chain[i],
      parsed = parseCertificate(cert.raw, { deferUnsupported: true });
    if (parsed.keyFailure) keyFailures.push(parsed.keyFailure);
    fail(parsed.notBefore <= at && parsed.notAfter > at, 'CERTIFICATE_TIME');
    expiry = Math.min(expiry, parsed.notAfter);
    for (const [id, ext] of parsed.extensions)
      fail(!ext.critical || criticalOIDs.has(id), 'CRITICAL_EXTENSION');
    const anchor = i === chain.length - 1,
      usage = parsed.extensions.get('2.5.29.15'),
      optional = (i === 0 && !rules.leafKeyUsage) || (anchor && !rules.anchorKeyUsage);
    const bits =
      !usage && optional
        ? undefined
        : validateKeyUsage(usage, undefined, 'KEY_ATTESTATION_KEY_USAGE');
    const bc = parsed.extensions.get('2.5.29.19');
    let pathLength;
    if (bc) {
      const constraint = parseDER(bc.value),
        fields = constraint.children;
      fail(
        constraint.tag === 0x30 &&
          [0, 1, 2].includes(fields?.length) &&
          (fields.length === 0 || equal(fields[0].raw, Buffer.from('0101ff', 'hex'))) &&
          (fields.length < 2 || fields[1].tag === 2),
        'CA_CONSTRAINTS',
      );
      if (fields.length === 2) pathLength = intValue(fields[1]);
    }
    if (i === 0)
      fail(
        !cert.ca && isEndEntity(parsed.extensions) && (!bits || bits[0] & 128),
        'LEAF_USAGE',
      );
    else {
      fail(cert.ca && (!bits || bits[0] & 4), 'CA_USAGE');
      fail(bc?.critical || (anchor && !rules.criticalAnchorConstraints), 'CA_CONSTRAINTS');
      if (pathLength !== undefined)
        fail(pathLength >= BigInt(nonSelfIssuedCAsBelow), 'PATH_LENGTH');
    }
    if (i + 1 < chain.length) {
      // The search for the root has checked the one that it selected.
      const issuer = chain[i + 1];
      if (issuer !== selected) {
        try {
          fail(
            issuedBy(cert, issuer) || unreadableAttestationIssuers(cert, [issuer]).length,
            'CHAIN_SIGNATURE',
          );
        } catch (error) {
          if (!(error instanceof PublicKeyAlgorithmError)) throw error;
        }
      }
      visit?.(cert, issuer);
    }
    if (i > 0 && !equal(parsed.issuer, parsed.subject)) nonSelfIssuedCAsBelow++;
  }
  return expiry;
}
/**
 * The path of an Android, Apple or PSCP attestation up to a selected root. A certificate that
 * contradicts itself about revocation, the root included, is refused after every status. So is a
 * path constraint below the root that is not processed, or it is noted with the `hold` of a caller.
 */
export function verifiedChain(x5c, policy, at, hold) {
  return reportingFaults(hold, (hold) => chainFacts(x5c, policy, at, hold));
}
/**
 * For evidence that is not accepted in any case, because an algorithm is not supported: refuses the
 * path that verifiedChain refuses, and then a revoked certificate. A status that is missing or not
 * current is not refused.
 */
export function refuseWrongChain(x5c, policy, at, hold) {
  return reportingFaults(hold, (hold) => {
    const { chain, selected } = selectedChain(x5c, policy, at);
    const keyFailures = [];
    checkPath(chain, at, strict, keyFailures, undefined, selected);
    for (const [i, cert] of chain.slice(0, -1).entries()) {
      let s;
      try {
        s = policy.status(cert, { at, issuer: chain[i + 1] });
      } catch {
        // A failed lookup says nothing about the certificate.
      }
      fail(s?.status !== 'REVOKED', 'REVOKED');
    }
    noteFaults(chain, hold, chain.at(-1));
    notePathFaults(hold, keyFailures);
    return {
      leaf: parseCertificate(chain[0].raw, { deferUnsupported: true }),
      rootHash: sha256(chain.at(-1).raw),
    };
  });
}
function selectedChain(x5c, { roots, status }, at) {
  fail(
    Array.isArray(x5c) &&
      x5c.length >= 1 &&
      x5c.length <= 6 &&
      x5c.every((b) => Buffer.isBuffer(b) && b.length <= 16384),
    'CHAIN',
  );
  fail(Array.isArray(roots) && roots.length > 0 && typeof status === 'function', 'TRUST_POLICY');
  let chain;
  try {
    chain = x5c.map((b) => certificateFromDER(b));
  } catch (error) {
    if (!(error instanceof ProtocolError) || error.code !== 'CERTIFICATE_STRUCTURE') throw error;
    fail(false, 'CHAIN_ENCODING');
  }
  const anchors = trustAnchors(roots);
  distinctCertificates(chain, x5c);
  let root = anchors.find((r) => equal(r.raw, chain.at(-1).raw)),
    selected;
  if (!root) {
    const last = chain.at(-1);
    root = pathRoot(
      last,
      anchors,
      (r) => last.checkIssued(r),
      () => unreadableAttestationIssuers(last, anchors),
      (candidate, noted) => {
        checkPath([...chain, candidate], at, strict, [], undefined, candidate);
        noteFaults([candidate], noted, candidate);
      },
    );
    fail(root, 'UNTRUSTED_ROOT');
    selected = root;
    chain.push(root);
  }
  fail(chain.length >= 2, 'SELF_ATTESTED');
  return { chain, selected };
}
function chainFacts(x5c, policy, at, hold) {
  const { chain, selected } = selectedChain(x5c, policy, at),
    evidence = [],
    keyFailures = [];
  const expiry = checkPath(
    chain,
    at,
    strict,
    keyFailures,
    (cert, issuer) => {
      // Status is fetched or validated by the trusted server adapter, never supplied as a client claim.
      const s = policy.status(cert, { at, issuer });
      fail(currentStatus(s, at), 'STATUS');
      evidence.push(s.evidenceHash);
    },
    selected,
  );
  noteFaults(chain, hold, chain.at(-1));
  notePathFaults(hold, keyFailures);
  return {
    chain,
    leaf: parseCertificate(chain[0].raw, { deferUnsupported: true }),
    expiresAt: expiry,
    statusEvidenceHash: H('AttestationStatus', evidence),
    rootHash: sha256(chain.at(-1).raw),
  };
}
/**
 * The path of the certificates that `readRegistration` returned. A path that is wrong, or in which
 * a certificate is revoked, is refused. Returns null when the path holds, and otherwise the reason
 * why it could not be decided: a trust anchor or a status is missing. Every status is asked for
 * before that answer, so that one unknown status does not hide the revocation of another one. A
 * certificate below the trust anchor that contradicts itself about revocation is refused after them.
 * A path constraint there that is not processed is the reason before any missing input.
 */
export function attestationPathReason(x5c, policy, at) {
  try {
    return reportingFaults(undefined, (hold) => undecidedPathReason(x5c, policy, at, hold));
  } catch (error) {
    if (error.code !== 'KEY_ATTESTATION_CERTIFICATE_CONSTRAINTS_UNSUPPORTED') throw error;
    return 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED';
  }
}
function undecidedPathReason(x5c, { roots, status }, at, hold) {
  fail(Array.isArray(roots), 'TRUST_POLICY');
  let sent;
  try {
    sent = x5c.map((b) => certificateFromDER(b));
  } catch {
    fail(false, 'CHAIN_ENCODING');
  }
  distinctCertificates(sent, x5c);
  const anchors = trustAnchors(roots),
    last = sent.at(-1),
    leafIsAnchor = anchors.some((r) => equal(r.raw, sent[0].raw));
  // Several anchors can have the name and key of the issuer, for example a renewed root.
  const named = (r) => !equal(r.raw, last.raw) && last.checkIssued(r),
    { issuers } = issuingRoots(last, anchors, named),
    paths = issuers.map((r) => [...sent, r]);
  if (sent.length > 1 && anchors.some((r) => equal(r.raw, last.raw))) paths.unshift(sent);
  if (!paths.length && !leafIsAnchor) {
    const others = anchors.filter((r) => !equal(r.raw, last.raw));
    paths.push(...unreadableAttestationIssuers(last, others).map((anchor) => [...sent, anchor]));
  }
  const anchored = paths.length > 0;
  if (!anchored) {
    fail(!anchors.length || leafIsAnchor, 'UNTRUSTED_ROOT');
    paths.push(sent);
  }
  let path, keyFailures, refusal, readableRefusal;
  for (const candidate of paths)
    try {
      const failures = [];
      checkPath(candidate, at, webauthn, failures);
      if (!path || !failures.length) {
        path = candidate;
        keyFailures = failures;
      }
      if (!failures.length) break;
    } catch (error) {
      refusal ??= error;
      if (!readableRefusal) {
        try {
          if (certificateFromDER(candidate.at(-1).raw).publicKey) readableRefusal = error;
        } catch {
          // Keep searching for a failure under a readable anchor.
        }
      }
    }
  if (!path) throw readableRefusal ?? refusal;
  // An anchor that is sent as the leaf is an anchor. A certificate that issued itself is the root of
  // the sender, also when no anchor is configured.
  let top;
  if (leafIsAnchor) top = path[0];
  else {
    try {
      if (issuedBy(last, last)) top = last;
    } catch (error) {
      if (!(error instanceof PublicKeyAlgorithmError)) throw error;
    }
  }
  notePathFaults(hold, keyFailures);
  if (anchored) noteFaults(path.slice(0, -1), hold);
  else noteFaults(path, hold, top);
  let reason = anchored ? null : leafIsAnchor ? 'TRUST_ANCHOR_IS_LEAF' : 'TRUST_ANCHOR_MISSING';
  if (typeof status !== 'function') return reason ?? 'STATUS_MISSING';
  for (let i = 0; i + 1 < path.length; i++) {
    let s;
    try {
      s = status(path[i], { at, issuer: path[i + 1] });
    } catch {
      // A failed lookup says nothing about the certificate.
    }
    fail(s?.status !== 'REVOKED', 'REVOKED');
    if (!currentStatus(s, at))
      reason ??= s?.status === 'GOOD' ? 'STATUS_NOT_CURRENT' : 'STATUS_UNKNOWN';
  }
  return reason;
}
function matchesKey(leaf, holderPublicKey) {
  fail(
    holderPublicKey.type === 'public' &&
      holderPublicKey.asymmetricKeyType === 'ec' &&
      holderPublicKey.asymmetricKeyDetails.namedCurve === 'prime256v1' &&
      equal(leaf.spki, spki(holderPublicKey)),
    'SUBJECT_KEY',
  );
}
export function verifyAndroidKeyAttestation(evidence, options, hold) {
  return reportingConstraints(hold, (hold) => androidKeyFacts(evidence, options, hold));
}
function androidKeyFacts(evidence, { holderPublicKey, challenge, at = now(), policy }, hold) {
  const chain = verifiedChain(evidence.x5c, policy, at, hold);
  matchesKey(chain.leaf, holderPublicKey);
  // Only the first attestation extension walking from the trusted root is authoritative.
  // This profile requires that certificate to be the submitted holder leaf.
  const occurrences = chain.chain.map((c) =>
    parseCertificate(c.raw, { deferUnsupported: true }).extensions.has(ANDROID_KEY_OID),
  );
  fail(occurrences[0] && occurrences.slice(1).every((x) => !x), 'ANDROID_EXTENSION_POSITION');
  const kd = readAttestationDER(chain.leaf.extensions.get(ANDROID_KEY_OID).value);
  typed(kd, 16);
  fail(kd.children.length === 8, 'ANDROID_DESCRIPTION');
  const [version, level, mintVersion, mintLevel, nonce, uniqueID, softNode, hardNode] = kd.children,
    soft = authorizations(softNode),
    hard = authorizations(hardNode),
    securityLevel = number(level, 10);
  fail(
    [3, 4, 100, 200, 300, 400, 500].includes(number(version)) && number(mintVersion) >= 3,
    'ANDROID_VERSION',
  );
  fail(
    policy.allowedSecurityLevels?.includes(securityLevel) &&
      [1, 2].includes(securityLevel) &&
      number(mintLevel, 10) === securityLevel,
    'ANDROID_SECURITY_LEVEL',
  );
  fail(
    equal(octets(nonce), Buffer.from(challenge, 'utf8')) && Buffer.byteLength(challenge) <= 128,
    'CHALLENGE',
  );
  octets(uniqueID);
  fail(!soft.has(600) && !hard.has(600) && !soft.has(601) && !hard.has(601), 'ANDROID_APP_SCOPE');
  fail(
    number(hard.get(2)) === 3 &&
      number(hard.get(3)) === 256 &&
      number(hard.get(10)) === 1 &&
      number(hard.get(702)) === 0 &&
      !soft.has(702),
    'ANDROID_KEY_PROPERTIES',
  );
  const purposes = numbers(hard.get(1)),
    digests = numbers(hard.get(5));
  fail(
    purposes.includes(2) &&
      purposes.every((x) => [2, 3].includes(x)) &&
      digests.includes(4) &&
      digests.every((x) => x === 4),
    'ANDROID_PURPOSE',
  );
  const root = typed(hard.get(704), 16).children;
  fail(
    root.length === 4 &&
      octets(root[0]).length > 0 &&
      typed(root[1], 1).value.equals(Buffer.from([255])) &&
      number(root[2], 10) === 0 &&
      octets(root[3]).length === 32,
    'ANDROID_VERIFIED_BOOT',
  );
  fail(
    Number.isSafeInteger(policy.minimumOSPatch) && number(hard.get(706)) >= policy.minimumOSPatch,
    'ANDROID_PATCH',
  );
  for (const [field, floor] of [
    [718, policy.minimumVendorPatch],
    [719, policy.minimumBootPatch],
  ])
    if (floor !== undefined) fail(number(hard.get(field)) >= floor, 'ANDROID_PATCH');
  const app = readAttestationDER(octets(soft.get(709)));
  typed(app, 16);
  fail(app.children.length === 2 && !hard.has(709), 'ANDROID_APPLICATION');
  const packages = typed(app.children[0], 17).children.map((p) => {
      typed(p, 16);
      fail(p.children.length === 2, 'ANDROID_APPLICATION');
      return { name: octets(p.children[0]).toString('utf8'), version: number(p.children[1]) };
    }),
    digestsAllowed = typed(app.children[1], 17).children.map((o) => octets(o).toString('hex'));
  fail(
    packages.length > 0 &&
      packages.every((p) =>
        policy.applications?.some((a) => a.packageName === p.name && p.version >= a.minimumVersion),
      ) &&
      digestsAllowed.length > 0 &&
      digestsAllowed.every((d) => policy.signingCertificateSHA256?.includes(d)),
    'ANDROID_APPLICATION',
  );
  let localUVPolicy = 'UNASSESSED';
  if (policy.requirePerUseAuthentication) {
    fail(
      !soft.has(503) &&
        !hard.has(503) &&
        !soft.has(504) &&
        hard.has(504) &&
        (!hard.has(505) || number(hard.get(505)) === 0) &&
        !soft.has(505),
      'ANDROID_USER_AUTH',
    );
    const authType = number(hard.get(504));
    fail(authType > 0 && (authType & ~policy.allowedUserAuthTypes) === 0, 'ANDROID_USER_AUTH');
    localUVPolicy = 'PER_USE_AUTH_REQUIRED';
  }
  return {
    boundary: securityLevel === 2 ? 'ANDROID_STRONGBOX' : 'ANDROID_TEE',
    localUVPolicy,
    expiresAt: chain.expiresAt,
    trustAnchorHash: chain.rootHash,
    statusEvidenceHash: chain.statusEvidenceHash,
  };
}
export function verifyAppleManagedAttestation(evidence, options, hold) {
  return reportingConstraints(hold, (hold) => appleManagedFacts(evidence, options, hold));
}
function appleManagedFacts(evidence, { holderPublicKey, challenge, at = now(), policy }, hold) {
  const chain = verifiedChain(evidence.x5c, policy, at, hold);
  matchesKey(chain.leaf, holderPublicKey);
  fail(
    equal(
      chain.leaf.extensions.get(APPLE_NONCE_OID)?.value,
      sha256(Buffer.from(challenge, 'utf8')),
    ),
    'CHALLENGE',
  );
  fail(
    policy.flow === 'ACME_HARDWARE_BOUND' &&
      Array.isArray(policy.requiredProperties) &&
      policy.requiredProperties.length > 0,
    'APPLE_POLICY',
  );
  // Values are the original extnValue contents from Apple's attestation certificate.
  // Properties and exact accepted encodings are pinned by the operator's platform policy.
  for (const p of policy.requiredProperties) {
    const value = chain.leaf.extensions.get(p.oid)?.value;
    fail(value && p.acceptedValues.some((v) => equal(value, v)), 'APPLE_DEVICE_PROPERTY');
  }
  return {
    boundary: 'APPLE_SECURE_ENCLAVE',
    localUVPolicy: 'UNASSESSED',
    expiresAt: chain.expiresAt,
    trustAnchorHash: chain.rootHash,
    statusEvidenceHash: chain.statusEvidenceHash,
  };
}
class TPMReader {
  constructor(bytes) {
    fail(Buffer.isBuffer(bytes) && bytes.length <= 65536, 'TPM_SIZE');
    this.bytes = bytes;
    this.p = 0;
  }
  take(n) {
    fail(this.p + n <= this.bytes.length, 'TPM_TRUNCATED');
    const out = this.bytes.subarray(this.p, this.p + n);
    this.p += n;
    return out;
  }
  u16() {
    return this.take(2).readUInt16BE();
  }
  u32() {
    return this.take(4).readUInt32BE();
  }
  sized() {
    return this.take(this.u16());
  }
  end() {
    fail(this.p === this.bytes.length, 'TPM_TRAILING');
  }
}
export function verifyTPMCertify(evidence, { holderPublicKey, challenge, at = now(), policy }) {
  // AKs must be independently enrolled with EK credential activation or an audited ceremony.
  // An arbitrary AIK certificate or self-signed AK is never a hardware trust anchor.
  const ak = policy.authorizedAKs?.get(evidence.akID);
  fail(
    ak &&
      ak.status === 'ACTIVE' &&
      ak.notBefore <= at &&
      ak.expiresAt > at &&
      Buffer.isBuffer(ak.enrollmentEvidenceHash) &&
      ak.enrollmentEvidenceHash.length === 64,
    'TPM_AK_TRUST',
  );
  fail(
    ['EK_ACTIVATE_CREDENTIAL', 'AUDITED_HARDWARE_CEREMONY'].includes(ak.enrollmentMethod) &&
      ak.restrictedSigning === true &&
      ak.fixedTPM === true &&
      ak.fixedParent === true &&
      ak.sensitiveDataOrigin === true &&
      typeof policy.akStatus === 'function',
    'TPM_AK_ENROLLMENT',
  );
  const status = policy.akStatus(evidence.akID, { at });
  fail(
    status?.status === 'GOOD' &&
      status.checkedAt <= at &&
      at - status.checkedAt <= 86400 &&
      status.nextUpdate > at &&
      status.evidenceHash?.length === 64,
    'TPM_AK_STATUS',
  );
  const pub = new TPMReader(evidence.pubArea);
  fail(pub.u16() === 0x23 && pub.u16() === 0x0b, 'TPM_KEY_ALGORITHM');
  const attributes = pub.u32(),
    authPolicy = pub.sized();
  fail(
    (attributes & 0x32) === 0x32 && attributes & 0x40000 && !(attributes & 0x30000),
    'TPM_KEY_ATTRIBUTES',
  );
  fail(
    !policy.requiredAuthPolicy || equal(authPolicy, policy.requiredAuthPolicy),
    'TPM_AUTH_POLICY',
  );
  fail(pub.u16() === 0x10, 'TPM_SYMMETRIC');
  const scheme = pub.u16();
  fail(scheme === 0x10 || (scheme === 0x18 && pub.u16() === 0x0b), 'TPM_SCHEME');
  fail(pub.u16() === 3 && pub.u16() === 0x10, 'TPM_CURVE');
  const x = pub.sized(),
    y = pub.sized();
  pub.end();
  fail(x.length === 32 && y.length === 32, 'TPM_POINT');
  const publicKey = publicFromJWK({ kty: 'EC', crv: 'P-256', x: b64u(x), y: b64u(y) });
  fail(equal(spki(publicKey), spki(holderPublicKey)), 'SUBJECT_KEY');
  const info = new TPMReader(evidence.certInfo);
  fail(info.u32() === 0xff544347 && info.u16() === 0x8017, 'TPM_CERTIFY_TYPE');
  fail(equal(info.sized(), ak.qualifiedName), 'TPM_SIGNER');
  fail(equal(info.sized(), sha256(Buffer.from(challenge, 'utf8'))), 'CHALLENGE');
  info.take(8);
  info.u32();
  info.u32();
  fail(info.take(1)[0] === 1, 'TPM_CLOCK_SAFE');
  info.take(8);
  fail(
    equal(info.sized(), Buffer.concat([Buffer.from([0, 0x0b]), sha256(evidence.pubArea)])),
    'TPM_NAME',
  );
  const qualifiedName = info.sized();
  fail(qualifiedName.length === 34, 'TPM_QUALIFIED_NAME');
  info.end();
  const sig = new TPMReader(evidence.signature),
    alg = sig.u16(),
    hash = sig.u16();
  fail(hash === 0x0b, 'TPM_SIGNATURE_ALGORITHM');
  let signature;
  if (alg === 0x18) {
    fail(
      ak.publicKey.asymmetricKeyType === 'ec' &&
        ak.publicKey.asymmetricKeyDetails.namedCurve === 'prime256v1',
      'TPM_AK_ALGORITHM',
    );
    const r = sig.sized(),
      s = sig.sized();
    fail(r.length > 0 && r.length <= 32 && s.length > 0 && s.length <= 32, 'TPM_SIGNATURE');
    signature = p1363ToDER(
      Buffer.concat([Buffer.alloc(32 - r.length), r, Buffer.alloc(32 - s.length), s]),
    );
  } else {
    fail(
      alg === 0x14 &&
        ak.publicKey.asymmetricKeyType === 'rsa' &&
        ak.publicKey.asymmetricKeyDetails.modulusLength >= 2048,
      'TPM_AK_ALGORITHM',
    );
    signature = sig.sized();
  }
  sig.end();
  fail(cryptoVerify('sha256', evidence.certInfo, ak.publicKey, signature), 'TPM_SIGNATURE');
  return {
    boundary: 'TPM2',
    localUVPolicy: 'UNASSESSED',
    expiresAt: ak.expiresAt,
    trustAnchorHash: sha256(spki(ak.publicKey)),
    statusEvidenceHash: status.evidenceHash,
    enrollmentEvidenceHash: ak.enrollmentEvidenceHash,
  };
}
/**
 * Checks one key attestation under the policy of its format. A path constraint of its certificates
 * that is not processed is reported last, or noted with the `hold` of a caller that checks more.
 */
export function assessKeyAttestation(evidence, options, hold) {
  const { holderPublicKey, policy, allowUnattested = false, at = now() } = options;
  evidence ??= { format: 'none' };
  const fields = {
    none: ['format'],
    'android-key': ['format', 'x5c'],
    'apple-managed-acme': ['format', 'x5c'],
    'tpm2-certify': ['format', 'akID', 'pubArea', 'certInfo', 'signature'],
  };
  fail(
    fields[evidence.format] &&
      Object.keys(evidence).every((k) => fields[evidence.format].includes(k)),
    'UNSUPPORTED_FORMAT',
  );
  const evidenceHash = H('KeyAttestationEvidence', evidence);
  if (evidence.format === 'none') {
    fail(allowUnattested, 'REQUIRED');
    return {
      schemaVersion: 1,
      format: 'none',
      assurance: 'UNATTESTED',
      keyAssurance: 'KAL1',
      boundary: 'UNATTESTED',
      localUVPolicy: 'UNASSESSED',
      holderKeyID: keyID(holderPublicKey),
      evidenceHash,
      verifiedAt: at,
      expiresAt: at + 86400,
    };
  }
  fail(policy?.id && policy.formats?.[evidence.format], 'FORMAT_POLICY');
  const validators = {
      'android-key': verifyAndroidKeyAttestation,
      'apple-managed-acme': verifyAppleManagedAttestation,
      'tpm2-certify': verifyTPMCertify,
    },
    validate = validators[evidence.format];
  fail(validate, 'UNSUPPORTED_FORMAT');
  const result = validate(
    evidence,
    { ...options, policy: policy.formats[evidence.format], at },
    hold,
  );
  return {
    schemaVersion: 1,
    format: evidence.format,
    policyID: policy.id,
    assurance: 'HARDWARE_KEY_VERIFIED',
    keyAssurance: 'KAL2',
    holderKeyID: keyID(holderPublicKey),
    evidenceHash,
    verifiedAt: at,
    ...result,
  };
}
// Android's service is HTTPS authenticated; the client cannot supply its GOOD result.
export async function fetchAndroidRevocationStatus({
  fetchImpl = fetch,
  at = now(),
  lifetime = 3600,
} = {}) {
  fail(lifetime > 0 && lifetime <= 86400, 'STATUS_LIFETIME');
  const response = await fetchImpl('https://android.googleapis.com/attestation/status', {
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  fail(
    response.ok && Number(response.headers.get('content-length') ?? 0) <= 1048576,
    'STATUS_DOWNLOAD',
  );
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    fail(size <= 1048576, 'STATUS_SIZE');
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks),
    value = decodeJSON(bytes);
  fail(
    value.entries && typeof value.entries === 'object' && !Array.isArray(value.entries),
    'STATUS_FORMAT',
  );
  const entries = new Map(
    Object.entries(value.entries).map(([serial, v]) => [
      serial.replace(/^0+/, '').toLowerCase(),
      v,
    ]),
  );
  return (certificate) => ({
    status: entries.has(certificate.serialNumber.replace(/^0+/, '').toLowerCase())
      ? 'REVOKED'
      : 'GOOD',
    checkedAt: at,
    nextUpdate: at + lifetime,
    evidenceHash: H('AndroidRevocationStatus', bytes),
  });
}

// Checks the issuer-authenticated assessment carried by a signer mdoc.
// This validates claim semantics; live raw attestation is checked by DeviceBindingRegistry.
export function validateAdmissionAssessment(a, holderPublicKey, at = now()) {
  fail(
    a?.schemaVersion === 1 &&
      equal(a.holderKeyID, keyID(holderPublicKey)) &&
      Buffer.isBuffer(a.evidenceHash) &&
      a.evidenceHash.length === 64 &&
      Number.isSafeInteger(a.verifiedAt) &&
      Number.isSafeInteger(a.expiresAt) &&
      a.verifiedAt <= at &&
      a.expiresAt > at,
    'ASSESSMENT_BINDING',
  );
  if (a.assurance === 'UNATTESTED') {
    fail(
      a.format === 'none' &&
        a.keyAssurance === 'KAL1' &&
        a.boundary === 'UNATTESTED' &&
        a.localUVPolicy === 'UNASSESSED',
      'ASSESSMENT_ASSURANCE',
    );
  } else {
    const boundaries = {
      'android-key': ['ANDROID_TEE', 'ANDROID_STRONGBOX'],
      'apple-managed-acme': ['APPLE_SECURE_ENCLAVE'],
      'tpm2-certify': ['TPM2'],
    };
    fail(
      a.assurance === 'HARDWARE_KEY_VERIFIED' &&
        a.keyAssurance === 'KAL2' &&
        boundaries[a.format]?.includes(a.boundary) &&
        typeof a.policyID === 'string' &&
        a.policyID.length > 0 &&
        a.policyID.length <= 256 &&
        Buffer.isBuffer(a.trustAnchorHash) &&
        a.trustAnchorHash.length === 32 &&
        Buffer.isBuffer(a.statusEvidenceHash) &&
        a.statusEvidenceHash.length === 64 &&
        ['UNASSESSED', ...(a.format === 'android-key' ? ['PER_USE_AUTH_REQUIRED'] : [])].includes(
          a.localUVPolicy,
        ),
      'ASSESSMENT_ASSURANCE',
    );
    if (a.format === 'tpm2-certify')
      fail(
        Buffer.isBuffer(a.enrollmentEvidenceHash) && a.enrollmentEvidenceHash.length === 64,
        'ASSESSMENT_AK_ENROLLMENT',
      );
  }
  return a;
}
