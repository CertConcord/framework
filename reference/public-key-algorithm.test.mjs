import { issueUncheckedCertificateForTest } from './unchecked-certificate-fixtures.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, getCurves } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as pades from './pades.mjs';
import { decision as padesDecision, padesFixture, replaceCMS } from './pades-fixtures.mjs';
import { applicationFixture } from './timestamp-application-fixtures.mjs';
import { encodeTimestampResponse } from './timestamp-protocol.mjs';
import { TimestampResponseVerifier } from './timestamp-service.mjs';
import * as p from './pki.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import {
  createERS,
  renewERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  createXMLERS,
  renewXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { requireAuthorityQuorum } from './control-authority.mjs';
import { crlAuthority, crlIssuer } from './embedded-crl-fixtures.mjs';
import {
  O,
  cmsView,
  decision,
  epoch,
  fixture,
  replaceUnsigned,
  resign,
  rewriteCMS,
  unsignedValues,
} from './cades-fixtures.mjs';
import * as cades from './cades.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { attestationPathReason, refuseWrongChain, verifiedChain } from './key-attestation.mjs';
import { verifyX5C } from './openid.mjs';
import { createOrganizationHistorySource } from './organization-history-source.mjs';
import { evaluateTimestampToken, verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { faultHold } from './no-revocation.mjs';
import { verifyRegistration } from './webauthn.mjs';
import { readRegistration } from './webauthn-registration.mjs';
import { packedAttestations } from './webauthn-packed-fixtures.mjs';

const at = 1790000000;
const root = c.generate('ml-dsa-87');
const signer = c.generate('ml-dsa-65');
const rootName = p.name('Key import root');
const issuer = p.issueCertificate(
  {
    publicKey: root.publicKey,
    subject: rootName,
    issuer: rootName,
    serial: 1,
    notBefore: at - 100,
    notAfter: at + 100,
    ca: true,
  },
  root.privateKey,
);
const profileID = 'CERTCONCORD-TSA-v1';
const leaf = p.issueCertificate(
  {
    publicKey: signer.publicKey,
    subject: p.name('Key import leaf'),
    issuer: rootName,
    serial: 2,
    notBefore: at - 100,
    notAfter: at + 100,
    profileID,
  },
  root.privateKey,
);
const spki = c.spki(signer.publicKey);
const keyBits = c.parseDER(spki).children[1].raw;
const keyWith = (algorithm, bits = keyBits) => c.seq(algorithm, bits);
const neighboringKey = (last) => keyWith(c.seq(c.oid(`1.3.6.1.5.5.7.6.${last}`)));
const unknown = neighboringKey(36);
const malformed = keyWith(c.seq(c.oid('1.3.6.1.5.5.7.6.36'), c.integer(0), c.integer(0)));
const knownBroken = keyWith(c.seq(c.oid(c.ALG['ml-dsa-65'].oid)), c.bit(Buffer.from([0])));
const wrongSigner = c.generate('ml-dsa-87');
const publicUnsupported = 'UNSUPPORTED PUBLIC_KEY_ALGORITHM_UNSUPPORTED';
const certUnsupported = 'UNSUPPORTED CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED';

function withKey(key, signingKey = root.privateKey, certificate = leaf) {
  const [tbs, algorithm] = c.parseDER(certificate).children;
  const fields = tbs.children.map((node) => node.raw);
  fields[6] = key;
  const body = c.seq(...fields);
  return c.seq(body, algorithm.raw, c.bit(c.sign(body, signingKey)));
}

function outcome(check) {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
}

test('SPKI import separates unknown algorithms from malformed DER and known keys', () => {
  assert.equal(
    outcome(() => c.publicFromDER(spki)),
    'VALID',
  );
  assert.equal(
    outcome(() => c.publicFromDER(malformed)),
    'INVALID PUBLIC_KEY_ENCODING',
  );
  assert.equal(
    outcome(() => c.publicFromDER(knownBroken)),
    'INVALID PUBLIC_KEY_ENCODING',
  );
  for (const last of [36, 37, 54, 55])
    assert.equal(
      outcome(() => c.publicFromDER(neighboringKey(last))),
      publicUnsupported,
      last,
    );
});

test('certificate import separates unknown algorithms from malformed DER and known keys', () => {
  assert.equal(
    outcome(() => p.parseCertificate(withKey(malformed))),
    'INVALID CERTIFICATE_SPKI',
  );
  assert.equal(
    outcome(() => c.certificateFromDER(withKey(malformed))),
    'INVALID MALFORMED_EVIDENCE',
  );
  for (const importKey of [p.parseCertificate, (raw) => c.certificateFromDER(raw).publicKey]) {
    assert.equal(
      outcome(() => importKey(leaf)),
      'VALID',
    );
    assert.equal(
      outcome(() => importKey(withKey(knownBroken))),
      'INVALID CERTIFICATE_SPKI',
    );
    for (const last of [36, 37, 54, 55])
      assert.equal(
        outcome(() => importKey(withKey(neighboringKey(last)))),
        certUnsupported,
        last,
      );
  }
});

test('an unknown EC curve is unsupported and a malformed curve identifier is invalid', () => {
  const ec = c.oid('1.2.840.10045.2.1');
  const bits = c.bit(Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 0x5a)]));
  const curve = (parameters) => keyWith(c.seq(ec, parameters), bits);
  assert.equal(
    outcome(() => c.publicFromDER(curve(c.oid('1.2.840.10045.3.1.55')))),
    publicUnsupported,
  );
  assert.equal(
    outcome(() => c.publicFromDER(curve(c.oid('1.2.840.10045.3.1.7')))),
    'INVALID PUBLIC_KEY_ENCODING',
  );
  assert.equal(
    outcome(() => c.publicFromDER(curve(c.integer(55)))),
    'INVALID PUBLIC_KEY_ENCODING',
  );
});

test('certificate validation checks the issuer signature and validity before an unknown key', () => {
  const validate = (raw, time = at) =>
    outcome(() => p.validateCertificate(raw, root.publicKey, { at: time, profileID }));
  assert.equal(validate(leaf), 'VALID');
  assert.equal(validate(withKey(unknown)), certUnsupported);
  assert.equal(validate(withKey(unknown), at + 101), 'INVALID CERTIFICATE_TIME');
  assert.equal(validate(withKey(unknown, wrongSigner.privateKey)), 'INVALID CERTIFICATE_SIGNATURE');
});

test('X5C checks a readable issuer signature, expiry, and trust before an unknown leaf key', () => {
  const roots = [c.certificateFromDER(issuer)];
  const verify = (raw, time = at, trust = roots) =>
    outcome(() => verifyX5C({ x5c: [raw.toString('base64')] }, trust, { at: time }));
  assert.equal(verify(leaf), 'VALID');
  for (const key of [unknown, neighboringKey(37)]) {
    const raw = withKey(key);
    assert.equal(verify(raw), certUnsupported);
    assert.equal(verify(raw, at + 101), 'INVALID X5C_TIME');
    assert.equal(verify(withKey(key, wrongSigner.privateKey)), 'INVALID X5C_TRUST');
    assert.equal(verify(raw, at, []), 'INVALID X5C_TRUST');
  }
});

test('X5C distinguishes an unreadable named anchor from an absent or expired anchor', () => {
  const shorter = p.issueCertificate(
    {
      publicKey: root.publicKey,
      subject: rootName,
      issuer: rootName,
      serial: 1,
      notBefore: at - 100,
      notAfter: at + 10,
      ca: true,
    },
    root.privateKey,
  );
  const raw = withKey(unknown, root.privateKey, shorter);
  const verify = (roots, at) =>
    outcome(() => verifyX5C({ x5c: [leaf.toString('base64')] }, roots, { at }));
  assert.equal(verify([c.certificateFromDER(shorter)], at), 'VALID');
  assert.equal(verify([c.certificateFromDER(raw)], at), certUnsupported);
  assert.equal(verify([c.certificateFromDER(raw)], at + 11), 'INVALID X5C_TIME');
  assert.equal(verify([], at), 'INVALID X5C_TRUST');
});

test('attestation path validation still checks revocation after an unknown leaf key', () => {
  const status = {
    status: 'GOOD',
    checkedAt: at,
    nextUpdate: at + 10,
    evidenceHash: Buffer.alloc(64),
  };
  const revoked = { ...status, status: 'REVOKED' };
  const verify = (raw, decision = status) =>
    outcome(() => verifiedChain([raw, issuer], { roots: [issuer], status: () => decision }, at));
  assert.equal(verify(leaf), 'VALID');
  for (const key of [unknown, neighboringKey(54)]) {
    const raw = withKey(key);
    assert.equal(verify(raw), certUnsupported);
    assert.equal(verify(raw, revoked), 'INVALID KEY_ATTESTATION_STATUS');
    assert.equal(
      verify(withKey(key, wrongSigner.privateKey)),
      'INVALID KEY_ATTESTATION_CHAIN_SIGNATURE',
    );
  }
  const anchor = withKey(unknown, root.privateKey, issuer);
  const anchored = (raw, decision, credential = leaf) =>
    outcome(() => verifiedChain([credential], { roots: [raw], status: () => decision }, at));
  assert.equal(anchored(issuer, status), 'VALID');
  assert.equal(anchored(anchor, status), certUnsupported);
  assert.equal(anchored(anchor, revoked), 'INVALID KEY_ATTESTATION_STATUS');
  const identified = (keyID) =>
    issueUncheckedCertificateForTest(
      {
        publicKey: signer.publicKey,
        subject: p.name('Key import leaf'),
        issuer: rootName,
        serial: 2,
        notBefore: at - 100,
        notAfter: at + 100,
        profileID,
        extraExtensions: [p.extension('2.5.29.35', c.seq(c.der(0x80, keyID)))],
      },
      root.privateKey,
    );
  const keyID = c.parseDER(p.parseCertificate(issuer).extensions.get('2.5.29.14').value).value;
  assert.equal(anchored(anchor, status, identified(keyID)), certUnsupported);
  assert.equal(
    anchored(anchor, status, identified(Buffer.alloc(keyID.length))),
    'INVALID KEY_ATTESTATION_UNTRUSTED_ROOT',
  );
});

test('an authority query preserves the unknown key class for SPKI and certificate identities', () => {
  const trustDomainID = Buffer.alloc(32, 1);
  const resolve = createAuthorityResolver({ trustDomainID, authorities: [] });
  const query = {
    role: 'TIMESTAMP_AUTHORITY',
    scope: { trustDomainID },
    stateTime: at,
    knowledgeTime: at,
  };
  for (const [identity, badIdentity] of [
    [{ publicKeyDER: unknown }, { publicKeyDER: malformed }],
    [{ certificate: withKey(unknown) }, { certificate: withKey(malformed) }],
  ]) {
    assert.deepEqual(resolve({ ...query, ...identity }), {
      overall: 'UNSUPPORTED',
      reason: 'PUBLIC_KEY_ALGORITHM_UNSUPPORTED',
    });
    assert.deepEqual(resolve({ ...query, ...badIdentity }), {
      overall: 'INVALID',
      reason: 'AUTHORITY_IDENTITY',
    });
  }
});

test('an organization history publication pin preserves an unknown key failure', () => {
  const id = Buffer.alloc(32, 1);
  const pin = {
    certificate: leaf,
    issuerPublicKeyDER: c.spki(root.publicKey),
    policy: '1.2.3',
    signatureProfile: 'CERTCONCORD-PQ',
    validUntil: at + 100,
  };
  const check = (issuerPublicKeyDER) =>
    outcome(() =>
      createOrganizationHistorySource({
        readKnowledge() {},
        configuration: {
          schemaVersion: 1,
          trust: {
            trustDomainID: id,
            organizationID: id,
            issuerID: 'issuer',
            identityNamespace: 'test',
            policy: {
              schemaVersion: 1,
              activationMode: 'test',
              allowedProfiles: [],
              allowedOrigins: [],
              rpID: 'example.test',
              audience: 'example.test',
              maxActivationLifetime: 60,
              requireTrustedTime: true,
              executionBinding: { profile: 'test', providerID: 'test', maxLeaseSeconds: 60 },
              organizationDelegation: {
                profile: 'test',
                mode: 'test',
                identityNamespace: 'test',
                minimumApprovers: 1,
              },
            },
            controlTrust: [],
            credentialTrust: {
              certificate: leaf,
              registrationAuthorization: leaf,
              issuerCertificate: issuer,
              raCertificate: issuer,
              statusCertificate: issuer,
              issuanceScope: {
                trustDomainID: id,
                issuerID: 'issuer',
                issuerKeyID: id,
                representation: 'X509',
              },
            },
            algorithmDeadlines: {},
            hashDeadlines: {},
            keyDeadlines: {},
          },
          retainedAuthorities: {
            governance: {
              roots: [
                { publicKeyDER: pin.issuerPublicKeyDER, validFrom: at - 100, validUntil: at + 100 },
              ],
              threshold: 1,
            },
            algorithmDeadlines: { 'ml-dsa-87': at + 100 },
            publication: {
              format: 'RFC3161',
              hashValidUntil: { [p.OID.sha512]: at + 100 },
              timestampAuthorities: [
                {
                  ...pin,
                  issuerPublicKeyDER,
                  validFrom: at - 100,
                  knowledgeValidUntil: at + 100,
                },
              ],
            },
          },
          preservation: {
            hashValidUntil: { [p.OID.sha512]: at + 100 },
            timestampAuthorities: [pin],
          },
        },
      }).close(),
    );
  assert.equal(check(pin.issuerPublicKeyDER), 'VALID');
  assert.equal(check(unknown), publicUnsupported);
  assert.equal(check(malformed), 'INVALID ORG_HISTORY_SOURCE_PUBLIC_KEY');
});

test('an unreadable quorum member is one unsupported vote and still detects duplicate SPKI', () => {
  const options = {
    role: 'TIMESTAMP_AUTHORITY',
    stateTime: at,
    knowledgeTime: at,
    members: [
      { operatorID: 'first', publicKeyDER: spki },
      { operatorID: 'second', publicKeyDER: unknown },
    ],
  };
  const asked = [];
  const resolve = ({ publicKeyDER }) => {
    asked.push(publicKeyDER);
    assert.deepEqual(publicKeyDER, spki);
    return { overall: 'VALID' };
  };
  const quorum = (threshold, members = options.members) =>
    outcome(() => requireAuthorityQuorum(resolve, { ...options, members, threshold }));
  assert.equal(quorum(1, [options.members[0]]), 'VALID');
  assert.equal(quorum(1), 'VALID');
  assert.deepEqual(asked, [spki, spki]);
  assert.equal(quorum(2), 'UNSUPPORTED TIMESTAMP_AUTHORITY_AUTHORITY_QUORUM_UNSUPPORTED');
  assert.equal(
    quorum(1, [
      ...options.members,
      {
        operatorID: 'third',
        publicKeyDER: Buffer.from(unknown),
      },
    ]),
    'INVALID AUTHORITY_QUORUM_DUPLICATE_KEY',
  );
});

for (const [kind, composite] of [
  ['a composite', true],
  ['an unknown', c.seq(c.oid('1.3.6.1.5.5.7.6.36'))],
])
  for (const [format, create, renew, verify] of [
    ['DER', createERS, renewERS, verifyERSPreservation],
    ['XML', createXMLERS, renewXMLERS, verifyXMLERSPreservation],
  ])
    test(`${format} evidence-record verification continues after ${kind} TSA key`, async () => {
      const issuer = crlIssuer();
      const tsa = (serial, options) =>
        crlAuthority({
          issuer,
          serial,
          notBefore: at - 100,
          notAfter: at + 100,
          ...options,
        });
      const unread = tsa(1, { composite });
      const readable = tsa(2);
      const data = Buffer.from('Evidence record with an unreadable key');
      const record = await create(data, { tsa: unread.tsa({ at }) });
      const withRenewal = (changes = {}) =>
        renew(record, data, {
          tsa: (imprint, hashOID) => {
            const token = readable.issue(
              changes.wrongImprint ? Buffer.alloc(imprint.length) : imprint,
              {
                at: at + 10,
                hashOID,
                crls: changes.crls,
              },
            );
            if (changes.wrongSignature) token[token.length - 1] ^= 1;
            return token;
          },
        });
      const assess = (raw) =>
        outcome(() =>
          verify(raw, data, {
            at: at + 20,
            dataValidUntil: at + 100,
            hashValidUntil: { [p.OID.sha512]: at + 100 },
            resolveTimestamp(token) {
              const { trust } = token.includes(unread.certificate) ? unread : readable;
              return {
                ...trust,
                validUntil: at + 100,
                status: () => ({ overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }),
              };
            },
          }),
        );
      assert.equal(assess(await withRenewal()), certUnsupported);
      assert.equal(
        assess(await withRenewal({ wrongImprint: true })),
        'INVALID TSA_REQUEST_BINDING',
      );
      assert.equal(assess(await withRenewal({ wrongSignature: true })), 'INVALID CMS_SIGNATURE');
      assert.equal(
        assess(
          await withRenewal({
            crls: [
              issuer.crl([{ serial: readable.serial, revokedAt: at + 5, reason: 0 }], {
                thisUpdate: at + 15,
              }),
            ],
          }),
        ),
        'INVALID TSA_TIME_OR_REVOCATION',
      );
    });

for (const [kind, composite] of [
  ['a composite', true],
  ['an unknown', c.seq(c.oid('1.3.6.1.5.5.7.6.36'))],
])
  test(`${kind} TSA key in doubt cannot supply evidence that covers a classical CRL`, async () => {
    const corpus = JSON.parse(
      readFileSync(new URL('./vectors/cades-timestamp-token-crls.json', import.meta.url)),
    );
    const entry = corpus.cases.find(
      ({ name }) => name === 'signature timestamp token with a CRL that revokes the TSA',
    );
    const document = Buffer.from(corpus.documents[entry.document], 'base64');
    const [token] = unsignedValues(document, O.signatureTimestamp);
    const data = cmsView(document).signature;
    const certificate = Buffer.from(corpus.certificates.tsa, 'base64');
    const issuerCertificate = Buffer.from(corpus.certificates.root, 'base64');
    const original = {
      certificate,
      issuerKey: p.parseCertificate(issuerCertificate).publicKey,
      trustedIssuerName: p.parseCertificate(certificate).issuer,
      policy: corpus.timestampPolicy,
      signatureProfile: 'EXTERNAL-RFC3161',
    };
    const epoch = corpus.epoch,
      validUntil = epoch + 200;
    const second = crlAuthority({ serial: 55, notBefore: epoch - 100, notAfter: validUntil });
    const third = crlAuthority({
      serial: 56,
      notBefore: epoch - 100,
      notAfter: validUntil,
      composite,
    });
    const record = await createERS(data, { tsa: () => token, hashOID: p.OID.sha256 });
    const revoke = (tsa, when) => [
      tsa.issuer.crl([{ serial: tsa.serial, revokedAt: epoch + when, reason: 1 }], {
        thisUpdate: epoch + 80,
      }),
    ];
    const assess = async (doubtSecond, doubtThird) => {
      const next = await renewERS(record, data, {
        tsa: second.tsa({
          at: epoch + 40,
          accuracy: doubtSecond ? 0 : 10,
          crls: doubtSecond ? revoke(second, 45) : undefined,
        }),
      });
      const last = await renewERS(next, data, {
        tsa: third.tsa({
          at: epoch + (doubtSecond ? 42 : 32),
          crls: doubtThird ? revoke(third, 35) : undefined,
        }),
      });
      return outcome(() =>
        verifyERSPreservation(last, data, {
          at: epoch + 90,
          dataValidUntil: validUntil,
          hashValidUntil: { [p.OID.sha256]: validUntil },
          classicalDeadlines: { 'ecdsa-p256': epoch + 70 },
          resolveTimestamp(raw) {
            const trust = raw.includes(certificate)
              ? original
              : raw.includes(second.certificate)
                ? second.trust
                : third.trust;
            return {
              ...trust,
              validUntil,
              status: () => ({ overall: 'VALID', reason: 'AUTHORITY_ADMITTED' }),
            };
          },
        }),
      );
    };
    assert.equal(await assess(false, false), 'INVALID TSA_TIME_OR_REVOCATION');
    assert.equal(await assess(false, true), certUnsupported);
    assert.equal(await assess(true, false), certUnsupported);
  });

test('a composite key does not serve the encryption profile, and an unknown key is unsupported', () => {
  const encryption = p.issueCertificate(
    {
      publicKey: c.generate('ml-kem-768').publicKey,
      subject: p.name('Encryption'),
      issuer: rootName,
      serial: 3,
      notBefore: at - 100,
      notAfter: at + 100,
      profileID: 'CERTCONCORD-DOC-ENC-v1',
    },
    root.privateKey,
  );
  const validate = (raw) =>
    outcome(() =>
      p.validateCertificate(raw, root.publicKey, {
        at,
        profileID: 'CERTCONCORD-DOC-ENC-v1',
      }),
    );
  assert.equal(validate(encryption), 'VALID');
  assert.equal(
    validate(withKey(neighboringKey(37), root.privateKey, encryption)),
    'INVALID CERTIFICATE_PROFILE_KEY_ALGORITHM',
  );
  assert.equal(validate(withKey(unknown, root.privateKey, encryption)), certUnsupported);
});

test('an external timestamp is checked before its unknown key is reported', () => {
  const composite = c.seq(c.oid('1.3.6.1.5.5.7.6.36'));
  const tsa = crlAuthority({ notBefore: at - 100, notAfter: at + 100, composite });
  const imprint = c.sha512(Buffer.from('imprint'));
  const check = (options = {}, changes = {}) =>
    outcome(() =>
      verifyTimestampToken(tsa.issue(changes.imprint ?? imprint, { at, accuracy: 0, ...options }), {
        ...tsa.trust,
        imprint,
        at: at + 20,
        ...changes.trust,
      }),
    );
  assert.equal(check(), certUnsupported);
  assert.equal(check({}, { imprint: c.random(64) }), 'INVALID TSA_REQUEST_BINDING');
  assert.equal(check({}, { trust: { revokedAt: at - 1 } }), 'INVALID TSA_TIME_OR_REVOCATION');
  assert.equal(
    check({}, { trust: { issuerKey: wrongSigner.publicKey } }),
    'INVALID TSA_TRUST_OR_EKU',
  );
  const token = tsa.issue(imprint, { at });
  const read = (raw) =>
    verifyExternalCMS(raw, {
      certificate: tsa.certificate,
      expectedContentType: p.OID.tstInfo,
      deferUnsupported: true,
    });
  assert.equal(read(token).unsupported, 'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED');
  const changed = Buffer.from(token);
  changed[changed.indexOf(imprint)] ^= 1;
  assert.equal(
    outcome(() => read(changed)),
    'INVALID CMS_CONTENT_DIGEST',
  );
});

test('CAdES material reports a fault before an unknown key of the signer or of the root', () => {
  const f = fixture();
  try {
    const material = (
      certificate,
      { trustedRoot = f.root.der, crl = f.material().crls[0], time = epoch + 40 } = {},
    ) => {
      return validateCAdESMaterial({
        certificate,
        certificates: [trustedRoot],
        crls: [crl],
        purpose: 'SIGNER',
        stateTime: time,
        knowledgeTime: time,
        policy: f.policy({ trustedRoots: [trustedRoot] }),
      });
    };
    const check = (...input) => {
      const { overall, reason } = material(...input);
      return `${overall} ${reason}`;
    };
    const unreadable = withKey(unknown, f.root.privateKey, f.signer.der),
      other = f.certificate('CAdES Root');
    assert.equal(check(f.signer.der), 'VALID CADES_MATERIAL_VALID');
    assert(Number.isFinite(material(f.signer.der).validUntil));
    assert.equal(material(unreadable).validUntil, undefined);
    assert.equal(check(unreadable), certUnsupported);
    assert.equal(
      check(withKey(unknown, other.privateKey, f.signer.der)),
      'INVALID CADES_CERTIFICATE_SIGNATURE',
    );
    assert.equal(check(unreadable, { time: epoch + 10 ** 9 }), 'INVALID CADES_CERTIFICATE_TIME');
    assert.equal(
      check(unreadable, { crl: f.crl({ entries: [{ serial: 9999 }] }) }),
      certUnsupported,
    );
    assert.equal(
      check(unreadable, { crl: f.crl({ entries: [{}] }) }),
      'INVALID CADES_CERTIFICATE_REVOKED',
    );
    assert.equal(
      check(f.signer.der, { trustedRoot: withKey(unknown, f.root.privateKey, f.root.der) }),
      certUnsupported,
    );
  } finally {
    f.close();
  }
});

test('a registration with an unknown key in its attestation certificate is unsupported', () => {
  const corpus = JSON.parse(
    readFileSync(new URL('./vectors/webauthn-packed-attestation.json', import.meta.url)),
  );
  corpus.keys.composite.algorithm = '1.3.6.1.5.5.7.6.36';
  const row = corpus.cases.find((entry) => entry.id === 'composite-as-es256');
  corpus.keys.registeredComposite = { ...corpus.keys.composite, algorithm: '1.3.6.1.5.5.7.6.37' };
  corpus.certificates.registeredLeaf = { base: row.chain[0], key: 'registeredComposite' };
  const rpID = 'website.example',
    origin = 'https://website.example';
  const make = packedAttestations(corpus, { rpID, origin });
  const check = (id, changes = {}) => {
    const row = corpus.cases.find((entry) => entry.id === id),
      challenge = c.random();
    return outcome(() =>
      verifyRegistration(make.registration(row, challenge), {
        challenge,
        origin,
        rpID,
        attestationRoots: make.roots(row).map(c.certificateFromDER),
        attestationStatus: make.statusAdapter(row).status,
        at: corpus.at,
        ...changes,
      }),
    );
  };
  const raw = (entry) => {
    const challenge = c.random(),
      response = make.registration(entry, challenge);
    return outcome(() => readRegistration(response, { challenge, origin, rpID }, () => {}));
  };
  assert.equal(raw(row), certUnsupported);
  assert.equal(
    raw({ ...row, chain: ['registeredLeaf'] }),
    'INVALID ATTESTATION_ALGORITHM_MISMATCH',
  );
  for (const id of ['composite-as-es256', 'composite-as-eddsa']) {
    assert.equal(check(id), certUnsupported);
    assert.equal(
      check(id, { at: corpus.at + 10 ** 6 }),
      'INVALID KEY_ATTESTATION_CERTIFICATE_TIME',
    );
  }
});

test('unknown public keys still require DER NULL and BIT STRING encodings', () => {
  const id = c.oid('1.3.6.1.5.5.7.6.36');
  for (const [good, bad] of [
    [keyWith(c.seq(id, c.der(5, Buffer.alloc(0)))), keyWith(c.seq(id, c.der(5, Buffer.of(0))))],
    [keyWith(c.seq(id), c.der(3, Buffer.of(7, 0))), keyWith(c.seq(id), c.der(3, Buffer.of(8, 0)))],
    [keyWith(c.seq(id), c.der(3, Buffer.of(1, 0))), keyWith(c.seq(id), c.der(3, Buffer.of(1, 1)))],
  ]) {
    assert.equal(
      outcome(() => c.publicFromDER(good)),
      publicUnsupported,
    );
    assert.equal(
      outcome(() => c.publicFromDER(bad)),
      'INVALID PUBLIC_KEY_ENCODING',
    );
  }
});

test('certificate validation without a profile retains the unsupported subject key', () => {
  const validate = (certificate) =>
    outcome(() => p.validateCertificate(certificate, root.publicKey, { at }));
  assert.equal(validate(leaf), 'VALID');
  assert.equal(validate(withKey(unknown)), certUnsupported);
});

test('a supplied X5C intermediate must have the issuer name even when its key verifies', () => {
  const intermediate = (subject) =>
    p.issueCertificate(
      {
        publicKey: root.publicKey,
        subject,
        issuer: rootName,
        serial: 7,
        notBefore: at - 100,
        notAfter: at + 100,
        ca: true,
      },
      root.privateKey,
    );
  const [tbs, signature] = c.parseDER(issuer).children;
  const fields = tbs.children.map((entry) => entry.raw);
  const entries = tbs.children.at(-1).children[0].children;
  fields[fields.length - 1] = c.der(
    0xa3,
    c.seq(
      ...entries.map((entry) =>
        c.oidText(entry.children[0]) === '2.5.29.19'
          ? p.extension('2.5.29.19', c.seq(c.der(1, Buffer.of(255)), c.integer(1)), true)
          : entry.raw,
      ),
    ),
  );
  const body = c.seq(...fields);
  const anchor = c.seq(body, signature.raw, c.bit(c.sign(body, root.privateKey)));
  const verify = (name) =>
    outcome(() =>
      verifyX5C(
        {
          x5c: [leaf, intermediate(name)].map((certificate) => certificate.toString('base64')),
        },
        [c.certificateFromDER(anchor)],
        { at },
      ),
    );
  assert.equal(verify(rootName), 'VALID');
  assert.equal(verify(p.name('Different intermediate name')), 'INVALID X5C_TRUST');
});

test('an attestation anchor without a readable key still needs matching issuer identity', () => {
  const anchor = withKey(unknown, root.privateKey, issuer);
  const make = (name, serial) =>
    issueUncheckedCertificateForTest(
      {
        publicKey: signer.publicKey,
        subject: p.name('Attested key'),
        issuer: rootName,
        serial: 3,
        notBefore: at - 100,
        notAfter: at + 100,
        profileID,
        extraExtensions: [
          p.extension(
            '2.5.29.35',
            c.seq(c.der(0xa1, c.der(0xa4, name)), c.der(0x82, c.parseDER(c.integer(serial)).value)),
          ),
        ],
      },
      root.privateKey,
    );
  const verify = (name, serial) =>
    outcome(() =>
      verifiedChain(
        [make(name, serial)],
        {
          roots: [anchor],
          status: () => ({
            status: 'GOOD',
            checkedAt: at,
            nextUpdate: at + 10,
            evidenceHash: Buffer.alloc(64),
          }),
        },
        at,
      ),
    );
  assert.equal(verify(rootName, 1), certUnsupported);
  assert.equal(
    verify(p.name('Different authority name'), 1),
    'INVALID KEY_ATTESTATION_UNTRUSTED_ROOT',
  );
  assert.equal(verify(rootName, 2), 'INVALID KEY_ATTESTATION_UNTRUSTED_ROOT');
});

test('an attestation path refused for another algorithm still reports its unsupported key', () => {
  const check = (verify, certificate) =>
    outcome(() =>
      verify(
        [certificate, issuer],
        {
          roots: [issuer],
          status: () => ({
            status: 'GOOD',
            checkedAt: at,
            nextUpdate: at + 10,
            evidenceHash: Buffer.alloc(64),
          }),
        },
        at,
      ),
    );
  for (const verify of [refuseWrongChain, attestationPathReason]) {
    assert.equal(check(verify, leaf), 'VALID');
    assert.equal(check(verify, withKey(unknown)), certUnsupported);
  }
});

function signedWithSubjectKey(certificate, { content, contentType, signatureTag = 4 }) {
  const usual = p.signCMS({ content, contentType, certificate: leaf }, signer.privateKey);
  const [type, wrapped] = c.parseDER(usual).children;
  const fields = wrapped.children[0].children;
  const si = fields.at(-1).children[0].children;
  const attrs = c.set(
    ...si[3].children.map((attr) =>
      c.oidText(attr.children[0]) === p.OID.ess
        ? p.attribute(
            p.OID.ess,
            c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate))))),
          )
        : attr.raw,
    ),
  );
  const signature = c.sign(attrs, signer.privateKey);
  return c.seq(
    type.raw,
    c.der(
      0xa0,
      c.seq(
        ...fields.slice(0, 3).map((x) => x.raw),
        c.der(0xa0, certificate),
        c.set(
          c.seq(
            ...si.slice(0, 3).map((x) => x.raw),
            c.der(0xa0, c.parseDER(attrs).value),
            si[4].raw,
            c.der(signatureTag, signature),
          ),
        ),
      ),
    ),
  );
}

test('signed CMS preserves unknown signer keys and checks the signature field type', () => {
  const content = Buffer.from('Signed content with checked key encoding');
  const make = (cert = leaf, signatureTag) => signedWithSubjectKey(cert, { content, signatureTag });
  const external = (certificate = leaf, signatureTag, deferUnsupported = false) =>
    verifyExternalCMS(make(certificate, signatureTag), {
      certificate,
      expectedContentType: p.OID.data,
      deferUnsupported,
    });
  const unreadable = withKey(unknown);
  assert.equal(
    outcome(() => p.verifyCMS(make())),
    'VALID',
  );
  assert.equal(
    outcome(() => p.verifyCMS(make(unreadable))),
    certUnsupported,
  );
  assert.equal(
    outcome(() => external()),
    'VALID',
  );
  assert.equal(
    outcome(() => external(unreadable)),
    certUnsupported,
  );
  assert.equal(external(unreadable, 4, true).unsupported, 'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED');
  assert.equal(
    outcome(() => external(unreadable, 2, true)),
    'INVALID CMS_SIGNATURE',
  );
  assert.equal(
    outcome(() => external(withKey(knownBroken), 4, true)),
    'INVALID CERTIFICATE_SPKI',
  );
});

test('selected timestamps return a deferred signer failure with the checked time', () => {
  const imprint = c.sha512(Buffer.from('synthetic timestamp imprint')),
    policy = '1.2.3';
  const content = c.seq(
    c.integer(1),
    c.oid(policy),
    c.seq(p.algID(p.OID.sha512), c.octet(imprint)),
    c.integer(1),
    p.generalizedTime(at),
    c.seq(c.integer(1)),
  );
  const check = (certificate = leaf) =>
    evaluateTimestampToken(
      signedWithSubjectKey(certificate, { content, contentType: p.OID.tstInfo }),
      { imprint, policy, at, certificate, issuerKey: root.publicKey },
      { collectProfileFailure: true },
    );
  assert.equal(check().info.genTime, at);
  const refused = check(withKey(unknown));
  assert.equal(refused.profileFailure.code, 'CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED');
  assert.equal(refused.info.genTime, at);
});

test('an original proof reports the key import reason before the classical deadline check', async () => {
  const data = Buffer.from('original proof'),
    policy = '1.2.3';
  const assess = async (certificate) => {
    const record = await createERS(data, {
      tsa: (imprint) =>
        signedWithSubjectKey(certificate, {
          contentType: p.OID.tstInfo,
          content: c.seq(
            c.integer(1),
            c.oid(policy),
            c.seq(p.algID(p.OID.sha512), c.octet(imprint)),
            c.integer(1),
            p.generalizedTime(at),
            c.seq(c.integer(0)),
          ),
        }),
    });
    return outcome(() =>
      verifyERSOriginalProof(record, data, {
        dataValidUntil: at + 100,
        hashValidUntil: { [p.OID.sha512]: at + 100 },
        resolveTimestamp: () => ({
          certificate,
          policy,
          issuerKey: root.publicKey,
          validUntil: at + 100,
          status: () => true,
        }),
      }),
    );
  };
  assert.equal(await assess(leaf), 'VALID');
  assert.equal(await assess(withKey(unknown)), certUnsupported);
});

test('evidence record status uses proof bounds and only relates the same TSA key', async () => {
  const read = crlAuthority({ notBefore: at - 100, notAfter: at + 100, serial: 3 });
  const unread = (serial) =>
    crlAuthority({
      notBefore: at - 100,
      notAfter: at + 100,
      serial,
      composite: c.seq(c.oid('1.3.6.1.5.5.7.6.36')),
    });
  const first = unread(4),
    other = unread(5),
    data = Buffer.from('TSA status probes');
  const assess = async (early, late, unavailable = true) => {
    const probes = [];
    const initial = await createERS(data, { tsa: early.tsa({ at }) });
    const record = await renewERS(initial, data, { tsa: late.tsa({ at: at + 10 }) });
    const verdict = outcome(() =>
      verifyERSPreservation(record, data, {
        at: at + 20,
        dataValidUntil: at + 100,
        hashValidUntil: { [p.OID.sha512]: at + 100 },
        resolveTimestamp: (raw) => ({
          ...(raw.includes(early.certificate) ? early : late).trust,
          validUntil: at + 100,
          status: ({ genTime, stateTime }) => {
            probes.push([genTime - at, stateTime - at]);
            return unavailable && genTime === at + 10 && stateTime === at + 20
              ? { overall: 'INDETERMINATE', reason: 'STATUS_UNKNOWN' }
              : true;
          },
        }),
      }),
    );
    return { verdict, probes };
  };
  const same = await assess(first, first);
  const different = await assess(first, other);
  assert.equal(same.verdict, certUnsupported);
  assert.equal(different.verdict, certUnsupported);
  assert(same.probes.some(([origin, query]) => origin === 10 && query === 0));
  assert(!different.probes.some(([origin, query]) => origin === 10 && query === 0));
  assert(different.probes.some(([origin, query]) => origin === 0 && query === 20));
  assert(!different.probes.some(([origin, query]) => origin === 0 && query === 10));

  const unreadable = await assess(first, other, false);
  const covered = await assess(first, read, false);
  assert.equal(unreadable.verdict, certUnsupported);
  assert.equal(covered.verdict, certUnsupported);
  assert(unreadable.probes.some(([origin, query]) => origin === 0 && query === 20));
  assert(covered.probes.some(([origin, query]) => origin === 0 && query === 10));
});

test('X5C reports malformed key encoding immediately without deferring a key fault', () => {
  const trust = [c.certificateFromDER(issuer)];
  const check = (certificate, hold) =>
    outcome(() =>
      verifyX5C(
        {
          x5c: [certificate.toString('base64')],
        },
        trust,
        { at },
        hold,
      ),
    );
  const good = faultHold(),
    bad = faultHold();
  assert.equal(check(leaf, good.hold), 'VALID');
  assert.deepEqual(good.faults, []);
  assert.equal(check(withKey(knownBroken), bad.hold), 'INVALID CERTIFICATE_SPKI');
  assert.deepEqual(bad.faults, []);
});

test('a public key of a known algorithm has no unused bits', () => {
  for (const [name, make] of [
    ['ed25519', () => generateKeyPairSync('ed25519')],
    ['x25519', () => generateKeyPairSync('x25519')],
    ['ec', () => generateKeyPairSync('ec', { namedCurve: 'P-256' })],
    ['ml-dsa-65', () => generateKeyPairSync('ml-dsa-65')],
  ]) {
    // One free low bit, so that the padding rule of DER alone does not refuse the changed encoding.
    let raw;
    do raw = make().publicKey.export({ type: 'spki', format: 'der' });
    while (raw.at(-1) & 1);
    const [algorithm, key] = c.parseDER(raw).children,
      changed = Buffer.from(key.value);
    changed[0] = 1;
    assert.equal(c.publicFromDER(raw).asymmetricKeyType, name);
    for (const read of [c.publicFromDER, c.publicForComparison])
      assert.throws(
        () => read(c.seq(algorithm.raw, c.der(3, changed))),
        { code: 'PUBLIC_KEY_ENCODING' },
        name,
      );
  }
});

test('the parameters of an unknown algorithm must be DER at every depth', () => {
  const id = c.oid('1.3.6.1.5.5.7.6.36');
  const check = (parameters) => outcome(() => c.publicFromDER(keyWith(c.seq(id, parameters))));
  const bytes = (tag, ...value) => c.der(tag, Buffer.from(value));
  for (const [good, bad] of [
    [bytes(1, 255), bytes(1, 1)],
    [bytes(1, 0), bytes(1)],
    [bytes(1, 0), bytes(1, 0, 0)],
    [bytes(3, 1, 2), bytes(3, 1, 1)],
    [bytes(3, 0), bytes(3, 1)],
    [bytes(3, 7, 128), bytes(3, 8, 0)],
    [bytes(5), bytes(5, 0)],
    [bytes(6, 42, 3), bytes(6, 42, 128, 1)],
    [bytes(6, 42, 3), bytes(6, 42, 131)],
    [bytes(13, 3), bytes(13)],
    [bytes(10, 1), bytes(10, 0, 1)],
    [bytes(10, 0, 128), bytes(10)],
    [bytes(4, 5, 0), c.der(0x24, bytes(4, 5, 0))],
    [bytes(0x30), bytes(0x10)],
    [bytes(0x31), bytes(0x11)],
    [bytes(0x28), bytes(8)],
    [bytes(0x2b), bytes(11)],
    [bytes(0x3d), bytes(29)],
    [bytes(0x80), bytes(0)],
  ])
    for (const nested of [
      (value) => value,
      (value) => c.seq(c.integer(1), value),
      (value) => c.der(0xa0, c.seq(value)),
    ]) {
      const label = `${good.toString('hex')} ${bad.toString('hex')}`;
      assert.equal(check(nested(good)), publicUnsupported, label);
      assert.equal(check(nested(bad)), 'INVALID PUBLIC_KEY_ENCODING', label);
    }
});

test('an object identifier that is not DER has the reason of the key encoding', () => {
  const id = Buffer.from('06042a800103', 'hex');
  const ec = c.oid('1.2.840.10045.2.1');
  for (const algorithm of [c.seq(id), c.seq(ec, id), c.seq(c.oid('1.3.6.1.5.5.7.6.36'), id)]) {
    assert.equal(
      outcome(() => c.publicFromDER(keyWith(algorithm))),
      'INVALID PUBLIC_KEY_ENCODING',
    );
    assert.equal(
      outcome(() => p.parseCertificate(withKey(keyWith(algorithm)), { deferUnsupported: true })),
      'INVALID CERTIFICATE_SPKI',
    );
  }
});

test('a certificate in another byte array is the same certificate', () => {
  const read = (raw) => outcome(() => c.certificateFromDER(raw));
  assert.equal(read(leaf), 'VALID');
  assert.equal(read(new Uint8Array(leaf)), 'VALID');
  assert.equal(read(Buffer.concat([leaf, Buffer.of(0)])), 'INVALID CERTIFICATE_STRUCTURE');
  assert.equal(read(new Uint8Array([...leaf, 0])), 'INVALID CERTIFICATE_STRUCTURE');
  assert.notEqual(read(new Uint16Array(leaf)), 'VALID');
});

// A name with one common name as PrintableString or UTF8String. Node shows both in the same way.
const commonName = (text, tag = 12) =>
  c.seq(c.set(c.seq(c.oid('2.5.4.3'), c.der(tag, Buffer.from(text)))));
const attested =
  (decision = 'GOOD') =>
  () => ({
    status: decision,
    checkedAt: at,
    nextUpdate: at + 10,
    evidenceHash: Buffer.alloc(64),
  });

test('an anchor is found when its name is the same in another spelling', () => {
  const make = (subject, issuerName, extraExtensions = []) => ({
    leaf: issueUncheckedCertificateForTest(
      {
        publicKey: signer.publicKey,
        subject: p.name('Spelled leaf'),
        issuer: issuerName,
        serial: 2,
        notBefore: at - 100,
        notAfter: at + 100,
        profileID,
        extraExtensions,
      },
      root.privateKey,
    ),
    root: p.issueCertificate(
      {
        publicKey: root.publicKey,
        subject,
        issuer: subject,
        serial: 1,
        notBefore: at - 100,
        notAfter: at + 100,
        ca: true,
      },
      root.privateKey,
    ),
  });
  const x5c = (certificate, anchor) =>
    outcome(() =>
      verifyX5C({ x5c: [certificate.toString('base64')] }, [c.certificateFromDER(anchor)], { at }),
    );
  const attestation = (certificate, anchor) =>
    outcome(() => verifiedChain([certificate], { roots: [anchor], status: attested() }, at));
  const names = [
    [commonName('Spelled Root'), commonName('Spelled Root')],
    [commonName('Spelled Root', 19), commonName('Spelled Root')],
    [commonName('SPELLED  root'), commonName('Spelled Root')],
    // A character that a PrintableString must not have: only the same octets are the same name.
    [commonName('Spelled*Root', 19), commonName('Spelled*Root', 19)],
    // A string type that the comparison does not read, with the same octets and with other ones.
    [commonName('Spelled Root', 20), commonName('Spelled Root', 20)],
    [
      commonName('Spelled Root', 20),
      commonName('Spelled Root'),
      'INVALID KEY_ATTESTATION_UNTRUSTED_ROOT',
    ],
  ];
  for (const [subject, issuerName, byDirectory = certUnsupported] of names) {
    const made = make(subject, issuerName);
    const unread = withKey(unknown, root.privateKey, made.root);
    assert.equal(x5c(made.leaf, made.root), 'VALID');
    assert.equal(x5c(made.leaf, unread), certUnsupported);
    assert.equal(attestation(made.leaf, unread), certUnsupported);
    const directory = [
      p.extension(
        '2.5.29.35',
        c.seq(c.der(0xa1, c.der(0xa4, issuerName)), c.der(0x82, Buffer.of(1))),
      ),
    ];
    assert.equal(attestation(make(subject, issuerName, directory).leaf, unread), byDirectory);
  }
  const other = make(commonName('Another Root'), commonName('Spelled Root'));
  const unread = withKey(unknown, root.privateKey, other.root);
  assert.equal(x5c(other.leaf, unread), 'INVALID X5C_TRUST');
  assert.equal(attestation(other.leaf, unread), 'INVALID KEY_ATTESTATION_UNTRUSTED_ROOT');
});

test('the order of anchors with one name does not decide the result of a path', () => {
  const anchor = (notAfter, key) => {
    const raw = p.issueCertificate(
      {
        publicKey: root.publicKey,
        subject: rootName,
        issuer: rootName,
        serial: 1,
        notBefore: at - 100,
        notAfter,
        ca: true,
      },
      root.privateKey,
    );
    return key ? withKey(key, root.privateKey, raw) : raw;
  };
  const current = anchor(at + 100),
    ended = anchor(at - 1),
    unread = anchor(at + 100, unknown),
    unreadEnded = anchor(at - 1, unknown);
  const x5c = (roots) =>
    outcome(() =>
      verifyX5C({ x5c: [leaf.toString('base64')] }, roots.map(c.certificateFromDER), { at }),
    );
  const attestation = (roots) =>
    outcome(() => verifiedChain([leaf], { roots, status: attested() }, at));
  // Registrations try every path to an anchor of the name.
  const registration = (roots) =>
    outcome(() => attestationPathReason([leaf], { roots, status: attested() }, at));
  const time = {
    x5c: 'INVALID X5C_TIME',
    attestation: 'INVALID KEY_ATTESTATION_CERTIFICATE_TIME',
    registration: 'INVALID KEY_ATTESTATION_CERTIFICATE_TIME',
  };
  for (const [name, check] of Object.entries({ x5c, attestation, registration })) {
    assert.equal(check([current]), 'VALID', name);
    assert.equal(check([ended]), time[name], name);
    assert.equal(check([unread]), certUnsupported, name);
    assert.equal(check([unreadEnded]), time[name], name);
    for (const [roots, expected] of [
      [[current, ended], 'VALID'],
      [[unread, unreadEnded], certUnsupported],
      [[current, unread], 'VALID'],
      [[current, unreadEnded], 'VALID'],
      // The readable anchor that issued the certificate is known to be the one of the path.
      [[ended, unread], time[name]],
    ])
      for (const order of [roots, roots.toReversed()])
        assert.equal(check(order), expected, `${name} ${order === roots}`);
  }
  // An anchor with a noncritical extension that a CA certificate must not have, see RFC 9608.
  const contradicts = issueUncheckedCertificateForTest(
    {
      publicKey: root.publicKey,
      subject: rootName,
      issuer: rootName,
      serial: 1,
      notBefore: at - 100,
      notAfter: at + 100,
      ca: true,
      extraExtensions: [p.extension('2.5.29.56', c.der(5, Buffer.alloc(0)))],
    },
    root.privateKey,
  );
  for (const check of [x5c, attestation]) {
    assert.notEqual(check([contradicts]), 'VALID');
    for (const other of [current, unread])
      assert.equal(check([contradicts, current]), check([current, contradicts]), other === current);
    assert.equal(check([contradicts, current]), 'VALID');
  }
});

test('CAdES material uses the readable one of two roots with one name', () => {
  const f = fixture();
  try {
    const check = (certificate, roots, crls) => {
      const { overall, reason } = validateCAdESMaterial({
        certificate,
        certificates: roots,
        crls,
        purpose: 'SIGNER',
        stateTime: epoch + 40,
        knowledgeTime: epoch + 40,
        policy: f.policy({ trustedRoots: roots }),
      });
      return `${overall} ${reason}`;
    };
    const clean = f.material().crls.slice(0, 1),
      revoked = [f.crl({ entries: [{}] })],
      own = f.root.der,
      unread = withKey(unknown, f.root.privateKey, own),
      other = f.certificate('CAdES Root'),
      stranger = f.certificate('Another Root'),
      unreadOther = withKey(unknown, other.privateKey, other.der),
      signed = f.signer.der;
    assert.equal(check(signed, [own], clean), 'VALID CADES_MATERIAL_VALID');
    assert.equal(check(signed, [own], revoked), 'INVALID CADES_CERTIFICATE_REVOKED');
    for (const [roots, crls, expected] of [
      [[own, unread], clean, certUnsupported],
      [[own, unread], revoked, 'INVALID CADES_CERTIFICATE_REVOKED'],
      // The other root did not sign, so the certificate can be from the one with the unknown key.
      [[other.der, unread], clean, certUnsupported],
      [[stranger.der, unread], clean, certUnsupported],
      [[own, other.der], clean, 'INDETERMINATE CADES_ROOT_CONFLICT'],
      [[unread, unreadOther], clean, certUnsupported],
    ])
      for (const order of [roots, roots.toReversed()])
        assert.equal(check(signed, order, crls), expected, `${expected} ${order === roots}`);
  } finally {
    f.close();
  }
});

test('a CAdES signature reports a revocation before the unknown key of its signer', () => {
  const f = fixture();
  try {
    const unread = withKey(unknown, f.root.privateKey, f.signer.der);
    const base = f.baseCMS(cades),
      attributes = cmsView(base).signed;
    // The same signature with another certificate, which the signed attributes also name.
    const verify = (certificate, crl) => {
      const cms = rewriteCMS(
        resign(
          base,
          attributes.map((node) =>
            c.oidText(node.children[0]) === O.ess
              ? p.attribute(O.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate))))))
              : node.raw,
          ),
          f.signer.privateKey,
        ),
        { certificates: [certificate, f.root.der] },
      );
      const result = decision(cades, f, cms, 'B', {
        policy: f.policy({
          currentMaterial: { certificates: [f.root.der, certificate], crls: [crl] },
        }),
      });
      assert(!JSON.stringify(result.failures).includes('CADES_SIGNATURE_SUITE_UNSUPPORTED'));
      const { overall, reason } = result;
      return `${overall} ${reason}`;
    };
    const revoked = f.crl({ entries: [{}] });
    const [clean] = f.material().crls;
    assert.match(verify(f.signer.der, clean), /^VALID /);
    assert.equal(verify(f.signer.der, revoked), 'INVALID CADES_CERTIFICATE_REVOKED');
    assert.equal(verify(unread, clean), certUnsupported);
    assert.equal(verify(unread, revoked), 'INVALID CADES_CERTIFICATE_REVOKED');
  } finally {
    f.close();
  }
});

/** The same token with another certificate of its signer, which the signed attributes also name. */
function tokenOf(token, certificate, tsa) {
  const attributes = cmsView(token).signed,
    named = attributes.map((node) =>
      c.oidText(node.children[0]) === O.ess
        ? p.attribute(O.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate))))))
        : node.raw,
    );
  return rewriteCMS(resign(token, named, tsa.privateKey), {
    certificates: cmsView(token).certificates.map(({ raw }) =>
      raw.equals(tsa.der) ? certificate : raw,
    ),
  });
}

test('an unknown key of a timestamp authority does not hide a revocation', async () => {
  const f = fixture(),
    h = padesFixture(),
    g = applicationFixture();
  try {
    const revocationOf = (of, name) => of.crl({ entries: [{ serial: of[name].cert.serial }] }),
      unreadOf = (of) => withKey(unknown, of.root.privateKey, of.tsa.der);
    const signature = f.augment(cades, f.baseCMS(cades), 'T', { at: epoch + 20 }).cms,
      [token] = unsignedValues(signature, O.signatureTimestamp),
      pdf = (await h.augment(pades, await h.sign(pades), 'T', { at: epoch + 20 })).pdf;
    const checks = [
      [
        f,
        (certificate, crl) =>
          decision(
            cades,
            f,
            replaceUnsigned(signature, O.signatureTimestamp, [tokenOf(token, certificate, f.tsa)]),
            'T',
            { policy: f.policy({ currentMaterial: f.material(crl) }) },
          ),
      ],
      [
        h,
        (certificate, crl) =>
          padesDecision(
            pades,
            h,
            replaceCMS(pdf, -1, (raw) => tokenOf(raw, certificate, h.tsa)),
            'T',
            { policy: h.policy({ currentMaterial: h.material(crl) }) },
          ),
      ],
    ];
    const shown = async (result) => {
      const { overall, reason } = await result;
      return `${overall} ${reason}`;
    };
    for (const [of, check] of checks) {
      const [clean] = of.material().crls;
      assert.match(await shown(check(of.tsa.der, clean)), /^VALID /);
      assert.equal(await shown(check(unreadOf(of), clean)), certUnsupported);
      for (const name of ['signer', 'tsa'])
        for (const certificate of [of.tsa.der, unreadOf(of)])
          assert.equal(
            await shown(check(certificate, revocationOf(of, name))),
            'INVALID CADES_CERTIFICATE_REVOKED',
          );
    }
    const requestDER = g.request(),
      own = g.token(requestDER);
    const respond = (certificate, crl) =>
      shown(
        new TimestampResponseVerifier({
          readContext: async () =>
            g.context({
              policy: g.policy({ currentMaterial: { ...g.material(), crls: [crl] } }),
            }),
        }).verify({
          requestDER,
          responseDER: encodeTimestampResponse({
            status: 0,
            tokenDER: tokenOf(own, certificate, g.tsa),
          }),
        }),
      );
    const [good] = g.material().crls;
    assert.match(await respond(g.tsa.der, good), /^VALID /);
    assert.equal(await respond(unreadOf(g), good), certUnsupported);
    for (const certificate of [g.tsa.der, unreadOf(g)])
      assert.equal(
        await respond(certificate, revocationOf(g, 'tsa')),
        'INVALID CADES_CERTIFICATE_REVOKED',
      );
  } finally {
    f.close();
    h.close();
    g.close();
  }
});

test('CAdES material reads what the lists show without the key of a certificate or root', () => {
  const f = fixture();
  try {
    const check = (
      certificate,
      { purpose = 'SIGNER', roots = [f.root.der], crls, others = [] },
    ) => {
      const { overall, reason } = validateCAdESMaterial({
        certificate,
        certificates: [...roots, ...others],
        crls,
        purpose,
        stateTime: epoch + 40,
        knowledgeTime: epoch + 40,
        policy: f.policy({ trustedRoots: roots }),
      });
      return `${overall} ${reason}`;
    };
    const own = f.root.privateKey,
      clean = f.crl(),
      TSA = { purpose: 'TSA' };
    // Another certificate for the same unknown key was revoked because of the key.
    const tsa = withKey(unknown, own, f.tsa.der),
      peer = withKey(unknown, own, f.successor.der),
      other = withKey(neighboringKey(55), own, f.successor.der),
      revoked = (reason) => [
        f.crl({ entries: [{ serial: f.successor.cert.serial, revokedAt: epoch + 1, reason }] }),
      ];
    assert.equal(check(tsa, { ...TSA, crls: [clean], others: [peer] }), certUnsupported);
    assert.equal(
      check(tsa, { ...TSA, crls: revoked(1), others: [peer] }),
      'INVALID CADES_CERTIFICATE_REVOKED',
    );
    assert.equal(check(tsa, { ...TSA, crls: revoked(4), others: [peer] }), certUnsupported);
    assert.equal(check(tsa, { ...TSA, crls: revoked(1), others: [other] }), certUnsupported);
    // A list that is not well-formed is wrong under every key. An entry needs the key of the root.
    const unread = withKey(unknown, own, f.root.der),
      broken = c.seq(c.seq(), c.seq(), c.octet(Buffer.alloc(1)));
    for (const [root, crls, expected] of [
      [f.root.der, [clean], 'VALID CADES_MATERIAL_VALID'],
      [f.root.der, [clean, broken], 'INVALID CADES_CRL_STRUCTURE'],
      [unread, [clean], certUnsupported],
      [unread, [f.crl({ entries: [{}] })], certUnsupported],
      [unread, [clean, broken], 'INVALID CADES_CRL_STRUCTURE'],
    ])
      assert.equal(check(f.signer.der, { roots: [root], crls }), expected);
  } finally {
    f.close();
  }
});

test('every named curve that Node imports is a known one', () => {
  let named = 0;
  for (const namedCurve of getCurves()) {
    let raw;
    try {
      raw = c.spki(generateKeyPairSync('ec', { namedCurve }).publicKey);
    } catch {
      continue; // A curve without an identifier has no such encoding.
    }
    named++;
    assert.equal(
      outcome(() => c.publicFromDER(raw)),
      'VALID',
      namedCurve,
    );
    const damaged = Buffer.from(raw);
    damaged[damaged.length - 1] ^= 1;
    assert.equal(
      outcome(() => c.publicFromDER(damaged)),
      'INVALID PUBLIC_KEY_ENCODING',
      namedCurve,
    );
  }
  assert(named >= 3);
});
