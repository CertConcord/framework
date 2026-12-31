import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify as nodeVerify,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as m from './mtc.mjs';
import * as a from './archive.mjs';
import { Journal } from './state.mjs';
import { runDemo } from './demo.mjs';
import { createVerifier } from './sdk/index.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION } from './cms-signer-attributes.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// A CMS signer with ML-DSA-44 or SLH-DSA, which no profile selects. The signature is checked
// first: a wrong one is INVALID and only a correct one is UNSUPPORTED.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/unselected-signer.json', import.meta.url)),
);
assert.equal(vectors.profile, 'CERTCONCORD-UNSELECTED-SIGNER');
const original = ({ sha256, derBase64 }) => {
  const raw = Buffer.from(derBase64, 'base64');
  assert.equal(createHash('sha256').update(raw).digest('hex'), sha256);
  return raw;
};
const outcome = (check) => {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
};
for (const entry of vectors.messages)
  test(`CMS signer: ${entry.name}`, () => {
    const raw = original(entry.cms),
      sd = c.parseDER(raw).children[1].children[0].children,
      certificate = sd[3].children[0].raw,
      si = sd[4].children[0].children,
      key = createPublicKey({
        key: original(vectors.keys[entry.signer]),
        format: 'der',
        type: 'spki',
      });
    // The facts of the object, read without the verifier under test.
    assert.equal(
      nodeVerify(null, c.der(0x31, si[3].value), key, si[5].value),
      entry.signatureHolds,
    );
    const external = { certificate, expectedContentType: p.OID.data };
    for (const verify of [
      (options) => p.verifyCMS(raw, options),
      (options) => verifyExternalCMS(raw, { ...external, ...options }),
    ]) {
      assert.equal(
        outcome(() => verify({})),
        entry.expected,
      );
      // A caller that defers the capability result still gets the INVALID one at once.
      const deferred = () => verify({ deferUnsupported: true });
      if (entry.signatureHolds)
        assert.equal(`UNSUPPORTED/${deferred().unsupported}`, entry.expected);
      else assert.equal(outcome(deferred), entry.expected);
    }
  });

test('timestamp: an SLH-DSA token with a changed signature is INVALID', () => {
  const fixed = JSON.parse(
      readFileSync(new URL('./vectors/timestamp-unselected-algorithm.json', import.meta.url)),
    ),
    { token, certificate } = fixed.tokens.slh,
    correct = Buffer.from(token.der, 'base64'),
    changed = Buffer.from(correct),
    signature = c.parseDER(correct).children[1].children[0].children.at(-1).children[0]
      .children[5].value;
  changed[correct.indexOf(signature)] ^= 1;
  for (const signatureProfile of ['CERTCONCORD-PQ', 'EXTERNAL-RFC3161'])
    for (const [raw, imprintByte, expected] of [
      [correct, fixed.imprintByte, 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED'],
      [changed, fixed.imprintByte, 'INVALID/CMS_SIGNATURE'],
      [correct, fixed.imprintByte ^ 1, 'INVALID/TSA_REQUEST_BINDING'],
    ])
      assert.equal(
        outcome(() =>
          verifyTimestampToken(raw, {
            imprint: Buffer.alloc(64, imprintByte),
            hashOID: p.OID.sha512,
            policy: fixed.policy,
            certificate: Buffer.from(certificate.der, 'base64'),
            issuerKey: c.publicFromDER(Buffer.from(fixed.issuerSPKI.der, 'base64')),
            trustedIssuerName: p.name(fixed.trustedIssuerName),
            at: fixed.at,
            maxFutureSkew: 0,
            signatureProfile,
          }),
        ),
        expected,
        `${signatureProfile} ${expected}`,
      );
});

/** The CMS object with another signer certificate, signed again by the key of that certificate. */
function resign(raw, certificate, privateKey, change = (signature) => signature) {
  const root = c.parseDER(raw),
    signedData = root.children[1].children[0].children.map((node) => Buffer.from(node.raw)),
    signer = c.parseDER(signedData.at(-1)).children[0].children.map((node) => node.raw),
    { children } = c.parseDER(certificate).children[0],
    attributes = c.set(
      ...c
        .parseDER(signer[3])
        .children.filter(
          (node) =>
            ![ALGORITHM_PROTECTION, LEGACY_ALGORITHM_PROTECTION].includes(
              c.oidText(node.children[0]),
            ),
        )
        .map((node) =>
          c.oidText(node.children[0]) === p.OID.ess
            ? p.attribute(
                p.OID.ess,
                c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate))))),
              )
            : node.raw,
        ),
    );
  signer[1] = c.seq(children[3].raw, children[1].raw);
  signer[3] = c.der(0xa0, c.parseDER(attributes).value);
  const type = privateKey.asymmetricKeyType,
    digest = ['rsa', 'dsa'].includes(type) ? 'sha512' : null;
  signer[4] = c.seq(c.oid(signatureOIDs[type] ?? classicalOIDs[type]));
  signer[5] = c.octet(change(sign(digest, attributes, privateKey)));
  signedData[signedData.length - 1] = c.set(c.seq(...signer));
  signedData[signedData.findIndex((node) => node[0] === 0xa0)] = c.der(0xa0, certificate);
  return c.seq(root.children[0].raw, c.der(0xa0, c.seq(...signedData)));
}
const signatureOIDs = {
  'ml-dsa-44': '2.16.840.1.101.3.4.3.17',
  'slh-dsa-sha2-128f': '2.16.840.1.101.3.4.3.21',
};
/** Classical signers that no profile selects. */
const classicalOIDs = {
  ed448: '1.3.101.113',
  rsa: '1.2.840.113549.1.1.13',
  dsa: '2.16.840.1.101.3.4.3.4',
};
/** The bytes with their last byte changed: the signature of a certificate, or a signature value. */
const changed = (bytes) => {
  const copy = Buffer.from(bytes);
  copy[copy.length - 1] ^= 1;
  return copy;
};
/** An MTC certificate with one changed byte in its inclusion proof. */
function changedInclusion(raw) {
  const [node] = m.decodeProof(p.parseCertificate(raw).signature).inclusion,
    copy = Buffer.from(raw);
  copy[copy.indexOf(node)] ^= 1;
  return copy;
}

test('evidence records: a token of an unselected signer with a changed signature is INVALID', async (t) => {
  const at = 1_800_000_000,
    policy = '1.3.6.1.4.1.32473.90.2',
    root = c.generate('ml-dsa-87'),
    selected = c.generate('ml-dsa-87'),
    journal = new Journal();
  t.after(() => journal.close());
  const certificate = p.issueCertificate(
      {
        publicKey: selected.publicKey,
        serial: 1,
        issuer: p.name('Test root'),
        subject: p.name('Test archive TSA'),
        profileID: 'CERTCONCORD-TSA-v1',
        notBefore: at - 10,
        notAfter: at + 1000,
      },
      root.privateKey,
    ),
    authority = new a.TimestampAuthority({
      certificate,
      privateKey: selected.privateKey,
      policy,
      journal,
      clock: () => at,
      accuracySeconds: 0,
    }),
    issue = async (imprint, hashOID) =>
      a.tokenFromResponse(authority.issue(a.timestampRequest(imprint, { hashOID, policy }).der)),
    data = Buffer.from('Archived document');
  for (const type of Object.keys(signatureOIDs)) {
    const key = generateKeyPairSync(type),
      fields = c.parseDER(certificate).children[0].children.map((node) => Buffer.from(node.raw));
    fields[6] = c.spki(key.publicKey);
    const tbs = c.seq(...fields),
      signer = p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey)),
      trust = { certificate: signer, issuerKey: root.publicKey, policy, at };
    for (const [change, expected] of [
      [undefined, 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED'],
      [changed, 'INVALID/CMS_SIGNATURE'],
    ]) {
      const tsa = async (...request) =>
        resign(await issue(...request), signer, key.privateKey, change);
      const ers = await a.createERS(data, { tsa }),
        xml = await a.createXMLERS(data, { tsa });
      assert.equal(
        outcome(() => a.verifyERS(ers, data, trust)),
        expected,
        type,
      );
      assert.equal(
        outcome(() => a.verifyXMLERS(xml, data, trust)),
        expected,
        type,
      );
    }
  }
});

// A package reads its CMS before its certificate proof and does not check that proof when the signer
// is not selected. This records that a wrong certificate proof is not reported then, although the
// certificate alone is INVALID. It holds for a complete package and for one without an object.
test('a document package with an unselected signer does not report its certificate proof', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await runDemo({ activationMode: 'HUMAN_WEBAUTHN' }),
    leaf = (type) => f.bundle.objects.find((object) => object.type === type).payload,
    key = generateKeyPairSync('ml-dsa-44'),
    ca = c.generate('ml-dsa-87'),
    profileID = 'CERTCONCORD-PERSON-SIGN-v1',
    at = c.now(),
    fields = c
      .parseDER(p.parseCertificate(leaf('Certificate')).tbs)
      .children.map((node) => Buffer.from(node.raw));
  fields[6] = c.spki(key.publicKey);
  // The same TBS as an MTC certificate and, with another algorithm identifier, as X.509.
  const { serial } = p.parseCertificate(leaf('Certificate')),
    index = Number(serial & ((1n << 48n) - 1n)),
    { caID, members } = f.trust.mtc,
    mirrors = members.map((member) => ({ ...member, ...c.generate('ml-dsa-87') })),
    tbs = c.seq(...fields),
    mtc = m.issueMTC(tbs, {
      // The entry after it gives the certificate an inclusion proof that is not empty.
      entries: [...Array(index).fill(Buffer.alloc(4)), m.logEntryFromTBS(tbs), Buffer.alloc(4)],
      index,
      caID,
      logNumber: Number(serial >> 48n),
      cosigners: [{ id: caID, privateKey: ca.privateKey }, ...mirrors],
    }),
    x509TBS = c.seq(...fields.with(2, p.algID('ml-dsa-87'))),
    x509 = p.certificateFromTBS(x509TBS, 'ml-dsa-87', c.sign(x509TBS, ca.privateKey)),
    { mtc: demoMTC, ...rest } = f.trust,
    mtcTrust = {
      ...demoMTC,
      caPublicKey: ca.publicKey,
      members: mirrors.map(({ privateKey, ...member }) => member),
    };
  const resigned = (certificate, change, withheld) => {
    const payloads = {
      Certificate: certificate,
      CMS: resign(leaf('CMS'), certificate, key.privateKey, change),
    };
    return createEvidencePackage(
      f.bundle.plan.profile,
      f.bundle.objects
        .filter((object) => object.type !== withheld)
        .map((object) =>
          payloads[object.type] ? evidenceLeaf(object.type, payloads[object.type]) : object,
        ),
    );
  };
  const KEY = 'UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED',
    SIGNER = 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
    asMTC = (trust) => [
      { ...f.trust, mtc: trust },
      (raw) => m.verifyMTC(raw, { ...trust, at, profileID }),
    ],
    asX509 = [
      { ...rest, issuerPublicKey: ca.publicKey },
      (raw) => p.validateCertificate(raw, ca.publicKey, { at, profileID }),
    ];
  for (const [name, certificate, [trust, alone], proof] of [
    ['MTC', mtc, asMTC(mtcTrust), KEY],
    ['MTC with cosignatures of other keys', mtc, asMTC(demoMTC), 'INVALID/MTC_COSIGNATURE'],
    [
      'MTC with a changed inclusion proof',
      changedInclusion(mtc),
      asMTC(mtcTrust),
      'INVALID/MTC_COSIGNATURE',
    ],
    ['X.509', x509, asX509, KEY],
    ['X.509 with a changed signature', changed(x509), asX509, 'INVALID/CERTIFICATE_SIGNATURE'],
  ]) {
    assert.equal(
      outcome(() => alone(certificate)),
      proof,
      name,
    );
    for (const [bundle, expected] of [
      [resigned(certificate), SIGNER],
      [resigned(certificate, changed), 'INVALID/CMS_SIGNATURE'],
      [resigned(certificate, undefined, 'CertificateStatus'), SIGNER],
      [resigned(certificate, changed, 'CertificateStatus'), 'INVALID/CMS_SIGNATURE'],
    ]) {
      assert.equal(
        outcome(() => verifySignaturePackage(bundle, trust)),
        expected,
        name,
      );
      const result = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(bundle));
      assert.equal(`${result.overall}/${result.reason}`, expected, name);
    }
  }
});

// The certificate alone reports an unselected key. A package reports its signature first: a wrong one
// is INVALID and a correct one UNSUPPORTED.
test('a document package with an RSA, DSA or Ed448 signer has its signature checked', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await runDemo({ activationMode: 'HUMAN_WEBAUTHN' }),
    leaf = (type) => f.bundle.objects.find((object) => object.type === type).payload,
    ca = c.generate('ml-dsa-87'),
    { mtc, ...rest } = f.trust,
    trust = { ...rest, issuerPublicKey: ca.publicKey };
  for (const [type, options] of [
    ['ed448'],
    ['rsa', { modulusLength: 2048 }],
    ['dsa', { modulusLength: 2048, divisorLength: 256 }],
  ]) {
    const key = generateKeyPairSync(type, options),
      fields = c
        .parseDER(p.parseCertificate(leaf('Certificate')).tbs)
        .children.map((node) => Buffer.from(node.raw));
    fields[2] = p.algID('ml-dsa-87');
    fields[6] = c.spki(key.publicKey);
    const tbs = c.seq(...fields),
      certificate = p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, ca.privateKey));
    assert.equal(
      outcome(() =>
        p.validateCertificate(certificate, ca.publicKey, {
          at: c.now(),
          profileID: 'CERTCONCORD-PERSON-SIGN-v1',
        }),
      ),
      'UNSUPPORTED/CERTIFICATE_KEY_ALGORITHM_UNSUPPORTED',
      type,
    );
    for (const change of [undefined, changed]) {
      const cms = resign(leaf('CMS'), certificate, key.privateKey, change),
        si = c.parseDER(cms).children[1].children[0].children.at(-1).children[0].children;
      assert.equal(
        nodeVerify(
          type === 'ed448' ? null : 'sha512',
          c.der(0x31, si[3].value),
          key.publicKey,
          si[5].value,
        ),
        !change,
        type,
      );
      for (const withheld of [undefined, 'CertificateStatus']) {
        const payloads = { Certificate: certificate, CMS: cms },
          bundle = createEvidencePackage(
            f.bundle.plan.profile,
            f.bundle.objects
              .filter((object) => object.type !== withheld)
              .map((object) =>
                payloads[object.type] ? evidenceLeaf(object.type, payloads[object.type]) : object,
              ),
          ),
          result = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(bundle));
        assert.equal(
          `${result.overall}/${result.reason}`,
          change
            ? 'INVALID/CMS_SIGNATURE'
            : `UNSUPPORTED/${type === 'rsa' ? 'CMS_SIGNATURE' : 'CLASSICAL'}_ALGORITHM_UNSUPPORTED`,
          type,
        );
      }
    }
  }
});
