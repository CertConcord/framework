import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify as nodeVerify } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  verifyERS,
  verifyERSPreservation,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { runDemo } from './demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { createVerifier } from './sdk/index.mjs';
import { timestampTokenInfo, verifyTimestampToken } from './timestamp.mjs';
import { verificationOutcome } from './verification-result.mjs';

// A timestamp token of a classical TSA in every place that reads one. The signature is checked
// first: a wrong one is INVALID under both profiles, and only a correct one can be UNSUPPORTED.
const START = 1_796_083_200, // one day before the tier A classical signature deadline
  STAMP = START + 10,
  AT = START + 20,
  policy = '1.3.6.1.4.1.32473.90.9',
  OTHER = 'UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED',
  NOT_SELECTED = 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED',
  WRONG = 'INVALID/CMS_SIGNATURE';
const curve = (namedCurve) => ['ec', { namedCurve }];
// `alone` is the result of verifyTimestampToken, verifyERS and verifyXMLERS, which apply no classical
// deadline policy, and `used` the result of the functions that apply it.
const signers = {
  RSA: {
    pair: ['rsa', { modulusLength: 2048 }],
    algorithm: '1.2.840.113549.1.1.13',
    alone: 'VALID',
    used: 'VALID',
  },
  'P-256': { pair: curve('P-256'), alone: 'VALID', used: 'VALID' },
  'P-384': { pair: curve('P-384'), alone: 'VALID', used: 'VALID' },
  secp256k1: { pair: curve('secp256k1'), alone: 'VALID', used: OTHER },
  brainpoolP256r1: { pair: curve('brainpoolP256r1'), alone: 'VALID', used: OTHER },
  DSA: {
    pair: ['dsa', { modulusLength: 2048, divisorLength: 256 }],
    algorithm: '2.16.840.1.101.3.4.3.4',
    alone: OTHER,
    used: OTHER,
  },
  Ed448: { pair: ['ed448'], algorithm: '1.3.101.113', hash: null, alone: OTHER, used: OTHER },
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

/** A TSA with a key that Framework does not certify, under an ML-DSA-87 root. */
function classicalTSA({ pair, algorithm = '1.2.840.10045.4.3.4', hash = 'sha512' }) {
  const root = c.generate('ml-dsa-87'),
    key = generateKeyPairSync(...pair),
    template = p.issueCertificate(
      {
        publicKey: root.publicKey,
        serial: 21,
        issuer: p.name('Synthetic classical TSA root'),
        subject: p.name('Synthetic classical TSA'),
        profileID: 'CERTCONCORD-TSA-v1',
        notBefore: START - 600,
        notAfter: START + 3600,
      },
      root.privateKey,
    ),
    fields = c.parseDER(template).children[0].children.map((node) => node.raw);
  fields[6] = c.spki(key.publicKey);
  const tbs = c.seq(...fields),
    certificate = p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
  let serial = 1;
  const issue = (imprint, { hashOID = p.OID.sha512, wrong = false } = {}) => {
    const info = c.seq(
        c.integer(1),
        c.oid(policy),
        c.seq(p.algID(hashOID), c.octet(imprint)),
        c.integer(serial++),
        p.generalizedTime(STAMP),
        c.seq(c.integer(1)),
      ),
      signed = c.set(
        p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
        p.attribute(p.OID.messageDigest, c.octet(c.sha512(info))),
        p.attribute(
          p.OID.ess,
          c.seq(c.seq(c.seq(p.algID(p.OID.sha512), c.octet(c.sha512(certificate))))),
        ),
      ),
      signature = sign(hash, signed, key.privateKey);
    if (wrong) signature[signature.length - 1] ^= 1;
    assert.equal(nodeVerify(hash, signed, key.publicKey, signature), !wrong);
    const signer = c.seq(
      c.integer(1),
      c.seq(fields[3], fields[1]),
      p.algID(p.OID.sha512),
      c.der(0xa0, c.parseDER(signed).value),
      c.seq(c.oid(algorithm)),
      c.octet(signature),
    );
    return c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(3),
          c.set(p.algID(p.OID.sha512)),
          c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
          c.der(0xa0, certificate),
          c.set(signer),
        ),
      ),
    );
  };
  return {
    certificate,
    issue,
    trust: {
      certificate,
      issuerKey: root.publicKey,
      trustedIssuerName: Buffer.from(p.parseCertificate(certificate).issuer),
      policy,
    },
  };
}

/** The profiles, whether the signature is wrong, and the result with `sound` for a correct one. */
const cases = (sound) => [
  ['EXTERNAL-RFC3161', false, sound],
  ['EXTERNAL-RFC3161', true, WRONG],
  ['CERTCONCORD-PQ', false, NOT_SELECTED],
  ['CERTCONCORD-PQ', true, 'INVALID/CMS_ALGORITHM'],
];

for (const [name, signer] of Object.entries(signers)) {
  test(`${name} TSA: the token alone`, () => {
    const tsa = classicalTSA(signer),
      imprint = c.sha512(Buffer.from('Timestamped data'));
    for (const [signatureProfile, wrong, expected] of cases(signer.alone)) {
      const token = tsa.issue(imprint, { wrong }),
        { certificate } = tsa.trust;
      assert.equal(
        outcome(() =>
          verifyTimestampToken(token, {
            ...tsa.trust,
            imprint,
            signatureProfile,
            at: AT,
            maxFutureSkew: 0,
          }),
        ),
        expected,
        `${signatureProfile} ${wrong}`,
      );
      // The reader gives the content of every correct token and refuses a wrong one the same way.
      assert.equal(
        outcome(() => timestampTokenInfo(token, { certificate, signatureProfile })),
        wrong ? expected : 'VALID',
        `read ${signatureProfile} ${wrong}`,
      );
    }
  });

  test(`${name} TSA: evidence records`, async () => {
    const tsa = classicalTSA(signer),
      data = Buffer.from('Archived document');
    for (const [index, [signatureProfile, wrong, expected]] of cases(signer.used).entries()) {
      const options = { tsa: async (value, hashOID) => tsa.issue(value, { hashOID, wrong }) },
        trust = { ...tsa.trust, signatureProfile },
        preservation = {
          at: AT,
          dataValidUntil: START + 3600,
          hashValidUntil: { [p.OID.sha512]: START + 3600 },
          resolveTimestamp: () => ({
            ...trust,
            validUntil: START + 3600,
            status: () => true,
          }),
        },
        alone = cases(signer.alone)[index][2];
      for (const [create, verify, preserve] of [
        [createERS, verifyERS, verifyERSPreservation],
        [createXMLERS, verifyXMLERS, verifyXMLERSPreservation],
      ]) {
        const record = await create(data, options),
          label = `${verify.name} ${signatureProfile} ${wrong}`;
        assert.equal(
          outcome(() => verify(record, data, { ...trust, at: AT })),
          alone,
          label,
        );
        assert.equal(
          outcome(() => preserve(record, data, preservation)),
          expected,
          `${label} preservation`,
        );
      }
    }
  });

  test(`${name} TSA: the signature timestamp of verifyClassicalCMS`, () => {
    const tsa = classicalTSA(signer),
      root = c.generate('ml-dsa-87'),
      key = c.generate('ml-dsa-87'),
      certificate = p.issueCertificate(
        {
          publicKey: key.publicKey,
          serial: 22,
          issuer: p.name('Synthetic document root'),
          subject: p.name('Synthetic document signer'),
          profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
          notBefore: START - 600,
          notAfter: START + 3600,
        },
        root.privateKey,
      ),
      cms = p.signCMS({ content: Buffer.from('Document'), certificate }, key.privateKey),
      { signature } = p.verifyCMS(cms),
      imprint = createHash('sha512').update(signature).digest();
    for (const [signatureProfile, wrong, expected] of cases(signer.used))
      assert.equal(
        outcome(() =>
          verifyClassicalCMS(cms, {
            certificate,
            at: AT,
            signatureTimestamp: {
              token: tsa.issue(imprint, { wrong }),
              trust: { ...tsa.trust, signatureProfile, status: () => true },
            },
          }),
        ),
        expected,
        `${signatureProfile} ${wrong}`,
      );
  });
}

test('a complete or incomplete document package with the timestamp of a classical TSA', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: START * 1000 });
  let ran = false;
  await runDemo({
    trustedTime: true,
    activationMode: 'HUMAN_WEBAUTHN',
    async onComplete({ bundle, trust }) {
      const imprint = documentTimestampImprint('CMS', bundle.objects);
      for (const [name, signer] of Object.entries(signers)) {
        const tsa = classicalTSA(signer),
          own = createAuthorityResolver({
            trustDomainID: trust.trustDomainID,
            authorities: [
              {
                mode: 'CERTIFICATE',
                certificate: tsa.certificate,
                roles: ['TIMESTAMP_AUTHORITY'],
                scopes: [{ trustDomainID: trust.trustDomainID }],
                knownAt: START,
                validFrom: START - 600,
                validUntil: START + 3600,
                status: {
                  authorityID: c.keyID(p.parseCertificate(tsa.certificate).publicKey),
                  trustDomainID: trust.trustDomainID,
                  scope: 'AUTHORITY',
                  status: 'GOOD',
                  publishedAt: START,
                  nextUpdate: START + 3600,
                },
              },
            ],
          }),
          authorityResolver = (query) =>
            (query.role === 'TIMESTAMP_AUTHORITY' ? own : trust.authorityResolver)(query);
        for (const [signatureProfile, wrong, expected] of cases(signer.used)) {
          const token = tsa.issue(imprint, { wrong }),
            verifier = createVerifier({
              format: 'CMS',
              trust: {
                ...trust,
                knowledgeTime: AT,
                authorityResolver,
                timestamp: { ...tsa.trust, signatureProfile, status: () => true },
              },
            }),
            stamped = createEvidencePackage(
              bundle.plan.profile,
              bundle.objects.map((object) =>
                object.type === 'DocumentTimestamp' ? evidenceLeaf(object.type, token) : object,
              ),
            ),
            // The plan still lists the withheld object.
            verify = (withheld) => {
              const objects = stamped.objects.filter((object) => object.type !== withheld),
                result = verifier.verify(c.dcbor({ ...stamped, objects }));
              return result.overall === 'VALID' ? 'VALID' : `${result.overall}/${result.reason}`;
            },
            label = `${name} ${signatureProfile} ${wrong}`;
          assert.equal(verify(), expected, label);
          // Without an object only the signature of the token and its algorithm can be judged.
          for (const withheld of ['Document', 'CertificateStatus', 'ActivationEvidence'])
            assert.equal(
              verify(withheld),
              wrong ? expected : signer.used === OTHER ? OTHER : 'INDETERMINATE/ECP_MISSING_OBJECT',
              `${label} without ${withheld}`,
            );
        }
      }
      ran = true;
    },
  });
  assert(ran);
});
