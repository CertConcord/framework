import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';
import { fixture, epoch } from './cades-fixtures.mjs';
import { issueCRL } from './revocation.mjs';
import { identityCRLValidator } from './identity.mjs';
import { requireStatusDecision } from './status-result.mjs';
import { Journal } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// RFC 9608 noRevAvail (2.5.29.56): the issuer provides no revocation information for the
// certificate, so a CRL that omits it or an OCSP good answer cannot show it unrevoked. A
// certificate carrying it is never GOOD; a revocation that is shown still decides.
const NO_REV_AVAIL = '2.5.29.56=ASN1:NULL\n';

let plain, marked, critical;
before(() => {
  plain = fixture({ signerNotAfter: epoch + 1000 });
  marked = fixture({
    signerNotAfter: epoch + 1000,
    signerExtensions: NO_REV_AVAIL,
    tsaExtensions: NO_REV_AVAIL,
  });
  critical = fixture({
    signerNotAfter: epoch + 1000,
    signerExtensions: '2.5.29.56=critical,ASN1:NULL\n',
  });
});
after(() => {
  for (const f of [plain, marked, critical]) f?.close();
});

const material = (f, purpose, entries = []) => {
  const leaf = purpose === 'TSA' ? f.tsa : f.signer;
  return validateCAdESMaterial({
    certificate: leaf.der,
    certificates: [f.root.der, leaf.der],
    crls: [
      f.crl({
        number: 1,
        thisUpdate: epoch + 20,
        nextUpdate: epoch + 100,
        entries: entries.map((e) => ({ serial: leaf.cert.serial, ...e })),
        utcTime: true,
      }),
    ],
    purpose,
    stateTime: epoch + 60,
    knowledgeTime: epoch + 80,
    policy: f.policy({ currentMaterial: undefined }),
  });
};
const expected = (result, overall, reason) => {
  assert.equal(result.overall, overall, JSON.stringify(result.checks));
  if (reason) assert.equal(result.reason, reason, JSON.stringify(result.checks));
};

test('CAdES signer carrying noRevAvail is not GOOD from a CRL that omits it', () => {
  expected(material(plain, 'SIGNER'), 'VALID');
  expected(material(marked, 'SIGNER'), 'INDETERMINATE', 'TARGET_NO_REVOCATION_AVAILABLE');
});
test('CAdES signer carrying noRevAvail and listed on the CRL stays revoked', () =>
  expected(
    material(marked, 'SIGNER', [{ revokedAt: epoch + 10, reason: 1 }]),
    'INVALID',
    'CADES_CERTIFICATE_REVOKED',
  ));
test('CAdES signer with a critical noRevAvail keeps the certificate extension refusal', () =>
  expected(material(critical, 'SIGNER'), 'UNSUPPORTED', 'CADES_CERTIFICATE_EXTENSION_UNSUPPORTED'));
test('CAdES timestamp signer carrying noRevAvail is not GOOD from a CRL that omits it', () => {
  expected(material(plain, 'TSA'), 'VALID');
  expected(material(marked, 'TSA'), 'INDETERMINATE', 'TSA_NO_REVOCATION_AVAILABLE');
});
test('CAdES timestamp signer carrying noRevAvail and listed on the CRL stays revoked', () =>
  expected(
    material(marked, 'TSA', [{ revokedAt: epoch + 10, reason: 1 }]),
    'INVALID',
    'CADES_CERTIFICATE_REVOKED',
  ));

// The external-identity CRL adapter evaluates the credential issuer's certificate status.
const at = 1792530000;
function identity(markLeaf) {
  const key = classicalFixtureKey('ec');
  const issuerName = p.name('Synthetic noRevAvail issuer');
  const fields = c.parseDER(p.tbsCertificate({
    publicKey: key.publicKey, issuer: issuerName, subject: issuerName,
    serial: 1, signatureAlgorithm: 'ec', ca: true,
    notBefore: at - 3600, notAfter: at + 3600,
  })).children;
  const issuerExtensions = fields.at(-1).children[0].children
    .filter((entry) => c.oidText(entry.children[0]) !== '2.5.29.15')
    .map((entry) => entry.raw);
  const issuerTBS = c.seq(...fields.slice(0, -1).map((field) => field.raw),
    c.der(0xa3, c.seq(...issuerExtensions,
      p.extension('2.5.29.15', c.der(3, Buffer.from([1, 0x02])), true))));
  const issuerCertificate = p.certificateFromTBS(issuerTBS, 'ec', c.sign(issuerTBS, key.privateKey));
  const leaf = (mark) => {
    const leafFields = c.parseDER(p.tbsCertificate({
      publicKey: classicalFixtureKey('ec').publicKey, issuer: issuerName,
      subject: p.name('Synthetic noRevAvail holder'), serial: 2, signatureAlgorithm: 'ec',
      notBefore: at - 3600, notAfter: at + 1800,
    })).children;
    const leafExtensions = leafFields.at(-1).children[0].children.map((entry) => entry.raw);
    const leafTBS = c.seq(...leafFields.slice(0, -1).map((field) => field.raw),
      c.der(0xa3, c.seq(...leafExtensions,
        ...(mark ? [p.extension('2.5.29.56', c.der(5, Buffer.alloc(0)))] : []))));
    return p.certificateFromTBS(leafTBS, 'ec', c.sign(leafTBS, key.privateKey));
  };
  const crl = (entries = [], thisUpdate = at - 60) => issueCRL({ issuer: issuerName,
    privateKey: key.privateKey, number: 7, thisUpdate, nextUpdate: at + 600, entries });
  return { issuerCertificate, certificate: leaf(markLeaf), plainCertificate: leaf(false), crl };
}
async function admitIdentity(value, raw) {
  const journal = new Journal();
  try {
    return await identityCRLValidator({
      issuerCertificate: value.issuerCertificate,
      journal,
      fetchCRL: async () => raw,
    })({ certificate: value.certificate, at });
  } finally {
    journal.close();
  }
}
const outcome = async (promise) => {
  try {
    return (await promise).status;
  } catch (error) {
    return { ...verificationOutcome(error) };
  }
};
// noRevAvail only withholds GOOD; it never hides an INVALID finding of the adapter.
test('identity CRL: a forked or stale CRL stays INVALID when the certificate carries noRevAvail', async () => {
  const value = identity(true);
  const journal = new Journal();
  try {
    let raw = value.crl();
    const admit = identityCRLValidator({ issuerCertificate: value.issuerCertificate, journal,
      fetchCRL: async () => raw });
    // CRL number 7 is recorded through a certificate without the extension.
    assert.equal(await outcome(admit({ certificate: value.plainCertificate, at })), 'GOOD');
    // A different CRL with the same number is a fork.
    raw = value.crl([], at - 50);
    assert.deepEqual(await outcome(admit({ certificate: value.certificate, at })),
      { overall: 'INVALID', reason: 'IDENTITY_CRL_FORK' });
  } finally {
    journal.close();
  }
  const stale = new Journal();
  try {
    const admit = identityCRLValidator({ issuerCertificate: value.issuerCertificate,
      journal: stale, maxPublicationAge: 30, fetchCRL: async () => value.crl() });
    assert.deepEqual(await outcome(admit({ certificate: value.certificate, at })),
      { overall: 'INVALID', reason: 'IDENTITY_CRL_FRESHNESS' });
  } finally {
    stale.close();
  }
});
test('identity CRL: a fresh unforked GOOD with noRevAvail is INDETERMINATE and keeps the watermark', async () => {
  const value = identity(true);
  const journal = new Journal();
  try {
    const admit = identityCRLValidator({ issuerCertificate: value.issuerCertificate, journal,
      fetchCRL: async () => value.crl() });
    assert.deepEqual(await outcome(admit({ certificate: value.certificate, at })),
      { overall: 'INDETERMINATE', reason: 'TARGET_NO_REVOCATION_AVAILABLE' });
    assert.equal(journal.get('identity-crl-watermark', c.b64u(c.sha512(value.issuerCertificate))),
      undefined);
  } finally {
    journal.close();
  }
});
test('identity CRL status of a certificate carrying noRevAvail is not GOOD', async () => {
  const control = identity(false);
  assert.equal((await admitIdentity(control, control.crl())).status, 'GOOD');
  const value = identity(true);
  await assert.rejects(admitIdentity(value, value.crl()), {
    code: 'TARGET_NO_REVOCATION_AVAILABLE',
    overall: 'INDETERMINATE',
  });
  const revoked = await admitIdentity(value,
    value.crl([{ serial: 2, revokedAt: at - 30, reason: 1 }]));
  assert.equal(revoked.status, 'REVOKED');
  assert.equal(revoked.overall, 'INVALID');
});

// Archive/ERS, document-timestamp, historical and original-status TSA checks admit an
// external status decision for the TSA certificate through requireStatusDecision.
for (const code of ['ERS_TSA_STATUS', 'DOCUMENT_TIMESTAMP_STATUS', 'ORIGINAL_STATUS_TSA'])
  test(`${code}: a VALID decision for a TSA certificate carrying noRevAvail is not admitted`, () => {
    const query = (f) => ({ certificate: f.tsa.der, genTime: epoch, stateTime: epoch, knowledgeTime: epoch });
    const good = () => ({ overall: 'VALID', reason: 'STATUS_GOOD' });
    assert.equal(requireStatusDecision(good, query(plain), code), undefined);
    assert.throws(() => requireStatusDecision(good, query(marked), code), {
      code: 'TSA_NO_REVOCATION_AVAILABLE',
      overall: 'INDETERMINATE',
    });
    assert.throws(
      () => requireStatusDecision(
        () => ({ overall: 'INVALID', reason: 'STATUS_REVOKED' }), query(marked), code),
      { code: 'STATUS_REVOKED', overall: 'INVALID' },
    );
  });
