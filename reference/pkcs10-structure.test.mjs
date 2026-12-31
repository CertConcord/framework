import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as e from './enrollment.mjs';

const corpus = JSON.parse(fs.readFileSync(new URL('./vectors/pkcs10-structure.json', import.meta.url)));
const unpack = row => {
  const bytes = Buffer.from(row.base64, 'base64');
  assert.equal(bytes.length, row.bytes);
  assert.equal(c.sha256(bytes).toString('hex'), row.sha256);
  return bytes;
};
const key = id => c.publicFromDER(unpack(corpus.keys[id]));
const rowFor = id => { const row = corpus.cases.find(row => row.id === id); assert(row); return row; };
const certificate = unpack(corpus.certificate);

test('PKCS10 structure corpus keeps raw signatures and public key bindings', () => {
  assert.equal(corpus.schemaVersion, 1);
  assert.equal(new Set(corpus.cases.map(row => row.id)).size, corpus.cases.length);
  assert.notDeepEqual(unpack(corpus.keys.holder), unpack(corpus.keys.wrong));
  p.validateCertificate(certificate, key('issuer'), { at: corpus.at });
  for (const row of Object.values(corpus.keys)) assert.deepEqual(c.spki(c.publicFromDER(unpack(row))), unpack(row));
  for (const row of corpus.cases) {
    let mathematicalSignature = null;
    try {
      const [info,,signature] = c.parseDER(unpack(row.raw)).children;
      mathematicalSignature = c.verify(info.raw, signature.value.subarray(1), key(row.signer));
    } catch {}
    assert.equal(mathematicalSignature, row.expected.signatureValid, row.id);
  }
});

for (const row of corpus.cases) test('PKCS10 typed admission: ' + row.id, () => {
  const raw = unpack(row.raw), before = Buffer.from(raw);
  let policyCalls = 0;
  const options = {
    ...(row.expectedSubject ? { expectedSubject: unpack(row.expectedSubject) } : {}),
    ...(row.expectedSPKI ? { expectedSPKI: unpack(row.expectedSPKI) } : {}),
    validatePossessionCertificate: value => {
      policyCalls++;
      assert.deepEqual(value, certificate);
      p.validateCertificate(value, key('issuer'), { at: corpus.at });
      return row.trust !== false;
    },
  };
  if (row.expected.accepted) {
    const parsed = e.verifyCSR(raw, options), info = c.parseDER(raw).children[0];
    assert.equal(parsed.possessionMode, row.expected.mode);
    assert.deepEqual(parsed.requestHash, c.sha512(raw));
    assert.deepEqual(parsed.subject, info.children[1].raw);
    assert.deepEqual(parsed.spki, info.children[2].raw);
    assert.deepEqual(c.spki(parsed.publicKey), parsed.spki);
    assert.equal(policyCalls, row.expected.policyCalls);
    assert.deepEqual(e.verifyCSR(raw, { ...options, expectedSubject: parsed.subject, expectedSPKI: parsed.spki }).requestHash, parsed.requestHash);
  } else {
    assert.throws(() => e.verifyCSR(raw, options), error => {
      assert(!(error instanceof TypeError), row.id + ' must reject through validation');
      if (row.expected.error) assert.equal(error.code ?? error.message, row.expected.error);
      return true;
    });
  }
  assert.equal(policyCalls, row.expected.policyCalls * (row.expected.accepted ? 2 : 1));
  assert.deepEqual(raw, before);
});

test('the extension request of a CSR is a list with one instance of each extension', async () => {
  const holder = c.generate(), kem = c.generate('ml-kem-768'), issuer = c.generate('ml-dsa-87'),
    subject = p.name('Synthetic Subject'),
    san = (host) => p.extension('2.5.29.17', c.seq(c.der(0x82, Buffer.from(host)))),
    own = san('document.example'), other = san('other.example'),
    usage = p.extension('2.5.29.15', c.der(3, Buffer.from([7, 0x80])), true),
    [oid, value] = c.parseDER(own).children.map((node) => node.raw),
    [usageOID, usageValue] = c.parseDER(usage).children.filter((node) => node.tag !== 1),
    holderCertificate = p.issueCertificate({ publicKey: holder.publicKey, subject, issuer: p.name('Synthetic CA'),
      serial: 1, extraExtensions: [own] }, issuer.privateKey),
    extensionRequest = '1.2.840.113549.1.9.14',
    otherExtensionRequest = '1.3.6.1.4.1.311.2.1.14',
    unknown = '1.3.6.1.4.1.32473.2',
    critical = (...octets) => c.der(1, Buffer.from(octets)),
    single = (...fields) => c.seq(c.seq(...fields)),
    request = (list, possession, extra = []) => e.createCSR({ subject, privateKey: holder.privateKey,
      publicKey: (possession ? kem : holder).publicKey,
      attributes: list === undefined ? extra : [p.attribute(extensionRequest, list), ...extra],
      ...(possession ? { possessionCertificate: holderCertificate } : {}) }),
    cases = [
      ['no request', undefined, true],
      ['an empty list', c.seq(), true],
      ['one name', c.seq(own), true],
      ['two different extensions', c.seq(usage, own), true],
      ['repeated, the first one agrees', c.seq(own, other)],
      ['repeated, the second one agrees', c.seq(other, own)],
      ['repeated, both the same', c.seq(own, own)],
      ['another extension repeated', c.seq(usage, own, usage)],
      ['a string and no list', c.octet(own)],
      ['a set and no list', c.set(own)],
      ['an entry that is no sequence', c.seq(c.octet(own))],
      ['an entry with one field', c.seq(c.seq(oid))],
      ['an entry with a fourth field', c.seq(c.seq(oid, c.der(1, Buffer.from([255])), value, value))],
      ['an entry without a name', c.seq(c.seq(value, value))],
      ...[
        ['critical FALSE written out', critical(0)],
        ['critical TRUE with a noncanonical value', critical(1)],
        ['critical BOOLEAN with two octets', critical(0xff, 0xff)],
        ['critical INTEGER', c.integer(1)],
        ['critical OCTET STRING', c.octet(Buffer.of(0xff))],
        ['three fields without a BOOLEAN', oid],
      ].flatMap(([name, field]) => [
        [name + ' control', single(oid, critical(0xff), value), true],
        [name, single(oid, field, value)],
      ]),
      ['extnValue as an OCTET STRING', single(usageOID.raw, usageValue.raw), true],
      ['extnValue as a BIT STRING', single(usageOID.raw, c.der(3, usageValue.value))],
      ['two fields ending in an OCTET STRING', single(c.oid(unknown), c.octet(Buffer.of(0xff))), true],
      ['two fields ending in a BOOLEAN', single(c.oid(unknown), critical(0xff))],
      ['an unknown attribute alone', undefined, true, [p.attribute(unknown, c.seq(own))]],
      ['the other extension request alone', undefined, false, [p.attribute(otherExtensionRequest, c.seq(own))]],
      ['an unknown attribute beside the extension request', c.seq(own), true,
        [p.attribute(unknown, c.seq(own))]],
      ['the other extension request beside the extension request', c.seq(own), false,
        [p.attribute(otherExtensionRequest, c.seq(own))]],
      ['an unknown attribute with an empty list', undefined, true, [p.attribute(unknown, c.seq())]],
      ['the other extension request with an empty list', undefined, false,
        [p.attribute(otherExtensionRequest, c.seq())]],
    ];
  let approvals = 0;
  const authority = new e.RegistrationAuthority({ journal: {}, certificate: holderCertificate,
    privateKey: holder.privateKey, approve: async () => { approvals++; return { approved: false }; } });
  for (const possession of [false, true])
    for (const [name, list, accepted, extra] of cases) {
      const csr = request(list, possession, extra), before = approvals,
        [info,,signature] = c.parseDER(csr).children;
      assert(c.verify(info.raw, signature.value.subarray(1), holder.publicKey), name);
      let possessionCalls = 0;
      const trusted = { validatePossessionCertificate: () => { possessionCalls++; return true; } };
      if (accepted)
        assert.equal(e.verifyCSR(csr, trusted).possessionMode, possession ? 'SIGNED_STATEMENT' : 'DIRECT_SIGNATURE', name);
      else assert.throws(() => e.verifyCSR(csr, trusted), { code: 'CSR_EXTENSION_REQUEST' }, name);
      assert.equal(possessionCalls, accepted && possession ? 1 : 0, name);
      await assert.rejects(authority.authorize({
        csr, subjectID: Buffer.alloc(32, 1), profileID: 'CERTCONCORD-DOC-SIGN-v1',
        policyHash: Buffer.alloc(64, 2), identityEvidenceHash: Buffer.alloc(64, 3),
        issuanceScope: { trustDomainID: Buffer.alloc(32, 4), issuerID: 'synthetic-pkcs10-issuer',
          issuerKeyID: c.keyID(issuer.publicKey), representation: 'X509' },
        ...trusted,
      }), { code: accepted ? 'RA_DENIED' : 'CSR_EXTENSION_REQUEST' }, name);
      assert.equal(approvals - before, accepted ? 1 : 0, name);
      assert.equal(possessionCalls, accepted && possession ? 2 : 0, name);
    }
});

test('PKCS10 external signature completion preserves the exact valid request', () => {
  const raw = unpack(rowFor('direct/valid').raw), [info, algorithm, signature] = c.parseDER(raw).children;
  assert.deepEqual(e.completeCSR({ info: info.raw, algorithm: algorithm.raw, publicKey: key('holder') }, signature.value.subarray(1)), raw);
});
test('PKCS10 external signature completion rejects a signed wrong information type', () => {
  const raw = unpack(rowFor('direct/info-context').raw), [info, algorithm, signature] = c.parseDER(raw).children;
  assert(c.verify(info.raw, signature.value.subarray(1), key('holder')));
  assert.throws(() => e.completeCSR({ info: info.raw, algorithm: algorithm.raw, publicKey: key('holder') }, signature.value.subarray(1)), /CSR_STRUCTURE/);
});

for (const [id, error, expected] of [
  ['statement/valid', 'RA_DENIED', { policy: 1, kem: 1, approve: 1, journal: 0 }],
  ['statement/outer-context', 'CSR_STRUCTURE', { policy: 0, kem: 0, approve: 0, journal: 0 }],
  ['statement/name-context', 'CSR_SUBJECT_STRUCTURE', { policy: 0, kem: 0, approve: 0, journal: 0 }],
]) test('PKCS10 DOC-ENC admission boundary: ' + id, async () => {
  const calls = { policy: 0, kem: 0, approve: 0, journal: 0 };
  const journal = new Proxy({}, { get() { calls.journal++; throw new Error('UNEXPECTED_JOURNAL_ACCESS'); } });
  const authority = new e.RegistrationAuthority({
    journal, certificate,
    approve: async () => { calls.approve++; return { approved: false }; },
    kemPossession: { verify: () => { calls.kem++; return { evidenceHash: Buffer.alloc(64, 3) }; } },
  });
  await assert.rejects(authority.authorize({
    csr: unpack(rowFor(id).raw), subjectID: Buffer.alloc(32, 1), profileID: 'CERTCONCORD-DOC-ENC-v1',
    policyHash: Buffer.alloc(64, 2), identityEvidenceHash: Buffer.alloc(64, 3),
    issuanceScope: { trustDomainID: Buffer.alloc(32, 4), issuerID: 'synthetic-pkcs10-issuer', issuerKeyID: c.keyID(key('issuer')), representation: 'X509' },
    kemProof: { requestID: Buffer.alloc(32, 5), response: Buffer.alloc(32, 6) },
    validatePossessionCertificate: value => {
      calls.policy++;
      assert.deepEqual(value, certificate);
      p.validateCertificate(value, key('issuer'), { at: corpus.at });
      return true;
    },
  }), value => { assert.equal(value.code ?? value.message, error); return true; });
  assert.deepEqual(calls, expected);
});
