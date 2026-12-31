import test from 'node:test';
import assert from 'node:assert/strict';
import { sign as cryptoSign } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { createXMLERS, renewXMLERS, verifyXMLERS } from './archive.mjs';
import { checkAttributeRules, readSigningTime } from './cms-signer-attributes.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { selectedTimestampAuthority, rewriteSigner } from './timestamp-pq-subset-fixtures.mjs';
import {
  parseTSTInfo,
  parseTimestampRequest,
  tokenFromResponse,
  verifyExternalTimestampToken,
} from './timestamp.mjs';

const T = 1_900_000_000,
  END = T + 90_000,
  content = Buffer.from('signed content'),
  hash = p.algID(p.OID.sha512),
  COUNTERSIGNATURE = '1.2.840.113549.1.9.6',
  SIGNING_TIME = '1.2.840.113549.1.9.5',
  root = c.generate('ml-dsa-87'),
  key = c.generate('ml-dsa-65'),
  certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      serial: 41,
      issuer: p.name('Synthetic signer root'),
      subject: p.name('Synthetic signer'),
      profileID: 'CERTCONCORD-PERSON-SIGN-v1',
      notBefore: T - 600,
      notAfter: END,
    },
    root.privateKey,
  ),
  parsed = p.parseCertificate(certificate),
  text = c.octet(Buffer.from('value')),
  other = p.attribute('1.3.6.1.4.1.32473.3', text),
  utc = (value) => c.der(23, Buffer.from(value)),
  generalized = (value) => c.der(24, Buffer.from(value));

const signed = (additionalAttributes, unsignedAttributes = []) => {
  const prepared = p.prepareCMS({ content, certificate, additionalAttributes });
  return prepared.finish(cryptoSign(null, prepared.tbs, key.privateKey), unsignedAttributes);
};
const signerOf = (cms) => c.parseDER(cms).children[1].children[0].children.at(-1).children[0];
// The three readers of a SignerInfo.
const readers = {
  verifyCMS: (cms) => p.verifyCMS(cms, { expectedCertificate: certificate }),
  verifyExternalCMS: (cms) =>
    verifyExternalCMS(cms, { certificate, expectedContentType: p.OID.data }),
  checkSignerWithoutContent: (cms) => {
    const si = signerOf(cms).children;
    p.checkSignerWithoutContent(c.parseDER(hash), si, c.der(0x31, si[3].value), parsed);
    return true;
  },
};
const countersignature = (attributes) =>
  c.seq(
    c.integer(1),
    c.seq(parsed.issuer, c.integer(parsed.serial)),
    hash,
    ...(attributes ? [c.der(0xa0, c.parseDER(c.set(...attributes)).value)] : []),
    p.algID(p.OID.sha512),
    text,
  );
const digest = p.attribute(p.OID.messageDigest, text),
  contentType = p.attribute(p.OID.contentType, c.oid(p.OID.data));

for (const [reader, verify] of Object.entries(readers)) {
  test(`${reader} checks the place and form of the attributes of a signer`, () => {
    for (const attributes of [
      [],
      [other],
      ...[utc('300317174640Z'), utc('500101000000Z'), utc('491231235959Z'), utc('280229000000Z')],
      ...[generalized('20500101000000Z'), generalized('19491231235959Z')],
    ])
      assert(
        verify(
          signed(Array.isArray(attributes) ? attributes : [p.attribute(SIGNING_TIME, attributes)]),
        ),
      );
    for (const time of [
      utc('3003171746Z'),
      utc('300317174640'),
      utc('300317174640+0000'),
      utc('300230000000Z'),
      utc('300317240000Z'),
      generalized('20300317174640Z'),
      generalized('20500101000000.5Z'),
      generalized('205001010000Z'),
      c.der(22, Buffer.from('300317174640Z')),
      text,
    ])
      assert.throws(
        () => verify(signed([p.attribute(SIGNING_TIME, time)])),
        { code: 'CMS_SIGNING_TIME' },
        time.toString('latin1'),
      );
    assert.throws(() => verify(signed([p.attribute(COUNTERSIGNATURE, countersignature())])), {
      code: 'CMS_ATTRIBUTE_LOCATION',
    });
    for (const attributes of [[], [other], [other, p.attribute('1.3.6.1.4.1.32473.4', text)]])
      assert(verify(signed([], attributes)));
    for (const attribute of [
      contentType,
      digest,
      p.attribute(SIGNING_TIME, utc('300317174640Z')),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
      p.attribute('1.2.840.113549.1.9.16.2.12', c.seq(c.seq(c.seq(text)))),
    ])
      assert.throws(() => verify(signed([], [attribute])), { code: 'CMS_ATTRIBUTE_LOCATION' });
  });
  test(`${reader} checks the form of a countersignature`, () => {
    for (const value of [
      countersignature(),
      countersignature([digest]),
      countersignature([digest, other]),
    ])
      assert(verify(signed([], [p.attribute(COUNTERSIGNATURE, value)])));
    for (const value of [
      text,
      c.seq(),
      c.seq(c.integer(1), hash),
      countersignature([other]),
      countersignature([digest, contentType]),
      countersignature([digest, p.attribute(p.OID.messageDigest, c.octet(Buffer.from('two')))]),
      c.der(0xa0, c.parseDER(countersignature()).value),
    ])
      assert.throws(
        () => verify(signed([], [p.attribute(COUNTERSIGNATURE, value)])),
        { code: 'CMS_COUNTERSIGNATURE' },
        value.toString('hex').slice(0, 80),
      );
  });
}

const tsa = selectedTimestampAuthority({ at: T, notAfter: END }),
  imprint = { imprint: c.sha512(content), hashOID: p.OID.sha512 },
  token = tsa.issue(imprint.imprint, { hashOID: p.OID.sha512 }),
  trust = {
    ...tsa.trust,
    trustedIssuerName: Buffer.from(p.parseCertificate(tsa.certificate).issuer),
    signatureProfile: 'EXTERNAL-RFC3161',
    at: T + 300,
    maxFutureSkew: 0,
  };

test('a timestamp token has no countersignature', () => {
  const verify = (attribute) =>
    verifyExternalTimestampToken(
      rewriteSigner(token, (fields) => fields.push(c.der(0xa1, attribute))),
      { ...trust, ...imprint },
    );
  assert(verify(other));
  assert.throws(() => verify(p.attribute(COUNTERSIGNATURE, countersignature([digest]))), {
    code: 'CMS_COUNTERSIGNATURE',
  });
});

test('a countersignature attribute has a value', () => {
  const check = (values) =>
    checkAttributeRules({
      unsigned: [c.parseDER(c.seq(c.oid(COUNTERSIGNATURE), c.der(0x31, Buffer.concat(values))))],
      contentType: p.OID.data,
    });
  check([countersignature([digest])]);
  assert.throws(() => check([]), { code: 'CMS_COUNTERSIGNATURE' });
});

test('a UTCTime is in the years 1950 to 2049', () => {
  for (const [text, year] of [
    ['491231235959Z', 2049],
    ['500101000000Z', 1950],
  ]) {
    const time = readSigningTime(c.parseDER(utc(text)));
    assert.equal(new Date(time * 1000).getUTCFullYear(), year);
  }
});

test('the signer of a CMS signature is a SEQUENCE', () => {
  const cms = signed([]),
    at = cms.indexOf(signerOf(cms).raw);
  assert.equal(cms[at], 0x30);
  assert(readers.verifyExternalCMS(cms));
  for (const tag of [0xa0, 0xa3]) {
    const changed = Buffer.from(cms);
    changed[at] = tag;
    for (const [reader, code] of [
      ['verifyCMS', 'CMS_SIGNERS'],
      ['verifyExternalCMS', 'CMS_SIGNER'],
    ])
      assert.throws(() => readers[reader](changed), { code }, `${reader} ${tag}`);
  }
});

test('XML evidence takes Base64 with its padding and with line breaks only', async () => {
  const issue = async (digest, hashOID) => tsa.issue(digest, { hashOID }),
    first = await createXMLERS(content, { tsa: issue, hashOID: p.OID.sha512 }),
    // The renewal writes a token and the two digests of its hash tree.
    renewed = await renewXMLERS(first, content, { tsa: issue, hashRenewal: true }),
    verify = (xml) => verifyXMLERS(xml, content, { ...tsa.trust, at: T + 300 }),
    textsOf = (xml) => [...xml.matchAll(/>([A-Za-z0-9+/]{40,}={0,2})</g)].map((match) => match[1]);
  // The renewal covers the text of the first chain, so that is changed in the first record.
  for (const [record, texts, count] of [
    [first, textsOf(first), 1],
    [renewed, textsOf(renewed).filter((text) => !first.includes(text)), 3],
  ]) {
    assert(verify(record));
    assert.equal(texts.length, count);
    for (const value of texts) {
      const change = (next) => record.replace(`>${value}<`, () => `>${next}<`);
      assert(verify(change(value.replace(/(.{20})/g, '$1\n  '))));
      assert(verify(change(`\r\n\t${value} `)));
      for (const next of [
        value.slice(0, 8) + '*' + value.slice(8),
        value.slice(0, 8) + '\u00a0' + value.slice(8),
        value + '=',
        value + '====',
        value.slice(0, 8) + '-' + value.slice(9),
        ...(value.endsWith('=') ? [value.slice(0, -1)] : []),
      ])
        assert.throws(() => verify(change(next)), { code: 'XMLERS_BASE64' }, next.slice(-20));
    }
  }
});

test('a timestamp request has its fields once and in their order', () => {
  const policy = c.oid('1.3.6.1.4.1.32473.1'),
    nonce = c.integer(7),
    yes = Buffer.from('0101ff', 'hex'),
    digestField = c.octet(imprint.imprint),
    request = (...fields) =>
      parseTimestampRequest(c.seq(c.integer(1), c.seq(hash, digestField), ...fields));
  for (const fields of [
    [],
    [policy],
    [nonce],
    [yes],
    [policy, nonce],
    [policy, yes],
    [nonce, yes],
    [policy, nonce, yes],
  ])
    assert(request(...fields));
  for (const fields of [
    [nonce, policy],
    [yes, policy],
    [yes, nonce],
    [policy, yes, nonce],
  ])
    assert.throws(() => request(...fields), { code: 'TSA_FIELD_ORDER' });
  assert.throws(() => request(yes, yes), { code: 'TSA_CERT_REQ' });
  for (const value of [
    c.der(12, imprint.imprint),
    c.der(3, imprint.imprint),
    c.der(0x80, imprint.imprint),
  ])
    assert.throws(() => parseTimestampRequest(c.seq(c.integer(1), c.seq(hash, value))), {
      code: 'TSA_MESSAGE_IMPRINT',
    });
  for (const algorithm of [c.integer(1), c.seq(), text])
    assert.throws(() => parseTimestampRequest(c.seq(c.integer(1), c.seq(algorithm, digestField))), {
      code: 'TSA_MESSAGE_IMPRINT',
    });
});

test('a timestamp response has a status, optional text and a token', () => {
  const words = c.seq(c.der(12, Buffer.from('granted'))),
    failure = c.der(3, Buffer.from('0780', 'hex')),
    response = (...status) => tokenFromResponse(c.seq(c.seq(...status), token));
  for (const status of [[c.integer(0)], [c.integer(1)], [c.integer(0), words]])
    assert.deepEqual(response(...status), token);
  for (const status of [
    [c.integer(2)],
    [c.integer(2), words, failure],
    [c.integer(0), failure],
    [c.integer(0), words, failure],
  ])
    assert.throws(() => response(...status), { code: 'TSA_REJECTED' });
  assert.throws(() => tokenFromResponse(c.seq(c.seq(c.integer(0)))), { code: 'TSA_REJECTED' });
  for (const raw of [
    c.der(0x31, Buffer.concat([c.seq(c.integer(0)), token])),
    c.seq(),
    c.seq(c.seq(), token),
    c.seq(c.seq(text), token),
    c.seq(c.integer(0), token),
    c.seq(c.seq(c.integer(0)), text),
    c.seq(c.seq(c.integer(0), text), token),
    c.seq(c.seq(c.integer(0), words, words), token),
  ])
    assert.throws(
      () => tokenFromResponse(raw),
      { code: 'TSA_RESPONSE_STRUCTURE' },
      raw.toString('hex').slice(0, 60),
    );
});

test('the fields of a timestamp are read with their own tags and in DER', () => {
  const info = c.parseDER(token).children[1].children[0].children[2].children[1].children[0].value,
    fields = c.parseDER(info).children.map((node) => node.raw),
    at = fields.findIndex((raw) => raw[0] === 24) + 1,
    timed = (...accuracy) => {
      const rest = fields.slice(at).filter((raw) => raw[0] !== 0x30);
      return parseTSTInfo(c.seq(...fields.slice(0, at), c.seq(...accuracy), ...rest));
    },
    millis = (hex) => c.der(0x80, Buffer.from(hex, 'hex')),
    micros = (hex) => c.der(0x81, Buffer.from(hex, 'hex'));
  assert(parseTSTInfo(info));
  assert.throws(() => parseTSTInfo(c.der(0xa0, c.parseDER(info).value)), { code: 'TST_STRUCTURE' });
  assert.throws(() => parseTSTInfo(c.seq()), { code: 'TST_VERSION' });
  for (const value of [
    c.seq(hash, c.der(12, imprint.imprint)),
    c.seq(hash),
    ...[c.integer(1), c.seq(), text].map((algorithm) => c.seq(algorithm, c.octet(imprint.imprint))),
    c.seq(hash, c.octet(imprint.imprint), text),
    text,
  ])
    assert.throws(() => parseTSTInfo(c.seq(...fields.with(2, value))), {
      code: 'TST_MESSAGE_IMPRINT',
    });
  for (const hex of ['01', '7f', '0080', '03e7'])
    for (const part of [millis, micros]) assert(timed(part(hex)), hex);
  for (const hex of ['0001', '007f', '000080', '03e8', '00'])
    for (const part of [millis, micros])
      assert.throws(() => timed(part(hex)), { code: 'TST_ACCURACY' }, hex);
  // A negative integer.
  for (const part of [millis, micros])
    assert.throws(() => timed(part('80')), { code: 'EXPECTED_UINT' });
});
