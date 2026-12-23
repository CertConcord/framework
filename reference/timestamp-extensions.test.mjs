import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { parseTSTInfo, verifyTimestampToken } from './timestamp.mjs';

const epoch = 1793275200,
  policy = '2.25.3161202611301',
  root = c.generate('ml-dsa-65'),
  key = c.generate('ml-dsa-65'),
  certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      serial: 1,
      issuer: p.name('Synthetic TSTInfo extension root'),
      subject: p.name('Synthetic TSTInfo extension TSA'),
      profileID: 'CERTCONCORD-TSA-v1',
      notBefore: epoch - 10,
      notAfter: epoch + 100,
    },
    root.privateKey,
  ),
  imprint = c.sha512(Buffer.from('TSTInfo extension subject')),
  extension = (id, ...rest) => c.seq(c.oid(id), ...rest, c.octet(Buffer.from([5, 0]))),
  wellFormed = c.der(0xa1, extension('2.25.3161202611302')),
  info = (fields, { accuracy = true, digest = imprint } = {}) =>
    c.seq(
      c.integer(1),
      c.oid(policy),
      c.seq(p.algID(p.OID.sha512), c.octet(digest)),
      c.integer(1),
      p.generalizedTime(epoch),
      ...(accuracy ? [c.seq(c.integer(1))] : []),
      ...fields,
    ),
  sign = (content) =>
    p.signCMS({ certificate, contentType: p.OID.tstInfo, content }, key.privateKey),
  verify = (token, options = {}) =>
    verifyTimestampToken(token, {
      imprint,
      policy,
      certificate,
      issuerKey: root.publicKey,
      at: epoch + 10,
      ...options,
    });

test('a well-formed TSTInfo extension is unsupported after the token checks pass', () => {
  assert.deepEqual(parseTSTInfo(info([wellFormed])).extensions, ['2.25.3161202611302']);
  assert.equal(verify(sign(info([]))).extensions, undefined);
  assert.throws(() => verify(sign(info([wellFormed]))), {
    code: 'TSA_EXTENSIONS_UNSUPPORTED',
    overall: 'UNSUPPORTED',
  });
  const critical = c.der(0xa1, extension('2.25.3161202611303', c.der(1, Buffer.from([255]))));
  assert.throws(() => verify(sign(info([critical]))), { code: 'TSA_EXTENSIONS_UNSUPPORTED' });
});

test('an extension does not mask an algorithm-independent failure', () => {
  const other = c.sha512(Buffer.from('different subject'));
  assert.throws(() => verify(sign(info([wellFormed], { digest: other }))), (error) =>
    error.code === 'TSA_REQUEST_BINDING' && error.overall !== 'UNSUPPORTED');
  assert.throws(() => verify(sign(info([wellFormed]))), { code: 'TSA_EXTENSIONS_UNSUPPORTED' });
  assert.throws(() => verify(sign(info([wellFormed])), { revokedAt: epoch + 0.5 }), (error) =>
    error.code === 'TSA_TIME_OR_REVOCATION' && error.overall !== 'UNSUPPORTED');
});

test('an extension outranks a revocation comparison that lacks accuracy', () => {
  const token = sign(info([wellFormed], { accuracy: false }));
  assert.throws(() => verify(token, { revokedAt: epoch + 50 }), {
    code: 'TSA_EXTENSIONS_UNSUPPORTED',
    overall: 'UNSUPPORTED',
  });
  assert.throws(() => verify(sign(info([], { accuracy: false })), { revokedAt: epoch + 50 }), {
    code: 'TSA_ACCURACY_REQUIRED',
    overall: 'INDETERMINATE',
  });
});

test('malformed TSTInfo extensions are invalid', () => {
  const id = '2.25.3161202611304',
    cases = {
      empty: c.der(0xa1, Buffer.alloc(0)),
      'missing value': c.der(0xa1, c.seq(c.oid(id))),
      'non-OID identifier': c.der(0xa1, c.seq(c.integer(1), c.octet(Buffer.alloc(1)))),
      'explicit false critical': c.der(0xa1, extension(id, c.der(1, Buffer.from([0])))),
      'non-octet value': c.der(0xa1, c.seq(c.oid(id), c.integer(1))),
      duplicate: c.der(0xa1, Buffer.concat([extension(id), extension(id)])),
    };
  for (const [label, field] of Object.entries(cases)) {
    assert.throws(() => parseTSTInfo(info([field])), { code: 'TST_EXTENSIONS' }, label);
    assert.throws(
      () => verify(sign(info([field]))),
      (error) => error.code === 'TST_EXTENSIONS' && error.overall !== 'UNSUPPORTED',
      label,
    );
  }
});
