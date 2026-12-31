
import test from 'node:test';
import { createERS, renewERS, verifyERS, verifyERSPreservation } from './archive.mjs';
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
  sign = (content, includeAlgorithmProtection = true) =>
    p.signCMS({ certificate, contentType: p.OID.tstInfo, content, includeAlgorithmProtection },
      key.privateKey),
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

test('a kept archive timestamp has no status or lifetime checks', async () => {
  const data = Buffer.from('TSTInfo extension subject');
  const create = (fields, accuracy, unselectedDigest = false) => createERS(data, {
    tsa: async (digest) => {
      const token = sign(info(fields, { digest, accuracy }), !unselectedDigest);
      if (!unselectedDigest) return token;
      const [type, wrapper] = c.parseDER(token).children;
      const signedFields = wrapper.children[0].children.map((item) => item.raw);
      const signer = c.parseDER(signedFields.at(-1)).children[0].children.map((item) => item.raw);
      signer[2] = c.seq(c.oid('2.25.3161202611303'));
      signedFields[1] = c.set(signer[2]);
      signedFields[signedFields.length - 1] = c.set(c.seq(...signer));
      return c.seq(type.raw, c.der(0xa0, c.seq(...signedFields)));
    },
  });
  let queries = 0;
  const trust = {
    certificate, issuerKey: root.publicKey, policy, validUntil: epoch + 100,
    status: () => { queries++; return false; },
  };
  const options = {
    at: epoch + 5, resolveTimestamp: () => trust, dataValidUntil: epoch + 10,
    hashValidUntil: { [p.OID.sha512]: epoch + 100 },
  };
  const plain = await create([]);
  assert.throws(() => verifyERSPreservation(plain, data, options), { code: 'ERS_TSA_STATUS' });
  assert(queries > 0);
  queries = 0;
  const extended = await create([wellFormed]);
  const unbounded = await create([], false);
  for (const [record, code] of [
    [extended, 'TSA_EXTENSIONS_UNSUPPORTED'], [unbounded, 'ERS_ACCURACY_REQUIRED'],
    [await create([], true, true), 'CMS_DIGEST_UNSUPPORTED'],
  ]) {
    assert.throws(
      () => verifyERSPreservation(record, data, { ...options, dataValidUntil: epoch }),
      { code },
    );
  }
  assert.equal(queries, 0);
});

test('archive order skips a timestamp whose time cannot be read', async () => {
  const data = Buffer.from('TSTInfo extension subject');
  const tsa = (when, precise = false) => async (digest) => {
    const fields = c.parseDER(info([], { digest })).children.map(({ raw }) => raw);
    const time = p.generalizedTime(when);
    fields[4] = precise
      ? c.der(24, Buffer.from(c.parseDER(time).value.toString('ascii').replace('Z', '.0001Z')))
      : time;
    return sign(c.seq(...fields));
  };
  const start = await createERS(data, { tsa: tsa(epoch + 5) });
  const append = (record, when, precise) => renewERS(record, data, { tsa: tsa(when, precise) });
  const trust = { certificate, issuerKey: root.publicKey, policy, at: epoch + 10 };
  const good = await append(await append(start, epoch + 5), epoch + 6);
  assert.equal(verifyERS(good, data, trust).integrity, 'VALID');
  const unreadable = await append(start, epoch + 5, true);
  const ordered = await append(unreadable, epoch + 6);
  assert.throws(() => verifyERS(ordered, data, trust), { code: 'TST_TIME_PRECISION_UNSUPPORTED' });
  const wrongOrder = await append(unreadable, epoch + 2);
  assert.throws(() => verifyERS(wrongOrder, data, trust), { code: 'ERS_TIME_ORDER' });
});
