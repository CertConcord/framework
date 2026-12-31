import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { ALGORITHM_PROTECTION } from './cms-signer-attributes.mjs';
import {
  createERS,
  renewERS,
  verifyERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
} from './archive.mjs';
import { verifyTimestampToken } from './timestamp.mjs';
import {
  classicalTimestampAuthority,
  mldsa44Token,
  rewriteSigner,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';
import { verificationOutcome } from './verification-result.mjs';

// Two values of an evidence record come from the structure of a timestamp token before the token
// is verified: the hash algorithm of an ArchiveTimeStamp that omits digestAlgorithm, and the order
// of the two digests of a hash renewal. Neither may refuse a token that its own verification
// accepts, and neither may replace the reason of a token that it refuses.
const T = 1_796_083_200, // one day before the tier A classical signature deadline
  END = T + 90_000;

/** The same token with other SignedData fields: version, digest set, content, certificates, signers. */
function edit(token, change) {
  const root = c.parseDER(token),
    fields = root.children[1].children[0].children.map((node) => node.raw);
  change(fields);
  return c.seq(root.children[0].raw, c.der(0xa0, c.seq(...fields)));
}
const addCertificate = (version, node) => (token) =>
  edit(token, (fields) => {
    fields[0] = c.integer(version);
    fields[3] = c.der(0xa0, Buffer.concat([c.parseDER(fields[3]).value, node]));
  });
const addRecords =
  (version, ...records) =>
  (token) =>
    edit(token, (fields) => {
      fields[0] = c.integer(version);
      fields.splice(-1, 0, c.der(0xa1, Buffer.concat(records)));
    });
const digestIdentifier = (token) =>
  c.parseDER(token).children[1].children[0].children.at(-1).children[0].children[2];
const digestSet = (list) => (token) =>
  edit(token, (fields) => {
    fields[1] = c.set(...list(c.oidText(digestIdentifier(token).children[0])));
  });
const flip = (token) =>
  rewriteSigner(token, (fields) => {
    const value = Buffer.from(c.parseDER(fields[5]).value);
    value[9] ^= 1;
    fields[5] = c.octet(value);
  });
const otherDigest = (own) => (own === p.OID.sha512 ? p.OID.sha256 : p.OID.sha512);
const crl = c.seq(c.octet(Buffer.from('a CRL'))),
  format = (id) => c.der(0xa1, Buffer.concat([c.oid(id), c.seq(c.octet(Buffer.from('value')))])),
  unsigned = (value) => (token) =>
    rewriteSigner(token, (fields) => fields.push(c.der(0xa1, value)));

const VALID = 'VALID',
  SIGNERS = 'INVALID/CMS_SIGNERS',
  VERSION = 'INVALID/CMS_VERSION',
  DIGEST = 'INVALID/CMS_DIGEST',
  NOT_SELECTED = 'UNSUPPORTED/TSA_SIGNATURE_PROFILE_NOT_SELECTED';
// [change, result under EXTERNAL-RFC3161, result under CERTCONCORD-PQ]
const tokens = {
  unchanged: [(token) => token, VALID, VALID],
  // SignedData.crls
  'a CRL': [addRecords(3, crl), VALID, DIGEST],
  'an OCSP response': [addRecords(5, format('1.3.6.1.5.5.7.16.2')), VALID, DIGEST],
  'another revocation format': [addRecords(5, format('1.3.6.1.4.1.32473.1')), VALID, DIGEST],
  'an empty SignedData.crls': [addRecords(3), VALID, DIGEST],
  // digestAlgorithms has more members than the digest of the signer
  'two digest algorithms': [
    digestSet(() => [p.algID(p.OID.sha256), p.algID(p.OID.sha512)]),
    VALID,
    DIGEST,
  ],
  // The certificate set has other members than X.509 certificates
  'a version 2 attribute certificate': [
    addCertificate(4, c.der(0xa2, c.integer(1))),
    VALID,
    VERSION,
  ],
  'another certificate format': [
    addCertificate(5, c.der(0xa3, Buffer.concat([c.oid('1.3.6.1.4.1.32473.2'), c.integer(1)]))),
    VALID,
    VERSION,
  ],
  'a version 1 attribute certificate': [
    addCertificate(3, c.der(0xa1, c.integer(1))),
    VALID,
    NOT_SELECTED,
  ],
  // An unsigned attribute without its SET of values, and one with an empty SET
  'a malformed unsigned attribute': [
    unsigned(c.seq(c.oid('1.3.6.1.4.1.32473.3'))),
    'INVALID/CMS_UNSIGNED_ATTRIBUTE_STRUCTURE',
    'INVALID/CMS_UNSIGNED_ATTRIBUTE_STRUCTURE',
  ],
  'an unsigned attribute with no value': [
    unsigned(c.seq(c.oid('1.3.6.1.4.1.32473.3'), c.set())),
    VALID,
    'INVALID/CMS_UNSIGNED_ATTRIBUTE_STRUCTURE',
  ],
  // A last SignerInfo field that is not [1] unsigned attributes
  'another field after the signature': [
    (token) => rewriteSigner(token, (fields) => fields.push(c.octet(Buffer.from('value')))),
    'INVALID/CMS_SIGNER',
    'INVALID/CMS_SIGNER_STRUCTURE',
  ],
  // RFC 5754 section 2: SHA-2 identifiers are accepted with NULL parameters too
  'digest identifiers with NULL': [
    (token) => {
      const { children } = digestIdentifier(token),
        named = c.seq(children[0].raw, c.der(5, Buffer.alloc(0)));
      return edit(
        rewriteSigner(token, (fields) => (fields[2] = named)),
        (fields) => (fields[1] = c.set(named)),
      );
    },
    VALID,
    'UNSUPPORTED/CMS_DIGEST_UNSUPPORTED',
  ],
  // Tokens that every reading refuses
  'a wrong signature': [flip, 'INVALID/CMS_SIGNATURE', 'INVALID/CMS_SIGNATURE'],
  'a wrong signature and a CRL': [
    (token) => addRecords(3, crl)(flip(token)),
    'INVALID/CMS_SIGNATURE',
    DIGEST,
  ],
  'another version': [
    (token) => edit(token, (fields) => (fields[0] = c.integer(1))),
    VERSION,
    VERSION,
  ],
  'the digest of no signer': [
    digestSet((own) => [p.algID(otherDigest(own))]),
    'INVALID/CMS_DIGEST_SET',
    'INVALID/CMS_DIGEST_SET',
  ],
  'no certificate and a CRL': [
    (token) => addRecords(3, crl)(edit(token, (fields) => fields.splice(3, 1))),
    'INVALID/CMS_CERTIFICATE_PIN',
    SIGNERS,
  ],
  'two signers': [
    (token) =>
      edit(token, (fields) => {
        const { value } = c.parseDER(fields.at(-1));
        fields[fields.length - 1] = c.der(0x31, Buffer.concat([value, value]));
      }),
    'INVALID/CMS_SIGNER_COUNT',
    SIGNERS,
  ],
  'an unknown signature algorithm': [
    (token) => rewriteSigner(token, (fields) => (fields[4] = c.seq(c.oid('1.3.6.1.4.1.32473.4')))),
    'INVALID/CMS_SIGNATURE_ALGORITHM',
    'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
  ],
  // Tokens without a readable imprint
  'another content type': [
    (token) =>
      edit(token, (fields) => {
        const [, content] = c.parseDER(fields[2]).children;
        fields[2] = c.seq(c.oid(p.OID.data), content.raw);
      }),
    'INVALID/CMS_TYPE',
    'INVALID/CMS_CONTENT_TYPE',
  ],
  'no content': [
    (token) => edit(token, (fields) => (fields[2] = c.seq(c.oid(p.OID.tstInfo)))),
    'INVALID/CMS_CONTENT',
    'INDETERMINATE/DETACHED_CONTENT_MISSING',
  ],
  'content that is not a TSTInfo': [
    (token) =>
      edit(token, (fields) => {
        fields[2] = c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(Buffer.from('text'))));
      }),
    'INVALID/CMS_CONTENT_DIGEST',
    'INVALID/CMS_CONTENT_DIGEST',
  ],
  'not a CMS object': [
    () => c.seq(c.integer(1)),
    'INVALID/CMS_CONTENT_INFO_STRUCTURE',
    'INVALID/CMS_CONTENT_TYPE',
  ],
};

function authorities() {
  const selected = selectedTimestampAuthority({ at: T, notAfter: END }),
    classical = classicalTimestampAuthority({
      clock: () => T,
      validity: { notBefore: T - 600, notAfter: END },
    }),
    issue = (imprint, hashOID) =>
      rewriteSigner(selected.issue(imprint, { hashOID }), (fields) => {
        const signed = c.set(
          ...c
            .parseDER(fields[3])
            .children.filter((node) => c.oidText(node.children[0]) !== ALGORITHM_PROTECTION)
            .map((node) => node.raw),
        );
        fields[3] = c.der(0xa0, c.parseDER(signed).value);
        fields[5] = c.octet(c.sign(signed, selected.key.privateKey));
      });
  return {
    'ML-DSA-65 under EXTERNAL-RFC3161': {
      issue,
      expected: 1,
      trust: {
        ...selected.trust,
        trustedIssuerName: Buffer.from(p.parseCertificate(selected.certificate).issuer),
        signatureProfile: 'EXTERNAL-RFC3161',
      },
    },
    'P-256 under EXTERNAL-RFC3161': {
      issue: classical.issue,
      expected: 1,
      trust: classical.trust,
    },
    'ML-DSA-65 under CERTCONCORD-PQ': { issue, expected: 2, trust: selected.trust },
  };
}
const outcome = (action) => {
  try {
    const result = action();
    return { result: result.integrity, orders: result.renewalOrders };
  } catch (error) {
    assert(error.code, `no reason code: ${error.stack}`);
    const { overall, reason } = verificationOutcome(error);
    return { result: `${overall}/${reason}`, orders: undefined };
  }
};
/** The same for a function that can return other results; an original proof has no `overall`. */
const overallOf = (action) => {
  try {
    const { overall = VALID, reason } = action();
    return overall === VALID ? VALID : `${overall}/${reason}`;
  } catch (error) {
    return outcome(() => {
      throw error;
    }).result;
  }
};
/** One ArchiveTimeStamp, which names the hash algorithm of its token or omits it. */
const stamp = (token, { omit = false, tree = Buffer.alloc(0), hashOID = p.OID.sha512 } = {}) =>
  c.seq(omit ? Buffer.alloc(0) : c.der(0xa0, c.parseDER(p.algID(hashOID)).value), tree, token);
const listing = (algorithms, ...chains) =>
  c.seq(
    c.integer(1),
    c.seq(...algorithms.map((id) => p.algID(id))),
    c.seq(...chains.map((ats) => c.seq(ats))),
  );
const record = (...chains) => listing([p.OID.sha512], ...chains);

/** A document whose hash sorts after the hash of its first chain, or before it with `sorted`. */
function firstChain(issue, sorted) {
  for (let n = 0; ; n++) {
    const data = Buffer.from('a preserved document ' + n),
      first = stamp(issue(c.sha512(data), p.OID.sha512)),
      pair = [c.sha512(data), c.sha512(c.seq(c.seq(first)))];
    if (Buffer.compare(...pair) > 0 !== sorted) return { data, first, pair };
  }
}

for (const [name, tsa] of Object.entries(authorities()))
  test(`a token has one result wherever its hash algorithm and renewal order come from: ${name}`, () => {
    const trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 };
    for (const [label, [change, ...expected]] of Object.entries(tokens)) {
      const result = expected[tsa.expected - 1],
        data = Buffer.from('a preserved document'),
        token = change(tsa.issue(c.sha512(data), p.OID.sha512));
      for (const omit of [false, true])
        assert.deepEqual(
          outcome(() => verifyERS(record(stamp(token, { omit })), data, trust)),
          { result, orders: undefined },
          `${label}, first chain, algorithm ${omit ? 'omitted' : 'named'}`,
        );
      // The order of RFC 4998. Where the digests happen to be sorted, both orders are the same.
      for (const sorted of [false, true]) {
        const { data, first, pair } = firstChain(tsa.issue, sorted);
        assert.equal(Buffer.compare(...pair) < 0, sorted);
        const renewed = change(tsa.issue(c.sha512(Buffer.concat(pair)), p.OID.sha512));
        for (const omit of [false, true])
          assert.deepEqual(
            outcome(() => verifyERS(record(first, stamp(renewed, { omit })), data, trust)),
            {
              result,
              orders: result === VALID && !sorted ? ['data-then-chain'] : undefined,
            },
            `${label}, second chain, digests ${sorted ? 'sorted' : 'not sorted'}, omit ${omit}`,
          );
      }
    }
  });

for (const [name, tsa] of Object.entries(authorities()))
  test(`preservation has one result for a token with and without the algorithm: ${name}`, () => {
    const policy = {
      at: T + 300,
      dataValidUntil: END,
      hashValidUntil: { [p.OID.sha512]: END },
      resolveTimestamp: () => ({ ...tsa.trust, validUntil: END, status: () => true }),
    };
    const { data, first, pair } = firstChain(tsa.issue, false);
    for (const [label, [change, ...expected]] of Object.entries(tokens)) {
      const result = expected[tsa.expected - 1],
        token = change(tsa.issue(c.sha512(data), p.OID.sha512)),
        renewed = change(tsa.issue(c.sha512(Buffer.concat(pair)), p.OID.sha512));
      for (const omit of [false, true]) {
        const original = record(stamp(token, { omit })),
          renewal = record(first, stamp(renewed, { omit }));
        for (const [place, action] of [
          ['original proof', () => verifyERSOriginalProof(original, data, policy)],
          ['first chain', () => verifyERSPreservation(original, data, policy)],
          ['second chain', () => verifyERSPreservation(renewal, data, policy)],
        ])
          assert.equal(
            overallOf(action),
            result,
            `${label}, ${place}, algorithm ${omit ? 'omitted' : 'named'}`,
          );
      }
    }
  });

test('a token over another value stays INVALID in a hash renewal with revocation records', () => {
  const tsa = authorities()['ML-DSA-65 under EXTERNAL-RFC3161'],
    trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
    { data, first, pair } = firstChain(tsa.issue, false);
  for (const change of [tokens.unchanged[0], tokens['a CRL'][0]])
    for (const wrong of [
      [pair[0], pair[0]],
      [pair[1], c.sha512(data.subarray(1))],
      [pair[0], c.sha512(first)],
    ]) {
      const token = change(tsa.issue(c.sha512(Buffer.concat(wrong)), p.OID.sha512));
      for (const omit of [false, true])
        assert.deepEqual(
          outcome(() => verifyERS(record(first, stamp(token, { omit })), data, trust)),
          { result: 'INVALID/TSA_REQUEST_BINDING', orders: undefined },
        );
    }
});

test('an unselected signature algorithm keeps its result in a hash renewal with revocation records', () => {
  const authority = selectedTimestampAuthority({ at: T, notAfter: END }),
    external = (certificate) => ({
      ...authority.trust,
      certificate,
      trustedIssuerName: Buffer.from(p.parseCertificate(certificate).issuer),
      signatureProfile: 'EXTERNAL-RFC3161',
      validUntil: END,
      status: () => true,
    }),
    { data, first, pair } = firstChain(
      (imprint, hashOID) => authority.issue(imprint, { hashOID }),
      false,
    );
  for (const change of [tokens.unchanged[0], tokens['a CRL'][0]])
    for (const omit of [false, true]) {
      const { certificate, token } = mldsa44Token(authority, c.sha512(Buffer.concat(pair))),
        renewed = change(token);
      const policy = {
        at: T + 300,
        dataValidUntil: END,
        hashValidUntil: { [p.OID.sha512]: END },
        resolveTimestamp: (raw) =>
          external(raw.equals(renewed) ? certificate : authority.certificate),
      };
      assert.equal(
        outcome(() => verifyERSPreservation(record(first, stamp(renewed, { omit })), data, policy))
          .result,
        'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
      );
    }
});

test('a record that lists two hash algorithms has one result with and without the algorithm', () => {
  for (const [name, tsa] of Object.entries(authorities())) {
    const trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
      data = Buffer.from('a preserved document');
    // An unreadable token leads on with the first listed algorithm, which is once not its own.
    for (const listed of [
      [p.OID.sha256, p.OID.sha512],
      [p.OID.sha512, p.OID.sha256],
    ])
      for (const [label, [change, ...expected]] of Object.entries(tokens)) {
        const token = change(tsa.issue(c.sha512(data), p.OID.sha512));
        for (const omit of [false, true])
          assert.equal(
            outcome(() => verifyERS(listing(listed, stamp(token, { omit })), data, trust)).result,
            expected[tsa.expected - 1],
            `${name}, ${label}, ${listed[0]} first, algorithm ${omit ? 'omitted' : 'named'}`,
          );
      }
  }
});

test('a token under a hash algorithm that the record does not list is refused', () => {
  const data = Buffer.from('a preserved document');
  for (const tsa of Object.values(authorities())) {
    const trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
      token = tsa.issue(c.sha256(data), p.OID.sha256);
    for (const [options, result] of [
      [{ omit: true }, 'INVALID/ERS_HASH_CHANGE'],
      [{ hashOID: p.OID.sha256 }, 'INVALID/ERS_HASH_CHANGE'],
      [{ hashOID: p.OID.sha512 }, 'INVALID/TSA_REQUEST_BINDING'],
    ])
      assert.equal(
        outcome(() => verifyERS(record(stamp(token, options)), data, trust)).result,
        result,
      );
    assert.equal(
      outcome(() => verifyERS(listing([p.OID.sha256], stamp(token, { omit: true })), data, trust))
        .result,
      VALID,
    );
  }
});

test('a hash renewal whose token shows no imprint is read in sorted order', () => {
  const tsa = authorities()['ML-DSA-65 under EXTERNAL-RFC3161'],
    trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
    { data, first, pair } = firstChain(tsa.issue, false),
    leaf = c.sha512(Buffer.concat([...pair].sort(Buffer.compare))),
    tree = c.der(0xa2, c.seq(c.octet(leaf))),
    token = tsa.issue(leaf, p.OID.sha512);
  assert.equal(
    outcome(() => verifyERS(record(first, stamp(token, { tree })), data, trust)).result,
    VALID,
  );
  const [change, expected] = tokens['another content type'];
  // The tree holds the sorted value only, so another order would be refused for the tree.
  assert.equal(
    outcome(() => verifyERS(record(first, stamp(change(token), { tree })), data, trust)).result,
    expected,
  );
});

test('a hash renewal whose token matches neither order is read in sorted order', () => {
  const tsa = authorities()['ML-DSA-65 under EXTERNAL-RFC3161'],
    trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
    { data, first, pair } = firstChain(tsa.issue, false),
    leaf = c.sha512(Buffer.concat(pair)),
    tree = c.der(0xa2, c.seq(c.octet(leaf)));
  // The tree holds the value of the other order only. The token decides whether that order counts.
  for (const [imprint, expected] of [
    [leaf, VALID],
    [c.sha512(Buffer.from('another value')), 'INVALID/ERS_TREE_MEMBERSHIP'],
  ]) {
    const token = tsa.issue(imprint, p.OID.sha512);
    assert.equal(
      outcome(() => verifyERS(record(first, stamp(token, { tree })), data, trust)).result,
      expected,
    );
  }
});

test('the hash algorithm of a token is compared with the one that the caller names', () => {
  const tsa = authorities()['ML-DSA-65 under EXTERNAL-RFC3161'],
    imprint = c.sha512(Buffer.from('a preserved document')),
    options = { ...tsa.trust, imprint, at: T + 1 },
    token = tsa.issue(imprint, p.OID.sha512);
  assert.equal(verifyTimestampToken(token, options).hashOID, p.OID.sha512);
  assert.throws(() => verifyTimestampToken(token, { ...options, hashOID: p.OID.sha256 }), {
    code: 'TSA_REQUEST_BINDING',
  });
});

test('a record that omits the hash algorithm is renewed as one that names it', async () => {
  const tsa = authorities()['ML-DSA-65 under EXTERNAL-RFC3161'],
    trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
    data = Buffer.from('a preserved document'),
    issue = async (imprint, hashOID) => tsa.issue(imprint, hashOID),
    token = tsa.issue(c.sha512(data), p.OID.sha512);
  for (const label of ['unchanged', 'a CRL', 'a wrong signature'])
    for (const hashRenewal of [false, true]) {
      const [change, expected] = tokens[label];
      for (const omit of [false, true]) {
        const old = record(stamp(change(token), { omit })),
          renewed = await renewERS(old, data, { tsa: issue, hashRenewal });
        // Renewal does not verify the old token. The renewed record still shows its fault.
        assert.equal(outcome(() => verifyERS(renewed, data, trust)).result, expected);
      }
    }
  // A timestamp renewal needs the algorithm. A token of another content type does not give it.
  const old = (omit) => record(stamp(tokens['another content type'][0](token), { omit }));
  await renewERS(old(false), data, { tsa: issue });
  await assert.rejects(renewERS(old(true), data, { tsa: issue }), { code: 'ERS_HASH' });
});

test('damage to the structure of a token gives the same reason with and without the algorithm', async () => {
  const tsa = authorities()['P-256 under EXTERNAL-RFC3161'],
    trust = { ...tsa.trust, at: T + 300, maxFutureSkew: 0 },
    data = Buffer.from('a preserved document'),
    plain = tsa.issue(c.sha512(data), p.OID.sha512);
  assert.equal((await createERS(data, { tsa: async () => plain })).includes(plain), true);
  // Up to the end of the TSTInfo: everything that is read before the token is verified.
  const info = c.parseDER(plain).children[1].children[0].children[2].raw,
    end = plain.indexOf(info) + info.length,
    imprintAlgorithm = plain.indexOf(p.algID(p.OID.sha512), plain.indexOf(info));
  let compared = 0;
  for (let i = 0; i < end; i++)
    for (const damaged of [
      Buffer.concat([plain.subarray(0, i), Buffer.from([plain[i] ^ 1]), plain.subarray(i + 1)]),
      Buffer.concat([plain.subarray(0, i), plain.subarray(i + 1)]),
    ]) {
      const [named, omitted] = [false, true].map(
        (omit) => outcome(() => verifyERS(record(stamp(damaged, { omit })), data, trust)).result,
      );
      // A damaged identifier can name the other algorithm, which this record does not list.
      if (omitted !== named)
        assert.deepEqual(
          [omitted, i >= imprintAlgorithm && i < imprintAlgorithm + 13],
          ['INVALID/ERS_HASH_CHANGE', true],
          `byte ${i}: ${named} and ${omitted}`,
        );
      assert.notEqual(omitted, VALID, `byte ${i}`);
      compared++;
    }
  assert.equal(compared, 2 * end);
});
