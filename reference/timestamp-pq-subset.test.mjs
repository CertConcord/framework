import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  POST_QUANTUM_SUBSET,
  timestampTokenInfo,
  verifyTimestampToken,
} from './timestamp.mjs';
import {
  createERS,
  renewERS,
  verifyERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  createXMLERS,
  renewXMLERS,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { verificationOutcome } from './verification-result.mjs';
import {
  classicalTimestampAuthority,
  issuerSerial,
  labsTimestamps,
  mldsa44Token,
  rewriteSigner,
  rfc5035Token,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';

// A token that follows RFC 3161, RFC 5035 and RFC 5280 but not the closed CERTCONCORD-PQ
// CMS and certificate profile is UNSUPPORTED TSA_SIGNATURE_PROFILE_NOT_SELECTED once the
// external verifier accepts it under the same pinned trust; a real binding failure keeps its
// INVALID code. Under the relying party's post-quantum subset, a valid classical
// EXTERNAL-RFC3161 token is UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP after every other check.
const NOT_SELECTED = 'UNSUPPORTED TSA_SIGNATURE_PROFILE_NOT_SELECTED',
  CLASSICAL = 'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP',
  subset = { postQuantumSubset: POST_QUANTUM_SUBSET };
const outcome = (callback) => {
  try {
    callback();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall} ${reason}`;
  }
};
const labs = labsTimestamps();
const flipSignature = (token) =>
  rewriteSigner(token, (fields) => {
    const signature = Buffer.from(c.parseDER(fields[5]).value);
    signature[signature.length - 1] ^= 1;
    fields[5] = c.octet(signature);
  });
const flipESSCertHash = (token) => {
  const changed = Buffer.from(token),
    ess = changed.indexOf(c.oid(p.OID.ess)),
    hash = changed.indexOf(Buffer.from('0420', 'hex'), ess);
  changed[hash + 2] ^= 1;
  return changed;
};
const pinned = ({ certificate, issuerKey, trustedIssuerName, policy }, profile) => ({
  certificate,
  issuerKey,
  policy,
  signatureProfile: profile,
  ...(profile === 'EXTERNAL-RFC3161' ? { trustedIssuerName } : {}),
});

const labsCases = [
  // The closed profile: every third-party shape is out of profile, classical included.
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, {}, NOT_SELECTED],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', subset, {}, NOT_SELECTED],
  ['pqtsa-mldsa87-renewal', 'CERTCONCORD-PQ', {}, {}, NOT_SELECTED],
  ['pqtsa-mldsa87-renewal', 'CERTCONCORD-PQ', subset, {}, NOT_SELECTED],
  ['local-ecdsa-p384', 'CERTCONCORD-PQ', {}, {}, NOT_SELECTED],
  ['local-ecdsa-p384', 'CERTCONCORD-PQ', subset, {}, NOT_SELECTED],
  // Real failures keep the closed profile's code and outcome.
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { token: flipESSCertHash }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa87-renewal', 'CERTCONCORD-PQ', {}, { token: flipESSCertHash }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { token: flipSignature }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { imprint: true }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { nonce: true }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { early: true }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { policy: true }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { issuerKey: true }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { issuerName: true }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['pqtsa-mldsa65', 'CERTCONCORD-PQ', {}, { certReq: false }, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['local-ecdsa-p384', 'CERTCONCORD-PQ', {}, { token: flipSignature }, 'INVALID CMS_SIGNERS'],
  // The external profile: only the subset separates PQ from classical signatures.
  ['pqtsa-mldsa65', 'EXTERNAL-RFC3161', {}, {}, 'VALID'],
  ['pqtsa-mldsa65', 'EXTERNAL-RFC3161', subset, {}, 'VALID'],
  ['pqtsa-mldsa87-renewal', 'EXTERNAL-RFC3161', subset, {}, 'VALID'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', {}, {}, 'VALID'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, {}, CLASSICAL],
  // The subset result comes only after the algorithm-independent checks and the signature.
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, { imprint: true }, 'INVALID TSA_REQUEST_BINDING'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, { nonce: true }, 'INVALID TSA_REQUEST_BINDING'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, { early: true }, 'INVALID TSA_TIME_OR_REVOCATION'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, { revoked: true }, 'INVALID TSA_TIME_OR_REVOCATION'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, { issuerKey: true }, 'INVALID TSA_TRUST_OR_EKU'],
  ['local-ecdsa-p384', 'EXTERNAL-RFC3161', subset, { token: flipSignature }, 'INVALID CMS_SIGNATURE'],
  ['pqtsa-mldsa65', 'EXTERNAL-RFC3161', subset, { token: flipESSCertHash }, 'INVALID CMS_ESS_CERTIFICATE'],
];
const otherKey = c.generate('ml-dsa-87').publicKey;
for (const [id, profile, flag, change, expected] of labsCases)
  test(`${id} ${profile}${flag.postQuantumSubset ? ' with the subset' : ''} ${JSON.stringify(Object.keys(change))}: ${expected}`, () => {
    const t = labs.tokens[id],
      request = { ...t.request };
    if (change.imprint) request.imprint = c.sha512(Buffer.from('another object'));
    if (change.nonce) request.nonce += 1n;
    if (change.policy) request.policy = '1.3.6.1.4.1.32473.90.99';
    const info = timestampTokenInfo(t.token, { certificate: t.certificate, signatureProfile: profile });
    const trust = pinned(t, profile);
    if (change.issuerKey) trust.issuerKey = otherKey;
    if (change.issuerName) trust.trustedIssuerName = p.name('Unrelated TSA issuer');
    assert.equal(
      outcome(() =>
        verifyTimestampToken(change.token ? change.token(t.token) : t.token, {
          ...trust,
          ...request,
          ...flag,
          ...(change.certReq === false ? { certReq: false } : {}),
          ...(change.revoked ? { revokedAt: info.genTime - 1 } : {}),
          at: change.early ? info.genTime - 3600 : t.at,
          maxFutureSkew: 0,
        }),
      ),
      expected,
    );
  });

test('the subset flag accepts only its declared identifier', () => {
  const t = labs.tokens['pqtsa-mldsa65'];
  for (const value of ['CERTCONCORD-PQ-SUBSET-v2', true, ''])
    assert.equal(
      outcome(() =>
        verifyTimestampToken(t.token, {
          ...pinned(t, 'EXTERNAL-RFC3161'),
          ...t.request,
          at: t.at,
          postQuantumSubset: value,
        }),
      ),
      'INVALID TSA_POST_QUANTUM_SUBSET',
    );
});

test('an externally valid token carries no external reason', () => {
  const t = labs.tokens['pqtsa-mldsa65'];
  assert.throws(
    () => verifyTimestampToken(t.token, { ...pinned(t, 'CERTCONCORD-PQ'), ...t.request, at: t.at }),
    (error) => error.code === 'TSA_SIGNATURE_PROFILE_NOT_SELECTED' && !('externalReason' in error),
  );
});

// RFC 5035 variants generated from a selected-profile token with signCMS keys. The time is one
// day before the tier A deadline of the classical layers below (S2).
const at = 1_796_083_200;
const tsa = selectedTimestampAuthority({ at });
const other = selectedTimestampAuthority({ at });
const imprint = c.sha512(Buffer.from('rfc 5035 variants'));
const base = tsa.issue(imprint, { nonce: 77n });
const resign = (token, options) =>
  rfc5035Token(token, tsa.certificate, (signed) => c.sign(signed, tsa.key.privateKey), options);
const mldsa44 = mldsa44Token(tsa, imprint, { nonce: 77n });
const variants = {
  'closed profile': base,
  'rfc5035 sha256 with issuerSerial': resign(base),
  'rfc5035 explicit sha512 with issuerSerial': resign(base, {
    certHash: c.sha512(tsa.certificate),
    hashAlgorithm: p.OID.sha512,
  }),
  'rfc5035 certHash of another certificate': resign(base, { certHash: c.sha256(other.certificate) }),
  'rfc5035 issuerSerial with another serial': resign(base, {
    serial: issuerSerial(tsa.certificate, 1n),
  }),
  // The same key and serial under another issuer name.
  'rfc5035 issuerSerial with another issuer': resign(base, {
    serial: issuerSerial(
      p.issueCertificate(
        {
          publicKey: tsa.key.publicKey,
          serial: 7,
          issuer: p.name('Another TSA root'),
          subject: p.name('Synthetic PQ subset TSA'),
          profileID: 'CERTCONCORD-TSA-v1',
          notBefore: at - 600,
          notAfter: at + 3600,
        },
        other.root.privateKey,
      ),
    ),
  }),
};
const generatedCases = [
  ['closed profile', 'CERTCONCORD-PQ', {}, 'VALID'],
  ['closed profile', 'CERTCONCORD-PQ', subset, 'VALID'],
  ['rfc5035 sha256 with issuerSerial', 'CERTCONCORD-PQ', {}, NOT_SELECTED],
  ['rfc5035 sha256 with issuerSerial', 'CERTCONCORD-PQ', subset, NOT_SELECTED],
  ['rfc5035 explicit sha512 with issuerSerial', 'CERTCONCORD-PQ', {}, NOT_SELECTED],
  ['rfc5035 sha256 with issuerSerial', 'EXTERNAL-RFC3161', subset, 'VALID'],
  ['rfc5035 certHash of another certificate', 'CERTCONCORD-PQ', {}, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['rfc5035 issuerSerial with another serial', 'CERTCONCORD-PQ', {}, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['rfc5035 issuerSerial with another issuer', 'CERTCONCORD-PQ', {}, 'INVALID ESS_CERTIFICATE_BINDING'],
  ['rfc5035 certHash of another certificate', 'EXTERNAL-RFC3161', {}, 'INVALID CMS_ESS_CERTIFICATE'],
  ['rfc5035 issuerSerial with another serial', 'EXTERNAL-RFC3161', {}, 'INVALID CMS_ESS_ISSUER_SERIAL'],
];
const generatedTrust = (profile, certificate = tsa.certificate) => ({
  certificate,
  issuerKey: tsa.root.publicKey,
  policy: tsa.policy,
  signatureProfile: profile,
  ...(profile === 'EXTERNAL-RFC3161'
    ? { trustedIssuerName: Buffer.from(p.parseCertificate(certificate).issuer) }
    : {}),
});
const verifyGenerated = (token, profile, extra = {}, certificate) =>
  outcome(() =>
    verifyTimestampToken(token, {
      ...generatedTrust(profile, certificate),
      imprint,
      nonce: 77n,
      at,
      maxFutureSkew: 0,
      ...extra,
    }),
  );
for (const [id, profile, flag, expected] of generatedCases)
  test(`generated ${id} ${profile}${flag.postQuantumSubset ? ' with the subset' : ''}: ${expected}`, () => {
    assert.equal(verifyGenerated(variants[id], profile, flag), expected);
  });

test('generated RFC 5035 real failures stay INVALID under the closed profile', () => {
  const token = variants['rfc5035 sha256 with issuerSerial'];
  for (const [label, changed, extra] of [
    ['signature', flipSignature(token), {}],
    ['imprint', token, { imprint: c.sha512(Buffer.from('another object')) }],
    ['nonce', token, { nonce: 78n }],
    ['time', token, { at: at - 3600 }],
    ['issuer key', token, { issuerKey: other.root.publicKey }],
  ])
    assert.equal(
      verifyGenerated(changed, 'CERTCONCORD-PQ', extra),
      'INVALID ESS_CERTIFICATE_BINDING',
      label,
    );
});

test('EKU and certificate-signature failures are never reclassified', () => {
  const eku = selectedTimestampAuthority({ at, profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1' }),
    token = eku.issue(imprint, { nonce: 77n });
  assert.equal(
    outcome(() =>
      verifyTimestampToken(token, { ...eku.trust, imprint, nonce: 77n, at, maxFutureSkew: 0 }),
    ),
    'INVALID CERTIFICATE_EKU',
  );
  assert.equal(
    verifyGenerated(base, 'CERTCONCORD-PQ', { issuerKey: other.root.publicKey }),
    'INVALID CERTIFICATE_SIGNATURE',
  );
});

test('ML-DSA-44 in the RFC 5035 shape uses the same code as every other algorithm', () => {
  const { token, certificate } = mldsa44;
  assert.equal(verifyGenerated(token, 'CERTCONCORD-PQ', {}, certificate), NOT_SELECTED);
  assert.throws(
    () =>
      verifyTimestampToken(token, {
        ...generatedTrust('CERTCONCORD-PQ', certificate),
        imprint,
        nonce: 77n,
        at,
      }),
    { externalReason: 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED' },
  );
  assert.equal(
    verifyGenerated(token, 'CERTCONCORD-PQ', { imprint: c.sha512(Buffer.from('x')) }, certificate),
    'INVALID ESS_CERTIFICATE_BINDING',
  );
  assert.equal(
    verifyGenerated(token, 'EXTERNAL-RFC3161', subset, certificate),
    'UNSUPPORTED CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
  );
});

// Evidence records: the preservation walk and the original proof read the first token under
// the same trust, so both report the same classification.
const policyFor = (resolve, extra = {}) => ({
  at: labs.tokens['pqtsa-mldsa87-renewal'].at + 60,
  dataValidUntil: 2_000_000_000,
  hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
  resolveTimestamp: resolve,
  ...extra,
});
const ersTrust = (profile, flag = {}, extra = {}) => (token) => {
  const entry = Object.values(labs.tokens).find((t) => token.includes(t.certificate));
  return {
    ...pinned(entry, profile),
    validUntil: 2_000_000_000,
    // Under the subset the status decision declares its evidence algorithms.
    status: flag.postQuantumSubset
      ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-87'] })
      : () => true,
    ...flag,
    ...extra,
  };
};
const records = {};
test.before(async () => {
  const { data, tokens } = labs;
  records.pq = await createERS(data, { tsa: async () => tokens['pqtsa-mldsa65'].token });
  records.renewed = await renewERS(records.pq, data, {
    tsa: async () => tokens['pqtsa-mldsa87-renewal'].token,
  });
  records.classical = await createERS(data, { tsa: async () => tokens['local-ecdsa-p384'].token });
});
const both = (record, resolve, extra) => [
  outcome(() => verifyERSPreservation(record, labs.data, policyFor(resolve, extra))),
  outcome(() => verifyERSOriginalProof(record, labs.data, policyFor(resolve, extra))),
];

test('evidence-record preservation and original proof classify a closed-profile mismatch alike', () => {
  for (const record of [records.pq, records.renewed]) {
    assert.deepEqual(both(record, ersTrust('CERTCONCORD-PQ')), [NOT_SELECTED, NOT_SELECTED]);
    assert.deepEqual(both(record, ersTrust('CERTCONCORD-PQ', subset)), [NOT_SELECTED, NOT_SELECTED]);
    assert.deepEqual(both(record, ersTrust('EXTERNAL-RFC3161', subset)), ['VALID', 'VALID']);
  }
  const t = labs.tokens['pqtsa-mldsa65'];
  assert.equal(
    timestampTokenInfo(t.token, { certificate: t.certificate }).genTime,
    timestampTokenInfo(t.token, { certificate: t.certificate, signatureProfile: 'EXTERNAL-RFC3161' })
      .genTime,
  );
});

test('every evidence-record layer reports a classical token under the subset after its checks', () => {
  const classical = labs.tokens['local-ecdsa-p384'],
    later = { at: classical.at + 60 },
    external = (flag, extra) => ersTrust('EXTERNAL-RFC3161', flag, extra);
  assert.deepEqual(both(records.classical, external(), later), ['VALID', 'VALID']);
  assert.deepEqual(both(records.classical, external(subset), later), [CLASSICAL, CLASSICAL]);
  const { genTime } = timestampTokenInfo(classical.token, {
    certificate: classical.certificate,
    signatureProfile: 'EXTERNAL-RFC3161',
  });
  // A lifetime that ends before the proof is INVALID, ahead of the subset result.
  assert.deepEqual(
    both(records.classical, external(subset, { validUntil: Math.floor(genTime) }), later),
    ['INVALID ERS_TIMESTAMP_LIFETIME', 'INVALID ERS_TIMESTAMP_LIFETIME'],
  );
  // Missing status information does not hide the subset result.
  const unknown = () => ({ overall: 'INDETERMINATE', reason: 'STATUS_UNKNOWN_FOR_TEST' });
  assert.deepEqual(
    both(records.classical, external(subset, { status: unknown }), later),
    [CLASSICAL, CLASSICAL],
  );
  const trust = { ...external()(classical.token), ...later };
  assert.equal(outcome(() => verifyERS(records.classical, labs.data, trust)), 'VALID');
  assert.equal(outcome(() => verifyERS(records.classical, labs.data, { ...trust, ...subset })), CLASSICAL);
});

// FW-3: an evidence-record walk verifies every layer before it reports an intact token outside
// the selected CERTCONCORD-PQ profile. A later layer's INVALID result is not masked.
test('an evidence-record layer outside the selected profile yields to a later INVALID layer', async () => {
  // One ML-DSA-65 TSA whose renewal token follows the first one by 10 seconds.
  let clock;
  const layers = selectedTimestampAuthority({ at, clock: () => clock }),
    resignLayer = (token) =>
      rfc5035Token(token, layers.certificate, (signed) => c.sign(signed, layers.key.privateKey)),
    data = Buffer.from('layered evidence record'),
    later = at + 60,
    certificates = new Map(),
    // Layer 1 is accepted by the external verifier (RFC 5035), or rejected by it only for the
    // ML-DSA-44 signature algorithm.
    firstLayers = {
      rfc5035: (h) => resignLayer(layers.issue(h)),
      mldsa44: (h) => {
        const { token, certificate } = mldsa44Token(layers, h);
        certificates.set(token.toString('hex'), certificate);
        return token;
      },
    },
    lastLayers = {
      intact: (h) => layers.issue(h),
      tampered: (h) => flipSignature(layers.issue(h)),
    };
  const certificateOf = (token) =>
      certificates.get(Buffer.from(token).toString('hex')) ?? layers.certificate,
    trustFor = (certificate, flag) => ({
      certificate,
      issuerKey: layers.root.publicKey,
      policy: layers.policy,
      signatureProfile: 'CERTCONCORD-PQ',
      validUntil: 2_000_000_000,
      status: flag.postQuantumSubset
        ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-87'] })
        : () => true,
      ...flag,
    }),
    policy = (flag) => ({
      at: later,
      dataValidUntil: 2_000_000_000,
      hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
      resolveTimestamp: (token) => trustFor(certificateOf(token), flag),
    });
  const build = async (create, renew, first, last) => {
    let lastToken;
    clock = at;
    const record = await create(data, { tsa: async (h) => first(h) });
    clock = at + 10;
    const renewed = await renew(record, data, {
      tsa: async (h) => {
        lastToken = { token: last(h), imprint: h };
        return lastToken.token;
      },
    });
    return { renewed, lastToken };
  };
  for (const [firstName, first] of Object.entries(firstLayers))
    for (const [lastName, last] of Object.entries(lastLayers)) {
      const binary = await build(createERS, renewERS, first, last),
        xml = await build(createXMLERS, renewXMLERS, first, last);
      const expected = (lastToken) => {
        if (lastName === 'intact') return NOT_SELECTED;
        const invalid = outcome(() =>
          verifyTimestampToken(lastToken.token, {
            ...trustFor(layers.certificate, {}),
            imprint: lastToken.imprint,
            at: later,
          }),
        );
        assert.match(invalid, /^INVALID /);
        return invalid;
      };
      for (const flag of [{}, subset]) {
        const label = `${firstName} then ${lastName}${flag.postQuantumSubset ? ' with the subset' : ''}`;
        assert.equal(
          outcome(() => verifyERSPreservation(binary.renewed, data, policy(flag))),
          expected(binary.lastToken),
          label,
        );
        assert.equal(
          outcome(() => verifyXMLERSPreservation(xml.renewed, data, policy(flag))),
          expected(xml.lastToken),
          label,
        );
        // verifyERS and verifyXMLERS take one trust entry for every layer.
        if (firstName === 'rfc5035') {
          const trust = { ...trustFor(layers.certificate, flag), at: later };
          assert.equal(outcome(() => verifyERS(binary.renewed, data, trust)), expected(binary.lastToken), label);
          assert.equal(outcome(() => verifyXMLERS(xml.renewed, data, trust)), expected(xml.lastToken), label);
        }
      }
    }
  // The single-layer original proof keeps its classification.
  clock = at;
  const single = await createERS(data, { tsa: async (h) => firstLayers.rfc5035(h) });
  assert.equal(outcome(() => verifyERSOriginalProof(single, data, policy({}))), NOT_SELECTED);
});

// K1-S1: under the subset, a classical layer that a later ML-DSA-65 or ML-DSA-87 layer covers
// does not fail the preservation result. The record's existence is then proven at the earliest
// covering layer's upper bound T_r. An uncovered classical layer stays UNSUPPORTED, and the
// original proof, which supplies the existence time compared with signing windows, is unchanged.
test('a classical evidence-record layer covered by a later post-quantum layer is preserved at T_r', async () => {
  let clock;
  const validity = { notBefore: at - 600, notAfter: at + 3600 },
    classical = classicalTimestampAuthority({ clock: () => clock, validity }),
    pq65 = selectedTimestampAuthority({ at, clock: () => clock }),
    pq87 = selectedTimestampAuthority({ at, keyType: 'ml-dsa-87', clock: () => clock }),
    data = Buffer.from('classical first, post-quantum renewal'),
    later = at + 60,
    authorities = { classical, pq65, pq87 },
    issued = [];
  const issue = (name, time, change = (token) => token) => async (h) => {
    clock = time;
    const token = change(authorities[name].issue(h));
    issued.push({ name, token });
    return token;
  };
  const upperBound = (token) => {
    const { name } = issued.find((entry) => entry.token.equals(Buffer.from(token)));
    return timestampTokenInfo(token, {
      certificate: authorities[name].certificate,
      signatureProfile: authorities[name].trust.signatureProfile,
    }).poeUpperBound;
  };
  // flags maps an authority name to its subset selection; a missing name selects none.
  const policy = (flags = {}, extra = {}) => ({
    at: later,
    dataValidUntil: 2_000_000_000,
    hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
    resolveTimestamp: (token) => {
      const { name } = issued.find((entry) => entry.token.equals(Buffer.from(token)));
      if (extra.missing === name) return undefined;
      const flag = flags[name] ?? {};
      return {
        ...authorities[name].trust,
        validUntil: 2_000_000_000,
        status:
          extra.status?.[name] ??
          (flag.postQuantumSubset
            ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-87'] })
            : () => true),
        ...flag,
      };
    },
  });
  const all = { classical: subset, pq65: subset, pq87: subset };
  const preserved = (record, flags, extra, verify = verifyERSPreservation) => {
    let result;
    const status = outcome(() => {
      result = verify(record, data, policy(flags, extra));
    });
    return status === 'VALID' ? result.proofOfExistenceUpperBound : status;
  };
  // [label, layers in walk order as authority name and renewal kind]
  const build = async (create, renew, layers) => {
    let record;
    for (const [index, [name, kind, change]] of layers.entries()) {
      const tsa = issue(name, at + 10 * index, change);
      record =
        index === 0
          ? await create(data, { tsa })
          : await renew(record, data, { tsa, hashRenewal: kind === 'tree' });
    }
    return record;
  };
  const tokens = (from) => issued.slice(from).map((entry) => entry.token);
  for (const [create, renew, verify, format] of [
    [createERS, renewERS, verifyERSPreservation, 'ERS'],
    [createXMLERS, renewXMLERS, verifyXMLERSPreservation, 'XMLERS'],
  ]) {
    const run = async (layers, flags, extra) => {
      const from = issued.length,
        record = await build(create, renew, layers);
      return { record, tokens: tokens(from), result: preserved(record, flags, extra, verify) };
    };
    // Timestamp renewal and hash-tree renewal: covered, preserved at the PQ layer's bound.
    for (const [kind, pq] of [
      ['stamp', 'pq65'],
      ['tree', 'pq87'],
    ]) {
      const covered = await run([['classical'], [pq, kind]], all);
      assert.equal(covered.result, upperBound(covered.tokens[1]), `${format} ${kind} covered`);
      assert(covered.result > upperBound(covered.tokens[0]), `${format} ${kind} T_r follows T_0`);
      // Without the subset the record keeps its first layer's bound.
      assert.equal(
        preserved(covered.record, {}, {}, verify),
        upperBound(covered.tokens[0]),
        `${format} ${kind} without the subset`,
      );
    }
    // Two classical layers before the first PQ layer are both covered by it.
    const twice = await run([['classical'], ['classical', 'stamp'], ['pq65', 'tree']], all);
    assert.equal(twice.result, upperBound(twice.tokens[2]), `${format} two classical layers`);
    // A classical layer after the last PQ layer is not covered.
    assert.equal((await run([['pq65'], ['classical', 'stamp']], all)).result, CLASSICAL, format);
    assert.equal(
      (await run([['classical'], ['pq65', 'stamp'], ['classical', 'tree']], all)).result,
      CLASSICAL,
      `${format} classical, PQ, classical`,
    );
    // A later layer counts only under the subset on its own entry.
    assert.equal(
      (await run([['classical'], ['pq65', 'stamp']], { classical: subset })).result,
      CLASSICAL,
      `${format} PQ layer without the subset`,
    );
    // A later INVALID layer still wins.
    const tampered = await run([['classical'], ['pq65', 'stamp', flipSignature]], all);
    assert.match(tampered.result, /^INVALID /, `${format} tampered PQ layer`);
    // A walk that stops at the later layer leaves coverage to that layer's own result.
    const stopped = await run([['classical'], ['pq65', 'stamp']], all, { missing: 'pq65' });
    assert.equal(stopped.result, 'INDETERMINATE ERS_TSA_TRUST_REQUIRED', `${format} stopped walk`);
    // The covered layer's own checks still apply: its unknown status stays INDETERMINATE.
    const unknown = () => ({ overall: 'INDETERMINATE', reason: 'STATUS_UNKNOWN_FOR_TEST' });
    assert.equal(
      preserved(twice.record, all, { status: { classical: unknown } }, verify),
      'INDETERMINATE STATUS_UNKNOWN_FOR_TEST',
      `${format} covered layer status`,
    );
  }
  // The original proof keeps the strict rule: it supplies the existence time that historical
  // and organization-history validation compare with signing and permit windows.
  const binary = await build(createERS, renewERS, [['classical'], ['pq65', 'stamp']]);
  assert.equal(preserved(binary, all), upperBound(issued.at(-1).token));
  assert.equal(preserved(binary, all, {}, verifyERSOriginalProof), CLASSICAL);
  assert.equal(preserved(binary, {}, {}, verifyERSOriginalProof), upperBound(issued.at(-2).token));
  // The classical token alone, as a DOCUMENT timestamp is verified, keeps its result.
  const first = issued.at(-2);
  assert.equal(first.name, 'classical');
  assert.equal(
    outcome(() =>
      verifyTimestampToken(first.token, {
        ...classical.trust,
        ...subset,
        imprint: c.sha512(data),
        hashOID: p.OID.sha512,
        at: later,
        maxFutureSkew: 0,
      }),
    ),
    CLASSICAL,
  );
});

// FW-4: under EXTERNAL-RFC3161, a layer whose only failure is an unselected signature algorithm
// is reported only after every later layer is verified, so a later INVALID layer is not masked.
test('an external evidence-record layer with an unselected signature algorithm yields to a later INVALID layer', async () => {
  let clock;
  const layers = selectedTimestampAuthority({ at, clock: () => clock }),
    data = Buffer.from('deferred signature algorithm in an evidence record'),
    later = at + 60,
    certificates = new Map(),
    first = (h) => {
      const { token, certificate } = mldsa44Token(layers, h);
      certificates.set(token.toString('hex'), certificate);
      return token;
    },
    lastLayers = {
      intact: (h) => layers.issue(h),
      tampered: (h) => flipSignature(layers.issue(h)),
    };
  const certificateOf = (token) =>
      certificates.get(Buffer.from(token).toString('hex')) ?? layers.certificate,
    trustFor = (certificate, flag) => ({
      certificate,
      issuerKey: layers.root.publicKey,
      policy: layers.policy,
      signatureProfile: 'EXTERNAL-RFC3161',
      trustedIssuerName: Buffer.from(p.parseCertificate(certificate).issuer),
      validUntil: 2_000_000_000,
      status: flag.postQuantumSubset
        ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-87'] })
        : () => true,
      ...flag,
    }),
    policy = (flag) => ({
      at: later,
      dataValidUntil: 2_000_000_000,
      hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
      resolveTimestamp: (token) => trustFor(certificateOf(token), flag),
    });
  const build = async (create, renew, last, hashRenewal) => {
    let lastToken;
    clock = at;
    const record = await create(data, { tsa: async (h) => first(h) });
    clock = at + 10;
    const renewed = await renew(record, data, {
      hashRenewal,
      tsa: async (h) => {
        lastToken = { token: last(h), imprint: h };
        return lastToken.token;
      },
    });
    return { renewed, lastToken };
  };
  const deferred = 'UNSUPPORTED CMS_SIGNATURE_ALGORITHM_UNSUPPORTED';
  for (const hashRenewal of [false, true])
    for (const [lastName, last] of Object.entries(lastLayers)) {
      const binary = await build(createERS, renewERS, last, hashRenewal),
        xml = await build(createXMLERS, renewXMLERS, last, hashRenewal);
      const expected = (lastToken) => {
        if (lastName === 'intact') return deferred;
        const invalid = outcome(() =>
          verifyTimestampToken(lastToken.token, {
            ...trustFor(layers.certificate, {}),
            imprint: lastToken.imprint,
            at: later,
          }),
        );
        assert.match(invalid, /^INVALID /);
        return invalid;
      };
      for (const flag of [{}, subset]) {
        const label = `${hashRenewal ? 'tree' : 'stamp'} ${lastName}${flag.postQuantumSubset ? ' with the subset' : ''}`;
        assert.equal(
          outcome(() => verifyERSPreservation(binary.renewed, data, policy(flag))),
          expected(binary.lastToken),
          label,
        );
        assert.equal(
          outcome(() => verifyXMLERSPreservation(xml.renewed, data, policy(flag))),
          expected(xml.lastToken),
          label,
        );
        // The original proof reads the first layer only and keeps its result.
        assert.equal(
          outcome(() => verifyERSOriginalProof(binary.renewed, data, policy(flag))),
          deferred,
          label,
        );
      }
    }
  // A single token keeps the external verifier's result.
  clock = at;
  const h = c.sha512(data),
    single = first(h);
  assert.equal(
    outcome(() =>
      verifyTimestampToken(single, { ...trustFor(certificateOf(single), {}), imprint: h, at: later }),
    ),
    deferred,
  );
});

// K1-S1 B1: a post-quantum layer renewed by a classical layer depends on that renewal once its
// own lifetime ends before the next post-quantum layer. The preserved bound is therefore that of
// the earliest-bound covering layer after the last classical layer.
test('a classical layer after a post-quantum layer moves the preserved bound past the last classical layer', async () => {
  let clock;
  const validity = { notBefore: at - 600, notAfter: at + 3600 },
    authorities = {
      classical: classicalTimestampAuthority({ clock: () => clock, validity }),
      pqA: selectedTimestampAuthority({ at, clock: () => clock }),
      pqB: selectedTimestampAuthority({ at, clock: () => clock }),
      pqC: selectedTimestampAuthority({ at, keyType: 'ml-dsa-87', clock: () => clock }),
    },
    data = Buffer.from('post-quantum layer renewed by a classical layer'),
    issued = [];
  const nameOf = (token) => issued.find((entry) => entry.token.equals(Buffer.from(token))).name;
  const upperBound = (token) =>
    timestampTokenInfo(token, {
      certificate: authorities[nameOf(token)].certificate,
      signatureProfile: authorities[nameOf(token)].trust.signatureProfile,
    }).poeUpperBound;
  const policy = (flag, validUntil) => ({
    at: at + 60,
    dataValidUntil: 2_000_000_000,
    hashValidUntil: { [p.OID.sha512]: 2_000_000_000 },
    resolveTimestamp: (token) => {
      const name = nameOf(token);
      return {
        ...authorities[name].trust,
        validUntil: validUntil[name] ?? 2_000_000_000,
        status: flag.postQuantumSubset
          ? () => ({ overall: 'VALID', reason: 'TSA_STATUS_GOOD', evidenceAlgorithms: ['ML-DSA-87'] })
          : () => true,
        ...flag,
      };
    },
  });
  // [label, authorities in walk order, lifetimes that end before the next PQ layer, covering layer]
  const chains = [
    ['PQ, classical, PQ', ['pqA', 'classical', 'pqC'], { pqA: at + 15 }, 2],
    ['classical, PQ, classical, PQ', ['classical', 'pqB', 'classical', 'pqC'], { pqB: at + 25 }, 3],
  ];
  for (const [create, renew, verify, format] of [
    [createERS, renewERS, verifyERSPreservation, 'ERS'],
    [createXMLERS, renewXMLERS, verifyXMLERSPreservation, 'XMLERS'],
  ])
    for (const kind of ['stamp', 'tree'])
      for (const [label, names, validUntil, covering] of chains) {
        const tokens = [];
        let record;
        for (const [index, name] of names.entries()) {
          const tsa = async (h) => {
            clock = at + 10 * index;
            const token = authorities[name].issue(h);
            issued.push({ name, token });
            tokens.push(token);
            return token;
          };
          record =
            index === 0
              ? await create(data, { tsa })
              : await renew(record, data, { tsa, hashRenewal: kind === 'tree' });
        }
        const bound = (flag) => {
          let result;
          const status = outcome(() => {
            result = verify(record, data, policy(flag, validUntil));
          });
          return status === 'VALID' ? result.proofOfExistenceUpperBound : status;
        };
        const name = `${format} ${kind} ${label}`;
        assert.equal(bound(subset), upperBound(tokens[covering]), name);
        assert(upperBound(tokens[covering]) > upperBound(tokens[covering - 1]), name);
        // Without the subset the record keeps its first layer's bound.
        assert.equal(bound({}), upperBound(tokens[0]), `${name} without the subset`);
      }
});
