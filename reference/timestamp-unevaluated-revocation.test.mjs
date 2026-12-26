import test from 'node:test';
import assert from 'node:assert/strict';
import { sign as cryptoSign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import {
  createERS,
  createXMLERS,
  renewERS,
  renewXMLERS,
  verifyERS,
  verifyERSOriginalProof,
  verifyERSPreservation,
  verifyXMLERS,
  verifyXMLERSPreservation,
} from './archive.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { runDemo } from './demo.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { carriedRevocationRecords } from './external-cms.mjs';
import { createIndependentOrganizationHistoryFixture } from './fixtures-history-independent.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { originalStatusContext } from './original-status-proof.mjs';
import {
  ArchivePublicationStore,
  ArchiveRenewalCoordinator,
  manifestPublicationImprint,
} from './retained-authorities.mjs';
import {
  createOrganizationHistorySource,
  createOrganizationHistoryVerifier,
  createVerifier,
} from './sdk/index.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { Journal } from './state.mjs';
import {
  requestTimestamp,
  timestampRequest,
  verifyExternalTimestampToken,
  verifyTimestampToken,
} from './timestamp.mjs';

// Records in SignedData.crls of an EXTERNAL-RFC3161 token. No verifier reads them, so any DER
// element will do: what matters is that every result says that they are there and were not evaluated.
const OCSP = '1.3.6.1.5.5.7.16.2',
  crl = (label) => c.seq(c.octet(Buffer.from(label))),
  otherFormat = (oid, value) => c.der(0xa1, Buffer.concat([c.oid(oid), value])),
  answer = c.seq(c.octet(Buffer.from('an OCSP response'))),
  RECORDS = {
    crls: [crl('first'), crl('second')],
    ocsp: [answer],
    other: [
      otherFormat('1.3.6.1.4.1.32473.1', c.octet(Buffer.from('unknown format'))),
      c.der(0xa1, c.oid(OCSP)),
      otherFormat(OCSP, Buffer.concat([answer, answer])),
    ],
  },
  MIXED = [...RECORDS.crls, otherFormat(OCSP, answer), ...RECORDS.other],
  MIXED_COUNTS = { crls: 2, ocsp: 1, other: 3 },
  ONE = [crl('only')],
  ONE_COUNTS = { crls: 1, ocsp: 0, other: 0 };

/** The same token with these records in SignedData.crls, which no signature covers. */
function carry(token, records) {
  if (!records?.length) return token;
  const root = c.parseDER(token),
    fields = root.children[1].children[0].children.map((node) => node.raw);
  if (records.some((record) => record[0] === 0xa1)) fields[0] = c.integer(5);
  fields.splice(-1, 0, c.der(0xa1, Buffer.concat(records)));
  return c.seq(root.children[0].raw, c.der(0xa0, c.seq(...fields)));
}

/**
 * An EXTERNAL-RFC3161 authority with a new ML-DSA-65 key, or with an identity of a fixture. `at`
 * is the time of the next token.
 */
function authority({ at, notAfter = at + 100_000, identity }) {
  const root = c.generate('ml-dsa-87'),
    key = identity ?? c.generate('ml-dsa-65'),
    policy = identity?.policy ?? '1.3.6.1.4.1.32473.91.1',
    certificate =
      identity?.certificate ??
      p.issueCertificate(
        {
          publicKey: key.publicKey,
          serial: 21,
          issuer: p.name('Synthetic external timestamp root'),
          subject: p.name('Synthetic external timestamp authority'),
          profileID: 'CERTCONCORD-TSA-v1',
          notBefore: at - 600,
          notAfter,
        },
        root.privateKey,
      ),
    parsed = p.parseCertificate(certificate);
  let serial = 1;
  const self = {
    at,
    certificate,
    queries: [],
    // What the status callback answers: a value or a function of the query.
    answer: true,
    // Without accuracy a token gives no upper bound. A SHA-256 digest beside ML-DSA is not selected.
    accuracy: true,
    digest: p.OID.sha512,
    issue(imprint, { hashOID = p.OID.sha512, records, nonce, unsigned = [] } = {}) {
      const info = c.seq(
        c.integer(1),
        c.oid(policy),
        c.seq(p.algID(hashOID), c.octet(imprint)),
        c.integer(serial++),
        p.generalizedTime(self.at),
        ...(self.accuracy ? [c.seq(c.integer(0))] : []),
        ...(nonce === undefined ? [] : [c.integer(nonce)]),
      );
      const signed = c.set(
        p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
        p.attribute(
          p.OID.messageDigest,
          c.octet((self.digest === p.OID.sha512 ? c.sha512 : c.sha256)(info)),
        ),
        p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
      );
      const signer = c.seq(
        c.integer(1),
        c.seq(parsed.issuer, c.integer(parsed.serial)),
        p.algID(self.digest),
        c.der(0xa0, c.parseDER(signed).value),
        c.seq(c.oid(c.ALG[key.publicKey.asymmetricKeyType].oid)),
        c.octet(cryptoSign(null, signed, key.privateKey)),
        ...(unsigned.length ? [c.der(0xa1, Buffer.concat(unsigned))] : []),
      );
      const token = c.seq(
        c.oid(p.OID.signed),
        c.der(
          0xa0,
          c.seq(
            c.integer(3),
            c.set(p.algID(self.digest)),
            c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
            c.der(0xa0, certificate),
            c.set(signer),
          ),
        ),
      );
      return carry(token, records);
    },
    /** A `tsa` callback of the evidence record functions. */
    tsa: (at, records) => async (imprint, hashOID) => {
      self.at = at;
      return self.issue(imprint, { hashOID, records });
    },
    trust: {
      certificate,
      issuerKey: identity?.issuerKey ?? root.publicKey,
      trustedIssuerName: Buffer.from(parsed.issuer),
      policy,
      signatureProfile: 'EXTERNAL-RFC3161',
    },
    /** Records a copy of each query, then damages everything that it was given. */
    status(query) {
      self.queries.push(structuredClone(query));
      query.certificate.fill(0);
      for (const list of Object.values(query.unevaluatedRevocation ?? {})) {
        for (const record of list) record.fill(0);
        list.push(Buffer.from('added by the callback'));
      }
      return typeof self.answer === 'function' ? self.answer(query) : self.answer;
    },
  };
  return self;
}
const seen = (tsa) => {
  const queries = tsa.queries.splice(0);
  assert(queries.length > 0);
  return queries;
};
const buffers = (value) => ({
  crls: value.crls.map((item) => Buffer.from(item)),
  ocsp: value.ocsp.map((item) => Buffer.from(item)),
  other: value.other.map((item) => Buffer.from(item)),
});
/** The queries that carry records, and the exact bytes in them. */
function assertQueries(tsa, records) {
  const queries = seen(tsa);
  for (const query of queries)
    assert.deepEqual(
      Buffer.from(query.certificate),
      tsa.certificate,
      'an earlier query was changed',
    );
  const carrying = queries.filter((query) => Object.hasOwn(query, 'unevaluatedRevocation'));
  if (!records) return assert.equal(carrying.length, 0);
  assert(carrying.length > 0);
  for (const query of carrying) assert.deepEqual(buffers(query.unevaluatedRevocation), records);
}
/** The value without any mark; objects from storage, which have no prototype, get the usual one. */
function withoutMark(value) {
  if (Array.isArray(value)) return value.map(withoutMark);
  if (!value || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([name]) => !/unevaluatedRevocation/i.test(name))
      .map(([name, item]) => [name, withoutMark(item)]),
  );
}
/** Whether the value has a mark anywhere. */
const marked = (value) =>
  JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? `${v}` : v)) !==
  JSON.stringify(withoutMark(value), (_, v) => (typeof v === 'bigint' ? `${v}` : v));

/** Ways in which a sound token leaves a result short of VALID. */
const unknown = (overall) => ({ overall, reason: 'TEST_STATUS_' + overall });
const shortfalls = {
  'status unknown': [{ answer: unknown('INDETERMINATE') }, 'INDETERMINATE'],
  'status unsupported': [{ answer: unknown('UNSUPPORTED') }, 'UNSUPPORTED'],
  'status refused': [{ answer: unknown('INVALID') }, 'INVALID'],
  'no accuracy': [{ accuracy: false }, 'INDETERMINATE'],
  'digest not selected': [{ digest: p.OID.sha256 }, 'UNSUPPORTED'],
};
const sound = { answer: true, accuracy: true, digest: p.OID.sha512 };

const T = 1_796_083_200, // one day before the tier A classical signature deadline
  LONG = T + 90_000,
  data = Buffer.from('a preserved document');

test('the records of a token are sorted by their form alone and copied on each call', () => {
  const tsa = authority({ at: T }),
    token = tsa.issue(c.sha512(data), { records: MIXED }),
    before = Buffer.from(token),
    first = carriedRevocationRecords(token);
  assert.deepEqual(first, RECORDS);
  for (const list of Object.values(first)) for (const record of list) record.fill(0);
  assert.deepEqual(token, before);
  assert.deepEqual(carriedRevocationRecords(token), RECORDS);
  assert.equal(carriedRevocationRecords(tsa.issue(c.sha512(data))), undefined);
});

test('an empty SignedData.crls is accepted and has no mark', () => {
  const tsa = authority({ at: T }),
    options = { ...tsa.trust, imprint: c.sha512(data), at: T + 1 },
    plain = tsa.issue(options.imprint),
    root = c.parseDER(plain),
    fields = root.children[1].children[0].children.map((node) => node.raw);
  fields.splice(-1, 0, c.der(0xa1, Buffer.alloc(0)));
  const empty = c.seq(root.children[0].raw, c.der(0xa0, c.seq(...fields)));
  assert.equal(carriedRevocationRecords(empty), undefined);
  for (const helper of [verifyTimestampToken, verifyExternalTimestampToken])
    assert.deepEqual(helper(empty, options), helper(plain, options));
});

test('verifyTimestampToken and verifyExternalTimestampToken mark a token with records', () => {
  const tsa = authority({ at: T }),
    options = { ...tsa.trust, imprint: c.sha512(data), at: T + 1 };
  for (const helper of [verifyTimestampToken, verifyExternalTimestampToken]) {
    const plain = tsa.issue(options.imprint),
      without = helper(plain, options);
    assert.equal(Object.hasOwn(without, 'unevaluatedRevocation'), false);
    for (const [records, counts] of [
      [ONE, ONE_COUNTS],
      [MIXED, MIXED_COUNTS],
      [[otherFormat(OCSP, answer)], { crls: 0, ocsp: 1, other: 0 }],
      [[RECORDS.other[0]], { crls: 0, ocsp: 0, other: 1 }],
    ])
      assert.deepEqual(helper(carry(plain, records), options), {
        ...without,
        unevaluatedRevocation: counts,
      });
    // The mark changes no result: a cutoff of the caller still decides, and a wrong token fails.
    const token = carry(plain, MIXED);
    assert.throws(() => helper(token, { ...options, revokedAt: T }), {
      code: 'TSA_TIME_OR_REVOCATION',
    });
    assert.throws(() => helper(token, { ...options, imprint: c.sha512(token) }), {
      code: 'TSA_REQUEST_BINDING',
    });
  }
});

test('records in unsigned attributes are neither read nor marked', () => {
  const tsa = authority({ at: T }),
    options = { ...tsa.trust, imprint: c.sha512(data), at: T + 1 };
  for (const oid of ['1.2.840.113549.1.9.16.2.24', '1.2.840.113583.1.1.8']) {
    const token = tsa.issue(options.imprint, {
      unsigned: [p.attribute(oid, c.seq(c.der(0xa0, c.seq(crl('unsigned')))))],
    });
    assert.equal(marked(verifyExternalTimestampToken(token, options)), false);
  }
});

test('requestTimestamp marks the token that it returns', async () => {
  const tsa = authority({ at: T }),
    ask = (records) =>
      requestTimestamp(c.sha512(data), {
        ...tsa.trust,
        endpoint: 'https://tsa.example.test/',
        nonce: 7n,
        at: T + 1,
        fetchImpl: async () => ({
          ok: true,
          headers: new Headers({ 'content-type': 'application/timestamp-reply' }),
          body: new Blob([
            c.seq(c.seq(c.integer(0)), tsa.issue(c.sha512(data), { nonce: 7n, records })),
          ]).stream(),
        }),
      });
  const token = await ask(MIXED);
  assert(Buffer.isBuffer(token));
  assert.deepEqual(token.unevaluatedRevocation, MIXED_COUNTS);
  assert.deepEqual(carriedRevocationRecords(token), RECORDS);
  assert.equal(Object.hasOwn(await ask(), 'unevaluatedRevocation'), false);
});

// Two timestamps in each of two chains. `where` selects the marked ones.
const LAYERS = [
  { at: T, chain: 0, timestamp: 0 },
  { at: T + 100, chain: 0, timestamp: 1 },
  { at: T + 200, chain: 1, timestamp: 0 },
  { at: T + 250, chain: 1, timestamp: 1 },
];
const formats = {
  DER: [createERS, renewERS, verifyERS, verifyERSPreservation],
  XML: [createXMLERS, renewXMLERS, verifyXMLERS, verifyXMLERSPreservation],
};
const policyFor = (tsa, at = T + 300) => ({
  at,
  dataValidUntil: LONG,
  hashValidUntil: { [p.OID.sha512]: LONG, [p.OID.sha256]: LONG },
  resolveTimestamp: () => ({ ...tsa.trust, validUntil: LONG, status: tsa.status }),
});
for (const [format, [create, renew, verify, preserve]] of Object.entries(formats))
  test(`${format} evidence records say which timestamp carries records`, async () => {
    const tsa = authority({ at: T });
    const build = async (where) => {
      const issue = (i) => tsa.tsa(LAYERS[i].at, where[i]);
      let record = await create(data, { tsa: issue(0) });
      record = await renew(record, data, { tsa: issue(1) });
      record = await renew(record, data, { tsa: issue(2), hashRenewal: true });
      return renew(record, data, { tsa: issue(3) });
    };
    const plain = await build({});
    const reference = [
      verify(plain, data, { ...tsa.trust, at: T + 300 }),
      preserve(plain, data, policyFor(tsa)),
    ];
    assertQueries(tsa, undefined);
    assert.equal(marked(reference), false);
    for (const where of [
      { 0: MIXED },
      { 1: MIXED },
      { 2: MIXED },
      { 3: MIXED },
      { 0: MIXED, 2: MIXED, 3: MIXED },
    ]) {
      const record = await build(where),
        list = Object.keys(where).map((i) => ({
          chain: LAYERS[i].chain,
          timestamp: LAYERS[i].timestamp,
          ...MIXED_COUNTS,
        })),
        results = [
          verify(record, data, { ...tsa.trust, at: T + 300 }),
          preserve(record, data, policyFor(tsa)),
        ];
      for (const result of results) assert.deepEqual(result.unevaluatedRevocation, list);
      assert.equal(results[1].overall, reference[1].overall);
      assertQueries(tsa, RECORDS);
    }
  });

test('a value that is not an object, raised after a marked timestamp, stays as it is', async () => {
  const tsa = authority({ at: T });
  for (const [format, [create, renew, , preserve]] of Object.entries(formats)) {
    const record = await renew(await create(data, { tsa: tsa.tsa(T, MIXED) }), data, {
        tsa: tsa.tsa(T + 100),
      }),
      policy = policyFor(tsa);
    for (const raised of ['no trust for this token', 7, null, undefined, Symbol.for('raised')]) {
      let calls = 0;
      const resolveTimestamp = () => {
        if (calls++) throw raised;
        return policy.resolveTimestamp();
      };
      let caught = 'nothing raised';
      try {
        preserve(record, data, { ...policy, resolveTimestamp });
      } catch (error) {
        caught = error;
      }
      assert.equal(caught, raised, `${format} ${String(raised)}`);
      assert.equal(calls, 2);
    }
  }
});

test('the original proof of an evidence record lists its marked timestamps', async () => {
  const tsa = authority({ at: T }),
    record = await createERS(data, { tsa: tsa.tsa(T, MIXED) }),
    result = verifyERSOriginalProof(record, data, policyFor(tsa));
  assert.deepEqual(result.unevaluatedRevocation, [{ chain: 0, timestamp: 0, ...MIXED_COUNTS }]);
  assertQueries(tsa, RECORDS);
  const plain = await createERS(data, { tsa: tsa.tsa(T) });
  assert.equal(marked(verifyERSOriginalProof(plain, data, policyFor(tsa))), false);
});

test('verifyClassicalCMS marks its signature timestamp and its evidence record', async () => {
  const signerRoot = c.generate('ml-dsa-87'),
    signer = c.generate('ml-dsa-65'),
    certificate = p.issueCertificate(
      {
        publicKey: signer.publicKey,
        serial: 31,
        issuer: p.name('Synthetic signer root'),
        subject: p.name('Synthetic signer'),
        profileID: 'CERTCONCORD-SERVICE-SIGN-v1',
        notBefore: T - 600,
        notAfter: LONG,
      },
      signerRoot.privateKey,
    ),
    parsed = p.parseCertificate(certificate),
    signed = c.set(
      p.attribute(p.OID.contentType, c.oid(p.OID.data)),
      p.attribute(p.OID.messageDigest, c.octet(c.sha512(data))),
      p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
    ),
    signature = cryptoSign(null, signed, signer.privateKey),
    cms = c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(1),
          c.set(p.algID(p.OID.sha512)),
          c.seq(c.oid(p.OID.data)),
          c.der(0xa0, certificate),
          c.set(
            c.seq(
              c.integer(1),
              c.seq(parsed.issuer, c.integer(parsed.serial)),
              p.algID(p.OID.sha512),
              c.der(0xa0, c.parseDER(signed).value),
              c.seq(c.oid('2.16.840.1.101.3.4.3.18')),
              c.octet(signature),
            ),
          ),
        ),
      ),
    );
  const tsa = authority({ at: T }),
    verify = async (timestampRecords, archiveRecords) => {
      const token = await tsa.tsa(T, timestampRecords)(c.sha512(signature), p.OID.sha512);
      return verifyClassicalCMS(cms, {
        content: data,
        certificate,
        at: T + 300,
        signatureTimestamp: { token, trust: { ...tsa.trust, status: tsa.status } },
        evidenceRecord: {
          record: await createERS(cms, { tsa: tsa.tsa(T + 10, archiveRecords) }),
          policy: policyFor(tsa),
        },
      });
    };
  const plain = await verify();
  assert.equal(marked(plain), false);
  assertQueries(tsa, undefined);
  const stamped = await verify(MIXED);
  assert.deepEqual(stamped.timestampUnevaluatedRevocation, MIXED_COUNTS);
  assert.equal(Object.hasOwn(stamped.preservation, 'unevaluatedRevocation'), false);
  assert.deepEqual(withoutMark(stamped), plain);
  assertQueries(tsa, RECORDS);
  const archived = await verify(undefined, MIXED);
  assert.equal(Object.hasOwn(archived, 'timestampUnevaluatedRevocation'), false);
  assert.deepEqual(archived.preservation.unevaluatedRevocation, [
    { chain: 0, timestamp: 0, ...MIXED_COUNTS },
  ]);
  assertQueries(tsa, RECORDS);
});

/** The appointment of the document timestamp authority, in front of the package's own resolver. */
function appoint(base, trustDomainID, certificate) {
  const own = createAuthorityResolver({
    trustDomainID,
    authorities: [
      {
        mode: 'CERTIFICATE',
        certificate,
        roles: ['TIMESTAMP_AUTHORITY'],
        scopes: [{ trustDomainID }],
        knownAt: T,
        validFrom: T - 600,
        validUntil: LONG,
        status: {
          authorityID: c.keyID(p.parseCertificate(certificate).publicKey),
          trustDomainID,
          scope: 'AUTHORITY',
          status: 'GOOD',
          publishedAt: T,
          nextUpdate: T + 3600,
        },
      },
    ],
  });
  return (query) => (query.role === 'TIMESTAMP_AUTHORITY' ? own(query) : base(query));
}
const packages = {
  CMS: [runDemo, verifySignaturePackage],
  MDOC: [runFoundationDemo, verifyMdocSignaturePackage],
};
for (const [format, [run, direct]] of Object.entries(packages))
  test(`${format} document packages mark the document timestamp and the evidence record`, async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: T * 1000 });
    let ran = false;
    await run({
      trustedTime: true,
      activationMode: 'HUMAN_WEBAUTHN',
      onComplete: async (r) => {
        const tsa = authority({ at: T + 10 }),
          archive = authority({ at: T + 11 }),
          imprint = documentTimestampImprint(format, r.bundle.objects),
          authorityResolver = appoint(
            r.trust.authorityResolver,
            r.trust.trustDomainID,
            tsa.certificate,
          ),
          trustAt = (knowledgeTime) => ({
            ...r.trust,
            knowledgeTime,
            timestamp: { ...tsa.trust, status: tsa.status },
            authorityResolver,
          }),
          bundleWith = (records) => {
            tsa.at = T + 10;
            const token = tsa.issue(imprint, { records });
            return createEvidencePackage(
              r.bundle.plan.profile,
              r.bundle.objects.map((leaf) =>
                leaf.type === 'DocumentTimestamp' ? evidenceLeaf(leaf.type, token) : leaf,
              ),
            );
          },
          plain = direct(bundleWith(), trustAt(T + 20));
        assert.equal(marked(plain), false);
        assertQueries(tsa, undefined);
        const bundle = bundleWith(MIXED),
          result = direct(bundle, trustAt(T + 20));
        assert.deepEqual(result.timestampUnevaluatedRevocation, MIXED_COUNTS);
        assertQueries(tsa, RECORDS);
        const sdk = createVerifier({ format, trust: trustAt(T + 20) }).verify(c.dcbor(bundle));
        assert.equal(sdk.overall, 'VALID');
        assert.deepEqual(sdk.timestampUnevaluatedRevocation, MIXED_COUNTS);
        assertQueries(tsa, RECORDS);

        // A result object that is not VALID keeps the mark, and is otherwise what it was.
        const evaluate = (value) =>
          createVerifier({ format, trust: trustAt(T + 20) }).verify(c.dcbor(value));
        const both = (change, overall, expected) => {
          const [without, withRecords] = [undefined, MIXED].map((records) =>
            evaluate(change(bundleWith(records))),
          );
          assert.equal(without.overall, overall, JSON.stringify(without));
          assert.equal(marked(without), false);
          assert.deepEqual(withRecords.timestampUnevaluatedRevocation, expected);
          assert.deepEqual(withoutMark(withRecords), withoutMark(without));
          tsa.queries.length = 0;
        };
        const incomplete = (value) => ({
          ...value,
          objects: value.objects.filter((leaf) => leaf.type !== 'OperationPermit'),
        });
        for (const [fault, overall] of Object.values(shortfalls)) {
          Object.assign(tsa, fault);
          both((value) => value, overall, MIXED_COUNTS);
          Object.assign(tsa, sound);
        }
        both(incomplete, 'INDETERMINATE', MIXED_COUNTS);
        tsa.digest = p.OID.sha256;
        both(incomplete, 'UNSUPPORTED', MIXED_COUNTS);
        tsa.digest = p.OID.sha512;
        // A token that is itself INVALID, here for other data, has no mark.
        const foreign = (value) =>
          createEvidencePackage(
            value.plan.profile,
            value.objects.map((leaf) =>
              leaf.type === 'DocumentTimestamp'
                ? evidenceLeaf(
                    leaf.type,
                    carry(
                      tsa.issue(c.sha512(imprint)),
                      carriedRevocationRecords(leaf.payload) && MIXED,
                    ),
                  )
                : leaf,
            ),
          );
        both(foreign, 'INVALID', undefined);

        // The preserved document: the package, its evidence record and, for CMS, a separate
        // evidence record over the original status.
        const statusProof = async (originalBytes, records, at = T + 11) => {
          const context = originalStatusContext(format, originalBytes, trustAt(T + 20)),
            signer = p.parseCertificate(context.certificate);
          return {
            evidenceRecord: await createERS(context.cms, { tsa: archive.tsa(at, records) }),
            preservationPolicy: policyFor(archive),
            protectionTrust: {
              keyDeadlines: { [c.keyID(signer.publicKey).toString('hex')]: LONG },
              algorithmDeadlines: {
                [c.ALG[signer.publicKey.asymmetricKeyType].oid]: LONG,
                [signer.algorithm]: LONG,
              },
              hashDeadlines: { [p.OID.sha512]: LONG, [p.OID.sha256]: LONG },
            },
          };
        };
        const preserved = async (
          documentRecords,
          archiveRecords,
          statusRecords,
          { overall = 'VALID', statusAt, evidenceRecord } = {},
        ) => {
          const originalBytes = c.dcbor(bundleWith(documentRecords)),
            result = verifyPreservedDocument({
              format,
              originalBytes,
              currentBytes: originalBytes,
              evidenceRecord: evidenceRecord
                ? await evidenceRecord(originalBytes)
                : await createERS(originalBytes, { tsa: archive.tsa(T + 12, archiveRecords) }),
              preservationPolicy: policyFor(archive),
              ...(format === 'CMS'
                ? { originalStatusProof: await statusProof(originalBytes, statusRecords, statusAt) }
                : {}),
              historicalTrust: trustAt(T + 12),
              currentTrust: trustAt(T + 20),
              authorityResolver,
              historicalKnowledgeTime: T + 12,
              currentKnowledgeTime: T + 20,
            });
          assert.equal(result.overall, overall, JSON.stringify(result));
          return result;
        };
        const list = [{ chain: 0, timestamp: 0, ...MIXED_COUNTS }];
        assert.equal(marked(await preserved()), false);
        assertQueries(tsa, undefined);
        assertQueries(archive, undefined);
        const stamped = await preserved(MIXED);
        assert.deepEqual(
          stamped.historicalAuthorization.timestampUnevaluatedRevocation,
          MIXED_COUNTS,
        );
        assert.deepEqual(stamped.currentAdmissibility.timestampUnevaluatedRevocation, MIXED_COUNTS);
        assertQueries(tsa, RECORDS);
        assertQueries(archive, undefined);
        const archived = await preserved(undefined, MIXED);
        assert.deepEqual(archived.preservation.unevaluatedRevocation, list);
        assert.deepEqual(archived.originalProof.unevaluatedRevocation, list);
        assert.equal(marked(archived.originalStatusProof ?? {}), false);
        assertQueries(tsa, undefined);
        assertQueries(archive, RECORDS);
        if (format === 'CMS') {
          const status = await preserved(undefined, undefined, MIXED);
          assert.deepEqual(status.originalStatusProof.unevaluatedRevocation, list);
          assert.equal(marked(status.preservation), false);
          assertQueries(tsa, undefined);
          assertQueries(archive, RECORDS);
          // One proof is later than H, the other earlier than the status that it is for.
          for (const [statusAt, overall, reason] of [
            [T + 15, 'INDETERMINATE', 'ORIGINAL_STATUS_PROOF_NOT_YET_VISIBLE'],
            [T - 100, 'INVALID', 'ORIGINAL_STATUS_PROOF_TIME'],
          ]) {
            const { originalStatusProof } = await preserved(undefined, undefined, MIXED, {
              overall,
              statusAt,
            });
            assert.deepEqual(originalStatusProof, {
              overall,
              reason,
              unevaluatedRevocation: list,
            });
          }
        }
        // Two archive timestamps. The checks stop at a token with a wrong signature, and nothing
        // after it is read for the mark.
        const damaged = (issue) => async (imprint, hashOID) => {
          const token = await issue(imprint, hashOID);
          token[token.length - 1] ^= 1;
          return token;
        };
        const renewed = (first, second) => async (originalBytes) =>
          renewERS(await createERS(originalBytes, { tsa: first }), originalBytes, { tsa: second });
        const early = (records) => archive.tsa(T + 12, records),
          late = (records) => archive.tsa(T + 14, records);
        for (const [first, second, overall, expected] of [
          [early(), late(MIXED), 'VALID', [{ chain: 0, timestamp: 1, ...MIXED_COUNTS }]],
          [early(MIXED), damaged(late(MIXED)), 'INVALID', list],
          [damaged(early()), late(MIXED), 'INVALID', undefined],
        ]) {
          const { preservation } = await preserved(undefined, undefined, undefined, {
            overall,
            evidenceRecord: renewed(first, second),
          });
          assert.equal(preservation.overall, overall, JSON.stringify(preservation));
          assert.deepEqual(preservation.unevaluatedRevocation, expected);
        }
        for (const [fault, overall] of Object.values(shortfalls)) {
          Object.assign(archive, fault);
          const result = await preserved(undefined, MIXED, MIXED, { overall });
          for (const part of [
            result.preservation,
            result.originalProof,
            ...(format === 'CMS' ? [result.originalStatusProof] : []),
          ]) {
            assert.equal(part.overall, overall, JSON.stringify(part));
            assert.deepEqual(part.unevaluatedRevocation, list);
          }
          for (const part of [
            result.historicalBytesVisibility,
            result.historicalAuthorization,
            result.currentAdmissibility,
          ])
            assert.equal(marked(part), false);
          Object.assign(archive, sound);
          // The document timestamp in the preserved bytes, in both document results.
          Object.assign(tsa, fault);
          const document = await preserved(MIXED, undefined, undefined, { overall });
          for (const part of [document.historicalAuthorization, document.currentAdmissibility]) {
            assert.equal(part.overall, overall, JSON.stringify(part));
            assert.deepEqual(part.timestampUnevaluatedRevocation, MIXED_COUNTS);
          }
          Object.assign(tsa, sound);
        }
        ran = true;
      },
    });
    assert(ran);
  });

test('organization history names the place of every marked timestamp', async (t) => {
  const f = await createIndependentOrganizationHistoryFixture();
  t.after(() => f.close());
  const tsa = authority({ at: f.P, notAfter: f.end }),
    preservationPolicy = {
      ...f.options.preservationPolicy,
      dataValidUntil: f.end,
      hashValidUntil: { [p.OID.sha512]: f.end, [p.OID.sha256]: f.end },
      resolveTimestamp: () => ({ ...tsa.trust, validUntil: f.end, status: tsa.status }),
    };
  const preserve = (bytes, at, records) => createERS(bytes, { tsa: tsa.tsa(at, records) });
  const verify = async ({
    record,
    organization = [],
    certificate = [],
    policy = preservationPolicy,
    overall = 'VALID',
  } = {}) => {
    const statusMaterial = f.originalStatusMembers.map((member) => f.organizationStatus(member)),
      certificateStatusMaterial = [
        f.certificateStatus(),
        f.certificateStatus({ publishedAt: f.K }),
      ];
    for (const [list, wanted] of [
      [statusMaterial, organization],
      [certificateStatusMaterial, certificate],
    ])
      for (const [index, records] of wanted)
        list[index].evidenceRecord = await preserve(list[index].cms, f.K, records);
    const result = createOrganizationHistoryVerifier({
      ...f.options,
      preservationPolicy: policy,
      readKnowledge: () => ({ knowledgeTime: f.K, statusMaterial, certificateStatusMaterial }),
    }).verify({
      originalBytes: f.originalBytes,
      evidenceRecord: await preserve(f.originalBytes, f.P, record),
    });
    assert.equal(result.overall, overall, JSON.stringify(result));
    return result;
  };
  const place = { chain: 0, timestamp: 0 };
  const plain = await verify({ organization: [[0]], certificate: [[0], [1]] });
  assert.equal(marked(plain), false);
  assertQueries(tsa, undefined);
  assert.deepEqual((await verify({ record: MIXED })).unevaluatedRevocation, [
    { evidence: 'EVIDENCE_RECORD', ...place, ...MIXED_COUNTS },
  ]);
  assertQueries(tsa, RECORDS);
  // The first timestamp still names its records when the evidence record no longer holds.
  const ended = await verify({
    record: MIXED,
    policy: { ...preservationPolicy, hashValidUntil: { [p.OID.sha512]: f.P + 1 } },
    overall: 'INVALID',
  });
  assert.equal(ended.preservation.overall, 'INVALID');
  assert.deepEqual(ended.unevaluatedRevocation, [
    { evidence: 'EVIDENCE_RECORD', ...place, ...MIXED_COUNTS },
  ]);
  const all = await verify({
    record: ONE,
    organization: [
      [0, ONE],
      [1, MIXED],
    ],
    certificate: [[0], [1, MIXED]],
  });
  assert.deepEqual(all.unevaluatedRevocation, [
    { evidence: 'EVIDENCE_RECORD', ...place, ...ONE_COUNTS },
    { evidence: 'CERTIFICATE_STATUS', index: 1, ...place, ...MIXED_COUNTS },
    { evidence: 'ORGANIZATION_STATUS', index: 0, ...place, ...ONE_COUNTS },
    { evidence: 'ORGANIZATION_STATUS', index: 1, ...place, ...MIXED_COUNTS },
  ]);
  assert.deepEqual(withoutMark(all).checks.length, plain.checks.length);
  // Every place is still named when the status of the TSA at K leaves each record short of VALID.
  for (const overall of ['INDETERMINATE', 'UNSUPPORTED', 'INVALID']) {
    tsa.answer = ({ knowledgeTime }) => knowledgeTime !== f.K || unknown(overall);
    const result = await verify({
      record: ONE,
      organization: [
        [0, ONE],
        [1, MIXED],
      ],
      certificate: [[0], [1, MIXED]],
      overall,
    });
    assert.deepEqual(result.unevaluatedRevocation, all.unevaluatedRevocation);
    assert.equal(result.preservation.overall, overall);
    assert.deepEqual(result.preservation.unevaluatedRevocation, [{ ...place, ...ONE_COUNTS }]);
  }
  // A record whose first timestamp already falls short at its own time.
  for (const [fault, overall] of Object.values(shortfalls)) {
    Object.assign(tsa, sound, fault);
    assert.deepEqual((await verify({ record: MIXED, overall })).unevaluatedRevocation, [
      { evidence: 'EVIDENCE_RECORD', ...place, ...MIXED_COUNTS },
    ]);
  }
  Object.assign(tsa, sound);
  // Without knowledge there is no preservation result. The original proof still names the token,
  // also when it falls short itself.
  for (const [fault, overall] of [[{}, 'INDETERMINATE'], ...Object.values(shortfalls)]) {
    Object.assign(tsa, sound, fault);
    const blind = createOrganizationHistoryVerifier({
      ...f.options,
      preservationPolicy,
      readKnowledge: () => {
        throw Error('unavailable');
      },
    }).verify({
      originalBytes: f.originalBytes,
      evidenceRecord: await preserve(f.originalBytes, f.P, MIXED),
    });
    assert.notEqual(blind.overall, 'VALID');
    if (overall === 'INVALID') assert.equal(blind.overall, overall);
    assert.deepEqual(blind.unevaluatedRevocation, [
      { evidence: 'EVIDENCE_RECORD', ...place, ...MIXED_COUNTS },
    ]);
  }
  Object.assign(tsa, sound);
});

test('an organization history source marks the publication tokens of its authority history', async (t) => {
  const f = await createIndependentOrganizationHistoryFixture();
  t.after(() => f.close());
  const tsa = authority({ at: f.A - 30, notAfter: f.end }),
    { publication } = f.publicSourceConfiguration.retainedAuthorities,
    appointment = createAuthorityResolver({
      trustDomainID: f.trust.trustDomainID,
      authorities: f.publicationAppointment.authorities.map((entry) => ({
        ...entry,
        certificate: tsa.certificate,
        status: {
          ...entry.status,
          authorityID: c.keyID(p.parseCertificate(tsa.certificate).publicKey),
        },
      })),
    });
  publication.timestampAuthorities = [
    {
      certificate: tsa.certificate,
      issuerPublicKeyDER: c.spki(tsa.trust.issuerKey),
      policy: tsa.trust.policy,
      validFrom: f.A - 60,
      validUntil: f.end,
      knowledgeValidUntil: f.end,
      signatureProfile: 'EXTERNAL-RFC3161',
      trustedIssuerName: tsa.trust.trustedIssuerName,
    },
  ];
  let current;
  const historyWith = (records) =>
    f.history.map((entry, index) => {
      tsa.at = entry.manifest.issuedAt;
      return {
        manifest: c.dcbor(entry.manifest),
        signatures: entry.signatures,
        publicationProof: tsa.issue(manifestPublicationImprint(entry), { records: records[index] }),
      };
    });
  const source = (options) =>
    createOrganizationHistorySource({
      configuration: f.publicSourceConfiguration,
      readKnowledge: () => ({ ...f.knowledge, authorityHistory: current }),
      publicationAuthorityResolver: appointment,
      ...options,
    });
  const verifyOnce = (records, overall = 'VALID', options) => {
    current = historyWith(records);
    const own = source(options);
    try {
      const result = createOrganizationHistoryVerifier({ source: own }).verify(f.input);
      assert.equal(result.overall, overall, JSON.stringify(result));
      return result;
    } finally {
      own.close();
    }
  };
  const plain = verifyOnce([]);
  assert.equal(marked(plain), false);
  for (const [records, expected] of [
    [[undefined, ONE], [{ evidence: 'AUTHORITY_HISTORY', serial: 1, ...ONE_COUNTS }]],
    [
      [ONE, MIXED],
      [
        { evidence: 'AUTHORITY_HISTORY', serial: 0, ...ONE_COUNTS },
        { evidence: 'AUTHORITY_HISTORY', serial: 1, ...MIXED_COUNTS },
      ],
    ],
  ])
    assert.deepEqual(verifyOnce(records).unevaluatedRevocation, expected);
  // Two verifications of one source report the same; nothing is left over from an earlier one.
  current = historyWith([MIXED]);
  const shared = source();
  try {
    const verifier = createOrganizationHistoryVerifier({ source: shared }),
      first = verifier.verify(f.input);
    assert.equal(first.unevaluatedRevocation.length, 1);
    assert.deepEqual(verifier.verify(f.input), first);
    current = historyWith([]);
    assert.equal(marked(verifier.verify(f.input)), false);
  } finally {
    shared.close();
  }
  const directory = mkdtempSync(join(tmpdir(), 'unevaluated-revocation-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  // A publication token that leaves the history short of VALID is named as well, by both sources.
  for (const [name, [fault, overall]] of Object.entries(shortfalls).slice(3))
    for (const options of [{}, { databasePath: join(directory, name + '.sqlite') }]) {
      Object.assign(tsa, fault);
      assert.deepEqual(verifyOnce([MIXED], overall, options).unevaluatedRevocation, [
        { evidence: 'AUTHORITY_HISTORY', serial: 0, ...MIXED_COUNTS },
      ]);
      Object.assign(tsa, sound);
    }
  // Nothing is left over from a verification that a durable source did not commit.
  const [fault, short] = Object.values(shortfalls)[3],
    interrupted = source({ databasePath: join(directory, 'interrupted.sqlite') });
  try {
    const verifier = createOrganizationHistoryVerifier({ source: interrupted });
    Object.assign(tsa, fault);
    current = historyWith([MIXED]);
    const refused = verifier.verify(f.input);
    assert.equal(refused.overall, short);
    assert.equal(refused.unevaluatedRevocation.length, 1);
    Object.assign(tsa, sound);
    current = historyWith([]);
    const next = verifier.verify(f.input);
    assert.equal(next.overall, 'VALID', JSON.stringify(next));
    assert.equal(marked(next), false);
  } finally {
    interrupted.close();
  }
  // A preserved status is named once. A durable source verifies it twice in one verification.
  const renewal = authority({ at: f.K, identity: f.renewalTSA }),
    { preservation } = f.publicSourceConfiguration,
    status = f.knowledge.certificateStatusMaterial[0];
  preservation.timestampAuthorities[1] = {
    ...preservation.timestampAuthorities[1],
    signatureProfile: 'EXTERNAL-RFC3161',
    trustedIssuerName: renewal.trust.trustedIssuerName,
  };
  status.evidenceRecord = await createERS(status.cms, { tsa: renewal.tsa(f.K, MIXED) });
  for (const options of [{}, { databasePath: join(directory, 'status.sqlite') }])
    assert.deepEqual(verifyOnce([], 'VALID', options).unevaluatedRevocation, [
      {
        evidence: 'CERTIFICATE_STATUS',
        index: 0,
        chain: 0,
        timestamp: 0,
        ...MIXED_COUNTS,
      },
    ]);
  delete status.evidenceRecord;
  // A durable source verifies its retained knowledge again, also after a restart.
  current = historyWith([MIXED, ONE]);
  for (const verifications of [2, 1]) {
    const durable = source({ databasePath: join(directory, 'history.sqlite') });
    try {
      const verifier = createOrganizationHistoryVerifier({ source: durable });
      for (let i = 0; i < verifications; i++) {
        const result = verifier.verify(f.input);
        assert.equal(result.overall, 'VALID', JSON.stringify(result));
        assert.equal(result.knowledgeReceipt.state, 'COMMITTED');
        assert.deepEqual(result.unevaluatedRevocation, [
          { evidence: 'AUTHORITY_HISTORY', serial: 0, ...MIXED_COUNTS },
          { evidence: 'AUTHORITY_HISTORY', serial: 1, ...ONE_COUNTS },
        ]);
      }
    } finally {
      durable.close();
    }
  }
  // The retained tokens are named too when their authority is no longer admitted.
  const unresolved = verifyOnce([], 'INDETERMINATE', {
    databasePath: join(directory, 'history.sqlite'),
    publicationAuthorityResolver: () => unknown('INDETERMINATE'),
  });
  assert.deepEqual(unresolved.unevaluatedRevocation, [
    { evidence: 'AUTHORITY_HISTORY', serial: 0, ...MIXED_COUNTS },
  ]);
});

test('an archive renewal keeps the mark of the token that completed it', async (t) => {
  const run = async (records, { lost = false } = {}) => {
    const journal = new Journal();
    t.after(() => journal.close());
    const tsa = authority({ at: T }),
      dataHash = c.sha512(data),
      store = new ArchivePublicationStore(journal, {
        validatePublication: () => ({ overall: 'VALID' }),
      }),
      request = {
        operationID: c.random(),
        archiveID: 'document',
        previousHash: null,
        timestampRequest: timestampRequest(dataHash, { policy: tsa.trust.policy, nonce: 9n }).der,
        protectionDeadline: T + 100,
      },
      trustDomainID = c.random(),
      token = tsa.issue(dataHash, { nonce: 9n, records }),
      coordinator = new ArchiveRenewalCoordinator({
        journal,
        store,
        clock: () => T + 1,
        timestampTrust: {
          ...tsa.trust,
          trustDomainID,
          authorityResolver: appoint(undefined, trustDomainID, tsa.certificate),
        },
        requestTimestamp: async () => {
          if (lost) throw Error('response lost');
          return token;
        },
        buildPublication: (saved, evidenceRecord) => ({
          archiveID: saved.archiveID,
          previousHash: saved.previousHash,
          dataHash,
          evidenceRecord,
          history: [],
        }),
      });
    return { coordinator, request, token, store };
  };
  const plain = await run();
  const completed = await plain.coordinator.renew(plain.request);
  assert.equal(marked(completed), false);
  assert.equal(marked(await plain.coordinator.renew(plain.request)), false);
  assert.equal(marked(plain.coordinator.result(plain.request.operationID)), false);

  for (const lost of [false, true]) {
    const { coordinator, request, token, store } = await run(MIXED, { lost });
    let first;
    if (lost) {
      await assert.rejects(coordinator.renew(request), /response lost/);
      assert.equal(marked(coordinator.result(request.operationID)), false);
      first = coordinator.reconcile(request.operationID, token);
    } else first = await coordinator.renew(request);
    assert.deepEqual(first.unevaluatedRevocation, MIXED_COUNTS);
    // A replay without the token, a second reconciliation and the stored result agree.
    for (const again of [
      await coordinator.renew(request),
      coordinator.reconcile(request.operationID, token),
    ]) {
      assert.deepEqual(again.unevaluatedRevocation, MIXED_COUNTS);
      assert.deepEqual(withoutMark(again), withoutMark(first));
    }
    const row = coordinator.result(request.operationID);
    assert.equal(row.status, 'COMPLETED');
    assert.deepEqual(row.unevaluatedRevocation, MIXED_COUNTS);
    // The publication itself has not changed.
    assert.deepEqual(withoutMark(store.read('document')), withoutMark(first));
    assert.deepEqual(withoutMark(c.decodeCBOR(row.result)), withoutMark(first));
    assert.equal(marked([store.read('document'), c.decodeCBOR(row.result)]), false);
  }
});
