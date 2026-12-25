import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, X509Certificate } from 'node:crypto';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { createERS, renewERS } from './archive.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { runDemo } from './demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { createVerifier } from './sdk/index.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { verifyPreservedDocument } from './historical-validation.mjs';
import { selectedTimestampAuthority } from './timestamp-pq-subset-fixtures.mjs';
import { verificationOutcome } from './verification-result.mjs';
import { archivePolicy, loadTrust } from './verify-vectors.mjs';
import { verifyExternalTimestampToken, verifyTimestampToken } from './timestamp.mjs';

// The document timestamp is taken at STAMP and its TSA certificate ends at END. From then on
// the token counts only with a proof that it existed before END.
const START = 1_796_083_200, // one day before the tier A classical signature deadline
  STAMP = START + 10,
  END = START + 40,
  LONG = START + 100000;
const EXPIRED = 'INDETERMINATE DOCUMENT_TIMESTAMP_TSA_EXPIRED_NO_POE',
  CONFIG = 'INVALID DOCUMENT_TIMESTAMP_PROOF_CONFIG',
  MISSING = 'INDETERMINATE ECP_MISSING_OBJECT';
const text = (result) =>
  result.overall === 'VALID' ? 'VALID' : `${result.overall} ${result.reason}`;

const replace = (bundle, type, payload) =>
  createEvidencePackage(
    bundle.plan.profile,
    bundle.objects.map((o) => (o.type === type ? evidenceLeaf(type, payload) : o)),
  );

/** The appointments of the timestamp authorities, in front of the package's own resolver. */
function resolverFor(base, trustDomainID, certificates) {
  const own = createAuthorityResolver({
    trustDomainID,
    authorities: certificates.map((certificate) => {
      const { publicKey } = p.parseCertificate(certificate);
      return {
        mode: 'CERTIFICATE',
        certificate,
        roles: ['TIMESTAMP_AUTHORITY'],
        scopes: [{ trustDomainID }],
        knownAt: START,
        validFrom: START - 600,
        validUntil: LONG,
        status: {
          authorityID: c.keyID(publicKey),
          trustDomainID,
          scope: 'AUTHORITY',
          status: 'GOOD',
          publishedAt: START,
          nextUpdate: START + 3600,
        },
      };
    }),
  });
  return (query) => (query.role === 'TIMESTAMP_AUTHORITY' ? own(query) : base(query));
}

function setup(r, format) {
  const imprint = documentTimestampImprint(format, r.bundle.objects),
    tsa = selectedTimestampAuthority({ at: STAMP, accuracySeconds: 0, notAfter: END }),
    token = tsa.issue(imprint),
    bundle = replace(r.bundle, 'DocumentTimestamp', token),
    direct = format === 'CMS' ? verifySignaturePackage : verifyMdocSignaturePackage,
    trustAt = (knowledgeTime, timestamp = {}, changes = {}) => ({
      ...r.trust,
      knowledgeTime,
      timestamp: { ...tsa.trust, status: () => true, ...timestamp },
      authorityResolver: resolverFor(r.trust.authorityResolver, r.trust.trustDomainID, [
        timestamp.certificate ?? tsa.certificate,
      ]),
      ...changes,
    }),
    verify = (
      knowledgeTime,
      proofOfExistence,
      { changes, selected = bundle, timestamp, refusal } = {},
    ) => {
      const trust = trustAt(
        knowledgeTime,
        { ...timestamp, ...(proofOfExistence === undefined ? {} : { proofOfExistence }) },
        changes,
      );
      let result;
      try {
        direct(selected, trust);
        result = 'VALID';
      } catch (error) {
        result = text(verificationOutcome(error));
      }
      if (refusal) {
        // Configuration: the SDK refuses it when the verifier is created.
        assert.throws(
          () => createVerifier({ format, trust }),
          (error) => (error.code ?? error.message) === refusal,
          refusal,
        );
        return result;
      }
      const sdk = createVerifier({ format, trust }).verify(c.dcbor(selected));
      assert.equal(text(sdk), result);
      if (result === EXPIRED) assert.equal(sdk.dimensions.time.overall, 'INDETERMINATE');
      return result;
    };

  // An evidence record over the original package. `layers` gives the time of each layer and
  // the end of its TSA certificate, then the end of the relying party's reliance and the
  // revocation time where they are given; the bounds are exact.
  const original = c.dcbor(bundle);
  const preserved = async (
    layers,
    { H, K, current = original, historical = {}, now = {}, currentTSA },
  ) => {
    const authorities = [];
    let record;
    for (const [at, notAfter, until = notAfter, revokedAt] of layers) {
      const layer = selectedTimestampAuthority({ at, accuracySeconds: 0, notAfter });
      authorities.push({ ...layer, until, revokedAt });
      const options = { tsa: (value, hashOID) => layer.issue(value, { hashOID }) };
      record = record
        ? await renewERS(record, original, options)
        : await createERS(original, options);
    }
    const resolver = resolverFor(r.trust.authorityResolver, r.trust.trustDomainID, [
      tsa.certificate,
      ...(currentTSA ? [currentTSA.certificate] : []),
    ]);
    const trust = (at, timestamp) => ({
      ...trustAt(at, timestamp),
      authorityResolver: resolver,
    });
    const result = verifyPreservedDocument({
      format,
      originalBytes: original,
      currentBytes: current,
      evidenceRecord: record,
      preservationPolicy: {
        dataValidUntil: LONG,
        hashValidUntil: { [p.OID.sha512]: LONG },
        resolveTimestamp(value) {
          const certificate = p.verifyCMS(value, {
              expectedContentType: p.OID.tstInfo,
            }).certificate,
            layer = authorities.find((item) => c.equal(item.certificate, certificate));
          return (
            layer && {
              ...layer.trust,
              validUntil: layer.until,
              ...(layer.revokedAt === undefined ? {} : { revokedAt: layer.revokedAt }),
              status: () => true,
            }
          );
        },
      },
      historicalTrust: trust(H, historical),
      currentTrust: trust(K, { ...(currentTSA ? currentTSA.trust : {}), ...now }),
      authorityResolver: resolver,
      historicalKnowledgeTime: H,
      currentKnowledgeTime: K,
    });
    return {
      record: text(result.preservation),
      historical: text(result.historicalAuthorization),
      current: text(result.currentAdmissibility),
      overall: result.overall,
    };
  };
  return { tsa, token, imprint, bundle, original, trustAt, verify, preserved };
}

const formats = {
  CMS: (onComplete) => runDemo({ trustedTime: true, activationMode: 'HUMAN_WEBAUTHN', onComplete }),
  MDOC: (onComplete) =>
    runFoundationDemo({ trustedTime: true, activationMode: 'HUMAN_WEBAUTHN', onComplete }),
};
for (const [format, run] of Object.entries(formats)) {
  const cases = (name, body) =>
    test(`${format}: ${name}`, async (t) => {
      t.mock.timers.enable({ apis: ['Date'], now: START * 1000 });
      let ran = false;
      await run(async (r) => {
        await body(setup(r, format), r);
        ran = true;
      });
      assert(ran);
    });

  cases('a document timestamp ends with its TSA certificate', ({ verify, token }) => {
    for (const [at, expected] of [
      [END - 1, 'VALID'],
      [END, EXPIRED],
      [END + 5, EXPIRED],
    ])
      assert.equal(verify(at), expected, String(at));
    // The relying party's own proof for exactly this token.
    const proof = (upperBound, bytes = token) => ({ token: bytes, upperBound });
    const other = Buffer.from(token);
    other[other.length - 1] ^= 1;
    for (const [label, value, expected] of [
      ['one second before the end', proof(END - 1), 'VALID'],
      ['a fraction before the end', proof(END - 0.001), 'VALID'],
      ['at the end', proof(END), EXPIRED],
      ['after the end', proof(END + 1), EXPIRED],
      ['at the time of the token', proof(STAMP), 'VALID'],
      ['before the token itself', proof(STAMP - 1), EXPIRED],
      ['another token', proof(END - 1, other), EXPIRED],
    ])
      assert.equal(verify(END + 5, value), expected, label);
  });

  cases('every other result comes before the end of the TSA certificate', (f, r) => {
    const { verify, tsa } = f;
    const decide = (role, overall, reason) => ({
      changes: {
        authorityResolver: (query) =>
          query.role === role ? { overall, reason } : resolverForAll(r)(query),
      },
    });
    const at = END + 5;
    // The same operation without its activation evidence, under a token of its own.
    const objects = f.bundle.objects.filter(
        ({ type }) => type !== 'ActivationEvidence' && type !== 'DocumentTimestamp',
      ),
      timestamp = f.bundle.objects.find(({ type }) => type === 'DocumentTimestamp'),
      incomplete = [...objects, timestamp],
      unactivated = replace(
        createEvidencePackage(f.bundle.plan.profile, incomplete),
        'DocumentTimestamp',
        tsa.issue(documentTimestampImprint(format, incomplete)),
      );
    assert.equal(verify(END - 1, undefined, { selected: unactivated }), MISSING);
    for (const [label, options, expected] of [
      ['missing activation evidence', { selected: unactivated }, MISSING],
      [
        'revoked timestamp authority',
        { timestamp: { status: () => ({ overall: 'INVALID', reason: 'TSA_REVOKED' }) } },
        'INVALID TSA_REVOKED',
      ],
      [
        'revoked permit authority',
        decide('PERMIT_AUTHORITY', 'INVALID', 'AUTHORITY_REVOKED'),
        'INVALID AUTHORITY_REVOKED',
      ],
      [
        'unsupported permit authority',
        decide('PERMIT_AUTHORITY', 'UNSUPPORTED', 'AUTHORITY_UNSUPPORTED'),
        'UNSUPPORTED AUTHORITY_UNSUPPORTED',
      ],
      [
        'unknown permit authority',
        decide('PERMIT_AUTHORITY', 'INDETERMINATE', 'AUTHORITY_MISSING'),
        'INDETERMINATE AUTHORITY_MISSING',
      ],
      [
        'classical deadline',
        { changes: { classicalDeadlines: { 'ecdsa-p256': START } } },
        'INDETERMINATE CLASSICAL_DEADLINE_NO_POE',
      ],
    ])
      assert.equal(verify(at, undefined, options), expected, label);
  });

  cases(
    'a malformed proof of the relying party is refused before any evidence',
    ({ verify, token }) => {
      const accessor = { token };
      Object.defineProperty(accessor, 'upperBound', { get: () => END - 1, enumerable: true });
      const hidden = { token };
      Object.defineProperty(hidden, 'upperBound', { value: END - 1, enumerable: false });
      // The SDK's own trust snapshot refuses four shapes before the proof is read.
      const code = 'DOCUMENT_TIMESTAMP_PROOF_CONFIG';
      for (const [label, value, refusal = code] of [
        ['null', null],
        ['array', [token, END - 1]],
        ['number', END - 1],
        ['proxy', new Proxy({ token, upperBound: END - 1 }, {}), 'SDK_TRUST_PROXY'],
        ['no token', { upperBound: END - 1 }],
        ['no bound', { token }],
        ['unknown member', { token, upperBound: END - 1, source: 'archive' }],
        ['symbol member', { token, upperBound: END - 1, [Symbol('source')]: 1 }],
        ['accessor', accessor, 'SDK_TRUST_ACCESSOR'],
        ['other prototype', Object.create({ token, upperBound: END - 1 }), 'SDK_TRUST_OBJECT_TYPE'],
        ['hidden member', hidden, 'SDK_TRUST_NON_ENUMERABLE'],
        ['text token', { token: token.toString('hex'), upperBound: END - 1 }],
        ['empty token', { token: Buffer.alloc(0), upperBound: END - 1 }],
        ['text bound', { token, upperBound: String(END - 1) }],
        ['bigint bound', { token, upperBound: BigInt(END - 1) }],
        ['negative bound', { token, upperBound: -1 }],
        ['NaN bound', { token, upperBound: NaN }],
        ['infinite bound', { token, upperBound: Infinity }],
      ])
        // Also while the proof is not needed.
        for (const at of [END - 1, END + 5])
          assert.equal(verify(at, value, { refusal }), CONFIG, label);
    },
  );

  cases('the evidence record carries the token past the end of its TSA certificate', async (f) => {
    const times = { H: END + 5, K: END + 20 };
    const all = (value) => ({ historical: value, current: value });
    for (const [label, layers, expected] of [
      [
        'one layer that has not ended',
        [[START + 30, LONG]],
        { record: 'VALID', ...all('VALID'), overall: 'VALID' },
      ],
      [
        'one second before the end',
        [[END - 1, LONG]],
        { record: 'VALID', ...all('VALID'), overall: 'VALID' },
      ],
      ['at the end', [[END, LONG]], { record: 'VALID', ...all(EXPIRED), overall: 'INDETERMINATE' }],
      [
        'the first layer ended by H and was renewed in time',
        [
          [START + 30, END + 3],
          [END + 1, LONG],
        ],
        { record: 'VALID', ...all('VALID'), overall: 'VALID' },
      ],
      [
        'renewed too late after H, the first layer still counts at H',
        [
          [START + 30, END + 6],
          [END + 10, LONG],
        ],
        { record: 'INVALID', historical: 'VALID', current: EXPIRED, overall: 'INVALID' },
      ],
      [
        'the relying party ends its reliance on the first layer at H',
        [
          [START + 30, LONG, END + 5],
          [END + 10, LONG],
        ],
        { record: 'INVALID', ...all(EXPIRED), overall: 'INVALID' },
      ],
      [
        'the certificate of the first layer ends at H, before the reliance on it',
        [
          [START + 30, END + 5, LONG],
          [END + 10, LONG],
        ],
        { record: 'INVALID', ...all(EXPIRED), overall: 'INVALID' },
      ],
      [
        'the first layer is revoked after H and was renewed too late',
        [
          [START + 30, LONG, LONG, END + 6],
          [END + 10, LONG],
        ],
        { record: 'INVALID', historical: 'VALID', current: EXPIRED, overall: 'INVALID' },
      ],
      [
        'the first layer is revoked before H, its certificate and the reliance end later',
        [
          [START + 30, LONG, LONG, END + 2],
          [END + 10, LONG],
        ],
        { record: 'INVALID', ...all(EXPIRED), overall: 'INVALID' },
      ],
      [
        'the first layer is revoked at H and was renewed too late',
        [
          [START + 30, LONG, LONG, END + 5],
          [END + 10, LONG],
        ],
        { record: 'INVALID', ...all(EXPIRED), overall: 'INVALID' },
      ],
      [
        'the first layer ends exactly at H and was renewed too late',
        [
          [START + 30, END + 5],
          [END + 10, LONG],
        ],
        { record: 'INVALID', ...all(EXPIRED), overall: 'INVALID' },
      ],
    ]) {
      const result = await f.preserved(layers, times);
      assert.deepEqual({ ...result, record: result.record.split(' ')[0] }, expected, label);
    }
  });

  cases('the proof of the relying party is used where the record gives none', async (f) => {
    const own = (upperBound, token = f.token) => ({ proofOfExistence: { token, upperBound } }),
      times = { H: END + 5, K: END + 20 },
      late = [[END, LONG]],
      timely = [[START + 30, LONG]],
      run = async (layers, options) => {
        const { historical, current } = await f.preserved(layers, { ...times, ...options });
        return [historical, current];
      };
    // The record is too late for this token: the relying party's own value is passed on.
    assert.deepEqual(await run(late, { historical: own(END - 1), now: own(END - 1) }), [
      'VALID',
      'VALID',
    ]);
    assert.deepEqual(await run(late, { historical: own(END - 1) }), ['VALID', EXPIRED]);
    // The record holds: it is used, whatever the relying party states about the token.
    assert.deepEqual(await run(timely, { historical: own(END + 1), now: own(END + 1) }), [
      'VALID',
      'VALID',
    ]);
    // A malformed value is refused in both cases.
    for (const layers of [late, timely])
      assert.deepEqual(await run(layers, { historical: own(-1), now: own(-1) }), [CONFIG, CONFIG]);
    // A refreshed token is not in the original bytes, so the record says nothing about it.
    const second = selectedTimestampAuthority({
        at: STAMP + 5,
        accuracySeconds: 0,
        notAfter: END + 10,
      }),
      token = second.issue(f.imprint),
      current = c.dcbor(replace(f.bundle, 'DocumentTimestamp', token)),
      refreshed = (options) => run(timely, { current, currentTSA: second, ...options });
    assert.deepEqual(await refreshed({}), ['VALID', EXPIRED]);
    assert.deepEqual(await refreshed({ K: END + 9 }), ['VALID', 'VALID']);
    assert.deepEqual(await refreshed({ now: own(END + 9, token) }), ['VALID', 'VALID']);
  });

  function resolverForAll(r) {
    // The TSA certificates differ per case; every timestamp query of these cases is GOOD.
    return (query) =>
      query.role === 'TIMESTAMP_AUTHORITY'
        ? { overall: 'VALID', reason: 'AUTHORITY_VALID' }
        : r.trust.authorityResolver(query);
  }
}

// The helpers state a token's time. They compare neither end with the time of the caller.
test('the token helpers do not judge the end of the TSA certificate', () => {
  const tsa = selectedTimestampAuthority({ at: STAMP, accuracySeconds: 0, notAfter: END }),
    imprint = c.sha512(Buffer.from('content')),
    token = tsa.issue(imprint),
    trust = {
      ...tsa.trust,
      trustedIssuerName: Buffer.from(p.parseCertificate(tsa.certificate).issuer),
      imprint,
      at: END + 5,
    };
  for (const verify of [verifyTimestampToken, verifyExternalTimestampToken])
    assert.equal(verify(token, trust).poeUpperBound, STAMP);
});

// Saved packages, records and trust inputs. The vectors hold no private keys.
const corpus = JSON.parse(
    readFileSync(new URL('./vectors/document-timestamp-end.json', import.meta.url), 'utf8'),
  ),
  read = (hash) => Buffer.from(corpus.files[hash], 'base64');
const materialize = (value) => {
  if (Array.isArray(value)) return value.map(materialize);
  if (value === null || typeof value !== 'object') return value;
  if (Object.hasOwn(value, '$hex')) return Buffer.from(value.$hex, 'hex');
  if (Object.hasOwn(value, '$file')) return read(value.$file);
  if (Object.hasOwn(value, '$certificate')) return new X509Certificate(read(value.$certificate));
  if (Object.hasOwn(value, '$key')) return c.publicFromDER(read(value.$key));
  return Object.fromEntries(
    Object.entries(value).map(([name, entry]) => [name, materialize(entry)]),
  );
};
const saved = {
  'last-second': { result: 'VALID' },
  end: { result: EXPIRED },
  'own-proof': { result: 'VALID' },
  'own-proof-late': { result: EXPIRED },
  record: ['VALID', 'VALID', 'VALID', 'VALID'],
  'record-renewed': ['VALID', 'VALID', 'VALID', 'VALID'],
  'record-late': ['VALID', EXPIRED, EXPIRED, 'INDETERMINATE'],
  'renewal-late': ['INVALID ERS_RENEWAL_LATE', 'VALID', EXPIRED, 'INVALID'],
  'renewal-late-first-ended': ['INVALID ERS_RENEWAL_LATE', EXPIRED, EXPIRED, 'INVALID'],
};

test('the document timestamp end vectors name their bytes and hold public material only', () => {
  assert.deepEqual(
    corpus.cases.map(({ id }) => id),
    ['cms', 'mdoc'].flatMap((format) => Object.keys(saved).map((id) => `${format}-${id}`)),
  );
  for (const [hash, encoded] of Object.entries(corpus.files)) {
    assert.equal(createHash('sha256').update(read(hash)).digest('hex'), hash);
    assert.equal(read(hash).toString('base64'), encoded);
  }
  const names = [];
  JSON.stringify([corpus.inputs, corpus.cases], (name, value) => (names.push(name), value));
  assert.equal(
    names.some((name) => /private/i.test(name)),
    false,
  );
});

for (const entry of corpus.cases)
  test(`document timestamp end: ${entry.id}`, () => {
    const { format } = entry,
      trust = (knowledgeTime) => {
        const input = materialize(corpus.inputs[format]);
        input.trust.knowledgeTime = knowledgeTime;
        if (entry.proofOfExistence)
          input.trust.timestamp.proofOfExistence = materialize(entry.proofOfExistence);
        return loadTrust({ config: () => input }, entry.id);
      },
      bytes = read(corpus.packages[format]),
      expected = saved[entry.id.slice(format.length + 1)];
    let actual;
    if (entry.knowledgeTime !== undefined) {
      const verifier = createVerifier({ format, trust: trust(entry.knowledgeTime) });
      actual = { result: text(verifier.verify(bytes)) };
      assert.deepEqual(actual, expected);
    } else {
      const { historicalKnowledgeTime, currentKnowledgeTime } = entry,
        currentTrust = trust(currentKnowledgeTime),
        result = verifyPreservedDocument({
          format,
          originalBytes: bytes,
          currentBytes: bytes,
          evidenceRecord: read(entry.evidenceRecord),
          preservationPolicy: archivePolicy(materialize(entry.preservation)),
          historicalTrust: trust(historicalKnowledgeTime),
          currentTrust,
          authorityResolver: currentTrust.authorityResolver,
          historicalKnowledgeTime,
          currentKnowledgeTime,
        });
      actual = {
        preservation: text(result.preservation),
        historicalAuthorization: text(result.historicalAuthorization),
        currentAdmissibility: text(result.currentAdmissibility),
        overall: result.overall,
      };
      assert.deepEqual(Object.values(actual), expected);
    }
    assert.deepEqual(
      Object.fromEntries(
        Object.entries(actual).map(([name, value]) => [name, value.replace(' ', '/')]),
      ),
      entry.expected,
    );
  });
