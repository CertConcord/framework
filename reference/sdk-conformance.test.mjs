import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as nativeSign } from 'node:crypto';
import { registerHooks } from 'node:module';
import {
  dcbor,
  decodeCBOR,
  parseDER,
  seq,
  set,
  der,
  oid,
  now,
  ProtocolError,
  spki,
  equal,
} from './core.mjs';
import { OID } from './pki.mjs';
import { encode, decode, get, embedded, unembed } from './cose.mjs';
import { verifyIssuerSigned } from './mdoc.mjs';
import { SIGNER_DOCTYPE, verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { runDemo } from './demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { runDocumentDemo } from './document-demo.mjs';
import { createVerifier } from './sdk/index.mjs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { CLASSICAL_TIER_DEADLINES } from './classical-deadline.mjs';
import {
  classicalTimestampAuthority,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';
import { readControl, activationContext, issuePermit } from './state.mjs';
import { createSignaturePackage, verifySignaturePackage } from './evidence.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';
import { exampleAssertion } from './example-authenticator.mjs';
import { webauthnActivationEvidence } from './webauthn.mjs';
import { activationEvidenceCommitment, verifyActivationEvidence } from './activation-evidence.mjs';
import { AuthorityError, requireAuthority } from './authority-history.mjs';
import { VerificationError, VerificationEvaluation } from './verification-result.mjs';
import { bindClassicalFixture, fixtureKey } from './classical-fixtures.mjs';

const fixtures = new Map();
async function legacyCMSFixture() {
  const demo = new URL('./demo.mjs?legacy-cms', import.meta.url).href;
  const hook = registerHooks({
    load(url, context, nextLoad) {
      const result = nextLoad(url, context);
      if (url !== demo) return result;
      const original = result.source.toString();
      const source = original.replace(
        'prepared = p.prepareCMS({\n',
        'prepared = p.prepareCMS({\n        includeAlgorithmProtection: false,\n',
      );
      assert.notEqual(source, original);
      return { ...result, source };
    },
  });
  const { runDemo: runLegacyDemo } = await import(demo).finally(() => hook.deregister());
  return runLegacyDemo();
}
function fixture(format, trustedTime = false) {
  const id = `${format}/${trustedTime}`;
  if (!fixtures.has(id)) {
    let issuer, signStatus;
    const run = format === 'CMS' ? runDemo : runFoundationDemo;
    fixtures.set(
      id,
      run({
        activationMode: 'HUMAN_WEBAUTHN',
        trustedTime,
        onComplete: (result) => {
          issuer = result.issuer;
          signStatus = result.signStatus;
        },
      }).then((result) => ({ ...result, issuer, signStatus })),
    );
  }
  return fixtures.get(id);
}
const copy = (value) => decodeCBOR(dcbor(value));
const payload = (bundle, type) => bundle.objects.find((object) => object.type === type).payload;
function replace(bundle, type, value) {
  return createEvidencePackage(
    bundle.plan.profile,
    bundle.objects.map((object) => (object.type === type ? evidenceLeaf(type, value) : object)),
  );
}
function corrupt(bundle, type) {
  const bytes = Buffer.from(payload(bundle, type));
  bytes[bytes.length - 1] ^= 1;
  return replace(bundle, type, bytes);
}
const verdict = (format, f, bundle = f.bundle, trust = f.trust) =>
  createVerifier({ format, trust }).verify(dcbor(bundle));
function without(bundle, type) {
  return { ...bundle, objects: bundle.objects.filter((object) => object.type !== type) };
}
function mdocVariant(f, change, { badSignature = false } = {}) {
  const credential = decode(payload(f.bundle, 'PersonalMdoc'));
  const auth = get(credential, 'issuerAuth');
  const mso = unembed(decode(auth[2]));
  const headers = decode(auth[0]);
  change({ credential, auth, headers, mso });
  auth[0] = encode(headers);
  auth[2] = encode(embedded(mso));
  // The fixture issuer is the selected v3 ML-DSA-65 key; a classical issuer is ES256.
  const pq = f.issuer.privateKey.asymmetricKeyType === 'ml-dsa-65';
  auth[3] = nativeSign(
    pq ? null : 'sha256',
    encode(['Signature1', auth[0], Buffer.alloc(0), auth[2]]),
    pq ? f.issuer.privateKey : { key: f.issuer.privateKey, dsaEncoding: 'ieee-p1363' },
  );
  if (badSignature) auth[3][0] ^= 1;
  return encode(credential);
}
function cmsAlgorithm(bundle, algorithm, { badSignature = false, digest = false } = {}) {
  const root = parseDER(payload(bundle, 'CMS'));
  const signedData = root.children[1].children[0].children.map((node) => Buffer.from(node.raw));
  const signer = parseDER(signedData[4]).children[0].children.map((node) => Buffer.from(node.raw));
  const alg = seq(oid(algorithm));
  if (digest) {
    signedData[1] = set(alg);
    signer[2] = alg;
  } else signer[4] = alg;
  if (badSignature) signer[5][signer[5].length - 1] ^= 1;
  signedData[4] = set(seq(...signer));
  return replace(bundle, 'CMS', seq(root.children[0].raw, der(0xa0, seq(...signedData))));
}

for (const format of ['CMS', 'MDOC']) {
  test(`${format} SDK returns stable identity and immutable evaluated dimensions`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format, true);
    const good = verdict(format, f);
    assert.equal(good.overall, 'VALID', good.reason);
    assert.equal(good.coreRevision, 'draft-03');
    assert.equal(good.profile, f.bundle.plan.profile);
    assert.equal(typeof good.reason, 'string');
    const dimensions = [
      'integrity',
      'issuerTrust',
      'qualification',
      'keyBinding',
      'authorization',
      'status',
      'time',
      'transparency',
    ];
    assert.deepEqual(Object.keys(good.dimensions).sort(), dimensions.sort());
    for (const dimension of dimensions) {
      assert.equal(good.dimensions[dimension].overall, 'VALID', dimension);
      assert.equal(typeof good.dimensions[dimension].reason, 'string');
      assert(Object.isFrozen(good.dimensions[dimension]));
    }
    assert(Object.isFrozen(good));
    assert(Object.isFrozen(good.dimensions));
    const missing = verdict(format, f, without(f.bundle, 'DocumentTimestamp'));
    assert.equal(missing.overall, 'INDETERMINATE');
    assert.equal(missing.profile, f.bundle.plan.profile);
    assert.equal(missing.dimensions.time.overall, 'INDETERMINATE');
    assert.notEqual(missing.dimensions.integrity?.overall, 'VALID');
    const unsupported = verdict(format, f, {
      ...f.bundle,
      plan: { ...f.bundle.plan, profile: 'urn:example:unknown-plan' },
    });
    assert.equal(unsupported.overall, 'UNSUPPORTED');
    assert.equal(unsupported.profile, 'urn:example:unknown-plan');
    // Available commitments are still checked; none of them is an established failure here.
    assert.equal(Object.values(unsupported.dimensions).some((d) => d.overall === 'INVALID'), false);
    const malformed = createVerifier({ format, trust: f.trust }).verify(Buffer.from('not CBOR'));
    assert.equal(malformed.overall, 'INVALID');
    assert.equal(malformed.profile, null);
    assert.equal(malformed.coreRevision, 'draft-03');
    assert.equal(typeof malformed.reason, 'string');
  });

  test(`${format} supported leaf commitments precede unsupported semantics and missing evidence`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format);
    for (const mutate of [
      (bundle) => {
        bundle.schemaVersion = 3;
      },
      (bundle) => {
        bundle.plan.schemaVersion = 3;
      },
      (bundle) => {
        bundle.plan.profile = 'urn:example:unsupported';
      },
    ]) {
      const changed = copy(without(f.bundle, 'Document'));
      mutate(changed);
      assert.equal(verdict(format, f, changed).overall, 'UNSUPPORTED');
      changed.objects[0].payload[0] ^= 1;
      const invalid = verdict(format, f, changed);
      assert.equal(invalid.overall, 'INVALID');
      assert.equal(invalid.reason, 'ECP_HASH');
      assert.equal(invalid.dimensions.integrity.overall, 'INVALID');
    }
  });

  test(`${format} missing timestamp cannot hide an available invalid permit signature`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format, true);
    assert.equal(
      verdict(format, f, without(f.bundle, 'DocumentTimestamp')).overall,
      'INDETERMINATE',
    );
    const bad = without(corrupt(f.bundle, 'OperationPermit'), 'DocumentTimestamp');
    for (const objects of [bad.objects, [...bad.objects].reverse()]) {
      const result = verdict(format, f, { ...bad, objects });
      assert.equal(result.overall, 'INVALID');
      assert.equal(result.reason, 'CMS_SIGNATURE');
      assert.equal(result.dimensions.integrity.overall, 'INVALID');
    }
  });

  test(`${format} an unsupported plan cannot hide an established invalid permit signature`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format, true);
    const bad = corrupt(f.bundle, 'OperationPermit');
    const result = verdict(format, f, { ...bad, plan: { ...bad.plan, profile: 'urn:example:unknown-plan' } });
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, 'CMS_SIGNATURE');
    assert.equal(result.dimensions.integrity.overall, 'INVALID');
  });

  test(`${format} stale status does not erase completed document integrity`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format);
    const result = verdict(format, f, f.bundle, { ...f.trust, knowledgeTime: now() + 86400 });
    assert.equal(result.overall, 'INDETERMINATE');
    assert.equal(result.dimensions.status.overall, 'INDETERMINATE');
    assert.equal(result.dimensions.integrity.overall, 'VALID');
    assert.notEqual(result.dimensions.issuerTrust?.overall, 'VALID');
  });
}

test('native mdoc signed digest and version capability outcomes survive the SDK boundary', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('MDOC');
  for (const [reason, change] of [
    ['MDOC_VERSION_UNSUPPORTED', ({ mso }) => mso.set('version', '1.1')],
    [
      'MDOC_DIGEST_UNSUPPORTED',
      ({ credential, mso }) => {
        mso.set('digestAlgorithm', 'SHA-384');
        for (const [namespace, items] of get(credential, 'nameSpaces')) {
          const digests = new Map();
          for (const item of items)
            digests.set(
              get(unembed(item), 'digestID'),
              createHash('sha384').update(encode(item)).digest(),
            );
          get(mso, 'valueDigests').set(namespace, digests);
        }
      },
    ],
  ]) {
    const credential = mdocVariant(f, change);
    assert.throws(
      () =>
        verifyIssuerSigned(credential, {
          certificate: f.trust.issuerCertificate,
          issuerKey: f.trust.issuerPublicKey,
          docType: SIGNER_DOCTYPE,
          at: now(),
          allowPartial: false,
        }),
      (error) => error.overall === 'UNSUPPORTED' && error.code === reason,
    );
    const result = verdict('MDOC', f, replace(f.bundle, 'PersonalMdoc', credential));
    assert.equal(result.overall, 'UNSUPPORTED');
    assert.equal(result.reason, reason);
    assert.notEqual(result.dimensions.integrity?.overall, 'VALID');
    const bad = mdocVariant(f, change, { badSignature: true });
    const invalid = verdict('MDOC', f, replace(f.bundle, 'PersonalMdoc', bad));
    assert.equal(invalid.overall, 'INVALID');
    assert.equal(invalid.reason, 'COSE_SIGNATURE');
  }
});

test('native mdoc malformed capability discriminators remain invalid', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('MDOC');
  for (const change of [
    ({ headers }) => headers.delete(1),
    ({ headers }) => headers.set(1, null),
    ({ headers }) => headers.set(1, [-7]),
    ({ headers }) => headers.set(1, true),
    ({ mso }) => mso.set('version', 1),
    ({ mso }) => mso.set('version', null),
    ({ mso }) => mso.set('digestAlgorithm', null),
  ]) {
    const result = verdict('MDOC', f, replace(f.bundle, 'PersonalMdoc', mdocVariant(f, change)));
    assert.equal(result.overall, 'INVALID');
    assert.notEqual(result.reason, 'MALFORMED_EVIDENCE');
    assert.notEqual(result.dimensions.integrity?.overall, 'VALID');
  }
});

test('native mdoc unknown text algorithms are capabilities rather than malformed labels', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('MDOC');
  for (const algorithm of ['-7', 'urn:example:signature-algorithm']) {
    const credential = mdocVariant(f, ({ headers }) => headers.set(1, algorithm));
    const result = verdict('MDOC', f, replace(f.bundle, 'PersonalMdoc', credential));
    assert.equal(result.overall, 'UNSUPPORTED');
    assert.notEqual(result.dimensions.integrity?.overall, 'VALID');
  }
});

test('native mdoc unsupported critical semantics cannot hide supported signature mathematics', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('MDOC');
  const change = ({ headers }) => {
    headers.set(2, ['urn:example:critical']);
    headers.set('urn:example:critical', true);
  };
  const result = verdict('MDOC', f, replace(f.bundle, 'PersonalMdoc', mdocVariant(f, change)));
  assert.equal(result.overall, 'UNSUPPORTED');
  assert.equal(result.reason, 'COSE_CRITICAL_UNSUPPORTED');
  const invalid = verdict(
    'MDOC',
    f,
    replace(f.bundle, 'PersonalMdoc', mdocVariant(f, change, { badSignature: true })),
  );
  assert.equal(invalid.overall, 'INVALID');
  assert.equal(invalid.reason, 'COSE_SIGNATURE');
});

test('CMS unknown algorithm capability differs from implemented algorithm mismatch', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await legacyCMSFixture();
  assert.equal(verdict('CMS', f).overall, 'VALID');
  for (const digest of [false, true]) {
    const unknown = cmsAlgorithm(f.bundle, '1.3.6.1.4.1.55555.990.1', { digest });
    const result = verdict('CMS', f, unknown);
    assert.equal(result.overall, 'UNSUPPORTED');
    assert.equal(
      result.reason,
      digest ? 'CMS_DIGEST_UNSUPPORTED' : 'CMS_SIGNATURE_ALGORITHM_UNSUPPORTED',
    );
    const mismatch = cmsAlgorithm(f.bundle, digest ? OID.sha256 : '1.3.101.112', { digest });
    assert.equal(verdict('CMS', f, mismatch).overall, 'INVALID');
  }
  const bad = cmsAlgorithm(f.bundle, '1.3.6.1.4.1.55555.990.2', {
    digest: true,
    badSignature: true,
  });
  const result = verdict('CMS', f, bad);
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'CMS_SIGNATURE');
});

test('different evaluated dimensions retain independent failures with the same code', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('CMS', true);
  const bundle = without(
    corrupt(corrupt(f.bundle, 'OperationPermit'), 'CertificateStatus'),
    'DocumentTimestamp',
  );
  const result = verdict('CMS', f, bundle);
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.dimensions.integrity.overall, 'INVALID');
  assert.equal(result.dimensions.integrity.reason, 'CMS_SIGNATURE');
  assert.equal(result.dimensions.status.overall, 'INVALID');
  assert.equal(result.dimensions.status.reason, 'CMS_SIGNATURE');
  assert.equal(result.dimensions.time.overall, 'INDETERMINATE');
});

test('authority dimensions follow the evaluated role rather than shared reason text', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('CMS', true);
  const result = verdict('CMS', f, f.bundle, {
    ...f.trust,
    authorityResolver(query) {
      if (['REGISTRATION_AUTHORITY', 'TIMESTAMP_AUTHORITY'].includes(query.role))
        return { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
      return f.trust.authorityResolver(query);
    },
  });
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.dimensions.qualification.overall, 'INVALID');
  assert.equal(result.dimensions.qualification.reason, 'AUTHORITY_REVOKED');
  assert.equal(result.dimensions.time.overall, 'INVALID');
  assert.equal(result.dimensions.time.reason, 'AUTHORITY_REVOKED');
  assert.equal(result.dimensions.integrity.overall, 'VALID');
  assert.notEqual(result.dimensions.issuerTrust?.overall, 'VALID');
});

test('thrown authority decisions retain each evaluated role and the original failure', () => {
  for (const overall of ['INVALID', 'INDETERMINATE', 'UNSUPPORTED']) {
    const evaluation = new VerificationEvaluation();
    const failure = new AuthorityError({ overall, reason: 'TEST_AUTHORITY_DECISION' });
    const resolver = evaluation.authority(() => {
      throw failure;
    });
    for (const role of ['PERMIT_AUTHORITY', 'STATUS_AUTHORITY'])
      assert.throws(
        () => resolver({ role }),
        (error) => error === failure,
      );
    evaluation.phase('integrity');
    evaluation.failure(failure);
    assert.deepEqual(evaluation.result(), {
      authorization: { overall, reason: 'TEST_AUTHORITY_DECISION' },
      status: { overall, reason: 'TEST_AUTHORITY_DECISION' },
    });
  }
});

test('untyped authority exceptions cannot supply an outcome or reason', () => {
  const evaluation = new VerificationEvaluation();
  const failure = { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' };
  const resolver = evaluation.authority(() => {
    throw failure;
  });
  assert.throws(
    () => resolver({ role: 'STATUS_AUTHORITY' }),
    (error) => error === failure,
  );
  assert.deepEqual(evaluation.result(), {
    status: { overall: 'INVALID', reason: 'MALFORMED_EVIDENCE' },
  });
});

test('authority evaluation rejects malformed decisions before reading result properties', () => {
  let hooks = 0;
  const changing = {
    get overall() {
      hooks++;
      return hooks < 3 ? 'INVALID' : 'VALID';
    },
  };
  const proxy = new Proxy(
    {},
    {
      get() {
        hooks++;
        return 'VALID';
      },
      getPrototypeOf() {
        hooks++;
        return Object.prototype;
      },
      getOwnPropertyDescriptor() {
        hooks++;
        return { value: 'VALID', configurable: true };
      },
      has() {
        hooks++;
        return false;
      },
    },
  );
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  const hiddenThen = Object.defineProperty({ overall: 'VALID' }, 'then', {
    get() {
      hooks++;
      throw Error('must not read then');
    },
  });
  const cases = [
    changing,
    proxy,
    revoked.proxy,
    hiddenThen,
    undefined,
    null,
    true,
    'VALID',
    1,
    {},
    { overall: 'UNKNOWN' },
    Object.create({ overall: 'VALID' }),
    Object.assign([], { overall: 'VALID' }),
    Object.assign(new Date(), { overall: 'VALID' }),
    {
      overall: 'VALID',
      reason: 'AUTHORITY_ADMITTED',
      then() {
        hooks++;
      },
    },
  ];
  for (const [index, decision] of cases.entries()) {
    const evaluation = new VerificationEvaluation();
    const query = { role: 'STATUS_AUTHORITY' };
    let calls = 0;
    const resolver = evaluation.authority((received) => {
      calls++;
      assert.equal(received, query);
      return decision;
    });
    assert.throws(
      () => requireAuthority(resolver, query),
      {
        overall: 'INDETERMINATE',
        code: 'AUTHORITY_DECISION_MISSING',
      },
      `case ${index}`,
    );
    assert.equal(calls, 1);
    assert.equal(hooks, 0, `case ${index}`);
    assert.deepEqual(evaluation.result(), {
      status: { overall: 'INDETERMINATE', reason: 'AUTHORITY_DECISION_MISSING' },
    });
  }
});

test('authority evaluation preserves safe decision metadata without invoking accessors', () => {
  let hooks = 0;
  const unused = {
    get() {
      hooks++;
      throw Error('must not copy metadata');
    },
    enumerable: true,
  };
  for (const prototype of [Object.prototype, null]) {
    const decision = Object.assign(Object.create(prototype), {
      overall: 'VALID',
      reason: 'AUTHORITY_ADMITTED',
      coverageUntil: 1800000300,
    });
    Object.defineProperty(decision, 'unused', unused);
    const evaluation = new VerificationEvaluation();
    assert.equal(
      requireAuthority(
        evaluation.authority(() => decision),
        { role: 'STATUS_AUTHORITY' },
      ),
      decision,
    );
    assert.equal(decision.coverageUntil, 1800000300);
    assert.deepEqual(evaluation.result(), {});
  }
  for (const overall of ['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED']) {
    for (const reason of [undefined, '', 7, Symbol('reason'), 'SELECTED_POLICY_FAILURE']) {
      const decision = Object.defineProperty({ overall }, 'unused', unused);
      if (reason !== undefined) decision.reason = reason;
      const evaluation = new VerificationEvaluation();
      const resolver = evaluation.authority(() => decision);
      if (overall === 'VALID' && reason === 'SELECTED_POLICY_FAILURE') {
        assert.equal(requireAuthority(resolver, { role: 'STATUS_AUTHORITY' }), decision);
      } else {
        const expected = {
          overall: overall === 'VALID' ? 'INDETERMINATE' : overall,
          reason: reason === 'SELECTED_POLICY_FAILURE' ? reason : 'AUTHORITY_DECISION_MISSING',
        };
        assert.throws(() => requireAuthority(resolver, { role: 'STATUS_AUTHORITY' }), {
          overall: expected.overall,
          code: expected.reason,
        });
        assert.deepEqual(evaluation.result(), { status: expected });
      }
      assert.equal(hooks, 0);
    }
    const decision = {
      overall,
      get reason() {
        hooks++;
        throw Error('must not read reason');
      },
    };
    const evaluation = new VerificationEvaluation();
    const expected = {
      overall: overall === 'VALID' ? 'INDETERMINATE' : overall,
      reason: 'AUTHORITY_DECISION_MISSING',
    };
    assert.throws(
      () =>
        requireAuthority(
          evaluation.authority(() => decision),
          { role: 'STATUS_AUTHORITY' },
        ),
      {
        overall: expected.overall,
        code: expected.reason,
      },
    );
    assert.deepEqual(evaluation.result(), { status: expected });
    assert.equal(hooks, 0);
  }
});

test('authority evaluation observes rejected native promise results', async () => {
  const decisions = [
    Promise.resolve({ overall: 'VALID' }),
    Object.assign(Promise.resolve({ overall: 'INVALID' }), { overall: 'VALID' }),
    Promise.reject(Error('unavailable asynchronous authority')),
    Object.assign(Promise.reject(Error('decorated asynchronous authority')), { overall: 'VALID' }),
  ];
  for (const decision of decisions) {
    const evaluation = new VerificationEvaluation();
    assert.throws(
      () =>
        requireAuthority(
          evaluation.authority(() => decision),
          { role: 'STATUS_AUTHORITY' },
        ),
      {
        overall: 'INDETERMINATE',
        code: 'AUTHORITY_DECISION_MISSING',
      },
    );
    assert.deepEqual(evaluation.result(), {
      status: { overall: 'INDETERMINATE', reason: 'AUTHORITY_DECISION_MISSING' },
    });
  }
  await new Promise((resolve) => setImmediate(resolve));
});

test('transparency dimensions reflect the admitted operator quorum rather than every vote', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('CMS');
  assert.equal(f.trust.mtc.members.length, 3);
  assert.equal(f.trust.mtc.threshold, 2);
  for (const rejectedCount of [1, 2]) {
    const rejectedKeys = f.trust.mtc.members
      .slice(0, rejectedCount)
      .map((member) => spki(member.publicKey));
    const result = verdict('CMS', f, f.bundle, {
      ...f.trust,
      authorityResolver(query) {
        if (query.role === 'COSIGNER' && rejectedKeys.some((key) => equal(key, query.publicKeyDER)))
          return { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' };
        return f.trust.authorityResolver(query);
      },
    });
    assert.equal(result.overall, rejectedCount === 1 ? 'VALID' : 'INVALID');
    assert.equal(result.dimensions.transparency.overall, result.overall);
    if (rejectedCount === 2)
      assert.equal(result.dimensions.transparency.reason, 'COSIGNER_AUTHORITY_QUORUM_REJECTED');
  }
});

test('reason strings alone do not create a capability outcome or move dimensions', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('CMS');
  for (const reason of ['PRIVATE_ALGORITHM_UNSUPPORTED', 'ECP_STATUS_STALE_SUFFIX']) {
    const result = verdict('CMS', f, f.bundle, {
      ...f.trust,
      authorityResolver() {
        throw new ProtocolError(reason);
      },
    });
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, reason);
  }
  const typed = verdict('CMS', f, f.bundle, {
    ...f.trust,
    authorityResolver(query) {
      if (query.role === 'REGISTRATION_AUTHORITY')
        return { overall: 'UNSUPPORTED', reason: 'COSIGNER_AUTHORITY_QUORUM_REJECTED' };
      return f.trust.authorityResolver(query);
    },
  });
  assert.equal(typed.overall, 'UNSUPPORTED');
  assert.equal(typed.dimensions.qualification.overall, 'UNSUPPORTED');
  assert.equal(typed.dimensions.transparency, undefined);
  assert.equal(typed.dimensions.integrity.overall, 'VALID');
});

test('incomplete resolver decisions cannot omit the stable result reason', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('CMS');
  for (const overall of ['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED']) {
    const result = verdict('CMS', f, f.bundle, {
      ...f.trust,
      authorityResolver(query) {
        return query.role === 'REGISTRATION_AUTHORITY'
          ? { overall }
          : f.trust.authorityResolver(query);
      },
    });
    assert.equal(result.overall, overall === 'VALID' ? 'INDETERMINATE' : overall);
    assert.equal(typeof result.reason, 'string');
    assert(result.reason.length > 0);
    assert.equal(result.dimensions.qualification?.overall, result.overall);
  }
});

for (const format of ['CMS', 'MDOC']) {
  test(`${format} missing mapped type still reports its required time dimension`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format, true);
    const bundle = copy(without(f.bundle, 'DocumentTimestamp'));
    delete bundle.plan.objects.DocumentTimestamp;
    const result = verdict(format, f, bundle);
    assert.equal(result.overall, 'INDETERMINATE');
    assert.equal(result.dimensions.time?.overall, 'INDETERMINATE');
    assert.notEqual(result.dimensions.integrity?.overall, 'VALID');
  });

  test(`${format} registration signature failures are integrity failures`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format);
    const result = verdict(format, f, corrupt(f.bundle, 'RegistrationAuthorization'));
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, 'CMS_SIGNATURE');
    assert.equal(result.dimensions.integrity?.overall, 'INVALID');
  });

  test(`${format} missing registration cannot hide an independently invalid timestamp signature`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const f = await fixture(format, true);
    const missing = without(f.bundle, 'RegistrationAuthorization');
    assert.equal(verdict(format, f, missing).overall, 'INDETERMINATE');
    const bad = without(corrupt(f.bundle, 'DocumentTimestamp'), 'RegistrationAuthorization');
    const result = verdict(format, f, bad);
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, 'CMS_SIGNATURE');
    assert.equal(result.dimensions.time?.overall, 'INVALID');
  });
}

test('missing registration preserves only authenticated subject-bound certificate revocation', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('CMS');
  const original = readControl(
    payload(f.bundle, 'CertificateStatus'),
    'CertificateStatus',
    f.trust.statusCertificate,
  );
  const receipt = readControl(
    payload(f.bundle, 'ExecutionReceipt'),
    'ExecutionReceipt',
    f.trust.receiptCertificate,
  );
  const status = { ...original, status: 'REVOKED', effectiveTime: receipt.executedAt };
  const changed = (statement) =>
    without(
      replace(f.bundle, 'CertificateStatus', f.signStatus(statement)),
      'RegistrationAuthorization',
    );
  assert.equal(
    verdict('CMS', f, without(f.bundle, 'RegistrationAuthorization')).overall,
    'INDETERMINATE',
  );
  const wrongVersion = verdict('CMS', f, changed({ ...status, schemaVersion: 2 }));
  assert.equal(wrongVersion.overall, 'INVALID');
  assert.equal(wrongVersion.dimensions.status.reason, 'ECP_STATUS_SCHEMA');
  const result = verdict('CMS', f, changed(status));
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'ECP_STATUS_REVOKED');
  assert.equal(result.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
  for (const field of ['certificateID', 'trustDomainID']) {
    const wrong = verdict(
      'CMS',
      f,
      changed({ ...status, [field]: Buffer.alloc(status[field].length) }),
    );
    assert.notEqual(wrong.overall, 'VALID');
    assert.notEqual(wrong.reason, 'ECP_STATUS_REVOKED');
    assert.notEqual(wrong.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
  }
  const unavailable = verdict('CMS', f, changed(status), {
    ...f.trust,
    authorityResolver(query) {
      if (query.role === 'STATUS_AUTHORITY')
        return { overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_MISSING' };
      return f.trust.authorityResolver(query);
    },
  });
  assert.equal(unavailable.overall, 'INDETERMINATE');
  assert.notEqual(unavailable.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
});

// `activationMode` selects another signed policy mode; a mode without a WebAuthn body
// produces a package without an ActivationEvidence leaf.
function x509Fixture(
  f,
  at = now(),
  { activationMode, issuerAlgorithm, policyUpdate, timestamp } = {},
) {
  const ca = c.generate('ml-dsa-87'),
    // The document certificate issuer; the control certificates stay under the ML-DSA-87 CA.
    issuer =
      issuerAlgorithm === 'secp256k1'
        ? bindClassicalFixture(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }))
        : issuerAlgorithm
          ? fixtureKey(issuerAlgorithm)
          : ca,
    key = c.generate('ml-dsa-87'),
    control = c.generate('ml-dsa-87');
  const policy = { ...f.trust.expectedPolicy, ...policyUpdate,
      ...(activationMode ? { activationMode } : {}) },
    trustDomainID = f.trust.trustDomainID;
  const controlCertificate = p.issueCertificate(
    {
      publicKey: control.publicKey,
      issuer: p.name('SDK fixture CA'),
      subject: p.name('SDK fixture controls'),
      serial: 1,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
    },
    ca.privateKey,
  );
  const issuanceScope = {
    trustDomainID,
    issuerID: '32473.90',
    issuerKeyID: c.keyID(issuer.publicKey),
    representation: 'X509',
  };
  const original = readControl(
    payload(f.bundle, 'RegistrationAuthorization'),
    'RegistrationAuthorization',
    f.trust.raCertificate,
  );
  const authorization = {
    ...original,
    policyHash: c.H('SignaturePolicy', policy),
    issuanceScope,
    spkiHash: c.sha512(c.spki(key.publicKey)),
    issuedAt: at,
    expiresAt: at + 120,
  };
  const rar = p.signCMS(
    { content: c.D('RegistrationAuthorization', authorization), certificate: controlCertificate },
    control.privateKey,
  );
  const certificate = p.issueCertificate(
    {
      publicKey: key.publicKey,
      issuer: p.name('SDK fixture CA'),
      subject: p.name('SDK fixture subject'),
      serial: 2,
      profileID: original.profileID,
      extraExtensions: [
        p.extension(
          p.RRA['id-pe-certconcordAuthorizationID'],
          c.octet(c.H('RegistrationAuthorization', authorization)),
        ),
      ],
    },
    issuer.privateKey,
  );
  const cert = p.parseCertificate(certificate),
    document = payload(f.bundle, 'Document');
  const sim = {
    ...decodeCBOR(payload(f.bundle, 'SIM')),
    policyHash: c.H('SignaturePolicy', policy),
    keyID: c.keyID(key.publicKey),
    certificateID: cert.certificateID,
    certificateRepresentationHash: cert.representationHash,
    issuedAt: at,
    expiresAt: at + 120,
  };
  const prepared = p.prepareCMS({
    content: document,
    certificate,
    detached: true,
    context: {
      schemaVersion: 1,
      trustDomainID,
      profileID: sim.profileID,
      container: 'CMS',
      adapterID: sim.adapterID,
    },
    simHash: c.H('SIM', sim),
    policyHash: c.H('SignaturePolicy', policy),
  });
  const activation = activationContext({
    trustDomainID,
    tbsKind: 'CMS_SIGNED_ATTRS_DER',
    tbs: prepared.tbs,
    publicKey: key.publicKey,
    simHash: c.H('SIM', sim),
    certificateID: cert.certificateID,
    certificateRepresentationHash: cert.representationHash,
    transactionID: sim.transactionID,
    policyHash: sim.policyHash,
    origin: sim.origin,
    rpID: policy.rpID,
    audience: policy.audience,
    issuedAt: at,
  });
  const activationEvidence =
    policy.activationMode === 'HUMAN_WEBAUTHN' &&
    webauthnActivationEvidence(
    exampleAssertion({
      challenge: c.H('ActivationContext', activation),
      origin: sim.origin,
      rpID: policy.rpID,
      keyID: sim.keyID,
      subjectID: sim.subjectID,
    }),
  );
  const permit = issuePermit(activation, {
    certificate: controlCertificate,
    privateKey: control.privateKey,
    activationEvidenceHash: activationEvidence
      ? activationEvidenceCommitment(activationEvidence)
      : c.H('SessionActivationFixture', activation),
    proofMode: policy.activationMode,
  });
  const signature = c.sign(prepared.tbs, key.privateKey);
  const receipt = p.signCMS(
    {
      content: c.D('ExecutionReceipt', {
        schemaVersion: 1,
        operationID: activation.operationID,
        activationHash: c.H('ActivationContext', activation),
        permitHash: c.sha512(permit),
        keyID: sim.keyID,
        tbsHash: c.sha512(prepared.tbs),
        signatureHash: c.sha512(signature),
        executedAt: readControl(permit, 'OperationPermit', controlCertificate).issuedAt,
        provider: 'synthetic-sdk-fixture',
      }),
      certificate: controlCertificate,
    },
    control.privateKey,
  );
  const status = p.signCMS(
    {
      content: c.D('CertificateStatus', {
        schemaVersion: 1,
        trustDomainID,
        certificateID: cert.certificateID,
        scope: 'CERTIFICATE',
        status: 'GOOD',
        publishedAt: at,
        nextUpdate: at + 3600,
      }),
      certificate: controlCertificate,
    },
    control.privateKey,
  );
  const bundle = createSignaturePackage({
    document,
    certificate,
    registrationAuthorization: rar,
    sim,
    policy,
    permit,
    receipt,
    status,
    cms: prepared.finish(signature),
    activationEvidence: activationEvidence || undefined,
    ...(timestamp ? { documentEvidence: { DocumentTimestamp: timestamp.issue } } : {}),
  });
  const trust = {
    expectedPolicy: policy,
    trustDomainID,
    issuanceScope,
    issuerPublicKey: issuer.publicKey,
    raCertificate: controlCertificate,
    permitCertificate: controlCertificate,
    receiptCertificate: controlCertificate,
    statusCertificate: controlCertificate,
    ...(timestamp ? { timestamp: timestamp.trust } : {}),
    authorityResolver: exampleAuthorityResolver({
      trustDomainID,
      at,
      authorities: [
        {
          certificate: controlCertificate,
          roles: [
            'REGISTRATION_AUTHORITY',
            'PERMIT_AUTHORITY',
            'RECEIPT_AUTHORITY',
            'STATUS_AUTHORITY',
          ],
        },
        {
          mode: 'RAW_KEY',
          publicKeyDER: c.spki(issuer.publicKey),
          roles: ['ISSUER'],
          knownAt: at - 60,
          validFrom: at - 60,
          validUntil: at + 3600,
        },
        ...(timestamp
          ? [{ certificate: timestamp.trust.certificate, roles: ['TIMESTAMP_AUTHORITY'] }]
          : []),
      ],
    }),
  };
  return {
    bundle,
    trust,
    signControl: (label, body) =>
      p.signCMS({ content: c.D(label, body), certificate: controlCertificate }, control.privateKey),
  };
}

test('signed CMS policy extensions require exact expected policy bytes', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const base = await fixture('CMS');
  const extended = x509Fixture(base, now() - 1, {
    policyUpdate: { futureRule: { permitAdditionalProfile: true } },
  });
  const admitted = verdict('CMS', extended);
  assert.equal(admitted.overall, 'VALID', admitted.reason);
  const changed = verdict('CMS', extended, extended.bundle, {
    ...extended.trust,
    expectedPolicy: {
      ...extended.trust.expectedPolicy,
      futureRule: { permitAdditionalProfile: false },
    },
  });
  assert.equal(changed.overall, 'INVALID');
  assert.equal(changed.reason, 'ECP_POLICY_AUTHORITY');

  for (const policyUpdate of [
    { allowedProfiles: base.trust.expectedPolicy.allowedProfiles[0] },
    { allowedOrigins: base.trust.expectedPolicy.allowedOrigins[0] },
  ]) {
    const malformed = x509Fixture(base, now() - 1, { policyUpdate });
    const rejected = verdict('CMS', malformed);
    assert.equal(rejected.overall, 'INVALID');
    assert.equal(rejected.reason, 'ECP_POLICY_SCHEMA');
  }
});

test('signed CMS certificate status distinguishes unknown text from malformed values', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = x509Fixture(await fixture('CMS'), now() - 1);
  const original = readControl(
    payload(f.bundle, 'CertificateStatus'), 'CertificateStatus', f.trust.statusCertificate,
  );
  assert.equal(verdict('CMS', f).overall, 'VALID');
  for (const [status, overall, reason] of [
    ['FUTURE_STATUS', 'INDETERMINATE', 'ECP_STATUS_UNKNOWN'],
    [1, 'INVALID', 'ECP_STATUS_SCHEMA'],
  ]) {
    const signed = f.signControl('CertificateStatus', { ...original, status });
    assert.equal(readControl(signed, 'CertificateStatus', f.trust.statusCertificate).status, status);
    const actual = verdict('CMS', f, replace(f.bundle, 'CertificateStatus', signed));
    assert.equal(actual.overall, overall, String(status));
    assert.equal(actual.reason, reason, String(status));
  }
});

for (const representation of ['X509', 'MTC', 'MDOC']) {
  test(`${representation} receipt permitHash binds the exact signed CMS bytes`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const format = representation === 'MDOC' ? 'MDOC' : 'CMS',
      base = await fixture(format),
      original = representation === 'X509' ? x509Fixture(base) : base;
    const initial = verdict(format, original);
    assert.equal(initial.overall, 'VALID', initial.reason);
    const key = c.generate('ml-dsa-87'),
      certificate = p.issueCertificate(
        {
          publicKey: key.publicKey,
          serial: 1,
          issuer: p.name('SDK exact permit fixture'),
          subject: p.name('SDK exact permit fixture'),
          profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
        },
        key.privateKey,
      ),
      signControl = (label, body) =>
        p.signCMS({ content: c.D(label, body), certificate }, key.privateKey),
      permitBody = readControl(
        payload(original.bundle, 'OperationPermit'),
        'OperationPermit',
        original.trust.permitCertificate,
      ),
      receiptBody = readControl(
        payload(original.bundle, 'ExecutionReceipt'),
        'ExecutionReceipt',
        original.trust.receiptCertificate,
      ),
      permitA = signControl('OperationPermit', permitBody),
      permitB = signControl('OperationPermit', permitBody),
      trust = {
        ...original.trust,
        permitCertificate: certificate,
        receiptCertificate: certificate,
        authorityResolver(query) {
          if (
            ['PERMIT_AUTHORITY', 'RECEIPT_AUTHORITY'].includes(query.role) &&
            equal(query.certificate, certificate)
          )
            return { overall: 'VALID', reason: 'FIXTURE_EXACT_PERMIT_AUTHORITY' };
          return original.trust.authorityResolver(query);
        },
      },
      candidate = (permit, permitHash) =>
        replace(
          replace(original.bundle, 'OperationPermit', permit),
          'ExecutionReceipt',
          signControl('ExecutionReceipt', { ...receiptBody, permitHash }),
        ),
      expectedReason = format === 'CMS' ? 'ECP_EXECUTION_RECEIPT' : 'MDOC_ECP_RECEIPT';

    // Both CMS values authenticate the same body with the same signer; their signatures differ.
    for (const permit of [permitA, permitB])
      assert.deepEqual(readControl(permit, 'OperationPermit', certificate), permitBody);
    assert(!equal(permitA, permitB));
    assert(!equal(c.sha512(permitA), c.sha512(permitB)));
    const boundA = candidate(permitA, c.sha512(permitA));
    const validA = verdict(format, original, boundA, trust);
    assert.equal(validA.overall, 'VALID', validA.reason);

    const swapped = verdict(format, original, replace(boundA, 'OperationPermit', permitB), trust);
    assert.equal(swapped.overall, 'INVALID');
    assert.equal(swapped.reason, expectedReason);
    assert.equal(swapped.dimensions.authorization?.overall, 'INVALID');

    const boundB = verdict(format, original, candidate(permitB, c.sha512(permitB)), trust);
    assert.equal(boundB.overall, 'VALID', boundB.reason);
    for (const bodyHash of [
      c.sha512(c.D('OperationPermit', permitBody)),
      c.sha512(dcbor(permitBody)),
    ]) {
      const wrong = verdict(format, original, candidate(permitB, bodyHash), trust);
      assert.equal(wrong.overall, 'INVALID');
      assert.equal(wrong.reason, expectedReason);
      assert.equal(wrong.dimensions.authorization?.overall, 'INVALID');
    }
  });
}

test('unused MTC configuration does not claim transparency for an X509 signature', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = x509Fixture(await fixture('CMS'));
  const original = verdict('CMS', f);
  assert.equal(original.overall, 'VALID', original.reason);
  // The X.509 path does not produce transparency: explicit NOT_APPLICABLE, outside overall.
  assert.deepEqual(original.dimensions.transparency, { overall: 'NOT_APPLICABLE', reason: 'TRANSPARENCY_NOT_SELECTED' });
  const extra = verdict('CMS', f, f.bundle, { ...f.trust, mtc: {} });
  assert.equal(extra.overall, 'VALID', extra.reason);
  assert.equal(extra.dimensions.transparency.overall, 'NOT_APPLICABLE');
});

// HUMAN_SESSION has no draft 03 body. Its UNSUPPORTED outcome ranks with the other
// UNSUPPORTED authority outcomes: after an established INVALID, before an INDETERMINATE.
test('HUMAN_SESSION without a body is UNSUPPORTED over stale status and INVALID under a revoked authority', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const base = await fixture('CMS'),
    at = now();
  const f = x509Fixture(base, at, { activationMode: 'HUMAN_SESSION' });
  assert.equal(f.bundle.objects.some((object) => object.type === 'ActivationEvidence'), false);
  assert.equal(readControl(payload(f.bundle, 'OperationPermit'), 'OperationPermit', f.trust.permitCertificate).proofMode, 'HUMAN_SESSION');
  const statusBody = readControl(payload(f.bundle, 'CertificateStatus'), 'CertificateStatus', f.trust.statusCertificate);
  const stale = replace(
    f.bundle,
    'CertificateStatus',
    f.signControl('CertificateStatus', { ...statusBody, publishedAt: at, nextUpdate: at + 1 }),
  );
  const unsupported = (error) => {
    assert.equal(error.code, 'ACTIVATION_EVIDENCE_UNSUPPORTED');
    assert.equal(error.overall, 'UNSUPPORTED');
    return true;
  };
  // The status expires one second after publication; the verifier knows it five seconds later.
  const later = { ...f.trust, knowledgeTime: at + 5 };
  // The fixture itself is complete apart from the body.
  assert.throws(() => verifySignaturePackage(f.bundle, f.trust), unsupported);
  // (a) Stale status is INDETERMINATE; the undefined body still decides UNSUPPORTED.
  assert.throws(() => verifySignaturePackage(stale, later), unsupported);
  const staleResult = verdict('CMS', f, stale, later);
  assert.deepEqual([staleResult.overall, staleResult.reason], ['UNSUPPORTED', 'ACTIVATION_EVIDENCE_UNSUPPORTED']);
  assert.equal(staleResult.dimensions.status.overall, 'INDETERMINATE');
  // (b) An established INVALID authority decision outranks the undefined body.
  const revoked = {
    ...later,
    authorityResolver: (query) =>
      query.role === 'PERMIT_AUTHORITY'
        ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
        : f.trust.authorityResolver(query),
  };
  assert.throws(() => verifySignaturePackage(stale, revoked), (error) => {
    assert.equal(error.code, 'AUTHORITY_REVOKED');
    assert.equal(error.overall, 'INVALID');
    return true;
  });
  const revokedResult = verdict('CMS', f, stale, revoked);
  assert.deepEqual([revokedResult.overall, revokedResult.reason], ['INVALID', 'AUTHORITY_REVOKED']);
});

// The mdoc package path applies the same result contract. A HUMAN_MDOC package whose
// presentation body is removed reports the missing body last.
test('MDOC HUMAN_MDOC without its body is INDETERMINATE, and a revoked authority still decides INVALID', async () => {
  const f = await runFoundationDemo({ activationMode: 'HUMAN_MDOC' });
  const complete = verdict('MDOC', f);
  assert.equal(complete.overall, 'VALID', complete.reason);
  assert.equal(complete.activation, 'EVIDENCE_VERIFIED');
  const bundle = createEvidencePackage(
    f.bundle.plan.profile,
    f.bundle.objects.filter((object) => object.type !== 'ActivationEvidence'),
  );
  const missing = verdict('MDOC', f, bundle);
  assert.deepEqual([missing.overall, missing.reason], ['INDETERMINATE', 'ECP_MISSING_OBJECT']);
  assert.equal(missing.dimensions.authorization.overall, 'INDETERMINATE');
  assert.throws(() => verifyMdocSignaturePackage(bundle, f.trust), (error) => {
    assert.equal(error.code, 'ECP_MISSING_OBJECT');
    assert.equal(error.overall, 'INDETERMINATE');
    return true;
  });
  const revoked = {
    ...f.trust,
    authorityResolver: (query) =>
      query.role === 'PERMIT_AUTHORITY'
        ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
        : f.trust.authorityResolver(query),
  };
  const revokedResult = verdict('MDOC', f, bundle, revoked);
  assert.deepEqual([revokedResult.overall, revokedResult.reason], ['INVALID', 'AUTHORITY_REVOKED']);
});

// Anyone can attach a well-formed WebAuthn body to a package whose proofMode defines none.
// The undefined body is deferred like a missing one, so it cannot hide an established INVALID.
const withActivationLeaf = (bundle, leaf) =>
  createEvidencePackage(bundle.plan.profile, [
    ...bundle.objects,
    evidenceLeaf('ActivationEvidence', leaf),
  ]);
const revokedPermitAuthority = (trust) => ({
  ...trust,
  authorityResolver: (query) =>
    query.role === 'PERMIT_AUTHORITY'
      ? { overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }
      : trust.authorityResolver(query),
});
const failsWith = (code, overall) => (error) => {
  assert.equal(error.code, code);
  assert.equal(error.overall, overall);
  return true;
};

for (const activationMode of ['HUMAN_SESSION', 'WORKLOAD'])
  test(`${activationMode} with an attached WebAuthn body is UNSUPPORTED, and INVALID under a revoked authority`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const base = await fixture('CMS');
    const f = x509Fixture(base, now(), { activationMode });
    const attached = withActivationLeaf(f.bundle, payload(base.bundle, 'ActivationEvidence'));
    const revoked = revokedPermitAuthority(f.trust);
    for (const bundle of [f.bundle, attached]) {
      assert.throws(
        () => verifySignaturePackage(bundle, f.trust),
        failsWith('ACTIVATION_EVIDENCE_UNSUPPORTED', 'UNSUPPORTED'),
      );
      const unsupported = verdict('CMS', f, bundle);
      assert.deepEqual(
        [unsupported.overall, unsupported.reason],
        ['UNSUPPORTED', 'ACTIVATION_EVIDENCE_UNSUPPORTED'],
      );
      assert.throws(
        () => verifySignaturePackage(bundle, revoked),
        failsWith('AUTHORITY_REVOKED', 'INVALID'),
      );
      const invalid = verdict('CMS', f, bundle, revoked);
      assert.deepEqual([invalid.overall, invalid.reason], ['INVALID', 'AUTHORITY_REVOKED']);
    }
  });

const humanMdocWithoutBody = async () => {
  const complete = await runFoundationDemo({ activationMode: 'HUMAN_MDOC' });
  return {
    ...complete,
    bundle: createEvidencePackage(
      complete.bundle.plan.profile,
      complete.bundle.objects.filter((object) => object.type !== 'ActivationEvidence'),
    ),
  };
};

test('MDOC HUMAN_MDOC with an attached WebAuthn body is INVALID ACTIVATION_EVIDENCE_KIND', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const base = await fixture('MDOC');
  // HUMAN_MDOC defines an MDOC_PRESENTATION body; the WebAuthn body replaces it.
  const f = await humanMdocWithoutBody();
  const attached = withActivationLeaf(f.bundle, payload(base.bundle, 'ActivationEvidence'));
  const revoked = revokedPermitAuthority(f.trust);
  assert.throws(
    () => verifyMdocSignaturePackage(f.bundle, f.trust),
    failsWith('ECP_MISSING_OBJECT', 'INDETERMINATE'),
  );
  assert.throws(
    () => verifyMdocSignaturePackage(attached, f.trust),
    failsWith('ACTIVATION_EVIDENCE_KIND', 'INVALID'),
  );
  const wrongKind = verdict('MDOC', f, attached);
  assert.deepEqual([wrongKind.overall, wrongKind.reason], ['INVALID', 'ACTIVATION_EVIDENCE_KIND']);
  assert.deepEqual(wrongKind.dimensions.authorization, {
    overall: 'INVALID',
    reason: 'ACTIVATION_EVIDENCE_KIND',
  });
  // The SDK scan of an incomplete package reports the wrong kind at once as well.
  const incomplete = verdict('MDOC', f, without(attached, 'RegistrationAuthorization'));
  assert.deepEqual([incomplete.overall, incomplete.reason], ['INVALID', 'ACTIVATION_EVIDENCE_KIND']);
  const missingRevoked = verdict('MDOC', f, f.bundle, revoked);
  assert.deepEqual([missingRevoked.overall, missingRevoked.reason], ['INVALID', 'AUTHORITY_REVOKED']);
  assert.throws(
    () => verifyMdocSignaturePackage(f.bundle, revoked),
    failsWith('AUTHORITY_REVOKED', 'INVALID'),
  );
});

test('MDOC HUMAN_MDOC with a malformed WebAuthn-kind leaf is INVALID ACTIVATION_EVIDENCE_SHAPE on every path', async () => {
  const f = await humanMdocWithoutBody();
  const leaf = dcbor({ kind: 'WEBAUTHN_ASSERTION', junk: 1 });
  const attached = withActivationLeaf(f.bundle, leaf);
  const permit = readControl(
    payload(f.bundle, 'OperationPermit'),
    'OperationPermit',
    f.trust.permitCertificate,
  );
  assert.throws(
    () => verifyActivationEvidence(leaf, { permit }),
    failsWith('ACTIVATION_EVIDENCE_SHAPE', 'INVALID'),
  );
  assert.throws(
    () => verifyMdocSignaturePackage(attached, f.trust),
    failsWith('ACTIVATION_EVIDENCE_SHAPE', 'INVALID'),
  );
  for (const bundle of [attached, without(attached, 'RegistrationAuthorization')]) {
    const malformed = verdict('MDOC', f, bundle);
    assert.deepEqual([malformed.overall, malformed.reason], ['INVALID', 'ACTIVATION_EVIDENCE_SHAPE']);
    assert.equal(malformed.dimensions.authorization.reason, 'ACTIVATION_EVIDENCE_SHAPE');
  }
});

test('MDOC HUMAN_MDOC with an attached WebAuthn body under a revoked authority', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const base = await fixture('MDOC');
  const f = await humanMdocWithoutBody();
  const attached = withActivationLeaf(f.bundle, payload(base.bundle, 'ActivationEvidence'));
  const revoked = revokedPermitAuthority(f.trust);
  {
    assert.throws(
      () => verifyMdocSignaturePackage(attached, revoked),
      failsWith('ACTIVATION_EVIDENCE_KIND', 'INVALID'),
    );
    const invalid = verdict('MDOC', f, attached, revoked);
    assert.deepEqual([invalid.overall, invalid.reason], ['INVALID', 'ACTIVATION_EVIDENCE_KIND']);
  }
});

for (const format of ['CMS', 'MDOC']) {
  test(`${format} incomplete evidence binds every receipt field before using operation time`, async (t) => {
    // A fixed clock one day before the tier A classical signature deadline (S2).
    t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
    const original = await fixture(format),
      key = c.generate('ml-dsa-87'),
      certificate = p.issueCertificate(
        {
          publicKey: key.publicKey,
          serial: 1,
          issuer: p.name('SDK receipt binding fixture'),
          subject: p.name('SDK receipt binding fixture'),
          profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
        },
        key.privateKey,
      ),
      receipt = readControl(
        payload(original.bundle, 'ExecutionReceipt'),
        'ExecutionReceipt',
        original.trust.receiptCertificate,
      ),
      signReceipt = (body) =>
        p.signCMS({ content: c.D('ExecutionReceipt', body), certificate }, key.privateKey),
      trust = {
        ...original.trust,
        receiptCertificate: certificate,
        authorityResolver(query) {
          if (query.role === 'RECEIPT_AUTHORITY' && equal(query.certificate, certificate))
            return { overall: 'VALID', reason: 'FIXTURE_RECEIPT_AUTHORITY' };
          return original.trust.authorityResolver(query);
        },
      },
      candidate = (body) =>
        without(
          replace(original.bundle, 'ExecutionReceipt', signReceipt(body)),
          'RegistrationAuthorization',
        );
    assert.equal(verdict(format, original, candidate(receipt), trust).overall, 'INDETERMINATE');
    for (const field of [
      'operationID',
      'activationHash',
      'permitHash',
      'keyID',
      'tbsHash',
      'signatureHash',
    ])
      await t.test(field, () => {
        const changed = { ...receipt, [field]: c.random(receipt[field].length) },
          result = verdict(format, original, candidate(changed), trust);
        assert.equal(result.overall, 'INVALID');
        assert.equal(
          result.reason,
          format === 'CMS' ? 'ECP_EXECUTION_RECEIPT' : 'MDOC_ECP_RECEIPT',
        );
        assert.equal(result.dimensions.authorization?.overall, 'INVALID');
        assert.notEqual(result.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
      });
  });
}

test('certificate status fallback never borrows another operation receipt time', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = x509Fixture(await fixture('CMS'), now() - 1),
    receipt = readControl(
      payload(f.bundle, 'ExecutionReceipt'),
      'ExecutionReceipt',
      f.trust.receiptCertificate,
    ),
    status = readControl(
      payload(f.bundle, 'CertificateStatus'),
      'CertificateStatus',
      f.trust.statusCertificate,
    ),
    revoked = f.signControl('CertificateStatus', {
      ...status,
      status: 'REVOKED',
      effectiveTime: receipt.executedAt + 1,
    }),
    bundle = replace(f.bundle, 'CertificateStatus', revoked),
    trust = { ...f.trust, knowledgeTime: receipt.executedAt + 3 },
    missing = (value) => without(value, 'RegistrationAuthorization');
  const actual = verdict('CMS', f, missing(bundle), trust);
  assert.ok(receipt.executedAt > decodeCBOR(payload(f.bundle, 'SIM')).issuedAt);
  assert.equal(actual.overall, 'INDETERMINATE', actual.reason);
  assert.notEqual(actual.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
  await t.test('another signed operation cannot move the revocation evaluation time', () => {
    const unrelated = f.signControl('ExecutionReceipt', {
      ...receipt,
      operationID: c.random(32),
      executedAt: receipt.executedAt + 2,
    });
    const result = verdict(
      'CMS',
      f,
      missing(replace(bundle, 'ExecutionReceipt', unrelated)),
      trust,
    );
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, 'ECP_EXECUTION_RECEIPT');
    assert.equal(result.dimensions.authorization?.overall, 'INVALID');
    assert.notEqual(result.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
  });
  const effective = replace(
    f.bundle,
    'CertificateStatus',
    f.signControl('CertificateStatus', {
      ...status,
      status: 'REVOKED',
      effectiveTime: receipt.executedAt,
    }),
  );
  for (const type of ['Document', 'Certificate', 'CMS', 'OperationPermit'])
    await t.test(`missing ${type} prevents a status-time inference`, () => {
      const result = verdict('CMS', f, without(missing(effective), type), trust);
      assert.equal(result.overall, 'INDETERMINATE');
      assert.notEqual(result.dimensions.status?.reason, 'ECP_STATUS_REVOKED');
    });
});

test('organization status fallback requires the authorization bound to this operation', async (t) => {
  await runDocumentDemo({
    onComplete: async (f) => {
      const receipt = readControl(
          payload(f.bundle, 'ExecutionReceipt'),
          'ExecutionReceipt',
          f.trust.receiptCertificate,
        ),
        originalStatus = readControl(
          payload(f.bundle, 'OrganizationAuthorizationStatus'),
          'OrganizationAuthorizationStatus',
          f.organizationAuthority.certificate,
        ),
        revoked = (raw, authorization) =>
          f.signControl(
            'OrganizationAuthorizationStatus',
            {
              ...originalStatus,
              authorizationID: authorization.authorizationID,
              authorizationHash: c.sha512(raw),
              status: 'REVOKED',
              effectiveTime: receipt.executedAt,
            },
            f.organizationAuthority,
          ),
        candidate = (raw, authorization) =>
          without(
            replace(
              replace(f.bundle, 'OrganizationAuthorization', raw),
              'OrganizationAuthorizationStatus',
              revoked(raw, authorization),
            ),
            'RegistrationAuthorization',
          );
      const current = verdict(
        'CMS',
        f,
        candidate(payload(f.bundle, 'OrganizationAuthorization'), f.authorizationBody),
      );
      assert.equal(current.overall, 'INVALID');
      assert.equal(current.reason, 'DOCUMENT_ORGANIZATION_STATUS_REVOKED');
      for (const field of [
        'organizationID',
        'authorizationID',
        'activationHash',
        'policyHash',
        'keyID',
        'actorID',
      ])
        await t.test(field, () => {
          const body = {
              ...f.authorizationBody,
              [field]: c.random(f.authorizationBody[field].length),
            },
            raw = f.signControl('OrganizationAuthorization', body, f.organizationAuthority),
            result = verdict('CMS', f, candidate(raw, body));
          assert.equal(result.overall, 'INVALID');
          assert.equal(result.reason, 'DOCUMENT_ORGANIZATION_BINDING');
          assert.equal(result.dimensions.authorization?.overall, 'INVALID');
          assert.notEqual(result.dimensions.status?.reason, 'DOCUMENT_ORGANIZATION_STATUS_REVOKED');
        });
    },
  });
});

test('native credential fallback never borrows an unbound receipt time', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const f = await fixture('MDOC'),
    originalReceipt = readControl(
      payload(f.bundle, 'ExecutionReceipt'),
      'ExecutionReceipt',
      f.trust.receiptCertificate,
    ),
    credential = verifyIssuerSigned(payload(f.bundle, 'PersonalMdoc'), {
      issuerKey: f.trust.issuerPublicKey,
      certificate: f.trust.issuerCertificate,
      docType: SIGNER_DOCTYPE,
      at: originalReceipt.executedAt,
      allowPartial: false,
    }),
    late =
      Math.max(
        credential.validity.validUntil,
        p.parseCertificate(f.trust.issuerCertificate).notAfter,
      ) + 1,
    receiptKey = c.generate('ml-dsa-87'),
    receiptCertificate = p.issueCertificate(
      {
        publicKey: receiptKey.publicKey,
        serial: 1,
        issuer: p.name('SDK unbound receipt time fixture'),
        subject: p.name('SDK unbound receipt time fixture'),
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
        notBefore: originalReceipt.executedAt - 60,
        notAfter: late + 600,
      },
      receiptKey.privateKey,
    ),
    signReceipt = (body) =>
      p.signCMS(
        { content: c.D('ExecutionReceipt', body), certificate: receiptCertificate },
        receiptKey.privateKey,
      ),
    trust = {
      ...f.trust,
      knowledgeTime: late,
      receiptCertificate,
      authorityResolver(query) {
        if (query.role === 'RECEIPT_AUTHORITY' && equal(query.certificate, receiptCertificate))
          return { overall: 'VALID', reason: 'FIXTURE_RECEIPT_AUTHORITY' };
        return f.trust.authorityResolver(query);
      },
    },
    candidate = (receipt) =>
      without(
        replace(f.bundle, 'ExecutionReceipt', signReceipt(receipt)),
        'RegistrationAuthorization',
      ),
    unrelated = { ...originalReceipt, operationID: c.random(32), executedAt: late },
    missingPermit = without(candidate(unrelated), 'OperationPermit');
  assert.deepEqual(
    dcbor(
      readControl(
        payload(missingPermit, 'ExecutionReceipt'),
        'ExecutionReceipt',
        receiptCertificate,
      ),
    ),
    dcbor(unrelated),
  );
  await t.test('an original receipt with missing dependencies remains indeterminate', () => {
    const result = verdict(
      'MDOC',
      f,
      without(candidate(originalReceipt), 'OperationPermit'),
      trust,
    );
    assert.equal(result.overall, 'INDETERMINATE', result.reason);
    assert.notEqual(result.dimensions.integrity?.overall, 'INVALID');
  });
  await t.test(
    'another signed receipt cannot establish credential expiry without its permit',
    () => {
      const result = verdict('MDOC', f, missingPermit, trust);
      assert.equal(result.overall, 'INDETERMINATE', result.reason);
      assert.notEqual(result.dimensions.integrity?.overall, 'INVALID');
    },
  );
  await t.test(
    'available permit exposes the unrelated operation as an authorization failure',
    () => {
      const result = verdict('MDOC', f, candidate(unrelated), trust);
      assert.equal(result.overall, 'INVALID');
      assert.equal(result.dimensions.authorization?.overall, 'INVALID', result.reason);
      assert.notEqual(result.dimensions.integrity?.overall, 'INVALID');
    },
  );
  await t.test(
    'available invalid document mathematics still dominates missing dependencies',
    () => {
      const result = verdict('MDOC', f, corrupt(missingPermit, 'COSE'), trust);
      assert.equal(result.overall, 'INVALID');
      assert.equal(result.reason, 'MDOC_DOCUMENT_SIGNATURE');
      assert.equal(result.dimensions.integrity?.overall, 'INVALID');
    },
  );
  await t.test('available invalid issuer mathematics still dominates missing dependencies', () => {
    const broken = mdocVariant(f, () => {}, { badSignature: true }),
      result = verdict('MDOC', f, replace(missingPermit, 'PersonalMdoc', broken), trust);
    assert.equal(result.overall, 'INVALID');
    assert.equal(result.reason, 'COSE_SIGNATURE');
    assert.equal(result.dimensions.integrity?.overall, 'INVALID');
  });
});

test('an unsupported classical issuer outranks an indeterminate authority result in the package', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const base = await fixture('CMS'),
    f = x509Fixture(base, now(), { issuerAlgorithm: 'secp256k1' }),
    issuer = (decide) => ({
      authorityResolver: (query) =>
        query.role === 'ISSUER' ? decide(query) : f.trust.authorityResolver(query),
    }),
    check = (trust = {}) => {
      const result = verdict('CMS', f, f.bundle, { ...f.trust, ...trust });
      return [result.overall, result.reason];
    };
  const unsupported = ['UNSUPPORTED', 'CLASSICAL_ALGORITHM_UNSUPPORTED'];
  assert.deepEqual(check(), unsupported);
  // An INDETERMINATE authority result does not end evaluation before the S2 classification.
  assert.deepEqual(
    check(issuer(() => ({ overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_UNKNOWN' }))),
    unsupported,
  );
  assert.deepEqual(
    check(issuer(() => ({ overall: 'INVALID', reason: 'AUTHORITY_REVOKED' }))),
    ['INVALID', 'AUTHORITY_REVOKED'],
  );
});

test('the post-quantum subset reports an X.509 document certificate under a classical issuer', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const base = await fixture('CMS'),
    subset = { postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v1' },
    issuerDecision = (f, decide) => (query) =>
      query.role === 'ISSUER' ? decide(query) : f.trust.authorityResolver(query);
  for (const issuerAlgorithm of ['ec', 'ed25519']) {
    const f = x509Fixture(base, now(), { issuerAlgorithm }),
      check = (trust) => verdict('CMS', f, f.bundle, { ...f.trust, ...trust });
    // Without the selection the classical issuer path is unchanged.
    assert.equal(check({}).overall, 'VALID', issuerAlgorithm);
    const refused = check(subset);
    assert.equal(refused.overall, 'UNSUPPORTED', issuerAlgorithm);
    assert.equal(refused.reason, 'PQ_SUBSET_CLASSICAL_ISSUER');
    assert.deepEqual(refused.dimensions.issuerTrust, {
      overall: 'UNSUPPORTED',
      reason: 'PQ_SUBSET_CLASSICAL_ISSUER',
    });
    // A revoked issuer authority is INVALID ahead of the subset result.
    const revoked = check({
      ...subset,
      authorityResolver: issuerDecision(f, () => ({
        overall: 'INVALID',
        reason: 'AUTHORITY_REVOKED',
      })),
    });
    assert.equal(revoked.overall, 'INVALID');
    assert.equal(revoked.reason, 'AUTHORITY_REVOKED');
    // Missing issuer authority information, returned or thrown, does not hide it.
    for (const decide of [
      () => ({ overall: 'INDETERMINATE', reason: 'AUTHORITY_STATUS_UNKNOWN' }),
      () => {
        throw new VerificationError('ISSUER_AUTHORITY_OFFLINE', 'INDETERMINATE', 'issuerTrust');
      },
    ]) {
      assert.equal(check({ authorityResolver: issuerDecision(f, decide) }).overall, 'INDETERMINATE');
      const unknown = check({ ...subset, authorityResolver: issuerDecision(f, decide) });
      assert.equal(unknown.overall, 'UNSUPPORTED');
      assert.equal(unknown.reason, 'PQ_SUBSET_CLASSICAL_ISSUER');
    }
    // A document certificate that the configured issuer key did not sign stays INVALID.
    const other = x509Fixture(base, now(), { issuerAlgorithm });
    assert.equal(
      verdict('CMS', other, other.bundle, {
        ...other.trust,
        ...subset,
        issuerPublicKey: f.trust.issuerPublicKey,
        issuanceScope: f.trust.issuanceScope,
      }).overall,
      'INVALID',
    );
  }
  for (const issuerAlgorithm of ['ml-dsa-65', 'ml-dsa-87']) {
    const f = x509Fixture(base, now(), { issuerAlgorithm });
    assert.equal(verdict('CMS', f, f.bundle, { ...f.trust, ...subset }).overall, 'VALID');
  }
  // An unknown selection is verifier configuration: it throws before input evaluation.
  const f = x509Fixture(base);
  assert.throws(
    () => verdict('CMS', f, f.bundle, { ...f.trust, postQuantumSubset: 'CERTCONCORD-PQ-SUBSET-v2' }),
    { code: 'ECP_POST_QUANTUM_SUBSET' },
  );
});

// S2 for a complete package at the default tier A deadline: everything is signed 30 seconds
// before it and verified 30 seconds after it. The WebAuthn activation signature is
// ecdsa-p256 as well, so the coverage source always answers for it.
async function deadlinePackage(t, { issuerAlgorithm, timestamp } = {}) {
  const deadline = CLASSICAL_TIER_DEADLINES.A,
    at = deadline - 30;
  t.mock.timers.enable({ apis: ['Date'], now: at * 1000 });
  const base = await fixture('CMS', timestamp !== undefined),
    tsa = timestamp?.(at),
    f = x509Fixture(base, at, {
      issuerAlgorithm,
      timestamp: tsa && {
        issue: (imprint) => tsa.issue(imprint),
        trust: { ...tsa.trust, status: () => true },
      },
    }),
    check = (trust) => {
      const result = verdict('CMS', f, f.bundle, { ...f.trust, ...trust });
      return result.overall === 'VALID' ? 'VALID' : `${result.overall} ${result.reason}`;
    };
  t.mock.timers.setTime((at + 5) * 1000);
  assert.equal(check(), 'VALID');
  t.mock.timers.setTime((deadline + 30) * 1000);
  const queries = [],
    covering =
      (...roles) =>
      (query) => {
        queries.push(query);
        return ['WEBAUTHN_ACTIVATION', ...roles].includes(query.role) ? { coverUpperBound: query.deadline - 1 } : undefined;
      };
  return { at, deadline, bundle: f.bundle, trust: f.trust, check, covering, queries };
}
const DEADLINE_NO_POE = 'INDETERMINATE CLASSICAL_DEADLINE_NO_POE',
  classicalTSA = (at) => classicalTimestampAuthority({ at, accuracySeconds: 0 });

for (const issuerAlgorithm of ['ec', 'ed25519'])
  test(`S2 package: an uncovered ${issuerAlgorithm} certificate issuer signature stops counting`, async (t) => {
    const { check, covering, queries, bundle } = await deadlinePackage(t, { issuerAlgorithm });
    assert.equal(check({ classicalCoverage: covering('DOCUMENT_TIMESTAMP') }), DEADLINE_NO_POE);
    // The ML-DSA-87 document signature is not asked about.
    assert.deepEqual(
      queries.map((query) => query.role),
      ['CERTIFICATE_ISSUER'],
    );
    assert.equal(
      queries[0].signatureHash,
      c
        .sha256(p.parseCertificate(payload(bundle, 'Certificate')).signature)
        .toString('hex'),
    );
    assert.equal(check({ classicalCoverage: covering('CERTIFICATE_ISSUER') }), 'VALID');
  });

for (const issuerAlgorithm of ['ec', 'ed25519'])
  test(`S2 package: an ML-DSA document timestamp covers the ${issuerAlgorithm} certificate issuer signature`, async (t) => {
    const { at, check, covering, queries } = await deadlinePackage(t, {
      issuerAlgorithm,
      timestamp: (at) => selectedTimestampAuthority({ at }),
    });
    assert.equal(check({ classicalCoverage: covering() }), 'VALID');
    assert.deepEqual(queries, []);
    // The timestamp states one second of accuracy; its upper bound must be before the deadline.
    const id = issuerAlgorithm === 'ec' ? 'ecdsa-p256' : 'ed25519';
    assert.equal(check({ classicalDeadlines: { [id]: at + 2 } }), 'VALID');
    assert.equal(check({ classicalDeadlines: { [id]: at + 1 } }), DEADLINE_NO_POE);
  });

test('S2 package: only the coverage source covers a classical document timestamp', async (t) => {
  const { check, covering, queries } = await deadlinePackage(t, { timestamp: classicalTSA });
  assert.equal(check({ classicalCoverage: covering('CERTIFICATE_ISSUER') }), DEADLINE_NO_POE);
  assert.deepEqual(
    queries.map((query) => query.role),
    ['WEBAUTHN_ACTIVATION', 'DOCUMENT_TIMESTAMP'],
  );
  assert.equal(check({ classicalCoverage: covering('DOCUMENT_TIMESTAMP') }), 'VALID');
});

test('S2 package: a classical document timestamp does not cover a classical certificate issuer', async (t) => {
  const { check, covering } = await deadlinePackage(t, {
    issuerAlgorithm: 'ec',
    timestamp: classicalTSA,
  });
  assert.equal(check({ classicalCoverage: covering('DOCUMENT_TIMESTAMP') }), DEADLINE_NO_POE);
  assert.equal(
    check({ classicalCoverage: covering('DOCUMENT_TIMESTAMP', 'CERTIFICATE_ISSUER') }),
    'VALID',
  );
});
