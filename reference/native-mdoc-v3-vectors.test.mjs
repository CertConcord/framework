import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { dcbor, decodeCBOR, der, generate, H, integer, octet, oid, seq } from './core.mjs';
import { algID, issueCertificate, name, OID, signCMS } from './pki.mjs';
import { intervalBound } from './timestamp.mjs';
import { createVerifier } from './sdk/index.mjs';
import { loadTrust } from './verify-vectors.mjs';
import { verifyPersonalMdoc } from './signer-mdoc.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import {
  loadNativeMdocV3Corpus,
  nativeMdocV3Directory,
  runNativeMdocV3Documents,
  runNativeMdocV3Retained,
} from './native-mdoc-v3-vectors.mjs';

const manifestBytes = readFileSync(join(nativeMdocV3Directory, 'manifest.json'));
const manifest = JSON.parse(manifestBytes);

test('native mdoc v3 checks direct WebAuthn activation and trusted time separately', () => {
  const rows = runNativeMdocV3Documents();
  const byID = Object.fromEntries(rows.map(({ id, actual }) => [id, actual]));
  assert.equal(rows.length, 7);
  // The complete operations are after the tier A deadline: their retained ES256 WebAuthn
  // assertions have no post-quantum time evidence before it (S2). historicalExpected keeps the
  // verdict published before that rule.
  for (const id of ['original', 'activation-full', 'time-full']) {
    assert.equal(byID[id].overall, 'INDETERMINATE');
    assert.equal(byID[id].reason, 'CLASSICAL_DEADLINE_NO_POE');
    assert.equal(byID[id].activation, undefined);
    const { historicalExpected } = manifest.documents.find((entry) => entry.id === id);
    assert.equal(historicalExpected.overall, 'VALID');
    assert.equal(historicalExpected.activation.activation, 'EVIDENCE_VERIFIED');
    assert.equal(historicalExpected.activation.activationCredential, 'PERMIT_AUTHORITY_ATTESTED');
  }
  for (const id of ['activation-missing', 'time-missing', 'original-without-time']) {
    assert.equal(byID[id].overall, 'INDETERMINATE');
    assert.equal(byID[id].reason, 'ECP_MISSING_OBJECT');
  }
  const conflict = byID['old-retained-timestamp'];
  assert.equal(conflict.overall, 'INVALID');
  assert.equal(conflict.reason, 'TSA_REQUEST_BINDING');
  assert.equal(conflict.dimensions.authorization.overall, 'INDETERMINATE');
});

test('only the activation omission needs a newly bound timestamp', () => {
  function evidence(id) {
    const row = manifest.documents.find((entry) => entry.id === id);
    const bytes = Buffer.from(
      readFileSync(join(nativeMdocV3Directory, row.bytes), 'utf8'),
      'base64',
    );
    const { objects } = decodeCBOR(bytes);
    return {
      leaves: Object.fromEntries(objects.map((o) => [o.type, o.payload])),
      imprint: documentTimestampImprint('MDOC', objects),
    };
  }
  const full = evidence('activation-full'),
    missing = evidence('activation-missing');
  assert(full.leaves.ActivationEvidence);
  assert.notDeepEqual(full.leaves.DocumentTimestamp, missing.leaves.DocumentTimestamp);
  assert.notDeepEqual(full.imprint, missing.imprint);
  delete full.leaves.ActivationEvidence;
  delete full.leaves.DocumentTimestamp;
  delete missing.leaves.DocumentTimestamp;
  assert.deepEqual(full.leaves, missing.leaves);

  const timed = evidence('time-full'),
    untimed = evidence('time-missing');
  assert(timed.leaves.DocumentTimestamp && untimed.leaves.ActivationEvidence);
  delete timed.leaves.DocumentTimestamp;
  assert.deepEqual(timed.leaves, untimed.leaves);
  assert.deepEqual(timed.imprint, untimed.imprint);
  const original = evidence('original'),
    old = evidence('old-retained-timestamp');
  delete original.leaves.ActivationEvidence;
  assert.deepEqual(original.leaves, old.leaves);
  assert.notDeepEqual(original.imprint, old.imprint);
});

test('source-only mdoc v3 retained decisions keep status, authorization and ERS renewal separate', () => {
  const rows = runNativeMdocV3Retained();
  assert.equal(rows.length, 10);
  const byID = Object.fromEntries(rows.map(({ id, actual }) => [id, actual]));
  const historical = Object.fromEntries(
    manifest.retained.cases.map(({ id, historicalExpected }) => [id, historicalExpected]),
  );
  // Historical authorization relies on the retained ES256 WebAuthn assertion (S2).
  for (const row of rows)
    assert.deepEqual(row.actual.historicalAuthorization, {
      overall: 'INDETERMINATE',
      reason: 'CLASSICAL_DEADLINE_NO_POE',
    });
  assert.equal(byID.full.overall, 'INDETERMINATE');
  assert.equal(byID.full.preservation.overall, 'VALID');
  assert.equal(historical.full.overall, 'VALID');
  assert.equal(historical.incident.historicalAuthorization.overall, 'VALID');
  assert.equal(byID.incident.currentAdmissibility.reason, 'AUTHORITY_REVOKED');
  assert.equal(byID.incident.preservation.overall, 'VALID');
  assert.equal(byID.staleTsa.currentAdmissibility.reason, 'TIMESTAMP_STATUS_STALE');
  // The history's own publication proof establishes the incident, independent of the stale
  // document TSA status.
  assert.deepEqual(byID.staleTsaIncident.currentAdmissibility, {
    overall: 'INVALID',
    reason: 'AUTHORITY_REVOKED',
  });
  assert.equal(byID.incompleteHistory.preservation.reason, 'HISTORY_KNOWLEDGE_COVERAGE');
  assert.equal(byID.oneSecondBefore.preservation.overall, 'VALID');
  assert.equal(byID.oneSecondBefore.overall, 'INDETERMINATE');
  assert.equal(historical.oneSecondBefore.overall, 'VALID');
  assert.equal(byID.atCutoff.preservation.reason, 'ERS_HASH_RENEWAL_LATE');
});

test('native mdoc v3 reader checks the pinned inventory and every listed file before verification', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'native-mdoc-v3-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(join(directory, 'files'));
  const index = join(directory, 'manifest.json');
  const replay = () =>
    runNativeMdocV3Documents({
      directory,
      createVerifier: () => assert.fail('unexpected verification'),
    });
  writeFileSync(index, JSON.stringify({ ...manifest, documents: [] }));
  assert.throws(replay, /inventory changed/);
  writeFileSync(index, manifestBytes);
  assert.throws(replay, { code: 'ENOENT' });
  const first = manifest.files[0];
  const bytes = readFileSync(join(nativeMdocV3Directory, first.path));
  bytes[0] ^= 1;
  writeFileSync(join(directory, first.path), bytes);
  assert.throws(
    replay,
    (error) =>
      error.code === 'ERR_ASSERTION' &&
      error.expected === first.sha256 &&
      error.message.split('\n', 1)[0] === first.path,
  );
});

test('native mdoc uses the signed proof bound without relaxing public whole seconds', () => {
  const corpus = loadNativeMdocV3Corpus(nativeMdocV3Directory);
  const entry = manifest.documents.find(({ id }) => id === 'original');
  const config = corpus.config(entry.trust);
  const ecp = decodeCBOR(corpus.read(entry.bytes));
  const leaf = ecp.objects.find(({ type }) => type === 'DocumentTimestamp');
  const imprint = documentTimestampImprint('MDOC', ecp.objects);
  const K = entry.knowledgeTime;
  const D = K - 2;
  const root = generate('ml-dsa-65');
  const tsa = generate('ml-dsa-65');
  let serial = 1000;
  const certificate = (notAfter) =>
    issueCertificate({
      issuer: name('Synthetic Issuer'),
      subject: name('Synthetic TSA'),
      serial: ++serial,
      publicKey: tsa.publicKey,
      notBefore: D - 300,
      notAfter,
      profileID: 'CERTCONCORD-TSA-v1',
    }, root.privateKey);
  const valid = certificate(K + 300);
  config.trust.timestamp.certificate = valid;
  config.trust.timestamp.issuerKey = root.publicKey;
  const trust = loadTrust({ config: () => config }, entry.trust);
  const resolver = trust.authorityResolver;
  const endpoints = [];
  trust.authorityResolver = (query) => {
    if (query.role !== 'TIMESTAMP_AUTHORITY') return resolver(query);
    assert.deepEqual(query.certificate, valid);
    assert.equal(query.knowledgeTime, K);
    endpoints.push(query.stateTime);
    return { overall: 'VALID', reason: 'AUTHORITY_ADMITTED' };
  };

  // Hold the imprint and signing instant fixed across each accuracy pair.
  function verify(second, accuracy, cert = valid, corrupt = false) {
    const date = new Date((second - 1) * 1000).toISOString().slice(0, 19).replace(/[-T:]/g, '');
    const content = seq(
      integer(1),
      oid(trust.timestamp.policy),
      seq(algID(OID.sha512), octet(imprint)),
      integer(++serial),
      der(24, Buffer.from(date + '.999Z')),
      accuracy,
    );
    const token = signCMS(
      { content, contentType: OID.tstInfo, certificate: cert, includeCertificate: true },
      tsa.privateKey,
    );
    if (corrupt) token[token.length - 1] ^= 1;
    leaf.payload = token;
    leaf.id = H('EvidenceLeaf', { type: leaf.type, payload: token });
    ecp.plan.objects.DocumentTimestamp = leaf.id;
    endpoints.length = 0;
    return createVerifier({
      format: entry.format,
      trust: {
        ...trust,
        timestamp: { ...trust.timestamp, certificate: cert, issuerKey: root.publicKey },
      },
    }).verify(dcbor(ecp));
  }

  const exact = seq(der(128, Buffer.of(1)));
  const plus = seq(der(128, Buffer.of(1)), der(129, Buffer.of(1)));
  const minus = seq(der(129, Buffer.from([3, 231]))); // 999 microseconds
  for (const [second, accuracy, width] of [
    [D, exact, 1000n],
    [D, plus, 1001n],
    [K, minus, 999n],
    [K, exact, 1000n],
  ]) {
    const result = verify(second, accuracy);
    // The interval is accepted; the retained ES256 activation assertion then has no
    // post-quantum time evidence before the tier A deadline (S2).
    assert.deepEqual([result.overall, result.reason], ['INDETERMINATE', 'CLASSICAL_DEADLINE_NO_POE']);
    const center = BigInt(second) * 1000000n - 1000n;
    const upper = intervalBound(center + width, 1);
    // The last one asks for a revocation by the knowledge time.
    assert.deepEqual(endpoints, [intervalBound(center - width, -1), upper, ...(upper < K ? [K] : [])]);
  }
  assert.equal(verify(K, plus).reason, 'DOCUMENT_TIMESTAMP_INTERVAL');
  assert.equal(verify(D, exact, certificate(D)).reason, 'DOCUMENT_TIMESTAMP_INTERVAL');
  assert.equal(verify(D, plus, valid, true).reason, 'CMS_SIGNATURE');
  assert.deepEqual(endpoints, []);

  const credential = ecp.objects.find(({ type }) => type === 'PersonalMdoc').payload;
  assert.throws(
    () => verifyPersonalMdoc(credential, {
      ...trust,
      at: D + 0.5,
      knowledgeTime: K,
      proofUpperMicros: BigInt(D) * 1000000n + 500000n,
    }),
    { code: 'PERSONAL_MDOC_KNOWLEDGE_TIME' },
  );
});
