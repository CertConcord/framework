import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const fixture = load('coherent-relative-delegated-retirement.json');
const previous = load(fixture.originalCorpus);
const base = load(previous.baseCorpus);
const ers = load(previous.ersCorpus);
const tsa = load(base.timestampCorpus);
const external = load(fixture.delegatedCorpus).mtc;
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const bytes = row => b64(row.base64);
const envelope = row => ({raw: b64(row.rawBase64), signature: b64(row.signatureBase64)});
const joined = row => Buffer.concat([b64(row.rawBase64), b64(row.signatureBase64)]);
const expected = id => {
  const row = fixture.cases.find(item => item.id === `delegated-retirement-${id}`);
  assert(row, id);
  return row;
};

test('same original keeps the direct document status and resolves a distinct delegated fact', () => {
  assert.equal(fixture.format, 'original-coherent-delegated-retirement-v1');
  const documentDer = bytes(base.document);
  const signedDataDer = bytes(ers.signedData.good);
  const certificateDer = bytes(base.certificates.target);
  const issuerDer = bytes(base.certificates.issuer);
  const caSigningDer = bytes(base.certificates.caSigning);
  const responderDer = bytes(base.certificates.responder);
  const directDer = bytes(base.records.direct);
  const delegatedDer = bytes(base.records.good);
  assert.equal(sha(directDer), fixture.expected.documentDirectRecordSha256);
  assert.equal(sha(delegatedDer), fixture.expected.documentDelegatedRecordSha256);
  const relative = {policy: base.ldpPolicy,
    ldpResponseBytes: bytes(base.responses.valid)};
  const statusPolicy = issuer => ({issuerSha256: sha(issuer),
    sourceId: base.status.sourceId, compromiseMode: 'use-invalidity-date'});
  const receipt = recordSha256 => ({recordSha256,
    observedAt: base.status.observedAt, sourceId: base.status.sourceId});
  const statusReceipts = Object.fromEntries([directDer, delegatedDer].map(row =>
    [sha(row), receipt(sha(row))]));
  const timestamp = {tsaDer: bytes(tsa.objects.tsa),
    issuerDer: bytes(tsa.objects['tsa-ca']),
    policy: {tsaSha256: tsa.objects.tsa.sha256,
      issuerSha256: tsa.objects['tsa-ca'].sha256, ...base.timestampPolicy}};
  const documentInput = issuer => ({documentDer, signedDataDer, certificateDer,
    relative, timestamp, archive: timestamp, evidence: timestamp,
    lt: {issuerDer: issuer, evaluatedAt: base.status.evaluatedAt,
      statusPolicy: statusPolicy(issuer), statusReceipts,
      responderDer, responderRelative: {
        policy: base.source.responderPolicy,
        landmarkPublication: bytes(base.source.landmarkPublication),
        referenceCheckpoint: {treeSize: base.source.reference.treeSize,
          rootHash: Buffer.from(base.source.reference.rootHashHex, 'hex')},
        checkpointSignatures: base.source.responderSignatures.map(row => ({idHex: row.idHex,
          message: b64(row.message), signature: b64(row.signature)})),
        subtreeConsistencyProof: Buffer.from(base.source.responderConsistencyHex, 'hex')}}});
  const directDocument = assessCadesMtcSignature(documentInput(caSigningDer));
  assert.equal(directDocument.decision, expected('direct-document').expected);
  assert.equal(directDocument.certificateSha256, sha(certificateDer));
  assert.equal(directDocument.longTerm.statusRecords.length, 2);
  assert.deepEqual(new Set(directDocument.longTerm.statusRecords.map(row => row.recordSha256)),
    new Set([fixture.expected.documentDelegatedRecordSha256,
      fixture.expected.documentDirectRecordSha256]));
  const wrongIssuer = assessCadesMtcSignature(documentInput(issuerDer));
  assert.equal(wrongIssuer.decision, expected('wrong-issuer-document').expected);
  assert.equal(wrongIssuer.reason, expected('wrong-issuer-document').reason);

  const directInput = {targetDer: certificateDer, issuerDer: caSigningDer, relative,
    evaluatedAt: previous.statusHistory.evaluatedAt,
    statusPolicy: previous.statusHistory.statusPolicy,
    publicationPolicy: previous.statusHistory.publicationPolicy,
    premises: previous.statusHistory.premises,
    resolutionHead: {entries: [directDer],
      anchor: previous.statusHistory.resolutionHead.anchor, proof: Buffer.alloc(0),
      head: envelope(previous.statusHistory.resolutionHead.head),
      monitor: envelope(previous.statusHistory.resolutionHead.monitor)}, laterHeads: []};
  const direct = resolveStatusHistory(directInput);
  assert.equal(direct.decision, expected('direct-history').expected);
  const delegatedInput = {targetDer: certificateDer, issuerDer, relative,
    evaluatedAt: external.evaluatedAt, statusPolicy: external.statusPolicy,
    publicationPolicy: external.publicationPolicy, premises: external.premises,
    resolutionHead: {entries: [delegatedDer], anchor: external.resolutionHead.anchor,
      proof: Buffer.alloc(0), head: envelope(external.resolutionHead.head),
      monitor: envelope(external.resolutionHead.monitor)}, laterHeads: [],
    responderCertificates: [responderDer], responderProofs: [{
      certificateSha256: sha(responderDer), relative: {
        policy: base.source.responderPolicy,
        landmarkPublication: bytes(base.source.landmarkPublication),
        referenceCheckpoint: {treeSize: base.source.reference.treeSize,
          rootHash: Buffer.from(base.source.reference.rootHashHex, 'hex')},
        checkpointSignatures: base.source.responderSignatures.map(row => ({idHex: row.idHex,
          message: b64(row.message), signature: b64(row.signature)})),
        subtreeConsistencyProof: Buffer.from(base.source.responderConsistencyHex, 'hex')}}]};
  const delegated = resolveStatusHistory(delegatedInput);
  assert.equal(delegated.decision, expected('supplemental-history').expected);
  assert.equal(resolveStatusHistory({...delegatedInput, premises: undefined}).decision,
    expected('no-delegated-premises').expected);
  assert.equal(direct.stream.scope, fixture.expected.documentStatusScope);
  assert.equal(delegated.stream.scope, fixture.expected.supplementalStatusScope);
  assert.notEqual(direct.stream.scope, delegated.stream.scope);
  assert.equal(direct.stream.sourceId, delegated.stream.sourceId);
  const requirement = policy => ({role: policy.role, subjectId: policy.subjectId,
    scope: policy.scope, sourceId: policy.sourceId, targetSha256: sha(certificateDer)});
  const historical = (policy, facts) => assessHistory({stateAt: previous.authority.stateAt,
    knownAt: previous.authority.knownAt,
    policy: {profileId: policy.profileId, requirements: [requirement(policy)]}, facts});
  const matrix = [
    ['direct-direct', previous.statusHistory.statusPolicy, direct.facts],
    ['direct-delegated', previous.statusHistory.statusPolicy, delegated.facts],
    ['delegated-direct', external.statusPolicy, direct.facts],
    ['delegated-delegated', external.statusPolicy, delegated.facts]
  ];
  for (const [name, policy, facts] of matrix) {
    const result = historical(policy, facts);
    const row = expected(name);
    assert.equal(result.decision, row.expected, name);
    assert.deepEqual(result.reasons.map(reason => reason.code), row.reasons, name);
  }
  const jointPolicy = {profileId: previous.statusHistory.statusPolicy.profileId,
    requirements: [requirement(previous.statusHistory.statusPolicy),
      requirement(external.statusPolicy)]};
  const joint = facts => assessHistory({stateAt: previous.authority.stateAt,
    knownAt: previous.authority.knownAt, policy: jointPolicy, facts});
  for (const [name, facts] of [
    ['joint-both', [...direct.facts, ...delegated.facts]],
    ['joint-direct-only', direct.facts],
    ['joint-delegated-only', delegated.facts],
    ['joint-none', []]
  ]) {
    const row = expected(name);
    const result = joint(facts);
    assert.equal(result.decision, row.expected, name);
    assert.deepEqual(result.reasons, row.reasons, name);
  }
});

test('new signed retirement inventory and receipts retain both distinct status heads', () => {
  const source = previous.publication;
  const publication = {entries: source.entries.map(bytes),
    head: envelope(source.head), monitor: envelope(source.monitor),
    proof: bytes(source.proof)};
  const evidence = Object.fromEntries(Object.entries(previous.retirement.originals).map(
    ([id, row]) => [id, bytes(row)]));
  evidence['publication-head'] = joined(source.head);
  evidence['monitor-observation'] = joined(source.monitor);
  evidence['consistency-proof'] = bytes(source.proof);
  publication.entries.forEach((row, index) => { evidence[`log-entry:${index}`] = row; });
  for (const [id, row] of Object.entries(fixture.addedOriginals)) {
    evidence[id] = bytes(row);
    assert.equal(sha(evidence[id]), row.sha256, id);
  }
  assert.notEqual(sha(evidence['status-publication-head']),
    sha(evidence['delegated-status-publication-head']));
  assert.notEqual(sha(evidence['status-monitor-observation']),
    sha(evidence['delegated-status-monitor-observation']));
  const manifest = envelope(fixture.manifest);
  assert.equal(sha(manifest.raw), fixture.manifest.rawSha256);
  assert.equal(sha(manifest.signature), fixture.manifest.signatureSha256);
  const signedBy = (item, domain, spkiBase64) => verify(null,
    Buffer.concat([Buffer.from(`${domain}\0`, 'ascii'), item.raw]),
    createPublicKey({key: b64(spkiBase64), format: 'der', type: 'spki'}),
    item.signature);
  assert(signedBy(manifest, 'MTC-DV-RETIREMENT-MANIFEST-v1',
    fixture.policy.inventoryPublicKeySpkiBase64));
  const manifestRow = JSON.parse(manifest.raw.toString('utf8'));
  assert.equal(manifestRow.items.length, fixture.expected.itemCount);
  assert.equal(Object.keys(fixture.receipts).length, fixture.expected.itemCount);
  assert.equal(fixture.policy.required.length,
    previous.retirement.policy.required.length + 2);
  const retrieved = manifestRow.items.map(row => {
    assert.equal(sha(evidence[row.id]), row.sha256, row.id);
    const original = fixture.receipts[row.id];
    assert.equal(sha(b64(original.rawBase64)), original.rawSha256, row.id);
    assert.equal(sha(b64(original.signatureBase64)), original.signatureSha256, row.id);
    assert(signedBy(envelope(original), 'MTC-DV-ARCHIVE-RETRIEVAL-v1',
      fixture.policy.archivePublicKeySpkiBase64), row.id);
    return {id: row.id, bytes: evidence[row.id], receipt: envelope(original)};
  });
  const closure = (id, patch = {}) => assessRawRetirementClosure({
    policy: fixture.policy, publication, manifest,
    retrieved: retrieved.map(row => row.id === id ? {...row, ...patch} : row),
    checkAt: previous.retirement.checkAt});
  const complete = closure();
  assert.equal(complete.decision, expected('all-originals').expected);
  assert.equal(complete.itemCount, fixture.expected.itemCount);
  const negatives = [
    ['missing-delegated-head', 'delegated-status-publication-head', {bytes: null}],
    ['missing-delegated-monitor-receipt', 'delegated-status-monitor-observation', {receipt: null}],
    ['changed-delegated-head', 'delegated-status-publication-head', {bytes: Buffer.from('wrong head')}],
    ['missing-direct-status', 'historical-status-direct', {bytes: null}],
    ['missing-delegated-status', 'historical-status', {bytes: null}]
  ];
  for (const [name, id, patch] of negatives) {
    const row = expected(name);
    assert.equal(row.itemId, id);
    const result = closure(id, patch);
    assert.equal(result.decision, row.expected, name);
    assert(result.reasons.some(reason => reason.id === id && reason.code === row.reason), name);
  }
  assert.deepEqual(fixture.cases.map(row => row.id), [
    'direct-document', 'wrong-issuer-document', 'direct-history',
    'supplemental-history', 'direct-direct', 'direct-delegated',
    'delegated-direct', 'delegated-delegated',
    'joint-both', 'joint-direct-only', 'joint-delegated-only', 'joint-none',
    'no-delegated-premises', 'all-originals',
    ...negatives.map(([name]) => name)].map(id => `delegated-retirement-${id}`));
});
