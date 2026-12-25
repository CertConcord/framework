import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessHolderEvidence} from './holder-evidence.mjs';
import {assessRawErs} from './raw-ers.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-holder-evidence.json');
const vectors = load('raw-holder-evidence-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');

const holders = corpus.holders;
const DOMAIN = Buffer.from('MTC-DV-PUBLICATION-HEAD-v1\0', 'ascii');
const H = bytes => createHash('sha256').update(bytes).digest();
const leafHash = entry => H(Buffer.concat([Buffer.from([0]), entry]));
const nodeHash = (left, right) => H(Buffer.concat([Buffer.from([1]), left, right]));
// RFC 9162 section 2.1.3.2: the root an inclusion path gives for a leaf, or null when the path does not fit.
function inclusionRoot(index, size, leaf, path) {
  if (path.length % 32 || index >= size) return null;
  let fn = index, sn = size - 1, r = leaf;
  for (let at = 0; at < path.length; at += 32) {
    const p = path.subarray(at, at + 32);
    if (sn === 0) return null;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else r = nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 ? r : null;
}
// The transparency-log facts of the main holder, derived from the bytes: the signed head verifies under the log key,
// and the kept inclusion path takes the logged entry at its index to the signed root.
function deriveMain(proof, checkpoint) {
  const {log} = holders.main;
  const logged = decode(log.entries[log.entryIndex]);
  const raw = checkpoint.subarray(0, log.headBytes), signature = checkpoint.subarray(log.headBytes);
  const key = createPublicKey({key: Buffer.from(log.logPublicKeySpkiBase64, 'base64'), format: 'der', type: 'spki'});
  const head = JSON.parse(raw.toString('utf8'));
  const signed = key.asymmetricKeyType === 'ml-dsa-87' && verify(null, Buffer.concat([DOMAIN, raw]), key, signature);
  const rootHex = inclusionRoot(log.entryIndex, head.treeSize, leafHash(logged), proof)?.toString('hex');
  return {proofVerified: signed && head.logId === log.logId && rootHex === head.rootSha256,
    entrySha256: sha(logged), hashes: ['sha256'], classicalSignatures: []};
}
// The facts of the relative holder: the existing relative issuance check run on the frozen bytes.
const relative = load('raw-mtc-relative.json');
function deriveRelative() {
  const result = assessRawMtcRelativeIssuance({certificateDer: decode(relative.objects['relative-one']), policy: relative.policy,
    landmarkPublication: decode(relative.publication), subtreeConsistencyProof: Buffer.from(relative.subtreeProofHex, 'hex'),
    checkpointSignatures: ['ca', 'mirror'].map(role => ({idHex: relative.checkpoints[role].idHex,
      message: decode(relative.checkpoints[role].message), signature: decode(relative.checkpoints[role].signature)}))});
  return {proofVerified: result.decision === 'RELATIVE_ISSUANCE_BOUND', entrySha256: result.certificateSha256,
    hashes: ['sha256'], classicalSignatures: result.classicalSignatures};
}

test('holder corpus pins every item, the log, the frozen relative bytes and the commitment', () => {
  assert.equal(corpus.format, 'original-holder-evidence-corpus-v1');
  assert.equal(vectors.format, 'original-holder-evidence-cases-v1');
  const items = [...Object.values(corpus.tsas).flatMap(t => [t.issuer, t.tsa]), ...Object.values(corpus.records), ...holders.main.log.entries,
    ...Object.values(holders).flatMap(h => ['entry', 'proof', 'checkpoint', 'document', 'blinding'].filter(k => h[k]).map(k => h[k]))];
  for (const item of items) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  for (const t of Object.values(corpus.tsas)) {
    assert.equal(t.policy.tsaSha256, t.tsa.sha256);
    assert.equal(t.policy.issuerSha256, t.issuer.sha256);
  }
  assert.notEqual(corpus.tsas.A.issuer.sha256, corpus.tsas.B.issuer.sha256);
  assert.equal(corpus.tsas.A.protectedUntil, Date.UTC(2036, 0, 1) / 1000);
  // The main log: the kept entry is the logged entry at its index, and the signed root is that of all entries.
  const {log} = holders.main;
  assert.deepEqual(decode(holders.main.entry), decode(log.entries[log.entryIndex]));
  const leaves = log.entries.map(item => leafHash(decode(item)));
  assert.equal(leaves.length, 3);
  const head = JSON.parse(decode(holders.main.checkpoint).subarray(0, log.headBytes).toString('utf8'));
  assert.deepEqual(Object.keys(head), ['version', 'logId', 'treeSize', 'rootSha256', 'issuedAt']);
  assert.equal(head.rootSha256, nodeHash(nodeHash(leaves[0], leaves[1]), leaves[2]).toString('hex'));
  assert.equal(decode(holders.main.checkpoint).length - log.headBytes, 4627);
  const entry = decode(holders.main.entry);
  assert.equal(entry.subarray(0, 16).toString('ascii'), 'holder-entry-v1\n');
  assert.equal(decode(holders.main.blinding).length, 32);
  // The relative holder: unchanged frozen bytes and no document.
  assert.deepEqual(decode(holders.relative.entry), decode(relative.objects['relative-one']));
  assert.equal(decode(holders.relative.proof).toString('hex'), relative.subtreeProofHex);
  assert.deepEqual(decode(holders.relative.checkpoint), Buffer.concat(['ca', 'mirror'].flatMap(role =>
    [decode(relative.checkpoints[role].message), decode(relative.checkpoints[role].signature)])));
  assert.equal(holders.relative.document, undefined);
  // Every fact set the cases use is what the bytes give.
  assert.deepEqual(deriveMain(decode(holders.main.proof), decode(holders.main.checkpoint)), corpus.facts.main);
  assert.deepEqual(deriveRelative(), corpus.facts.relative);
  assert.equal(corpus.facts.relative.classicalSignatures.length, 2);
  assert(corpus.facts.relative.classicalSignatures.every(s => s.algorithm === 'ed25519'));
});

// The frozen P5.3 transfer corpus, replayed as in raw-transfer-claims.test.mjs for its unmodified cases.
const transferFixture = load('raw-transfer-claims.json');
const {retirement} = load('coherent-document-evidence.json');
const signed = item => Buffer.concat([Buffer.from(item.rawBase64, 'base64'), Buffer.from(item.signatureBase64, 'base64')]);
const originals = {...Object.fromEntries(Object.entries(retirement.originals).map(([id, item]) => [id, decode(item)])),
  'publication-head': signed(retirement.publication.head), 'monitor-observation': signed(retirement.publication.monitor),
  'consistency-proof': decode(retirement.publication.proof)};
for (const [index, item] of retirement.publication.entries.entries()) originals[`log-entry:${index}`] = decode(item);
function transfer(id) {
  const vector = transferFixture.cases.find(item => item.id === id);
  const original = name => transferFixture.originals[name];
  const handoffs = vector.handoffs.map(name => ({raw: Buffer.from(original(name).rawBase64, 'base64'),
    predecessorSignature: Buffer.from(original(name).predecessorSignatureBase64, 'base64'),
    successorSignature: Buffer.from(original(name).successorSignatureBase64, 'base64')}));
  const observations = vector.observations.map(name => ({raw: Buffer.from(original(name).rawBase64, 'base64'),
    signature: Buffer.from(original(name).signatureBase64, 'base64')}));
  const supplied = vector.observations.flatMap(name => {
    const record = JSON.parse(Buffer.from(original(name).rawBase64, 'base64').toString('utf8'));
    return record.items.map(item => ({handoffId: record.handoffId, itemId: item.id, bytes: originals[item.id]}));
  });
  const policy = {initialCustodianId: 'mtc-issuer', observerId: 'observer', selectedAt: transferFixture.requiredSet.selectedAt,
    retiredAt: retirement.policy.retiredAt, documentThrough: retirement.policy.documentThrough,
    requiredSetSha256: transferFixture.requiredSetSha256,
    custodianKeys: ['mtc-issuer', 'archive-A', 'archive-B'].map(key => ({id: key, publicKeySpkiBase64: transferFixture.policy[key]})),
    observerPublicKeySpkiBase64: transferFixture.policy.observer};
  return {policy, requiredSetRaw: Buffer.from(transferFixture.requiredSetRawBase64, 'base64'), handoffs, observations, supplied};
}

const time = name => vectors.times[name];
// The verifier's admitted evidence for each timestamp of a record: the certificates, policy and protection end of
// the TSA the corpus names for it.
const admitted = label => ({tsaDer: decode(corpus.tsas[label].tsa), issuerDer: decode(corpus.tsas[label].issuer),
  policy: corpus.tsas[label].policy, protectedUntil: corpus.tsas[label].protectedUntil});
const record = id => ({evidenceDer: decode(corpus.records[id]),
  timestampEvidence: corpus.records[id].timestamps.map(chain => chain.map(admitted))});
// A bound record per use: SUPPORTS or its first reason.
const recordOutcome = r => [r.decision, ...['entry', 'document'].filter(layer => r[layer])
  .map(layer => `${layer}=${r[layer].supports ? 'SUPPORTS' : r[layer].reasons[0]}`)].join(' ');
export function holderInput(vector) {
  const hashValidUntil = {sha256: time('defaultHashEnd'), sha384: time('defaultHashEnd'), sha512: time('defaultHashEnd')};
  for (const [hash, name] of Object.entries(vector.hashValidUntil ?? {})) hashValidUntil[hash] = time(name);
  const policy = {at: time(vector.at), retainThrough: time('retainThrough'), hashValidUntil,
    commitment: corpus.commitment};
  const holder = holders[vector.holder];
  const entry = decode(holder.entry), proof = decode(holder.proof), checkpoint = decode(holder.checkpoint);
  if (vector.keptEntryByteChanged) entry[0] ^= 1;
  if (vector.proofByteChanged) proof[0] ^= 1;
  // The supplied facts are the corpus fact set the case names, checked here against what the kept bytes give.
  const facts = corpus.facts[vector.facts ?? vector.holder];
  assert.deepEqual(vector.holder === 'main' ? deriveMain(proof, checkpoint) : deriveRelative(), facts);
  const input = {policy, entry, proof, checkpoint, entryFacts: structuredClone(facts),
    records: (vector.records ?? []).map(record)};
  if (holder.document) {
    input.document = decode(holder.document);
    if (vector.documentByteChanged) input.document[0] ^= 1;
    input.blinding = decode(holder.blinding).subarray(0, vector.blindingBytes ?? 32);
  }
  if (vector.succession) input.succession = {initialArchiveId: vector.succession.transfer ? 'mtc-issuer' : 'archive-A',
    answeringArchiveId: vector.succession.answeringArchiveId,
    ...(vector.succession.transfer ? {transfer: transfer(vector.succession.transfer)} : {})};
  for (const field of vector.omit ?? []) {
    if (field === 'retainThrough') delete policy.retainThrough;
    else delete input[field];
  }
  return input;
}
const outcome = result => result && (['INDETERMINATE', 'REJECTED', 'UNSUPPORTED'].includes(result.decision)
  ? result.reasons[0] : result.decision);

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.expectedError) {
    assert.throws(() => assessHolderEvidence(holderInput(vector)), {code: vector.expectedError});
    return;
  }
  const result = assessHolderEvidence(holderInput(vector));
  assert.equal(outcome(result.entry), vector.expected.entry, 'entry');
  assert.equal(outcome(result.document), vector.expected.document, 'document');
  assert.equal(outcome(result.succession) ?? null, vector.expected.succession ?? null, 'succession');
  if (vector.expectedRecords) assert.deepEqual(result.records.map(recordOutcome), vector.expectedRecords);
  // A negative layer decision is never a document conclusion.
  for (const layer of [result.entry, result.document]) assert.notEqual(layer.decision, 'VALID');
});

// assessRawErs keeps SHA-256 as the only initial chain unless the caller admits another, and then hashes the
// group members under the initial chain's algorithm.
test('a SHA-512 initial chain binds only when the caller admits it', () => {
  const entry = decode(holders.main.entry), proof = decode(holders.main.proof), checkpoint = decode(holders.main.checkpoint);
  const {protectedUntil, ...tsaEvidence} = admitted('A');
  const input = {evidenceDer: decode(corpus.records['main-group-sha512']), objectDer: entry, alsoBoundDer: [proof, checkpoint],
    timestampEvidence: [[tsaEvidence]]};
  assert.deepEqual(assessRawErs(input).reasons, ['ERS_INITIAL_ALGORITHM']);
  assert.equal(assessRawErs({...input, initialChainAlgorithms: ['sha512']}).decision, 'BOUND_CLAIMS');
  assert.deepEqual(assessRawErs({...input, initialChainAlgorithms: ['sha256']}).reasons, ['ERS_INITIAL_ALGORITHM']);
  for (const bad of [[], ['sha384'], ['sha512', 'sha512'], 'sha512'])
    assert.throws(() => assessRawErs({...input, initialChainAlgorithms: bad}), {code: 'ERS_INPUT'});
});

test('the rebinding record cannot be made from the entry alone: its object is the blinding value and document', () => {
  const vector = vectors.cases.find(item => item.id === 'holder-rebinding-in-time');
  const input = holderInput(vector);
  delete input.document;
  const result = assessHolderEvidence(input);
  assert.equal(outcome(result.document), 'HOLDER_DOCUMENT_UNAVAILABLE');
  assert.equal(outcome(result.entry), 'RENEWAL_BOUND');
});
