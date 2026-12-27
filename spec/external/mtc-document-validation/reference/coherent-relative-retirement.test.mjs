import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessRawAuthorityHistory} from './raw-authority-history.mjs';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';
import {assessRawPublicationWitness} from './raw-publication-witness.mjs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';
import {relativeOid} from './raw-mtc-issuance.mjs';
import {children, expect, oid, one, raw} from './der.mjs';

const root = new URL('../', import.meta.url);
const load = path => JSON.parse(readFileSync(new URL(path, root)));
const corpus = load('vectors/coherent-relative-retirement.json');
const base = load(`vectors/${corpus.baseCorpus}`);
const ers = load(`vectors/${corpus.ersCorpus}`);
const {authority, publication, statusHistory, targetProof, retirement} = corpus;
const tsa = load(`vectors/${base.timestampCorpus}`);

test('one retained relative document closes distinct source, status and retrieval claims', () => {
assert.equal(corpus.format, 'original-coherent-relative-retirement-v1');
const b64 = value => Buffer.from(value, 'base64');
const bytes = item => b64(item.base64);
const sha = value => createHash('sha256').update(value).digest('hex');
const cursor = data => {
  let at = 0;
  const take = n => {
    assert(Number.isSafeInteger(n) && n >= 0 && n <= data.length - at);
    const out = data.subarray(at, at + n); at += n; return out;
  };
  return {take, number: n => n === 8 ? take(8).readBigUInt64BE() :
    take(n).readUIntBE(0, n),
  vector(n) { return this.take(this.number(n)); },
  finished: () => at === data.length};
};
const envelope = item => ({raw: b64(item.rawBase64), signature: b64(item.signatureBase64)});
const joined = item => Buffer.concat([b64(item.rawBase64), b64(item.signatureBase64)]);
const original = id => Buffer.concat([
  b64(authority.objects[id].rawBase64), b64(authority.objects[id].signatureBase64)]);
const documentDer = bytes(base.document);
const certificateDer = bytes(base.certificates.target);
const issuerDer = bytes(base.certificates.issuer);
const caSigningDer = bytes(base.certificates.caSigning);
const responderDer = bytes(base.certificates.responder);
const actualSignerSpkiSha256 = sha(new X509Certificate(certificateDer)
  .publicKey.export({format: 'der', type: 'spki'}));
const documentScope = `sha256:${sha(documentDer)}`;
const bindDocumentAction = claims => {
  const actions = claims.filter(row => row.role === 'document-action');
  if (actions.length !== 1 ||
      actions[0].subjectId !== `signer-spki:${actualSignerSpkiSha256}`) {
    const error = new Error('AUTHORITY_SIGNER_MISMATCH');
    error.code = 'AUTHORITY_SIGNER_MISMATCH';
    throw error;
  }
  assert.equal(actions[0].scope, documentScope);
};
const responseBytes = bytes(base.responses.valid);
const signedDataDer = bytes(ers.signedData.good);
const goodDer = bytes(base.records.good);
const directDer = bytes(base.records.direct);
const relative = {policy: base.ldpPolicy, ldpResponseBytes: responseBytes};
const responderRelative = {policy: base.source.responderPolicy,
  landmarkPublication: bytes(base.source.landmarkPublication),
  referenceCheckpoint: {treeSize: base.source.reference.treeSize,
    rootHash: Buffer.from(base.source.reference.rootHashHex, 'hex')},
  checkpointSignatures: base.source.responderSignatures.map(row => ({idHex: row.idHex,
    message: b64(row.message), signature: b64(row.signature)})),
  subtreeConsistencyProof: Buffer.from(base.source.responderConsistencyHex, 'hex')};
const timestamp = {tsaDer: b64(tsa.objects.tsa.base64),
  issuerDer: b64(tsa.objects['tsa-ca'].base64),
  policy: {tsaSha256: tsa.objects.tsa.sha256,
    issuerSha256: tsa.objects['tsa-ca'].sha256, ...base.timestampPolicy}};
const receipt = recordSha256 => ({recordSha256, observedAt: base.status.observedAt,
  sourceId: base.status.sourceId});
const statusPolicy = (issuer, sourceId = base.status.sourceId) => ({
  issuerSha256: sha(issuer), sourceId, compromiseMode: 'use-invalidity-date'});
const sourceReceipt = {
  [base.records.good.sha256]: receipt(base.records.good.sha256),
  [base.records.direct.sha256]: receipt(base.records.direct.sha256),
  [base.records.directRevoked.sha256]: receipt(base.records.directRevoked.sha256)};
const document = assessCadesMtcSignature({documentDer, signedDataDer,
  certificateDer, relative, timestamp, archive: timestamp, evidence: timestamp,
  lt: {issuerDer: caSigningDer, evaluatedAt: base.status.evaluatedAt,
    statusPolicy: statusPolicy(caSigningDer), statusReceipts: sourceReceipt,
    responderDer, responderRelative}});
assert.equal(document.decision, 'CADES_ERS_BOUND_CLAIMS');
assert.equal(document.certificateSha256, sha(certificateDer));
assert.equal(document.relativeIssuance.responseSha256, sha(responseBytes));
assert.equal(document.evidenceRecords.length, 1);
assert(document.longTerm.statusRecords.some(row => row.recordSha256 === sha(goodDer)));
assert(document.longTerm.statusRecords.some(row => row.recordSha256 === sha(directDer)));
const issuance = assessRawMtcLdpResponse({certificateDer, responseBytes,
  policy: base.ldpPolicy});
assert.equal(issuance.decision, 'LDP_RELATIVE_ISSUANCE_BOUND');
assert.equal(targetProof.responseSha256, sha(responseBytes));
assert.equal(targetProof.certificateSha256, sha(certificateDer));
assert.equal(issuance.proofCount, targetProof.proofCount);
const ldp = cursor(responseBytes);
const landmark = ldp.vector(3);
const checkpointBytes = ldp.vector(3);
const proofBytes = ldp.vector(2);
assert(ldp.finished());
assert(landmark.equals(bytes(targetProof.landmarkPublication)));
assert(proofBytes.equals(bytes(targetProof.rawProofChain)));
assert.equal(sha(landmark), retirement.originals['landmark-publication'].sha256);
assert.equal(sha(proofBytes), retirement.originals['subtree-consistency-proof'].sha256);
const checkpoint = cursor(checkpointBytes);
const treeSize = checkpoint.number(6);
const rootHash = checkpoint.take(32);
const checkpointTime = checkpoint.number(8);
const signatures = cursor(checkpoint.vector(3));
assert(checkpoint.finished());
assert.equal(Number(treeSize), targetProof.checkpoint.treeSize);
assert.equal(rootHash.toString('hex'), targetProof.checkpoint.rootHashHex);
assert.equal(checkpointTime.toString(), targetProof.checkpoint.timestamp);
const u64 = value => { const out = Buffer.alloc(8); out.writeBigUInt64BE(BigInt(value)); return out; };
const parsedSigners = [];
while (!signatures.finished()) {
  const id = signatures.vector(1);
  const signature = signatures.vector(2);
  const idHex = id.toString('hex');
  const signer = base.ldpPolicy.cosigners.find(row => row.idHex === idHex);
  assert(signer);
  const name = Buffer.from(`oid/1.3.6.1.4.1.${relativeOid(id)}`, 'ascii');
  const origin = Buffer.from(`oid/1.3.6.1.4.1.${base.ldpPolicy.landmarkLogOrigin}`, 'ascii');
  const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'),
    Buffer.from([name.length]), name, u64(checkpointTime),
    Buffer.from([origin.length]), origin, u64(0n), u64(treeSize), rootHash]);
  const key = createPublicKey({key: b64(signer.publicKeySpkiBase64),
    format: 'der', type: 'spki'});
  assert(verify(null, message, key, signature));
  const listed = targetProof.checkpointSignatures.find(row => row.idHex === idHex);
  assert(listed);
  assert(message.equals(bytes(listed.message)));
  assert(signature.equals(bytes(listed.signature)));
  assert.equal(sha(Buffer.concat([message, signature])),
    retirement.originals[`checkpoint-signature:${idHex}`].sha256);
  parsedSigners.push(idHex);
}
assert.deepEqual(parsedSigners, targetProof.checkpointSignatures.map(row => row.idHex));
const delegatedStatus = assessRawMtcStatus({kind: 'OCSP', recordDer: goodDer,
  targetDer: certificateDer, issuerDer, responderDer, responderRelative,
  stateAt: authority.stateAt, knownAt: authority.knownAt,
  policy: statusPolicy(issuerDer), admittedReceipt: receipt(sha(goodDer)), relative});
assert.equal(delegatedStatus.decision, 'GOOD');
const directStatus = assessRawMtcStatus({kind: 'OCSP', recordDer: directDer,
  targetDer: certificateDer, issuerDer: caSigningDer,
  stateAt: authority.stateAt, knownAt: authority.knownAt,
  policy: statusPolicy(caSigningDer), admittedReceipt: receipt(sha(directDer)), relative});
assert.equal(directStatus.decision, 'GOOD');
const authorityIds = publication.entryIds;
const sourceClaims = assessRawAuthorityHistory({stateAt: authority.stateAt,
  knownAt: authority.knownAt, document: documentDer, policy: authority.policy,
  records: authorityIds.map(id => authority.objects[id])});
assert.equal(sourceClaims.decision, 'BOUND_CLAIMS');
assert.equal(authority.signerSpkiSha256, actualSignerSpkiSha256);
bindDocumentAction(sourceClaims.claims);
const alternate = authority.alternateSigner;
assert.equal(alternate.documentSha256, sha(documentDer));
assert.equal(alternate.certificateSha256, sha(responderDer));
assert.equal(alternate.signerSpkiSha256,
  sha(new X509Certificate(responderDer).publicKey.export({format: 'der', type: 'spki'})));
assert.notEqual(alternate.signerSpkiSha256, actualSignerSpkiSha256);
const alternateClaims = assessRawAuthorityHistory({stateAt: authority.stateAt,
  knownAt: authority.knownAt, document: documentDer,
  policy: {profileId: authority.policy.profileId,
    requirements: [authority.policy.requirements[0], alternate.requirement]},
  records: [authority.objects['issuer-allow'], authority.objects['issuer-seal'],
    alternate.objects.allow, alternate.objects.seal]});
assert.equal(alternateClaims.decision, 'BOUND_CLAIMS');
assert.equal(alternateClaims.claims.find(row => row.role === 'document-action')?.scope,
  documentScope);
assert.throws(() => bindDocumentAction(alternateClaims.claims),
  {code: corpus.cases.find(row =>
    row.id === 'relative-retirement-other-signer-authority').expected});
const missingSeal = authority.cases.find(row =>
  row.id === 'relative-authority-missing-action-seal');
const incompleteClaims = assessRawAuthorityHistory({stateAt: authority.stateAt,
  knownAt: authority.knownAt, document: documentDer, policy: authority.policy,
  records: missingSeal.records.map(id => authority.objects[id])});
assert.equal(incompleteClaims.decision, 'INDETERMINATE');
assert.equal(incompleteClaims.decision, corpus.cases.find(row =>
  row.id === 'relative-retirement-authority-seal-missing').expected);
assert(incompleteClaims.reasons.some(row => row.code === 'AUTHORITY_COVERAGE_MISSING'));
assert(!authorityIds.includes('action-deny'));
assert.equal(sha(original('action-deny')), publication.omittedSameSecondDenySha256);
assert.equal(sha(original('action-deny')), retirement.unsubmittedSameSecondDenySha256);
const deniedClaims = assessRawAuthorityHistory({stateAt: authority.stateAt,
  knownAt: authority.knownAt, document: documentDer, policy: authority.policy,
  records: [...authorityIds, 'action-deny', 'action-deny-seal'].map(id =>
    authority.objects[id])});
assert.equal(deniedClaims.decision, 'REJECTED');
assert.equal(deniedClaims.decision, corpus.cases.find(row =>
  row.id === 'relative-retirement-unsubmitted-deny').expected);
assert(deniedClaims.reasons.some(row => row.code === 'AUTHORITY_DENIED'));
const sourcePublication = {entries: publication.entries.map(bytes),
  head: envelope(publication.head), monitor: envelope(publication.monitor),
  proof: bytes(publication.proof)};
const sourceWitness = assessRawPublicationWitness({policy: publication.policy,
  ...sourcePublication, anchor: publication.anchor, knownAt: publication.checkAt});
assert.equal(sourceWitness.decision, 'MONITORED_STREAM_THROUGH');
const sourcePremises = {sourceRoster: authority.policy.requirements.map(row => row.sourceId),
  rosterComplete: true, noBypass: true,
  publicationDeadlineSeconds: 0, logClock: true};
const authorityHistory = resolveAuthorityHistory({document: documentDer,
  stateAt: authority.stateAt, knownAt: authority.knownAt,
  evaluatedAt: publication.checkAt, authorityPolicy: authority.policy,
  publicationPolicy: publication.policy, premises: sourcePremises,
  resolutionHead: {...sourcePublication, anchor: publication.anchor}, laterHeads: []});
assert.equal(authorityHistory.decision, 'HISTORY_FACTS_RESOLVED');
bindDocumentAction(authorityHistory.streams);
const statusResolutionHead = {entries: [directDer],
  head: envelope(statusHistory.resolutionHead.head),
  monitor: envelope(statusHistory.resolutionHead.monitor),
  anchor: statusHistory.resolutionHead.anchor, proof: Buffer.alloc(0)};
const statusInput = {targetDer: certificateDer, issuerDer: caSigningDer,
  relative, evaluatedAt: statusHistory.evaluatedAt,
  statusPolicy: statusHistory.statusPolicy,
  publicationPolicy: statusHistory.publicationPolicy,
  premises: statusHistory.premises, resolutionHead: statusResolutionHead, laterHeads: []};
const resolvedStatus = resolveStatusHistory(statusInput);
assert.equal(resolvedStatus.decision, 'HISTORY_FACTS_RESOLVED');
assert.equal(resolvedStatus.stream.recordSha256, sha(directDer));
const boundedStatus = resolveStatusHistory({...statusInput, premises: undefined});
assert.equal(boundedStatus.decision, 'BOUNDED');
assert.equal(boundedStatus.decision, corpus.cases.find(row =>
  row.id === 'relative-retirement-status-without-premises').expected);
const historyPolicy = streams => ({profileId: 'documents:v1',
  requirements: streams.map(({role, subjectId, scope, sourceId, targetSha256}) =>
    ({role, subjectId, scope, sourceId, ...(targetSha256 === undefined ? {} : {targetSha256})}))});
assert.equal(assessHistory({stateAt: authority.stateAt,
  knownAt: authority.knownAt, policy: historyPolicy(authorityHistory.streams),
  facts: authorityHistory.facts}).decision, 'SATISFIED');
assert.equal(assessHistory({stateAt: authority.stateAt,
  knownAt: statusHistory.issuedAt, policy: historyPolicy([{...resolvedStatus.stream, targetSha256: sha(certificateDer)}]),
  facts: resolvedStatus.facts}).decision, 'SATISFIED');
assert.equal(sha(documentDer), authority.documentSha256);
assert.equal(sha(documentDer), retirement.originals.document.sha256);
assert.equal(sha(signedDataDer), retirement.originals['document-signature'].sha256);
const cmsInfo = children(one(signedDataDer, 0x30));
assert.equal(oid(cmsInfo[0]), '1.2.840.113549.1.7.2');
const signedData = children(children(expect(cmsInfo[1], 0xa0))[0]);
const signerInfos = children(expect(signedData.at(-1), 0x31));
assert.equal(signerInfos.length, 1);
const signer = children(expect(signerInfos[0], 0x30));
const attributes = children(expect(signer.at(-1), 0xa1));
const extractedEvidence = attributes.flatMap(attribute => {
  const fields = children(expect(attribute, 0x30));
  return fields.length === 2 && oid(fields[0]) === '1.2.840.113549.1.9.16.2.50' ?
    children(expect(fields[1], 0x31)).map(value => Buffer.from(raw(value))) : [];
});
assert.equal(extractedEvidence.length, 1);
assert.equal(extractedEvidence[0].length, 1587);
assert.equal(sha(extractedEvidence[0]), retirement.originals['preservation-evidence'].sha256);
assert.equal(sha(certificateDer), retirement.originals['mtc-certificate'].sha256);
assert.equal(sha(issuerDer), retirement.originals['mtc-superior'].sha256);
assert.equal(sha(caSigningDer), retirement.originals['mtc-ca-representation'].sha256);
assert.equal(sha(responderDer), retirement.originals['ocsp-responder-certificate'].sha256);
assert.equal(sha(responseBytes), retirement.originals['ldp-response'].sha256);
assert.equal(sha(goodDer), retirement.originals['historical-status'].sha256);
assert.equal(sha(directDer), retirement.originals['historical-status-direct'].sha256);
assert.equal(sha(bytes(base.source.landmarkPublication)),
  retirement.originals['landmark-publication'].sha256);
assert.equal(sha(Buffer.from(base.source.responderConsistencyHex, 'hex')),
  retirement.originals['responder-subtree-consistency-proof'].sha256);
for (const row of base.source.responderSignatures)
  assert.equal(sha(Buffer.concat([b64(row.message), b64(row.signature)])),
    retirement.originals[`responder-checkpoint-signature:${row.idHex}`].sha256);
assert.equal(sha(joined(statusHistory.resolutionHead.head)),
  retirement.originals['status-publication-head'].sha256);
assert.equal(sha(joined(statusHistory.resolutionHead.monitor)),
  retirement.originals['status-monitor-observation'].sha256);
assert.equal(sha(Buffer.concat(authorityIds.map(original))),
  retirement.originals['authority-history'].sha256);
const manifest = envelope(retirement.manifest);
const rows = JSON.parse(manifest.raw.toString('utf8')).items;
const evidence = {...Object.fromEntries(Object.entries(retirement.originals).map(([id, row]) =>
  [id, bytes(row)])),
  'publication-head': joined(publication.head),
  'monitor-observation': joined(publication.monitor),
  'consistency-proof': bytes(publication.proof),
  ...Object.fromEntries(sourcePublication.entries.map((row, index) =>
    [`log-entry:${index}`, row]))};
assert.equal(rows.length, 29);
function closure(id, patch = {}) {
  const retrieved = rows.map(row => ({id: row.id, bytes: evidence[row.id],
    receipt: envelope(retirement.receipts[row.id])}));
  if (id) Object.assign(retrieved.find(row => row.id === id), patch);
  return assessRawRetirementClosure({policy: retirement.policy,
    publication: sourcePublication, manifest, retrieved, checkAt: retirement.checkAt});
}
const closed = closure();
assert.equal(closed.decision, 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
assert.equal(closed.decision, corpus.cases[0].expected);
assert.equal(closed.itemCount, rows.length);
const cases = [
  ['missing-ldp', 'ldp-response', {bytes: null}, 'INDETERMINATE', 'RETIREMENT_BYTES_MISSING'],
  ['missing-target-signature', 'checkpoint-signature:0102', {bytes: null}, 'INDETERMINATE', 'RETIREMENT_BYTES_MISSING'],
  ['missing-responder-signature', 'responder-checkpoint-signature:0103', {bytes: null}, 'INDETERMINATE', 'RETIREMENT_BYTES_MISSING'],
  ['missing-status-receipt', 'historical-status', {receipt: null}, 'INDETERMINATE', 'RETIREMENT_RECEIPT_MISSING'],
  ['missing-status-publication-head', 'status-publication-head', {bytes: null}, 'INDETERMINATE', 'RETIREMENT_BYTES_MISSING'],
  ['changed-document', 'document', {bytes: Buffer.from('changed document\n')}, 'REJECTED', 'RETIREMENT_BYTES_MISMATCH'],
  ['changed-cms', 'document-signature', {bytes: bytes(ers.signedData.wrongDocument)}, 'REJECTED', 'RETIREMENT_BYTES_MISMATCH'],
  ['changed-status', 'historical-status', {bytes: bytes(base.records.alteredSignature)}, 'REJECTED', 'RETIREMENT_BYTES_MISMATCH'],
  ['changed-direct-status', 'historical-status-direct', {bytes: bytes(base.records.directRevoked)}, 'REJECTED', 'RETIREMENT_BYTES_MISMATCH'],
  ['changed-ldp', 'ldp-response', {bytes: bytes(base.responses.alteredSignature)}, 'REJECTED', 'RETIREMENT_BYTES_MISMATCH']
];
for (const [name, id, patch, decision, reason] of cases) {
  const listed = corpus.cases.find(row => row.id === `relative-retirement-${name}`);
  assert.deepEqual([listed?.expected, listed?.itemId, listed?.reason],
    [decision, id, reason], name);
  const result = closure(id, patch);
  assert.equal(result.decision, decision, name);
  assert(result.reasons.some(row => row.id === id && row.code === reason), name);
}
const noPremises = resolveAuthorityHistory({document: documentDer,
  stateAt: authority.stateAt, knownAt: authority.knownAt,
  evaluatedAt: publication.checkAt, authorityPolicy: authority.policy,
  publicationPolicy: publication.policy,
  resolutionHead: {...sourcePublication, anchor: publication.anchor}, laterHeads: []});
assert.equal(noPremises.decision, 'BOUNDED');
assert.equal(noPremises.decision, corpus.cases.find(row =>
  row.id === 'relative-retirement-source-without-premises').expected);
assert.deepEqual(corpus.cases.map(row => row.id), [
  'relative-retirement-all-originals',
  'relative-retirement-source-without-premises',
  'relative-retirement-status-without-premises',
  'relative-retirement-authority-seal-missing',
  'relative-retirement-unsubmitted-deny',
  ...cases.map(([name]) => `relative-retirement-${name}`),
  'relative-retirement-other-signer-authority']);
const summary = {format: 'original-coherent-relative-retirement-replay-v1',
  documentSha256: sha(documentDer), cmsSha256: sha(signedDataDer),
  targetSha256: sha(certificateDer), delegatedStatusSha256: sha(goodDer),
  directStatusSha256: sha(directDer), ldpSha256: sha(responseBytes),
  decisions: {document: document.decision, issuance: issuance.decision,
    delegatedStatus: delegatedStatus.decision, directStatus: directStatus.decision,
    authorityClaims: sourceClaims.decision, sourcePublication: sourceWitness.decision,
    authorityHistory: authorityHistory.decision, statusHistory: resolvedStatus.decision,
    retirement: closed.decision}, boundedWithoutPremises: {
    authority: noPremises.decision, status: boundedStatus.decision},
  signedItemCount: rows.length, negativeCases: cases.length,
  limit: 'Independent admission of source roster, no-bypass, publication clock and retirement is assumed only for the bounded history tests; this does not yield document validity.'};
assert.equal(summary.negativeCases, 10);
assert.equal(summary.signedItemCount, 29);
});
