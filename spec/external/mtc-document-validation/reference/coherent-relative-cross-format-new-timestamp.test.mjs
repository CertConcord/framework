import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawRetirementClosure} from './raw-retirement-closure.mjs';
import {assessRawTransferClaims} from './raw-transfer-claims.mjs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {node as derNode} from './der.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const fixture = load('../vectors/coherent-relative-cross-format-new-timestamp.json');
const cases = load('../vectors/coherent-relative-cross-format-new-timestamp-cases.json');
const source = load('../vectors/coherent-relative-cross-format-retirement.json');
const transfer = load('../vectors/coherent-relative-cross-format-transfer.json');
const archive = load('../vectors/raw-ldp-relative-document-archive.json');
const base = load(`../vectors/${source.baseCorpus}`);
const tsa = load(`../vectors/${base.timestampCorpus}`);
const b64 = text => Buffer.from(text, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const joined = item => Buffer.concat([b64(item.rawBase64), b64(item.signatureBase64)]);
const envelope = item => ({raw: b64(item.rawBase64), signature: b64(item.signatureBase64)});
const handoff = item => ({raw: b64(item.rawBase64),
  predecessorSignature: b64(item.predecessorSignatureBase64),
  successorSignature: b64(item.successorSignatureBase64)});
const observation = item => ({raw: b64(item.rawBase64), signature: b64(item.signatureBase64)});
const fixed = {
  old: {pades: '38ad2ff93f6429c7d94adc12706eddfd9421a185ee185348c4d37fc00b469556',
    jades: '9a7f0fa10ecda706807e50fc7c04ba696727629168556ffb445d629ee9c3061d'},
  next: {pades: '5679f58e7ef52b0717b4ce69750c3cbc43dfd37eabbb88b2408bdd6d8f2fb468',
    jades: 'f14ddd3bb5b5fcd2dd8d6818b47a50ae1e55f8305a7b7510117d2bee1751e72b'},
  newItems: {
    pades: {'renewed-document': 'd2aef39035a9ebf25a73a47bbfdba3b2f77fdb35ba59732d43aa1aeaaacf7341',
      'new-archive-token': '8958cd1fd45ad3d8dee1b4df6fe3bd75a96917d1a70f253324573bbca4371401',
      'new-timestamp-request': 'b40618b6ab0fbd354c30baac68646dfeafb49977306c7acac1c77110a8d7a9bb',
      'new-timestamp-response': 'c9c7c29ba0b33010f26b327a026ce79081c834c73976a6bdaeb2752963478588',
      'retirement-manifest': '2cb5f8909ac56543b7ae18cc9f86bd48e538b324bcba7cd8dc7d94e55b3d8aa5'},
    jades: {'renewed-document': 'dece84dc1c537b2fb277c7f842f431a5e8e93066c0db9e777ad96af53ea0cdaf',
      'new-archive-token': '7f4aadf1d4e62b42bf26e8c0f519e37c65352fe2ab00f4b02d4c6014a62d6a3a',
      'new-timestamp-request': '2d8d86080515d939486c1aec91798bf8821098fd04bbde175a5537a82befb39e',
      'new-timestamp-response': 'dcd364fbc6897fe4d8db5a27a11c60c34d7b2319d86ead78d7aaf12ac7944679',
      'retirement-manifest': '4be942bfe890486a7ce5575686d482895139cd64b3dc926389e56759101cbeed'}}};
const publication = {entries: source.publication.entries.map(item => b64(item.base64)),
  head: envelope(source.publication.head), monitor: envelope(source.publication.monitor),
  proof: b64(source.publication.proof.base64), anchor: source.publication.anchor};

function material(format) {
  const evidence = {...source.sharedOriginals, ...source.formats[format].originals,
    'publication-head': {base64: joined(source.publication.head).toString('base64')},
    'monitor-observation': {base64: joined(source.publication.monitor).toString('base64')},
    'consistency-proof': source.publication.proof,
    ...fixture.formats[format].newOriginals};
  source.publication.entries.forEach((item, index) => evidence[`log-entry:${index}`] = item);
  return Object.fromEntries(Object.entries(evidence).map(([id, item]) => [id, b64(item.base64)]));
}

function documentInput(format) {
  const retained = material(format);
  const issuerDer = retained['mtc-superior'];
  const responderRelative = {policy: structuredClone(base.source.responderPolicy),
    landmarkPublication: retained['landmark-publication'],
    referenceCheckpoint: {treeSize: base.source.reference.treeSize,
      rootHash: Buffer.from(base.source.reference.rootHashHex, 'hex')},
    checkpointSignatures: base.source.responderSignatures.map(row => ({idHex: row.idHex,
      message: b64(row.message), signature: b64(row.signature)})),
    subtreeConsistencyProof: retained['responder-subtree-consistency-proof']};
  const statusReceipts = Object.fromEntries(['good', 'direct', 'directRevoked'].map(name => {
    const recordSha256 = base.records[name].sha256;
    return [recordSha256, {recordSha256, observedAt: base.status.observedAt,
      sourceId: base.status.sourceId}];
  }));
  const timestamp = {tsaDer: retained['timestamp-tsa'], issuerDer: retained['timestamp-issuer'],
    policy: {tsaSha256: tsa.objects.tsa.sha256,
      issuerSha256: tsa.objects['tsa-ca'].sha256, ...base.timestampPolicy}};
  return {certificateDer: retained['mtc-certificate'],
    relative: {policy: structuredClone(base.ldpPolicy),
      ldpResponseBytes: retained['ldp-response']}, timestamp, archive: timestamp,
    lt: {issuerDer, evaluatedAt: base.status.evaluatedAt,
      statusPolicy: {issuerSha256: sha(issuerDer), sourceId: base.status.sourceId,
        compromiseMode: 'use-invalidity-date'}, statusReceipts,
      responderDer: retained['ocsp-responder-certificate'], responderRelative}};
}

function formatResult(format, document) {
  const input = documentInput(format);
  return format === 'pades' ? assessPadesMtcSignature({...input, pdfBytes: document}) :
    assessJadesMtcSignature({...input, jwsJson: document.toString('utf8')});
}

function timestampCoverage(format) {
  const selected = fixture.formats[format];
  const renewed = b64(selected.newOriginals['renewed-document'].base64);
  const old = material(format).document;
  if (format === 'pades') {
    assert(renewed.subarray(0, old.length).equals(old));
    const text = renewed.toString('latin1');
    const ranges = [...text.matchAll(/\/ByteRange\s*\[([^\]]+)\]/g)];
    const [start, first, second, last] = ranges.at(-1)[1].trim().split(/\s+/).map(Number);
    assert.equal(start, 0);
    assert.equal(second + last, renewed.length);
    const contents = [...text.matchAll(/\/Contents\s*<([A-Fa-f0-9]+)>/g)];
    const padded = Buffer.from(contents.at(-1)[1], 'hex');
    return {covered: Buffer.concat([renewed.subarray(0, first),
      renewed.subarray(second, second + last)]),
    token: padded.subarray(0, derNode(padded).end)};
  }
  const prior = JSON.parse(old.toString('utf8'));
  const next = JSON.parse(renewed.toString('utf8'));
  for (const key of ['payload', 'protected', 'signature'])
    assert.equal(next[key], prior[key]);
  assert.deepEqual(next.header.etsiU.slice(0, prior.header.etsiU.length), prior.header.etsiU);
  assert.equal(next.header.etsiU.length, prior.header.etsiU.length + 1);
  const latest = JSON.parse(Buffer.from(next.header.etsiU.at(-1), 'base64url'));
  return {covered: Buffer.from(`${prior.payload}.${prior.protected}.${prior.signature}.` +
    prior.header.etsiU.join(''), 'ascii'), token: b64(latest.arcTst.tstTokens[0].val)};
}

function assessTimestamp(format, variation) {
  const selected = fixture.formats[format];
  const other = format === 'pades' ? 'jades' : 'pades';
  const {covered, token} = timestampCoverage(format);
  assert(token.equals(b64(selected.newOriginals['new-archive-token'].base64)));
  const requestDer = variation === 'request-bad-imprint' ?
    b64(selected.negativeOriginals.badTimestampRequest.base64) :
    b64(selected.newOriginals['new-timestamp-request'].base64);
  const responseDer = variation === 'response-cross-format' ?
    b64(fixture.formats[other].newOriginals['new-timestamp-response'].base64) :
    b64(selected.newOriginals['new-timestamp-response'].base64);
  if (variation !== 'response-cross-format')
    assert(responseDer.subarray(responseDer.length - token.length).equals(token));
  const timestamp = documentInput(format).timestamp;
  return assessRawTimestamp({requestDer, responseDer, coveredDer: covered,
    tsaDer: timestamp.tsaDer, issuerDer: timestamp.issuerDer,
    policy: timestamp.policy});
}

function assessRetirement(format, variation) {
  const selected = fixture.formats[format];
  const items = material(format);
  const manifest = envelope(selected.manifest);
  if (variation === 'retirement-bad-signature') manifest.signature[0] ^= 1;
  const rows = JSON.parse(manifest.raw.toString('utf8')).items;
  const retrieved = rows.map(item => ({id: item.id, bytes: items[item.id],
    ...(variation === 'retirement-missing-receipt' && item.id === 'new-archive-token' ? {} :
      {receipt: envelope(selected.receipts[item.id])})}));
  return assessRawRetirementClosure({policy: selected.retirementPolicy,
    publication, manifest, retrieved, checkAt: source.checkAt});
}

function assessCustody(format, variation) {
  const selected = fixture.formats[format];
  const original = transfer.formats[format];
  const other = format === 'pades' ? 'jades' : 'pades';
  const oldSet = JSON.parse(b64(original.requiredSetRawBase64).toString('utf8'));
  const next = JSON.parse(b64(selected.successorSet.rawBase64).toString('utf8'));
  const originals = material(format);
  const first = handoff(original.handoffs.first);
  const second = variation === 'old-second' ? handoff(original.handoffs.second) :
    handoff(selected.signedRecords[variation === 'scope-missing' ?
      'scopeMissingHandoff' : 'secondHandoff']);
  if (variation === 'bad-handoff-signature') second.successorSignature[0] ^= 1;
  const observed = variation === 'old-second' ? observation(original.observations.second) :
    observation(selected.signedRecords[variation === 'signed-wrong-digest' ?
      'wrongDigestObservation' : 'secondObservation']);
  const firstId = JSON.parse(first.raw.toString('utf8')).id;
  const secondId = JSON.parse(second.raw.toString('utf8')).id;
  const supplied = [...oldSet.items.map(item => ({handoffId: firstId,
    itemId: item.id, bytes: originals[item.id]})),
  ...next.items.flatMap(item => {
    if (variation === `${item.id}-missing`) return [];
    const bytes = variation === `cross-${item.id}` ? material(other)[item.id] : originals[item.id];
    return [{handoffId: secondId, itemId: item.id, bytes}];
  })];
  if (variation === 'future-at-first') supplied.push({handoffId: firstId,
    itemId: 'renewed-document', bytes: originals['renewed-document']});
  const policy = {initialCustodianId: 'issuer', observerId: 'observer',
    selectedAt: 1796083208, retiredAt: 1796083210,
    documentThrough: 1796083330, requiredSetSha256: fixed.old[format],
    custodianKeys: ['issuer', 'archive-A', 'archive-B'].map(id => ({id,
      publicKeySpkiBase64: transfer.policyKeys[id]})),
    observerPublicKeySpkiBase64: transfer.policyKeys.observer,
    successorSet: {selectedAt: 1796083222,
      requiredSetSha256: variation === 'anchor-mismatch' ? '0'.repeat(64) : fixed.next[format],
      admittedNewItems: Object.entries(fixed.newItems[format]).sort(([a], [b]) =>
        a < b ? -1 : a > b ? 1 : 0).map(([id, digest]) =>
        ({id, sha256: digest, admittedAt: variation === 'admission-too-early' &&
          id === 'renewed-document' ? 1796083209 :
          id === 'retirement-manifest' ? 1796083221 : 1796083220}))}};
  const result = assessRawTransferClaims({policy,
    requiredSetRaw: b64(original.requiredSetRawBase64),
    successorSetRaw: b64(selected.successorSet.rawBase64),
    handoffs: [first, second],
    observations: [observation(original.observations.first), observed], supplied});
  return {result, secondId};
}

for (const format of ['pades', 'jades']) {
  test(`${format} new timestamp corpus retains signed old 30 items and retrieves all 34 manifest entries`, () => {
    const selected = fixture.formats[format];
    const original = transfer.formats[format];
    const oldRaw = b64(original.requiredSetRawBase64);
    const oldSet = JSON.parse(oldRaw.toString('utf8'));
    const newRaw = b64(selected.successorSet.rawBase64);
    const next = JSON.parse(newRaw.toString('utf8'));
    const manifest = JSON.parse(b64(selected.manifest.rawBase64).toString('utf8'));
    const items = material(format);
    const archivedDocument = format === 'pades' ? b64(archive.pdfs.good.base64) :
      Buffer.from(archive.jws.good.json, 'utf8');
    assert(items.document.equals(archivedDocument));
    assert.equal(sha(oldRaw), fixed.old[format]);
    assert.equal(sha(newRaw), fixed.next[format]);
    assert.equal(sha(newRaw), selected.successorSet.sha256);
    assert.equal(oldSet.items.length, 30);
    assert.equal(next.items.length, 35);
    assert.equal(manifest.items.length, 34);
    assert.equal(Object.keys(selected.receipts).length, 34);
    assert.deepEqual(Object.keys(selected.receipts).sort(), manifest.items.map(item => item.id));
    assert.deepEqual(next.items.filter(item => oldSet.items.some(old => old.id === item.id)), oldSet.items);
    assert.equal(next.previousSetSha256, fixed.old[format]);
    assert.equal(next.selectedAt, 1796083222);
    assert.equal(manifest.declaredAt, 1796083221);
    assert.equal(sha(b64(original.handoffs.first.rawBase64)), selected.firstHandoffRawSha256);
    assert.equal(sha(b64(original.observations.first.rawBase64)), selected.firstObservationRawSha256);
    const firstHandoff = JSON.parse(b64(original.handoffs.first.rawBase64).toString('utf8'));
    const firstObservation = JSON.parse(b64(original.observations.first.rawBase64).toString('utf8'));
    const secondHandoff = JSON.parse(b64(selected.signedRecords.secondHandoff.rawBase64).toString('utf8'));
    const secondObservation = JSON.parse(b64(selected.signedRecords.secondObservation.rawBase64).toString('utf8'));
    assert.equal(firstHandoff.acceptedAt, fixture.claimedTimes.firstAcceptance);
    assert.equal(firstObservation.observedAt, fixture.claimedTimes.firstAcceptance);
    assert.equal(secondHandoff.acceptedAt, fixture.claimedTimes.secondAcceptance);
    assert.equal(secondObservation.observedAt, fixture.claimedTimes.secondAcceptance);
    assert.equal(sha(items['retirement-manifest']),
      next.items.find(item => item.id === 'retirement-manifest').sha256);
    for (const item of next.items) assert.equal(sha(items[item.id]), item.sha256, item.id);
    for (const [id, digest] of Object.entries(fixed.newItems[format]))
      assert.equal(next.items.find(item => item.id === id).sha256, digest, id);
    const retrieved = manifest.items.map(item => ({id: item.id, bytes: items[item.id],
      receipt: envelope(selected.receipts[item.id])}));
    const result = assessRawRetirementClosure({policy: selected.retirementPolicy,
      publication, manifest: envelope(selected.manifest), retrieved,
      checkAt: source.checkAt});
    assert.equal(result.decision, 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
  });

}

test('new timestamp case IDs and independent set anchors are pinned', () => {
  assert.equal(fixture.format, 'original-cross-format-new-timestamp-custody-v1');
  assert.equal(cases.format, 'original-cross-format-new-timestamp-cases-v1');
  assert.equal(cases.sourceCorpus,
    'vectors/coherent-relative-cross-format-new-timestamp.json');
  assert.equal(cases.cases.length, 52);
  assert.equal(new Set(cases.cases.map(row => row.id)).size, cases.cases.length);
  assert.deepEqual(Object.keys(fixture.formats), ['pades', 'jades']);
  assert.deepEqual(fixture.claimedTimes,
    {firstAcceptance: 1796083209, newTimestamp: 1796083220,
      manifestDeclaration: 1796083221, successorSelection: 1796083222,
      secondAcceptance: 1796083270});
});

for (const row of cases.cases) test(row.id, () => {
  const [, , format, ...suffix] = row.id.split('-');
  const variation = suffix.join('-');
  assert(['pades', 'jades'].includes(format), row.id);
  if (variation.startsWith('format-')) {
    const selected = fixture.formats[format];
    const document = variation === 'format-bad-signature' ?
      b64(selected.negativeOriginals.badTimestampSignatureDocument.base64) :
      b64(selected.newOriginals['renewed-document'].base64);
    const result = formatResult(format, document);
    const expected = row.expected === 'FORMAT_BOUND_CLAIMS' ?
      (format === 'pades' ? 'PADES_LTA_BOUND_CLAIMS' : 'JADES_LTA_BOUND_CLAIMS') :
      row.expected;
    assert.equal(result.reason ?? result.decision, expected);
    if (variation === 'format-good') {
      const stamps = result.documentTimestamps ?? result.archiveTimestamps;
      assert.equal(stamps.length, 2);
      assert(stamps[0].genTime < fixture.claimedTimes.firstAcceptance);
      assert.equal(stamps[1].genTime, fixture.claimedTimes.newTimestamp);
    }
    return;
  }
  if (variation.startsWith('request-') || variation === 'response-cross-format') {
    const result = assessTimestamp(format, variation);
    assert.equal(result.decision, row.expected);
    assert.deepEqual(result.reasons, row.reason ? [row.reason] : []);
    if (variation === 'request-good')
      assert.equal(result.genTime, fixture.claimedTimes.newTimestamp);
    return;
  }
  if (variation.startsWith('retirement-') &&
      ['retirement-good', 'retirement-bad-signature',
        'retirement-missing-receipt'].includes(variation)) {
    if (variation === 'retirement-bad-signature') {
      assert.throws(() => assessRetirement(format, variation), {code: row.expected});
      return;
    }
    const result = assessRetirement(format, variation);
    assert.equal(result.decision, row.expected);
    if (row.reason)
      assert(result.reasons.some(reason => reason.id === 'new-archive-token' &&
        reason.code === row.reason));
    return;
  }
  if (row.expectedError) {
    assert.throws(() => assessCustody(format, variation), {code: row.expectedError});
    return;
  }
  const {result, secondId} = assessCustody(format, variation);
  assert.equal(result.responsibility.decision, row.expectedResponsibility);
  assert.equal(result.observationClaims.decision, row.expectedObservation);
  assert.equal(result.decision, row.expectedObservation === 'REJECTED' ? 'REJECTED' :
    row.expectedResponsibility === 'INDETERMINATE' ||
      row.expectedObservation === 'INDETERMINATE' ? 'INDETERMINATE' : 'BOUND_CLAIMS');
  assert.equal(result.requiredItemCount, 35);
  assert.equal(result.successorSetSha256, fixed.next[format]);
  if (row.responsibilityReason)
    assert(result.responsibility.reasons.some(reason => reason.handoffId === secondId &&
      reason.code === row.responsibilityReason));
  if (row.observationReason)
    assert(result.observationClaims.reasons.some(reason => reason.handoffId === secondId &&
      reason.code === row.observationReason));
});
