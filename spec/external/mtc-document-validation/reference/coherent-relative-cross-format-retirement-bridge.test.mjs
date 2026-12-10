import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRetirementBridge} from './raw-retirement-closure.mjs';
import {assessRawTransferClaims} from './raw-transfer-claims.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const bridge = load('../vectors/coherent-relative-cross-format-retirement-bridge.json');
const cases = load('../vectors/coherent-relative-cross-format-retirement-bridge-cases.json');
const previous = load('../vectors/coherent-relative-cross-format-new-timestamp.json');
const repeated = load('../vectors/coherent-relative-cross-format-repeated-successor.json');
const source = load('../vectors/coherent-relative-cross-format-retirement.json');
const transfer = load('../vectors/coherent-relative-cross-format-transfer.json');
const b64 = text => Buffer.from(text, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const envelope = item => ({raw: b64(item.rawBase64), signature: b64(item.signatureBase64)});
const handoff = item => ({raw: b64(item.rawBase64),
  predecessorSignature: b64(item.predecessorSignatureBase64),
  successorSignature: b64(item.successorSignatureBase64)});
const publication = {entries: source.publication.entries.map(item => b64(item.base64)),
  head: envelope(source.publication.head), monitor: envelope(source.publication.monitor),
  proof: b64(source.publication.proof.base64)};

test('retirement bridge case IDs and source bytes are pinned', () => {
  assert.equal(cases.format, 'original-cross-format-retirement-bridge-cases-v1');
  assert.equal(cases.sourceCorpus,
    'vectors/coherent-relative-cross-format-retirement-bridge.json');
  assert.equal(cases.cases.length, 22);
  assert.equal(new Set(cases.cases.map(row => row.id)).size, cases.cases.length);
});

function originals(format) {
  const values = {...source.sharedOriginals, ...source.formats[format].originals,
    'publication-head': {base64: Buffer.concat([publication.head.raw,
      publication.head.signature]).toString('base64')},
    'monitor-observation': {base64: Buffer.concat([publication.monitor.raw,
      publication.monitor.signature]).toString('base64')},
    'consistency-proof': source.publication.proof,
    ...previous.formats[format].newOriginals,
    'custody-audit': repeated.formats[format].audit};
  source.publication.entries.forEach((item, index) => values[`log-entry:${index}`] = item);
  return Object.fromEntries(Object.entries(values).map(([id, item]) =>
    [id, b64(item.base64)]));
}

function input(format) {
  const selected = bridge.formats[format];
  const prior = previous.formats[format];
  assert.equal(selected.finalArchivePublicKeySpkiBase64,
    repeated.policyKeys['archive-D']);
  assert.equal(selected.observerPublicKeySpkiBase64,
    transfer.policyKeys.observer);
  const policy = structuredClone(prior.retirementPolicy);
  policy.required.push({id: 'retirement-manifest', role: 'retirement-manifest'});
  policy.required.push({id: 'custody-audit', role: 'preservation-evidence'});
  policy.archiveSuccession = [
    {archiveId: policy.archiveId,
      archivePublicKeySpkiBase64: policy.archivePublicKeySpkiBase64},
    {archiveId: 'archive-D',
      archivePublicKeySpkiBase64: repeated.policyKeys['archive-D']}];
  policy.transferObservers = [{observerId: 'observer',
    observerPublicKeySpkiBase64: transfer.policyKeys.observer}];
  policy.requiredObservers = 1;
  const values = originals(format);
  const receipts = selected.receipts;
  const items = JSON.parse(b64(selected.manifest.rawBase64)).items;
  const retrieved = items.map(({id}) => ({id, bytes: values[id],
    receipt: envelope(receipts[id])}));
  return {policy, publication, chain: [envelope(prior.manifest),
    envelope(selected.manifest)], retrieved, checkAt: bridge.claimedTimes.check,
    transfers: [{raw: b64(selected.transfer.rawBase64),
      predecessorSignature: b64(selected.transfer.predecessorSignatureBase64),
      successorSignature: b64(selected.transfer.successorSignatureBase64),
      observations: [envelope(selected.observation)]}]};
}

function custodyInput(format) {
  const old = transfer.formats[format];
  const next = previous.formats[format];
  const latest = repeated.formats[format];
  const s1 = JSON.parse(b64(old.requiredSetRawBase64));
  const s2 = JSON.parse(b64(next.successorSet.rawBase64));
  const s3 = JSON.parse(b64(latest.thirdSet.base64));
  const sets = [s1, s2, s2, s3];
  const handoffs = [handoff(old.handoffs.first),
    handoff(next.signedRecords.secondHandoff),
    handoff(latest.records.thirdHandoff), handoff(latest.records.fourthHandoff)];
  const observations = [envelope(old.observations.first),
    envelope(next.signedRecords.secondObservation),
    envelope(latest.records.thirdObservation), envelope(latest.records.fourthObservation)];
  const material = originals(format);
  const supplied = handoffs.flatMap((value, index) => {
    const {id} = JSON.parse(value.raw);
    return sets[index].items.map(item => ({handoffId: id, itemId: item.id,
      bytes: material[item.id]}));
  });
  const admitted = ['renewed-document', 'new-archive-token', 'new-timestamp-request',
    'new-timestamp-response', 'retirement-manifest'].sort().map(id =>
    ({id, sha256: s2.items.find(item => item.id === id).sha256,
      admittedAt: id === 'retirement-manifest' ? 1796083221 : 1796083220}));
  const policy = {initialCustodianId: 'issuer', observerId: 'observer',
    selectedAt: 1796083208, retiredAt: 1796083210,
    documentThrough: 1796083330, requiredSetSha256: old.requiredSetSha256,
    custodianKeys: ['issuer', 'archive-A', 'archive-B', 'archive-C', 'archive-D']
      .map(id => ({id, publicKeySpkiBase64: transfer.policyKeys[id] ??
        repeated.policyKeys[id]})),
    observerPublicKeySpkiBase64: transfer.policyKeys.observer,
    successorSets: [{selectedAt: 1796083222,
      requiredSetSha256: next.successorSet.sha256, admittedNewItems: admitted},
    {selectedAt: 1796083290, requiredSetSha256: latest.thirdSet.sha256,
      admittedNewItems: [{id: 'custody-audit', sha256: latest.audit.sha256,
        admittedAt: 1796083285}]}]};
  return {policy, requiredSetRaw: b64(old.requiredSetRawBase64),
    successorSetRaws: [b64(next.successorSet.rawBase64), b64(latest.thirdSet.base64)],
    handoffs, observations, supplied, s3};
}

test('retirement bridge preserves original v1 bytes and independently admitted keys', () => {
  assert.equal(bridge.format, 'original-cross-format-retirement-v1-v2-bridge-v1');
  for (const format of ['pades', 'jades']) {
    const selected = bridge.formats[format];
    const old = b64(previous.formats[format].manifest.rawBase64);
    assert.equal(sha(old), selected.priorRawSha256);
    const oldRow = JSON.parse(old);
    const v2 = JSON.parse(b64(selected.manifest.rawBase64));
    assert.equal(v2.version, 2);
    assert.equal(v2.sequence, 1);
    assert.equal(v2.previousInventorySha256, sha(old));
    assert.equal(v2.items.length, 36);
    assert.equal(selected.priorOriginalSha256,
      sha(Buffer.concat([old, b64(previous.formats[format].manifest.signatureBase64)])));
    assert.equal(v2.items.find(item => item.id === 'retirement-manifest').sha256,
      selected.priorOriginalSha256);
    assert.deepEqual(v2.items.filter(item => oldRow.items.some(x => x.id === item.id)),
      oldRow.items);
    const audit = repeated.formats[format].audit;
    const auditRaw = b64(audit.rawBase64), signature = b64(audit.signatureBase64);
    assert.equal(sha(Buffer.concat([auditRaw, signature])), selected.auditSha256);
    const admitted = transfer.policyKeys.observer;
    assert.equal(admitted, repeated.formats[format].audit.signerPublicKeySpkiBase64);
    assert.equal(verify(null, Buffer.concat([Buffer.from('MTC-DV-CUSTODY-AUDIT-v1\0'),
      auditRaw]), createPublicKey({key: b64(admitted), format: 'der', type: 'spki'}),
    signature), true);
    const observation = selected.observation;
    assert.equal(verify(null, Buffer.concat([Buffer.from('MTC-DV-TRANSFER-OBSERVATION-v1\0'),
      b64(observation.rawBase64)]),
    createPublicKey({key: b64(admitted), format: 'der', type: 'spki'}),
    b64(observation.signatureBase64)), true);
    for (const receipt of Object.values(selected.receipts)) {
      assert.equal(verify(null, Buffer.concat([Buffer.from('MTC-DV-ARCHIVE-RETRIEVAL-v1\0'),
        b64(receipt.rawBase64)]),
      createPublicKey({key: b64(repeated.policyKeys['archive-D']),
        format: 'der', type: 'spki'}), b64(receipt.signatureBase64)), true);
    }
  }
});

test('retirement bridge captures one safe chain length before reading entries', () => {
  const good = input('pades');
  let reads = 0;
  good.chain = new Proxy(good.chain, {get(target, name, receiver) {
    if (name === 'length') return ++reads === 1 ? 2 : 1;
    return Reflect.get(target, name, receiver);
  }});
  assert.equal(assessRetirementBridge(good).decision,
    'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
  assert.equal(reads, 1);
  for (const length of [0, 1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    const invalid = input('pades');
    invalid.chain = new Proxy(invalid.chain, {get(target, name, receiver) {
      return name === 'length' ? length : Reflect.get(target, name, receiver);
    }});
    assert.throws(() => assessRetirementBridge(invalid), {code: 'RETIREMENT_INPUT'});
  }
  const thrown = input('pades');
  thrown.chain = new Proxy(thrown.chain, {get(target, name, receiver) {
    if (name === 'length') throw new Error('length unavailable');
    return Reflect.get(target, name, receiver);
  }});
  assert.throws(() => assessRetirementBridge(thrown), {code: 'RETIREMENT_INPUT'});
});

for (const format of ['pades', 'jades']) {
  test(`${format} retained v1 inventory advances to signed v2 and 36 archive-D receipts`, () => {
    const custody = custodyInput(format);
    const custodyResult = assessRawTransferClaims(custody);
    assert.equal(custodyResult.decision, 'BOUND_CLAIMS');
    assert.equal(custodyResult.activeSetSha256, repeated.formats[format].thirdSet.sha256);
    assert.deepEqual(JSON.parse(b64(bridge.formats[format].manifest.rawBase64)).items,
      custody.s3.items);
    const result = assessRetirementBridge(input(format));
    assert.equal(result.decision, 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
    assert.equal(result.chainLength, 2);
    assert.equal(result.archiveId, 'archive-D');
    assert.equal(result.transferCount, 1);
    assert.equal(result.reasons.length, 0);
  });
  test(`${format} a missing audit original and receipt leave distinct gaps`, () => {
    const missing = input(format);
    missing.retrieved = missing.retrieved.filter(row => row.id !== 'custody-audit');
    const absent = assessRetirementBridge(missing);
    assert.equal(absent.decision, 'INDETERMINATE');
    assert(absent.reasons.some(row => row.id === 'custody-audit' &&
      row.code === 'RETIREMENT_BYTES_MISSING'));
    const receipt = input(format);
    delete receipt.retrieved.find(row => row.id === 'custody-audit').receipt;
    const noReceipt = assessRetirementBridge(receipt);
    assert.equal(noReceipt.decision, 'INDETERMINATE');
    assert(noReceipt.reasons.some(row => row.id === 'custody-audit' &&
      row.code === 'RETIREMENT_RECEIPT_MISSING'));
  });
  test(`${format} a cross-format audit original rejects retrieval`, () => {
    const wrong = input(format);
    wrong.retrieved.find(row => row.id === 'custody-audit').bytes =
      b64(repeated.formats[format === 'pades' ? 'jades' : 'pades'].audit.base64);
    const result = assessRetirementBridge(wrong);
    assert.equal(result.decision, 'REJECTED');
    assert(result.reasons.some(row => row.id === 'custody-audit' &&
      row.code === 'RETIREMENT_BYTES_MISMATCH'));
  });
  test(`${format} the retained predecessor manifest needs its own bytes and receipt`, () => {
    const missing = input(format);
    missing.retrieved = missing.retrieved.filter(row => row.id !== 'retirement-manifest');
    const absent = assessRetirementBridge(missing);
    assert.equal(absent.decision, 'INDETERMINATE');
    assert(absent.reasons.some(row => row.id === 'retirement-manifest' &&
      row.code === 'RETIREMENT_BYTES_MISSING'));
    const replaced = input(format);
    replaced.retrieved.find(row => row.id === 'retirement-manifest').bytes =
      originals(format === 'pades' ? 'jades' : 'pades')['retirement-manifest'];
    const wrong = assessRetirementBridge(replaced);
    assert.equal(wrong.decision, 'REJECTED');
    assert(wrong.reasons.some(row => row.id === 'retirement-manifest' &&
      row.code === 'RETIREMENT_BYTES_MISMATCH'));
  });
  test(`${format} signed wrong v2 predecessor and substituted v1 reject the chain`, () => {
    const selected = bridge.formats[format];
    const wrongLink = input(format);
    wrongLink.chain[1] = envelope(selected.wrongLinkManifest);
    assert.throws(() => assessRetirementBridge(wrongLink),
      {code: 'RETIREMENT_CHAIN_BROKEN'});
    const other = format === 'pades' ? 'jades' : 'pades';
    const replaced = input(format);
    replaced.chain[0] = envelope(previous.formats[other].manifest);
    assert.throws(() => assessRetirementBridge(replaced),
      {code: 'RETIREMENT_CHAIN_BROKEN'});
  });
  test(`${format} signed v2 cannot substitute the v1 JSON digest for its signed original`, () => {
    const selected = bridge.formats[format];
    const wrong = input(format);
    const v2 = JSON.parse(b64(selected.wrongPriorOriginalManifest.rawBase64));
    assert.equal(v2.previousInventorySha256, selected.priorRawSha256);
    assert.equal(v2.items.find(item => item.id === 'retirement-manifest').sha256,
      selected.priorRawSha256);
    assert.equal(verify(null, Buffer.concat([Buffer.from('MTC-DV-RETIREMENT-MANIFEST-v2\0'),
      b64(selected.wrongPriorOriginalManifest.rawBase64)]),
    createPublicKey({key: b64(wrong.policy.inventoryPublicKeySpkiBase64),
      format: 'der', type: 'spki'}),
    b64(selected.wrongPriorOriginalManifest.signatureBase64)), true);
    wrong.chain[1] = envelope(selected.wrongPriorOriginalManifest);
    assert.throws(() => assessRetirementBridge(wrong),
      {code: 'RETIREMENT_CHAIN_SCOPE_CHANGED'});
  });
  test(`${format} selected-set digest and archive receipts keep their signing domains`, () => {
    const selected = bridge.formats[format];
    const wrongDigest = input(format);
    wrongDigest.transfers[0].raw = b64(selected.wrongDomainTransfer.rawBase64);
    wrongDigest.transfers[0].predecessorSignature =
      b64(selected.wrongDomainTransfer.predecessorSignatureBase64);
    wrongDigest.transfers[0].successorSignature =
      b64(selected.wrongDomainTransfer.successorSignatureBase64);
    assert.throws(() => assessRetirementBridge(wrongDigest),
      {code: 'RETIREMENT_TRANSFER_SCOPE'});
    const wrongSigner = input(format);
    wrongSigner.retrieved.find(row => row.id === 'custody-audit').receipt =
      envelope(selected.wrongSignerReceipt);
    const result = assessRetirementBridge(wrongSigner);
    assert.equal(result.decision, 'INDETERMINATE');
    assert(result.reasons.some(row => row.id === 'custody-audit' &&
      row.code === 'RETIREMENT_RECEIPT_SCOPE'));
  });
}
