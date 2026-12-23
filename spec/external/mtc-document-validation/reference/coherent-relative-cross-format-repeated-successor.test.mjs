import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTransferClaims} from './raw-transfer-claims.mjs';
import {resolveCustodyHistory} from './custody-resolution.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url)));
const fixture = load('../vectors/coherent-relative-cross-format-repeated-successor.json');
const cases = load('../vectors/coherent-relative-cross-format-repeated-successor-cases.json');
const previous = load('../vectors/coherent-relative-cross-format-new-timestamp.json');
const transfer = load('../vectors/coherent-relative-cross-format-transfer.json');
const source = load('../vectors/coherent-relative-cross-format-retirement.json');
const b64 = text => Buffer.from(text, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const joined = value => Buffer.concat([b64(value.rawBase64), b64(value.signatureBase64)]);
const handoff = value => ({raw:b64(value.rawBase64),
  predecessorSignature:b64(value.predecessorSignatureBase64),
  successorSignature:b64(value.successorSignatureBase64)});
const observation = value => ({raw:b64(value.rawBase64),signature:b64(value.signatureBase64)});
const oldSet = format => JSON.parse(b64(transfer.formats[format].requiredSetRawBase64));
const secondSet = format => JSON.parse(b64(previous.formats[format].successorSet.rawBase64));
const thirdSet = format => JSON.parse(b64(fixture.formats[format].thirdSet.base64));

test('repeated-successor case IDs and source bytes are pinned',()=>{
  assert.equal(fixture.format,'original-cross-format-repeated-successor-custody-v1');
  assert.equal(cases.format,'original-cross-format-repeated-successor-cases-v1');
  assert.equal(cases.sourceCorpus,'vectors/coherent-relative-cross-format-repeated-successor.json');
  assert.equal(cases.cases.length,40);
  assert.equal(new Set(cases.cases.map(row=>row.id)).size,cases.cases.length);
});

function originals(format) {
  const previousNew = previous.formats[format].newOriginals;
  const values = {...source.sharedOriginals, ...source.formats[format].originals,
    'publication-head': {base64: joined(source.publication.head).toString('base64')},
    'monitor-observation': {base64: joined(source.publication.monitor).toString('base64')},
    'consistency-proof': source.publication.proof, ...previousNew,
    'custody-audit': fixture.formats[format].audit};
  source.publication.entries.forEach((item,index) => values[`log-entry:${index}`] = item);
  return Object.fromEntries(Object.entries(values).map(([id,item]) => [id,b64(item.base64)]));
}

function inputs(format) {
  const old = transfer.formats[format], next = previous.formats[format], latest = fixture.formats[format];
  const sets = [oldSet(format),secondSet(format),secondSet(format),thirdSet(format)];
  const handoffs = [handoff(old.handoffs.first),handoff(next.signedRecords.secondHandoff),
    handoff(latest.records.thirdHandoff),handoff(latest.records.fourthHandoff)];
  const observations = [observation(old.observations.first),
    observation(next.signedRecords.secondObservation),
    observation(latest.records.thirdObservation),
    observation(latest.records.fourthObservation)];
  const material = originals(format);
  const supplied = handoffs.flatMap((value,index) => {
    const {id} = JSON.parse(value.raw.toString('utf8'));
    return sets[index].items.map(item => ({handoffId:id,itemId:item.id,
      bytes:Buffer.from(material[item.id])}));
  });
  const admitted = ['renewed-document','new-archive-token','new-timestamp-request',
    'new-timestamp-response','retirement-manifest'].sort().map(id =>
    ({id,sha256:secondSet(format).items.find(item => item.id === id).sha256,
      admittedAt:id === 'retirement-manifest' ? 1796083221 : 1796083220}));
  const policy={initialCustodianId:'issuer',observerId:'observer',selectedAt:1796083208,
    retiredAt:1796083210,documentThrough:1796083330,requiredSetSha256:old.requiredSetSha256,
    custodianKeys:['issuer','archive-A','archive-B','archive-C','archive-D'].map(id => ({id,
      publicKeySpkiBase64:transfer.policyKeys[id] ?? fixture.policyKeys[id]})),
    observerPublicKeySpkiBase64:transfer.policyKeys.observer,
    successorSets:[{selectedAt:1796083222,requiredSetSha256:next.successorSet.sha256,
      admittedNewItems:admitted},{selectedAt:1796083290,
      requiredSetSha256:latest.thirdSet.sha256,admittedNewItems:[{id:'custody-audit',
        sha256:latest.audit.sha256,admittedAt:1796083285}]}]};
  return {policy,requiredSetRaw:b64(old.requiredSetRawBase64),
    successorSetRaws:[b64(next.successorSet.rawBase64),b64(latest.thirdSet.base64)],
    handoffs,observations,supplied};
}

function verifyOriginals(format) {
  const latest=fixture.formats[format],audit=latest.audit;
  const admitted=inputs(format).policy;
  assert.equal(audit.signerPublicKeySpkiBase64,admitted.observerPublicKeySpkiBase64);
  const publicKey=createPublicKey({key:b64(admitted.observerPublicKeySpkiBase64),
    format:'der',type:'spki'});
  const auditRaw=b64(audit.rawBase64),auditSignature=b64(audit.signatureBase64);
  assert.equal(sha(Buffer.concat([auditRaw,auditSignature])),audit.sha256);
  assert.equal(verify(null,Buffer.concat([Buffer.from('MTC-DV-CUSTODY-AUDIT-v1\0'),auditRaw]),
    publicKey,auditSignature),true);
  const auditRow=JSON.parse(auditRaw);
  assert.equal(auditRow.format,format);
  assert.equal(auditRow.observedAt,1796083285);
  assert.equal(admitted.successorSets[1].admittedNewItems[0].admittedAt,auditRow.observedAt);
  assert.equal(auditRow.previousSetSha256,latest.secondSetSha256);
  assert.deepEqual(auditRow.itemDigests,secondSet(format).items.map(({id,sha256})=>({id,sha256})));
  assert.equal(auditRow.precedingHandoffSha256,latest.records.thirdHandoff.rawSha256);
  for(const [name,from,to] of [['thirdHandoff','archive-B','archive-C'],
    ['fourthHandoff','archive-C','archive-D']]){
    const row=latest.records[name],bytes=b64(row.rawBase64);
    for(const [signer,signature] of [[from,row.predecessorSignatureBase64],
      [to,row.successorSignatureBase64]]){
      const spki=transfer.policyKeys[signer] ?? fixture.policyKeys[signer];
      const key=createPublicKey({key:b64(spki),format:'der',type:'spki'});
      assert.equal(verify(null,Buffer.concat([Buffer.from('MTC-DV-TRANSFER-HANDOFF-v1\0'),bytes]),
        key,b64(signature)),true);
    }
  }
  const second=secondSet(format),third=thirdSet(format);
  assert.equal(third.version,3);
  assert.equal(third.previousSetSha256,latest.secondSetSha256);
  assert.deepEqual(third.items.filter(item=>item.id!=='custody-audit'),second.items);
  for(const item of third.items) assert.equal(sha(originals(format)[item.id]),item.sha256,item.id);
}

function monitoredHead(format,name) {
  const selected=fixture.formats[format],item=selected.heads[name];
  const entries=item.entryIds.map(id=>{
    const record=selected.records[id];
    return record.predecessorSignatureBase64 ? Buffer.concat([b64(record.rawBase64),
      b64(record.predecessorSignatureBase64),b64(record.successorSignatureBase64)]) :
      Buffer.concat([b64(record.rawBase64),b64(record.signatureBase64)]);
  });
  return {entries,anchor:item.anchor,proof:Buffer.from(item.proofHex,'hex'),
    head:{raw:b64(item.head.rawBase64),signature:b64(item.head.signatureBase64)},
    monitor:{raw:b64(item.monitor.rawBase64),signature:b64(item.monitor.signatureBase64)}};
}
function monitoredInput(format) {
  const direct=inputs(format),selected=fixture.formats[format];
  return {profileId:`documents:${format}`,evaluatedAt:1796083320,
    transferPolicy:direct.policy,requiredSetRaw:direct.requiredSetRaw,
    successorSetRaws:direct.successorSetRaws,
    supplied:direct.supplied.filter(row=>row.handoffId===`${format}-handoff-A`||
      row.handoffId===`${format}-handoff-B`),
    publicationPolicy:selected.publicationPolicy,
    premises:{sourceRoster:direct.policy.custodianKeys.map(row=>row.id),
      rosterComplete:true,noBypass:true,publicationDeadlineSeconds:2,
      headObservedAt:1796083273},
    resolutionHead:monitoredHead(format,'resolution'),
    laterHeads:[monitoredHead(format,'afterThird'),monitoredHead(format,'afterFourth')]};
}

for(const format of ['pades','jades']){
  test(`${format} original signed S1-S2-S3 chain and four handoffs`,()=>{
    verifyOriginals(format);
    const result=assessRawTransferClaims(inputs(format));
    assert.equal(result.decision,'BOUND_CLAIMS');
    assert.equal(result.responsibility.decision,'BOUND_CLAIMS');
    assert.equal(result.observationClaims.decision,'BOUND_CLAIMS');
    assert.equal(result.handoffCount,4);
    assert.equal(result.requiredItemCount,36);
    assert.deepEqual(result.successorSetSha256s,
      [previous.formats[format].successorSet.sha256,fixture.formats[format].thirdSet.sha256]);
  });
  test(`${format} third handoff can remain on the first successor set`,()=>{
    const input=inputs(format);
    input.policy.successorSets.pop();
    input.successorSetRaws.pop();
    input.handoffs.pop();
    input.observations.pop();
    input.supplied=input.supplied.filter(row=>row.handoffId!==`${format}-handoff-D`);
    const result=assessRawTransferClaims(input);
    assert.equal(result.decision,'BOUND_CLAIMS');
    assert.equal(result.handoffCount,3);
    assert.equal(result.requiredItemCount,35);
  });
  test(`${format} missing and mismatched later originals remain distinct`,()=>{
    const missing=inputs(format);
    missing.supplied=missing.supplied.filter(row=>!(row.handoffId===`${format}-handoff-D`&&
      row.itemId==='custody-audit'));
    const absent=assessRawTransferClaims(missing);
    assert.equal(absent.decision,'INDETERMINATE');
    assert.equal(absent.responsibility.decision,'BOUND_CLAIMS');
    assert.equal(absent.observationClaims.decision,'INDETERMINATE');
    assert(absent.observationClaims.reasons.some(row=>row.handoffId===`${format}-handoff-D`&&
      row.itemId==='custody-audit'&&row.code==='TRANSFER_ITEM_MISSING'));
    const mismatched=inputs(format);
    mismatched.supplied.find(row=>row.handoffId===`${format}-handoff-D`&&
      row.itemId==='custody-audit').bytes[0]^=1;
    const mismatch=assessRawTransferClaims(mismatched);
    assert.equal(mismatch.decision,'REJECTED');
    assert.equal(mismatch.observationClaims.decision,'REJECTED');
    assert(mismatch.observationClaims.reasons.some(row=>row.handoffId===`${format}-handoff-D`&&
      row.itemId==='custody-audit'&&row.code==='TRANSFER_BYTES_MISMATCH'));
    const wrong=inputs(format);
    const other=format==='pades'?'jades':'pades';
    wrong.supplied.find(row=>row.handoffId===`${format}-handoff-D`&&
      row.itemId==='custody-audit').bytes=b64(fixture.formats[other].audit.base64);
    const rejected=assessRawTransferClaims(wrong);
    assert.equal(rejected.decision,'REJECTED');
    assert.equal(rejected.observationClaims.decision,'REJECTED');
    assert.equal(rejected.responsibility.decision,'BOUND_CLAIMS');
    assert(rejected.observationClaims.reasons.some(row=>row.handoffId===`${format}-handoff-D`&&
      row.itemId==='custody-audit'&&row.code==='TRANSFER_BYTES_MISMATCH'));
  });
  test(`${format} independent chain and signature failures`,()=>{
    const anchor=inputs(format);
    anchor.policy.successorSets[1].requiredSetSha256='0'.repeat(64);
    assert.throws(()=>assessRawTransferClaims(anchor),{code:'TRANSFER_SET_ANCHOR'});
    const link=inputs(format);
    const row=JSON.parse(link.successorSetRaws[1]);
    row.previousSetSha256='0'.repeat(64);
    link.successorSetRaws[1]=Buffer.from(JSON.stringify(row));
    link.policy.successorSets[1].requiredSetSha256=sha(link.successorSetRaws[1]);
    assert.throws(()=>assessRawTransferClaims(link),{code:'TRANSFER_SET_LINK'});
    const signature=inputs(format);
    signature.handoffs[3].successorSignature[0]^=1;
    assert.throws(()=>assessRawTransferClaims(signature),{code:'TRANSFER_HANDOFF_SIGNATURE'});
  });
  test(`${format} resolution head contains S1-S2 and later heads retain S2 then select S3`,()=>{
    const result=resolveCustodyHistory(monitoredInput(format));
    assert.equal(result.decision,'HISTORY_FACTS_RESOLVED');
    assert.equal(result.transfer.handoffCount,2);
    assert.equal(result.facts.length,2);
    assert.equal(result.custody.lastCustodianId,'archive-B');
    const missing=monitoredInput(format);
    missing.laterHeads.shift();
    assert.throws(()=>resolveCustodyHistory(missing));
    const stale=monitoredInput(format);
    stale.laterHeads[1]=monitoredHead(format,'afterFourthOld');
    assert.throws(()=>resolveCustodyHistory(stale),{code:'TRANSFER_SET_TIME'});
    const wrong=monitoredInput(format);
    wrong.laterHeads=[monitoredHead(format,'afterThirdWrong')];
    assert.throws(()=>resolveCustodyHistory(wrong),{code:'TRANSFER_OBSERVATION'});
    const missingScope=monitoredInput(format);
    missingScope.laterHeads=[monitoredHead(format,'afterThirdMissingScope')];
    assert.throws(()=>resolveCustodyHistory(missingScope),{code:'TRANSFER_HANDOFF'});
    const duplicateObservation=monitoredInput(format);
    duplicateObservation.laterHeads=[monitoredHead(format,'afterThirdDuplicateObservation')];
    assert.throws(()=>resolveCustodyHistory(duplicateObservation),{code:'TRANSFER_OBSERVATION'});
    const observationFirst=monitoredInput(format);
    observationFirst.laterHeads=[monitoredHead(format,'afterThirdObservationFirst')];
    assert.equal(resolveCustodyHistory(observationFirst).decision,'HISTORY_FACTS_RESOLVED');
    const duplicateResolution=monitoredInput(format);
    duplicateResolution.laterHeads=[monitoredHead(format,'afterThirdDuplicateResolutionId')];
    assert.throws(()=>resolveCustodyHistory(duplicateResolution),{code:'TRANSFER_HANDOFF'});
    const duplicateLater=monitoredInput(format);
    duplicateLater.laterHeads[1]=monitoredHead(format,'afterFourthDuplicateLaterId');
    assert.throws(()=>resolveCustodyHistory(duplicateLater),{code:'TRANSFER_HANDOFF'});
    const singular=monitoredInput(format);
    singular.transferPolicy.successorSet=singular.transferPolicy.successorSets[0];
    delete singular.transferPolicy.successorSets;
    singular.successorSetRaw=singular.successorSetRaws[0];
    delete singular.successorSetRaws;
    singular.laterHeads=[monitoredHead(format,'afterThirdSubset')];
    assert.equal(resolveCustodyHistory(singular).decision,'HISTORY_FACTS_RESOLVED');
    const mixed=monitoredInput(format);
    mixed.successorSetRaw=mixed.successorSetRaws[0];
    assert.throws(()=>resolveCustodyHistory(mixed),{code:'HISTORY_INPUT'});
    const mixedDirect=inputs(format);
    mixedDirect.successorSetRaw=mixedDirect.successorSetRaws[0];
    assert.throws(()=>assessRawTransferClaims(mixedDirect),{code:'TRANSFER_POLICY'});
    const stray=monitoredInput(format);
    delete stray.transferPolicy.successorSets;
    let reads=0;
    const raw=stray.successorSetRaws;
    Object.defineProperty(stray,'successorSetRaws',{get(){reads++;return raw;}});
    assert.throws(()=>resolveCustodyHistory(stray),{code:'HISTORY_INPUT'});
    assert.equal(reads,1);
    const strayDirect=inputs(format);
    delete strayDirect.policy.successorSets;
    assert.throws(()=>assessRawTransferClaims(strayDirect),{code:'TRANSFER_POLICY'});
  });
}
