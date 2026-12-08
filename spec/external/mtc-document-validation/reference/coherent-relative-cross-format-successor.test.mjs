import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTransferClaims} from './raw-transfer-claims.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load=name=>JSON.parse(readFileSync(new URL(`../vectors/${name}`,import.meta.url)));
const fixture=load('coherent-relative-cross-format-successor.json');
const cases=load('coherent-relative-cross-format-successor-cases.json');
const transfer=load('coherent-relative-cross-format-transfer.json');
const source=load('coherent-relative-cross-format-retirement.json');
const base=load(source.baseCorpus);
const prior=load(source.priorCorpus);
const tsa=load(base.timestampCorpus);
const b64=value=>Buffer.from(value,'base64');
const sha=value=>createHash('sha256').update(value).digest('hex');
const joined=item=>Buffer.concat([b64(item.rawBase64),b64(item.signatureBase64)]);
const publicKey=id=>createPublicKey({key:b64(transfer.policyKeys[id]),
  format:'der',type:'spki'});
const domain={handoff:Buffer.from('MTC-DV-TRANSFER-HANDOFF-v1\0','ascii'),
  observation:Buffer.from('MTC-DV-TRANSFER-OBSERVATION-v1\0','ascii')};
const firstAdmitted={selectedAt:1796083208,retiredAt:1796083210,
  documentThrough:1796083330,
  setSha256:{
    pades:'38ad2ff93f6429c7d94adc12706eddfd9421a185ee185348c4d37fc00b469556',
    jades:'9a7f0fa10ecda706807e50fc7c04ba696727629168556ffb445d629ee9c3061d'}};
const admitted={selectedAt:1796083221,manifestDeclaredAt:1796083220,
  setSha256:{
    pades:'30158c78af63b01d1d901ce949fd71b4b5ee7819b80c756dc030341ca4bb8084',
    jades:'e7d42666d7462f3e222494be51baf4bd8fb864b4d2cdc799fed01b10c4391241'},
  manifestSha256:{
    pades:'bceecb0970047226c530c5b7e192b0a932cdb1a318cb1a7f693e9f9007562c29',
    jades:'b11a53f05d0554c28707e087a84867f02f8bc67063c3a80f34456f63f9710e08'}};
const handoff=item=>({raw:b64(item.rawBase64),
  predecessorSignature:b64(item.predecessorSignatureBase64),
  successorSignature:b64(item.successorSignatureBase64)});
const observation=item=>({raw:b64(item.rawBase64),signature:b64(item.signatureBase64)});
const originals=format=>{
  const selected=source.formats[format];
  const evidence={...source.sharedOriginals,...selected.originals,
    'publication-head':{base64:joined(source.publication.head).toString('base64')},
    'monitor-observation':{base64:joined(source.publication.monitor).toString('base64')},
    'consistency-proof':source.publication.proof,
    'retirement-manifest':fixture.formats[format].manifestOriginal};
  source.publication.entries.forEach((item,index)=>
    evidence[`log-entry:${index}`]=item);
  return Object.fromEntries(Object.entries(evidence).map(([id,item])=>[id,b64(item.base64)]));
};
const material={pades:originals('pades'),jades:originals('jades')};
assert.equal(new Set(cases.cases.map(row=>row.id)).size,cases.cases.length);

function documentInput(format){
  const retained=material[format];
  const issuerDer=retained['mtc-superior'];
  const responderRelative={policy:structuredClone(base.source.responderPolicy),
    landmarkPublication:retained['landmark-publication'],
    referenceCheckpoint:{treeSize:base.source.reference.treeSize,
      rootHash:Buffer.from(base.source.reference.rootHashHex,'hex')},
    checkpointSignatures:base.source.responderSignatures.map(row=>({idHex:row.idHex,
      message:b64(row.message),signature:b64(row.signature)})),
    subtreeConsistencyProof:retained['responder-subtree-consistency-proof']};
  const statusReceipts=Object.fromEntries(['good','direct','directRevoked'].map(name=>{
    const recordSha256=base.records[name].sha256;
    return [recordSha256,{recordSha256,observedAt:base.status.observedAt,
      sourceId:base.status.sourceId}];
  }));
  const timestamp={tsaDer:retained['timestamp-tsa'],
    issuerDer:retained['timestamp-issuer'],
    policy:{tsaSha256:tsa.objects.tsa.sha256,
      issuerSha256:tsa.objects['tsa-ca'].sha256,...base.timestampPolicy}};
  return {certificateDer:retained['mtc-certificate'],
    relative:{policy:structuredClone(base.ldpPolicy),
      ldpResponseBytes:retained['ldp-response']},timestamp,archive:timestamp,
    lt:{issuerDer,evaluatedAt:base.status.evaluatedAt,
      statusPolicy:{issuerSha256:sha(issuerDer),sourceId:base.status.sourceId,
        compromiseMode:'use-invalidity-date'},statusReceipts,
      responderDer:retained['ocsp-responder-certificate'],responderRelative}};
}

test('two original 30-to-31 sets retain the first signed records and bind signed manifests',()=>{
  assert.equal(fixture.format,'original-cross-format-successor-transfer-v1');
  assert.equal(fixture.sourceCorpus,'vectors/coherent-relative-cross-format-transfer.json');
  assert.equal(fixture.retirementCorpus,'vectors/coherent-relative-cross-format-retirement.json');
  assert.equal(cases.sourceCorpus,'vectors/coherent-relative-cross-format-successor.json');
  assert.equal(cases.cases.length,20);
  assert.deepEqual(Object.keys(fixture.formats),['pades','jades']);
  for(const format of ['pades','jades']){
    const selected=fixture.formats[format];
    const prior=transfer.formats[format];
    const oldRaw=b64(prior.requiredSetRawBase64);
    const oldSet=JSON.parse(oldRaw.toString('utf8'));
    const newRaw=b64(selected.successorSet.rawBase64);
    const next=JSON.parse(newRaw.toString('utf8'));
    const original=selected.manifestOriginal;
    const manifest=source.formats[format].manifest;
    const manifestRow=JSON.parse(b64(manifest.rawBase64).toString('utf8'));
    const firstHandoff=handoff(prior.handoffs.first);
    const firstRow=JSON.parse(firstHandoff.raw.toString('utf8'));
    const firstObserved=observation(prior.observations.first);
    const firstObservation=JSON.parse(firstObserved.raw.toString('utf8'));
    const secondRow=JSON.parse(b64(selected.signedRecords.secondHandoff.rawBase64).toString('utf8'));
    const secondObservation=JSON.parse(b64(selected.signedRecords.secondObservation.rawBase64).toString('utf8'));
    const manifestKey=createPublicKey({key:b64(source.formats[format]
      .policy.inventoryPublicKeySpkiBase64),format:'der',type:'spki'});
    assert.equal(sha(oldRaw),selected.oldSetSha256);
    assert.equal(sha(oldRaw),firstAdmitted.setSha256[format]);
    assert.equal(prior.requiredSetSha256,firstAdmitted.setSha256[format]);
    assert.equal(oldSet.selectedAt,firstAdmitted.selectedAt);
    assert.equal(prior.retiredAt,firstAdmitted.retiredAt);
    assert.equal(prior.documentThrough,firstAdmitted.documentThrough);
    assert.equal(sha(newRaw),selected.successorSet.sha256);
    assert.equal(selected.successorSet.sha256,admitted.setSha256[format]);
    assert.equal(newRaw.length,selected.successorSet.bytes);
    assert.equal(newRaw.toString('utf8'),JSON.stringify(next));
    assert.equal(oldSet.items.length,30);
    assert.equal(next.items.length,31);
    assert.equal(next.version,2);
    assert.equal(next.previousSetSha256,sha(oldRaw));
    assert.equal(next.selectedAt,fixture.claimedTimes.successorSelection);
    assert.equal(next.selectedAt,admitted.selectedAt);
    assert.deepEqual(next.items.filter(item=>item.id!=='retirement-manifest'),oldSet.items);
    assert.equal(sha(material[format]['retirement-manifest']),original.sha256);
    assert.equal(original.sha256,admitted.manifestSha256[format]);
    assert.equal(material[format]['retirement-manifest'].length,original.bytes);
    assert(material[format]['retirement-manifest'].equals(joined(manifest)));
    assert(verify(null,Buffer.concat([Buffer.from('MTC-DV-RETIREMENT-MANIFEST-v1\0','ascii'),
      b64(manifest.rawBase64)]),manifestKey,b64(manifest.signatureBase64)));
    assert.equal(next.items.find(item=>item.id==='retirement-manifest').sha256,original.sha256);
    assert.equal(prior.handoffs.first.rawSha256,selected.firstHandoffRawSha256);
    assert.equal(prior.observations.first.rawSha256,selected.firstObservationRawSha256);
    assert.equal(firstRow.acceptedAt,fixture.claimedTimes.firstAcceptance);
    assert.equal(firstObservation.observedAt,fixture.claimedTimes.firstAcceptance);
    assert.equal(secondRow.acceptedAt,fixture.claimedTimes.secondAcceptance);
    assert.equal(secondObservation.observedAt,fixture.claimedTimes.secondAcceptance);
    assert.equal(manifestRow.declaredAt,fixture.claimedTimes.manifestDeclaration);
    assert.equal(manifestRow.declaredAt,admitted.manifestDeclaredAt);
    assert.equal(firstRow.requiredSetSha256,firstAdmitted.setSha256[format]);
    assert.equal(firstObservation.requiredSetSha256,firstAdmitted.setSha256[format]);
    assert.equal(secondRow.requiredSetSha256,admitted.setSha256[format]);
    assert.equal(secondObservation.requiredSetSha256,admitted.setSha256[format]);
    assert(firstRow.acceptedAt<manifestRow.declaredAt);
    assert(manifestRow.declaredAt<next.selectedAt);
    assert(next.selectedAt<secondRow.acceptedAt);
    for(const [id,sig] of [[firstRow.fromId,firstHandoff.predecessorSignature],
      [firstRow.toId,firstHandoff.successorSignature]])
      assert(verify(null,Buffer.concat([domain.handoff,firstHandoff.raw]),
        publicKey(id),sig),`${format}: first handoff ${id}`);
    assert(verify(null,Buffer.concat([domain.observation,firstObserved.raw]),
      publicKey('observer'),firstObserved.signature),`${format}: first observation`);
    for(const item of next.items)
      assert.equal(sha(material[format][item.id]),item.sha256,`${format}: ${item.id}`);
    for(const [name,item] of Object.entries(selected.signedRecords)){
      const raw=b64(item.rawBase64);
      const row=JSON.parse(raw.toString('utf8'));
      assert.equal(raw.length,item.rawBytes,name);
      assert.equal(sha(raw),item.rawSha256,name);
      assert.equal(row.requiredSetSha256,admitted.setSha256[format],name);
      if(item.signatureBase64){
        assert.equal(row.observedAt,fixture.claimedTimes.secondAcceptance,name);
        assert(verify(null,Buffer.concat([domain.observation,raw]),
          publicKey('observer'),b64(item.signatureBase64)),name);
      }else{
        assert.equal(row.acceptedAt,fixture.claimedTimes.secondAcceptance,name);
        for(const [id,sig] of [[row.fromId,item.predecessorSignatureBase64],
          [row.toId,item.successorSignatureBase64]])
          assert(verify(null,Buffer.concat([domain.handoff,raw]),
            publicKey(id),b64(sig)),`${name}: ${id}`);
      }
    }
  }
});

for(const format of ['pades','jades'])test(
  `${format} original B-LTA container still verifies before successor custody claims`,()=>{
    const document=material[format].document;
    const input=documentInput(format);
    const result=format==='pades'?assessPadesMtcSignature({...input,pdfBytes:document}):
      assessJadesMtcSignature({...input,jwsJson:document.toString('utf8')});
    assert.equal(result.decision,format==='pades'?
      'PADES_LTA_BOUND_CLAIMS':'JADES_LTA_BOUND_CLAIMS');
    assert.equal((result.documentTimestamps??result.archiveTimestamps).length,1);
    assert.equal(sha(document),transfer.formats[format].documentSha256);
    assert.equal(sha(material[format]['preservation-evidence']),
      transfer.formats[format].archiveTokenSha256);
  });

function replay(format,variation){
  const selected=fixture.formats[format];
  const prior=transfer.formats[format];
  const other=format==='pades'?'jades':'pades';
  const oldSet=JSON.parse(b64(prior.requiredSetRawBase64).toString('utf8'));
  const next=JSON.parse(b64(selected.successorSet.rawBase64).toString('utf8'));
  const secondName=variation==='scope-missing'?'scopeMissingHandoff':'secondHandoff';
  const second=variation==='old-second'?handoff(prior.handoffs.second):
    handoff(selected.signedRecords[secondName]);
  if(variation==='bad-signature')second.successorSignature[0]^=1;
  const observed=variation==='old-second'?observation(prior.observations.second):
    observation(selected.signedRecords[variation==='signed-wrong-digest'?
      'wrongDigestObservation':'secondObservation']);
  const first=handoff(prior.handoffs.first);
  const oldHandoffId=JSON.parse(first.raw.toString('utf8')).id;
  const newHandoffId=JSON.parse(second.raw.toString('utf8')).id;
  const supplied=[...oldSet.items.map(item=>({handoffId:oldHandoffId,
    itemId:item.id,bytes:material[format][item.id]})),
  ...next.items.flatMap(item=>{
    if(variation==='manifest-missing'&&item.id==='retirement-manifest')return [];
    return [{handoffId:newHandoffId,itemId:item.id,
      bytes:variation==='cross-manifest'&&item.id==='retirement-manifest'?
        material[other][item.id]:material[format][item.id]}];
  })];
  if(variation==='future-at-first')supplied.push({handoffId:oldHandoffId,
    itemId:'retirement-manifest',bytes:material[format]['retirement-manifest']});
  const policy={initialCustodianId:'issuer',observerId:'observer',
    selectedAt:firstAdmitted.selectedAt,retiredAt:firstAdmitted.retiredAt,
    documentThrough:firstAdmitted.documentThrough,
    requiredSetSha256:firstAdmitted.setSha256[format],
    custodianKeys:['issuer','archive-A','archive-B'].map(id=>({id,
      publicKeySpkiBase64:transfer.policyKeys[id]})),
    observerPublicKeySpkiBase64:transfer.policyKeys.observer,
    successorSet:{selectedAt:admitted.selectedAt,
      requiredSetSha256:variation==='anchor-mismatch'?'0'.repeat(64):
        admitted.setSha256[format],
      admittedNewItems:[{id:'retirement-manifest',
        sha256:admitted.manifestSha256[format],
        admittedAt:variation==='admission-too-early'?
          fixture.claimedTimes.firstAcceptance:admitted.manifestDeclaredAt}]}};
  return assessRawTransferClaims({policy,requiredSetRaw:b64(prior.requiredSetRawBase64),
    successorSetRaw:b64(selected.successorSet.rawBase64),
    handoffs:[first,second],observations:[observation(prior.observations.first),observed],
    supplied});
}

for(const row of cases.cases)test(row.id,()=>{
  const [,format,...parts]=row.id.split('-');
  const variation=parts.join('-');
  if(row.expectedError){
    assert.throws(()=>replay(format,variation),{code:row.expectedError});
    return;
  }
  const result=replay(format,variation);
  assert.equal(result.responsibility.decision,row.expectedResponsibility);
  assert.equal(result.observationClaims.decision,row.expectedObservation);
  assert.equal(result.decision,
    row.expectedObservation==='REJECTED'?'REJECTED':
      row.expectedResponsibility==='INDETERMINATE'||
      row.expectedObservation==='INDETERMINATE'?'INDETERMINATE':'BOUND_CLAIMS');
  assert.equal(result.requiredItemCount,31);
  assert.equal(result.successorSetSha256,fixture.formats[format].successorSet.sha256);
  const secondId=variation==='old-second'?
    JSON.parse(b64(transfer.formats[format].handoffs.second.rawBase64).toString('utf8')).id:
    JSON.parse(b64(fixture.formats[format].signedRecords.secondHandoff.rawBase64).toString('utf8')).id;
  if(row.expectedResponsibilityReason)
    assert(result.responsibility.reasons.some(item=>item.handoffId===secondId&&
      item.code===row.expectedResponsibilityReason),`${row.id}: responsibility reason`);
  if(row.expectedObservationReason)
    assert(result.observationClaims.reasons.some(item=>item.handoffId===secondId&&
      item.code===row.expectedObservationReason),`${row.id}: observation reason`);
});
