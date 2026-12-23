import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTransferClaims} from './raw-transfer-claims.mjs';

const load=name=>JSON.parse(readFileSync(new URL(`../vectors/${name}`,import.meta.url)));
const fixture=load('coherent-relative-cross-format-transfer.json');
const cases=load('coherent-relative-cross-format-transfer-cases.json');
const source=load('coherent-relative-cross-format-retirement.json');
const oldTransfer=load('raw-transfer-claims.json');
const b64=value=>Buffer.from(value,'base64');
const sha=value=>createHash('sha256').update(value).digest('hex');
const preselected={selectedAt:1796083208,retiredAt:1796083210,
  documentThrough:1796083330,
  setSha256:{
    pades:'38ad2ff93f6429c7d94adc12706eddfd9421a185ee185348c4d37fc00b469556',
    jades:'9a7f0fa10ecda706807e50fc7c04ba696727629168556ffb445d629ee9c3061d'},
  keySha256:{
    issuer:'c782af130303b8c5b66b99bbf8798956134d4393c778ae621c823cb67dbb322f',
    'archive-A':'55260f7802275f10989b50c6f1febaaf97dc5e412ed3bf87f2257db4db96c917',
    'archive-B':'b31e473fe03b5a1c713e4e428181a52ca67995972fc4dba0701ecd4af166ae14',
    observer:'96cba6b107b4fa1400651b5d585a86d61d934d6610502a31d76b4f178956901b'}};
const joined=item=>Buffer.concat([b64(item.rawBase64),b64(item.signatureBase64)]);
const publicKey=id=>createPublicKey({key:b64(fixture.policyKeys[id]),
  format:'der',type:'spki'});
const handoffDomain=Buffer.from('MTC-DV-TRANSFER-HANDOFF-v1\0','ascii');
const observationDomain=Buffer.from('MTC-DV-TRANSFER-OBSERVATION-v1\0','ascii');
const handoff=item=>({raw:b64(item.rawBase64),
  predecessorSignature:b64(item.predecessorSignatureBase64),
  successorSignature:b64(item.successorSignatureBase64)});
const observation=item=>({raw:b64(item.rawBase64),signature:b64(item.signatureBase64)});
const originals=format=>{
  const selected=source.formats[format];
  const evidence={...source.sharedOriginals,...selected.originals,
    'publication-head':{base64:joined(source.publication.head).toString('base64')},
    'monitor-observation':{base64:joined(source.publication.monitor).toString('base64')},
    'consistency-proof':source.publication.proof};
  source.publication.entries.forEach((item,index)=>
    evidence[`log-entry:${index}`]=item);
  return Object.fromEntries(Object.entries(evidence).map(([id,item])=>[id,b64(item.base64)]));
};
const material={pades:originals('pades'),jades:originals('jades')};
assert.equal(new Set(cases.cases.map(item=>item.id)).size,cases.cases.length);

test('two format-selected sets bind the exact original signed containers',()=>{
  assert.equal(fixture.format,'original-cross-format-transfer-claims-v1');
  assert.equal(fixture.sourceCorpus,'vectors/coherent-relative-cross-format-retirement.json');
  assert.equal(cases.sourceCorpus,'vectors/coherent-relative-cross-format-transfer.json');
  assert.equal(cases.cases.length,20);
  assert.deepEqual(Object.keys(fixture.policyKeys).sort(),
    Object.keys(preselected.keySha256).sort());
  for(const [id,digest] of Object.entries(preselected.keySha256))
    assert.equal(sha(b64(fixture.policyKeys[id])),digest,id);
  assert.notEqual(fixture.formats.pades.requiredSetSha256,
    fixture.formats.jades.requiredSetSha256);
  for(const format of ['pades','jades']){
    const selected=fixture.formats[format];
    const setRaw=b64(selected.requiredSetRawBase64);
    const set=JSON.parse(setRaw.toString('utf8'));
    const manifest=JSON.parse(b64(source.formats[format].manifest.rawBase64).toString('utf8'));
    assert.equal(setRaw.toString('utf8'),JSON.stringify(set));
    assert.equal(sha(setRaw),preselected.setSha256[format]);
    assert.equal(selected.requiredSetSha256,preselected.setSha256[format]);
    assert.equal(set.version,1);
    assert.equal(set.selectedAt,preselected.selectedAt);
    assert.equal(selected.retiredAt,preselected.retiredAt);
    assert.equal(selected.documentThrough,preselected.documentThrough);
    assert.deepEqual(set.items,manifest.items);
    assert.equal(set.items.length,30);
    assert.equal(sha(material[format].document),selected.documentSha256);
    assert.equal(sha(material[format]['preservation-evidence']),selected.archiveTokenSha256);
    for(const item of set.items)
      assert.equal(sha(material[format][item.id]),item.sha256,item.id);
    for(const [name,item] of Object.entries(selected.handoffs)){
      const decoded=handoff(item);
      const row=JSON.parse(decoded.raw.toString('utf8'));
      assert.equal(sha(decoded.raw),item.rawSha256,name);
      assert(verify(null,Buffer.concat([handoffDomain,decoded.raw]),
        publicKey(row.fromId),decoded.predecessorSignature),name);
      assert(verify(null,Buffer.concat([handoffDomain,decoded.raw]),
        publicKey(row.toId),decoded.successorSignature),name);
    }
    for(const [name,item] of Object.entries(selected.observations)){
      const decoded=observation(item);
      assert.equal(sha(decoded.raw),item.rawSha256,name);
      assert(verify(null,Buffer.concat([observationDomain,decoded.raw]),
        publicKey('observer'),decoded.signature),name);
    }
  }
});

function replay(format,variation){
  const selected=fixture.formats[format];
  const other=format==='pades'?'jades':'pades';
  const setRaw=variation==='old-cades-set'?b64(oldTransfer.requiredSetRawBase64):
    b64(selected.requiredSetRawBase64);
  const set=JSON.parse(b64(selected.requiredSetRawBase64).toString('utf8'));
  const policy={initialCustodianId:'issuer',observerId:'observer',
    selectedAt:preselected.selectedAt,retiredAt:preselected.retiredAt,
    documentThrough:preselected.documentThrough,
    requiredSetSha256:preselected.setSha256[format],
    custodianKeys:['issuer','archive-A','archive-B'].map(id=>({id,
      publicKeySpkiBase64:fixture.policyKeys[id]})),
    observerPublicKeySpkiBase64:fixture.policyKeys.observer};
  const secondName=variation==='gap'?'gap':'second';
  const first=handoff(selected.handoffs.first);
  const second=handoff(selected.handoffs[secondName]);
  if(variation==='bad-signature')second.successorSignature[0]^=1;
  const observations=[observation(selected.observations.first)];
  if(variation!=='missing-observation')observations.push(observation(
    selected.observations[variation==='signed-wrong-digest'?'wrongDigest':secondName]));
  const ids=set.items.map(item=>item.id);
  const handoffIds=[JSON.parse(first.raw.toString('utf8')).id,
    JSON.parse(second.raw.toString('utf8')).id];
  const supplied=handoffIds.flatMap((handoffId,index)=>ids.flatMap(itemId=>{
    if(index===1&&((variation==='missing-document'&&itemId==='document')||
      (variation==='missing-archive-token'&&itemId==='preservation-evidence')))return [];
    const crossFormat=index===1&&((variation==='cross-document'&&itemId==='document')||
      (variation==='cross-archive-token'&&itemId==='preservation-evidence'));
    const bytes=crossFormat?material[other][itemId]:material[format][itemId];
    return [{handoffId,itemId,bytes}];
  }));
  return assessRawTransferClaims({policy,requiredSetRaw:setRaw,
    handoffs:[first,second],observations,supplied});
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
  assert.equal(result.requiredItemCount,30);
  if(row.expectedReason)
    assert([...result.responsibility.reasons,...result.observationClaims.reasons]
      .some(item=>item.code===row.expectedReason),row.id);
});
