import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRotatingRetirementBridge,assessRetirementBridge,
  assessRotatingRetirementChain} from './raw-retirement-closure.mjs';

const load=path=>JSON.parse(readFileSync(new URL(path,import.meta.url)));
const corpus=load('../vectors/coherent-relative-cross-format-retirement-key-continuity.json');
const cases=load('../vectors/coherent-relative-cross-format-retirement-key-continuity-cases.json');
const central=load('../cases.json');
const bridge=load('../vectors/coherent-relative-cross-format-retirement-bridge.json');
const earlier=load('../vectors/coherent-relative-cross-format-new-timestamp.json');
const repeated=load('../vectors/coherent-relative-cross-format-repeated-successor.json');
const source=load('../vectors/coherent-relative-cross-format-retirement.json');
const transfer=load('../vectors/coherent-relative-cross-format-transfer.json');
const rotation=load('../vectors/raw-inventory-rotation.json');
const b64=text=>Buffer.from(text,'base64');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const envelope=item=>({raw:b64(item.rawBase64),signature:b64(item.signatureBase64)});
const handoff=item=>({raw:b64(item.rawBase64),
  predecessorSignature:b64(item.predecessorSignatureBase64),
  successorSignature:b64(item.successorSignatureBase64)});
const publication={entries:source.publication.entries.map(x=>b64(x.base64)),
  head:envelope(source.publication.head),monitor:envelope(source.publication.monitor),
  proof:b64(source.publication.proof.base64)};

function originals(format){
  const values={...source.sharedOriginals,...source.formats[format].originals,
    'publication-head':{base64:Buffer.concat([publication.head.raw,
      publication.head.signature]).toString('base64')},
    'monitor-observation':{base64:Buffer.concat([publication.monitor.raw,
      publication.monitor.signature]).toString('base64')},
    'consistency-proof':source.publication.proof,
    ...earlier.formats[format].newOriginals,
    'custody-audit':repeated.formats[format].audit,
    'retirement-manifest:1':{base64:Buffer.concat([b64(bridge.formats[format].manifest.rawBase64),
      b64(bridge.formats[format].manifest.signatureBase64)]).toString('base64')},
    'retirement-manifest:2':{base64:Buffer.concat([
      b64(corpus.formats[format].firstV3.rawBase64),
      b64(corpus.formats[format].firstV3.signatureBase64)]).toString('base64')}};
  source.publication.entries.forEach((item,index)=>values[`log-entry:${index}`]=item);
  return Object.fromEntries(Object.entries(values).map(([id,item])=>[id,b64(item.base64)]));
}

function input(format){
  const selected=corpus.formats[format],old=bridge.formats[format];
  const policy=structuredClone(earlier.formats[format].retirementPolicy);
  policy.required.push({id:'retirement-manifest',role:'retirement-manifest'},
    {id:'custody-audit',role:'preservation-evidence'},
    {id:'retirement-manifest:1',role:'retirement-manifest'},
    {id:'retirement-manifest:2',role:'retirement-manifest'});
  policy.inventoryRotationAllowed=true;
  policy.inventoryRotationKeys=[selected.newInventoryPublicKeySpkiBase64];
  policy.inventoryRotationKeySha256s=[selected.newInventoryKeySpkiSha256];
  policy.inventoryAllowedAlgorithms=['ml-dsa-65'];
  policy.archiveSuccession=[{archiveId:policy.archiveId,
    archivePublicKeySpkiBase64:policy.archivePublicKeySpkiBase64},
  {archiveId:'archive-D',archivePublicKeySpkiBase64:repeated.policyKeys['archive-D']}];
  policy.transferObservers=[{observerId:'observer',
    observerPublicKeySpkiBase64:transfer.policyKeys.observer}];
  policy.requiredObservers=1;
  const values=originals(format);
  const items=JSON.parse(b64(selected.finalV3.rawBase64)).items;
  const receipts={...old.receipts,...selected.receipts};
  const retrieved=items.map(({id})=>({id,bytes:values[id],receipt:envelope(receipts[id])}));
  return {policy,publication,chain:[envelope(earlier.formats[format].manifest),
    envelope(old.manifest),envelope(selected.firstV3),envelope(selected.finalV3)],
  retrieved,checkAt:corpus.claimedTimes.check,
  transfers:[{...handoff(selected.transfer),observations:[envelope(selected.observation)]}]};
}

function outcome(run){
  try{
    const result=run();
    return {result,code:result.reasons?.[0]?.code??result.decision};
  }catch(error){
    if(!error.code)throw error;
    return {code:error.code};
  }
}

test('mixed key continuity source, case IDs and signatures are pinned',()=>{
  assert.equal(corpus.format,'original-cross-format-retirement-key-continuity-v1');
  assert.equal(cases.format,'original-cross-format-retirement-key-continuity-cases-v1');
  assert.equal(cases.sourceCorpus,
    'vectors/coherent-relative-cross-format-retirement-key-continuity.json');
  assert.equal(new Set(cases.cases.map(x=>x.id)).size,cases.cases.length);
  assert.equal(cases.cases.length,32);
  assert.deepEqual(central.cases.filter(x=>x.component===
    'coherent-relative-cross-format-retirement-key-continuity')
    .map(x=>[x.id,x.expected]),cases.cases.map(x=>[x.id,x.expected]));
  for(const format of ['pades','jades']){
    const selected=corpus.formats[format],old=input(format);
    const oldKey=createPublicKey({key:b64(old.policy.inventoryPublicKeySpkiBase64),
      format:'der',type:'spki'});
    const newKey=createPublicKey({key:b64(selected.newInventoryPublicKeySpkiBase64),
      format:'der',type:'spki'});
    assert.equal(sha(b64(selected.newInventoryPublicKeySpkiBase64)),
      selected.newInventoryKeySpkiSha256);
    for(const [name,item] of Object.entries({firstV3:selected.firstV3,
      finalV3:selected.finalV3,wrongFirstLink:selected.wrongFirstLink,
      wrongFirstSequence:selected.wrongFirstSequence,oldKeyFinal:selected.oldKeyFinal,
      wrongPriorOriginal:selected.wrongPriorOriginal})){
      const bytes=b64(item.rawBase64),signature=b64(item.signatureBase64);
      assert.equal(sha(bytes),item.rawSha256);
      assert.equal(sha(signature),item.signatureSha256);
      const signer=['finalV3','wrongPriorOriginal'].includes(name)?newKey:oldKey;
      assert.equal(verify(null,Buffer.concat([Buffer.from('MTC-DV-RETIREMENT-MANIFEST-v3\0'),
        bytes]),signer,signature),true,name);
    }
    for(const item of Object.values(selected.receipts)){
      assert.equal(sha(b64(item.rawBase64)),item.rawSha256);
      assert.equal(sha(b64(item.signatureBase64)),item.signatureSha256);
      assert.equal(verify(null,Buffer.concat([
        Buffer.from('MTC-DV-ARCHIVE-RETRIEVAL-v1\0'),b64(item.rawBase64)]),
      createPublicKey({key:b64(repeated.policyKeys['archive-D']),format:'der',type:'spki'}),
      b64(item.signatureBase64)),true);
    }
    const first=JSON.parse(b64(selected.firstV3.rawBase64));
    const final=JSON.parse(b64(selected.finalV3.rawBase64));
    assert.equal(first.items.length,37);
    assert.equal(final.items.length,38);
    assert.equal(first.previousInventorySha256,bridge.formats[format].manifest.rawSha256);
    assert.equal(final.previousInventorySha256,selected.firstV3.rawSha256);
    assert.equal(first.items.find(x=>x.id==='retirement-manifest:1').sha256,
      selected.v2OriginalSha256);
    assert.equal(final.items.find(x=>x.id==='retirement-manifest:2').sha256,
      selected.firstV3OriginalSha256);
    assert.deepEqual(final.items.filter(x=>first.items.some(y=>y.id===x.id)),first.items);
    assert.equal(JSON.parse(b64(selected.transfer.rawBase64)).requiredSetSha256,
      selected.finalV3.rawSha256);
    assert.equal(old.retrieved.length,38);
    for(const row of old.retrieved)assert.equal(sha(row.bytes),
      final.items.find(x=>x.id===row.id).sha256);
  }
});

for(const format of ['pades','jades']){
  const id=`retirement-key-continuity-${format}`;
  test(`${id} good four-link signed inventory and final retrieval`,()=>{
    const result=assessRotatingRetirementBridge(input(format));
    assert.equal(result.decision,'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
    assert.equal(result.chainLength,4);
    assert.deepEqual(result.manifestSha256s,[
      earlier.formats[format].manifest.rawSha256,
      bridge.formats[format].manifest.rawSha256,
      corpus.formats[format].firstV3.rawSha256,
      corpus.formats[format].finalV3.rawSha256]);
    assert.equal(result.archiveId,'archive-D');
    assert.equal(result.transferCount,1);
    assert.equal(result.pendingInventoryKeySpkiSha256,null);
    assert.deepEqual(result.reasons,[]);
  });
  test(`${id} admitted rotation keys are read once through archive role checks`,()=>{
    const candidate=input(format);
    const admitted=candidate.policy.inventoryRotationKeys;
    let reads=0;
    Object.defineProperty(candidate.policy,'inventoryRotationKeys',{
      get(){reads++;return reads===1?admitted:[];}
    });
    assert.equal(assessRotatingRetirementBridge(candidate).decision,
      'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
    assert.equal(reads,1);
  });
  test(`${id} chain length is captured once and bounded`,()=>{
    const good=input(format);let reads=0;
    good.chain=new Proxy(good.chain,{get(target,name,receiver){
      if(name==='length')return ++reads===1?4:0;
      return Reflect.get(target,name,receiver);
    }});
    assert.equal(assessRotatingRetirementBridge(good).decision,
      'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
    assert.equal(reads,1);
    for(const length of [0,1,2,3,3.5,Number.MAX_SAFE_INTEGER+1]){
      const bad=input(format);
      bad.chain=new Proxy(bad.chain,{get(target,name,receiver){
        return name==='length'?length:Reflect.get(target,name,receiver);
      }});
      assert.equal(outcome(()=>assessRotatingRetirementBridge(bad)).code,'RETIREMENT_INPUT');
    }
  });
  test(`${id} signed wrong predecessor and sequence reject at v2/v3 boundary`,()=>{
    for(const field of ['wrongFirstLink','wrongFirstSequence']){
      const bad=input(format);
      bad.chain[2]=envelope(corpus.formats[format][field]);
      assert.equal(outcome(()=>assessRotatingRetirementBridge(bad)).code,
        'RETIREMENT_CHAIN_BROKEN');
    }
  });
  test(`${id} old key cannot sign after rotation and an unadmitted key cannot rotate`,()=>{
    const oldKey=input(format);
    oldKey.chain[3]=envelope(corpus.formats[format].oldKeyFinal);
    assert.equal(outcome(()=>assessRotatingRetirementBridge(oldKey)).code,
      'RETIREMENT_CHAIN_BROKEN');
    const unknown=input(format);
    unknown.policy.inventoryRotationKeys=[];
    assert.equal(outcome(()=>assessRotatingRetirementBridge(unknown)).code,
      'RETIREMENT_ROTATION_KEY_UNKNOWN');
  });
  test(`${id} prior signed inventory originals need exact bytes and receipts`,()=>{
    for(const itemId of ['retirement-manifest:1','retirement-manifest:2']){
      const missing=input(format);
      missing.retrieved=missing.retrieved.filter(x=>x.id!==itemId);
      const absent=assessRotatingRetirementBridge(missing);
      assert.equal(absent.decision,'INDETERMINATE');
      assert(absent.reasons.some(x=>x.id===itemId&&x.code==='RETIREMENT_BYTES_MISSING'));
      const replaced=input(format);
      replaced.retrieved.find(x=>x.id===itemId).bytes=
        originals(format==='pades'?'jades':'pades')[itemId];
      const wrong=assessRotatingRetirementBridge(replaced);
      assert.equal(wrong.decision,'REJECTED');
      assert(wrong.reasons.some(x=>x.id===itemId&&x.code==='RETIREMENT_BYTES_MISMATCH'));
      const receipt=input(format);
      delete receipt.retrieved.find(x=>x.id===itemId).receipt;
      const unreceipted=assessRotatingRetirementBridge(receipt);
      assert.equal(unreceipted.decision,'INDETERMINATE');
      assert(unreceipted.reasons.some(x=>x.id===itemId&&
        x.code==='RETIREMENT_RECEIPT_MISSING'));
    }
  });
  test(`${id} signed predecessor original digest and handoff digest have distinct scopes`,()=>{
    const wrongOriginal=input(format);
    wrongOriginal.chain[3]=envelope(corpus.formats[format].wrongPriorOriginal);
    assert.equal(outcome(()=>assessRotatingRetirementBridge(wrongOriginal)).code,
      'RETIREMENT_CHAIN_SCOPE_CHANGED');
    const wrongTransfer=input(format);
    wrongTransfer.transfers[0]={...handoff(corpus.formats[format].wrongDomainTransfer),
      observations:[envelope(corpus.formats[format].observation)]};
    assert.equal(outcome(()=>assessRotatingRetirementBridge(wrongTransfer)).code,
      'RETIREMENT_TRANSFER_SCOPE');
  });
  test(`${id} earlier archive receipt cannot close the new inventory`,()=>{
    const bad=input(format);
    bad.retrieved.find(x=>x.id==='custody-audit').receipt=
      envelope(bridge.formats[format].wrongSignerReceipt);
    const result=assessRotatingRetirementBridge(bad);
    assert.equal(result.decision,'INDETERMINATE');
    assert(result.reasons.some(x=>x.id==='custody-audit'&&
      x.code==='RETIREMENT_RECEIPT_SCOPE'));
  });
  test(`${id} existing v1-v2 bridge remains a separate path`,()=>{
    const selected=input(format);
    selected.policy.required=selected.policy.required.filter(x=>
      !['retirement-manifest:1','retirement-manifest:2'].includes(x.id));
    delete selected.policy.inventoryRotationAllowed;
    delete selected.policy.inventoryRotationKeys;
    delete selected.policy.inventoryRotationKeySha256s;
    delete selected.policy.inventoryAllowedAlgorithms;
    selected.chain=selected.chain.slice(0,2);
    selected.retrieved=selected.retrieved.filter(x=>
      !['retirement-manifest:1','retirement-manifest:2'].includes(x.id));
    selected.transfers[0]={...handoff(bridge.formats[format].transfer),
      observations:[envelope(bridge.formats[format].observation)]};
    assert.equal(assessRetirementBridge(selected).decision,
      'BOUND_RETIREMENT_RETRIEVAL_CLAIMS');
  });
}

test('pure version-3 rotation remains a separate path',()=>{
  assert.equal(typeof assessRotatingRetirementChain,'function');
  assert.equal(rotation.format,'original-inventory-rotation-corpus-v1');
});

for(const vector of cases.cases)test(vector.id,()=>{
  const format=vector.id.includes('-pades-')?'pades':'jades';
  const action=vector.id.slice(`retirement-key-continuity-${format}-`.length);
  const selected=corpus.formats[format];
  const candidate=input(format);
  const priorId=action.startsWith('v2-')?'retirement-manifest:1':
    'retirement-manifest:2';
  switch(action){
    case 'good':break;
    case 'wrong-first-link':candidate.chain[2]=envelope(selected.wrongFirstLink);break;
    case 'wrong-first-sequence':candidate.chain[2]=envelope(selected.wrongFirstSequence);break;
    case 'old-key-after-rotation':candidate.chain[3]=envelope(selected.oldKeyFinal);break;
    case 'unknown-rotation-key':candidate.policy.inventoryRotationKeys=[];break;
    case 'rotation-key-is-successor-archive':
      candidate.policy.archiveSuccession[1].archivePublicKeySpkiBase64=
        selected.newInventoryPublicKeySpkiBase64;break;
    case 'rotation-key-is-observer':
      candidate.policy.transferObservers[0].observerPublicKeySpkiBase64=
        selected.newInventoryPublicKeySpkiBase64;break;
    case 'v2-original-missing':case 'v3-original-missing':
      candidate.retrieved=candidate.retrieved.filter(x=>x.id!==priorId);break;
    case 'v2-original-substituted':case 'v3-original-substituted':
      candidate.retrieved.find(x=>x.id===priorId).bytes=
        originals(format==='pades'?'jades':'pades')[priorId];break;
    case 'v2-original-receipt-missing':case 'v3-original-receipt-missing':
      delete candidate.retrieved.find(x=>x.id===priorId).receipt;break;
    case 'wrong-prior-original-digest':
      candidate.chain[3]=envelope(selected.wrongPriorOriginal);break;
    case 'selected-set-transfer-digest':
      candidate.transfers[0]={...handoff(selected.wrongDomainTransfer),
        observations:[envelope(selected.observation)]};break;
    case 'old-archive-receipt':
      candidate.retrieved.find(x=>x.id==='custody-audit').receipt=
        envelope(bridge.formats[format].wrongSignerReceipt);break;
    default:assert.fail(`unmapped case: ${action}`);
  }
  let actual;
  try{actual=assessRotatingRetirementBridge(candidate).decision;}
  catch(error){if(!error.code)throw error;actual=error.code;}
  assert.equal(actual,vector.expected);
});
