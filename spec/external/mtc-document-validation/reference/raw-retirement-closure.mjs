import {createHash,createPublicKey,verify} from 'node:crypto';
import {TextDecoder,types} from 'node:util';
import {assessPublishedHead} from './raw-publication-witness.mjs';
import {MTC_ALGORITHMS, verifyNoted, classicalEntry} from './cert-der.mjs';
import {assessRawErs,compareEvidenceRecords} from './raw-ers.mjs';
import {children,one} from './der.mjs';

const MANIFEST_DOMAIN=Buffer.from('MTC-DV-RETIREMENT-MANIFEST-v1\0','ascii');
const MANIFEST_DOMAIN_V2=Buffer.from('MTC-DV-RETIREMENT-MANIFEST-v2\0','ascii');
const MANIFEST_DOMAIN_V3=Buffer.from('MTC-DV-RETIREMENT-MANIFEST-v3\0','ascii');
const RECEIPT_DOMAIN=Buffer.from('MTC-DV-ARCHIVE-RETRIEVAL-v1\0','ascii');
const HANDOFF_DOMAIN=Buffer.from('MTC-DV-TRANSFER-HANDOFF-v1\0','ascii');
const OBSERVATION_DOMAIN=Buffer.from('MTC-DV-TRANSFER-OBSERVATION-v1\0','ascii');
const observationKeys=['version','observerId','handoffId','requiredSetSha256','observedAt','items'];
const handoffKeys=['version','id','fromId','toId','acceptedAt','responsibleThrough',
  'requiredSetSha256','previousSha256','itemIds'];
const manifestKeys=['version','profileId','issuerId','logId','retiredAt',
  'documentThrough','declaredAt','claimedFinalHeadSha256','items'];
// A renewal inventory names its sequence and its predecessor's SHA-256.
const manifestKeysV2=['version','profileId','issuerId','logId','retiredAt',
  'documentThrough','declaredAt','claimedFinalHeadSha256','sequence','previousInventorySha256','items'];
// A version 3 inventory may name the next inventory key's SPKI SHA-256.
const manifestKeysV3=[...manifestKeysV2.slice(0,-1),'nextInventoryKeySpkiSha256','items'];
const itemKeys=['id','role','sha256','retainThrough'];
const receiptKeys=['version','archiveId','itemId','sha256','observedAt'];
const requiredRoles=['original-document','mtc-certificate',
  'historical-status','authority-history','preservation-evidence'];
// A landmark-relative signing certificate carries no issuance proof of its own: the section
// 3.5 inputs must be retained to prove its issuance again after the issuer retires. The
// policy names the cosigners whose checkpoint signatures are kept, one item each with the ID
// checkpoint-signature:<cosigner ID>, and whether a reference checkpoint is kept.
function relativeProofItems(policy,required){
  const signers=policy.checkpointSignerIds;
  if(!Array.isArray(signers)||!signers.length||!signers.every(label)||
     new Set(signers).size!==signers.length||typeof policy.referenceCheckpoint!=='boolean')
    fail('RETIREMENT_INPUT');
  const count=role=>required.filter(x=>x.role===role).length;
  const signatureIds=required.filter(x=>x.role==='checkpoint-signature').map(x=>x.id);
  if(count('landmark-publication')!==1||count('subtree-consistency-proof')!==1||
     count('reference-checkpoint')!==(policy.referenceCheckpoint?1:0)||
     signatureIds.length!==signers.length||
     !signers.every(id=>signatureIds.includes(`checkpoint-signature:${id}`)))
    fail('RETIREMENT_INPUT');
}
const nativeArray=Object.getPrototypeOf(Uint8Array.prototype);
const getBuffer=Object.getOwnPropertyDescriptor(nativeArray,'buffer').get;
const getByteOffset=Object.getOwnPropertyDescriptor(nativeArray,'byteOffset').get;
const getByteLength=Object.getOwnPropertyDescriptor(nativeArray,'byteLength').get;
const fail=code=>{const error=new Error(code);error.code=code;throw error;};
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const label=value=>typeof value==='string'&&/^[\x21-\x7e]+$/.test(value);
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const time=value=>Number.isSafeInteger(value)&&value>=0;

function bytes(value,code){
  if(!types.isUint8Array(value))fail(code);
  try{
    const backing=getBuffer.call(value);
    const offset=getByteOffset.call(value);
    const length=getByteLength.call(value);
    const owned=Buffer.alloc(length);
    Uint8Array.prototype.set.call(owned,new Uint8Array(backing,offset,length));
    return owned;
  }catch{fail(code);}
}
function base64(value){
  if(typeof value!=='string'||
     !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    fail('RETIREMENT_KEY');
  return Buffer.from(value,'base64');
}
function key(value){
  const der=base64(value);
  let parsed;
  try{parsed=createPublicKey({key:der,format:'der',type:'spki'});}
  catch{fail('RETIREMENT_KEY');}
  // Ed25519, ML-DSA-44, ML-DSA-65 or ML-DSA-87 in canonical DER (section 4 table).
  if(!Object.hasOwn(MTC_ALGORITHMS,parsed.asymmetricKeyType)||
     !parsed.export({format:'der',type:'spki'}).equals(der))fail('RETIREMENT_KEY');
  return {parsed,der};
}
function record(raw,keys,code){
  let parsed;
  try{parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}
  catch{fail(code);}
  if(!parsed||typeof parsed!=='object'||Array.isArray(parsed)||
     JSON.stringify(Object.keys(parsed))!==JSON.stringify(keys)||
     !raw.equals(Buffer.from(JSON.stringify(parsed),'utf8')))fail(code);
  return parsed;
}
function signed(envelope,domain,publicKey,keys,code){
  if(!envelope||typeof envelope!=='object')fail(code);
  const raw=bytes(envelope.raw,code);
  const signature=bytes(envelope.signature,code);
  if(signature.length!==MTC_ALGORITHMS[publicKey.asymmetricKeyType].signatureLength||
     !verifyNoted('retirement-record',null,Buffer.concat([domain,raw]),publicKey,signature))fail(code);
  return {record:record(raw,keys,code),raw,signature};
}
// Version 3 rotation policy: next inventory keys by digest, each distinct from the archive, log
// and monitor keys; an optional pin of admitted digests and of algorithms.
function rotationPolicy(policy,keys){
  const allowed=policy.inventoryRotationAllowed;
  const list=policy.inventoryRotationKeys,pin=policy.inventoryRotationKeySha256s;
  const algorithms=policy.inventoryAllowedAlgorithms;
  if(![undefined,true,false].includes(allowed)||(list!==undefined&&!Array.isArray(list))||
     (pin!==undefined&&(!Array.isArray(pin)||!pin.every(hex)))||
     (algorithms!==undefined&&(!Array.isArray(algorithms)||!algorithms.every(a=>Object.hasOwn(MTC_ALGORITHMS,a)))))
    fail('RETIREMENT_INPUT');
  const map=new Map();
  for(const value of list??[]){
    const k=key(value);
    if(keys.slice(1).some(other=>other.equals(k.der)))fail('RETIREMENT_KEY');
    map.set(sha(k.der),k);
  }
  return {allowed:allowed===true,keys:map,pin,algorithms};
}
// The archive that closes a renewal chain. Without archiveSuccession it is the
// policy's archive. With it, each next archive took custody by a section 5.3 handoff that both
// archives signed, naming the inventory latest declared at its acceptance and all of its items.
function archiveTransfers(policy,transfers,claims,checkAt,keys,archiveKey,rotation){
  const succession=policy.archiveSuccession;
  if(succession===undefined){
    if(transfers!==undefined)fail('RETIREMENT_INPUT');
    return null;
  }
  if(!Array.isArray(succession)||succession.length<2||!Array.isArray(transfers))fail('RETIREMENT_INPUT');
  // One handoff per change of archive.
  if(transfers.length!==succession.length-1)fail('RETIREMENT_TRANSFER_SCOPE');
  const archives=succession.map(x=>{
    if(!x||!label(x.archiveId))fail('RETIREMENT_INPUT');
    return {archiveId:x.archiveId,...key(x.archivePublicKeySpkiBase64)};
  });
  if(archives[0].archiveId!==policy.archiveId||!archives[0].der.equals(archiveKey.der))fail('RETIREMENT_INPUT');
  if(new Set(archives.map(x=>x.archiveId)).size!==archives.length)fail('RETIREMENT_INPUT');
  // Every archive key differs from every other key of the closure.
  const rotationDer=rotation?[...rotation.keys.values()].map(value=>value.der):
    (Array.isArray(policy.inventoryRotationKeys)?policy.inventoryRotationKeys:[]).map(v=>key(v).der);
  const others=[keys[0],keys[2],keys[3],...keys.slice(4),...rotationDer];
  for(let i=1;i<archives.length;i++)
    if([...others,...archives.slice(0,i).map(x=>x.der)].some(k=>k.equals(archives[i].der)))fail('RETIREMENT_KEY');
  // Independently admitted observers of each handoff (section 5.3 records).
  const observers=new Map();
  const required=policy.requiredObservers;
  if(policy.transferObservers!==undefined){
    if(!Array.isArray(policy.transferObservers)||!Number.isSafeInteger(required)||required<1||
       required>policy.transferObservers.length)fail('RETIREMENT_INPUT');
    const taken=[...others,...archives.map(x=>x.der)];
    for(const x of policy.transferObservers){
      if(!x||!label(x.observerId)||observers.has(x.observerId))fail('RETIREMENT_INPUT');
      const k=key(x.observerPublicKeySpkiBase64);
      if(taken.some(t=>t.equals(k.der)))fail('RETIREMENT_KEY');
      observers.set(x.observerId,k);
    }
  }else if(required!==undefined)fail('RETIREMENT_INPUT');
  let unobserved=0;
  let previous=null,previousAt=-1;
  for(const [index,envelope] of transfers.entries()){
    if(!envelope||typeof envelope!=='object')fail('TRANSFER_HANDOFF');
    const raw=bytes(envelope.raw,'TRANSFER_HANDOFF');
    const first=bytes(envelope.predecessorSignature,'TRANSFER_HANDOFF');
    const second=bytes(envelope.successorSignature,'TRANSFER_HANDOFF');
    const row=record(raw,handoffKeys,'TRANSFER_HANDOFF');
    const from=archives[index],to=archives[index+1];
    if(row.fromId!==from.archiveId||row.toId!==to.archiveId)fail('RETIREMENT_TRANSFER_SCOPE');
    if(row.version!==1||!label(row.id)||
       !time(row.acceptedAt)||!time(row.responsibleThrough)||row.responsibleThrough<row.acceptedAt||
       row.previousSha256!==previous||!hex(row.requiredSetSha256)||!Array.isArray(row.itemIds))
      fail('TRANSFER_HANDOFF');
    const check=(signature,signer)=>signature.length===MTC_ALGORITHMS[signer.parsed.asymmetricKeyType].signatureLength&&
      verifyNoted('transfer-handoff',null,Buffer.concat([HANDOFF_DOMAIN,raw]),signer.parsed,signature);
    if(!check(first,from)||!check(second,to))fail('TRANSFER_HANDOFF_SIGNATURE');
    if(row.acceptedAt<previousAt||row.acceptedAt>checkAt)fail('RETIREMENT_TRANSFER_SCOPE');
    // The inventory latest declared at the acceptance, and all of its item IDs.
    const current=claims.filter(c=>c.record.declaredAt<=row.acceptedAt).at(-1);
    if(!current||row.requiredSetSha256!==sha(current.raw)||
       JSON.stringify(row.itemIds)!==JSON.stringify(current.record.items.map(x=>x.id)))
      fail('RETIREMENT_TRANSFER_SCOPE');
    if(observers.size){
      const seen=new Set();
      const list=envelope.observations??[];
      if(!Array.isArray(list))fail('TRANSFER_OBSERVATION');
      for(const item of list){
        if(!item||typeof item!=='object')fail('TRANSFER_OBSERVATION');
        const oraw=bytes(item.raw,'TRANSFER_OBSERVATION');
        const signature=bytes(item.signature,'TRANSFER_OBSERVATION');
        const o=record(oraw,observationKeys,'TRANSFER_OBSERVATION');
        const observer=observers.get(o.observerId);
        // A record of an observer the policy does not list does not count.
        if(!observer)continue;
        if(signature.length!==MTC_ALGORITHMS[observer.parsed.asymmetricKeyType].signatureLength||
           !verifyNoted('transfer-observation',null,Buffer.concat([OBSERVATION_DOMAIN,oraw]),observer.parsed,signature))
          fail('TRANSFER_OBSERVATION_SIGNATURE');
        // The observer saw exactly the referenced inventory's items at the acceptance.
        const expectedItems=current.record.items.map(x=>({id:x.id,sha256:x.sha256}));
        if(o.version!==1||o.handoffId!==row.id||o.requiredSetSha256!==row.requiredSetSha256||
           o.observedAt!==row.acceptedAt||JSON.stringify(o.items)!==JSON.stringify(expectedItems))
          fail('RETIREMENT_TRANSFER_SCOPE');
        // Each observer counts once per handoff, by ID and by key.
        seen.add(observer.der.toString('base64'));
      }
      if(seen.size<required)unobserved++;
    }
    previous=sha(raw);
    previousAt=row.acceptedAt;
  }
  const last=archives.at(-1);
  return {archiveId:last.archiveId,key:last.parsed,count:transfers.length,unobserved,
    earlier:archives.slice(0,-1).map(x=>x.parsed)};
}
// An RFC 4998 EvidenceRecord is a SEQUENCE whose first field is the INTEGER version.
function evidenceRecordShape(der){
  try{return children(one(der,0x30))[0]?.tag===0x02;}
  catch{return false;}
}
function snapshotPublication(value){
  if(!value)fail('RETIREMENT_INPUT');
  const sourceEntries=value.entries;
  const sourceHead=value.head;
  const sourceMonitor=value.monitor;
  const sourceProof=value.proof;
  if(!Array.isArray(sourceEntries)||!sourceHead||!sourceMonitor)
    fail('RETIREMENT_INPUT');
  const count=sourceEntries.length;
  const entries=[];
  for(let i=0;i<count;i++)entries.push(bytes(sourceEntries[i],'RETIREMENT_INPUT'));
  const head={raw:bytes(sourceHead.raw,'RETIREMENT_INPUT'),
    signature:bytes(sourceHead.signature,'RETIREMENT_INPUT')};
  if(sourceHead.transitionSignature!==undefined)
    head.transitionSignature=bytes(sourceHead.transitionSignature,'RETIREMENT_INPUT');
  const monitor={raw:bytes(sourceMonitor.raw,'RETIREMENT_INPUT'),
    signature:bytes(sourceMonitor.signature,'RETIREMENT_INPUT')};
  const proof=bytes(sourceProof,'RETIREMENT_INPUT');
  return {entries,head,monitor,proof};
}
function expectedPublicationItems(publication){
  const expected=new Map();
  const add=(id,role,original)=>expected.set(id,{role,sha256:sha(original)});
  add('publication-head','publication-head',Buffer.concat([
    publication.head.raw,publication.head.signature]));
  add('monitor-observation','monitor-observation',Buffer.concat([
    publication.monitor.raw,publication.monitor.signature]));
  add('consistency-proof','consistency-proof',publication.proof);
  for(const [index,entry] of publication.entries.entries())
    add(`log-entry:${index}`,'publication-entry',entry);
  return expected;
}

// An independently signed inventory binds a declared byte set to an already
// witnessed log prefix. Signed archive receipts and supplied original bytes
// can establish availability of that set at one claimed check time only.
// Neither the inventory nor the claimed final head proves all real actions.
function assessRawRetirementClosure_unchecked({policy,publication,manifest,retrieved,checkAt}){
  return close({policy,publication,retrieved,checkAt},[manifest],1);
}

// A renewal chain of version 2 inventories under the same inventory key. Each
// names its sequence and its predecessor's SHA-256, declares later than it, keeps every earlier
// item with the same role and digest and no shorter retention, and adds only
// preservation-evidence items; the last inventory closes the required set as in version 1.
function assessRetirementChain_unchecked({policy,publication,chain,retrieved,checkAt,transfers}){
  if(!Array.isArray(chain)||!chain.length)fail('RETIREMENT_INPUT');
  const manifests=[];
  const count=chain.length;
  for(let i=0;i<count;i++)manifests.push(chain[i]);
  return close({policy,publication,retrieved,checkAt,transfers},manifests,2);
}

// Continue a retained version-1 inventory with version-2 links. The original
// first link keeps its own signing domain and exact raw bytes.
function assessRetirementBridge_unchecked({policy,publication,chain,retrieved,checkAt,transfers}){
  let count;
  try{
    if(!Array.isArray(chain))fail('RETIREMENT_INPUT');
    count=chain.length;
  }catch{fail('RETIREMENT_INPUT');}
  if(!Number.isSafeInteger(count)||count<2)fail('RETIREMENT_INPUT');
  const manifests=[];
  for(let i=0;i<count;i++)manifests.push(chain[i]);
  return close({policy,publication,retrieved,checkAt,transfers},manifests,2,true);
}

// A renewal chain of version 3 inventories whose inventory key may rotate.
// A link naming nextInventoryKeySpkiSha256 hands over to that key, which signs the next link;
// the key comes only from policy.inventoryRotationKeys by digest, optionally pinned and
// restricted, and only when policy.inventoryRotationAllowed is true.
function assessRotatingRetirementChain_unchecked({policy,publication,chain,retrieved,checkAt,transfers}){
  if(!Array.isArray(chain)||!chain.length)fail('RETIREMENT_INPUT');
  const manifests=[];
  const count=chain.length;
  for(let i=0;i<count;i++)manifests.push(chain[i]);
  return close({policy,publication,retrieved,checkAt,transfers},manifests,3);
}

// Continue a retained version-1 inventory through version 2 and rotating version-3
// links. Each successor retains its predecessor's complete signed original.
function assessRotatingRetirementBridge_unchecked({policy,publication,chain,retrieved,checkAt,transfers}){
  let count;
  try{
    if(!Array.isArray(chain))fail('RETIREMENT_INPUT');
    count=chain.length;
  }catch{fail('RETIREMENT_INPUT');}
  if(!Number.isSafeInteger(count)||count<4)fail('RETIREMENT_INPUT');
  const manifests=[];
  for(let i=0;i<count;i++)manifests.push(chain[i]);
  return close({policy,publication,retrieved,checkAt,transfers},manifests,3,false,true);
}

function close({policy,publication,retrieved,checkAt,transfers},manifests,version,bridge=false,rotatedBridge=false){
  const renewal=version>1;
  if(!policy||!Array.isArray(retrieved))
    fail('RETIREMENT_INPUT');
  const selectedRequired=policy.required;
  if(!Array.isArray(selectedRequired))fail('RETIREMENT_INPUT');
  const profileId=policy.profileId,issuerId=policy.issuerId;
  // An absent form is standalone; such a policy does not retain a relative signer's proof.
  const certificateForm=policy.mtcCertificateForm===undefined?'standalone':policy.mtcCertificateForm;
  if(!['standalone','relative'].includes(certificateForm))fail('RETIREMENT_INPUT');
  // An embedded signature is retained with its exact signed document container.
  const selectedSignatureForm=policy.signatureForm;
  const signatureForm=selectedSignatureForm===undefined?'detached':selectedSignatureForm;
  if(!['detached','embedded'].includes(signatureForm))fail('RETIREMENT_INPUT');
  const retiredAt=policy.retiredAt,documentThrough=policy.documentThrough;
  const archiveId=policy.archiveId;
  const inventorySpki=policy.inventoryPublicKeySpkiBase64;
  const archiveSpki=policy.archivePublicKeySpkiBase64;
  const publicationPolicy=policy.publicationPolicy;
  const selectedAnchor=policy.publicationAnchor;
  if(!publicationPolicy||!selectedAnchor)fail('RETIREMENT_INPUT');
  const anchor={treeSize:selectedAnchor.treeSize,
    rootSha256:selectedAnchor.rootSha256};
  const logId=publicationPolicy.logId,monitorId=publicationPolicy.monitorId;
  const logSpki=publicationPolicy.logPublicKeySpkiBase64;
  const monitorSpki=publicationPolicy.monitorPublicKeySpkiBase64;
  const required=[];
  const requiredCount=selectedRequired.length;
  for(let i=0;i<requiredCount;i++){
    const item=selectedRequired[i];
    if(!item)fail('RETIREMENT_INPUT');
    required.push({id:item.id,role:item.role});
  }
  if(![profileId,issuerId,archiveId,logId,monitorId].every(label)||
     !time(retiredAt)||!time(documentThrough)||documentThrough<retiredAt||
     !time(checkAt)||checkAt<retiredAt||
     !requiredRoles.every(role=>required.some(x=>x.role===role))||
     (signatureForm==='detached'&&!required.some(x=>x.role==='detached-signature'))||
     (signatureForm==='embedded'&&required.some(x=>x.role==='detached-signature'))||
     required.some(x=>!label(x.id)||!label(x.role))||
     new Set(required.map(x=>x.id)).size!==required.length)
    fail('RETIREMENT_INPUT');
  if(certificateForm==='relative')relativeProofItems(policy,required);
  const inventoryKey=key(inventorySpki),archiveKey=key(archiveSpki);
  const logKey=key(logSpki),monitorKey=key(monitorSpki);
  // Every listed monitor and log key is a publication key distinct from the section 4.2 keys.
  const copyList=(list,fields)=>list===undefined?undefined:
    Array.isArray(list)?list.map(row=>row&&Object.fromEntries([...fields,'until']
      .filter(f=>row[f]!==undefined).map(f=>[f,row[f]]))):fail('RETIREMENT_INPUT');
  const succession=copyList(publicationPolicy.monitorSuccession,['monitorId','monitorPublicKeySpkiBase64']);
  const logSuccession=copyList(publicationPolicy.logKeySuccession,['logPublicKeySpkiBase64']);
  const keys=[inventoryKey.der,archiveKey.der,logKey.der,monitorKey.der,
    ...(succession??[]).slice(1).map(row=>key(row?.monitorPublicKeySpkiBase64).der),
    ...(logSuccession??[]).slice(1).map(row=>key(row?.logPublicKeySpkiBase64).der)];
  for(let i=0;i<keys.length;i++)for(let j=0;j<i;j++)
    if(keys[i].equals(keys[j]))fail('RETIREMENT_KEY');
  const original=snapshotPublication(publication);
  const witness=assessPublishedHead({
    policy:{logId,monitorId,logPublicKeySpkiBase64:logSpki,monitorPublicKeySpkiBase64:monitorSpki,
      ...(succession?{monitorSuccession:succession}:{}),...(logSuccession?{logKeySuccession:logSuccession}:{})},
    ...original,anchor,knownAt:checkAt});
  const rotation=version===3?rotationPolicy(policy,keys):null;
  const domains=[null,MANIFEST_DOMAIN,MANIFEST_DOMAIN_V2,MANIFEST_DOMAIN_V3];
  const orders=[null,manifestKeys,manifestKeysV2,manifestKeysV3];
  const claims=[];
  let current=inventoryKey.parsed;
  const retired=[];
  let pending=null;
  for(const [index,envelope] of manifests.entries()){
    const linkVersion=rotatedBridge?(index===0?1:index===1?2:3):
      bridge&&index===0?1:version;
    const domain=domains[linkVersion],order=orders[linkVersion];
    let claim;
    try{claim=signed(envelope,domain,current,order,'RETIREMENT_MANIFEST');}
    catch(error){
      // A link signed by an inventory key the chain has already retired breaks the chain.
      if(retired.some(old=>{try{signed(envelope,domain,old,order,'RETIREMENT_MANIFEST');return true;}catch{return false;}}))
        fail('RETIREMENT_CHAIN_BROKEN');
      throw error;
    }
    claims.push(claim);
    if(linkVersion!==3)continue;
    const next=claim.record.nextInventoryKeySpkiSha256;
    if(next===null)continue;
    if(!hex(next))fail('RETIREMENT_MANIFEST');
    if(!rotation.allowed)fail('RETIREMENT_ROTATION_UNSUPPORTED');
    // A rotation announced in the last link has no successor yet: it does not affect the closure
    // and is reported as pending.
    if(index===manifests.length-1){pending=next;continue;}
    const nextKey=rotation.keys.get(next);
    if(!nextKey||(rotation.pin&&!rotation.pin.includes(next))||
       retired.some(old=>old.export({format:'der',type:'spki'}).equals(nextKey.der)))fail('RETIREMENT_ROTATION_KEY_UNKNOWN');
    if(rotation.algorithms&&!rotation.algorithms.includes(nextKey.parsed.asymmetricKeyType))
      fail('RETIREMENT_ROTATION_ALGORITHM');
    if(nextKey.parsed.export({format:'der',type:'spki'}).equals(current.export({format:'der',type:'spki'})))
      fail('RETIREMENT_MANIFEST');
    retired.push(current);
    current=nextKey.parsed;
  }
  for(const [index,{record:c}] of claims.entries()){
    const linkVersion=rotatedBridge?(index===0?1:index===1?2:3):
      bridge&&index===0?1:version;
    if(c.version!==linkVersion||c.profileId!==profileId||c.issuerId!==issuerId||
       c.logId!==logId||c.retiredAt!==retiredAt||
       c.documentThrough!==documentThrough||!time(c.declaredAt)||
       c.declaredAt<retiredAt||c.declaredAt<witness.observedAt||
       c.declaredAt>checkAt||
       c.claimedFinalHeadSha256!==witness.headSha256||!Array.isArray(c.items))
      fail('RETIREMENT_MANIFEST');
    let prior='';
    for(const item of c.items){
      if(!item||JSON.stringify(Object.keys(item))!==JSON.stringify(itemKeys)||
         !label(item.id)||!label(item.role)||!hex(item.sha256)||
         !time(item.retainThrough)||item.retainThrough<documentThrough||
         item.id<=prior)fail('RETIREMENT_MANIFEST_SCOPE');
      prior=item.id;
    }
    if(!renewal||(bridge||rotatedBridge)&&index===0)continue;
    const previous=index?claims[index-1]:null;
    if(c.sequence!==index||c.previousInventorySha256!==(previous?sha(previous.raw):null)||
       (previous&&c.declaredAt<=previous.record.declaredAt))fail('RETIREMENT_CHAIN_BROKEN');
    if(!previous)continue;
    const now=new Map(c.items.map(item=>[item.id,item]));
    for(const old of previous.record.items){
      const kept=now.get(old.id);
      if(!kept||kept.role!==old.role||kept.sha256!==old.sha256)fail('RETIREMENT_CHAIN_ITEM_DROPPED');
      if(kept.retainThrough<old.retainThrough)fail('RETIREMENT_CHAIN_RETENTION_SHORTENED');
    }
    const before=new Set(previous.record.items.map(item=>item.id));
    const priorOriginal=(bridge&&index===1||rotatedBridge)?sha(Buffer.concat([
      previous.raw,previous.signature])):null;
    const priorOriginalId=rotatedBridge&&index>1?`retirement-manifest:${index-1}`:
      'retirement-manifest';
    if(rotatedBridge){
      const retained=now.get(priorOriginalId);
      if(!retained||retained.role!=='retirement-manifest'||
         retained.sha256!==priorOriginal)fail('RETIREMENT_CHAIN_SCOPE_CHANGED');
    }
    if(c.items.some(item=>!before.has(item.id)&&item.role!=='preservation-evidence'&&
        !(priorOriginal&&item.id===priorOriginalId&&
          item.role==='retirement-manifest'&&item.sha256===priorOriginal)))
      fail('RETIREMENT_CHAIN_SCOPE_CHANGED');
  }
  const closing=renewal?archiveTransfers(policy,transfers,claims,checkAt,keys,archiveKey,rotation):
    (transfers===undefined&&policy.archiveSuccession===undefined?null:fail('RETIREMENT_INPUT'));
  const closingId=closing?closing.archiveId:archiveId,closingKey=closing?closing.key:archiveKey.parsed;
  const claim=claims[claims.length-1];
  const m=claim.record;
  const expected=expectedPublicationItems(original);
  for(const item of required){
    if(expected.has(item.id))fail('RETIREMENT_INPUT');
    expected.set(item.id,{role:item.role});
  }
  if(m.items.length!==expected.size)fail('RETIREMENT_MANIFEST_SCOPE');
  const byId=new Map();
  let prior='';
  for(const item of m.items){
    if(!item||JSON.stringify(Object.keys(item))!==JSON.stringify(itemKeys)||
       !label(item.id)||!label(item.role)||!hex(item.sha256)||
       !time(item.retainThrough)||item.retainThrough<documentThrough||
       item.id<=prior)fail('RETIREMENT_MANIFEST_SCOPE');
    const selected=expected.get(item.id);
    if(!selected||selected.role!==item.role||
       (selected.sha256&&selected.sha256!==item.sha256))
      fail('RETIREMENT_MANIFEST_SCOPE');
    byId.set(item.id,item);
    prior=item.id;
  }
  const chained=renewal?{chainLength:claims.length,manifestSha256s:claims.map(x=>sha(x.raw)),
    ...(version===3?{pendingInventoryKeySpkiSha256:pending}:{})}:{};
  if(checkAt>documentThrough)return {decision:'OUT_OF_SCOPE',
    publication:witness.decision,claimedFinalHeadSha256:witness.headSha256,
    manifestSha256:sha(claim.raw),...chained,checkAt,reasons:[]};
  const provided=new Map();
  const retrievedCount=retrieved.length;
  for(let i=0;i<retrievedCount;i++){
    const item=retrieved[i];
    const id=item?.id;
    if(!label(id)||!byId.has(id)||provided.has(id))
      fail('RETIREMENT_RETRIEVAL');
    const originalBytes=item.bytes;
    provided.set(id,{bytes:originalBytes==null?null:
      bytes(originalBytes,'RETIREMENT_RETRIEVAL'),
      receipt:item.receipt});
  }
  const reasons=[];
  if(closing&&closing.unobserved)reasons.push({id:'archive-transfer',code:'RETIREMENT_TRANSFER_UNOBSERVED'});
  for(const [id,item] of byId){
    const found=provided.get(id);
    if(!found||found.bytes===null){
      reasons.push({id,code:'RETIREMENT_BYTES_MISSING'});
      continue;
    }
    const actual=sha(found.bytes);
    if(actual!==item.sha256){
      reasons.push({id,code:'RETIREMENT_BYTES_MISMATCH'});
      continue;
    }
    if(found.receipt==null){
      reasons.push({id,code:'RETIREMENT_RECEIPT_MISSING'});
      continue;
    }
    // A claim of an archive that has handed over custody is out of scope for the closure.
    if(closing&&closing.earlier.some(old=>{try{signed(found.receipt,RECEIPT_DOMAIN,old,receiptKeys,'RETIREMENT_RECEIPT');return true;}
      catch{return false;}})){
      reasons.push({id,code:'RETIREMENT_RECEIPT_SCOPE'});
      continue;
    }
    const receipt=signed(found.receipt,RECEIPT_DOMAIN,closingKey,
      receiptKeys,'RETIREMENT_RECEIPT');
    const r=receipt.record;
    if(r.version!==1||r.archiveId!==closingId||r.itemId!==id||
       r.sha256!==actual||!time(r.observedAt)||r.observedAt!==checkAt)
      reasons.push({id,code:'RETIREMENT_RECEIPT_SCOPE'});
  }
  // Each preservation-evidence item, when its bytes are present and match, must be
  // an RFC 4998 evidence record that binds the selected original document under section 4.2.
  let preservation;
  if(policy.preservationEvidence!==undefined){
    const pe=policy.preservationEvidence;
    const objectItem=pe&&byId.get(pe.objectId);
    if(!objectItem||objectItem.role!=='original-document'||!pe.timestampEvidence||
       typeof pe.timestampEvidence!=='object'||![undefined,true,false].includes(pe.continuity))fail('RETIREMENT_INPUT');
    const usable=id=>{const f=provided.get(id);
      return f&&f.bytes!==null&&sha(f.bytes)===byId.get(id).sha256?f.bytes:null;};
    const objectBytes=usable(pe.objectId);
    preservation=[];
    for(const [id,item] of byId){
      if(item.role!=='preservation-evidence')continue;
      const evidenceBytes=usable(id);
      // Missing or mismatched bytes already have their own reason.
      if(!evidenceBytes||!objectBytes)continue;
      const timestampEvidence=pe.timestampEvidence[id];
      if(!Array.isArray(timestampEvidence))fail('RETIREMENT_INPUT');
      // Another preservation format (for example an archive timestamp container) is not evaluated.
      if(!evidenceRecordShape(evidenceBytes)){
        preservation.push({id,decision:'UNSUPPORTED',reasons:['NOT_AN_EVIDENCE_RECORD'],existenceAtMicros:null});
        reasons.push({id,code:'RETIREMENT_PRESERVATION_UNSUPPORTED',ersReason:'NOT_AN_EVIDENCE_RECORD'});
        continue;
      }
      const r=assessRawErs({evidenceDer:evidenceBytes,objectDer:objectBytes,timestampEvidence});
      const bound=r.decision==='BOUND_CLAIMS';
      preservation.push({id,decision:r.decision,reasons:r.reasons,evidenceSha256:r.evidenceSha256,
        existenceAtMicros:bound?r.observations.map(o=>BigInt(o.claimedUpperBoundMicros))
          .reduce((a,b)=>a>b?a:b).toString():null,
        // The lower bound of the first timestamp: genTime less its accuracy.
        firstLowerBoundMicros:bound?(2n*BigInt(r.observations[0].genTimeMicros)-
          BigInt(r.observations[0].claimedUpperBoundMicros)).toString():null});
      if(r.decision==='INDETERMINATE')reasons.push({id,code:'RETIREMENT_PRESERVATION_INDETERMINATE',ersReason:r.reasons[0]});
      else if(r.decision==='UNSUPPORTED')reasons.push({id,code:'RETIREMENT_PRESERVATION_UNSUPPORTED',ersReason:r.reasons[0]});
      else if(!bound)reasons.push({id,code:'RETIREMENT_PRESERVATION_INVALID',ersReason:r.reasons[0]});
    }
  }
  // Precedence: a rejection, then an unsupported preservation record, then anything indeterminate.
  // With continuity, the preservation records, ordered by the link that first lists
  // each, form one growing RFC 4998 record: one new record per link, and each grows the one before.
  let continuity,continuityOrder=[],onePerLink=true;
  if(policy.preservationEvidence?.continuity===true){
    const order=[],seenIds=new Set();
    for(const c of claims){
      const fresh=c.record.items.filter(x=>x.role==='preservation-evidence'&&!seenIds.has(x.id));
      if(fresh.length>1)onePerLink=false;
      if(fresh.length>1)reasons.push({id:fresh[1].id,code:'RETIREMENT_PRESERVATION_CONTINUITY',ersReason:'ERS_CONTINUITY_ONE_PER_LINK'});
      for(const x of fresh){seenIds.add(x.id);order.push(x.id);}
    }
    const bytesOf=id=>{const f=provided.get(id);
      return f&&f.bytes!==null&&byId.has(id)&&sha(f.bytes)===byId.get(id).sha256?f.bytes:null;};
    continuity=[];
    continuityOrder=order;
    for(let k=1;k<order.length;k++){
      const earlier=bytesOf(order[k-1]),later=bytesOf(order[k]);
      if(!earlier||!later)continue;
      const g=compareEvidenceRecords(earlier,later);
      continuity.push({from:order[k-1],to:order[k],...g});
      if(!g.growth)reasons.push({id:order[k],code:'RETIREMENT_PRESERVATION_CONTINUITY',ersReason:g.reason});
    }
  }
  return {decision:reasons.some(x=>['RETIREMENT_BYTES_MISMATCH','RETIREMENT_PRESERVATION_INVALID',
    'RETIREMENT_PRESERVATION_CONTINUITY'].includes(x.code))?
    'REJECTED':reasons.some(x=>x.code==='RETIREMENT_PRESERVATION_UNSUPPORTED')?'UNSUPPORTED':
    reasons.length?'INDETERMINATE':'BOUND_RETIREMENT_RETRIEVAL_CLAIMS',
  publication:witness.decision,claimedFinalHeadSha256:witness.headSha256,
  manifestSha256:sha(claim.raw),...chained,...(closing?{archiveId:closingId,transferCount:closing.count}:{}),
  ...(continuity?{continuity:{steps:continuity,
    // Continuous only when every step was judged and grows, and every record is bound.
    continuous:onePerLink&&continuityOrder.length>0&&continuity.length===continuityOrder.length-1&&continuity.every(x=>x.growth)&&
      continuityOrder.every(id=>preservation?.find(x=>x.id===id)?.decision==='BOUND_CLAIMS'),
    firstLowerBoundMicros:preservation?.find(x=>x.id===continuityOrder[0])?.firstLowerBoundMicros??null,
    existenceAtMicros:preservation?.find(x=>x.id===continuityOrder.at(-1))?.existenceAtMicros??null}}:{}),
  ...(preservation?{preservation,latestExistenceAtMicros:preservation.map(x=>x.existenceAtMicros).filter(Boolean)
    .map(BigInt).reduce((a,b)=>a>b?a:b,null)?.toString()??null}:{}),checkAt,itemCount:byId.size,reasons};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawRetirementClosure(input) {
  return classicalEntry('RETIREMENT', input?.checkAt, input, () => assessRawRetirementClosure_unchecked(input), {reasonObjects: true});
}

export function assessRetirementChain(input) {
  return classicalEntry('RETIREMENT', input?.checkAt, input, () => assessRetirementChain_unchecked(input), {reasonObjects: true});
}

export function assessRetirementBridge(input) {
  return classicalEntry('RETIREMENT', input?.checkAt, input, () => assessRetirementBridge_unchecked(input), {reasonObjects: true});
}

export function assessRotatingRetirementChain(input) {
  return classicalEntry('RETIREMENT', input?.checkAt, input, () => assessRotatingRetirementChain_unchecked(input), {reasonObjects: true});
}

export function assessRotatingRetirementBridge(input) {
  return classicalEntry('RETIREMENT', input?.checkAt, input, () => assessRotatingRetirementBridge_unchecked(input), {reasonObjects: true});
}
