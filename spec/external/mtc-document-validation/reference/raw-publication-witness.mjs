import {createHash,createPublicKey,verify} from 'node:crypto';
import {TextDecoder,types} from 'node:util';
import {verifyMtcLogConsistencyProof} from './raw-mtc-log-consistency.mjs';
import {MTC_ALGORITHMS, verifyNoted, classicalEntry} from './cert-der.mjs';

const HEAD_DOMAIN=Buffer.from('MTC-DV-PUBLICATION-HEAD-v1\0','ascii');
const MONITOR_DOMAIN=Buffer.from('MTC-DV-PUBLICATION-MONITOR-v1\0','ascii');
const headKeys=['version','logId','treeSize','rootSha256','issuedAt'];
const monitorKeys=['version','monitorId','logId','headSha256','observedAt'];
const fail=code=>{const error=new Error(code);error.code=code;throw error;};
const sha=bytes=>createHash('sha256').update(bytes).digest();
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const label=value=>typeof value==='string'&&/^[\x21-\x7e]+$/.test(value);
const instant=value=>Number.isSafeInteger(value)&&value>=0;
const treeSize=value=>Number.isSafeInteger(value)&&value>0&&value<2**48;
const nativeArray=Object.getPrototypeOf(Uint8Array.prototype);
const getBuffer=Object.getOwnPropertyDescriptor(nativeArray,'buffer').get;
const getByteOffset=Object.getOwnPropertyDescriptor(nativeArray,'byteOffset').get;
const getByteLength=Object.getOwnPropertyDescriptor(nativeArray,'byteLength').get;

function nativeBytes(value,code){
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
function strictBase64(value,code){
  if(typeof value!=='string'||
     !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))fail(code);
  return Buffer.from(value,'base64');
}
function key(value){
  const der=strictBase64(value,'PUBLICATION_KEY');
  let parsed;
  try{parsed=createPublicKey({key:der,format:'der',type:'spki'});}
  catch{fail('PUBLICATION_KEY');}
  // Ed25519, ML-DSA-44 or ML-DSA-87 in canonical DER (section 4 table).
  if(!Object.hasOwn(MTC_ALGORITHMS,parsed.asymmetricKeyType)||
     !parsed.export({format:'der',type:'spki'}).equals(der))fail('PUBLICATION_KEY');
  return parsed;
}
function record(raw,keys,code){
  let value;
  try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}
  catch{fail(code);}
  if(!value||typeof value!=='object'||Array.isArray(value)||
     JSON.stringify(Object.keys(value))!==JSON.stringify(keys)||
     !raw.equals(Buffer.from(JSON.stringify(value),'utf8')))fail(code);
  return value;
}
function envelope(value,keys,domain,publicKey,code){
  if(!value||typeof value!=='object')fail(code);
  const raw=nativeBytes(value.raw,code);
  const signature=nativeBytes(value.signature,code);
  if(signature.length!==MTC_ALGORITHMS[publicKey.asymmetricKeyType].signatureLength)fail(code);
  const parsed=record(raw,keys,code);
  if(!verifyNoted('publication-record',null,Buffer.concat([domain,raw]),publicKey,signature))fail(code);
  return {parsed,raw};
}
const branch=(left,right)=>sha(Buffer.concat([Buffer.from([1]),left,right]));
function root(nodes){
  if(nodes.length===1)return nodes[0];
  const split=2**Math.floor(Math.log2(nodes.length-1));
  return branch(root(nodes.slice(0,split)),root(nodes.slice(split)));
}

// Application profile using RFC 9162's SHA-256 tree construction. These are
// CertConcord signed records, not RFC 9162 CT signed tree heads or SCITT receipts.
// The result covers logged bytes at this head only; submission and clock truth
// remain independent obligations.
function assessRawPublicationWitness_unchecked({policy,entries,head,monitor,anchor,proof,knownAt}){
  if(!policy||!anchor||!Array.isArray(entries))fail('PUBLICATION_INPUT');
  const logId=policy.logId;
  const monitorId=policy.monitorId;
  const logKeySpki=policy.logPublicKeySpkiBase64;
  const monitorKeySpki=policy.monitorPublicKeySpkiBase64;
  const anchorSize=anchor.treeSize;
  const anchorRoot=anchor.rootSha256;
  const entryCount=entries.length;
  if(!label(logId)||!label(monitorId)||!instant(knownAt)||
     !treeSize(entryCount)||!Number.isSafeInteger(anchorSize)||anchorSize<0||
     anchorSize>=entryCount||!hex(anchorRoot))fail('PUBLICATION_INPUT');
  const logKey=key(logKeySpki);
  const monitorKey=key(monitorKeySpki);
  if(logKey.export({format:'der',type:'spki'}).equals(
       monitorKey.export({format:'der',type:'spki'})))fail('PUBLICATION_KEY');
  const original=[];
  for(let index=0;index<entryCount;index++)
    original.push(nativeBytes(entries[index],'PUBLICATION_ENTRY'));
  const leaves=original.map(entry=>sha(Buffer.concat([Buffer.from([0]),entry])));
  const computed=root(leaves).toString('hex');
  const signedHead=envelope(head,headKeys,HEAD_DOMAIN,logKey,'PUBLICATION_HEAD');
  const h=signedHead.parsed;
  if(h.version!==1||h.logId!==logId||h.treeSize!==entryCount||
     !hex(h.rootSha256)||h.rootSha256!==computed||!instant(h.issuedAt))
    fail('PUBLICATION_HEAD');
  const priorRoot=anchorSize===0?sha(Buffer.alloc(0)).toString('hex'):
    root(leaves.slice(0,anchorSize)).toString('hex');
  if(anchorRoot!==priorRoot)fail('PUBLICATION_ANCHOR');
  const path=nativeBytes(proof,'PUBLICATION_CONSISTENCY');
  if(anchorSize===0){if(path.length)fail('PUBLICATION_CONSISTENCY');}
  else{
    try{verifyMtcLogConsistencyProof({firstSize:anchorSize,
      secondSize:h.treeSize,firstRoot:Buffer.from(anchorRoot,'hex'),
      secondRoot:Buffer.from(computed,'hex'),proof:path});}
    catch{fail('PUBLICATION_CONSISTENCY');}
  }
  const witnessed=envelope(monitor,monitorKeys,MONITOR_DOMAIN,monitorKey,'PUBLICATION_MONITOR');
  const m=witnessed.parsed;
  if(m.version!==1||m.monitorId!==monitorId||m.logId!==logId||
     m.headSha256!==sha(signedHead.raw).toString('hex')||
     !instant(m.observedAt)||m.observedAt<h.issuedAt||m.observedAt>knownAt)
    fail('PUBLICATION_MONITOR');
  return {decision:'MONITORED_STREAM_THROUGH',logId:h.logId,treeSize:h.treeSize,
    rootSha256:computed,headSha256:sha(signedHead.raw).toString('hex'),
    observedAt:m.observedAt,entrySha256:original.map(x=>sha(x).toString('hex'))};
}

// A policy's optional successions. monitorSuccession: at least two monitors in order, the first being the
// policy's monitor, with distinct IDs. logKeySuccession: at least two log keys in order, the first being the
// policy's log key. Each entry but the last may carry `until`. Every log and monitor key differs from every
// other (PUBLICATION_KEY). Returns the listed log keys and monitors, or the policy's own as one entry.
function succession(list,first,code){
  if(list===undefined)return null;
  if(!Array.isArray(list)||list.length<2)fail('PUBLICATION_INPUT');
  return list.map((row,index)=>{
    if(!row||typeof row!=='object'||
       (row.until!==undefined&&(!instant(row.until)||index===list.length-1)))fail('PUBLICATION_INPUT');
    if(index===0&&!first(row))fail('PUBLICATION_INPUT');
    return code(row);
  });
}
export function publicationKeys(policy){
  const monitors=succession(policy.monitorSuccession,
    row=>row.monitorId===policy.monitorId&&row.monitorPublicKeySpkiBase64===policy.monitorPublicKeySpkiBase64,
    row=>{
      if(!label(row.monitorId))fail('PUBLICATION_INPUT');
      return {monitorId:row.monitorId,monitorPublicKeySpkiBase64:row.monitorPublicKeySpkiBase64,until:row.until,
        key:key(row.monitorPublicKeySpkiBase64)};
    })??[{monitorId:policy.monitorId,monitorPublicKeySpkiBase64:policy.monitorPublicKeySpkiBase64,
      key:key(policy.monitorPublicKeySpkiBase64)}];
  if(new Set(monitors.map(x=>x.monitorId)).size!==monitors.length)fail('PUBLICATION_INPUT');
  const listed=policy.logKeySuccession!==undefined;
  const logKeys=succession(policy.logKeySuccession,
    row=>row.logPublicKeySpkiBase64===policy.logPublicKeySpkiBase64,
    row=>({logPublicKeySpkiBase64:row.logPublicKeySpkiBase64,until:row.until,key:key(row.logPublicKeySpkiBase64)}))??
    [{logPublicKeySpkiBase64:policy.logPublicKeySpkiBase64,key:key(policy.logPublicKeySpkiBase64)}];
  const all=[...logKeys,...monitors].map(x=>x.key.export({format:'der',type:'spki'}));
  for(let i=0;i<all.length;i++)for(let j=0;j<i;j++)if(all[i].equals(all[j]))fail('PUBLICATION_KEY');
  return {logKeys,monitors,logListed:listed};
}

const signs=(publicKey,raw,signature)=>{
  try{
    return signature.length===MTC_ALGORITHMS[publicKey.asymmetricKeyType].signatureLength&&
      verifyNoted('publication-head',null,Buffer.concat([HEAD_DOMAIN,raw]),publicKey,signature);
  }catch{return false;}
};

// The one head check of sections 3.3.1 to 3.3.4 and of the retirement closure. `from` is the position
// reached by the previous head, {logKey, monitor}, or null for a resolution or retirement head, which may use
// any listed log key and monitor.
// Log key: the head is signed by a listed key. A later head MUST be signed by the key at from.logKey, else
// HISTORY_LOG_KEY_ORDER. A head MAY carry a transitionSignature by the next listed key over the same raw
// bytes and domain; it is read only as the next key's signature, since the position fixes which key each
// signature must verify under, and it moves the position to that key. Any other transitionSignature is
// PUBLICATION_LOG_TRANSITION. A head issued at or after the until of a key that signed it is
// PUBLICATION_LOG_KEY_RETIRED.
// Monitor: the head is checked with the listed monitor its record names, at or after from.monitor
// (HISTORY_MONITOR_ORDER), before that monitor's until (PUBLICATION_MONITOR_RETIRED).
function assessPublishedHead_unchecked({policy,from=null,...input}){
  if(!policy)fail('PUBLICATION_INPUT');
  if(policy.logKeySuccession===undefined&&policy.monitorSuccession===undefined){
    if(input.head?.transitionSignature!==undefined)fail('PUBLICATION_LOG_TRANSITION');
    return {...assessRawPublicationWitness({policy,...input}),logKeyPosition:0,monitorPosition:0};
  }
  const {logKeys,monitors,logListed}=publicationKeys(policy);
  const raw=nativeBytes(input.head?.raw,'PUBLICATION_HEAD');
  const signature=nativeBytes(input.head?.signature,'PUBLICATION_HEAD');
  const transition=input.head?.transitionSignature===undefined?null:
    nativeBytes(input.head.transitionSignature,'PUBLICATION_LOG_TRANSITION');
  let logPosition=0;
  if(logListed){
    logPosition=logKeys.findIndex(x=>signs(x.key,raw,signature));
    if(logPosition<0)fail('PUBLICATION_HEAD');
    if(from&&logPosition!==from.logKey)fail('HISTORY_LOG_KEY_ORDER');
  }
  let named;
  try{named=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(nativeBytes(input.monitor?.raw,'PUBLICATION_MONITOR'))).monitorId;}
  catch{fail('PUBLICATION_MONITOR');}
  const monitorPosition=monitors.length===1?0:monitors.findIndex(x=>x.monitorId===named);
  if(monitorPosition<0)fail('PUBLICATION_MONITOR');
  if(from&&monitorPosition<from.monitor)fail('HISTORY_MONITOR_ORDER');
  const monitor=monitors[monitorPosition];
  const result=assessRawPublicationWitness({policy:{logId:policy.logId,
    logPublicKeySpkiBase64:logKeys[logPosition].logPublicKeySpkiBase64,monitorId:monitor.monitorId,
    monitorPublicKeySpkiBase64:monitor.monitorPublicKeySpkiBase64},...input,head:{raw,signature}});
  const issuedAt=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw)).issuedAt;
  const signers=[logKeys[logPosition]];
  if(transition){
    const next=logKeys[logPosition+1];
    if(!next||!signs(next.key,raw,transition))fail('PUBLICATION_LOG_TRANSITION');
    signers.push(next);
  }
  if(signers.some(x=>x.until!==undefined&&issuedAt>=x.until))fail('PUBLICATION_LOG_KEY_RETIRED');
  if(monitor.until!==undefined&&issuedAt>=monitor.until)fail('PUBLICATION_MONITOR_RETIRED');
  return {...result,logKeyPosition:logPosition+(transition?1:0),monitorPosition};
}

// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessRawPublicationWitness(input) {
  return classicalEntry('PUBLICATION', input?.knownAt, input, () => assessRawPublicationWitness_unchecked(input));
}

export function assessPublishedHead(input) {
  return classicalEntry('PUBLICATION', input?.knownAt, input, () => assessPublishedHead_unchecked(input));
}
