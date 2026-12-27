import {createHash,createPublicKey,KeyObject,verify} from 'node:crypto';
import {types as utilTypes} from 'node:util';
import {c2spNameBytes} from './name.mjs';
const typedArrayProto=Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength=Object.getOwnPropertyDescriptor(typedArrayProto,'byteLength').get;
const nativeByteOffset=Object.getOwnPropertyDescriptor(typedArrayProto,'byteOffset').get;
const nativeBuffer=Object.getOwnPropertyDescriptor(typedArrayProto,'buffer').get;
const NativeUint8Array=Uint8Array;
const nativeSet=Uint8Array.prototype.set;
const requireValue = (condition,code) => {if(!condition){const e=new Error(code);e.code=code;throw e;}};
const copyNativeSpan=(value,length,code) => {
  try {
    const backing=Reflect.apply(nativeBuffer,value,[]);
    const offset=Reflect.apply(nativeByteOffset,value,[]);
    const admitted=new NativeUint8Array(backing,offset,length);
    const copy=Buffer.alloc(length);
    Reflect.apply(nativeSet,copy,[admitted]);
    return copy;
  } catch {requireValue(false,code);}
};
const keyRoleGetter=Object.getOwnPropertyDescriptor(KeyObject.prototype,'type').get;
// A fixed public SPKI (RFC 8032 Section 7.1 test 1) yields the native public KeyObject
// prototype without generating a key at module load.
const prototypeKey=createPublicKey({key:Buffer.from('302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex'),format:'der',type:'spki'});
const nativePublicPrototype=Object.getPrototypeOf(prototypeKey);
const nativeAsymmetricPrototype=Object.getPrototypeOf(nativePublicPrototype);
const nativePublicExport=Object.getOwnPropertyDescriptor(nativePublicPrototype,'export').value;
const nativeAlgorithmGetter=Object.getOwnPropertyDescriptor(nativeAsymmetricPrototype,'asymmetricKeyType').get;
const hintFromSpki=(name,spki) => createHash('sha256').update(Buffer.concat([
  Buffer.from('certconcord/tlog-ml-dsa-87/v1\n'),Buffer.from(name+'\n'),spki,
])).digest().subarray(0,4);
const publicKeyFacts=(key,code) => {
  requireValue(!utilTypes.isProxy(key)&&utilTypes.isKeyObject(key),code);
  requireValue(Reflect.apply(keyRoleGetter,key,[])==='public',code);
  requireValue(Object.getPrototypeOf(key)===nativePublicPrototype,code);
  const isolated=structuredClone(key);
  requireValue(Object.getPrototypeOf(isolated)===nativePublicPrototype,code);
  const spki=Reflect.apply(nativePublicExport,isolated,[{type:'spki',format:'der'}]);
  requireValue(Buffer.isBuffer(spki),code);
  const canonical=createPublicKey({key:spki,type:'spki',format:'der'});
  requireValue(Object.getPrototypeOf(canonical)===nativePublicPrototype,code);
  const algorithm=Reflect.apply(nativeAlgorithmGetter,isolated,[]);
  requireValue(algorithm===Reflect.apply(nativeAlgorithmGetter,canonical,[]),code);
  return {algorithm,spki,canonical};
};
// The eight Ed25519 points of small order have five values of y. The first 32 bytes of a
// signature (R) and a public key hold y and, in the top bit, the sign of x. The sign does not
// matter here, and a y that is not reduced names the same point. Exported for the modules that
// verify log signatures or admit log keys only; not a public entry point.
const fieldPrime=2n**255n-19n;
const orderEightY=0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7n;
const smallOrderY=new Set([0n,1n,fieldPrime-1n,orderEightY,fieldPrime-orderEightY]);
export function isSmallOrder(encoding) {
  const number=BigInt(`0x${Buffer.from(encoding).reverse().toString('hex')}`);
  return smallOrderY.has((number&(2n**255n-1n))%fieldPrime);
}
export function snapshotEd25519LogKey(key) {
  const facts=publicKeyFacts(key,'MONITOR_POLICY');
  requireValue(facts.algorithm==='ed25519','MONITOR_POLICY');
  requireValue(!isSmallOrder(facts.spki.subarray(-32)),'MONITOR_POLICY');
  return facts.canonical;
}
// ML-DSA-44 is admitted to verify log signatures, external witness cosignatures
// and the cosignature that a caller's signer returns for a previous witness key.
// This component holds no ML-DSA-44 private key. The check reads native key slots
// only, so a caller-owned object cannot run code here.
export function isMlDsa44Key(key) {
  if(utilTypes.isProxy(key)||!utilTypes.isKeyObject(key))return false;
  let role,algorithm;
  try {
    role=Reflect.apply(keyRoleGetter,key,[]);
    if(role!=='public'&&role!=='private')return false;
    algorithm=Reflect.apply(nativeAlgorithmGetter,key,[]);
  } catch {return false;}
  return algorithm==='ml-dsa-44';
}
export function admitMlDsa44PublicKey(key) {
  requireValue(isMlDsa44Key(key),'NOTE_KEY_SCHEME');
  const role=Reflect.apply(keyRoleGetter,key,[]);
  const publicKey=role==='private'?createPublicKey(structuredClone(key)):key;
  const facts=publicKeyFacts(publicKey,'NOTE_KEY_SCHEME');
  requireValue(facts.algorithm==='ml-dsa-44','NOTE_KEY_SCHEME');
  return facts.canonical;
}
export function admitMlDsa87PublicKey(key) {
  requireValue(!utilTypes.isProxy(key)&&utilTypes.isKeyObject(key),'NOTE_KEY_SCHEME');
  const role=Reflect.apply(keyRoleGetter,key,[]);
  requireValue(role==='public'||role==='private','NOTE_KEY_SCHEME');
  const publicKey=role==='private'?createPublicKey(structuredClone(key)):key;
  const facts=publicKeyFacts(publicKey,'NOTE_KEY_SCHEME');
  requireValue(facts.algorithm==='ml-dsa-87','NOTE_KEY_SCHEME');
  return facts.canonical;
}
const exactInteger = n => {requireValue(typeof n==='bigint'||(typeof n==='number'&&Number.isSafeInteger(n)),'SUBTREE_INTEGER');return BigInt(n);};
const u64 = n => {n=exactInteger(n);requireValue(n>=0n&&n<=0xffffffffffffffffn,'SUBTREE_INTEGER');const b=Buffer.alloc(8);b.writeBigUInt64BE(n);return b;};
const text = s => {const b=c2spNameBytes(s);requireValue(b!==null,'SUBTREE_NAME');return Buffer.concat([Buffer.from([b.length]),b]);};
export function mlDsa87KeyID(name,key) {
  text(name);
  requireValue(!utilTypes.isProxy(key),'NOTE_KEY_SCHEME');
  requireValue(!(key instanceof KeyObject)||utilTypes.isKeyObject(key),'NOTE_KEY_SCHEME');
  const nativeKey=utilTypes.isKeyObject(key);
  const role=nativeKey?Reflect.apply(keyRoleGetter,key,[]):undefined;
  requireValue(!nativeKey||role==='public'||role==='private','NOTE_KEY_SCHEME');
  let publicKey;
  if(role==='public')publicKey=key;
  else if(nativeKey)publicKey=createPublicKey(structuredClone(key));
  else {
    // Only the bytes of one DER SPKI: createPublicKey alone would also take the public
    // key out of a certificate, a private key or a JWK. The object has exactly three own
    // members. A missing one throws here, and the descriptor of an accessor has no value.
    try {
      requireValue(Reflect.ownKeys(key).length===3,'NOTE_KEY_SCHEME');
      const [bytes,format,type]=['key','format','type'].map(member => Object.getOwnPropertyDescriptor(key,member).value);
      requireValue(format==='der'&&type==='spki'&&utilTypes.isUint8Array(bytes),'NOTE_KEY_SCHEME');
      const der=Buffer.from(bytes);
      publicKey=createPublicKey({key:der,format:'der',type:'spki'});
      requireValue(publicKey.export({type:'spki',format:'der'}).equals(der),'NOTE_KEY_SCHEME');
    } catch {requireValue(false,'NOTE_KEY_SCHEME');}
  }
  const facts=publicKeyFacts(publicKey,'NOTE_KEY_SCHEME');
  requireValue(facts.algorithm==='ml-dsa-87','NOTE_KEY_SCHEME');
  return hintFromSpki(name,facts.spki);
}
// The caller admits the candidates and selects this experimental profile first.
// A four-byte hint cannot establish trust or resolve a collision by itself.
export function selectMlDsa87Key(name,keyHint,candidates) {
  text(name);
  requireValue(!utilTypes.isProxy(keyHint)&&Buffer.isBuffer(keyHint)&&utilTypes.isUint8Array(keyHint)&&Reflect.apply(nativeByteLength,keyHint,[])===4,'NOTE_KEY_ID');
  requireValue(!utilTypes.isProxy(candidates)&&Array.isArray(candidates),'NOTE_KEY_CANDIDATES');
  const admittedHint=copyNativeSpan(keyHint,4,'NOTE_KEY_ID');
  const count=candidates.length;
  requireValue(count<=64,'NOTE_KEY_CANDIDATES');
  const entries=[];
  for(let i=0;i<count;i++) {
    const slot=Object.getOwnPropertyDescriptor(candidates,i);
    requireValue(slot&&Object.hasOwn(slot,'value'),'NOTE_KEY_CANDIDATES');
    entries.push(slot.value);
  }
  const records=[];
  let accessorRecords=0;
  for(const candidate of entries) {
    requireValue(candidate&&typeof candidate==='object'&&!utilTypes.isProxy(candidate),'NOTE_KEY_CANDIDATES');
    const nameField=Object.getOwnPropertyDescriptor(candidate,'name');
    const keyField=Object.getOwnPropertyDescriptor(candidate,'publicKey');
    requireValue(nameField&&keyField,'NOTE_KEY_CANDIDATES');
    const accessor=!Object.hasOwn(nameField,'value')||!Object.hasOwn(keyField,'value');
    if(accessor)accessorRecords++;
    records.push({candidate,nameField,keyField,accessor});
  }
  requireValue(accessorRecords<=1,'NOTE_KEY_CANDIDATES');
  const fieldValue=(candidate,field) => {
    if(Object.hasOwn(field,'value'))return field.value;
    return field.get===undefined?undefined:Reflect.apply(field.get,candidate,[]);
  };
  let selected;
  for(const {candidate,nameField,keyField,accessor} of records) {
    const candidateName=fieldValue(candidate,nameField);
    requireValue(typeof candidateName==='string','NOTE_KEY_CANDIDATES');
    if(candidateName!==name)continue;
    const currentKeyField=accessor?Object.getOwnPropertyDescriptor(candidate,'publicKey'):keyField;
    requireValue(currentKeyField,'NOTE_KEY_CANDIDATES');
    const publicKey=fieldValue(candidate,currentKeyField);
    const facts=publicKeyFacts(publicKey,'NOTE_KEY_CANDIDATES');
    if(facts.algorithm!=='ml-dsa-87')continue;
    if(!hintFromSpki(name,facts.spki).equals(admittedHint))continue;
    requireValue(selected===undefined,'NOTE_KEY_AMBIGUOUS');
    // Later candidate getters cannot change the already admitted key.
    selected=facts.canonical;
  }
  requireValue(selected!==undefined,'NOTE_KEY_UNKNOWN');
  return selected;
}
export function subtreeInput({name,origin,start=0n,end,root,timestamp=0}) {
  start=exactInteger(start);end=exactInteger(end);timestamp=exactInteger(timestamp);
  requireValue(start>=0n&&end>=start&&end<=0xffffffffffffffffn&&(!timestamp||start===0n),'SUBTREE_CONTEXT');
  let width=1n;while(width<end-start)width<<=1n;
  requireValue(start%width===0n&&!utilTypes.isProxy(root)&&Buffer.isBuffer(root)&&utilTypes.isUint8Array(root)&&Reflect.apply(nativeByteLength,root,[])===32,'SUBTREE_CONTEXT');
  const nativeRoot=copyNativeSpan(root,32,'SUBTREE_CONTEXT');
  return Buffer.concat([Buffer.from('subtree/v1\n\0'),text(name),u64(timestamp),text(origin),u64(start),u64(end),nativeRoot]);
}
// Verify-only ML-DSA-44 counterpart of verifyCosignature over the same
// CosignedSubtree input; the signature must be exactly 2,420 bytes.
export function verifyMlDsa44Cosignature(context,signature,key) {
  const publicKey=admitMlDsa44PublicKey(key);
  if(utilTypes.isProxy(signature)||!Buffer.isBuffer(signature)||!utilTypes.isUint8Array(signature)||Reflect.apply(nativeByteLength,signature,[])!==2420)return false;
  let nativeSignature;
  try {nativeSignature=copyNativeSpan(signature,2420,'NOTE_SIGNATURE_SPAN');}
  catch {return false;}
  return verify(null,subtreeInput(context),{key:publicKey,context:Buffer.alloc(0)},nativeSignature);
}
export function verifyCosignature(context,signature,key) {
  const publicKey=admitMlDsa87PublicKey(key);
  if(utilTypes.isProxy(signature)||!Buffer.isBuffer(signature)||!utilTypes.isUint8Array(signature)||Reflect.apply(nativeByteLength,signature,[])!==4627)return false;
  let nativeSignature;
  try {nativeSignature=copyNativeSpan(signature,4627,'NOTE_SIGNATURE_SPAN');}
  catch {return false;}
  return verify(null,subtreeInput(context),{key:publicKey,context:Buffer.alloc(0)},nativeSignature);
}
