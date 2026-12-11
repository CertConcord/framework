// C2SP signed-note key ID for an ML-DSA-87 cosigner under the reserved 0xff
// signature type (pinned signed-note.md a29318317776ae8a0e65ff45cfe450fd935a1aca):
//   key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]
// 0xff is reserved for types without an assigned byte and is followed by a longer
// identifier. The public key is the raw 2,592-byte ML-DSA-87 key, not DER SPKI.
// Checkpoint and subtree verification still use the experimental key hint.
import {createHash} from 'node:crypto';
import {admitMlDsa87PublicKey} from './extension.mjs';
import {c2spNameBytes} from './name.mjs';

const requireValue=(condition,code) => {if(!condition){const e=new Error(code);e.code=code;throw e;}};
const spkiPrefix=Buffer.from('30820a32300b060960864801650304031303820a2100','hex');

// Replacing this constant with an assigned one-byte type is the only change needed
// once C2SP allocates an ML-DSA-87 signature type.
// The value is hex so that callers cannot mutate a shared Buffer.
export const MLDSA87_PRIVATE_SIGNATURE_TYPE=Buffer.concat([
  Buffer.from([0xff]),Buffer.from('certconcord/tlog-ml-dsa-87/v1','ascii'),
]).toString('hex');

export function mlDsa87RawPublicKey(key) {
  const spki=admitMlDsa87PublicKey(key).export({type:'spki',format:'der'});
  requireValue(spki.length===spkiPrefix.length+2592&&spki.subarray(0,spkiPrefix.length).equals(spkiPrefix),'NOTE_KEY_SCHEME');
  return Buffer.from(spki.subarray(spkiPrefix.length));
}

export function signedNoteKeyID(name,signatureType,publicKey) {
  const nameBytes=c2spNameBytes(name);
  requireValue(nameBytes!==null,'SUBTREE_NAME');
  return createHash('sha256').update(Buffer.concat([
    nameBytes,Buffer.from([0x0a]),Buffer.from(signatureType),Buffer.from(publicKey),
  ])).digest().subarray(0,4);
}

export function mlDsa87C2spKeyID(name,key) {
  return signedNoteKeyID(name,Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE,'hex'),mlDsa87RawPublicKey(key));
}

export function mlDsa87C2spVerifierKey(name,key) {
  const type=Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE,'hex');
  const raw=mlDsa87RawPublicKey(key);
  return `${name}+${signedNoteKeyID(name,type,raw).toString('hex')}+${Buffer.concat([type,raw]).toString('base64')}`;
}
