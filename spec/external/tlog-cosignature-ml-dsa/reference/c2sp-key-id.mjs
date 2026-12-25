// C2SP signed-note key ID for an ML-DSA-87 cosigner under the reserved 0xff
// signature type (pinned signed-note.md v1.1.0, b2dd9892338af7009733a4575a6da05811ffae6c):
//   key ID = SHA-256(key name || 0x0A || signature type || public key)[:4]
// 0xff is reserved for types without an assigned byte and is followed by a longer
// identifier. The public key is the raw 2,592-byte ML-DSA-87 key, not DER SPKI.
// This key ID is that of a log line; a witness line carries the experimental key hint.
import {createHash} from 'node:crypto';
import {admitMlDsa44PublicKey,admitMlDsa87PublicKey,mlDsa87KeyID} from './extension.mjs';
import {c2spNameBytes} from './name.mjs';

const requireValue=(condition,code) => {if(!condition){const e=new Error(code);e.code=code;throw e;}};
const spkiPrefix=Buffer.from('30820a32300b060960864801650304031303820a2100','hex');
const mlDsa44SpkiPrefix=Buffer.from('30820532300b06096086480165030403110382052100','hex');
// signed-note assigns 0x06 to ML-DSA-44 checkpoint cosignatures; tlog-checkpoint
// uses the same type when a log authenticates itself with ML-DSA-44.
export const MLDSA44_SIGNATURE_TYPE='06';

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

export function mlDsa44RawPublicKey(key) {
  const spki=admitMlDsa44PublicKey(key).export({type:'spki',format:'der'});
  requireValue(spki.length===mlDsa44SpkiPrefix.length+1312&&spki.subarray(0,mlDsa44SpkiPrefix.length).equals(mlDsa44SpkiPrefix),'NOTE_KEY_SCHEME');
  return Buffer.from(spki.subarray(mlDsa44SpkiPrefix.length));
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

export function mlDsa44C2spKeyID(name,key) {
  return signedNoteKeyID(name,Buffer.from(MLDSA44_SIGNATURE_TYPE,'hex'),mlDsa44RawPublicKey(key));
}

// The verifier key of a log. Its ID is the C2SP key ID in the log's own signature lines.
export function mlDsa87C2spVerifierKey(name,key) {
  const type=Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE,'hex');
  const raw=mlDsa87RawPublicKey(key);
  return `${name}+${signedNoteKeyID(name,type,raw).toString('hex')}+${Buffer.concat([type,raw]).toString('base64')}`;
}

// The verifier key of an ML-DSA-87 witness. signed-note requires the ID to match
// the signature lines, and a witness line carries the experimental key hint.
export function mlDsa87WitnessVerifierKey(name,key) {
  const type=Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE,'hex');
  const publicKey=admitMlDsa87PublicKey(key);
  return `${name}+${mlDsa87KeyID(name,publicKey).toString('hex')}+${Buffer.concat([type,mlDsa87RawPublicKey(publicKey)]).toString('base64')}`;
}
