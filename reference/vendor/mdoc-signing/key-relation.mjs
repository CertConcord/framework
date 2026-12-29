import {createPublicKey,timingSafeEqual} from 'node:crypto';
import {requireThat} from './errors.mjs';
// The point at infinity is not a public key. The runtime imports an elliptic curve key with this point, but cannot encode
// it. A certificate key, the claim signing_key and an elliptic curve key object of the caller are checked here before a
// signature is verified with them. An entry that takes only ML-DSA keys refuses the key by its type instead, and the
// caller of documentKeyRelation has already checked the two keys that it gives.
export function hasPublicPoint(key) {
  try { (key.type==='private' ? createPublicKey(key) : key).export({format:'der',type:'spki'}); return true; }
  catch { return false; }
}
export const isP256 = key =>
  key?.asymmetricKeyType==='ec' && hasPublicPoint(key) && key.asymmetricKeyDetails.namedCurve==='prime256v1';
export function documentKeyRelation(mode, documentSPKI, holderSPKI) {
  const parse = bytes => createPublicKey({key:bytes,format:'der',type:'spki'});
  const document = parse(documentSPKI), holder = parse(holderSPKI);
  const normalized = key => key.export({format:'der',type:'spki'});
  const d=normalized(document),h=normalized(holder);
  const same=d.length===h.length && timingSafeEqual(d,h);
  const ec=isP256(document);
  const codes=new Map([['INDEPENDENT_PQ','DOCUMENT_INDEPENDENT_PQ_KEY'],['DEVICE_KEY','DOCUMENT_DEVICE_KEY_BINDING'],['PASSKEY_KEY','DOCUMENT_PASSKEY_KEY_BINDING']]);
  const valid=mode==='INDEPENDENT_PQ' ? ['ml-dsa-65','ml-dsa-87'].includes(document.asymmetricKeyType) && !same :
    mode==='DEVICE_KEY' ? ec && same : mode==='PASSKEY_KEY' ? ec && !same : false;
  requireThat(valid,codes.get(mode)??'DOCUMENT_KEY_MODE');
  return mode;
}
