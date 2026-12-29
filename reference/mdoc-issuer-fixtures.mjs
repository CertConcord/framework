import { sha256 } from './core.mjs';
import { decode, encode } from './cose.mjs';
import { evidenceLeaf } from './evidence-plan.mjs';

/**
 * The objects of an mdoc evidence package whose credential carries another issuer certificate. The
 * algorithm label is EdDSA, because an ML-DSA label contradicts a certificate with another key. The
 * signature is not made again, so the credential is only for results that come before its check.
 */
export function withIssuerCertificate(objects, certificate) {
  return objects.map((object) => {
    if (object.type !== 'PersonalMdoc') return object;
    const credential = decode(object.payload),
      issuerAuth = credential.get('issuerAuth'),
      headers = decode(issuerAuth[0]);
    headers.set(1, -8);
    headers.set(34, [-16, sha256(certificate)]);
    issuerAuth[0] = encode(headers);
    issuerAuth[1].set(33, certificate);
    return evidenceLeaf(object.type, encode(credential));
  });
}
