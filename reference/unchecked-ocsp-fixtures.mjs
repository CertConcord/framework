import { bit, der, octet, oid, seq } from './core.mjs';
import { ski } from './mdoc-pki.mjs';
import { extension, generalizedTime } from './pki.mjs';
import { parseOCSPRequest } from './revocation.mjs';

export function uncheckedOCSPResponse(request, {
  issuerPublicKey, algorithm, signResponse, record, thisUpdate,
}) {
  const { certID, nonce } = parseOCSPRequest(request),
    status = record.status === 'GOOD' ? der(0x80, Buffer.alloc(0)) :
      der(0xa1, Buffer.concat([
        generalizedTime(record.revokedAt),
        der(0xa0, der(10, Buffer.from([0]))),
      ])),
    updated = generalizedTime(thisUpdate),
    tbs = seq(
      der(0xa2, octet(ski(issuerPublicKey))),
      updated,
      seq(seq(certID, status, updated, der(0xa0, generalizedTime(thisUpdate + 300)))),
      der(0xa1, seq(extension('1.3.6.1.5.5.7.48.1.2', octet(nonce)))),
    ),
    basic = seq(tbs, algorithm, bit(signResponse(tbs)));
  return seq(der(10, Buffer.from([0])), der(0xa0, seq(oid('1.3.6.1.5.5.7.48.1.1'), octet(basic))));
}
