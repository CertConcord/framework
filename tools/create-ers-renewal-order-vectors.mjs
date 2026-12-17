// Synthetic public fixtures. Private keys exist only while generating this corpus.
// One initial RFC 4998 record and two hash renewals of it: renewERS output, H(H(data) || H(S))
// as in RFC 4998 section 5.2 step 4, and the same renewal over the binary-sorted pair. The data
// is chosen so that the two differ.
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import * as c from '../reference/core.mjs';
import * as p from '../reference/pki.mjs';
import { Journal } from '../reference/state.mjs';
import {
  TimestampAuthority,
  createERS,
  renewERS,
  timestampRequest,
  tokenFromResponse,
} from '../reference/archive.mjs';

const epoch = 1798000000;
const policy = '2.25.420261217';
const root = c.generate('ml-dsa-87');
const signer = c.generate('ml-dsa-65');
const certificate = p.issueCertificate(
  {
    publicKey: signer.publicKey,
    issuer: p.name('Synthetic renewal order root'),
    subject: p.name('Synthetic renewal order TSA'),
    serial: 3,
    profileID: 'CERTCONCORD-TSA-v1',
    notBefore: epoch - 60,
    notAfter: epoch + 86400,
  },
  root.privateKey,
);
const journal = new Journal();
const authority = new TimestampAuthority({
  certificate,
  privateKey: signer.privateKey,
  policy,
  journal,
  clock: () => epoch + 100,
});
const tsa = async (imprint, hashOID) =>
  tokenFromResponse(authority.issue(timestampRequest(imprint, { hashOID, policy }).der));
const hashOID = p.OID.sha512;
let data, initial;
for (let n = 0; ; n++) {
  data = Buffer.from('CertConcord synthetic preserved package for renewal order ' + n + '\n');
  initial = await createERS(data, { tsa, hashOID });
  const chains = c.parseDER(initial).children[2].children.map((x) => x.raw);
  if (Buffer.compare(c.sha512(data), c.sha512(c.seq(...chains))) > 0) break;
}
const dataThenChain = await renewERS(initial, data, { tsa, hashRenewal: true, hashOID });
// The same hash renewal with only the pair order changed to binary-sorted.
const chains = c.parseDER(initial).children[2].children.map((x) => x.raw);
const token = await tsa(
  c.sha512(Buffer.concat([c.sha512(data), c.sha512(c.seq(...chains))].sort(Buffer.compare))),
  hashOID,
);
const sorted = c.seq(
  c.integer(1),
  c.seq(p.algID(hashOID)),
  c.seq(...chains, c.seq(c.seq(c.der(0xa0, c.parseDER(p.algID(hashOID)).value), token))),
);
journal.close();
const encode = (raw) => ({
  bytes: raw.length,
  sha256: createHash('sha256').update(raw).digest('hex'),
  der: raw.toString('base64'),
});
const vectors = {
  schemaVersion: 1,
  description:
    'Synthetic RFC 4998 EvidenceRecords over one data object with ML-DSA-65 timestamp tokens: one initial record renewed by hash renewal over H(data) then H(S), as in RFC 4998 section 5.2 step 4, and over the binary-sorted pair, as in RFC 6283 section 4.2.2 item 6. A verifier accepts both readings and reports a data-then-chain match.',
  policy,
  timeline: {
    notBefore: epoch - 60,
    notAfter: epoch + 86400,
    genTime: epoch + 100,
    evaluation: epoch + 400,
    dataValidUntil: epoch + 5000,
    tsaValidUntil: epoch + 5000,
  },
  data: encode(data),
  certificate: encode(certificate),
  issuerSPKI: encode(c.spki(root.publicKey)),
  cases: [
    {
      id: 'hash-renewal-sorted',
      description: 'hash renewal over the binary-sorted pair',
      record: encode(sorted),
      expected: { overall: 'VALID' },
    },
    {
      id: 'hash-renewal-data-then-chain',
      description:
        'hash renewal over H(data) then H(S), the generated and Bouncy Castle 1.87 order',
      record: encode(dataThenChain),
      expected: { overall: 'VALID', renewalOrders: ['data-then-chain'] },
    },
  ],
};
writeFileSync(
  new URL('../reference/vectors/ers-renewal-order.json', import.meta.url),
  `${JSON.stringify(vectors, null, 2)}\n`,
);
