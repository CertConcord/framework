import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { equivalentPublicKey, requireAuthority, statusAuthorityQueries } from './authority-history.mjs';
import { createRetainedAuthorityResolver } from './retained-authorities.mjs';
import { explicitPublicationAuthorityResolver } from './verify-vectors.mjs';

// S-01: a retained history lists one status key under two encodings, records its compromise
// under the other encoding, and drops the queried encoding at the incident checkpoint. The
// compromise is key-wide, so the existence-bound probe still finds it.
const s01 = JSON.parse(readFileSync(new URL('./vectors/retained-equivalent-key-drop.json', import.meta.url)));
const s01Bytes = (item) => {
  const bytes = Buffer.from(item.cbor, 'base64');
  assert.equal(bytes.length, item.bytes);
  assert.equal(c.sha256(bytes).toString('hex'), item.sha256);
  return c.decodeCBOR(bytes);
};
for (const kind of ['rsa', 'ec'])
  test(`retained equivalent-encoding compromise survives a dropped encoding at the existence bound (${kind})`, () => {
    const t = s01Bytes(s01.cases[kind].trust), scope = { trustDomainID: t.trustDomainID };
    const selectedKey = c.publicFromDER(t.selectedSPKI);
    const governance = { roots: [{ publicKeyDER: t.rootSPKI, validFrom: 0, validUntil: 9e9 }], threshold: 1 };
    const algorithmDeadlines = { 'ml-dsa-87': 9e9, rsa: 9e9, 'rsa-pss': 9e9, ec: 9e9 };
    const publicationAuthorityResolver = explicitPublicationAuthorityResolver({
      certificate: t.tsaCertificate, trustDomainID: t.trustDomainID, validFrom: 0, validUntil: 9000 });
    const verifyPublication = ({ proof }) => ({ overall: 'VALID', certificate: t.tsaCertificate,
      poeUpperBound: Number(Buffer.from(proof).toString()) });
    assert(t.publishedAt < t.existence && t.existence < t.knowledgeTime);
    for (const name of ['control', 'challenge']) {
      const history = s01Bytes(s01.cases[kind][name]);
      const last = history.at(-1).manifest.authorities;
      const keyOf = (record) => c.publicFromDER(record.publicKeyDER);
      // The incident is recorded only under the other, equivalent encoding.
      const incident = last.find((record) => record.status.status === 'REVOKED');
      assert(incident && !incident.publicKeyDER.equals(t.selectedSPKI) && equivalentPublicKey(keyOf(incident), selectedKey));
      assert.equal(last.some((record) => record.publicKeyDER.equals(t.selectedSPKI)), name === 'control');
      const resolve = createRetainedAuthorityResolver({ trustDomainID: t.trustDomainID, governance, history,
        algorithmDeadlines, verifyPublication, publicationAuthorityResolver, validationTime: t.validationTime });
      const [claimed, probe] = statusAuthorityQueries(undefined, scope, t.publishedAt, t.knowledgeTime, t.existence)
        .map((query) => Object.assign(query, { certificate: undefined, publicKeyDER: t.selectedSPKI }));
      assert.equal(requireAuthority(resolve, claimed).reason, 'AUTHORITY_ADMITTED', name);
      assert.throws(() => requireAuthority(resolve, probe), { code: 'AUTHORITY_REVOKED' }, name);
    }
  });
