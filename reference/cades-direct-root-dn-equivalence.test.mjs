import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import test from 'node:test';
import { bit, der, parseDER, seq, set, sign } from './core.mjs';
import { sameDistinguishedName } from './x509-name.mjs';
import { epoch, fixture } from './cades-fixtures.mjs';
import { validateCAdESMaterial } from './cades-validation.mjs';

// Direct-root selection compares the leaf issuer with each trusted root subject
// by RFC 5280 section 7.1 name matching, keeping the original string type.
function renamed(name, text) {
  const parsed = parseDER(name);
  assert.equal(parsed.children.length, 1);
  assert.equal(parsed.children[0].children.length, 1);
  const attribute = parsed.children[0].children[0];
  return seq(set(seq(attribute.children[0].raw, der(attribute.children[1].tag, Buffer.from(text)))));
}

let f, cases;
test.before(() => {
  f = fixture();
  const leaf = parseDER(f.signer.der);
  const tbs = leaf.children[0];
  const issuerIndex = tbs.children[0].tag === 0xa0 ? 3 : 2;
  const issuer = tbs.children[issuerIndex].raw;
  const withIssuer = (name) => {
    const changed = seq(
      ...tbs.children.map((node, index) => (index === issuerIndex ? name : node.raw)),
    );
    return seq(changed, leaf.children[1].raw, bit(sign(changed, f.root.privateKey)));
  };
  const exactIssuer = withIssuer(issuer);
  const caseEquivalentIssuer = withIssuer(renamed(issuer, 'cAdES ROOT'));
  const differentIssuer = withIssuer(renamed(issuer, 'XAdES Root'));
  const alternateRoot = f.certificate('cAdES Root').der;
  const rootKey = new X509Certificate(f.root.der).publicKey;
  for (const certificate of [exactIssuer, caseEquivalentIssuer, differentIssuer])
    assert.equal(new X509Certificate(certificate).verify(rootKey), true);
  const subject = (raw) => {
    const t = parseDER(raw).children[0];
    return t.children[t.children[0].tag === 0xa0 ? 5 : 4].raw;
  };
  assert.equal(sameDistinguishedName(subject(f.root.der), subject(alternateRoot)), true);
  assert.notDeepEqual(subject(f.root.der), subject(alternateRoot));
  cases = {
    exactIssuer: [exactIssuer, [f.root.der], ['VALID', 'CADES_MATERIAL_VALID']],
    caseEquivalentIssuer: [caseEquivalentIssuer, [f.root.der], ['VALID', 'CADES_MATERIAL_VALID']],
    differentIssuer: [differentIssuer, [f.root.der], ['INDETERMINATE', 'CADES_ROOT_MISSING']],
    ambiguousEquivalentAnchors: [
      exactIssuer,
      [f.root.der, alternateRoot],
      ['INDETERMINATE', 'CADES_ROOT_CONFLICT'],
    ],
    differentKeyEquivalentAnchor: [
      caseEquivalentIssuer,
      [alternateRoot],
      ['INVALID', 'CADES_CERTIFICATE_SIGNATURE'],
    ],
  };
});
test.after(() => f?.close());

for (const name of [
  'exactIssuer',
  'caseEquivalentIssuer',
  'differentIssuer',
  'ambiguousEquivalentAnchors',
  'differentKeyEquivalentAnchor',
])
  test(`CAdES signer direct-root issuer DN: ${name}`, () => {
    const [certificate, trustedRoots, expected] = cases[name];
    const result = validateCAdESMaterial({
      certificate,
      certificates: [f.root.der],
      crls: [f.material().crls[0]],
      purpose: 'SIGNER',
      stateTime: epoch + 40,
      knowledgeTime: epoch + 40,
      policy: f.policy({ trustedRoots }),
    });
    assert.deepEqual([result.overall, result.reason], expected);
  });
