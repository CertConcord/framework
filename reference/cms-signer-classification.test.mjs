import test from 'node:test';
import assert from 'node:assert/strict';
import { constants, createHash, createPublicKey, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { verifyExternalCMS } from './external-cms.mjs';
import { verificationOutcome } from './verification-result.mjs';

// CMS signers that no CertConcord CMS profile selects. A signature that can be checked is checked
// first: a wrong one is INVALID and a correct one is UNSUPPORTED. Ed25519, P-384, P-521 and P-256
// without the passkey binding are refused before that. An RSA signature over a digest that the
// verifier cannot compute is UNSUPPORTED without a check.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/cms-signer-classification.json', import.meta.url)),
);
assert.equal(vectors.profile, 'CERTCONCORD-CMS-SIGNER-CLASSIFICATION');
const original = ({ sha256, derBase64 }) => {
  const raw = Buffer.from(derBase64, 'base64');
  assert.equal(createHash('sha256').update(raw).digest('hex'), sha256);
  return raw;
};
const outcome = (check) => {
  try {
    check();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
};
const digests = {
  [p.OID.sha256]: 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  [p.OID.sha512]: 'sha512',
  '2.16.840.1.101.3.4.2.10': 'sha3-512',
  '2.16.840.1.101.3.4.2.12': 'shake256',
  '1.2.156.10197.1.401': 'sm3',
};

for (const entry of vectors.messages)
  test(`CMS signer: ${entry.name}`, () => {
    const raw = original(entry.cms),
      signer = c.parseDER(raw).children[1].children[0].children[4].children[0].children,
      key = createPublicKey({
        key: original(vectors.keys[entry.signer]),
        format: 'der',
        type: 'spki',
      }),
      { hash, padding, saltLength } = entry.check,
      attribute = signer[3].children.find(
        (node) => c.oidText(node.children[0]) === p.OID.messageDigest,
      );
    // The facts of the object, read without the verifier under test.
    assert.equal(
      nodeVerify(
        hash,
        c.der(0x31, signer[3].value),
        padding ? { key, padding: constants[padding], saltLength } : key,
        signer[5].value,
      ),
      entry.signatureHolds,
    );
    assert.equal(
      createHash(
        digests[c.oidText(signer[2].children[0])],
        digests[c.oidText(signer[2].children[0])] === 'shake256' ? { outputLength: 64 } : {},
      )
        .update(Buffer.from(vectors.content, 'base64'))
        .digest()
        .equals(attribute.children[1].children[0].value),
      entry.contentHolds,
    );
    assert.equal(
      outcome(() => p.verifyCMS(raw)),
      entry.expected,
    );
    // A caller that defers the capability result still gets the INVALID one at once.
    const deferred = () => p.verifyCMS(raw, { deferUnsupported: true });
    if (entry.expected.startsWith('UNSUPPORTED/')) {
      const { unsupported, cryptographicValidity } = deferred();
      assert.equal(`UNSUPPORTED/${unsupported}`, entry.expected);
      assert.equal(cryptographicValidity, 'UNSUPPORTED');
    } else assert.equal(outcome(deferred), entry.expected);
  });

test('a classical CMS signer over another context is INVALID before it is UNSUPPORTED', () => {
  const correct = vectors.messages.filter(({ expected }) => /^UNSUPPORTED\/C/.test(expected));
  assert.ok(correct.length > 0);
  for (const { name, cms } of correct)
    assert.equal(
      outcome(() => p.verifyCMS(original(cms), { simHash: Buffer.alloc(64) })),
      'INVALID/CERTCONCORD_SIGNED_BINDING',
      name,
    );
});

test('an unknown signature algorithm is UNSUPPORTED in verifyCMS and INVALID in the external verifier', () => {
  const unknown = vectors.messages.filter(({ name }) =>
    /unknown algorithm, c.*signature/.test(name),
  );
  assert.deepEqual(unknown.map(({ signatureHolds }) => signatureHolds).sort(), [false, true]);
  for (const { name, cms, expected } of unknown) {
    const raw = original(cms),
      certificate = c.parseDER(raw).children[1].children[0].children[3].children[0].raw;
    assert.equal(expected, 'UNSUPPORTED/CMS_SIGNATURE_ALGORITHM_UNSUPPORTED', name);
    assert.equal(
      outcome(() => verifyExternalCMS(raw, { certificate, expectedContentType: p.OID.data })),
      'INVALID/CMS_SIGNATURE_ALGORITHM',
      name,
    );
  }
});

test('the external verifier refuses a legacy signature algorithm and incomplete PSS parameters', () => {
  const external = ({ cms }) => {
      const raw = original(cms),
        certificate = c.parseDER(raw).children[1].children[0].children[3].children[0].raw;
      return outcome(() =>
        verifyExternalCMS(raw, { certificate, expectedContentType: p.OID.data }),
      );
    },
    select = (pattern) => vectors.messages.filter(({ name }) => pattern.test(name)),
    legacy = select(/identifier of (?:RSA|ECDSA|DSA) with (?:MD\d|SHA-1)$/),
    incomplete = select(/RSASSA-PSS with (?:an empty|NULL|maskGenAlgorithm)/),
    unknownDigest = select(/^rsa-2048, .* with SM3/);
  assert.deepEqual([legacy.length, incomplete.length, unknownDigest.length], [6, 6, 3]);
  for (const entry of [...legacy, ...incomplete])
    assert.equal(external(entry), entry.expected, entry.name);
  for (const entry of unknownDigest)
    assert.equal(external(entry), 'UNSUPPORTED/CMS_DIGEST_UNSUPPORTED', entry.name);
});
