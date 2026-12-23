import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { issueCRL, verifyCRL } from './revocation.mjs';

// CertConcord rule stated in DTI draft-03, not an RFC 5280 requirement: an extension OID
// occurs at most once in crlExtensions and in each entry's crlEntryExtensions.
const key = c.generate('ml-dsa-65'), issuer = p.name('Synthetic CRL Issuer'), at = c.now();
const options = { issuer, publicKey: key.publicKey, at, knowledgeTime: at, serial: 9n };
const base = issueCRL({ issuer, privateKey: key.privateKey, number: 1n, thisUpdate: at - 10, nextUpdate: at + 290,
  entries: [{ serial: 5n, reason: 1, revokedAt: at - 20 }] });
const resign = (fields, alg) => {
  const tbs = c.seq(...fields);
  return c.seq(tbs, alg, c.bit(c.sign(tbs, key.privateKey)));
};
const parts = () => {
  const [tbs, alg] = c.parseDER(base).children;
  return { a: tbs.children, alg: alg.raw };
};
const twice = (node) => c.seq(...node.children.map((n) => n.raw), node.children[0].raw);

test('a CRL without repeated extensions is VALID for an unlisted serial', () => {
  assert.equal(verifyCRL(base, options).overall, 'VALID');
});

test('a repeated CRL extension OID is refused', () => {
  const { a, alg } = parts();
  const raw = resign([...a.slice(0, -1).map((n) => n.raw), c.der(0xa0, twice(a.at(-1).children[0]))], alg);
  const result = verifyCRL(raw, options);
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'STATUS_DUPLICATE_EXTENSION');
});

test('a repeated CRL entry extension OID is refused, also for an unrelated serial', () => {
  const { a, alg } = parts();
  const [serial, when, ex] = a[5].children[0].children;
  const revoked = c.seq(c.seq(serial.raw, when.raw, twice(ex)));
  const raw = resign([...a.slice(0, 5).map((n) => n.raw), revoked, a[6].raw], alg);
  const result = verifyCRL(raw, options);
  assert.equal(result.overall, 'INVALID');
  assert.equal(result.reason, 'STATUS_DUPLICATE_EXTENSION');
});
