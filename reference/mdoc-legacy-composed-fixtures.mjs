import { createHash, createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

const original = readFileSync(new URL('./vectors/mdoc-legacy-composed-v2.json', import.meta.url));
if (createHash('sha256').update(original).digest('hex') !==
  '11db259cc2e0f60575e148f8f3488e79cd53bfc8a38bade4fb880b339da0bcf9')
  throw new Error('MDOC_LEGACY_VECTOR_HASH');
const saved = JSON.parse(original);
const revive = value => {
  if (Array.isArray(value)) return value.map(revive);
  if (!value || typeof value !== 'object') return value;
  if ('$bytes' in value) return Buffer.from(value.$bytes, 'hex');
  if ('$certificate' in value) return new X509Certificate(Buffer.from(value.$certificate, 'hex'));
  if ('$spki' in value) return createPublicKey({ key: Buffer.from(value.$spki, 'hex'),
    format: 'der', type: 'spki' });
  if ('$map' in value) return new Map(value.$map.map(([key, item]) =>
    [revive(key), revive(item)]));
  if ('$set' in value) return new Set(value.$set.map(revive));
  if ('$function' in value) return undefined;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, revive(item)]));
};
export function frozenLegacyCase(id) {
  const entry = saved.cases.find(item => item.id === id);
  if (!entry) throw new Error('MDOC_LEGACY_VECTOR_CASE');
  const trust = revive(entry.trust);
  trust.authorityResolver = exampleAuthorityResolver({
    trustDomainID: trust.trustDomainID, authorities: revive(entry.authorities),
  });
  if (id === 'passkey-certified') trust.passkeyStatus = () => true;
  if (id === 'execution-device') trust.executionStatus = () => true;
  return { bundle: revive(entry.bundle), trust, expected: entry.expected,
    historicalExpected: entry.historicalExpected };
}
