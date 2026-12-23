import { now, ProtocolError } from './core.mjs';
import { parseJSON } from './json.mjs';
import { decodeJWS } from './jose.mjs';

/**
 * The status tokens one relying party holds in memory, by issuer and list URI. It keeps only
 * tokens that authenticated, each until its ttl has passed since retrieval or until its exp,
 * whichever is first. Reading a token does not authenticate it; `assessStatus` verifies it again.
 */
export class StatusTokenCache {
  constructor({ maxEntries = 256 } = {}) {
    this.maxEntries = maxEntries;
    this.entries = new Map();
  }
  get(issuer, uri, at = now()) {
    const key = JSON.stringify([issuer, uri]),
      entry = this.entries.get(key);
    if (!entry) return undefined;
    // An entry from the future means the clock was set back, so its age is unknown.
    if (entry.storedAt <= at && at < entry.until) return entry.token;
    this.entries.delete(key);
    return undefined;
  }
  // `token` has been authenticated for this issuer and list.
  put(issuer, uri, token, at = now()) {
    const key = JSON.stringify([issuer, uri]),
      { iat, exp, ttl } = parseJSON(decodeJWS(token).payload.toString('utf8')),
      held = this.entries.get(key);
    if (ttl !== undefined && !(Number.isSafeInteger(ttl) && ttl > 0)) return;
    const until = ttl === undefined ? exp : Math.min(at + ttl, exp);
    // A slower, older response does not replace a newer token.
    if (until <= at || (held && held.iat > iat && held.until > at)) return;
    this.entries.delete(key);
    if (this.entries.size >= this.maxEntries)
      this.entries.delete(this.entries.keys().next().value);
    this.entries.set(key, { token, iat, storedAt: at, until });
  }
  delete(issuer, uri) {
    this.entries.delete(JSON.stringify([issuer, uri]));
  }
}

/**
 * Assesses the status of one credential with a held token, or with a newly retrieved one when
 * none is held or `refresh` is true. `retrieve({ refresh })` returns the token, and `verify(token)`
 * the assessment; it runs on every use and receives undefined when no token could be retrieved. A
 * held token that no longer authenticates is dropped, and that use fails.
 */
export async function assessStatus(cache, { issuer, uri, refresh = false, retrieve, verify }) {
  const held = refresh ? undefined : cache.get(issuer, uri);
  let token = held,
    authentic = false;
  if (token === undefined)
    try {
      token = await retrieve({ refresh });
    } catch (error) {
      // A configuration or protocol refusal keeps its code. Any other failure means that no
      // status is available, which `verify` reports as indeterminate.
      if (error instanceof ProtocolError) throw error;
    }
  try {
    const assessment = verify(token);
    authentic = ['GOOD', 'REVOKED'].includes(assessment.status);
    return assessment;
  } finally {
    if (held !== undefined) {
      if (!authentic) cache.delete(issuer, uri);
    } else if (authentic) cache.put(issuer, uri, token);
  }
}
