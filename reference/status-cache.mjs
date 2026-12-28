import { now, ProtocolError } from './core.mjs';
import { decodeJSON } from './json.mjs';
import { decodeJWS } from './jose.mjs';

// draft-ietf-oauth-status-list section 5.1: ttl is optional, and a positive JSON number.
export const admitsTTL = (ttl) => ttl === undefined || (Number.isFinite(ttl) && ttl > 0);

/**
 * The status tokens one relying party holds in memory, by issuer and list URI. It keeps only
 * tokens that authenticated, each until its ttl has passed since retrieval or until its exp,
 * whichever is first. Reading a token does not authenticate it; `assessStatus` verifies it again.
 *
 * `removals` counts the tokens that were removed because of what a newer token or a verification
 * showed. A request that began before such a removal can return a token from before it, so `put`
 * compares the count. One count serves all lists; it needs no limit of its own.
 */
export class StatusTokenCache {
  constructor({ maxEntries = 256 } = {}) {
    this.maxEntries = maxEntries;
    this.entries = new Map();
    this.removals = 0;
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
  unexpired(key, at) {
    const entry = this.entries.get(key);
    return entry?.until > at ? entry : undefined;
  }
  // `token` has been authenticated for this issuer and list, and its request began when `removals`
  // was `began`. The result is false when no cache may hold the token, whatever is held now.
  put(issuer, uri, token, at = now(), began = this.removals) {
    const key = JSON.stringify([issuer, uri]),
      { iat, exp, ttl } = decodeJSON(decodeJWS(token).payload);
    if (!admitsTTL(ttl)) return false;
    const until = ttl === undefined ? exp : Math.min(at + ttl, exp);
    if (until <= at) return false;
    const held = this.unexpired(key, at);
    // A slower, older response does not replace a newer token.
    if (held && held.iat > iat) return true;
    if (this.removals !== began) {
      // The removed token could be this one or a later one, so this one is not held.
      if (!held) return true;
      if (held.iat === iat) {
        // Which of two tokens of the same second is newer is not known.
        if (held.token !== token) this.remove(issuer, uri);
        return true;
      }
    }
    this.entries.delete(key);
    if (this.entries.size >= this.maxEntries)
      this.entries.delete(this.entries.keys().next().value);
    this.entries.set(key, { token, iat, storedAt: at, until });
    return true;
  }
  // The count changes also when nothing is held: a request under way can still return a token.
  remove(issuer, uri) {
    this.removals++;
    this.entries.delete(JSON.stringify([issuer, uri]));
  }
  // The signature of a new token verified, but no cache may hold the token. The held token goes,
  // because the new one can state a revocation that the held one does not. It stays when the new
  // token names another list or is older. A claim that cannot be read keeps nothing.
  supersede(issuer, uri, { iss, sub, iat } = {}, at = now()) {
    if ([iss, sub].some((name) => typeof name === 'string' && name !== uri)) return;
    const held = this.unexpired(JSON.stringify([issuer, uri]), at);
    if (held && Number.isSafeInteger(iat) && iat < held.iat) return;
    this.remove(issuer, uri);
  }
}

/**
 * Assesses the status of one credential with a held token, or with a newly retrieved one when
 * none is held or `refresh` is true. `retrieve({ refresh })` returns the token, and `verify(token)`
 * the result of `examineStatusList`; it runs on every use and receives undefined when no token
 * could be retrieved. A held token that no longer authenticates is removed, and that use fails. A
 * new token whose signature verified is held or removes the held one; see `supersede`. One that
 * `verify` marks as `withheld` is never held.
 */
export async function assessStatus(cache, { issuer, uri, refresh = false, retrieve, verify }) {
  const held = refresh ? undefined : cache.get(issuer, uri),
    began = cache.removals;
  let token = held,
    examined;
  if (token === undefined)
    try {
      token = await retrieve({ refresh });
    } catch (error) {
      // A configuration or protocol refusal keeps its code. Any other failure means that no
      // status is available, which `verify` reports as indeterminate.
      if (error instanceof ProtocolError) throw error;
    }
  try {
    examined = verify(token);
    return examined.assessment;
  } finally {
    const usable = !examined?.withheld && ['GOOD', 'REVOKED'].includes(examined?.assessment.status),
      at = now();
    if (held !== undefined) {
      if (!usable) cache.remove(issuer, uri);
    } else if (examined?.authentic && !(usable && cache.put(issuer, uri, token, at, began)))
      cache.supersede(issuer, uri, examined.claims, at);
  }
}
