import { isIP } from 'node:net';

const escaped = '%[0-9A-Fa-f]{2}',
  nameChar = "[A-Za-z0-9._~!$&'()*+,;=-]",
  authority = new RegExp(
    `^(?:(?:${nameChar}|:|${escaped})*@)?(\\[[^\\]]+\\]|(?:${nameChar}|${escaped})*)(?::[0-9]*)?$`,
  ),
  path = new RegExp(`^(?:${nameChar}|[:@/]|${escaped})*$`),
  queryOrFragment = new RegExp(`^(?:${nameChar}|[:@/?]|${escaped})*$`);

/** RFC 3986 URI syntax, including opaque URIs and fragments. */
export function isStatusListURI(uri) {
  if (typeof uri !== 'string' || /[^!-~]/.test(uri)) return false;
  const parts = /^[A-Za-z][A-Za-z0-9+.-]*:([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/.exec(uri);
  if (!parts) return false;
  let [, hierarchy, query = '', fragment = ''] = parts;
  if (hierarchy.startsWith('//')) {
    const slash = hierarchy.indexOf('/', 2),
      match = authority.exec(hierarchy.slice(2, slash === -1 ? undefined : slash));
    if (!match) return false;
    const host = match[1];
    if (host.startsWith('[')) {
      const literal = host.slice(1, -1);
      if (
        !(/^[0-9A-Fa-f:.]+$/.test(literal) && isIP(literal) === 6) &&
        !/^v[0-9A-F]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$/i.test(literal)
      )
        return false;
    }
    hierarchy = slash === -1 ? '' : hierarchy.slice(slash);
  }
  return path.test(hierarchy) && queryOrFragment.test(query) && queryOrFragment.test(fragment);
}

/**
 * Whether `uri` is a status list of one issuer. `statusURI` names the first list and is always
 * accepted. `acceptStatusURI(uri)`, when the relying party supplies it, decides every other URI.
 * Without it, an issuer whose first list is `<issuer>/status/1` may name `<issuer>/status/<n>`,
 * where n is a canonical positive decimal; any other issuer has the first list only.
 */
export function statusURIAllowed(uri, { issuer, statusURI, acceptStatusURI }) {
  if (typeof uri !== 'string') return false;
  if (uri === statusURI) return true;
  if (acceptStatusURI !== undefined) return acceptStatusURI(uri) === true;
  if (typeof issuer !== 'string' || statusURI !== issuer + '/status/1') return false;
  const prefix = issuer + '/status/',
    number = uri.startsWith(prefix) ? uri.slice(prefix.length) : '';
  return /^[1-9][0-9]{0,15}$/.test(number) && Number.isSafeInteger(Number(number));
}

/**
 * The retrieval address of an accepted list. The first list uses `statusEndpoint`. Another list
 * uses `statusEndpointFor(uri)`, or its own URI when the first list is retrieved at its own URI.
 * A deployment with a separate endpoint and no rule for further lists has no address for them.
 */
export function statusListEndpoint(uri, { statusURI, statusEndpoint, statusEndpointFor }) {
  if (uri === statusURI) return statusEndpoint;
  if (statusEndpointFor !== undefined) return statusEndpointFor(uri);
  return statusEndpoint === statusURI ? uri : undefined;
}
