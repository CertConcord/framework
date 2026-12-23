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
