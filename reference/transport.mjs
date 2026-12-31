import { requireThat } from './core.mjs';
import { decodeJSON } from './json.mjs';
// Connection establishment failures: no request byte can have reached the server.
// A reset or timeout on an established or reused connection is not included.
const CONNECT_FAILURES = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EAI_NONAME']);
/** A record shared by all attempts of one provider request; see requestBytes. */
export function dispatchRecord() {
  return { attempts: 0 };
}
function markNotDispatched(error) {
  if (error && typeof error === 'object')
    Object.defineProperty(error, 'notDispatched', { value: true, enumerable: false });
  return error;
}
export async function readBody(stream, { maxBytes = 8 * 1024 * 1024 } = {}) {
  if (!stream) return Buffer.alloc(0);
  const chunks = [];
  let size = 0;
  for await (const data of stream) {
    const chunk = Buffer.from(data);
    size += chunk.length;
    requireThat(size <= maxBytes, 'HTTP_BODY_LIMIT');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
export function endpoint(url, { allowLoopback = false } = {}) {
  const u = new URL(url);
  requireThat(
    !u.username &&
      !u.password &&
      !u.hash &&
      (u.protocol === 'https:' ||
        (allowLoopback && u.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(u.hostname))),
    'HTTPS_REQUIRED',
  );
  return u;
}
export async function requestBytes(
  url,
  {
    method = 'GET',
    headers = {},
    body,
    maxBytes = 8 * 1024 * 1024,
    timeout = 15000,
    allowLoopback = false,
    dispatch,
  } = {},
) {
  // A caller that retries passes the same dispatch record to every attempt. Once one
  // attempt has been started, no later failure can prove that nothing was sent.
  const earlier = dispatch ? dispatch.attempts : 0;
  try {
    endpoint(url, { allowLoopback });
  } catch (error) {
    throw earlier === 0 ? markNotDispatched(error) : error;
  }
  if (dispatch) dispatch.attempts = earlier + 1;
  let response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(timeout),
    });
  } catch (error) {
    // Only failures that precede any connection are known not to have sent the request.
    if (earlier === 0 && CONNECT_FAILURES.has(error?.cause?.code)) throw markNotDispatched(error);
    throw error;
  }
  const bytes = await readBody(response.body, { maxBytes });
  return { status: response.status, headers: response.headers, body: bytes };
}
// RFC 9110 media type parameters can carry quoted values, but Content-Type is a single field value.
const mediaToken = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const quotedParameter =
  '"(?:[\\x09\\x20\\x21\\x23-\\x5b\\x5d-\\x7e\\x80-\\xff]|\\\\[\\x09\\x20-\\x7e\\x80-\\xff])*"';
// White space after a parameter belongs to that parameter only, so that there is one way to match.
const jsonMediaType = new RegExp(
  '^application/json[ \t]*(?:;[ \t]*(?:' +
    mediaToken +
    '=(?:' +
    mediaToken +
    '|' +
    quotedParameter +
    ')[ \t]*)?)*$',
  'i',
);
export const isJSONMediaType = (value) => typeof value === 'string' && jsonMediaType.test(value);

export async function requestJSON(url, options = {}) {
  const r = await requestBytes(url, options);
  requireThat(r.status >= 200 && r.status < 300, 'HTTP_' + r.status);
  requireThat(
    (r.headers.get('content-type') ?? '').split(';')[0] === 'application/json',
    'HTTP_MEDIA_TYPE',
  );
  return decodeJSON(r.body);
}
export const postJSON = (url, value, options = {}) =>
  requestJSON(url, {
    ...options,
    method: 'POST',
    headers: { ...options.headers, 'content-type': 'application/json' },
    body: JSON.stringify(value),
  });
export function sendJSON(response, status, value, headers = {}) {
  if (value === undefined) {
    response.writeHead(status, { 'cache-control': 'no-store', ...headers });
    return response.end();
  }
  const b = Buffer.from(JSON.stringify(value));
  response.writeHead(status, {
    'content-type': 'application/json',
    'cache-control': 'no-store',
    'content-length': b.length,
    ...headers,
  });
  response.end(b);
}
