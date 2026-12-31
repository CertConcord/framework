import { DPOP_ALGORITHMS } from './jose.mjs';
import { isDPoPProofError, isDPoPResource, isDPoPStorageError } from './dpop.mjs';
import { isUtf8 } from 'node:buffer';
import { readBody, sendJSON } from './transport.mjs';
import { decodeJSON } from './json.mjs';
import { requireThat } from './core.mjs';

// The token and PAR endpoints take application/x-www-form-urlencoded only (RFC 6749 section
// 3.2, RFC 9126 section 2.1); formOnly refuses a JSON body there.
export async function requestParameters(req, { formOnly = false } = {}) {
  const body = await readBody(req),
    type = req.headers['content-type']?.split(';')[0].trim().toLowerCase();
  if (type === 'application/json' && !formOnly) return decodeJSON(body);
  requireThat(type === 'application/x-www-form-urlencoded', 'HTTP_MEDIA_TYPE');
  requireThat(isUtf8(body), 'HTTP_FORM_ENCODING');
  return uniqueParameters(body.toString('utf8'));
}
function uniqueParameters(text) {
  // URLSearchParams replaces escapes that are no UTF-8. A percent sign that begins no escape stands
  // for itself and is written as an escape, because beside other characters it could spoil them.
  text = text.replace(/%(?![0-9a-f]{2})/gi, '%25');
  try {
    decodeURIComponent(text);
  } catch {
    requireThat(false, 'HTTP_FORM_ENCODING');
  }
  const entries = [...new URLSearchParams(text)];
  requireThat(new Set(entries.map(([k]) => k)).size === entries.length, 'HTTP_DUPLICATE_PARAMETER');
  return Object.fromEntries(entries);
}
function sendBytes(res, body, type, cacheControl = 'no-store', status = 200, headers = {}) {
  const bytes = Buffer.from(body);
  res.writeHead(status, {
    'content-type': type,
    'content-length': bytes.length,
    'cache-control': cacheControl,
    ...headers,
  });
  res.end(bytes);
}

// PostgreSQL refuses a value with the classes 22 and 54, for example a text with a NUL or a key that
// is too long. The values that a request stores as they are come from the peer.
const refusedValue = /^POSTGRES_(22|54)/;
const storageFault =
  /^(ERR_SQLITE|ERR_INVALID_STATE$|POSTGRES_|JOURNAL_(UNAVAILABLE|OUTCOME_UNKNOWN)$)/;
const dpopChallenge = (error) => ({
  'www-authenticate': `DPoP error="${error}", algs="${DPOP_ALGORITHMS.join(' ')}"`,
});

// The request is complete by now, so a nonce that cannot be stored is left out. The peer then gets
// one with the next challenge.
function nextNonce(issuer) {
  if (!issuer.enforceDPoPNonce) return {};
  try {
    return { 'dpop-nonce': issuer.dpopNonce() };
  } catch {
    return {};
  }
}

// The host application supplies authenticated subject/session decisions. This handler never infers them from request parameters.
export function createProtocolHandler({
  issuer,
  verifier,
  approveAuthorization,
  sessionForRequest,
}) {
  const issuerPath = new URL(issuer.issuer).pathname.replace(/\/$/, ''),
    vpPath = verifier && new URL(verifier.baseURL).pathname.replace(/\/$/, '');
  return async (req, res) => {
    let dpopEndpoint;
    try {
      const u = new URL(req.url, issuer.issuer),
        path = u.pathname;
      if (req.method === 'GET' && path === '/.well-known/openid-credential-issuer' + issuerPath)
        return sendJSON(res, 200, {
          ...issuer.metadata(),
          signed_metadata: issuer.signedMetadata(),
        });
      if (req.method === 'GET' && path === '/.well-known/oauth-authorization-server' + issuerPath)
        return sendJSON(res, 200, issuer.authorizationMetadata());
      // /status/<n> delivers the issuer's list n under this path, whatever URI the list has.
      const list =
        req.method === 'GET' &&
        path.startsWith(issuerPath + '/status/') &&
        /^[1-9][0-9]{0,15}$/.exec(path.slice((issuerPath + '/status/').length));
      if (list) {
        const uri = issuer.status.uris()[Number(list[0]) - 1];
        if (uri !== undefined) {
          const { token, maxAge } = issuer.status.published(uri, {
            refresh: /(?:^|,)\s*no-cache\s*(?:,|$)/i.test(req.headers['cache-control'] ?? ''),
          });
          return sendBytes(
            res,
            token,
            'application/statuslist+jwt',
            'public, max-age=' + maxAge,
          );
        }
      }
      if (req.method === 'GET' && path === issuerPath + '/authorize') {
        const params = uniqueParameters(u.search);
        requireThat(typeof approveAuthorization === 'function', 'AUTHORIZATION_UI_REQUIRED');
        const decision = await approveAuthorization(req, params),
          r = issuer.authorize(params, decision),
          redirect = new URL(r.redirect_uri);
        for (const k of ['code', 'state', 'iss']) redirect.searchParams.set(k, r[k]);
        res.writeHead(302, { location: redirect.href, 'cache-control': 'no-store' });
        return res.end();
      }
      if (req.method === 'POST' && path === issuerPath + '/nonce')
        return sendJSON(res, 200, issuer.nonce());
      for (const name of ['par', 'token', 'credential', 'deferred', 'notification'])
        if (req.method === 'POST' && path === issuerPath + '/' + name) {
          let deferred = false;
          dpopEndpoint = name;
          const params = await requestParameters(req, {
              formOnly: name === 'par' || name === 'token',
            }),
            out = name === 'credential'
              ? issuer.credential(params, req.headers, { onDeferred: () => { deferred = true; } })
              : issuer[name](params, req.headers),
            headers = nextNonce(issuer),
            status = deferred || (name === 'credential' && typeof out?.transaction_id === 'string')
              ? 202 : name === 'par' ? 201 : 200;
          if (typeof out === 'string') return sendBytes(res, out, 'application/jwt', 'no-store', status, headers);
          return sendJSON(res, status, out, headers);
        }
      if (verifier && req.method === 'GET' && path.startsWith(vpPath + '/request/')) {
        const id = path.slice((vpPath + '/request/').length),
          row = verifier.journal.get('vp', id);
        requireThat(row?.value.status === 'REQUESTED', 'VP_STATE');
        return sendBytes(res, verifier.signedRequest(id), 'application/oauth-authz-req+jwt');
      }
      if (verifier && req.method === 'GET' && path.startsWith(vpPath + '/complete/')) {
        const sessionID = await sessionForRequest?.(req);
        requireThat(sessionID, 'VP_SESSION');
        verifier.complete(path.slice((vpPath + '/complete/').length), {
          sessionID,
          responseCode: uniqueParameters(u.search).response_code ?? null,
        });
        return sendJSON(res, 200, { status: 'COMPLETED' });
      }
      if (verifier && req.method === 'POST' && path.startsWith(vpPath + '/response/')) {
        const id = path.slice((vpPath + '/response/').length),
          p = await requestParameters(req),
          row = verifier.journal.get('vp', id),
          mode = row?.value.request.response_mode;
        requireThat(row, 'VP_STATE');
        const sessionID = mode === 'dc_api.jwt' ? await sessionForRequest?.(req) : undefined;
        requireThat(mode !== 'dc_api.jwt' || sessionID, 'VP_SESSION');
        return sendJSON(res, 200, await verifier.response(id, p.response, { sessionID, mode }));
      }
      sendJSON(res, 404, { error: 'not_found' });
    } catch (e) {
      const reason = e?.code ?? '';
      if (!refusedValue.test(reason) && (isDPoPStorageError(e) || storageFault.test(reason)))
        return sendJSON(res, 500, { error: 'server_error' });
      const resource = isDPoPResource('/' + dpopEndpoint);
      const code = (resource || dpopEndpoint === 'token') && isDPoPProofError(e)
        ? 'invalid_dpop_proof' : e.oauthError ?? e.code ?? e.message;
      if (code === 'use_dpop_nonce') {
        let nonce;
        try { nonce = issuer.dpopNonce(); }
        catch { return sendJSON(res, 500, { error: 'server_error' }); }
        return sendJSON(res, resource ? 401 : 400, { error: code }, {
          'dpop-nonce': nonce,
          ...(resource ? dpopChallenge(code) : {}),
        });
      }
      if (resource && (code === 'invalid_dpop_proof' ||
          (code === 'invalid_token' && req.headers.authorization !== undefined)))
        return sendJSON(res, 401, { error: code }, dpopChallenge(code));
      sendJSON(res, 400, { error: /^[A-Za-z0-9_]+$/.test(code) ? code : 'invalid_request' });
    }
  };
}
