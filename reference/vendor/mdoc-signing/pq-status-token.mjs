import { insist, object, evaluateStatusToken, statusListIndex, statusListValue } from './pq-status-list.mjs';

const MAX_TOKEN_CHARS = 2 * 1024 * 1024;

function base64url(value) {
  insist(typeof value === 'string' && /^[A-Za-z0-9_-]*$/.test(value));
  const bytes = Buffer.from(value, 'base64url');
  insist(bytes.toString('base64url') === value);
  return bytes;
}

// JSON.parse keeps the last duplicate member. A signed token must not let one
// participant interpret a different member from the one selected here.
function uniqueJson(bytes) {
  // Keep a byte order mark, so that the grammar below refuses it.
  const source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  let at = 0;
  const space = () => { while (/[\t\n\r ]/.test(source[at] ?? '')) at++; };
  function string() {
    insist(source[at] === '"');
    const start = at++;
    while (at < source.length) {
      const c = source[at++];
      if (c === '"') return JSON.parse(source.slice(start, at));
      if (c === '\\') {
        insist(at < source.length);
        const escape = source[at++];
        insist('"\\/bfnrtu'.includes(escape));
        if (escape === 'u') {
          insist(/^[0-9a-fA-F]{4}$/.test(source.slice(at, at + 4)));
          at += 4;
        }
      } else insist(c.charCodeAt(0) >= 0x20);
    }
    throw new Error('Unterminated JSON string');
  }
  function value(depth) {
    insist(depth < 32);
    space();
    if (source[at] === '{') {
      at++;
      const result = Object.create(null), seen = new Set();
      space();
      if (source[at] === '}') { at++; return result; }
      while (true) {
        space();
        const key = string();
        insist(!seen.has(key));
        seen.add(key);
        space(); insist(source[at++] === ':');
        result[key] = value(depth + 1);
        space();
        const separator = source[at++];
        if (separator === '}') return result;
        insist(separator === ',');
      }
    }
    if (source[at] === '[') {
      at++;
      const result = [];
      space();
      if (source[at] === ']') { at++; return result; }
      while (true) {
        result.push(value(depth + 1));
        space();
        const separator = source[at++];
        if (separator === ']') return result;
        insist(separator === ',');
      }
    }
    if (source[at] === '"') return string();
    const literal = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(source.slice(at));
    insist(literal);
    at += literal[0].length;
    return JSON.parse(literal[0]);
  }
  const result = value(0);
  space();
  insist(at === source.length);
  return result;
}

// Shared strict parsing for the explicitly selected historical status JWS verifier.
export { base64url, uniqueJson };

const jwtFormat = {
  admit(evidence) {
    insist(typeof evidence === 'string' && evidence.length <= MAX_TOKEN_CHARS);
    return evidence;
  },
  open(evidence, verified, selected) {
    const parts = evidence.split('.');
    insist(parts.length === 3);
    const header = uniqueJson(base64url(parts[0]));
    insist(object(header) && header.alg === selected.name &&
      header.typ === 'statuslist+jwt' && !Object.hasOwn(header, 'crit') &&
      !Object.hasOwn(header, 'b64'));
    verified(Buffer.from(parts[0] + '.' + parts[1]), base64url(parts[2]));
    return uniqueJson(base64url(parts[1]));
  },
  entry: statusListIndex,
  statusTypes: true,
  value({ status_list: list }, index, widths) {
    insist(object(list) && widths.includes(list.bits));
    return statusListValue(base64url(list.lst), index, list.bits);
  },
};

// Verify one selected JWT status list token.
export function verifyPqStatusToken(request, options = {}) {
  return evaluateStatusToken(jwtFormat, request, options);
}
