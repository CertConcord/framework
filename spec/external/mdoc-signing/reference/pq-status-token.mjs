import { insist, object, evaluateStatusToken, statusListIndex, statusListValue } from './pq-status-list.mjs';

const MAX_TOKEN_CHARS = 2 * 1024 * 1024;

function base64url(value) {
  insist(typeof value === 'string' && /^[A-Za-z0-9_-]*$/.test(value));
  const bytes = Buffer.from(value, 'base64url');
  insist(bytes.toString('base64url') === value);
  return bytes;
}

// Only zero survives every decimal shift. For other coefficients, count the trailing zeros.
function exactInteger(whole, fraction = '', exponent = '0') {
  const digits = whole + fraction;
  let end = digits.length;
  while (end > 0 && digits[end - 1] === '0') end--;
  // The comparison bound is at most the input size. An exponent too large for an exact double is farther away.
  return end === 0 || Number(exponent) >= fraction.length - (digits.length - end);
}

// JSON.parse keeps the last duplicate member. A signed token must not let one
// participant interpret a different member from the one selected here.
function uniqueJson(bytes, exactStatusNumbers = false) {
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
    const literal = /^(?:true|false|null|-?(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?)/.exec(source.slice(at));
    insist(literal);
    const [token, whole, fraction, exponent] = literal;
    at += token.length;
    const parsed = JSON.parse(token);
    if (exactStatusNumbers === true && Number.isInteger(parsed) && (fraction !== undefined || exponent !== undefined))
      insist(exactInteger(whole, fraction, exponent));
    return parsed;
  }
  const result = value(0);
  space();
  insist(at === source.length);
  return result;
}

// Shared strict parsing for the explicitly selected historical status JWS verifier, which reads numbers as before.
export { base64url, uniqueJson };

const statusJson = bytes => uniqueJson(bytes, true);

function readToken(evidence) {
  const parts = evidence.split('.');
  insist(parts.length === 3);
  const header = statusJson(base64url(parts[0]));
  insist(object(header) && typeof header.alg === 'string' && header.typ === 'statuslist+jwt' &&
    !Object.hasOwn(header, 'crit') && !Object.hasOwn(header, 'b64'));
  return { parts, algorithm: header.alg };
}

const jwtFormat = {
  admit(evidence) {
    insist(typeof evidence === 'string' && evidence.length <= MAX_TOKEN_CHARS);
    return evidence;
  },
  open(evidence, verified, selected) {
    const { parts, algorithm } = readToken(evidence);
    insist(algorithm === selected.name);
    verified(Buffer.from(parts[0] + '.' + parts[1]), base64url(parts[2]));
    return statusJson(base64url(parts[1]));
  },
  algorithm: evidence => readToken(evidence).algorithm,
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
