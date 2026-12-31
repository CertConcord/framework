// Duplicate members are rejected before object construction, including escaped duplicates.
export function parseJSON(text, { maxBytes = 1048576, maxDepth = 32 } = {}) {
  if (typeof text !== 'string' || new TextEncoder().encode(text).length > maxBytes)
    throw Error('JSON_SIZE');
  let p = 0;
  const ws = () => {
    while (/[\x20\t\r\n]/.test(text[p] ?? '!')) p++;
  };
  function string() {
    const start = p++;
    while (p < text.length) {
      if (text[p] === '\\') {
        p += 2;
        continue;
      }
      if (text[p++] === '"') return JSON.parse(text.slice(start, p));
    }
    throw Error('JSON_STRING');
  }
  function value(depth) {
    if (depth > maxDepth) throw Error('JSON_DEPTH');
    ws();
    const ch = text[p];
    if (ch === '"') return string();
    if (ch === '{' || ch === '[') {
      p++;
      ws();
      const object = ch === '{',
        out = object ? Object.create(null) : [],
        end = object ? '}' : ']',
        keys = new Set();
      if (text[p] === end) {
        p++;
        return out;
      }
      while (p < text.length) {
        let key;
        if (object) {
          if (text[p] !== '"') throw Error('JSON_KEY');
          key = string();
          if (keys.has(key)) throw Error('JSON_DUPLICATE');
          keys.add(key);
          ws();
          if (text[p++] !== ':') throw Error('JSON_COLON');
        }
        const item = value(depth + 1);
        if (object) out[key] = item;
        else out.push(item);
        ws();
        if (text[p] === end) {
          p++;
          return out;
        }
        if (text[p++] !== ',') throw Error('JSON_SEPARATOR');
        ws();
      }
      throw Error('JSON_TRUNCATED');
    }
    for (const [word, v] of [
      ['true', true],
      ['false', false],
      ['null', null],
    ])
      if (text.startsWith(word, p)) {
        p += word.length;
        return v;
      }
    const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(p));
    if (!match) throw Error('JSON_VALUE');
    p += match[0].length;
    const n = Number(match[0]);
    if (!Number.isFinite(n)) throw Error('JSON_NUMBER');
    // An integer that binary64 does not have would become another integer. The text that a JSON
    // writer makes of a large number of binary64 is read as that number. A fraction is rounded.
    if (/^-?\d+$/.test(match[0]) && BigInt(match[0]) !== BigInt(n) && String(n) !== match[0])
      throw Error('JSON_NUMBER');
    return n;
  }
  const out = value(0);
  ws();
  if (p !== text.length) throw Error('JSON_TRAILING');
  return out;
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
/**
 * Parses JSON received as bytes. RFC 7515 section 5.2 and RFC 7519 section 7.2 require UTF-8, so
 * bytes that are not valid UTF-8 are refused and never replaced. A leading byte order mark stays in
 * the text and is refused as JSON.
 */
export function decodeJSON(bytes, options = {}) {
  if (bytes.length > (options.maxBytes ?? 1048576)) throw Error('JSON_SIZE');
  let text;
  try {
    text = utf8.decode(bytes);
  } catch {
    // The platform error carries its own code, which would replace the reason of the caller.
    throw Error('JSON_ENCODING');
  }
  return parseJSON(text, options);
}
