import { requireThat } from './core.mjs';

const fail = (condition, suffix) => requireThat(condition, 'KEY_ATTESTATION_' + suffix);

// Bounded DER reader for Android's EXPLICIT high-number authorization tags.
export function readAttestationDER(bytes) {
  fail(Buffer.isBuffer(bytes) && bytes.length <= 65536, 'DER_SIZE');
  let p = 0,
    count = 0;
  function read(end, depth) {
    fail(++count <= 4096 && depth <= 16 && p + 2 <= end, 'DER_LIMIT');
    const start = p,
      first = bytes[p++],
      cls = first >> 6,
      constructed = Boolean(first & 32);
    let tag = first & 31;
    if (tag === 31) {
      tag = 0;
      let n = 0,
        octet;
      do {
        fail(p < end && ++n <= 4, 'DER_TAG');
        octet = bytes[p++];
        fail(n !== 1 || (octet & 127) !== 0, 'DER_TAG');
        tag = tag * 128 + (octet & 127);
      } while (octet & 128);
      fail(tag >= 31, 'DER_TAG');
    }
    fail(p < end, 'DER_LENGTH');
    let len = bytes[p++];
    if (len & 128) {
      const n = len & 127;
      fail(n > 0 && n <= 3 && p + n <= end && bytes[p] !== 0, 'DER_LENGTH');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + bytes[p++];
      fail(len >= 128, 'DER_LENGTH');
    }
    const begin = p,
      stop = p + len;
    fail(stop <= end, 'DER_TRUNCATED');
    let children;
    if (constructed) {
      children = [];
      while (p < stop) children.push(read(stop, depth + 1));
    } else p = stop;
    const value = bytes.subarray(begin, stop);
    if (cls === 0 && [2, 10].includes(tag))
      fail(
        !constructed &&
          value.length > 0 &&
          !(value[0] & 128) &&
          !(value.length > 1 && value[0] === 0 && !(value[1] & 128)),
        'DER_INTEGER',
      );
    if (cls === 0 && tag === 17) {
      fail(constructed, 'DER_SET');
      for (let i = 1; i < children.length; i++)
        fail(Buffer.compare(children[i - 1].raw, children[i].raw) < 0, 'DER_SET');
    }
    return { cls, tag, constructed, value, children, raw: bytes.subarray(start, stop) };
  }
  const out = read(bytes.length, 0);
  fail(p === bytes.length, 'DER_TRAILING');
  return out;
}
export const typed = (node, tag) => {
  fail(node?.cls === 0 && node.tag === tag, 'FIELD');
  return node;
};
export const number = (node, tag = 2) => {
  const bytes = typed(node, tag).value;
  fail(bytes.length <= 7, 'INTEGER');
  const n = Number(BigInt('0x' + bytes.toString('hex')));
  fail(Number.isSafeInteger(n), 'INTEGER');
  return n;
};
export function authorizations(node) {
  typed(node, 16);
  const out = new Map();
  let previous = -1;
  for (const n of node.children) {
    fail(
      n.cls === 2 && n.constructed && n.children.length === 1 && n.tag > previous,
      'AUTHORIZATIONS',
    );
    previous = n.tag;
    out.set(n.tag, n.children[0]);
  }
  return out;
}
