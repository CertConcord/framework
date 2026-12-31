import { isIP } from 'node:net';
import { der, equal, intValue, oidText, parseDER, ProtocolError, requireThat } from './core.mjs';
import { isStatusListURI } from './status-uri.mjs';

export function readCertificatePolicies(value, code) {
  const policies = parseDER(value);
  requireThat(policies.tag === 0x30 && policies.children?.length > 0,
    code);
  const seen = new Set();
  for (const policy of policies.children) {
    const fields = policy.children;
    requireThat(policy.tag === 0x30 && [1, 2].includes(fields?.length) &&
      fields[0].tag === 6, code);
    const policyID = oidText(fields[0]);
    requireThat(!seen.has(policyID), code);
    seen.add(policyID);
    if (fields.length === 2) {
      const qualifiers = fields[1];
      requireThat(qualifiers.tag === 0x30 && qualifiers.children?.length > 0 &&
        qualifiers.children.every((entry) => entry.tag === 0x30 &&
          entry.children?.length === 2 && entry.children[0].tag === 6),
      code);
      for (const entry of qualifiers.children) oidText(entry.children[0]);
    }
  }
  return policies.children;
}

export const generalNameTags = new Set([0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88]);
const sequence = (node) => node.tag === 0x30 && node.children.length > 0;
/** A nonempty distinguished name whose attributes have an OID and any value. */
export function distinguishedName(node) {
  try {
    return node.children.length > 0 && anyName(node);
  } catch {
    return false;
  }
}
const ascii = (node) => node.value.length > 0 && node.value.every((byte) => byte < 128);
const explicit = (node, tag) => node?.tag === tag && node.children.length === 1;
const rdn = (node) => node.children?.length > 0 && node.children.every((entry) =>
  entry.tag === 0x30 && entry.children.length === 2 && Boolean(oidText(entry.children[0])));
const anyName = (node) => node.tag === 0x30 && node.children.every((part) => part.tag === 0x31 && rdn(part));

const printable = /^[A-Za-z0-9 '()+,\-./:=?]*$/;
const numeric = /^[0-9 ]*$/;
const sized = (node, from, to, alphabet = printable) =>
  node.value.length >= from && node.value.length <= to && alphabet.test(node.value.toString('latin1'));
const stringChoice = (node, numericMin, numericMax, printableMin, printableMax) =>
  node?.tag === 18 ? sized(node, numericMin, numericMax, numeric) :
    node?.tag === 19 && sized(node, printableMin, printableMax);

const addressAttributes = new Map([
  [0x61, (node) => node.children.length === 1 && stringChoice(node.children[0], 3, 3, 2, 2)],
  [0x62, (node) => node.children.length === 1 && stringChoice(node.children[0], 0, 16, 0, 16)],
  [0x80, (node) => sized(node, 1, 16, numeric)],
  [0x81, (node) => sized(node, 1, 24)],
  [0xa2, (node) => node.children.length === 1 && stringChoice(node.children[0], 1, 16, 1, 16)],
  [0x83, (node) => sized(node, 1, 64)],
  [0x84, (node) => sized(node, 1, 32, numeric)],
  [0xa5, (node) => node.children[0]?.tag === 0x80 && node.children.every((name, i) =>
    name.tag >= 0x80 && name.tag <= 0x83 && (!i || name.tag > node.children[i - 1].tag) &&
    sized(name, 1, [40, 16, 5, 3][name.tag - 0x80]))],
  [0xa6, (node) => node.children.length >= 1 && node.children.length <= 4 &&
    node.children.every((part) => part.tag === 19 && sized(part, 1, 32))],
]);

function orAddress(node) {
  const [builtIn, ...optional] = node.children;
  if (builtIn?.tag !== 0x30 || optional.length > 2) return false;
  const order = [...addressAttributes.keys()];
  if (!builtIn.children.every((part, i) =>
    (!i || order.indexOf(part.tag) > order.indexOf(builtIn.children[i - 1].tag)) &&
    addressAttributes.get(part.tag)?.(part))) return false;
  if (optional[0]?.tag === 0x30) {
    const { children } = optional.shift();
    if (children.length < 1 || children.length > 4 || !children.every((item) =>
      item.tag === 0x30 && item.children.length === 2 && item.children.every((part, i) =>
        part.tag === 19 && sized(part, 1, i === 0 ? 8 : 128)))) return false;
  }
  if (!optional.length) return true;
  const [extensions] = optional;
  return optional.length === 1 && extensions.tag === 0x31 && extensions.children.length >= 1 &&
    extensions.children.length <= 256 && extensions.children.every((entry) =>
      entry.tag === 0x30 && entry.children.length === 2 && entry.children[0].tag === 0x80 &&
      implicitNonnegative(entry.children[0].value) &&
      intValue({ tag: 2, value: entry.children[0].value }) <= 256n && explicit(entry.children[1], 0xa1));
}

const label = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',
  host = `(?=.{1,253}$)${label}(?:\\.${label})*`,
  word = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+",
  hostName = new RegExp(`^(?:\\*\\.)?${host}$`),
  plainHost = new RegExp(`^${host}$`),
  subtreeName = new RegExp(`^\\.?${host}$`),
  mailbox = new RegExp(`^(?:${word}(?:\\.${word})*|"(?:[ !#-\\[\\]-~]|\\\\[ -~])*")@(?:${host}|\\[(?<literal>[!-Z^-~]+)\\])$`);

// RFC 5321 section 4.1.3; no other tag than IPv6 is registered.
function isMailbox(text) {
  const match = mailbox.exec(text), literal = match?.groups.literal;
  return Boolean(match) && (literal === undefined || isIP(literal) === 4 ||
    (/^IPv6:/i.test(literal) && isIP(literal.slice(5)) === 6));
}
// RFC 5280 section 4.2.1.6: a URI with an authority has a domain name or an address as host.
function isNameURI(text) {
  if (!isStatusListURI(text) || text.indexOf(':') === text.length - 1) return false;
  const authority = /^[^:]+:\/\/(?:[^/?#@]*@)?(\[[^\]]+\]|[^:/?#]*)/.exec(text);
  return !authority || authority[1].startsWith('[') || isIP(authority[1]) === 4 ||
    (plainHost.test(authority[1]) && !/^[0-9.]+$/.test(authority[1]));
}
const isMask = (octets) => /^1*0*$/.test([...octets].map((n) => n.toString(2).padStart(8, '0')).join(''));

export function generalName(node, subtree = false) {
  switch (node.tag) {
    case 0xa0:
      return node.children.length === 2 && Boolean(oidText(node.children[0])) &&
        explicit(node.children[1], 0xa0);
    case 0x81: case 0x82: case 0x86: {
      // An empty dNSName constraint covers every DNS name (RFC 5280 section 4.2.1.10).
      if (subtree && node.tag === 0x82 && node.value.length === 0) return true;
      if (!ascii(node)) return false;
      const text = node.value.toString('latin1');
      // A constraint names a host or a domain, and for mail also one mailbox.
      if (subtree) return subtreeName.test(text) || (node.tag === 0x81 && isMailbox(text));
      return node.tag === 0x81 ? isMailbox(text) : node.tag === 0x82 ? hostName.test(text) : isNameURI(text);
    }
    case 0xa3:
      return orAddress(node);
    case 0xa4:
      return explicit(node, 0xa4) && anyName(node.children[0]) &&
        (subtree || node.children[0].children.length > 0);
    case 0xa5: {
      const parts = node.children;
      return (parts.length === 1 || (parts.length === 2 && explicit(parts[0], 0xa0))) &&
        explicit(parts.at(-1), 0xa1) &&
        parts.every((part) => directoryString(part, true));
    }
    case 0x87:
      return subtree ? [8, 32].includes(node.value.length) && isMask(node.value.subarray(node.value.length / 2)) :
        [4, 16].includes(node.value.length);
    case 0x88:
      return Boolean(oidText({ tag: 6, value: node.value }));
    default:
      return false;
  }
}

// RFC 5280 sections 4.2.1.13 and 4.2.2.1: an ldap URI can leave out the host, and names an entry
// and one attribute.
export function locationName(node) {
  if (node.tag !== 0x86 || !ascii(node)) return generalName(node);
  const text = node.value.toString('latin1');
  if (!/^ldaps?:/i.test(text)) return generalName(node);
  return isStatusListURI(text) && /^ldaps?:\/\/[^/?#]*\/[^?#]+\?[^?#,]+(?:[?#]|$)/i.test(text) &&
    (/^ldaps?:\/\/\//i.test(text) || isNameURI(text));
}

export const generalNames = (nodes) => nodes?.length > 0 && nodes.every((node) => generalName(node));

export function readAccessDescriptions(value, code, checkName = (node) => generalNameTags.has(node.tag)) {
  const list = parseDER(value);
  requireThat(sequence(list) && list.children.every((entry) =>
    entry.tag === 0x30 && entry.children.length === 2 &&
    entry.children[0].tag === 6 && checkName(entry.children[1])), code);
  return list.children;
}

export function readDistributionPoints(value, code, { issuer, checkName } = {}) {
  const points = parseDER(value);
  let everyReason = false;
  const order = [0xa0, 0x81, 0xa2];
  requireThat(sequence(points), code);
  for (const point of points.children) {
    const fields = point.children;
    requireThat(sequence(point) &&
      fields.every((field, i) => order.includes(field.tag) &&
        (!i || order.indexOf(fields[i - 1].tag) < order.indexOf(field.tag))) &&
      fields.some((field) => field.tag !== 0x81), code);
    if (fields.every((field) => field.tag !== 0x81)) everyReason = true;
    for (const field of fields) {
      if (field.tag === 0xa0) {
        const name = field.children[0];
        requireThat(field.children.length === 1 &&
          ((name.tag === 0xa0 && name.children.length > 0 &&
            name.children.every((entry) => checkName ? checkName(entry) :
              generalNameTags.has(entry.tag) && entry.value.length > 0 &&
                (entry.tag !== 0x86 || ascii(entry)))) ||
            (name.tag === 0xa1 && name.children.length > 0 && (!checkName || rdn(name)))), code);
      } else if (field.tag === 0x81) {
        const bits = field.value, unused = bits[0];
        requireThat(bits.length > 1 && unused <= 7 &&
          (bits.at(-1) & ((1 << unused) - 1)) === 0 && (bits[1] & 0x80) === 0, code);
        // DER leaves out the trailing zero bits of a named bit list, which here has nine bits.
        if (checkName)
          requireThat((bits.at(-1) & (1 << unused)) !== 0 &&
            (bits.length === 2 || (bits.length === 3 && unused === 7)), code);
        if (bits.length === 3 && bits[1] === 0x7f) everyReason = true;
      } else {
        requireThat(field.children.length > 0, code);
        if (checkName)
          requireThat(field.children.every((entry) => entry.tag === 0xa4 && checkName(entry)) &&
            (field.children.length === 1 || fields[0].children[0]?.tag !== 0xa1), code);
        if (issuer)
          for (const name of field.children)
            if (name.tag === 0xa4 && name.children.length === 1)
              requireThat(!equal(name.children[0].raw, issuer), code);
      }
    }
  }
  return { everyReason };
}

const nonnegative = (node) => node.tag === 2 && intValue(node) >= 0n;
const implicitNonnegative = (value) => nonnegative(parseDER(der(2, value)));

export function policyConstraints(node) {
  return sequence(node) && node.children.every((field, i) =>
    [0x80, 0x81].includes(field.tag) && (!i || field.tag > node.children[i - 1].tag) &&
    implicitNonnegative(field.value));
}

export function nameConstraints(node) {
  return sequence(node) && node.children.every((part, i) =>
    [0xa0, 0xa1].includes(part.tag) && (!i || part.tag > node.children[i - 1].tag) &&
    part.children.length > 0 && part.children.every((subtree) => sequence(subtree) &&
      subtree.children.length === 1 && generalName(subtree.children[0], true)));
}

export function policyMappings(node) {
  return sequence(node) && node.children.every((entry) =>
    entry.tag === 0x30 && entry.children.length === 2 &&
    entry.children.every((id) => oidText(id) !== '2.5.29.32.0'));
}

export const DIRECTORY_STRING_TAGS = new Set([0x0c, 0x13, 0x14, 0x1c, 0x1e]);
export function directoryString(wrapper, allowTeletex = false) {
  const node = wrapper.children?.length === 1 ? wrapper.children[0] : null;
  if (!node || !DIRECTORY_STRING_TAGS.has(node.tag) || !node.value.length) return false;
  if (node.tag === 0x13)
    return /^[A-Za-z0-9 '()+,\-./:=?]+$/.test(node.value.toString('latin1'));
  if (node.tag === 0x0c) {
    try { new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(node.value); }
    catch { return false; }
    return true;
  }
  if (node.tag === 0x1e) {
    if (node.value.length % 2 !== 0) return false;
    for (let i = 0; i < node.value.length; i += 2) {
      const cp = node.value.readUInt16BE(i);
      if (cp >= 0xd800 && cp <= 0xdfff) return false;
    }
    return true;
  }
  if (node.tag === 0x1c) {
    if (node.value.length % 4 !== 0) return false;
    for (let i = 0; i < node.value.length; i += 4) {
      const cp = node.value.readUInt32BE(i);
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    }
    return true;
  }
  if (allowTeletex) return true;
  throw new ProtocolError('CADES_CRL_GENERAL_NAME_UNSUPPORTED'); // TeletexString
}
