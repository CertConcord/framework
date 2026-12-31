import { requireThat } from './core.mjs';

const proofErrors = new WeakSet(), storageErrors = new WeakSet();

export function dpopInput(check) {
  try { return check(); }
  catch (error) {
    if (error && typeof error === 'object') proofErrors.add(error);
    throw error;
  }
}
export function dpopStorage(operation) {
  try { return operation(); }
  catch (error) {
    if (error && typeof error === 'object') storageErrors.add(error);
    throw error;
  }
}
export const isDPoPProofError = (error) => proofErrors.has(error);
export const isDPoPStorageError = (error) => storageErrors.has(error);

export function normalizeDPoPURI(value) {
  requireThat(typeof value === 'string' && /^https?:\/\//i.test(value) &&
    !/[^!-~]|[<>"^{}|\\`]|%(?![0-9a-f]{2})/i.test(value), 'DPOP_BINDING');
  const normalized = value.replace(/%([0-9a-f]{2})/gi, (escape, hex) => {
    const character = String.fromCharCode(parseInt(hex, 16));
    return /[A-Za-z0-9._~-]/.test(character) ? character : escape.toUpperCase();
  });
  const authority = normalized.slice(normalized.indexOf('//') + 2).split(/[/?#]/, 1)[0];
  requireThat(authority && !authority.includes('@'), 'DPOP_BINDING');
  let url;
  try {
    url = new URL(normalized);
  } catch {
    requireThat(false, 'DPOP_BINDING');
  }
  // WHATWG URL also rewrites nonstandard IPv4 spellings and escaped host names.
  requireThat(authority.startsWith('[') || authority.split(':', 1)[0].toLowerCase() === url.hostname,
    'DPOP_BINDING');
  url.search = '';
  url.hash = '';
  return url.href;
}

export function dpopAccessToken(value) {
  return typeof value === 'string' ? /^DPoP +([A-Za-z0-9_-]+)$/i.exec(value)?.[1] : undefined;
}

export function isDPoPResource(path) {
  return ['/credential', '/deferred', '/notification'].includes(path);
}

export function responseDPoPNonce(headers) {
  // Several header fields arrive joined by a comma and a space, and a space is no nonce character.
  const value = headers.get('dpop-nonce');
  return value && /^[\x21\x23-\x5b\x5d-\x7e]+$/.test(value) ? value : undefined;
}

const token = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const parameter = new RegExp('^(' + token + ')[ \t]*=[ \t]*(' +
  token + '|"((?:[^"\\\\\r\n]|\\\\[^\r\n])*)")$');
const scheme = new RegExp('^(' + token + ')(?: +(.+))?$');

export function requestsDPoPNonce(value) {
  if (!value) return false;
  // A comma inside a quoted parameter is not a challenge or parameter separator.
  const parts = [];
  let start = 0, quoted = false;
  for (let i = 0; i < value.length; i++) {
    if (quoted && value[i] === '\\') i++;
    else if (value[i] === '"') quoted = !quoted;
    else if (!quoted && value[i] === ',') {
      parts.push(value.slice(start, i));
      start = i + 1;
    }
  }
  if (quoted) return false;
  parts.push(value.slice(start));

  let error, valid = false;
  const names = new Set();
  const matches = () => valid && error === 'use_dpop_nonce';
  const record = (match) => {
    if (!match) { valid = false; return; }
    const name = match[1].toLowerCase();
    if (names.has(name)) valid = false;
    names.add(name);
    if (name === 'error')
      error = match[3] === undefined ? match[2] : match[3].replace(/\\(.)/g, '$1');
  };
  for (const part of parts) {
    const text = part.trim();
    if (!text) continue;
    const param = parameter.exec(text);
    if (param) { record(param); continue; }
    const next = scheme.exec(text);
    if (!next) { valid = false; continue; }
    if (matches()) return true;
    valid = next[1].toLowerCase() === 'dpop';
    names.clear();
    error = undefined;
    if (next[2]) record(parameter.exec(next[2]));
  }
  return matches();
}
