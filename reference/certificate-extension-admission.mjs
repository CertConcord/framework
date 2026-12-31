import { isUtf8 } from 'node:buffer';
import registry from './registry.json' with { type: 'json' };
import { ALG, decodeCBOR, D, equal, intValue, oidText, parseDER, requireThat } from './core.mjs';
import { authorizations, number, readAttestationDER, typed } from './attestation-der.mjs';
import { noRevocationFault } from './no-revocation.mjs';
import { isStatusListURI } from './status-uri.mjs';
import {
  directoryString, generalName, generalNames, locationName, nameConstraints, policyConstraints, policyMappings,
  readAccessDescriptions, readCertificatePolicies, readDistributionPoints,
} from './certificate-extension-syntax.mjs';

const syntax = 'CERTIFICATE_EXTENSION_SYNTAX',
  role = 'CERTIFICATE_EXTENSION_ROLE',
  criticality = 'CERTIFICATE_EXTENSION_CRITICAL',
  identifiers = Object.fromEntries(registry.entries.map(({ name, oid }) => [name, oid]));

const parsed = (check) => (value) => check(parseDER(value));
const octets = (length) => parsed((node) => node.tag === 4 && node.value.length === length);
const listOfNames = parsed((node) => node.tag === 0x30 && generalNames(node.children));
// RFC 5280 section 4.2.1.13: one of the points covers every reason.
const points = (value, { issuer }) =>
  readDistributionPoints(value, syntax, { issuer, checkName: locationName }).everyReason;
const access = (checkName) => (value) => readAccessDescriptions(value, syntax, checkName)
  .every((entry) => Boolean(oidText(entry.children[0])));
const attributes = (node) => node.tag === 0x30 && node.children.length > 0 &&
  node.children.every((entry) => entry.tag === 0x30 && entry.children.length === 2 &&
    Boolean(oidText(entry.children[0])) && entry.children[1].tag === 0x31 &&
    entry.children[1].children.length > 0);

function displayText(node) {
  if (!node || !node.value.length) return false;
  if (node.tag === 0x16 || node.tag === 0x1a)
    return node.value.length <= 200 && node.value.every((byte) =>
      node.tag === 0x16 ? byte < 128 : byte >= 32 && byte < 127);
  if (![0x0c, 0x1e].includes(node.tag) || !directoryString({ children: [node] })) return false;
  return node.tag === 0x1e ? node.value.length <= 400 :
    Array.from(node.value.toString('utf8')).length <= 200;
}

// RFC 6818 section 3 excludes IA5String here.
const explicitText = (node) => displayText(node) && node.tag !== 0x16;

function userNotice(node) {
  if (node.tag !== 0x30 || node.children.length > 2) return false;
  const [first, second] = node.children;
  if (first?.tag !== 0x30) return !second && (!first || explicitText(first));
  if (first.children.length !== 2) return false;
  const [organization, numbers] = first.children;
  return displayText(organization) && numbers.tag === 0x30 &&
    numbers.children.every((number) => number.tag === 2) && (!second || explicitText(second));
}

function policies(value) {
  return readCertificatePolicies(value, syntax).every(({ children: [policy, qualifiers] }) =>
    !qualifiers || qualifiers.children.every(({ children: [id, qualifier] }) => {
      switch (oidText(id)) {
        case '1.3.6.1.5.5.7.2.1':
          return qualifier.tag === 0x16 && isStatusListURI(qualifier.value.toString('latin1'));
        case '1.3.6.1.5.5.7.2.2': return userNotice(qualifier);
        default: return oidText(policy) !== '2.5.29.32.0'; // RFC 5280 section 4.2.1.4
      }
    }));
}

function assurance(value, { profileID }) {
  const node = parseDER(value);
  if (node.tag !== 4) return false;
  const record = decodeCBOR(node.value);
  const assessment = record?.[3];
  const passkey = profileID === 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1';
  return assessment && ['KAL1', 'KAL2', 'KAL3'].includes(assessment.level) &&
    typeof assessment.custody === 'string' &&
    Object.keys(assessment).length === (passkey ? 3 : 2) &&
    (passkey ? assessment.fixedFlags === 5 : !Object.hasOwn(assessment, 'fixedFlags')) &&
    equal(node.value, D('KeyAssurance', assessment));
}

function android(value) {
  const { children } = typed(readAttestationDER(value), 16);
  if (children.length !== 8) return false;
  for (let i = 0; i < 4; i++) number(children[i], i % 2 ? 10 : 2);
  for (const entry of children.slice(4, 6)) if (typed(entry, 4).constructed) return false;
  for (const entry of children.slice(6)) authorizations(entry);
  return true;
}

const utf8 = (value) => value.length > 0 && isUtf8(value);
function mtcCA(value, { publicKey }) {
  const node = parseDER(value);
  if (node.tag !== 0x30 || node.children.length !== 3) return false;
  const [algorithm, lower, upper] = node.children;
  const type = publicKey.asymmetricKeyType;
  return ['ml-dsa-65', 'ml-dsa-87'].includes(type) && algorithm.tag === 0x30 &&
    algorithm.children.length === 1 && oidText(algorithm.children[0]) === ALG[type].oid &&
    lower.tag === 2 && upper.tag === 2 && intValue(lower) >= (1n << 48n) &&
    intValue(upper) < (1n << 64n) && intValue(lower) <= intValue(upper);
}
const rules = new Map([
  ['2.5.29.9', { critical: false, check: parsed(attributes) }],
  ['2.5.29.17', { check: listOfNames }],
  ['2.5.29.18', { check: listOfNames }],
  ['2.5.29.30', { ca: true, critical: true, check: parsed(nameConstraints) }],
  ['2.5.29.31', { check: points }],
  ['2.5.29.32', { check: policies }],
  ['2.5.29.33', { ca: true, check: parsed(policyMappings) }],
  ['2.5.29.36', { ca: true, critical: true, check: parsed(policyConstraints) }],
  ['2.5.29.37', { check: parsed((node) => node.tag === 0x30 && node.children.length > 0 &&
    node.children.every((entry) => Boolean(oidText(entry)))) }],
  ['2.5.29.46', { critical: false, check: points }],
  ['2.5.29.54', { ca: true, critical: true, check: parsed((node) => node.tag === 2 && intValue(node) >= 0n) }],
  ['2.5.29.56', { ca: false, critical: false,
    check: parsed((node) => node.tag === 5 && node.value.length === 0) }],
  ['1.3.6.1.5.5.7.1.1', { critical: false, check: access(locationName) }],
  ['1.3.6.1.5.5.7.1.11', { critical: false, check: access(generalName) }],
  [identifiers['id-pe-certconcordAuthorizationID'], { ca: false, critical: false, check: octets(64) }],
  [identifiers['id-pe-certconcordKeyAssurance'], { ca: false, critical: false, check: assurance }],
  [identifiers['id-pe-certconcordPasskeyBinding'], { ca: false, critical: true,
    profile: 'CERTCONCORD-PERSON-PASSKEY-SIGN-v1', check: octets(64) }],
  ['1.3.6.1.4.1.45724.1.1.4', { ca: false, critical: false, check: octets(16) }],
  ['1.2.840.113635.100.8.11.1', { ca: false, check: (value) => value.length === 32 }],
  ['1.2.840.113635.100.8.9.1', { check: utf8 }],
  ['1.2.840.113635.100.8.9.2', { check: utf8 }],
  ['1.3.6.1.4.1.11129.2.1.17', { ca: false, check: android }],
  ['1.3.6.1.5.5.7.1.38', { ca: true, critical: true, check: mtcCA }],
]);
const wrongRole = new Set([
  ...[20, 21, 23, 24, 27, 28, 29, 44, 45, 58, 59, 63].map((n) => '2.5.29.' + n),
  '1.3.6.1.5.5.7.25.3',
]);

export function checkIssuedExtensions(entries, { ca = false, profileID, publicKey, issuer }) {
  const extensions = new Map();
  for (const entry of entries) {
    const [idNode] = entry.children;
    const id = oidText(idNode);
    const critical = entry.children.length === 3;
    const value = entry.children.at(-1).value;
    if (id === '2.5.29.35') continue; // The issuer binding checks AKI.
    requireThat(entry.tag === 0x30 && [2, 3].includes(entry.children.length) &&
      entry.children.at(-1).tag === 4, syntax);
    requireThat(!critical || equal(entry.children[1].raw, Buffer.from([1, 1, 255])), criticality);
    extensions.set(id, { critical, value });
    requireThat(!wrongRole.has(id), role);
    const rule = rules.get(id);
    if (!rule) continue;
    requireThat((rule.ca === undefined || rule.ca === Boolean(ca)) &&
      (!rule.profile || rule.profile === profileID), role);
    requireThat(rule.critical === undefined || rule.critical === critical, criticality);
    let valid;
    try {
      valid = rule.check(value, { profileID, publicKey, issuer });
    } catch {
      valid = false;
    }
    requireThat(valid, syntax);
  }
  requireThat(!noRevocationFault(extensions, 'ISSUED'), role);
}
