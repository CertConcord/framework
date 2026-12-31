import {
  DIRECTORY_STRING_TAGS, directoryString, readAccessDescriptions, readCertificatePolicies,
  readDistributionPoints, generalNameTags as GENERAL_NAME_TAGS,
} from './certificate-extension-syntax.mjs';
import { isIP } from 'node:net';
import { domainToASCII, domainToUnicode } from 'node:url';
import {
  existenceProbe,
  isAgainstKey,
  isOrdinaryEnd,
  publicKeyIdentity,
} from './authority-history.mjs';
import {
  certificateFromDER,
  parseDER,
  oidText,
  intValue,
  equal,
  keyID,
  requireThat,
  ProtocolError,
} from './core.mjs';
import {
  certificateSignedBy,
  certificateValidity,
  parseCertificate,
  validateKeyUsage,
  generalizedTime,
} from './pki.mjs';
import { noRevocationFault } from './no-revocation.mjs';
import { checkSignature } from './signature-algorithms.mjs';
import { VerificationError } from './verification-result.mjs';
import { sameDistinguishedName } from './x509-name.mjs';

const ES256 = '1.2.840.10045.4.3.2';
const SHA256 = '2.16.840.1.101.3.4.2.1';
const TSA_EKU = '1.3.6.1.5.5.7.3.8';
const SMTP_UTF8_NAME = '1.3.6.1.5.5.7.8.9';
const CRL_DIRECTORY_NAME_OIDS = new Set([
  '2.5.4.3', '2.5.4.4', '2.5.4.7', '2.5.4.8', '2.5.4.9',
  '2.5.4.10', '2.5.4.11', '2.5.4.12', '2.5.4.41',
  '2.5.4.13', '2.5.4.15', '2.5.4.17', '2.5.4.18', '2.5.4.19',
  '2.5.4.42', '2.5.4.43', '2.5.4.44', '2.5.4.51', '2.5.4.65',
]);
const CRL_PRINTABLE_NAME_OIDS = new Set([
  '2.5.4.5', '2.5.4.6', '2.5.4.20', '2.5.4.27', '2.5.4.46',
]);
const CRL_IA5_NAME_OIDS = new Set([
  '0.9.2342.19200300.100.1.25', '1.2.840.113549.1.9.1',
]);
// RFC 5280 Appendix A.1 names and email; X.520 telephone; RFC 4519 DNS label.
// Appendix A.1 measures string bounds in characters, not DER octets.
const CRL_ATTRIBUTE_MAX_LENGTH = new Map([
  ['2.5.4.41', 32768], ['2.5.4.4', 32768],
  ['2.5.4.42', 32768], ['2.5.4.43', 32768], ['2.5.4.44', 32768],
  ['2.5.4.3', 64], ['2.5.4.7', 128], ['2.5.4.8', 128],
  ['2.5.4.10', 64], ['2.5.4.11', 64], ['2.5.4.12', 64],
  ['2.5.4.65', 128], ['2.5.4.5', 64], ['2.5.4.6', 2],
  ['2.5.4.20', 32], ['0.9.2342.19200300.100.1.25', 63],
  ['1.2.840.113549.1.9.1', 255],
]);
const outcome = (overall, reason, details = {}) => ({ overall, reason, ...details });
const instant = (value) => Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER;
const deadline = (value) => Number.isSafeInteger(value) && value > 0;
const unique = (values) => [
  ...new Map(values.map((raw) => [raw.toString('hex'), Buffer.from(raw)])).values(),
];
const classified = (error) =>
  outcome(
    error.overall ??
      (/UNSUPPORTED/.test(error.code)
        ? 'UNSUPPORTED'
        : /MISSING|REQUIRED|UNAVAILABLE|STALE|CONFLICT/.test(error.code)
          ? 'INDETERMINATE'
          : 'INVALID'),
    error.code ?? 'CADES_MATERIAL_MALFORMED',
  );

function extensions(node) {
  requireThat(node?.tag === 0x30 && node.children?.length > 0, 'CADES_EXTENSION_STRUCTURE');
  const values = new Map();
  for (const entry of node.children) {
    const parts = entry.children;
    requireThat(
      entry.tag === 0x30 &&
        [2, 3].includes(parts?.length) &&
        parts[0].tag === 6 &&
        parts.at(-1).tag === 4,
      'CADES_EXTENSION_STRUCTURE',
    );
    const id = oidText(parts[0]),
      critical = parts.length === 3;
    requireThat(!values.has(id), 'CADES_DUPLICATE_EXTENSION');
    requireThat(
      !critical || equal(parts[1].raw, Buffer.from('0101ff', 'hex')),
      'CADES_EXTENSION_CRITICAL',
    );
    values.set(id, { critical, value: parts.at(-1).value });
  }
  return values;
}

function time(node) {
  requireThat(node && [23, 24].includes(node.tag), 'CADES_TIME_ENCODING');
  let text = node.value.toString('ascii');
  if (node.tag === 23) {
    requireThat(/^\d{12}Z$/.test(text), 'CADES_TIME_ENCODING');
    text = (Number(text.slice(0, 2)) >= 50 ? '19' : '20') + text;
  }
  requireThat(/^\d{14}Z$/.test(text), 'CADES_TIME_ENCODING');
  const seconds =
    Date.parse(
      `${text.slice(0, 4)}-${text.slice(4, 6)}-${text.slice(6, 8)}T` +
        `${text.slice(8, 10)}:${text.slice(10, 12)}:${text.slice(12, 14)}Z`,
    ) / 1000;
  requireThat(Number.isSafeInteger(seconds), 'CADES_TIME_ENCODING');
  requireThat(
    parseDER(generalizedTime(seconds)).value.toString('ascii') === text,
    'CADES_TIME_ENCODING',
  );
  return seconds;
}

function p256(key) {
  requireThat(
    key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1',
    'CADES_KEY_ALGORITHM_UNSUPPORTED',
  );
}

function certificate(raw) {
  requireThat(Buffer.isBuffer(raw), 'CADES_CERTIFICATE_STRUCTURE');
  const parsed = parseCertificate(raw, { deferUnsupported: true }),
    native = certificateFromDER(raw);
  if (parsed.serial === 0n)
    throw Object.assign(new ProtocolError('CADES_CERTIFICATE_SERIAL_UNSUPPORTED'), {
      overall: 'UNSUPPORTED',
    });
  return { ...parsed, native };
}

function sanHasInteriorEmptyLabel(value, start = 0) {
  for (let i = start + 1; i < value.length; i++)
    if (value[i - 1] === 0x2e && value[i] === 0x2e) return true;
  return false;
}

function sanDNSLabelBoundaries(value) {
  let start = 0;
  for (let end = 0; end <= value.length; end++) {
    if (end < value.length && value[end] !== 0x2e) continue;
    const length = end - start;
    if (length > 63 || (length === 0 && end < value.length)) return false;
    if (length > 0) {
      const first = value[start];
      if (!((first >= 0x41 && first <= 0x5a) ||
        (first >= 0x61 && first <= 0x7a) ||
        (first >= 0x30 && first <= 0x39))) return false;
    }
    start = end + 1;
  }
  return true;
}

function sanLexicalName(name) {
  if (name.tag === 0x86) return name.value.every((byte) => byte < 128);
  if (name.tag === 0x82)
    return name.value.every((byte) => byte < 128) &&
      !sanHasInteriorEmptyLabel(name.value) &&
      sanDNSLabelBoundaries(name.value);
  if (name.tag === 0x81) {
    if (!name.value.every((byte) => byte < 128)) return false;
    const domainStart = name.value.lastIndexOf(0x40) + 1;
    return domainStart === 0 || name.value[domainStart] === 0x5b ||
      !sanHasInteriorEmptyLabel(name.value, domainStart);
  }
  return true;
}

function validOIDContents(value) {
  try {
    oidText({ tag: 6, value });
    return true;
  } catch (error) {
    if (error instanceof ProtocolError) return false;
    throw error;
  }
}

function certificateExtensionProfile(id, value, issuer) {
  if (id === '2.5.29.31' || id === '2.5.29.46') {
    const reason = id === '2.5.29.31' ? 'CADES_CERTIFICATE_CRLDP' :
      'CADES_CERTIFICATE_FRESHESTCRL';
    readDistributionPoints(value, reason, { issuer });
  } else if (id === '1.3.6.1.5.5.7.1.1') {
    readAccessDescriptions(value, 'CADES_CERTIFICATE_AIA');
  } else if (id === '1.3.6.1.5.5.7.1.11') {
    readAccessDescriptions(value, 'CADES_CERTIFICATE_SIA');
  } else if (id === '2.5.29.18') {
    const names = parseDER(value);
    requireThat(names.tag === 0x30 && names.children?.length > 0,
      'CADES_CERTIFICATE_IAN');
  } else if (id === '2.5.29.32') {
    readCertificatePolicies(value, 'CADES_CERTIFICATE_POLICIES');
  } else if (id === '2.5.29.17') {
    const names = parseDER(value);
    requireThat(
      names.tag === 0x30 && names.children?.length > 0 &&
        names.children.every((name) => GENERAL_NAME_TAGS.has(name.tag) &&
          name.value.length > 0 &&
          sanLexicalName(name) &&
          (name.tag !== 0xa0 ||
            (name.children?.length === 2 && name.children[0].tag === 6 &&
              validOIDContents(name.children[0].value) &&
              name.children[1].tag === 0xa0 &&
              name.children[1].children?.length === 1)) &&
          (name.tag !== 0xa5 ||
            ([1, 2].includes(name.children?.length) &&
              name.children.at(-1).tag === 0xa1 &&
              directoryString(name.children.at(-1)) &&
              (name.children.length === 1 ||
                (name.children[0].tag === 0xa0 && directoryString(name.children[0]))))) &&
          (name.tag !== 0x87 || [4, 16].includes(name.value.length)) &&
          (name.tag !== 0x88 || validOIDContents(name.value)) &&
          (name.tag !== 0xa4 ||
            (name.children?.length === 1 && name.children[0].tag === 0x30 &&
              name.children[0].children?.length > 0))),
      'CADES_CERTIFICATE_SAN',
    );
  }
}

function certificateProfile(cert, purpose) {
  const permitted = new Set(['2.5.29.19', '2.5.29.15', '2.5.29.14', '2.5.29.35', '2.5.29.37']);
  for (const [id, extension] of cert.extensions) {
    requireThat(
      !extension.critical || permitted.has(id),
      'CADES_CERTIFICATE_EXTENSION_UNSUPPORTED',
    );
    requireThat(
      !['2.5.29.30', '2.5.29.36', '2.5.29.54'].includes(id),
      'CADES_CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
    );
    if (purpose === 'SIGNER') certificateExtensionProfile(id, extension.value, cert.issuer);
  }
  if (cert.publicKey) p256(cert.publicKey);
  requireThat(
    cert.algorithm === ES256 && parseDER(cert.algorithmRaw).children.length === 1,
    'CADES_CERTIFICATE_ALGORITHM_UNSUPPORTED',
  );
}

function keyIdentifier(cert) {
  const value = cert.extensions.get('2.5.29.14');
  if (!value) return undefined;
  const parsed = parseDER(value.value);
  requireThat(
    parsed.tag === 4 && parsed.value.length > 0 && !value.critical,
    'CADES_SUBJECT_KEY_IDENTIFIER',
  );
  return parsed.value;
}

function authorityKeyBinding(value, issuer, leaf = false) {
  if (leaf && !value)
    throw new VerificationError(
      'CADES_CERTIFICATE_AUTHORITY_KEY_IDENTIFIER_MISSING_UNSUPPORTED',
      'UNSUPPORTED',
    );
  requireThat(value && !value.critical, 'CADES_AUTHORITY_KEY_IDENTIFIER_REQUIRED');
  const parsed = parseDER(value.value);
  requireThat(
    parsed.tag === 0x30 && parsed.children?.length === 1 && parsed.children[0].tag === 0x80,
    'CADES_AUTHORITY_KEY_IDENTIFIER_UNSUPPORTED',
  );
  const expected = keyIdentifier(issuer);
  requireThat(expected && equal(parsed.children[0].value, expected), 'CADES_AUTHORITY_KEY_BINDING');
}

function certificateUsage(cert, purpose) {
  const extension = cert.extensions.get('2.5.29.15');
  const usage = extension && validateKeyUsage(extension, undefined, 'CADES_CERTIFICATE_KEY_USAGE');
  const bits = usage?.[0] ?? 0;
  const ec = oidText(parseDER(cert.spki).children[0].children[0]) === '1.2.840.10045.2.1';
  const encipherment = ec && (bits & 0x30) !== 0;
  const basic = cert.extensions.get('2.5.29.19');
  const constraints = basic && parseDER(basic.value);
  const ca =
    constraints?.tag === 0x30 &&
    constraints.children.length >= 1 &&
    equal(constraints.children[0].raw, Buffer.from('0101ff', 'hex'));
  const caConstraints =
    ca &&
    (constraints.children.length === 1 ||
      (constraints.children.length === 2 &&
        constraints.children[1].tag === 2 &&
        intValue(constraints.children[1]) >= 0n));
  if (purpose === 'ROOT') {
    requireThat(
      cert.native.ca &&
        basic?.critical &&
        caConstraints &&
        // RFC 5280 section 4.2.1.9: a path length needs keyCertSign.
        (usage ? (bits & 4) !== 0 : constraints.children.length === 1) &&
        !encipherment,
      'CADES_ROOT_CONSTRAINTS',
    );
    if (!usage)
      throw new VerificationError('CADES_CERTIFICATE_KEY_USAGE_MISSING_UNSUPPORTED', 'UNSUPPORTED');
    if (!(bits & 2))
      throw new VerificationError('CADES_ROOT_CRL_SIGN_REQUIRED_UNSUPPORTED', 'UNSUPPORTED');
    requireThat(!cert.extensions.has('2.5.29.37'), 'CADES_ROOT_EKU_UNSUPPORTED');
  } else {
    requireThat(
      (!usage || (bits & 0xc0) !== 0) && (!(bits & 4) || ca),
      'CADES_SIGNER_KEY_USAGE',
    );
    requireThat(
      !encipherment,
      purpose === 'SIGNER' ? 'CADES_SIGNER_EC_KEY_USAGE' : 'CADES_TSA_KEY_USAGE',
    );
    requireThat(
      !basic || caConstraints || (constraints.tag === 0x30 && constraints.children.length === 0),
      'CADES_END_ENTITY_CONSTRAINTS',
    );
    // RFC 5280 section 4.2.1.9: keyCertSign needs critical constraints, a path length keyCertSign.
    requireThat(
      !ca || (bits & 4 ? basic.critical : constraints.children.length === 1),
      'CADES_END_ENTITY_CONSTRAINTS',
    );
    const eku = cert.extensions.get('2.5.29.37');
    if (purpose === 'TSA') {
      const values = eku && parseDER(eku.value);
      requireThat(
        eku?.critical &&
          values.tag === 0x30 &&
          values.children?.length === 1 &&
          values.children[0].tag === 6 &&
          oidText(values.children[0]) === TSA_EKU,
        'CADES_TSA_EKU',
      );
    }
    if (!usage)
      throw new VerificationError('CADES_CERTIFICATE_KEY_USAGE_MISSING_UNSUPPORTED', 'UNSUPPORTED');
    if (ca)
      throw new VerificationError('CADES_LEAF_CA_UNSUPPORTED', 'UNSUPPORTED');
    if (!(bits & 0x80))
      throw new VerificationError('CADES_LEAF_NON_REPUDIATION_ONLY_UNSUPPORTED', 'UNSUPPORTED');
    if (bits & 2)
      throw new VerificationError('CADES_LEAF_CRL_SIGN_UNSUPPORTED', 'UNSUPPORTED');
    if (purpose === 'SIGNER' && ec) {
      const keyAgreement = (bits & 8) !== 0;
      const encipherOnly = (bits & 1) !== 0;
      const decipherOnly = (usage[1] & 0x80) !== 0;
      if (((encipherOnly || decipherOnly) && !keyAgreement) || (encipherOnly && decipherOnly))
        throw new VerificationError('CADES_SIGNER_EC_KEY_USAGE_UNSUPPORTED', 'UNSUPPORTED');
    }
    if (purpose === 'SIGNER') requireThat(!eku, 'CADES_SIGNER_EKU_UNSUPPORTED');
  }
}

function authority(policy, cert, role, stateTime, knowledgeTime, probe = false) {
  if (typeof policy.authorityResolver !== 'function')
    return outcome('INDETERMINATE', 'CADES_AUTHORITY_RESOLVER_REQUIRED');
  try {
    const query = {
      certificate: Buffer.from(cert.raw),
      role,
      scope: { ...policy.scope, trustDomainID: Buffer.from(policy.scope.trustDomainID) },
      stateTime,
      knowledgeTime,
    };
    const decision = policy.authorityResolver(probe ? existenceProbe(query, stateTime) : query);
    if (
      !decision ||
      decision.then ||
      !['VALID', 'INVALID', 'INDETERMINATE', 'UNSUPPORTED'].includes(decision.overall)
    )
      return outcome('INDETERMINATE', 'CADES_AUTHORITY_DECISION_MISSING');
    return {
      ...decision,
      authorityRole: role,
      authorityStateTime: stateTime,
      authorityKnowledgeTime: knowledgeTime,
    };
  } catch {
    return outcome('INDETERMINATE', 'CADES_AUTHORITY_UNAVAILABLE');
  }
}

function protectionDeadline(policy, cert) {
  const values = [
    policy.algorithmDeadlines?.[ES256],
    policy.hashDeadlines?.[SHA256],
    policy.keyDeadlines?.[keyID(cert.publicKey).toString('hex')],
  ];
  requireThat(values.every(deadline), 'CADES_PROTECTION_POLICY_REQUIRED');
  return Math.min(...values);
}

function crlAttributeLength(value) {
  if (value.tag === 0x0c)
    return Array.from(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
      .decode(value.value)).length;
  if (value.tag === 0x1e) return value.value.length / 2;
  if (value.tag === 0x1c) return value.value.length / 4;
  return value.value.length;
}

function crlAttributeWithinBound(id, value) {
  const maximum = CRL_ATTRIBUTE_MAX_LENGTH.get(id);
  return maximum === undefined || crlAttributeLength(value) <= maximum;
}

function crlAttribute(node) {
  if (node?.tag !== 0x30 || node.children?.length !== 2 ||
      node.children[0].tag !== 6 || !validOIDContents(node.children[0].value))
    return false;
  const id = oidText(node.children[0]), value = node.children[1];
  if (!value.value.length) return false;
  if (CRL_DIRECTORY_NAME_OIDS.has(id))
    return DIRECTORY_STRING_TAGS.has(value.tag) && directoryString({ children: [value] }) &&
      crlAttributeWithinBound(id, value);
  if (CRL_PRINTABLE_NAME_OIDS.has(id))
    return value.tag === 0x13 && directoryString({ children: [value] }) &&
      crlAttributeWithinBound(id, value) &&
      (id !== '2.5.4.6' || value.value.length === 2) &&
      (id !== '2.5.4.20' || /^[+ 0-9-]+$/.test(value.value.toString('ascii'))) &&
      (id !== '2.5.4.27' || /^[A-Za-z]+$/.test(value.value.toString('ascii')));
  if (CRL_IA5_NAME_OIDS.has(id)) {
    if (value.tag !== 0x16 || !value.value.every(byte => byte > 0x20 && byte < 0x7f) ||
        !crlAttributeWithinBound(id, value))
      return false;
    if (id === '0.9.2342.19200300.100.1.25')
      return crlDNSLabel(value.value.toString('ascii'));
    return crlMailName(value.value);
  }
  // Other X.520 names and RFC 4519 uid have known, unselected value syntaxes.
  if (id.startsWith('2.5.4.') || id === '0.9.2342.19200300.100.1.1') return false;
  return crlOpaqueOtherName(value);
}

function crlOrderedAttributes(children) {
  return children?.length > 0 && children.every(crlAttribute) &&
    children.every((entry, index) => index === 0 ||
      Buffer.compare(children[index - 1].raw, entry.raw) <= 0);
}

function crlDNSLabel(label) {
  if (label.length < 1 || label.length > 63 ||
      !/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label)) return false;
  if (label.slice(2, 4) !== '--') return true; // NR-LDH
  const lower = label.toLowerCase();
  if (!lower.startsWith('xn--')) return false;
  const unicode = domainToUnicode(lower);
  return unicode && unicode !== lower && unicode === unicode.normalize('NFC') &&
    unicode.slice(2, 4) !== '--' && domainToASCII(unicode) === lower &&
    /^[\p{L}\p{N}\p{M}-]+$/u.test(unicode) &&
    !/^[\p{M}-]/u.test(unicode) && !unicode.endsWith('-');
}

function crlDNSName(value) {
  if (!value.every(byte => byte < 0x80)) return false;
  const text = Buffer.from(value).toString('ascii');
  return text.length > 0 && text.length <= 253 &&
    text.split('.').every(crlDNSLabel);
}

function crlURIChars(text, extra = '') {
  for (let index = 0; index < text.length; index++) {
    const char = text[index];
    if (char === '%') {
      if (!/^[0-9A-Fa-f]{2}$/.test(text.slice(index + 1, index + 3))) return false;
      index += 2;
    } else if (!/^[A-Za-z0-9._~!$&'()*+,;=:@-]$/.test(char) &&
               !extra.includes(char)) return false;
  }
  return true;
}

function crlAbsoluteURI(value) {
  const text = Buffer.from(value).toString('ascii');
  const colon = text.indexOf(':');
  if (colon <= 0 || colon === text.length - 1 ||
      !/^[A-Za-z][A-Za-z0-9+.-]*$/.test(text.slice(0, colon)) ||
      !value.every(byte => byte > 0x20 && byte < 0x7f)) return false;
  const part = text.slice(colon + 1);
  const hash = part.indexOf('#');
  const beforeFragment = hash < 0 ? part : part.slice(0, hash);
  const fragment = hash < 0 ? '' : part.slice(hash + 1);
  const question = beforeFragment.indexOf('?');
  const hierarchy = question < 0 ? beforeFragment : beforeFragment.slice(0, question);
  const query = question < 0 ? '' : beforeFragment.slice(question + 1);
  if (!crlURIChars(query, '/?') || !crlURIChars(fragment, '/?')) return false;
  if (/^https?$/i.test(text.slice(0, colon)) && !hierarchy.startsWith('//')) return false;
  if (!hierarchy.startsWith('//')) return crlURIChars(hierarchy, '/');
  const afterSlashes = hierarchy.slice(2);
  const slash = afterSlashes.indexOf('/');
  const authority = slash < 0 ? afterSlashes : afterSlashes.slice(0, slash);
  const path = slash < 0 ? '' : afterSlashes.slice(slash);
  if (!crlURIChars(path, '/') || !authority ||
      authority.indexOf('@') !== authority.lastIndexOf('@')) return false;
  const at = authority.indexOf('@');
  if (at >= 0 && !crlURIChars(authority.slice(0, at))) return false;
  const hostPort = authority.slice(at + 1);
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']');
    if (close < 0 || isIP(hostPort.slice(1, close)) !== 6) return false;
    const port = hostPort.slice(close + 1);
    return !port || /^:[0-9]*$/.test(port);
  }
  const portAt = hostPort.lastIndexOf(':');
  const host = portAt < 0 ? hostPort : hostPort.slice(0, portAt);
  const port = portAt < 0 ? '' : hostPort.slice(portAt);
  if (!host || (port && !/^:[0-9]*$/.test(port))) return false;
  if (isIP(host) === 4) return true;
  if (/^[0-9.]+$/.test(host)) return false;
  const dns = host.endsWith('.') ? host.slice(0, -1) : host;
  return dns.includes('.') && crlDNSName(Buffer.from(dns, 'ascii'));
}

function crlSMTPDomain(domain) {
  if (domain !== domain.toLowerCase() || !domain.includes('.') ||
      !Array.from(domain).every(char => char.codePointAt(0) < 0x80) ||
      !crlDNSName(Buffer.from(domain, 'ascii'))) return false;
  return true;
}

// The selected opaque otherName subset admits canonical universal DER values.
// Unknown contextual/private tag syntaxes remain outside this CRL profile.
function crlOpaqueOtherName(node) {
  const bytes = node.value;
  if (node.tag === 0x01) return bytes.length === 1 && [0x00, 0xff].includes(bytes[0]);
  if (node.tag === 0x02) return bytes.length > 0; // parseDER checks minimal INTEGER.
  if (node.tag === 0x03) return bytes.length > 0 && bytes[0] <= 7 &&
    (bytes.length > 1 || bytes[0] === 0) &&
    (bytes[0] === 0 || (bytes.at(-1) & ((1 << bytes[0]) - 1)) === 0);
  if (node.tag === 0x04) return true;
  if (node.tag === 0x05) return bytes.length === 0;
  if (node.tag === 0x06) return validOIDContents(bytes);
  if (node.tag === 0x0a) return bytes.length > 0 &&
    (bytes.length === 1 || !((bytes[0] === 0 && !(bytes[1] & 0x80)) ||
      (bytes[0] === 0xff && (bytes[1] & 0x80))));
  if (node.tag === 0x0c) {
    try { new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); }
    catch { return false; }
    return true;
  }
  if (node.tag === 0x13) return /^[A-Za-z0-9 '()+,\-./:=?]*$/.test(bytes.toString('latin1'));
  if (node.tag === 0x16) return bytes.every(byte => byte < 0x80);
  if (node.tag === 0x30 || node.tag === 0x31)
    return node.children?.every(crlOpaqueOtherName) ?? false;
  return false;
}

function crlOtherName(name) {
  if (name.children?.length !== 2 || name.children[0].tag !== 6 ||
      !validOIDContents(name.children[0].value) ||
      name.children[1].tag !== 0xa0 ||
      name.children[1].children?.length !== 1) return false;
  const id = oidText(name.children[0]);
  const inner = name.children[1].children[0];
  if (id === SMTP_UTF8_NAME) {
    if (inner.tag !== 0x0c || !directoryString({ children: [inner] }) ||
        inner.value.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) return false;
    const mailbox = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(inner.value);
    const at = mailbox.indexOf('@');
    const local = mailbox.slice(0, at), domain = mailbox.slice(at + 1);
    return at > 0 && at === mailbox.lastIndexOf('@') &&
      Array.from(local).some(char => char.codePointAt(0) > 0x7f) &&
      /^[\p{L}\p{N}._+-]+$/u.test(local) &&
      !local.startsWith('.') && !local.endsWith('.') && !local.includes('..') &&
      crlSMTPDomain(domain);
  }
  // Other standard id-on value syntaxes are outside this selected CRL profile.
  if (id.startsWith('1.3.6.1.5.5.7.8.')) return false;
  return crlOpaqueOtherName(inner);
}
function crlMailName(value) {
  if (!value.every((byte) => byte < 128)) return false;
  const text = Buffer.from(value).toString('ascii');
  const at = text.indexOf('@');
  const local = text.slice(0, at);
  return at > 0 && at === text.lastIndexOf('@') &&
    /^[A-Za-z0-9._+-]+$/.test(local) &&
    !local.startsWith('.') && !local.endsWith('.') &&
    !local.includes('..') && crlDNSName(Buffer.from(text.slice(at + 1), 'ascii'));
}

function crlGeneralName(name) {
  if (!GENERAL_NAME_TAGS.has(name?.tag) || name.value.length === 0 ||
      !sanLexicalName(name)) return false;
  if (name.tag === 0x81) return crlMailName(name.value);
  if (name.tag === 0x82) return crlDNSName(name.value);
  if (name.tag === 0x86) return crlAbsoluteURI(name.value);
  if (name.tag === 0xa0) return crlOtherName(name);
  if (name.tag === 0xa3) throw new ProtocolError('CADES_CRL_GENERAL_NAME_UNSUPPORTED');
  if (name.tag === 0xa4)
    return name.children?.length === 1 && name.children[0].tag === 0x30 &&
      name.children[0].children?.length > 0 &&
      name.children[0].children.every((rdn) => rdn.tag === 0x31 &&
        crlOrderedAttributes(rdn.children));
  if (name.tag === 0xa5)
    return [1, 2].includes(name.children?.length) &&
      name.children.at(-1).tag === 0xa1 &&
      directoryString(name.children.at(-1)) &&
      (name.children.length === 1 ||
        (name.children[0].tag === 0xa0 && directoryString(name.children[0])));
  if (name.tag === 0x87) return [4, 16].includes(name.value.length);
  if (name.tag === 0x88) return validOIDContents(name.value);
  return true;
}

function crlExtensionProfile(id, value) {
  if (id === '2.5.29.46') {
    const points = parseDER(value);
    requireThat(points.tag === 0x30 && points.children?.length > 0,
      'CADES_CRL_FRESHEST');
    for (const point of points.children) {
      const field = point.children?.[0], name = field?.children?.[0];
      requireThat(point.tag === 0x30 && point.children.length === 1 &&
        field.tag === 0xa0 && field.children?.length === 1 &&
        ((name.tag === 0xa0 && name.children?.length > 0 &&
          name.children.every(crlGeneralName)) ||
         (name.tag === 0xa1 && crlOrderedAttributes(name.children))),
      'CADES_CRL_FRESHEST');
    }
  } else if (id === '1.3.6.1.5.5.7.1.1') {
    const descriptions = parseDER(value);
    requireThat(descriptions.tag === 0x30 && descriptions.children?.length > 0 &&
      descriptions.children.every((entry) => entry.tag === 0x30 &&
        entry.children?.length === 2 && entry.children[0].tag === 6 &&
        oidText(entry.children[0]) === '1.3.6.1.5.5.7.48.2' &&
        crlGeneralName(entry.children[1])),
    'CADES_CRL_AIA');
  } else if (id === '2.5.29.18') {
    const names = parseDER(value);
    requireThat(names.tag === 0x30 && names.children?.length > 0 &&
      names.children.every(crlGeneralName),
    'CADES_CRL_ISSUER_ALT_NAME');
  }
}

// Returns undefined for a CRL of another issuer. The issuer name decides, as names compare under
// RFC 5280 section 7.1, not only as bytes. Where the bytes differ, the root's key decides too:
// a CRL with an equivalent name whose signature is wrong under this key belongs to another issuer,
// and a CRL that this key signed under a name that cannot be compared is refused rather than
// skipped. The signature is checked under the algorithm it names before that algorithm is judged.
function parseCRL(raw, issuer) {
  const root = parseDER(raw),
    parts = root.children;
  requireThat(
    root.tag === 0x30 &&
      parts?.length === 3 &&
      parts[0].tag === 0x30 &&
      parts[1].tag === 0x30 &&
      parts[2].tag === 3 &&
      parts[2].value.length > 1 &&
      parts[2].value[0] === 0,
    'CADES_CRL_STRUCTURE',
  );
  const tbs = parts[0],
    fields = tbs.children;
  // Without a version field, which is version 1, the issuer is the second field.
  if (fields?.length >= 3 && fields[0].tag === 0x30 && fields[1].tag === 0x30) {
    let another = false;
    try {
      another = !sameDistinguishedName(fields[1].raw, issuer.subject);
    } catch {
      // A name that cannot be compared does not show another issuer.
    }
    if (another) return undefined;
  }
  requireThat(
    fields?.length >= 5 && fields[0].tag === 2 && intValue(fields[0]) === 1n,
    'CADES_CRL_VERSION_UNSUPPORTED',
  );
  requireThat(
    fields[1].tag === 0x30 && equal(fields[1].raw, parts[1].raw) && fields[2].tag === 0x30,
    'CADES_CRL_ALGORITHM',
  );
  // Without the key of the issuer nothing shows who signed the list.
  if (!issuer.publicKey) return undefined;
  const check = (options) =>
      checkSignature(parts[1], tbs.raw, parts[2].value.subarray(1), issuer.publicKey, options),
    identical = equal(fields[2].raw, issuer.subject);
  if (!identical) {
    let same;
    try {
      same = sameDistinguishedName(fields[2].raw, issuer.subject);
    } catch (error) {
      // Wrong parameters in the identifier do not show another issuer: this key can still decide.
      if (check({ anyParameters: true }) === 'SOUND') throw error;
      return undefined;
    }
    if (!same) return undefined;
  }
  const signature = check();
  if (!identical && signature === 'WRONG') return undefined;
  requireThat(
    signature !== 'WRONG' && !(identical && signature === 'MISFIT'),
    'CADES_CRL_SIGNATURE',
  );
  requireThat(
    signature === 'SOUND' && oidText(parts[1].children[0]) === ES256,
    'CADES_CRL_ALGORITHM_UNSUPPORTED',
  );
  const thisUpdate = time(fields[3]);
  requireThat([23, 24].includes(fields[4]?.tag), 'CADES_CRL_NEXTUPDATE_REQUIRED');
  const nextUpdate = time(fields[4]);
  requireThat(nextUpdate > thisUpdate, 'CADES_CRL_INTERVAL');
  let index = 5,
    records = [];
  if (fields[index]?.tag === 0x30) {
    requireThat(fields[index].children?.length > 0, 'CADES_CRL_REVOKED_LIST_EMPTY');
    records = fields[index++].children;
  }
  requireThat(
    fields[index]?.tag === 0xa0 &&
      fields[index].children?.length === 1 &&
      index + 1 === fields.length,
    'CADES_CRL_EXTENSIONS',
  );
  const ext = extensions(fields[index].children[0]);
  for (const [id, value] of ext) {
    requireThat(
      !['2.5.29.27', '2.5.29.28'].includes(id),
      'CADES_CRL_PROFILE_UNSUPPORTED',
    );
    requireThat(
      !value.critical || ['2.5.29.20', '2.5.29.35'].includes(id),
      'CADES_CRL_EXTENSION_UNSUPPORTED',
    );
    // X.509 toBeRevoked (2.5.29.58) and revokedGroups (2.5.29.59) can revoke certificates that
    // are not listed as entries; statusReferrals (2.5.29.45), crlScope (2.5.29.44) and
    // aAissuingDistributionPoint (2.5.29.63) change what the CRL covers. None is read, so a CRL
    // carrying any of them, critical or not, cannot show a certificate good.
    requireThat(
      !['2.5.29.58', '2.5.29.59', '2.5.29.45', '2.5.29.44', '2.5.29.63'].includes(id),
      'CADES_CRL_EXTENSION_UNSUPPORTED',
    );
    crlExtensionProfile(id, value.value);
  }
  authorityKeyBinding(ext.get('2.5.29.35'), issuer);
  requireThat(ext.has('2.5.29.20') && !ext.get('2.5.29.20').critical, 'CADES_CRL_NUMBER_REQUIRED');
  const numberNode = parseDER(ext.get('2.5.29.20').value);
  requireThat(
    numberNode.tag === 2 && numberNode.value.length <= 20 && intValue(numberNode) >= 0n,
    'CADES_CRL_NUMBER',
  );
  const revoked = new Map();
  for (const record of records) {
    const fields = record.children;
    requireThat(
      record.tag === 0x30 &&
        [2, 3].includes(fields?.length) &&
        fields[0].tag === 2 &&
        intValue(fields[0]) > 0n,
      'CADES_CRL_ENTRY',
    );
    const serial = intValue(fields[0]).toString();
    requireThat(!revoked.has(serial), 'CADES_CRL_DUPLICATE_SERIAL');
    const revokedAt = time(fields[1]),
      ext = fields[2] ? extensions(fields[2]) : new Map();
    for (const [id, value] of ext) {
      requireThat(id !== '2.5.29.29', 'CADES_INDIRECT_CRL_UNSUPPORTED');
      requireThat(
        !value.critical || id === '2.5.29.21',
        'CADES_CRL_ENTRY_EXTENSION_UNSUPPORTED',
      );
    }
    let reason = 0,
      invalidityDate = revokedAt;
    if (ext.has('2.5.29.21')) {
      const value = parseDER(ext.get('2.5.29.21').value);
      requireThat(
        value.tag === 10 &&
          value.value.length === 1 &&
          [0, 1, 2, 3, 4, 5, 6, 8, 9, 10].includes(value.value[0]),
        'CADES_CRL_REASON',
      );
      reason = value.value[0];
      requireThat(reason !== 8, 'CADES_CRL_REMOVAL_UNSUPPORTED');
    }
    if (ext.has('2.5.29.24')) {
      const value = parseDER(ext.get('2.5.29.24').value);
      requireThat(value.tag === 24, 'CADES_INVALIDITY_DATE');
      invalidityDate = time(value);
    }
    revoked.set(serial, {
      effectiveTime: Math.min(revokedAt, invalidityDate),
      revocationTime: revokedAt,
      reasonPresent: ext.has('2.5.29.21'),
      reason,
    });
  }
  return {
    raw: Buffer.from(raw),
    tbs: Buffer.from(tbs.raw),
    number: intValue(numberNode),
    thisUpdate,
    nextUpdate,
    revoked,
  };
}

/** Selected direct-root PKI and full-CRL validation; embedded objects are never trust anchors. */
export function validateCAdESMaterial(input) {
  const { keyFailures, ...material } = validateMaterial(input);
  return Object.freeze(material);
}
const keyIdentityOf = (raw) => {
  try {
    const { publicKey, spki } = parseCertificate(raw, { deferUnsupported: true });
    // An unknown key is the same one when its bytes are the same.
    return publicKey ? publicKeyIdentity(publicKey) : spki.toString('hex');
  } catch {
    return undefined; // Refused where the certificate itself is evaluated.
  }
};
/**
 * What the material shows against the key of a TSA certificate through its other certificates, for the
 * same bound and proof of existence. A revocation because of the key concerns every token under it,
 * whichever certificate it names.
 */
function otherCertificateFailures(input) {
  const key = keyIdentityOf(input.certificate);
  if (!key) return [];
  return unique([
    ...(input.certificates ?? []),
    ...(input.policy?.currentMaterial?.certificates ?? []),
    ...(input.otherCertificates ?? []),
  ])
    .filter((raw) => !equal(raw, input.certificate) && keyIdentityOf(raw) === key)
    .flatMap((certificate) => validateMaterial({ ...input, certificate }, true).keyFailures);
}

/**
 * Whether a timestamp ends after one of the later ones begins. Without its accuracy a bound is
 * unknown, so a timestamp between two others can leave their order as the only one that is known.
 */
export function knownOverlap(earlier, later) {
  return later.some(({ info }) => earlier.info?.poeUpperBound > info?.poeLowerBound);
}

/**
 * Whether a timestamp gives a time before the start of this certificate while its upper bound is not
 * before it. EN 319 102-1 clause 5.5.4 compares the start with the time in the timestamp itself.
 */
export function certificateStartUnproven(raw, infos) {
  const { notBefore } = certificateValidity(raw);
  return infos.some((info) => info.genTime < notBefore && info.poeUpperBound >= notBefore);
}

export function signerCRLTooOld(material, policy, proofTime) {
  const limit = policy.maximumRevocationFreshness;
  return (
    material?.signerRevocationStatus !== undefined &&
    Number.isSafeInteger(limit) &&
    limit >= 0 &&
    material.signerRevocationStatus.thisUpdate <= proofTime - limit
  );
}

export function withFresherSignerCRL(material, alternative, policy, proofTime) {
  if (
    alternative?.overall !== 'VALID' ||
    !alternative.signerRevocationStatus ||
    signerCRLTooOld(alternative, policy, proofTime)
  )
    return material;
  return {
    ...material,
    signerRevocationStatus: alternative.signerRevocationStatus,
    // A freshness replacement is the final CRL of the alternative material.
    usedCRLs: unique([...material.usedCRLs, alternative.usedCRLs.at(-1)]),
  };
}

function validateMaterial(input, keyOnly = false) {
  let {
    certificate: raw,
    certificates = [],
    crls = [],
    knownCRLs = [],
    purpose,
    stateTime,
    knowledgeTime,
    evidenceTime,
    signatureEvidenceTime,
    signerProofTime,
    policy = {},
  } = input;
  const checks = [],
    keyFailures = [],
    usedCertificates = [],
    usedCRLs = [];
  let validUntil, rootValidUntil, leaf, root, signerRevocationStatus;
  const capture = (operation) => {
    try {
      return operation();
    } catch (error) {
      checks.push(classified(error));
      return undefined;
    }
  };
  // What concerns the key of the TSA and not only this certificate.
  const concernsKey = (check) => {
    checks.push(check);
    keyFailures.push(check);
  };
  // A certificate can be refused before its path is known. What the authority says about the key of a TSA
  // counts also then. Of another certificate for the key only that is used, and not whether it is
  // appointed itself.
  let askedTSA = false;
  const askTSA = (whole) => {
    if (purpose !== 'TSA' || askedTSA) return;
    askedTSA = true;
    const note = (check) => {
      if (isAgainstKey(check)) concernsKey(check);
      else if (whole) checks.push(check);
    };
    note(authority(policy, { raw }, 'TIMESTAMP_AUTHORITY', stateTime, knowledgeTime));
    // The holder of a revoked key chooses the time in a token. The key therefore must not be known to
    // be revoked by the time at which other evidence proves this token.
    const provenBy = signatureEvidenceTime ?? knowledgeTime;
    if (!(provenBy > stateTime)) return;
    const { overall, reason } = authority(
      policy,
      { raw },
      'TIMESTAMP_AUTHORITY',
      provenBy,
      knowledgeTime,
      true,
    );
    if (overall === 'VALID' || isOrdinaryEnd({ overall, reason })) return;
    if (overall !== 'INVALID') note(outcome(overall, reason));
    else if (!keyOnly || isAgainstKey({ overall, reason }))
      concernsKey(outcome('INDETERMINATE', 'CADES_TSA_REVOKED_NO_POE'));
  };
  const finish = () => {
    if (validInput && keyOnly) askTSA(false);
    if (purpose === 'TSA' && !keyOnly && leaf) checks.push(...otherCertificateFailures(input));
    // Last, whatever stopped the evaluation, so that a revocation found above is reported first.
    for (const [cert, role] of [
      [leaf, purpose === 'TSA' ? 'TSA' : 'TARGET'],
      [root, 'CADES_ROOT'],
    ]) {
      const fault =
        cert && noRevocationFault(cert.extensions, role, 'CADES_EXTENSION_STRUCTURE');
      if (fault) checks.push(outcome(fault.overall, fault.code));
    }
    const failure = ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']
      .map((kind) => checks.find((check) => check.overall === kind))
      .find(Boolean);
    return Object.freeze({
      ...(failure ?? outcome('VALID', 'CADES_MATERIAL_VALID')),
      purpose,
      stateTime,
      knowledgeTime,
      validUntil,
      usedCertificates: unique(usedCertificates),
      usedCRLs: unique(usedCRLs),
      ...(signerRevocationStatus ? { signerRevocationStatus } : {}),
      checks,
      keyFailures,
    });
  };
  const validInput = capture(() => {
    requireThat(
      ['SIGNER', 'TSA'].includes(purpose) &&
        instant(stateTime) &&
        instant(knowledgeTime) &&
        stateTime <= knowledgeTime &&
        (evidenceTime === undefined ||
          (instant(evidenceTime) && stateTime <= evidenceTime && evidenceTime <= knowledgeTime)) &&
        (signatureEvidenceTime === undefined ||
          (instant(signatureEvidenceTime) &&
            stateTime <= signatureEvidenceTime &&
            signatureEvidenceTime <= knowledgeTime)),
      'CADES_VALIDATION_TIME',
    );
    for (const values of [
      certificates,
      crls,
      knownCRLs,
      policy.currentMaterial?.certificates ?? [],
      policy.currentMaterial?.crls ?? [],
      policy.trustedRoots ?? [],
    ]) {
      requireThat(
        Array.isArray(values) && values.length <= 128 && values.every(Buffer.isBuffer),
        'CADES_MATERIAL_LIMIT',
      );
    }
    // Resolver callbacks cannot replace the caller's inputs or protection policy mid-validation.
    certificates = unique(certificates);
    crls = unique(crls);
    knownCRLs = unique(knownCRLs);
    policy = {
      ...policy,
      trustedRoots: unique(policy.trustedRoots ?? []),
      currentMaterial: {
        certificates: unique(policy.currentMaterial?.certificates ?? []),
        crls: unique(policy.currentMaterial?.crls ?? []),
      },
      algorithmDeadlines: { ...policy.algorithmDeadlines },
      hashDeadlines: { ...policy.hashDeadlines },
      keyDeadlines: { ...policy.keyDeadlines },
    };
    return true;
  });
  if (!validInput) return finish();
  // Without a scope no authority can be asked. What the certificates and the deadlines of their keys show stays.
  const scoped = capture(() => {
    const { scope } = policy;
    requireThat(
      Buffer.isBuffer(scope?.trustDomainID) &&
        scope.trustDomainID.length === 32 &&
        typeof scope.issuerID === 'string' &&
        scope.issuerID.length > 0 &&
        scope.representation === 'X509',
      'CADES_AUTHORITY_SCOPE_REQUIRED',
    );
    policy.scope = { ...scope, trustDomainID: Buffer.from(scope.trustDomainID) };
    return true;
  });
  leaf = capture(() => certificate(raw));
  if (!leaf) return finish();
  if (leaf.keyFailure) checks.push(classified(leaf.keyFailure));
  usedCertificates.push(leaf.raw);
  capture(() => certificateProfile(leaf, purpose));
  capture(() => certificateUsage(leaf, purpose));
  // A time before the start and a time after the end are different findings for the caller: a
  // later timestamp shows only that a signature existed by then, not that it was made then.
  const within = (certificate, reason) => {
    if (stateTime < certificate.notBefore) checks.push(outcome('INVALID', reason));
    else if (stateTime >= certificate.notAfter)
      checks.push({ ...outcome('INVALID', reason), ended: true });
  };
  within(leaf, 'CADES_CERTIFICATE_TIME');
  const anchors = (policy.trustedRoots ?? [])
    .map((raw) => capture(() => {
      const candidate = certificate(raw);
      if (candidate.keyFailure) checks.push(classified(candidate.keyFailure));
      return candidate;
    }))
    .filter(Boolean);
  const named = anchors.filter((candidate) =>
      capture(() => sameDistinguishedName(candidate.subject, leaf.issuer)),
    ),
    readable = named.filter(({ publicKey }) => publicKey),
    signedByReadable = () => {
      try {
        return certificateSignedBy(leaf.native, readable[0].publicKey);
      } catch {
        return false;
      }
    };
  // A root with an unknown key is reported above. When the other root of this name signed the
  // certificate, its CRLs count, and otherwise the certificate can be from the unknown one.
  const matches =
    readable.length !== 1 || named.length === 1
      ? named
      : signedByReadable()
        ? readable
        : named.filter(({ publicKey }) => !publicKey);
  if (matches.length !== 1) {
    const intermediate =
      !matches.length &&
      [...certificates, ...policy.currentMaterial.certificates].some((raw) => {
        const candidate = capture(() => certificate(raw));
        return (
          candidate?.native.ca &&
          !equal(candidate.subject, candidate.issuer) &&
          equal(candidate.subject, leaf.issuer)
        );
      });
    checks.push(
      intermediate
        ? outcome('UNSUPPORTED', 'CADES_INTERMEDIATE_PATH_UNSUPPORTED')
        : outcome('INDETERMINATE', matches.length ? 'CADES_ROOT_CONFLICT' : 'CADES_ROOT_MISSING'),
    );
    return finish();
  }
  root = matches[0];
  usedCertificates.push(root.raw);
  capture(() => certificateProfile(root));
  capture(() => certificateUsage(root, 'ROOT'));
  capture(() =>
    requireThat(
      equal(root.subject, root.issuer) &&
        (!root.publicKey || certificateSignedBy(root.native, root.publicKey)),
      'CADES_ROOT_SIGNATURE',
    ),
  );
  if (root.publicKey)
    capture(() =>
      requireThat(certificateSignedBy(leaf.native, root.publicKey), 'CADES_CERTIFICATE_SIGNATURE'),
    );
  capture(() => authorityKeyBinding(leaf.extensions.get('2.5.29.35'), root, true));
  within(root, 'CADES_ROOT_TIME');
  const issuerCheck = scoped && authority(policy, root, 'ISSUER', stateTime, knowledgeTime);
  if (scoped) {
    checks.push(issuerCheck);
    askTSA(!keyOnly);
  }
  capture(() => {
    if (root.publicKey) rootValidUntil = protectionDeadline(policy, root);
    const leafValidUntil = leaf.publicKey ? protectionDeadline(policy, leaf) : undefined;
    if (leafValidUntil !== undefined && rootValidUntil !== undefined)
      validUntil = Math.min(leafValidUntil, rootValidUntil);
    requireThat(
      stateTime < Math.min(leafValidUntil ?? Infinity, rootValidUntil ?? Infinity),
      'CADES_KEY_PROTECTION_EXPIRED',
    );
  });
  if (!scoped) return finish();
  const positive = unique([
    ...crls,
    ...(evidenceTime === undefined ? (policy.currentMaterial?.crls ?? []) : []),
  ]);
  const available = unique([...positive, ...knownCRLs, ...(policy.currentMaterial?.crls ?? [])]);
  const records = available.map((raw) => capture(() => parseCRL(raw, root))).filter(Boolean);
  const known = records.filter((record) => record.thisUpdate <= knowledgeTime);
  const groups = new Map(),
    conflicts = new Set();
  for (const record of known) {
    const number = record.number.toString();
    if (groups.has(number) && !equal(groups.get(number), record.tbs)) conflicts.add(number);
    groups.set(number, record.tbs);
  }
  const freshnessTime = evidenceTime ?? knowledgeTime;
  const eligible = records.filter(
    (record) =>
      positive.some((raw) => equal(raw, record.raw)) &&
      record.thisUpdate <= freshnessTime &&
      freshnessTime < record.nextUpdate &&
      record.thisUpdate <= knowledgeTime &&
      record.thisUpdate < leaf.notAfter,
  );
  eligible.sort((a, b) =>
    a.number === b.number ? b.thisUpdate - a.thisUpdate : a.number > b.number ? -1 : 1,
  );
  const selected = eligible[0];
  let revoked = false;
  const decisions = new Map();
  for (const record of known) {
    capture(() =>
      requireThat(
        record.thisUpdate >= root.notBefore && record.thisUpdate < root.notAfter,
        'CADES_CRL_SIGNER_TIME',
      ),
    );
    const authorityResult = authority(
      policy,
      root,
      'STATUS_AUTHORITY',
      record.thisUpdate,
      knowledgeTime,
    );
    const covered =
      evidenceTime !== undefined &&
      record.thisUpdate <= evidenceTime &&
      crls.some((raw) => equal(raw, record.raw));
    const authenticationTime = covered ? evidenceTime : knowledgeTime;
    const authenticity =
      Number.isFinite(rootValidUntil) && authenticationTime < rootValidUntil
        ? authorityResult
        : outcome('INDETERMINATE', 'CADES_CRL_AUTHENTICITY_UNPROVEN');
    decisions.set(record, authenticity);
  }
  for (const record of known) {
    const authenticity = decisions.get(record);
    const entry = record.revoked.get(leaf.serial.toString());
    if (entry) {
      // Superseded, for example, says nothing about another certificate of the same key.
      const keyRisk = !(entry.reasonPresent && [0, 3, 4, 5].includes(entry.reason));
      if (keyOnly && !keyRisk) continue;
      const revokedAtUse = entry.effectiveTime <= stateTime;
      // RFC 3161 section 4 distinguishes an absent reason from explicit 0.
      // EN 319 102-1 past validation may recover an old token only with a
      // separate proof of its signature before the key-risk cutoff. Material
      // evidenceTime and the token's own asserted genTime do not supply it.
      const unprovenTSA =
        purpose === 'TSA' &&
        keyRisk &&
        !(signatureEvidenceTime !== undefined && signatureEvidenceTime < entry.effectiveTime);
      if (revokedAtUse || unprovenTSA) {
        if (authenticity.overall !== 'VALID') concernsKey(authenticity);
        else if (revokedAtUse) {
          // A later complete snapshot proves absence at thisUpdate, not the
          // release instant. Hold-release acceptance is outside this profile.
          // The release is read from the highest numbered eligible CRL issued
          // by stateTime, so a later CRL issued after stateTime neither hides
          // an earlier release nor clears a hold that is current at stateTime.
          const latestByState = eligible.find((item) => item.thisUpdate <= stateTime);
          const releases = (later) =>
            decisions.get(later)?.overall === 'VALID' &&
            later.number > record.number &&
            later.thisUpdate > record.thisUpdate &&
            later.thisUpdate >= entry.revocationTime &&
            later.thisUpdate <= stateTime &&
            later.thisUpdate >= root.notBefore &&
            later.thisUpdate < root.notAfter &&
            !later.revoked.has(leaf.serial.toString());
          const unselectedHoldRelease =
            purpose !== 'TSA' &&
            entry.reasonPresent &&
            entry.reason === 6 &&
            selected &&
            conflicts.size === 0 &&
            latestByState !== undefined &&
            releases(latestByState);
          if (unselectedHoldRelease)
            checks.push(outcome('UNSUPPORTED', 'CADES_CRL_HOLD_RELEASE_UNSUPPORTED'));
          else revoked = true;
        } else concernsKey(outcome('INDETERMINATE', 'CADES_TSA_REVOKED_NO_POE'));
      }
    }
  }
  if (revoked) concernsKey(outcome('INVALID', 'CADES_CERTIFICATE_REVOKED'));
  // RFC 9608 noRevAvail (2.5.29.56): the issuer provides no revocation information for this
  // certificate, so a CRL that omits it cannot show it unrevoked. A shown revocation decides.
  else if (leaf.extensions.has('2.5.29.56'))
    checks.push(outcome('INDETERMINATE',
      purpose === 'TSA' ? 'TSA_NO_REVOCATION_AVAILABLE' : 'TARGET_NO_REVOCATION_AVAILABLE'));
  if (conflicts.size) checks.push(outcome('INDETERMINATE', 'CADES_CRL_CONFLICT'));
  if (!eligible.length)
    // Known CRLs do not count here: without a readable positive one the status is missing.
    checks.push(
      outcome(
        'INDETERMINATE',
        records.some((record) => positive.some((raw) => equal(raw, record.raw)))
          ? 'CADES_CRL_STALE'
          : 'CADES_CRL_MISSING',
      ),
    );
  else {
    checks.push(decisions.get(selected));
    // After the end of the root certificate a CRL shows a good status only through proof from
    // before that end (EN 319 102-1 clauses 5.2.6.4 and 5.6.2.4.4). This limits the positive
    // decision alone: a revocation that is authentic under the key cutoff is still reported.
    if (freshnessTime >= root.notAfter)
      checks.push(outcome('INDETERMINATE', 'CADES_ROOT_EXPIRED_NO_POE'));
    usedCRLs.push(selected.raw);
    if (purpose === 'SIGNER' && signerProofTime !== undefined) {
      const status = ({ thisUpdate }) => ({
        thisUpdate,
        issuedAfterProof: thisUpdate > signerProofTime,
      });
      signerRevocationStatus = status(selected);
      // Keep the original evidence dependencies and hold-release decision.
      if (
        decisions.get(selected).overall === 'VALID' &&
        signerCRLTooOld({ signerRevocationStatus }, policy, signerProofTime)
      ) {
        const fresh = eligible.find(
          (record) =>
            decisions.get(record).overall === 'VALID' &&
            record.thisUpdate > signerProofTime - policy.maximumRevocationFreshness,
        );
        if (fresh) {
          signerRevocationStatus = status(fresh);
          usedCRLs.push(fresh.raw);
        }
      }
      Object.freeze(signerRevocationStatus);
    }
  }
  // After the end of the TSA certificate its key can still sign any time. A timestamp then needs a
  // later authenticated proof from before that end that this very token existed.
  if (purpose === 'TSA' && (signatureEvidenceTime ?? knowledgeTime) >= leaf.notAfter)
    checks.push(outcome('INDETERMINATE', 'CADES_TSA_EXPIRED_NO_POE'));
  // The caller states what was known at knowledgeTime, and an authentic CRL from after that time
  // contradicts it. The entries of that CRL are not looked at: they neither help nor revoke.
  if (records.some((record) => record.thisUpdate > knowledgeTime))
    checks.push(outcome('INDETERMINATE', 'CADES_CRL_NOT_YET_KNOWN'));
  return finish();
}
