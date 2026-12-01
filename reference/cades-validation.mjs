import { X509Certificate, verify as verifySignature } from 'node:crypto';
import { isIP } from 'node:net';
import { domainToASCII, domainToUnicode } from 'node:url';
import {
  parseDER,
  oidText,
  intValue,
  equal,
  keyID,
  sha256,
  requireThat,
  ProtocolError,
} from './core.mjs';
import { parseCertificate, validateKeyUsage, generalizedTime } from './pki.mjs';
import { sameDistinguishedName } from './x509-name.mjs';

const ES256 = '1.2.840.10045.4.3.2';
const SHA256 = '2.16.840.1.101.3.4.2.1';
const TSA_EKU = '1.3.6.1.5.5.7.3.8';
const EMAIL_EKU = '1.3.6.1.5.5.7.3.4';
const EMAIL_NAME = '1.2.840.113549.1.9.1';
const SMTP_UTF8_NAME = '1.3.6.1.5.5.7.8.9';
const RSA_KEY = '1.2.840.113549.1.1.1';
const GENERAL_NAME_TAGS = new Set([0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88]);
const DIRECTORY_STRING_TAGS = new Set([0x0c, 0x13, 0x14, 0x1c, 0x1e]);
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
const mailPurpose = (purpose) => ['SMIME_SIGNING', 'SMIME_RECIPIENT_ENCRYPTION'].includes(purpose);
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
  const parsed = parseCertificate(raw),
    native = new X509Certificate(raw);
  if (parsed.serial === 0n)
    throw Object.assign(new ProtocolError('CADES_CERTIFICATE_SERIAL_UNSUPPORTED'), {
      overall: 'UNSUPPORTED',
    });
  return { ...parsed, native };
}

function mailRequire(condition, reason, overall = 'INVALID') {
  if (!condition) throw Object.assign(new ProtocolError(reason), { overall });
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
    const domainStart = name.value.lastIndexOf(0x40) + 1;
    return domainStart === 0 || name.value[domainStart] === 0x5b ||
      !sanHasInteriorEmptyLabel(name.value, domainStart);
  }
  return true;
}

function directoryString(wrapper) {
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
  throw new ProtocolError('CADES_CRL_GENERAL_NAME_UNSUPPORTED'); // TeletexString
}

function recipientKey(cert) {
  mailRequire(
    cert.publicKey.asymmetricKeyType === 'rsa' &&
      [3072, 4096].includes(cert.publicKey.asymmetricKeyDetails?.modulusLength),
    'SMIME_RECIPIENT_KEY_ALGORITHM_UNSUPPORTED',
    'UNSUPPORTED',
  );
  const algorithm = parseDER(cert.spki).children[0];
  mailRequire(
    algorithm?.tag === 0x30 &&
      algorithm.children?.[0]?.tag === 6 &&
      oidText(algorithm.children[0]) === RSA_KEY,
    'SMIME_RECIPIENT_KEY_ALGORITHM_UNSUPPORTED',
    'UNSUPPORTED',
  );
  mailRequire(
    algorithm.children.length === 2 && equal(algorithm.children[1].raw, Buffer.from('0500', 'hex')),
    'SMIME_RSA_KEY_PARAMETERS',
  );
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
    const points = parseDER(value);
    requireThat(
      points.tag === 0x30 && points.children?.length > 0,
      reason,
    );
    for (const point of points.children) {
      const fields = point.children;
      requireThat(
        point.tag === 0x30 && fields?.length > 0 &&
          fields.every((field, index) =>
            [0xa0, 0x81, 0xa2].includes(field.tag) &&
            (index === 0 ||
              [0xa0, 0x81, 0xa2].indexOf(fields[index - 1].tag) <
                [0xa0, 0x81, 0xa2].indexOf(field.tag))) &&
          fields.some((field) => [0xa0, 0xa2].includes(field.tag)),
        reason,
      );
      for (const field of fields) {
        if (field.tag === 0xa0) {
          const name = field.children?.[0];
          requireThat(field.children.length === 1 &&
            ((name.tag === 0xa0 && name.children?.length > 0 &&
              name.children.every((entry) => GENERAL_NAME_TAGS.has(entry.tag) &&
                entry.value.length > 0 &&
                (entry.tag !== 0x86 || entry.value.every((byte) => byte < 128)))) ||
             (name.tag === 0xa1 && name.children?.length > 0)),
          reason);
        } else if (field.tag === 0x81) {
          const bits = field.value, unused = bits[0];
          requireThat(bits.length > 1 && unused <= 7 &&
            (bits.at(-1) & ((1 << unused) - 1)) === 0 &&
            (bits[1] & 0x80) === 0,
          reason);
        } else {
          requireThat(field.children?.length > 0,
            reason);
          for (const name of field.children) {
            if (name.tag === 0xa4 && name.children?.length === 1)
              requireThat(!equal(name.children[0].raw, issuer),
                reason);
          }
        }
      }
    }
  } else if (id === '1.3.6.1.5.5.7.1.1') {
    const descriptions = parseDER(value);
    requireThat(descriptions.tag === 0x30 && descriptions.children?.length > 0 &&
      descriptions.children.every((entry) => entry.tag === 0x30 &&
        entry.children?.length === 2 && entry.children[0].tag === 6 &&
        GENERAL_NAME_TAGS.has(entry.children[1].tag)),
      'CADES_CERTIFICATE_AIA');
  } else if (id === '1.3.6.1.5.5.7.1.11') {
    const descriptions = parseDER(value);
    requireThat(descriptions.tag === 0x30 && descriptions.children?.length > 0 &&
      descriptions.children.every((entry) => entry.tag === 0x30 &&
        entry.children?.length === 2 && entry.children[0].tag === 6 &&
        GENERAL_NAME_TAGS.has(entry.children[1].tag)),
      'CADES_CERTIFICATE_SIA');
  } else if (id === '2.5.29.18') {
    const names = parseDER(value);
    requireThat(names.tag === 0x30 && names.children?.length > 0,
      'CADES_CERTIFICATE_IAN');
  } else if (id === '2.5.29.32') {
    const policies = parseDER(value);
    requireThat(policies.tag === 0x30 && policies.children?.length > 0,
      'CADES_CERTIFICATE_POLICIES');
    const seen = new Set();
    for (const policy of policies.children) {
      const fields = policy.children;
      requireThat(policy.tag === 0x30 && [1, 2].includes(fields?.length) &&
        fields[0].tag === 6, 'CADES_CERTIFICATE_POLICIES');
      const policyID = oidText(fields[0]);
      requireThat(!seen.has(policyID), 'CADES_CERTIFICATE_POLICIES');
      seen.add(policyID);
      if (fields.length === 2) {
        const qualifiers = fields[1];
        requireThat(qualifiers.tag === 0x30 && qualifiers.children?.length > 0 &&
          qualifiers.children.every((entry) => entry.tag === 0x30 &&
            entry.children?.length === 2 && entry.children[0].tag === 6),
        'CADES_CERTIFICATE_POLICIES');
        for (const entry of qualifiers.children) oidText(entry.children[0]);
      }
    }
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
  if (mailPurpose(purpose)) permitted.add('2.5.29.17');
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
  if (purpose === 'SMIME_RECIPIENT_ENCRYPTION') recipientKey(cert);
  else p256(cert.publicKey);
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

function authorityKeyBinding(value, issuer) {
  requireThat(value && !value.critical, 'CADES_AUTHORITY_KEY_IDENTIFIER_REQUIRED');
  const parsed = parseDER(value.value);
  requireThat(
    parsed.tag === 0x30 && parsed.children?.length === 1 && parsed.children[0].tag === 0x80,
    'CADES_AUTHORITY_KEY_IDENTIFIER_UNSUPPORTED',
  );
  const expected = keyIdentifier(issuer);
  requireThat(expected && equal(parsed.children[0].value, expected), 'CADES_AUTHORITY_KEY_BINDING');
}

function certificateUsage(cert, purpose, mail = false) {
  const usage = validateKeyUsage(
    cert.extensions.get('2.5.29.15'),
    undefined,
    'CADES_CERTIFICATE_KEY_USAGE',
  );
  const basic = cert.extensions.get('2.5.29.19');
  if (mail) mailRequire(cert.extensions.get('2.5.29.15')?.critical, 'SMIME_KEY_USAGE_CRITICAL');
  if (purpose === 'ROOT') {
    requireThat(
      cert.native.ca && basic?.critical && (usage[0] & 6) === 6,
      'CADES_ROOT_CONSTRAINTS',
    );
    const constraints = parseDER(basic.value);
    requireThat(
      constraints.tag === 0x30 &&
        [1, 2].includes(constraints.children?.length) &&
        equal(constraints.children[0].raw, Buffer.from('0101ff', 'hex')) &&
        (!constraints.children[1] ||
          (constraints.children[1].tag === 2 && intValue(constraints.children[1]) >= 0n)),
      'CADES_ROOT_CONSTRAINTS',
    );
    requireThat(!cert.extensions.has('2.5.29.37'), 'CADES_ROOT_EKU_UNSUPPORTED');
  } else {
    const requiredUsage = purpose === 'SMIME_RECIPIENT_ENCRYPTION' ? 0x20 : 0x80;
    requireThat(
      !cert.native.ca && (usage[0] & requiredUsage) !== 0 && (usage[0] & 6) === 0,
      purpose === 'SMIME_RECIPIENT_ENCRYPTION'
        ? 'SMIME_RECIPIENT_KEY_USAGE'
        : 'CADES_SIGNER_KEY_USAGE',
    );
    if (purpose === 'SIGNER') {
      const algorithm = parseDER(cert.spki).children[0];
      if (oidText(algorithm.children[0]) === '1.2.840.10045.2.1') {
        const keyAgreement = (usage[0] & 0x08) !== 0;
        const encipherOnly = (usage[0] & 0x01) !== 0;
        const decipherOnly = (usage[1] & 0x80) !== 0;
        requireThat(
          (usage[0] & 0x36) === 0 &&
            (!(encipherOnly || decipherOnly) || keyAgreement) &&
            !(encipherOnly && decipherOnly),
          'CADES_SIGNER_EC_KEY_USAGE',
        );
      }
    }
    if (basic) {
      const constraints = parseDER(basic.value);
      requireThat(
        constraints.tag === 0x30 && constraints.children?.length === 0,
        'CADES_END_ENTITY_CONSTRAINTS',
      );
    }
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
    } else if (mailPurpose(purpose)) {
      const values = eku && parseDER(eku.value);
      mailRequire(
        values?.tag === 0x30 &&
          values.children?.length > 0 &&
          values.children.every((value) => value.tag === 6),
        'SMIME_EMAIL_PROTECTION_REQUIRED',
      );
      const identifiers = values.children.map(oidText);
      mailRequire(identifiers.includes(EMAIL_EKU), 'SMIME_EMAIL_PROTECTION_REQUIRED');
    } else {
      requireThat(!eku, 'CADES_SIGNER_EKU_UNSUPPORTED');
    }
  }
}

function certificateMailNames(cert) {
  const extension = cert.extensions.get('2.5.29.17'),
    rfc822Names = [],
    otherGeneralNames = [];
  let legacySubjectEmailPresent = false;
  const subject = parseDER(cert.subject);
  mailRequire(subject.tag === 0x30 && subject.children, 'SMIME_CERTIFICATE_NAME_ENCODING');
  for (const rdn of subject.children) {
    mailRequire(rdn.tag === 0x31 && rdn.children?.length > 0, 'SMIME_CERTIFICATE_NAME_ENCODING');
    for (const attribute of rdn.children) {
      const values = attribute.children;
      mailRequire(
        attribute.tag === 0x30 && values?.length === 2 && values[0].tag === 6,
        'SMIME_CERTIFICATE_NAME_ENCODING',
      );
      if (oidText(values[0]) === EMAIL_NAME) {
        mailRequire(
          values[1].tag === 0x16 &&
            values[1].value.length > 0 &&
            values[1].value.length <= 255 &&
            values[1].value.every((octet) => octet <= 0x7f),
          'SMIME_CERTIFICATE_NAME_ENCODING',
        );
        legacySubjectEmailPresent = true;
      }
    }
  }
  if (extension) {
    const names = parseDER(extension.value);
    mailRequire(
      names.tag === 0x30 && names.children?.length > 0,
      'SMIME_CERTIFICATE_NAME_ENCODING',
    );
    for (const name of names.children) {
      mailRequire(
        [0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88].includes(name.tag),
        'SMIME_CERTIFICATE_NAME_ENCODING',
      );
      if (name.tag === 0x81) {
        mailRequire(
          name.value.length > 0 && name.value.every((octet) => octet <= 0x7f),
          'SMIME_CERTIFICATE_NAME_ENCODING',
        );
        rfc822Names.push(
          Object.freeze({
            rawDER: Buffer.from(name.raw),
            valueBytes: Buffer.from(name.value),
            value: name.value.toString('ascii'),
          }),
        );
      } else {
        let typeOID = null;
        if (name.tag === 0xa0) {
          mailRequire(
            name.children?.length === 2 &&
              name.children[0].tag === 6 &&
              name.children[1].tag === 0xa0 &&
              name.children[1].children?.length === 1,
            'SMIME_CERTIFICATE_NAME_ENCODING',
          );
          typeOID = oidText(name.children[0]);
        }
        otherGeneralNames.push(
          Object.freeze({ tag: name.tag, rawDER: Buffer.from(name.raw), typeOID }),
        );
      }
    }
  }
  return Object.freeze({
    sanPresent: Boolean(extension),
    rfc822Names: Object.freeze(rfc822Names),
    legacySubjectEmailPresent,
    otherGeneralNames: Object.freeze(otherGeneralNames),
    preferredSource: rfc822Names.length ? 'SAN_RFC822' : 'NONE',
  });
}

function mailNameProfile(cert, names) {
  mailRequire(
    !cert.extensions.get('2.5.29.17')?.critical || names.otherGeneralNames.length === 0,
    'SMIME_CRITICAL_SAN_UNSUPPORTED',
    'UNSUPPORTED',
  );
  mailRequire(
    !names.otherGeneralNames.some((name) => name.typeOID === SMTP_UTF8_NAME),
    'SMIME_EMAIL_NAME_UNSUPPORTED',
    'UNSUPPORTED',
  );
  mailRequire(
    names.rfc822Names.length > 0 || !names.legacySubjectEmailPresent,
    'SMIME_LEGACY_EMAIL_NAME_UNSUPPORTED',
    'UNSUPPORTED',
  );
}

function authority(policy, cert, role, stateTime, knowledgeTime) {
  if (typeof policy.authorityResolver !== 'function')
    return outcome('INDETERMINATE', 'CADES_AUTHORITY_RESOLVER_REQUIRED');
  try {
    const decision = policy.authorityResolver({
      certificate: Buffer.from(cert.raw),
      role,
      scope: { ...policy.scope, trustDomainID: Buffer.from(policy.scope.trustDomainID) },
      stateTime,
      knowledgeTime,
    });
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
  requireThat(
    fields?.length >= 5 && fields[0].tag === 2 && intValue(fields[0]) === 1n,
    'CADES_CRL_VERSION_UNSUPPORTED',
  );
  requireThat(
    fields[1].tag === 0x30 && equal(fields[1].raw, parts[1].raw) && fields[2].tag === 0x30,
    'CADES_CRL_ALGORITHM',
  );
  if (!equal(fields[2].raw, issuer.subject)) return undefined;
  requireThat(
    parts[1].children?.length === 1 &&
      parts[1].children[0].tag === 6 &&
      oidText(parts[1].children[0]) === ES256,
    'CADES_CRL_ALGORITHM_UNSUPPORTED',
  );
  requireThat(
    verifySignature('sha256', tbs.raw, issuer.publicKey, parts[2].value.subarray(1)),
    'CADES_CRL_SIGNATURE',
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
  return validateMaterial(input);
}

/** Current-use mail material admission; this does not authenticate a mailbox. */
export function validateSmimeMaterial(input) {
  const allowed = new Set([
    'certificate',
    'certificates',
    'crls',
    'knowledgeTime',
    'purpose',
    'policy',
  ]);
  const validInput =
    input !== null &&
    typeof input === 'object' &&
    !Array.isArray(input) &&
    Object.keys(input).every((key) => allowed.has(key));
  return validateMaterial(
    {
      ...input,
      certificate: Buffer.isBuffer(input?.certificate)
        ? Buffer.from(input.certificate)
        : input?.certificate,
      stateTime: input?.knowledgeTime,
      knownCRLs: [],
      evidenceTime: undefined,
      signatureEvidenceTime: undefined,
    },
    { mail: true, validInput },
  );
}

function validateMaterial(
  {
    certificate: raw,
    certificates = [],
    crls = [],
    knownCRLs = [],
    purpose,
    stateTime,
    knowledgeTime,
    evidenceTime,
    signatureEvidenceTime,
    policy = {},
  },
  { mail = false, validInput: validMailInput = true } = {},
) {
  const checks = [],
    usedCertificates = [],
    usedCRLs = [],
    ordinaryTimeCheckIndexes = [];
  let validUntil,
    rootValidUntil,
    leaf,
    root,
    identity = null;
  const capture = (operation) => {
    try {
      return operation();
    } catch (error) {
      checks.push(classified(error));
      return undefined;
    }
  };
  const finish = () => {
    const failure = ['INVALID', 'UNSUPPORTED', 'INDETERMINATE']
      .map((kind) => checks.find((check) => check.overall === kind))
      .find(Boolean);
    if (mail) {
      const validity = (cert) =>
        cert
          ? Object.freeze({
              certificateHash: sha256(cert.raw),
              notBefore: cert.notBefore,
              notAfter: cert.notAfter,
              atKnowledgeTime:
                knowledgeTime < cert.notBefore
                  ? 'NOT_YET_VALID'
                  : knowledgeTime >= cert.notAfter
                    ? 'EXPIRED'
                    : 'WITHIN',
            })
          : null;
      const knownInvalidCheckIndexes = checks.flatMap((check, index) =>
        check.overall === 'INVALID' && !ordinaryTimeCheckIndexes.includes(index) ? [index] : [],
      );
      return Object.freeze({
        overall: failure?.overall ?? 'VALID',
        reason: failure?.reason ?? (failure ? 'SMIME_MATERIAL_INVALID' : 'SMIME_MATERIAL_VALID'),
        purpose,
        stateTime,
        knowledgeTime,
        validUntil: validUntil ?? null,
        identity,
        currentValidity: Object.freeze({ leaf: validity(leaf), root: validity(root) }),
        usedCertificates: Object.freeze(unique(usedCertificates)),
        usedCRLs: Object.freeze(unique(usedCRLs)),
        checks: Object.freeze(checks.map((check) => Object.freeze({ ...check }))),
        ordinaryTimeCheckIndexes: Object.freeze([...ordinaryTimeCheckIndexes]),
        knownInvalidCheckIndexes: Object.freeze(knownInvalidCheckIndexes),
      });
    }
    return Object.freeze({
      ...(failure ?? outcome('VALID', 'CADES_MATERIAL_VALID')),
      purpose,
      stateTime,
      knowledgeTime,
      validUntil,
      usedCertificates: unique(usedCertificates),
      usedCRLs: unique(usedCRLs),
      checks,
    });
  };
  const validInput = capture(() => {
    if (mail)
      mailRequire(
        validMailInput && Number.isSafeInteger(knowledgeTime) && knowledgeTime >= 0,
        'SMIME_MATERIAL_INPUT_INVALID',
      );
    requireThat(
      (mail ? mailPurpose(purpose) : ['SIGNER', 'TSA'].includes(purpose)) &&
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
      if (mail) {
        mailRequire(Array.isArray(values), 'SMIME_MATERIAL_INPUT_INVALID');
        mailRequire(values.length <= 32, 'SMIME_MATERIAL_LIMIT_UNSUPPORTED', 'UNSUPPORTED');
        mailRequire(Array.from(values).every(Buffer.isBuffer), 'SMIME_MATERIAL_INPUT_INVALID');
      } else {
        requireThat(
          Array.isArray(values) && values.length <= 128 && values.every(Buffer.isBuffer),
          'CADES_MATERIAL_LIMIT',
        );
      }
    }
    requireThat(
      Buffer.isBuffer(policy.scope?.trustDomainID) &&
        policy.scope.trustDomainID.length === 32 &&
        typeof policy.scope.issuerID === 'string' &&
        policy.scope.issuerID.length > 0 &&
        policy.scope.representation === 'X509',
      'CADES_AUTHORITY_SCOPE_REQUIRED',
    );
    if (mail)
      mailRequire(
        policy.scope.profileID === 'certconcord-smime-application-v1' &&
          policy.scope.purpose === purpose &&
          Object.entries(policy.scope).every(
            ([key, value]) =>
              ['trustDomainID', 'profileID', 'issuerID', 'representation', 'purpose'].includes(
                key,
              ) &&
              (key === 'trustDomainID' || (typeof value === 'string' && value.length > 0)),
          ),
        'SMIME_AUTHORITY_SCOPE',
      );
    // Resolver callbacks cannot replace the caller's inputs or protection policy mid-validation.
    certificates = unique(certificates);
    crls = unique(crls);
    knownCRLs = unique(knownCRLs);
    policy = {
      ...policy,
      scope: { ...policy.scope, trustDomainID: Buffer.from(policy.scope.trustDomainID) },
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
  leaf = capture(() => certificate(raw));
  if (!leaf) return finish();
  usedCertificates.push(leaf.raw);
  capture(() => certificateProfile(leaf, purpose));
  capture(() => certificateUsage(leaf, purpose, mail));
  if (mail) {
    const names = capture(() => certificateMailNames(leaf));
    if (names) {
      identity = Object.freeze({
        certificateHash: sha256(leaf.raw),
        keyID: keyID(leaf.publicKey),
        publicKeyDER: Buffer.from(leaf.spki),
        certificateNames: names,
      });
      capture(() => mailNameProfile(leaf, names));
    }
  }
  const leafTimeIndex = checks.length;
  capture(() =>
    requireThat(stateTime >= leaf.notBefore && stateTime < leaf.notAfter, 'CADES_CERTIFICATE_TIME'),
  );
  if (mail && stateTime >= leaf.notAfter && checks.length > leafTimeIndex)
    ordinaryTimeCheckIndexes.push(leafTimeIndex);
  const anchors = (policy.trustedRoots ?? [])
    .map((raw) => capture(() => certificate(raw)))
    .filter(Boolean);
  const matches = anchors.filter((candidate) =>
    capture(() => sameDistinguishedName(candidate.subject, leaf.issuer)),
  );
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
  capture(() => certificateUsage(root, 'ROOT', mail));
  capture(() =>
    requireThat(
      equal(root.subject, root.issuer) && root.native.verify(root.publicKey),
      'CADES_ROOT_SIGNATURE',
    ),
  );
  capture(() => requireThat(leaf.native.verify(root.publicKey), 'CADES_CERTIFICATE_SIGNATURE'));
  capture(() => authorityKeyBinding(leaf.extensions.get('2.5.29.35'), root));
  const rootTimeIndex = checks.length;
  capture(() =>
    requireThat(stateTime >= root.notBefore && stateTime < root.notAfter, 'CADES_ROOT_TIME'),
  );
  if (mail && stateTime >= root.notAfter && checks.length > rootTimeIndex)
    ordinaryTimeCheckIndexes.push(rootTimeIndex);
  const issuerCheck = authority(policy, root, 'ISSUER', stateTime, knowledgeTime);
  // AUTHORITY_EXPIRED does not distinguish an ended appointment from certificate
  // expiry. For a received signature without POE either ordinary historical use
  // is unproven; this index never turns admission into VALID. Other authority,
  // revocation and explicit protection failures retain their original outcomes.
  if (
    mail &&
    stateTime >= root.notAfter &&
    issuerCheck.overall === 'INVALID' &&
    issuerCheck.reason === 'AUTHORITY_EXPIRED' &&
    issuerCheck.authorityStateTime === stateTime
  )
    ordinaryTimeCheckIndexes.push(checks.length);
  checks.push(issuerCheck);
  if (purpose === 'TSA')
    checks.push(authority(policy, leaf, 'TIMESTAMP_AUTHORITY', stateTime, knowledgeTime));
  capture(() => {
    rootValidUntil = protectionDeadline(policy, root);
    validUntil = Math.min(protectionDeadline(policy, leaf), rootValidUntil);
    requireThat(stateTime < validUntil, 'CADES_KEY_PROTECTION_EXPIRED');
  });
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
      const revokedAtUse = entry.effectiveTime <= stateTime;
      // RFC 3161 section 4 distinguishes an absent reason from explicit 0.
      // EN 319 102-1 past validation may recover an old token only with a
      // separate proof of its signature before the key-risk cutoff. Material
      // evidenceTime and the token's own asserted genTime do not supply it.
      const unprovenTSA =
        purpose === 'TSA' &&
        !(entry.reasonPresent && [0, 3, 4, 5].includes(entry.reason)) &&
        !(signatureEvidenceTime !== undefined && signatureEvidenceTime < entry.effectiveTime);
      if (revokedAtUse || unprovenTSA) {
        if (authenticity.overall !== 'VALID') checks.push(authenticity);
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
        } else checks.push(outcome('INDETERMINATE', 'CADES_TSA_REVOKED_NO_POE'));
      }
    }
  }
  if (revoked) checks.push(outcome('INVALID', 'CADES_CERTIFICATE_REVOKED'));
  // RFC 9608 noRevAvail (2.5.29.56): the issuer provides no revocation information for this
  // certificate, so a CRL that omits it cannot show it unrevoked. A shown revocation decides.
  else if (leaf.extensions.has('2.5.29.56'))
    checks.push(outcome('INDETERMINATE',
      purpose === 'TSA' ? 'TSA_NO_REVOCATION_AVAILABLE' : 'TARGET_NO_REVOCATION_AVAILABLE'));
  if (conflicts.size) checks.push(outcome('INDETERMINATE', 'CADES_CRL_CONFLICT'));
  if (!eligible.length)
    checks.push(outcome('INDETERMINATE', records.length ? 'CADES_CRL_STALE' : 'CADES_CRL_MISSING'));
  else {
    checks.push(decisions.get(eligible[0]));
    usedCRLs.push(eligible[0].raw);
  }
  return finish();
}
