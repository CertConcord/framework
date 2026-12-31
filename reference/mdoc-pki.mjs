import { createHash } from 'node:crypto';
import { seq, der, octet, oid, parseDER, spki, requireThat, equal, now } from './core.mjs';
import {
  issueCertificate,
  parseCertificate,
  extension,
  profiles,
  validateCertificate,
} from './pki.mjs';
import { reportingFaults } from './no-revocation.mjs';

/** The key identifier of RFC 5280 section 4.2.1.2 method 1, which RFC 6960 uses for a responder. */
export const ski = (key) =>
  createHash('sha1')
    .update(parseDER(spki(key)).children[1].value.subarray(1))
    .digest();
// MDOC_SIGNING_PQ_V3 is the document-signer certificate of the selected native
// signer mdoc suite (mdoc-signing v3): an ML-DSA-65 leaf under an ML-DSA-65
// IACA. It is an experimental extension, not an ISO mdoc certificate profile, and
// it has no reader role.
export const MDOC_SIGNING_PQ_CERTIFICATE_PROFILE = 'MDOC_SIGNING_PQ_V3';
const pqProfile = (certificateProfile) => certificateProfile === MDOC_SIGNING_PQ_CERTIFICATE_PROFILE;
const suiteKey = (certificateProfile, key) =>
  pqProfile(certificateProfile)
    ? key?.asymmetricKeyType === 'ml-dsa-65'
    : key?.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1';
function roleProfile(certificateProfile, reader) {
  requireThat(
    ['ISO_MDOC', 'EUDI_PID_ARF_1_4'].includes(certificateProfile) ||
      (pqProfile(certificateProfile) && !reader),
    'MDOC_CERTIFICATE_SUITE',
  );
  return certificateProfile === 'EUDI_PID_ARF_1_4'
    ? reader
      ? 'CERTCONCORD-MDOC-PID-READER-ARF14'
      : 'CERTCONCORD-MDOC-PID-DS-ARF14'
    : reader
      ? 'CERTCONCORD-MDOC-READER-v1'
      : 'CERTCONCORD-MDOC-DS-v1';
}
function distribution(url) {
  requireThat(new URL(url).protocol === 'https:', 'MDOC_CRL_URL');
  return extension('2.5.29.31', seq(seq(der(0xa0, der(0xa0, der(0x86, Buffer.from(url)))))));
}
export function issueIACA({
  publicKey,
  privateKey,
  subject,
  serial,
  issuerAltName,
  crlURL,
  notBefore = now() - 60,
  notAfter = now() + 365 * 86400,
}) {
  requireThat(['ec', 'ml-dsa-65'].includes(publicKey.asymmetricKeyType), 'MDOC_IACA_ALGORITHM');
  return issueCertificate(
    {
      publicKey,
      subject,
      issuer: subject,
      serial,
      ca: true,
      notBefore,
      notAfter,
      subjectKeyIdentifier: ski(publicKey),
      extraExtensions: [
        extension('2.5.29.35', seq(der(0x80, ski(publicKey)))),
        extension('2.5.29.18', seq(der(0x86, Buffer.from(issuerAltName)))),
        distribution(crlURL),
      ],
    },
    privateKey,
  );
}
export function issueMdocCertificate({
  publicKey,
  subject,
  serial,
  issuerCertificate,
  issuerKey,
  reader = false,
  certificateProfile = 'ISO_MDOC',
  notBefore = now() - 60,
  notAfter = now() + 86400,
}) {
  const issuer = parseCertificate(issuerCertificate);
  requireThat(
    suiteKey(certificateProfile, publicKey) &&
      (!pqProfile(certificateProfile) || issuer.publicKey.asymmetricKeyType === 'ml-dsa-65') &&
      notBefore >= issuer.notBefore &&
      notAfter <= issuer.notAfter,
    'MDOC_CERTIFICATE_PARAMETERS',
  );
  return issueCertificate(
    {
      publicKey,
      subject,
      serial,
      issuer: issuer.subject,
      issuerCertificate,
      profileID: roleProfile(certificateProfile, reader),
      notBefore,
      notAfter,
      subjectKeyIdentifier: ski(publicKey),
      extraExtensions: [
        extension(
          '2.5.29.35',
          seq(der(0x80, parseDER(issuer.extensions.get('2.5.29.14').value).value)),
        ),
        ...['2.5.29.18', '2.5.29.31'].map((id) => {
          requireThat(issuer.extensions.has(id), 'MDOC_IACA_EXTENSIONS');
          return extension(id, issuer.extensions.get(id).value);
        }),
      ],
    },
    issuerKey,
  );
}
/**
 * Check a document signer or reader certificate of the selected profile. The profile requires CRL
 * distribution points, so noRevAvail always contradicts them; that is refused last, or noted with
 * the `hold` of a caller that reports it.
 */
export function validateMdocCertificate(certificate, options, hold) {
  return reportingFaults(hold, (hold) => mdocCertificateFacts(certificate, options, hold));
}
function mdocCertificateFacts(
  certificate,
  { issuerKey, reader = false, certificateProfile = 'ISO_MDOC', at = now() } = {},
  hold,
) {
  const profileID = roleProfile(certificateProfile, reader);
  hold(parseCertificate(certificate, { deferUnsupported: true }).extensions, 'MDOC', {
    place: 'LEAF',
  });
  const c = issuerKey
    ? validateCertificate(certificate, issuerKey, { profileID, at }, hold)
    : parseCertificate(certificate);
  requireThat(
    suiteKey(certificateProfile, c.publicKey) &&
      at >= c.notBefore &&
      at < c.notAfter &&
      equal(c.extensions.get('2.5.29.19')?.value, seq()),
    'MDOC_CERTIFICATE_PROFILE',
  );
  const eku = c.extensions.get('2.5.29.37');
  requireThat(
    eku?.critical &&
      parseDER(eku.value).children.length === 1 &&
      parseDER(eku.value).children[0].raw.equals(oid(profiles[profileID].eku)),
    'MDOC_CERTIFICATE_EKU',
  );
  requireThat(
    c.extensions.get('2.5.29.15')?.critical &&
      equal(parseDER(c.extensions.get('2.5.29.15').value).value, Buffer.from([7, 128])),
    'MDOC_CERTIFICATE_KU',
  );
  for (const id of ['2.5.29.14', '2.5.29.35', '2.5.29.18', '2.5.29.31'])
    requireThat(
      c.extensions.has(id) && !c.extensions.get(id).critical,
      'MDOC_CERTIFICATE_EXTENSION',
    );
  return c;
}
