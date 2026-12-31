import { sign } from './core.mjs';
import { certificateFromTBS, tbsCertificate } from './pki.mjs';

export function issueUncheckedCertificateForTest(options, issuerKey) {
  const signatureAlgorithm = issuerKey.asymmetricKeyType;
  const tbs = tbsCertificate({ ...options, signatureAlgorithm });
  return certificateFromTBS(tbs, signatureAlgorithm,
    sign(tbs, issuerKey, { primitive: 'pki.issueCertificate' }));
}
