// Synthetic MTC issuer fixture for log rotation tests: one CA (and a second issuing key) under
// CA ID 32473.10, an RA, three mirrors and their authorities. All keys are ML-DSA. The issuer
// journal is the caller's when given (for example a PostgreSQL journal), otherwise in memory.
import { generate, random, now, keyID, spki, H } from './core.mjs';
import { issueCertificate, name } from './pki.mjs';
import { Journal } from './state.mjs';
import { RegistrationAuthority, createCSR } from './enrollment.mjs';
import { MTCIssuer } from './issuance.mjs';
import { Mirror } from './mtc.mjs';
import { IndexedMerkleLog } from './storage/merkle.mjs';
import { exampleAuthorityResolver } from './example-authorities.mjs';

export const rotationCAID = '32473.10';
export const rotationProfileID = 'CERTCONCORD-PERSON-SIGN-v1';

export function mtcLogRotationFixture({ journal: issuerJournal } = {}) {
  const caID = rotationCAID,
    profileID = rotationProfileID;
  const journals = [];
  const journal = () => {
    const j = new Journal();
    journals.push(j);
    return j;
  };
  const trustDomainID = random(),
    policyHash = random(64),
    rtmHash = H('SyntheticRTM', {});
  const ca = generate('ml-dsa-87'),
    otherCA = generate('ml-dsa-87'),
    raKey = generate('ml-dsa-87');
  const raCertificate = issueCertificate(
    {
      publicKey: raKey.publicKey,
      issuer: name('Synthetic CA'),
      subject: name('Synthetic RA'),
      serial: 1,
      profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
    },
    ca.privateKey,
  );
  const rawKey = (publicKey, roles) => ({
    mode: 'RAW_KEY',
    publicKeyDER: spki(publicKey),
    knownAt: now() - 60,
    validFrom: now() - 60,
    validUntil: now() + 86400,
    roles,
  });
  const members = [0, 1, 2].map((i) => ({
    id: '32473.' + (20 + i),
    operatorID: 'op-' + i,
    ...generate('ml-dsa-87'),
  }));
  const scope = {
    trustDomainID,
    issuerID: caID,
    issuerKeyID: keyID(ca.publicKey),
    representation: 'MTC',
  };
  const authorityResolver = exampleAuthorityResolver({
    trustDomainID,
    authorities: [
      { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
      rawKey(ca.publicKey, ['ISSUER']),
      rawKey(otherCA.publicKey, ['ISSUER']),
      ...members.map((m) => rawKey(m.publicKey, ['COSIGNER'])),
    ],
  });
  const trust = {
    caID,
    caPublicKey: ca.publicKey,
    members,
    threshold: 2,
    policyHash,
    rtmHash,
    membershipEpoch: 1,
    revokedRanges: [],
  };
  let shared = issuerJournal ?? journal();
  const mirrors = members.map(
    (m) => new Mirror({ journal: journal(), id: m.id, privateKey: m.privateKey }),
  );
  const ra = new RegistrationAuthority({
    journal: journal(),
    certificate: raCertificate,
    privateKey: raKey.privateKey,
    approve: async () => ({ approved: true }),
  });
  const issuer = (logNumber, over = {}) =>
    new MTCIssuer({
      ...trust,
      journal: shared,
      raCertificate,
      privateKey: ca.privateKey,
      logNumber,
      mirrors,
      allowedProfiles: [profileID],
      issuanceScope: scope,
      authorityResolver,
      ...over,
    });
  const request = async (issuanceScope = scope) => {
    const key = generate('ml-dsa-65');
    const csr = createCSR({ subject: name('Synthetic subject'), ...key });
    const rar = await ra.authorize({
      issuanceScope,
      profileID,
      policyHash,
      identityEvidenceHash: random(64),
      subjectID: random(),
      csr,
    });
    return { csr, rar };
  };
  const logSize = (logNumber) =>
    new IndexedMerkleLog(shared, 'mtc:' + caID + '.0.' + logNumber).head().size;
  // A reopened issuer journal replaces the shared one for later issuers.
  const useJournal = (j) => {
    shared = j;
  };
  const close = () => journals.forEach((j) => j.close());
  return {
    trust,
    scope,
    otherCA,
    issuer,
    request,
    logSize,
    useJournal,
    get shared() {
      return shared;
    },
    close,
    mirrors,
  };
}
