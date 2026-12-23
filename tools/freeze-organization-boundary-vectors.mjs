import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as c from '../reference/core.mjs';
import { readControl } from '../reference/state.mjs';
import { verifyCMS } from '../reference/pki.mjs';
import { manifestPublicationImprint } from '../reference/retained-authorities.mjs';
import { copy } from '../reference/organization-delegation-fixtures.mjs';
import { createIndependentOrganizationHistoryFixture } from '../reference/fixtures-history-independent.mjs';
import {
  organizationHistoryBoundarySemantics,
  assertOrganizationHistoryBoundaryInput,
  assertOrganizationHistoryBoundaryOutcome,
} from '../reference/organization-history-boundary-semantics.mjs';
import { rawHistory, freezeOrganizationHistoryVectors } from './freeze-organization-vectors.mjs';

export const defaultOrganizationBoundaryVectorDirectory = fileURLToPath(
  new URL('../reference/vectors/organization-history-boundaries/', import.meta.url),
);

const signedData = (token) => c.parseDER(token).children[1].children[0].children;
/** The token with its embedded certificate replaced by the one that `other` carries. */
const withCertificateOf = (token, other) =>
  c.seq(
    c.parseDER(token).children[0].raw,
    c.der(
      0xa0,
      c.seq(...signedData(token).map((node, i) => (i === 3 ? signedData(other)[3].raw : node.raw))),
    ),
  );

/** Authoring only: the synthetic private keys never leave this function. */
export async function createOrganizationBoundaryVectorInputs() {
  const f = await createIndependentOrganizationHistoryFixture();
  try {
    const receiptSigner = verifyCMS(f.leaves.ExecutionReceipt).certificate;
    const receiptAuthority = (records, change) =>
      records.map((record) =>
        record.roles.includes('RECEIPT_AUTHORITY') && c.equal(record.certificate, receiptSigner)
          ? change(record)
          : record,
      );
    const original = (type) =>
      f.originalStatusMembers.findIndex(
        (member) =>
          readControl(member.cms, 'OrganizationDelegationStatus', member.issuerCertificate)
            .objectType === type,
      );
    const succession = (
      records,
      { publishedAt = f.K - 1, first = f.firstManifest, ...rest } = {},
    ) =>
      rawHistory([first, f.manifest(records, publishedAt, first, { replacement: true, ...rest })]);
    // The successor root governs every manifest after the retained history.
    const laterManifest = ({ genTime, milliseconds, compromiseStart, defect }, previous) => {
      const records =
        compromiseStart === undefined
          ? f.currentAuthorities
          : receiptAuthority(f.currentAuthorities, (record) => ({
              ...record,
              status: {
                ...record.status,
                status: 'REVOKED',
                publishedAt: f.K,
                effectiveTime: f.K,
                compromiseStart,
              },
            }));
      const issue = (change = {}) =>
        f.manifest(
          records,
          genTime,
          defect === 'predecessor'
            ? { manifest: { ...previous.manifest, issuedAt: previous.manifest.issuedAt - 1 } }
            : previous,
          { signers: [defect === 'root' ? f.root : f.successorRoot], milliseconds, ...change },
        );
      const entry = issue();
      const imprint = manifestPublicationImprint(entry);
      let { publicationProof } = entry;
      if (defect === 'token-signature') {
        publicationProof = Buffer.from(publicationProof);
        publicationProof[publicationProof.length - 1] ^= 1;
      }
      if (defect === 'token-binding')
        publicationProof = issue({ signers: [f.root] }).publicationProof;
      if (defect === 'token-authority') publicationProof = f.renewalTSA.issue(imprint);
      if (defect === 'token-certificate')
        publicationProof = withCertificateOf(f.renewalTSA.issue(imprint), publicationProof);
      return { ...entry, publicationProof };
    };
    const entries = [];
    for (const spec of organizationHistoryBoundarySemantics) {
      const configuration = copy(f.publicSourceConfiguration);
      const knowledge = { ...copy(f.knowledge), authorityHistory: rawHistory(f.history) };
      let evidenceRecord = Buffer.from(f.evidenceRecord);
      const revoked = { ...spec.change, status: 'REVOKED' };
      switch (spec.kind) {
        case 'organization-status': {
          const index = original(spec.target);
          knowledge.statusMaterial[index] = f.organizationStatus(
            f.originalStatusMembers[index],
            revoked,
          );
          break;
        }
        case 'certificate-status':
          knowledge.certificateStatusMaterial = [f.certificateStatus(revoked)];
          break;
        case 'authority-status':
          knowledge.authorityHistory = succession(
            receiptAuthority(f.currentAuthorities, (record) => ({
              ...record,
              status: { ...record.status, ...revoked },
            })),
          );
          break;
        case 'successor-root-alone':
          knowledge.authorityHistory = succession(f.currentAuthorities, {
            signers: [f.successorRoot],
          });
          break;
        case 'future-good-status':
          if (spec.category === 'organization')
            knowledge.statusMaterial = f.originalStatusMembers.map((member) =>
              f.organizationStatus(member, { publishedAt: f.K + 1 }),
            );
          else
            knowledge.certificateStatusMaterial = [f.certificateStatus({ publishedAt: f.K + 1 })];
          break;
        case 'future-revocation': {
          const later = { publishedAt: f.K + 1, status: 'REVOKED', effectiveTime: f.A };
          if (spec.category === 'organization')
            knowledge.statusMaterial.push(
              f.organizationStatus(f.originalStatusMembers[original('GRANT')], {
                ...later,
                epoch: 3,
              }),
            );
          else knowledge.certificateStatusMaterial.push(f.certificateStatus(later));
          break;
        }
        case 'history-after-knowledge':
          knowledge.authorityHistory = succession(f.currentAuthorities, { publishedAt: f.K + 1 });
          break;
        case 'later-history': {
          const chain = [f.firstManifest, f.latestManifest];
          for (const link of spec.chain) chain.push(laterManifest(link, chain.at(-1)));
          knowledge.authorityHistory = rawHistory(chain);
          break;
        }
        case 'last-protection':
          configuration.preservation.timestampAuthorities.at(-1).validUntil = spec.protectionEnd;
          break;
        case 'accuracy':
          evidenceRecord = await f.preserve(f.originalBytes, {
            firstAt: spec.genTime,
            milliseconds: spec.accuracy,
          });
          if (spec.keyDeadline) {
            const [approval] = c.decodeCBOR(f.leaves.OrganizationApprovalSet).approvals;
            const registration = readControl(
              approval.registrationCMS,
              'OrganizationApproverRegistration',
              approval.registrationIssuerCertificate,
            );
            const id = registration.keyID.toString('hex');
            configuration.trust.keyDeadlines[id] = spec.keyDeadline;
          }
          break;
        case 'receipt-authority-ended': {
          const end = (records) =>
            receiptAuthority(records, (record) => ({ ...record, validUntil: spec.appointmentEnd }));
          const first = f.manifest(end(f.initialAuthorities), f.A - 30);
          knowledge.authorityHistory = succession(end(f.currentAuthorities), { first });
          break;
        }
        default:
          throw new Error('No construction for ' + spec.id);
      }
      const entry = {
        id: spec.id,
        description: spec.description,
        configuration,
        publicationAuthority: copy(f.publicationAppointment),
        knowledge,
        originalBytes: Buffer.from(f.originalBytes),
        evidenceRecord,
      };
      assertOrganizationHistoryBoundaryInput(entry);
      entries.push(entry);
    }
    return entries;
  } finally {
    f.close();
  }
}

export const freezeOrganizationBoundaryVectors = ({
  directory = defaultOrganizationBoundaryVectorDirectory,
  ...options
}) =>
  freezeOrganizationHistoryVectors({
    ...options,
    directory,
    corpus: {
      tool: 'tools/freeze-organization-boundary-vectors.mjs',
      semantics: 'reference/organization-history-boundary-semantics.mjs',
      sources: ['tools/freeze-organization-vectors.mjs'],
      baselineCommit: '46fa0f48a5070e2e3c2350bf0c2805d58124b5f4',
      baselineTree: '09c38ef193a964ad744775ce734afc64784a7e7d',
      description:
        'Synthetic organization history cases at the boundaries between execution, proof and knowledge time.',
      createInputs: createOrganizationBoundaryVectorInputs,
      assertOutcome: assertOrganizationHistoryBoundaryOutcome,
    },
  });

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [mode, option, semanticSHA256, ...rest] = process.argv.slice(2);
  if (mode === '--check-inputs' && option === undefined)
    console.log(
      JSON.stringify({ inputCases: (await createOrganizationBoundaryVectorInputs()).length }),
    );
  else {
    assert(
      mode === '--write' && option === '--approved-semantic-sha256' && rest.length === 0,
      'Use --check-inputs, or --write --approved-semantic-sha256 <reviewed digest> after review',
    );
    console.log(JSON.stringify(await freezeOrganizationBoundaryVectors({ semanticSHA256 })));
  }
}
