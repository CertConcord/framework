import test from 'node:test';
import assert from 'node:assert/strict';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import { createAuthorityResolver } from './authority-history.mjs';
import { runDocumentDemo } from './document-demo.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import { createVerifier } from './sdk/index.mjs';
import { documentTimestampImprint } from './document-evidence.mjs';
import { createEvidencePackage, evidenceLeaf } from './evidence-plan.mjs';
import { verifySignaturePackage } from './evidence.mjs';
import { verifyMdocSignaturePackage } from './signer-mdoc.mjs';
import { POST_QUANTUM_SUBSET } from './post-quantum-subset.mjs';
import {
  classicalTimestampAuthority,
  selectedTimestampAuthority,
} from './timestamp-pq-subset-fixtures.mjs';
import { verificationOutcome } from './verification-result.mjs';

// A document timestamp without accuracy gives no upper bound, so the package cannot be VALID.
// Accuracy is never negative: whatever it is, the bound is at or after genTime, and it must be
// at or after the execution time. A failure at the later of the two is therefore established
// and outranks DOCUMENT_TIMESTAMP_ACCURACY_REQUIRED.
const REQUIRED = 'INDETERMINATE DOCUMENT_TIMESTAMP_ACCURACY_REQUIRED';
// One day before the tier A classical signature deadline.
const START = 1_796_083_200;

function replace(bundle, type, payload) {
  return createEvidencePackage(
    bundle.plan.profile,
    bundle.objects.map((o) => (o.type === type ? evidenceLeaf(type, payload) : o)),
  );
}
const leaf = (bundle, type) => bundle.objects.find((o) => o.type === type).payload;

/** The same token content without its accuracy field, signed again by the same TSA key. */
function withoutAccuracy(token, tsa) {
  const content =
      c.parseDER(token).children[1].children[0].children[2].children[1].children[0].value,
    fields = c.parseDER(content).children;
  assert.equal(fields[5].tag, 0x30);
  return p.signCMS(
    {
      content: c.seq(...fields.filter((_, i) => i !== 5).map((n) => n.raw)),
      contentType: p.OID.tstInfo,
      certificate: tsa.certificate,
    },
    tsa.key.privateKey,
  );
}

const good = (authorityID, trustDomainID, at) => ({
  authorityID,
  trustDomainID,
  scope: 'AUTHORITY',
  status: 'GOOD',
  publishedAt: at,
  nextUpdate: at + 3600,
});

/** A resolver for the TSA alone, in front of the package's own resolver. */
function resolverWith(base, trustDomainID, certificate, change = {}) {
  const parsed = p.parseCertificate(certificate),
    { status, ...fields } = change,
    own = createAuthorityResolver({
      trustDomainID,
      authorities: [
        {
          mode: 'CERTIFICATE',
          certificate,
          roles: ['TIMESTAMP_AUTHORITY'],
          scopes: [{ trustDomainID }],
          knownAt: START,
          validFrom: parsed.notBefore,
          validUntil: parsed.notAfter,
          status: { ...good(c.keyID(parsed.publicKey), trustDomainID, START), ...status },
          ...fields,
        },
      ],
    });
  return (query) => (query.role === 'TIMESTAMP_AUTHORITY' ? own(query) : base(query));
}

/** Verify a package whose document timestamp, taken `delay` seconds later, has no accuracy. */
function setup(r, format, { delay = 10, knowledge = 20 } = {}) {
  const genTime = START + delay,
    knowledgeTime = START + knowledge,
    tsa = selectedTimestampAuthority({ at: genTime, accuracySeconds: 0 }),
    stated = tsa.issue(documentTimestampImprint(format, r.bundle.objects)),
    direct = format === 'CMS' ? verifySignaturePackage : verifyMdocSignaturePackage,
    statusQueries = [],
    trust = {
      ...r.trust,
      knowledgeTime,
      timestamp: {
        ...tsa.trust,
        status: (query) => {
          statusQueries.push(query.stateTime);
          return true;
        },
      },
      authorityResolver: resolverWith(
        r.trust.authorityResolver,
        r.trust.trustDomainID,
        tsa.certificate,
      ),
    },
    verify = (changes = {}, token = withoutAccuracy(stated, tsa)) => {
      let bundle = replace(r.bundle, 'DocumentTimestamp', token);
      for (const [type, payload] of Object.entries(changes.leaves ?? {}))
        bundle = replace(bundle, type, payload);
      const selected = { ...trust, ...changes.trust },
        sdk = createVerifier({ format, trust: selected }).verify(c.dcbor(bundle));
      let result = 'VALID';
      try {
        direct(bundle, selected);
      } catch (error) {
        const { overall, reason } = verificationOutcome(error);
        result = `${overall} ${reason}`;
      }
      // The SDK reports the same result, and no dimension is worse than the overall result.
      assert.equal(sdk.overall === 'VALID' ? 'VALID' : `${sdk.overall} ${sdk.reason}`, result);
      if (sdk.overall === 'INDETERMINATE')
        for (const [name, value] of Object.entries(sdk.dimensions))
          assert(!['INVALID', 'UNSUPPORTED'].includes(value.overall), `${name} ${value.reason}`);
      return result;
    },
    decide = (role, overall, reason, when = () => true) => ({
      trust: {
        authorityResolver: (query) =>
          query.role === role && when(query) ? { overall, reason } : trust.authorityResolver(query),
      },
    });
  return { genTime, knowledgeTime, tsa, stated, trust, verify, decide, statusQueries };
}

test('a document timestamp without accuracy does not hide an established failure', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: START * 1000 });
  await runDocumentDemo({
    onComplete: async (r) => {
      const f = setup(r, 'CMS'),
        { genTime, verify, decide } = f,
        status = (changes) => ({
          leaves: { OrganizationAuthorizationStatus: r.organizationStatus(changes) },
        }),
        certificateStatus = (changes) => ({
          leaves: {
            CertificateStatus: r.statusFor(leaf(r.bundle, 'Certificate'), changes),
          },
        }),
        revoked = (effectiveTime) => ({ status: 'REVOKED', effectiveTime }),
        organizationTerms = (...terms) => {
          const { trustDomainID } = r.trust,
            key = p.parseCertificate(r.organizationAuthority.certificate).publicKey,
            own = createAuthorityResolver({
              trustDomainID,
              authorities: terms.map(([validFrom, validUntil]) => ({
                mode: 'RAW_KEY',
                publicKeyDER: c.spki(key),
                roles: ['ORGANIZATION_AUTHORITY'],
                scopes: [{ trustDomainID }],
                knownAt: START,
                validFrom,
                validUntil,
                status: good(c.keyID(key), trustDomainID, START),
              })),
            });
          return {
            trust: {
              authorityResolver: (query) =>
                (query.role === 'ORGANIZATION_AUTHORITY' ? own : f.trust.authorityResolver)(query),
            },
          };
        };
      assert.equal(verify({}, f.stated), 'VALID');
      f.statusQueries.length = 0;
      assert.equal(verify(), REQUIRED);
      // There is no bound to ask the TSA status callback about.
      assert.deepEqual(f.statusQueries, []);

      const otherOrganization = r.signControl(
        'OrganizationAuthorizationStatus',
        {
          schemaVersion: 1,
          trustDomainID: r.trust.trustDomainID,
          authorizationID: c.random(),
          authorizationHash: c.sha512(leaf(r.bundle, 'OrganizationAuthorization')),
          scope: 'ORGANIZATION_AUTHORIZATION',
          status: 'GOOD',
          publishedAt: START,
          nextUpdate: START + 300,
        },
        r.organizationAuthority,
      );
      for (const [label, changes, expected] of [
        // Independent of the timestamp's time.
        [
          'registration authority',
          decide('REGISTRATION_AUTHORITY', 'INVALID', 'AUTHORITY_REVOKED'),
          'INVALID AUTHORITY_REVOKED',
        ],
        [
          'organization status binding',
          { leaves: { OrganizationAuthorizationStatus: otherOrganization } },
          'INVALID DOCUMENT_ORGANIZATION_STATUS_BINDING',
        ],
        [
          'organization status schema',
          status({ nextUpdate: START - 1 }),
          'INVALID DOCUMENT_ORGANIZATION_STATUS_SCOPE_OR_KNOWLEDGE',
        ],
        [
          'organization authority role',
          decide('ORGANIZATION_AUTHORITY', 'INVALID', 'AUTHORITY_ROLE'),
          'INVALID AUTHORITY_ROLE',
        ],
        [
          'timestamp authority scope',
          decide('TIMESTAMP_AUTHORITY', 'INVALID', 'AUTHORITY_SCOPE'),
          'INVALID AUTHORITY_SCOPE',
        ],
        // Established for every bound at or after genTime.
        [
          'organization grant revoked at genTime',
          status(revoked(genTime)),
          'INVALID DOCUMENT_ORGANIZATION_STATUS_REVOKED',
        ],
        [
          'certificate revoked at genTime',
          certificateStatus(revoked(genTime)),
          'INVALID ECP_STATUS_REVOKED',
        ],
        [
          'timestamp authority revoked at genTime',
          decide(
            'TIMESTAMP_AUTHORITY',
            'INVALID',
            'AUTHORITY_REVOKED',
            (q) => q.stateTime >= genTime,
          ),
          'INVALID AUTHORITY_REVOKED',
        ],
        [
          'permit authority revoked at genTime',
          decide('PERMIT_AUTHORITY', 'INVALID', 'AUTHORITY_REVOKED', (q) => q.stateTime >= genTime),
          'INVALID AUTHORITY_REVOKED',
        ],
        // An unsupported capability also outranks the missing bound.
        [
          'critical organization status',
          status({ critical: ['unknown'] }),
          'UNSUPPORTED DOCUMENT_ORGANIZATION_STATUS_UNSUPPORTED',
        ],
        // Later than genTime: the unknown bound can lie on either side.
        ['organization grant revoked after genTime', status(revoked(genTime + 1)), REQUIRED],
        ['certificate revoked after genTime', certificateStatus(revoked(genTime + 1)), REQUIRED],
        [
          'organization authority appointed after genTime',
          decide('ORGANIZATION_AUTHORITY', 'INVALID', 'AUTHORITY_NOT_YET_VALID'),
          REQUIRED,
        ],
        [
          'organization authority with a later term',
          organizationTerms([START - 60, genTime], [genTime + 5, START + 3600]),
          REQUIRED,
        ],
        [
          'organization authority with ended terms',
          organizationTerms([START - 60, START - 30], [START - 20, genTime]),
          'INVALID AUTHORITY_EXPIRED',
        ],
        // Other missing information keeps the timestamp's own reason.
        [
          'organization authority unknown',
          decide('ORGANIZATION_AUTHORITY', 'INDETERMINATE', 'AUTHORITY_MISSING'),
          REQUIRED,
        ],
        [
          'stale organization status',
          status({ publishedAt: START, nextUpdate: genTime + 5 }),
          REQUIRED,
        ],
      ])
        assert.equal(verify(changes), expected, label);
    },
  });
});

test('a document timestamp without accuracy taken after the operation expired is INVALID', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: START * 1000 });
  await runDocumentDemo({
    onComplete: async (r) => {
      const { verify } = setup(r, 'CMS', { delay: 130, knowledge: 140 });
      assert.equal(verify(), 'INVALID DOCUMENT_TIMESTAMP_OPERATION_WINDOW');
    },
  });
});

test('the native mdoc package keeps established failures without timestamp accuracy', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: START * 1000 });
  const r = await runFoundationDemo({ trustedTime: true, activationMode: 'HUMAN_WEBAUTHN' }),
    { verify, decide, stated } = setup(r, 'MDOC');
  assert.equal(verify({}, stated), 'VALID');
  assert.equal(verify(), REQUIRED);
  assert.equal(
    verify(decide('REGISTRATION_AUTHORITY', 'INVALID', 'AUTHORITY_REVOKED')),
    'INVALID AUTHORITY_REVOKED',
  );
});
test('the post-quantum subset result without timestamp accuracy yields only to INVALID', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: START * 1000 });
  await runDocumentDemo({
    onComplete: async (r) => {
      const tsa = classicalTimestampAuthority({ accuracySeconds: null, clock: () => START + 10 }),
        bundle = replace(
          r.bundle,
          'DocumentTimestamp',
          tsa.issue(documentTimestampImprint('CMS', r.bundle.objects)),
        ),
        base = resolverWith(
          r.trust.authorityResolver,
          r.trust.trustDomainID,
          tsa.trust.certificate,
        ),
        verify = (selection, role, overall, reason) => {
          const trust = {
            ...r.trust,
            knowledgeTime: START + 20,
            timestamp: { ...tsa.trust, status: () => true, ...selection },
            authorityResolver: (query) => (query.role === role ? { overall, reason } : base(query)),
          };
          let direct;
          assert.throws(
            () => verifySignaturePackage(bundle, trust),
            (error) => {
              direct = verificationOutcome(error);
              return true;
            },
          );
          const result = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(bundle));
          assert.deepEqual({ overall: result.overall, reason: result.reason }, { ...direct });
          return `${result.overall} ${result.reason}`;
        },
        subset = { postQuantumSubset: POST_QUANTUM_SUBSET };
      assert.equal(verify({}), REQUIRED);
      assert.equal(verify(subset), 'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP');
      assert.equal(
        verify(subset, 'ORGANIZATION_AUTHORITY', 'INDETERMINATE', 'AUTHORITY_MISSING'),
        'UNSUPPORTED PQ_SUBSET_CLASSICAL_TIMESTAMP',
      );
      for (const selection of [{}, subset])
        assert.equal(
          verify(selection, 'ORGANIZATION_AUTHORITY', 'INVALID', 'AUTHORITY_REVOKED'),
          'INVALID AUTHORITY_REVOKED',
        );
    },
  });
});
