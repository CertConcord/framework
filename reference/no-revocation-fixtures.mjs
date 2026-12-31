// Test-only packages whose certificates carry noRevAvail beside what RFC 9608 section 3 forbids, or
// a constraint on the certification path that is not marked critical (selectFault). No issuer here
// makes such a certificate and the demos verify what they make, so this module changes seven lines
// while other modules are loaded: tbsCertificate adds the extensions that `making` selects, and the
// rules about these extensions are off until `making` ends or `judging` runs. A test imports this
// module before the ones it tests, which it has to import dynamically.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const SWITCH = Symbol.for('certconcord.test.no-revocation'),
  state = (globalThis[SWITCH] = { select: undefined }),
  access = "globalThis[Symbol.for('certconcord.test.no-revocation')]",
  edits = {
    'pki.mjs': [
      '  extensions.push(...extraExtensions);\n',
      '  extensions.push(...extraExtensions);\n' +
        `  extensions.push(...(${access}.select?.({ ca, profileID, issuer, subject }) ?? []));\n`,
    ],
    'certificate-extension-admission.mjs': [
      '  const extensions = new Map();\n',
      `  if (${access}.select) return;\n  const extensions = new Map();\n`,
    ],
    'no-revocation.mjs': [
      '  if (!entry) return undefined;\n',
      `  if (!entry || ${access}.select) return undefined;\n`,
    ],
    'path-constraints.mjs': [
      '  if (!processed[place]?.some(',
      `  if (${access}.select || !processed[place]?.some(`,
    ],
    'status-result.mjs': [
      '  return (extensions?.children ?? []).some(',
      `  return !${access}.select && (extensions?.children ?? []).some(`,
    ],
    'cades-validation.mjs': [
      "  else if (leaf.extensions.has('2.5.29.56'))\n",
      `  else if (!${access}.select && leaf.extensions.has('2.5.29.56'))\n`,
    ],
    // The mdoc component issues nothing under a certificate with the conflict.
    'vendor/mdoc-signing/certificate-extensions.mjs': [
      '  if (!extensions.has(NO_REVOCATION)) return;\n',
      `  if (!extensions.has(NO_REVOCATION) || ${access}.select) return;\n`,
    ],
  };
registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context),
      name = Object.keys(edits).find((file) => url === new URL(file, import.meta.url).href);
    if (!name) return loaded;
    const source = Buffer.from(loaded.source).toString(),
      [line, changed] = edits[name];
    assert.equal(source.split(line).length, 2, name);
    return { ...loaded, source: source.replace(line, () => changed) };
  },
});

/** Runs `make` while every new certificate gets the extensions that `select` returns for it. */
export async function making(select, make) {
  state.select = select;
  try {
    return await make();
  } finally {
    state.select = undefined;
  }
}
/** Runs `judge` inside `making` as the product runs. */
export async function judging(judge) {
  const { select } = state;
  state.select = undefined;
  try {
    return await judge();
  } finally {
    state.select = select;
  }
}

const load = (file) => import(new URL(file, import.meta.url).href);
const c = await load('core.mjs'),
  p = await load('pki.mjs'),
  { createEvidencePackage, evidenceLeaf } = await load('evidence-plan.mjs'),
  { Journal, readControl } = await load('state.mjs'),
  { createVerifier, createPreservedCurrentVerifier } = await load('sdk/index.mjs');

const uri = (text) => c.der(0x86, Buffer.from(text)),
  points = c.seq(c.seq(c.der(0xa0, c.der(0xa0, uri('http://crl.example/a.crl'))))),
  location = (method, text) => c.seq(c.seq(c.oid(method), uri(text)));
/** noRevAvail, and the extensions that decide whether it may be there. */
export const extensions = {
  noRevAvail: p.extension('2.5.29.56', Buffer.from('0500', 'hex')),
  points: p.extension('2.5.29.31', points),
  freshest: p.extension('2.5.29.46', points),
  ocsp: p.extension('1.3.6.1.5.5.7.1.1', location('1.3.6.1.5.5.7.48.1', 'http://ocsp.example')),
  caIssuers: p.extension('1.3.6.1.5.5.7.1.1', location('1.3.6.1.5.5.7.48.2', 'http://ca.example')),
};
const { noRevAvail, points: distribution } = extensions,
  constraint = (id, value) => ({
    id,
    conflict: [p.extension(id, value)],
    alone: [p.extension(id, value)],
    lines: {
      both: `${id}=DER:${value.toString('hex')}\n`,
      alone: `${id}=DER:${value.toString('hex')}\n`,
    },
  }),
  faults = {
    noRevAvail: {
      id: '2.5.29.56',
      conflict: [noRevAvail, distribution],
      alone: [noRevAvail],
      lines: {
        both: '2.5.29.56=ASN1:NULL\ncrlDistributionPoints=URI:http://crl.example/a.crl\n',
        alone: '2.5.29.56=ASN1:NULL\n',
      },
    },
    // Not a value of the extension: it is NULL or malformed.
    noRevAvailValue: constraint('2.5.29.56', Buffer.from('0400', 'hex')),
    nameConstraints: constraint(
      '2.5.29.30',
      c.seq(c.der(0xa0, c.seq(c.der(0x82, Buffer.from('example.test'))))),
    ),
    policyConstraints: constraint('2.5.29.36', c.seq(c.der(0x80, Buffer.from([0])))),
    inhibitAnyPolicy: constraint('2.5.29.54', c.integer(0)),
  };
export const pathConstraints = ['nameConstraints', 'policyConstraints', 'inhibitAnyPolicy'];
// `alone` is for a certificate that already has what noRevAvail contradicts.
let selected, id, conflict, alone, lines;
/** Selects what the certificates carry: noRevAvail with a conflict, a malformed value of it, or one
 * of pathConstraints. */
export function selectFault(name) {
  selected = name;
  ({ id, conflict, alone, lines } = faults[name]);
}
selectFault('noRevAvail');
const has = (raw) => p.parseCertificate(raw).extensions.has(id);

const payload = (bundle, type) => bundle.objects.find((entry) => entry.type === type).payload,
  // Without a payload the object is left out.
  withObject = (bundle, type, value) =>
    createEvidencePackage(
      bundle.plan.profile,
      bundle.objects.flatMap((entry) =>
        entry.type !== type ? [entry] : value ? [evidenceLeaf(type, value)] : [],
      ),
    );
/** Which certificates get the conflict, and which certificate has to have it afterwards. */
const LEAF = 'leaf',
  ROOT = 'selected root',
  ISSUER = 'issuer certificate',
  STAMP = 'timestamp certificate',
  NONE = 'none';

async function* cmsPackage(entry, profileID, build) {
  for (const where of [NONE, LEAF]) {
    const { bundle, trust, sign } = await making(
      (options) =>
        where === LEAF && !options.ca && options.profileID === profileID ? conflict : [],
      build,
    );
    const raw = payload(bundle, 'Certificate'),
      certificate = p.parseCertificate(raw),
      at = readControl(
        payload(bundle, 'ExecutionReceipt'),
        'ExecutionReceipt',
        trust.receiptCertificate,
      ).executedAt;
    assert.equal(has(raw), where === LEAF, entry);
    const statement = (changes) =>
        sign({
          schemaVersion: 1,
          trustDomainID: trust.trustDomainID,
          certificateID: certificate.certificateID,
          scope: 'CERTIFICATE',
          status: 'GOOD',
          publishedAt: at,
          nextUpdate: at + 300,
          ...changes,
        }),
      verify = (status, policy = trust) =>
        createVerifier({ format: 'CMS', trust: policy }).verify(
          c.dcbor(withObject(bundle, 'CertificateStatus', status)),
        ),
      good = statement();
    const states = {
      good,
      revoked: statement({ status: 'REVOKED', effectiveTime: at }),
      missing: undefined,
      unsupported: statement({ critical: ['example'] }),
      // Not yet revoked at the time of the receipt, revoked at the bound of the timestamp.
      ...(trust.knowledgeTime > at
        ? { 'revoked at the later time': statement({ status: 'REVOKED', effectiveTime: at + 1 }) }
        : {}),
    };
    for (const [status, value] of Object.entries(states))
      yield { entry, where, status, result: verify(value) };
    yield {
      entry,
      where,
      status: 'revoked, no registration authorization',
      result: createVerifier({ format: 'CMS', trust }).verify(
        c.dcbor(
          withObject(
            withObject(bundle, 'CertificateStatus', states.revoked),
            'RegistrationAuthorization',
          ),
        ),
      ),
    };
    // Another key for the issuer is a fault of the certificate that was refused before.
    const { publicKey } = c.generate('ml-dsa-87'),
      other = trust.mtc
        ? { ...trust, mtc: { ...trust.mtc, caPublicKey: publicKey } }
        : { ...trust, issuerPublicKey: publicKey };
    yield { entry, where, status: 'good, another issuer key', result: verify(good, other) };
  }
}

/** The timestamp authority of the document timestamp, whose status the relying party answers. */
async function* documentTimestamp(entry, build) {
  const { verifyDocumentEvidence } = await load('document-evidence.mjs');
  for (const where of [NONE, 'timestamp certificate']) {
    const { bundle, trust, sign } = await making(
        ({ profileID, ca }) =>
          where !== NONE && !ca && profileID === 'CERTCONCORD-TSA-v1' ? conflict : [],
        build,
      ),
      verify = (value, status) =>
        createVerifier({
          format: 'CMS',
          trust: { ...trust, timestamp: { ...trust.timestamp, status } },
        }).verify(c.dcbor(value)),
      at = readControl(
        payload(bundle, 'ExecutionReceipt'),
        'ExecutionReceipt',
        trust.receiptCertificate,
      ).executedAt,
      answer = (overall, reason) => () => ({ overall, reason });
    assert.equal(has(trust.timestamp.certificate), where !== NONE);
    for (const [status, value] of Object.entries({
      good: trust.timestamp.status,
      revoked: answer('INVALID', 'EXAMPLE_REVOKED'),
      missing: answer('INDETERMINATE', 'EXAMPLE_MISSING'),
      unsupported: answer('UNSUPPORTED', 'EXAMPLE_UNSUPPORTED'),
    }))
      yield { entry, where, status, result: verify(bundle, value) };
    yield {
      entry,
      where,
      status: 'good, document certificate revoked at the later time',
      result: verify(
        withObject(
          bundle,
          'CertificateStatus',
          sign({
            schemaVersion: 1,
            trustDomainID: trust.trustDomainID,
            certificateID: p.parseCertificate(payload(bundle, 'Certificate')).certificateID,
            scope: 'CERTIFICATE',
            status: 'REVOKED',
            effectiveTime: at + 1,
            publishedAt: at,
            nextUpdate: at + 300,
          }),
        ),
        trust.timestamp.status,
      ),
    };
    yield {
      entry,
      where,
      status: 'good, no document certificate status',
      result: verify(withObject(bundle, 'CertificateStatus'), trust.timestamp.status),
    };
    const control = (type, certificate) => readControl(payload(bundle, type), type, certificate);
    yield {
      entry: 'verifyDocumentEvidence',
      where,
      status: 'good',
      result: await judged(() => {
        verifyDocumentEvidence(
          {
            format: 'CMS',
            values: Object.fromEntries(bundle.objects.map((leaf) => [leaf.type, leaf.payload])),
            sim: c.decodeCBOR(payload(bundle, 'SIM')),
            policy: c.decodeCBOR(payload(bundle, 'SignaturePolicy')),
            activation: control('OperationPermit', trust.permitCertificate).activation,
            permit: control('OperationPermit', trust.permitCertificate),
            receipt: control('ExecutionReceipt', trust.receiptCertificate),
            knowledgeTime: trust.knowledgeTime,
            verifyState: () => {},
          },
          trust,
        );
      }),
    };
  }
}

async function* organizationDelegation() {
  const { OrganizationDelegationApplication, OrganizationDelegationVerifier } = await load(
      'organization-delegation.mjs',
    ),
    fixtures = await load('organization-delegation-fixtures.mjs'),
    entry = 'organization delegation, X.509 certificate';
  for (const where of [NONE, LEAF, ISSUER]) {
    const { bundle, context, keys } = await making(
      ({ profileID, issuer, subject }) =>
        (where === LEAF && profileID === fixtures.SEAL_PROFILE) ||
        (where === ISSUER && c.equal(issuer, subject))
          ? conflict
          : [],
      async () => {
        const f = fixtures.createOrganizationFixture();
        try {
          const application = new OrganizationDelegationApplication(f.applicationOptions),
            { request } = application.prepare(f.prepareInput());
          for (const [i, { body }] of f.persons.entries())
            application.approve({
              operationID: f.operationID,
              personID: body.personID,
              ...f.assertion(request, i, { counter: 1 }),
            });
          application.authorize({ operationID: f.operationID });
          const done = await application.execute({ operationID: f.operationID });
          assert.equal(done.overall, 'VALID', done.reason);
          return { bundle: done.bundle, context: f.readContext(), keys: f.keys };
        } finally {
          f.close();
        }
      },
    );
    const trust = context.credentialTrust,
      K = context.knowledgeTime,
      body = readControl(
        trust.currentCertificateStatus,
        'CertificateStatus',
        trust.statusCertificate,
      ),
      statement = (changes) =>
        fixtures.signOrganizationControl(
          'CertificateStatus',
          { ...body, ...changes },
          keys.certificateStatus,
        );
    assert.equal(has(trust.certificate), where === LEAF);
    assert.equal(has(trust.issuerCertificate), where === ISSUER);
    for (const [status, value] of Object.entries({
      good: trust.currentCertificateStatus,
      revoked: statement({ status: 'REVOKED', effectiveTime: K - 1 }),
      missing: undefined,
      unsupported: statement({ critical: ['example'] }),
      'good, seal authority revoked': trust.currentCertificateStatus,
    })) {
      const changed = fixtures.copy(context),
        journal = new Journal();
      changed.credentialTrust.currentCertificateStatus = value ?? null;
      if (status === 'good, seal authority revoked')
        changed.authorityResolver = (query) =>
          query.role === 'DOCUMENT_SEAL'
            ? { overall: 'INVALID', reason: 'EXAMPLE_REVOKED' }
            : context.authorityResolver(query);
      try {
        const result = new OrganizationDelegationVerifier({
          journal,
          readContext: () => fixtures.copy(changed),
        }).verify({ bundle });
        yield { entry, where, status, result };
      } finally {
        journal.close();
      }
    }
  }
}

async function* mdocPackage(trustedTime) {
  const { runFoundationDemo } = await load('foundation-demo.mjs'),
    { verifyPersonalMdoc } = await load('signer-mdoc.mjs'),
    // The document signer certificate and its root always have CRL distribution points.
    selected = {
      [NONE]: () => false,
      [LEAF]: ({ ca, subject }) => !ca && subject.includes('Synthetic personal mdoc CA'),
      [ROOT]: ({ ca, subject }) => ca && subject.includes('Synthetic PQ signer IACA'),
      ...(trustedTime ? { [STAMP]: ({ profileID }) => profileID === 'CERTCONCORD-TSA-v1' } : {}),
    };
  for (const [where, select] of Object.entries(selected)) {
    const rows = [];
    await making(
      (options) => (select(options) ? (where === STAMP ? conflict : alone) : []),
      () =>
        runFoundationDemo({
          trustedTime,
          onComplete: ({ bundle, trust, journal, issuer, credential, seal, credentialTrust }) =>
            judging(async () => {
              assert.equal(has(trust.issuerCertificate), where === LEAF);
              assert.equal(has(trust.issuerRoots[0].raw), where === ROOT);
              if (trustedTime) assert.equal(has(trust.timestamp.certificate), where === STAMP);
              const good = payload(bundle, 'CredentialStatusList'),
                [{ id }] = journal.list('personal-mdoc'),
                { status } = journal.get('personal-mdoc', id).value;
              issuer.status.revoke(status.status_list.idx);
              const [head, body, signature] = good.toString().split('.'),
                // An algorithm that no profile selects, with the signature left as it is.
                other = c.b64u(
                  Buffer.from(
                    JSON.stringify({
                      ...JSON.parse(c.unb64u(head)),
                      crit: ['example'],
                      example: 1,
                    }),
                  ),
                );
              if (!trustedTime)
                for (const [status, statusToken, changes] of [
                  ['good', good.toString()],
                  ['revoked', issuer.status.token()],
                  [
                    'good, another issuer key',
                    good.toString(),
                    { issuerPublicKey: c.generate('ml-dsa-65').publicKey },
                  ],
                  ['good, but stale', good.toString(), { knowledgeTime: c.now() + 400 }],
                ])
                  rows.push({
                    entry: 'verifyPersonalMdoc',
                    where,
                    status,
                    result: await judged(() => {
                      verifyPersonalMdoc(credential, {
                        ...credentialTrust,
                        seal,
                        statusToken,
                        knowledgeTime: c.now(),
                        ...changes,
                      });
                    }),
                  });
              for (const [suffix, make] of [
                ['', createVerifier],
                [', current status', createPreservedCurrentVerifier],
              ]) {
                const entry = `mdoc package${trustedTime ? ' with a timestamp' : ''}${suffix}`,
                  verify = (token, policy = trust) =>
                    make({ format: 'MDOC', trust: policy }).verify(
                      c.dcbor(withObject(bundle, 'CredentialStatusList', token)),
                    );
                for (const [name, token] of Object.entries({
                  good,
                  revoked: Buffer.from(issuer.status.token()),
                  missing: undefined,
                  'not readable': Buffer.from([other, body, signature].join('.')),
                }))
                  rows.push({ entry, where, status: name, result: verify(token) });
                for (const [name, changes] of Object.entries({
                  'good, another issuer key': {
                    issuerPublicKey: c.generate('ml-dsa-65').publicKey,
                  },
                  'good, but stale': { knowledgeTime: c.now() + 400 },
                  'good, authorities not supported': {
                    authorityResolver: () => ({
                      overall: 'UNSUPPORTED',
                      reason: 'EXAMPLE_UNSUPPORTED',
                    }),
                  },
                  'good, receipt authority revoked': {
                    authorityResolver: (query) =>
                      c.equal(query.certificate, trust.receiptCertificate)
                        ? { overall: 'INVALID', reason: 'EXAMPLE_REVOKED' }
                        : trust.authorityResolver(query),
                  },
                }))
                  rows.push({
                    entry,
                    where,
                    status: name,
                    result: verify(good, { ...trust, ...changes }),
                  });
              }
            }),
        }),
    );
    yield* rows;
  }
}

/** Every package entry, with every certificate that can have the conflict and every status. */
export async function* packageCases() {
  const { runDemo } = await load('demo.mjs'),
    { runDocumentDemo } = await load('document-demo.mjs'),
    { runPasskeyDemo } = await load('passkey-demo.mjs'),
    completed = async (run, sign) => {
      let made;
      await run((result) => (made = { ...result, sign: sign(result) }));
      return made;
    };
  for (const trustedTime of [false, true])
    yield* cmsPackage(
      `CMS package, MTC certificate${trustedTime ? ', with a timestamp' : ''}`,
      'CERTCONCORD-PERSON-SIGN-v1',
      () =>
        completed(
          (onComplete) => runDemo({ trustedTime, onComplete }),
          ({ signStatus }) => signStatus,
        ),
    );
  const sealed = () =>
    completed(
      (onComplete) => runDocumentDemo({ onComplete, timestampOptions: { accuracySeconds: 1 } }),
      ({ signControl }) =>
        (statement) =>
          signControl('CertificateStatus', statement),
    );
  yield* cmsPackage(
    'CMS package, MTC certificate of an organization, with a timestamp',
    'CERTCONCORD-ORG-SEAL-v1',
    sealed,
  );
  yield* documentTimestamp('CMS package, document timestamp', sealed);
  yield* cmsPackage(
    'CMS package, X.509 certificate',
    'CERTCONCORD-PERSON-PASSKEY-SIGN-v1',
    async () => {
      const { control, ...made } = await completed(
        async (onComplete) => {
          let statusControl;
          const { bundle, packageTrust } = await runPasskeyDemo({
            onComplete: (result) => ({ statusControl } = result),
          });
          onComplete({ bundle, trust: packageTrust, control: statusControl });
        },
        ({ control: { certificate, privateKey } }) =>
          (statement) =>
            p.signCMS({ content: c.D('CertificateStatus', statement), certificate }, privateKey),
      );
      return made;
    },
  );
  yield* organizationDelegation();
  yield* mdocPackage(false);
  yield* mdocPackage(true);
}

const { issueUncheckedCertificateForTest } = await load('unchecked-certificate-fixtures.mjs'),
  { verificationOutcome } = await load('verification-result.mjs'),
  T = 1_796_083_200;
/** The result of a check that raises what it refuses, or that returns a result or a reason. */
async function judged(check) {
  try {
    const value = await check();
    if (typeof value === 'string') return { overall: 'UNDECIDED', reason: value };
    return { overall: value?.overall ?? 'VALID', reason: value?.reason ?? undefined };
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return { overall, reason };
  }
}
// issueCertificate refuses a path constraint in the certificate of a signer.
const issueAny = (options, privateKey) => {
  const { select } = state;
  state.select = () => [];
  try {
    return issueUncheckedCertificateForTest(options, privateKey);
  } finally {
    state.select = select;
  }
};
const issue = (key, issuer, subject, publicKey, options) =>
  issueAny(
    {
      publicKey,
      issuer: p.name(issuer),
      subject: p.name(subject),
      serial: 7,
      notBefore: T - 600,
      notAfter: T + 36000,
      ...options,
    },
    key.privateKey,
  );
/** The rows of one entry: every place of the conflict with every state that `states` names. */
async function* rows(entry, places, states, run) {
  for (const where of [NONE, ...places])
    for (const status of states)
      yield { entry, where, status, result: await judged(() => run(where, status)) };
}
const on = (where, place, list = conflict) => (where === place ? list : []);

async function* certificates() {
  const root = c.generate('ml-dsa-87'),
    leaf = c.generate('ml-dsa-65'),
    other = c.generate('ml-dsa-87');
  const profileID = 'CERTCONCORD-PERSON-SIGN-v1';
  yield* rows('validateCertificate', [LEAF], ['good', 'another fault'], (where, status) => {
    p.validateCertificate(
      issue(root, 'Root', 'Signer', leaf.publicKey, { extraExtensions: on(where, LEAF) }),
      (status === 'good' ? root : other).publicKey,
      { at: T, profileID },
    );
  });

  const { verifyMTC } = await load('mtc.mjs'),
    { logEntryFromTBS } = await load('mtc.mjs'),
    { rawMTC, rawMTCTBS } = await load('mtc-raw-fixtures.mjs'),
    caID = '32473.1',
    log = { caID, logNumber: 1, index: 1 },
    members = [1, 2].map((n) => ({
      id: `32473.${10 + n}`,
      operatorID: `mirror-${n}`,
      ...c.generate('ml-dsa-87'),
    }));
  yield* rows('verifyMTC', [LEAF], ['good', 'revoked', 'another fault'], (where, status) => {
    const tbs = rawMTCTBS(
        {
          publicKey: leaf.publicKey,
          subject: p.name('Signer'),
          profileID,
          notBefore: T - 600,
          notAfter: T + 36000,
          extraExtensions: on(where, LEAF),
        },
        log,
      ),
      raw = rawMTC(tbs, {
        ...log,
        entries: [Buffer.from('0000', 'hex'), logEntryFromTBS(tbs)],
        cosigners: [{ id: caID, privateKey: root.privateKey }, ...members],
      });
    verifyMTC(raw, {
      caID,
      caPublicKey: (status === 'another fault' ? other : root).publicKey,
      members,
      threshold: 2,
      at: T,
      membershipEpoch: 1,
      profileID,
      revokedRanges: status === 'revoked' ? [{ logNumber: 1, start: 1, end: 2 }] : [],
    });
  });

  const { X509Certificate } = await import('node:crypto'),
    { verifyX5C } = await load('openid.mjs'),
    { verifiedChain, attestationPathReason } = await load('key-attestation.mjs'),
    middle = c.generate('ml-dsa-87'),
    INTERMEDIATE = 'intermediate CA',
    yes = p.extension('2.5.29.19', c.seq(c.der(1, Buffer.from([255]))), true);
  // issueCertificate limits every CA to one below it, so the root is signed again without that.
  const unlimited = (raw) => {
    const fields = c.parseDER(raw).children[0].children.map((node) => node.raw),
      list = c.parseDER(fields.at(-1)).children[0].children;
    fields[fields.length - 1] = c.der(
      0xa3,
      c.seq(...list.map((node) => (c.oidText(node.children[0]) === '2.5.29.19' ? yes : node.raw))),
    );
    const tbs = c.seq(...fields);
    return p.certificateFromTBS(tbs, 'ml-dsa-87', c.sign(tbs, root.privateKey));
  };
  // A CA certificate has cA TRUE, so noRevAvail alone is the contradiction there.
  const path = (where) => ({
    x5c: [
      issue(middle, 'CA', 'Leaf', leaf.publicKey, { extraExtensions: on(where, LEAF) }),
      issue(root, 'Root', 'CA', middle.publicKey, {
        ca: true,
        extraExtensions: on(where, INTERMEDIATE, alone),
      }),
    ],
    roots: [
      new X509Certificate(
        unlimited(
          issue(root, 'Root', 'Root', root.publicKey, {
            ca: true,
            extraExtensions: on(where, ROOT, alone),
          }),
        ),
      ),
    ],
  });
  const places = [LEAF, INTERMEDIATE, ROOT];
  yield* rows('verifyX5C', places, ['good', 'another fault'], (where, status) => {
    const { x5c, roots } = path(where);
    verifyX5C({ x5c: x5c.map((raw) => raw.toString('base64')) }, roots, {
      at: T,
      ...(status === 'good' ? {} : { expectedLeaf: Buffer.from('another') }),
    });
  });
  const answer = (status) => (certificate) => {
    const revoked =
      status === 'intermediate CA revoked' ? 'CN=CA' : status === 'leaf revoked' ? 'CN=Leaf' : '';
    return {
      status:
        status === 'unknown' ? 'UNKNOWN' : certificate.subject === revoked ? 'REVOKED' : 'GOOD',
      checkedAt: T,
      nextUpdate: T + 3600,
      evidenceHash: Buffer.alloc(64, 1),
    };
  };
  const states = ['good', 'leaf revoked', 'intermediate CA revoked', 'unknown'];
  yield* rows('verifiedChain', places, states, (where, status) => {
    const { x5c, roots } = path(where);
    verifiedChain(x5c, { roots, status: answer(status) }, T);
  });
  yield* rows(
    'attestationPathReason',
    places,
    [...states, 'not configured', 'no trust anchor'],
    (where, status) => {
      const { x5c, roots } = path(where);
      return attestationPathReason(
        x5c,
        {
          roots: status === 'no trust anchor' ? [] : roots,
          status: status === 'not configured' ? undefined : answer(status),
        },
        T,
      );
    },
  );

  const mdocPKI = await load('mdoc-pki.mjs'),
    { DOCTYPE, issueMdoc, verifyIssuerSigned } = await load('mdoc.mjs'),
    { publicJWK } = await load('jose.mjs'),
    iacaKey = c.generate('ml-dsa-65'),
    signer = c.generate('ml-dsa-65'),
    certificateProfile = mdocPKI.MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
    iaca = mdocPKI.issueIACA({
      ...iacaKey,
      subject: p.name('IACA'),
      serial: 5,
      issuerAltName: 'https://issuer.example',
      crlURL: 'https://issuer.example/a.crl',
    }),
    // The profile requires CRL distribution points, so noRevAvail alone is the contradiction.
    documentSigner = (where) =>
      making(
        ({ ca }) => (ca ? [] : on(where, LEAF, alone)),
        () =>
          mdocPKI.issueMdocCertificate({
            publicKey: signer.publicKey,
            subject: p.name('Document signer'),
            serial: 6,
            issuerCertificate: iaca,
            issuerKey: iacaKey.privateKey,
            certificateProfile,
          }),
      );
  yield* rows(
    'validateMdocCertificate',
    [LEAF],
    ['good', 'another fault'],
    async (where, status) => {
      mdocPKI.validateMdocCertificate(await documentSigner(where), {
        issuerKey: (status === 'good' ? iacaKey : signer).publicKey,
        certificateProfile,
        at: c.now(),
      });
    },
  );
  yield* rows('verifyIssuerSigned', [LEAF], ['good', 'another fault'], async (where, status) => {
    const certificate = await documentSigner(where),
      holder = c.generate('ml-dsa-65'),
      credential = await making(
        () => [],
        () =>
          issueMdoc({
            privateKey: signer.privateKey,
            certificate,
            holderJWK: publicJWK(holder.publicKey),
            claims: { subject_id: c.random() },
            certificateProfile,
          }),
      );
    verifyIssuerSigned(credential, {
      issuerKey: signer.publicKey,
      certificate,
      docType: status === 'good' ? DOCTYPE : 'org.example.other',
      certificateProfile,
      at: c.now(),
    });
  });
}

const TSA_POLICY = '1.3.6.1.4.1.32473.90.7';
async function timestampAuthority(where) {
  const { TimestampAuthority, timestampRequest, tokenFromResponse } = await load('timestamp.mjs'),
    root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    certificate = issue(root, 'Synthetic TSA root', 'Synthetic TSA', key.publicKey, {
      profileID: 'CERTCONCORD-TSA-v1',
      extraExtensions: on(where, LEAF),
    });
  let time = T;
  const service = new TimestampAuthority({
    certificate,
    privateKey: key.privateKey,
    policy: TSA_POLICY,
    journal: { put() {} },
    clock: () => time,
    accuracySeconds: 1,
  });
  return {
    issue: (imprint, hashOID = p.OID.sha512, at = T, nonce) => {
      time = at;
      return tokenFromResponse(
        service.issue(timestampRequest(imprint, { policy: TSA_POLICY, hashOID, nonce }).der),
      );
    },
    trust: {
      certificate,
      issuerKey: root.publicKey,
      policy: TSA_POLICY,
      trustedIssuerName: p.name('Synthetic TSA root'),
      validUntil: T + 30000,
    },
  };
}
async function* timestamps() {
  const archive = await load('archive.mjs'),
    { verifyTimestampToken } = await load('timestamp.mjs'),
    { verifyClassicalCMS } = await load('classical-cms.mjs'),
    data = Buffer.from('Archived document'),
    decisions = {
      revoked: { overall: 'INVALID', reason: 'EXAMPLE_REVOKED' },
      missing: { overall: 'INDETERMINATE', reason: 'EXAMPLE_MISSING' },
      unsupported: { overall: 'UNSUPPORTED', reason: 'EXAMPLE_UNSUPPORTED' },
    };
  for (const signatureProfile of ['CERTCONCORD-PQ', 'EXTERNAL-RFC3161']) {
    yield* rows(
      `verifyTimestampToken, ${signatureProfile}`,
      [LEAF],
      ['good', 'revoked before the token', 'another fault'],
      async (where, status) => {
        const tsa = await timestampAuthority(where),
          imprint = c.sha512(data);
        verifyTimestampToken(tsa.issue(imprint), {
          ...tsa.trust,
          signatureProfile,
          imprint: status === 'another fault' ? c.sha512(imprint) : imprint,
          at: T + 5,
          ...(status === 'revoked before the token' ? { revokedAt: T - 10 } : {}),
        });
      },
    );
    // The first of three layers has the conflict, and the status of the last one is asked later.
    for (const [form, create, renew] of [
      ['ERS', archive.createERS, archive.renewERS],
      ['XMLERS', archive.createXMLERS, archive.renewXMLERS],
    ]) {
      const record = async (where) => {
        const authorities = [await timestampAuthority(where)];
        for (const n of [1, 2]) authorities[n] = await timestampAuthority(NONE);
        const stamp = (n) => ({
          tsa: async (imprint, hashOID) => authorities[n].issue(imprint, hashOID, T + n * 10),
        });
        const raw = await making(
          () => [],
          async () => {
            let value = await create(data, stamp(0));
            for (const n of [1, 2]) value = await renew(value, data, stamp(n));
            return value;
          },
        );
        return { raw, authorities };
      };
      const policy = (authorities, status, layers) => {
        let call = 0;
        return {
          at: T + 100,
          dataValidUntil: T + 30000,
          hashValidUntil: { [p.OID.sha512]: T + 30000 },
          resolveTimestamp: () => {
            const n = call++ % layers;
            return {
              ...authorities[n].trust,
              signatureProfile,
              status: () => (n === layers - 1 && decisions[status]) || true,
            };
          },
        };
      };
      for (const [name, verify, layers] of [
        [`verify${form}Preservation`, archive[`verify${form}Preservation`], 3],
        ...(form === 'ERS' ? [['verifyERSOriginalProof', archive.verifyERSOriginalProof, 1]] : []),
      ])
        yield* rows(
          `${name}, ${signatureProfile}, status of the ${layers === 1 ? 'same' : 'last'} layer`,
          ['first layer'],
          ['good', ...Object.keys(decisions), 'another fault'],
          async (where, status) => {
            const { raw, authorities } = await record(where === NONE ? NONE : LEAF);
            verify(
              raw,
              status === 'another fault' ? Buffer.from('another document') : data,
              policy(authorities, status, layers),
            );
          },
        );
      yield* rows(
        `verify${form}, ${signatureProfile}`,
        [LEAF],
        ['good', 'another fault'],
        async (where, status) => {
          const tsa = await timestampAuthority(where),
            raw = await making(
              () => [],
              () => create(data, { tsa: async (...input) => tsa.issue(...input) }),
            );
          archive[`verify${form}`](
            raw,
            status === 'good' ? data : Buffer.from('another document'),
            { ...tsa.trust, signatureProfile, at: T + 5 },
          );
        },
      );
    }
  }
  const signer = c.generate('ml-dsa-65'),
    certificate = issue(c.generate('ml-dsa-87'), 'Root', 'Signer', signer.publicKey),
    cms = p.signCMS({ content: data, certificate }, signer.privateKey),
    { signature } = p.verifyCMS(cms, { expectedCertificate: certificate });
  yield* rows(
    'verifyClassicalCMS, signature timestamp',
    [LEAF],
    ['good', ...Object.keys(decisions)],
    async (where, status) => {
      const tsa = await timestampAuthority(where);
      return verifyClassicalCMS(cms, {
        certificate,
        at: T + 10,
        signatureTimestamp: {
          token: tsa.issue(c.sha512(signature)),
          trust: { ...tsa.trust, status: () => decisions[status] ?? true },
        },
      });
    },
  );

  const { ArchivePublicationStore, ArchiveRenewalCoordinator } = await load(
      'retained-authorities.mjs',
    ),
    { timestampRequest } = await load('timestamp.mjs');
  yield* rows(
    'ArchiveRenewalCoordinator.reconcile',
    [LEAF],
    ['good', 'revoked', 'missing'],
    async (where, status) => {
      const tsa = await timestampAuthority(where),
        journal = new Journal(),
        dataHash = c.sha512(data),
        operationID = c.random();
      try {
        const store = new ArchivePublicationStore(journal, {
            validatePublication: () => ({ overall: 'VALID' }),
          }),
          coordinator = new ArchiveRenewalCoordinator({
            journal,
            store,
            clock: () => T + 10,
            timestampTrust: {
              ...tsa.trust,
              trustDomainID: c.random(),
              authorityResolver: () =>
                decisions[status] ?? { overall: 'VALID', reason: 'AUTHORITY_VALID' },
            },
            requestTimestamp: async () => {
              throw Error('response lost');
            },
            buildPublication: (request, token) => ({
              archiveID: request.archiveID,
              previousHash: request.previousHash,
              dataHash,
              evidenceRecord: token,
              history: [],
            }),
          });
        await assert.rejects(
          coordinator.renew({
            operationID,
            archiveID: 'document',
            previousHash: null,
            timestampRequest: timestampRequest(dataHash, { policy: TSA_POLICY, nonce: 5n }).der,
            protectionDeadline: T + 100,
          }),
          /response lost/,
        );
        coordinator.reconcile(operationID, tsa.issue(dataHash, p.OID.sha512, T, 5n));
        assert.equal(coordinator.result(operationID).status, 'COMPLETED');
      } finally {
        journal.close();
      }
    },
  );
}

async function* cadesMaterial() {
  const { fixture, epoch, loadCAdES, decision } = await load('cades-fixtures.mjs'),
    { validateCAdESMaterial } = await load('cades-validation.mjs'),
    use = async (where, purpose, run) => {
      const f = fixture({
        signerNotAfter: epoch + 1000,
        ...(where === LEAF
          ? { [purpose === 'TSA' ? 'tsaExtensions' : 'signerExtensions']: lines.both }
          : {}),
        ...(where === ROOT ? { rootValidity: { extraExtensions: lines.alone } } : {}),
      });
      try {
        return await run(f);
      } finally {
        f.close();
      }
    };
  const { verifyTimestampToken } = await load('timestamp.mjs');
  yield* rows(
    'verifyTimestampToken, token outside the selected profile',
    [LEAF],
    ['good', 'another fault'],
    (where, status) =>
      use(where, 'TSA', (f) => {
        const imprint = c.sha256(Buffer.from('timestamped')),
          hashOID = p.OID.sha256;
        verifyTimestampToken(f.token({ imprint, hashOID, policy: TSA_POLICY, nonce: 5n }), {
          certificate: f.tsa.der,
          issuerKey: f.root.publicKey,
          policy: TSA_POLICY,
          nonce: 5n,
          hashOID,
          imprint: status === 'good' ? imprint : c.sha256(imprint),
          at: epoch + 40,
        });
      }),
  );
  const { applicationFixture } = await load('timestamp-application-fixtures.mjs'),
    { TimestampResponseVerifier } = await load('timestamp-service.mjs');
  yield* rows(
    'TimestampResponseVerifier',
    [LEAF, ROOT],
    ['good', 'revoked', 'revoked during the interval of the token', 'missing'],
    async (where, status) => {
      const f = applicationFixture({
        ...(where === LEAF ? { tsaExtensions: lines.both } : {}),
        ...(where === ROOT ? { rootValidity: { extraExtensions: lines.alone } } : {}),
      });
      try {
        const request = f.request(),
          context = f.context(),
          revokedAt = {
            revoked: epoch + 1,
            'revoked during the interval of the token': epoch + 25,
          }[status];
        if (revokedAt)
          context.policy.currentMaterial = f.material(
            f.crl({ entries: [{ serial: f.tsa.cert.serial, revokedAt }] }),
          );
        if (status === 'missing') context.policy.currentMaterial.crls = [];
        return await new TimestampResponseVerifier({ readContext: async () => context }).verify({
          requestDER: request,
          responseDER: f.response(request, { accuracyMicros: 10000000 }),
        });
      } finally {
        f.close();
      }
    },
  );
  for (const purpose of ['SIGNER', 'TSA'])
    yield* rows(
      `validateCAdESMaterial, ${purpose}`,
      [LEAF, ROOT],
      ['good', 'revoked', 'missing'],
      (where, status) =>
        use(where, purpose, (f) => {
          const leaf = purpose === 'TSA' ? f.tsa : f.signer;
          return validateCAdESMaterial({
            certificate: leaf.der,
            certificates: [f.root.der, leaf.der],
            crls:
              status === 'missing'
                ? []
                : [
                    f.crl({
                      thisUpdate: epoch + 20,
                      nextUpdate: epoch + 100,
                      utcTime: true,
                      entries:
                        status === 'revoked'
                          ? [{ serial: leaf.cert.serial, revokedAt: epoch + 10, reason: 1 }]
                          : [],
                    }),
                  ],
            purpose,
            stateTime: epoch + 60,
            knowledgeTime: epoch + 80,
            policy: f.policy({ currentMaterial: undefined }),
          });
        }),
    );
  const cades = await loadCAdES(),
    pades = await load('pades-fixtures.mjs'),
    padesAPI = await pades.loadPAdES(),
    states = ['good', 'other certificate revoked'],
    // The other certificate is that of the timestamp when the signer has the conflict.
    revocation = (f, where, status) =>
      f.policy(
        status === 'good'
          ? {}
          : {
              currentMaterial: f.material(
                f.crl({
                  entries: [
                    {
                      serial: (where === 'timestamp certificate' ? f.signer : f.tsa).cert.serial,
                      revokedAt: epoch + 1,
                    },
                  ],
                }),
              ),
            },
      ),
    options = (where) => ({
      signerNotAfter: epoch + 1000,
      ...(where === LEAF ? { signerExtensions: lines.both } : {}),
      ...(where === 'timestamp certificate' ? { tsaExtensions: lines.both } : {}),
    });
  yield* rows(
    'verifyCAdES, level T',
    [LEAF, 'timestamp certificate'],
    states,
    async (where, status) => {
      const f = fixture(options(where));
      try {
        const cms = await making(
          () => [],
          () => cades && f.augment(cades, f.baseCMS(cades), 'T', { at: epoch + 20 }).cms,
        );
        return decision(cades, f, cms, 'T', { policy: revocation(f, where, status) });
      } finally {
        f.close();
      }
    },
  );
  yield* rows(
    'verifyPAdES, level T',
    [LEAF, 'timestamp certificate'],
    states,
    async (where, status) => {
      const f = pades.padesFixture(options(where));
      try {
        const { pdf } = await making(
          () => [],
          async () => f.augment(padesAPI, await f.sign(padesAPI), 'T', { at: epoch + 20 }),
        );
        return await pades.decision(padesAPI, f, pdf, 'T', {
          policy: revocation(f, where, status),
        });
      } finally {
        f.close();
      }
    },
  );
}

async function* online() {
  const { identityCRLValidator } = await load('identity.mjs'),
    { issueCRL } = await load('revocation.mjs'),
    root = c.generate('ml-dsa-87'),
    holder = c.generate('ml-dsa-65'),
    name = 'Holder CA';
  yield* rows(
    'identityCRLValidator',
    [LEAF, ISSUER],
    ['good', 'revoked', 'expired list', 'list too old'],
    async (where, status) => {
      const journal = new Journal();
      try {
        const { status: found, reason } = await identityCRLValidator({
          issuerCertificate: issue(root, name, name, root.publicKey, {
            ca: true,
            extraExtensions: on(where, ISSUER, alone),
          }),
          journal,
          ...(status === 'list too old' ? { maxPublicationAge: 30 } : {}),
          fetchCRL: async () =>
            issueCRL({
              issuer: p.name(name),
              privateKey: root.privateKey,
              number: 7,
              thisUpdate: T - 60,
              nextUpdate: status === 'expired list' ? T - 10 : T + 600,
              entries: status === 'revoked' ? [{ serial: 7, revokedAt: T - 100, reason: 1 }] : [],
            }),
        })({
          certificate: issue(root, name, 'Holder', holder.publicKey, {
            extraExtensions: on(where, LEAF),
          }),
          at: T,
        });
        return found === 'GOOD' ? undefined : { overall: found, reason };
      } finally {
        journal.close();
      }
    },
  );
  const { runDocumentDemo } = await load('document-demo.mjs'),
    { admitDocumentRecipient } = await load('document-encryption.mjs');
  for (const where of [NONE, LEAF]) {
    let made;
    await making(
      ({ profileID }) => (profileID === 'CERTCONCORD-DOC-ENC-v1' ? on(where, LEAF) : []),
      () => runDocumentDemo({ onComplete: (result) => (made = result) }),
    );
    const { evidence, trust } = made.recipient;
    assert.equal(has(evidence.certificate), where === LEAF);
    for (const [status, changes] of Object.entries({
      good: {},
      revoked: { status: 'REVOKED', effectiveTime: c.now() },
      missing: { status: 'UNKNOWN' },
      unsupported: { critical: ['example'] },
    }))
      yield {
        entry: 'admitDocumentRecipient',
        where,
        status,
        result: await judged(() => {
          admitDocumentRecipient(
            { ...evidence, status: made.statusFor(evidence.certificate, changes) },
            trust,
          );
        }),
      };
  }
}

/** The recipient of the document demo again, with an X.509 certificate of another issuer. */
async function* recipient() {
  const { runDocumentDemo } = await load('document-demo.mjs'),
    { admitDocumentRecipient } = await load('document-encryption.mjs'),
    { RRA } = await load('pki.mjs');
  let made;
  await runDocumentDemo({ onComplete: (result) => (made = result) });
  const { evidence, trust } = made.recipient,
    issuer = c.generate('ml-dsa-87'),
    registrar = c.generate('ml-dsa-65'),
    raCertificate = issue(issuer, 'Issuer', 'Registrar', registrar.publicKey),
    issuanceScope = {
      ...trust.issuanceScope,
      representation: 'X509',
      issuerKeyID: c.keyID(issuer.publicKey),
    },
    registration = {
      ...readControl(evidence.rar, 'RegistrationAuthorization', trust.raCertificate),
      issuanceScope,
    },
    rar = p.signCMS(
      { content: c.D('RegistrationAuthorization', registration), certificate: raCertificate },
      registrar.privateKey,
    ),
    old = p.parseCertificate(evidence.certificate);
  yield* rows(
    'admitDocumentRecipient, X.509 certificate',
    [LEAF],
    ['good', 'revoked', 'missing', 'unsupported'],
    (where, status) => {
      const certificate = issueAny(
        {
          publicKey: old.publicKey,
          issuer: p.name('Issuer'),
          subject: old.subject,
          serial: 9,
          notBefore: old.notBefore,
          notAfter: old.notAfter,
          profileID: 'CERTCONCORD-DOC-ENC-v1',
          extraExtensions: [
            p.extension(
              RRA['id-pe-certconcordAuthorizationID'],
              c.octet(c.H('RegistrationAuthorization', registration)),
            ),
            ...on(where, LEAF),
          ],
        },
        issuer.privateKey,
      );
      admitDocumentRecipient(
        {
          certificate,
          rar,
          status: made.statusFor(
            certificate,
            {
              revoked: { status: 'REVOKED', effectiveTime: c.now() },
              missing: { status: 'UNKNOWN' },
              unsupported: { critical: ['example'] },
            }[status],
          ),
        },
        {
          ...trust,
          mtc: undefined,
          issuerPublicKey: issuer.publicKey,
          issuanceScope,
          raCertificate,
          authorityResolver: () => ({ overall: 'VALID', reason: 'AUTHORITY_VALID' }),
        },
      );
    },
  );
}

/** A preserved document, with the views at the historical and at the current knowledge time. */
async function* preservedDocument() {
  const { runDocumentDemo } = await load('document-demo.mjs'),
    { createERS } = await load('archive.mjs'),
    { verifyPreservedDocument } = await load('historical-validation.mjs'),
    archived = 'certificate of the archive timestamp';
  for (const where of [NONE, LEAF, archived]) {
    let made;
    await making(
      ({ profileID }) =>
        where === LEAF && profileID === 'CERTCONCORD-ORG-SEAL-v1' ? conflict : [],
      () => runDocumentDemo({ onComplete: (result) => (made = result) }),
    );
    const { bundle, trust, signControl } = made,
      raw = payload(bundle, 'Certificate'),
      archive = await timestampAuthority(where === archived ? LEAF : NONE);
    assert.equal(has(raw), where === LEAF);
    const body = readControl(
      payload(bundle, 'CertificateStatus'),
      'CertificateStatus',
      trust.statusCertificate,
    );
    for (const [status, changes, answer] of [
      ['good', {}, true],
      ['revoked', { status: 'REVOKED', effectiveTime: body.publishedAt }, true],
      ['missing', { status: 'UNKNOWN' }, true],
      ['good, archive authority revoked', {}, { overall: 'INVALID', reason: 'EXAMPLE_REVOKED' }],
    ]) {
      const originalBytes = c.dcbor(
          withObject(
            bundle,
            'CertificateStatus',
            signControl('CertificateStatus', { ...body, ...changes }),
          ),
        ),
        evidenceRecord = await making(
          () => [],
          () =>
            createERS(originalBytes, {
              tsa: async (imprint, hashOID) => archive.issue(imprint, hashOID, T + 10),
            }),
        ),
        result = verifyPreservedDocument({
          format: 'CMS',
          originalBytes,
          evidenceRecord,
          preservationPolicy: {
            dataValidUntil: T + 30000,
            hashValidUntil: { [p.OID.sha512]: T + 30000, [p.OID.sha256]: T + 30000 },
            resolveTimestamp: () => ({ ...archive.trust, status: () => answer }),
          },
          historicalTrust: trust,
          currentTrust: trust,
          authorityResolver: trust.authorityResolver,
          historicalKnowledgeTime: T + 20,
          currentKnowledgeTime: T + 30,
        });
      yield {
        entry: 'verifyPreservedDocument, historical authorization',
        where,
        status,
        result: result.historicalAuthorization,
        overall: result.overall,
      };
    }
  }
}

const { createOrganizationHistorySource, createOrganizationHistoryVerifier } =
  await load('sdk/index.mjs');
/** The last verification with a source that reads public data and, with `databasePath`, stores it. */
function openHistory(f, knowledge, options, { times = 1, history = f.history } = {}) {
  const authorityHistory = history.map((entry) => ({
      ...entry,
      manifest: c.dcbor(entry.manifest),
    })),
    source = createOrganizationHistorySource({
      configuration: f.publicSourceConfiguration,
      readKnowledge: () => ({ ...knowledge, authorityHistory }),
      publicationAuthorityResolver: f.publicationAuthorityResolver,
      ...options,
    });
  try {
    const verifier = createOrganizationHistoryVerifier({ source });
    while (--times) verifier.verify(f.input);
    return verifier.verify(f.input);
  } finally {
    source.close();
  }
}

/** The entries of the organization history. */
export async function* historyCases() {
  const { createIndependentOrganizationHistoryFixture } = await load(
      'fixtures-history-independent.mjs',
    ),
    { SEAL_PROFILE } = await load('organization-delegation-fixtures.mjs'),
    { createERS } = await load('archive.mjs'),
    archive = 'certificate of the first archive timestamp',
    renewal = 'certificate of the second archive timestamp',
    delegation = 'good, delegation revoked',
    publication = 'certificate of the publication timestamp',
    named = (subject, text) => subject.includes(text),
    selected = {
      [NONE]: () => false,
      [LEAF]: ({ profileID, ca }) => !ca && profileID === SEAL_PROFILE,
      [ISSUER]: ({ issuer, subject }) =>
        c.equal(issuer, subject) && named(subject, 'Organization fixture issuer'),
      [archive]: ({ subject }) => named(subject, 'Independent initial TSA'),
      [renewal]: ({ subject }) => named(subject, 'Independent renewal TSA'),
      [publication]: ({ subject }) => named(subject, 'Independent publication TSA'),
    };
  for (const [where, select] of Object.entries(selected)) {
    const f = await making(
      (options) => (select(options) ? conflict : []),
      () => createIndependentOrganizationHistoryFixture(),
    );
    try {
      const { certificate, issuerCertificate } = f.trust.credentialTrust;
      assert.equal(has(certificate), where === LEAF);
      assert.equal(has(issuerCertificate), where === ISSUER);
      assert.equal(has(f.initialTSA.certificate), where === archive);
      assert.equal(has(f.renewalTSA.certificate), where === renewal);
      const [{ certificate: publisher }] =
          f.publicSourceConfiguration.retainedAuthorities.publication.timestampAuthorities,
        good = f.knowledge.certificateStatusMaterial,
        // The second archive timestamp authority also dates the first statement, by itself.
        [preserved, ...statements] = f.originalStatusMembers.map((member, i) =>
          f.organizationStatus(
            member,
            i === 1 ? { status: 'REVOKED', effectiveTime: f.A - 1 } : {},
          ),
        ),
        evidenceRecord = await making(
          () => [],
          async () => {
            // The clock of the fixture stays at the time of the last renewal.
            await f.preserve(preserved.cms, { renewalAt: f.K - 1 });
            return createERS(preserved.cms, { tsa: f.renewalTSA.issue });
          },
        );
      assert.equal(has(publisher), where === publication);
      for (const [status, certificateStatusMaterial] of Object.entries({
        good,
        revoked: [f.certificateStatus({ status: 'REVOKED', effectiveTime: f.A - 1 })],
        missing: [],
        [delegation]: good,
      })) {
        if (status === delegation && where !== renewal && where !== NONE) continue;
        const knowledge = {
          ...f.knowledge,
          certificateStatusMaterial,
          ...(status === delegation
            ? { statusMaterial: [{ ...preserved, evidenceRecord }, ...statements] }
            : {}),
        };
        if (where !== publication)
          yield {
            entry: 'organization history, X.509 certificate',
            where,
            status,
            result: createOrganizationHistoryVerifier({
              ...f.options,
              readKnowledge: () => knowledge,
            }).verify(f.input),
          };
        // Only a public source reads the publication timestamps of the authority history, and
        // only the second archive timestamp authority dates a statement by itself.
        if ((where !== publication && where !== NONE) || status === delegation) continue;
        yield {
          entry: 'organization history with a public source',
          where,
          status,
          // What a verification notes about a refused history does not stay for the next one.
          result: openHistory(f, knowledge, {}, { times: where === publication ? 2 : 1 }),
        };
      }
    } finally {
      f.close();
    }
  }
}

/**
 * A source that stores what it accepts, with the conflict in the certificate of the publication
 * timestamps. A store written before has records from a version without the rules about noRevAvail.
 */
export async function* storedHistoryCases() {
  const { createIndependentOrganizationHistoryFixture } = await load(
      'fixtures-history-independent.mjs',
    ),
    f = await making(
      ({ subject }) => (subject.includes('Independent publication TSA') ? conflict : []),
      () => createIndependentOrganizationHistoryFixture(),
    ),
    directory = mkdtempSync(join(tmpdir(), 'no-revocation-')),
    revoked = [f.certificateStatus({ status: 'REVOKED', effectiveTime: f.A - 1 })],
    open = (name, certificateStatusMaterial) =>
      openHistory(
        f,
        { ...f.knowledge, certificateStatusMaterial },
        { databasePath: join(directory, name) },
      ),
    before = (name, material) =>
      making(
        () => [],
        () => open(name, material),
      ),
    good = f.knowledge.certificateStatusMaterial;
  try {
    yield { status: 'revoked, new store', result: open('new', revoked) };
    // The refused history is not in the store, so the next verification has nothing to replay.
    yield { status: 'good, after a refused history', result: open('new', good) };
    const [entry] = f.history,
      [{ keyID, signature }, ...others] = entry.signatures,
      changed = Buffer.from(signature);
    changed[0] ^= 1;
    yield {
      status: 'good, and a manifest changed after its publication',
      result: openHistory(
        f,
        f.knowledge,
        { databasePath: join(directory, 'changed') },
        {
          history: [
            ...f.history,
            { ...entry, signatures: [{ keyID, signature: changed }, ...others] },
          ],
        },
      ),
    };
    await before('good', good);
    yield { status: 'good, in a store written before', result: open('good', good) };
    await before('revoked', revoked);
    yield { status: 'revoked in a store written before, now missing', result: open('revoked', []) };
  } finally {
    f.close();
    rmSync(directory, { recursive: true });
  }
}

const cadesEntry = /CAdES|PAdES|TimestampResponseVerifier/;
/** The result that a path constraint leads to, or undefined where the entry does not read it. */
function constrained(entry, where, role) {
  if (cadesEntry.test(entry)) return 'UNSUPPORTED/CADES_CERTIFICATE_CONSTRAINTS_UNSUPPORTED';
  // It answers the status only. The caller has verified the certificate before.
  if (entry === 'identityCRLValidator' || where === ROOT || where === ISSUER) return undefined;
  if (where !== 'intermediate CA' && selected !== 'policyConstraints') return undefined;
  const code = 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED';
  if (entry === 'attestationPathReason') return 'UNDECIDED/' + code;
  return 'UNSUPPORTED/' + (['TARGET', 'MDOC'].includes(role) ? '' : role + '_') + code;
}
/**
 * Compares every row of `cases` with `expected`. Without a fault the result is the listed one. With
 * the conflict about noRevAvail a certificate that was refused or shown as revoked keeps that
 * reason, and every other result becomes INVALID with the conflict. With a path constraint that the
 * entry reads, VALID and INDETERMINATE become UNSUPPORTED and other results keep their reason.
 * Every listed row has to be there once. `inspect` gets the reason of the fault.
 */
export async function matrix(cases, expected, { unproven = () => false, inspect } = {}) {
  const left = new Set(
    expected.flatMap(({ entries, roles, results }) =>
      entries.flatMap((entry) =>
        [NONE, ...Object.keys(roles)].flatMap((where) =>
          Object.keys(results).map((status) => `${entry} | ${where} | ${status}`),
        ),
      ),
    ),
  );
  for await (const row of cases) {
    const { entry, where, status, result } = row,
      label = `${entry} | ${where} | ${status}`,
      { roles, results } = expected.find(({ entries }) => entries.includes(entry)) ?? {};
    assert(left.delete(label), 'unexpected row: ' + label);
    const role = where === NONE ? undefined : roles[where],
      conflicting = selected === 'noRevAvail',
      refusal = !role
        ? undefined
        : conflicting
          ? `INVALID/${role}_NO_REVOCATION_CONFLICT`
          : constrained(entry, where, role),
      kept = conflicting ? /^(INVALID|REVOKED)/ : /^(INVALID|REVOKED|UNSUPPORTED)/;
    assert.equal(
      result.overall + (result.reason ? '/' + result.reason : ''),
      refusal && !(kept.test(results[status]) && !unproven(row)) ? refusal : results[status],
      `${selected} | ${label}`,
    );
    inspect?.(row, refusal?.split('/')[1]);
  }
  assert.deepEqual([...left], []);
}

/** The entries that a caller uses directly. */
export async function* entryCases() {
  yield* certificates();
  yield* timestamps();
  yield* cadesMaterial();
  yield* online();
  yield* recipient();
  yield* preservedDocument();
}
