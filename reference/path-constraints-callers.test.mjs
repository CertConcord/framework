import test from 'node:test';
import assert from 'node:assert/strict';
import { X509Certificate, sign as cryptoSign } from 'node:crypto';
import { extensions, making } from './no-revocation-fixtures.mjs';

// The callers of the path checks report a path constraint after their own checks. Each fault is
// tried with a certificate that has the constraint and with one that does not.
const load = (file) => import(new URL(file, import.meta.url).href);
const c = await load('core.mjs'),
  p = await load('pki.mjs'),
  m = await load('mtc.mjs'),
  { verificationOutcome } = await load('verification-result.mjs'),
  { Journal } = await load('state.mjs'),
  { DeviceBindingRegistry } = await load('bridge.mjs'),
  { appleACMEAttestation } = await load('device-enrollment.mjs'),
  { attestationPathReason, verifiedChain } = await load('key-attestation.mjs'),
  { landmarkRelativeCertificate } = await load('transparency.mjs'),
  { encode } = await load('cose.mjs'),
  { androidFixture, appleFixture } = await load('attestation-fixtures.mjs'),
  { classicalFixtureKey } = await load('classical-fixtures.mjs');

const CODE = 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
  ATTESTATION = 'UNSUPPORTED/KEY_ATTESTATION_' + CODE,
  policy = [p.extension('2.5.29.36', c.seq(c.der(0x80, Buffer.from([0]))), false)],
  carries = (raw) => p.parseCertificate(raw).extensions.has('2.5.29.36'),
  /** Runs `make` with policyConstraints in the certificates of signers, or without. */
  constraining = (constrained, make) =>
    making(({ ca }) => (!ca && constrained ? policy : []), make),
  // As a version without the rule about path constraints did it.
  unchecked = (make) => making(() => [], make);
/** `VALID`, or the outcome and the reason of what `run` raises. */
async function outcome(run) {
  try {
    await run();
    return 'VALID';
  } catch (error) {
    const { overall, reason } = verificationOutcome(error);
    return `${overall}/${reason}`;
  }
}

const PROFILE = 'CERTCONCORD-PERSON-DEVICE-SIGN-v1',
  attestations = [
    { name: 'Android', fixture: androidFixture, localUVPolicy: 'PER_USE_AUTH_REQUIRED' },
    { name: 'Apple', fixture: appleFixture, localUVPolicy: 'UNASSESSED' },
  ];

/** A registry, and registrations with a hardware attestation for one of its challenges. */
function laboratory({ fixture, localUVPolicy }) {
  const journal = new Journal(),
    holder = classicalFixtureKey('ec'),
    ra = c.generate('ml-dsa-87'),
    certificate = p.issueCertificate(
      { publicKey: ra.publicKey, issuer: p.name('RA'), subject: p.name('RA'), serial: 1 },
      ra.privateKey,
    ),
    registry = new DeviceBindingRegistry({
      journal,
      registrationAuthorityCertificate: certificate,
      trustDomainID: c.random(),
      policyHash: c.random(64),
    }),
    subjectID = c.random(),
    sessionID = c.b64u(c.random());
  const challenge = () => registry.challenge({ subjectID, profileID: PROFILE, sessionID });
  const registration = async (nonce, constrained, { claims, proofKey } = {}) => {
    const attested = await constraining(constrained, () => fixture(holder.publicKey, nonce));
    assert.equal(carries(attested.evidence.x5c[0]), constrained);
    const authorization = p.signCMS(
        {
          certificate,
          content: c.D('DeviceRegistrationAuthorization', {
            schemaVersion: 1,
            trustDomainID: registry.trustDomainID,
            subjectID,
            profileID: PROFILE,
            holderKeyID: c.keyID(holder.publicKey),
            documentKeyID: c.keyID(holder.publicKey),
            policyHash: registry.policyHash,
            attestationEvidenceHash: c.H('KeyAttestationEvidence', attested.evidence),
            keyAssurance: 'KAL2',
            localUVPolicy,
            audience: registry.audience,
            issuedAt: c.now(),
            expiresAt: c.now() + 120,
            bindingExpiresAt: c.now() + 3600,
            ...claims,
          }),
        },
        ra.privateKey,
      ),
      proof = c.sign(
        c.D('DeviceRegistrationProof', {
          schemaVersion: 1,
          authorizationHash: c.sha512(authorization),
          nonce,
          audience: registry.audience,
        }),
        proofKey ?? holder.privateKey,
      );
    registry.attestationPolicy = attested.policy;
    return {
      authorization,
      proof,
      holderPublicKey: holder.publicKey,
      nonce,
      attestation: attested.evidence,
      sessionID,
    };
  };
  return { journal, registry, challenge, registration };
}

test('path constraints: a device enrollment is checked whole, and a refused one stores nothing', async () => {
  const faults = [
    ['clean', 'VALID', () => ({})],
    [
      'another subject',
      'INVALID/KEY_ADMISSION_AUTHORITY',
      () => ({ claims: { subjectID: c.random() } }),
    ],
    [
      'another key assurance',
      'INVALID/KEY_ADMISSION_CLAIMS',
      () => ({ claims: { keyAssurance: 'KAL1' } }),
    ],
    [
      'another proof key',
      'INVALID/DEVICE_REGISTRATION_PROOF',
      () => ({ proofKey: classicalFixtureKey('ec').privateKey }),
    ],
    ['used nonce', 'INVALID/NONCE_EXPIRED_OR_REPLAY', () => ({}), true],
  ];
  for (const attestation of attestations)
    for (const constrained of [false, true])
      for (const [name, plain, changes, used] of faults) {
        const lab = laboratory(attestation),
          label = `${attestation.name}, ${name}, constrained ${constrained}`;
        try {
          const nonce = lab.challenge(),
            request = await lab.registration(nonce, constrained, changes());
          if (used) lab.journal.consumeNonce('device-registration', nonce);
          const result = await outcome(() => lab.registry.enroll(request));
          assert.equal(result, constrained && plain === 'VALID' ? ATTESTATION : plain, label);
          const stored = result === 'VALID' ? 1 : 0;
          assert.equal(lab.journal.list('device-binding').length, stored, label);
          assert.equal(lab.journal.list('key-admission-evidence').length, stored, label);
          // The nonce of a registration that the constraint alone refused can still be used.
          if (constrained && plain === 'VALID') {
            const again = await lab.registration(nonce, false);
            assert.equal(await outcome(() => lab.registry.enroll(again)), 'VALID', label);
          }
        } finally {
          lab.journal.close();
        }
      }
});

test('path constraints: a stored binding is checked whole when it is used', async () => {
  for (const attestation of attestations)
    for (const constrained of [false, true]) {
      const lab = laboratory(attestation),
        label = `${attestation.name}, constrained ${constrained}`;
      try {
        const request = await lab.registration(lab.challenge(), constrained),
          { bindingID } = await unchecked(() => lab.registry.enroll(request)),
          use = () => outcome(() => lab.registry.active(bindingID));
        assert.equal(await use(), constrained ? ATTESTATION : 'VALID', label);
        const id = c.b64u(bindingID),
          { value, revision } = lab.journal.get('device-binding', id);
        lab.journal.put(
          'device-binding',
          id,
          { ...value, attestationEvidenceHash: c.random(64) },
          revision,
        );
        assert.equal(await use(), 'INVALID/KEY_ADMISSION_CHANGED', label);
      } finally {
        lab.journal.close();
      }
    }
});

test('path constraints: an Apple ACME attestation checks the identifier first', async () => {
  const holder = classicalFixtureKey('ec'),
    token = c.b64u(c.random());
  for (const constrained of [false, true]) {
    const { evidence, policy: trusted } = await constraining(constrained, () =>
        appleFixture(holder.publicKey, token),
      ),
      { verify } = appleACMEAttestation({
        policy: trusted,
        profiles: [PROFILE],
        authorizeOrder: async () => {},
      }),
      response = { attObj: c.b64u(encode({ fmt: 'apple', attStmt: { x5c: evidence.x5c } })) },
      check = (value) =>
        outcome(() =>
          verify({ response, token, identifier: { type: 'permanent-identifier', value } }),
        );
    assert.equal(carries(evidence.x5c[0]), constrained);
    assert.equal(await check('SYNTHETIC-SERIAL'), constrained ? ATTESTATION : 'VALID');
    assert.equal(await check('OTHER-SERIAL'), 'INVALID/APPLE_ACME_IDENTIFIER');
  }
});

/** A root and a leaf below it, with policyConstraints in one of them or in neither. */
async function attestationPath(constrainedPlace) {
  const root = c.generate('ml-dsa-87'),
    leaf = c.generate('ml-dsa-65');
  const [rootCertificate, leafCertificate] = await making(
      ({ ca }) => (constrainedPlace === (ca ? 'root' : 'leaf') ? policy : []),
      () =>
        [
          ['Root', root, { serial: 1, ca: true }],
          ['Leaf', leaf, { serial: 2 }],
        ].map(([subject, key, options]) =>
          p.issueCertificate(
            {
              publicKey: key.publicKey,
              issuer: p.name('Root'),
              subject: p.name(subject),
              ...options,
            },
            root.privateKey,
          ),
        ),
    ),
    at = c.now(),
    trusted = {
      roots: [new X509Certificate(rootCertificate)],
      status: () => ({
        status: 'GOOD',
        checkedAt: at,
        nextUpdate: at + 3600,
        evidenceHash: Buffer.alloc(64),
      }),
    };
  assert.equal(carries(rootCertificate), constrainedPlace === 'root');
  assert.equal(carries(leafCertificate), constrainedPlace === 'leaf');
  return {
    rootCertificate,
    leafCertificate,
    verify: (x5c) => outcome(() => verifiedChain(x5c, trusted, at)),
    pathReason: (x5c, roots = trusted.roots) =>
      attestationPathReason(x5c, { ...trusted, roots }, at),
  };
}

test('path constraints: a leaf that is itself the trust anchor is not read for one', async () => {
  for (const place of [undefined, 'leaf']) {
    const { leafCertificate, pathReason } = await attestationPath(place);
    assert.equal(
      pathReason([leafCertificate], [leafCertificate]),
      'TRUST_ANCHOR_IS_LEAF',
      `constraint in ${place}`,
    );
  }
});

test('path constraints: the constraint of a leaf below a trust anchor is reported', async () => {
  for (const [place, expected] of [
    [undefined, 'VALID'],
    ['root', 'VALID'],
    ['leaf', ATTESTATION],
  ]) {
    const { leafCertificate, verify, pathReason } = await attestationPath(place),
      label = `constraint in ${place}`;
    assert.equal(await verify([leafCertificate]), expected, label);
    assert.equal(pathReason([leafCertificate]), expected === 'VALID' ? null : CODE, label);
  }
});

const caID = '32473.10',
  logNumber = 1,
  nullEntry = Buffer.from('00000000', 'hex'),
  unrecognized = Buffer.from('00000002', 'hex');

/** The TBS of an MTC certificate at index 2 of a log, with policyConstraints or without. */
async function mtcTBS(constrained) {
  const holder = c.generate('ml-dsa-65');
  const tbs = await making(
    () => (constrained ? policy : []),
    () =>
      m.createMTCTBS(
        {
          publicKey: holder.publicKey,
          subject: p.name('Synthetic person'),
          notBefore: c.now() - 60,
          notAfter: c.now() + 3600,
        },
        { caID, logNumber, index: 2 },
      ),
  );
  return { tbs, entry: m.logEntryFromTBS(tbs) };
}

test('path constraints: an MTC is not cosigned for a TBS that is refused', async () => {
  const ca = c.generate('ml-dsa-87');
  for (const constrained of [false, true]) {
    const { tbs, entry } = await mtcTBS(constrained);
    for (const [last, plain] of [
      [nullEntry, 'VALID'],
      [unrecognized, 'INVALID/MTC_ENTRY_UNRECOGNIZED'],
    ]) {
      let used = 0,
        certificate;
      const cosigner = {
        id: caID,
        get privateKey() {
          used++;
          return ca.privateKey;
        },
      };
      const result = await outcome(() => {
        certificate = m.issueMTC(tbs, {
          entries: [nullEntry, nullEntry, entry, last],
          index: 2,
          caID,
          logNumber,
          cosigners: [cosigner],
        });
      });
      const label = `${plain}, constrained ${constrained}`;
      assert.equal(
        result,
        constrained && plain === 'VALID' ? 'UNSUPPORTED/MTC_' + CODE : plain,
        label,
      );
      assert.equal(Buffer.isBuffer(certificate), result === 'VALID', label);
      assert.equal(used, result === 'VALID' ? 1 : 0, label);
    }
  }
});

test('path constraints: a landmark-relative certificate checks its range first', async () => {
  for (const constrained of [false, true]) {
    const { tbs, entry } = await mtcTBS(constrained);
    for (const [start, end, plain] of [
      [0, 4, 'VALID'],
      [1, 4, 'INVALID/SUBTREE_RANGE'],
    ]) {
      let certificate;
      const result = await outcome(() => {
        certificate = landmarkRelativeCertificate(tbs, {
          entries: [nullEntry, nullEntry, entry, nullEntry],
          index: 2,
          start,
          end,
          caID,
        });
      });
      const label = `${plain}, constrained ${constrained}`;
      assert.equal(
        result,
        constrained && plain === 'VALID' ? 'UNSUPPORTED/MTC_' + CODE : plain,
        label,
      );
      assert.equal(Buffer.isBuffer(certificate), result === 'VALID', label);
    }
  }
});

/** Options of a certificate with policyConstraints, without `ca`. */
function constrainedOptions() {
  return {
    publicKey: c.generate('ml-dsa-65').publicKey,
    issuer: p.name('Root'),
    subject: p.name('Signer'),
    serial: 7,
    extraExtensions: policy,
  };
}
const basicConstraintsOfCA = c.seq(c.der(1, Buffer.from([255])), c.integer(0));

test('path constraints: an inherited ca makes no CA certificate', () => {
  const root = c.generate('ml-dsa-87'),
    options = (changes) =>
      Object.assign(Object.create({ ca: true }), constrainedOptions(), changes),
    leaf = p.parseCertificate(
      p.issueCertificate(options({ extraExtensions: [] }), root.privateKey),
    );
  assert.deepEqual(leaf.extensions.get('2.5.29.19').value, c.seq());
  assert.throws(() => p.issueCertificate(options(), root.privateKey), { code: CODE });
});

test('path constraints: a signer certificate that no verifier reads is not made', () => {
  const root = c.generate('ml-dsa-87'),
    commonName = c.seq(c.set(c.seq(c.oid('2.5.4.3'), c.octet(Buffer.from('Signer'))))),
    issue = (changes) =>
      p.issueCertificate(
        { ...constrainedOptions(), extraExtensions: [], ...changes },
        root.privateKey,
      );
  assert(Buffer.isBuffer(issue()));
  for (const [subject, code] of [
    [c.seq(), 'CERTIFICATE_EMPTY_SUBJECT'],
    [commonName, 'CERTIFICATE_COMMON_NAME_TYPE'],
  ]) {
    assert.throws(() => issue({ subject }), { code });
    if (code === 'CERTIFICATE_EMPTY_SUBJECT')
      assert.throws(() => issue({ subject, ca: true }), { code: 'CERTIFICATE_CA_SUBJECT_NAME' });
    else assert(Buffer.isBuffer(issue({ subject, ca: true })));
  }
});

test('path constraints: a ca getter is called once', () => {
  const root = c.generate('ml-dsa-87');
  let calls = 0;
  const options = {
      ...constrainedOptions(),
      extraExtensions: [p.extension('2.5.29.36', c.seq(c.der(0x80, Buffer.of(0))), true)],
      get ca() {
        return ++calls === 1;
      },
    },
    certificate = p.parseCertificate(p.issueCertificate(options, root.privateKey));
  assert.deepEqual(certificate.extensions.get('2.5.29.19').value, basicConstraintsOfCA);
  assert.equal(calls, 1);
});

/** The organization delegation of the fixtures, with `added` in the seal certificate. */
async function delegationChecks(added) {
  const { OrganizationDelegationApplication, OrganizationDelegationVerifier } = await load(
      'organization-delegation.mjs',
    ),
    fixtures = await load('organization-delegation-fixtures.mjs'),
    { bundle, context } = await making(
      ({ profileID }) => (profileID === fixtures.SEAL_PROFILE ? added : []),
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
          return { bundle: done.bundle, context: f.readContext() };
        } finally {
          f.close();
        }
      },
    ),
    journal = new Journal();
  try {
    const { checks } = new OrganizationDelegationVerifier({
      journal,
      readContext: () => fixtures.copy(context),
    }).verify({ bundle });
    return checks
      .filter(({ check }) =>
        ['credential-path-constraint', 'credential-no-revocation'].includes(check),
      )
      .map(({ check, overall, reason }) => [check, overall, reason]);
  } finally {
    journal.close();
  }
}

test('path constraints: a delegation names the constraint and the contradiction apart', async () => {
  for (const [added, expected] of [
    [[], []],
    [policy, [['credential-path-constraint', 'UNSUPPORTED', CODE]]],
    [
      [extensions.noRevAvail, extensions.points],
      [['credential-no-revocation', 'INVALID', 'TARGET_NO_REVOCATION_CONFLICT']],
    ],
  ])
    assert.deepEqual(await delegationChecks(added), expected);
});

/**
 * An EXTERNAL-RFC3161 authority whose certificate has policyConstraints or not. With `carrying`
 * its tokens have one record in SignedData.crls, which no signature covers.
 */
async function timestampAuthority({ constrained, carrying, clock }) {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    policyOID = '1.3.6.1.4.1.32473.91.1',
    certificate = await constraining(constrained, () =>
      p.issueCertificate(
        {
          publicKey: key.publicKey,
          serial: 21,
          issuer: p.name('Synthetic external timestamp root'),
          subject: p.name('Synthetic external timestamp authority'),
          profileID: 'CERTCONCORD-TSA-v1',
          notBefore: clock() - 600,
          notAfter: clock() + 80_000,
        },
        root.privateKey,
      ),
    ),
    parsed = p.parseCertificate(certificate);
  assert.equal(carries(certificate), constrained);
  let serial = 1;
  const issue = async (imprint, hashOID = p.OID.sha512) => {
    const info = c.seq(
        c.integer(1),
        c.oid(policyOID),
        c.seq(p.algID(hashOID), c.octet(imprint)),
        c.integer(serial++),
        p.generalizedTime(clock()),
        c.seq(c.integer(0)),
      ),
      signed = c.set(
        p.attribute(p.OID.contentType, c.oid(p.OID.tstInfo)),
        p.attribute(p.OID.messageDigest, c.octet(c.sha512(info))),
        p.attribute(p.OID.ess, c.seq(c.seq(c.seq(c.octet(c.sha256(certificate)))))),
      ),
      signer = c.seq(
        c.integer(1),
        c.seq(parsed.issuer, c.integer(parsed.serial)),
        p.algID(p.OID.sha512),
        c.der(0xa0, c.parseDER(signed).value),
        c.seq(c.oid(c.ALG['ml-dsa-65'].oid)),
        c.octet(cryptoSign(null, signed, key.privateKey)),
      );
    return c.seq(
      c.oid(p.OID.signed),
      c.der(
        0xa0,
        c.seq(
          c.integer(3),
          c.set(p.algID(p.OID.sha512)),
          c.seq(c.oid(p.OID.tstInfo), c.der(0xa0, c.octet(info))),
          c.der(0xa0, certificate),
          ...(carrying ? [c.der(0xa1, c.seq(c.octet(Buffer.from('a CRL'))))] : []),
          c.set(signer),
        ),
      ),
    );
  };
  return {
    issue,
    trust: {
      certificate,
      issuerKey: root.publicKey,
      trustedIssuerName: Buffer.from(parsed.issuer),
      policy: policyOID,
      signatureProfile: 'EXTERNAL-RFC3161',
    },
  };
}

/**
 * Verifies a preserved document with an evidence record over the document and one over the
 * original status. The timestamp of `target` carries a CRL and may have the constraint.
 */
async function preservedResult(t, target, constrained) {
  let time = 1_796_083_200;
  t.mock.method(Date, 'now', () => time * 1000);
  const { runDemo } = await load('demo.mjs'),
    { createERS } = await load('archive.mjs'),
    { originalStatusContext } = await load('original-status-proof.mjs'),
    { verifyPreservedDocument } = await load('historical-validation.mjs');
  let made;
  await runDemo({ trustedTime: true, onComplete: (result) => (made = result) });
  const { bundle, trust } = made,
    originalBytes = c.dcbor(bundle),
    context = originalStatusContext('CMS', originalBytes, trust),
    start = context.body.publishedAt,
    signer = p.parseCertificate(context.certificate),
    end = start + 1000,
    hashValidUntil = { [p.OID.sha512]: end, [p.OID.sha256]: end },
    authority = (name) =>
      timestampAuthority({
        constrained: constrained && target === name,
        carrying: target === name,
        clock: () => time,
      });
  time = start;
  const statusTSA = await authority('status'),
    documentTSA = await authority('document'),
    [statusRecord, documentRecord] = await unchecked(async () => {
      time = start + 1;
      const record = await createERS(context.cms, { tsa: statusTSA.issue });
      time = start + 3;
      return [record, await createERS(originalBytes, { tsa: documentTSA.issue })];
    }),
    resolving = (tsa) => () => ({ ...tsa.trust, validUntil: end, status: () => true });
  time = start + 6;
  return verifyPreservedDocument({
    format: 'CMS',
    originalBytes,
    evidenceRecord: documentRecord,
    historicalTrust: trust,
    currentTrust: trust,
    preservationPolicy: {
      dataValidUntil: end,
      hashValidUntil,
      resolveTimestamp: resolving(documentTSA),
    },
    authorityResolver: trust.authorityResolver,
    historicalKnowledgeTime: start + 3,
    currentKnowledgeTime: start + 6,
    originalStatusProof: {
      evidenceRecord: statusRecord,
      preservationPolicy: { hashValidUntil, resolveTimestamp: resolving(statusTSA) },
      protectionTrust: {
        keyDeadlines: { [c.keyID(signer.publicKey).toString('hex')]: end },
        algorithmDeadlines: {
          [c.ALG[signer.publicKey.asymmetricKeyType].oid]: end,
          [signer.algorithm]: end,
        },
        hashDeadlines: hashValidUntil,
      },
    },
  });
}

for (const [part, target] of [
  ['originalProof', 'document'],
  ['originalStatusProof', 'status'],
])
  test(`path constraints: ${part} keeps its unevaluated revocation records`, async (t) => {
    for (const constrained of [false, true]) {
      const result = await preservedResult(t, target, constrained),
        { overall, reason, unevaluatedRevocation } = result[part],
        label = `constrained ${constrained}`;
      assert.equal(overall, constrained ? 'UNSUPPORTED' : 'VALID', label);
      if (constrained) assert.equal(reason, 'TSA_' + CODE);
      assert.equal(result.overall, constrained ? 'UNSUPPORTED' : 'VALID', label);
      assert.deepEqual(
        unevaluatedRevocation,
        [{ chain: 0, timestamp: 0, crls: 1, ocsp: 0, other: 0 }],
        label,
      );
    }
  });

/**
 * A passkey binding that an earlier version admitted, an MTC issuer that uses it, and a request of
 * its holder. The attestation certificate has policyConstraints or not.
 */
async function passkeyIssuance(constrained) {
  const { examplePasskey } = await load('example-passkey.mjs'),
    { PasskeySigningRegistry } = await load('passkey-credentials.mjs'),
    { PASSKEY_SIGN_PROFILE } = await load('raw-signing.mjs'),
    { WEBAUTHN_EXTERNAL_AUTHENTICATOR } = await load('classical-exceptions.mjs'),
    { createRawSigningKey, rawSign } = await load('browser.mjs'),
    { RegistrationAuthority } = await load('enrollment.mjs'),
    { MTCIssuer } = await load('issuance.mjs'),
    { exampleAuthorityResolver } = await load('example-authorities.mjs');
  const journal = new Journal(),
    mirrorJournal = new Journal(),
    profileID = PASSKEY_SIGN_PROFILE,
    [trustDomainID, subjectID] = [c.random(), c.random()],
    [policyHash, identityEvidenceHash] = [c.random(64), c.random(64)],
    rpID = 'website.example',
    [ca, ra] = [c.generate('ml-dsa-87'), c.generate('ml-dsa-87')],
    raCertificate = p.issueCertificate(
      {
        publicKey: ra.publicKey,
        issuer: p.name('CA'),
        subject: p.name('RA'),
        serial: 1,
        profileID: 'CERTCONCORD-EVIDENCE-SIGN-v1',
      },
      ca.privateKey,
    ),
    { attestationPolicy, credentials } = await constraining(constrained, () => examplePasskey()),
    registry = new PasskeySigningRegistry({
      journal,
      trustDomainID,
      policyHash,
      rpID,
      origin: 'https://' + rpID,
      attestationPolicy,
      registrationAuthorityCertificate: raCertificate,
      certificateVerifier: () => true,
      classicalException: WEBAUTHN_EXTERNAL_AUTHENTICATOR,
    }),
    { context, challenge } = registry.begin({
      subjectID,
      subject: p.name('Synthetic Person'),
      identityEvidenceHash,
    }),
    { registration, key } = await createRawSigningKey(
      {
        challenge,
        rp: { id: rpID, name: 'Example' },
        user: { id: subjectID, name: 'example', displayName: 'Synthetic Person' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        attestation: 'direct',
      },
      { version: context.version, algorithms: [-9], credentials },
    ),
    staged = await unchecked(() =>
      registry.stage({
        requestID: context.requestID,
        ceremony: registration,
        generatedKey: Object.fromEntries(
          Object.entries(key).map(([k, v]) => [k, k === 'algorithm' ? v : Buffer.from(v)]),
        ),
      }),
    ),
    possession = await rawSign({ ...staged, credentials }),
    { bindingID } = staged,
    { csr } = await unchecked(() =>
      registry.finish({
        bindingID,
        assertion: possession.assertion,
        signature: Buffer.from(possession.signature),
      }),
    ),
    issuanceScope = {
      trustDomainID,
      issuerID: caID,
      issuerKeyID: c.keyID(ca.publicKey),
      representation: 'MTC',
    },
    rar = await unchecked(() =>
      new RegistrationAuthority({
        journal,
        certificate: raCertificate,
        privateKey: ra.privateKey,
        keyBindings: registry,
        approve: async () => ({ approved: true }),
      }).authorize({
        issuanceScope,
        csr,
        subjectID,
        profileID,
        policyHash,
        identityEvidenceHash,
        keyBindingID: bindingID,
      }),
    ),
    member = { id: '32473.20', operatorID: 'operator', ...c.generate('ml-dsa-87') },
    mirror = new m.Mirror({
      journal: mirrorJournal,
      id: member.id,
      privateKey: member.privateKey,
    }),
    rawKey = (publicKey, role) => ({
      mode: 'RAW_KEY',
      publicKeyDER: c.spki(publicKey),
      knownAt: c.now() - 60,
      validFrom: c.now() - 60,
      validUntil: c.now() + 86400,
      roles: [role],
    }),
    lab = { mirrorUp: false },
    issuer = new MTCIssuer({
      journal,
      raCertificate,
      caID,
      logNumber,
      privateKey: ca.privateKey,
      policyHash,
      rtmHash: c.random(64),
      membershipEpoch: 1,
      members: [member],
      threshold: 1,
      mirrors: [
        {
          cosign: async (request) => {
            if (!lab.mirrorUp) throw Error('Unavailable');
            return mirror.cosign(request);
          },
        },
      ],
      allowedProfiles: [profileID],
      keyBindings: registry,
      issuanceScope,
      authorityResolver: exampleAuthorityResolver({
        trustDomainID,
        authorities: [
          { certificate: raCertificate, roles: ['REGISTRATION_AUTHORITY'] },
          rawKey(ca.publicKey, 'ISSUER'),
          rawKey(member.publicKey, 'COSIGNER'),
        ],
      }),
    }),
    row = () => journal.get('passkey-enrollment', c.b64u(bindingID));
  return Object.assign(lab, {
    registry,
    bindingID,
    rar,
    issue: () => issuer.issue({ csr, rar }),
    issuance() {
      const [{ id }] = journal.list('mtc-issuance');
      return journal.get('mtc-issuance', id).value;
    },
    state: () => row().value.state,
    claims() {
      const { binding } = row().value;
      return {
        passkey_binding_hash: c.H('PasskeySigningBinding', binding),
        subject_id: binding.subjectID,
        policy_hash: binding.policyHash,
        trust_domain_id: binding.trustDomainID,
        ra_authorization_hash: c.sha512(rar),
      };
    },
    /** Changes the subject of the stored binding, so that the request is not for it. */
    changeBinding() {
      const { value, revision } = row();
      journal.put(
        'passkey-enrollment',
        c.b64u(bindingID),
        { ...value, binding: { ...value.binding, subjectID: c.random() } },
        revision,
      );
    },
    close() {
      mirrorJournal.close();
      journal.close();
    },
  });
}

test('path constraints: a logged request for a passkey binding with one is voided', async () => {
  for (const constrained of [false, true])
    for (const changed of [false, true]) {
      const lab = await passkeyIssuance(constrained),
        label = `constrained ${constrained}, another binding ${changed}`;
      try {
        // An earlier version logged the request, and no mirror has answered.
        assert.match(await outcome(() => unchecked(lab.issue)), /\/MTC_QUORUM/, label);
        assert.equal(lab.issuance().state, 'APPENDED', label);
        lab.mirrorUp = true;
        if (changed) lab.changeBinding();
        const expected = changed
          ? 'INVALID/PASSKEY_ISSUANCE_BINDING'
          : constrained
            ? ATTESTATION
            : 'VALID';
        assert.equal(await outcome(lab.issue), expected, label);
        const { state, reason } = lab.issuance();
        assert.deepEqual(
          [state, reason],
          expected === 'VALID' ? ['CERTIFIED', undefined] : ['VOIDED', expected.split('/')[1]],
          label,
        );
      } finally {
        lab.close();
      }
    }
});

test('path constraints: a passkey activation is checked whole and then stores nothing', async () => {
  for (const constrained of [false, true])
    for (const format of ['certificate', 'mdoc']) {
      const lab = await passkeyIssuance(constrained),
        label = `${format}, constrained ${constrained}`;
      try {
        lab.mirrorUp = true;
        const { registry, bindingID, rar } = lab,
          certificate = await unchecked(lab.issue);
        let trusted = false;
        registry.certificateVerifier = () => trusted;
        // The verifier of the deployment decides about an mdoc. This one answers for the binding.
        registry.mdocVerifier = () => ({
          documentKeyMode: trusted ? 'PASSKEY_KEY' : 'OTHER',
          publicKey: p.parseCertificate(certificate).publicKey,
          claims: lab.claims(),
        });
        const activate = () =>
          outcome(() =>
            format === 'mdoc'
              ? registry.activateMdoc(bindingID, {
                  credential: Buffer.from('mdoc'),
                  seal: Buffer.from('seal'),
                  rar,
                })
              : registry.activate(bindingID, { certificate, rar }),
          );
        assert.equal(
          await activate(),
          format === 'mdoc' ? 'INVALID/PASSKEY_MDOC_BINDING' : 'INVALID/PASSKEY_CERTIFICATE_TRUST',
          label,
        );
        trusted = true;
        assert.equal(await activate(), constrained ? ATTESTATION : 'VALID', label);
        assert.equal(lab.state(), constrained ? 'ADMITTED' : 'ACTIVE', label);
      } finally {
        lab.close();
      }
    }
});
