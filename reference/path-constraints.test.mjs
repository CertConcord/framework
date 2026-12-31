import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { making, pathConstraints } from './no-revocation-fixtures.mjs';

// The entries that verify a certificate path and then check more, or store what they accept. The
// matrix tests cover the entries that check certificates only and the document packages.
const load = (file) => import(new URL(file, import.meta.url).href);
const c = await load('core.mjs'),
  p = await load('pki.mjs'),
  { pathConstraintFault } = await load('path-constraints.mjs'),
  { faultHold, reportingConstraints, reportingFaults } = await load('no-revocation.mjs'),
  { VerificationError, firstWithOutcome, outranks, verificationOutcome } =
    await load('verification-result.mjs'),
  { Journal } = await load('state.mjs'),
  { publicJWK, signJWS } = await load('jose.mjs'),
  openid = await load('openid.mjs'),
  { issueUncheckedCertificateForTest } = await load('unchecked-certificate-fixtures.mjs'),
  { createEvidencePackage, evidenceLeaf } = await load('evidence-plan.mjs');

const CODE = 'CERTIFICATE_CONSTRAINTS_UNSUPPORTED',
  X5C = 'UNSUPPORTED/X5C_' + CODE,
  values = {
    nameConstraints: ['2.5.29.30', c.seq(c.der(0xa0, c.seq(c.der(0x82, Buffer.from('a.test')))))],
    policyConstraints: ['2.5.29.36', c.seq(c.der(0x80, Buffer.from([0])))],
    inhibitAnyPolicy: ['2.5.29.54', c.integer(0)],
  },
  extension = (name, critical) => p.extension(...values[name], critical),
  policy = [extension('policyConstraints')];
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
/** Runs `make` with policyConstraints in the certificates below a root whose subject has `text`. */
const constraining = (text, make) =>
  making(({ ca, subject }) => (!ca && text && subject.includes(text) ? policy : []), make);
const carries = (raw) => p.parseCertificate(raw).extensions.has('2.5.29.36');

test('path constraints: the place in the path and the criticality decide', () => {
  const read = (name, critical, place, role = 'TARGET') =>
    pathConstraintFault(
      new Map([[values[name][0], { critical, value: values[name][1] }]]),
      role,
      place,
    );
  for (const name of pathConstraints) {
    assert.equal(read(name, false, 'CA').code, CODE);
    assert.equal(read(name, false, 'LEAF')?.code, name === 'policyConstraints' ? CODE : undefined);
    for (const place of ['CA', 'LEAF', 'ANCHOR', undefined]) {
      // A critical extension is refused where the critical extensions are checked.
      assert.equal(read(name, true, place), undefined);
      if (!['CA', 'LEAF'].includes(place)) assert.equal(read(name, false, place), undefined);
    }
  }
  for (const [role, code, dimension] of [
    ['X5C', 'X5C_' + CODE, 'issuerTrust'],
    ['KEY_ATTESTATION', 'KEY_ATTESTATION_' + CODE, 'issuerTrust'],
    ['TSA', 'TSA_' + CODE, 'time'],
    ['MTC', 'MTC_' + CODE, 'issuerTrust'],
    ['MDOC', CODE, 'issuerTrust'],
  ]) {
    const fault = read('policyConstraints', false, 'LEAF', role);
    assert.deepEqual(
      [fault.code, fault.overall, fault.dimension],
      [code, 'UNSUPPORTED', dimension],
    );
  }
  assert.equal(pathConstraintFault(new Map(), 'TARGET', 'CA'), undefined);
});

test('path constraints: every outcome of the other checks keeps its place', () => {
  const constrained = new Map([
      ['2.5.29.36', { critical: false, value: values.policyConstraints[1] }],
    ]),
    conflicting = new Map([
      ...constrained,
      ['2.5.29.19', { critical: true, value: c.seq(c.der(1, Buffer.from([255]))) }],
      ['2.5.29.56', { critical: false, value: Buffer.from('0500', 'hex') }],
    ]),
    place = { place: 'LEAF' };
  const run = (extensions, overall, reporting = reportingFaults) => {
    try {
      return reporting(undefined, (hold) => {
        hold(extensions, 'X5C', place);
        if (overall) throw new VerificationError('EXAMPLE_' + overall, overall);
        return 'done';
      });
    } catch (error) {
      return error.code;
    }
  };
  for (const reporting of [reportingFaults, reportingConstraints])
    for (const [overall, expected] of [
      [undefined, 'X5C_' + CODE],
      ['INDETERMINATE', 'X5C_' + CODE],
      ['UNSUPPORTED', 'EXAMPLE_UNSUPPORTED'],
      ['INVALID', 'EXAMPLE_INVALID'],
    ])
      assert.equal(run(constrained, overall, reporting), expected);
  // A contradiction about revocation is INVALID and comes before a constraint.
  for (const overall of [undefined, 'INDETERMINATE', 'UNSUPPORTED'])
    assert.equal(run(conflicting, overall), 'X5C_NO_REVOCATION_CONFLICT');
  assert.equal(run(conflicting, 'INVALID'), 'EXAMPLE_INVALID');
  // A caller that takes constraints only still gets the contradiction at once.
  const { hold, faults } = faultHold();
  assert.throws(
    () =>
      reportingConstraints(hold, (inner) =>
        reportingFaults(inner, (own) => own(conflicting, 'X5C', place)),
      ),
    { code: 'X5C_NO_REVOCATION_CONFLICT' },
  );
  // An entry that notes contradictions itself still reports them last there.
  assert.throws(
    () =>
      reportingConstraints(faultHold().hold, (inner) =>
        reportingFaults(inner, (own) => {
          own(conflicting, 'X5C', place);
          throw new VerificationError('EXAMPLE_INVALID', 'INVALID');
        }),
      ),
    { code: 'EXAMPLE_INVALID' },
  );
  assert.throws(() => reportingConstraints(hold, (own) => own(conflicting, 'X5C', place)), {
    code: 'X5C_NO_REVOCATION_CONFLICT',
  });
  assert.deepEqual(
    faults.map(({ code }) => code),
    ['X5C_' + CODE, 'X5C_' + CODE],
  );
  // Also when the constraint is in an earlier certificate than the contradiction.
  assert.throws(
    () =>
      reportingFaults(undefined, (own) => {
        own(constrained, 'X5C', place);
        own(conflicting, 'X5C');
      }),
    { code: 'X5C_NO_REVOCATION_CONFLICT' },
  );
  assert.throws(
    () =>
      reportingFaults(
        () => {},
        () => {},
      ),
    TypeError,
  );
});

test('path constraints: the reason comes after every other one with the same outcome', () => {
  const other = { overall: 'UNSUPPORTED', reason: 'EXAMPLE_UNSUPPORTED' };
  for (const prefix of ['', 'X5C_', 'KEY_ATTESTATION_', 'TSA_', 'MTC_']) {
    const constraint = { overall: 'UNSUPPORTED', reason: prefix + CODE };
    assert.equal(firstWithOutcome([constraint, other], 'UNSUPPORTED'), other);
    assert.equal(firstWithOutcome([constraint], 'UNSUPPORTED'), constraint);
    assert(outranks(other, constraint));
    assert(!outranks(constraint, other));
    assert(!outranks(constraint, constraint));
  }
  // CAdES has this reason as an ordinary one.
  const cades = { overall: 'UNSUPPORTED', reason: 'CADES_' + CODE };
  assert.equal(firstWithOutcome([cades, other], 'UNSUPPORTED'), cades);
});

test('path constraints: no certificate of a signer is issued with policyConstraints', async () => {
  const root = c.generate('ml-dsa-87'),
    leaf = c.generate('ml-dsa-65'),
    issue = (name, options, critical = false) =>
      p.issueCertificate(
        {
          publicKey: leaf.publicKey,
          issuer: p.name('Root'),
          subject: p.name('Signer'),
          serial: 7,
          extraExtensions: [extension(name, critical)],
          ...options,
        },
        root.privateKey,
      );
  for (const critical of [false, true])
    assert.equal(
      await outcome(() => issue('policyConstraints', {}, critical)),
      'UNSUPPORTED/' + CODE,
    );
  for (const name of pathConstraints)
    for (const critical of [false, true]) {
      if (name !== 'policyConstraints')
        assert.equal(
          await outcome(() => issue(name, {}, critical)),
          'INVALID/CERTIFICATE_EXTENSION_ROLE',
          name,
        );
      const authority = () => issue(name, { ca: true }, critical);
      if (critical)
        assert.equal(
          p.parseCertificate(authority()).extensions.get(values[name][0]).critical,
          true,
          name,
        );
      else assert.equal(await outcome(authority), 'INVALID/CERTIFICATE_EXTENSION_CRITICAL', name);
    }
  // The certificate is read before it is signed, so a repeated extension is noticed.
  const twice = { extraExtensions: [extension('nameConstraints'), extension('nameConstraints')] };
  assert.equal(await outcome(() => issue('nameConstraints', twice)), 'INVALID/DUPLICATE_EXTENSION');
});

test('path constraints: a critical one is refused as before', async () => {
  const root = c.generate('ml-dsa-87'),
    leaf = c.generate('ml-dsa-65'),
    issue = (subject, key, options, make = p.issueCertificate) =>
      make(
        { publicKey: key.publicKey, issuer: p.name('Root'), subject: p.name(subject), ...options },
        root.privateKey,
      ),
    roots = [new X509Certificate(issue('Root', root, { serial: 1, ca: true }))];
  for (const name of pathConstraints) {
    // The issuance function refuses such a certificate.
    const raw = issue(
      'Leaf',
      leaf,
      { serial: 2, extraExtensions: [extension(name, true)] },
      issueUncheckedCertificateForTest,
    );
    assert.equal(
      await outcome(() => openid.verifyX5C({ x5c: [raw.toString('base64')] }, roots)),
      'INVALID/X5C_UNSUPPORTED_CRITICAL_CONSTRAINT',
      name,
    );
  }
});

test('path constraints: the root that a sender adds is not read without a trust anchor', async () => {
  const { attestationPathReason } = await load('key-attestation.mjs'),
    root = c.generate('ml-dsa-87'),
    leaf = c.generate('ml-dsa-65');
  for (const [constrained, expected] of [
    ['Root', 'TRUST_ANCHOR_MISSING'],
    ['Leaf', CODE],
  ]) {
    const x5c = ['Leaf', 'Root'].map((subject, i) =>
      issueUncheckedCertificateForTest(
        {
          publicKey: (i ? root : leaf).publicKey,
          issuer: p.name('Root'),
          subject: p.name(subject),
          serial: 2 - i,
          ca: i === 1,
          extraExtensions: subject === 'Root' && constrained === 'Root' ? policy : [],
        },
        root.privateKey,
      ),
    );
    if (constrained === 'Leaf')
      x5c[0] = await constraining('Leaf', () =>
        p.issueCertificate(
          { publicKey: leaf.publicKey, issuer: p.name('Root'), subject: p.name('Leaf'), serial: 2 },
          root.privateKey,
        ),
      );
    assert.equal(attestationPathReason(x5c, { roots: [] }, c.now()), expected);
  }
});

const fixtures = await load('status-list-fixtures.mjs'),
  issuerURL = 'https://issuer.example',
  formats = {
    'dc+sd-jwt': { kind: 'vp', wrongKey: 'INVALID/JWS_SIGNATURE' },
    mso_mdoc: { kind: 'vp', wrongKey: 'INVALID/MDOC_ISSUER_KEY' },
    'annex-c': { kind: 'annex-c', wrongKey: 'INVALID/MDOC_ISSUER_KEY' },
  };
async function online(constrained, run) {
  const f = await constraining(constrained && 'Synthetic status list issuer', () =>
    fixtures.openIDIssuerFixture({ issuer: issuerURL }),
  );
  try {
    assert.equal(carries(f.identity.certificate), constrained);
    return await run(f);
  } finally {
    f.journal.close();
  }
}
// Nothing is issued either with a certificate that has the constraint.
const issueAny = (f, configurationID) =>
  making(
    () => [],
    () => f.issue(configurationID),
  );
const revokeIssued = (f) => {
  const [uri] = f.issuer.status.uris(),
    { used } = f.journal.get('status-list', uri).value;
  assert.equal(used.length, 1);
  f.issuer.status.revoke(used[0]);
};

test('path constraints: a presentation is refused after every other check, and nothing is stored', async () => {
  for (const [format, { kind, wrongKey }] of Object.entries(formats))
    for (const constrained of [false, true])
      for (const [state, plain, entry] of [
        ['good', 'VALID'],
        ['revoked', 'INVALID/STATUS_LIST_REVOKED'],
        [
          'no status',
          'INDETERMINATE/STATUS_LIST_MISSING',
          {
            fetchStatus: async () => {
              throw new Error('not available');
            },
          },
        ],
        ['another issuer key', wrongKey, { publicKey: c.generate('ml-dsa-65').publicKey }],
      ])
        await online(constrained, async (f) => {
          const verifier = fixtures.presentationFixture(f, entry),
            issued = await issueAny(f, verifier.configuration[format]),
            label = `${format}, ${state}, constrained ${constrained}`;
          if (state === 'revoked') revokeIssued(f);
          const result = await outcome(() => verifier.present[format](issued));
          assert.equal(result, constrained && !plain.startsWith('INVALID') ? X5C : plain, label);
          const [{ id }] = f.journal.list(kind),
            stored = f.journal.get(kind, id).value;
          assert.equal(stored.status === 'REQUESTED', result !== 'VALID', label);
          assert.equal(Boolean(stored.result), result === 'VALID', label);
        });
});

test('path constraints: a status token of a constrained signer decides one result and is not held', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  for (const format of Object.keys(formats))
    for (const constrained of [false, true])
      await online(constrained, async (f) => {
        let requests = 0;
        const verifier = fixtures.presentationFixture(f, {
            fetchStatus: async (uri) => {
              requests++;
              return f.issuer.status.token(uri);
            },
          }),
          issued = await issueAny(f, verifier.configuration[format]),
          label = `${format}, constrained ${constrained}`,
          present = async (refreshStatus) => {
            const before = requests,
              result = await outcome(() => verifier.present[format](issued, { refreshStatus }));
            return [result, requests - before];
          },
          accepted = constrained ? X5C : 'VALID';
        // No use of a token without a constraint needs another request.
        assert.deepEqual(await present(false), [accepted, 1], label);
        assert.deepEqual(await present(false), [accepted, constrained ? 1 : 0], label);
        revokeIssued(f);
        t.mock.timers.tick(1000);
        assert.deepEqual(await present(true), ['INVALID/STATUS_LIST_REVOKED', 1], label);
        assert.deepEqual(
          await present(false),
          ['INVALID/STATUS_LIST_REVOKED', constrained ? 1 : 0],
          label,
        );
        const [uri] = f.issuer.status.uris(),
          row = f.journal.get('status-list', uri);
        f.journal.put(
          'status-list',
          uri,
          { ...row.value, bytes: Buffer.alloc(row.value.bytes.length) },
          row.revision,
        );
        t.mock.timers.tick(1000);
        assert.deepEqual(await present(true), [accepted, 1], label);
        assert.deepEqual(await present(false), [accepted, constrained ? 1 : 0], label);
      });
});

test('path constraints: a status token that replaces a revocation accepts nothing', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  for (const constrained of [false, true])
    await online(constrained, async (f) => {
      let requests = 0;
      const verifier = fixtures.presentationFixture(f, {
          fetchStatus: async (uri) => {
            requests++;
            return f.issuer.status.token(uri);
          },
        }),
        configuration = verifier.configuration['dc+sd-jwt'],
        [uri] = f.issuer.status.uris(),
        issued = [await issueAny(f, configuration), await issueAny(f, configuration)],
        list = () => f.journal.get('status-list', uri),
        { used } = list().value,
        present = async (n, refreshStatus) => {
          const before = requests,
            result = await outcome(() =>
              verifier.present['dc+sd-jwt'](issued[n], { refreshStatus }),
            );
          return [result, requests - before];
        },
        revoked = 'INVALID/STATUS_LIST_REVOKED';
      f.issuer.status.revoke(used[0]);
      assert.deepEqual(await present(0, true), [revoked, 1]);
      // The next list has the other credential as revoked, and this one as good.
      const { value, revision } = list(),
        bytes = Buffer.alloc(value.bytes.length);
      f.journal.put('status-list', uri, { ...value, bytes }, revision);
      f.issuer.status.revoke(used[1]);
      t.mock.timers.tick(1000);
      // A token of a constrained signer is not held, so each use reads the current list.
      const again = constrained ? 1 : 0;
      assert.deepEqual(await present(0, false), [constrained ? X5C : revoked, again]);
      assert.deepEqual(await present(1, true), [revoked, 1]);
      assert.deepEqual(await present(0, false), [constrained ? X5C : 'VALID', again]);
      assert.deepEqual(await present(1, false), [revoked, again]);
    });
});

// One list for two credentials. A `constrained` token has a path through a certificate with
// nameConstraints to a second root. The credentials and the other tokens have a path without one.
test('path constraints: a revocation of another credential in a withheld token is not lost', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const good = 'VALID',
    revoked = 'INVALID/STATUS_LIST_REVOKED',
    missing = 'INDETERMINATE/STATUS_LIST_MISSING';
  await online(false, async (f) => {
    const [accepted] = f.identity.roots,
      { publicKey, subject } = p.parseCertificate(accepted.raw),
      key = c.generate('ml-dsa-65'),
      certify = (options) =>
        issueUncheckedCertificateForTest(
          { issuer: p.name('Second root'), ca: true, ...options },
          key.privateKey,
        ),
      further = certify({
        publicKey,
        subject,
        serial: 2,
        extraExtensions: [extension('nameConstraints')],
      });
    // issueCertificate makes every CA certificate with a path length of 0, and this root needs 1.
    const root = p.tbsCertificate({
        publicKey: key.publicKey,
        issuer: p.name('Second root'),
        subject: p.name('Second root'),
        serial: 1,
        ca: true,
        signatureAlgorithm: 'ml-dsa-65',
      }),
      constraints = root.indexOf(Buffer.from('30060101ff020100', 'hex'));
    assert.notEqual(constraints, -1);
    root[constraints + 7] = 1;
    f.identity.roots.push(
      new X509Certificate(p.certificateFromTBS(root, 'ml-dsa-65', c.sign(root, key.privateKey))),
    );
    const sign = ([bitA, bitB], constrained, age = 0) => {
        const iat = c.now() - age,
          list = Buffer.alloc(16);
        list[0] = bitA | (bitB << 1);
        return signJWS(
          {
            iss: uri,
            sub: uri,
            iat,
            exp: iat + 300,
            ttl: 300,
            status_list: { bits: 1, lst: c.b64u(deflateSync(list)) },
          },
          f.identity.privateKey,
          {
            typ: 'statuslist+jwt',
            x5c: [f.identity.certificate, ...(constrained ? [further] : [])].map((b) =>
              b.toString('base64'),
            ),
          },
        );
      },
      [uri] = f.issuer.status.uris();
    let index = 0,
      token;
    f.issuer.status.allocate = () => ({ status_list: { idx: index++, uri } });
    const start = () => {
      const verifier = fixtures.presentationFixture(f, {
        fetchStatus: async () => {
          if (token === undefined) throw new Error('not available');
          return token;
        },
      });
      return { verifier, configuration: verifier.configuration['dc+sd-jwt'] };
    };
    const issued = [0, 1].map(() => f.issue(start().configuration));
    // Each step: the token that can be retrieved, the credential, whether to refresh, the result.
    for (const [name, ...steps] of [
      [
        'newer',
        [[0, 0], false, 0, 0, true, good],
        [[0, 1], true, 0, 0, true, X5C],
        [, , , 1, false, missing],
      ],
      [
        'newer, retrieved again',
        [[0, 0], false, 0, 0, true, good],
        [[0, 1], true, 0, 0, true, X5C],
        [[0, 1], true, 0, 1, false, revoked],
      ],
      [
        'older',
        [[0, 0], false, 0, 0, true, good],
        [[0, 1], true, 60, 0, true, X5C],
        [, , , 1, false, good],
      ],
      [
        'reverse',
        [[1, 0], false, 0, 0, true, revoked],
        [[0, 1], true, 0, 1, true, revoked],
        [, , , 0, false, missing],
      ],
      [
        'reverse, retrieved again',
        [[1, 0], false, 0, 0, true, revoked],
        [[0, 1], true, 0, 1, true, revoked],
        [[0, 1], true, 0, 0, false, X5C],
      ],
      [
        'no constraint',
        [[0, 0], false, 0, 0, true, good],
        [[0, 1], false, 0, 0, true, good],
        [, , , 1, false, revoked],
      ],
    ]) {
      const { verifier } = start();
      for (const [bits, constrained, age, n, refreshStatus, expected] of steps) {
        t.mock.timers.tick(1000);
        token = bits && sign(bits, constrained, age);
        assert.equal(
          await outcome(() => verifier.present['dc+sd-jwt'](issued[n], { refreshStatus })),
          expected,
          name,
        );
      }
    }
  });
});

/** A root and a certificate below it, with policyConstraints in the certificate or without. */
async function signer(constrained, subject = 'Attester') {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    issue = (name, publicKey, options) =>
      p.issueCertificate(
        { publicKey, issuer: p.name('Attester root'), subject: p.name(name), ...options },
        root.privateKey,
      ),
    certificate = await constraining(constrained && subject, () =>
      issue(subject, key.publicKey, { serial: 2 }),
    );
  assert.equal(carries(certificate), constrained);
  return {
    ...key,
    certificate,
    header: { x5c: [certificate.toString('base64')] },
    root: new X509Certificate(issue('Attester root', root.publicKey, { serial: 1, ca: true })),
  };
}

test('path constraints: a wallet attestation and a key attestation are checked first', async () => {
  const issuer = issuerURL,
    clientID = 'https://wallet.example',
    nonce = 'synthetic-nonce';
  for (const constrained of [false, true]) {
    const attester = await signer(constrained),
      holder = c.generate('ml-dsa-65'),
      cnf = { jwk: publicJWK(holder.publicKey) },
      journal = new Journal(),
      expected = constrained ? X5C : 'VALID';
    const wallet = (jti, { claims, audience = issuer } = {}) =>
      outcome(() =>
        openid.verifyWalletAttestation(
          signJWS(
            {
              iss: 'https://a.example',
              sub: clientID,
              iat: c.now(),
              exp: c.now() + 60,
              cnf,
              ...claims,
            },
            attester.privateKey,
            { typ: 'oauth-client-attestation+jwt', ...attester.header },
          ),
          signJWS({ iss: clientID, aud: audience, iat: c.now(), jti }, holder.privateKey, {
            typ: 'oauth-client-attestation-pop+jwt',
          }),
          { roots: [attester.root], clientID, issuer, journal },
        ),
      );
    try {
      assert.equal(await wallet('first'), expected);
      assert.equal(Boolean(journal.get('wallet-pop', 'first')), !constrained);
      assert.equal(await wallet('first'), constrained ? X5C : 'INVALID/WALLET_POP');
      assert.equal(await wallet('2', { claims: { sub: 'other' } }), 'INVALID/WALLET_ATTESTATION');
      assert.equal(
        await wallet('3', { audience: 'https://other.example' }),
        'INVALID/JWT_AUDIENCE',
      );
      const key = (claims) =>
        outcome(() =>
          openid.verifyKeyAttestation(
            signJWS(
              { iat: c.now(), exp: c.now() + 60, nonce, attested_keys: [cnf.jwk], ...claims },
              attester.privateKey,
              { typ: 'key-attestation+jwt', ...attester.header },
            ),
            { roots: [attester.root], nonce, holderJWK: cnf.jwk },
          ),
        );
      assert.equal(await key(), expected);
      assert.equal(await key({ nonce: 'other' }), 'INVALID/KEY_ATTESTATION');
    } finally {
      journal.close();
    }
  }
});

test('path constraints: a presentation request, with one signature and with more', async () => {
  const origin = 'https://verifier.example',
    readers = { plain: await signer(false, 'Reader'), constrained: await signer(true, 'Reader') },
    verifierRoots = Object.values(readers).map(({ root }) => root),
    clientID = ({ certificate }) => 'x509_hash:' + c.b64u(c.sha256(certificate)),
    claims = {
      aud: 'https://self-issued.me/v2',
      iat: c.now(),
      exp: c.now() + 60,
      response_type: 'vp_token',
      response_mode: 'dc_api.jwt',
      nonce: 'synthetic-nonce-0123456789',
      expected_origins: [origin],
      dcql_query: {
        credentials: [{ id: 'one', format: 'dc+sd-jwt', meta: { vct_values: ['urn:x'] } }],
      },
    },
    typ = 'oauth-authz-req+jwt';
  const single = (reader, at = origin, changes = {}) =>
    outcome(() =>
      openid.parseVPRequest(
        {
          protocol: 'openid4vp-v1-signed',
          data: {
            request: signJWS(
              { ...claims, client_id: clientID(reader), ...changes },
              reader.privateKey,
              {
                typ,
                ...reader.header,
              },
            ),
          },
        },
        { verifierRoots, origin: at },
      ),
    );
  assert.equal(await single(readers.plain), 'VALID');
  assert.equal(await single(readers.constrained), X5C);
  assert.equal(await single(readers.constrained, 'https://other.example'), 'INVALID/VP_DC_ORIGIN');
  // OpenID4VP 1.0 section 5.1: either a dcql_query or a scope, and not both.
  assert.equal(
    await single(readers.plain, origin, { dcql_query: undefined }),
    'INVALID/VP_REQUEST',
  );
  assert.equal(await single(readers.plain, origin, { scope: 'synthetic' }), 'INVALID/VP_REQUEST');
  assert.equal(
    await single(readers.plain, origin, { dcql_query: undefined, scope: 'synthetic' }),
    'INVALID/VP_REQUEST',
  );
  // A signature with the constraint does not count, and the next one is tried.
  const several = (...signers) => {
    const parts = signers.map((reader) =>
      signJWS(claims, reader.privateKey, {
        typ,
        ...reader.header,
        client_id: clientID(reader),
      }).split('.'),
    );
    return openid.parseVPRequest(
      {
        protocol: 'openid4vp-v1-multisigned',
        data: {
          request: {
            payload: parts[0][1],
            signatures: parts.map(([header, , signature]) => ({ protected: header, signature })),
          },
        },
      },
      { verifierRoots, origin },
    ).client_id;
  };
  assert.equal(several(readers.constrained, readers.plain), clientID(readers.plain));
  assert.equal(several(readers.plain, readers.constrained), clientID(readers.plain));
  assert.throws(() => several(readers.constrained), { code: 'VP_NO_TRUSTED_SIGNATURE' });
});

test('path constraints: the metadata of an issuer is not kept', async (t) => {
  const { OpenIDWallet } = await load('wallet.mjs');
  let served;
  t.mock.method(
    globalThis,
    'fetch',
    async () => new Response(served, { headers: { 'content-type': 'application/jwt' } }),
  );
  for (const constrained of [false, true])
    await online(constrained, async (f) => {
      const discover = async (metadata) => {
        served = metadata;
        const wallet = new OpenIDWallet({
          issuer: issuerURL,
          clientID: 'https://wallet.example',
          clientAuthentication: async () => ({ parameters: {}, headers: {} }),
          holderPublicKey: c.generate('ml-dsa-65').publicKey,
          issuerCertificate: f.identity.certificate,
          issuerRoots: f.identity.roots,
        });
        const result = await outcome(() => wallet.discover());
        assert.equal(Boolean(wallet.metadata), result === 'VALID');
        assert.equal(Boolean(wallet.issuerPublicKey), result === 'VALID');
        return result;
      };
      assert.equal(await discover(f.issuer.signedMetadata()), constrained ? X5C : 'VALID');
      const other = signJWS(
        {
          ...f.issuer.metadata(),
          credential_issuer: 'https://other.example',
          iss: issuerURL,
          sub: issuerURL,
          iat: c.now(),
          exp: c.now() + 60,
        },
        f.identity.privateKey,
        {
          typ: 'openidvci-issuer-metadata+jwt',
          x5c: [f.identity.certificate.toString('base64')],
        },
      );
      assert.equal(await discover(other), 'INVALID/ISSUER_METADATA_BINDING');
    });
});

test('path constraints: the holder is not asked about an Annex C request that is refused', async () => {
  const { annexCPresent, annexCRequest } = await load('mdoc.mjs');
  for (const constrained of [false, true])
    await online(false, async (f) => {
      const verifier = await constraining(constrained && 'Synthetic reader', () =>
          fixtures.presentationFixture(f),
        ),
        issued = f.issue(verifier.configuration['annex-c']),
        { certificate } = verifier.annexC,
        origin = 'https://verifier.example',
        ask = (changes, wrong) => {
          const { request } = wrong
            ? annexCRequest({
                origin,
                readerKey: verifier.annexC.privateKey,
                readerCertificate: certificate,
                requested: new Map([['org.example', ['qualification']]]),
                activationHash: c.random(64),
                displayText: 'Synthetic activation',
                ...wrong,
              })
            : verifier.annexC.request({
                sessionID: 'synthetic-session-1',
                origin,
                issuerID: issuerURL,
                activationHash: c.random(64),
                displayText: 'Synthetic activation',
                claims: ['qualification'],
              });
          let asked = 0;
          return outcome(() =>
            annexCPresent(request, {
              origin,
              credential: c.unb64u(issued.credential),
              holderKey: issued.holder.privateKey,
              readerPublicKey: p.parseCertificate(certificate).publicKey,
              readerCertificate: certificate,
              approveTransaction: async () => Boolean(++asked),
              ...changes,
            }),
          ).then((result) => [result, asked]);
        };
      assert.equal(carries(certificate), constrained);
      assert.deepEqual(await ask(), constrained ? ['UNSUPPORTED/' + CODE, 0] : ['VALID', 1]);
      assert.deepEqual(await ask({ readerPublicKey: c.generate('ml-dsa-65').publicKey }), [
        'INVALID/COSE_KEY_ALGORITHM',
        0,
      ]);
      assert.deepEqual(await ask({}, { activationHash: c.random(32) }), [
        'INVALID/ANNEX_C_TRANSACTION_CONSENT',
        0,
      ]);
      // The request says that the reader keeps the element.
      const kept = { map: () => [['qualification', true]] };
      assert.deepEqual(await ask({}, { requested: new Map([['org.example', kept]]) }), [
        'INVALID/MDOC_RETENTION_POLICY',
        constrained ? 0 : 1,
      ]);
    });
});

test('path constraints: Android, Apple and signing key attestations are checked first', async (t) => {
  const { androidFixture, appleFixture } = await load('attestation-fixtures.mjs'),
    { classicalFixtureKey } = await load('classical-fixtures.mjs'),
    { assessKeyAttestation } = await load('key-attestation.mjs'),
    holder = classicalFixtureKey('ec'),
    challenge = c.b64u(c.random()),
    ATTESTATION = 'UNSUPPORTED/KEY_ATTESTATION_' + CODE;
  for (const [fixture, format] of [
    [androidFixture, 'android-key'],
    [appleFixture, 'apple-managed-acme'],
  ])
    for (const constrained of [false, true]) {
      const made = (own) =>
          constraining(constrained && 'Synthetic attested key', () =>
            fixture(holder.publicKey, own),
          ),
        assess = ({ evidence, policy: { id, formats } }, changes) =>
          outcome(() =>
            assessKeyAttestation(evidence, {
              holderPublicKey: holder.publicKey,
              challenge,
              policy: { id, formats: { [format]: { ...formats[format], ...changes } } },
            }),
          ),
        good = await made(challenge);
      assert.equal(carries(good.evidence.x5c[0]), constrained);
      assert.equal(await assess(good), constrained ? ATTESTATION : 'VALID', format);
      assert.match(await assess(await made('other')), /^INVALID\/\w+CHALLENGE$/, format);
      assert.equal(
        await assess(good, { status: () => ({ status: 'REVOKED' }) }),
        'INVALID/KEY_ATTESTATION_STATUS',
        format,
      );
    }

  const { examplePasskey } = await load('example-passkey.mjs'),
    { verifySigningKeyGeneration } = await load('raw-signing.mjs'),
    { createRawSigningKey } = await load('browser.mjs'),
    version = 'previewSign5-2026-09-09',
    origin = 'https://website.example',
    rpID = 'website.example';
  for (const constrained of [false, true]) {
    const own = c.random(),
      { attestationPolicy, credentials } = await making(
        ({ ca }) => (!ca && constrained ? policy : []),
        () => examplePasskey(),
      ),
      { registration, key } = await createRawSigningKey(
        {
          challenge: own,
          rp: { id: rpID, name: 'Example' },
          user: { id: c.random(), name: 'synthetic', displayName: 'Synthetic' },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          attestation: 'direct',
        },
        { version, algorithms: [-9], credentials },
      ),
      generatedKey = {
        ...key,
        keyHandle: Buffer.from(key.keyHandle),
        publicKey: Buffer.from(key.publicKey),
        attestationObject: Buffer.from(key.attestationObject),
      },
      generate = (changes) =>
        outcome(() =>
          verifySigningKeyGeneration(
            { ceremony: registration, generatedKey },
            {
              challenge: own,
              origin,
              rpID,
              version,
              algorithms: [-9],
              attestationPolicy: { ...attestationPolicy, ...changes },
            },
          ),
        );
    assert.equal(await generate(), constrained ? ATTESTATION : 'VALID');
    assert.equal(await generate({ models: [] }), 'INVALID/RAW_AUTHENTICATOR_MODEL_POLICY');
  }
});

/** The package with other payloads. */
const replaced = (bundle, payloads) =>
  createEvidencePackage(
    bundle.plan.profile,
    bundle.objects.map((entry) =>
      Object.hasOwn(payloads, entry.type) ? evidenceLeaf(entry.type, payloads[entry.type]) : entry,
    ),
  );

test('path constraints: the issuer of another qualification in an mdoc package', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const { runFoundationDemo } = await load('foundation-demo.mjs'),
    { createVerifier } = await load('sdk/index.mjs'),
    { mdocActivationCommitment } = await load('activation-evidence.mjs'),
    { readControl } = await load('state.mjs'),
    { decode, encode, get } = await load('cose.mjs'),
    { NAMESPACE, issueMdoc, issuerCertificate, verifyIssuerSigned } = await load('mdoc.mjs'),
    { SIGNER_NAMESPACE, verifyMdocSignaturePackage } = await load('signer-mdoc.mjs'),
    {
      MDOC_SIGNING_PQ_CERTIFICATE_PROFILE: certificateProfile,
      issueIACA,
      issueMdocCertificate,
    } = await load('mdoc-pki.mjs'),
    iaca = c.generate('ml-dsa-65'),
    signer = c.generate('ml-dsa-65');
  await runFoundationDemo({
    activationMode: 'HUMAN_MDOC',
    async onComplete({ bundle, trust, credential, journal, issuer, signControl }) {
      const leaf = (type) => bundle.objects.find((entry) => entry.type === type).payload,
        personal = c.decodeCBOR(leaf('ActivationEvidence')),
        personalCertificate = issuerCertificate(credential),
        { claims, holderJWK } = verifyIssuerSigned(credential, {
          issuerKey: p.parseCertificate(personalCertificate).publicKey,
          certificate: personalCertificate,
          docType: personal.docType,
          certificateProfile,
          at: c.now(),
        }),
        elements = ['qualification', 'device_binding_id', 'binding_epoch'],
        permit = readControl(leaf('OperationPermit'), 'OperationPermit', trust.permitCertificate),
        receipt = readControl(
          leaf('ExecutionReceipt'),
          'ExecutionReceipt',
          trust.receiptCertificate,
        ),
        good = leaf('CredentialStatusList');
      const [{ id }] = journal.list('personal-mdoc');
      issuer.status.revoke(journal.get('personal-mdoc', id).value.status.status_list.idx);
      const revoked = Buffer.from(issuer.status.token());
      for (const constrained of [false, true]) {
        const certificate = await constraining(constrained && 'Another document signer', () =>
            issueMdocCertificate({
              publicKey: signer.publicKey,
              subject: p.name('Another document signer'),
              serial: 6,
              issuerCertificate: issueIACA({
                ...iaca,
                subject: p.name('Another IACA'),
                serial: 5,
                issuerAltName: 'https://another.example',
                crlURL: 'https://another.example/a.crl',
              }),
              issuerKey: iaca.privateKey,
              certificateProfile,
            }),
          ),
          signed = decode(
            await making(
              () => [],
              () =>
                issueMdoc({
                  claims: Object.fromEntries(
                    elements.map((name) => [name, claims.get(SIGNER_NAMESPACE).get(name)]),
                  ),
                  holderJWK,
                  certificate,
                  privateKey: signer.privateKey,
                  docType: personal.docType,
                  namespace: NAMESPACE,
                  certificateProfile,
                }),
            ),
          ),
          body = {
            ...personal,
            issuer: {
              nameSpace: NAMESPACE,
              issuerAuth: encode(get(signed, 'issuerAuth')),
              items: get(signed, 'nameSpaces')
                .get(NAMESPACE)
                .map((item) => encode(item)),
            },
          },
          OperationPermit = signControl('OperationPermit', {
            ...permit,
            activationEvidenceHash: mdocActivationCommitment(body, {
              activationHash: c.H('ActivationContext', permit.activation),
            }),
          }),
          selected = { ...trust, qualificationIssuers: [{ certificate, certificateProfile }] },
          made = (CredentialStatusList, changes) =>
            replaced(bundle, {
              ActivationEvidence: c.dcbor(body),
              OperationPermit,
              ExecutionReceipt: signControl('ExecutionReceipt', {
                ...receipt,
                permitHash: c.sha512(OperationPermit),
                ...changes,
              }),
              CredentialStatusList,
            }),
          verify = (...changes) => {
            const { overall, reason } = createVerifier({ format: 'MDOC', trust: selected }).verify(
              c.dcbor(made(...changes)),
            );
            return `${overall}/${reason}`;
          },
          // createVerifier checks a refused package again. This function does not.
          verifyOnce = (...changes) =>
            outcome(() => verifyMdocSignaturePackage(made(...changes), selected));
        assert.equal(carries(certificate), constrained);
        if (constrained) assert.equal(verify(good), 'UNSUPPORTED/' + CODE);
        else assert.match(verify(good), /^VALID/);
        assert.match(verify(revoked), /^INVALID\/\w*REVOKED$/);
        assert.match(await verifyOnce(revoked), /^INVALID\/\w*REVOKED$/);
        const changed = [good, { tbsHash: c.random(64) }];
        assert.equal(verify(...changed), 'INVALID/MDOC_ECP_RECEIPT');
        assert.equal(await verifyOnce(...changed), 'INVALID/MDOC_ECP_RECEIPT');
      }
    },
  });
});

test('path constraints: the issuer of the qualification in an activation', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const { runDemo } = await load('demo.mjs'),
    { createVerifier } = await load('sdk/index.mjs'),
    { mdocActivationCommitment, verifyActivationEvidence } = await load('activation-evidence.mjs'),
    { verifySignaturePackage } = await load('evidence.mjs'),
    { readControl } = await load('state.mjs');
  for (const constrained of [false, true]) {
    let made;
    await constraining(constrained && 'Synthetic mdoc Entity', () =>
      runDemo({ activationMode: 'HUMAN_MDOC', onComplete: (result) => (made = result) }),
    );
    const { bundle, trust } = made,
      [{ certificate }] = trust.qualificationIssuers,
      leaf = (type) => bundle.objects.find((entry) => entry.type === type).payload,
      body = c.decodeCBOR(leaf('ActivationEvidence'));
    assert.equal(carries(certificate), constrained);
    const packaged = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(bundle));
    assert.equal(packaged.overall, constrained ? 'UNSUPPORTED' : 'VALID');
    if (constrained) assert.equal(packaged.reason, CODE);
    const permit = readControl(leaf('OperationPermit'), 'OperationPermit', trust.permitCertificate),
      status = made.signStatus({
        schemaVersion: 1,
        trustDomainID: trust.trustDomainID,
        certificateID: p.parseCertificate(leaf('Certificate')).certificateID,
        scope: 'CERTIFICATE',
        status: 'REVOKED',
        effectiveTime: permit.issuedAt,
        publishedAt: permit.issuedAt,
        nextUpdate: permit.issuedAt + 300,
      }),
      receipt = readControl(leaf('ExecutionReceipt'), 'ExecutionReceipt', trust.receiptCertificate);
    for (const [payloads, reason] of [
      [{ CertificateStatus: status }, 'ECP_STATUS_REVOKED'],
      [
        {
          ExecutionReceipt: made.signControl('ExecutionReceipt', {
            ...receipt,
            tbsHash: c.random(64),
          }),
        },
        'ECP_EXECUTION_RECEIPT',
      ],
    ]) {
      const changed = replaced(bundle, payloads),
        refused = createVerifier({ format: 'CMS', trust }).verify(c.dcbor(changed));
      assert.deepEqual([refused.overall, refused.reason], ['INVALID', reason]);
      // createVerifier checks a refused package again. This function does not.
      assert.equal(
        await outcome(() => verifySignaturePackage(changed, trust)),
        'INVALID/' + reason,
      );
    }
    const verify = (changes, permitted) =>
      outcome(() =>
        verifyActivationEvidence(c.dcbor({ ...body, ...changes }), {
          permit: { ...permit, ...permitted },
          policy: c.decodeCBOR(leaf('SignaturePolicy')),
          format: 'CMS',
          qualificationIssuers: trust.qualificationIssuers,
        }),
      );
    assert.equal(await verify(), constrained ? 'UNSUPPORTED/' + CODE : 'VALID');
    const other = { docType: 'org.example.other' };
    assert.equal(await verify(other), 'INVALID/ACTIVATION_EVIDENCE_HASH');
    // The permit names this evidence, so the document type itself is compared.
    const activationEvidenceHash = mdocActivationCommitment(
      { ...body, ...other },
      { activationHash: c.H('ActivationContext', permit.activation) },
    );
    assert.equal(await verify(other, { activationEvidenceHash }), 'INVALID/MDOC_DOCTYPE');
  }
});

test('path constraints: the timestamps of a separately preserved original status', async (t) => {
  let clock = 1_796_083_200;
  t.mock.method(Date, 'now', () => clock * 1000);
  const { runDemo } = await load('demo.mjs'),
    { exampleTimestamp } = await load('example-timestamp.mjs'),
    { createERS } = await load('archive.mjs'),
    { originalStatusContext, verifyOriginalStatusProof } = await load('original-status-proof.mjs'),
    { verifyStatusPreservation } = await load('status-preservation.mjs'),
    { verifyPreservedDocument } = await load('historical-validation.mjs');
  let made;
  await runDemo({ trustedTime: true, onComplete: (result) => (made = result) });
  const { bundle, trust } = made,
    originalBytes = c.dcbor(bundle),
    context = originalStatusContext('CMS', originalBytes, trust),
    start = context.body.publishedAt,
    signerCertificate = p.parseCertificate(context.certificate),
    end = start + 1000,
    hashValidUntil = { [p.OID.sha512]: end, [p.OID.sha256]: end };
  let bound;
  for (const place of ['none', 'status', 'document']) {
    const journal = new Journal(),
      authority = (constrained) =>
        making(
          ({ ca }) => (!ca && constrained ? policy : []),
          () => exampleTimestamp(journal, { clock: () => clock }),
        ),
      constrained = place === 'status',
      whole = place === 'document';
    try {
      const tsa = await authority(constrained),
        archive = await authority(whole);
      assert.equal(carries(tsa.trust.certificate), constrained);
      assert.equal(carries(archive.trust.certificate), whole);
      const [evidenceRecord, documentRecord] = await making(
        () => [],
        async () => {
          clock = start + 1;
          const record = await createERS(context.cms, { tsa: tsa.issue });
          clock = start + 3;
          return [record, await createERS(originalBytes, { tsa: archive.issue })];
        },
      );
      const selection = (answer) => ({
          evidenceRecord,
          preservationPolicy: {
            hashValidUntil,
            resolveTimestamp: () => ({ ...tsa.trust, validUntil: end, status: answer }),
          },
          protectionTrust: {
            keyDeadlines: { [c.keyID(signerCertificate.publicKey).toString('hex')]: end },
            algorithmDeadlines: {
              [c.ALG[signerCertificate.publicKey.asymmetricKeyType].oid]: end,
              [signerCertificate.algorithm]: end,
            },
            hashDeadlines: hashValidUntil,
          },
        }),
        H = start + 3,
        K = start + 6,
        good = () => true,
        revoked = () => ({ overall: 'INVALID', reason: 'EXAMPLE_REVOKED' }),
        // Known only at the time of the historical or of the current view.
        known = (at) => (query) => (query.knowledgeTime === at ? revoked() : true),
        proof = async (answer) => {
          const direct = await outcome(() =>
            verifyOriginalStatusProof(context, selection(answer), H, K),
          );
          // The same with the \`hold\` of a caller that reports the constraint itself.
          assert.equal(
            await outcome(() =>
              reportingConstraints(undefined, (hold) =>
                verifyOriginalStatusProof(context, selection(answer), H, K, hold),
              ),
            ),
            direct,
          );
          return direct;
        },
        preserved = (answer, status, changes) =>
          verifyPreservedDocument({
            format: 'CMS',
            originalBytes,
            evidenceRecord: documentRecord,
            historicalTrust: trust,
            currentTrust: trust,
            preservationPolicy: {
              dataValidUntil: end,
              hashValidUntil,
              resolveTimestamp: () => ({
                ...archive.trust,
                validUntil: end,
                ...(status ? { status } : {}),
              }),
            },
            authorityResolver: trust.authorityResolver,
            historicalKnowledgeTime: H,
            currentKnowledgeTime: K,
            originalStatusProof: selection(answer),
            ...changes,
          });
      const refused = 'UNSUPPORTED/TSA_' + CODE,
        shown = ({ overall, reason }) => (overall === 'VALID' ? overall : `${overall}/${reason}`);
      clock = K;
      assert.equal(await proof(good), constrained ? refused : 'VALID');
      for (const answer of [revoked, known(H), known(K)])
        assert.equal(await proof(answer), 'INVALID/EXAMPLE_REVOKED');
      const preservation = (answer, publishedAt = start) =>
        outcome(() => {
          const { preservationPolicy, protectionTrust } = selection(answer);
          return verifyStatusPreservation(
            { cms: context.cms, issuerCertificate: context.certificate, evidenceRecord },
            publishedAt,
            protectionTrust,
            K,
            preservationPolicy,
            'ORIGINAL_STATUS',
          );
        });
      assert.equal(await preservation(good), constrained ? refused : 'VALID');
      assert.equal(await preservation(good, H), 'INVALID/ORIGINAL_STATUS_PROOF_TIME');
      assert.equal(await preservation(known(K)), 'INVALID/EXAMPLE_REVOKED');
      if (whole) {
        const result = preserved(good);
        for (const part of [result.originalProof, result.historicalBytesVisibility])
          assert.equal(shown(part), refused);
        assert.equal(result.historicalAuthorization.overall, 'UNSUPPORTED');
        assert.equal(result.originalStatusProof.overall, 'VALID');
        assert.equal(result.originalStatusAdmission[0].B, bound);
        assert.equal(
          shown(preserved(good, known(H)).historicalBytesVisibility),
          'INVALID/EXAMPLE_REVOKED',
        );
        continue;
      }
      for (const [answer, expected] of [
        [good, constrained ? 'UNSUPPORTED' : 'VALID'],
        [revoked, 'INVALID'],
      ]) {
        const result = preserved(answer);
        for (const part of [result, result.originalStatusProof, result.historicalAuthorization])
          assert.equal(part.overall, expected);
        // The authority of the status is asked at the bound of its proof too.
        if (place === 'none' && expected === 'VALID')
          bound = result.originalStatusProof.proofOfExistenceUpperBound;
        const [admission] = result.originalStatusAdmission;
        assert.equal(admission.B, expected === 'INVALID' ? null : bound);
        assert.equal(admission.proof.overall, expected);
        // The current view reads the status of the package itself.
        assert.equal(result.currentAdmissibility.overall, 'VALID');
        const reason = result.originalStatusProof.reason;
        if (constrained && expected === 'UNSUPPORTED') assert.equal(reason, 'TSA_' + CODE);
      }
      if (!constrained) continue;
      // The proof counts too when the verification ends before it asks for the status.
      const result = preserved(good, undefined, {
        authorityResolver(query) {
          if (query.role === 'RECEIPT_AUTHORITY')
            throw new VerificationError('EXAMPLE_MISSING', 'INDETERMINATE');
          return trust.authorityResolver(query);
        },
      });
      assert.equal(shown(result.historicalAuthorization), 'INDETERMINATE/EXAMPLE_MISSING');
      assert.equal(result.overall, 'UNSUPPORTED');
    } finally {
      journal.close();
    }
  }
});

test('path constraints: the timestamps of separately preserved statements of a history', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const { createIndependentOrganizationHistoryFixture } = await load(
      'fixtures-history-independent.mjs',
    ),
    { createOrganizationHistorySource, createOrganizationHistoryVerifier } =
      await load('sdk/index.mjs'),
    { createERS } = await load('archive.mjs');
  for (const constrained of [false, true]) {
    const f = await constraining(constrained && 'Independent renewal TSA', () =>
      createIndependentOrganizationHistoryFixture(),
    );
    try {
      assert.equal(carries(f.renewalTSA.certificate), constrained);
      const [first, ...others] = f.originalStatusMembers,
        rest = others.map((member) => f.organizationStatus(member)),
        revocation = { status: 'REVOKED', effectiveTime: f.A - 1 };
      for (const [key, member, following, expected] of [
        ['statusMaterial', f.organizationStatus(first), rest],
        [
          'statusMaterial',
          f.organizationStatus(first, revocation),
          rest,
          'INVALID/ORG_STATUS_REVOKED',
        ],
        ['certificateStatusMaterial', f.certificateStatus(), []],
        [
          'certificateStatusMaterial',
          f.certificateStatus(revocation),
          [],
          'INVALID/STATUS_REVOKED',
        ],
      ]) {
        const evidenceRecord = await making(
            () => [],
            async () => {
              // The clock of the fixture stays at the time of the last renewal.
              await f.preserve(member.cms, { renewalAt: f.K - 1 });
              return createERS(member.cms, { tsa: f.renewalTSA.issue });
            },
          ),
          knowledge = { ...f.knowledge, [key]: [{ ...member, evidenceRecord }, ...following] },
          { historicalAuthorization: historical, currentAdmissibility: current } =
            createOrganizationHistoryVerifier({
              ...f.options,
              readKnowledge: () => knowledge,
            }).verify(f.input),
          valid = 'VALID/ORG_HISTORY_AUTHORIZED',
          refused = 'UNSUPPORTED/TSA_' + CODE,
          shown = ({ overall, reason }) => `${overall}/${reason}`;
        assert.equal(shown(current), expected ?? (constrained ? refused : valid), key);
        assert.equal(
          current.checks.some(
            (row) => row.check === 'status-preservation' && shown(row) === refused,
          ),
          constrained,
        );
        // The historical view does not read these statements.
        assert.equal(shown(historical), valid);
        if (!constrained || expected) continue;
        // A source that stores its records reads them before both views.
        const directory = mkdtempSync(join(tmpdir(), 'path-constraints-'));
        const source = createOrganizationHistorySource({
          databasePath: join(directory, 'history.sqlite'),
          configuration: f.publicSourceConfiguration,
          readKnowledge: () => ({
            ...knowledge,
            authorityHistory: f.history.map((entry) => ({
              ...entry,
              manifest: c.dcbor(entry.manifest),
            })),
          }),
          publicationAuthorityResolver: f.publicationAuthorityResolver,
        });
        try {
          const result = createOrganizationHistoryVerifier({ source }).verify(f.input);
          assert.equal(shown(result.currentAdmissibility), refused);
          assert.equal(shown(result.historicalAuthorization), valid);
        } finally {
          source.close();
          rmSync(directory, { recursive: true });
        }
      }
    } finally {
      f.close();
    }
  }
});

/** An external CMS signature with a curve that no deadline is defined for. */
function secp256k1CMS(start) {
  const directory = mkdtempSync(join(tmpdir(), 'path-constraints-')),
    file = (name) => join(directory, name),
    run = (...args) => execFileSync(process.env.OPENSSL_BIN ?? 'openssl', args, { stdio: 'pipe' }),
    stamp = (time) => new Date(time * 1000).toISOString().replace(/[-:T]|\.\d+/g, '');
  try {
    writeFileSync(file('document'), 'Document');
    run(
      ...['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp256k1', '-nodes'],
      ...['-keyout', file('key.pem'), '-out', file('certificate.pem'), '-subj', '/CN=Other'],
      ...['-not_before', stamp(start - 60), '-not_after', stamp(start + 86400)],
    );
    run(
      ...['cms', '-sign', '-binary', '-nodetach', '-cades', '-md', 'sha256', '-outform', 'DER'],
      ...['-in', file('document'), '-signer', file('certificate.pem')],
      ...['-inkey', file('key.pem'), '-out', file('signed.der')],
    );
    return {
      cms: readFileSync(file('signed.der')),
      certificate: new X509Certificate(readFileSync(file('certificate.pem'))).raw,
    };
  } finally {
    rmSync(directory, { recursive: true });
  }
}

test('path constraints: the evidence record of an external CMS signature', async (t) => {
  let clock = 1_796_083_200;
  t.mock.method(Date, 'now', () => clock * 1000);
  const { createERS } = await load('archive.mjs'),
    { exampleTimestamp } = await load('example-timestamp.mjs'),
    { verifyClassicalCMS } = await load('classical-cms.mjs'),
    { classicalFixtureKey } = await load('classical-fixtures.mjs'),
    journal = new Journal(),
    start = clock,
    end = start + 1000,
    root = c.generate('ml-dsa-87'),
    signer = c.generate('ml-dsa-65'),
    certificate = p.issueCertificate(
      {
        publicKey: signer.publicKey,
        issuer: p.name('Root'),
        subject: p.name('Signer'),
        serial: 7,
        notBefore: start - 60,
        notAfter: end,
      },
      root.privateKey,
    ),
    cms = p.signCMS({ content: Buffer.from('Document'), certificate }, signer.privateKey),
    { signature } = p.verifyCMS(cms, { expectedCertificate: certificate }),
    other = secp256k1CMS(start);
  try {
    for (const constrained of [false, true]) {
      const tsa = await making(
          ({ ca }) => (!ca && constrained ? policy : []),
          () => exampleTimestamp(journal, { clock: () => clock }),
        ),
        records = await making(
          () => [],
          async () => {
            const made = new Map();
            for (const signed of [cms, other.cms])
              made.set(signed, await createERS(signed, { tsa: tsa.issue }));
            return made;
          },
        ),
        verify = (changes = {}, signed = cms) =>
          outcome(() =>
            verifyClassicalCMS(signed, {
              certificate,
              at: start + 10,
              evidenceRecord: {
                record: records.get(signed),
                policy: {
                  dataValidUntil: end,
                  hashValidUntil: { [p.OID.sha512]: end, [p.OID.sha256]: end },
                  resolveTimestamp: () => ({ ...tsa.trust, validUntil: end }),
                },
              },
              ...changes,
            }),
          );
      assert.equal(carries(tsa.trust.certificate), constrained);
      assert.equal(await verify(), constrained ? 'UNSUPPORTED/TSA_' + CODE : 'VALID');
      assert.equal(
        await verify({ certificate: other.certificate }, other.cms),
        'UNSUPPORTED/CLASSICAL_ALGORITHM_UNSUPPORTED',
      );
      // A wrong timestamp is INVALID, also beside the constraint.
      const token = await tsa.issue(c.sha512(signature));
      assert.equal(
        await verify({
          signatureTimestamp: {
            token,
            trust: { ...tsa.trust, issuerKey: signer.publicKey, status: () => true },
          },
        }),
        'INVALID/CERTIFICATE_ALGORITHM',
      );
    }
  } finally {
    journal.close();
  }
});

test('path constraints: a CAdES or PAdES signature is unsupported, and a revocation comes first', async () => {
  const { decision, epoch, fixture, loadCAdES } = await load('cades-fixtures.mjs'),
    pades = await load('pades-fixtures.mjs'),
    cadesAPI = await loadCAdES(),
    padesAPI = await pades.loadPAdES(),
    line = (name) => `${values[name][0]}=DER:${values[name][1].toString('hex')}`,
    code = 'CADES_' + CODE,
    formats = [
      [fixture, (f) => f.baseCMS(cadesAPI), cadesAPI, decision],
      [pades.padesFixture, (f) => f.sign(padesAPI), padesAPI, pades.decision],
    ];
  for (const [make, sign, api, verify] of formats) {
    for (const name of [undefined, ...pathConstraints]) {
      const f = make({
        signerNotAfter: epoch + 1000,
        ...(name ? { signerExtensions: [line(name)] } : {}),
      });
      try {
        const signed = await sign(f),
          entries = [{ serial: f.signer.cert.serial, revokedAt: epoch + 1 }],
          good = await verify(api, f, signed),
          revoked = await verify(api, f, signed, 'B', {
            policy: f.policy({ currentMaterial: f.material(f.crl({ entries })) }),
          });
        assert.equal(good.overall, name ? 'UNSUPPORTED' : 'VALID', name);
        if (name) assert.equal(good.reason, code);
        assert.deepEqual(
          [revoked.overall, revoked.reason],
          ['INVALID', 'CADES_CERTIFICATE_REVOKED'],
        );
      } finally {
        f.close();
      }
    }
    // No timestamp is added with a constrained signer or a constrained timestamp certificate.
    for (const options of [
      { signerExtensions: [line('policyConstraints')] },
      { tsaExtensions: [line('policyConstraints')] },
    ]) {
      const f = make({ signerNotAfter: epoch + 1000, ...options });
      try {
        const signed = await sign(f);
        await assert.rejects(async () => f.augment(api, signed, 'T', { at: epoch + 20 }), {
          code,
          overall: 'UNSUPPORTED',
        });
      } finally {
        f.close();
      }
    }
  }
});
