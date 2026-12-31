import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { ACMEClient, ACMEService } from './acme.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';
import { CSC_REMOTE_SIGNING, OPENID_TRANSPORT } from './classical-exceptions.mjs';
import { b64u, generate, now, sha256 } from './core.mjs';
import { byteDigest, openRegister } from './governance/registry.mjs';
import { requestParameters } from './http.mjs';
import { decodeJSON, parseJSON } from './json.mjs';
import {
  decodeJWS,
  decryptJWE,
  encryptJWE,
  presentSDJWT,
  publicJWK,
  signJWS,
  verifyDPoP,
  verifyJWT,
  verifySDJWT,
} from './jose.mjs';
import { fetchAndroidRevocationStatus } from './key-attestation.mjs';
import { verifyMdocStatusList } from './mdoc.mjs';
import { verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { AppleNativeProvider } from './native-driver.mjs';
import {
  parseVPRequest,
  verifyStatusList,
  walletMdocPresentation,
  walletPresentation,
} from './openid.mjs';
import { CSCProvider } from './providers.mjs';
import { verifyPersonalMdoc } from './signer-mdoc.mjs';
import { Journal } from './state.mjs';
import { StatusTokenCache } from './status-cache.mjs';
import {
  openIDIssuerFixture,
  personalMdocFixture,
  presentationFixture,
} from './status-list-fixtures.mjs';
import { requestJSON } from './transport.mjs';
import { OpenIDWallet } from './wallet.mjs';

// JSON that arrives as bytes is UTF-8 or it is refused. Each reader gets the same input twice: with
// a sound non-ASCII character and with an invalid byte, both in place before anything is signed.
const SOUND = Buffer.from('\u00e9'),
  INVALID = Buffer.from('ff', 'hex'),
  MARK = '\ue000';
/** Runs `build` with each U+E000 that it turns into bytes written as `sequence`. */
function written(sequence, build) {
  const from = Buffer.from,
    replaced = mock.method(Buffer, 'from', (value, ...rest) => {
      const bytes = from.call(Buffer, value, ...rest);
      return typeof value === 'string' && rest.length === 0 && value.includes(MARK)
        ? from.call(
            Buffer,
            bytes.toString('latin1').replaceAll('\xee\x80\x80', sequence.toString('latin1')),
            'latin1',
          )
        : bytes;
    });
  try {
    return build();
  } finally {
    replaced.mock.restore();
  }
}
const json = (value) => Buffer.from(JSON.stringify(value));
// The refusal has no code: an entry then reports it with its own reason for malformed JSON.
const encodingError = (error) => {
  assert.deepEqual([error.message, error.code], ['JSON_ENCODING', undefined]);
  return true;
};
/** `sound` is the message with which the sound input ends, or undefined when it is accepted. */
function reader(name, build, read, sound) {
  test('JSON encoding: ' + name, async (t) => {
    const attempt = async (sequence) => read(written(sequence, build), t);
    if (sound === undefined) await attempt(SOUND);
    else await assert.rejects(attempt(SOUND), (error) => (error.code ?? error.message) === sound);
    await assert.rejects(attempt(INVALID), encodingError);
  });
}

test('JSON bytes are refused when they are not UTF-8', () => {
  const quoted = (hex) =>
    Buffer.concat([Buffer.from('"a'), Buffer.from(hex, 'hex'), Buffer.from('b"')]);
  for (const hex of ['80', 'ff', 'fe', 'c0af', 'c3', 'e282', 'eda080', 'f4908080', 'f0808080'])
    assert.throws(() => decodeJSON(quoted(hex)), encodingError, hex);
  for (const [hex, text] of [
    ['c3a9', '\u00e9'],
    ['ed9fbf', '\ud7ff'],
    ['f48fbfbf', '\u{10ffff}'],
    ['efbfbd', '\ufffd'],
    ['efbbbf', '\ufeff'],
  ])
    assert.equal(decodeJSON(quoted(hex)), `a${text}b`, hex);
});

test('JSON bytes keep the refusals of the JSON text', () => {
  for (const [text, message] of [
    ['\ufeff{}', 'JSON_VALUE'],
    ['{"a":1,"a":2}', 'JSON_DUPLICATE'],
    ['', 'JSON_VALUE'],
    ['{} x', 'JSON_TRAILING'],
  ])
    assert.throws(() => decodeJSON(Buffer.from(text)), { message });
  assert.equal(decodeJSON(Buffer.from('"ab"'), { maxBytes: 4 }), 'ab');
  assert.throws(() => decodeJSON(Buffer.from('"abc"'), { maxBytes: 4 }), { message: 'JSON_SIZE' });
  // The size is read before the bytes are decoded.
  assert.throws(() => decodeJSON(Buffer.alloc(5, 0xff), { maxBytes: 4 }), { message: 'JSON_SIZE' });
  assert.throws(() => decodeJSON(Buffer.alloc(1048577, 0x20)), { message: 'JSON_SIZE' });
});

// JOSE objects
const key = generate('ml-dsa-65'),
  holder = generate('ml-dsa-65'),
  nonce = 'n'.repeat(20),
  verifier = 'https://verifier.example';
reader(
  'JWS header',
  () => signJWS({}, key.privateKey, { note: MARK }),
  (token) => decodeJWS(token),
);
reader(
  'JWT claims',
  () => signJWS({ note: MARK }, key.privateKey),
  (token) => verifyJWT(token, key.publicKey),
);
test('JSON encoding: a leading byte order mark is refused in a JWS header and in JWT claims', () => {
  const claims = Buffer.from('\ufeff{}');
  assert.throws(() => verifyJWT(signJWS(claims, key.privateKey), key.publicKey), {
    message: 'JSON_VALUE',
  });
  const header = b64u(Buffer.from('\ufeff{"alg":"ML-DSA-65"}'));
  assert.throws(() => decodeJWS(header + '.e30.AA'), { message: 'JSON_VALUE' });
});

const disclosure = (name, value) => b64u(json(['synthetic-salt', name, value])),
  sdjwt = (claims, disclosures = []) =>
    [
      signJWS(
        {
          iss: 'https://issuer.example',
          vct: 'urn:synthetic',
          iat: now(),
          exp: now() + 600,
          cnf: { jwk: publicJWK(holder.publicKey) },
          _sd_alg: 'sha-256',
          _sd: disclosures.map((d) => b64u(sha256(Buffer.from(d)))),
          ...claims,
        },
        key.privateKey,
        { typ: 'dc+sd-jwt' },
      ),
      ...disclosures,
      '',
    ].join('~'),
  verified = (credential, options) => verifySDJWT(credential, key.publicKey, options),
  binding = { requireKeyBinding: true, audience: verifier, nonce },
  bound = (credential, claims = {}, header = {}) =>
    credential +
    signJWS(
      {
        iat: now(),
        aud: verifier,
        nonce,
        sd_hash: b64u(sha256(Buffer.from(credential))),
        ...claims,
      },
      holder.privateKey,
      { typ: 'kb+jwt', ...header },
    );
reader(
  'SD-JWT issuer claims',
  () => sdjwt({ note: MARK }),
  (v) => verified(v),
);
reader(
  'SD-JWT disclosed value',
  () => sdjwt({}, [disclosure('a', MARK)]),
  (v) => verified(v),
);
reader(
  'SD-JWT disclosed name',
  () => sdjwt({}, [disclosure(MARK, 'a')]),
  (v) => verified(v),
);
reader(
  'SD-JWT disclosure selected for a presentation',
  () => sdjwt({}, [disclosure('a', 'b'), disclosure('c', MARK)]),
  (credential) =>
    presentSDJWT(credential, holder.privateKey, { audience: verifier, nonce, claimNames: ['a'] }),
);
reader(
  'key binding claims',
  () => bound(sdjwt({}), { note: MARK }),
  (v) => verified(v, binding),
);
reader(
  'key binding header',
  () => bound(sdjwt({}), {}, { note: MARK }),
  (v) => verified(v, binding),
);
reader(
  'transaction data of a key binding',
  () => {
    const data = b64u(json({ type: 'urn:synthetic', note: MARK }));
    return [data, bound(sdjwt({}), { transaction_data_hashes: [b64u(sha256(Buffer.from(data)))] })];
  },
  ([data, credential]) => verified(credential, { ...binding, transactionData: [data] }),
);
const proof = (claims) =>
  signJWS(
    {
      htm: 'POST',
      htu: 'https://issuer.example/token',
      iat: now(),
      jti: 'j'.repeat(20),
      ...claims,
    },
    holder.privateKey,
    { typ: 'dpop+jwt', jwk: publicJWK(holder.publicKey) },
  );
reader(
  'DPoP proof claims',
  () => proof({ note: MARK }),
  (token, t) => {
    const journal = new Journal();
    t.after(() => journal.close());
    verifyDPoP(token, { method: 'POST', url: 'https://issuer.example/token', journal });
  },
);
const encryption = generate('ec', { classicalException: OPENID_TRANSPORT }),
  encrypted = (value, kid) =>
    encryptJWE(value, publicJWK(encryption.publicKey), {
      kid,
      classicalException: OPENID_TRANSPORT,
    });
reader(
  'JWE header',
  () => encrypted({}, MARK),
  (v) => decryptJWE(v, encryption.privateKey),
);
reader(
  'JWE plaintext',
  () => encrypted({ note: MARK }, 'k'),
  (v) => decryptJWE(v, encryption.privateKey),
);

// Status tokens
const uri = 'https://issuer.example/status/1',
  statusToken = ({ revoked = false, ...claims }, signer = key.privateKey, header = {}) =>
    signJWS(
      {
        iss: uri,
        sub: uri,
        iat: now(),
        exp: now() + 300,
        ttl: 300,
        status_list: { bits: 1, lst: b64u(deflateSync(Buffer.alloc(16384, revoked ? 0xff : 0))) },
        ...claims,
      },
      signer,
      { typ: 'statuslist+jwt', ...header },
    ),
  listed = { publicKey: key.publicKey, uri, index: 3 };
for (const [name, read, malformed] of [
  ['OpenID', (v) => verifyStatusList(v, listed), 'STATUS_LIST_MALFORMED'],
  [
    'mdoc',
    (v) => verifyMdocStatusList(v, { ...listed, evaluateStatusList: verifyStatusList }),
    'MDOC_STATUS_INVALID',
  ],
  // The adapter also reads the token itself, whatever verifier the application supplies.
  [
    'mdoc with another verifier',
    (v) =>
      verifyMdocStatusList(v, {
        ...listed,
        evaluateStatusList: () => ({ status: 'GOOD', overall: 'VALID' }),
      }),
    'MDOC_STATUS_INVALID',
  ],
  ['PQ mdoc', (v) => verifyPqMdocStatusList(v, { ...listed, at: now() }), 'STATUS_LIST_MALFORMED'],
])
  test(`JSON encoding: the ${name} status list is INVALID with the reason for malformed JSON`, () => {
    for (const build of [
      () => statusToken({ note: MARK }),
      () => statusToken({}, key.privateKey, { note: MARK }),
    ]) {
      assert.equal(read(written(SOUND, build)).overall, 'VALID');
      const { overall, reason } = read(written(INVALID, build));
      assert.deepEqual([overall, reason], ['INVALID', malformed]);
    }
    // A revocation in such a token is not lost: the result has the same class.
    if (name !== 'mdoc with another verifier')
      assert.equal(
        read(written(INVALID, () => statusToken({ revoked: true, note: MARK }))).overall,
        'INVALID',
      );
  });
reader(
  'status token in the cache',
  () => statusToken({ note: MARK }),
  (token) => assert.equal(new StatusTokenCache().put(uri, uri, token), true),
);
test('JSON encoding: a personal mdoc is refused with a retained status token that is not UTF-8', () => {
  const f = personalMdocFixture({ issuer: 'https://issuer.example' });
  try {
    const issued = f.grant()(),
      outcome = (sequence, claims = {}) => {
        const token = written(sequence, () =>
          statusToken({ note: MARK, ...claims }, f.identity.privateKey, {
            x5c: [f.identity.certificate.toString('base64')],
          }),
        );
        try {
          return verifyPersonalMdoc(Buffer.from(issued.credential, 'base64url'), {
            ...f.trust(issued),
            statusURI: uri,
            statusToken: token,
            knowledgeTime: now(),
          }).statusAssessment.overall;
        } catch (error) {
          return error.code;
        }
      };
    assert.equal(outcome(SOUND), 'VALID');
    assert.equal(outcome(INVALID), 'MDOC_STATUS_INVALID');
    assert.equal(outcome(SOUND, { revoked: true }), 'STATUS_LIST_REVOKED');
    assert.equal(outcome(INVALID, { revoked: true }), 'MDOC_STATUS_INVALID');
  } finally {
    f.close();
  }
});

// OpenID4VCI and OpenID4VP
const flow = (t) => {
  const f = openIDIssuerFixture({ issuer: 'https://issuer.example', enforceDPoPNonce: true });
  t.after(() => f.journal.close());
  return f;
};
test('JSON encoding: the nonce of a DPoP proof', (t) => {
  const { issuer } = flow(t),
    use = (sequence) =>
      issuer.requireDPoP({
        dpop: written(sequence, () => proof({ note: MARK, nonce: issuer.dpopNonce() })),
      });
  use(SOUND);
  assert.throws(() => use(INVALID), encodingError);
});
test('JSON encoding: the issuer name of a presented SD-JWT', async (t) => {
  const { openid4vp } = presentationFixture(flow(t)),
    present = (sequence) => {
      const { id, request } = openid4vp.request({ sessionID: 'synthetic', format: 'dc+sd-jwt' }),
        [recipient] = request.client_metadata.jwks.keys,
        credential = written(sequence, () => sdjwt({ iss: 'https://issuer.example/' + MARK }));
      return openid4vp.response(
        id,
        encryptJWE(
          {
            state: request.state,
            vp_token: { [request.dcql_query.credentials[0].id]: [credential] },
          },
          recipient,
          { kid: recipient.kid, classicalException: OPENID_TRANSPORT },
        ),
      );
    };
  await assert.rejects(present(SOUND), { message: 'UNTRUSTED_ISSUER' });
  await assert.rejects(present(INVALID), encodingError);
});
for (const [format, present] of [
  ['dc+sd-jwt', walletPresentation],
  ['mso_mdoc', walletMdocPresentation],
])
  test(`JSON encoding: transaction data that the wallet reads for ${format}`, async (t) => {
    const { openid4vp } = presentationFixture(flow(t)),
      { request } = openid4vp.request({
        sessionID: 'synthetic',
        activationHash: Buffer.alloc(64, 1),
        format,
        mode: 'dc_api.jwt',
        origin: verifier,
      }),
      data = JSON.parse(Buffer.from(request.transaction_data[0], 'base64url')),
      seen = [],
      use = async (sequence) =>
        present(
          {
            protocol: 'openid4vp-v1-unsigned',
            data: {
              ...request,
              transaction_data: [written(sequence, () => b64u(json({ ...data, note: MARK })))],
            },
          },
          {
            origin: verifier,
            approveTransaction: ({ note }) => {
              seen.push(note);
              return false;
            },
          },
        );
    await assert.rejects(use(SOUND), { message: 'TRANSACTION_DECLINED' });
    await assert.rejects(use(INVALID), encodingError);
    assert.deepEqual(seen, ['\u00e9']);
  });
reader(
  'payload of a multisigned request',
  () => b64u(json({ note: MARK })),
  (payload) =>
    parseVPRequest(
      {
        protocol: 'openid4vp-v1-multisigned',
        data: { request: { payload, signatures: [{ protected: '', signature: '' }] } },
      },
      { verifierRoots: [], origin: verifier },
    ),
  'VP_NO_TRUSTED_SIGNATURE',
);

// HTTP messages
const answer = (t, body, type = 'application/json') =>
    t.mock.method(globalThis, 'fetch', async () => {
      return new Response(body, { status: 200, headers: { 'content-type': type } });
    }),
  ca = 'https://ca.example',
  noted = (value = {}) => json({ ...value, note: MARK });
reader('HTTP answer', noted, (body, t) => {
  answer(t, body);
  return requestJSON(ca);
});
reader('HTTP request', noted, (body) =>
  requestParameters(
    Object.assign(
      (async function* () {
        yield body;
      })(),
      { headers: { 'content-type': 'application/json' } },
    ),
  ),
);
const acmeKey = classicalFixtureKey('ec'),
  directory = Object.fromEntries(
    ['newNonce', 'newAccount', 'newOrder', 'revokeCert', 'keyChange'].map((n) => [n, `${ca}/${n}`]),
  );
reader(
  'ACME directory',
  () => noted(directory),
  (body, t) => {
    answer(t, body);
    return new ACMEClient({ directoryURL: ca, privateKey: acmeKey.privateKey }).discover();
  },
);
reader('ACME answer', noted, (body, t) => {
  answer(t, body);
  const client = new ACMEClient({ directoryURL: ca, privateKey: acmeKey.privateKey });
  return Object.assign(client, { nextNonce: 'n', accountURL: ca + '/a' }).post(ca + '/b', {});
});
const flat = (token) => {
    const [header, payload, signature] = token.split('.');
    return { protected: header, payload, signature };
  },
  acmeService = (t) => {
    const journal = new Journal(),
      kid = ca + '/account/one',
      unused = () => assert.fail('no certificate is issued');
    t.after(() => journal.close());
    journal.put('acme-account', kid, { status: 'valid', jwk: publicJWK(acmeKey.publicKey) });
    const service = new ACMEService({
      baseURL: ca,
      journal,
      profiles: [],
      authorizeFinalize: unused,
      issue: unused,
      revoke: unused,
    });
    return {
      service,
      kid,
      signed: (path, payload) =>
        flat(signJWS(payload, acmeKey.privateKey, { url: ca + path, kid, nonce: service.nonce() })),
    };
  };
reader('ACME request', noted, (payload, t) => {
  const { service, signed } = acmeService(t);
  service.authenticate(ca + '/x', signed('/x', payload));
});
test('JSON encoding: the inner request of an ACME key change', async (t) => {
  const next = classicalFixtureKey('ec'),
    { service, kid, signed } = acmeService(t),
    change = async (sequence) =>
      service.handle(
        '/key-change',
        signed(
          '/key-change',
          flat(
            written(sequence, () =>
              signJWS(
                { account: kid, oldKey: publicJWK(acmeKey.publicKey), note: MARK },
                next.privateKey,
                { url: ca + '/key-change', jwk: publicJWK(next.publicKey) },
              ),
            ),
          ),
        ),
      );
  await assert.rejects(change(INVALID), encodingError);
  assert.equal((await change(SOUND)).status, 200);
});
reader('CSC answer', noted, (body, t) => {
  answer(t, body);
  return new CSCProvider({
    classicalException: CSC_REMOTE_SIGNING,
    url: 'https://csc.example',
    accessToken: 'synthetic',
    credentials: new Map(),
    authorize: () => {},
  }).post('info', {});
});
reader(
  'Android status list',
  () => noted({ entries: { abc: { status: 'REVOKED' } } }),
  async (body) => {
    const status = await fetchAndroidRevocationStatus({
      fetchImpl: async () => new Response(body),
    });
    assert.equal(status({ serialNumber: 'ABC' }).status, 'REVOKED');
  },
);
const metadata = JSON.parse(
    readFileSync(new URL('./vectors/wallet-metadata-envelopes.json', import.meta.url)),
  ),
  envelope = metadata.cases.find(({ id }) => id === 'legacy-json-same-jwt'),
  certificate = (id) => Buffer.from(metadata.certificates[id], 'base64'),
  wallet = () =>
    new OpenIDWallet({
      issuer: metadata.issuer,
      clientID: 'synthetic-wallet',
      clientAuthentication: async () => ({ parameters: {}, headers: {} }),
      dpopKey: holder.privateKey,
      holderPublicKey: holder.publicKey,
      issuerCertificate: certificate(envelope.pinnedLeaf),
      issuerRoots: [new crypto.X509Certificate(certificate(envelope.trustedRoot))],
    });
reader(
  'issuer metadata envelope',
  () => noted(JSON.parse(Buffer.from(envelope.bodyBase64, 'base64'))),
  async (body, t) => {
    t.mock.timers.enable({ apis: ['Date'], now: envelope.at * 1000 });
    answer(t, body);
    try {
      await wallet().discover();
    } finally {
      t.mock.timers.reset();
    }
  },
);
reader('issuer answer to the wallet', noted, (body, t) => {
  answer(t, body);
  return wallet().post('/credential', {});
});

// Local tools
const directoryOf = (t) => {
  const path = mkdtempSync(join(tmpdir(), 'certconcord-json-'));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
};
const register = readFileSync(new URL('./governance/registry.json', import.meta.url)),
  named = () => json({ ...JSON.parse(register), framework: MARK });
reader(
  'governance register',
  named,
  (bytes) => openRegister(bytes, byteDigest(bytes)),
  'REGISTRY_VERSION',
);
test('JSON encoding: a file of the governance command', (t) => {
  const file = join(directoryOf(t), 'registry.json');
  for (const [sequence, encoding] of [
    [SOUND, false],
    [INVALID, true],
  ]) {
    writeFileSync(file, written(sequence, named));
    const run = spawnSync(process.execPath, ['governance/cli.mjs', 'validate', file], {
      encoding: 'utf8',
    });
    assert.notEqual(run.status, 0);
    assert.equal(run.stderr.includes('Error: JSON_ENCODING'), encoding, run.stderr);
  }
});
test('JSON encoding: an assessment record that is imported from a file', (t) => {
  const directory = directoryOf(t),
    file = join(directory, 'record.json'),
    artifact = Buffer.from('synthetic log'),
    record = (assessor) =>
      json({
        schemaVersion: 1,
        category: 'LOCAL_ADAPTER',
        assessor,
        sourceCommit: 'b'.repeat(40),
        manifestSHA256: 'a'.repeat(64),
        role: 'VERIFIER',
        suite: { name: 'synthetic', revision: '1' },
        profile: 'synthetic',
        configurationSHA256: 'a'.repeat(64),
        startedAt: '2026-01-01T00:00:00.000Z',
        completedAt: '2026-01-01T00:00:01.000Z',
        tests: [{ id: 'one', result: 'PASS', artifact: 'log.txt' }],
        artifacts: [{ path: 'log.txt', sha256: sha256(artifact).toString('hex') }],
      }),
    run = (bytes) => {
      writeFileSync(file, bytes);
      return spawnSync(process.execPath, ['interop/import-result.mjs', file, directory], {
        encoding: 'utf8',
      });
    };
  writeFileSync(join(directory, 'log.txt'), artifact);
  const sound = run(written(SOUND, () => record(MARK)));
  assert.equal(sound.status, 0, sound.stderr);
  const { integrity, assessor } = JSON.parse(sound.stdout);
  assert.deepEqual([integrity, assessor], ['VALID', '\u00e9']);
  for (const [bytes, message] of [
    [written(INVALID, () => record(MARK)), 'JSON_ENCODING'],
    [Buffer.concat([Buffer.from('\ufeff'), record('a')]), 'JSON_VALUE'],
  ]) {
    const refused = run(bytes);
    assert.notEqual(refused.status, 0);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, new RegExp('Error: ' + message));
  }
});
test(
  'JSON encoding: the answer of the native driver',
  { skip: process.platform === 'win32' && 'the driver stand-in is a shell script' },
  async (t) => {
    const executable = join(directoryOf(t), 'driver'),
      // The constructor admits macOS only. The process call is the same on each platform.
      driver = Object.assign(Object.create(AppleNativeProvider.prototype), { executable }),
      call = (octets) => {
        writeFileSync(executable, `#!/bin/sh\ncat > /dev/null\nprintf '{"note":"${octets}"}'\n`);
        chmodSync(executable, 0o700);
        return driver.call({ action: 'public' });
      };
    assert.equal((await call('\\303\\251')).note, '\u00e9');
    await assert.rejects(call('\\377'), encodingError);
  },
);
// The contribution check runs as its own process, with a stand-in for the GitHub interface.
const sha = 'b'.repeat(40);
function contribution(t, { pull = {}, blob = register, raw } = {}) {
  const directory = directoryOf(t),
    repository = 'synthetic/repository',
    current = {
      head: { sha },
      base: { sha, ref: 'main', repo: { full_name: repository } },
      changed_files: 1,
      commits: 1,
      body: '',
      ...pull,
    },
    author = { name: 'Synthetic Author', email: 'synthetic@example.test' },
    answers = {
      '/pulls/1': raw ?? json(current),
      '/pulls/1/files?per_page=100&page=1': json([
        { filename: 'reference/governance/registry.json', sha, status: 'modified' },
      ]),
      '/pulls/1/commits?per_page=100&page=1': json([
        {
          sha,
          commit: {
            author,
            message: `Synthetic\n\nSigned-off-by: ${author.name} <${author.email}>`,
          },
        },
      ]),
      ['/git/blobs/' + sha]: json({
        encoding: 'base64',
        size: blob.length,
        content: blob.toString('base64'),
      }),
      ['/statuses/' + sha]: json({}),
    },
    preload = join(directory, 'fetch.mjs');
  writeFileSync(
    preload,
    `const answers = ${JSON.stringify(
      Object.fromEntries(Object.entries(answers).map(([path, v]) => [path, v.toString('base64')])),
    )};
globalThis.fetch = async (url) =>
  new Response(Buffer.from(answers[url.slice('https://api.github.com/repos/${repository}'.length)], 'base64'));
`,
  );
  return spawnSync(
    process.execPath,
    ['--import', new URL('file://' + preload).href, 'reference/governance/github-check.mjs'],
    {
      cwd: new URL('..', import.meta.url),
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_EVENT_NAME: 'pull_request_target',
        GITHUB_REPOSITORY: repository,
        GITHUB_TOKEN: 'synthetic',
        CERTCONCORD_PR_NUMBER: '1',
        CERTCONCORD_HEAD_SHA: sha,
        CERTCONCORD_BASE_SHA: sha,
      },
    },
  );
}
test('JSON encoding: the contribution check reads GitHub answers and a proposed register', (t) => {
  const pull = (sequence) =>
    written(sequence, () =>
      json({
        head: { sha },
        base: { sha, ref: 'main', repo: { full_name: 'synthetic/repository' } },
        changed_files: 1,
        commits: 1,
        body: '',
        title: MARK,
      }),
    );
  const sound = contribution(t, { raw: pull(SOUND) });
  assert.equal(sound.status, 0, sound.stderr);
  for (const [options, message] of [
    [{ raw: pull(INVALID) }, 'JSON_ENCODING'],
    [{ blob: written(SOUND, named) }, 'REGISTRY_VERSION'],
    [{ blob: written(INVALID, named) }, 'JSON_ENCODING'],
  ]) {
    const run = contribution(t, options);
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, new RegExp('Error: ' + message));
  }
});

test('an integer that binary64 does not have is refused', () => {
  const max = (2n ** 1024n - 2n ** 971n).toString();
  for (const text of [
    '0',
    '-0',
    '9007199254740991',
    '9007199254740992',
    '-9007199254740992',
    '9007199254740994',
    '1' + '0'.repeat(22),
    max,
    // The text that JSON.stringify writes for a number of binary64.
    ...[2 ** 60, 2 ** 63, 2 ** 64, -(2 ** 64), 2 ** 69].map((value) => JSON.stringify(value)),
  ])
    assert.equal(parseJSON(text), Number(text), text.slice(0, 30));
  for (const text of [
    '9007199254740993',
    '-9007199254740993',
    '18446744073709552001',
    '18446744073709551000',
    '1' + '0'.repeat(23),
    max.slice(0, -1) + '9',
    '1' + '0'.repeat(400),
  ])
    for (const place of [text, `[${text}]`, `{"a":${text}}`])
      assert.throws(() => parseJSON(place), { message: 'JSON_NUMBER' }, place.slice(0, 30));
  // The nearest value stands for a fraction and for a number with an exponent.
  assert.equal(parseJSON('0.1'), 0.1);
  assert.equal(parseJSON('9007199254740993.0'), 9007199254740992);
  assert.equal(parseJSON('9007199254740993e0'), 9007199254740992);
});

/** An ECDH-ES message under any header, made with the primitives of Node.js. */
function messageUnder(change) {
  const recipient = classicalFixtureKey('ec'),
    ephemeral = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    header = change({
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      epk: ephemeral.publicKey.export({ format: 'jwk' }),
    }),
    encoded = Buffer.from(JSON.stringify(header)).toString('base64url'),
    size = (n) => {
      const b = Buffer.alloc(4);
      b.writeUInt32BE(n);
      return b;
    },
    field = (value) => {
      const b = typeof value === 'string' ? Buffer.from(value, 'base64url') : Buffer.alloc(0);
      return Buffer.concat([size(b.length), b]);
    },
    shared = crypto.diffieHellman({
      privateKey: ephemeral.privateKey,
      publicKey: recipient.publicKey,
    }),
    key = crypto
      .createHash('sha256')
      .update(
        Buffer.concat([
          size(1),
          shared,
          size(7),
          Buffer.from('A256GCM'),
          field(header?.apu),
          field(header?.apv),
          size(256),
        ]),
      )
      .digest(),
    iv = Buffer.alloc(12, 1),
    cipher = crypto.createCipheriv('aes-256-gcm', key, iv).setAAD(Buffer.from(encoded)),
    text = Buffer.concat([cipher.update('{"state":"synthetic"}'), cipher.final()]);
  return () =>
    decryptJWE(
      [
        encoded,
        '',
        iv.toString('base64url'),
        text.toString('base64url'),
        cipher.getAuthTag().toString('base64url'),
      ].join('.'),
      recipient.privateKey,
    );
}
test('decryptJWE checks the members of the header by presence and type', () => {
  assert.equal(messageUnder((h) => h)().state, 'synthetic');
  for (const [name, good] of Object.entries({
    kid: 'key',
    typ: 'JWT',
    cty: 'json',
    apu: 'c3ludGhldGlj',
    apv: 'c3ludGhldGlj',
  })) {
    for (const value of [good, ''])
      assert.equal(messageUnder((h) => ({ ...h, [name]: value }))().state, 'synthetic', name);
    for (const value of [null, false, 0, 7, [], {}])
      assert.throws(
        messageUnder((h) => ({ ...h, [name]: value })),
        { code: 'JWE_HEADER' },
        name + ' ' + JSON.stringify(value),
      );
  }
  for (const name of ['zip', 'crit'])
    for (const value of [null, false, 0, '', [], 'DEF'])
      assert.throws(
        messageUnder((h) => ({ ...h, [name]: value })),
        { code: 'JWE_HEADER' },
        name + ' ' + JSON.stringify(value),
      );
  // A member that is not registered is ignored.
  assert.equal(messageUnder((h) => ({ ...h, other: null }))().state, 'synthetic');
  for (const header of [null, false, 7, 'text', []])
    assert.throws(
      messageUnder(() => header),
      { code: 'JWE_HEADER' },
      JSON.stringify(header),
    );
});

test('personal mdoc status authority queries retain zero and omit negative state times', () => {
  const f = personalMdocFixture({ issuer: 'https://issuer.example' });
  try {
    const issued = f.grant()(),
      trust = f.trust(issued),
      knowledgeTime = now();
    const verify = (iat) => {
      const queried = [],
        status = statusToken({ iat }, f.identity.privateKey, {
          x5c: [f.identity.certificate.toString('base64')],
        });
      const run = () =>
        verifyPersonalMdoc(Buffer.from(issued.credential, 'base64url'), {
          ...trust,
          statusURI: uri,
          statusToken: status,
          knowledgeTime,
          authorityResolver: (query) => {
            if (query.role === 'STATUS_AUTHORITY') {
              queried.push(query.stateTime);
              if (query.stateTime === 0) return { overall: 'VALID' };
            }
            return trust.authorityResolver(query);
          },
        });
      return { run, queried };
    };
    assert.equal(verify(knowledgeTime).run().statusAssessment.overall, 'VALID');
    const zero = verify(0);
    assert.throws(zero.run, { code: 'STATUS_LIST_WINDOW_UNSUPPORTED' });
    assert(zero.queried.includes(0));
    const negative = verify(-1);
    assert.throws(negative.run, { code: 'STATUS_LIST_IAT_NEGATIVE' });
    assert(!negative.queried.includes(-1));
  } finally {
    f.close();
  }
});

test('HTTP form parameters require valid UTF-8 in raw and escaped values', async () => {
  const read = (body) =>
    requestParameters(
      Object.assign(
        (async function* () {
          yield body;
        })(),
        { headers: { 'content-type': 'application/x-www-form-urlencoded' } },
      ),
    );
  const results = [];
  for (const [accepted, refused] of [
    [Buffer.from('a=x'), Buffer.from([0x61, 0x3d, 0xff])],
    [Buffer.from('a=%78'), Buffer.from('a=%FF')],
  ]) {
    assert.deepEqual(await read(accepted), { a: 'x' });
    results.push(await read(refused).catch(({ code }) => code));
  }
  assert.deepEqual(results, ['HTTP_FORM_ENCODING', 'HTTP_FORM_ENCODING']);
});

test('HTTP form values preserve literal percent signs beside valid escapes', async () => {
  const read = (value) =>
    requestParameters(
      Object.assign(
        (async function* () {
          yield Buffer.from('a=' + value);
        })(),
        { headers: { 'content-type': 'application/x-www-form-urlencoded' } },
      ),
    );
  assert.deepEqual(await read('%25done%20'), { a: '%done ' });
  assert.deepEqual(await read('%done%20'), { a: '%done ' });
  // A percent sign that begins no escape, beside a character outside ASCII and beside an escape.
  for (const [text, value] of [
    ['é%20%', 'é %'],
    ['%é', '%é'],
    ['%%20', '% '],
    ['%2', '%2'],
    ['%zz%C3%A9', '%zzé'],
  ])
    assert.deepEqual(await read(text), { a: value }, text);
});
