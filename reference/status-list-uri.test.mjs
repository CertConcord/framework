import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { X509Certificate, createHash, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import { Journal } from './state.mjs';
import { StatusList, verifyStatusList, CONFIG_ID } from './openid.mjs';
import { MDOC_CONFIG } from './mdoc.mjs';
import { OpenIDWallet } from './wallet.mjs';
import { createProtocolHandler } from './http.mjs';
import { listenLoopback } from './example-network.mjs';
import { isStatusListURI, statusURIAllowed, statusListEndpoint } from './status-uri.mjs';
import { publicJWK } from './jose.mjs';
import { verifyPersonalMdoc } from './signer-mdoc.mjs';
import { MDOC_SIGNING_PQ_CERTIFICATE_PROFILE } from './mdoc-pki.mjs';
import { createMdocStatusResolver, evaluateMdocSigningDocument } from './mdoc-signing-pq.mjs';
import {
  issueIssuerSigned,
  prepareDocumentSignature,
  SIGNING_NAMESPACE,
  BASE_PROFILE,
} from './vendor/mdoc-signing/base.mjs';
import { prepareHolderAuthentication } from './vendor/mdoc-signing/holder-auth.mjs';
import { createVerifier } from './sdk/index.mjs';
import { runFoundationDemo } from './foundation-demo.mjs';
import {
  issuerIdentity,
  openIDIssuerFixture,
  personalMdocFixture,
  presentationFixture,
  uncheckedCredentialStatus,
  walletIdentity,
} from './status-list-fixtures.mjs';

const ISSUER = 'https://issuer.example';
// URIs that no default rule may admit for `issuer`, each close to an accepted one.
const refusedURIs = (issuer) => [
  'https://attacker.example/status/2',
  issuer + '.attacker.example/status/2',
  issuer + '@attacker.example/status/2',
  issuer + '/status/0',
  issuer + '/status/01',
  issuer + '/status/-1',
  issuer + '/status/+2',
  issuer + '/status/2.0',
  issuer + '/status/1e3',
  issuer + '/status/',
  issuer + '/status/2/',
  issuer + '/status/2?holder=1',
  issuer + '/status/2#fragment',
  issuer + '/status/%32',
  issuer + '/status/2/../3',
  issuer + '/status/9007199254740992',
  issuer + '/status/' + '9'.repeat(400),
  issuer + '/status/2\n',
  issuer + '//status/2',
  issuer + '/other/2',
];

test('an issuer names its first list and, by default, only /status/<n> under its own identifier', () => {
  const policy = { issuer: ISSUER, statusURI: ISSUER + '/status/1' };
  for (const n of ['1', '2', '10', '9007199254740991'])
    assert.equal(statusURIAllowed(ISSUER + '/status/' + n, policy), true, n);
  for (const uri of [...refusedURIs(ISSUER), undefined, null, 2, {}, [ISSUER + '/status/2']])
    assert.equal(statusURIAllowed(uri, policy), false, String(uri).slice(0, 80));
  // A custom first list has no further lists without a rule.
  const custom = { issuer: ISSUER, statusURI: 'https://status.example/lists/a' };
  assert.equal(statusURIAllowed('https://status.example/lists/a', custom), true);
  for (const uri of [ISSUER + '/status/1', ISSUER + '/status/2', 'https://status.example/lists/b'])
    assert.equal(statusURIAllowed(uri, custom), false, uri);
  // A supplied rule decides every URI but the first, and only Boolean true admits one.
  const asked = [],
    ruled = (answer) => ({
      ...policy,
      acceptStatusURI: (uri) => {
        asked.push(uri);
        return answer;
      },
    });
  assert.equal(statusURIAllowed(ISSUER + '/status/1', ruled(false)), true);
  assert.deepEqual(asked, []);
  assert.equal(statusURIAllowed(ISSUER + '/status/2', ruled(false)), false);
  assert.equal(statusURIAllowed(ISSUER + '/status/2', ruled('yes')), false);
  assert.equal(statusURIAllowed('https://status.example/lists/b', ruled(true)), true);
  assert.equal(asked.length, 3);
});

test('a further list has a retrieval address only by rule or at its own URI', () => {
  const first = ISSUER + '/status/1',
    second = ISSUER + '/status/2',
    separate = { statusURI: first, statusEndpoint: 'https://cdn.example/a' };
  assert.equal(statusListEndpoint(first, separate), 'https://cdn.example/a');
  assert.equal(statusListEndpoint(second, separate), undefined);
  assert.equal(
    statusListEndpoint(second, {
      ...separate,
      statusEndpointFor: (uri) => 'https://cdn.example/' + uri.at(-1),
    }),
    'https://cdn.example/2',
  );
  assert.equal(statusListEndpoint(second, { statusURI: first, statusEndpoint: first }), second);
});

test('tokens, revocation and reassignment refuse a list the issuer does not have', () => {
  const journal = new Journal(),
    { privateKey, publicKey, certificate } = issuerIdentity(),
    uri = ISSUER + '/status/1',
    other = ISSUER + '/status/2',
    list = new StatusList({ journal, uri, privateKey, certificate, size: 1024 });
  try {
    const { idx } = list.allocate().status_list,
      free = (idx + 1) % 8192;
    // A row stored under another URI does not make it a list of this issuer.
    journal.put('status-list', other, { bytes: Buffer.alloc(1024), used: [idx] });
    for (const attempt of [
      () => list.token(other),
      () => list.revoke(idx, other),
      () => list.reassign({ uri, idx }, { uri: other, idx: free }),
      () => list.reassign({ uri: other, idx }, { uri, idx: free }),
    ])
      assert.throws(attempt, { code: 'STATUS_LIST_UNKNOWN' });
    assert.deepEqual(journal.get('status-list', uri).value.used, [idx]);
    assert.equal(journal.get('status-list', other).revision, 0);
    list.reassign({ uri, idx }, { uri, idx: free });
    assert.deepEqual(journal.get('status-list', uri).value.used, [free]);
    assert.throws(() => list.revoke(idx), { code: 'STATUS_INDEX' });
    list.revoke(free, uri);
    const status = (index) =>
      verifyStatusList(list.token(uri), { publicKey, uri, index }).status;
    assert.equal(status(free), 'REVOKED');
    assert.equal(status(idx), 'GOOD');
  } finally {
    journal.close();
  }
});

// The result of the verifier for a presentation with that status.
async function presented(change) {
  const f = openIDIssuerFixture({ issuer: ISSUER }),
    v = presentationFixture(f);
  if (change) uncheckedCredentialStatus(f, change);
  try {
    await v.present['dc+sd-jwt'](f.issue(v.configuration['dc+sd-jwt']));
    return 'PRESENTED';
  } catch (error) {
    return error.code ?? error.message;
  } finally {
    f.journal.close();
  }
}
// One loopback issuer whose credentials name `statusURI`. Every status request is recorded.
async function walletExchange(statusURI, walletOptions = {}, change) {
  let handler;
  const requests = [],
    server = createServer((req, res) => {
      if (!req.url.includes('/status/') && !req.url.includes('/lists/')) return handler(req, res);
      requests.push(req.url);
      const body = Buffer.from(f.issuer.status.token());
      res.writeHead(200, { 'content-type': 'application/statuslist+jwt' });
      res.end(body);
    });
  await listenLoopback(server);
  const url = 'http://127.0.0.1:' + server.address().port,
    uri = statusURI(url),
    validURI = isStatusListURI(uri),
    f = openIDIssuerFixture({ issuer: url, ...(validURI ? { statusURI: uri } : {}) });
  if (!validURI)
    uncheckedCredentialStatus(f, ({ status_list }) => ({ status_list: { ...status_list, uri } }));
  else if (change) uncheckedCredentialStatus(f, change);
  handler = createProtocolHandler({ issuer: f.issuer });
  const holder = c.generate('ml-dsa-65'),
    wallet = new OpenIDWallet({
      issuer: url,
      clientID: 'https://wallet.example',
      clientKey: f.wallet.client.privateKey,
      dpopKey: f.wallet.dpop.privateKey,
      holderKey: holder.privateKey,
      issuerCertificate: f.identity.certificate,
      issuerRoots: f.identity.roots,
      mdocCertificateProfile: MDOC_SIGNING_PQ_CERTIFICATE_PROFILE,
      allowLoopback: true,
      ...Object.fromEntries(
        Object.entries(walletOptions).map(([name, value]) => [name, value(url)]),
      ),
    });
  try {
    let outcome = 'ACCEPTED';
    try {
      await wallet.preAuthorized(
        f.issuer.offer({
          configurationID: CONFIG_ID,
          claims: { qualification: 'SYNTHETIC' },
          subjectID: 'synthetic-subject',
          preAuthorized: true,
        }),
        { configurationID: CONFIG_ID },
      );
    } catch (error) {
      outcome = error.code ?? error.message;
    }
    return { outcome, requests };
  } finally {
    await new Promise((resolve) => server.close(resolve));
    f.journal.close();
  }
}

test('the wallet fetches a further list at its own URI and requests nothing for a refused one', async () => {
  assert.deepEqual(await walletExchange((url) => url + '/status/2'), {
    outcome: 'ACCEPTED',
    requests: ['/status/2'],
  });
  for (const uri of refusedURIs('ISSUER'))
    assert.deepEqual(
      await walletExchange((url) => uri.replace('ISSUER', url)),
      { outcome: 'CREDENTIAL_STATUS_URI', requests: [] },
      uri.slice(0, 80),
    );
});

test('a status without its uri or idx is refused and is not the absence of a status', async () => {
  const change = (member) => (status) => {
    const { [member]: removed, ...rest } = status.status_list;
    return { status_list: rest };
  };
  for (const [member, wallet, verifier] of [
    ['uri', 'CREDENTIAL_STATUS_URI', 'CREDENTIAL_STATUS'],
    ['idx', 'STATUS_LIST_CONTEXT', 'STATUS_LIST_CONTEXT'],
  ]) {
    assert.equal(await presented(), 'PRESENTED');
    assert.equal((await walletExchange((url) => url + '/status/1', {}, change(member))).outcome, wallet);
    assert.equal(await presented(change(member)), verifier);
  }
});

test('a wallet with a separate endpoint needs an endpoint rule for a further list', async () => {
  const second = () => 'https://status.example/lists/2',
    separate = {
      statusURI: () => 'https://status.example/lists/1',
      statusEndpoint: (url) => url + '/lists/1',
    },
    accept = { acceptStatusURI: () => (uri) => uri === second() };
  assert.deepEqual(await walletExchange(second, separate), {
    outcome: 'CREDENTIAL_STATUS_URI',
    requests: [],
  });
  assert.deepEqual(await walletExchange(second, { ...separate, ...accept }), {
    outcome: 'STATUS_LIST_ENDPOINT',
    requests: [],
  });
  assert.deepEqual(
    await walletExchange(second, {
      ...separate,
      ...accept,
      statusEndpointFor: (url) => (uri) => url + '/lists/' + uri.at(-1),
    }),
    { outcome: 'ACCEPTED', requests: ['/lists/2'] },
  );
});

for (const transport of ['dc+sd-jwt', 'mso_mdoc', 'annex-c'])
  test(`${transport}: the verifier admits a further list and never asks for a refused one`, async () => {
    const refusal = transport === 'annex-c' ? 'ANNEX_C_ISSUER_STATUS' : 'CREDENTIAL_STATUS',
      run = async (statusURI, entry) => {
        const validURI = isStatusListURI(statusURI),
          f = openIDIssuerFixture({ issuer: ISSUER, ...(validURI ? { statusURI } : {}) }),
          asked = [],
          v = presentationFixture(f, {
            fetchStatus: async (uri) => {
              asked.push(uri);
              return f.issuer.status.token(uri);
            },
            ...entry?.(f),
          });
        if (!validURI)
          uncheckedCredentialStatus(f, ({ status_list }) => ({
            status_list: { ...status_list, uri: statusURI },
          }));
        try {
          const issued = f.issue(v.configuration[transport]);
          try {
            await v.present[transport](issued);
            return { outcome: 'PRESENTED', asked };
          } catch (error) {
            return { outcome: error.code ?? error.message, asked };
          }
        } finally {
          f.journal.close();
        }
      };
    const second = ISSUER + '/status/2',
      custom = 'https://status.example/lists/2';
    assert.deepEqual(await run(second), { outcome: 'PRESENTED', asked: [second] });
    for (const uri of refusedURIs(ISSUER))
      assert.deepEqual(await run(uri), { outcome: refusal, asked: [] }, uri.slice(0, 80));
    assert.deepEqual(await run(custom), { outcome: refusal, asked: [] });
    assert.deepEqual(await run(custom, () => ({ acceptStatusURI: (uri) => uri === custom })), {
      outcome: 'PRESENTED',
      asked: [custom],
    });
    // A callback that ignores the requested URI still serves the first list only.
    const firstListOnly = ({ journal, identity }) => {
      const list = new StatusList({
        journal,
        uri: ISSUER + '/status/1',
        privateKey: identity.privateKey,
        certificate: identity.certificate,
      });
      return { fetchStatus: async () => list.token() };
    };
    assert.equal((await run(ISSUER + '/status/1', firstListOnly)).outcome, 'PRESENTED');
    assert.equal((await run(second, firstListOnly)).outcome, 'STATUS_LIST_CONTEXT');
  });

test('the personal mdoc verifier takes the list its relying party selected', () => {
  const second = ISSUER + '/status/2',
    f = personalMdocFixture({ issuer: ISSUER, statusURI: second });
  try {
    const issued = f.grant()(),
      token = f.issuer.status.token(second),
      firstToken = new StatusList({
        journal: new Journal(),
        uri: ISSUER + '/status/1',
        privateKey: f.identity.privateKey,
        certificate: f.identity.certificate,
      }).token(),
      verify = (statusURI, statusToken) =>
        verifyPersonalMdoc(c.unb64u(issued.credential), {
          ...f.trust(issued),
          statusURI,
          statusToken,
          knowledgeTime: c.now(),
        });
    assert.equal(verify(second, token).statusAssessment.overall, 'VALID');
    assert.throws(() => verify(ISSUER + '/status/1', firstToken), {
      code: 'PERSONAL_MDOC_STATUS',
    });
    assert.throws(() => verify(ISSUER + '/status/3', token), { code: 'PERSONAL_MDOC_STATUS' });
    assert.throws(() => verify(second, firstToken), { code: 'STATUS_LIST_CONTEXT' });
  } finally {
    f.close();
  }
});

test('the SDK verifies a package whose credential names a further list', async (t) => {
  // A fixed clock one day before the tier A classical signature deadline (S2).
  t.mock.timers.enable({ apis: ['Date'], now: 1_796_083_200_000 });
  const second = ISSUER + '/status/2',
    { bundle, trust } = await runFoundationDemo({ statusURI: second }),
    token = bundle.objects.find((object) => object.type === 'CredentialStatusList').payload,
    named = JSON.parse(Buffer.from(token.toString().split('.')[1], 'base64url')).sub,
    verify = (statusURI) =>
      createVerifier({ format: 'MDOC', trust: { ...trust, statusURI } }).verify(c.dcbor(bundle));
  // The relying party applies its rule to the list the package token names.
  assert.equal(statusURIAllowed(named, { issuer: ISSUER, statusURI: ISSUER + '/status/1' }), true);
  assert.equal(verify(named).overall, 'VALID');
  const refused = verify(ISSUER + '/status/1');
  assert.equal(refused.overall, 'INVALID');
  assert.equal(refused.reason, 'PERSONAL_MDOC_STATUS');
});

test('the signing-document entry and its resolver take the selected list only', (t) => {
  // The token, the credential and the evaluation use one time.
  t.mock.timers.enable({ apis: ['Date'], now: Math.floor(Date.now() / 1000) * 1000 });
  const second = ISSUER + '/status/2',
    journal = new Journal(),
    issuer = issuerIdentity(),
    list = (uri) =>
      new StatusList({
        journal,
        uri,
        privateKey: issuer.privateKey,
        certificate: issuer.certificate,
      }),
    holder = c.generate('ml-dsa-65'),
    documentKey = c.generate('ml-dsa-65'),
    documentSPKI = c.spki(documentKey.publicKey),
    at = c.now(),
    credential = issueIssuerSigned({
      namespaces: {
        [SIGNING_NAMESPACE]: {
          subject_id: Buffer.alloc(32, 3),
          credential_id: Buffer.alloc(32, 4),
          issuer: ISSUER,
          signing_key: documentSPKI,
          signing_key_id: createHash('sha512').update(documentSPKI).digest(),
          document_key_mode: 'INDEPENDENT_PQ',
          allowed_purposes: ['DOCUMENT_SIGN'],
          profile_id: BASE_PROFILE,
          status: { status_list: { uri: second, idx: 7 } },
        },
      },
      holderJWK: publicJWK(holder.publicKey),
      certificate: issuer.certificate,
      privateKey: issuer.privateKey,
      signed: at,
      validFrom: at,
      validUntil: at + 3600,
    }),
    document = Buffer.from('Synthetic document\n'),
    prepared = prepareDocumentSignature(document, {
      credential,
      publicKey: documentKey.publicKey,
      credentialCheck: 'NOT_CHECKED',
    }),
    sessionTranscript = Buffer.from(
      JSON.parse(
        readFileSync(
          new URL('../spec/external/mdoc-signing/vectors/holder-auth.json', import.meta.url),
        ),
      ).base.sessionTranscript,
      'hex',
    ),
    proof = prepareHolderAuthentication(sessionTranscript, {
      holderPublicKey: holder.publicKey,
      profileID: BASE_PROFILE,
      credentialCheck: 'NOT_CHECKED',
    }),
    input = {
      document,
      signature: prepared.finish(sign(null, prepared.tbs, documentKey.privateKey)),
      credential,
      deviceSigned: proof.finish(sign(null, proof.tbs, holder.privateKey)),
      sessionTranscript,
      certificate: issuer.certificate,
      trustAnchorCertificate: issuer.roots[0].raw,
      stateTime: at,
      knowledgeTime: at,
      authorizeIssuer: () => ({ overall: 'VALID' }),
      profileID: BASE_PROFILE,
      documentKeyMode: 'INDEPENDENT_PQ',
    },
    token = list(second).token(),
    evaluate = (statusURI, statusEvidence = token) => {
      const { overall, reason } = evaluateMdocSigningDocument({
        ...input,
        statusURI,
        statusEvidence,
      });
      return reason ? { overall, reason } : { overall };
    },
    resolve = (statusURI, evidence = token) =>
      createMdocStatusResolver({ issuerKey: issuer.publicKey, statusURI })({
        reference: { uri: second, idx: 7 },
        evidence,
        stateTime: at,
        knowledgeTime: at,
        statusAlgorithm: 'ML-DSA-65',
        certificate: new X509Certificate(issuer.certificate).raw,
      });
  try {
    const first = ISSUER + '/status/1';
    assert.equal(evaluate(second).overall, 'VALID');
    assert.equal(evaluate(first).overall, 'INVALID');
    assert.equal(evaluate(second, list(first).token()).overall, 'INVALID');
    assert.equal(resolve(second).status, 'GOOD');
    assert.equal(resolve(first).reason, 'MDOC_STATUS_REFERENCE');
    assert.equal(resolve(second, list(first).token()).status, 'INVALID');
  } finally {
    journal.close();
  }
});
