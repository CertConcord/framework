import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { b64u, generate } from './core.mjs';
import { signJWS } from './jose.mjs';
import { verifyMdocStatusList } from './mdoc.mjs';
import { verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { verifyStatusList } from './openid.mjs';
import { requireGoodStatus } from './status-result.mjs';
import { classicalFixtureKey } from './classical-fixtures.mjs';

// The ttl of a status token is optional; when it is there it is a positive JSON number. The two
// mdoc entries also require it, as an integer of at most 300, and keep their own code.
const uri = 'https://synthetic.example/status/1',
  at = 1_800_000_000,
  { publicKey, privateKey } = generate('ml-dsa-65'),
  lists = [0, 1].map((bit) => b64u(deflateSync(Buffer.alloc(1024, bit)))),
  token = ({ revoked = false, ...claims }) =>
    signJWS(
      {
        iss: uri,
        sub: uri,
        iat: at - 10,
        exp: at + 200,
        status_list: { bits: 1, lst: lists[Number(revoked)] },
        ...claims,
      },
      privateKey,
      { typ: 'statuslist+jwt' },
    ),
  entries = {
    'OpenID status list': (evidence, index) =>
      verifyStatusList(evidence, { publicKey, uri, index, at }),
    'mdoc status list': (evidence, index) =>
      verifyMdocStatusList(evidence, {
        publicKey,
        uri,
        index,
        at,
        evaluateStatusList: verifyStatusList,
      }),
    'PQ mdoc status list': (evidence, index) =>
      verifyPqMdocStatusList(evidence, { publicKey, uri, index, at }),
  },
  states = {
    good: [{}, 'VALID/undefined'],
    revoked: [{ revoked: true }, 'INVALID/STATUS_LIST_REVOKED'],
    'issued ahead of the clock': [
      { iat: at + 5, exp: at + 200 },
      'INDETERMINATE/STATUS_LIST_NOT_YET_KNOWN',
    ],
    'usable ahead of the clock': [{ nbf: at + 5 }, 'INDETERMINATE/STATUS_LIST_NOT_YET_KNOWN'],
  };
const outcome = ({ overall, reason }) => `${overall}/${reason}`;

for (const [name, read] of Object.entries(entries)) {
  const mdoc = name !== 'OpenID status list',
    refusal = mdoc ? 'INVALID/MDOC_STATUS_TTL' : 'INVALID/STATUS_LIST_TTL';
  test(`${name}: a ttl that is not a positive number is refused in every state`, () => {
    for (const ttl of [0, -1, -0.5, '300', null, true, [300], {}])
      for (const [state, [claims]] of Object.entries(states))
        assert.equal(
          outcome(read(token({ ...claims, ttl }), 0)),
          refusal,
          `${JSON.stringify(ttl)}, ${state}`,
        );
  });

  test(`${name}: a ttl that is absent or no integer`, () => {
    for (const ttl of [undefined, 1.5, 0.5])
      for (const [state, [claims, expected]] of Object.entries(states)) {
        const result = read(token({ ...claims, ttl }), 0);
        assert.equal(
          outcome(result),
          name === 'PQ mdoc status list'
            ? refusal
            : name === 'mdoc status list' && !claims.revoked
              ? `UNSUPPORTED/MDOC_STATUS_TTL_${ttl === undefined ? 'MISSING' : 'FRACTION'}`
              : expected,
          `${ttl}, ${state}`,
        );
        if (mdoc)
          assert(result.overall !== 'VALID' && result.status !== 'GOOD', `${ttl}, ${state}`);
      }
  });

  test(`${name}: another defect keeps its code beside such a ttl`, () => {
    const changed = { ttl: 0 };
    assert.equal(
      read(token({ ...changed, sub: uri + '/other' }), 0).reason,
      name === 'mdoc status list' ? 'MDOC_STATUS_TTL' : 'STATUS_LIST_CONTEXT',
    );
    assert.equal(
      read(token(changed), 8192).reason,
      name === 'mdoc status list' ? 'MDOC_STATUS_TTL' : 'STATUS_INDEX',
    );
  });
}

for (const type of ['ES256', 'ML-DSA-65']) {
  test(`mdoc selects an integer TTL of at most 300 under ${type}`, () => {
    const key = type === 'ES256' ? classicalFixtureKey('ec') : { publicKey, privateKey },
      claims = {
        iss: uri,
        sub: uri,
        iat: at - 1,
        exp: at + 299,
        ttl: 300,
        status_list: { bits: 1, lst: lists[0] },
      },
      read = (changes) =>
        verifyMdocStatusList(
          signJWS({ ...claims, ...changes }, key.privateKey, { typ: 'statuslist+jwt' }),
          {
            publicKey: key.publicKey,
            uri,
            index: 0,
            at,
            evaluateStatusList: verifyStatusList,
            allowLegacyClassical: type === 'ES256',
          },
        );
    assert.equal(read().overall, 'VALID');
    for (const [ttl, reason] of [
      [undefined, 'MDOC_STATUS_TTL_MISSING'],
      [1.5, 'MDOC_STATUS_TTL_FRACTION'],
      [301, 'MDOC_STATUS_TTL_LIMIT'],
    ]) {
      assert.equal(outcome(read({ ttl })), 'UNSUPPORTED/' + reason);
      assert.equal(outcome(read({ ttl, sub: uri + '/wrong' })), 'INVALID/STATUS_LIST_CONTEXT');
      assert.equal(
        outcome(read({ ttl, status_list: { ...claims.status_list, lst: lists[1] } })),
        'INVALID/STATUS_LIST_REVOKED',
      );
    }
  });
}

test('the PQ mdoc status caller retains the strict form and freshness rules', () => {
  const read = (changes) => entries['PQ mdoc status list'](token({ ttl: 300, ...changes }), 0);
  assert.equal(read().overall, 'VALID');
  assert.equal(outcome(read({ iss: undefined })), 'INVALID/STATUS_LIST_CONTEXT');
  assert.equal(
    outcome(read({ status_list: { bits: 2, lst: lists[0] } })),
    'INVALID/STATUS_LIST_CONTEXT',
  );
  assert.equal(outcome(read({ iat: at + 1 })), 'INDETERMINATE/STATUS_LIST_NOT_YET_KNOWN');
  assert.equal(read({ exp: at + 1, revoked: true }).status, 'REVOKED');
  for (const revoked of [false, true]) assert.equal(read({ exp: at, revoked }).status, 'STALE');
});

test('OpenID and mdoc status list media types accept equivalent spellings', () => {
  const claims = {
    iss: uri, sub: uri, iat: at - 1, exp: at + 299, ttl: 300,
    status_list: { bits: 1, lst: lists[0] },
  };
  for (const name of ['OpenID status list', 'mdoc status list']) {
    const read = (typ, signer = privateKey) => entries[name](signJWS(claims, signer, { typ }), 0);
    for (const typ of ['statuslist+jwt', 'application/statuslist+jwt', 'Application/StatusList+JWT']) {
      assert.equal(read(typ).overall, 'VALID', name + ', ' + typ);
      assert.equal(read(typ, generate('ml-dsa-65').privateKey).reason, 'JWS_SIGNATURE');
    }
    for (const typ of ['text/statuslist+jwt', 'statuslist+jwt;charset=utf-8'])
      assert.equal(read(typ).reason, name === 'mdoc status list' ? 'MDOC_STATUS_TTL' : 'JWS_TYPE');
  }
});

test('mdoc TTL cannot overflow the signed evidence time', () => {
  const max = Number.MAX_SAFE_INTEGER,
    read = (ttl) => verifyMdocStatusList(token({ iat: max - 1, exp: max, ttl }), {
      publicKey, uri, index: 0, at: max - 1, evaluateStatusList: verifyStatusList,
    });
  assert.equal(read(1).overall, 'VALID');
  assert.equal(read(2).reason, 'MDOC_STATUS_TTL');
});

test('mdoc keeps an unsupported status-list form ahead of the TTL rule', () => {
  const read = entries['mdoc status list'];
  assert.equal(read(token({ ttl: 300 }), 0).overall, 'VALID');
  assert.equal(read(token({ iss: undefined, ttl: 300 }), 0).reason, 'STATUS_LIST_ISS_MISSING');
  assert.equal(read(token({ iss: undefined }), 0).reason, 'STATUS_LIST_ISS_MISSING');
});

test('status admission preserves the result reason and class', () => {
  assert.doesNotThrow(() => requireGoodStatus({ status: 'GOOD', overall: 'VALID' }));
  for (const [status, overall, reason] of [
    ['INVALID', 'INVALID', 'BAD_STATUS'],
    ['UNKNOWN', 'INDETERMINATE', 'NO_STATUS'],
    ['UNSUPPORTED', 'UNSUPPORTED', 'STATUS_FORM'],
  ])
    assert.throws(() => requireGoodStatus({ status, overall, reason }),
      { code: reason, overall, dimension: 'status' });
});
