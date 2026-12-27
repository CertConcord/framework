import test from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { b64u, generate } from './core.mjs';
import { signJWS } from './jose.mjs';
import { verifyMdocStatusList } from './mdoc.mjs';
import { verifyPqMdocStatusList } from './mdoc-signing-pq.mjs';
import { verifyStatusList } from './openid.mjs';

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
      for (const [state, [claims, expected]] of Object.entries(states))
        assert.equal(
          outcome(read(token({ ...claims, ttl }), 0)),
          mdoc ? refusal : expected,
          `${ttl}, ${state}`,
        );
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
