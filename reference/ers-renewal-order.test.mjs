import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as c from './core.mjs';
import * as p from './pki.mjs';
import * as a from './archive.mjs';
import { Journal } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';

// Hash renewal has two readings: RFC 4998 section 5.2 step 4, which Bouncy Castle 1.87 ERSUtil
// follows, hashes H(data) then H(S), and RFC 6283 section 4.2.2 item 6 sorts the two digests.
// Verification accepts either reading in DER and XML and reports a data-then-chain match. DER
// renewal generates H(data) then H(S); XMLERS renewal sorts. Paired records differ only in order.
const epoch = 1798000000;
const policyOID = '2.25.420261217';
const hashes = { [p.OID.sha256]: c.sha256, [p.OID.sha512]: c.sha512 };

function tsaFixture() {
  const root = c.generate('ml-dsa-87'),
    key = c.generate('ml-dsa-65'),
    journal = new Journal(),
    certificate = p.issueCertificate(
      {
        publicKey: key.publicKey,
        issuer: p.name('Synthetic renewal order root'),
        subject: p.name('Synthetic renewal order TSA'),
        serial: 3,
        profileID: 'CERTCONCORD-TSA-v1',
        notBefore: epoch - 60,
        notAfter: epoch + 86400,
      },
      root.privateKey,
    ),
    authority = new a.TimestampAuthority({
      certificate,
      privateKey: key.privateKey,
      policy: policyOID,
      journal,
      clock: () => epoch,
    });
  const trust = { certificate, issuerKey: root.publicKey, policy: policyOID };
  return {
    journal,
    authority,
    trust: { ...trust, at: epoch + 300, maxFutureSkew: 0 },
    policy: {
      at: epoch + 300,
      dataValidUntil: epoch + 5000,
      hashValidUntil: { [p.OID.sha256]: epoch + 5000, [p.OID.sha512]: epoch + 5000 },
      resolveTimestamp: () => ({
        ...trust,
        validUntil: epoch + 5000,
        status: () => ({ overall: 'VALID', reason: 'SYNTHETIC_STATUS' }),
      }),
    },
    tsa: async (imprint, hashOID) =>
      a.tokenFromResponse(
        authority.issue(a.timestampRequest(imprint, { hashOID, policy: policyOID }).der),
      ),
  };
}

// A hash renewal built from the reference primitives: H(H(data) || H(S)) unless `pair` gives
// the two digests in another order. `sibling` adds a reduced-tree level holding the renewed
// value and that sibling, hashed sorted unless `unsortedLevel` lists it as written.
async function renewDataThenChain(
  raw,
  data,
  { tsa, hashOID = p.OID.sha512, pair, sibling, unsortedLevel = false },
) {
  const h = hashes[hashOID],
    [, algorithms, sequence] = c.parseDER(raw).children,
    chains = sequence.children.map((n) => n.raw);
  let imprint = h(Buffer.concat(pair ?? [h(data), h(c.seq(...chains))]));
  let tree = Buffer.alloc(0);
  if (sibling) {
    tree = c.der(0xa2, c.seq(c.octet(imprint), c.octet(sibling)));
    const level = [imprint, sibling];
    imprint = h(Buffer.concat(unsortedLevel ? level : level.sort(Buffer.compare)));
  }
  const token = await tsa(imprint, hashOID);
  chains.push(c.seq(c.seq(c.der(0xa0, c.parseDER(p.algID(hashOID)).value), tree, token)));
  const oids = algorithms.children.map((n) => c.oidText(n.children[0]));
  return c.seq(
    c.integer(1),
    c.seq(...[...new Set([...oids, hashOID])].map((oid) => p.algID(oid))),
    c.seq(...chains),
  );
}

// An initial record whose data hash sorts after the sequence hash, so the readings differ.
async function distinctInitial(f, hashOID = p.OID.sha512) {
  const h = hashes[hashOID];
  for (let n = 0; ; n++) {
    const data = Buffer.from('Synthetic preserved package for renewal order ' + n);
    const raw = await a.createERS(data, { tsa: f.tsa, hashOID });
    const chains = c.parseDER(raw).children[2].children.map((x) => x.raw);
    if (Buffer.compare(h(data), h(c.seq(...chains))) > 0) return { data, raw };
  }
}

const outcome = (action) => {
  try {
    return { overall: 'VALID', result: action() };
  } catch (error) {
    return verificationOutcome(error);
  }
};

test('ERS hash renewal in data-then-chain order verifies and reports its reading', async () => {
  const f = tsaFixture();
  try {
    for (const hashOID of [p.OID.sha256, p.OID.sha512]) {
      const { data, raw } = await distinctInitial(f, hashOID);
      const renewed = await renewDataThenChain(raw, data, { tsa: f.tsa, hashOID });
      const result = a.verifyERS(renewed, data, f.trust);
      assert.equal(result.chains, 2);
      assert.deepEqual(result.renewalOrders, ['data-then-chain']);
      const preserved = a.verifyERSPreservation(renewed, data, f.policy);
      assert.equal(preserved.preservation, 'VALID');
      assert.deepEqual(preserved.renewalOrders, ['data-then-chain']);
      assert.equal(
        outcome(() => a.verifyERS(renewed, Buffer.from('substituted'), f.trust)).overall,
        'INVALID',
      );
    }
  } finally {
    f.journal.close();
  }
});

test('ERS hash renewal generates H(data) then H(S); a sorted renewal keeps its result shape', async () => {
  const f = tsaFixture();
  try {
    const { data, raw } = await distinctInitial(f);
    const chains = c.parseDER(raw).children[2].children.map((x) => x.raw);
    const pair = [c.sha512(data), c.sha512(c.seq(...chains))];
    const imprints = [];
    const generated = await a.renewERS(raw, data, {
      hashRenewal: true,
      tsa: (imprint, hashOID) => (imprints.push(imprint), f.tsa(imprint, hashOID)),
    });
    assert.deepEqual(imprints, [c.sha512(Buffer.concat(pair))]);
    assert.notDeepEqual(imprints[0], c.sha512(Buffer.concat([...pair].sort(Buffer.compare))));
    assert.deepEqual(a.verifyERS(generated, data, f.trust).renewalOrders, ['data-then-chain']);
    const renewed = await renewDataThenChain(raw, data, {
      tsa: f.tsa,
      pair: [...pair].sort(Buffer.compare),
    });
    const result = a.verifyERS(renewed, data, f.trust);
    assert.deepEqual(Object.keys(result), ['chains', 'poeUpperBound', 'integrity', 'preservation']);
    assert.equal(
      Object.hasOwn(a.verifyERSPreservation(renewed, data, f.policy), 'renewalOrders'),
      false,
    );
  } finally {
    f.journal.close();
  }
});

test('ERS reports each hash renewal reading in chain order', async () => {
  const f = tsaFixture();
  try {
    const { data, raw } = await distinctInitial(f);
    const chains = c.parseDER(raw).children[2].children.map((x) => x.raw);
    const pair = [c.sha512(data), c.sha512(c.seq(...chains))].sort(Buffer.compare);
    let record = await renewDataThenChain(raw, data, { tsa: f.tsa, pair });
    for (let n = 0; ; n++) {
      const chains = c.parseDER(record).children[2].children.map((x) => x.raw);
      if (Buffer.compare(c.sha512(data), c.sha512(c.seq(...chains))) > 0) break;
      assert.ok(n < 64, 'no distinct sequence hash');
      record = await a.renewERS(record, data, { tsa: f.tsa });
    }
    record = await a.renewERS(record, data, { tsa: f.tsa, hashRenewal: true });
    assert.deepEqual(a.verifyERS(record, data, f.trust).renewalOrders, [
      'sorted',
      'data-then-chain',
    ]);
  } finally {
    f.journal.close();
  }
});

// In a batch, the renewal reading applies only to the renewed leaf value H(pair). The reduced
// tree above it keeps RFC 4998 section 4.2: each level is hashed in ascending byte order.
test('ERS hash renewal readings under a reduced hash tree', async () => {
  const f = tsaFixture();
  try {
    const { data, raw } = await distinctInitial(f);
    const chains = c.parseDER(raw).children[2].children.map((x) => x.raw);
    const pair = [c.sha512(data), c.sha512(c.seq(...chains))];
    // A zero sibling sorts before every leaf, so an unsorted level differs from a sorted one.
    const sibling = Buffer.alloc(64);
    const record = (options) => renewDataThenChain(raw, data, { tsa: f.tsa, sibling, ...options });
    assert.deepEqual(a.verifyERS(await record({}), data, f.trust).renewalOrders, [
      'data-then-chain',
    ]);
    const sorted = await record({ pair: [...pair].sort(Buffer.compare) });
    assert.equal(Object.hasOwn(a.verifyERS(sorted, data, f.trust), 'renewalOrders'), false);
    for (const options of [
      { unsortedLevel: true },
      { pair: [...pair].sort(Buffer.compare), unsortedLevel: true },
    ]) {
      const unsorted = await record(options);
      assert.ok(Buffer.isBuffer(unsorted));
      assert.equal(outcome(() => a.verifyERS(unsorted, data, f.trust)).overall, 'INVALID');
    }
  } finally {
    f.journal.close();
  }
});

test('ERS hash renewal over any other pair stays invalid', async () => {
  const f = tsaFixture();
  try {
    const { data, raw } = await distinctInitial(f);
    const chains = c.parseDER(raw).children[2].children.map((x) => x.raw);
    for (const pair of [
      // The preceding chains without the outer SEQUENCE framing, in both orders.
      [c.sha512(data), c.sha512(Buffer.concat(chains))],
      [c.sha512(Buffer.concat(chains)), c.sha512(data)],
      [c.sha512(data), c.sha512(data)],
    ]) {
      const renewed = await renewDataThenChain(raw, data, { tsa: f.tsa, pair });
      assert.equal(outcome(() => a.verifyERS(renewed, data, f.trust)).overall, 'INVALID');
      assert.equal(
        outcome(() => a.verifyERSPreservation(renewed, data, f.policy)).overall,
        'INVALID',
      );
    }
  } finally {
    f.journal.close();
  }
});

// A Bouncy Castle style single-object ArchiveTimeStamp has no digestAlgorithm [0], and a
// certReq=false token carries no certificate. The hash algorithm comes from the token's TSTInfo;
// the relying party's TSA certificate is the only signer certificate.
async function certlessRecord(f, data) {
  const imprint = c.sha512(data);
  const request = a.timestampRequest(imprint, { policy: policyOID, certReq: false });
  const token = a.tokenFromResponse(f.authority.issue(request.der));
  return {
    token,
    record: c.seq(c.integer(1), c.seq(p.algID(p.OID.sha512)), c.seq(c.seq(c.seq(token)))),
  };
}

test('ERS single-object record with a certReq=false token verifies under the TSA certificate', async () => {
  const f = tsaFixture();
  try {
    const data = Buffer.from('Synthetic preserved package without a token certificate');
    const { token, record } = await certlessRecord(f, data);
    const sd = c.parseDER(token).children[1].children[0].children;
    assert.equal(sd.length, 4);
    assert.equal(
      sd.some((n) => n.tag === 0xa0),
      false,
    );
    const result = a.verifyERS(record, data, f.trust);
    assert.equal(result.integrity, 'VALID');
    assert.equal(a.verifyERSPreservation(record, data, f.policy).preservation, 'VALID');
    assert.equal(
      outcome(() => a.verifyERS(record, Buffer.from('substituted'), f.trust)).overall,
      'INVALID',
    );
    // A changed signature is still refused by the one full token verification.
    const forged = Buffer.from(record);
    forged[forged.length - 1] ^= 1;
    assert.equal(outcome(() => a.verifyERS(forged, data, f.trust)).overall, 'INVALID');
  } finally {
    f.journal.close();
  }
});

test('ERS certReq=false token stays invalid without a configured TSA certificate', async () => {
  const f = tsaFixture();
  try {
    const data = Buffer.from('Synthetic preserved package without a token certificate');
    const { record } = await certlessRecord(f, data);
    const { certificate, ...withoutCertificate } = f.trust;
    assert.ok(certificate);
    assert.equal(outcome(() => a.verifyERS(record, data, withoutCertificate)).overall, 'INVALID');
  } finally {
    f.journal.close();
  }
});

// renewXMLERS hash renewal with only the pair order changed: the HashTree lists H(data) then
// H(sequence) and the token covers H(H(data) || H(sequence)). The sorted record supplies the
// two digests and the bytes around them.
async function xmlRenewals(f) {
  for (let n = 0; ; n++) {
    const data = Buffer.from('Synthetic XML preserved package for renewal order ' + n);
    const xml = await a.createXMLERS(data, { tsa: f.tsa });
    const sorted = await a.renewXMLERS(xml, data, { tsa: f.tsa, hashRenewal: true });
    const digests = [...sorted.matchAll(/<DigestValue>([^<]+)<\/DigestValue>/g)].map((m) => m[1]);
    const dataHash = c.sha512(data).toString('base64');
    assert.equal(digests.length, 2);
    assert.ok(digests.includes(dataHash));
    if (digests[0] === dataHash) continue;
    const pair = [dataHash, digests[0]];
    const swap = async (listed, hashed) => {
      const imprint = c.sha512(Buffer.concat(hashed.map((v) => Buffer.from(v, 'base64'))));
      const token = (await f.tsa(imprint, p.OID.sha512)).toString('base64');
      const tokens = [...sorted.matchAll(/<TimeStampToken Type="RFC3161">([^<]+)</g)];
      assert.equal(tokens.length, 2);
      return sorted
        .replace(
          digests.map((v) => `<DigestValue>${v}</DigestValue>`).join(''),
          listed.map((v) => `<DigestValue>${v}</DigestValue>`).join(''),
        )
        .replace(tokens[1][1], token);
    };
    return {
      data,
      sorted,
      bc: await swap(pair, pair),
      listedOnly: await swap(pair, digests),
      hashedOnly: await swap(digests, pair),
    };
  }
}

test('XMLERS hash renewal in data-then-chain order verifies and reports its reading', async () => {
  const f = tsaFixture();
  try {
    const { data, sorted, bc, listedOnly, hashedOnly } = await xmlRenewals(f);
    const result = a.verifyXMLERS(bc, data, f.trust);
    assert.equal(result.chains, 2);
    assert.deepEqual(result.renewalOrders, ['data-then-chain']);
    const preserved = a.verifyXMLERSPreservation(bc, data, f.policy);
    assert.equal(preserved.preservation, 'VALID');
    assert.deepEqual(preserved.renewalOrders, ['data-then-chain']);
    assert.equal(Object.hasOwn(a.verifyXMLERS(sorted, data, f.trust), 'renewalOrders'), false);
    // The HashTree listing and the token imprint must follow the same reading.
    for (const xml of [listedOnly, hashedOnly])
      assert.equal(outcome(() => a.verifyXMLERS(xml, data, f.trust)).overall, 'INVALID');
    assert.equal(outcome(() => a.verifyXMLERS(bc, c.random(50), f.trust)).overall, 'INVALID');
  } finally {
    f.journal.close();
  }
});

// Fixed public records: one sorted and one data-then-chain hash renewal of the same initial
// record, under one synthetic ML-DSA-65 TSA.
const vectors = JSON.parse(
  readFileSync(new URL('./vectors/ers-renewal-order.json', import.meta.url)),
);
const bytes = (item) => {
  const value = Buffer.from(item.der, 'base64');
  assert.equal(value.length, item.bytes);
  assert.equal(c.sha256(value).toString('hex'), item.sha256);
  return value;
};
for (const entry of vectors.cases)
  test(`ERS renewal order vector ${entry.id}: ${entry.description}`, () => {
    const t = vectors.timeline,
      data = bytes(vectors.data),
      trust = {
        certificate: bytes(vectors.certificate),
        issuerKey: c.publicFromDER(bytes(vectors.issuerSPKI)),
        policy: vectors.policy,
      };
    const record = bytes(entry.record);
    const policy = {
      at: t.evaluation,
      dataValidUntil: t.dataValidUntil,
      hashValidUntil: { [p.OID.sha512]: t.dataValidUntil },
      resolveTimestamp: () => ({
        ...trust,
        validUntil: t.tsaValidUntil,
        status: () => ({ overall: 'VALID', reason: 'SYNTHETIC_STATUS' }),
      }),
    };
    const integrity = outcome(() =>
      a.verifyERS(record, data, { ...trust, at: t.evaluation, maxFutureSkew: 0 }),
    );
    const preservation = outcome(() => a.verifyERSPreservation(record, data, policy));
    for (const actual of [integrity, preservation]) {
      assert.equal(actual.overall, entry.expected.overall, JSON.stringify(actual));
      assert.deepEqual(actual.result.renewalOrders, entry.expected.renewalOrders);
    }
    assert.equal(preservation.result.preservation, 'VALID');
  });
