import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { evaluateERSPreservation } from './archive.mjs';
import {
  createAuthorityResolver,
  requireAuthority,
  statusAuthorityQueries,
} from './authority-history.mjs';
import { verifyClassicalCMS } from './classical-cms.mjs';
import { keyID } from './core.mjs';
import { parseCertificate, validateCertificate } from './pki.mjs';
import { evaluateStatus, readControl } from './state.mjs';
import { verificationOutcome } from './verification-result.mjs';

const vector = (name) => JSON.parse(readFileSync(new URL('./vectors/' + name, import.meta.url)));
const fixture = vector('classical-cms-deadline.json');
const original = vector('cades-ec-signer-key-usage.json');
const signer = original.variants.digitalSignature;
const { deadline, knowledgeTime, trustDomainID, tsaPolicy, expiry } = fixture.policy;
const scope = { trustDomainID: Buffer.from(trustDomainID, 'hex') };
const classicalDeadlines = { 'ecdsa-p256': deadline };

function decode({ bytes, sha256, derBase64 }) {
  const value = Buffer.from(derBase64, 'base64');
  assert.equal(value.toString('base64'), derBase64);
  assert.equal(value.length, bytes);
  assert.equal(createHash('sha256').update(value).digest('hex'), sha256);
  return value;
}

function source(name, item) {
  return decode({ ...fixture.originals[name], derBase64: item.derBase64 });
}

const asset = (name) => decode(fixture.assets[name]);
const cms = source('document.p7s', signer.cms);
const certificate = source('signer.der', signer.certificate);
const root = asset('root.der');
const ca = asset('issuer.der');
const statusSigner = asset('status.der');
const timestampSigners = [1, 2, 3].map((i) => asset('tsa-' + i + '.der'));
const anchor = parseCertificate(root);
const issuer = parseCertificate(ca);
assert.deepEqual(anchor.subject, anchor.issuer);
assert.deepEqual(issuer.issuer, anchor.subject);

function checkCertificate(leaf, at, profileID) {
  validateCertificate(root, anchor.publicKey, { at, allowCA: true });
  validateCertificate(ca, anchor.publicKey, { at, allowCA: true });
  const checked = validateCertificate(leaf, issuer.publicKey, { at, profileID });
  assert.deepEqual(checked.issuer, issuer.subject);
  assert(at < checked.notAfter);
}

// The test supplies static appointments. No appointment is inferred from the CMS.
function appointment(leaf, role) {
  return {
    certificate: leaf,
    mode: 'CERTIFICATE',
    roles: [role],
    scopes: [scope],
    knownAt: deadline - 300,
    validFrom: deadline - 300,
    validUntil: knowledgeTime + 7200,
    status: {
      scope: 'AUTHORITY',
      authorityID: keyID(parseCertificate(leaf).publicKey),
      ...scope,
      status: 'GOOD',
      publishedAt: knowledgeTime - 30,
      nextUpdate: knowledgeTime + 1200,
    },
  };
}

const resolve = createAuthorityResolver({
  ...scope,
  authorities: [
    appointment(statusSigner, 'STATUS_AUTHORITY'),
    ...timestampSigners.map((leaf) => appointment(leaf, 'TIMESTAMP_AUTHORITY')),
  ],
});

function trust(row, bounds) {
  return {
    dataValidUntil: expiry,
    hashValidUntil: { '2.16.840.1.101.3.4.2.3': expiry },
    resolveTimestamp(token) {
      const matches = timestampSigners.filter((leaf) => token.includes(leaf));
      assert.equal(matches.length, 1);
      const [leaf] = matches;
      const index = timestampSigners.indexOf(leaf);
      return {
        certificate: leaf,
        issuerKey: issuer.publicKey,
        policy: tsaPolicy,
        validUntil: expiry,
        status(query) {
          assert.deepEqual(query.certificate, leaf);
          assert.equal(query.knowledgeTime, knowledgeTime);
          assert.equal(index, bounds.length);
          const upper = query.stateTime;
          assert.equal(upper, query.genTime + 1);
          bounds.push(upper);
          for (const t of [upper - 2, upper]) checkCertificate(leaf, t, 'CERTCONCORD-TSA-v1');
          const name = row.status[index];
          if (name === null) return { overall: 'INDETERMINATE', reason: 'TSA_STATUS_MISSING' };
          const statement = readControl(asset(name), 'CertificateStatus', statusSigner);
          assert.equal(statement.schemaVersion, 1);
          assert.deepEqual(statement.trustDomainID, scope.trustDomainID);
          assert.deepEqual(statement.certificateID, parseCertificate(leaf).certificateID);
          assert.equal(statement.publishedAt, knowledgeTime - 5);
          checkCertificate(statusSigner, statement.publishedAt, 'CERTCONCORD-EVIDENCE-SIGN-v1');
          requireAuthority(resolve, {
            certificate: leaf, role: 'TIMESTAMP_AUTHORITY', stateTime: upper, knowledgeTime, scope,
          });
          for (const q of statusAuthorityQueries(statusSigner, scope, statement.publishedAt, knowledgeTime))
            requireAuthority(resolve, q);
          const decision = evaluateStatus(statement, {
            scope: 'CERTIFICATE', stateTime: upper, knowledgeTime,
          });
          if (decision.overall === 'VALID') assert.equal(decision.status, 'GOOD');
          return { overall: decision.overall, reason: decision.reason ?? 'SIGNED_GOOD' };
        },
      };
    },
  };
}

assert.deepEqual(fixture.cases.map((x) => x.id), ['before', 'equal', 'after', 'missing', 'revoked', 'changed']);
for (const row of fixture.cases) {
  test('P-256 CMS renewal / ' + row.id, () => {
    const content = source('document.bin', original.fixture.document);
    if (row.flipFirstBit) content[0] ^= 1;
    const record = asset(row.record);
    const expectedBounds = [row.expected.firstUpper, deadline + 31, deadline + 61];
    const bounds = [];
    let result;
    try {
      result = verifyClassicalCMS(cms, {
        content, certificate, at: knowledgeTime, classicalDeadlines,
        evidenceRecord: { record, policy: trust(row, bounds) },
      });
    } catch (error) {
      if (!error.code || error.code === 'ERR_ASSERTION') throw error;
      result = verificationOutcome(error);
      assert.equal(error.code, row.expected.reason);
    }
    assert.equal(result.overall, row.expected.overall);
    assert.deepEqual(bounds, row.flipFirstBit ? [] : expectedBounds);

    // Check preservation of the CMS bytes separately from the detached content and deadline.
    if (row.status[2] === 's3-good.cms') {
      const observed = [];
      const { result: proof } = evaluateERSPreservation(record, cms, {
        ...trust(row, observed), at: knowledgeTime, classicalDeadlines,
      });
      assert.deepEqual(observed, expectedBounds);
      assert.equal(proof.preservation, 'VALID');
      assert.equal(proof.chains, 2);
      assert.equal(proof.timestamps, 3);
      assert.equal(proof.proofOfExistenceUpperBound, row.expected.firstUpper);
      assert.equal(proof.latestRenewalUpperBound, deadline + 61);
      if (!row.flipFirstBit) assert.equal(result.overall === 'VALID', row.expected.firstUpper < deadline);
    }
  });
}
