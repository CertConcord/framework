import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { X509Certificate } from 'node:crypto';
import { evaluateMdocSigningDocument, createMdocStatusResolver } from './mdoc-signing-pq.mjs';

// mdoc-signing #55 and #56: the selected status token must be issued within its signing
// leaf's validity, and the list structure, zlib stream and index are validated before
// freshness. The token corpus adds the header, audience and exact-certificate rules. These
// component corpora replay through the Framework v3 entry and through the Framework status
// adapter alone, with the component's exact outcome. A case with `completeExpected` names
// the complete entry's own earlier result.
const read = (file) =>
  JSON.parse(
    readFileSync(
      new URL('../spec/external/mdoc-signing/vectors/' + file + '.json', import.meta.url),
    ),
  );
const bytes = (value) => Buffer.from(value, 'hex');
const outcome = (value) => ({
  overall: value.overall,
  ...(value.reason ? { reason: value.reason } : {}),
});

function replay(file, fixture, entry) {
  const input = { ...fixture, ...entry };
  const anchor = bytes(input.rootCertificate);
  const certificate = Buffer.concat([
    bytes(input.certificate),
    bytes(input.certificateSuffix ?? ''),
  ]);
  test(`Framework v3 entry replays ${file}: ${entry.id}`, () => {
    const actual = evaluateMdocSigningDocument({
      document: bytes(input.base.document),
      signature: bytes(input.base.signature),
      credential: bytes(input.base.credential),
      deviceSigned: bytes(input.base.deviceSigned),
      sessionTranscript: bytes(input.base.sessionTranscript),
      certificate,
      trustAnchorCertificate: anchor,
      stateTime: input.stateTime,
      knowledgeTime: input.knowledgeTime,
      statusEvidence: input.evidence,
      statusURI: input.selectedURI,
      statusAudience: input.selectedAudience,
      documentKeyMode: input.base.documentKeyMode,
      profileID: input.base.profileID,
      authorizeIssuer: (context) => ({
        overall: context.trustAnchorCertificate?.equals(anchor) ? 'VALID' : 'INVALID',
      }),
    });
    const expected = entry.completeExpected ?? entry.expected;
    assert.deepEqual(outcome(actual), expected, JSON.stringify({ id: entry.id, actual }));
  });
  test(`Framework status adapter replays ${file}: ${entry.id}`, () => {
    const resolve = createMdocStatusResolver({
      issuerKey: new X509Certificate(bytes(input.certificate)).publicKey,
      statusURI: input.selectedURI,
      statusAudience: input.selectedAudience,
    });
    const actual = resolve({
      reference: input.reference,
      evidence: input.evidence,
      stateTime: input.stateTime,
      knowledgeTime: input.knowledgeTime,
      statusAlgorithm: 'ML-DSA-65',
      certificate,
    });
    assert.equal(actual.status, entry.status, JSON.stringify({ id: entry.id, actual }));
  });
}

const leaf = read('pq-status-leaf-iat');
const fixtures = new Map(leaf.fixtures.map((fixture) => [fixture.id, fixture]));
for (const entry of leaf.cases) replay('pq-status-leaf-iat', fixtures.get(entry.fixture), entry);
const priority = read('pq-status-validity-priority');
for (const entry of priority.cases) replay('pq-status-validity-priority', priority, entry);
const zlib = read('pq-status-zlib');
for (const entry of zlib.cases) replay('pq-status-zlib', zlib, entry);
const token = read('pq-status-token');
for (const entry of token.cases) replay('pq-status-token', token, entry);

test('the status adapter refuses a presented v3 token without its signing leaf', () => {
  const entry = priority.cases.find((value) => value.id === 'pq-status-list-current-valid');
  const resolve = createMdocStatusResolver({
    issuerKey: new X509Certificate(bytes(priority.certificate)).publicKey,
    statusURI: priority.selectedURI,
  });
  const request = {
    reference: priority.reference,
    evidence: entry.evidence,
    stateTime: priority.stateTime,
    knowledgeTime: entry.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
  };
  assert.equal(resolve({ ...request, certificate: bytes(priority.certificate) }).status, 'GOOD');
  assert.deepEqual(outcome(resolve(request)), {
    overall: 'INVALID',
    reason: 'MDOC_STATUS_INVALID',
  });
});

test('a v3 token carrying aud is INVALID when no status audience is selected', () => {
  const entry = token.cases.find((value) => value.id === 'pq-status-token-selected-audience');
  const certificate = bytes(token.certificate);
  const resolve = createMdocStatusResolver({
    issuerKey: new X509Certificate(certificate).publicKey,
    statusURI: token.selectedURI,
  });
  const request = {
    reference: token.reference,
    evidence: entry.evidence,
    stateTime: token.stateTime,
    knowledgeTime: entry.knowledgeTime ?? token.knowledgeTime,
    statusAlgorithm: 'ML-DSA-65',
    certificate,
  };
  assert.deepEqual(outcome(resolve(request)), {
    overall: 'INVALID',
    reason: 'MDOC_STATUS_INVALID',
  });
  const selected = createMdocStatusResolver({
    issuerKey: new X509Certificate(certificate).publicKey,
    statusURI: token.selectedURI,
    statusAudience: entry.selectedAudience,
  });
  assert.equal(selected(request).status, 'GOOD');
});
