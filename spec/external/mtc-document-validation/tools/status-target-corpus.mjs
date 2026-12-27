// Writes vectors/status-target-binding.json: rows that bind status facts to the target certificate they are about, each
// with its expected result. Status rows carry the full resolveStatusHistory input, encoded (bytes as base64), built from
// existing corpora: raw-status-resolution, and for the ordinary OCSP and MTC DENY rows the first input with a DENY fact
// that archive-cutoff.test.mjs, history-relative.test.mjs and later-responder-revocation.test.mjs build from their own
// corpora. Existing vector bytes are read, never changed.
// Usage: node tools/status-target-corpus.mjs
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {resolveStatusHistory} from '../reference/status-resolution.mjs';

const at = p => new URL(`../${p}`, import.meta.url);
const load = n => JSON.parse(readFileSync(at(`vectors/${n}`)));
const corpus = load('raw-status-resolution.json'), vectors = load('raw-status-resolution-cases.json');
const sources = {'raw-status-der.json': load('raw-status-der.json'), 'raw-mtc-status-der.json': load('raw-mtc-status-der.json')};
const b64 = v => Buffer.from(v, 'base64');
const sha = b => createHash('sha256').update(b).digest('hex');
const enc = v => v === undefined ? undefined : v === null || typeof v !== 'object' ? v : v instanceof Uint8Array ? {$b64: Buffer.from(v).toString('base64')}
  : Array.isArray(v) ? v.map(enc) : Object.fromEntries(Object.entries(v).filter(([, x]) => x !== undefined).map(([k, x]) => [k, enc(x)]));
const recordBytes = id => { const it = corpus.records[id]; return it.origin === 'created' ? b64(it.derBase64) : b64(sources[it.origin].objects[it.object ?? id].derBase64); };
const head = name => { const it = corpus.heads[name]; return {entries: it.entryIds.map(recordBytes), anchor: it.anchor, proof: Buffer.from(it.proofHex, 'hex'),
  head: {raw: b64(it.head.rawBase64), signature: b64(it.head.signatureBase64)}, monitor: {raw: b64(it.monitor.rawBase64), signature: b64(it.monitor.signatureBase64)}}; };
function input(id) {
  const vector = vectors.cases.find(c => c.id === id);
  const d = vectors.defaults, stream = vectors.streams[vector.stream ?? d.stream], source = sources[stream.corpus];
  const premises = vector.premises === null ? undefined : {...d.premises, ...vector.premises};
  if (premises && vector.logClock) { delete premises.headObservedAt; premises.logClock = true; }
  return {vector, source, value: {targetDer: b64(source.objects[stream.target].derBase64), issuerDer: b64(source.objects[stream.issuer].derBase64),
    mtcPolicy: stream.mtc ? source.mtcPolicy : undefined, evaluatedAt: vector.evaluatedAt ?? d.evaluatedAt,
    statusPolicy: {...stream.policy, ...vector.streamPolicy, issuerSha256: vector.issuerSha256 ?? source.objects[stream.issuer].sha256},
    publicationPolicy: corpus.heads[vector.head ?? d.head].publicationPolicy ?? corpus.publicationPolicy, premises,
    resolutionHead: head(vector.head ?? d.head), laterHeads: (vector.laterHeads ?? []).map(name => head(name))}};
}
const other1002 = (source, issuerDer) => {
  const issuer = new X509Certificate(issuerDer);
  return b64(Object.values(source.objects).find(o => { try { const c = new X509Certificate(b64(o.derBase64)); return c.serialNumber === '1002' && c.checkIssued(issuer); } catch { return false; } }).derBase64);
};

// The history-case inputs of three existing tests, built as each test builds them, in the order the test runs them.
const signed = (item, d) => ({entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
  head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
  monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}});
function* archiveCutoffInputs() {
  const c = load('raw-archive-cutoff.json'), v = load('raw-archive-cutoff-cases.json'), d = id => b64(c.objects[id].derBase64);
  const sourceId = 'archive-cutoff-source';
  for (const vector of v.historyCases) {
    const h = c.history, item = h.heads[vector.head];
    yield {...{targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:10001', scope: 'issuer:fixture-ca',
        sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only', issuerSha256: c.objects.ca.sha256},
      publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
      resolutionHead: signed(item, d)}, classicalDeadlines: {ed25519: 1798761600}};
  }
}
function* historyRelativeInputs() {
  const c = load('raw-history-relative.json'), v = load('raw-history-relative-cases.json');
  const status = load(c.statusCorpus), rel = load(status.relative.corpus);
  const relative = name => ({policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
    checkpointSignatures: status.certificates[name].checkpoints.map(x => ({idHex: x.idHex, message: b64(x.message),
      signature: b64(x.signature)})), subtreeConsistencyProof: Buffer.alloc(0)});
  for (const vector of v.cases) {
    const issuerDer = b64(status.issuers.ca.base64), certificate = vector.certificate ?? 'ed25519';
    const value = {targetDer: b64(status.certificates[certificate].certificate.base64), issuerDer,
      relative: relative(certificate), evaluatedAt: v.defaults.evaluatedAt,
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:01000000000000',
        scope: 'issuer:relative-ca', sourceId: status.status.sourceId, kind: vector.kind,
        crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode,
        issuerSha256: sha(issuerDer)},
      publicationPolicy: c.publicationPolicy, premises: {...v.defaults.premises},
      resolutionHead: signed(c.heads[vector.head], id => b64(status.records[id].base64)), laterHeads: []};
    switch (vector.mutation) {
      case 'also-mtc-policy': value.mtcPolicy = {...value.relative.policy, representation: 'standalone'}; break;
      case 'other-checkpoints': value.relative = relative('ml-dsa-87'); break;
      case 'standalone-policy': value.mtcPolicy = {...value.relative.policy, representation: 'standalone'}; delete value.relative; break;
    }
    yield value;
  }
}
function* laterResponderInputs() {
  const c = load('raw-later-responder-revocation.json'), v = load('raw-later-responder-revocation-cases.json');
  const d = id => b64(c.objects[id].derBase64), {sourceId} = c, time = offset => c.producedAt + offset, h = c.history;
  for (const vector of v.historyCases) {
    const id = name => `${vector.path}-${name}`, mtc = vector.path === 'mtc';
    const der = {targetDer: d(id('target')), issuerDer: d(id('issuer')), responderCrlDer: d(id(`crl-${vector.crl}`)),
      ...(vector.signer ? {ocspSignerDer: d(id('signer'))} : {}), ...(mtc ? {mtcPolicy: structuredClone(c.mtcPolicy)} : {})};
    const policy = {issuerSha256: c.objects[id('issuer')].sha256, sourceId, compromiseMode: vector.compromiseMode ?? 'use-invalidity-date',
      responderCrlSha256: c.objects[id(`crl-${vector.crl}`)].sha256, responderCrlDistributionPoint: c.distributionPoint,
      ...(vector.signer ? {ocspSignerSha256: c.objects[id('signer')].sha256} : {})};
    const head = name => signed(h.heads[`${vector.path}-${name}`], d);
    yield {...der, evaluatedAt: time(vector.evaluatedAt),
      statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `target:${vector.path}`, scope: `issuer:${vector.path}`, kind: 'OCSP', ...policy},
      publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
        publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
      resolutionHead: head(vector.head), ...(vector.laterHead ? {laterHeads: [head(vector.laterHead)]} : {})};
  }
}
// The first input of a test with this record kind and MTC flag whose resolved facts hold a DENY, with those facts.
function firstDeny(inputs, kind, mtc) {
  for (const value of inputs) {
    if (value.statusPolicy.kind !== kind || (value.mtcPolicy !== undefined || value.relative !== undefined) !== mtc) continue;
    let result;
    try { result = resolveStatusHistory(value); } catch { continue; }
    if (result.facts?.some(f => f.decision === 'DENY')) return {value, facts: result.facts};
  }
  throw new Error(`no DENY input for ${kind} ${mtc}`);
}

const rows = [];
const H = (decision, codes = [], targets = null) => ({decision, codes, targets});
const statusRow = (id, value, question, expected) => rows.push({id, entry: 'status', input: enc(value), question, expected});

// Status corpus inputs: a held CRL (UNKNOWN) and a revoked CRL (DENY), each for its own target and for another
// certificate of the same issuer (serial 1002), asked with and without the hash of the target.
for (const [kind, id, times] of [['held', 'status-crl-held', null], ['revoked', 'status-latest-record-selected', [1795815580, 1795815600]]]) {
  const {vector, source, value} = input(id);
  const [stateAt, knownAt] = times ?? [vector.history.stateAt, vector.history.knownAt];
  const h1000 = sha(value.targetDer), swapped = other1002(source, value.issuerDer), h1002 = sha(swapped);
  const held = kind === 'held';
  const control = held ? 'HISTORY_UNKNOWN' : 'HISTORY_DENIED', controlDecision = held ? 'INDETERMINATE' : 'REJECTED';
  const word = held ? 'unknown' : 'denied';
  statusRow(`${kind}-crl-target-hash-stated-${word}`, value, {stateAt, knownAt, targetSha256: h1000}, {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h1000, history: H(controlDecision, [control], [h1000])});
  statusRow(`${kind}-crl-no-question-hash-${word}`, value, {stateAt, knownAt, targetSha256: null}, {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h1000, history: H(controlDecision, [control])});
  statusRow(`${kind}-crl-other-target-allow-unusable`, {...value, targetDer: swapped}, {stateAt, knownAt, targetSha256: h1000}, {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h1002, history: H('INDETERMINATE', ['HISTORY_COVERAGE_MISSING'], [h1000])});
  statusRow(`${kind}-crl-other-target-hash-not-stated`, {...value, targetDer: swapped}, {stateAt, knownAt, targetSha256: null}, {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h1002, history: H('INDETERMINATE', ['HISTORY_TARGET_NOT_STATED'])});
}

// Hand-written facts: every pairing of a question hash and a fact hash, for each decision.
const A = 'a'.repeat(64), B = 'b'.repeat(64);
const names = {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:1000', scope: 'issuer:x', sourceId: 'src'};
const fact = (decision, target, subjectId = names.subjectId) => ({...names, subjectId, stateFrom: 100, stateUntil: 200, knowledgeFrom: 100, knowledgeThrough: 300, decision,
  ...(target === undefined ? {} : {targetSha256: target})});
const req = (target, subjectId = names.subjectId) => ({role: names.role, subjectId, scope: names.scope, sourceId: names.sourceId, ...(target === undefined ? {} : {targetSha256: target})});
const factsRow = (id, requirements, facts, expected) => rows.push({id, entry: 'facts', stateAt: 150, knownAt: 250,
  policy: {profileId: names.profileId, requirements}, facts, expected});
const base = {ALLOW: H('SATISFIED'), DENY: H('REJECTED', ['HISTORY_DENIED']), UNKNOWN: H('INDETERMINATE', ['HISTORY_UNKNOWN'])};
const withT = (h, t) => ({...h, targets: t});
const lower = {ALLOW: 'allow', DENY: 'deny', UNKNOWN: 'unknown'};
const result = {ALLOW: 'satisfied', DENY: 'denied', UNKNOWN: 'unknown'};
for (const d of ['ALLOW', 'DENY', 'UNKNOWN']) factsRow(`other-target-${lower[d]}-unusable`, [req(A)], [fact(d, B)], {history: H('INDETERMINATE', ['HISTORY_COVERAGE_MISSING'], [A])});
for (const d of ['ALLOW', 'DENY', 'UNKNOWN']) factsRow(`fact-without-hash-${lower[d]}-${d === 'ALLOW' ? 'unusable' : 'applies'}`, [req(A)], [fact(d)], {history: d === 'ALLOW' ? H('INDETERMINATE', ['HISTORY_COVERAGE_MISSING'], [A]) : withT(base[d], [A])});
for (const d of ['ALLOW', 'DENY', 'UNKNOWN']) factsRow(`question-without-hash-${lower[d]}-${d === 'ALLOW' ? 'target-not-stated' : 'applies'}`, [req()], [fact(d, A)], {history: d === 'ALLOW' ? H('INDETERMINATE', ['HISTORY_TARGET_NOT_STATED']) : base[d]});
for (const d of ['ALLOW', 'DENY', 'UNKNOWN']) factsRow(`no-hash-${lower[d]}-${result[d]}`, [req()], [fact(d)], {history: base[d]});
for (const d of ['ALLOW', 'DENY', 'UNKNOWN']) factsRow(`same-target-${lower[d]}-${result[d]}`, [req(A)], [fact(d, A)], {history: withT(base[d], [A])});
factsRow('deny-without-hash-and-allow-with-hash-conflict', [req(A)], [fact('DENY'), fact('ALLOW', A)], {history: H('REJECTED', ['HISTORY_CONFLICT'], [A])});

// The targets member, the repeated-question key and the form of a hash.
factsRow('one-question-allow-targets-listed', [req(A)], [fact('ALLOW', A)], {history: H('SATISFIED', [], [A])});
factsRow('one-question-unknown-targets-listed', [req(A)], [fact('UNKNOWN', A)], {history: H('INDETERMINATE', ['HISTORY_UNKNOWN'], [A])});
factsRow('one-question-deny-targets-listed', [req(A)], [fact('DENY', A)], {history: H('REJECTED', ['HISTORY_DENIED'], [A])});
factsRow('targets-list-only-questions-with-hash', [req(A), req(undefined, 'serial:2000')], [fact('ALLOW', A), fact('ALLOW', undefined, 'serial:2000')], {history: H('SATISFIED', [], [A])});
factsRow('no-question-hash-targets-absent', [req()], [fact('ALLOW')], {history: H('SATISFIED')});
factsRow('same-names-two-hashes-refused', [req(A), req(B)], [fact('ALLOW', A)], {throws: 'HISTORY_INPUT'});
factsRow('question-hash-upper-case-refused', [req(A.toUpperCase())], [fact('ALLOW')], {throws: 'HISTORY_INPUT'});
factsRow('fact-hash-short-refused', [req()], [fact('ALLOW', A.slice(1))], {throws: 'HISTORY_FACTS'});
factsRow('question-without-hash-one-of-two-allow-hashed-target-not-stated', [req()], [fact('ALLOW', A), fact('ALLOW')],
  {history: H('INDETERMINATE', ['HISTORY_TARGET_NOT_STATED'])});
// Both sides of each form boundary: length 63 and 65, case, and a value that is not a string (an array holding a
// legal hash, a number, null).
for (const [word, t] of [['long', A + 'a'], ['short', A.slice(1)], ['array', [A]], ['number', 1], ['null', null]])
  factsRow(`question-hash-${word}-refused`, [req(t)], [fact('ALLOW', word === 'array' ? A : undefined)], {throws: 'HISTORY_INPUT'});
for (const [word, t] of [['long', A + 'a'], ['upper-case', A.toUpperCase()], ['array', [A]], ['number', 1], ['null', null]])
  factsRow(`fact-hash-${word}-refused`, [req(word === 'array' ? A : undefined)], [fact('ALLOW', t)], {throws: 'HISTORY_FACTS'});

// A targetSha256 stated in the status policy.
{
  const {value} = input('status-crl-good-resolves'), h = sha(value.targetDer);
  const flip = h.replace(/.$/, c => c === '0' ? '1' : '0');
  statusRow('policy-target-hash-carried', {...value, statusPolicy: {...value.statusPolicy, targetSha256: h}}, null, {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h, streamTarget: h});
  for (const [id, t] of [['policy-target-hash-other-refused', flip], ['policy-target-hash-upper-case-refused', h.toUpperCase()], ['policy-target-hash-short-refused', h.slice(1)]])
    statusRow(id, {...value, statusPolicy: {...value.statusPolicy, targetSha256: t}}, null, {resolve: 'throws HISTORY_INPUT'});
  // The form of a stated hash is checked when the policy is read, before the target is parsed: with target bytes that
  // are not a certificate, a hash of the wrong form is HISTORY_INPUT and not the parse failure.
  for (const [word, t] of [['upper-case', h.toUpperCase()], ['array', [h]], ['long', h + '0'], ['number', 1], ['null', null]]) {
    statusRow(`policy-target-hash-${word}-unread-target-refused`, {...value, targetDer: Buffer.from('3000', 'hex'),
      statusPolicy: {...value.statusPolicy, targetSha256: t}}, null, {resolve: 'throws HISTORY_INPUT'});
    rows.at(-1).unreadTarget = true;
  }
}

// DENY facts on every path carry the target hash.
{
  const {vector, value} = input('status-latest-record-selected'), h = sha(value.targetDer);
  statusRow('ordinary-crl-deny-carries-target-hash', value, {stateAt: vector.history.stateAt, knownAt: vector.history.knownAt, targetSha256: h},
    {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h, history: H('REJECTED', ['HISTORY_DENIED'], [h])});
}
for (const [id, file, inputs, kind, mtc] of [['ordinary-ocsp-deny-carries-target-hash', 'archive-cutoff.test.mjs', archiveCutoffInputs, 'OCSP', false],
  ['mtc-crl-deny-carries-target-hash', 'history-relative.test.mjs', historyRelativeInputs, 'CRL', true],
  ['mtc-ocsp-deny-carries-target-hash', 'later-responder-revocation.test.mjs', laterResponderInputs, 'OCSP', true]]) {
  const {value, facts} = firstDeny(inputs(), kind, mtc), h = sha(value.targetDer), f = facts.find(x => x.decision === 'DENY');
  statusRow(id, value, {stateAt: f.stateFrom, knownAt: f.knowledgeFrom, targetSha256: h},
    {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h, history: H('REJECTED', ['HISTORY_DENIED'], [h])});
  rows.at(-1).source = `${file}|${kind}|${mtc}`;
}
{
  const {vector, value} = input('status-later-invalidity-before-cutoff'), h = sha(value.targetDer);
  // The first row asks at the DENY fact's own start and knowledge start, which the runner reads from the resolved facts.
  statusRow('later-head-deny-carries-target-hash', value, {stateAt: 'DENY.stateFrom', knownAt: 'DENY.knowledgeFrom', targetSha256: h},
    {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h, history: H('REJECTED', ['HISTORY_DENIED'], [h])});
  statusRow('later-head-case-times-satisfied', value, {stateAt: vector.history.stateAt, knownAt: vector.history.knownAt, targetSha256: h},
    {resolve: 'HISTORY_FACTS_RESOLVED', factTarget: h, history: H('SATISFIED', [], [h])});
}
if (new Set(rows.map(r => r.id)).size !== rows.length) throw new Error('duplicate row id');
writeFileSync(at('vectors/status-target-binding.json'), JSON.stringify({format: 'status-target-binding-v1', rows}, null, 1) + '\n');
console.log(`rows: ${rows.length}`);
