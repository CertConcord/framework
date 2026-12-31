import {createHash, verify} from 'node:crypto';
import {DerError} from './der.mjs';
import {MTC_ISSUANCE_OPEN} from './raw-mtc-issuance.mjs';
import {RESPONDER_KEY_CERTIFICATE_UNDECIDED} from './raw-status.mjs';
import {MTC_ALGORITHMS, assertSignerCovered, assertSignerStarted, assertTimestampDelay, certificate, privateKeyUsagePeriod,
  signerConstraints, subjectPublicKey, verifyNoted, classicalEntry} from './cert-der.mjs';
import {assessMtcSignerIssuance, captureMtcSignerRelative} from './raw-mtc-relative.mjs';
import {archiveAuthorities, assessRawTimestampToken, assessRawTimestampTokenHeld, selectTimestampAuthority,
  tokenImprintAlgorithm} from './raw-timestamp.mjs';
import {STATUS_AFTER_EXPIRY, assertStatusCovered, assertEvaluationTime, assessLongTermValues} from './cades-mtc.mjs';
import {snapshotMtcBuffer} from './raw-mtc-native-bytes.mjs';
import {assertTsaCertificatesCovered, chainTsaStatus, heldArchiveOutcome, heldSignerOutcome} from './archive-tsa-status.mjs';

const fail = code => { throw new DerError(code); };
const digest = bytes => createHash('sha256').update(bytes).digest();
const PROTECTED = new Set(['alg', 'cty', 'x5t#S256', 'x5t#o', 'x5c', 'iat']);
// IANA Named Information Hash Algorithm Registry names admitted in x5t#o (clause 5.2.2.2). SHA-256 is excluded there.
const X5TO = new Map([['sha-384', 'sha384'], ['sha-512', 'sha512']]);
const ETSIU = new Set(['sigTst', 'tstVD', 'xVals', 'rVals', 'arcTst', 'anyValData']);

// JSON.parse keeps the last of duplicate member names (RFC 7515 section 4 allows
// that); this subset rejects them instead, so first-wins parsers read the same.
function duplicateMembers(text) {
  const stack = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      const top = stack[stack.length - 1];
      if (top && top.expectKey) {
        const key = JSON.parse(text.slice(i, j + 1));
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j;
    } else if (ch === '{') stack.push({keys: new Set(), expectKey: true});
    else if (ch === '[') stack.push(null);
    else if (ch === '}' || ch === ']') stack.pop();
    else if (ch === ',' && stack[stack.length - 1]) stack[stack.length - 1].expectKey = true;
  }
  return false;
}

// Strict decoders: the encoded text must be the canonical encoding of its bytes.
function base64url(text, code) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) fail(code);
  const bytes = Buffer.from(text, 'base64url');
  if (bytes.toString('base64url') !== text) fail(code);
  return bytes;
}
function base64(text, code) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) fail(code);
  const bytes = Buffer.from(text, 'base64');
  if (bytes.toString('base64') !== text) fail(code);
  return bytes;
}
function json(bytes, code) {
  try {
    const text = Buffer.from(bytes).toString('utf8');
    const value = JSON.parse(text);
    if (duplicateMembers(text)) fail('JADES_DUPLICATE_MEMBER');
    if (!value || typeof value !== 'object' || Array.isArray(value)) fail(code);
    return value;
  } catch (error) {
    if (error instanceof DerError) throw error;
    fail(code);
  }
}
const exactKeys = (object, keys) => Object.keys(object).length === keys.length && keys.every(k => Object.hasOwn(object, k));

// One tstContainer (TS 119 182-1 V1.2.1 clause 5.4.3) with one token and no canonAlg.
// Requirement l) lets an arcTst hold several tokens; this subset returns UNSUPPORTED.
function container(value, archive = false) {
  // Requirement l): an arcTst may hold tokens from several TSAs; up to four here.
  if (archive && Array.isArray(value?.tstTokens) && value.tstTokens.length > 4) fail('JADES_ARCHIVE_TOKENS_UNSUPPORTED');
  if (!value || typeof value !== 'object' || !exactKeys(value, ['tstTokens']) ||
      !Array.isArray(value.tstTokens) || value.tstTokens.length < 1 || (!archive && value.tstTokens.length !== 1) ||
      value.tstTokens.some(token => !token || !exactKeys(token, ['val']))) fail('JADES_TIMESTAMP_CONTAINER');
  const tokens = value.tstTokens.map(token => base64(token.val, 'JADES_TIMESTAMP_CONTAINER'));
  return archive ? tokens : tokens[0];
}

// The etsiU array (clause 5.3.1): base64url-encoded JSON objects, each with
// exactly one component. Before the first arcTst: sigTst, tstVD immediately
// after it (clause 5.3.6.1), xVals and rVals, each at most once and in that
// order. From the first arcTst on: further arcTst elements, a tstVD immediately
// after an arcTst (clause 5.3.6.1) and anyValData elements (clause 5.3.5.6),
// which hold validation data added for later archive timestamps.
function unsigned(header) {
  if (header === undefined) return {found: {}, items: [], archives: [], later: []};
  if (!header || typeof header !== 'object' || !exactKeys(header, ['etsiU']) || !Array.isArray(header.etsiU))
    fail('JADES_UNPROTECTED_HEADER');
  const found = {}, order = [], archives = [], later = [];
  let previous = null;
  header.etsiU.forEach((item, index) => {
    const object = json(base64url(item, 'JADES_ETSIU'), 'JADES_ETSIU');
    const keys = Object.keys(object);
    if (keys.length !== 1 || !ETSIU.has(keys[0])) fail('JADES_ETSIU');
    const key = keys[0], before = previous;
    previous = key;
    if (key === 'arcTst') { archives.push({index, value: object.arcTst}); return; }
    if (archives.length) {
      if (key !== 'anyValData' && !(key === 'tstVD' && before === 'arcTst')) fail('JADES_ETSIU_ORDER');
      later.push({index, value: object[key]});
      return;
    }
    // Before the first arcTst this profile keeps its own containers only.
    if (key === 'anyValData') fail('JADES_ETSIU');
    if (Object.hasOwn(found, keys[0])) fail('JADES_ETSIU');
    found[keys[0]] = object[keys[0]];
    order.push(keys[0]);
  });
  const rank = {sigTst: 0, tstVD: 1, xVals: 2, rVals: 3};
  if (order.some((k, i) => i && rank[order[i - 1]] >= rank[k]) ||
      (found.tstVD && order[order.indexOf('tstVD') - 1] !== 'sigTst')) fail('JADES_ETSIU_ORDER');
  return {found, items: header.etsiU, archives, later};
}

// A tstVD or anyValData added after the first arcTst: a validationVals object
// with xVals certificates and/or rVals revocation values. Returns its records.
function addedValues(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !Object.keys(value).length ||
      !Object.keys(value).every(k => k === 'xVals' || k === 'rVals')) fail('JADES_VALIDATION_DATA');
  if (value.xVals !== undefined) certificateValues(value.xVals);
  const r = value.rVals ?? {};
  if (typeof r !== 'object' || Array.isArray(r) || !Object.keys(r).every(k => k === 'crlVals' || k === 'ocspVals') ||
      (r.crlVals !== undefined && !Array.isArray(r.crlVals)) || (r.ocspVals !== undefined && !Array.isArray(r.ocspVals)))
    fail('JADES_VALIDATION_DATA');
  const list = (name, kind) => (r[name] ?? []).map(text => ({kind, bytes: base64(text, 'JADES_VALIDATION_DATA')}));
  return [...list('crlVals', 'CRL'), ...list('ocspVals', 'OCSP')];
}

// A list of {x509Cert} objects with base64 DER values.
function certificateValues(list) {
  if (!Array.isArray(list)) fail('JADES_VALIDATION_DATA');
  return list.map(item => {
    if (!item || !exactKeys(item, ['x509Cert'])) fail('JADES_VALIDATION_DATA');
    return base64(item.x509Cert, 'JADES_VALIDATION_DATA');
  });
}
const sameSet = (list, expected) => list.length === expected.length && expected.every(e => list.some(c => c.equals(e)));

// Section 6.6. A JAdES baseline signature (TS 119 182-1 V1.2.1) in flattened JWS
// JSON serialization with an attached payload, signed with Ed25519 (RFC 9864) or ML-DSA (RFC 9964) by
// one retained standalone MTC certificate.
// A form fault of an arcTst TSA certificate is held through the token and archive TSA status steps and reported here (profile
// section P1.2.19).
function assessJadesMtcSignature_unchecked(input) {
  const held = {form: null};
  return heldArchiveOutcome(heldSignerOutcome(jadesSignature(input, held), held.signer), held.form);
}

function jadesSignature({jwsJson, certificateDer, mtcPolicy, relative, timestamp, lt, archive,
  timestampDelaySeconds}, held) {
  if (typeof jwsJson !== 'string' || !Buffer.isBuffer(certificateDer)) fail('JADES_INPUT');
  if (timestampDelaySeconds !== undefined && (timestamp === undefined || !Number.isSafeInteger(timestampDelaySeconds) ||
      timestampDelaySeconds < 0)) fail('JADES_INPUT');
  const capturedRelative = captureMtcSignerRelative(relative);
  // A C2SP note proves the signer at B-B and B-T only.
  if (capturedRelative.mixed || (capturedRelative.note && lt !== undefined)) fail('JADES_INPUT');
  relative = capturedRelative.relative;
  if (lt !== undefined && (timestamp === undefined || !lt || !Buffer.isBuffer(lt.issuerDer) ||
      !Number.isSafeInteger(lt.evaluatedAt) || lt.evaluatedAt < 0 || !lt.statusPolicy ||
      typeof lt.statusPolicy.sourceId !== 'string')) fail('JADES_INPUT');
  // The archive admission is one TSA or an array of one to four distinct TSAs.
  const admitted = archive === undefined ? [] : archiveAuthorities(archive);
  if (archive !== undefined && (lt === undefined || !admitted)) fail('JADES_INPUT');
  const jwsSha256 = digest(Buffer.from(jwsJson, 'utf8')).toString('hex');
  // A landmark-relative signing certificate's status uses the same section 3.5 inputs,
  // so lt.mtcPolicy is then not given.
  if (relative !== undefined && lt !== undefined) {
    if (lt.mtcPolicy !== undefined) fail('JADES_INPUT');
    lt = {...lt, relative};
  }
  const signer = assessMtcSignerIssuance({certificateDer, mtcPolicy, relative});
  if (!signer) fail('JADES_INPUT');
  const issuance = signer.result;
  try {
    // An unavailable cosigner key leaves the issuance open, but a definite failure of the
    // document comes first. It is reported after every REJECTED check.
    let issuanceOpen = !signer.proven && MTC_ISSUANCE_OPEN.includes(issuance.reason) ? issuance.reason : null;
    if (!signer.proven && !issuanceOpen) fail(issuance.reason);
    // The signer's form fault is refused at the signer step, before its status is read (profile section P1.2.19).
    if (signer.formFault) fail('DER_MALFORMED');
    if (/^[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/.test(jwsJson.trim())) fail('JADES_SERIALIZATION_UNSUPPORTED');
    const jws = json(Buffer.from(jwsJson, 'utf8'), 'JADES_SERIALIZATION');
    if (Object.hasOwn(jws, 'signatures')) fail('JADES_SERIALIZATION_UNSUPPORTED');
    const keys = Object.keys(jws).filter(k => k !== 'header');
    if (!exactKeys(Object.fromEntries(keys.map(k => [k, 1])), ['payload', 'protected', 'signature']))
      fail('JADES_SERIALIZATION');
    const header = json(base64url(jws.protected, 'JADES_PROTECTED_HEADER'), 'JADES_PROTECTED_HEADER');
    // Clause 5.2.1: sigT is no longer incorporated in new signatures; iat is (5.1.11).
    if (Object.hasOwn(header, 'sigT')) fail(Object.hasOwn(header, 'iat') ? 'JADES_SIGNING_TIME' : 'JADES_SIGT_UNSUPPORTED');
    // RFC 7515 4.1.11 forbids listing JWS-defined names, and clause 5.1.9 needs crit only with sigD.
    if (Object.hasOwn(header, 'crit')) fail('JADES_CRIT');
    for (const key of Object.keys(header)) if (!PROTECTED.has(key)) fail('JADES_HEADER_UNSUPPORTED');
    // alg follows the signing certificate's key: the fully specified Ed25519 (RFC 9864
    // section 2.2; the polymorphic EdDSA is deprecated) or ML-DSA-44/87 (RFC 9964).
    const cert = certificate(certificateDer);
    signerConstraints(cert);
    // Reported, not decided: the caller compares notAfter with the signing time's proven upper bound.
    const keyUsagePeriod = privateKeyUsagePeriod(cert);
    // A key the platform cannot parse is outside the algorithm table.
    // A key certificate() marks (keyFault) is outside the table too, before a key object exists.
    if (cert.keyFault) fail('JADES_ALGORITHM');
    let key;
    try { key = subjectPublicKey(cert.spkiDer); }
    catch { fail('JADES_ALGORITHM'); }
    // alg is mandatory (RFC 7515 section 4.1.1) and the key must be in the table.
    if (typeof header.alg !== 'string') fail('JADES_ALGORITHM');
    const entry = MTC_ALGORITHMS[key.asymmetricKeyType];
    if (!entry || header.alg !== entry.joseAlg) fail('JADES_ALGORITHM');
    // Clause 5.1.7: the signing certificate is referenced by x5t#S256, by x5t#o (clause 5.2.2.2), or by both while
    // implementations migrate (NOTE 1), and then both must match. x5c alone references nothing in this subset.
    const hasOther = Object.hasOwn(header, 'x5t#o');
    if (hasOther) {
      // Structure, then algorithm, then value. digVal is base64url without padding as the clause text says, although
      // its JSON schema says base64.
      const other = header['x5t#o'];
      if (!other || typeof other !== 'object' || !exactKeys(other, ['digAlg', 'digVal']) ||
          typeof other.digAlg !== 'string') fail('JADES_HEADER_UNSUPPORTED');
      const value = base64url(other.digVal, 'JADES_HEADER_UNSUPPORTED');
      const algorithm = X5TO.get(other.digAlg);
      if (!algorithm) fail('JADES_ALGORITHM');
      if (!value.equals(createHash(algorithm).update(certificateDer).digest())) fail('JADES_SIGNING_CERTIFICATE');
    }
    if ((!hasOther || Object.hasOwn(header, 'x5t#S256')) &&
        header['x5t#S256'] !== digest(certificateDer).toString('base64url')) fail('JADES_SIGNING_CERTIFICATE');
    if (Object.hasOwn(header, 'x5c') && (!Array.isArray(header.x5c) || header.x5c.length !== 1 ||
        !base64(header.x5c[0], 'JADES_SIGNING_CERTIFICATE').equals(certificateDer))) fail('JADES_SIGNING_CERTIFICATE');
    if (!Object.hasOwn(header, 'iat')) fail('JADES_SIGNING_TIME_MISSING');
    if (!Number.isSafeInteger(header.iat) || header.iat < 0) fail('JADES_SIGNING_TIME');
    if (Object.hasOwn(header, 'cty') && typeof header.cty !== 'string') fail('JADES_HEADER_UNSUPPORTED');
    base64url(jws.payload, 'JADES_PAYLOAD');
    const signature = base64url(jws.signature, 'JADES_SIGNATURE');
    // Pure signature over the JWS Signing Input; the empty context for ML-DSA (RFC 9964).
    if (!verifyNoted('document-signer', null, Buffer.from(`${jws.protected}.${jws.payload}`, 'ascii'), key, signature,
      cert)) fail('JADES_SIGNATURE');

    const {found: etsiU, items, archives, later} = unsigned(jws.header);
    let stamp = null, longTerm = null, archiveTimestamps = [], crlEvidence = [], ocspEvidence = [], tsaCheck = null;
    if (archives.length && archive === undefined) fail('JADES_ETSIU_UNADMITTED');
    if (timestamp === undefined) {
      if (Object.keys(etsiU).length) fail('JADES_ETSIU_UNADMITTED');
    } else {
      if (!etsiU.sigTst) fail('JADES_TIMESTAMP_MISSING');
      // Clause 5.3.4: the imprint input is the base64url-encoded JWS Signature Value.
      const claim = assessRawTimestampToken({tokenDer: container(etsiU.sigTst),
        coveredDer: Buffer.from(jws.signature, 'ascii'), tsaDer: timestamp.tsaDer, issuerDer: timestamp.issuerDer,
        policy: timestamp.policy});
      if (claim.decision !== 'SIGNED_CLAIM') fail(claim.reasons[0] ?? 'JADES_TIMESTAMP');
      stamp = {genTime: claim.genTime, genTimeMicros: claim.genTimeMicros, accuracyMicros: claim.accuracyMicros,
        claimedUpperBoundMicros: claim.claimedUpperBoundMicros, accuracySource: claim.accuracySource};
      assertSignerStarted(cert, claim.claimedUpperBoundMicros);
      if (lt === undefined) {
        if (etsiU.tstVD || etsiU.xVals || etsiU.rVals) fail('JADES_ETSIU_UNADMITTED');
      } else {
        if (!header.x5c) fail('JADES_SIGNING_CERTIFICATE_VALUE_MISSING');
        if (!etsiU.tstVD) fail('JADES_TIMESTAMP_VALIDATION_DATA_MISSING');
        if (!etsiU.xVals || !etsiU.rVals || typeof etsiU.rVals !== 'object' ||
            typeof etsiU.tstVD !== 'object' || !exactKeys(etsiU.tstVD, ['xVals'])) fail('JADES_VALIDATION_DATA');
        // Clause 5.3.5.2: xVals holds the signing-path CA and, when admitted,
        // the OCSP responder certificate; timestamp certificates go in tstVD.
        const signingPath = certificateValues(etsiU.xVals), timestampPath = certificateValues(etsiU.tstVD.xVals);
        const admittedLt = {...lt};
        const suppliedResponder = admittedLt.responderDer;
        const responderDer = suppliedResponder === undefined ? undefined :
          snapshotMtcBuffer(suppliedResponder, 'CADES_LT_CERTIFICATES');
        const expectedPath = [admittedLt.issuerDer, ...(responderDer === undefined ? [] : [responderDer])];
        if (!sameSet(signingPath, expectedPath) || !sameSet(timestampPath, [timestamp.tsaDer, timestamp.issuerDer]))
          fail('JADES_VALIDATION_DATA_PLACEMENT');
        const carried = [certificateDer, ...signingPath, ...timestampPath];
        const r = etsiU.rVals;
        if (!Object.keys(r).every(k => k === 'crlVals' || k === 'ocspVals')) fail('JADES_VALIDATION_DATA');
        const list = (name, kind) => (r[name] ?? []).map(text => ({kind, bytes: base64(text, 'JADES_VALIDATION_DATA')}));
        if ((r.crlVals !== undefined && !Array.isArray(r.crlVals)) || (r.ocspVals !== undefined && !Array.isArray(r.ocspVals)))
          fail('JADES_VALIDATION_DATA');
        // Revocation values added after the first arcTst go through these checks
        // when the MTC CA issued them; other added data is outside section 6.2.
        const laterRecords = later.flatMap(e => addedValues(e.value));
        longTerm = assessLongTermValues({carried, records: [...list('crlVals', 'CRL'), ...list('ocspVals', 'OCSP')],
          laterRecords, lt: {...admittedLt, responderDer}, timestamp, certificateDer, stamp}, held);
        crlEvidence = [...list('crlVals', 'CRL'), ...laterRecords].filter(x => x.kind === 'CRL').map(x => x.bytes);
        ocspEvidence = [...list('ocspVals', 'OCSP'), ...laterRecords].filter(x => x.kind === 'OCSP').map(x => x.bytes);
      }
    }
    const timing = [];
    if (archive !== undefined) {
      if (!archives.length) fail('JADES_ARCHIVE_TIMESTAMP_MISSING');
      // Clause 5.3.6.2.3 steps 1 b), 3 to 6 and 7a): payload, protected header and
      // signature value, each base64url and separated by '.', then a '.' and the
      // characters of every preceding etsiU element (without JSON quotes), in order.
      // Every token of an arcTst verifies under one admitted TSA, no TSA twice, and
      // covers every element before it, so its upper bound must not precede the latest lower bound of the
      // timestamp before it.
      // The tokens of one arcTst share an imprint algorithm, SHA-256 or SHA-512, not
      // weaker than that of the arcTst before it.
      let previousLower = BigInt(stamp.genTimeMicros) - BigInt(stamp.accuracyMicros);
      let previousAlgorithm = 'sha256';
      archiveTimestamps = archives.map(({index, value}, position) => {
        const covered = Buffer.from(`${jws.payload}.${jws.protected}.${jws.signature}.` + items.slice(0, index).join(''), 'ascii');
        const used = new Set();
        const tokens = container(value, true);
        const algorithms = tokens.map(tokenDer => tokenImprintAlgorithm(tokenDer) ?? 'sha256');
        const algorithm = algorithms[0];
        if (algorithms.some(a => a !== algorithm)) fail('JADES_ARCHIVE_ALGORITHM_MIXED');
        if (algorithm === 'sha256' && previousAlgorithm === 'sha512') fail('JADES_ARCHIVE_ALGORITHM_DOWNGRADE');
        previousAlgorithm = algorithm;
        const claims = tokens.map(tokenDer => {
          // The token verifies only under the admitted TSA its sid names.
          const at = selectTimestampAuthority(tokenDer, admitted);
          if (at < 0) fail('TIMESTAMP_SIGNER_MISMATCH');
          const a = admitted[at];
          const hold = {form: null};
          const claim = assessRawTimestampTokenHeld({tokenDer, coveredDer: covered,
            tsaDer: a.tsaDer, issuerDer: a.issuerDer, policy: a.policy, imprintAlgorithm: algorithm}, hold);
          held.form ??= hold.form;
          if (claim.decision !== 'SIGNED_CLAIM') fail(claim.reasons[0] ?? 'JADES_ARCHIVE_TIMESTAMP');
          if (used.has(at)) fail('JADES_ARCHIVE_TSA_REPEATED');
          used.add(at);
          const lowerMicros = BigInt(claim.genTimeMicros) - BigInt(claim.accuracyMicros);
          if (BigInt(claim.claimedUpperBoundMicros) < previousLower) fail('JADES_LTA_TIME_ORDER');
          timing.push({tsa: at, lowerMicros, upperMicros: BigInt(claim.claimedUpperBoundMicros), position, held: hold.form !== null});
          return claim;
        });
        const uppers = claims.map(c => BigInt(c.claimedUpperBoundMicros));
        const minUpper = uppers.reduce((a, b) => (b < a ? b : a)), maxUpper = uppers.reduce((a, b) => (b > a ? b : a));
        previousLower = timing.filter(t => t.position === position).map(t => t.lowerMicros).reduce((a, b) => (b > a ? b : a));
        return {genTime: claims[0].genTime, claimedUpperBoundMicros: minUpper.toString(),
          maxUpperBoundMicros: maxUpper.toString(),
          tokens: claims.map(c => ({tsaSha256: c.tsaSha256, genTime: c.genTime, claimedUpperBoundMicros: c.claimedUpperBoundMicros,
            accuracySource: c.accuracySource}))};
      });
      // Archive TSA revocation evidence among the carried CRLs, used only negatively and for its time;
      // the parallel tokens of one arcTst share a position.
      tsaCheck = chainTsaStatus({evaluatedAt: lt.evaluatedAt, stamps: timing, admitted, crls: crlEvidence, ocsps: ocspEvidence,
        signature: {...timestamp, lowerMicros: BigInt(stamp.genTimeMicros) - BigInt(stamp.accuracyMicros),
          upperMicros: BigInt(stamp.claimedUpperBoundMicros)}});
      if (tsaCheck.failure?.decision === 'REJECTED') fail(tsaCheck.failure.code);
      assertEvaluationTime(lt.evaluatedAt, {uppers: timing.map(t => t.upperMicros), records: [tsaCheck.latestRecordAt]});
      archiveTimestamps.flatMap(a => a.tokens).forEach((token, k) => Object.assign(token, tsaCheck.statuses[k]));
    }
    issuanceOpen ??= longTerm?.issuanceOpen ?? null;
    // An unsupported record about a TSA, after every REJECTED check and before an INDETERMINATE result.
    if (tsaCheck?.failure?.decision === 'UNSUPPORTED') fail(tsaCheck.failure.code);
    if (issuanceOpen) fail(issuanceOpen);
    // After every REJECTED check; without a signature timestamp (B-B) the validity is only reported.
    if (stamp) assertSignerCovered(cert, stamp.claimedUpperBoundMicros);
    if (longTerm) assertStatusCovered(longTerm, lt.evaluatedAt, tsaCheck?.firstSupportedUpperMicros ?? null);
    // The claimed signing time is iat.
    if (timestampDelaySeconds !== undefined) assertTimestampDelay(header.iat, timestampDelaySeconds, stamp.claimedUpperBoundMicros);
    const unsupported = tsaCheck?.failure, newest = tsaCheck?.newestSupported;
    if (longTerm && !unsupported) assertTsaCertificatesCovered(lt.evaluatedAt, [
      {authorities: [timestamp], upperMicros: BigInt(stamp.claimedUpperBoundMicros)},
      ...archiveTimestamps.map((a, position) => ({authorities: timing.filter(t => t.position === position).map(t => admitted[t.tsa]),
        upperMicros: BigInt(a.maxUpperBoundMicros)}))]);
    return {decision: unsupported ? 'INDETERMINATE' : archiveTimestamps.length ? 'JADES_LTA_BOUND_CLAIMS'
      : longTerm ? 'JADES_LT_BOUND_CLAIMS' : 'JADES_BOUND_CLAIMS', reason: unsupported ? unsupported.code : null, jwsSha256,
      certificateSha256: cert.sha256, mtcRevision: issuance.mtcRevision, ...signer.details,
      signerCertificateValidity: {notBefore: cert.validFrom, notAfter: cert.validUntil},
      ...(keyUsagePeriod ? {signerPrivateKeyUsagePeriod: keyUsagePeriod} : {}), signingTime: header.iat,
      payloadSha256: digest(Buffer.from(jws.payload, 'base64url')).toString('hex'),
      timestamp: stamp && {genTime: stamp.genTime, claimedUpperBoundMicros: stamp.claimedUpperBoundMicros,
        accuracySource: stamp.accuracySource, ...(tsaCheck?.signatureStatus ?? {})},
      ...(longTerm ? {longTerm} : {}),
      ...(archiveTimestamps.length ? {archiveTimestamps,
        // Elements after the last arcTst are allowed and unprotected.
        unprotectedValidationData: {elements: later.filter(e => e.index > archives[archives.length - 1].index).length},
        ...(newest >= 0 ? {existenceAtMicros: archiveTimestamps[newest].claimedUpperBoundMicros} : {})} : {})};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: jadesDecisionOf(error.code),
      reason: error.code, jwsSha256};
  }
}

// The decision of a code that ends the call: the codes without the suffix _UNSUPPORTED that leave the result open.
const OPEN_CODES = [...MTC_ISSUANCE_OPEN, RESPONDER_KEY_CERTIFICATE_UNDECIDED, 'CADES_LT_CERTIFICATE_ON_HOLD', 'CRL_REVOKED_GROUP_TIME_UNKNOWN', 'TARGET_NO_REVOCATION_AVAILABLE', 'SIGNER_CERT_OUT_OF_BOUNDS', 'REVOCATION_ISSUER_OUT_OF_BOUNDS', 'TSA_CERT_OUT_OF_BOUNDS', ...STATUS_AFTER_EXPIRY,
  'SIGNER_PRIVATE_KEY_USAGE_UNPROVEN', 'TIMESTAMP_DELAY_SIGNING_TIME_MISSING', 'TIMESTAMP_DELAY_EXCEEDED'];
export const jadesDecisionOf = code => code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : OPEN_CODES.includes(code) ? 'INDETERMINATE' : 'REJECTED';

// The JAdES entry before its held outcome (profile section P1.2.19), for tests of the steps: a held arcTst TSA form fault is in
// held.form and a held name constraints fault of the signer in held.signer, and the result is the one the entry would give
// without that report. Its result is not a conclusion; no module imports it.
export function assessJadesMtcSignatureHeld(input, held) {
  if (!held || typeof held !== 'object') throw new TypeError('assessJadesMtcSignatureHeld needs a held object');
  return classicalEntry('JADES', input?.lt?.evaluatedAt, input, () => jadesSignature(input, held));
}
// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessJadesMtcSignature(input) {
  return classicalEntry('JADES', input?.lt?.evaluatedAt, input, () => assessJadesMtcSignature_unchecked(input));
}
