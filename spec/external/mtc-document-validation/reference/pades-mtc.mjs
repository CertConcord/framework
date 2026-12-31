import {createHash} from 'node:crypto';
import {DerError, byteKeys, children, expect, hasRepeat, node, one, raw} from './der.mjs';
import {MTC_ISSUANCE_OPEN} from './raw-mtc-issuance.mjs';
import {RESPONDER_KEY_CERTIFICATE_UNDECIDED} from './raw-status.mjs';
import {STATUS_AFTER_EXPIRY, assertStatusCovered, assessCadesForPdf, assertEvaluationTime, assessLongTermValues} from './cades-mtc.mjs';
import {captureMtcSignerRelative} from './raw-mtc-relative.mjs';
import {assertSignerCovered, assertTimestampDelay, certificate, classicalEntry} from './cert-der.mjs';
import {assertTsaCertificatesCovered, chainTsaStatus, heldArchiveOutcome, heldSignerOutcome} from './archive-tsa-status.mjs';
import {archiveAuthorities, assessRawTimestampTokenHeld, selectTimestampAuthority, tokenImprintAlgorithm} from './raw-timestamp.mjs';

const fail = code => { throw new DerError(code); };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const WHITE = new Set([0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x20]);
const DELIM = new Set([...'()<>[]{}/%'].map(c => c.charCodeAt(0)));

// A bounded reader for the classic-xref PDF 1.7 subset of section 6.5: direct
// objects, literal and hexadecimal strings, arrays, dictionaries, indirect
// references and unfiltered streams. Anything else rejects.
class Reader {
  constructor(bytes, at) { this.b = bytes; this.at = at; }
  skip() {
    for (;;) {
      while (this.at < this.b.length && WHITE.has(this.b[this.at])) this.at++;
      if (this.b[this.at] !== 0x25) return;
      while (this.at < this.b.length && this.b[this.at] !== 0x0a && this.b[this.at] !== 0x0d) this.at++;
    }
  }
  word() {
    this.skip();
    const start = this.at;
    while (this.at < this.b.length && !WHITE.has(this.b[this.at]) && !DELIM.has(this.b[this.at])) this.at++;
    return this.b.subarray(start, this.at).toString('latin1');
  }
  expectWord(text) { if (this.word() !== text) fail('PADES_SYNTAX'); }
  value() {
    this.skip();
    const c = this.b[this.at];
    if (c === 0x2f) { this.at++; return {name: this.word()}; }
    if (c === 0x28) return this.literal();
    if (c === 0x3c && this.b[this.at + 1] === 0x3c) return this.dictionary();
    if (c === 0x3c) return this.hex();
    if (c === 0x5b) {
      this.at++;
      const items = [];
      for (;;) {
        this.skip();
        if (this.b[this.at] === 0x5d) { this.at++; return {array: items}; }
        if (this.at >= this.b.length) fail('PADES_SYNTAX');
        items.push(this.value());
      }
    }
    const token = this.word();
    if (token === 'true' || token === 'false') return {bool: token === 'true'};
    if (token === 'null') return {null: true};
    if (!/^[+-]?(\d+(\.\d*)?|\.\d+)$/.test(token)) fail('PADES_SYNTAX');
    if (/^\d+$/.test(token)) {
      const save = this.at;
      const gen = this.word();
      if (/^\d+$/.test(gen) && this.word() === 'R') return {ref: Number(token), gen: Number(gen)};
      this.at = save;
    }
    return {number: token};
  }
  literal() {
    const start = this.at++;
    let depth = 1;
    while (depth) {
      if (this.at >= this.b.length) fail('PADES_SYNTAX');
      const c = this.b[this.at++];
      if (c === 0x5c) this.at++;
      else if (c === 0x28) depth++;
      else if (c === 0x29) depth--;
    }
    return {literal: this.b.subarray(start + 1, this.at - 1).toString('latin1'), start, end: this.at};
  }
  hex() {
    const start = this.at++;
    const close = this.b.indexOf(0x3e, this.at);
    if (close < 0) fail('PADES_SYNTAX');
    this.at = close + 1;
    return {hex: this.b.subarray(start + 1, close).toString('latin1'), start, end: this.at};
  }
  dictionary() {
    this.at += 2;
    const entries = new Map();
    for (;;) {
      this.skip();
      if (this.b[this.at] === 0x3e && this.b[this.at + 1] === 0x3e) { this.at += 2; return {dict: entries}; }
      const key = this.value();
      if (!key.name || entries.has(key.name)) fail('PADES_SYNTAX');
      entries.set(key.name, this.value());
    }
  }
}

const canonical = value => JSON.stringify(value, (k, v) =>
  v instanceof Map ? [...v.entries()].sort() : k === 'start' || k === 'end' ? undefined : v);
const integer = value => value && typeof value.number === 'string' && /^\d+$/.test(value.number)
  ? Number(value.number) : null;

function indirect(bytes, offset, number) {
  const r = new Reader(bytes, offset);
  if (r.word() !== String(number) || r.word() !== '0' || r.word() !== 'obj') fail('PADES_XREF');
  const value = r.value();
  r.skip();
  let stream = null;
  const save = r.at;
  if (r.word() === 'stream') {
    if (!value.dict) fail('PADES_SYNTAX');
    if (value.dict.has('Filter') || value.dict.has('DecodeParms')) fail('PADES_STREAM_FILTER_UNSUPPORTED');
    const length = integer(value.dict.get('Length'));
    if (length === null) fail('PADES_SYNTAX');
    let at = r.at;
    if (bytes[at] === 0x0d) at++;
    if (bytes[at++] !== 0x0a) fail('PADES_SYNTAX');
    stream = Buffer.from(bytes.subarray(at, at + length));
    r.at = at + length;
    r.expectWord('endstream');
  } else r.at = save;
  r.expectWord('endobj');
  const type = value.dict?.get('Type')?.name;
  if (type === 'ObjStm') fail('PADES_OBJECT_STREAM_UNSUPPORTED');
  if (type === 'XRef') fail('PADES_XREF_STREAM_UNSUPPORTED');
  return {value, stream, offset, end: r.at};
}

// Revisions follow the startxref and Prev chain from the end of the file: each
// revision ends with its own startxref, that offset and %%EOF, the next revision
// starts right after it, and the last one ends the file. A later revision holds
// only whitespace before its first object or its xref section.
function xrefSection(bytes, offset) {
  const x = new Reader(bytes, offset);
  const keyword = x.word();
  if (/^\d+$/.test(keyword)) fail('PADES_XREF_STREAM_UNSUPPORTED');
  if (keyword !== 'xref') fail('PADES_XREF');
  const entries = [];
  for (;;) {
    const first = x.word();
    if (first === 'trailer') break;
    const count = x.word();
    if (!/^\d+$/.test(first) || !/^\d+$/.test(count)) fail('PADES_XREF');
    x.skip();
    for (let i = 0; i < Number(count); i++) {
      const entry = bytes.subarray(x.at, x.at + 20).toString('latin1');
      const m = /^(\d{10}) (\d{5}) ([nf])(?: \r| \n|\r\n)$/.exec(entry);
      if (!m) fail('PADES_XREF');
      x.at += 20;
      if (m[3] === 'n') {
        if (m[2] !== '00000') fail('PADES_XREF');
        entries.push([Number(first) + i, Number(m[1])]);
      }
    }
  }
  const trailer = x.value();
  if (!trailer.dict) fail('PADES_XREF');
  if (trailer.dict.has('Encrypt')) fail('PADES_ENCRYPTED_UNSUPPORTED');
  if (x.word() !== 'startxref' || x.word() !== String(offset)) fail('PADES_XREF');
  let end = x.at;
  while (end < bytes.length && WHITE.has(bytes[end])) end++;
  // From the xref offset to %%EOF: only the section, trailer and startxref, no comments.
  if (bytes.toString('latin1', end, end + 5) !== '%%EOF' || bytes.subarray(offset, end).includes(0x25)) fail('PADES_XREF');
  end += 5;
  // Exactly one EOL, LF or CRLF, ends the revision.
  if (bytes[end] === 0x0d && bytes[end + 1] === 0x0a) end += 2;
  else if (bytes[end] === 0x0a) end += 1;
  else fail('PADES_XREF');
  return {entries, trailer: trailer.dict, end};
}

function revisions(bytes) {
  if (!bytes.subarray(0, 9).toString('latin1').startsWith('%PDF-1.7')) fail('PADES_VERSION_UNSUPPORTED');
  const tail = /startxref\s+(\d+)\s+%%EOF(?:\r\n|\n)$/.exec(bytes.subarray(Math.max(0, bytes.length - 64)).toString('latin1'));
  if (!tail) fail('PADES_XREF');
  const sections = [];
  let offset = Number(tail[1]);
  for (;;) {
    if (sections.length >= 64 || offset >= bytes.length) fail('PADES_XREF');
    const section = xrefSection(bytes, offset);
    sections.unshift({offset, ...section});
    const prev = section.trailer.get('Prev');
    if (prev === undefined) break;
    const previous = integer(prev);
    // The contiguity check below makes the Prev offsets strictly decreasing.
    if (previous === null) fail('PADES_XREF');
    offset = previous;
  }
  const list = [];
  let start = 0;
  for (const section of sections) {
    if (section.offset < start || section.end <= section.offset) fail('PADES_XREF');
    // The objects are read in the order of their offsets, one that several entries name once, and none reaches over the
    // next one or into the cross-reference section of its revision.
    const objects = new Map(), read = new Map();
    let end = start;
    for (const [number, at] of [...section.entries].sort((a, b) => a[1] - b[1])) {
      if (read.get(at)?.number === number) continue;
      if (at < end || at >= section.offset) fail('PADES_XREF');
      const object = indirect(bytes, at, number);
      end = object.end;
      if (end > section.offset) fail('PADES_XREF');
      read.set(at, {number, object});
    }
    for (const [number, at] of section.entries) objects.set(number, read.get(at).object);
    // A later revision is exactly its listed objects in offset order, separated
    // by whitespace only, up to its cross-reference section.
    if (list.length) {
      let at = start;
      for (const object of [...objects.values()].sort((a, b) => a.offset - b.offset)) {
        if (object.offset < at || bytes.subarray(at, object.offset).some(b => !WHITE.has(b))) fail('PADES_XREF');
        at = object.end;
      }
      if (bytes.subarray(at, section.offset).some(b => !WHITE.has(b))) fail('PADES_XREF');
    }
    list.push({start, end: section.end, objects, trailer: section.trailer, startxref: section.offset});
    start = section.end;
  }
  // The tail match only names the last offset; the revision read from it must also
  // end at the end of the file, or appended bytes would belong to no revision.
  if (list[list.length - 1].end !== bytes.length) fail('PADES_XREF');
  return list;
}

function resolve(revs, upto, value) {
  if (!value?.ref && value?.ref !== 0) return value;
  for (let i = upto; i >= 0; i--) if (revs[i].objects.has(value.ref)) return revs[i].objects.get(value.ref).value;
  fail('PADES_SYNTAX');
}

// The signature dictionary, the gapless ByteRange of EN 319 142-1 V1.3.1 clause
// 4.1 a) and the DER SignedData in Contents followed only by zero bytes.
function signedRevision(bytes, revs) {
  const first = revs[0];
  const root = first.trailer.get('Root');
  const catalog = resolve(revs, 0, root);
  if (!catalog?.dict) fail('PADES_SYNTAX');
  if (catalog.dict.has('DSS')) fail('PADES_DSS_PLACEMENT');
  const form = resolve(revs, 0, catalog.dict.get('AcroForm'));
  const fields = resolve(revs, 0, form?.dict?.get('Fields'))?.array;
  if (!fields) fail('PADES_SIGNATURE_FIELDS');
  const signatures = fields.map(f => resolve(revs, 0, f)).filter(f => f?.dict?.get('FT')?.name === 'Sig');
  if (signatures.length !== 1 || fields.length !== 1) fail('PADES_SIGNATURE_FIELDS');
  const signature = resolve(revs, 0, signatures[0].dict.get('V'));
  if (!signature?.dict) fail('PADES_SYNTAX');
  if (signature.dict.get('SubFilter')?.name !== 'ETSI.CAdES.detached') fail('PADES_SUBFILTER_UNSUPPORTED');
  const {der, covered} = rangeAndContents(bytes, signature.dict, first.end);
  const m = signature.dict.get('M')?.literal;
  if (m === undefined) fail('PADES_SIGNING_TIME_MISSING');
  if (!/^D:\d{14}(Z|[+-]\d{2}'\d{2}'?)$/.test(m)) fail('PADES_SIGNING_TIME');
  return {signedData: der, signedBytes: covered, catalog, root, signingTime: m};
}

// The gapless ByteRange of clause 4.1 a) up to the revision end, and the DER
// object in Contents followed only by zero bytes.
function rangeAndContents(bytes, dict, end) {
  const values = dict.get('ByteRange')?.array?.map(integer);
  // A non-integer entry is null and fails the coverage equation below.
  if (!values || values.length !== 4) fail('PADES_BYTE_RANGE');
  const contents = dict.get('Contents');
  if (!contents?.hex) fail('PADES_CONTENTS');
  const [zero, a, b, c] = values;
  if (zero !== 0 || a !== contents.start || b !== contents.end || b + c !== end) fail('PADES_BYTE_RANGE');
  if (!/^([0-9A-Fa-f]{2})*$/.test(contents.hex)) fail('PADES_CONTENTS');
  const der = Buffer.from(contents.hex, 'hex');
  const outer = node(der);
  if (der.subarray(outer.end).some(x => x !== 0)) fail('PADES_CONTENTS');
  return {der: Buffer.from(der.subarray(0, outer.end)),
    covered: Buffer.concat([bytes.subarray(0, a), bytes.subarray(b, b + c)])};
}

// Document timestamp dictionary keys that EN 319 142-1 V1.3.1 clause 5.4.3 says
// shall not or should not be present; this subset rejects both.
const DTS_KEYS_REJECTED = ['Cert', 'Reference', 'Changes', 'R', 'Prop_AuthTime', 'Prop_AuthType',
  'Name', 'M', 'Location', 'Reason', 'ContactInfo'];
const strip = (dict, key) => new Map([...dict].filter(([k]) => k !== key));
const refsEqual = (a, b) => canonical(a) === canonical(b);

function dssLists(revs, at, dss, isNew) {
  if (dss.dict.has('VRI')) fail('PADES_VRI');
  const lists = {Certs: [], CRLs: [], OCSPs: []}, numbers = [];
  for (const [key, list] of dss.dict) {
    if (key === 'Type' && list.name === 'DSS') continue;
    if (!['Certs', 'CRLs', 'OCSPs'].includes(key) || !list.array) fail('PADES_DSS');
    lists[key] = list.array.map(ref => {
      if (ref.ref === undefined) fail('PADES_DSS');
      numbers.push(ref.ref);
      for (let i = at; i >= 1; i--) if (revs[i].objects.has(ref.ref)) {
        if (i === at && !isNew(ref.ref)) fail('PADES_LATER_REVISION');
        const stream = revs[i].objects.get(ref.ref).stream;
        if (!stream) fail('PADES_DSS');
        return stream;
      }
      fail('PADES_DSS');
    });
  }
  return {lists, numbers};
}

// Each later revision either adds or updates the DSS, or adds one document
// timestamp (clause 5.4.3; table 1 additional requirements w), x) and y)). Only
// the catalog and, for a document timestamp, the page of its widget may be
// redefined, each equal to its previous version apart from one appended entry;
// every other object it defines uses a new object number.
function laterRevisions(bytes, revs, signed, admitArchive) {
  let catalog = signed.catalog.dict, dss = null, dssSinceStamp = false, atFirst = null, atLast = null;
  const stamps = [];
  for (let i = 1; i < revs.length; i++) {
    const defined = [...revs[i].objects.keys()];
    const isNew = number => !revs.slice(0, i).some(rev => rev.objects.has(number));
    const root = revs[i].trailer.get('Root');
    if (root?.ref !== signed.root.ref) fail('PADES_LATER_REVISION');
    const next = resolve(revs, i, root);
    if (!next?.dict) fail('PADES_LATER_REVISION');
    const timestamps = defined.filter(n => revs[i].objects.get(n).value.dict?.get('Type')?.name === 'DocTimeStamp');
    if (!timestamps.length) {
      const dssRef = next.dict.get('DSS');
      const dict = resolve(revs, i, dssRef);
      if (!dict?.dict || !revs[i].objects.has(dssRef.ref) || !isNew(dssRef.ref)) fail('PADES_LATER_REVISION');
      if (!refsEqual(strip(next.dict, 'DSS'), strip(catalog, 'DSS'))) fail('PADES_LATER_REVISION');
      const {lists, numbers} = dssLists(revs, i, dict, isNew);
      const allowed = new Set([signed.root.ref, dssRef.ref, ...numbers]);
      // The DSS dictionary and streams are checked as new objects above and in dssLists.
      for (const n of defined) if (!allowed.has(n)) fail('PADES_LATER_REVISION');
      // Requirement x): a DSS update keeps every earlier certificate and status record
      // in its place and may append more.
      const prefix = (old, now) => old.length <= now.length && old.every((b, k) => b.equals(now[k]));
      if (dss && (!prefix(dss.Certs, lists.Certs) || !prefix(dss.CRLs, lists.CRLs) || !prefix(dss.OCSPs, lists.OCSPs)))
        fail('PADES_DSS');
      dss = lists;
      dssSinceStamp = true;
      catalog = next.dict;
      continue;
    }
    if (!admitArchive) fail('PADES_DOC_TIMESTAMP_UNADMITTED');
    if (!dss || (stamps.length && !dssSinceStamp)) fail('PADES_LTA_ORDER');
    if (timestamps.length !== 1) fail('PADES_LATER_REVISION');
    const form = next.dict.get('AcroForm')?.dict, previousForm = catalog.get('AcroForm')?.dict;
    const fields = form?.get('Fields')?.array, previousFields = previousForm?.get('Fields')?.array;
    if (!fields || !previousFields || fields.length !== previousFields.length + 1 ||
        !refsEqual(fields.slice(0, -1), previousFields) ||
        !refsEqual(strip(form, 'Fields'), strip(previousForm, 'Fields')) ||
        !refsEqual(strip(next.dict, 'AcroForm'), strip(catalog, 'AcroForm'))) fail('PADES_LATER_REVISION');
    const fieldRef = fields[fields.length - 1].ref;
    const field = revs[i].objects.get(fieldRef)?.value?.dict;
    // The field and stamp numbers are checked as new by the revision whitelist below.
    if (!field || field.get('FT')?.name !== 'Sig') fail('PADES_LATER_REVISION');
    const stampRef = field.get('V')?.ref, pageRef = field.get('P')?.ref;
    if (stampRef !== timestamps[0] || !isNew(stampRef)) fail('PADES_LATER_REVISION');
    const page = revs[i].objects.get(pageRef)?.value?.dict, previousPage = resolve(revs, i - 1, {ref: pageRef})?.dict;
    const annots = page?.get('Annots')?.array, previousAnnots = previousPage?.get('Annots')?.array;
    if (!page || !previousPage || !annots || !previousAnnots || annots.length !== previousAnnots.length + 1 ||
        !refsEqual(annots.slice(0, -1), previousAnnots) || annots[annots.length - 1].ref !== fieldRef ||
        !refsEqual(strip(page, 'Annots'), strip(previousPage, 'Annots'))) fail('PADES_LATER_REVISION');
    const allowed = new Set([signed.root.ref, pageRef, fieldRef, stampRef]);
    for (const n of defined)
      if (!allowed.has(n) || (n !== signed.root.ref && n !== pageRef && !isNew(n))) fail('PADES_LATER_REVISION');
    const stamp = revs[i].objects.get(stampRef).value.dict;
    if (stamp.get('SubFilter')?.name !== 'ETSI.RFC3161') fail('PADES_SUBFILTER_UNSUPPORTED');
    if (DTS_KEYS_REJECTED.some(k => stamp.has(k))) fail('PADES_DOC_TIMESTAMP_KEY');
    if (stamp.has('V') && integer(stamp.get('V')) !== 0) fail('PADES_DOC_TIMESTAMP_KEY');
    const {der, covered} = rangeAndContents(bytes, stamp, revs[i].end);
    stamps.push({token: der, covered});
    atFirst ??= dss;
    atLast = dss;
    dssSinceStamp = false;
    catalog = next.dict;
  }
  const lists = d => d && {certificates: d.Certs, crls: d.CRLs, ocsps: d.OCSPs};
  return {dss: lists(dss), atFirst: lists(atFirst), atLast: lists(atLast), stamps};
}

function signingCertificatePresent(signedData, certificateDer) {
  const sd = children(children(expect(children(one(signedData, 0x30))[1], 0xa0))[0]);
  const certs = sd.find(n => raw(n)[0] === 0xa0);
  if (!certs || !children(certs).some(c => Buffer.from(raw(c)).equals(certificateDer)))
    fail('PADES_SIGNING_CERTIFICATE');
}

// Section 6.5. A PAdES baseline signature (EN 319 142-1 V1.3.1) over a PDF 1.7
// revision with one ETSI.CAdES.detached signature field: the ByteRange bytes are
// the section 6.1 document, and at B-LT the DSS of a later revision carries the
// section 6.2 certificates and status records.
// A /M value D:YYYYMMDDHHmmSS followed by Z or an offset +HH'mm' or -HH'mm', as UTC seconds. Read only with a time-stamp
// delay constraint: a value that names no calendar time (month 13, hour 24, an offset hour above 23, a day past the end of
// its month) is then PADES_SIGNING_TIME.
function pdfDateSeconds(m) {
  const [, y, mo, d, h, mi, s, zone, zh, zm] = /^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|([+-]\d{2})'(\d{2})'?)$/.exec(m);
  // setUTCFullYear keeps years 0 to 99 in their own century, which Date.UTC would move to 1900 to 1999.
  const utc = (month, day, hour = 0, minute = 0, second = 0) => {
    const t = new Date(0);
    t.setUTCFullYear(+y, month, day);
    t.setUTCHours(hour, minute, second, 0);
    return t.getTime() / 1000;
  };
  const days = new Date(utc(+mo, 0) * 1000).getUTCDate();
  if (+mo < 1 || +mo > 12 || +d < 1 || +d > days || +h > 23 || +mi > 59 || +s > 59 ||
      (zone !== 'Z' && (Math.abs(+zh) > 23 || +zm > 59))) fail('PADES_SIGNING_TIME');
  const local = utc(+mo - 1, +d, +h, +mi, +s);
  return zone === 'Z' ? local : local - (zh[0] === '-' ? -1 : 1) * (Math.abs(+zh) * 3600 + +zm * 60);
}

// A form fault of a document timestamp TSA certificate is held through the token and archive TSA status steps and reported here
// (profile section P1.2.19).
function assessPadesMtcSignature_unchecked(input) {
  const held = {form: null};
  return heldArchiveOutcome(heldSignerOutcome(padesSignature(input, held), held.signer), held.form);
}

function padesSignature({pdfBytes, certificateDer, mtcPolicy, relative, timestamp, lt, archive,
  timestampDelaySeconds}, held) {
  if (!Buffer.isBuffer(pdfBytes) || !Buffer.isBuffer(certificateDer)) fail('PADES_INPUT');
  if (timestampDelaySeconds !== undefined && (timestamp === undefined || !Number.isSafeInteger(timestampDelaySeconds) ||
      timestampDelaySeconds < 0)) fail('PADES_INPUT');
  const capturedRelative = captureMtcSignerRelative(relative);
  // A C2SP note proves the signer at B-B and B-T only.
  if (capturedRelative.mixed || (capturedRelative.note && lt !== undefined)) fail('PADES_INPUT');
  relative = capturedRelative.relative;
  if (lt !== undefined && (timestamp === undefined || !lt || !Buffer.isBuffer(lt.issuerDer) ||
      !Number.isSafeInteger(lt.evaluatedAt) || lt.evaluatedAt < 0 || !lt.statusPolicy ||
      typeof lt.statusPolicy.sourceId !== 'string')) fail('PADES_INPUT');
  // The archive admission is one TSA or an array of one to four distinct TSAs.
  const admitted = archive === undefined ? null : archiveAuthorities(archive);
  if (archive !== undefined && (lt === undefined || !admitted)) fail('PADES_INPUT');
  // One issuance input; a landmark-relative signing certificate's status uses the same
  // section 3.5 inputs, so lt.mtcPolicy is then not given.
  if ((mtcPolicy === undefined) === (relative === undefined) ||
      (relative !== undefined && lt !== undefined && lt.mtcPolicy !== undefined)) fail('PADES_INPUT');
  if (relative !== undefined && lt !== undefined) lt = {...lt, relative};
  const pdfSha256 = digest(pdfBytes);
  try {
    const revs = revisions(pdfBytes);
    const signed = signedRevision(pdfBytes, revs);
    // With a time-stamp delay constraint /M must name a calendar time, checked before any INDETERMINATE outcome.
    const claimed = timestampDelaySeconds === undefined ? undefined : pdfDateSeconds(signed.signingTime);
    const {dss, atFirst, atLast, stamps} = laterRevisions(pdfBytes, revs, signed, archive !== undefined);
    const cades = assessCadesForPdf({signedDataDer: signed.signedData, documentDer: signed.signedBytes,
      certificateDer, ...(relative === undefined ? {mtcPolicy} : {relative}), ...(timestamp ? {timestamp} : {})});
    if (cades.decision !== 'CADES_BOUND_CLAIMS') return {decision: cades.decision, reason: cades.reason, pdfSha256};
    signingCertificatePresent(signed.signedData, certificateDer);
    let longTerm = null;
    if (lt !== undefined) {
      if (!dss) fail('PADES_DSS_MISSING');
      // Every DSS certificate appears once. (A status record may repeat, as in an
      // update that appends the same response again.)
      if (hasRepeat(dss.certificates)) fail('PADES_DSS');
      // With document timestamps, the section 6.2 certificate set is the DSS at the
      // first one; a status record added later is checked when the MTC CA issued it.
      const base = atFirst ?? dss;
      const records = d => [...d.crls.map(bytes => ({kind: 'CRL', bytes})), ...d.ocsps.map(bytes => ({kind: 'OCSP', bytes}))];
      const key = byteKeys(), initial = records(base), initialBytes = new Set(initial.map(i => key(i.bytes)));
      longTerm = assessLongTermValues({carried: base.certificates, records: initial,
        laterRecords: records(dss).filter(r => !initialBytes.has(key(r.bytes))),
        lt, timestamp, certificateDer, stamp: cades.timestamp}, held);
    } else if (dss) fail('PADES_DSS_UNADMITTED');
    // Each document timestamp covers the earlier revisions, so its upper bound must not precede the
    // previous timestamp's lower bound.
    // Each imprints with SHA-256 or SHA-512, not weaker than the one before it.
    let previousLower = cades.timestamp && BigInt(cades.timestamp.genTimeMicros) - BigInt(cades.timestamp.accuracyMicros);
    let previousAlgorithm = 'sha256';
    const timing = [];
    const documentTimestamps = stamps.map(({token, covered}) => {
      const algorithm = tokenImprintAlgorithm(token) ?? 'sha256';
      if (algorithm === 'sha256' && previousAlgorithm === 'sha512') fail('PADES_DOC_TIMESTAMP_ALGORITHM_DOWNGRADE');
      previousAlgorithm = algorithm;
      // The token verifies only under the admitted TSA its sid names.
      const at = selectTimestampAuthority(token, admitted);
      if (at < 0) fail('TIMESTAMP_SIGNER_MISMATCH');
      const tsa = admitted[at];
      const hold = {form: null};
      const claim = assessRawTimestampTokenHeld({tokenDer: token, coveredDer: covered, tsaDer: tsa.tsaDer,
        issuerDer: tsa.issuerDer, policy: tsa.policy, imprintAlgorithm: algorithm}, hold);
      held.form ??= hold.form;
      if (claim.decision !== 'SIGNED_CLAIM') fail(claim.reasons[0] ?? 'PADES_DOC_TIMESTAMP');
      const lowerMicros = BigInt(claim.genTimeMicros) - BigInt(claim.accuracyMicros);
      if (BigInt(claim.claimedUpperBoundMicros) < previousLower) fail('PADES_LTA_TIME_ORDER');
      previousLower = lowerMicros;
      timing.push({tsa: at, lowerMicros, upperMicros: BigInt(claim.claimedUpperBoundMicros), held: hold.form !== null});
      return {genTime: claim.genTime, claimedUpperBoundMicros: claim.claimedUpperBoundMicros, tsaSha256: claim.tsaSha256,
        accuracySource: claim.accuracySource};
    });
    if (archive !== undefined && !documentTimestamps.length) fail('PADES_DOC_TIMESTAMP_MISSING');
    // TSA revocation evidence among the DSS CRLs and OCSP responses, used only negatively and for its time;
    // the signature timestamp heads the chain.
    const tsaCheck = documentTimestamps.length ? chainTsaStatus({evaluatedAt: lt.evaluatedAt, stamps: timing, admitted, crls: dss.crls, ocsps: dss.ocsps,
      signature: {...timestamp, lowerMicros: BigInt(cades.timestamp.genTimeMicros) - BigInt(cades.timestamp.accuracyMicros),
        upperMicros: BigInt(cades.timestamp.claimedUpperBoundMicros)}}) : null;
    if (tsaCheck?.failure?.decision === 'REJECTED') fail(tsaCheck.failure.code);
    if (tsaCheck) assertEvaluationTime(lt.evaluatedAt, {uppers: timing.map(t => t.upperMicros), records: [tsaCheck.latestRecordAt]});
    documentTimestamps.forEach((stamp, k) => Object.assign(stamp, tsaCheck.statuses[k]));
    // An unsupported record about a TSA, after every REJECTED check and before an INDETERMINATE result.
    if (tsaCheck?.failure?.decision === 'UNSUPPORTED') fail(tsaCheck.failure.code);
    // An unavailable cosigner key of the signer or of a status delegate, after every REJECTED check.
    const issuanceOpen = cades.issuanceOpen ?? longTerm?.issuanceOpen;
    if (issuanceOpen) fail(issuanceOpen);
    // After every REJECTED check; without a signature timestamp (B-B) the validity is only reported.
    if (cades.timestamp) assertSignerCovered(certificate(certificateDer), cades.timestamp.claimedUpperBoundMicros);
    if (longTerm) assertStatusCovered(longTerm, lt.evaluatedAt, tsaCheck?.firstSupportedUpperMicros ?? null);
    // The claimed signing time is /M.
    if (timestampDelaySeconds !== undefined) assertTimestampDelay(claimed, timestampDelaySeconds, cades.timestamp.claimedUpperBoundMicros);
    const unsupported = tsaCheck?.failure, newest = tsaCheck?.newestSupported;
    if (longTerm && !unsupported) assertTsaCertificatesCovered(lt.evaluatedAt, [
      {authorities: [timestamp], upperMicros: BigInt(cades.timestamp.claimedUpperBoundMicros)},
      ...timing.map(t => ({authorities: [admitted[t.tsa]], upperMicros: t.upperMicros}))]);
    return {decision: unsupported ? 'INDETERMINATE' : documentTimestamps.length ? 'PADES_LTA_BOUND_CLAIMS'
      : longTerm ? 'PADES_LT_BOUND_CLAIMS' : 'PADES_BOUND_CLAIMS', reason: unsupported ? unsupported.code : null, pdfSha256,
      signedRevisionSha256: digest(pdfBytes.subarray(0, revs[0].end)), signingTime: signed.signingTime,
      mtcRevision: cades.mtcRevision, certificateSha256: cades.certificateSha256,
      signerCertificateValidity: cades.signerCertificateValidity,
      ...(cades.signerPrivateKeyUsagePeriod ? {signerPrivateKeyUsagePeriod: cades.signerPrivateKeyUsagePeriod} : {}),
      issuance: cades.issuance, ...(cades.keyStateTime === undefined ? {} : {keyStateTime: cades.keyStateTime}), ...(cades.relativeIssuance ? {relativeIssuance: cades.relativeIssuance} : {}),
      timestamp: cades.timestamp && {...cades.timestamp, ...(tsaCheck?.signatureStatus ?? {})},
      ...(longTerm ? {longTerm} : {}),
      ...(documentTimestamps.length ? {documentTimestamps,
        unprotectedValidationData: {certificates: dss.certificates.length - atLast.certificates.length,
          statusRecords: dss.crls.length + dss.ocsps.length - atLast.crls.length - atLast.ocsps.length},
        ...(newest >= 0 ? {existenceAtMicros: documentTimestamps[newest].claimedUpperBoundMicros} : {})} : {})};
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    return {decision: padesDecisionOf(error.code),
      reason: error.code, pdfSha256};
  }
}

// The decision of a code that ends the call: the codes without the suffix _UNSUPPORTED that leave the result open.
const OPEN_CODES = [...MTC_ISSUANCE_OPEN, RESPONDER_KEY_CERTIFICATE_UNDECIDED, 'CADES_LT_CERTIFICATE_ON_HOLD', 'CRL_REVOKED_GROUP_TIME_UNKNOWN', 'TARGET_NO_REVOCATION_AVAILABLE', 'SIGNER_CERT_OUT_OF_BOUNDS', 'REVOCATION_ISSUER_OUT_OF_BOUNDS', 'TSA_CERT_OUT_OF_BOUNDS', ...STATUS_AFTER_EXPIRY,
  'SIGNER_PRIVATE_KEY_USAGE_UNPROVEN', 'TIMESTAMP_DELAY_SIGNING_TIME_MISSING', 'TIMESTAMP_DELAY_EXCEEDED'];
export const padesDecisionOf = code => code.endsWith('_UNSUPPORTED') ? 'UNSUPPORTED' : OPEN_CODES.includes(code) ? 'INDETERMINATE' : 'REJECTED';

// The PAdES entry before its held outcome (profile section P1.2.19), for tests of the steps: a held document timestamp TSA form
// fault is in held.form and a held name constraints fault of the signer in held.signer, and the result is the one the entry would
// give without that report. Its result is not a conclusion; no module imports it.
export function assessPadesMtcSignatureHeld(input, held) {
  if (!held || typeof held !== 'object') throw new TypeError('assessPadesMtcSignatureHeld needs a held object');
  return classicalEntry('PADES', input?.lt?.evaluatedAt, input, () => padesSignature(input, held));
}
// PQ-first S2: classical signatures verified by this entry pass the single deadline gate in cert-der.mjs.
export function assessPadesMtcSignature(input) {
  return classicalEntry('PADES', input?.lt?.evaluatedAt, input, () => assessPadesMtcSignature_unchecked(input));
}
