// Writes vectors/raw-mtc-unsigned-ca.json: RFC 9925 unsigned forms of frozen certificates, and malformed variants of
// them. Every object is derived from bytes already in the repository by rewriting the two signature fields, the
// signature value and, for the placeholder form, the issuer name. Nothing is signed and no key is generated or read.
// Run once; the corpus is then frozen.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const load = name => JSON.parse(readFileSync(new URL(`vectors/${name}`, root), 'utf8'));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

// Minimal DER: one element at a position, and its children.
const element = (bytes, at) => {
  const tag = bytes[at];
  let length = bytes[at + 1], header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    length = bytes.readUIntBE(at + 2, count);
    header = 2 + count;
  }
  return {tag, start: at, header, end: at + header + length, bytes: bytes.subarray(at, at + header + length)};
};
const children = node => {
  const out = [];
  for (let at = node.start + node.header; at < node.end;) {
    const child = element(node.source, at);
    child.source = node.source;
    out.push(child);
    at = child.end;
  }
  return out;
};
const top = bytes => Object.assign(element(bytes, 0), {source: bytes});
const encodeLength = n => n < 0x80 ? Buffer.from([n]) : (() => {
  const b = []; for (let v = n; v > 0; v >>= 8) b.unshift(v & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
})();
const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), encodeLength(body.length), body]);
};

// RFC 9925 section 3.1 and 3.2.
const UNSIGNED = Buffer.from('300a06082b06010505070624', 'hex');
const UNSIGNED_NULL = Buffer.from('300c06082b060105050706240500', 'hex');
const EMPTY = Buffer.from('030100', 'hex');
const PLACEHOLDER = Buffer.from('3010310e300c06082b060105050719010c00', 'hex');

// form: {inner, outer, signature, issuer}; each is 'keep' or replacement bytes, issuer may be 'subject'.
function derive(der, form) {
  const cert = top(der);
  const [tbs, outer, signature] = children(cert);
  const fields = children(tbs);
  const at = fields[0].tag === 0xa0 ? 1 : 0;
  // serial, signature, issuer, validity, subject, ...
  const inner = fields[at + 1], issuer = fields[at + 2], subject = fields[at + 4];
  const pick = (value, original) => value === 'keep' ? original.bytes : value;
  const parts = fields.map(f => f.bytes);
  parts[at + 1] = pick(form.inner, inner);
  parts[at + 2] = form.issuer === 'subject' ? subject.bytes : pick(form.issuer, issuer);
  return tlv(0x30, tlv(0x30, ...parts), pick(form.outer, outer), pick(form.signature, signature));
}

const source = (file, key) => {
  const item = load(file).objects[key];
  const der = Buffer.from(item.derBase64 ?? item.base64, 'base64');
  if (sha(der) !== item.sha256) throw new Error(`${file} ${key}`);
  return der;
};
// kept: the issuer name stays, so that an entry that verifies the certificate reaches its signature check.
const unsigned = {inner: UNSIGNED, outer: UNSIGNED, signature: EMPTY, issuer: 'keep'};
const placeholder = {...unsigned, issuer: PLACEHOLDER};
const MTC = 'raw-mtc-status-mldsa.json';
const derivations = {
  // The MTC CA representations, admitted by issuerSha256, under both issuer names RFC 9925 section 3.2 allows.
  'ca-mldsa87-unsigned-subject-issuer': [MTC, 'ca-mldsa87', {...unsigned, issuer: 'subject'}],
  'ca-mldsa87-unsigned-placeholder-issuer': [MTC, 'ca-mldsa87', placeholder],
  'ca-mldsa44-unsigned-placeholder-issuer': [MTC, 'ca-mldsa44', placeholder],
  // Malformed unsigned forms of the same representation.
  'ca-mldsa87-unsigned-null-parameters': [MTC, 'ca-mldsa87', {...placeholder, inner: UNSIGNED_NULL, outer: UNSIGNED_NULL}],
  'ca-mldsa87-unsigned-outer-only': [MTC, 'ca-mldsa87', {...placeholder, inner: 'keep'}],
  'ca-mldsa87-unsigned-inner-only': [MTC, 'ca-mldsa87', {...placeholder, outer: 'keep', signature: 'keep'}],
  'ca-mldsa87-unsigned-inner-only-empty-signature': [MTC, 'ca-mldsa87', {...placeholder, outer: 'keep'}],
  'ca-mldsa87-unsigned-signature-one-byte': [MTC, 'ca-mldsa87', {...placeholder, signature: Buffer.from('03020000', 'hex')}],
  'ca-mldsa87-unsigned-unused-bits': [MTC, 'ca-mldsa87', {...placeholder, signature: Buffer.from('030107', 'hex')}],
  'ca-mldsa87-unsigned-kept-signature': [MTC, 'ca-mldsa87', {...placeholder, signature: 'keep'}],
  // Certificates admitted by their hash in other roles.
  'status-ca-unsigned': ['raw-status-der.json', 'ca', placeholder],
  'crl-signer-unsigned': ['raw-rollover-crl.json', 'signer-new-key', placeholder],
  'crl-issuer-signer-unsigned': ['raw-indirect-rollover.json', 'signer-new-key', placeholder],
  'ocsp-signer-unsigned': ['raw-rollover-ocsp.json', 'signer-new-key', placeholder],
  'tsa-ca-unsigned': ['raw-timestamp-der.json', 'tsa-ca', placeholder],
  // Certificates whose signature an entry verifies.
  'status-leaf-unsigned': ['raw-status-der.json', 'leaf', unsigned],
  'status-responder-unsigned': ['raw-status-der.json', 'responder', unsigned],
  'crl-issuer-unsigned': ['raw-indirect-crl.json', 'crl-issuer', unsigned],
  'tsa-unsigned': ['raw-timestamp-der.json', 'tsa', unsigned],
  // MTC certificates, proven by MTCProof, with that proof replaced.
  'mtc-target-unsigned': [MTC, 'target-mldsa87', unsigned],
  'mtc-crl-issuer-unsigned': ['raw-mtc-indirect-crl.json', 'crl-issuer-standalone', unsigned],
  'mtc-responder-unsigned': ['raw-responder-crl.json', 'mtc-responder', unsigned]
};

const objects = {};
for (const [id, [file, key, form]] of Object.entries(derivations)) {
  const der = derive(source(file, key), form);
  objects[id] = {from: `vectors/${file}#${key}`, bytes: der.length, sha256: sha(der), derBase64: der.toString('base64')};
}
const corpus = {format: 'original-mtc-unsigned-ca-corpus-v1',
  description: 'RFC 9925 unsigned forms of frozen certificates and malformed variants, derived without signing.',
  objects};
writeFileSync(new URL('vectors/raw-mtc-unsigned-ca.json', root), `${JSON.stringify(corpus, null, 2)}\n`);
console.log(Object.keys(objects).length, sha(Buffer.from(JSON.stringify(corpus))));
