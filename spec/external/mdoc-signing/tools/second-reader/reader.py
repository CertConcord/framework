"""Second reader for the mdoc signing certificate draft, written from its text.

It answers "are these bytes and signatures right" and nothing about certificate
paths, status, authorization, signed claims or time. read_all returns a report with
the IDs of the rules that fail; a form that cannot be read hides only what is in it. Rule IDs:

CBOR  received bytes           ENC   what this reader encodes
CRED  IssuerSigned map         ICOSE issuerAuth form       IALG  issuerAuth algorithm
ICERT x5chain form             ICRIT malformed crit        ICAP  crit is not supported
ISIG  issuer signature         MSO   MSO members           TYPE  document type
MEXT  unselected MSO member    DTAB  digest tables         ITEM  issuer items
DIGEST item digest             FULL  nothing withheld      DKEY  holder key
BIND  certificate not signed   MMEM  a member of the MSO   IMEM  a member of an item
IEXT  unselected item member   IKEY  unimplemented key     IPIN  another certificate
IKREAD issuer certificate or key unreadable                IPRO issuer key outside the selected profile
IKENC issuer certificate encoding                          IUALG unselected issuer algorithm
ICLASS ES256 issuer math outside this reader               SCLASS ES256 document math outside this reader
IPLC  two x5chain               IHASH x5t                   IHALG x5t of another hash
MVER  version of the MSO       MVTY  type of the version   MALG  digest algorithm
MATY  type of the digest alg   IATY  type of issuer alg    SATY  type of document alg
CKEY  document key             SCOSE document COSE form    SALG  document key/algorithm mismatch
SUALG unselected document algorithm
SSIG  document signature       SHDR  protected header      SDIG  digest payload
STBS  document signature input HCOSE holder COSE form      HNS   device namespaces
HEXT  unselected device data   HTR   session transcript    HSIG  holder signature
HGRANT, HAPP holder approval   OID   OpenID4VP request values
DCLS  classical holder key without a profile   DPRO  holder key that the profile does not permit
"""
import atexit
import hashlib
import json
import subprocess

URN = 'urn:certconcord:credential:1'
CONTENT_TYPE = 'application/certconcord-mdoc-document'
SIGNER_NS = 'org.certconcord.signer.1'
DEVICE_NS = 'org.certconcord.signer.1.device'
ALG_SET = {-49: 'ml-dsa-65', -50: 'ml-dsa-87'}
SET_ALG = {name: alg for alg, name in ALG_SET.items()}
ISSUER_ALGORITHMS = {-7, -8, -19, -35, -36, -48, -49, -50, -51, -52, -53}
SIG_LEN = {'ml-dsa-65': 3309, 'ml-dsa-87': 4627}
PUB_LEN = {'ml-dsa-65': 1952, 'ml-dsa-87': 2592}
PROFILE_SET = {'MDOC-SIGNING-PERSON-PQ-v3': 'ml-dsa-65', 'MDOC-SIGNING-PERSON-PQ87-v1': 'ml-dsa-87'}
LAST_ID = (1 << 31) - 1
EC_OID = bytes.fromhex('2a8648ce3d0201')
P256_OID = bytes.fromhex('2a8648ce3d030107')
IMPLEMENTED_ML_DSA_OIDS = {bytes.fromhex('608648016503040312'), bytes.fromhex('608648016503040313')}
REQUIRED = {'version', 'digestAlgorithm', 'docType', 'valueDigests', 'deviceKeyInfo', 'validityInfo'}
ITEM_MEMBERS = {'digestID', 'random', 'elementIdentifier', 'elementValue'}
MAX_BYTES, MAX_ITEMS, MAX_DEPTH = 8 * 1024 * 1024, 100000, 31


class Bad(Exception):
    """A rule failed: args are (rule ID, detail)."""


def need(condition, rule, detail):
    if not condition:
        raise Bad(rule, detail)


def is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


# ---------------------------------------------------------------- CBOR
# Section 3, second to fourth paragraph: definite lengths, shortest forms, no duplicate keys, text or
# integer keys, UTF-8, tags 0, 18 and 24, and the limits. The outermost item has depth 0.

class Tag:
    def __init__(self, number, value, raw=b''):
        self.number, self.value, self.raw = number, value, raw  # raw: the received bytes


class Decoder:
    def __init__(self, data, max_bytes):
        need(len(data) <= max_bytes, 'CBOR', 'size')
        self.data, self.pos, self.items = data, 0, 0

    def take(self, count):
        need(self.pos + count <= len(self.data), 'CBOR', 'truncated')
        self.pos += count
        return self.data[self.pos - count:self.pos]

    def item(self, depth=0):
        need(depth <= MAX_DEPTH, 'CBOR', 'depth')
        self.items += 1
        need(self.items <= MAX_ITEMS, 'CBOR', 'items')
        start = self.pos
        first = self.take(1)[0]
        major, info = first >> 5, first & 31
        if major == 7:
            need(info in (20, 21, 22), 'CBOR', 'simple value or float')
            return {20: False, 21: True, 22: None}[info]
        need(info < 28, 'CBOR', 'indefinite or reserved length')
        arg = info
        if info >= 24:
            size = 1 << (info - 24)
            arg = int.from_bytes(self.take(size), 'big')
            need(arg >= (24 if size == 1 else 1 << (4 * size)), 'CBOR', 'not the shortest form')
        if major == 0:
            return arg
        if major == 1:
            return -1 - arg
        if major == 2:
            return self.take(arg)
        if major == 3:
            try:
                return self.take(arg).decode('utf-8')
            except UnicodeDecodeError:
                raise Bad('CBOR', 'text is not UTF-8') from None
        if major == 4:
            return [self.item(depth + 1) for _ in range(arg)]
        if major == 5:
            result = {}
            for _ in range(arg):
                key = self.item(depth + 1)
                need(isinstance(key, str) or is_int(key), 'CBOR', 'map key type')
                need(key not in result, 'CBOR', 'duplicate key')
                result[key] = self.item(depth + 1)
            return result
        need(arg in (0, 18, 24), 'CBOR', 'tag')
        value = self.item(depth + 1)
        return Tag(arg, value, self.data[start:self.pos])


def decode(data, max_bytes=MAX_BYTES):
    decoder = Decoder(data, max_bytes)
    value = decoder.item()
    need(decoder.pos == len(data), 'CBOR', 'trailing bytes')
    return value


def head(major, arg):
    if arg < 24:
        return bytes([major << 5 | arg])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * size):
            return bytes([major << 5 | info]) + arg.to_bytes(size, 'big')
    raise Bad('ENC', 'integer outside the CBOR argument range')


def encode(value):
    """Shortest definite forms, section 3."""
    if value is None or isinstance(value, bool):
        return {False: b'\xf4', True: b'\xf5', None: b'\xf6'}[value]
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        try:
            raw = value.encode('utf-8')
        except UnicodeEncodeError:
            raise Bad('ENC', 'text is not well-formed Unicode') from None
        return head(3, len(raw)) + raw
    if isinstance(value, list):
        return head(4, len(value)) + b''.join(encode(entry) for entry in value)
    if isinstance(value, dict):
        return encode_pairs(value.items())
    return head(6, value.number) + encode(value.value)


def encode_pairs(entries):
    """A map from a list of pairs, so that a label given twice can be seen (section 3)."""
    entries = list(entries)
    need(all(isinstance(key, str) or is_int(key) for key, _ in entries), 'ENC', 'map key type')
    # Bytewise order of the complete encoded keys, RFC 8949 section 4.2.1, not length first.
    pairs = sorted((encode(key), encode(entry)) for key, entry in entries)
    need(len({key for key, _ in pairs}) == len(pairs), 'ENC', 'duplicate key')
    return head(5, len(pairs)) + b''.join(key + entry for key, entry in pairs)


def embedded(data):
    """#6.24(bstr .cbor data)"""
    return head(6, 24) + encode(data)


def signature1(protected, payload):
    """RFC 9052 section 4.4, with empty external data."""
    return encode(['Signature1', protected, b'', payload])


def sha256(data):
    return hashlib.sha256(data).digest()


def sha512(data):
    return hashlib.sha512(data).digest()


# ---------------------------------------------------------------- Keys, through one Node child
# Section 1, table of the profiles: pure ML-DSA with an empty context, sizes of RFC 9964 and RFC 9881.

NODE = r"""
const c = require('node:crypto');
function run({op, kind, key, data, sig}) {
  const raw = Buffer.from(key, 'hex');
  let certificate;
  if (kind === 'cert') {
    try { certificate = new c.X509Certificate(raw); } catch { return {parsed: false}; }
  }
  const info = certificate ? {parsed: true} : {};
  if (certificate && !certificate.raw.equals(raw)) info.der = certificate.raw.toString('hex');
  let pub;
  try { pub = certificate ? certificate.publicKey : c.createPublicKey({key: raw, format: 'der', type: 'spki'}); }
  catch (error) {
    if (certificate && op === 'info') return info;
    throw error;
  }
  if (op === 'info') {
    try {
      return {...info, type: pub.asymmetricKeyType, curve: pub.asymmetricKeyDetails?.namedCurve,
              spki: pub.export({format: 'der', type: 'spki'}).toString('hex')};
    } catch { return {...info, badKey: true}; }
  }
  return {ok: c.verify(null, Buffer.from(data, 'hex'), pub, Buffer.from(sig, 'hex'))};
}
require('node:readline').createInterface({input: process.stdin}).on('line', line => {
  let out; try { out = run(JSON.parse(line)); } catch (e) { out = {error: String(e.message)}; }
  process.stdout.write(JSON.stringify(out) + '\n');
});
"""
_child = None
_cache = {}


def node(**request):
    global _child
    line = json.dumps(request)
    if line not in _cache:
        if _child is None:
            _child = subprocess.Popen(['node', '-e', NODE], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True)
            atexit.register(_child.stdin.close)
        _child.stdin.write(line + '\n')
        _child.stdin.flush()
        _cache[line] = json.loads(_child.stdout.readline())
    return _cache[line]


class Key:
    def __init__(self, kind, data):
        self.kind, self.data = kind, data
        info = node(op='info', kind=kind, key=data.hex())
        self.type, self.spki = info.get('type'), bytes.fromhex(info.get('spki', ''))

        self.parsed, self.bad_key = info.get('parsed'), info.get('badKey')
        self.der = bytes.fromhex(info['der']) if 'der' in info else data
        self.algorithm = (-7 if self.type == 'ec' and info.get('curve') == 'prime256v1'
                          else SET_ALG.get(self.type))

    def verify(self, data, signature):
        """Pure ML-DSA, empty context, exact signature length."""
        return (len(signature) == SIG_LEN.get(self.type) and
                node(op='verify', kind=self.kind, key=self.data.hex(),
                     data=data.hex(), sig=signature.hex()).get('ok') is True)


def der_field(data, start, tag=None, *, skipped=False):
    """Locate a certificate field. Fields before subjectPublicKeyInfo are only skipped."""
    need(start + 2 <= len(data) and (tag is None or data[start] == tag), 'IKREAD', 'issuer key algorithm unreadable')
    size, content = data[start + 1], start + 2
    if size >= 128:
        width = size - 128
        need(1 <= width <= 4 and content + width <= len(data), 'IKREAD', 'issuer key algorithm unreadable')
        size = int.from_bytes(data[content:content + width], 'big')
        if not skipped:
            need(size >= 128 and data[content] != 0, 'IKREAD', 'issuer key algorithm length')
        content += width
    end = content + size
    need(end <= len(data), 'IKREAD', 'issuer key algorithm unreadable')
    return content, end


def unimplemented_issuer_key(_report, certificate):
    """The certificate can name an unimplemented algorithm even if the runtime cannot import its key."""
    outer, end = der_field(certificate, 0, 0x30)
    start, end = der_field(certificate[:end], outer, 0x30)
    tbs = certificate[start:end]
    field = 0
    # Skip version when present, then serial, signature, issuer, validity and subject.
    for _ in range(6 if tbs[:1] == b'\xa0' else 5):
        _, field = der_field(tbs, field, skipped=True)
    key, key_end = der_field(tbs, field, 0x30)
    key_fields = tbs[:key_end]
    algorithm, end = der_field(key_fields, key, 0x30)
    field = end
    while field < key_end:
        _, field = der_field(key_fields, field)
    name, parameters = der_field(tbs[:end], algorithm, 0x06)
    oid = tbs[name:parameters]
    need(oid and oid not in IMPLEMENTED_ML_DSA_OIDS, 'IKREAD', 'issuer key unreadable')
    if oid == EC_OID:
        curve, curve_end = der_field(tbs[:end], parameters, 0x06)
        need(curve_end == end and tbs[curve:curve_end] != P256_OID, 'IKREAD', 'issuer key unreadable')
    return True


def raw_key(name, public):
    """SPKI of a raw ML-DSA key: SEQUENCE { SEQUENCE { OID }, BIT STRING }, RFC 9881."""
    oid = bytes.fromhex('300b06096086480165030403') + bytes([{'ml-dsa-65': 18, 'ml-dsa-87': 19}[name]])
    bits = b'\x03\x82' + (len(public) + 1).to_bytes(2, 'big') + b'\x00' + public
    return Key('spki', b'\x30\x82' + len(oid + bits).to_bytes(2, 'big') + oid + bits)


# ---------------------------------------------------------------- Reports

class Report:
    """Runs checks independently, and keeps each failed rule in the order it was found."""

    def __init__(self):
        self.failed, self.notes, self.facts = [], [], {}

    def check(self, condition, rule, detail):
        if not condition:
            self.failed.append(rule)
            self.notes.append(f'{rule}: {detail}')
        return bool(condition)

    def run(self, function, *args):
        try:
            return function(self, *args)
        except Bad as error:
            self.check(False, *error.args)
            return None


def algorithm(report, header, rule, name, form=None):
    """Sections 3 and 7: alg is an integer or a text, and the one of the parameter set of the key."""
    alg = header.get(1)
    if not report.check(is_int(alg) or isinstance(alg, str), form or rule, 'alg missing or of a wrong type'):
        return False
    return report.check(is_int(alg) and name is not None and ALG_SET.get(alg) == name, rule,
                        'alg is not that of the key')


def protected_map(data, rule):
    need(isinstance(data, bytes), rule, 'protected is not a byte string')
    header = decode(data) if data else {}
    need(isinstance(header, dict), rule, 'protected is not a map')
    return header


# ---------------------------------------------------------------- Credential, sections 3 and 4

def read_credential(report, credential, certificate, profile_set, approval, doc_type, partial, bound, selected_element):
    """With profile_set None: the low-level issuer authentication of section 3, which selects no profile
    and needs no signing namespace. It accepts an unbound certificate, as holder authentication alone does."""
    # Section 3, first paragraph: exactly two members. The map is closed.
    outer = decode(credential)
    need(isinstance(outer, dict) and set(outer) == {'nameSpaces', 'issuerAuth'}, 'CRED', 'members')
    # Section 3, "issuerAuth is untagged COSE_Sign1"; no unprotected label other than x5chain.
    cose = outer['issuerAuth']
    need(isinstance(cose, list) and len(cose) == 4, 'ICOSE', 'not an untagged COSE_Sign1')
    protected, unprotected, payload, signature = cose
    header = protected_map(protected, 'ICOSE')
    need(isinstance(unprotected, dict) and isinstance(payload, bytes) and isinstance(signature, bytes),
         'ICOSE', 'member types')
    report.check(set(unprotected) <= {33}, 'ICOSE', 'unprotected label')
    named = header.get(2) if isinstance(header.get(2), list) else []
    report.check(all(label in (1, 2, 33, 34) or label in named for label in header), 'ICOSE', 'protected label')
    issuer = Key('cert', certificate)
    report.facts['issuer'] = issuer
    need(issuer.parsed and not issuer.bad_key, 'IKREAD', 'issuer certificate or key unreadable')
    if issuer.type is None:
        unimplemented_issuer_key(report, issuer.der)
    need(issuer.der == certificate, 'IKENC', 'issuer certificate bytes differ from DER')
    alg = header.get(1)
    selected = issuer.algorithm
    if report.check(is_int(alg) or isinstance(alg, str), 'IATY', 'alg missing or of a wrong type'):
        if selected is None:
            if report.check(alg not in ALG_SET, 'IALG', 'alg is not that of the key'):
                report.check(False, 'IKEY', 'issuer key is not implemented')
        elif report.check(alg in ISSUER_ALGORITHMS, 'IUALG', 'unselected issuer algorithm'):
            if report.check(alg == selected, 'IALG', 'alg is not that of the key'):
                if selected == -7:
                    report.check(False, 'ICLASS', 'ES256 issuer signature outside this reader')
                report.check(profile_set in (None, issuer.type), 'IPRO', 'issuer key is not of the profile')
    report.run(check_critical, header)
    check_certificate_header(report, header, unprotected, certificate, bound and profile_set is not None)
    if selected == -7:
        return
    if selected in ALG_SET and alg == selected:
        report.check(issuer.verify(signature1(protected, payload), signature), 'ISIG', 'issuer signature')

    # Section 3: the payload is MobileSecurityObjectBytes, a tag-24 item; "The MSO selects ...".
    wrapped = decode(payload)
    need(isinstance(wrapped, Tag) and wrapped.number == 24 and isinstance(wrapped.value, bytes),
         'ICOSE', 'payload is not a tag-24 item')
    mso = decode(wrapped.value)
    need(isinstance(mso, dict), 'MSO', 'not a map')
    report.facts['mso'] = mso
    check_members(report, mso)
    if report.check(isinstance(mso.get('version'), str) and mso['version'], 'MVTY', 'version'):
        report.check(mso['version'] == '1.0', 'MVER', 'version')
    if 'digestAlgorithm' in mso and report.check(
            isinstance(mso['digestAlgorithm'], str) and mso['digestAlgorithm'], 'MATY', 'digest algorithm'):
        report.check(mso['digestAlgorithm'] == 'SHA-256', 'MALG', 'digest algorithm')
    if 'docType' in mso and report.check(isinstance(mso['docType'], str) and mso['docType'], 'TYPE', 'docType'):
        # Section 1: the application selects the exact document type.
        report.check(doc_type in (None, mso['docType']), 'TYPE', 'not the selected document type')
    report.check(isinstance(mso.get('validityInfo'), dict), 'MSO', 'validityInfo')
    report.run(check_device_key, mso, profile_set)
    report.run(check_digest_tables, mso)
    report.run(check_items, outer['nameSpaces'], mso, partial)
    if profile_set is not None and 'values' in report.facts:
        report.run(check_signing_key, profile_set)
    report.run(check_extensions, mso, approval, selected_element)


def check_critical(report, header):
    """Section 3, "A critical list must be nonempty": a good list is still not supported."""
    if 2 in header:
        crit = header[2]
        need(isinstance(crit, list) and crit, 'ICRIT', 'not a nonempty array')
        need(all(isinstance(label, str) or is_int(label) for label in crit), 'ICRIT', 'label type')
        need(len(set(crit)) == len(crit), 'ICRIT', 'label twice')
        need(set(crit) <= set(header), 'ICRIT', 'label that is not protected')
        raise Bad('ICAP', 'critical header')


def check_certificate_header(report, header, unprotected, certificate, bound):
    """Section 3: x5chain in one bucket, bytes for one certificate and an array for two to eight, leaf
    first; the leaf is the pinned certificate and the issuer signature covers x5chain or x5t."""
    places = [bucket[33] for bucket in (header, unprotected) if 33 in bucket]
    leaf = None
    if report.check(places != [], 'ICERT', 'no x5chain') and report.check(len(places) == 1, 'IPLC', 'x5chain in both buckets'):
        chain = [places[0]] if isinstance(places[0], bytes) else places[0]
        report.check(isinstance(chain, list) and 1 <= len(chain) <= 8 and
                     all(isinstance(entry, bytes) and entry for entry in chain) and
                     not (isinstance(places[0], list) and len(chain) == 1), 'ICERT', 'x5chain form')
        if isinstance(chain, list) and chain and isinstance(chain[0], bytes) and chain[0]:
            leaf = chain[0]
            report.check(leaf == certificate, 'IPIN', 'leaf is not the pinned certificate')
    if bound:
        report.check(34 in header or 33 in header, 'BIND', 'certificate not bound by the signature')
    if 34 in header:  # the hash comparison requires a received leaf
        name = header[34][0] if isinstance(header[34], list) and len(header[34]) == 2 and isinstance(header[34][1], bytes) else None
        if not (is_int(name) or isinstance(name, str)):
            report.check(False, 'IHASH', 'x5t form')
        elif name != -16:
            report.check(False, 'IHALG', 'x5t of another hash algorithm')
        elif leaf is not None:
            report.check(header[34] == [-16, sha256(leaf)], 'IHASH', 'x5t')


def members(value, required):
    """A map that has the required members and no label other than a text."""
    return isinstance(value, dict) and set(required) <= set(value) and all(isinstance(label, str) for label in value)


def texts_of(value):
    return {label for label in value if isinstance(label, str)}


def texts(value):
    return isinstance(value, list) and value != [] and all(isinstance(entry, str) for entry in value)


def check_members(report, mso):
    """Section 3, "Malformed maps stay INVALID": the maps of the MSO, and the forms of the two optional
    members of deviceKeyInfo, whether this profile selects them or not. A malformed one is not MEXT too."""
    malformed = report.facts['malformed'] = set()
    report.check(members(mso, REQUIRED - {'version'}), 'MMEM', 'MSO')  # version: MVTY
    if 'validityInfo' in mso:
        report.check(members(mso['validityInfo'], {'signed', 'validFrom', 'validUntil'}), 'MMEM', 'validityInfo')
    info = mso.get('deviceKeyInfo')
    if 'deviceKeyInfo' in mso:
        report.check(members(info, {'deviceKey'}), 'MMEM', 'deviceKeyInfo')
    if isinstance(info, dict) and 'keyAuthorizations' in info:
        grant = info['keyAuthorizations']
        good = members(grant, ()) and grant != {}
        if good and 'nameSpaces' in grant:
            good = texts(grant['nameSpaces'])
        if good and 'dataElements' in grant:
            elements = grant['dataElements']
            good = members(elements, ()) and elements != {} and all(map(texts, elements.values())) and \
                not set(elements) & set(grant.get('nameSpaces', []))
        if not report.check(good, 'MMEM', 'keyAuthorizations'):
            malformed.add('keyAuthorizations')
    if isinstance(info, dict) and 'keyInfo' in info:
        if not report.check(isinstance(info['keyInfo'], dict) and
                            not any(isinstance(label, str) for label in info['keyInfo']), 'MMEM', 'keyInfo'):
            malformed.add('keyInfo')


def check_device_key(report, mso, profile_set):
    """Section 3, "V3 requires RFC 9964 AKP": exactly kty 7, the integer alg and the raw public key."""
    info = mso.get('deviceKeyInfo')
    need(isinstance(info, dict) and isinstance(info.get('deviceKey'), dict), 'MSO', 'deviceKeyInfo')
    key = info['deviceKey']
    alg, public = key.get(3), key.get(-1)
    if is_int(key.get(1)):  # section 4: without a profile a classical key is not implemented, with one it is not permitted
        curve = public if is_int(public) and abs(public) < 1 << 53 or isinstance(public, str) and public else None
        other = key[1] in (1, 3) or key[1] == 2 and curve not in (None, 1)
        need(not other, 'DPRO' if profile_set else 'DCLS', 'OKP, RSA or another curve')
        p256 = set(key) == {1, -1, -2, -3} and key[1] == 2 and curve == 1 and all(
            isinstance(key[label], bytes) and len(key[label]) == 32 for label in (-2, -3))
        size = PUB_LEN.get(ALG_SET.get(alg)) if is_int(alg) else None
        whole = set(key) == {1, 3, -1} and key[1] == 7 and size and isinstance(public, bytes) and len(public) == size
        need(not (profile_set and (p256 or whole and ALG_SET[alg] != profile_set)), 'DPRO', 'P-256 or the other set')
    need(set(key) == {1, 3, -1} and is_int(key[1]) and key[1] == 7, 'DKEY', 'members')
    name = profile_set or (ALG_SET.get(alg) if is_int(alg) else None)
    need(is_int(alg) and name is not None and ALG_SET.get(alg) == name, 'DKEY', 'alg')
    need(isinstance(public, bytes) and len(public) == PUB_LEN[name], 'DKEY', 'public key')
    report.facts['holder'] = raw_key(name, public)


def check_extensions(report, mso, approval, selected_element):
    """Sections 3 and 6: unselected extensions are unsupported. A selection names one exact grant."""
    report.check(texts_of(mso) <= REQUIRED | {'status'}, 'MEXT', 'another MSO member')  # status is outside
    others = dict(mso['deviceKeyInfo']) if isinstance(mso.get('deviceKeyInfo'), dict) else {}
    others.pop('deviceKey', None)
    if approval and others.get('keyAuthorizations') == {'dataElements': {DEVICE_NS: ['document_approval']}}:
        others.pop('keyAuthorizations')
        report.facts['grant'] = True
    if selected_element is not None:
        authorization = others.get('keyAuthorizations')
        selected = {'dataElements': {selected_element['namespace']: [selected_element['elementIdentifier']]}}
        if authorization == selected:
            others.pop('keyAuthorizations')
            report.facts['element_granted'] = True
        elif 'keyAuthorizations' not in others:
            report.facts['element_granted'] = False
    dates = mso.get('validityInfo')
    report.check(not isinstance(dates, dict) or
                 texts_of(dates) <= {'signed', 'validFrom', 'validUntil', 'expectedUpdate'},
                 'MEXT', 'validityInfo member that is not selected')
    report.check(texts_of(others) <= report.facts['malformed'], 'MEXT', 'deviceKeyInfo member that is not selected')


def check_digest_tables(report, mso):
    """Section 3, "The digestID limit": also for an entry that no disclosed item uses."""
    digests = mso.get('valueDigests')
    need(isinstance(digests, dict) and digests, 'MSO', 'valueDigests')
    for name, table in digests.items():
        need(isinstance(name, str) and name, 'DTAB', 'namespace name')
        need(isinstance(table, dict) and table, 'DTAB', f'table of {name}')
        need(all(is_int(number) and 0 <= number <= LAST_ID for number in table), 'DTAB', 'digest ID')
        need(all(isinstance(digest, bytes) and len(digest) == 32 for digest in table.values()),
             'DTAB', 'not a SHA-256 digest')


def check_items(report, namespaces, mso, partial):
    """Section 3, "Each namespace contains nonempty tag-24 embedded issuer items". The digest covers the
    received tag-24 bytes. Nothing is withheld, unless the caller selects partial disclosure."""
    digests = mso.get('valueDigests')
    digests = digests if isinstance(digests, dict) else {}
    need(isinstance(namespaces, dict) and namespaces, 'ITEM', 'nameSpaces')
    report.check(partial or set(namespaces) == set(digests), 'FULL', 'namespaces differ')
    values, salts, unread = {}, set(), set()
    report.facts.update(values=values, unread=unread)
    for name, items in namespaces.items():
        if not report.check(isinstance(name, str) and name and isinstance(items, list) and items, 'ITEM', 'namespace'):
            unread.add(name)
            continue
        table = digests.get(name)
        table = table if isinstance(table, dict) else {}
        seen, claims = set(), values.setdefault(name, {})
        # An item that cannot be read hides only its own values. Its place in the list still counts. A document key
        # that is missing beside it is not reported, because the item can be that key.
        if all([report.run(check_item, tagged, table, seen, claims, salts) for tagged in items]):
            report.check(partial or seen == set(table), 'FULL', f'digest IDs of {name}')
        else:
            unread.add(name)
            report.check(partial or len(items) >= len(table), 'FULL', f'number of items of {name}')


def check_item(report, tagged, table, seen, claims, salts):
    need(isinstance(tagged, Tag) and tagged.number == 24 and isinstance(tagged.value, bytes),
         'ITEM', 'not a tag-24 item')
    item = decode(tagged.value)
    need(isinstance(item, dict), 'IMEM', 'not a map')
    # Before the member rules: "UNSUPPORTED follows every other check", section 3.
    number = item.get('digestID')
    report.check(is_int(number) and table.get(number) == sha256(tagged.raw), 'DIGEST', f'item {number}')
    need(members(item, ITEM_MEMBERS), 'IMEM', 'members')
    report.check(set(item) == ITEM_MEMBERS, 'IEXT', 'item member that is not selected')
    salt, element = item['random'], item['elementIdentifier']
    need(is_int(number) and 0 <= number <= LAST_ID, 'ITEM', 'digestID')
    need(isinstance(salt, bytes) and len(salt) >= 16, 'ITEM', 'random')
    need(isinstance(element, str) and element, 'ITEM', 'elementIdentifier')
    need(number not in seen and element not in claims and salt not in salts, 'ITEM', 'repeated')
    seen.add(number)
    salts.add(salt)
    claims[element] = item['elementValue']
    return True


def check_signing_key(report, profile_set):
    """Section 4, elements signing_key and signing_key_id; section 1, the row "Document key"."""
    unread = SIGNER_NS in report.facts.get('unread', ())
    claims = report.facts.get('values', {}).get(SIGNER_NS, {} if unread else None)
    need(claims is not None, 'CKEY', 'no signing namespace')
    if unread and 'signing_key' not in claims:
        return
    spki = claims.get('signing_key')
    need(isinstance(spki, bytes), 'CKEY', 'signing_key')
    key = Key('spki', spki)
    need(key.type in PUB_LEN and key.spki == spki, 'CKEY', 'signing_key is not an ML-DSA DER SPKI')
    if not unread or 'signing_key_id' in claims:
        report.check(claims.get('signing_key_id') == sha512(spki), 'CKEY', 'signing_key_id')
    report.check(profile_set == 'ml-dsa-65' or key.type == profile_set, 'CKEY', 'parameter set')
    report.facts['document_key'] = key


# ---------------------------------------------------------------- Document signature, section 7

def expected_header(alg, credential, envelope, extra):
    """The protected header, built from the inputs only. crit has the credential label first, then 258
    in the digest form, then the required labels in the bytewise order of their encoded keys."""
    labels = sorted(extra or {}, key=encode)
    header = {1: alg, URN: sha512(credential), **(extra or {})}
    if envelope:
        header.update({2: [URN, 258] + labels, 258: -44, 259: CONTENT_TYPE})
    else:
        header.update({2: [URN] + labels, 3: CONTENT_TYPE})
    return encode(header)


def read_document_signature(report, signature, document, credential, key, envelope=False, extra=None):
    """The caller selects the form: untagged with a null payload, or "Signing a digest of the document"
    with tag 18 and the 64-byte SHA-512 as payload. The signature is checked over the received header,
    and then the header is compared byte for byte with the one built here."""
    outer = decode(signature)
    if envelope:
        need(isinstance(outer, Tag) and outer.number == 18, 'SCOSE', 'no tag 18')
        outer = outer.value
    need(isinstance(outer, list) and len(outer) == 4, 'SCOSE', 'not this form of COSE_Sign1')
    protected, unprotected, payload, value = outer
    header = protected_map(protected, 'SCOSE')
    need(unprotected == {} and isinstance(value, bytes), 'SCOSE', 'unprotected map or signature')
    if envelope:
        need(isinstance(payload, bytes) and len(payload) == 64, 'SCOSE', 'payload is not a digest')
    else:
        need(payload is None, 'SCOSE', 'payload is not null')
    signed = payload if envelope else document
    received = signature1(protected, signed)
    report.facts['document_input'] = received
    alg = header.get(1)
    need(is_int(alg) or isinstance(alg, str), 'SATY', 'alg missing or of a wrong type')
    need(alg in ALG_SET or (not envelope and alg == -7), 'SUALG', 'unselected document algorithm')
    selected = key.algorithm
    need(selected in ALG_SET or (not envelope and selected == -7), 'SUALG', 'unselected document key')
    need(alg == selected, 'SALG', 'alg is not that of the key')
    need(selected != -7, 'SCLASS', 'ES256 document signature outside this reader')
    report.check(key.verify(received, value), 'SSIG', 'document signature')
    built = expected_header(SET_ALG[key.type], credential, envelope, extra)
    report.check(built == protected, 'SHDR', 'protected header')
    if envelope:
        report.check(payload == sha512(document), 'SDIG', 'payload is not the digest of the document')
    mine = signature1(built, sha512(document) if envelope else document)
    report.check(mine == received, 'STBS', 'Signature1 input built here differs')


# ---------------------------------------------------------------- Holder authentication, section 6

def device_authentication(transcript, doc_type, namespaces):
    """#6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes])"""
    return embedded(head(4, 4) + encode('DeviceAuthentication') + transcript + encode(doc_type) + namespaces)


def read_device_signed(report, device_signed, transcript, approval):
    # DeviceSigned and DeviceAuth are closed maps (sections 3 and 6).
    outer = decode(device_signed)
    need(isinstance(outer, dict) and set(outer) == {'nameSpaces', 'deviceAuth'}, 'HCOSE', 'members')
    # Section 6: "a canonical three-element transcript with a non-null handover"
    session = decode(transcript)
    need(isinstance(session, list) and len(session) == 3 and session[2] is not None and
         encode(session) == transcript, 'HTR', 'session transcript')
    namespaces, auth = outer['nameSpaces'], outer['deviceAuth']
    need(isinstance(namespaces, Tag) and namespaces.number == 24 and isinstance(namespaces.value, bytes),
         'HNS', 'not a tag-24 item')
    elements = decode(namespaces.value)
    need(isinstance(elements, dict) and encode(elements) == namespaces.value, 'HNS', 'not a map in canonical form')
    mso = report.facts.get('mso', {})
    check_approval(report, elements, mso.get('deviceKeyInfo'), approval)
    need(isinstance(auth, dict) and set(auth) == {'deviceSignature'}, 'HCOSE', 'deviceAuth')
    cose = auth['deviceSignature']
    need(isinstance(cose, list) and len(cose) == 4, 'HCOSE', 'not an untagged COSE_Sign1')
    protected, unprotected, payload, value = cose
    # Section 6: only alg in the protected header, an empty unprotected header, a null payload.
    header = protected_map(protected, 'HCOSE')
    need(unprotected == {} and payload is None and isinstance(value, bytes), 'HCOSE', 'member values')
    holder = report.facts.get('holder')
    need(holder is not None and isinstance(mso.get('docType'), str),
         next((rule for rule in ('DCLS', 'DPRO') if rule in report.failed), 'DKEY'), 'no usable holder key')
    if algorithm(report, header, 'HCOSE', holder.type):
        report.check(protected == encode({1: SET_ALG[holder.type]}), 'HCOSE', 'protected header')
        payload = device_authentication(transcript, mso['docType'], namespaces.raw)
        report.check(holder.verify(signature1(protected, payload), value), 'HSIG', 'holder signature')


def check_approval(report, elements, key_info, selected):
    """Section 6, "Holder approval of a document signature": one element, granted by the issuer, with
    the SHA-512 of the Signature1 input of the document. Without the option the map is empty."""
    if not selected:
        report.check(elements == {}, 'HEXT', 'device elements without the approval option')
        return
    others = set(elements) - {DEVICE_NS}
    element = elements.get(DEVICE_NS)
    if isinstance(element, dict):
        others |= set(element) - {'document_approval'}
    report.check(not others, 'HEXT', 'another device namespace or element')
    if not report.check(isinstance(element, dict) and 'document_approval' in element, 'HAPP', 'absent'):
        return
    report.check(isinstance(key_info, dict) and 'keyAuthorizations' in key_info, 'HGRANT', 'no grant')  # its form: MEXT
    signed = report.facts.get('document_input')
    if signed is None and 'document_key' not in report.facts and SIGNER_NS in report.facts.get('unread', ()):
        return  # the document signature was not read, because the item with its key cannot be read
    report.check(signed is not None and element['document_approval'] == sha512(signed),
                 'HAPP', 'value is not the digest of the document signature input')


# ---------------------------------------------------------------- OpenID4VP session transcript, section 6

def openid4vp_transcript(request):
    """[null, null, [identifier, SHA-256(CBOR array of the values in table order)]]"""
    redirect = {'clientId', 'nonce', 'encryptionKeyThumbprint', 'responseUri'}
    api = {'origin', 'nonce', 'encryptionKeyThumbprint'}
    need(set(request) in (redirect, api), 'OID', 'option names')
    for name in set(request) - {'encryptionKeyThumbprint'}:
        value = request[name]
        need(isinstance(value, str) and value, 'OID', f'{name} is not a nonempty text')
        need(not any('\ud800' <= c <= '\udfff' for c in value), 'OID', f'{name} is not well-formed Unicode')
    need(all(c.isascii() and (c.isalnum() or c in '-._~') for c in request['nonce']), 'OID', 'nonce')
    need(not request.get('clientId', request.get('origin')).startswith('origin:'), 'OID', 'prefix origin:')
    thumbprint = request['encryptionKeyThumbprint']
    thumbprint = None if thumbprint is None else bytes.fromhex(thumbprint)
    need(thumbprint is None or len(thumbprint) == 32, 'OID', 'thumbprint')
    if 'origin' in request:
        name, values = 'OpenID4VPDCAPIHandover', [request['origin'], request['nonce'], thumbprint]
    else:
        name = 'OpenID4VPHandover'
        values = [request['clientId'], request['nonce'], thumbprint, request['responseUri']]
    return encode([None, None, [name, sha256(encode(values))]])


# ---------------------------------------------------------------- One presentation

def read_all(credential, certificate, profile, signature=None, document=None, device_signed=None,
             transcript=None, envelope=False, approval=False, extra=None, doc_type=SIGNER_NS, partial=False,
             bound=True, selected_element=None):
    """profile None: the low-level issuer authentication, for a credential alone. bound False: holder
    authentication alone."""
    report = Report()
    report.run(read_credential, credential, certificate, PROFILE_SET[profile] if profile else None,
               approval, doc_type, partial, bound, selected_element)
    if signature is not None:
        key = report.facts.get('document_key')
        if key is None:  # a credential with a failed rule has that rule only; low-level authentication finds no key
            report.check(report.failed != [], 'CKEY', 'no document key for the signature')
        else:
            report.run(read_document_signature, signature, document, credential, key, envelope, extra)
    if device_signed is not None:
        report.run(read_device_signed, device_signed, transcript, approval)
    return report
