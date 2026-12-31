# From draft.md and RFC 5652. Checks byte-local form of SignerInfo and
# SignedData. Held state, certificate checks and signature checks are outside.
import base64
import json
import re
import sys

SIGNED_DATA_LIMIT = 22_369_624
SIGNER_LIMIT = 4 * ((65_535 + 4 + 2) // 3)
ID_DATA = bytes.fromhex("2a864886f70d010701")
ID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
SIGNER_MALFORMED = "signer-info-malformed"
DATA_MALFORMED = "signed-data-malformed"
OID_PADDING = re.compile(rb"[\x00-\x7f]\x80")
PRIMITIVE_NAME_TAGS = frozenset((1, 2, 3, 4, 5, 6, 12, 14, *range(18, 29), 30))
NON_BMP = re.compile(r"[\U00010000-\U0010ffff]+")


class Malformed(ValueError):
    pass


class DER:
    def __init__(self, data, start, end, length_octets):
        self.data = data
        self.pos = start
        self.end = end
        self.length_octets = length_octets

    def take(self, expected=None):
        data, pos, end = self.data, self.pos, self.end
        if pos + 2 > end:
            raise Malformed
        tag = data[pos]
        if tag in (0x00, 0x20) or tag & 31 == 31 or (expected is not None and tag != expected):
            raise Malformed
        pos += 1
        size = data[pos]
        pos += 1
        if size >= 128:
            count = size - 128
            if not 1 <= count <= self.length_octets or pos + count > end or data[pos] == 0:
                raise Malformed
            size = int.from_bytes(data[pos:pos + count], "big")
            pos += count
            if size < 128:
                raise Malformed
        stop = pos + size
        if stop > end:
            raise Malformed
        self.pos = stop
        return tag, pos, stop

    def field(self, tag):
        _, start, end = self.take(tag)
        return DER(self.data, start, end, self.length_octets)

    def at(self, tag):
        return self.pos < self.end and self.data[self.pos] == tag

    def finish(self):
        if self.pos != self.end:
            raise Malformed

    def oid(self):
        _, start, end = self.take(6)
        validate_oid(self.data, start, end)
        return self.data[start:end]

    def ordered(self):
        previous = b""
        while self.pos < self.end:
            start = self.pos
            item = self.take()
            current = self.data[start:self.pos]
            if current < previous:
                raise Malformed
            previous = current
            yield item


def decode(value, limit):
    if not isinstance(value, str) or len(value) > limit:
        raise Malformed
    decoded = base64.b64decode(value, validate=True)
    if base64.b64encode(decoded).decode("ascii") != value:
        raise Malformed
    return decoded


def integer(data, start, end):
    if start == end:
        raise Malformed
    if end - start > 1:
        first, negative = data[start], data[start + 1] >= 128
        if (first == 0 and not negative) or (first == 255 and negative):
            raise Malformed


def validate_oid(data, start, end):
    if (not 1 <= end - start <= 65_535 or data[start] == 128 or
            data[end - 1] >= 128 or OID_PADDING.search(data, start, end)):
        raise Malformed


def version(fields):
    _, start, end = fields.take(2)
    integer(fields.data, start, end)
    return fields.data[start] if end - start == 1 else None


def walk_name_value(data, item):
    # Apply the certificate walk to the value without interpreting its type.
    stack = []
    while True:
        tag, start, end = item
        size = end - start
        if tag & 0xc0 == 0:
            number = tag & 31
            if tag & 32 and number in PRIMITIVE_NAME_TAGS:
                raise Malformed
            if tag == 1 and (size != 1 or data[start] not in (0, 255)):
                raise Malformed
            if tag == 2:
                integer(data, start, end)
            if tag == 5 and size:
                raise Malformed
            if tag == 6:
                validate_oid(data, start, end)
        if tag & 32 and size:
            stack.append(DER(data, start, end, 2))
        while stack and stack[-1].pos == stack[-1].end:
            stack.pop()
        if not stack:
            return
        item = stack[-1].take()


def algorithm(identifier):
    identifier.oid()
    has_parameter = identifier.pos < identifier.end
    if has_parameter:
        identifier.take()
    identifier.finish()
    return has_parameter


def issuer_name(name):
    while name.pos < name.end:
        rdn = name.field(0x31)
        if rdn.pos == rdn.end:
            raise Malformed
        for tag, start, end in rdn.ordered():
            if tag != 0x30:
                raise Malformed
            attribute = DER(name.data, start, end, 2)
            attribute.oid()
            walk_name_value(name.data, attribute.take())
            attribute.finish()


def signer_parts(fields):
    data = fields.data
    if fields.at(0x80):
        fields.take(0x80)
        expected = 3
    else:
        sid = fields.field(0x30)
        issuer_name(sid.field(0x30))
        _, start, end = sid.take(2)
        integer(data, start, end)
        sid.finish()
        expected = 1

    digest_parameters = algorithm(fields.field(0x30))
    if fields.at(0xa0):
        fields.take(0xa0)

    signature_parameters = algorithm(fields.field(0x30))
    fields.take(4)
    if fields.at(0xa1):
        _, start, end = fields.take(0xa1)
        if start == end:
            raise Malformed
    fields.finish()
    return expected, digest_parameters, signature_parameters


def check_signer(fields, actual):
    try:
        expected, digest_parameters, signature_parameters = signer_parts(fields)
    except Malformed:
        return SIGNER_MALFORMED
    if actual != expected:
        return "signer-version-mismatch"
    if digest_parameters:
        return "signer-digest-parameters"
    if signature_parameters:
        return "signer-signature-parameters"


def signer_info(value):
    try:
        data = decode(value, SIGNER_LIMIT)
        root = DER(data, 0, len(data), 2)
        fields = root.field(0x30)
        root.finish()
        actual = version(fields)
    except ValueError:
        return SIGNER_MALFORMED
    return check_signer(fields, actual)


def scan_set(fields, choices):
    count, only, unsupported = 0, None, False
    for item in fields.ordered():
        if item[0] not in choices:
            raise Malformed
        unsupported |= item[0] != 0x30
        count += 1
        only = item
    return count, only, unsupported


def over_signed_data_limit(value):
    size = len(value)
    if size > SIGNED_DATA_LIMIT:
        return True
    if size * 2 > SIGNED_DATA_LIMIT and not value.isascii():
        for run in NON_BMP.finditer(value):
            size += run.end() - run.start()
            if size > SIGNED_DATA_LIMIT:
                return True
    return False


def signed_data(value):
    if isinstance(value, str) and over_signed_data_limit(value):
        return "signed-data-over-limit"
    try:
        data = decode(value, SIGNED_DATA_LIMIT)
        root = DER(data, 0, len(data), 4)
        outer = root.field(0x30)
        root.finish()
        content_type = outer.oid()
        if content_type != ID_SIGNED_DATA:
            return "signed-data-type-mismatch"

        wrapper = outer.field(0xa0)
        outer.finish()
        fields = wrapper.field(0x30)
        wrapper.finish()
        actual = version(fields)
        digests = fields.field(0x31)
        has_digests = digests.pos != digests.end
        if digests.end - digests.pos > 65_535:
            raise Malformed
        for tag, start, end in digests.ordered():
            if tag != 0x30:
                raise Malformed
            algorithm(DER(data, start, end, 4))

        encap = fields.field(0x30)
        content_type = encap.oid()
        if encap.at(0xa0):
            content = encap.field(0xa0)
            content.take(4)
            content.finish()
        encap.finish()

        unsupported = False
        if fields.at(0xa0):
            _, _, unsupported = scan_set(fields.field(0xa0), (0x30, 0xa0, 0xa1, 0xa2, 0xa3))
        if fields.at(0xa1):
            _, _, other = scan_set(fields.field(0xa1), (0x30, 0xa1))
            unsupported |= other
        signers = fields.field(0x31)
        fields.finish()
        count, signer, _ = scan_set(signers, (0x30,))
    except ValueError:
        return DATA_MALFORMED

    if unsupported:
        return "signed-data-unsupported"
    if count != 1:
        return "signed-data-signer-count"
    _, start, end = signer
    fields = DER(data, start, end, 4)
    try:
        signer_version = version(fields)
    except Malformed:
        return SIGNER_MALFORMED
    expected = 3 if signer_version == 3 or content_type != ID_DATA else 1
    if actual != expected:
        return "signed-data-version-mismatch"
    # An empty set misses every held digest. A nonempty set needs cms to
    # establish which identifier, if any, must be present without parameters.
    if not has_digests:
        return "signed-data-digest-missing"
    if end - start > 65_535:
        return SIGNER_MALFORMED
    return check_signer(DER(data, fields.pos, end, 2), signer_version)


def load_cases(raw):
    # JSON numbers cannot be used by this interface, regardless of magnitude.
    try:
        return json.loads(raw, parse_int=lambda _: None, parse_float=lambda _: None)
    except RecursionError:
        # Every object or array used as a case member is equivalent to null here.
        # Collapse these values if the JSON decoder reached its nesting limit.
        source = json.detect_encoding(raw)
        text = raw.decode(source)
        parts = []
        depth = start = last = 0
        in_string = False
        escaped = -1
        for token in re.finditer(r'["\\\[\]{}]', text):
            char = token[0]
            if in_string:
                if token.start() == escaped:
                    continue
                if char == "\\":
                    escaped = token.start() + 1
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "[{":
                depth += 1
                if depth == 3:
                    start = token.start()
            elif char in "]}":
                if depth == 3:
                    parts.extend((text[last:start], "null"))
                    last = token.end()
                depth -= 1
        parts.append(text[last:])
        return json.loads("".join(parts), parse_int=lambda _: None, parse_float=lambda _: None)


def main():
    try:
        cases = load_cases(sys.stdin.buffer.read())
    except (ValueError, RecursionError):
        cases = None
    result = {}
    readers = {"signer-info": signer_info, "signed-data": signed_data}
    if isinstance(cases, list):
        for case in cases:
            if not isinstance(case, dict) or not isinstance(case.get("id"), str):
                continue
            kind = case.get("kind")
            reader = readers.get(kind) if isinstance(kind, str) else None
            if reader is None or "value" not in case:
                verdict = {"verdict": "outside"}
            else:
                rule = reader(case["value"])
                verdict = {"verdict": "accepted"} if rule is None else {"verdict": "refused", "rule": rule}
            result[case["id"]] = verdict
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
