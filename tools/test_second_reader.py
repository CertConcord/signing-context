"""Exercise the CLI with hand-built RFC 5652 encodings and draft rules."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import time

READER = Path(__file__).with_name("second_reader.py")
DATA = bytes.fromhex("2a864886f70d010701")
SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
SHA512 = bytes.fromhex("608648016503040203")
OTHER = b"\x2a\x03"
NULL = b"\x05\x00"
SM = "signer-info-malformed"
DM = "signed-data-malformed"


def tlv(tag, contents=b""):
    size = len(contents)
    length = bytes([size]) if size < 128 else size.to_bytes((size.bit_length() + 7) // 8, "big")
    if size >= 128:
        length = bytes([0x80 | len(length)]) + length
    return bytes([tag]) + length + contents


def alg(oid=SHA512, params=b""):
    return tlv(0x30, tlv(6, oid) + params)


def attribute(last, value):
    return tlv(0x30, tlv(6, bytes.fromhex("2a864886f70d0109") + bytes([last])) + tlv(0x31, value))


def issuer_sid(*rdns):
    return tlv(0x30, tlv(0x30, b"".join(rdns)) + tlv(2, b"\x01"))


def signer(v=b"\x01", sid=None, digest=None, attrs=b"", signature_alg=None,
           signature=b"\x04\x01\x00", unsigned=b"", tail=b""):
    if sid is None:
        sid = issuer_sid()
    return tlv(0x30, tlv(2, v) + sid + (alg() if digest is None else digest) +
               attrs + (alg(OTHER) if signature_alg is None else signature_alg) +
               signature + unsigned + tail)


def signed(v=b"\x01", signers=None, digests=None, certs=None, crls=None,
           outer_type=SIGNED_DATA, content_type=DATA, content=None,
           content_field=None, tail=b""):
    encap = tlv(6, content_type)
    if content_field is not None:
        encap += content_field
    elif content is not None:
        encap += tlv(0xa0, tlv(4, content))
    body = tlv(2, v) + tlv(0x31, alg() if digests is None else digests) + tlv(0x30, encap)
    if certs is not None:
        body += tlv(0xa0, certs)
    if crls is not None:
        body += tlv(0xa1, crls)
    body += tlv(0x31, signer() if signers is None else signers) + tail
    return tlv(0x30, tlv(6, outer_type) + tlv(0xa0, tlv(0x30, body)))


def run(raw, expected):
    start = time.monotonic()
    process = subprocess.run([sys.executable, "-I", str(READER)], input=raw,
                             capture_output=True, timeout=120, check=True)
    assert not process.stderr, process.stderr
    actual = json.loads(process.stdout)
    differences = {key: (actual.get(key), expected.get(key))
                   for key in actual.keys() | expected.keys() if actual.get(key) != expected.get(key)}
    assert not differences, differences
    return time.monotonic() - start


def main():
    cases, expected = [], {}

    def add(name, kind, value, rule=None):
        if isinstance(value, bytes):
            value = base64.b64encode(value).decode("ascii")
        cases.append({"id": name, "kind": kind, "value": value})
        expected[name] = ({"verdict": "outside"} if rule == "outside" else
                          {"verdict": "refused", "rule": rule} if rule else
                          {"verdict": "accepted"})

    def si(name, value, rule=None):
        add(name, "signer-info", value, rule)

    def sd(name, value, rule=None):
        add(name, "signed-data", value, rule)

    ski = tlv(0x80, b"key")
    ct = attribute(3, tlv(6, DATA))
    md = attribute(4, tlv(4, b"\x00" * 64))
    attrs = tlv(0xa0, ct + md)
    si("issuer and serial", signer())
    si("key identifier", signer(v=b"\x03", sid=ski))
    si("signed attributes", signer(attrs=attrs))
    si("opaque unsigned attributes", signer(unsigned=tlv(0xa1, b"\x30\x80\x00\x00")))
    si("opaque signature", signer(signature=tlv(4)))
    si("non-JSON-string", {"not": "a string"}, SM)
    canonical_signer = base64.b64encode(signer()).decode("ascii")
    assert canonical_signer.endswith("A==")
    noncanonical_signer = canonical_signer[:-3] + "B=="
    assert base64.b64decode(noncanonical_signer, validate=True) == signer()
    si("noncanonical base64 pad bits", noncanonical_signer, SM)
    si("noncanonical whitespace", "MAA=\n", SM)
    si("trailing DER", signer() + b"\x00", SM)
    si("indefinite sequence", b"\x30\x80" + signer()[2:] + b"\x00\x00", SM)
    si("nonminimal length", b"\x30\x81" + signer()[1:], SM)
    signer_body = signer()[2:]
    unsigned_at_limit = b"x" * (65_535 - len(signer_body) - 4)
    max_signer = tlv(0x30, signer_body + tlv(0xa1, unsigned_at_limit))
    oversized_signer = tlv(0x30, signer_body + tlv(0xa1, unsigned_at_limit + b"x"))
    si("large signer at limit", max_signer)
    si("large signer past limit", oversized_signer, SM)
    si("empty version", signer(v=b""), SM)
    si("padded version", signer(v=b"\x00\x01"), SM)
    si("version before parameter rejection", signer(v=b"\x03", digest=alg(params=NULL)), "signer-version-mismatch")
    si("key identifier wrong version", signer(sid=ski), "signer-version-mismatch")
    si("bad sid choice", signer(sid=tlv(0xa0, ski)), SM)
    si("bad issuer and serial", signer(sid=tlv(0x30, tlv(0x30) + tlv(4, b"\x01"))), SM)
    si("malformed issuer encoding", signer(sid=tlv(0x30, tlv(0x30, b"\x31") + tlv(2, b"\x01"))), SM)
    oid = tlv(6, b"\x55\x04\x03")
    first = tlv(0x30, oid + tlv(12, b"a"))
    second = tlv(0x30, oid + tlv(12, b"b"))
    si("ordered multivalued issuer RDN", signer(sid=issuer_sid(tlv(0x31, first + second), tlv(0x31, first))))
    si("issuer RDN must be a SET", signer(sid=issuer_sid(tlv(0x30, first))), SM)
    si("empty issuer RDN", signer(sid=issuer_sid(tlv(0x31))), SM)
    si("unordered issuer RDN members", signer(sid=issuer_sid(tlv(0x31, second + first))), SM)
    si("issuer member must be a SEQUENCE",
       signer(sid=issuer_sid(tlv(0x31, tlv(0xa2, oid + tlv(12, b"a"))))), SM)
    for name, member in (
        ("invalid OID", tlv(6, b"\x80") + tlv(12, b"a")),
        ("missing value", oid),
        ("extra value", oid + tlv(12) * 2),
        ("high-tag value", oid + b"\x9f\x1f\x00"),
        ("universal tag zero", oid + tlv(0x00)),
        ("constructed universal tag zero", oid + tlv(0x20)),
        ("nonminimal nested length", oid + tlv(0xa0, b"\x04\x81\x00")),
        ("nested element overruns parent", oid + tlv(0xa0, b"\x04\x01")),
        ("nonminimal INTEGER", oid + tlv(2, b"\x00\x01")),
        ("invalid BOOLEAN", oid + tlv(1, b"\x01")),
        ("nonempty NULL", oid + tlv(5, b"\x00")),
        ("constructed BIT STRING", oid + tlv(0x23, tlv(3, b"\x00"))),
        ("constructed restricted string", oid + tlv(0x2c, tlv(12, b"a"))),
        ("constructed name time", oid + tlv(0x2e, tlv(14, b"a"))),
    ):
        si("issuer " + name, signer(sid=issuer_sid(tlv(0x31, tlv(0x30, member)))), SM)
    character_string = tlv(0x3d, tlv(0x81, b"\x01") + tlv(4, b"a"))
    si("issuer constructed CHARACTER STRING",
       signer(sid=issuer_sid(tlv(0x31, tlv(0x30, oid + character_string)))))
    for name, value in (
        ("primitive SEQUENCE", tlv(0x10, b"\xff")),
        ("primitive SET", tlv(0x11, b"\xff")),
        ("primitive CHARACTER STRING", tlv(0x1d, b"\xff")),
        ("BIT STRING contents", tlv(3, b"\xff")),
        ("ENUMERATED contents", tlv(10, b"\x00\x01")),
        ("constructed ENUMERATED", tlv(0x2a, tlv(4))),
        ("constructed RELATIVE-OID", tlv(0x2d, tlv(4))),
        ("unchecked character encoding", tlv(12, b"\xff")),
        ("unchecked UTCTime contents", tlv(23, b"a")),
        ("unchecked GeneralizedTime contents", tlv(24, b"a")),
    ):
        si("issuer " + name, signer(sid=issuer_sid(tlv(0x31, tlv(0x30, oid + value)))))
    si("unknown issuer attribute type", signer(sid=issuer_sid(tlv(0x31, alg(OTHER, NULL)))))
    si("padded serial", signer(sid=tlv(0x30, tlv(0x30) + tlv(2, b"\xff\xff"))), SM)
    si("invalid OID encoding", signer(digest=alg(b"\x2a\x80\x01")), SM)
    si("two parameters before version rule", signer(v=b"\x03", digest=alg(params=NULL + NULL)), SM)
    si("empty signed attributes", signer(attrs=tlv(0xa0)))
    si("opaque signed attribute member tag", signer(attrs=tlv(0xa0, tlv(4))))
    si("unordered attributes", signer(attrs=tlv(0xa0, md + ct)))
    si("unordered attribute values", signer(attrs=tlv(0xa0, attribute(9, tlv(4, b"b") + tlv(4, b"a")))))
    si("opaque signed attribute value", signer(attrs=tlv(0xa0, attribute(9, tlv(5, b"x")))))
    si("signed attributes with nonminimal outer length", signer(attrs=b"\xa0\x81\x00"), SM)
    si("primitive signed attributes wrapper", signer(attrs=tlv(0x80)), SM)
    nested = tlv(4)
    for _ in range(12_000):
        nested = tlv(0x30, nested)
    si("deep signed attribute value", signer(attrs=tlv(0xa0, attribute(9, nested))))
    si("constructed signature", signer(signature=tlv(0x24, tlv(4))), SM)
    si("empty unsigned attributes", signer(unsigned=tlv(0xa1)), SM)
    si("unsigned attributes followed by field", signer(unsigned=tlv(0xa1, ct), tail=tlv(4)), SM)
    si("digest parameters before signature parameters", signer(digest=alg(params=NULL), signature_alg=alg(OTHER, NULL)),
       "signer-digest-parameters")
    si("signature parameters", signer(signature_alg=alg(OTHER, NULL)), "signer-signature-parameters")
    opaque_parameter = tlv(0x30, b"\x9f\x1f")
    si("opaque digest parameter", signer(digest=alg(params=opaque_parameter)), "signer-digest-parameters")
    si("opaque signature parameter", signer(signature_alg=alg(OTHER, opaque_parameter)), "signer-signature-parameters")
    si("high-tag parameter", signer(digest=alg(params=b"\x9f\x1f\x00")), SM)

    sd("detached", signed())
    sd("empty attached", signed(content=b""))
    sd("version 3 with key identifier", signed(v=b"\x03", signers=signer(v=b"\x03", sid=ski)))
    sd("version 3 with other content type", signed(v=b"\x03", content_type=OTHER, signers=signer(attrs=attrs)))
    sd("opaque certificate and CRL", signed(certs=tlv(0x30, b"\xff"), crls=tlv(0x30, b"\x00")))
    sd("additional and repeated digest identifiers",
       signed(digests=alg(OTHER, tlv(0x30, b"\xff")) + alg() * 2))
    sd("different embedded and listed digests", signed(signers=signer(digest=alg(OTHER))))
    sd("listed parameter depends on held cms", signed(digests=alg(params=NULL)))
    sd("listed duplicate with parameters also depends on held cms", signed(digests=alg() + alg(params=NULL)))
    for name, parameter in (
        ("high-tag", b"\x9f\x1f\x00"),
        ("primitive universal tag zero", tlv(0)),
        ("constructed universal tag zero", tlv(0x20)),
    ):
        sd(name + " listed parameter", signed(digests=alg(OTHER, parameter) + alg()), DM)
    sd("tag limits leave listed parameter payload opaque",
       signed(digests=alg(OTHER, tlv(0x30, b"\x9f\x1f\x00\x20\x00")) + alg()))
    sd("nonstring", None, DM)
    sd("wrong type ignores remainder", tlv(0x30, tlv(6, DATA) + b"\xff"), "signed-data-type-mismatch")
    sd("wrong type with outside bytes", tlv(0x30, tlv(6, DATA)) + b"\xff", DM)
    sd("missing wrapper", tlv(0x30, tlv(6, SIGNED_DATA)), DM)
    sd("content constructed", signed(content_field=tlv(0xa0, tlv(0x24, tlv(4)))), DM)
    sd("content wrapper empty", signed(content_field=tlv(0xa0)), DM)
    sd("content wrapper has two values", signed(content_field=tlv(0xa0, tlv(4) * 2)), DM)
    sd("digest identifier missing OID", signed(digests=tlv(0x30, NULL)), DM)
    sd("digest identifier has extra element", signed(digests=alg(params=NULL * 2)), DM)
    sd("digest set unsorted", signed(digests=alg() + alg(OTHER)), DM)
    sd("certificates unsorted before unsupported", signed(certs=tlv(0xa0) + tlv(0x30)), DM)
    sd("crls unsorted", signed(crls=tlv(0x30, b"\xff") + tlv(0x30, b"\x00")), DM)
    sd("signers unsorted before count", signed(signers=tlv(0x30, b"\xff") + tlv(0x30)), DM)
    sd("signer element nonminimal length", signed(signers=b"\x30\x81\x00"), DM)
    sd("invalid certificate choice", signed(certs=tlv(4)), DM)
    sd("unsupported certificate before signer count", signed(certs=tlv(0xa2), signers=b""), "signed-data-unsupported")
    sd("unsupported other revocation info", signed(crls=tlv(0xa1)), "signed-data-unsupported")
    sd("empty signers", signed(signers=b""), "signed-data-signer-count")
    sd("two signers", signed(signers=signer() * 2), "signed-data-signer-count")
    sd("signer version unreadable before data version", signed(v=b"\x03", signers=signer(v=b"")), SM)
    sd("single non-SEQUENCE signer", signed(signers=tlv(4)), DM)
    sd("non-SEQUENCE signer before signer count", signed(signers=tlv(4) + signer()), DM)
    sd("non-SEQUENCE signer before unsupported certificate", signed(signers=tlv(4), certs=tlv(0xa2)), DM)
    sd("data version before digest presence", signed(v=b"\x03", digests=b""), "signed-data-version-mismatch")
    sd("data version with version 3 signer", signed(signers=signer(v=b"\x03", sid=ski)), "signed-data-version-mismatch")
    sd("data version with non-data content", signed(content_type=OTHER), "signed-data-version-mismatch")
    sd("empty digests before later signer structure", signed(digests=b"", signers=signer(signature=tlv(5))),
       "signed-data-digest-missing")
    sd("forward signer structure", signed(signers=signer(signature=tlv(5))), SM)
    sd("embedded signer at limit", signed(signers=max_signer))
    sd("embedded signer past limit", signed(signers=oversized_signer), SM)
    sd("data version before embedded signer limit", signed(v=b"\x03", signers=oversized_signer),
       "signed-data-version-mismatch")
    sd("empty digests before embedded signer limit", signed(digests=b"", signers=oversized_signer),
       "signed-data-digest-missing")
    unreadable_oversized_signer = signer(v=b"", unsigned=tlv(0xa1, unsigned_at_limit + b"xx"))
    assert len(unreadable_oversized_signer) == len(oversized_signer)
    sd("unreadable embedded version before data version", signed(v=b"\x03", signers=unreadable_oversized_signer), SM)
    large_version = signer(v=b"\x01" + b"\x00" * 65_535)
    sd("readable long embedded version before signer limit", signed(v=b"\x03", signers=large_version),
       "signed-data-version-mismatch")
    sd("opaque embedded signed attributes", signed(signers=signer(attrs=tlv(0xa0, b"\xff"))))
    sd("forward signer version", signed(signers=signer(sid=ski)), "signer-version-mismatch")
    sd("forward digest parameters", signed(signers=signer(digest=alg(params=NULL))), "signer-digest-parameters")
    sd("forward signature parameters", signed(signers=signer(signature_alg=alg(OTHER, NULL))),
       "signer-signature-parameters")
    sd("outer type too long", signed(outer_type=b"\x01" * 65_536), DM)
    sd("encapsulated type too long", signed(content_type=b"\x01" * 65_536), DM)
    sd("digest set too long", signed(digests=b"\x30\x00" * 32_768), DM)
    digest_at_limit = alg(OTHER, tlv(4, b"x" * 65_523))
    assert len(digest_at_limit) == 65_535
    sd("digest set at limit", signed(digests=digest_at_limit))
    sd("encapsulated type at limit", signed(v=b"\x03", content_type=b"\x01" * 65_535))
    add("unknown kind", "another kind", "", "outside")
    add("nonstr kind", {}, "", "outside")
    cases.append({"id": "missing value", "kind": "signer-info"})
    expected["missing value"] = {"verdict": "outside"}

    raw = json.dumps(cases).encode()
    elapsed = run(raw, expected)
    deep = b'[{"id":"deep","kind":"signer-info","value":' + b"[" * 3000 + b"1" + b"]" * 3000 + b"}]"
    run(deep, {"deep": {"verdict": "refused", "rule": SM}})
    prefix = b'[{"id":"quoted","kind":"signer-info","value":' + b"[" * 3000
    quoted = json.dumps('brackets [{]} inside an escaped quote " and backslash \\').encode()
    run(prefix + quoted + b"]" * 3000 + b'},{"id":"after","kind":"other","value":null}]',
        {"quoted": {"verdict": "refused", "rule": SM}, "after": {"verdict": "outside"}})
    run(prefix + b'"' + b'\\"' * 150_000, {})
    huge_number = b'[{"id":"number","kind":"signed-data","value":' + b"7" * 8000 + b"}]"
    run(huge_number, {"number": {"verdict": "refused", "rule": DM}})

    def large(name, value, verdict):
        source = b'[{"id":"' + name.encode() + b'","kind":"signed-data","value":"' + value + b'"}]'
        return run(source, {name: verdict})

    limit = 22_369_624
    content_size = 16_776_218
    content_size += 16_777_218 - len(signed(content=b"x" * content_size))
    at_limit = base64.b64encode(signed(content=b"x" * content_size))
    assert len(at_limit) == limit
    boundary = large("limit", at_limit, {"verdict": "accepted"})
    large("over", b"!" * (limit + 1), {"verdict": "refused", "rule": "signed-data-over-limit"})
    astral = "\U0001f600".encode()
    large("UTF-16 at limit", b"!" * (limit - 2) + astral, {"verdict": "refused", "rule": DM})
    large("UTF-16 over limit", b"!" * (limit - 1) + astral, {"verdict": "refused", "rule": "signed-data-over-limit"})
    many_certs = base64.b64encode(signed(certs=tlv(0x30) * 8_388_530))
    assert limit - 200 <= len(many_certs) <= limit
    dense = large("many certs", many_certs, {"verdict": "accepted"})
    print(f"{len(expected) + 9} cases passed. Main batch {elapsed:.2f}s, size limit {boundary:.2f}s, dense set {dense:.2f}s.")


if __name__ == "__main__":
    main()
