import pytest

from sshkey_audit.wire import Reader, WireError, enc_mpint, enc_name_list, enc_options, enc_string, enc_uint32, enc_uint64


def test_uint32_roundtrip():
    assert Reader(enc_uint32(0xDEADBEEF)).uint32() == 0xDEADBEEF


def test_uint64_roundtrip():
    assert Reader(enc_uint64(12345678901234567890)).uint64() == 12345678901234567890


def test_string_roundtrip():
    r = Reader(enc_string(b"abc") + enc_string(""))
    assert r.string() == b"abc"
    assert r.string() == b""
    r.done()


def test_text_utf8():
    assert Reader(enc_string("café")).text() == "café"


def test_text_not_utf8():
    with pytest.raises(WireError):
        Reader(enc_string(b"\xff\xfe")).text()


@pytest.mark.parametrize(
    "value,encoded",
    [
        # RFC 4251 section 5 mpint examples
        (0, "00000000"),
        (0x9A378F9B2E332A7, "0000000809a378f9b2e332a7"),
        (0x80, "000000020080"),
    ],
)
def test_mpint_rfc4251_examples(value, encoded):
    assert enc_mpint(value).hex() == encoded
    assert Reader(bytes.fromhex(encoded)).mpint() == value


def test_mpint_negative_rejected():
    with pytest.raises(WireError):
        Reader(bytes.fromhex("00000001ff")).mpint()


def test_mpint_leading_zero_rejected():
    with pytest.raises(WireError):
        Reader(bytes.fromhex("000000020001")).mpint()


def test_truncated_length():
    with pytest.raises(WireError):
        Reader(b"\x00\x00").uint32()


def test_truncated_string_body():
    with pytest.raises(WireError):
        Reader(enc_uint32(10) + b"abc").string()


def test_done_detects_trailing():
    r = Reader(enc_string("x") + b"\x00")
    r.string()
    with pytest.raises(WireError):
        r.done()


def test_remaining():
    r = Reader(b"\x00" * 6)
    r.uint32()
    assert r.remaining() == 2


def test_name_list():
    r = Reader(enc_name_list(["a", "bc"]))
    assert [r.text(), r.text()] == ["a", "bc"]


def test_options_flag_and_value():
    raw = enc_options([("force-command", "sftp")])
    # Matches the force-command example in draft-ietf-sshm-cert section 2.2
    assert enc_string(raw).hex() == "0000001d0000000d666f7263652d636f6d6d616e64000000080000000473667470"


def test_options_flag_example():
    raw = enc_options([("permit-user-rc", None)])
    assert enc_string(raw).hex() == "000000160000000e7065726d69742d757365722d726300000000"


def test_negative_mpint_encode_rejected():
    with pytest.raises(ValueError):
        enc_mpint(-1)
