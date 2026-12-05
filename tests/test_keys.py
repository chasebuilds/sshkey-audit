import base64
import hashlib

import pytest
from helpers import blob, dsa_fields, ecdsa_fields, ed25519_fields, rsa_fields, sk_ecdsa_fields, sk_ed25519_fields

from sshkey_audit.keys import (
    KNOWN_TYPES,
    b64decode_strict,
    decode_blob,
    fingerprint_md5,
    fingerprint_sha256,
    keygen_line,
    looks_like_key_type,
)
from sshkey_audit.wire import WireError, enc_mpint, enc_string


@pytest.mark.parametrize("bits", [768, 1024, 2047, 2048, 3072, 4096, 8192])
def test_rsa_bits(bits):
    k = decode_blob(blob(rsa_fields(f"r{bits}", bits)))
    assert k.key_type == "ssh-rsa"
    assert k.bits == bits
    assert k.rsa_exponent == 65537
    assert k.family == "rsa"
    assert k.label == "RSA"


def test_rsa_even_exponent_warns():
    b = enc_string("ssh-rsa") + enc_mpint(4) + enc_mpint((1 << 2047) | 1)
    assert decode_blob(b).warnings


def test_rsa_zero_modulus():
    with pytest.raises(WireError):
        decode_blob(enc_string("ssh-rsa") + enc_mpint(65537) + enc_mpint(0))


def test_dsa():
    k = decode_blob(blob(dsa_fields("d")))
    assert (k.key_type, k.bits, k.family, k.label) == ("ssh-dss", 1024, "dsa", "DSA")


@pytest.mark.parametrize("curve,bits", [("nistp256", 256), ("nistp384", 384), ("nistp521", 521)])
def test_ecdsa_curves(curve, bits):
    k = decode_blob(blob(ecdsa_fields("e", curve)))
    assert k.key_type == f"ecdsa-sha2-{curve}"
    assert k.curve == curve
    assert k.bits == bits
    assert k.label == "ECDSA"
    assert not k.warnings


def test_ecdsa_curve_name_mismatch():
    b = enc_string("ecdsa-sha2-nistp256") + enc_string("nistp384") + enc_string(b"\x04" + b"\x01" * 96)
    with pytest.raises(WireError, match="curve name"):
        decode_blob(b)


def test_ecdsa_compressed_point_warns():
    b = enc_string("ecdsa-sha2-nistp256") + enc_string("nistp256") + enc_string(b"\x02" + b"\x01" * 32)
    assert decode_blob(b).warnings


def test_ed25519():
    k = decode_blob(blob(ed25519_fields("x")))
    assert (k.bits, k.label, k.family) == (256, "ED25519", "eddsa")


def test_ed25519_wrong_length():
    with pytest.raises(WireError, match="32"):
        decode_blob(enc_string("ssh-ed25519") + enc_string(b"\x00" * 31))


def test_ed448():
    k = decode_blob(enc_string("ssh-ed448") + enc_string(b"\x07" * 57))
    assert k.label == "ED448" and k.bits == 456


def test_sk_ed25519():
    k = decode_blob(blob(sk_ed25519_fields("s")))
    assert k.key_type == "sk-ssh-ed25519@openssh.com"
    assert k.application == "ssh:"
    assert k.label == "ED25519-SK"
    assert k.family == "sk"


def test_sk_ecdsa():
    k = decode_blob(blob(sk_ecdsa_fields("s")))
    assert k.key_type == "sk-ecdsa-sha2-nistp256@openssh.com"
    assert k.curve == "nistp256" and k.application == "ssh:"
    assert k.label == "ECDSA-SK"


def test_trailing_bytes_rejected():
    with pytest.raises(WireError, match="trailing"):
        decode_blob(blob(ed25519_fields("t")) + b"\x00")


def test_empty_blob():
    with pytest.raises(WireError):
        decode_blob(b"")


def test_unknown_type_is_not_known():
    k = decode_blob(enc_string("ssh-foo") + b"\x01\x02")
    assert not k.known
    assert k.family == "unknown"


@pytest.mark.parametrize("token,expected", [
    ("ssh-ed25519", True), ("ssh-rsa", True), ("ecdsa-sha2-nistp256", True), ("sk-ssh-ed25519@openssh.com", True),
    ("ssh-ed25519-cert-v01@openssh.com", True), ("ssh-mldsa44-ed25519", True), ("restrict", False),
    ('from="x"', False), ("no-pty", False), ("command=\"ssh-x\"", False),
])
def test_looks_like_key_type(token, expected):
    assert looks_like_key_type(token) is expected


def test_known_types_include_cert_names():
    for t in ["ssh-rsa-cert-v01@openssh.com", "ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert",
              "sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "ssh-dss-cert-v01@openssh.com"]:
        assert t in KNOWN_TYPES


def test_b64_strict_rejects_junk():
    with pytest.raises(WireError):
        b64decode_strict("AAAA$$$$")


def test_b64_strict_rejects_non_ascii():
    with pytest.raises(WireError):
        b64decode_strict("AAAAé")


@pytest.mark.parametrize("kf", [ed25519_fields("f"), rsa_fields("f", 2048), ecdsa_fields("f"), sk_ed25519_fields("f"), dsa_fields("f")])
def test_fingerprints_by_hand(kf):
    b = blob(kf)
    k = decode_blob(b)
    assert k.sha256 == "SHA256:" + base64.b64encode(hashlib.sha256(b).digest()).decode().rstrip("=")
    assert k.md5 == "MD5:" + ":".join(f"{x:02x}" for x in hashlib.md5(b).digest())
    assert "=" not in k.sha256
    assert len(k.sha256) == len("SHA256:") + 43
    assert len(k.md5.split(":")) == 17


def test_keygen_line_default():
    k = decode_blob(blob(ed25519_fields("kl")))
    assert keygen_line(k, "me@corp.example") == f"256 {k.sha256} me@corp.example (ED25519)"


def test_keygen_line_no_comment_md5():
    k = decode_blob(blob(rsa_fields("kl", 3072)))
    assert keygen_line(k, "", "md5") == f"3072 {k.md5} no comment (RSA)"


def test_fingerprint_functions_direct():
    assert fingerprint_sha256(b"") == "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
    assert fingerprint_md5(b"") == "MD5:d4:1d:8c:d9:8f:00:b2:04:e9:80:09:98:ec:f8:42:7e"
