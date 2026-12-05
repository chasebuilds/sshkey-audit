import pytest
from helpers import b64, blob, cert_blob, ecdsa_fields, ed25519_fields, rsa_fields, sk_ecdsa_fields, sk_ed25519_fields, ts

from sshkey_audit.authorized_keys import parse_line
from sshkey_audit.keys import decode_blob, keygen_line
from sshkey_audit.wire import WireError

CA = ed25519_fields("test-ca")


def make(kf=None, **kw):
    base = dict(serial=7, role=1, key_id="k", principals=["alice"], valid_after=ts("2026-01-01"), valid_before=ts("2026-02-01"))
    base.update(kw)
    return cert_blob(kf or ed25519_fields("subject"), CA, **base)


@pytest.mark.parametrize(
    "kf,ctype,label",
    [
        (ed25519_fields("c1"), "ssh-ed25519-cert-v01@openssh.com", "ED25519-CERT"),
        (rsa_fields("c2", 3072), "ssh-rsa-cert-v01@openssh.com", "RSA-CERT"),
        (ecdsa_fields("c3", "nistp384"), "ecdsa-sha2-nistp384-cert-v01@openssh.com", "ECDSA-CERT"),
        (sk_ed25519_fields("c4"), "sk-ssh-ed25519-cert-v01@openssh.com", "ED25519-SK-CERT"),
        (sk_ecdsa_fields("c5"), "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "ECDSA-SK-CERT"),
    ],
)
def test_cert_types(kf, ctype, label):
    k = decode_blob(make(kf))
    assert k.key_type == ctype
    assert k.is_cert
    assert k.label == label
    assert k.certificate.ca_type == "ssh-ed25519"


def test_cert_fingerprint_is_underlying_key():
    kf = ed25519_fields("same")
    assert decode_blob(make(kf)).sha256 == decode_blob(blob(kf)).sha256


def test_cert_fields():
    c = decode_blob(make(serial=99, role=2, key_id="host1", principals=["a.corp.example", "b.corp.example"])).certificate
    assert c.serial == 99
    assert c.role_name == "host"
    assert c.key_id == "host1"
    assert c.principals == ["a.corp.example", "b.corp.example"]


def test_cert_empty_principals():
    assert decode_blob(make(principals=[])).certificate.principals == []


def test_cert_forever():
    c = decode_blob(make(valid_after=0, valid_before=0xFFFFFFFFFFFFFFFF)).certificate
    assert c.forever


def test_cert_critical_options_and_extensions():
    c = decode_blob(make(critical=[("force-command", "/bin/true"), ("source-address", "10.0.0.0/8")],
                         extensions=[("permit-pty", None)])).certificate
    assert c.critical_options == {"force-command": "/bin/true", "source-address": "10.0.0.0/8"}
    assert c.extensions == {"permit-pty": ""}


def test_cert_ca_fingerprint():
    c = decode_blob(make()).certificate
    assert c.ca_fp_sha256 == decode_blob(blob(CA)).sha256


def test_cert_unknown_role_name():
    assert decode_blob(make(role=9)).certificate.role_name == "unknown(9)"


def test_cert_truncated():
    with pytest.raises(WireError):
        decode_blob(make()[:-10])


def test_cert_in_line_and_keygen_format():
    cb = make(key_id="erin")
    e = parse_line(f"ssh-ed25519-cert-v01@openssh.com {b64(cb)} erin@corp.example")
    assert e.error is None
    assert keygen_line(e.key, e.comment).endswith("erin@corp.example (ED25519-CERT)")


def test_short_nonce_warns():
    from sshkey_audit.wire import enc_string

    good = make()
    # rebuild with a 4 byte nonce: type string, then nonce
    tlen = int.from_bytes(good[:4], "big")
    head = good[: 4 + tlen]
    nlen = int.from_bytes(good[4 + tlen : 8 + tlen], "big")
    rest = good[8 + tlen + nlen :]
    k = decode_blob(head + enc_string(b"abcd") + rest)
    assert any("nonce" in w for w in k.warnings)
