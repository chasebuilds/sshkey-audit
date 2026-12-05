"""Fingerprint and certificate vectors taken from public documents.

GitHub host keys and fingerprints: published at
https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
and https://api.github.com/meta. These are public host keys, used here only as
known-answer vectors. MD5 values were produced with `ssh-keygen -E md5 -lf`
(OpenSSH 10.2p1) on the same public lines.

The certificate vector is the annotated ECDSA example in
https://www.ietf.org/archive/id/draft-ietf-sshm-cert-02.txt (appendix). The
draft's hex dump ends with one extra 0x0a byte after the signature field; it is
not part of the certificate and is dropped below.
"""

from datetime import UTC, datetime

import pytest

from sshkey_audit.authorized_keys import parse_line
from sshkey_audit.keys import decode_blob, keygen_line

GITHUB = [
    (
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
        "MD5:65:96:2d:fc:e8:d5:a9:11:64:0c:0f:ea:00:6e:5b:bd",
        256,
        "ED25519",
    ),
    (
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
        "SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
        "MD5:7b:99:81:1e:4c:91:a5:0d:5a:2e:2e:80:13:3f:24:ca",
        256,
        "ECDSA",
    ),
    (
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7"
        "qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQ"
        "yytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+"
        "S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn5"
        "7K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
        "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
        "MD5:d5:2c:63:d9:bc:75:9d:de:b1:4e:36:28:9f:7a:9c:39",
        3072,
        "RSA",
    ),
]


@pytest.mark.parametrize("line,sha,md5,bits,label", GITHUB)
def test_github_sha256(line, sha, md5, bits, label):
    e = parse_line(line)
    assert e.error is None
    assert e.key.sha256 == sha


@pytest.mark.parametrize("line,sha,md5,bits,label", GITHUB)
def test_github_md5(line, sha, md5, bits, label):
    assert parse_line(line).key.md5 == md5


@pytest.mark.parametrize("line,sha,md5,bits,label", GITHUB)
def test_github_keygen_format(line, sha, md5, bits, label):
    k = parse_line(line).key
    assert keygen_line(k, "") == f"{bits} {sha} no comment ({label})"
    assert keygen_line(k, "", "md5") == f"{bits} {md5} no comment ({label})"


def _ietf_blob() -> bytes:
    from pathlib import Path

    return bytes.fromhex((Path(__file__).parent / "vectors" / "ietf_ecdsa_cert.hex").read_text().strip())


def test_ietf_cert_hex_length():
    # Annotated offsets run 0000-0222; the last byte is the stray newline.
    assert len(_ietf_blob()) == 0x223


@pytest.fixture
def ietf():
    return decode_blob(_ietf_blob()[:-1])


def test_ietf_cert_type(ietf):
    assert ietf.key_type == "ecdsa-sha2-nistp256-cert"
    assert ietf.plain_type == "ecdsa-sha2-nistp256"
    assert ietf.label == "ECDSA-CERT"
    assert ietf.curve == "nistp256" and ietf.bits == 256


def test_ietf_cert_serial_role_id(ietf):
    c = ietf.certificate
    assert c.serial == 12345678901234567890
    assert c.role == 1 and c.role_name == "user"
    assert c.key_id == "josef.k@example.org"


def test_ietf_cert_principals(ietf):
    assert ietf.certificate.principals == ["josef.k", "EXAMPLE\\josef.k"]


def test_ietf_cert_validity(ietf):
    c = ietf.certificate
    assert datetime.fromtimestamp(c.valid_after, UTC) == datetime(2011, 2, 3, 4, 5, 6, tzinfo=UTC)
    assert datetime.fromtimestamp(c.valid_before, UTC) == datetime(2039, 8, 7, 6, 5, 4, tzinfo=UTC)


def test_ietf_cert_options(ietf):
    c = ietf.certificate
    assert c.critical_options == {"force-command": "execute"}
    assert list(c.extensions) == ["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"]


def test_ietf_cert_ca(ietf):
    c = ietf.certificate
    assert c.ca_type == "ssh-ed25519"
    assert c.ca_fp_sha256.startswith("SHA256:")
    assert c.nonce_len == 32


def test_ietf_cert_with_trailing_byte_rejected():
    from sshkey_audit.wire import WireError

    with pytest.raises(WireError, match="trailing"):
        decode_blob(_ietf_blob())


def test_ietf_cert_fingerprint_is_plain_key(ietf):
    from sshkey_audit.keys import fingerprint_sha256
    from sshkey_audit.wire import enc_string

    raw = _ietf_blob()
    # plain key = type name + curve + Q, copied from offsets 0040-0090
    plain = enc_string("ecdsa-sha2-nistp256") + raw[0x40:0x91]
    assert ietf.sha256 == fingerprint_sha256(plain)
