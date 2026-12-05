"""Decode SSH public key blobs and compute ssh-keygen style fingerprints.

Formats:
  ssh-rsa, ssh-dss          RFC 4253 section 6.6
  ecdsa-sha2-nistp*         RFC 5656 section 3.1
  ssh-ed25519, ssh-ed448    RFC 8709 section 4
  sk-* (FIDO)               OpenSSH PROTOCOL.u2f
  *-cert-v01@openssh.com    OpenSSH PROTOCOL.certkeys / draft-ietf-sshm-cert
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field

from .wire import Reader, WireError, enc_string

CURVES = {"nistp256": 256, "nistp384": 384, "nistp521": 521}
CURVE_POINT_LEN = {"nistp256": 65, "nistp384": 97, "nistp521": 133}

PLAIN_TYPES = {
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
    "ssh-ed448",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}


def _cert_names(plain: str) -> list[str]:
    if plain.endswith("@openssh.com"):
        return [plain.replace("@openssh.com", "-cert-v01@openssh.com")]
    return [plain + "-cert-v01@openssh.com", plain + "-cert"]


CERT_TYPES: dict[str, str] = {c: p for p in PLAIN_TYPES for c in _cert_names(p)}
KNOWN_TYPES = PLAIN_TYPES | set(CERT_TYPES)

LABELS = {
    "ssh-rsa": "RSA",
    "ssh-dss": "DSA",
    "ecdsa-sha2-nistp256": "ECDSA",
    "ecdsa-sha2-nistp384": "ECDSA",
    "ecdsa-sha2-nistp521": "ECDSA",
    "ssh-ed25519": "ED25519",
    "ssh-ed448": "ED448",
    "sk-ssh-ed25519@openssh.com": "ED25519-SK",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK",
}


def looks_like_key_type(token: str) -> bool:
    """True for names that are key types, known or not (used to split options from keys)."""
    if token in KNOWN_TYPES:
        return True
    t = token.lower()
    return t.startswith(("ssh-", "ecdsa-", "sk-", "x509v3-", "rsa-sha2-")) and "=" not in t and '"' not in t


@dataclass
class Certificate:
    cert_type: str
    role: int  # 1 user, 2 host
    serial: int
    key_id: str
    principals: list[str]
    valid_after: int
    valid_before: int
    critical_options: dict[str, str]
    extensions: dict[str, str]
    ca_type: str
    ca_fp_sha256: str
    ca_blob: bytes = field(repr=False)
    nonce_len: int = 0

    @property
    def role_name(self) -> str:
        return {1: "user", 2: "host"}.get(self.role, f"unknown({self.role})")

    @property
    def forever(self) -> bool:
        return self.valid_before == 0xFFFFFFFFFFFFFFFF


@dataclass
class KeyInfo:
    key_type: str  # type name found inside the blob
    blob: bytes = field(repr=False)
    bits: int | None = None
    curve: str | None = None
    application: str | None = None
    rsa_exponent: int | None = None
    certificate: Certificate | None = None
    plain_blob: bytes = field(default=b"", repr=False)
    known: bool = True
    warnings: list[str] = field(default_factory=list)

    @property
    def plain_type(self) -> str:
        return CERT_TYPES.get(self.key_type, self.key_type)

    @property
    def is_cert(self) -> bool:
        return self.certificate is not None

    @property
    def label(self) -> str:
        base = LABELS.get(self.plain_type, self.plain_type.upper())
        return base + "-CERT" if self.is_cert else base

    @property
    def sha256(self) -> str:
        return fingerprint_sha256(self.plain_blob or self.blob)

    @property
    def md5(self) -> str:
        return fingerprint_md5(self.plain_blob or self.blob)

    @property
    def family(self) -> str:
        p = self.plain_type
        if p == "ssh-rsa":
            return "rsa"
        if p == "ssh-dss":
            return "dsa"
        if p.startswith("ecdsa-"):
            return "ecdsa"
        if p.startswith("sk-"):
            return "sk"
        if p in ("ssh-ed25519", "ssh-ed448"):
            return "eddsa"
        return "unknown"


def fingerprint_sha256(blob: bytes) -> str:
    """ssh-keygen -E sha256: base64 of SHA-256 over the blob, padding removed."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def fingerprint_md5(blob: bytes) -> str:
    """ssh-keygen -E md5: colon separated lowercase hex of MD5 over the blob."""
    return "MD5:" + ":".join(f"{b:02x}" for b in hashlib.md5(blob, usedforsecurity=False).digest())


def b64decode_strict(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise WireError(f"base64 does not decode: {exc}") from exc


def _read_plain_fields(r: Reader, plain: str, info: KeyInfo) -> None:
    """Read the type-specific public fields (shared by plain keys and certificates)."""
    if plain == "ssh-rsa":
        e = r.mpint()
        n = r.mpint()
        if n == 0:
            raise WireError("RSA modulus is zero")
        info.rsa_exponent = e
        info.bits = n.bit_length()
        if e % 2 == 0 or e < 3:
            info.warnings.append(f"unusual RSA public exponent {e}")
    elif plain == "ssh-dss":
        p = r.mpint()
        q = r.mpint()
        r.mpint()  # g
        r.mpint()  # y
        if p == 0 or q == 0:
            raise WireError("DSA parameter is zero")
        info.bits = p.bit_length()
    elif plain.startswith("ecdsa-sha2-") or plain == "sk-ecdsa-sha2-nistp256@openssh.com":
        expected = plain.removeprefix("sk-").removeprefix("ecdsa-sha2-").removesuffix("@openssh.com")
        curve = r.text()
        if curve != expected:
            raise WireError(f"curve name {curve!r} does not match key type {plain!r}")
        q = r.string()
        if len(q) != CURVE_POINT_LEN[curve] or q[:1] != b"\x04":
            info.warnings.append(f"EC point is {len(q)} bytes, expected an uncompressed {CURVE_POINT_LEN[curve]}-byte point")
        info.curve = curve
        info.bits = CURVES[curve]
        if plain.startswith("sk-"):
            info.application = r.text()
    elif plain in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
        pk = r.string()
        if len(pk) != 32:
            raise WireError(f"Ed25519 public key is {len(pk)} bytes, expected 32")
        info.bits = 256
        if plain.startswith("sk-"):
            info.application = r.text()
    elif plain == "ssh-ed448":
        pk = r.string()
        if len(pk) != 57:
            raise WireError(f"Ed448 public key is {len(pk)} bytes, expected 57")
        info.bits = 456
    else:  # pragma: no cover - guarded by caller
        raise WireError(f"unsupported key type {plain!r}")


def _read_option_map(raw: bytes) -> dict[str, str]:
    r = Reader(raw)
    out: dict[str, str] = {}
    while r.remaining():
        name = r.text()
        value = r.string()
        if value:
            inner = Reader(value)
            try:
                text = inner.text()
                inner.done()
                out[name] = text
            except WireError:
                out[name] = value.hex()
        else:
            out[name] = ""
    return out


def decode_blob(blob: bytes) -> KeyInfo:
    """Parse a public key or certificate blob. Raises WireError on malformed data."""
    r = Reader(blob)
    key_type = r.text()
    info = KeyInfo(key_type=key_type, blob=blob)
    if key_type in PLAIN_TYPES:
        _read_plain_fields(r, key_type, info)
        r.done()
        info.plain_blob = blob
        return info
    if key_type in CERT_TYPES:
        plain = CERT_TYPES[key_type]
        nonce = r.string()
        start = r.pos
        _read_plain_fields(r, plain, info)
        info.plain_blob = enc_string(plain) + blob[start : r.pos]
        serial = r.uint64()
        role = r.uint32()
        key_id = r.text()
        pr = Reader(r.string())
        principals = []
        while pr.remaining():
            principals.append(pr.text())
        valid_after = r.uint64()
        valid_before = r.uint64()
        crit = _read_option_map(r.string())
        ext = _read_option_map(r.string())
        r.string()  # reserved
        ca_blob = r.string()
        r.string()  # signature, not verified
        r.done()
        try:
            ca_type = Reader(ca_blob).text()
        except WireError:
            ca_type = "unknown"
        info.certificate = Certificate(
            cert_type=key_type,
            role=role,
            serial=serial,
            key_id=key_id,
            principals=principals,
            valid_after=valid_after,
            valid_before=valid_before,
            critical_options=crit,
            extensions=ext,
            ca_type=ca_type,
            ca_fp_sha256=fingerprint_sha256(ca_blob),
            ca_blob=ca_blob,
            nonce_len=len(nonce),
        )
        if len(nonce) < 16:
            info.warnings.append(f"certificate nonce is {len(nonce)} bytes (at least 16 expected)")
        return info
    info.known = False
    info.plain_blob = blob
    return info


def keygen_line(info: KeyInfo, comment: str, hash_name: str = "sha256") -> str:
    """One line in the format of `ssh-keygen -lf`: bits fingerprint comment (TYPE)."""
    fp = info.md5 if hash_name == "md5" else info.sha256
    bits = info.bits if info.bits is not None else 0
    return f"{bits} {fp} {comment or 'no comment'} ({info.label})"
