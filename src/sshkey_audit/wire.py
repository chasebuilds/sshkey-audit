"""SSH wire-format primitives (RFC 4251 section 5): uint32, uint64, string, mpint.

Only reading is needed to audit keys. The encoders exist so the demo generator
and the tests can build synthetic blobs with the same rules.
"""

from __future__ import annotations

import struct


class WireError(ValueError):
    """Raised when a blob does not follow the SSH wire format."""


class Reader:
    def __init__(self, data: bytes) -> None:
        self.data = bytes(data)
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise WireError(f"truncated: wanted {n} bytes at offset {self.pos}, have {self.remaining()}")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def uint32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def uint64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def string(self) -> bytes:
        return self.take(self.uint32())

    def text(self) -> str:
        raw = self.string()
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WireError(f"string at offset {self.pos - len(raw)} is not UTF-8") from exc

    def mpint(self) -> int:
        raw = self.string()
        if not raw:
            return 0
        if raw[0] & 0x80:
            raise WireError("negative mpint where a positive value is required")
        if len(raw) > 1 and raw[0] == 0 and not raw[1] & 0x80:
            raise WireError("mpint has an unnecessary leading zero byte")
        return int.from_bytes(raw, "big")

    def done(self) -> None:
        if self.remaining():
            raise WireError(f"{self.remaining()} trailing bytes after the last field")


def enc_uint32(v: int) -> bytes:
    return struct.pack(">I", v)


def enc_uint64(v: int) -> bytes:
    return struct.pack(">Q", v)


def enc_string(v: bytes | str) -> bytes:
    if isinstance(v, str):
        v = v.encode("utf-8")
    return enc_uint32(len(v)) + v


def enc_mpint(v: int) -> bytes:
    if v < 0:
        raise ValueError("negative mpint not supported")
    if v == 0:
        return enc_string(b"")
    raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return enc_string(raw)


def enc_name_list(items: list[str]) -> bytes:
    """A packed list of strings, as used inside certificate principals."""
    return b"".join(enc_string(i) for i in items)


def enc_options(pairs: list[tuple[str, str | None]]) -> bytes:
    """Certificate critical options / extensions: key string, then value string.

    A None value is a flag (empty value). A text value is wrapped in a nested
    string, which is how OpenSSH encodes force-command and source-address.
    """
    out = b""
    for key, value in pairs:
        out += enc_string(key) + enc_string(b"" if value is None else enc_string(value))
    return out
