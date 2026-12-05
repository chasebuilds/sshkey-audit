"""authorized_keys line grammar, following sshd(8) AUTHORIZED_KEYS FILE FORMAT.

A line is: [options] keytype base64 [comment]. Options are comma separated with
no spaces except inside double quotes; a backslash before a double quote puts
a literal quote in the value. Blank lines and lines starting with # are ignored.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from .keys import KeyInfo, b64decode_strict, decode_blob, looks_like_key_type
from .wire import WireError

# Options from sshd(8). Value options take name="value"; flags take no value.
VALUE_OPTIONS = {"command", "environment", "expiry-time", "from", "permitlisten", "permitopen", "principals", "tunnel"}
FLAG_OPTIONS = {
    "agent-forwarding",
    "cert-authority",
    "no-agent-forwarding",
    "no-port-forwarding",
    "no-pty",
    "no-user-rc",
    "no-x11-forwarding",
    "port-forwarding",
    "pty",
    "no-touch-required",
    "verify-required",
    "restrict",
    "user-rc",
    "x11-forwarding",
}
REPEATABLE = {"environment", "permitlisten", "permitopen"}


class OptionError(ValueError):
    pass


@dataclass
class Option:
    name: str  # lower-cased; sshd matches option names case-insensitively
    value: str | None


def split_first_field(line: str) -> tuple[str, str]:
    """Return (first field, rest), where quoted spans may contain spaces."""
    in_quote = False
    i = 0
    while i < len(line):
        c = line[i]
        if c == "\\" and in_quote and i + 1 < len(line) and line[i + 1] == '"':
            i += 2
            continue
        if c == '"':
            in_quote = not in_quote
        elif c in " \t" and not in_quote:
            return line[:i], line[i:].lstrip(" \t")
        i += 1
    if in_quote:
        raise OptionError("unterminated double quote in options")
    return line, ""


def parse_options(text: str) -> list[Option]:
    """Parse the options field. Raises OptionError with a plain reason."""
    out: list[Option] = []
    i, n = 0, len(text)
    if not text:
        raise OptionError("empty options field")
    while i < n:
        m = re.match(r"[A-Za-z0-9_-]+", text[i:])
        if not m:
            raise OptionError(f"bad option name at column {i + 1}")
        name = m.group(0).lower()
        i += len(m.group(0))
        value: str | None = None
        if i < n and text[i] == "=":
            i += 1
            if i >= n or text[i] != '"':
                raise OptionError(f"value for {name} must be in double quotes")
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise OptionError(f"unterminated quote in {name}")
                c = text[i]
                if c == "\\" and i + 1 < n and text[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                buf.append(c)
                i += 1
            value = "".join(buf)
        if name in VALUE_OPTIONS and value is None:
            raise OptionError(f"option {name} needs a value")
        if name in FLAG_OPTIONS and value is not None:
            raise OptionError(f"option {name} does not take a value")
        if name not in VALUE_OPTIONS and name not in FLAG_OPTIONS:
            raise OptionError(f"unknown option {name!r}; sshd skips the whole line")
        if name not in REPEATABLE and any(o.name == name for o in out):
            raise OptionError(f"option {name} given more than once")
        out.append(Option(name, value))
        if i < n:
            if text[i] != ",":
                raise OptionError(f"expected ',' after {name} at column {i + 1}")
            i += 1
            if i >= n:
                raise OptionError("trailing comma in options")
    return out


def parse_expiry(value: str) -> datetime:
    """expiry-time: YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]. Read as UTC (see README)."""
    v = value.removesuffix("Z").removesuffix("z")
    fmts = {8: "%Y%m%d", 12: "%Y%m%d%H%M", 14: "%Y%m%d%H%M%S"}
    if not v.isdigit() or len(v) not in fmts:
        raise OptionError(f"expiry-time {value!r} is not YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]")
    try:
        return datetime.strptime(v, fmts[len(v)]).replace(tzinfo=UTC)
    except ValueError as exc:
        raise OptionError(f"expiry-time {value!r} is not a real date") from exc


@dataclass
class Entry:
    """One parsed line. `error` is set for lines sshd would not accept."""

    line_no: int
    raw: str
    options: list[Option] = field(default_factory=list)
    key_type: str = ""
    b64: str = ""
    comment: str = ""
    key: KeyInfo | None = None
    error: str | None = None
    error_kind: str | None = None  # "syntax" | "blob" | "mismatch"

    def opt(self, name: str) -> list[str]:
        return [o.value or "" for o in self.options if o.name == name]

    def has(self, name: str) -> bool:
        return any(o.name == name for o in self.options)

    @property
    def option_names(self) -> list[str]:
        return [o.name for o in self.options]

    @property
    def options_text(self) -> str:
        parts = []
        for o in self.options:
            if o.value is None:
                parts.append(o.name)
            else:
                parts.append(o.name + '="' + o.value.replace('"', '\\"') + '"')
        return ",".join(parts)


def parse_line(raw: str, line_no: int = 1) -> Entry | None:
    """Parse one line. Returns None for blank and comment lines."""
    line = raw.strip().lstrip("﻿")
    if not line or line.startswith("#"):
        return None
    entry = Entry(line_no=line_no, raw=raw.rstrip("\r\n"))
    try:
        first, rest = split_first_field(line)
        if not looks_like_key_type(first):
            entry.options = parse_options(first)
            if not rest:
                raise OptionError("options but no key")
            first, rest = split_first_field(rest)
        entry.key_type = first
        parts = re.split(r"[ \t]+", rest, maxsplit=1)
        entry.b64 = parts[0].strip()
        entry.comment = parts[1].strip() if len(parts) > 1 else ""
        if not entry.b64:
            raise OptionError("key type but no base64 key data")
        for o in entry.options:
            if o.name == "expiry-time":
                parse_expiry(o.value or "")
    except OptionError as exc:
        entry.error, entry.error_kind = str(exc), "syntax"
        return entry
    try:
        entry.key = decode_blob(b64decode_strict(entry.b64))
    except WireError as exc:
        entry.error, entry.error_kind = str(exc), "blob"
        return entry
    if entry.key.key_type != entry.key_type:
        entry.error, entry.error_kind = (
            f"line says {entry.key_type!r} but the blob contains {entry.key.key_type!r}",
            "mismatch",
        )
    return entry


def parse_text(text: str) -> list[Entry]:
    out = []
    for i, raw in enumerate(text.splitlines(), start=1):
        e = parse_line(raw, i)
        if e is not None:
            out.append(e)
    return out
