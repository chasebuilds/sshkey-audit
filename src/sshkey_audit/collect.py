"""Read a collected tree of authorized_keys and .pub files, plus the owner roster.

Layout: <root>/<host>/<user>/authorized_keys. A manifest CSV (file,host,user)
can map files with other names or layouts. Every path kept in results is
relative to the scan root and uses forward slashes, so reports never carry a
local absolute path.
"""

from __future__ import annotations

import csv
import io
import os
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .authorized_keys import Entry, parse_text

AK_NAMES = {"authorized_keys", "authorized_keys2"}
UNKNOWN = "(unknown)"


@dataclass
class Deployment:
    host: str
    user: str
    source: str  # relative posix path
    kind: str  # authorized_keys | pubfile | cert
    entry: Entry


@dataclass
class Collection:
    deployments: list[Deployment] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def kind_for(name: str) -> str:
    low = name.lower()
    if low.endswith("-cert.pub"):
        return "cert"
    if low.endswith(".pub"):
        return "pubfile"
    return "authorized_keys"


def read_text(path: Path) -> str:
    data = path.read_bytes()
    for enc in ("utf-8-sig", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")  # pragma: no cover


def load_manifest(path: Path) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    with path.open(newline="", encoding="utf-8-sig") as fh:
        for i, row in enumerate(csv.DictReader(fh), start=2):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            f = row.get("file", "").replace("\\", "/").removeprefix("./")
            if not f or not row.get("host") or not row.get("user"):
                raise ValueError(f"manifest row {i}: needs file, host and user")
            out[f] = (row["host"], row["user"])
    return out


def collect(root: Path, manifest: dict[str, tuple[str, str]] | None = None) -> Collection:
    root = Path(root)
    manifest = manifest or {}
    col = Collection()
    seen: set[str] = set()
    candidates: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if rel in manifest or fn in AK_NAMES or fn.lower().endswith(".pub"):
                candidates.append((rel, p))
    for rel in sorted(manifest):
        if not (root / rel).is_file():
            col.warnings.append(f"manifest lists {rel} but it is not in the scan directory")
    for rel, p in sorted(candidates):
        if rel in seen:
            continue
        seen.add(rel)
        parts = rel.split("/")
        if rel in manifest:
            host, user = manifest[rel]
        elif len(parts) >= 3:
            host, user = parts[0], parts[-2]
        else:
            host, user = UNKNOWN, UNKNOWN
        kind = kind_for(parts[-1])
        col.files.append(rel)
        for e in parse_text(read_text(p)):
            col.deployments.append(Deployment(host, user, rel, kind, e))
    return col


@dataclass
class RosterRow:
    key: str
    owner: str
    team: str = ""
    status: str = "active"
    end_date: date | None = None
    temporary: bool = False
    added: date | None = None

    def departed(self, as_of: date) -> bool:
        return self.status == "left" or (self.end_date is not None and self.end_date < as_of)


@dataclass
class Roster:
    rows: list[RosterRow] = field(default_factory=list)

    def match(self, sha256: str, md5: str, comments: list[str]) -> list[RosterRow]:
        """Rows matching a key by fingerprint, then by exact comment (case-insensitive)."""
        low = {c.strip().lower() for c in comments if c.strip()}
        out: list[RosterRow] = []
        for r in self.rows:
            k = r.key
            hit = k in (sha256, md5) or (not k.startswith(("SHA256:", "MD5:")) and k.lower() in low)
            if hit and r not in out:
                out.append(r)
        return out


TRUE = {"yes", "y", "true", "1", "temp", "temporary"}


def _date(value: str, where: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{where}: {value!r} is not a YYYY-MM-DD date") from exc


def parse_roster(text: str) -> Roster:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    rows = []
    for i, raw in enumerate(reader, start=2):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}
        key = row.get("key") or row.get("fingerprint") or row.get("comment") or ""
        if not key or not row.get("owner"):
            raise ValueError(f"roster row {i}: needs key (fingerprint or comment) and owner")
        status = (row.get("status") or "active").lower()
        if status not in ("active", "left"):
            raise ValueError(f"roster row {i}: status must be active or left, got {status!r}")
        rows.append(
            RosterRow(
                key=key,
                owner=row["owner"],
                team=row.get("team", ""),
                status=status,
                end_date=_date(row.get("end_date", ""), f"roster row {i} end_date"),
                temporary=row.get("temporary", "").lower() in TRUE,
                added=_date(row.get("added", ""), f"roster row {i} added"),
            )
        )
    return Roster(rows)


def load_roster(path: Path) -> Roster:
    return parse_roster(Path(path).read_text(encoding="utf-8-sig"))
