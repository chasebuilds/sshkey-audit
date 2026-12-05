"""Shared builders for tests. All keys are synthetic byte strings."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from sshkey_audit.audit import Config, run_audit
from sshkey_audit.collect import collect, parse_roster
from sshkey_audit.demo import (
    b64,
    blob,
    cert_blob,
    dsa_fields,
    ecdsa_fields,
    ed25519_fields,
    rsa_fields,
    sk_ecdsa_fields,
    sk_ed25519_fields,
    ts,
)

__all__ = [
    "AS_OF", "audit_tree", "b64", "blob", "cert_blob", "dsa_fields", "ecdsa_fields", "ed25519_fields", "ids", "kline",
    "rsa_fields", "sk_ecdsa_fields", "sk_ed25519_fields", "ts", "write_tree",
]

AS_OF = date(2026, 12, 1)


def kline(kf, comment: str = "", options: str = "") -> str:
    parts = ([options] if options else []) + [kf[0], b64(blob(kf))] + ([comment] if comment else [])
    return " ".join(parts)


def write_tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def audit_tree(root: Path, files: dict[str, str], roster: str | None = None, **cfg):
    write_tree(root, files)
    return run_audit(collect(root), Config(as_of=cfg.pop("as_of", AS_OF), **cfg), parse_roster(roster) if roster else None)


def ids(res, host: str | None = None, user: str | None = None) -> list[str]:
    return [f.id for f in res.findings if (host is None or f.host == host) and (user is None or f.user == user)]
