"""Command line: scan, fingerprint, demo."""

from __future__ import annotations

import argparse
import sys
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path

from . import __version__
from .audit import RANK, SEVERITIES, AuditResult, Config, run_audit
from .authorized_keys import parse_text
from .collect import collect, load_manifest, load_roster, read_text
from .html_report import to_html
from .keys import keygen_line
from .reports import to_csv, to_inventory_csv, to_json, to_text

FORMATS = {"text": to_text, "json": to_json, "csv": to_csv, "inventory-csv": to_inventory_csv, "html": to_html}


def _date(v: str) -> date:
    try:
        return date.fromisoformat(v)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{v!r} is not YYYY-MM-DD") from exc


def _add_audit_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", "-f", choices=sorted(FORMATS), default="text")
    p.add_argument("-o", "--output", help="write the report here instead of stdout")
    p.add_argument("--fail-on", choices=[*SEVERITIES, "none"], default="none", help="exit 1 if any finding is at or above this severity")
    p.add_argument("--as-of", type=_date, help="date used for expiry and leaver checks (default: today, UTC)")
    p.add_argument("--rsa2048", choices=["low", "info", "off"], default="low", help="severity for 2048-bit RSA keys")
    p.add_argument("--sprawl-threshold", type=int, default=5, help="accounts sharing one key before it counts as sprawl")
    p.add_argument("--max-cert-days", type=int, default=365, help="longest acceptable certificate validity")
    p.add_argument("--admin-users", default="root,admin,administrator,toor", help="comma list of admin account names")
    p.add_argument("--service-pattern", help="regex for service account names")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sshkey-audit", description="Offline SSH public key inventory and authorized_keys auditor.")
    ap.add_argument("--version", action="version", version=f"sshkey-audit {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="audit a collected tree of <host>/<user>/authorized_keys files")
    s.add_argument("directory")
    s.add_argument("--roster", help="owner roster CSV (key,owner,team,status,end_date,temporary,added)")
    s.add_argument("--manifest", help="CSV mapping file,host,user for files outside the default layout")
    _add_audit_args(s)
    f = sub.add_parser("fingerprint", help="print fingerprints like ssh-keygen -lf")
    f.add_argument("file")
    f.add_argument("-E", dest="hash", choices=["sha256", "md5"], default="sha256")
    d = sub.add_parser("demo", help="audit a built-in synthetic fleet")
    d.add_argument("--write-fleet", help="also write the synthetic fleet and roster into this directory")
    _add_audit_args(d)
    return ap


def _config(a: argparse.Namespace, default_as_of: date) -> Config:
    cfg = Config(as_of=a.as_of or default_as_of, rsa2048=a.rsa2048, sprawl_threshold=a.sprawl_threshold, max_cert_days=a.max_cert_days,
                 admin_users=frozenset(u.strip().lower() for u in a.admin_users.split(",") if u.strip()))
    if a.service_pattern:
        cfg.service_pattern = a.service_pattern
    return cfg


def _emit(res: AuditResult, a: argparse.Namespace) -> int:
    text = FORMATS[a.format](res)
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    if a.fail_on != "none" and any(RANK[f.severity] <= RANK[a.fail_on] for f in res.findings):
        return 1
    return 0


def cmd_scan(a: argparse.Namespace) -> int:
    root = Path(a.directory)
    if not root.is_dir():
        print(f"sshkey-audit: {a.directory} is not a directory", file=sys.stderr)
        return 2
    try:
        manifest = load_manifest(Path(a.manifest)) if a.manifest else None
        roster = load_roster(Path(a.roster)) if a.roster else None
    except (OSError, ValueError) as exc:
        print(f"sshkey-audit: {exc}", file=sys.stderr)
        return 2
    res = run_audit(collect(root, manifest), _config(a, datetime.now(UTC).date()), roster, root_name=root.resolve().name or ".")
    return _emit(res, a)


def cmd_fingerprint(a: argparse.Namespace) -> int:
    try:
        text = read_text(Path(a.file))
    except OSError as exc:
        print(f"sshkey-audit: {exc}", file=sys.stderr)
        return 2
    rc = 0
    found = False
    for e in parse_text(text):
        if e.key is None or e.error_kind in ("syntax", "blob"):
            print(f"line {e.line_no}: {e.error}", file=sys.stderr)
            rc = 1
            continue
        found = True
        print(keygen_line(e.key, e.comment, a.hash))
    if not found:
        print(f"sshkey-audit: {a.file} is not a public key file", file=sys.stderr)
        return 1
    return rc


def cmd_demo(a: argparse.Namespace) -> int:
    from .collect import parse_roster
    from .demo import AS_OF, write_fleet

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(a.write_fleet) if a.write_fleet else Path(tmp)
        fleet, roster_path = write_fleet(target)
        roster = parse_roster(roster_path.read_text(encoding="utf-8"))
        res = run_audit(collect(fleet), _config(a, date.fromisoformat(AS_OF)), roster, root_name="fleet")
    return _emit(res, a)


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return {"scan": cmd_scan, "fingerprint": cmd_fingerprint, "demo": cmd_demo}[a.cmd](a)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
