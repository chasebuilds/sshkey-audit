"""Text, JSON and CSV renderers. HTML lives in html_report.py."""

from __future__ import annotations

import csv
import io
import json

from .audit import SEVERITIES, AuditResult

FINDING_FIELDS = ["id", "severity", "title", "host", "user", "line", "fingerprint", "source", "evidence", "fix"]


def to_json(res: AuditResult) -> str:
    return json.dumps(res.to_dict(), indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def to_csv(res: AuditResult) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FINDING_FIELDS, lineterminator="\n")
    w.writeheader()
    for f in res.findings:
        w.writerow({k: ("" if getattr(f, k) is None else getattr(f, k)) for k in FINDING_FIELDS})
    return buf.getvalue()


def to_inventory_csv(res: AuditResult) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["sha256", "type", "bits", "owners", "status", "age_days", "deployments", "hosts", "comments"])
    for k in res.keys:
        w.writerow([k.sha256, k.label, k.bits or "", ";".join(k.owners), k.status, "" if k.age_days is None else k.age_days,
                    len(k.deployments), ";".join(k.hosts), ";".join(k.comments)])
    return buf.getvalue()


def to_text(res: AuditResult) -> str:
    s = res.stats
    c = res.counts()
    lines = [
        f"sshkey-audit  root={res.root_name}  as-of={res.config.as_of.isoformat()}",
        f"{s['files']} files, {s['lines']} key lines ({s['invalid_lines']} invalid), {s['unique_keys']} unique keys, "
        f"{s['hosts']} hosts, {s['accounts']} accounts, {s['certificates']} certificates, {s['trusted_cas']} trusted CAs",
        "findings: " + ", ".join(f"{c[k]} {k}" for k in SEVERITIES),
        "signatures: not verified (certificates are parsed, not checked)",
    ]
    if not res.roster_given:
        lines.append("roster: none given, owner checks skipped")
    for w in res.warnings:
        lines.append(f"warning: {w}")
    lines.append("")
    for sev in SEVERITIES:
        group = [f for f in res.findings if f.severity == sev]
        if not group:
            continue
        lines.append(f"== {sev.upper()} ({len(group)}) ==")
        for f in group:
            where = ("fleet-wide" if f.host == "*" else f"{f.host}/{f.user}") + (f":{f.line}" if f.line else "")
            fp = f"  {f.fingerprint}" if f.fingerprint else ""
            lines.append(f"{f.id} {where}{fp}")
            lines.append(f"    {f.title}: {f.evidence}")
            lines.append(f"    fix: {f.fix}")
        lines.append("")
    lines.append(f"== KEY INVENTORY ({len(res.keys)}) ==")
    for k in res.keys:
        owner = ", ".join(k.owners) or "(unknown)"
        age = f", age {k.age_days}d" if k.age_days is not None else ""
        lines.append(f"{k.sha256}  {k.label} {k.bits or '?'}  owner {owner} [{k.status}{age}]  "
                     f"{len(k.deployments)} deployment(s) on {len(k.hosts)} host(s)")
    if res.cas:
        lines.append("")
        lines.append("== TRUSTED CAs BY HOST ==")
        for host, items in res.cas.items():
            for ca in items:
                pr = f' principals="{ca["principals"]}"' if ca["principals"] else ""
                lines.append(f"{host}/{ca['user']}: {ca['sha256']} ({ca['type']}){pr}")
    if res.certs:
        lines.append("")
        lines.append("== CERTIFICATES ==")
        for ct in res.certs:
            pr = ",".join(ct.principals) or "(any)"
            lines.append(f"{ct.host}/{ct.user}: {ct.role} cert {ct.key_id!r} serial {ct.serial} principals {pr} "
                         f"{ct.valid_after} -> {ct.valid_before} CA {ct.ca_sha256}")
    return "\n".join(lines).rstrip() + "\n"
