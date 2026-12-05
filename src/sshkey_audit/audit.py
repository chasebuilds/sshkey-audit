"""Checks over a collection, plus the key inventory, owner and certificate views."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime

from .authorized_keys import parse_expiry
from .collect import UNKNOWN, Collection, Deployment, Roster, RosterRow

SEVERITIES = ["high", "medium", "low", "info"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
TEMP_RE = re.compile(r"(?<![a-z])(temp|temporary|tmp|contractor|break-?glass)(?![a-z])", re.I)
DEFAULT_SERVICE_RE = r"^(svc[-_].+|.+[-_]svc|deploy|backup|ansible|jenkins|git|ci|automation|monitor)$"

# id -> (title, default severity, fix)
CHECKS: dict[str, tuple[str, str, str]] = {
    "SKA001": ("DSA key", "high", "Replace with an Ed25519 key. OpenSSH disables ssh-dss by default and has removed DSA support."),
    "SKA002": ("RSA key under 2048 bits", "high", "Replace with Ed25519 (or RSA 3072+ where Ed25519 is not supported)."),
    "SKA003": ("RSA key of 2048 bits", "low", "Plan a move to Ed25519 or RSA 3072+ at the next rotation."),
    "SKA004": ("ECDSA key", "info", "ECDSA (NIST curves) is acceptable; Ed25519 is the usual default for new keys."),
    "SKA005": ("RSA key: SHA-1 use not visible here", "info", "Make sure servers and clients negotiate rsa-sha2-256/512, not ssh-rsa (SHA-1) signatures."),
    "SKA010": ("Key data does not decode", "high", "Fix or remove the line; sshd cannot use it."),
    "SKA011": ("Key type does not match the blob", "high", "Correct the key type or replace the line with the real public key."),
    "SKA012": ("Invalid authorized_keys line", "medium", "Fix the options syntax; sshd skips lines it cannot parse."),
    "SKA013": ("Unknown key type", "low", "Confirm the key type is supported by the target sshd."),
    "SKA014": ("Unusual key parameters", "info", "Check the key was exported correctly."),
    "SKA020": ("Key deployed widely (sprawl)", "medium", "Give each person or service its own key and remove the shared copies."),
    "SKA021": ("Same key used by different owners", "high", "Issue separate keys per person; a shared private key cannot be attributed or revoked per person."),
    "SKA030": ("Key not in the owner roster", "medium", "Find the owner and add the key to the roster, or remove it."),
    "SKA031": ("Key belongs to someone who has left", "high", "Remove the key from every host listed and rotate anything it could reach."),
    "SKA040": ("Admin account key without from=", "high", 'Add from="<admin network>" to keys on root and admin accounts.'),
    "SKA041": ("Service account key without restrictions", "medium", 'Add restrict and a command="..." (or from=) to service account keys.'),
    "SKA050": ("expiry-time is in the past", "medium", "Remove the stale line; sshd already refuses it."),
    "SKA051": ("Temporary key without expiry-time", "medium", 'Add expiry-time="YYYYMMDD" so the key stops working on its own.'),
    "SKA060": ("Trusted certificate authority", "info", "Confirm this CA is expected on this host and add principals= to limit it."),
    "SKA070": ("Certificate expired", "medium", "Remove or reissue the certificate."),
    "SKA071": ("Certificate not yet valid", "low", "Check the issuing clock and validity window."),
    "SKA072": ("Certificate validity too long", "medium", "Issue short-lived certificates (hours to days for users)."),
    "SKA073": ("Certificate has no principals", "high", "Reissue with explicit principals; an empty list means any principal of that type."),
    "SKA080": ("Permissive forwarding option", "high", 'Limit permitopen/permitlisten to the exact host:port needed, or use restrict.'),
    "SKA081": ("Agent forwarding allowed on an admin account", "medium", "Add restrict or no-agent-forwarding to root and admin keys."),
    "SKA090": ("Comment holds an email-like owner hint", "info", "Hints are not proof of ownership; confirm against the roster."),
    "SKA091": ("Duplicate key in the same file", "low", "Remove the repeated line."),
}


@dataclass
class Config:
    as_of: date
    rsa2048: str = "low"  # low | info | off
    sprawl_threshold: int = 5
    max_cert_days: int = 365
    admin_users: frozenset[str] = frozenset({"root", "admin", "administrator", "toor"})
    service_pattern: str = DEFAULT_SERVICE_RE

    @property
    def as_of_ts(self) -> int:
        return int(datetime(self.as_of.year, self.as_of.month, self.as_of.day, tzinfo=UTC).timestamp())


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    host: str
    user: str
    line: int | None
    fingerprint: str
    evidence: str
    fix: str
    source: str = ""

    def sort_key(self):
        return (RANK[self.severity], self.id, self.host, self.user, self.source, self.line or 0, self.fingerprint, self.evidence)


@dataclass
class KeyRecord:
    sha256: str
    md5: str
    key_type: str
    label: str
    bits: int | None
    comments: list[str] = field(default_factory=list)
    deployments: list[dict] = field(default_factory=list)
    owners: list[str] = field(default_factory=list)
    teams: list[str] = field(default_factory=list)
    status: str = "unknown"
    added: str | None = None
    age_days: int | None = None
    email_hints: list[str] = field(default_factory=list)
    is_ca: bool = False

    @property
    def hosts(self) -> list[str]:
        return sorted({d["host"] for d in self.deployments})


@dataclass
class CertRecord:
    host: str
    user: str
    source: str
    line: int
    key_id: str
    serial: int
    role: str
    key_type: str
    sha256: str
    principals: list[str]
    valid_after: str
    valid_before: str
    critical_options: dict[str, str]
    extensions: dict[str, str]
    ca_type: str
    ca_sha256: str


@dataclass
class AuditResult:
    config: Config
    root_name: str
    findings: list[Finding]
    keys: list[KeyRecord]
    certs: list[CertRecord]
    owners: list[dict]
    cas: dict[str, list[dict]]
    stats: dict
    warnings: list[str]
    roster_given: bool

    def counts(self) -> dict[str, int]:
        c = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_dict(self) -> dict:
        return {
            "tool": "sshkey-audit",
            "as_of": self.config.as_of.isoformat(),
            "root": self.root_name,
            "roster": self.roster_given,
            "signatures_verified": False,
            "stats": self.stats,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.findings],
            "keys": [dict(asdict(k), hosts=k.hosts) for k in self.keys],
            "certificates": [asdict(c) for c in self.certs],
            "owners": self.owners,
            "trusted_cas": self.cas,
            "warnings": self.warnings,
        }


def fmt_ts(ts: int) -> str:
    if ts == 0:
        return "always"
    if ts >= 0xFFFFFFFFFFFFFFFF:
        return "forever"
    try:
        return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return str(ts)


class _Ctx:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.out: list[Finding] = []

    def add(self, cid: str, d: Deployment | None, evidence: str, fp: str = "", severity: str | None = None, host=None, user=None) -> None:
        title, sev, fix = CHECKS[cid]
        self.out.append(
            Finding(
                id=cid,
                severity=severity or sev,
                title=title,
                host=host if host is not None else (d.host if d else "*"),
                user=user if user is not None else (d.user if d else "*"),
                line=d.entry.line_no if d else None,
                fingerprint=fp,
                evidence=evidence,
                fix=fix,
                source=d.source if d else "",
            )
        )


def _strength(ctx: _Ctx, d: Deployment) -> None:
    k = d.entry.key
    if k is None:
        return
    fp = k.sha256
    if k.family == "dsa":
        ctx.add("SKA001", d, f"ssh-dss key, {k.bits} bits", fp)
    elif k.family == "rsa" and k.bits is not None:
        if k.bits < 2048:
            ctx.add("SKA002", d, f"RSA {k.bits} bits", fp)
        elif k.bits < 3072 and ctx.cfg.rsa2048 != "off":
            ctx.add("SKA003", d, f"RSA {k.bits} bits", fp, severity=ctx.cfg.rsa2048)


def _owner_rows(roster: Roster | None, sha: str, md5: str, comments: list[str]) -> list[RosterRow]:
    return roster.match(sha, md5, comments) if roster else []


def _effective_agent_forwarding(d: Deployment) -> bool:
    e = d.entry
    if e.has("no-agent-forwarding"):
        return False
    return not e.has("restrict") or e.has("agent-forwarding")


def _wild(v: str) -> tuple[bool, bool]:
    host, sep, port = v.rpartition(":")
    if not sep:
        host, port = "", v
    return host in ("*", ""), port == "*"


def run_audit(col: Collection, cfg: Config, roster: Roster | None = None, root_name: str = ".") -> AuditResult:
    ctx = _Ctx(cfg)
    service_re = re.compile(cfg.service_pattern, re.I)
    as_of_dt = datetime(cfg.as_of.year, cfg.as_of.month, cfg.as_of.day, tzinfo=UTC)
    good: list[Deployment] = []
    certs: list[CertRecord] = []
    cas: dict[str, list[dict]] = defaultdict(list)
    seen_in_file: set[tuple[str, str]] = set()

    for d in col.deployments:
        e = d.entry
        if e.error_kind == "syntax":
            ctx.add("SKA012", d, e.error or "")
            continue
        if e.error_kind == "blob":
            ctx.add("SKA010", d, e.error or "")
            continue
        if e.error_kind == "mismatch":
            ctx.add("SKA011", d, e.error or "", e.key.sha256 if e.key else "")
            continue
        k = e.key
        assert k is not None
        if not k.known:
            ctx.add("SKA013", d, f"key type {k.key_type!r} is not one this tool decodes", k.sha256)
            continue
        for w in k.warnings:
            ctx.add("SKA014", d, w, k.sha256)
        if (d.source, k.sha256) in seen_in_file:
            ctx.add("SKA091", d, f"{k.sha256} appears more than once in {d.source}", k.sha256)
        seen_in_file.add((d.source, k.sha256))

        if k.is_cert:
            c = k.certificate
            assert c is not None
            certs.append(
                CertRecord(
                    host=d.host, user=d.user, source=d.source, line=e.line_no, key_id=c.key_id, serial=c.serial, role=c.role_name,
                    key_type=k.key_type, sha256=k.sha256, principals=list(c.principals), valid_after=fmt_ts(c.valid_after),
                    valid_before=fmt_ts(c.valid_before), critical_options=dict(c.critical_options), extensions=dict(c.extensions),
                    ca_type=c.ca_type, ca_sha256=c.ca_fp_sha256,
                )
            )
            ident = f"key id {c.key_id!r}, serial {c.serial}"
            if not c.forever and c.valid_before < cfg.as_of_ts:
                ctx.add("SKA070", d, f"{ident}: valid before {fmt_ts(c.valid_before)}", k.sha256)
            if c.valid_after > cfg.as_of_ts:
                ctx.add("SKA071", d, f"{ident}: valid after {fmt_ts(c.valid_after)}", k.sha256)
            if c.forever:
                ctx.add("SKA072", d, f"{ident}: never expires", k.sha256)
            else:
                days = (c.valid_before - c.valid_after) / 86400
                if days > cfg.max_cert_days:
                    ctx.add("SKA072", d, f"{ident}: valid for {days:.0f} days (limit {cfg.max_cert_days})", k.sha256)
            if not c.principals:
                sev = "high" if c.role == 1 else "medium"
                ctx.add("SKA073", d, f"{ident}: {c.role_name} certificate with no principals (valid for any {c.role_name})", k.sha256, severity=sev)
            _strength(ctx, d)
            continue

        good.append(d)
        _strength(ctx, d)
        if d.kind != "authorized_keys":
            continue
        is_admin = d.user.lower() in cfg.admin_users
        if e.has("cert-authority"):
            pr = e.opt("principals")
            cas[d.host].append({"user": d.user, "sha256": k.sha256, "type": k.key_type, "comment": e.comment,
                                "principals": pr[0] if pr else "", "line": e.line_no, "source": d.source})
            limit = f'principals="{pr[0]}"' if pr else "no principals= limit"
            ctx.add("SKA060", d, f"{k.label} CA {k.sha256} trusted for {d.user}@{d.host}, {limit}", k.sha256)
        if is_admin and not e.has("from"):
            ctx.add("SKA040", d, f"{d.user} key with options [{e.options_text or 'none'}]", k.sha256)
        if is_admin and _effective_agent_forwarding(d):
            ctx.add("SKA081", d, f"{d.user} key allows agent forwarding (options [{e.options_text or 'none'}])", k.sha256)
        if not is_admin and service_re.match(d.user) and not e.options:
            ctx.add("SKA041", d, f"service account {d.user} key has no options", k.sha256)
        for v in e.opt("expiry-time"):
            if parse_expiry(v) < as_of_dt:
                ctx.add("SKA050", d, f'expiry-time="{v}" is before {cfg.as_of.isoformat()}', k.sha256)
        for name in ("permitopen", "permitlisten"):
            for v in e.opt(name):
                any_host, any_port = _wild(v)
                if any_host and any_port:
                    ctx.add("SKA080", d, f'{name}="{v}" allows any host and port', k.sha256)
                elif any_port or (name == "permitopen" and any_host):
                    ctx.add("SKA080", d, f'{name}="{v}" uses a wildcard', k.sha256, severity="medium")

    # Key-level views and checks
    groups: dict[str, list[Deployment]] = defaultdict(list)
    for d in good:
        assert d.entry.key is not None
        groups[d.entry.key.sha256].append(d)

    keys: list[KeyRecord] = []
    for sha in sorted(groups):
        ds = groups[sha]
        k = ds[0].entry.key
        assert k is not None
        comments = sorted({d.entry.comment for d in ds if d.entry.comment})
        rows = _owner_rows(roster, sha, k.md5, comments)
        rec = KeyRecord(sha256=sha, md5=k.md5, key_type=k.key_type, label=k.label, bits=k.bits, comments=comments,
                        is_ca=any(d.entry.has("cert-authority") for d in ds))
        rec.deployments = [{"host": d.host, "user": d.user, "line": d.entry.line_no, "source": d.source, "kind": d.kind,
                            "options": d.entry.options_text} for d in ds]
        rec.owners = sorted({r.owner for r in rows})
        rec.teams = sorted({r.team for r in rows if r.team})
        rec.email_hints = sorted({m.lower() for c in comments for m in EMAIL_RE.findall(c)})
        if rows:
            rec.status = "left" if any(r.departed(cfg.as_of) for r in rows) else "active"
        added = sorted(r.added for r in rows if r.added)
        if added:
            rec.added = added[0].isoformat()
            rec.age_days = (cfg.as_of - added[0]).days
        keys.append(rec)

        first = ds[0]
        ak = [d for d in ds if d.kind == "authorized_keys"]
        if k.family == "ecdsa":
            ctx.add("SKA004", first, f"{k.key_type}, deployed {len(ds)} time(s)", sha, host=first.host, user=first.user)
        if k.family == "rsa":
            ctx.add("SKA005", first, "ssh-rsa key: SHA-1 versus SHA-2 signatures is negotiated per connection and cannot be read from the key",
                    sha, host=first.host, user=first.user)
        accounts = sorted({(d.host, d.user) for d in ak})
        if len(accounts) >= cfg.sprawl_threshold:
            hosts = sorted({h for h, _ in accounts})
            ctx.add("SKA020", None, f"{len(accounts)} accounts on {len(hosts)} hosts: {', '.join(hosts)}", sha)
        if len(rec.owners) > 1:
            ctx.add("SKA021", None, f"roster owners {', '.join(rec.owners)} all match this key", sha)
        elif len(rec.email_hints) > 1:
            ctx.add("SKA021", None, f"comments name different people: {', '.join(rec.email_hints)}", sha)
        if rec.email_hints:
            ctx.add("SKA090", first, f"comment hints {', '.join(rec.email_hints)} (not validated)", sha, host=first.host, user=first.user)
        if roster is not None and not rows:
            ctx.add("SKA030", None, f"{k.label} key, comments {comments or ['(none)']}, on {len(accounts) or len(ds)} account(s)", sha)
        departed = [r for r in rows if r.departed(cfg.as_of)]
        for d in ak:
            for r in departed:
                why = "status left" if r.status == "left" else f"end date {r.end_date}"
                ctx.add("SKA031", d, f"owner {r.owner} ({why})", sha)
            temp = any(r.temporary for r in rows) or bool(TEMP_RE.search(d.entry.comment))
            if temp and not d.entry.has("expiry-time"):
                ctx.add("SKA051", d, f"marked temporary (comment {d.entry.comment!r}) but no expiry-time", sha)

    owners: dict[str, dict] = {}
    for rec in keys:
        for name in rec.owners or ["(unknown)"]:
            o = owners.setdefault(name, {"owner": name, "team": "", "status": "unknown", "keys": [], "hosts": set(), "deployments": 0})
            o["keys"].append(rec.sha256)
            o["hosts"].update(rec.hosts)
            o["deployments"] += len(rec.deployments)
    if roster:
        for r in roster.rows:
            o = owners.setdefault(r.owner, {"owner": r.owner, "team": "", "status": "unknown", "keys": [], "hosts": set(), "deployments": 0})
            o["team"] = o["team"] or r.team
            o["status"] = "left" if r.departed(cfg.as_of) or o["status"] == "left" else "active"
    owner_list = []
    for name in sorted(owners):
        o = owners[name]
        owner_list.append(dict(o, hosts=sorted(o["hosts"]), keys=sorted(o["keys"])))

    findings = sorted(ctx.out, key=Finding.sort_key)
    entries = col.deployments
    stats = {
        "files": len(col.files),
        "lines": len(entries),
        "valid_lines": sum(1 for d in entries if d.entry.error is None),
        "invalid_lines": sum(1 for d in entries if d.entry.error is not None),
        "unique_keys": len(keys),
        "hosts": len({d.host for d in entries} - {UNKNOWN}),
        "accounts": len({(d.host, d.user) for d in entries if d.kind == "authorized_keys"}),
        "certificates": len(certs),
        "trusted_cas": len({c["sha256"] for v in cas.values() for c in v}),
    }
    return AuditResult(cfg, root_name, findings, keys, certs, owner_list, {h: cas[h] for h in sorted(cas)}, stats,
                       list(col.warnings), roster is not None)
