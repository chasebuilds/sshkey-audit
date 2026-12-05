"""Synthetic demo fleet.

Every key here is a byte string derived from a fixed label with SHA-256. None of
them has a private key; they only need to parse. RSA moduli are random odd
integers of the stated size (not products of two primes), Ed25519 keys are 32
arbitrary bytes, EC points are 0x04 followed by arbitrary bytes, and the
certificate signatures are filler. Hosts are *.corp.example and every email is
@corp.example.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from pathlib import Path

from .wire import enc_mpint, enc_name_list, enc_options, enc_string, enc_uint32, enc_uint64

DOMAIN = "corp.example"
AS_OF = "2026-12-01"


def expand(label: str, n: int) -> bytes:
    """Deterministic bytes from a label (SHA-256 in counter mode)."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"sshkey-audit demo|{label}|{i}".encode()).digest()
        i += 1
    return out[:n]


def big(label: str, bits: int) -> int:
    v = int.from_bytes(expand(label, (bits + 7) // 8), "big")
    v &= (1 << bits) - 1
    return v | (1 << (bits - 1)) | 1


# Key field builders: return (plain type, fields after the type name)
def ed25519_fields(label: str) -> tuple[str, bytes]:
    return "ssh-ed25519", enc_string(expand("ed25519:" + label, 32))


def rsa_fields(label: str, bits: int) -> tuple[str, bytes]:
    return "ssh-rsa", enc_mpint(65537) + enc_mpint(big("rsa:" + label, bits))


def dsa_fields(label: str) -> tuple[str, bytes]:
    return "ssh-dss", b"".join(enc_mpint(big(f"dsa:{label}:{p}", b)) for p, b in (("p", 1024), ("q", 160), ("g", 1023), ("y", 1023)))


def ecdsa_fields(label: str, curve: str = "nistp256") -> tuple[str, bytes]:
    size = {"nistp256": 32, "nistp384": 48, "nistp521": 66}[curve]
    return f"ecdsa-sha2-{curve}", enc_string(curve) + enc_string(b"\x04" + expand(f"ec:{label}", 2 * size))


def sk_ed25519_fields(label: str) -> tuple[str, bytes]:
    return "sk-ssh-ed25519@openssh.com", enc_string(expand("sked:" + label, 32)) + enc_string("ssh:")


def sk_ecdsa_fields(label: str) -> tuple[str, bytes]:
    return "sk-ecdsa-sha2-nistp256@openssh.com", enc_string("nistp256") + enc_string(b"\x04" + expand("skec:" + label, 64)) + enc_string("ssh:")


def blob(kf: tuple[str, bytes]) -> bytes:
    return enc_string(kf[0]) + kf[1]


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def ts(day: str) -> int:
    return int(datetime.fromisoformat(day).replace(tzinfo=UTC).timestamp())


def cert_blob(kf: tuple[str, bytes], ca: tuple[str, bytes], *, serial: int, role: int, key_id: str, principals: list[str],
              valid_after: int, valid_before: int, critical: list[tuple[str, str | None]] | None = None,
              extensions: list[tuple[str, str | None]] | None = None) -> bytes:
    plain, fields = kf
    ctype = plain.replace("@openssh.com", "-cert-v01@openssh.com") if plain.endswith("@openssh.com") else plain + "-cert-v01@openssh.com"
    sig = enc_string("ssh-ed25519") + enc_string(expand(f"sig:{key_id}", 64))  # filler, not a signature
    return (
        enc_string(ctype) + enc_string(expand(f"nonce:{key_id}", 32)) + fields + enc_uint64(serial) + enc_uint32(role)
        + enc_string(key_id) + enc_string(enc_name_list(principals)) + enc_uint64(valid_after) + enc_uint64(valid_before)
        + enc_string(enc_options(sorted(critical or []))) + enc_string(enc_options(sorted(extensions or []))) + enc_string(b"")
        + enc_string(blob(ca)) + enc_string(sig)
    )


def line(kf: tuple[str, bytes], comment: str = "", options: str = "") -> str:
    parts = [options] if options else []
    parts += [kf[0], b64(blob(kf))]
    if comment:
        parts.append(comment)
    return " ".join(parts)


def em(name: str) -> str:
    return f"{name}@{DOMAIN}"


HOSTS = ["web01", "web02", "web03", "web04", "db01", "db02", "bastion01", "build01", "git01", "mon01", "backup01", "legacy01"]
STD_EXT = [("permit-pty", None), ("permit-port-forwarding", None), ("permit-agent-forwarding", None), ("permit-X11-forwarding", None), ("permit-user-rc", None)]


def build_fleet() -> tuple[dict[str, str], str]:
    """Return ({relative path: file text}, roster csv text)."""
    K = {
        "alice": ed25519_fields("alice"),
        "alice_sk": sk_ed25519_fields("alice-yubikey"),
        "bob": rsa_fields("bob", 4096),
        "carol": ecdsa_fields("carol"),
        "dan": ed25519_fields("dan"),
        "erin": ed25519_fields("erin"),
        "erin_sk": sk_ecdsa_fields("erin-yubikey"),
        "frank": ed25519_fields("frank"),
        "grace": ed25519_fields("grace"),
        "henry": rsa_fields("henry", 2048),
        "ivy": ed25519_fields("ivy"),
        "jack": ed25519_fields("jack"),
        "kara": ed25519_fields("kara"),
        "leo": rsa_fields("leo", 3072),
        "mia": ed25519_fields("mia"),
        "noah": ed25519_fields("noah"),
        "olivia": ed25519_fields("olivia"),
        "olivia_old": rsa_fields("olivia-old", 2048),
        "deploy": ed25519_fields("deploy"),
        "backup": rsa_fields("backup", 2048),
        "ansible": ed25519_fields("ansible"),
        "jenkins": ecdsa_fields("jenkins", "nistp384"),
        "monitor": ed25519_fields("monitor"),
        "report": ed25519_fields("svc-report"),
        "ca_user": ed25519_fields("corp-user-ca"),
        "ca_old": rsa_fields("old-ca", 2048),
        "legacy_dsa": dsa_fields("legacy-admin"),
        "legacy_rsa1024": rsa_fields("old-build-box", 1024),
        "unk_ubuntu": ed25519_fields("cloud-image"),
        "unk_temp": ed25519_fields("temp-key"),
        "unk_p521": ecdsa_fields("mystery", "nistp521"),
        "unk_laptop": ed25519_fields("old-laptop"),
        "mia_rsa": rsa_fields("mia-desktop", 3072),
        "kara_sk": sk_ed25519_fields("kara-yubikey"),
        "grace_old": rsa_fields("grace-old", 2048),
        "leo_ed": ed25519_fields("leo-new"),
        "noah_ec": ecdsa_fields("noah-mac"),
        "ivy_build": ed25519_fields("ivy-build"),
        "mon_ec": ecdsa_fields("monitor-old"),
        "cert_erin": ed25519_fields("erin-cert"),
        "cert_app": ed25519_fields("appuser-cert"),
        "cert_jenkins": ed25519_fields("jenkins-cert"),
        "cert_git": ed25519_fields("git01-host"),
        "cert_monitor": ed25519_fields("monitor-cert"),
    }
    files: dict[str, list[str]] = {}

    def put(host: str, user: str, text: str) -> None:
        files.setdefault(f"{host}/{user}/authorized_keys", []).append(text)

    admin_net = 'from="10.20.0.0/16,!10.20.0.5"'
    # People
    for h in ["bastion01", "web01", "web02", "web03", "web04"]:
        put(h, "alice", line(K["alice"], em("alice.nguyen")))
    put("bastion01", "alice", line(K["alice_sk"], "alice yubikey"))
    put("bastion01", "root", line(K["alice"], em("alice.nguyen"), admin_net + ",no-agent-forwarding"))
    put("web01", "bob", line(K["bob"], em("bob.ortiz")))
    put("web01", "bob", line(K["bob"], em("bob.ortiz") + " copy"))
    put("web02", "bob", line(K["bob"], em("bob.ortiz")))
    put("web01", "root", line(K["bob"], em("bob.ortiz")))
    for h, u in [("db01", "carol"), ("db02", "carol"), ("db01", "postgres")]:
        put(h, u, line(K["carol"], em("carol.diaz")))
    put("db01", "dan", line(K["dan"], em("dan.kim")))
    put("db02", "root", line(K["dan"], em("dan.kim"), admin_net))
    for h in ["mon01", "bastion01"]:
        put(h, "erin", line(K["erin"], em("erin.walsh")))
    put("bastion01", "erin", line(K["erin_sk"], "erin yubikey"))
    put("web03", "frank", line(K["frank"], em("frank.li") + " temp contractor", 'expiry-time="20261115"'))
    put("web04", "frank", line(K["frank"], em("frank.li") + " temp contractor"))
    for h in ["bastion01", "git01"]:
        put(h, "grace", line(K["grace"], em("grace.park")))
    put("git01", "grace", line(K["grace_old"], "grace old laptop"))
    for h in ["build01", "git01"]:
        put(h, "henry", line(K["henry"], em("henry.adams")))
    for h in ["git01", "build01"]:
        put(h, "ivy", line(K["ivy"], em("ivy.chen")))
    put("build01", "ivy", line(K["ivy_build"], "ivy build runner"))
    put("web02", "jack", line(K["ivy"], em("jack.moore")))  # Ivy's key under Jack's name
    put("web02", "jack", line(K["jack"], em("jack.moore") + " laptop"))
    put("mon01", "kara", line(K["kara"], em("kara.singh")))
    put("backup01", "kara", line(K["kara"], em("kara.singh"), 'expiry-time="20270301"'))
    put("backup01", "kara", line(K["kara_sk"], "kara yubikey"))
    put("build01", "leo", line(K["leo"], em("leo.rossi")))
    put("build01", "leo", line(K["leo_ed"], em("leo.rossi") + " 2026"))
    put("db02", "mia", line(K["mia"], em("mia.ward")))
    put("db02", "mia", line(K["mia_rsa"], "mia desktop"))
    put("db02", "noah", line(K["noah"], "noah laptop"))
    put("db02", "noah", line(K["noah_ec"], "noah mac"))
    put("bastion01", "olivia", line(K["olivia"], em("olivia.reed")))
    put("legacy01", "root", line(K["olivia"], em("olivia.reed"), 'from="10.20.0.0/16"'))
    put("legacy01", "olivia", line(K["olivia_old"], em("olivia.reed") + " old"))
    # Services
    deploy_opts = 'restrict,command="/usr/local/bin/deploy-hook",from="10.40.0.0/24"'
    for h in ["web01", "web02", "web03", "web04", "db01", "db02", "git01", "mon01"]:
        put(h, "deploy", line(K["deploy"], f"deploy@build01.{DOMAIN}", deploy_opts if h.startswith("web") else ""))
    for h in ["db01", "db02"]:
        put(h, "backup", line(K["backup"], f"backup@backup01.{DOMAIN}", 'command="/usr/bin/rrsync -ro /var/lib",restrict,from="10.30.0.10"'))
    for h in ["web01", "web02", "db01", "db02", "mon01", "build01"]:
        put(h, "ansible", line(K["ansible"], f"ansible@bastion01.{DOMAIN}", 'from="10.20.0.10"'))
    put("legacy01", "root", line(K["ansible"], f"ansible@bastion01.{DOMAIN}"))
    put("build01", "jenkins", line(K["jenkins"], f"jenkins@build01.{DOMAIN}"))
    put("git01", "git", line(K["jenkins"], f"jenkins@build01.{DOMAIN} tunnel", 'permitopen="*:*",no-pty'))
    for h in ["web01", "web02", "web03", "web04", "db01", "db02"]:
        put(h, "monitor", line(K["monitor"], f"monitor@mon01.{DOMAIN}", 'restrict,command="/usr/lib/nagios/plugins/check_by_ssh_wrapper"'))
    put("mon01", "monitor", line(K["mon_ec"], f"monitor@mon01.{DOMAIN} old"))
    put("db01", "svc-report", line(K["report"], f"svc-report@{DOMAIN}"))
    # Certificate authorities
    put("bastion01", "ops", line(K["ca_user"], "corp user CA", 'cert-authority,principals="ops,sre"'))
    for h in ["web01", "web02", "web03", "web04"]:
        put(h, "appuser", line(K["ca_user"], "corp user CA", 'cert-authority,principals="app-deploy"'))
    put("legacy01", "root", line(K["ca_old"], "old CA 2019", "cert-authority"))
    put("legacy01", "admin", line(K["ca_old"], "old CA 2019", 'cert-authority,principals="admin",from="10.20.0.0/16"'))
    # Weak and unknown keys
    put("legacy01", "root", line(K["legacy_dsa"], "legacy-admin"))
    put("legacy01", "oracle", line(K["legacy_rsa1024"], "old build box"))
    put("web03", "ubuntu", line(K["unk_ubuntu"], "ubuntu@ip-10-0-3-7"))
    put("db01", "ops", line(K["unk_temp"], "temp-key"))
    put("mon01", "admin", line(K["unk_p521"]))
    put("web04", "www-data", line(K["unk_laptop"], "old laptop"))
    # Broken lines
    put("web02", "www-data", 'command="/bin/echo hi ' + line(K["unk_laptop"], "old laptop"))
    put("legacy01", "appuser", "ssh-ed25519 " + b64(blob(K["leo_ed"]))[:40] + " truncated paste")
    put("web04", "root", "ssh-rsa " + b64(blob(K["leo_ed"])) + " pasted with the wrong type")
    put("git01", "git", line(K["grace"], em("grace.park"), "no-pty,allow-everything"))

    out: dict[str, str] = {}
    for path in sorted(files):
        header = f"# collected {AS_OF} from {path.split('/')[0]}.{DOMAIN} (synthetic demo data)\n"
        out[path] = header + "\n".join(files[path]) + "\n"

    ca = K["ca_user"]
    certs = {
        "bastion01/erin/id_ed25519-cert.pub": (K["cert_erin"], dict(serial=1001, role=1, key_id=em("erin.walsh"), principals=["erin", "sre"],
            valid_after=ts("2026-11-30"), valid_before=ts("2026-12-02"), extensions=STD_EXT[:3])),
        "web01/appuser/id_ed25519-cert.pub": (K["cert_app"], dict(serial=1002, role=1, key_id="app-deploy-2026q3", principals=["app-deploy"],
            valid_after=ts("2026-07-01"), valid_before=ts("2026-10-01"), extensions=[("permit-pty", None)])),
        "build01/jenkins/id_ed25519-cert.pub": (K["cert_jenkins"], dict(serial=1003, role=1, key_id="jenkins-any", principals=[],
            valid_after=ts("2026-01-01"), valid_before=ts("2036-01-01"), extensions=STD_EXT)),
        "git01/host/ssh_host_ed25519_key-cert.pub": (K["cert_git"], dict(serial=2001, role=2, key_id=f"git01.{DOMAIN}", principals=[f"git01.{DOMAIN}"],
            valid_after=ts("2026-12-15"), valid_before=ts("2027-06-15"))),
        "mon01/monitor/id_ed25519-cert.pub": (K["cert_monitor"], dict(serial=1004, role=1, key_id="monitor-forever", principals=["monitor"],
            valid_after=0, valid_before=0xFFFFFFFFFFFFFFFF,
            critical=[("force-command", "/usr/lib/nagios/plugins/check_all"), ("source-address", "10.50.0.0/24")])),
    }
    for path, (kf, kw) in sorted(certs.items()):
        cb = cert_blob(kf, ca, **kw)
        ctype = _blob_type(cb)
        out[path] = f"{ctype} {b64(cb)} {kw['key_id']}\n"
    out["_pubkeys/olivia.reed.pub"] = line(K["olivia"], em("olivia.reed")) + "\n"
    out["_pubkeys/new-hire-pat.pub"] = line(ed25519_fields("pat"), em("pat.lopez")) + "\n"

    def fp(kf: tuple[str, bytes]) -> str:
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob(kf)).digest()).decode().rstrip("=")

    roster = [
        "key,owner,team,status,end_date,temporary,added",
        f"{em('alice.nguyen')},alice.nguyen,platform,active,,,2025-03-02",
        f"{fp(K['alice_sk'])},alice.nguyen,platform,active,,,2026-02-10",
        f"{em('bob.ortiz')},bob.ortiz,platform,active,,,2021-06-14",
        f"{em('carol.diaz')},carol.diaz,dba,active,,,2023-01-09",
        f"{em('dan.kim')},dan.kim,dba,left,2026-09-30,,2022-04-18",
        f"{em('erin.walsh')},erin.walsh,sre,active,,,2024-08-01",
        f"{fp(K['erin_sk'])},erin.walsh,sre,active,,,2025-11-20",
        f"{fp(K['frank'])},frank.li,sre,active,2026-11-15,yes,2026-09-01",
        f"{em('grace.park')},grace.park,security,active,,,2024-02-12",
        "grace old laptop,grace.park,security,active,,,2019-05-30",
        f"{em('henry.adams')},henry.adams,dev,left,2026-08-01,,2020-10-05",
        f"{fp(K['ivy'])},ivy.chen,dev,active,,,2025-01-15",
        "ivy build runner,ivy.chen,dev,active,,,2025-07-07",
        f"{em('jack.moore')},jack.moore,dev,active,,,2024-11-11",
        f"{em('jack.moore')} laptop,jack.moore,dev,active,,,2025-12-01",
        f"{em('kara.singh')},kara.singh,sre,active,,,2023-09-09",
        "kara yubikey,kara.singh,sre,active,,,2026-03-03",
        f"{em('leo.rossi')},leo.rossi,build,active,,,2022-12-12",
        f"{em('leo.rossi')} 2026,leo.rossi,build,active,,,2026-06-01",
        f"{em('mia.ward')},mia.ward,data,active,,,2024-04-04",
        "mia desktop,mia.ward,data,active,,,2023-03-03",
        "noah laptop,noah.blake,data,active,,,2025-05-05",
        "noah mac,noah.blake,data,active,,,2026-01-20",
        f"{em('olivia.reed')},olivia.reed,security,active,,,2024-06-06",
        f"{em('olivia.reed')} old,olivia.reed,security,left,,,2018-02-02",
        f"deploy@build01.{DOMAIN},svc-deploy,platform,active,,,2023-05-05",
        f"backup@backup01.{DOMAIN},svc-backup,platform,active,,,2020-01-01",
        f"ansible@bastion01.{DOMAIN},svc-ansible,platform,active,,,2024-01-01",
        f"jenkins@build01.{DOMAIN},svc-jenkins,build,active,,,2022-02-02",
        f"monitor@mon01.{DOMAIN},svc-monitor,sre,active,,,2023-03-03",
        f"{fp(K['ca_user'])},ssh-ca,security,active,,,2025-01-01",
        f"{fp(K['ca_old'])},ssh-ca-2019,security,left,2025-12-31,,2019-01-01",
        f"{em('pat.lopez')},pat.lopez,dev,active,,,2026-11-28",
    ]
    return out, "\n".join(roster) + "\n"


def _blob_type(data: bytes) -> str:
    n = int.from_bytes(data[:4], "big")
    return data[4 : 4 + n].decode()


def write_fleet(dest: Path) -> tuple[Path, Path]:
    """Write the fleet under dest/fleet and the roster to dest/roster.csv."""
    files, roster = build_fleet()
    dest = Path(dest)
    for rel, text in files.items():
        p = dest / "fleet" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    (dest / "roster.csv").write_text(roster, encoding="utf-8", newline="\n")
    return dest / "fleet", dest / "roster.csv"
