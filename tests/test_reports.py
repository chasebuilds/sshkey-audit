import json
import re
from datetime import date

import pytest

from sshkey_audit.audit import CHECKS, Config, run_audit
from sshkey_audit.collect import collect, parse_roster
from sshkey_audit.demo import AS_OF, build_fleet, write_fleet
from sshkey_audit.html_report import to_html
from sshkey_audit.reports import to_csv, to_inventory_csv, to_json, to_text


@pytest.fixture(scope="module")
def demo_result(tmp_path_factory):
    d = tmp_path_factory.mktemp("demo")
    fleet, roster = write_fleet(d)
    return run_audit(collect(fleet), Config(as_of=date.fromisoformat(AS_OF)), parse_roster(roster.read_text(encoding="utf-8")), "fleet")


def test_demo_size(demo_result):
    s = demo_result.stats
    hosts = {h for k in demo_result.keys for h in k.hosts} - {"(unknown)"}
    assert len(hosts) == 12
    assert 35 <= s["unique_keys"] <= 50
    assert s["certificates"] == 5
    assert s["trusted_cas"] == 2


def test_demo_hits_every_check(demo_result):
    hit = {f.id for f in demo_result.findings}
    missing = set(CHECKS) - hit - {"SKA013", "SKA014"}
    assert not missing, missing


def test_demo_has_leavers(demo_result):
    assert any(k.status == "left" for k in demo_result.keys)


def test_text_report_sections(demo_result):
    t = to_text(demo_result)
    for s in ["== HIGH", "== MEDIUM", "== KEY INVENTORY", "== TRUSTED CAs BY HOST", "== CERTIFICATES"]:
        assert s in t


def test_json_round_trip(demo_result):
    data = json.loads(to_json(demo_result))
    assert data["counts"]["high"] == sum(1 for f in demo_result.findings if f.severity == "high")
    assert len(data["keys"]) == len(demo_result.keys)
    assert all("hosts" in k for k in data["keys"])


def test_csv_rows(demo_result):
    assert to_csv(demo_result).count("\n") == len(demo_result.findings) + 1


def test_inventory_csv_rows(demo_result):
    assert to_inventory_csv(demo_result).count("\n") == len(demo_result.keys) + 1


def test_html_no_network(demo_result):
    html = to_html(demo_result)
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)
    assert "@import" not in html and "fonts.googleapis" not in html
    assert "fetch(" not in html and "XMLHttpRequest" not in html


def test_html_has_views_and_features(demo_result):
    html = to_html(demo_result)
    for v in ["overview", "findings", "inventory", "owners", "certificates"]:
        assert f'data-view="{v}"' in html
    assert "prefers-reduced-motion" in html and "prefers-color-scheme: dark" in html
    assert "backdrop-filter" in html and 'id="theme"' in html


def test_html_data_embedded_safely(demo_result):
    html = to_html(demo_result)
    body = html.split('<script id="data" type="application/json">', 1)[1].split("</script>", 1)[0]
    assert json.loads(body)["tool"] == "sshkey-audit"


def test_html_escapes_script_close(tmp_path):
    from helpers import audit_tree, ed25519_fields, kline

    res = audit_tree(tmp_path, {"h/u/authorized_keys": kline(ed25519_fields("x"), "</script><b>x@corp.example") + "\n"})
    html = to_html(res)
    assert "</script><b>" not in html


@pytest.mark.parametrize("fmt", [to_text, to_json, to_csv, to_inventory_csv, to_html])
def test_deterministic(tmp_path, fmt):
    outs = []
    for i in range(2):
        d = tmp_path / str(i)
        fleet, roster = write_fleet(d)
        res = run_audit(collect(fleet), Config(as_of=date(2026, 12, 1)), parse_roster(roster.read_text(encoding="utf-8")), "fleet")
        outs.append(fmt(res))
    assert outs[0] == outs[1]


DRIVE = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]")
USERDIR = re.compile(r"[\\/](Users|home)[\\/]")


@pytest.mark.parametrize("fmt", [to_text, to_json, to_csv, to_inventory_csv, to_html])
def test_no_local_paths_in_outputs(demo_result, fmt):
    out = fmt(demo_result)
    assert not DRIVE.search(out)
    assert not USERDIR.search(out)


def test_demo_fleet_is_deterministic():
    assert build_fleet() == build_fleet()


def test_demo_emails_corp_example_only():
    files, roster = build_fleet()
    blob = "\n".join(files.values()) + roster
    for m in re.findall(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)", blob):
        assert m.endswith("corp.example") or m.startswith("ip-") or m == "openssh.com", m


def test_demo_hosts_corp_example(demo_result):
    files, _ = build_fleet()
    for line in "\n".join(files.values()).splitlines():
        for host in re.findall(r"\b([a-z0-9-]+\.[a-z0-9.-]+\.[a-z]+)\b", line):
            assert host.endswith("corp.example"), host
