import csv
import io
import json
import re

import pytest
from helpers import dsa_fields, ed25519_fields, kline, write_tree

from sshkey_audit.cli import main
from sshkey_audit.demo import blob
from sshkey_audit.keys import decode_blob

ED = ed25519_fields("cli")


@pytest.fixture
def tree(tmp_path):
    write_tree(tmp_path / "fleet", {
        "web01.corp.example/root/authorized_keys": kline(ED, "alice@corp.example") + "\n",
        "web01.corp.example/bob/authorized_keys": kline(dsa_fields("cli"), "bob@corp.example") + "\n",
    })
    (tmp_path / "roster.csv").write_text("key,owner,status\nalice@corp.example,alice,active\nbob@corp.example,bob,left\n", encoding="utf-8")
    return tmp_path


def run(capsys, *args):
    rc = main([str(a) for a in args])
    return rc, capsys.readouterr()


def test_scan_text(tree, capsys):
    rc, out = run(capsys, "scan", tree / "fleet", "--roster", tree / "roster.csv", "--as-of", "2026-12-01")
    assert rc == 0
    assert "SKA001" in out.out and "SKA031" in out.out
    assert "as-of=2026-12-01" in out.out


def test_scan_json(tree, capsys):
    _rc, out = run(capsys, "scan", tree / "fleet", "--as-of", "2026-12-01", "--format", "json")
    data = json.loads(out.out)
    assert data["as_of"] == "2026-12-01"
    assert data["signatures_verified"] is False
    assert {f["id"] for f in data["findings"]} >= {"SKA001", "SKA040"}
    assert data["root"] == "fleet"


def test_scan_csv(tree, capsys):
    _rc, out = run(capsys, "scan", tree / "fleet", "--as-of", "2026-12-01", "--format", "csv")
    rows = list(csv.DictReader(io.StringIO(out.out)))
    assert rows and set(rows[0]) == {"id", "severity", "title", "host", "user", "line", "fingerprint", "source", "evidence", "fix"}


def test_scan_inventory_csv(tree, capsys):
    _rc, out = run(capsys, "scan", tree / "fleet", "--as-of", "2026-12-01", "--format", "inventory-csv")
    rows = list(csv.DictReader(io.StringIO(out.out)))
    assert len(rows) == 2


def test_scan_html_to_file(tree, capsys):
    out_file = tree / "r.html"
    _rc, _ = run(capsys, "scan", tree / "fleet", "--as-of", "2026-12-01", "--format", "html", "-o", out_file)
    html = out_file.read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>") and "SKA001" in html


def test_fail_on_high(tree, capsys):
    rc, _ = run(capsys, "scan", tree / "fleet", "--as-of", "2026-12-01", "--fail-on", "high")
    assert rc == 1


def test_fail_on_none_default(tree, capsys):
    rc, _ = run(capsys, "scan", tree / "fleet", "--as-of", "2026-12-01")
    assert rc == 0


def test_fail_on_not_triggered(tmp_path, capsys):
    write_tree(tmp_path, {"h/alice/authorized_keys": kline(ED, "", 'from="10.0.0.1"') + "\n"})
    rc, _ = run(capsys, "scan", tmp_path, "--as-of", "2026-12-01", "--fail-on", "high")
    assert rc == 0


def test_missing_dir(tmp_path, capsys):
    rc, _out = run(capsys, "scan", tmp_path / "nope")
    assert rc == 2


def test_bad_roster(tree, capsys):
    (tree / "bad.csv").write_text("key,owner,status\nk,o,maybe\n", encoding="utf-8")
    rc, out = run(capsys, "scan", tree / "fleet", "--roster", tree / "bad.csv")
    assert rc == 2 and "status" in out.err


def test_bad_as_of(tree):
    with pytest.raises(SystemExit):
        main(["scan", str(tree / "fleet"), "--as-of", "01/12/2026"])


def test_fingerprint_command(tmp_path, capsys):
    p = tmp_path / "id_ed25519.pub"
    p.write_text(kline(ED, "me@corp.example") + "\n", encoding="utf-8")
    rc, out = run(capsys, "fingerprint", p)
    fp = decode_blob(blob(ED)).sha256
    assert rc == 0 and out.out == f"256 {fp} me@corp.example (ED25519)\n"


def test_fingerprint_md5(tmp_path, capsys):
    p = tmp_path / "k.pub"
    p.write_text(kline(ED) + "\n", encoding="utf-8")
    _rc, out = run(capsys, "fingerprint", "-E", "md5", p)
    assert re.fullmatch(r"256 MD5:([0-9a-f]{2}:){15}[0-9a-f]{2} no comment \(ED25519\)\n", out.out)


def test_fingerprint_authorized_keys_with_options(tmp_path, capsys):
    p = tmp_path / "authorized_keys"
    p.write_text(kline(ED, "x", 'from="10.0.0.1",no-pty') + "\n# c\n" + kline(dsa_fields("f"), "y") + "\n", encoding="utf-8")
    _rc, out = run(capsys, "fingerprint", p)
    assert out.out.count("\n") == 2 and "(DSA)" in out.out


def test_fingerprint_not_a_key(tmp_path, capsys):
    p = tmp_path / "x.txt"
    p.write_text("hello world\n", encoding="utf-8")
    rc, _out = run(capsys, "fingerprint", p)
    assert rc == 1


def test_fingerprint_missing_file(tmp_path, capsys):
    rc, _ = run(capsys, "fingerprint", tmp_path / "missing.pub")
    assert rc == 2


def test_demo_text(capsys):
    rc, out = run(capsys, "demo")
    assert rc == 0 and "sshkey-audit  root=fleet  as-of=2026-12-01" in out.out


def test_demo_fail_on(capsys):
    rc, _ = run(capsys, "demo", "--fail-on", "high")
    assert rc == 1


def test_demo_write_fleet(tmp_path, capsys):
    _rc, _ = run(capsys, "demo", "--write-fleet", tmp_path)
    assert (tmp_path / "roster.csv").exists()
    assert (tmp_path / "fleet" / "bastion01" / "root" / "authorized_keys").exists()


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "sshkey-audit" in capsys.readouterr().out


def test_manifest_option(tmp_path, capsys):
    write_tree(tmp_path / "d", {"raw/a.keys": kline(ED) + "\n"})
    (tmp_path / "m.csv").write_text("file,host,user\nraw/a.keys,h9.corp.example,root\n", encoding="utf-8")
    _rc, out = run(capsys, "scan", tmp_path / "d", "--manifest", tmp_path / "m.csv", "--format", "json", "--as-of", "2026-12-01")
    data = json.loads(out.out)
    assert any(f["host"] == "h9.corp.example" and f["id"] == "SKA040" for f in data["findings"])


def test_service_pattern_option(tmp_path, capsys):
    write_tree(tmp_path, {"h/robot1/authorized_keys": kline(ED) + "\n"})
    _rc, out = run(capsys, "scan", tmp_path, "--service-pattern", r"^robot\d$", "--format", "json", "--as-of", "2026-12-01")
    assert "SKA041" in {f["id"] for f in json.loads(out.out)["findings"]}
