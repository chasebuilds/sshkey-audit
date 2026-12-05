from datetime import date

import pytest
from helpers import ed25519_fields, kline, write_tree

from sshkey_audit.collect import collect, kind_for, load_manifest, parse_roster

ED = ed25519_fields("col")


def test_layout_host_user(tmp_path):
    write_tree(tmp_path, {"web01.corp.example/alice/authorized_keys": kline(ED) + "\n"})
    (d,) = collect(tmp_path).deployments
    assert (d.host, d.user, d.source, d.kind) == ("web01.corp.example", "alice", "web01.corp.example/alice/authorized_keys", "authorized_keys")


def test_authorized_keys2(tmp_path):
    write_tree(tmp_path, {"h/u/authorized_keys2": kline(ED) + "\n"})
    assert len(collect(tmp_path).deployments) == 1


def test_short_path_unknown(tmp_path):
    write_tree(tmp_path, {"authorized_keys": kline(ED) + "\n"})
    (d,) = collect(tmp_path).deployments
    assert d.host == "(unknown)"


def test_other_files_ignored(tmp_path):
    write_tree(tmp_path, {"h/u/notes.txt": kline(ED) + "\n", "h/u/known_hosts": "x\n"})
    assert collect(tmp_path).deployments == []


def test_hidden_dirs_skipped(tmp_path):
    write_tree(tmp_path, {".git/h/u/authorized_keys": kline(ED) + "\n"})
    assert collect(tmp_path).deployments == []


def test_pub_and_cert_kinds(tmp_path):
    assert kind_for("id_ed25519.pub") == "pubfile"
    assert kind_for("id_ed25519-cert.pub") == "cert"
    assert kind_for("authorized_keys") == "authorized_keys"


def test_sources_relative_posix(tmp_path):
    write_tree(tmp_path, {"a/b/authorized_keys": kline(ED) + "\n"})
    col = collect(tmp_path)
    assert col.files == ["a/b/authorized_keys"]
    assert "\\" not in col.deployments[0].source and ":" not in col.deployments[0].source


def test_manifest(tmp_path):
    write_tree(tmp_path, {"dump/web01_root.keys": kline(ED) + "\n"})
    (tmp_path / "m.csv").write_text("file,host,user\ndump/web01_root.keys,web01.corp.example,root\n", encoding="utf-8")
    col = collect(tmp_path, load_manifest(tmp_path / "m.csv"))
    (d,) = col.deployments
    assert (d.host, d.user) == ("web01.corp.example", "root")


def test_manifest_missing_file_warns(tmp_path):
    col = collect(tmp_path, {"nope/authorized_keys": ("h", "u")})
    assert col.warnings and "nope" in col.warnings[0]


def test_manifest_bad_row(tmp_path):
    (tmp_path / "m.csv").write_text("file,host,user\nx,,root\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(tmp_path / "m.csv")


def test_latin1_file(tmp_path):
    p = tmp_path / "h" / "u"
    p.mkdir(parents=True)
    (p / "authorized_keys").write_bytes((kline(ED, "caf") + "\xe9\n").encode("latin-1"))
    (d,) = collect(tmp_path).deployments
    assert d.entry.error is None


def test_roster_parse_full():
    r = parse_roster("key,owner,team,status,end_date,temporary,added\nSHA256:abc,alice,platform,left,2026-01-31,yes,2025-01-01\n")
    (row,) = r.rows
    assert row.status == "left" and row.temporary and row.end_date == date(2026, 1, 31) and row.added == date(2025, 1, 1)


def test_roster_alt_column_names():
    r = parse_roster("fingerprint,owner\nSHA256:abc,alice\n")
    assert r.rows[0].key == "SHA256:abc"


def test_roster_defaults():
    row = parse_roster("key,owner\nk,o\n").rows[0]
    assert row.status == "active" and not row.temporary and row.end_date is None


@pytest.mark.parametrize("text", ["key,owner\n,alice\n", "key,owner,status\nk,o,gone\n", "key,owner,end_date\nk,o,31/01/2026\n"])
def test_roster_errors(text):
    with pytest.raises(ValueError):
        parse_roster(text)


def test_roster_bom():
    assert parse_roster("﻿key,owner\nk,o\n").rows[0].owner == "o"


def test_roster_match_fp_not_comment():
    r = parse_roster("key,owner\nSHA256:xyz,alice\n")
    assert r.match("SHA256:other", "MD5:x", ["SHA256:xyz"]) == []


def test_roster_departed():
    row = parse_roster("key,owner,end_date\nk,o,2026-11-30\n").rows[0]
    assert row.departed(date(2026, 12, 1)) and not row.departed(date(2026, 11, 30))
