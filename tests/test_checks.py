"""Each check, positive and negative."""

from datetime import date

import pytest
from helpers import (
    audit_tree,
    b64,
    blob,
    cert_blob,
    dsa_fields,
    ecdsa_fields,
    ed25519_fields,
    ids,
    kline,
    rsa_fields,
    ts,
)

ED = ed25519_fields("chk")
AK = "h1.corp.example/alice/authorized_keys"


def one(tmp_path, text, user="alice", roster=None, **cfg):
    return audit_tree(tmp_path, {f"h1.corp.example/{user}/authorized_keys": text + "\n"}, roster, **cfg)


# Key strength
def test_dsa_flagged(tmp_path):
    assert "SKA001" in ids(one(tmp_path, kline(dsa_fields("d"))))


def test_ed25519_not_weak(tmp_path):
    got = ids(one(tmp_path, kline(ED)))
    assert not {"SKA001", "SKA002", "SKA003", "SKA004", "SKA005"} & set(got)


def test_rsa_1024_high(tmp_path):
    res = one(tmp_path, kline(rsa_fields("r", 1024)))
    f = [f for f in res.findings if f.id == "SKA002"]
    assert f and f[0].severity == "high"


def test_rsa_2048_low_by_default(tmp_path):
    res = one(tmp_path, kline(rsa_fields("r", 2048)))
    assert [f.severity for f in res.findings if f.id == "SKA003"] == ["low"]


def test_rsa_2048_info_configurable(tmp_path):
    res = one(tmp_path, kline(rsa_fields("r", 2048)), rsa2048="info")
    assert [f.severity for f in res.findings if f.id == "SKA003"] == ["info"]


def test_rsa_2048_off(tmp_path):
    assert "SKA003" not in ids(one(tmp_path, kline(rsa_fields("r", 2048)), rsa2048="off"))


def test_rsa_3072_not_flagged_weak(tmp_path):
    got = ids(one(tmp_path, kline(rsa_fields("r", 3072))))
    assert "SKA002" not in got and "SKA003" not in got
    assert "SKA005" in got  # SHA-1 note still applies


def test_ecdsa_info(tmp_path):
    res = one(tmp_path, kline(ecdsa_fields("e")))
    assert [f.severity for f in res.findings if f.id == "SKA004"] == ["info"]


def test_sha1_note_once_per_key(tmp_path):
    rk = rsa_fields("r", 4096)
    res = audit_tree(tmp_path, {"a/x/authorized_keys": kline(rk) + "\n", "b/y/authorized_keys": kline(rk) + "\n"})
    assert ids(res).count("SKA005") == 1


# Broken lines
def test_undecodable(tmp_path):
    res = one(tmp_path, "ssh-ed25519 " + b64(blob(ED))[:30])
    f = next(f for f in res.findings if f.id == "SKA010")
    assert f.severity == "high" and f.line == 1


def test_mismatch(tmp_path):
    assert "SKA011" in ids(one(tmp_path, "ssh-rsa " + b64(blob(ED))))


def test_syntax(tmp_path):
    assert "SKA012" in ids(one(tmp_path, 'command="x ' + kline(ED)))


def test_valid_line_no_syntax_findings(tmp_path):
    got = ids(one(tmp_path, kline(ED, "c", 'command="x",restrict')))
    assert not {"SKA010", "SKA011", "SKA012"} & set(got)


def test_unknown_type(tmp_path):
    from sshkey_audit.wire import enc_string

    assert "SKA013" in ids(one(tmp_path, "ssh-new " + b64(enc_string("ssh-new") + b"zz")))


def test_unusual_params(tmp_path):
    from sshkey_audit.wire import enc_string

    b = enc_string("ecdsa-sha2-nistp256") + enc_string("nistp256") + enc_string(b"\x02" + b"\x01" * 32)
    assert "SKA014" in ids(one(tmp_path, "ecdsa-sha2-nistp256 " + b64(b)))


def test_line_number_reported(tmp_path):
    res = one(tmp_path, "# hdr\n\n" + kline(dsa_fields("d")))
    assert [f.line for f in res.findings if f.id == "SKA001"] == [3]


# Sprawl and sharing
def test_sprawl(tmp_path):
    files = {f"h{i}/deploy/authorized_keys": kline(ED, "deploy", "restrict") + "\n" for i in range(5)}
    res = audit_tree(tmp_path, files)
    assert "SKA020" in ids(res)


def test_no_sprawl_below_threshold(tmp_path):
    files = {f"h{i}/deploy/authorized_keys": kline(ED, "deploy", "restrict") + "\n" for i in range(4)}
    assert "SKA020" not in ids(audit_tree(tmp_path, files))


def test_sprawl_threshold_config(tmp_path):
    files = {f"h{i}/deploy/authorized_keys": kline(ED, "deploy", "restrict") + "\n" for i in range(2)}
    assert "SKA020" in ids(audit_tree(tmp_path, files, sprawl_threshold=2))


def test_shared_by_roster(tmp_path):
    files = {"h1/a/authorized_keys": kline(ED, "a@corp.example") + "\n", "h2/b/authorized_keys": kline(ED, "b@corp.example") + "\n"}
    roster = "key,owner\na@corp.example,a\nb@corp.example,b\n"
    f = [f for f in audit_tree(tmp_path, files, roster).findings if f.id == "SKA021"]
    assert f and f[0].severity == "high"


def test_shared_by_email_hints_without_roster(tmp_path):
    files = {"h1/a/authorized_keys": kline(ED, "a@corp.example") + "\n", "h2/b/authorized_keys": kline(ED, "b@corp.example") + "\n"}
    assert "SKA021" in ids(audit_tree(tmp_path, files))


def test_not_shared_single_owner(tmp_path):
    files = {"h1/a/authorized_keys": kline(ED, "a@corp.example") + "\n", "h2/a/authorized_keys": kline(ED, "a@corp.example") + "\n"}
    assert "SKA021" not in ids(audit_tree(tmp_path, files, "key,owner\na@corp.example,a\n"))


# Roster
def test_unknown_owner(tmp_path):
    assert "SKA030" in ids(one(tmp_path, kline(ED, "nobody"), roster="key,owner\nother,x\n"))


def test_unknown_owner_skipped_without_roster(tmp_path):
    assert "SKA030" not in ids(one(tmp_path, kline(ED, "nobody")))


def test_known_owner_by_comment(tmp_path):
    assert "SKA030" not in ids(one(tmp_path, kline(ED, "Alice@Corp.Example"), roster="key,owner\nalice@corp.example,alice\n"))


def test_known_owner_by_fingerprint(tmp_path):
    from sshkey_audit.keys import decode_blob

    fp = decode_blob(blob(ED)).sha256
    assert "SKA030" not in ids(one(tmp_path, kline(ED), roster=f"key,owner\n{fp},alice\n"))


def test_known_owner_by_md5(tmp_path):
    from sshkey_audit.keys import decode_blob

    fp = decode_blob(blob(ED)).md5
    assert "SKA030" not in ids(one(tmp_path, kline(ED), roster=f"key,owner\n{fp},alice\n"))


def test_leaver_status(tmp_path):
    res = one(tmp_path, kline(ED, "d@corp.example"), roster="key,owner,status\nd@corp.example,dan,left\n")
    f = [f for f in res.findings if f.id == "SKA031"]
    assert f and f[0].severity == "high" and "status left" in f[0].evidence


def test_leaver_end_date_past(tmp_path):
    res = one(tmp_path, kline(ED, "d"), roster="key,owner,status,end_date\nd,dan,active,2026-11-30\n")
    assert "SKA031" in ids(res)


def test_end_date_future_not_leaver(tmp_path):
    res = one(tmp_path, kline(ED, "d"), roster="key,owner,status,end_date\nd,dan,active,2026-12-31\n")
    assert "SKA031" not in ids(res)


def test_end_date_equal_as_of_not_leaver(tmp_path):
    res = one(tmp_path, kline(ED, "d"), roster="key,owner,status,end_date\nd,dan,active,2026-12-01\n")
    assert "SKA031" not in ids(res)


def test_active_not_leaver(tmp_path):
    assert "SKA031" not in ids(one(tmp_path, kline(ED, "d"), roster="key,owner,status\nd,dan,active\n"))


# Admin and service accounts
def test_root_without_from(tmp_path):
    assert "SKA040" in ids(one(tmp_path, kline(ED), user="root"))


def test_root_with_from(tmp_path):
    assert "SKA040" not in ids(one(tmp_path, kline(ED, "", 'from="10.0.0.0/8"'), user="root"))


def test_admin_users_configurable(tmp_path):
    assert "SKA040" in ids(one(tmp_path, kline(ED), user="ops", admin_users=frozenset({"ops"})))


def test_non_admin_no_from_ok(tmp_path):
    assert "SKA040" not in ids(one(tmp_path, kline(ED)))


def test_root_agent_forwarding_default(tmp_path):
    assert "SKA081" in ids(one(tmp_path, kline(ED, "", 'from="10.0.0.1"'), user="root"))


@pytest.mark.parametrize("opts", ['from="10.0.0.1",restrict', 'from="10.0.0.1",no-agent-forwarding'])
def test_root_agent_forwarding_blocked(tmp_path, opts):
    assert "SKA081" not in ids(one(tmp_path, kline(ED, "", opts), user="root"))


def test_root_restrict_then_reenabled(tmp_path):
    assert "SKA081" in ids(one(tmp_path, kline(ED, "", 'from="10.0.0.1",restrict,agent-forwarding'), user="root"))


@pytest.mark.parametrize("user", ["deploy", "svc-backup", "report-svc", "jenkins", "ansible"])
def test_service_account_no_options(tmp_path, user):
    assert "SKA041" in ids(one(tmp_path, kline(ED), user=user))


def test_service_account_with_restrict(tmp_path):
    assert "SKA041" not in ids(one(tmp_path, kline(ED, "", 'restrict,command="/bin/true"'), user="deploy"))


def test_person_not_service(tmp_path):
    assert "SKA041" not in ids(one(tmp_path, kline(ED), user="alice"))


def test_service_pattern_config(tmp_path):
    assert "SKA041" in ids(one(tmp_path, kline(ED), user="robot7", service_pattern=r"^robot\d+$"))


# Expiry
def test_expiry_past(tmp_path):
    assert "SKA050" in ids(one(tmp_path, kline(ED, "", 'expiry-time="20261130"')))


def test_expiry_future(tmp_path):
    assert "SKA050" not in ids(one(tmp_path, kline(ED, "", 'expiry-time="20261202"')))


def test_temporary_comment_without_expiry(tmp_path):
    assert "SKA051" in ids(one(tmp_path, kline(ED, "contractor key"), roster="key,owner\ncontractor key,x\n"))


def test_temporary_comment_without_roster(tmp_path):
    assert "SKA051" in ids(one(tmp_path, kline(ED, "temp access")))


def test_temporary_roster_flag(tmp_path):
    assert "SKA051" in ids(one(tmp_path, kline(ED, "k"), roster="key,owner,temporary\nk,x,yes\n"))


def test_temporary_with_expiry_ok(tmp_path):
    assert "SKA051" not in ids(one(tmp_path, kline(ED, "temp access", 'expiry-time="20270101"')))


def test_template_word_not_temporary(tmp_path):
    assert "SKA051" not in ids(one(tmp_path, kline(ED, "template builder")))


# Certificate authorities
def test_cert_authority_listed(tmp_path):
    res = one(tmp_path, kline(ED, "ca", 'cert-authority,principals="ops"'), user="ops")
    assert "SKA060" in ids(res)
    assert res.cas["h1.corp.example"][0]["principals"] == "ops"
    assert res.stats["trusted_cas"] == 1


def test_no_cert_authority(tmp_path):
    res = one(tmp_path, kline(ED))
    assert "SKA060" not in ids(res) and res.cas == {}


def test_cert_authority_without_principals_noted(tmp_path):
    res = one(tmp_path, kline(ED, "ca", "cert-authority"))
    assert "no principals= limit" in next(f for f in res.findings if f.id == "SKA060").evidence


# Certificates
def cert_file(tmp_path, **kw):
    base = dict(serial=1, role=1, key_id="c", principals=["alice"], valid_after=ts("2026-11-01"), valid_before=ts("2026-12-15"))
    base.update(kw)
    cb = cert_blob(ed25519_fields("certkey"), ed25519_fields("ca"), **base)
    return audit_tree(tmp_path, {"h1/alice/id_ed25519-cert.pub": f"ssh-ed25519-cert-v01@openssh.com {b64(cb)} c\n"})


def test_cert_ok(tmp_path):
    res = cert_file(tmp_path)
    assert not {"SKA070", "SKA071", "SKA072", "SKA073"} & set(ids(res))
    assert len(res.certs) == 1


def test_cert_expired(tmp_path):
    assert "SKA070" in ids(cert_file(tmp_path, valid_before=ts("2026-11-30")))


def test_cert_not_yet_valid(tmp_path):
    assert "SKA071" in ids(cert_file(tmp_path, valid_after=ts("2026-12-02")))


def test_cert_too_long(tmp_path):
    assert "SKA072" in ids(cert_file(tmp_path, valid_after=ts("2026-01-01"), valid_before=ts("2028-01-01")))


def test_cert_forever(tmp_path):
    res = cert_file(tmp_path, valid_after=0, valid_before=0xFFFFFFFFFFFFFFFF)
    assert "SKA072" in ids(res) and "SKA070" not in ids(res)
    assert res.certs[0].valid_before == "forever" and res.certs[0].valid_after == "always"


def test_cert_max_days_config(tmp_path):
    files_res = cert_file(tmp_path, valid_after=ts("2026-11-01"), valid_before=ts("2026-12-15"))
    assert "SKA072" not in ids(files_res)


def test_cert_empty_principals_user_high(tmp_path):
    f = [f for f in cert_file(tmp_path, principals=[]).findings if f.id == "SKA073"]
    assert f and f[0].severity == "high"


def test_cert_empty_principals_host_medium(tmp_path):
    f = [f for f in cert_file(tmp_path, principals=[], role=2).findings if f.id == "SKA073"]
    assert f and f[0].severity == "medium"


def test_cert_record_fields(tmp_path):
    c = cert_file(tmp_path, critical=[("force-command", "/bin/true")]).certs[0]
    assert c.host == "h1" and c.user == "alice" and c.role == "user"
    assert c.critical_options == {"force-command": "/bin/true"}


# Forwarding
def test_permitopen_any(tmp_path):
    f = [f for f in one(tmp_path, kline(ED, "", 'permitopen="*:*"')).findings if f.id == "SKA080"]
    assert f and f[0].severity == "high"


def test_permitopen_port_wildcard_medium(tmp_path):
    f = [f for f in one(tmp_path, kline(ED, "", 'permitopen="db.corp.example:*"')).findings if f.id == "SKA080"]
    assert f and f[0].severity == "medium"


def test_permitopen_exact_ok(tmp_path):
    assert "SKA080" not in ids(one(tmp_path, kline(ED, "", 'permitopen="db.corp.example:5432"')))


def test_permitlisten_any(tmp_path):
    assert "SKA080" in ids(one(tmp_path, kline(ED, "", 'permitlisten="*:*"')))


def test_permitlisten_port_ok(tmp_path):
    assert "SKA080" not in ids(one(tmp_path, kline(ED, "", 'permitlisten="8080"')))


# Comments and duplicates
def test_email_hint(tmp_path):
    f = [f for f in one(tmp_path, kline(ED, "Alice@Corp.Example laptop")).findings if f.id == "SKA090"]
    assert f and "alice@corp.example" in f[0].evidence and "not validated" in f[0].evidence


def test_no_email_hint(tmp_path):
    assert "SKA090" not in ids(one(tmp_path, kline(ED, "alice laptop")))


def test_duplicate_in_file(tmp_path):
    assert "SKA091" in ids(one(tmp_path, kline(ED, "a") + "\n" + kline(ED, "b")))


def test_no_duplicate_across_files(tmp_path):
    files = {"h1/a/authorized_keys": kline(ED) + "\n", "h1/b/authorized_keys": kline(ED) + "\n"}
    assert "SKA091" not in ids(audit_tree(tmp_path, files))


# Inventory and owners
def test_inventory_record(tmp_path):
    files = {"h1/a/authorized_keys": kline(ED, "a@corp.example") + "\n", "h2/a/authorized_keys": kline(ED, "a@corp.example") + "\n"}
    res = audit_tree(tmp_path, files, "key,owner,team,added\na@corp.example,alice,platform,2026-11-01\n")
    (k,) = res.keys
    assert k.hosts == ["h1", "h2"]
    assert k.owners == ["alice"] and k.teams == ["platform"]
    assert k.age_days == 30 and k.added == "2026-11-01"
    assert k.status == "active"


def test_owners_view(tmp_path):
    res = one(tmp_path, kline(ED, "a"), roster="key,owner,team,status\na,alice,p,active\nz,zed,q,left\n")
    by = {o["owner"]: o for o in res.owners}
    assert by["alice"]["deployments"] == 1 and by["alice"]["status"] == "active"
    assert by["zed"]["status"] == "left" and by["zed"]["keys"] == []


def test_unknown_owner_in_owner_view(tmp_path):
    res = one(tmp_path, kline(ED, "a"), roster="key,owner\nz,zed\n")
    assert "(unknown)" in {o["owner"] for o in res.owners}


def test_findings_sorted_by_severity(tmp_path):
    res = one(tmp_path, kline(dsa_fields("d")) + "\n" + kline(ecdsa_fields("e")), user="root")
    ranks = [["high", "medium", "low", "info"].index(f.severity) for f in res.findings]
    assert ranks == sorted(ranks)


def test_as_of_changes_results(tmp_path):
    text = kline(ED, "", 'expiry-time="20260601"')
    assert "SKA050" not in ids(one(tmp_path, text, as_of=date(2026, 5, 1)))
