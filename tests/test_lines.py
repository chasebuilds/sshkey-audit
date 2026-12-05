import pytest
from helpers import b64, blob, ed25519_fields, kline, rsa_fields

from sshkey_audit.authorized_keys import parse_line, parse_text

ED = ed25519_fields("lines")


def test_blank_and_comment_lines_skipped():
    assert parse_line("") is None
    assert parse_line("   ") is None
    assert parse_line("# a comment") is None
    assert parse_line("   # indented comment") is None


def test_plain_key():
    e = parse_line(kline(ED, "alice@corp.example"))
    assert e.error is None
    assert e.key_type == "ssh-ed25519"
    assert e.comment == "alice@corp.example"
    assert e.options == []


def test_key_without_comment():
    e = parse_line(kline(ED))
    assert e.error is None and e.comment == ""


def test_comment_with_spaces_kept():
    e = parse_line(kline(ED, "alice laptop 2026"))
    assert e.comment == "alice laptop 2026"


def test_options_then_key():
    e = parse_line(kline(ED, "c", 'from="10.0.0.0/8,!10.0.0.5",no-agent-forwarding'))
    assert e.error is None
    assert e.opt("from") == ["10.0.0.0/8,!10.0.0.5"]
    assert e.has("no-agent-forwarding")


def test_command_with_spaces_and_quotes():
    e = parse_line(kline(ED, "c", 'command="/usr/bin/rrsync -ro \\"/var/a b\\""'))
    assert e.error is None
    assert e.opt("command") == ['/usr/bin/rrsync -ro "/var/a b"']


def test_options_text_roundtrip():
    e = parse_line(kline(ED, "c", 'command="say \\"hi\\"",restrict'))
    assert e.options_text == 'command="say \\"hi\\"",restrict'


def test_line_numbers():
    text = "# header\n\n" + kline(ED, "a") + "\n" + kline(rsa_fields("ln", 2048), "b") + "\n"
    entries = parse_text(text)
    assert [e.line_no for e in entries] == [3, 4]


def test_crlf_line_endings():
    entries = parse_text(kline(ED, "a") + "\r\n" + kline(ED, "b") + "\r\n")
    assert [e.comment for e in entries] == ["a", "b"]
    assert all(e.error is None for e in entries)


def test_bom_stripped():
    e = parse_line("\ufeff" + kline(ED, "a"))
    assert e.error is None


def test_tab_separated():
    e = parse_line("ssh-ed25519\t" + b64(blob(ED)) + "\tcomment here")
    assert e.error is None and e.comment == "comment here"


def test_unterminated_quote_is_syntax_error():
    e = parse_line('command="oops ' + kline(ED))
    assert e.error_kind == "syntax"
    assert "unterminated" in e.error


def test_unknown_option_is_syntax_error():
    e = parse_line(kline(ED, "c", "no-pty,frobnicate"))
    assert e.error_kind == "syntax"
    assert "frobnicate" in e.error


def test_options_but_no_key():
    e = parse_line("no-pty,restrict")
    assert e.error_kind == "syntax"


def test_key_type_without_blob():
    e = parse_line("ssh-ed25519")
    assert e.error_kind == "syntax"


def test_bad_expiry_is_syntax_error():
    e = parse_line(kline(ED, "c", 'expiry-time="2026-01-01"'))
    assert e.error_kind == "syntax"


def test_bad_base64():
    e = parse_line("ssh-ed25519 !!!notbase64!!! c")
    assert e.error_kind == "blob"


def test_truncated_blob():
    e = parse_line("ssh-ed25519 " + b64(blob(ED))[:40] + " c")
    assert e.error_kind == "blob"


def test_type_mismatch():
    e = parse_line("ssh-rsa " + b64(blob(ED)) + " c")
    assert e.error_kind == "mismatch"
    assert e.key is not None and e.key.key_type == "ssh-ed25519"


def test_unknown_type_parses_but_unknown():
    from sshkey_audit.wire import enc_string

    raw = enc_string("ssh-mldsa44-ed25519") + enc_string(b"x" * 10)
    e = parse_line("ssh-mldsa44-ed25519 " + b64(raw) + " pq")
    assert e.error is None
    assert e.key.known is False


@pytest.mark.parametrize("prefix", ["restrict", "cert-authority", 'from="*.corp.example"', "no-pty,no-user-rc"])
def test_option_prefixes(prefix):
    e = parse_line(kline(ED, "c", prefix))
    assert e.error is None
    assert e.options


def test_raw_is_kept():
    line = kline(ED, "x")
    assert parse_line(line + "\n").raw == line
