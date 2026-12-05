from datetime import UTC, datetime

import pytest

from sshkey_audit.authorized_keys import OptionError, parse_expiry, parse_options, split_first_field


def names(text):
    return [(o.name, o.value) for o in parse_options(text)]


@pytest.mark.parametrize(
    "text,expected",
    [
        ("restrict", [("restrict", None)]),
        ("no-pty", [("no-pty", None)]),
        ("no-port-forwarding,no-pty", [("no-port-forwarding", None), ("no-pty", None)]),
        ('from="10.0.0.0/8"', [("from", "10.0.0.0/8")]),
        ('from="10.0.0.0/8,!10.0.0.5"', [("from", "10.0.0.0/8,!10.0.0.5")]),
        ('command="echo \\"hi\\""', [("command", 'echo "hi"')]),
        ('command="a b c"', [("command", "a b c")]),
        ('command=""', [("command", "")]),
        ('permitopen="host:22",permitopen="other:80"', [("permitopen", "host:22"), ("permitopen", "other:80")]),
        ('environment="A=1",environment="B=2"', [("environment", "A=1"), ("environment", "B=2")]),
        ('expiry-time="20271231"', [("expiry-time", "20271231")]),
        ('principals="ops,sre"', [("principals", "ops,sre")]),
        ("cert-authority", [("cert-authority", None)]),
        ('tunnel="0"', [("tunnel", "0")]),
        ('permitlisten="localhost:8080"', [("permitlisten", "localhost:8080")]),
        ("RESTRICT", [("restrict", None)]),
        ("No-X11-Forwarding", [("no-x11-forwarding", None)]),
        ("restrict,pty,agent-forwarding", [("restrict", None), ("pty", None), ("agent-forwarding", None)]),
        ('command="a\\\\b"', [("command", "a\\\\b")]),
        ('command="x,y",no-pty', [("command", "x,y"), ("no-pty", None)]),
        ("verify-required,no-touch-required", [("verify-required", None), ("no-touch-required", None)]),
        ("user-rc,no-user-rc", [("user-rc", None), ("no-user-rc", None)]),
        ("port-forwarding,x11-forwarding", [("port-forwarding", None), ("x11-forwarding", None)]),
    ],
)
def test_valid_options(text, expected):
    assert names(text) == expected


@pytest.mark.parametrize(
    "text,reason",
    [
        ('command="unterminated', "unterminated"),
        ("from=10.0.0.1", "double quotes"),
        ("command", "needs a value"),
        ('restrict="yes"', "does not take a value"),
        ("frobnicate", "unknown option"),
        ("no-pty,", "trailing comma"),
        (",no-pty", "bad option name"),
        ("no-pty,,restrict", "bad option name"),
        ('from="a"from="b"', "expected ','"),
        ('from="a",from="b"', "more than once"),
        ("restrict,restrict", "more than once"),
        ("", "empty"),
        ('command="x" ', "expected ','"),
    ],
)
def test_invalid_options(text, reason):
    with pytest.raises(OptionError, match=reason):
        parse_options(text)


def test_split_first_field_respects_quotes():
    first, rest = split_first_field('command="a b",no-pty ssh-ed25519 AAAA c')
    assert first == 'command="a b",no-pty'
    assert rest == "ssh-ed25519 AAAA c"


def test_split_first_field_escaped_quote_inside():
    first, rest = split_first_field('command="say \\"x y\\"" ssh-ed25519 AAAA')
    assert first == 'command="say \\"x y\\""'
    assert rest.startswith("ssh-ed25519")


def test_split_first_field_tab_separator():
    assert split_first_field("restrict\tssh-ed25519 X") == ("restrict", "ssh-ed25519 X")


def test_split_first_field_unterminated():
    with pytest.raises(OptionError):
        split_first_field('command="oops ssh-ed25519 AAAA')


def test_split_no_rest():
    assert split_first_field("alone") == ("alone", "")


@pytest.mark.parametrize(
    "value,expected",
    [
        ("20261231", datetime(2026, 12, 31, tzinfo=UTC)),
        ("20261231Z", datetime(2026, 12, 31, tzinfo=UTC)),
        ("202612311530", datetime(2026, 12, 31, 15, 30, tzinfo=UTC)),
        ("20261231153045", datetime(2026, 12, 31, 15, 30, 45, tzinfo=UTC)),
        ("20261231153045Z", datetime(2026, 12, 31, 15, 30, 45, tzinfo=UTC)),
    ],
)
def test_expiry_formats(value, expected):
    assert parse_expiry(value) == expected


@pytest.mark.parametrize("value", ["2026-12-31", "2026123", "20261332", "abc", "", "2026123115"])
def test_expiry_bad(value):
    with pytest.raises(OptionError):
        parse_expiry(value)
