"""Repository hygiene: no em dashes, no private keys, no local paths, cited URLs only."""

import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"venv", ".venv", "env", "build", "dist", "__pycache__", "node_modules"}
TEXT_EXT = {".py", ".md", ".toml", ".yml", ".yaml", ".txt", ".csv", ".json", ".html", ".cfg", ".hex", ".pub", ""}
EM_DASH = chr(0x2014)


def repo_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and (not d.startswith(".") or d == ".github") and not d.endswith(".egg-info")]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in TEXT_EXT or fn in {"LICENSE", "authorized_keys", ".gitignore", ".gitattributes"}:
                yield p


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


def test_repo_files_found():
    names = {p.name for p in repo_files()}
    assert {"README.md", "pyproject.toml", "ci.yml"} <= names


def test_no_em_dash():
    bad = [str(p.relative_to(ROOT)) for p in repo_files() if EM_DASH in read(p)]
    assert not bad, bad


def test_no_private_key_blocks():
    marker = "PRIVATE" + " KEY"
    bad = [str(p.relative_to(ROOT)) for p in repo_files() if marker in read(p)]
    assert not bad, bad


def test_no_openssh_private_key_magic():
    magic = "openssh-key-" + "v1"
    bad = [str(p.relative_to(ROOT)) for p in repo_files() if magic in read(p)]
    assert not bad, bad


DRIVE = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\/]")
USERDIR = re.compile(r"[\/](Users|home)[\/]")


@pytest.mark.parametrize("pattern", [DRIVE, USERDIR], ids=["drive-letter", "user-dir"])
def test_no_local_paths_in_docs_and_demo(pattern):
    targets = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*")), *sorted((ROOT / "demo").rglob("*"))]
    bad = []
    for p in targets:
        if p.is_file() and p.suffix != ".png" and pattern.search(read(p)):
            bad.append(str(p.relative_to(ROOT)))
    assert not bad, bad


CITED = {
    "https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT",
    "https://man.openbsd.org/ssh-keygen.1",
    "https://www.rfc-editor.org/rfc/rfc4253",
    "https://www.rfc-editor.org/rfc/rfc8709",
    "https://www.ietf.org/archive/id/draft-ietf-sshm-cert-02.txt",
    "https://raw.githubusercontent.com/openssh/openssh-portable/41ab0ccecd68232e196efae5e224b31ca104c423/PROTOCOL.certkeys",
    "https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.u2f",
    "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints",
    "https://api.github.com/meta",
}


def test_readme_urls_allowlisted():
    urls = re.findall(r"https?://[^\s)>\]\"']+", read(ROOT / "README.md"))
    assert urls
    bad = [u for u in urls if u not in CITED and not u.startswith("https://github.com/chasebuilds/")]
    assert not bad, bad


def test_readme_first_line_is_description():
    lines = [ln for ln in read(ROOT / "README.md").splitlines() if ln.strip()]
    assert lines[0].startswith("# sshkey-audit")
    assert "SSH" in lines[1] and not lines[1].startswith("#")


def test_license_holder():
    assert "Copyright (c) 2026 chasebuilds" in read(ROOT / "LICENSE")


def test_ci_matrix():
    ci = read(ROOT / ".github" / "workflows" / "ci.yml")
    for needle in ["ubuntu-latest", "windows-latest", '"3.11"', '"3.14"', "actions/checkout@v7", "actions/setup-python@v7", "contents: read", "ruff", "pytest"]:
        assert needle in ci


def test_gitattributes():
    ga = read(ROOT / ".gitattributes")
    assert "* text=auto eol=lf" in ga and "*.png binary" in ga


def test_no_hash_seeding_in_demo():
    src = read(ROOT / "src" / "sshkey_audit" / "demo.py")
    assert not re.search(r"(?<![\w.])hash\(", src)
