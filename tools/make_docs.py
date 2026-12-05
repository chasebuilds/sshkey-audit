"""Build docs/: example reports from the demo fleet and two screenshots.

    python tools/make_docs.py            # reports + screenshots (needs Microsoft Edge)
    python tools/make_docs.py --no-shots # reports only

Screenshots use headless Edge. Set EDGE to the browser path if it is not found.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from sshkey_audit.audit import Config, run_audit  # noqa: E402
from sshkey_audit.collect import collect, load_roster  # noqa: E402
from sshkey_audit.demo import AS_OF  # noqa: E402
from sshkey_audit.html_report import to_html  # noqa: E402
from sshkey_audit.reports import to_csv, to_json, to_text  # noqa: E402

DOCS = ROOT / "docs"
SHOTS = [("overview", "light", "overview-light.png"), ("findings", "dark", "findings-dark.png")]


def find_edge() -> str | None:
    if os.environ.get("EDGE"):
        return os.environ["EDGE"]
    for name in ("msedge", "microsoft-edge", "microsoft-edge-stable"):
        if found := shutil.which(name):
            return found
    for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES")):
        if base:
            p = Path(base) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            if p.exists():
                return str(p)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-shots", action="store_true")
    a = ap.parse_args()
    res = run_audit(collect(ROOT / "demo" / "fleet"), Config(as_of=date.fromisoformat(AS_OF)), load_roster(ROOT / "demo" / "roster.csv"), "fleet")
    DOCS.mkdir(exist_ok=True)
    for name, text in [("example-report.html", to_html(res)), ("example-report.txt", to_text(res)),
                       ("example-report.json", to_json(res)), ("example-findings.csv", to_csv(res))]:
        (DOCS / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote reports to docs/ ({len(res.findings)} findings)")
    if a.no_shots:
        return 0
    edge = find_edge()
    if not edge:
        print("Edge not found; set EDGE or use --no-shots", file=sys.stderr)
        return 1
    page = (DOCS / "example-report.html").resolve().as_uri()
    for view, theme, out in SHOTS:
        with tempfile.TemporaryDirectory() as profile:
            subprocess.run([edge, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", f"--user-data-dir={profile}",
                            "--force-prefers-reduced-motion", "--window-size=1280,1500", "--virtual-time-budget=3000",
                            f"--screenshot={DOCS / out}", f"{page}#{view}?theme={theme}"], check=True, capture_output=True, timeout=120)
        print(f"wrote docs/{out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
