"""Regenerate the synthetic demo fleet in this folder.

    python demo/generate.py

Writes demo/fleet/<host>/<user>/authorized_keys, a few *-cert.pub files, loose
*.pub files under demo/fleet/_pubkeys, and demo/roster.csv. All keys are
synthetic byte strings derived from fixed labels; none has a private key.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from sshkey_audit.demo import write_fleet  # noqa: E402


def main() -> None:
    shutil.rmtree(HERE / "fleet", ignore_errors=True)
    fleet, roster = write_fleet(HERE)
    count = sum(1 for p in fleet.rglob("*") if p.is_file())
    print(f"wrote {count} files under demo/fleet and demo/{roster.name}")


if __name__ == "__main__":
    main()
