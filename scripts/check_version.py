#!/usr/bin/env python3
"""Verify public release-version consistency without importing the GUI."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected = project["project"]["version"]
    checks = {
        "Python package": (ROOT / "src/rmqtt_tls_manager/__init__.py", rf'__version__ = "{re.escape(expected)}"'),
        "application display name": (ROOT / "src/rmqtt_tls_manager/constants.py", r'APP_NAME = "TLS Certificate Manager"'),
        "desktop display name": (ROOT / "packaging/rmqtt-tls-manager.desktop", r"(?m)^Name=TLS Certificate Manager$"),
        "root changelog": (ROOT / "CHANGELOG.md", rf"## \[{re.escape(expected)}\]"),
        "release README": (ROOT / "packaging/linux/RELEASE_README.md", rf"# TLS Certificate Manager {re.escape(expected)}"),
        "release template": (ROOT / ".github/RELEASE_TEMPLATE.md", rf"# TLS Certificate Manager v{re.escape(expected)}"),
    }
    failures: list[str] = []
    for label, (path, pattern) in checks.items():
        if not re.search(pattern, path.read_text(encoding="utf-8")):
            failures.append(f"{label}: expected version {expected} in {path.relative_to(ROOT)}")
    if failures:
        print("Version consistency check failed:")
        print("\n".join(f"- {failure}" for failure in failures))
        return 1
    print(f"Version consistency: PASS ({expected})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
