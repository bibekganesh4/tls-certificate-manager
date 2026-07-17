#!/usr/bin/env python3
"""Check repository-local Markdown links and images."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
EXCLUDED = {".venv", ".git", "build", "dist", ".pytest_cache", ".ruff_cache"}


def main() -> int:
    failures: list[str] = []
    for document in ROOT.rglob("*.md"):
        if any(part in EXCLUDED for part in document.relative_to(ROOT).parts):
            continue
        text = document.read_text(encoding="utf-8")
        for raw_target in LINK.findall(text):
            target = raw_target.strip().split(maxsplit=1)[0].strip("<>")
            if not target or target.startswith(("#", "https://", "http://", "mailto:")):
                continue
            path_text = unquote(target.split("#", 1)[0])
            resolved = (document.parent / path_text).resolve()
            try:
                resolved.relative_to(ROOT.resolve())
            except ValueError:
                failures.append(f"{document.relative_to(ROOT)}: link escapes repository: {target}")
                continue
            # Release/template documents are copied to the release/repository root.
            root_relative = (ROOT / path_text).resolve()
            if not resolved.exists() and not root_relative.exists():
                failures.append(f"{document.relative_to(ROOT)}: missing target: {target}")
    if failures:
        print("Documentation link check failed:")
        print("\n".join(f"- {failure}" for failure in failures))
        return 1
    print("Documentation links: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
