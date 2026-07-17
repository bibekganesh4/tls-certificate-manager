#!/usr/bin/env python3
"""Fail on files and high-confidence secrets unsafe for a public repository."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_PARTS = {
    ".git", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__",
    "build", "dist", "release",
}
PROHIBITED_SUFFIXES = {".key", ".p12", ".pfx", ".pem", ".csr", ".crt", ".cer", ".der", ".rtb", ".rtv"}
ARCHIVE_SUFFIXES = {".zip", ".tar", ".gz", ".7z"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".yml", ".yaml", ".sh", ".desktop", ".txt", ".json", ".svg"}
PATTERNS = {
    "local home path": re.compile(r"/home/(?!example(?:/|$)|user(?:/|$)|username(?:/|$))[A-Za-z0-9._-]+/"),
    "private email address": re.compile(r"(?i)\b(?!example@|security@example\.|git@github\.com\b)[A-Z0-9._%+-]+@(?!users\.noreply\.github\.com\b)[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    "private key material": re.compile(r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----"),
    "high-confidence credential": re.compile(r"(?i)(?:password|passphrase|api[_-]?key|secret)\s*[:=]\s*['\"][^'\"\n]{8,}['\"]"),
}


def files() -> list[Path]:
    return [
        path for path in ROOT.rglob("*")
        if path.is_file() and not any(part in EXCLUDED_PARTS for part in path.relative_to(ROOT).parts)
    ]


def main() -> int:
    failures: list[str] = []
    for path in files():
        relative = path.relative_to(ROOT)
        suffix = path.suffix.lower()
        if suffix in PROHIBITED_SUFFIXES or suffix in ARCHIVE_SUFFIXES:
            failures.append(f"prohibited generated/sensitive artifact: {relative}")
            continue
        if suffix not in TEXT_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, pattern in PATTERNS.items():
            # Source and test code intentionally recognise/redact PEM and credential markers.
            if label in {"private key material", "high-confidence credential"} and suffix == ".py":
                continue
            if pattern.search(text):
                failures.append(f"{label}: {relative}")
    if failures:
        print("Repository hygiene check failed:")
        print("\n".join(f"- {failure}" for failure in sorted(set(failures))))
        return 1
    print("Repository hygiene: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
