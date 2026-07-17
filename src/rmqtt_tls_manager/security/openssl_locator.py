"""Locate system or packaged OpenSSL across supported desktop platforms."""

import os
import shutil
import sys
from pathlib import Path


def openssl_executable() -> str:
    override = os.environ.get("RMQTT_OPENSSL")
    if override:
        return override
    if getattr(sys, "frozen", False):
        root = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        for candidate in (
            root / "openssl" / "openssl.exe",
            root / "openssl" / "bin" / "openssl.exe",
            root / "openssl" / "bin" / "openssl",
        ):
            if candidate.is_file():
                return str(candidate)
    return shutil.which("openssl") or "openssl"
