import os
from pathlib import Path
from ..exceptions import FilePermissionError


def secure_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def secure_private_key(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        raise FilePermissionError(str(exc)) from exc


def public_file(path: Path) -> None:
    os.chmod(path, 0o644)


def is_private(path: Path) -> bool:
    return (path.stat().st_mode & 0o777) == 0o600
