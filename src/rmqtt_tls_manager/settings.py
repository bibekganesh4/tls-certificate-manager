from pathlib import Path

from PySide6.QtCore import QSettings

from .constants import (
    CONFIG_DIR,
    DEFAULT_OUTPUT,
    PRIVATE_VAULT_DIR,
    WORKSPACE_DIRECTORIES,
)
from .security.secure_paths import validate_output_path


def application_settings() -> QSettings:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    return QSettings(str(CONFIG_DIR / "settings.ini"), QSettings.Format.IniFormat)


def workspace_root(selected_directory: str | Path) -> Path:
    """Return the fixed private workspace.

    The argument remains accepted for source compatibility with older callers but
    cannot redirect newly managed certificate material outside the private vault.
    """
    del selected_directory
    return DEFAULT_OUTPUT


def configured_output_base(settings: QSettings | None = None) -> Path:
    """Return the fixed vault base; obsolete custom-output settings are ignored."""
    del settings
    return PRIVATE_VAULT_DIR


def configured_workspace_root(settings: QSettings | None = None) -> Path:
    del settings
    from .security.vault import active_workspace

    return active_workspace()


def ensure_workspace(selected_directory: str | Path | None = None) -> Path:
    """Create and return the private, organised application workspace."""
    del selected_directory
    root = validate_output_path(configured_workspace_root())
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    root.chmod(0o700)
    for name in WORKSPACE_DIRECTORIES:
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
    return root
