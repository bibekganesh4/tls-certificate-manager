import os
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from .input_validation import validate_key_size, validate_subject
from ..security.secure_paths import validate_output_path
from ..exceptions import UnsafePathError
from .history_service import HistoryEntry, HistoryService


def validate_profile(profile) -> None:
    validate_subject(profile.subject)
    validate_key_size(profile.key_size)
    if not 1 <= profile.validity_days <= 36500:
        raise ValueError("Validity must be between 1 and 36500 days")


def publish(staging: Path, output: Path, overwrite: bool = False) -> None:
    output = validate_output_path(output)
    if output.exists():
        if output.is_symlink():
            raise UnsafePathError("Refusing to overwrite a symbolic link")
        if any(output.iterdir()) and not overwrite:
            raise FileExistsError(f"Output directory is not empty: {output}")
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    publish_dir = Path(tempfile.mkdtemp(prefix=f".{output.name}.publish-", dir=output.parent))
    os.chmod(publish_dir, 0o700)
    try:
        for source in staging.iterdir():
            if source.is_symlink():
                raise UnsafePathError(f"Staged symbolic link is not allowed: {source}")
            shutil.copy2(source, publish_dir / source.name)
        if output.exists():
            if any(output.iterdir()) and overwrite:
                shutil.rmtree(output)
            else:
                output.rmdir()
        os.replace(publish_dir, output)
        from ..security.vault import seal_active_vault

        seal_active_vault()
    finally:
        if publish_dir.exists():
            shutil.rmtree(publish_dir, ignore_errors=True)


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_success(
    operation_type: str,
    profile_name: str,
    output: Path,
    info=None,
    generated_files: list[str] | None = None,
) -> None:
    """Persist only explicitly non-sensitive operation metadata."""
    try:
        HistoryService().add(
            HistoryEntry(
                operation_type,
                profile_name,
                timestamp(),
                True,
                str(output),
                getattr(info, "fingerprint", ""),
                getattr(info, "not_after", ""),
                generated_files=generated_files or [],
            )
        )
    except OSError:
        # Certificate creation must not be rolled back because optional history failed.
        pass
