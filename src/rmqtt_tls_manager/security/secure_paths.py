import os
import re
import unicodedata
from pathlib import Path
from ..exceptions import UnsafePathError


def safe_name(value: str, fallback: str = "certificate") -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip(".-")
    if not name or name in {".", ".."}:
        return fallback
    return name[:100]


def profile_directory_slug(common_name: str) -> str:
    """Return a strict, Unicode-safe directory slug derived from a Common Name."""
    value = unicodedata.normalize("NFKC", common_name).strip()
    if not value or value in {".", ".."}:
        raise UnsafePathError("Common Name must produce a non-empty profile directory name")
    if Path(value).is_absolute() or re.match(r"^[A-Za-z]:[\\/]", value):
        raise UnsafePathError("Absolute paths are not allowed in a Common Name")
    if any(part == ".." for part in re.split(r"[\\/]", value)):
        raise UnsafePathError("Parent-directory traversal is not allowed in a Common Name")
    slug = "".join(
        character.lower()
        if character.isalnum() or unicodedata.category(character).startswith("M")
        else "-"
        for character in value
    )
    slug = re.sub(r"-+", "-", slug).strip("-")
    if not slug or slug in {".", ".."}:
        raise UnsafePathError("Common Name must contain letters or numbers")
    return slug[:100].rstrip("-")


def managed_profile_directory(workspace_root: Path, category: str, common_name: str) -> Path:
    """Resolve a Common Name below one managed workspace category."""
    root = validate_output_path(Path(workspace_root))
    category_root = validate_output_path(root / category)
    destination = validate_output_path(category_root / profile_directory_slug(common_name))
    try:
        destination.relative_to(category_root)
    except ValueError as exc:
        raise UnsafePathError("Managed profile directory escaped its category") from exc
    return destination


def validate_output_path(path: Path) -> Path:
    path = path.expanduser()
    if any(part == ".." for part in path.parts):
        raise UnsafePathError("Parent-directory traversal is not allowed")
    current = path if path.is_absolute() else Path.cwd() / path
    for candidate in (current, *current.parents):
        if candidate.is_symlink():
            raise UnsafePathError(f"Symbolic-link output paths are not allowed: {candidate}")
    resolved = path.resolve(strict=False)
    if resolved == Path("/"):
        raise UnsafePathError("Unsafe output path")
    return resolved


def ensure_not_symlink(path: Path) -> None:
    if path.is_symlink():
        raise UnsafePathError(f"Refusing to use symbolic link: {path}")


def atomic_write(path: Path, data: str | bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    ensure_not_symlink(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data.encode() if isinstance(data, str) else data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        if tmp.exists():
            tmp.unlink()
