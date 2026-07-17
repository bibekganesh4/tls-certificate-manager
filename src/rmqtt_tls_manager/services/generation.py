import os
import shutil
from pathlib import Path
from .common import timestamp
from .inspection_service import InspectionService
from ..models.manifest import Manifest
from ..security.secure_paths import atomic_write


def write_config(path: Path, section: str, lines: list[str]) -> None:
    atomic_write(path, f"[{section}]\n" + "\n".join(lines) + "\n", 0o600)


def write_manifest(
    directory: Path,
    profile_type: str,
    profile_name: str,
    cert: Path,
    key_size: int,
    files: dict[str, str | None],
    inspector: InspectionService,
    listener_targets: list[str] | None = None,
    metadata: dict | None = None,
) -> None:
    info = inspector.inspect_certificate(cert)
    manifest = Manifest(
        profile_type=profile_type,
        profile_name=profile_name,
        generated_at=timestamp(),
        rmqtt_listener_targets=listener_targets or [],
        certificate_subject=info.subject,
        certificate_issuer=info.issuer,
        serial_number=info.serial_number,
        not_before=info.not_before,
        not_after=info.not_after,
        dns_sans=info.dns_sans,
        ip_sans=info.ip_sans,
        key_size=key_size,
        signature_algorithm=info.signature_algorithm,
        sha256_fingerprint=info.fingerprint,
        remaining_days=info.remaining_days(),
        files=files,
        **(metadata or {}),
    )
    atomic_write(directory / "manifest.json", manifest.to_json())


def copy_public(source: Path, target: Path) -> None:
    shutil.copyfile(source, target)
    os.chmod(target, 0o644)
