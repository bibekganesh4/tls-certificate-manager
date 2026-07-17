"""Explicit plaintext download of selected profiles from the unlocked vault."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

from ..exceptions import ExportBundleError
from ..security.secure_paths import validate_output_path


class ProfileDownloadService:
    def download(
        self, profiles: list[Path], destination: Path, managed_root: Path
    ) -> list[Path]:
        destination = validate_output_path(Path(destination))
        managed_root = Path(managed_root).resolve(strict=True)
        if destination.resolve(strict=False) == managed_root:
            raise ExportBundleError("Download destination cannot be the managed workspace.")
        try:
            destination.resolve(strict=False).relative_to(managed_root)
        except ValueError:
            pass
        else:
            raise ExportBundleError("Download destination cannot be inside the managed workspace.")
        if destination.is_symlink():
            raise ExportBundleError("Symbolic-link download destinations are not allowed.")
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)

        unique: list[Path] = []
        for raw in profiles:
            profile = Path(raw).resolve(strict=True)
            try:
                relative = profile.relative_to(managed_root)
            except ValueError as exc:
                raise ExportBundleError("Selected profile is outside the managed workspace.") from exc
            if len(relative.parts) != 2 or not (profile / "manifest.json").is_file():
                raise ExportBundleError("Select complete managed profile folders only.")
            if profile.is_symlink() or any(path.is_symlink() for path in profile.rglob("*")):
                raise ExportBundleError("Profiles containing symbolic links cannot be downloaded.")
            if profile not in unique:
                unique.append(profile)
        if not unique:
            raise ExportBundleError("Select at least one certificate profile.")

        conflicts = [destination / profile.name for profile in unique if (destination / profile.name).exists()]
        if conflicts:
            raise FileExistsError(
                "Download would overwrite existing profile folder(s): "
                + ", ".join(path.name for path in conflicts)
            )

        staging = Path(tempfile.mkdtemp(prefix=".rmqtt-profile-download-", dir=destination))
        os.chmod(staging, 0o700)
        published: list[Path] = []
        try:
            for profile in unique:
                target = staging / profile.name
                shutil.copytree(profile, target, symlinks=False)
                self._apply_permissions(target)
            for profile in unique:
                staged = staging / profile.name
                target = destination / profile.name
                os.replace(staged, target)
                published.append(target)
            return published
        except Exception:
            for target in published:
                shutil.rmtree(target, ignore_errors=True)
            raise
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    @staticmethod
    def _apply_permissions(profile: Path) -> None:
        profile.chmod(0o700)
        for path in profile.rglob("*"):
            if path.is_dir():
                path.chmod(0o700)
            elif path.suffix.lower() in {".key", ".p12", ".pfx"}:
                path.chmod(0o600)
            else:
                path.chmod(0o644)
