"""Portable authenticated encrypted backups for managed certificate profiles."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ..constants import DATA_DIR
from ..security.secure_paths import atomic_write, validate_output_path
from ..security.vault import seal_active_vault
from ..security.openssl_locator import openssl_executable

BACKUP_MAGIC = b"RMQTT-BACKUP-1\n"
BACKUP_SCHEMA = 1
BACKUP_DIR = DATA_DIR / "backups"
MINIMUM_BACKUP_PASSPHRASE = 10


class BackupError(RuntimeError):
    pass


class BackupService:
    def create(self, workspace: Path, passphrase: str) -> Path:
        self._validate_passphrase(passphrase)
        workspace = Path(workspace).resolve(strict=True)
        BACKUP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        BACKUP_DIR.chmod(0o700)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        destination = BACKUP_DIR / f"rmqtt-tls-backup-{stamp}.rtb"
        counter = 1
        while destination.exists():
            destination = BACKUP_DIR / f"rmqtt-tls-backup-{stamp}-{counter}.rtb"
            counter += 1
        with tempfile.TemporaryDirectory(prefix=".backup-", dir=BACKUP_DIR) as raw:
            stage = Path(raw)
            os.chmod(stage, 0o700)
            archive = stage / "workspace.tar"
            cipher_path = stage / "ciphertext.bin"
            self._write_archive(workspace, archive)
            salt = secrets.token_bytes(16)
            iv = secrets.token_bytes(16)
            encryption_key, authentication_key = self._derive_keys(passphrase, salt)
            self._crypt(archive, cipher_path, encryption_key, iv, decrypt=False)
            cipher = cipher_path.read_bytes()
            header = {
                "schema_version": BACKUP_SCHEMA,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "kdf": "scrypt",
                "cipher": "AES-256-CTR",
                "authentication": "HMAC-SHA-256",
                "salt": salt.hex(),
                "iv": iv.hex(),
                "ciphertext_size": len(cipher),
            }
            header_bytes = json.dumps(
                header, sort_keys=True, separators=(",", ":")
            ).encode()
            tag = hmac.new(
                authentication_key, header_bytes + cipher, hashlib.sha256
            ).digest()
            atomic_write(
                destination,
                BACKUP_MAGIC
                + len(header_bytes).to_bytes(4, "big")
                + header_bytes
                + tag
                + cipher,
                0o600,
            )
        self._verify_backup(destination, passphrase)
        return destination

    def download(self, backup: Path, destination: Path) -> Path:
        backup = Path(backup).resolve(strict=True)
        destination = validate_output_path(Path(destination))
        if destination.is_symlink():
            raise BackupError("Symbolic-link destinations are not allowed.")
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = destination / backup.name
        if target.exists():
            raise FileExistsError(f"Backup already exists at destination: {target}")
        with tempfile.NamedTemporaryFile(
            prefix=f".{backup.name}.", dir=destination, delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(backup.read_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
        return target

    def restore(self, backup: Path, passphrase: str, workspace: Path) -> list[Path]:
        self._validate_passphrase(passphrase)
        backup = Path(backup).resolve(strict=True)
        workspace = Path(workspace).resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="rmqtt-backup-restore-") as raw:
            stage = Path(raw)
            os.chmod(stage, 0o700)
            archive = stage / "workspace.tar"
            extracted = stage / "extracted"
            extracted.mkdir(mode=0o700)
            self._decrypt_backup(backup, passphrase, archive)
            self._safe_extract(archive, extracted)
            sources = [
                path
                for path in sorted(extracted.glob("*/*"))
                if path.is_dir() and (path / "manifest.json").is_file()
            ]
            if not sources:
                raise BackupError("Backup contains no managed certificate profiles.")
            conflicts = [
                workspace / source.relative_to(extracted)
                for source in sources
                if (workspace / source.relative_to(extracted)).exists()
            ]
            if conflicts:
                raise FileExistsError(
                    "Restore would overwrite existing profile(s): "
                    + ", ".join(path.name for path in conflicts)
                )
            restored: list[Path] = []
            try:
                for source in sources:
                    target = workspace / source.relative_to(extracted)
                    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    shutil.copytree(source, target)
                    restored.append(target)
                seal_active_vault()
                return restored
            except Exception:
                for target in restored:
                    shutil.rmtree(target, ignore_errors=True)
                raise

    @staticmethod
    def _validate_passphrase(passphrase: str) -> None:
        if len(passphrase) < MINIMUM_BACKUP_PASSPHRASE:
            raise BackupError(
                f"Backup passphrase must contain at least {MINIMUM_BACKUP_PASSPHRASE} characters."
            )

    @staticmethod
    def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
        material = hashlib.scrypt(
            passphrase.encode(),
            salt=salt,
            n=2**15,
            r=8,
            p=1,
            dklen=64,
            maxmem=64 * 1024 * 1024,
        )
        return material[:32], material[32:]

    @staticmethod
    def _write_archive(workspace: Path, destination: Path) -> None:
        with tarfile.open(destination, "w") as archive:
            for path in sorted(workspace.rglob("*")):
                if path.is_symlink():
                    raise BackupError(f"Backup refuses symbolic links: {path}")
                archive.add(path, arcname=path.relative_to(workspace), recursive=False)

    def _verify_backup(self, backup: Path, passphrase: str) -> None:
        with tempfile.TemporaryDirectory(prefix=".backup-verify-", dir=BACKUP_DIR) as raw:
            self._decrypt_backup(backup, passphrase, Path(raw) / "verified.tar")

    def _decrypt_backup(self, backup: Path, passphrase: str, destination: Path) -> None:
        data = backup.read_bytes()
        if not data.startswith(BACKUP_MAGIC):
            raise BackupError("The selected file is not a supported encrypted backup.")
        offset = len(BACKUP_MAGIC)
        header_size = int.from_bytes(data[offset : offset + 4], "big")
        if not 1 <= header_size <= 4096:
            raise BackupError("Encrypted backup header is invalid.")
        offset += 4
        header_bytes = data[offset : offset + header_size]
        offset += header_size
        tag = data[offset : offset + 32]
        cipher = data[offset + 32 :]
        try:
            header = json.loads(header_bytes)
            salt = bytes.fromhex(header["salt"])
            iv = bytes.fromhex(header["iv"])
        except (ValueError, KeyError, json.JSONDecodeError) as exc:
            raise BackupError("Encrypted backup metadata is invalid.") from exc
        if (
            header.get("schema_version") != BACKUP_SCHEMA
            or header.get("ciphertext_size") != len(cipher)
        ):
            raise BackupError("Encrypted backup validation failed.")
        encryption_key, authentication_key = self._derive_keys(passphrase, salt)
        expected = hmac.new(
            authentication_key, header_bytes + cipher, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected):
            raise BackupError("Incorrect backup passphrase or modified backup file.")
        cipher_path = destination.with_suffix(".cipher")
        cipher_path.write_bytes(cipher)
        os.chmod(cipher_path, 0o600)
        try:
            self._crypt(cipher_path, destination, encryption_key, iv, decrypt=True)
        finally:
            cipher_path.unlink(missing_ok=True)

    @staticmethod
    def _crypt(
        source: Path, destination: Path, key: bytes, iv: bytes, decrypt: bool
    ) -> None:
        result = subprocess.run(
            [
                openssl_executable(),
                "enc",
                "-aes-256-ctr",
                "-d" if decrypt else "-e",
                "-nosalt",
                "-K",
                key.hex(),
                "-iv",
                iv.hex(),
                "-in",
                str(source),
                "-out",
                str(destination),
            ],
            check=False,
            capture_output=True,
            timeout=120,
        )
        if result.returncode:
            destination.unlink(missing_ok=True)
            raise BackupError("OpenSSL could not process the encrypted backup.")
        os.chmod(destination, 0o600)

    @staticmethod
    def _safe_extract(archive: Path, destination: Path) -> None:
        with tarfile.open(archive, "r") as handle:
            for member in handle.getmembers():
                target = (destination / member.name).resolve()
                try:
                    target.relative_to(destination.resolve())
                except ValueError as exc:
                    raise BackupError("Unsafe path inside backup.") from exc
                if member.issym() or member.islnk():
                    raise BackupError("Backup contains an unsafe symbolic link.")
            handle.extractall(destination, filter="data")
