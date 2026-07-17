"""Authenticated encrypted storage for the managed certificate workspace."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from ..constants import DEFAULT_OUTPUT, MANAGED_WORKSPACE_NAME, PRIVATE_VAULT_DIR
from .secure_paths import atomic_write
from .file_lock import ExclusiveFileLock, FileLockUnavailable
from .openssl_locator import openssl_executable

VAULT_FILE = PRIVATE_VAULT_DIR / "managed-vault.rtv"
VAULT_SCHEMA = 1
LEGACY_WORKSPACES = (
    Path.home() / "Documents" / MANAGED_WORKSPACE_NAME,
    Path.home() / "Documents" / "RMQTT-TLS",
    PRIVATE_VAULT_DIR / "RMQTT-TLS",
)
_active_session: VaultSession | None = None


class VaultError(RuntimeError):
    pass


class VaultSession:
    def __init__(self, key_material: bytes):
        if len(key_material) < 32:
            raise VaultError("Invalid vault key material")
        self.key_material = bytes(key_material)
        self.encryption_key = hmac.new(
            key_material, b"rmqtt-vault-encryption-v1", hashlib.sha256
        ).digest()
        self.authentication_key = hmac.new(
            key_material, b"rmqtt-vault-authentication-v1", hashlib.sha256
        ).digest()
        self._lock = ExclusiveFileLock(VAULT_FILE.with_suffix(".lock"))
        self.runtime_parent = Path(
            tempfile.mkdtemp(prefix="rmqtt-tls-unlocked-")
        )
        os.chmod(self.runtime_parent, 0o700)
        self.workspace = self.runtime_parent / MANAGED_WORKSPACE_NAME
        self.workspace.mkdir(mode=0o700)

    def open(self, strict_migration: bool = True) -> Path:
        PRIVATE_VAULT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        PRIVATE_VAULT_DIR.chmod(0o700)
        try:
            self._lock.acquire()
            os.chmod(self._lock.path, 0o600)
        except FileLockUnavailable as exc:
            shutil.rmtree(self.runtime_parent, ignore_errors=True)
            raise VaultError(
                "The encrypted vault is already open in another application instance"
            ) from exc
        try:
            if VAULT_FILE.exists():
                self._decrypt_archive(VAULT_FILE)
            elif strict_migration:
                migration_sources = []
                for path in (DEFAULT_OUTPUT, *LEGACY_WORKSPACES):
                    if (
                        path.is_dir()
                        and path.resolve() != self.workspace.resolve()
                        and path not in migration_sources
                    ):
                        migration_sources.append(path)
                for source in migration_sources:
                    self._copy_workspace(source)
                self._ensure_structure()
                self.seal()
                self.verify()
                for source in migration_sources:
                    shutil.rmtree(source)
            self._ensure_structure()
            self.seal()
            return self.workspace
        except Exception:
            shutil.rmtree(self.runtime_parent, ignore_errors=True)
            self._lock.release()
            raise

    def _ensure_structure(self) -> None:
        from ..constants import WORKSPACE_DIRECTORIES

        self.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.workspace.chmod(0o700)
        for name in WORKSPACE_DIRECTORIES:
            path = self.workspace / name
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.chmod(0o700)

    def _copy_workspace(self, source: Path) -> None:
        for item in sorted(source.rglob("*")):
            if item.is_symlink():
                raise VaultError(f"Migration refuses symbolic links: {item}")
            destination = self.workspace / item.relative_to(source)
            if item.is_dir():
                destination.mkdir(parents=True, exist_ok=True, mode=0o700)
            elif item.is_file():
                destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                if destination.exists() and destination.read_bytes() != item.read_bytes():
                    raise VaultError(
                        f"Migration collision requires manual review: {destination}"
                    )
                shutil.copy2(item, destination)

    def _make_tar(self, destination: Path) -> None:
        with tarfile.open(destination, "w") as archive:
            for path in sorted(self.workspace.rglob("*")):
                if path.is_symlink():
                    raise VaultError(f"Vault refuses symbolic links: {path}")
                archive.add(path, arcname=path.relative_to(self.workspace), recursive=False)

    def seal(self) -> None:
        PRIVATE_VAULT_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(prefix=".vault-seal-", dir=PRIVATE_VAULT_DIR) as raw:
            stage = Path(raw)
            os.chmod(stage, 0o700)
            archive = stage / "workspace.tar"
            ciphertext = stage / "ciphertext.bin"
            self._make_tar(archive)
            iv = os.urandom(16)
            self._openssl_crypt(archive, ciphertext, iv, decrypt=False)
            cipher = ciphertext.read_bytes()
            header = {
                "schema_version": VAULT_SCHEMA,
                "cipher": "AES-256-CTR",
                "authentication": "HMAC-SHA-256",
                "iv": iv.hex(),
                "ciphertext_size": len(cipher),
            }
            header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
            tag = hmac.new(
                self.authentication_key, header_bytes + cipher, hashlib.sha256
            ).digest()
            payload = (
                b"RMQTT-VAULT-1\n"
                + len(header_bytes).to_bytes(4, "big")
                + header_bytes
                + tag
                + cipher
            )
            atomic_write(VAULT_FILE, payload, 0o600)

    def verify(self) -> None:
        with tempfile.TemporaryDirectory(prefix=".vault-verify-", dir=PRIVATE_VAULT_DIR) as raw:
            recovered = Path(raw) / "recovered.tar"
            self._decrypt_to(VAULT_FILE, recovered)
            original = Path(raw) / "original.tar"
            self._make_tar(original)
            if hashlib.sha256(recovered.read_bytes()).digest() != hashlib.sha256(
                original.read_bytes()
            ).digest():
                raise VaultError("Encrypted vault recovery verification failed")

    def _decrypt_archive(self, source: Path) -> None:
        archive = self.runtime_parent / ".workspace.tar"
        self._decrypt_to(source, archive)
        with tarfile.open(archive, "r") as tar:
            for member in tar.getmembers():
                target = (self.workspace / member.name).resolve()
                try:
                    target.relative_to(self.workspace.resolve())
                except ValueError as exc:
                    raise VaultError("Unsafe path inside encrypted vault") from exc
                if member.issym() or member.islnk():
                    raise VaultError("Symbolic links are not allowed inside the vault")
            tar.extractall(self.workspace, filter="data")
        archive.unlink(missing_ok=True)

    def _decrypt_to(self, source: Path, destination: Path) -> None:
        data = source.read_bytes()
        if not data.startswith(b"RMQTT-VAULT-1\n") or len(data) < 50:
            raise VaultError("Invalid encrypted vault format")
        offset = len(b"RMQTT-VAULT-1\n")
        header_size = int.from_bytes(data[offset : offset + 4], "big")
        if not 1 <= header_size <= 4096:
            raise VaultError("Invalid encrypted vault header")
        offset += 4
        header_bytes = data[offset : offset + header_size]
        offset += header_size
        tag = data[offset : offset + 32]
        cipher = data[offset + 32 :]
        expected = hmac.new(
            self.authentication_key, header_bytes + cipher, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(tag, expected):
            raise VaultError("Encrypted vault authentication failed")
        header = json.loads(header_bytes)
        if header.get("schema_version") != VAULT_SCHEMA:
            raise VaultError("Unsupported encrypted vault version")
        if header.get("ciphertext_size") != len(cipher):
            raise VaultError("Encrypted vault size validation failed")
        ciphertext = destination.with_suffix(".cipher")
        ciphertext.write_bytes(cipher)
        os.chmod(ciphertext, 0o600)
        try:
            self._openssl_crypt(
                ciphertext, destination, bytes.fromhex(header["iv"]), decrypt=True
            )
        finally:
            ciphertext.unlink(missing_ok=True)

    def _openssl_crypt(
        self, source: Path, destination: Path, iv: bytes, decrypt: bool
    ) -> None:
        command = [
            openssl_executable(),
            "enc",
            "-aes-256-ctr",
            "-d" if decrypt else "-e",
            "-nosalt",
            "-K",
            self.encryption_key.hex(),
            "-iv",
            iv.hex(),
            "-in",
            str(source),
            "-out",
            str(destination),
        ]
        result = subprocess.run(
            command, check=False, capture_output=True, timeout=120
        )
        if result.returncode:
            destination.unlink(missing_ok=True)
            raise VaultError("OpenSSL could not process the encrypted vault")
        os.chmod(destination, 0o600)

    def close(self) -> None:
        try:
            self.seal()
            self.verify()
        finally:
            shutil.rmtree(self.runtime_parent, ignore_errors=True)
            self._lock.release()


def activate_vault(key_material: bytes, strict_migration: bool = True) -> Path:
    global _active_session
    if _active_session is not None:
        return _active_session.workspace
    session = VaultSession(key_material)
    session.open(strict_migration=strict_migration)
    _active_session = session
    return session.workspace


def active_workspace() -> Path:
    return _active_session.workspace if _active_session is not None else DEFAULT_OUTPUT


def active_vault_key() -> bytes:
    if _active_session is None:
        raise VaultError("The encrypted vault is not unlocked")
    return bytes(_active_session.key_material)


def seal_active_vault() -> None:
    if _active_session is not None:
        _active_session.seal()


def close_active_vault() -> None:
    global _active_session
    if _active_session is not None:
        try:
            _active_session.close()
        finally:
            _active_session = None
