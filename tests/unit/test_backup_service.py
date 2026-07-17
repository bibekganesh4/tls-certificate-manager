import json

import pytest

from rmqtt_tls_manager.services import backup_service
from rmqtt_tls_manager.services.backup_service import BackupError, BackupService


def create_profile(workspace, category, name):
    profile = workspace / category / name
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_text(
        json.dumps({"profile_name": name, "profile_type": "server"})
    )
    (profile / "server.crt").write_text("CERTIFICATE-MARKER")
    (profile / "server.key").write_text("PRIVATE-KEY-MARKER")
    return profile


def test_create_download_and_restore_portable_encrypted_backup(monkeypatch, tmp_path):
    backup_dir = tmp_path / "application-backups"
    monkeypatch.setattr(backup_service, "BACKUP_DIR", backup_dir)
    monkeypatch.setattr(backup_service, "seal_active_vault", lambda: None)
    source = tmp_path / "source"
    create_profile(source, "server-certificates", "broker")
    service = BackupService()

    backup = service.create(source, "Portable Backup Passphrase")
    payload = backup.read_bytes()
    assert backup.suffix == ".rtb"
    assert backup.stat().st_mode & 0o777 == 0o600
    assert b"PRIVATE-KEY-MARKER" not in payload
    assert b"CERTIFICATE-MARKER" not in payload

    downloads = tmp_path / "downloads"
    downloaded = service.download(backup, downloads)
    assert downloaded.read_bytes() == payload
    assert downloaded.stat().st_mode & 0o777 == 0o600

    restored_workspace = tmp_path / "restored"
    restored_workspace.mkdir()
    restored = service.restore(
        downloaded, "Portable Backup Passphrase", restored_workspace
    )
    assert [path.name for path in restored] == ["broker"]
    assert (
        restored_workspace / "server-certificates/broker/server.key"
    ).read_text() == "PRIVATE-KEY-MARKER"


def test_wrong_passphrase_and_modified_backup_are_rejected(monkeypatch, tmp_path):
    monkeypatch.setattr(backup_service, "BACKUP_DIR", tmp_path / "backups")
    source = tmp_path / "source"
    create_profile(source, "server-certificates", "broker")
    service = BackupService()
    backup = service.create(source, "Correct Backup Passphrase")
    destination = tmp_path / "destination"
    destination.mkdir()
    with pytest.raises(BackupError, match="Incorrect backup passphrase"):
        service.restore(backup, "Incorrect Backup Password", destination)

    payload = bytearray(backup.read_bytes())
    payload[-1] ^= 1
    backup.write_bytes(payload)
    with pytest.raises(BackupError, match="modified backup"):
        service.restore(backup, "Correct Backup Passphrase", destination)


def test_restore_never_overwrites_existing_profile(monkeypatch, tmp_path):
    monkeypatch.setattr(backup_service, "BACKUP_DIR", tmp_path / "backups")
    source = tmp_path / "source"
    create_profile(source, "server-certificates", "broker")
    service = BackupService()
    backup = service.create(source, "Portable Backup Passphrase")
    destination = tmp_path / "destination"
    create_profile(destination, "server-certificates", "broker")
    with pytest.raises(FileExistsError, match="overwrite"):
        service.restore(backup, "Portable Backup Passphrase", destination)


def test_short_backup_passphrase_is_rejected(tmp_path):
    with pytest.raises(BackupError, match="at least"):
        BackupService().create(tmp_path, "short")
