import hashlib

import pytest

from rmqtt_tls_manager.security import vault
from rmqtt_tls_manager.security.vault import VaultError, VaultSession


def configure_paths(monkeypatch, tmp_path):
    private = tmp_path / "vault"
    archive = private / "managed-vault.rtv"
    legacy = tmp_path / "Documents" / "RMQTT-TLS"
    monkeypatch.setattr(vault, "PRIVATE_VAULT_DIR", private)
    monkeypatch.setattr(vault, "VAULT_FILE", archive)
    monkeypatch.setattr(vault, "LEGACY_WORKSPACES", (legacy, private / "RMQTT-TLS"))
    monkeypatch.setattr(vault, "DEFAULT_OUTPUT", private / "TLS")
    return private, archive, legacy


def test_vault_persists_only_authenticated_ciphertext(monkeypatch, tmp_path):
    _, archive, _ = configure_paths(monkeypatch, tmp_path)
    key = hashlib.sha512(b"test-vault-key").digest()
    session = VaultSession(key)
    session.open(strict_migration=False)
    secret = b"-----BEGIN PRIVATE KEY-----\nSECRET-MARKER\n-----END PRIVATE KEY-----\n"
    profile = session.workspace / "server-certificates" / "broker"
    profile.mkdir()
    (profile / "server.key").write_bytes(secret)
    session.seal()

    payload = archive.read_bytes()
    assert payload.startswith(b"RMQTT-VAULT-1\n")
    assert secret not in payload
    assert b"SECRET-MARKER" not in payload
    session.verify()
    session.close()

    reopened = VaultSession(key)
    reopened.open(strict_migration=False)
    assert (reopened.workspace / "server-certificates/broker/server.key").read_bytes() == secret
    reopened.close()


def test_vault_rejects_tampering(monkeypatch, tmp_path):
    _, archive, _ = configure_paths(monkeypatch, tmp_path)
    key = hashlib.sha512(b"test-vault-key").digest()
    session = VaultSession(key)
    session.open(strict_migration=False)
    (session.workspace / "manifest.json").write_text('{"profile":"test"}')
    session.seal()
    session.close()
    payload = bytearray(archive.read_bytes())
    payload[-1] ^= 1
    archive.write_bytes(payload)
    reopened = VaultSession(key)
    with pytest.raises(VaultError, match="authentication failed"):
        reopened.open(strict_migration=False)


def test_strict_migration_verifies_then_removes_plaintext(monkeypatch, tmp_path):
    _, archive, legacy = configure_paths(monkeypatch, tmp_path)
    profile = legacy / "certificate-authorities" / "root"
    profile.mkdir(parents=True)
    marker = b"ROOT-PRIVATE-KEY-MARKER"
    (profile / "root-ca.key").write_bytes(marker)
    (profile / "manifest.json").write_text('{"profile_type":"certificate_authority"}')

    key = hashlib.sha512(b"test-vault-key").digest()
    session = VaultSession(key)
    session.open(strict_migration=True)
    assert session.workspace.name == "TLS"
    assert archive.is_file()
    assert marker not in archive.read_bytes()
    assert not legacy.exists()
    assert (session.workspace / "certificate-authorities/root/root-ca.key").read_bytes() == marker
    session.close()
