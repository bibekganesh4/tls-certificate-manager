from rmqtt_tls_manager.constants import DEFAULT_OUTPUT, PRIVATE_VAULT_DIR, WORKSPACE_DIRECTORIES
from rmqtt_tls_manager.settings import (
    configured_output_base,
    configured_workspace_root,
    ensure_workspace,
    workspace_root,
)


def test_workspace_root_is_fixed_and_cannot_be_redirected(tmp_path):
    assert workspace_root(tmp_path) == DEFAULT_OUTPUT
    assert configured_output_base() == PRIVATE_VAULT_DIR
    assert configured_workspace_root() == DEFAULT_OUTPUT


def test_ensure_workspace_creates_organised_directories(monkeypatch, tmp_path):
    private_vault = tmp_path / "vault"
    root_path = private_vault / "TLS"
    monkeypatch.setattr(
        "rmqtt_tls_manager.security.vault.active_workspace", lambda: root_path
    )
    root = ensure_workspace()
    assert root == root_path
    assert root.is_dir()
    assert all((root / name).is_dir() for name in WORKSPACE_DIRECTORIES)
    assert root.stat().st_mode & 0o777 == 0o700
    assert all((root / name).stat().st_mode & 0o777 == 0o700 for name in WORKSPACE_DIRECTORIES)
