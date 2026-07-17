from pathlib import Path

from rmqtt_tls_manager.security.file_lock import ExclusiveFileLock, FileLockUnavailable
from rmqtt_tls_manager.security.openssl_locator import openssl_executable


def test_exclusive_file_lock_blocks_second_owner(tmp_path):
    path = tmp_path / "vault.lock"
    first = ExclusiveFileLock(path)
    second = ExclusiveFileLock(path)
    first.acquire()
    try:
        try:
            second.acquire()
        except FileLockUnavailable:
            pass
        else:
            raise AssertionError("Second lock owner was unexpectedly accepted")
    finally:
        first.release()


def test_openssl_environment_override(monkeypatch):
    custom = str(Path("custom") / "openssl")
    monkeypatch.setenv("RMQTT_OPENSSL", custom)
    assert openssl_executable() == custom
