import subprocess
from rmqtt_tls_manager.services.openssl_service import OpenSSLService


def test_command_is_argument_array(monkeypatch):
    seen = {}
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/openssl")

    def fake(args, **kwargs):
        seen.update(args=args, kwargs=kwargs)
        return subprocess.CompletedProcess(args, 0, "ok", "")

    monkeypatch.setattr(subprocess, "run", fake)
    OpenSSLService().run(["version"])
    assert seen["args"] == ["/usr/bin/openssl", "version"]
    assert "shell" not in seen["kwargs"]
