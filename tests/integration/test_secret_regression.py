import shutil

import pytest

from rmqtt_tls_manager.models.profiles import CAProfile, ClientProfile, ServerProfile, Subject
from rmqtt_tls_manager.security.redaction import redact_command, redact_text
from rmqtt_tls_manager.services.ca_service import CAService
from rmqtt_tls_manager.services.client_certificate_service import ClientCertificateService
from rmqtt_tls_manager.services.rmqtt_export_service import RMQTTExportService
from rmqtt_tls_manager.services.server_certificate_service import ServerCertificateService

pytestmark = pytest.mark.openssl


def test_secret_markers_absent_from_non_secret_outputs(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL unavailable")
    ca_secret = "TEST_CA_SECRET_9e184"
    client_secret = "TEST_CLIENT_SECRET_642ad"
    p12_secret = "TEST_P12_SECRET_1cb77"
    monkeypatch.setattr(
        "rmqtt_tls_manager.services.common.HistoryService",
        lambda: type("H", (), {"add": lambda *_: None})(),
    )
    monkeypatch.setattr(
        "rmqtt_tls_manager.services.rmqtt_export_service.HistoryService",
        lambda: type("H", (), {"add": lambda *_: None})(),
    )
    ca, server, client = tmp_path / "ca", tmp_path / "server", tmp_path / "client"
    CAService().create(
        CAProfile("Security CA", Subject("Security CA"), ca, key_size=2048), ca_secret
    )
    ServerCertificateService().create(
        ServerProfile(
            "security",
            Subject("localhost"),
            ca / "root-ca.crt",
            ca / "root-ca.key",
            server,
            ["localhost"],
            ["127.0.0.1"],
            key_size=2048,
        ),
        ca_secret,
    )
    ClientCertificateService().create(
        ClientProfile(
            "client",
            "client",
            Subject("client"),
            ca / "root-ca.crt",
            ca / "root-ca.key",
            client,
            key_size=2048,
            encrypt_key=True,
            generate_pkcs12=True,
        ),
        ca_secret,
        client_secret,
        p12_secret,
    )
    bundle = RMQTTExportService().export(server, tmp_path / "exports", "security", "MQTTS")
    markers = (ca_secret, client_secret, p12_secret)
    excluded = {"ca.key", "server.key", "client.key", "client.p12"}
    for path in tmp_path.rglob("*"):
        if path.is_file() and path.name not in excluded:
            data = path.read_bytes()
            assert all(marker.encode() not in data for marker in markers), path
    assert all(marker not in redact_text(f"password={marker}") for marker in markers)
    assert all(
        marker not in " ".join(redact_command(["openssl", "-passin", marker])) for marker in markers
    )
    assert not any(path.name.startswith("secret-") for path in tmp_path.rglob("*"))
    assert (bundle / "manifest.json").is_file()
