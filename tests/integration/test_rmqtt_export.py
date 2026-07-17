import json
import os
from pathlib import Path
import shutil
import zipfile

import pytest

from rmqtt_tls_manager.models.profiles import CAProfile, ServerProfile, Subject
from rmqtt_tls_manager.services.ca_service import CAService
from rmqtt_tls_manager.services.rmqtt_export_service import RMQTTExportService
from rmqtt_tls_manager.services.server_certificate_service import ServerCertificateService

pytestmark = pytest.mark.openssl


@pytest.fixture
def rmqtt_server(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL unavailable")
    monkeypatch.setattr(
        "rmqtt_tls_manager.services.common.HistoryService",
        lambda: type("H", (), {"add": lambda *_: None})(),
    )
    secret = "TEST_CA_SECRET_9e184"
    ca = tmp_path / "ca"
    server = tmp_path / "server"
    CAService().create(
        CAProfile(
            "RMQTT Test CA", Subject("RMQTT Test CA", "RMQTT", country="NP"), ca, key_size=2048
        ),
        secret,
    )
    ServerCertificateService().create(
        ServerProfile(
            "local-rmqtt",
            Subject("localhost", "RMQTT"),
            ca / "root-ca.crt",
            ca / "root-ca.key",
            server,
            ["localhost"],
            ["127.0.0.1"],
            key_size=2048,
        ),
        secret,
    )
    return ca, server, secret


def test_rmqtt_readiness_and_export(rmqtt_server, tmp_path, monkeypatch):
    ca, server, secret = rmqtt_server
    monkeypatch.setattr(
        "rmqtt_tls_manager.services.rmqtt_export_service.HistoryService",
        lambda: type("H", (), {"add": lambda *_: None})(),
    )
    service = RMQTTExportService()
    readiness = service.check_directory(server)
    assert readiness.ready, readiness.structured_text()
    assert readiness.hierarchy_type == "root"
    assert readiness.hierarchy_text == "Direct Root CA → Server Certificate"
    assert readiness.profile_name == "localhost"
    assert readiness.upload_mapping == {
        "ca_certificate": "ca.crt",
        "server_certificate": "server.crt",
        "server_private_key": "server.key",
    }
    assert readiness.server_info.dns_sans == ["localhost"]
    assert readiness.server_info.ip_sans == ["127.0.0.1"]
    replace_calls = []
    real_replace = os.replace

    def checked_replace(source, destination):
        source_path, destination_path = Path(source), Path(destination)
        replace_calls.append(
            (
                source_path,
                destination_path,
                source_path.stat().st_dev,
                destination_path.parent.stat().st_dev,
            )
        )
        return real_replace(source, destination)

    monkeypatch.setattr(
        "rmqtt_tls_manager.services.rmqtt_export_service.os.replace",
        checked_replace,
    )
    bundle = service.export(
        server, tmp_path / "exports", None, "Both MQTTS and WSS", zip_output=True
    )
    publish_source, publish_target, source_device, target_device = next(
        call for call in replace_calls if call[1] == bundle
    )
    assert publish_target == bundle
    assert publish_source.parent.parent == bundle.parent
    assert source_device == target_device == bundle.stat().st_dev
    expected = {
        "ca.crt",
        "server.crt",
        "server.key",
        "certificate-details.txt",
        "manifest.json",
        "README.txt",
    }
    assert {p.name for p in bundle.iterdir()} == expected
    assert not (bundle / "ca.key").exists() and not (bundle / "server.csr").exists()
    assert (bundle / "server.key").stat().st_mode & 0o777 == 0o600
    assert all(
        (bundle / name).stat().st_mode & 0o777 == 0o644 for name in expected - {"server.key"}
    )
    manifest = json.loads((bundle / "manifest.json").read_text())
    assert manifest["schema_version"] == 2 and manifest["rmqtt_listener_targets"] == [
        "mqtts",
        "wss",
    ]
    assert manifest["validation"]["rmqtt_tls_pane_ready"] is True
    metadata = "".join(
        (bundle / name).read_text()
        for name in ("manifest.json", "README.txt", "certificate-details.txt")
    )
    assert secret not in metadata and "ca.key" in (bundle / "README.txt").read_text()
    with zipfile.ZipFile(bundle.with_suffix(".zip")) as handle:
        names = handle.namelist()
        assert all(not Path(name).is_absolute() and ".." not in Path(name).parts for name in names)
        assert not any(name.endswith(("ca.key", "server.csr", ".cnf", ".tmp")) for name in names)
    assert bundle.with_suffix(".zip").stat().st_mode & 0o777 == 0o600


def test_serials_unique_across_issuance(rmqtt_server, tmp_path):
    ca, first, secret = rmqtt_server
    second = tmp_path / "second"
    ServerCertificateService().create(
        ServerProfile(
            "second",
            Subject("localhost"),
            ca / "root-ca.crt",
            ca / "root-ca.key",
            second,
            ["localhost"],
            [],
            key_size=2048,
        ),
        secret,
    )
    service = RMQTTExportService()
    assert (
        service.inspector.inspect_certificate(first / "server.crt").serial_number
        != service.inspector.inspect_certificate(second / "server.crt").serial_number
    )


def test_malformed_swapped_and_wrong_key_rejected(rmqtt_server, tmp_path):
    _, server, _ = rmqtt_server
    service = RMQTTExportService()
    broken = tmp_path / "broken"
    shutil.copytree(server, broken)
    (broken / "server.crt").write_text("not pem")
    assert not service.check_directory(broken).ready
    swapped = tmp_path / "swapped"
    shutil.copytree(server, swapped)
    data = (swapped / "server.crt").read_bytes()
    (swapped / "server.crt").write_bytes((swapped / "server.key").read_bytes())
    (swapped / "server.key").write_bytes(data)
    assert not service.check_directory(swapped).ready
