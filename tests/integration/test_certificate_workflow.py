import shutil
import json
import pytest
from rmqtt_tls_manager.models.profiles import CAProfile, ServerProfile, ClientProfile, Subject
from rmqtt_tls_manager.services.ca_service import CAService
from rmqtt_tls_manager.services.server_certificate_service import ServerCertificateService
from rmqtt_tls_manager.services.client_certificate_service import ClientCertificateService
from rmqtt_tls_manager.services.inspection_service import InspectionService
from rmqtt_tls_manager.services.library_service import LibraryService
from rmqtt_tls_manager.services.certificate_test_service import CertificateTestService
from rmqtt_tls_manager.models.inspection import CertificateRole, TestStatus
from rmqtt_tls_manager.services.validation_service import ValidationService
from rmqtt_tls_manager.services.export_service import ExportService

pytestmark = pytest.mark.openssl


@pytest.fixture
def workflow(tmp_path, monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL unavailable")
    monkeypatch.setattr(
        "rmqtt_tls_manager.services.common.HistoryService",
        lambda: type("History", (), {"add": lambda *_: None})(),
    )
    recorded = []
    def capture(operation, profile_name, *_args, **_kwargs):
        recorded.append((operation, profile_name))
    monkeypatch.setattr("rmqtt_tls_manager.services.server_certificate_service.record_success", capture)
    monkeypatch.setattr("rmqtt_tls_manager.services.client_certificate_service.record_success", capture)
    password = "integration-secret"
    ca = tmp_path / "ca"
    CAService().create(
        CAProfile("Test CA", Subject("Test CA", "RMQTT", country="NP"), ca, key_size=2048), password
    )
    server = tmp_path / "server"
    ServerCertificateService().create(
        ServerProfile(
            "local",
            Subject("localhost", "RMQTT"),
            ca / "root-ca.crt",
            ca / "root-ca.key",
            server,
            ["localhost", "LOCALHOST", " localhost "],
            ["127.0.0.1"],
            key_size=2048,
        ),
        password,
    )
    client = tmp_path / "client"
    ClientCertificateService().create(
        ClientProfile(
            "device",
            "device-1",
            Subject("device-1", "RMQTT"),
            ca / "root-ca.crt",
            ca / "root-ca.key",
            client,
            key_size=2048,
            generate_pkcs12=True,
        ),
        password,
        pkcs12_password="export-secret",
    )
    return ca, server, client, recorded


def test_full_workflow(workflow, tmp_path):
    ca, server, client, recorded = workflow
    v = ValidationService()
    assert v.verify_chain(server / "server.crt", ca / "root-ca.crt")[0]
    assert v.certificate_matches_key(server / "server.crt", server / "server.key")
    assert v.csr_matches_key(server / "server.csr", server / "server.key")
    assert v.validate_purpose(server / "server.crt", "server") and v.validate_purpose(
        client / "client.crt", "client"
    )
    assert v.verify_chain(client / "client.crt", ca / "root-ca.crt")[0]
    assert (server / "server.key").stat().st_mode & 0o777 == 0o600 and (
        client / "client.p12"
    ).exists()
    bundle = ExportService().export_server(server, tmp_path / "exports")
    assert not (bundle / "ca.key").exists()
    assert {"ca.crt", "server.crt", "server.key", "manifest.json", "README.txt"} <= {
        x.name for x in bundle.iterdir()
    }
    assert not (server / "server-fullchain.crt").exists()
    server_manifest = json.loads((server / "manifest.json").read_text())
    assert server_manifest["profile_name"] == "localhost"
    assert server_manifest["common_name"] == "localhost"
    assert server_manifest["directory_name"] == "localhost"
    assert server_manifest["policy"] == "commercial_default"
    assert server_manifest["dns_sans"] == ["localhost"]
    assert server_manifest["files"]["csr"] == "server.csr"
    client_manifest = json.loads((client / "manifest.json").read_text())
    assert client_manifest["profile_name"] == "device-1"
    assert client_manifest["common_name"] == "device-1"
    assert client_manifest["directory_name"] == "device-1"
    assert client_manifest["policy"] == "commercial_default"
    assert client_manifest["files"]["csr"] == "client.csr"
    assert recorded == [("server", "localhost"), ("client", "device-1")]
    assert client_manifest["files"]["pkcs12"] == "client.p12"
    assert (client / "client.p12").stat().st_mode & 0o777 == 0o600
    assert "PKCS#12 bundle parse: PASS" in InspectionService().inspect_file(
        client / "client.p12", "export-secret"
    )
    client_profile = next(
        profile for profile in LibraryService(tmp_path).discover() if profile.directory == client
    )
    assert "client.p12" in {path.name for path in client_profile.files}


def test_general_export_bundle_permissions_and_derived_client_name(
    workflow, tmp_path
):
    _, _, client, _ = workflow
    service = ExportService()
    bundle = service.export_client(
        client,
        tmp_path / "exports",
        "",
        include_pkcs12=True,
        zip_output=True,
    )

    assert bundle.name == "tls-client-device-1"
    assert (bundle / "client.key").stat().st_mode & 0o777 == 0o600
    assert (bundle / "client.p12").stat().st_mode & 0o777 == 0o600
    assert bundle.with_suffix(".zip").stat().st_mode & 0o777 == 0o600
    assert not any(path.is_symlink() for path in bundle.iterdir())


def test_requested_pkcs12_requires_export_passphrase(tmp_path):
    profile = ClientProfile(
        "device",
        "device-1",
        Subject("device-1"),
        tmp_path / "ca.crt",
        tmp_path / "ca.key",
        tmp_path / "client",
        generate_pkcs12=True,
    )
    with pytest.raises(ValueError, match="PKCS#12 export passphrase is required"):
        ClientCertificateService().create(profile, "ca-passphrase")


def test_wrong_key_rejected(workflow):
    _, server, client, _ = workflow
    with pytest.raises(Exception):
        ValidationService().certificate_matches_key(server / "server.crt", client / "client.key")


def test_role_aware_inspector_for_ca_server_and_sanless_client(workflow):
    ca, server, client, _ = workflow
    service = CertificateTestService()
    ca_result = service.run(CertificateRole.CA, ca / "root-ca.crt")
    server_result = service.run(CertificateRole.SERVER, server / "server.crt")
    client_result = service.run(CertificateRole.CLIENT, client / "client.crt")
    assert ca_result.summary.role == CertificateRole.CA
    assert server_result.summary.role == CertificateRole.SERVER
    assert client_result.summary.role == CertificateRole.CLIENT
    assert any(test.name == "SAN present" for test in server_result.tests)
    assert not any(test.name == "SAN present" for test in client_result.tests)
    assert all(
        result.overall_status in {TestStatus.PASS, TestStatus.WARNING}
        for result in (ca_result, server_result, client_result)
    )
    mismatch = service.run(CertificateRole.SERVER, client / "client.crt")
    assert mismatch.overall_status == TestStatus.FAIL
    with pytest.raises(Exception):
        InspectionService().inspect_pkcs12(client / "client.p12", "wrong-password")


def test_legacy_direct_root_server_complete_verification(workflow):
    _, server, _, _ = workflow
    result = CertificateTestService().run(
        CertificateRole.SERVER,
        server / "server.crt",
        test_mode="Complete Validation",
        ca=server / "ca.crt",
        key=server / "server.key",
        csr=server / "server.csr",
    )
    verification = next(
        test for test in result.tests if test.name == "Verification against issuing Root CA"
    )
    complete = next(
        test for test in result.tests if test.name == "Complete chain verification to Root CA"
    )
    assert verification.status == TestStatus.PASS
    assert complete.status == TestStatus.PASS
    hierarchy = next(
        test for test in result.tests if test.name == "Issuing CA type detected"
    )
    assert hierarchy.status == TestStatus.PASS
    assert "Direct Root CA" in hierarchy.explanation


def test_existing_ca_is_validated_and_added_with_manifest(workflow, tmp_path):
    ca, _, _, _ = workflow
    original_cert = (ca / "root-ca.crt").read_bytes()
    original_key = (ca / "root-ca.key").read_bytes()
    destination = tmp_path / "imported-ca"
    result = CAService().import_ca(
        ca / "root-ca.crt", ca / "root-ca.key", destination, "integration-secret"
    )
    assert result.success
    assert {"ca.crt", "ca.key", "manifest.json"} == {
        path.name for path in destination.iterdir()
    }
    assert (destination / "ca.crt").read_bytes() == original_cert
    assert (destination / "ca.key").read_bytes() == original_key
    assert (destination / "ca.key").stat().st_mode & 0o777 == 0o600
    assert '"profile_type": "ca"' in (destination / "manifest.json").read_text()
