import json
import shutil

import pytest

from rmqtt_tls_manager.models.profiles import (
    CAProfile,
    ClientProfile,
    INTERMEDIATE_CA,
    ServerProfile,
    Subject,
)
from rmqtt_tls_manager.services.ca_service import CAService
from rmqtt_tls_manager.services.chain_service import ChainService, certificate_blocks
from rmqtt_tls_manager.services.client_certificate_service import ClientCertificateService
from rmqtt_tls_manager.services.inspection_service import InspectionService
from rmqtt_tls_manager.services.server_certificate_service import ServerCertificateService
from rmqtt_tls_manager.services.rmqtt_export_service import RMQTTExportService
from rmqtt_tls_manager.services.validation_service import ValidationService
from rmqtt_tls_manager.services.certificate_test_service import CertificateTestService
from rmqtt_tls_manager.services.inspection_report_service import InspectionReportService
from rmqtt_tls_manager.models.inspection import CertificateRole, TestStatus
from rmqtt_tls_manager.exceptions import CertificateKeyMismatchError, OpenSSLExecutionError


pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="OpenSSL unavailable")


def test_new_root_uses_common_name_for_manifest_and_history(tmp_path, monkeypatch):
    recorded = []
    monkeypatch.setattr(
        "rmqtt_tls_manager.services.ca_service.record_success",
        lambda operation, profile_name, output, info: recorded.append(
            (operation, profile_name, output)
        ),
    )
    output = tmp_path / "authoritative-root-ca"
    CAService().create(
        CAProfile(
            "Obsolete separate profile label",
            Subject("Authoritative Root CA"),
            output,
            key_size=2048,
        ),
        "HistorySecret-123",
    )
    manifest = json.loads((output / "manifest.json").read_text())

    assert manifest["profile_name"] == "Authoritative Root CA"
    assert manifest["common_name"] == "Authoritative Root CA"
    assert manifest["directory_name"] == "authoritative-root-ca"
    assert recorded == [("ca", "Authoritative Root CA", output)]


@pytest.fixture
def hierarchy(tmp_path, monkeypatch):
    monkeypatch.setattr("rmqtt_tls_manager.services.ca_service.record_success", lambda *args, **kwargs: None)
    root_dir = tmp_path / "root"
    intermediate_dir = tmp_path / "intermediate"
    secret = "HierarchySecret-123"
    CAService().create(CAProfile("Commercial Root", Subject("Commercial Root"), root_dir, key_size=2048), secret)
    profile = CAProfile(
        "Issuing Intermediate",
        Subject("Issuing Intermediate"),
        intermediate_dir,
        validity_days=1825,
        key_size=3072,
        ca_type=INTERMEDIATE_CA,
        parent_ca_profile="Commercial Root",
        signing_ca_certificate=root_dir / "root-ca.crt",
        signing_ca_private_key=root_dir / "root-ca.key",
        root_ca_certificate=root_dir / "root-ca.crt",
    )
    CAService().create_intermediate(profile, secret, secret)
    return root_dir, intermediate_dir, secret


def test_root_and_intermediate_constraints_and_chain(hierarchy):
    root, intermediate, secret = hierarchy
    inspector = InspectionService()
    root_info = inspector.inspect_certificate(root / "root-ca.crt")
    intermediate_info = inspector.inspect_certificate(intermediate / "intermediate-ca.crt")
    assert root_info.is_ca and root_info.path_length == 1
    assert intermediate_info.is_ca and intermediate_info.path_length == 0
    assert intermediate_info.issuer == root_info.subject
    assert ChainService(inspector).validate_order(intermediate / "ca-chain.crt")
    assert [len(block) > 0 for block in certificate_blocks(intermediate / "ca-chain.crt")] == [True, True]
    validator = ValidationService()
    assert validator.certificate_matches_key(root / "root-ca.crt", root / "root-ca.key", secret)
    assert validator.certificate_matches_key(intermediate / "intermediate-ca.crt", intermediate / "intermediate-ca.key", secret)
    assert validator.csr_matches_key(intermediate / "intermediate-ca.csr", intermediate / "intermediate-ca.key", secret)
    assert {path.name for path in root.iterdir()} == {"root-ca.crt", "root-ca.key", "manifest.json"}
    root_manifest = json.loads((root / "manifest.json").read_text())
    assert root_manifest["ca_type"] == "root"
    assert root_manifest["certificate_file"] == "root-ca.crt"
    assert root_manifest["private_key_file"] == "root-ca.key"
    assert root_manifest["path_length"] == 1
    assert root_manifest["profile_name"] == "Commercial Root"
    assert root_manifest["common_name"] == "Commercial Root"
    assert root_manifest["directory_name"] == "commercial-root"
    assert root_manifest["policy"] == "commercial_default"
    assert {path.name for path in intermediate.iterdir()} == {
        "intermediate-ca.crt", "intermediate-ca.key", "intermediate-ca.csr",
        "root-ca.crt", "ca-chain.crt", "manifest.json",
    }
    assert (root / "root-ca.key").stat().st_mode & 0o777 == 0o600
    assert (intermediate / "intermediate-ca.key").stat().st_mode & 0o777 == 0o600
    assert all((intermediate / name).stat().st_mode & 0o777 == 0o644 for name in ("intermediate-ca.crt", "intermediate-ca.csr", "root-ca.crt", "ca-chain.crt", "manifest.json"))
    manifest = json.loads((intermediate / "manifest.json").read_text())
    assert manifest["profile_type"] == "certificate_authority"
    assert manifest["ca_type"] == "intermediate"
    assert manifest["certificate_file"] == "intermediate-ca.crt"
    assert manifest["private_key_file"] == "intermediate-ca.key"
    assert manifest["chain_file"] == "ca-chain.crt"
    assert manifest["profile_name"] == "Issuing Intermediate"
    assert manifest["common_name"] == "Issuing Intermediate"
    assert manifest["directory_name"] == "issuing-intermediate"
    assert manifest["policy"] == "commercial_default"


def test_intermediate_complete_inspector_passes(hierarchy):
    root, intermediate, secret = hierarchy
    result = CertificateTestService().run(
        CertificateRole.CA,
        intermediate / "intermediate-ca.crt",
        test_mode="Complete Validation",
        ca=root / "root-ca.crt",
        key=intermediate / "intermediate-ca.key",
        csr=intermediate / "intermediate-ca.csr",
        chain=intermediate / "ca-chain.crt",
        key_passphrase=secret,
    )
    failures = [test for test in result.tests if test.status == TestStatus.FAIL]
    assert not failures, [(test.name, test.explanation) for test in failures]
    assert result.overall_status == TestStatus.PASS


def test_intermediate_inspector_enforces_selected_ca_type(hierarchy):
    root, intermediate, secret = hierarchy
    service = CertificateTestService()
    valid = service.run(
        CertificateRole.CA,
        intermediate / "intermediate-ca.crt",
        test_mode="Complete Validation",
        ca=root / "root-ca.crt",
        key=intermediate / "intermediate-ca.key",
        csr=intermediate / "intermediate-ca.csr",
        chain=intermediate / "ca-chain.crt",
        key_passphrase=secret,
        selected_ca_type="intermediate",
    )
    assert valid.overall_status == TestStatus.PASS
    mismatch = service.run(
        CertificateRole.CA,
        intermediate / "intermediate-ca.crt",
        selected_ca_type="root",
    )
    role_test = next(test for test in mismatch.tests if test.name == "Certificate role detected")
    assert role_test.status == TestStatus.FAIL
    assert "Intermediate CA" in role_test.explanation


def test_intermediate_rejects_validity_beyond_root_and_publishes_nothing(hierarchy, tmp_path):
    root, _, secret = hierarchy
    output = tmp_path / "too-long"
    profile = CAProfile(
        "Too Long", Subject("Too Long"), output, validity_days=5000, key_size=2048,
        ca_type=INTERMEDIATE_CA, signing_ca_certificate=root / "root-ca.crt",
        signing_ca_private_key=root / "root-ca.key",
    )
    with pytest.raises(ValueError, match="validity"):
        CAService().create_intermediate(profile, secret, secret)
    assert not output.exists()


@pytest.mark.parametrize("wrong_passphrase,use_unrelated_key", [(True, False), (False, True)])
def test_intermediate_rejects_wrong_parent_credentials(hierarchy, tmp_path, wrong_passphrase, use_unrelated_key):
    root, existing_intermediate, secret = hierarchy
    output = tmp_path / f"rejected-{wrong_passphrase}-{use_unrelated_key}"
    profile = CAProfile(
        "Rejected", Subject("Rejected"), output, validity_days=365, key_size=2048,
        ca_type=INTERMEDIATE_CA,
        signing_ca_certificate=root / "root-ca.crt",
        signing_ca_private_key=(existing_intermediate / "intermediate-ca.key" if use_unrelated_key else root / "root-ca.key"),
    )
    with pytest.raises((CertificateKeyMismatchError, OpenSSLExecutionError)):
        CAService().create_intermediate(
            profile,
            "Incorrect-Parent-Passphrase" if wrong_passphrase else secret,
            secret,
        )
    assert not output.exists()


def test_server_and_client_signed_through_intermediate(hierarchy, tmp_path):
    root, intermediate, secret = hierarchy
    server_dir = tmp_path / "server"
    server = ServerProfile(
        "broker", Subject("broker.example"), intermediate / "intermediate-ca.crt",
        intermediate / "intermediate-ca.key", server_dir, ["broker.example"], [],
        key_size=2048, issuing_ca_type="intermediate", root_ca_certificate=root / "root-ca.crt",
        ca_chain=intermediate / "ca-chain.crt",
    )
    ServerCertificateService().create(server, secret)
    issuing_summary = InspectionService().certificate_summary(server_dir / "ca.crt")
    root_summary = InspectionService().certificate_summary(server_dir / "root-ca.crt")
    assert issuing_summary.is_ca and not issuing_summary.self_signed
    assert root_summary.is_ca and root_summary.self_signed
    assert ValidationService().verify_chain(server_dir / "server.crt", server_dir / "root-ca.crt", server_dir / "ca.crt", "sslserver")[0]
    fullchain = certificate_blocks(server_dir / "server-fullchain.crt")
    assert len(fullchain) == 2
    assert (root / "root-ca.crt").read_bytes() not in (server_dir / "server-fullchain.crt").read_bytes()
    assert ChainService().validate_order(server_dir / "server-fullchain.crt")
    assert ChainService().validate_order(server_dir / "ca-chain.crt")

    result = CertificateTestService().run(
        CertificateRole.SERVER,
        server_dir / "server.crt",
        test_mode="Complete Validation",
        ca=server_dir / "ca.crt",
        root_ca=server_dir / "root-ca.crt",
        chain=server_dir / "ca-chain.crt",
        fullchain=server_dir / "server-fullchain.crt",
        key=server_dir / "server.key",
        csr=server_dir / "server.csr",
    )
    expected_passes = {
        "Issuing CA type detected",
        "Verification against issuing Intermediate CA",
        "Complete chain verification to Root CA",
        "CA-chain order",
        "Server full-chain order",
        "Certificate/key match",
        "CSR/key match",
    }
    statuses = {test.name: test.status for test in result.tests}
    assert all(statuses[name] == TestStatus.PASS for name in expected_passes)
    assert not [test for test in result.tests if test.status == TestStatus.FAIL]
    assert secret not in InspectionReportService.technical(result)

    wrong_selection = CertificateTestService().run(
        CertificateRole.SERVER,
        server_dir / "server.crt",
        test_mode="Complete Validation",
        ca=server_dir / "ca.crt",
        root_ca=server_dir / "root-ca.crt",
        chain=server_dir / "ca-chain.crt",
        hierarchy_selection="Direct Root CA Profile",
        manifest_issuing_ca_type="intermediate",
    )
    hierarchy_test = next(
        test for test in wrong_selection.tests if test.name == "Issuing CA type detected"
    )
    assert hierarchy_test.status == TestStatus.FAIL
    assert hierarchy_test.explanation == "Selected issuing hierarchy does not match the certificate issuer."

    client_dir = tmp_path / "client"
    client = ClientProfile(
        "device", "device-1", Subject("device-1"), intermediate / "intermediate-ca.crt",
        intermediate / "intermediate-ca.key", client_dir, key_size=2048,
        issuing_ca_type="intermediate", root_ca_certificate=root / "root-ca.crt",
        ca_chain=intermediate / "ca-chain.crt",
    )
    ClientCertificateService().create(client, secret)
    assert ValidationService().verify_chain(client_dir / "client.crt", client_dir / "root-ca.crt", client_dir / "ca.crt", "sslclient")[0]
    manifest = json.loads((client_dir / "manifest.json").read_text())
    assert manifest["issuing_ca_type"] == "intermediate"
    assert manifest["chain_files"] == ["ca-chain.crt"]
    client_result = CertificateTestService().run(
        CertificateRole.CLIENT,
        client_dir / "client.crt",
        test_mode="Complete Validation",
        ca=client_dir / "ca.crt",
        root_ca=client_dir / "root-ca.crt",
        chain=client_dir / "ca-chain.crt",
        key=client_dir / "client.key",
        csr=client_dir / "client.csr",
        manifest_issuing_ca_type="intermediate",
    )
    assert next(
        test for test in client_result.tests if test.name == "Issuing CA type detected"
    ).status == TestStatus.PASS
    assert next(
        test
        for test in client_result.tests
        if test.name == "Complete chain verification to Root CA"
    ).status == TestStatus.PASS


def test_intermediate_server_reports_missing_or_unrelated_root(hierarchy, tmp_path):
    root, intermediate, secret = hierarchy
    server_dir = tmp_path / "server-root-errors"
    ServerCertificateService().create(
        ServerProfile(
            "broker", Subject("broker.example"), intermediate / "intermediate-ca.crt",
            intermediate / "intermediate-ca.key", server_dir, ["broker.example"], [],
            key_size=2048, issuing_ca_type="intermediate",
            root_ca_certificate=root / "root-ca.crt",
            ca_chain=intermediate / "ca-chain.crt",
        ),
        secret,
    )
    service = CertificateTestService()
    missing = service.run(
        CertificateRole.SERVER,
        server_dir / "server.crt",
        test_mode="Complete Validation",
        ca=server_dir / "ca.crt",
    )
    missing_test = next(
        test for test in missing.tests if test.name == "Complete chain verification to Root CA"
    )
    assert missing_test.status == TestStatus.FAIL
    assert missing_test.explanation == "Root CA certificate not selected."
    assert missing_test.corrective_action == "Select the Root CA certificate that issued the Intermediate CA."

    unrelated = tmp_path / "unrelated-root"
    CAService().create(
        CAProfile("Unrelated Root", Subject("Unrelated Root"), unrelated, key_size=2048),
        secret,
    )
    wrong = service.run(
        CertificateRole.SERVER,
        server_dir / "server.crt",
        test_mode="Complete Validation",
        ca=server_dir / "ca.crt",
        root_ca=unrelated / "root-ca.crt",
        chain=server_dir / "ca-chain.crt",
    )
    assert next(
        test for test in wrong.tests if test.name == "Complete chain verification to Root CA"
    ).status == TestStatus.FAIL

    other_intermediate = tmp_path / "other-intermediate"
    CAService().create_intermediate(
        CAProfile(
            "Other Intermediate",
            Subject("Other Intermediate"),
            other_intermediate,
            validity_days=365,
            key_size=2048,
            ca_type=INTERMEDIATE_CA,
            signing_ca_certificate=root / "root-ca.crt",
            signing_ca_private_key=root / "root-ca.key",
            root_ca_certificate=root / "root-ca.crt",
        ),
        secret,
        secret,
    )
    wrong_issuer = service.run(
        CertificateRole.SERVER,
        server_dir / "server.crt",
        test_mode="Complete Validation",
        ca=other_intermediate / "intermediate-ca.crt",
        root_ca=root / "root-ca.crt",
    )
    assert next(
        test
        for test in wrong_issuer.tests
        if test.name == "Complete chain verification to Root CA"
    ).status == TestStatus.FAIL


def test_hierarchical_rmqtt_export_uses_trust_bundle(hierarchy, tmp_path, monkeypatch):
    root, intermediate, secret = hierarchy
    server_dir = tmp_path / "server"
    ServerCertificateService().create(
        ServerProfile(
            "broker", Subject("broker.example"), intermediate / "intermediate-ca.crt",
            intermediate / "intermediate-ca.key", server_dir, ["broker.example"], [],
            key_size=2048, issuing_ca_type="intermediate", root_ca_certificate=root / "root-ca.crt",
        ),
        secret,
    )
    monkeypatch.setattr("rmqtt_tls_manager.services.rmqtt_export_service.HistoryService", lambda: type("H", (), {"add": lambda *_: None})())
    service = RMQTTExportService()
    readiness = service.check_directory(server_dir)
    assert readiness.ready, readiness.structured_text()
    assert readiness.hierarchy_type == "intermediate"
    assert readiness.hierarchy_text == "Root CA → Intermediate CA → Server Certificate"
    assert readiness.checks["issuing_ca_verification"]
    assert readiness.checks["complete_chain_valid"]
    assert readiness.checks["ca_chain_order_valid"]
    assert readiness.checks["server_fullchain_order_valid"]
    bundle = service.export(server_dir, tmp_path / "exports", "broker", "MQTTS", include_fullchain=True)
    assert {p.name for p in bundle.iterdir()} == {
        "ca.crt", "root-ca.crt", "ca-chain.crt", "server.crt",
        "server-fullchain.crt", "server.key", "certificate-details.txt",
        "manifest.json", "README.txt",
    }
    assert len(certificate_blocks(bundle / "ca.crt")) == 1
    assert len(certificate_blocks(bundle / "ca-chain.crt")) == 2
    assert len(certificate_blocks(bundle / "server-fullchain.crt")) == 2
    assert not any((bundle / name).exists() for name in ("root-ca.key", "intermediate-ca.key", "ca.key", "server.csr"))
    readme = (bundle / "README.txt").read_text()
    assert "CA certificate field: ca-chain.crt" in readme
    assert "Server certificate field: server-fullchain.crt" in readme
    assert secret not in readme
    (server_dir / "root-ca.key").write_text("forbidden-marker")
    assert not service.check_directory(server_dir).ready
