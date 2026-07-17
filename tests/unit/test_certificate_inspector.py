from datetime import datetime, timedelta, timezone

from rmqtt_tls_manager.models.inspection import (
    CertificateRole,
    CertificateSummary,
    CertificateTest,
    InspectionResult,
    TestStatus,
)
from rmqtt_tls_manager.services.certificate_test_service import CertificateTestService
from rmqtt_tls_manager.services.inspection_report_service import InspectionReportService


def summary(role=CertificateRole.CLIENT, size=3072):
    now = datetime.now(timezone.utc)
    return CertificateSummary(
        role,
        "device-1",
        "CN=device-1",
        "Test CA",
        "CN=Test CA",
        "01AB",
        now - timedelta(days=1),
        now + timedelta(days=30),
        29,
        True,
        False,
        False,
        "rsaEncryption",
        size,
        "sha256WithRSAEncryption",
        role == CertificateRole.CA,
        True,
        ("Digital Signature", "Key Encipherment"),
        ("TLS Web Client Authentication",),
        (),
        (),
        "AA:BB",
        "CC:DD",
        "11:22:33",
        False,
    )


def test_key_size_policy():
    service = CertificateTestService()
    assert service._key_policy("rsaEncryption", 3072).status == TestStatus.PASS
    assert service._key_policy("rsaEncryption", 2048).status == TestStatus.WARNING
    assert service._key_policy("rsaEncryption", 1024).status == TestStatus.FAIL
    assert service._key_policy("id-ecPublicKey", 256).status == TestStatus.FAIL


def test_reports_are_concise_redacted_and_dates_are_utc(tmp_path):
    result = InspectionResult(
        CertificateRole.CLIENT,
        summary(),
        [CertificateTest("Client purpose", TestStatus.PASS, "clientAuth present")],
        "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\npassword=TOPSECRET",
    )
    concise = InspectionReportService.concise(result)
    technical = InspectionReportService.technical(result)
    assert "RSA modulus" not in concise
    assert "UTC" in concise
    assert "11:22:33" in concise
    assert "does not configure or certify a target platform" in concise
    assert "BEGIN PRIVATE KEY" not in technical
    assert "TOPSECRET" not in technical
    assert "[REDACTED PRIVATE KEY]" in technical
    concise_path = tmp_path / "concise.txt"
    technical_path = tmp_path / "technical.txt"
    InspectionReportService.export(result, concise_path)
    InspectionReportService.export(result, technical_path, technical=True)
    assert "ADVANCED OPENSSL DETAILS" not in concise_path.read_text()
    assert "ADVANCED OPENSSL DETAILS" in technical_path.read_text()
    assert "TOPSECRET" not in technical_path.read_text()


def test_overall_ignores_not_run_but_honours_warning_and_failure():
    result = InspectionResult(
        CertificateRole.CLIENT,
        summary(),
        [CertificateTest("Optional", TestStatus.NOT_RUN, "not selected")],
    )
    assert result.overall_status == TestStatus.PASS
    result.tests.append(CertificateTest("Policy", TestStatus.WARNING, "2048-bit"))
    assert result.overall_status == TestStatus.WARNING
    result.tests.append(CertificateTest("Role", TestStatus.FAIL, "mismatch"))
    assert result.overall_status == TestStatus.FAIL
