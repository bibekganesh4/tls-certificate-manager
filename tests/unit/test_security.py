from pathlib import Path
import pytest
from rmqtt_tls_manager.security.redaction import redact_command, redact_text
from rmqtt_tls_manager.security.secure_paths import (
    atomic_write,
    managed_profile_directory,
    profile_directory_slug,
    safe_name,
    validate_output_path,
)
from rmqtt_tls_manager.exceptions import UnsafePathError
from rmqtt_tls_manager.services.input_validation import validate_dns, validate_ip, validate_subject
from rmqtt_tls_manager.models.profiles import Subject


@pytest.mark.parametrize("name", ["mqtt.example.com", "localhost", "*.example.com"])
def test_valid_dns(name):
    assert validate_dns(name)


@pytest.mark.parametrize("name", ["bad name", "-bad.test", "foo..bar"])
def test_invalid_dns(name):
    assert not validate_dns(name)


def test_ip_validation():
    assert validate_ip("127.0.0.1") and validate_ip("2001:db8::1") and not validate_ip("999.1.1.1")


def test_subject_validation():
    validate_subject(Subject("broker", "Org", country="NP"))
    with pytest.raises(ValueError):
        validate_subject(Subject("", country="NPL"))


def test_safe_name():
    assert safe_name("../../bad client !") == "bad-client"


@pytest.mark.parametrize(
    ("common_name", "slug"),
    [
        ("RMQTT Commercial Root CA 2026", "rmqtt-commercial-root-ca-2026"),
        ("  Test   Root / CA  ", "test-root-ca"),
        ("Café Root — नेपाल", "café-root-नेपाल"),
        ("Test---Root___CA", "test-root-ca"),
    ],
)
def test_profile_directory_slug(common_name, slug):
    assert profile_directory_slug(common_name) == slug


@pytest.mark.parametrize("common_name", ["", "...", "../escape", "/absolute", "C:\\absolute"])
def test_profile_directory_slug_rejects_unsafe_values(common_name):
    with pytest.raises(UnsafePathError):
        profile_directory_slug(common_name)


def test_managed_profile_directory_stays_inside_category(tmp_path):
    destination = managed_profile_directory(
        tmp_path / "TLS", "certificate-authorities", "Internal Root CA"
    )
    assert destination == tmp_path / "TLS" / "certificate-authorities" / "internal-root-ca"
    destination.relative_to(tmp_path / "TLS" / "certificate-authorities")


def test_traversal():
    with pytest.raises(UnsafePathError):
        validate_output_path(Path("safe/../bad"))


def test_atomic_permissions(tmp_path):
    p = tmp_path / "x"
    atomic_write(p, "ok", 0o600)
    assert p.read_text() == "ok" and (p.stat().st_mode & 0o777) == 0o600


def test_redaction():
    assert "hunter2" not in " ".join(redact_command(["openssl", "-passin", "hunter2"]))
    assert "secret" not in redact_text("password=secret").lower().split("=")[-1]
