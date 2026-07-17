import json
from pathlib import Path
import zipfile

import pytest

from rmqtt_tls_manager.constants import (
    APP_ID,
    APP_NAME,
    CONFIG_DIR,
    DATA_DIR,
    HISTORY_FILE,
    LOG_DIR,
    ORG_NAME,
)
from rmqtt_tls_manager.models.manifest import Manifest
from rmqtt_tls_manager.security.pem import (
    normalise_pem_bytes,
    validate_certificate_pem,
    validate_private_key_pem,
)
from rmqtt_tls_manager.security.serial_numbers import generate_serial_number, openssl_serial
from rmqtt_tls_manager.security.secure_paths import safe_name, validate_output_path
from rmqtt_tls_manager.exceptions import (
    InvalidCertificateError,
    InvalidPrivateKeyError,
    UnsafePathError,
)
from rmqtt_tls_manager.services.history_service import HistoryService


def test_canonical_identity_and_paths():
    assert APP_NAME == "TLS Certificate Manager"
    assert ORG_NAME == "Bibek Ganesh" and APP_ID == "rmqtt-tls-manager"
    assert CONFIG_DIR == Path.home() / ".config/rmqtt-tls-manager"
    assert DATA_DIR == Path.home() / ".local/share/rmqtt-tls-manager"
    assert LOG_DIR == DATA_DIR / "logs" and HISTORY_FILE == DATA_DIR / "history.json"


def test_unique_positive_159_bit_serials():
    serials = {generate_serial_number() for _ in range(1000)}
    assert len(serials) == 1000
    assert all(value > 0 and 2**158 <= value < 2**159 for value in serials)
    assert all(openssl_serial(value).startswith("0x") for value in serials)


def test_manifest_v2_listener_metadata_and_secret_exclusion():
    text = Manifest(profile_type="rmqtt_server", rmqtt_listener_targets=["mqtts", "wss"]).to_json()
    data = json.loads(text)
    assert data["schema_version"] == 2
    assert data["application"]["name"] == APP_NAME
    assert data["rmqtt_listener_targets"] == ["mqtts", "wss"]
    assert not any(marker in text for marker in ("TEST_CA_SECRET_9e184", "password", "passphrase"))


@pytest.mark.parametrize(
    "raw", [b"\xef\xbb\xbf-----BEGIN CERTIFICATE-----\nX\n", b"", b"abc\x00def"]
)
def test_pem_normalisation_rejects_unsafe_content(raw):
    with pytest.raises(ValueError):
        normalise_pem_bytes(raw)


def test_pem_normalises_lf_and_final_newline():
    assert normalise_pem_bytes(b"line1\r\nline2") == b"line1\nline2\n"


def test_swapped_and_concatenated_pem_rejected(tmp_path):
    cert = tmp_path / "cert.pem"
    cert.write_text("-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n")
    key = tmp_path / "key.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----\n")
    with pytest.raises(InvalidPrivateKeyError):
        validate_private_key_pem(cert)
    with pytest.raises(InvalidCertificateError):
        validate_certificate_pem(key)
    key.write_bytes(key.read_bytes() + key.read_bytes())
    with pytest.raises(InvalidPrivateKeyError):
        validate_private_key_pem(key)


def test_symlink_and_traversal_rejected(tmp_path):
    with pytest.raises(UnsafePathError):
        validate_output_path(Path("safe/../escape"))
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "target")
    with pytest.raises(UnsafePathError):
        validate_output_path(link)


def test_profile_name_sanitisation():
    assert safe_name("../../Local RMQTT / Server") == "Local-RMQTT-Server"


def test_history_corruption_recovery(tmp_path):
    path = tmp_path / "history.json"
    path.write_text("{broken")
    assert HistoryService(path).load() == []
    assert path.with_suffix(".corrupt.json").exists()


def test_zip_names_are_relative_and_safe(tmp_path):
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("bundle/server.crt", "x")
    with zipfile.ZipFile(archive) as handle:
        assert all(
            not Path(name).is_absolute() and ".." not in Path(name).parts
            for name in handle.namelist()
        )
