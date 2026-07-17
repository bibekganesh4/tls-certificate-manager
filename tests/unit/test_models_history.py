import json
from datetime import datetime, timezone, timedelta
from rmqtt_tls_manager.models.certificate import CertificateInfo
from rmqtt_tls_manager.models.manifest import Manifest
from rmqtt_tls_manager.services.history_service import HistoryEntry, HistoryService


def test_manifest_has_no_secrets():
    text = Manifest(
        profile_type="server", profile_name="x", files={"certificate": "server.crt"}
    ).to_json()
    data = json.loads(text)
    assert data["schema_version"] == 2 and "password" not in text


def test_expiry_calculation():
    future = datetime.now(timezone.utc) + timedelta(days=10)
    info = CertificateInfo(not_after=future.strftime("%b %d %H:%M:%S %Y GMT"))
    assert 8 <= info.remaining_days() <= 10


def test_history_atomic_write(tmp_path):
    svc = HistoryService(tmp_path / "history.json")
    svc.add(HistoryEntry("server", "demo", "now", True))
    assert svc.load()[0]["profile_name"] == "demo"
    assert not list(tmp_path.glob("*.tmp"))
    svc.clear()
    assert svc.load() == []


def test_history_records_generated_client_file_names_without_secrets(tmp_path):
    svc = HistoryService(tmp_path / "history.json")
    files = ["ca.crt", "client.crt", "client.key", "client.csr", "client.p12", "manifest.json"]
    svc.add(HistoryEntry("client", "device", "now", True, generated_files=files))
    row = svc.load()[0]
    assert row["generated_files"] == files
    assert "passphrase" not in json.dumps(row).lower()
