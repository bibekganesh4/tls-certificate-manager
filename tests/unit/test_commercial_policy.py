import json

import pytest

from rmqtt_tls_manager.models.manifest import Manifest
from rmqtt_tls_manager.models.profiles import CAProfile, ClientProfile, ServerProfile, Subject
from rmqtt_tls_manager.services.chain_service import certificate_blocks


def test_commercial_profile_defaults(tmp_path):
    ca = CAProfile("root", Subject("root"), tmp_path / "root")
    server = ServerProfile("server", Subject("server"), tmp_path / "ca.crt", tmp_path / "ca.key", tmp_path / "server")
    client = ClientProfile("client", "id", Subject("client"), tmp_path / "ca.crt", tmp_path / "ca.key", tmp_path / "client")
    assert (ca.key_size, ca.validity_days) == (4096, 3650)
    assert (server.key_size, server.validity_days) == (3072, 180)
    assert (client.key_size, client.validity_days) == (3072, 180)


def test_hierarchy_manifest_fields_are_non_sensitive():
    text = Manifest(ca_type="intermediate", parent_ca_profile="root", path_length=0, policy_preset="commercial_recommended", certificate_chain=["intermediate-ca.crt", "root-ca.crt"]).to_json()
    data = json.loads(text)
    assert data["ca_type"] == "intermediate"
    assert data["path_length"] == 0
    assert "passphrase" not in text.lower() and "password" not in text.lower()


def test_duplicate_chain_rejected(tmp_path):
    chain = tmp_path / "chain.crt"
    block = b"-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n"
    chain.write_bytes(block + block)
    with pytest.raises(ValueError, match="duplicate"):
        certificate_blocks(chain)
