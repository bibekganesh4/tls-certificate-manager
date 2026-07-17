import json

from rmqtt_tls_manager.services.history_service import HistoryEntry, HistoryService
from rmqtt_tls_manager.services.library_service import LibraryService, resolve_root_ca_files


def test_library_creates_organised_structure_and_discovers_profiles(tmp_path):
    root = tmp_path / "TLS"
    service = LibraryService(root, HistoryService(tmp_path / "history.json"))
    directories = service.ensure_structure()
    assert set(directories) == {"ca", "server", "client", "exports", "bundle_exports"}
    assert all(path.is_dir() for path in directories.values())
    profile = directories["server"] / "broker-one"
    profile.mkdir()
    (profile / "manifest.json").write_text(
        json.dumps({"schema_version": 2, "profile_type": "server", "profile_name": "broker-one"})
    )
    (profile / "server.crt").write_text("public")
    (profile / "server.key").write_text("private")
    discovered = service.discover()
    assert len(discovered) == 1
    assert discovered[0].category == "Server Certificates"
    assert {path.name for path in discovered[0].files} == {
        "manifest.json",
        "server.crt",
        "server.key",
    }


def test_library_ignores_symlinked_manifest(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "manifest.json").write_text("{}")
    root.mkdir()
    (root / "linked").symlink_to(outside, target_is_directory=True)
    service = LibraryService(root, HistoryService(tmp_path / "history.json"))
    assert service.discover() == []


def test_library_inventory_does_not_depend_on_history_outputs(tmp_path):
    root = tmp_path / "managed"
    root.mkdir()
    outside = tmp_path / "outside-profile"
    outside.mkdir()
    (outside / "manifest.json").write_text(
        json.dumps({"profile_type": "server", "profile_name": "outside"})
    )
    history = HistoryService(tmp_path / "history.json")
    history.add(HistoryEntry("server", "outside", "now", True, str(outside)))

    assert LibraryService(root, history).discover() == []


def test_root_profile_resolution_prefers_canonical_and_supports_legacy(tmp_path):
    profile = tmp_path / "root"
    profile.mkdir()
    (profile / "ca.crt").write_text("legacy certificate")
    (profile / "ca.key").write_text("legacy key")
    assert resolve_root_ca_files(profile) == (profile / "ca.crt", profile / "ca.key")
    (profile / "root-ca.crt").write_text("canonical certificate")
    (profile / "root-ca.key").write_text("canonical key")
    assert resolve_root_ca_files(profile) == (profile / "root-ca.crt", profile / "root-ca.key")


def test_library_separates_root_and_intermediate_profiles(tmp_path):
    root = tmp_path / "managed"
    for name, ca_type in (("root", "root"), ("issuing", "intermediate")):
        profile = root / name
        profile.mkdir(parents=True)
        (profile / "manifest.json").write_text(json.dumps({
            "profile_type": "certificate_authority", "profile_name": name, "ca_type": ca_type,
        }))
    profiles = LibraryService(root, HistoryService(tmp_path / "history.json")).discover()
    assert {profile.name: profile.subcategory for profile in profiles} == {
        "root": "Root CA Profiles", "issuing": "Intermediate CA Profiles",
    }
