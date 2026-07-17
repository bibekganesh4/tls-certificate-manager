import json

import pytest

from rmqtt_tls_manager.services.profile_download_service import ProfileDownloadService


def create_profile(root, category, name, private_name="server.key"):
    profile = root / category / name
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_text(
        json.dumps({"profile_name": name, "profile_type": "server"})
    )
    (profile / "server.crt").write_text("certificate")
    (profile / private_name).write_text("private")
    return profile


def test_downloads_multiple_complete_profiles_with_secure_permissions(tmp_path):
    root = tmp_path / "managed"
    first = create_profile(root, "server-certificates", "broker-one")
    second = create_profile(root, "client-certificates", "client-one", "client.key")
    destination = tmp_path / "downloads"

    downloaded = ProfileDownloadService().download(
        [first, second], destination, root
    )

    assert [path.name for path in downloaded] == ["broker-one", "client-one"]
    assert (destination / "broker-one/server.crt").read_text() == "certificate"
    assert (destination / "broker-one/server.key").stat().st_mode & 0o777 == 0o600
    assert (destination / "client-one/client.key").stat().st_mode & 0o777 == 0o600
    assert (destination / "broker-one/manifest.json").stat().st_mode & 0o777 == 0o644


def test_download_rejects_existing_destination_without_overwrite(tmp_path):
    root = tmp_path / "managed"
    profile = create_profile(root, "server-certificates", "broker")
    destination = tmp_path / "downloads"
    (destination / "broker").mkdir(parents=True)
    with pytest.raises(FileExistsError, match="overwrite"):
        ProfileDownloadService().download([profile], destination, root)


def test_download_rejects_profile_outside_managed_workspace(tmp_path):
    root = tmp_path / "managed"
    root.mkdir()
    outside = create_profile(tmp_path / "outside", "server-certificates", "broker")
    with pytest.raises(Exception, match="outside"):
        ProfileDownloadService().download([outside], tmp_path / "downloads", root)


def test_download_rejects_symlinks(tmp_path):
    root = tmp_path / "managed"
    profile = create_profile(root, "server-certificates", "broker")
    (profile / "unsafe").symlink_to(profile / "server.crt")
    with pytest.raises(Exception, match="symbolic"):
        ProfileDownloadService().download([profile], tmp_path / "downloads", root)
