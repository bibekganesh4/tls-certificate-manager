from pathlib import Path


PROJECT_ROOT = Path(__file__).parents[2]


def test_desktop_launcher_matches_running_application_identity():
    desktop_file = (
        PROJECT_ROOT / "packaging" / "rmqtt-tls-manager.desktop"
    ).read_text(encoding="utf-8")

    assert "Icon=rmqtt-tls-manager\n" in desktop_file
    assert "StartupWMClass=rmqtt-tls-manager\n" in desktop_file


def test_linux_installer_contains_scalable_and_raster_icons():
    assert (
        PROJECT_ROOT / "packaging" / "icons" / "rmqtt-tls-manager.png"
    ).is_file()
    assert (
        PROJECT_ROOT / "packaging" / "icons" / "rmqtt-tls-manager-256.png"
    ).is_file()
