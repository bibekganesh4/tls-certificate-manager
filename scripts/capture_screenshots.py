"""Capture deterministic documentation screenshots for every application pane."""

# ruff: noqa: E402 -- Qt/XDG environment must be isolated before importing the app.

import atexit
import os
import shutil
import tempfile
from pathlib import Path
from tempfile import TemporaryDirectory

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
_SCREENSHOT_HOME = Path(tempfile.mkdtemp(prefix="tls-docs-home-"))
atexit.register(shutil.rmtree, _SCREENSHOT_HOME, ignore_errors=True)
os.environ["HOME"] = str(_SCREENSHOT_HOME)
os.environ["XDG_CONFIG_HOME"] = str(_SCREENSHOT_HOME / ".config")
os.environ["XDG_DATA_HOME"] = str(_SCREENSHOT_HOME / ".local/share")

from rmqtt_tls_manager.application import create_application
from rmqtt_tls_manager.security.authentication import AuthenticationService
from rmqtt_tls_manager.ui.dialogs.authentication_dialog import AuthenticationDialog
from rmqtt_tls_manager.ui.main_window import MainWindow
from rmqtt_tls_manager.ui.theme import apply_theme
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QScrollArea


PANE_FILENAMES = [
    "01-overview.png",
    "02-certificate-authority.png",
    "03-server-certificate.png",
    "04-client-certificate.png",
    "05-certificate-inspector.png",
    "06-certificate-library.png",
    "07-rmqtt-tls-pane-export.png",
    "08-export-bundles.png",
    "09-history.png",
    "10-settings.png",
    "11-backup-restore.png",
    "12-about.png",
]


def main() -> int:
    project = Path(__file__).resolve().parents[1]
    destination = project / "docs" / "screenshots"
    destination.mkdir(parents=True, exist_ok=True)
    app = create_application([])
    apply_theme(app, "Dark")

    # Capture a clean first-run authentication screen without using or changing
    # the real user's authentication record.
    with TemporaryDirectory(prefix=".screenshot-auth-", dir=project) as temporary:
        authentication = AuthenticationDialog(
            AuthenticationService(Path(temporary) / "authentication.json")
        )
        authentication.resize(1180, 680)
        authentication.show()
        app.processEvents()
        QTest.qWait(80)
        login_output = destination / "00-authentication.png"
        if not authentication.grab().save(str(login_output), "PNG"):
            raise RuntimeError(f"Could not save screenshot: {login_output}")
        print(login_output)
        authentication.close()

    window = MainWindow()
    window.resize(1180, 800)
    window.set_theme("Dark")
    window.show()
    app.processEvents()
    if window.stack.count() != len(PANE_FILENAMES):
        raise RuntimeError("Screenshot filename list does not match pane count")
    for index, filename in enumerate(PANE_FILENAMES):
        window.select_page(index)
        app.processEvents()
        page = window.stack.currentWidget()
        scroll = page.findChild(QScrollArea, "pageScroll")
        if scroll is None or scroll.widget() is None:
            raise RuntimeError(f"Pane has no documentation scroll area: {filename}")
        content_height = scroll.widget().sizeHint().height()
        # Include the top bar, status bar, outer margins, and a small rendering allowance.
        capture_height = max(800, content_height + 115)
        window.resize(1180, capture_height)
        scroll.verticalScrollBar().setValue(0)
        window.repaint()
        app.processEvents()
        QTest.qWait(40)
        output = destination / filename
        if not window.grab().save(str(output), "PNG"):
            raise RuntimeError(f"Could not save screenshot: {output}")
        print(output)
        if index == 1:
            page.ca_type.setCurrentText("Intermediate Certificate Authority")
            app.processEvents()
            intermediate_height = scroll.widget().sizeHint().height()
            window.resize(1180, max(800, intermediate_height + 115))
            window.repaint()
            app.processEvents()
            QTest.qWait(40)
            intermediate_output = destination / "02a-intermediate-certificate-authority.png"
            if not window.grab().save(str(intermediate_output), "PNG"):
                raise RuntimeError(f"Could not save screenshot: {intermediate_output}")
            print(intermediate_output)
            page.ca_type.setCurrentText("Root Certificate Authority")
    window.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
