import logging
import sys
from pathlib import Path
from PySide6.QtCore import QCoreApplication
from PySide6.QtGui import QGuiApplication, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox
from .constants import APP_ID, APP_NAME, ORG_NAME
from .logging_config import configure_logging
from .security.authentication import AuthenticationService
from .security.vault import VaultError, activate_vault, close_active_vault
from .settings import ensure_workspace
from .settings import application_settings
from .ui.dialogs.authentication_dialog import AuthenticationDialog
from .ui.main_window import MainWindow
from .ui.theme import apply_theme


def create_application(argv=None):
    app = QApplication.instance() or QApplication(argv or sys.argv)
    QCoreApplication.setApplicationName(APP_NAME)
    QCoreApplication.setOrganizationName(ORG_NAME)
    QCoreApplication.setOrganizationDomain("rmqtt.local")
    QGuiApplication.setDesktopFileName(APP_ID)
    icon = Path(__file__).parent / "resources" / "images" / "app-icon.png"
    if icon.is_file():
        app.setWindowIcon(QIcon(str(icon)))
    return app


def show_recovery_key_notice(parent: MainWindow, recovery_key: str) -> None:
    """Show first-run recovery material over the opened, inactive application."""
    message = QMessageBox(parent)
    message.setIcon(QMessageBox.Icon.Information)
    message.setWindowTitle("Save your personal recovery key")
    message.setText("Your secure certificate workspace is ready.")
    message.setInformativeText(
        "Store this recovery key securely outside the application. It can reset "
        "the master password if you forget it. Anyone with this key can recover "
        "the vault.\n\n"
        f"{recovery_key}\n\n"
        "You can rotate the recovery key later from Settings."
    )
    message.setStandardButtons(QMessageBox.StandardButton.Ok)
    message.button(QMessageBox.StandardButton.Ok).setText("I Have Saved the Key")
    message.setModal(True)
    message.exec()


def main() -> int:
    configure_logging()
    logging.getLogger(__name__).info("Application startup")
    app = create_application()
    apply_theme(app, str(application_settings().value("appearance/theme", "Dark")))
    authentication = AuthenticationDialog(AuthenticationService())
    if authentication.exec() != AuthenticationDialog.DialogCode.Accepted:
        return 1
    if authentication.vault_key is None:
        return 1
    try:
        activate_vault(authentication.vault_key, strict_migration=True)
    except (OSError, VaultError) as exc:
        QMessageBox.critical(
            None,
            "Encrypted vault unavailable",
            "The protected certificate vault could not be opened.\n\n"
            f"{exc}\n\nNo plaintext migration source was deleted.",
        )
        return 1
    ensure_workspace()
    app.aboutToQuit.connect(close_active_vault)
    window = MainWindow()
    window.show()
    app.processEvents()
    if authentication.recovery_key_to_show:
        show_recovery_key_notice(window, authentication.recovery_key_to_show)
    return app.exec()
