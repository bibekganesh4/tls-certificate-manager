from pathlib import Path

from PySide6.QtWidgets import QFileDialog, QLabel, QMessageBox, QPushButton

from ...services.backup_service import BackupService
from ...settings import configured_workspace_root
from .common import BasePage


class BackupRestorePage(BasePage):
    def __init__(self):
        super().__init__(
            "Backup & Restore",
            "Create portable encrypted backups for secure offline recovery or migration to another installation.",
        )
        self._created_backup: Path | None = None
        self.section(
            "Create encrypted backup",
            "The backup contains all managed certificate profiles. Use a dedicated passphrase that you can enter on the destination machine.",
            self.reset_backup,
            "backup inputs",
        )
        self.backup_passphrase = self.line(
            "Backup passphrase *", "backup_passphrase", password=True
        )
        self.backup_confirm = self.line(
            "Confirm backup passphrase *", "backup_confirm", password=True
        )
        self.add_password_visibility_toggle(self.backup_passphrase)
        self.add_password_visibility_toggle(self.backup_confirm)
        self.create_button = QPushButton("Create Encrypted Backup")
        self.create_button.setProperty("primary", True)
        self.create_button.clicked.connect(self.create_backup)
        self.download_button = QPushButton("Download Backup File")
        self.download_button.setEnabled(False)
        self.download_button.clicked.connect(self.download_backup)
        self.form.addRow(self.create_button, self.download_button)
        self.backup_result = QLabel("No backup created in this session.")
        self.backup_result.setWordWrap(True)
        self.form.addRow("Backup status", self.backup_result)

        self.new_form_card()
        self.section(
            "Import and restore encrypted backup",
            "Select a .rtb backup and enter its backup passphrase. Existing profiles are never overwritten.",
            self.reset_restore,
            "restore inputs",
        )
        self.restore_file = self.path(
            "Encrypted backup file *", "restore_backup_file", directory=False
        )
        self.restore_passphrase = self.line(
            "Backup passphrase *", "restore_passphrase", password=True
        )
        self.add_password_visibility_toggle(self.restore_passphrase)
        self.restore_button = QPushButton("Import and Restore Backup")
        self.restore_button.setProperty("primary", True)
        self.restore_button.clicked.connect(self.restore_backup)
        self.form.addRow(self.restore_button)

    def reset_backup(self) -> None:
        self.backup_passphrase.clear()
        self.backup_confirm.clear()
        self._created_backup = None
        self.download_button.setEnabled(False)
        self.backup_result.setText("No backup created in this session.")
        self.status.clear()

    def reset_restore(self) -> None:
        self.restore_file.clear()
        self.restore_passphrase.clear()
        self.status.clear()

    def create_backup(self) -> None:
        password = self.backup_passphrase.text()
        if not password:
            self.status.setText("Backup passphrase cannot be blank.")
            return
        if password != self.backup_confirm.text():
            self.status.setText("Backup passphrases do not match.")
            return
        self.run_worker(
            self.create_button,
            BackupService().create,
            configured_workspace_root(),
            password,
            success=self._backup_created,
            failure=self._operation_failed,
        )

    def _backup_created(self, path: Path) -> None:
        self._created_backup = Path(path)
        self.backup_passphrase.clear()
        self.backup_confirm.clear()
        self.download_button.setEnabled(True)
        self.backup_result.setText(
            f"Encrypted backup created successfully: {self._created_backup.name}"
        )
        self.status.setText("Backup is encrypted and ready to download.")

    def download_backup(self) -> None:
        if not self._created_backup or not self._created_backup.is_file():
            self.status.setText("Create an encrypted backup before downloading.")
            return
        destination = QFileDialog.getExistingDirectory(
            self, "Choose backup download destination", str(Path.home() / "Downloads")
        )
        if not destination:
            return
        try:
            path = BackupService().download(self._created_backup, Path(destination))
        except Exception as exc:
            self.status.setText(f"Backup download failed: {exc}")
            return
        self.status.setText(f"Encrypted backup downloaded successfully: {path}")

    def restore_backup(self) -> None:
        raw = self.restore_file.text().strip()
        password = self.restore_passphrase.text()
        if not raw:
            self.status.setText("Select an encrypted backup file.")
            return
        if not password:
            self.status.setText("Backup passphrase cannot be blank.")
            return
        answer = QMessageBox.warning(
            self,
            "Restore encrypted backup?",
            "Verified profiles will be added to this installation. Existing profiles "
            "will not be overwritten.\n\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.run_worker(
            self.restore_button,
            BackupService().restore,
            Path(raw),
            password,
            configured_workspace_root(),
            success=self._restore_complete,
            failure=self._operation_failed,
        )

    def _restore_complete(self, restored: list[Path]) -> None:
        self.restore_passphrase.clear()
        self.status.setText(
            f"Restore completed successfully. Added {len(restored)} profile(s). "
            "Refresh Certificate Library to view them."
        )

    def _operation_failed(self, message: str, _category: str) -> None:
        self.backup_passphrase.clear()
        self.backup_confirm.clear()
        self.restore_passphrase.clear()
        self.status.setText(f"Encrypted backup operation failed: {message}")
