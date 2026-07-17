from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
)

from .common import BasePage
from ...settings import application_settings, configured_workspace_root, ensure_workspace
from ...security.authentication import AuthenticationService, RECOVERY_QUESTIONS
from ...security.secure_paths import atomic_write
from ...security.vault import active_vault_key
from ..theme import THEMES


class SettingsPage(BasePage):
    theme_changed = Signal(str)

    def __init__(self):
        super().__init__(
            "Settings",
            "Configure appearance and non-sensitive defaults. Secrets are never saved in settings.",
        )
        self.settings = application_settings()
        self.section(
            "Application preferences",
            "Configure appearance, managed output defaults, and non-sensitive behavior.",
            self.reset,
            "application preferences",
        )

        self.theme = QComboBox()
        self.theme.setObjectName("setting_theme")
        self.theme.addItems(THEMES)
        self.theme.setCurrentText(str(self.settings.value("appearance/theme", "Dark")))
        self.theme.currentTextChanged.connect(self.preview_theme)
        self.form.addRow("Appearance", self.theme)

        self.output = QLabel(str(configured_workspace_root()))
        self.output.setObjectName("setting_output")
        self.output.setWordWrap(True)
        self.output.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.form.addRow("Protected managed workspace", self.output)
        storage_note = QLabel(
            "New managed certificates use this fixed private application directory. "
            "It cannot be changed in Settings. Linux permissions restrict other accounts, "
            "but the signed-in operating-system account retains ultimate filesystem access."
        )
        storage_note.setWordWrap(True)
        storage_note.setObjectName("warningPanel")
        self.form.addRow("", storage_note)
        self.confirm = QCheckBox("Confirm before overwrite")
        self.confirm.setChecked(self.settings.value("confirm_overwrite", True, type=bool))
        self.form.addRow(self.confirm)
        self.open_dir = QCheckBox("Automatically open export directory")
        self.open_dir.setChecked(self.settings.value("open_export_directory", False, type=bool))
        self.form.addRow(self.open_dir)
        self.advanced = QCheckBox("Show advanced OpenSSL details")
        self.advanced.setChecked(self.settings.value("show_advanced", False, type=bool))
        self.form.addRow(self.advanced)
        self.threshold = self.line("Expiry thresholds (days)", "setting_expiry_thresholds")
        self.threshold.setText(self.settings.value("expiry_thresholds", "90,60,30,14,7"))

        self.prefer_intermediate = QCheckBox("Prefer Intermediate CA for leaf signing")
        self.prefer_intermediate.setChecked(self.settings.value("commercial/prefer_intermediate", True, type=bool))
        self.form.addRow(self.prefer_intermediate)
        self.warn_root_signing = QCheckBox("Warn on direct Root CA leaf signing")
        self.warn_root_signing.setChecked(self.settings.value("commercial/warn_root_signing", True, type=bool))
        self.form.addRow(self.warn_root_signing)

        save = QPushButton("Save Settings")
        save.setProperty("primary", True)
        save.clicked.connect(self.save)
        self.root.insertWidget(self.root.count() - 3, save)

        self.new_form_card()
        self.section(
            "Password recovery",
            "Rotate the personal recovery key or configure five optional security questions.",
        )
        self.rotate_recovery = QPushButton("Generate New Recovery Key")
        self.rotate_recovery.clicked.connect(self.rotate_recovery_key)
        self.form.addRow(self.rotate_recovery)
        self.question_selectors = []
        self.question_answers = []
        configured = AuthenticationService().security_questions()
        for index in range(5):
            selector = QComboBox()
            selector.addItems(RECOVERY_QUESTIONS)
            if index < len(configured):
                selector.setCurrentText(configured[index])
            answer = QLineEdit()
            answer.setEchoMode(QLineEdit.EchoMode.Password)
            self.question_selectors.append(selector)
            self.question_answers.append(answer)
            self.form.addRow(f"Security question {index + 1}", selector)
            self.form.addRow("Answer", answer)
        save_questions = QPushButton("Save Security Questions")
        save_questions.clicked.connect(self.save_security_questions)
        self.form.addRow(save_questions)

        self.new_form_card()
        self.section(
            "Change master password",
            "Verify the current master password, then set a new password without changing the encrypted certificate vault.",
            self.reset_password_change,
            "password change",
        )
        self.current_password = self.line(
            "Current master password *",
            "setting_current_password",
            password=True,
            placeholder="Enter the current master password",
        )
        self.new_password = self.line(
            "New master password *",
            "setting_new_password",
            password=True,
            placeholder="At least 10 characters",
        )
        self.confirm_new_password = self.line(
            "Confirm new master password *",
            "setting_confirm_new_password",
            password=True,
            placeholder="Re-enter the new master password",
        )
        for field in (
            self.current_password,
            self.new_password,
            self.confirm_new_password,
        ):
            self.add_password_visibility_toggle(field, "password")
            field.textChanged.connect(self._validate_password_change)
        self.change_password_button = QPushButton("Change Master Password")
        self.change_password_button.setObjectName("changeMasterPasswordButton")
        self.change_password_button.setProperty("primary", True)
        self.change_password_button.setEnabled(False)
        self.change_password_button.clicked.connect(self.change_master_password)
        self.form.addRow(self.change_password_button)
        self.password_change_result = QLabel()
        self.password_change_result.setObjectName("actionMessage")
        self.password_change_result.setWordWrap(True)
        self.password_change_result.hide()
        self.form.addRow(self.password_change_result)

    def preview_theme(self, name: str) -> None:
        self.settings.setValue("appearance/theme", name)
        self.theme_changed.emit(name)

    def save(self):
        try:
            root = ensure_workspace()
        except (OSError, ValueError) as exc:
            self.status.setText(f"Could not secure the managed workspace: {exc}")
            return
        self.settings.setValue("appearance/theme", self.theme.currentText())
        self.settings.remove("output_base")
        self.settings.remove("output")
        self.settings.setValue("confirm_overwrite", self.confirm.isChecked())
        self.settings.setValue("open_export_directory", self.open_dir.isChecked())
        self.settings.setValue("show_advanced", self.advanced.isChecked())
        self.settings.setValue("expiry_thresholds", self.threshold.text())
        self.settings.setValue("commercial/prefer_intermediate", self.prefer_intermediate.isChecked())
        self.settings.setValue("commercial/warn_root_signing", self.warn_root_signing.isChecked())
        self.settings.sync()
        self.status.setText(f"Settings saved. Protected managed workspace: {root}")

    def reset(self):
        self.settings.clear()
        self.theme.setCurrentText("Dark")
        self.output.setText(str(configured_workspace_root()))
        self.confirm.setChecked(True)
        self.open_dir.setChecked(False)
        self.advanced.setChecked(False)
        self.threshold.setText("90,60,30,14,7")
        self.prefer_intermediate.setChecked(True)
        self.warn_root_signing.setChecked(True)
        self.settings.sync()
        ensure_workspace()
        self.theme_changed.emit("Dark")
        self.status.clear()

    def rotate_recovery_key(self) -> None:
        answer = QMessageBox.warning(
            self,
            "Rotate personal recovery key?",
            "The current recovery key will stop working immediately. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            key = AuthenticationService().rotate_recovery_key(active_vault_key())
        except (OSError, ValueError) as exc:
            self.status.setText(f"Could not rotate recovery key: {exc}")
            return
        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Save personal recovery key",
            str(Path.home() / "Documents" / "rmqtt-tls-manager-recovery-key.txt"),
            "Text files (*.txt)",
        )
        if filename:
            atomic_write(
                Path(filename),
                "TLS Certificate Manager personal recovery key\n\n"
                + key
                + "\n",
                0o600,
            )
        QMessageBox.information(
            self,
            "New recovery key",
            "Store this key securely. The previous recovery key is now invalid.\n\n" + key,
        )
        self.status.setText("Personal recovery key rotated successfully.")

    def save_security_questions(self) -> None:
        pairs = [
            (selector.currentText(), answer.text())
            for selector, answer in zip(
                self.question_selectors, self.question_answers, strict=True
            )
        ]
        try:
            AuthenticationService().configure_security_questions(
                active_vault_key(), pairs
            )
        except (OSError, ValueError) as exc:
            self.status.setText(f"Could not save security questions: {exc}")
            return
        for answer in self.question_answers:
            answer.clear()
        self.status.setText(
            "Five security questions saved. All five correct answers are required for recovery."
        )

    def _validate_password_change(self) -> None:
        new_password = self.new_password.text()
        confirmation = self.confirm_new_password.text()
        state = ""
        if confirmation:
            state = "match" if confirmation == new_password else "mismatch"
        self.confirm_new_password.setProperty("validationState", state)
        self.confirm_new_password.style().unpolish(self.confirm_new_password)
        self.confirm_new_password.style().polish(self.confirm_new_password)
        self.change_password_button.setEnabled(
            bool(
                self.current_password.text()
                and new_password
                and confirmation
                and new_password == confirmation
            )
        )

    def change_master_password(self) -> None:
        current = self.current_password.text()
        new = self.new_password.text()
        confirmation = self.confirm_new_password.text()
        try:
            if not current:
                raise ValueError("Current master password cannot be blank")
            if not new:
                raise ValueError("New master password cannot be blank")
            if new != confirmation:
                raise ValueError("New master passwords do not match")
            changed_vault_key = AuthenticationService().change_password(current, new)
            if changed_vault_key != active_vault_key():
                raise ValueError("Password change could not verify the active vault")
        except (OSError, ValueError) as exc:
            self._show_password_change_result(str(exc), "error")
        else:
            self._show_password_change_result(
                "Master password changed successfully. Use the new password the next time you open the application.",
                "success",
            )
        finally:
            self.current_password.clear()
            self.new_password.clear()
            self.confirm_new_password.clear()
            self._validate_password_change()

    def _show_password_change_result(self, text: str, message_type: str) -> None:
        self.password_change_result.setProperty("messageType", message_type)
        self.password_change_result.setText(text)
        self.password_change_result.show()
        self.password_change_result.style().unpolish(self.password_change_result)
        self.password_change_result.style().polish(self.password_change_result)

    def reset_password_change(self) -> None:
        self.current_password.clear()
        self.new_password.clear()
        self.confirm_new_password.clear()
        self.password_change_result.clear()
        self.password_change_result.hide()
        self._validate_password_change()
