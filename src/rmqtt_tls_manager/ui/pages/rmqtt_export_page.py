from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
)

from ...constants import LISTENER_TARGETS
from ...settings import configured_workspace_root
from ...services.rmqtt_export_service import RMQTTExportService
from ...services.library_service import LibraryService
from ...security.pem import validate_certificate_pem, validate_private_key_pem
from ..workers import OperationWorker
from .common import BasePage, BoundedComboBox


class RMQTTExportPage(BasePage):
    def __init__(self):
        super().__init__(
            "RMQTT TLS Pane Export",
            "Validate and prepare ca.crt, server.crt and server.key for manual upload. This page never connects to RMQTT.",
        )
        self.section(
            "Readiness and export configuration",
            "Select a generated server profile, validate it, and prepare a manual-use bundle.",
            self.reset_section,
            "RMQTT export configuration",
        )
        self.profile_selector = BoundedComboBox()
        self.profile_selector.setObjectName("rmqtt_server_profile_selector")
        self.form.addRow("Server Certificate Profile", self.profile_selector)
        self.listener = BoundedComboBox()
        self.listener.setObjectName("rmqtt_listener_target")
        self.listener.addItems(LISTENER_TARGETS)
        self.form.addRow("Listener target (deployment guidance only)", self.listener)
        listener_guidance = QLabel(
            "Listener target records deployment guidance in the bundle only. It does not configure RMQTT."
        )
        listener_guidance.setWordWrap(True)
        listener_guidance.setObjectName("rmqtt_listener_guidance")
        self.form.addRow("", listener_guidance)
        self.source = self.path(
            "Browse external profile directory (optional)", "rmqtt_export_source"
        )
        self.destination = self.path("Export destination *", "rmqtt_export_destination")
        self.destination.setText(str(configured_workspace_root() / "rmqtt-tls-pane-exports"))
        self.fullchain = QCheckBox("Include validated server-fullchain.crt when available")
        self.form.addRow(self.fullchain)
        self.zip = QCheckBox("Also create a safe ZIP archive")
        self.form.addRow(self.zip)
        warning = QLabel(
            "This bundle contains server.key. Store and transfer it securely. The CA private key is not included."
        )
        warning.setWordWrap(True)
        warning.setObjectName("warningPanel")
        self.root.insertWidget(self.root.count() - 3, warning)
        self.preview = QLabel(
            "Files planned: ca.crt, server.crt, server.key, certificate-details.txt, manifest.json, README.txt"
        )
        self.preview.setWordWrap(True)
        self.preview.setObjectName("bundle_file_preview")
        self.root.insertWidget(self.root.count() - 3, self.preview)
        self.readiness = QLabel("Not validated")
        self.readiness.setObjectName("rmqtt_readiness")
        self.readiness.setWordWrap(True)
        self.hierarchy_summary = QLabel("Detected hierarchy: Not validated")
        self.hierarchy_summary.setObjectName("rmqtt_hierarchy_summary")
        self.hierarchy_summary.setWordWrap(True)
        self.upload_mapping = QLabel("TLS Pane upload mapping: available after validation")
        self.upload_mapping.setObjectName("rmqtt_upload_mapping")
        self.upload_mapping.setWordWrap(True)
        self.validate_button = QPushButton("Check RMQTT TLS Pane Compatibility")
        self.validate_button.setObjectName("rmqtt_validate_button")
        self.validate_button.clicked.connect(self.validate_source)
        self.export_button = QPushButton("Export RMQTT TLS Pane Bundle")
        self.export_button.setObjectName("rmqtt_export_button")
        self.export_button.setProperty("primary", True)
        self.export_button.setEnabled(False)
        self.export_button.clicked.connect(self.export_bundle)
        self.copy_fingerprint = QPushButton("Copy Certificate Fingerprint")
        self.copy_fingerprint.setEnabled(False)
        self.copy_fingerprint.clicked.connect(self.copy_current_fingerprint)
        self.open_directory = QPushButton("Open Export Directory")
        self.open_directory.setEnabled(False)
        self.open_directory.clicked.connect(self.open_last_directory)
        self.action_row = QFrame()
        self.action_row.setObjectName("rmqttExportActionRow")
        self.action_row.setProperty("class", "contentCard")
        self.action_row.setStyleSheet(
            "QFrame#rmqttExportActionRow { border: 1px solid palette(mid); border-radius: 8px; }"
        )
        action_layout = QHBoxLayout(self.action_row)
        action_layout.setContentsMargins(14, 12, 14, 12)
        action_layout.setSpacing(8)
        for button in (
            self.validate_button,
            self.export_button,
            self.copy_fingerprint,
            self.open_directory,
        ):
            button.setMinimumWidth(0)
            button.setSizePolicy(
                QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed
            )
            action_layout.addWidget(button, 1)
        self.root.insertWidget(self.root.count() - 3, self.action_row)
        self.results_card = QFrame()
        self.results_card.setObjectName("rmqttResultsCard")
        self.results_card.setStyleSheet(
            "QFrame#rmqttResultsCard { border: 1px solid palette(mid); border-radius: 8px; }"
        )
        results_layout = QVBoxLayout(self.results_card)
        results_layout.setContentsMargins(16, 14, 16, 14)
        results_layout.setSpacing(8)
        self.results_title = QLabel("Compatibility results")
        self.results_title.setObjectName("sectionTitle")
        results_layout.addWidget(self.results_title)
        results_layout.addWidget(self.readiness)
        results_layout.addWidget(self.hierarchy_summary)
        results_layout.addWidget(self.upload_mapping)
        self.root.insertWidget(self.root.count() - 3, self.results_card)

        self.workflow_card = QFrame()
        self.workflow_card.setObjectName("contentCard")
        workflow_layout = QVBoxLayout(self.workflow_card)
        workflow_layout.setContentsMargins(16, 14, 16, 16)
        workflow_layout.setSpacing(10)
        workflow_title = QLabel("RMQTT TLS Pane Bundle Workflow")
        workflow_title.setObjectName("sectionTitle")
        workflow_layout.addWidget(workflow_title)
        for widget in (
            self.form_card,
            warning,
            self.preview,
            self.action_row,
            self.results_card,
        ):
            self.root.removeWidget(widget)
            workflow_layout.addWidget(widget)
        self.root.insertWidget(1, self.workflow_card)

        self.pem_card = QFrame()
        self.pem_card.setObjectName("contentCard")
        pem_layout = QVBoxLayout(self.pem_card)
        pem_layout.setContentsMargins(16, 14, 16, 16)
        pem_layout.setSpacing(9)
        pem_title = QLabel("Get PEMs")
        pem_title.setObjectName("sectionTitle")
        pem_layout.addWidget(pem_title)
        pem_description = QLabel(
            "Display and copy PEM files from a manually selected, completed export bundle."
        )
        pem_description.setWordWrap(True)
        pem_layout.addWidget(pem_description)
        private_key_warning = QLabel(
            "Sensitive material: server.key is the server's private key. Reveal or copy it "
            "only on a trusted screen, transfer it securely, and clear the clipboard when finished."
        )
        private_key_warning.setObjectName("warningPanel")
        private_key_warning.setWordWrap(True)
        pem_layout.addWidget(private_key_warning)
        directory_row = QHBoxLayout()
        directory_label = QLabel("Export directory")
        self.pem_directory = QLineEdit()
        self.pem_directory.setObjectName("rmqttPemDirectory")
        self.pem_directory.setPlaceholderText(
            "Choose an exported RMQTT TLS Pane bundle directory"
        )
        browse_pem_directory = QPushButton("Browse…")
        browse_pem_directory.setObjectName("rmqttBrowsePemDirectoryButton")
        browse_pem_directory.clicked.connect(self.browse_pem_directory)
        directory_row.addWidget(directory_label)
        directory_row.addWidget(self.pem_directory, 1)
        directory_row.addWidget(browse_pem_directory)
        pem_layout.addLayout(directory_row)
        folder_row = QHBoxLayout()
        self.pem_folder_name = QLabel("Selected folder: None")
        self.pem_folder_name.setObjectName("rmqttPemFolderName")
        self.pem_folder_name.setWordWrap(True)
        self.pem_folder_name.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        folder_row.addWidget(self.pem_folder_name, 1)
        self.copy_folder_name_button = QPushButton("Copy Folder Name")
        self.copy_folder_name_button.setObjectName("rmqttCopyPemFolderNameButton")
        self.copy_folder_name_button.setEnabled(False)
        self.copy_folder_name_button.clicked.connect(self.copy_pem_folder_name)
        folder_row.addWidget(self.copy_folder_name_button)
        pem_layout.addLayout(folder_row)
        pem_buttons = QGridLayout()
        pem_buttons.setHorizontalSpacing(8)
        pem_buttons.setVerticalSpacing(8)
        managed_label = QLabel("Managed Certificates")
        managed_label.setObjectName("sectionTitle")
        pem_buttons.addWidget(managed_label, 0, 0, 1, 2)
        self.pem_file_buttons = {}
        definitions = (
            ("server", "Server Certificate PEM (server.crt)", "server.crt", 1, 0),
            ("private_key", "Server Private Key PEM (server.key)", "server.key", 1, 1),
            ("managed_ca", "Intermediate CA / Certificate Chain PEM (ca.crt)", "ca.crt", 2, 0),
        )
        for key, label, filename, row, column in definitions:
            button = QPushButton(label)
            button.setObjectName(f"rmqttPem{key.title().replace('_', '')}Button")
            button.clicked.connect(
                lambda _checked=False, name=filename: self.display_exported_pem(name)
            )
            button.setEnabled(False)
            self.pem_file_buttons[key] = button
            pem_buttons.addWidget(button, row, column)
        trusted_label = QLabel("Trusted CAs")
        trusted_label.setObjectName("sectionTitle")
        pem_buttons.addWidget(trusted_label, 3, 0, 1, 2)
        for key, label, filename, column in (
            ("root", "Root CA PEM (root-ca.crt)", "root-ca.crt", 0),
            ("intermediate", "Intermediate CA PEM (ca.crt)", "ca.crt", 1),
        ):
            button = QPushButton(label)
            button.setObjectName(f"rmqttPem{key.title()}Button")
            button.clicked.connect(
                lambda _checked=False, name=filename: self.display_exported_pem(name)
            )
            button.setEnabled(False)
            self.pem_file_buttons[key] = button
            pem_buttons.addWidget(button, 4, column)
        pem_layout.addLayout(pem_buttons)
        pem_header = QHBoxLayout()
        self.pem_display_label = QLabel("PEM display")
        self.pem_display_label.setObjectName("sectionTitle")
        pem_header.addWidget(self.pem_display_label)
        pem_header.addStretch()
        self.copy_pem_button = QPushButton("Copy PEM")
        self.copy_pem_button.setObjectName("rmqttCopyPemButton")
        self.copy_pem_button.setEnabled(False)
        self.copy_pem_button.clicked.connect(self.copy_displayed_pem)
        pem_header.addWidget(self.copy_pem_button)
        pem_layout.addLayout(pem_header)
        self.pem_output = QPlainTextEdit()
        self.pem_output.setObjectName("rmqttPemOutput")
        self.pem_output.setReadOnly(True)
        self.pem_output.setMinimumHeight(260)
        self.pem_output.setPlaceholderText(
            "Choose an export directory, then select a public PEM file above."
        )
        pem_layout.addWidget(self.pem_output)
        self.root.insertWidget(2, self.pem_card)
        self._result = None
        self._last_export = None
        self._displayed_pem_filename = ""
        self._workspace_root = configured_workspace_root()
        self.refresh_profiles()
        self.profile_selector.currentIndexChanged.connect(self._managed_profile_changed)
        self.source.textChanged.connect(self.invalidate)
        self.fullchain.toggled.connect(self.update_preview)
        self.pem_directory.textChanged.connect(self._pem_directory_changed)

    def reset_section(self) -> None:
        self.profile_selector.setCurrentIndex(0)
        self.listener.setCurrentIndex(0)
        self.source.clear()
        self.destination.setText(
            str(configured_workspace_root() / "rmqtt-tls-pane-exports")
        )
        self.fullchain.setChecked(False)
        self.zip.setChecked(False)
        self._result = None
        self._last_export = None
        self.update_preview()
        self.readiness.setText("Not validated")
        self.hierarchy_summary.setText("Detected hierarchy: Not validated")
        self.upload_mapping.setText("TLS Pane upload mapping: available after validation")
        self.export_button.setEnabled(False)
        self.copy_fingerprint.setEnabled(False)
        self.open_directory.setEnabled(False)
        self.pem_directory.clear()
        self._reset_pem_section()
        self.status.clear()

    def set_output_root(self, root: Path) -> None:
        self._workspace_root = Path(root)
        self.destination.setText(str(Path(root) / "rmqtt-tls-pane-exports"))
        self.refresh_profiles()

    def refresh_profiles(self) -> None:
        selected = self.source.text() if hasattr(self, "source") else ""
        self.profile_selector.blockSignals(True)
        self.profile_selector.clear()
        self.profile_selector.addItem("Select a managed server profile…", None)
        for profile in LibraryService(self._workspace_root).discover():
            if profile.profile_type == "server":
                self.profile_selector.addItem(
                    f"{profile.name} — {profile.directory}", str(profile.directory)
                )
        index = self.profile_selector.findData(selected) if selected else -1
        self.profile_selector.setCurrentIndex(max(0, index))
        self.profile_selector.blockSignals(False)

    def _managed_profile_changed(self, index: int) -> None:
        directory = self.profile_selector.itemData(index)
        if directory:
            self.source.setText(str(directory))

    def invalidate(self):
        self._result = None
        self._last_export = None
        self.export_button.setEnabled(False)
        self.open_directory.setEnabled(False)
        self.readiness.setText("Not validated")
        self.hierarchy_summary.setText("Detected hierarchy: Not validated")
        self.upload_mapping.setText("TLS Pane upload mapping: available after validation")
        self.update_preview()

    def update_preview(self):
        files = ["ca.crt", "server.crt", "server.key"]
        hierarchical = bool(self._result and self._result.hierarchy_type == "intermediate")
        if hierarchical:
            files[1:1] = ["root-ca.crt", "ca-chain.crt"]
            files.append("server-fullchain.crt")
        elif self.fullchain.isChecked():
            files.append("server-fullchain.crt")
        files += ["certificate-details.txt", "manifest.json", "README.txt"]
        self.preview.setText("Files planned: " + ", ".join(files))

    def validate_source(self):
        self._start(
            self.validate_button,
            RMQTTExportService().check_directory,
            Path(self.source.text()),
            success=self._validation_complete,
        )

    def _validation_complete(self, result):
        self._result = result
        info = result.server_info
        self.readiness.setText(result.pass_fail_text())
        self.hierarchy_summary.setText(f"Detected hierarchy: {result.hierarchy_text}")
        mapping = result.upload_mapping
        self.upload_mapping.setText(
            "TLS Pane upload mapping:\n"
            f"CA certificate field → {mapping.get('ca_certificate', 'Unavailable')}\n"
            f"Server certificate field → {mapping.get('server_certificate', 'Unavailable')}\n"
            f"Server private-key field → {mapping.get('server_private_key', 'Unavailable')}"
        )
        self.export_button.setEnabled(result.ready)
        self.copy_fingerprint.setEnabled(bool(info))
        self.update_preview()
        self.status.setText(
            "Compatibility validation completed successfully. Ready to export."
            if result.ready
            else "Compatibility validation completed. Correct the failed checks before exporting."
        )

    def export_bundle(self):
        if not self._result or not self._result.ready:
            return
        answer = QMessageBox.warning(
            self,
            "Private key included",
            "This bundle contains server.key. Store and transfer it securely.\nThe CA private key is not included.\n\nContinue with export?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        service = RMQTTExportService()
        self._start(
            self.export_button,
            service.export,
            Path(self.source.text()),
            Path(self.destination.text()),
            None,
            self.listener.currentText(),
            self.zip.isChecked(),
            self.fullchain.isChecked(),
            success=self._export_complete,
        )

    def _export_complete(self, path):
        self._last_export = path
        self.status.setText(f"Exported successfully: {path}")
        self.open_directory.setEnabled(True)
        self.pem_directory.setText(str(path))

    def copy_current_fingerprint(self):
        if self._result and self._result.server_info:
            QGuiApplication.clipboard().setText(self._result.server_info.fingerprint)

    def open_last_directory(self):
        if self._last_export:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._last_export)))

    def _update_pem_buttons(self) -> None:
        directory = self._selected_pem_directory()
        for key, button in self.pem_file_buttons.items():
            filename = "server.key" if key == "private_key" else (
                "server.crt" if key == "server" else
                "root-ca.crt" if key == "root" else "ca.crt"
            )
            candidate = directory / filename if directory else None
            available = bool(
                candidate and candidate.is_file() and not candidate.is_symlink()
            )
            button.setEnabled(available)

    def browse_pem_directory(self) -> None:
        selected = QFileDialog.getExistingDirectory(
            self,
            "Select exported RMQTT TLS Pane bundle",
            self.pem_directory.text(),
        )
        if selected:
            self.pem_directory.setText(selected)

    def _selected_pem_directory(self) -> Path | None:
        raw = self.pem_directory.text().strip()
        if not raw:
            return None
        directory = Path(raw).expanduser()
        if not directory.is_dir() or directory.is_symlink():
            return None
        return directory.resolve()

    def _pem_directory_changed(self, _text: str) -> None:
        self.pem_output.clear()
        self._displayed_pem_filename = ""
        self.pem_display_label.setText("PEM display")
        self.copy_pem_button.setEnabled(False)
        directory = self._selected_pem_directory()
        self.pem_folder_name.setText(
            f"Selected folder: {directory.name}" if directory else "Selected folder: None"
        )
        self.pem_folder_name.setToolTip(str(directory) if directory else "")
        self.copy_folder_name_button.setEnabled(directory is not None)
        self._update_pem_buttons()

    def copy_pem_folder_name(self) -> None:
        directory = self._selected_pem_directory()
        if not directory:
            self.status.setText("Choose a valid exported bundle directory first.")
            return
        QGuiApplication.clipboard().setText(directory.name)
        self.status.setText("Selected folder name copied to the clipboard.")

    def display_exported_pem(self, filename: str) -> None:
        directory = self._selected_pem_directory()
        if not directory:
            self.status.setText("Choose a valid exported bundle directory first.")
            return
        path = directory / filename
        if path.is_symlink():
            self.status.setText(f"{filename} is an unsafe symbolic link.")
            return
        is_private_key = filename == "server.key"
        try:
            pem_bytes = (
                validate_private_key_pem(path)
                if is_private_key
                else validate_certificate_pem(path, allow_chain=True)
            )
            pem = pem_bytes.decode("ascii")
        except Exception:
            self.pem_output.clear()
            self._displayed_pem_filename = ""
            self.copy_pem_button.setEnabled(False)
            expected = "private-key" if is_private_key else "certificate"
            self.status.setText(
                f"{filename} is unavailable or is not valid {expected} PEM."
            )
            return
        self._displayed_pem_filename = filename
        label_suffix = " (sensitive private key)" if is_private_key else ""
        self.pem_display_label.setText(f"PEM — {filename}{label_suffix}")
        self.pem_output.setPlainText(pem)
        self.copy_pem_button.setEnabled(True)
        self.status.setText(
            "Displaying sensitive server private-key PEM."
            if is_private_key
            else f"Displaying public PEM from {filename}."
        )

    def copy_displayed_pem(self) -> None:
        pem = self.pem_output.toPlainText()
        if not pem:
            self.status.setText("Select a PEM file before copying.")
            return
        if self._displayed_pem_filename == "server.key":
            answer = QMessageBox.warning(
                self,
                "Copy sensitive private key?",
                "This will place the complete server private key on the clipboard.\n\n"
                "Paste it only into the intended trusted destination and clear the "
                "clipboard immediately afterward.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            )
            if answer != QMessageBox.StandardButton.Yes:
                self.status.setText("Private-key copy cancelled.")
                return
        QGuiApplication.clipboard().setText(pem)
        self.status.setText(
            "Sensitive server private key copied. Clear the clipboard after use."
            if self._displayed_pem_filename == "server.key"
            else "PEM copied to the clipboard."
        )

    def _reset_pem_section(self) -> None:
        self.pem_output.clear()
        self._displayed_pem_filename = ""
        self.pem_display_label.setText("PEM display")
        self.copy_pem_button.setEnabled(False)
        directory = self._selected_pem_directory() if hasattr(self, "pem_directory") else None
        self.pem_folder_name.setText(
            f"Selected folder: {directory.name}" if directory else "Selected folder: None"
        )
        self.copy_folder_name_button.setEnabled(directory is not None)
        for button in self.pem_file_buttons.values():
            button.setEnabled(False)

    def _start(self, button, fn, *args, success):
        worker = OperationWorker(fn, *args)
        button.setEnabled(False)
        self.progress.show()
        self.status.setText(
            "Exporting secure bundle…"
            if button is self.export_button
            else "Validating with OpenSSL…"
        )
        worker.signals.success.connect(success)
        worker.signals.failure.connect(
            lambda message, category: self.status.setText(f"{category}: {message}")
        )
        worker.signals.finished.connect(lambda: (button.setEnabled(True), self.progress.hide()))
        self.start_operation_worker(worker)
