"""Role-aware, summary-first Certificate Inspector pane."""

import json
from pathlib import Path

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
)

from ...models.inspection import CertificateRole
from ...services.certificate_test_service import CertificateTestService
from ...services.inspection_report_service import InspectionReportService
from .common import BasePage


class InspectorPage(BasePage):
    HIERARCHY_OPTIONS = (
        "Auto-detect — default and recommended",
        "Direct Root CA Profile",
        "Intermediate CA Profile",
    )
    ROLE_LABELS = {
        "Root Certificate Authority Files": CertificateRole.CA,
        "Intermediate Certificate Authority Files": CertificateRole.CA,
        "Server Certificate Files": CertificateRole.SERVER,
        "Client Certificate Files": CertificateRole.CLIENT,
    }
    PROFILE_FILES = {
        "root": {
            "file": ("root-ca.crt", "ca.crt"),
            "key": ("root-ca.key", "ca.key"),
            "chain": ("ca-chain.crt", "chain.crt"),
        },
        "intermediate": {
            "file": ("intermediate-ca.crt",),
            "ca": ("root-ca.crt", "ca.crt"),
            "key": ("intermediate-ca.key",),
            "csr": ("intermediate-ca.csr",),
            "chain": ("ca-chain.crt", "chain.crt"),
        },
        CertificateRole.SERVER: {
            "file": ("server.crt",),
            "ca": ("ca.crt",),
            "root_ca": ("root-ca.crt",),
            "key": ("server.key",),
            "csr": ("server.csr",),
            "chain": ("ca-chain.crt", "chain.crt"),
            "fullchain": ("server-fullchain.crt",),
        },
        CertificateRole.CLIENT: {
            "file": ("client.crt",),
            "ca": ("ca.crt",),
            "root_ca": ("root-ca.crt",),
            "key": ("client.key",),
            "csr": ("client.csr",),
            "chain": ("ca-chain.crt", "chain.crt"),
            "p12": ("client.p12", "client.pfx"),
        },
    }

    def __init__(self):
        super().__init__(
            "Certificate Inspector",
            "Select a certificate role, review a concise summary, and run only the relevant validation checks.",
        )
        self.section(
            "Inspection mode and files",
            "Optional files enable additional checks; missing optional files are reported as NOT RUN.",
            self.reset,
            "inspection inputs",
        )
        self.role_mode = QComboBox()
        self.role_mode.setObjectName("inspector_role_mode")
        self.role_mode.addItems(self.ROLE_LABELS)
        self.form.addRow("File type", self.role_mode)
        self.issuing_hierarchy = QComboBox()
        self.issuing_hierarchy.setObjectName("inspector_issuing_hierarchy")
        self.issuing_hierarchy.addItems(self.HIERARCHY_OPTIONS)
        self.form.addRow("Issuing CA hierarchy", self.issuing_hierarchy)
        self.profile = self.path(
            "Profile directory (optional)", "inspect_profile_directory", True, True
        )
        self.profile.setPlaceholderText(
            "Select a profile folder to attach recognized files automatically"
        )
        profile_separator = QWidget()
        profile_separator.setObjectName("inspector_profile_input_gap")
        profile_separator.setFixedHeight(8)
        self.form.addRow(profile_separator)
        self.file = self.path("CA certificate *", "inspect_file", False, True)
        self.ca = self.path("Issuing CA certificate", "inspect_ca", False, True)
        self.root_ca = self.path("Root CA certificate", "inspect_root_ca", False, True)
        self.key = self.path("CA private key", "inspect_key", False, True)
        self.passphrase = self.line("CA key passphrase", "inspect_passphrase", True)
        self.add_password_visibility_toggle(self.passphrase)
        self.csr = self.path("CSR", "inspect_csr", False, True)
        self.chain = self.path("Optional CA chain", "inspect_chain", False, True)
        self.fullchain = self.path("Optional server full-chain certificate", "inspect_fullchain", False, True)
        self.p12 = self.path("Optional PKCS#12 bundle", "inspect_pkcs12", False, True)
        self.p12pass = self.line("PKCS#12 passphrase", "inspect_pkcs12_passphrase", True)
        self.add_password_visibility_toggle(self.p12pass)

        self.buttons: dict[str, QPushButton] = {}
        complete = QPushButton("Run Complete Test")
        complete.setObjectName("inspector_complete_button")
        complete.setProperty("primary", True)
        complete.clicked.connect(self.run_tests)
        self.buttons["complete"] = complete
        self.root.insertWidget(self.root.count() - 3, complete)

        self.message = QLabel()
        self.message.setObjectName("actionMessage")
        self.message.setWordWrap(True)
        self.message.hide()
        self.root.insertWidget(self.root.count() - 3, self.message)

        summary_title = QLabel("Certificate summary")
        summary_title.setObjectName("sectionTitle")
        self.root.insertWidget(self.root.count() - 3, summary_title)
        self.output = QPlainTextEdit()
        self.output.setObjectName("inspection_details")
        self.output.setReadOnly(True)
        self.output.setMaximumHeight(260)
        self.output.setPlaceholderText("Select a certificate and inspect it to see a concise summary.")
        self.root.insertWidget(self.root.count() - 3, self.output)

        results_title = QLabel("Certificate test results")
        results_title.setObjectName("sectionTitle")
        self.root.insertWidget(self.root.count() - 3, results_title)
        self.results = QTreeWidget()
        self.results.setObjectName("inspection_test_results")
        self.results.setHeaderLabels(["Test", "Status", "Explanation / corrective action"])
        self.results.setMinimumHeight(220)
        self.results.header().setStretchLastSection(True)
        self.root.insertWidget(self.root.count() - 3, self.results)

        self.advanced_group = QGroupBox("Advanced OpenSSL Details")
        self.advanced_group.setObjectName("advanced_openssl_details")
        self.advanced_group.setCheckable(True)
        self.advanced_group.setChecked(False)
        advanced_layout = QHBoxLayout(self.advanced_group)
        self.advanced = QPlainTextEdit()
        self.advanced.setObjectName("advanced_openssl_text")
        self.advanced.setReadOnly(True)
        self.advanced.setMinimumHeight(260)
        self.advanced.hide()
        advanced_layout.addWidget(self.advanced)
        self.advanced_group.toggled.connect(self.advanced.setVisible)
        self.root.insertWidget(self.root.count() - 3, self.advanced_group)

        copy_actions = QWidget()
        copy_layout = QHBoxLayout(copy_actions)
        copy_layout.setContentsMargins(0, 0, 0, 0)
        for key, label, callback in (
            ("copy", "Copy Summary", self.copy_details),
            ("fingerprint", "Copy SHA-256 Fingerprint", self.copy_fingerprint),
            ("copy_advanced", "Copy Advanced Details", self.copy_advanced),
        ):
            button = QPushButton(label)
            button.setObjectName(f"inspector_{key}_button")
            button.clicked.connect(callback)
            self.buttons[key] = button
            copy_layout.addWidget(button)
        self.root.insertWidget(self.root.count() - 3, copy_actions)

        export_actions = QWidget()
        export_layout = QHBoxLayout(export_actions)
        export_layout.setContentsMargins(0, 0, 0, 0)
        for key, label, callback in (
            ("export", "Export Concise Inspection Report", self.export_report),
            ("technical", "Export Full Technical Report", self.export_technical_report),
        ):
            button = QPushButton(label)
            button.setObjectName(f"inspector_{key}_button")
            button.clicked.connect(callback)
            self.buttons[key] = button
            export_layout.addWidget(button)
        self.root.insertWidget(self.root.count() - 3, export_actions)

        self._last_result = None
        self._profile_issuing_ca_type = ""
        self.status.hide()
        self.role_mode.currentTextChanged.connect(self._mode_changed)
        self.issuing_hierarchy.currentTextChanged.connect(lambda _text: self.reset_results())
        self.profile.textChanged.connect(self._profile_directory_changed)
        self.key.textChanged.connect(self._update_key_passphrase_visibility)
        self.p12.textChanged.connect(self._update_p12_passphrase_visibility)
        self._mode_changed(self.role_mode.currentText())

    def _set_row(self, field, visible: bool) -> None:
        self.form.setRowVisible(field, visible)

    def _mode_changed(self, label: str) -> None:
        role = self.ROLE_LABELS[label]
        for secret in (self.passphrase, self.p12pass):
            secret.clear()
            secret.setEchoMode(secret.EchoMode.Password)
        is_root = label == "Root Certificate Authority Files"
        is_intermediate = label == "Intermediate Certificate Authority Files"
        is_server = role == CertificateRole.SERVER
        is_client = role == CertificateRole.CLIENT
        self.form.labelForField(self.file.parentWidget()).setText(
            "Root CA certificate *" if is_root else ("Intermediate CA certificate *" if is_intermediate else ("Server certificate *" if is_server else "Client certificate *"))
        )
        self.form.labelForField(self.key.parentWidget()).setText(
            "Root CA private key" if is_root else ("Intermediate CA private key" if is_intermediate else ("Server private key" if is_server else "Client private key"))
        )
        self.form.labelForField(self.passphrase).setText(
            "Root CA key passphrase" if is_root else ("Intermediate key passphrase" if is_intermediate else ("Server-key passphrase" if is_server else "Client-key passphrase"))
        )
        self.form.labelForField(self.ca.parentWidget()).setText("Parent Root CA certificate" if is_intermediate else "Issuing CA certificate")
        self.form.labelForField(self.csr.parentWidget()).setText("Intermediate CA CSR" if is_intermediate else ("Server CSR" if is_server else "Client CSR"))
        self._set_row(self.ca.parentWidget(), is_intermediate or is_server or is_client)
        self._set_row(self.issuing_hierarchy, is_server or is_client)
        self._set_row(self.root_ca.parentWidget(), is_server or is_client)
        self._set_row(self.csr.parentWidget(), is_intermediate or is_server or is_client)
        self._set_row(self.chain.parentWidget(), True)
        self._set_row(self.fullchain.parentWidget(), is_server)
        self._set_row(self.p12.parentWidget(), is_client)
        self._update_key_passphrase_visibility()
        self._update_p12_passphrase_visibility()
        self.reset_results()
        self._profile_issuing_ca_type = ""
        self.issuing_hierarchy.blockSignals(True)
        self.issuing_hierarchy.setCurrentIndex(0)
        self.issuing_hierarchy.blockSignals(False)
        self._clear_file_fields()
        if self.profile.text().strip():
            self.profile.blockSignals(True)
            self.profile.clear()
            self.profile.blockSignals(False)

    def _clear_file_fields(self) -> None:
        for field in (self.file, self.ca, self.root_ca, self.key, self.csr, self.chain, self.fullchain, self.p12):
            field.clear()

    def _profile_directory_changed(self, _text: str) -> None:
        self._load_profile_if_ready()

    def _load_profile_if_ready(self) -> None:
        raw = self.profile.text().strip()
        if not raw:
            return
        directory = self.selected_path(self.profile)
        if not directory.is_dir():
            return
        if directory.is_symlink():
            self._clear_file_fields()
            self._message("Profile loading refused: symbolic-link directories are not allowed.", "error")
            return
        mapping = self.PROFILE_FILES[self.selected_profile_kind]
        primary_name = next((name for name in mapping["file"] if (directory / name).is_file() and not (directory / name).is_symlink()), mapping["file"][0])
        primary = directory / primary_name
        if not primary.is_file() or primary.is_symlink():
            self._clear_file_fields()
            self._message(
                f"The selected folder is not a {self.selected_role.value} profile: {primary_name} was not found.",
                "error",
            )
            return
        self._clear_file_fields()
        attached, missing = [], []
        for field_name, candidates in mapping.items():
            field = getattr(self, field_name)
            selected = next(
                (
                    directory / name
                    for name in candidates
                    if (directory / name).is_file() and not (directory / name).is_symlink()
                ),
                None,
            )
            if selected:
                field.setText(str(selected))
                attached.append(selected.name)
            elif field_name != "file":
                missing.append(candidates[0])
        self.reset_results()
        manifest = directory / "manifest.json"
        if manifest.is_file() and not manifest.is_symlink():
            try:
                value = json.loads(manifest.read_text(encoding="utf-8")).get(
                    "issuing_ca_type", ""
                )
                if value in {"root", "intermediate"}:
                    self._profile_issuing_ca_type = value
            except (OSError, UnicodeError, json.JSONDecodeError):
                self._profile_issuing_ca_type = ""
        text = f"Profile loaded. Attached: {', '.join(attached)}."
        if missing:
            text += f" Optional files not present: {', '.join(missing)}."
        text += " Passphrases must be entered manually when required."
        self._message(text, "success")

    def _update_p12_passphrase_visibility(self) -> None:
        is_client = self.selected_role == CertificateRole.CLIENT
        self._set_row(self.p12pass, is_client and bool(self.p12.text().strip()))
        if not (is_client and self.p12.text().strip()):
            self.p12pass.clear()

    def _update_key_passphrase_visibility(self) -> None:
        path = self._path(self.key)
        visible = False
        if path and path.is_file() and not path.is_symlink():
            try:
                header = path.read_bytes()[:4096]
                visible = (
                    b"BEGIN ENCRYPTED PRIVATE KEY" in header
                    or b"Proc-Type: 4,ENCRYPTED" in header
                )
            except OSError:
                visible = False
        self._set_row(self.passphrase, visible)
        if not visible:
            self.passphrase.clear()

    @property
    def selected_role(self) -> CertificateRole:
        return self.ROLE_LABELS[self.role_mode.currentText()]

    @property
    def selected_profile_kind(self):
        label = self.role_mode.currentText()
        if label.startswith("Root "):
            return "root"
        if label.startswith("Intermediate "):
            return "intermediate"
        return self.selected_role

    def _path(self, field) -> Path | None:
        raw = field.text().strip()
        return self.selected_path(field) if raw else None

    def _primary(self) -> Path | None:
        path = self._path(self.file)
        if not path or not path.is_file():
            self._message("Select an existing certificate file first.", "error")
            return None
        return path

    def _message(self, text: str, kind: str) -> None:
        self.message.setProperty("messageType", kind)
        self.message.setText(text)
        self.message.style().unpolish(self.message)
        self.message.style().polish(self.message)
        self.message.show()

    def run_tests(self) -> None:
        self._run()

    def _run(self) -> None:
        certificate = self._primary()
        if certificate is None:
            return
        self.status.show()
        self.run_worker(
            self.buttons["complete"],
            CertificateTestService().run,
            self.selected_role,
            certificate,
            test_mode="Complete Validation",
            ca=self._path(self.ca),
            key=self._path(self.key),
            csr=self._path(self.csr),
            chain=self._path(self.chain),
            pkcs12=self._path(self.p12),
            root_ca=self._path(self.root_ca),
            fullchain=self._path(self.fullchain),
            selected_ca_type=self.selected_profile_kind if self.selected_role == CertificateRole.CA else None,
            hierarchy_selection=self.issuing_hierarchy.currentText(),
            manifest_issuing_ca_type=self._profile_issuing_ca_type,
            key_passphrase=self.passphrase.text(),
            pkcs12_passphrase=self.p12pass.text(),
            success=self._show_result,
            failure=self._inspection_failed,
        )

    def _show_result(self, result) -> None:
        self._last_result = result
        self.output.setPlainText(InspectionReportService.concise(result).split("TEST RESULTS", 1)[0].strip())
        self.advanced.setPlainText(result.advanced_details)
        self.results.clear()
        for test in result.tests:
            detail = test.explanation
            if test.corrective_action:
                detail += f" Corrective action: {test.corrective_action}"
            item = QTreeWidgetItem([test.name, test.status.value, detail])
            item.setToolTip(2, detail)
            self.results.addTopLevelItem(item)
        self.results.resizeColumnToContents(0)
        self.results.resizeColumnToContents(1)
        kind = "error" if result.overall_status.value == "FAIL" else ("info" if result.overall_status.value == "WARNING" else "success")
        self._message(f"Inspection completed. Overall result: {result.overall_status.value}.", kind)
        self.status.hide()
        self._clear_secrets()

    def _inspection_failed(self, _message, _category) -> None:
        self._message("Inspection unsuccessful. Check the selected files and passphrases.", "error")
        self.status.hide()
        self._clear_secrets()

    def copy_details(self):
        if not self._last_result:
            self._message("Run an inspection before copying the summary.", "error")
            return
        QGuiApplication.clipboard().setText(InspectionReportService.concise(self._last_result))
        self._message("Concise summary copied.", "success")

    def copy_fingerprint(self):
        if not self._last_result:
            self._message("Run an inspection before copying the fingerprint.", "error")
            return
        QGuiApplication.clipboard().setText(self._last_result.summary.sha256_fingerprint)
        self._message("SHA-256 fingerprint copied.", "success")

    def copy_advanced(self):
        if not self.advanced.toPlainText().strip():
            self._message("No advanced details are available.", "error")
            return
        QGuiApplication.clipboard().setText(self.advanced.toPlainText())
        self._message("Advanced details copied.", "success")

    def export_report(self):
        self._export(False)

    def export_technical_report(self):
        self._export(True)

    def _export(self, technical: bool):
        if not self._last_result:
            self._message("Run an inspection before exporting a report.", "error")
            return
        default = "certificate-technical-report.txt" if technical else "certificate-report.txt"
        path = QFileDialog.getSaveFileName(self, "Export inspection report", default)[0]
        if not path:
            return
        InspectionReportService.export(self._last_result, Path(path), technical)
        self._message(f"Report exported successfully: {path}", "success")

    def _clear_secrets(self):
        self.passphrase.clear()
        self.p12pass.clear()

    def reset_results(self):
        self._last_result = None
        self.output.clear()
        self.advanced.clear()
        self.advanced_group.setChecked(False)
        self.results.clear()
        self.message.clear()
        self.message.hide()

    def reset(self):
        self.profile.clear()
        self._clear_file_fields()
        self._clear_secrets()
        self.issuing_hierarchy.setCurrentIndex(0)
        self.reset_results()
