from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QLabel, QLineEdit, QPushButton
from .common import BasePage, BoundedComboBox, rsa_key_size_combo
from ...models.profiles import (
    CAProfile,
    Subject,
    INTERMEDIATE_CA,
    ROOT_CA,
)
from ...services.ca_service import CAService
from ...services.library_service import LibraryService, resolve_root_ca_files
from ...exceptions import UnsafePathError
from ...security.secure_paths import managed_profile_directory, safe_name
from ...services.input_validation import validate_key_size, validate_subject
from ...settings import configured_workspace_root


class BoundedProfileComboBox(BoundedComboBox):
    """Backward-compatible name for the shared responsive combo box."""


class CAPage(BasePage):
    def __init__(self):
        super().__init__(
            "Certificate Authority",
            "Create an encrypted private CA or validate and import an existing CA.",
        )
        self.section(
            "Create a new Certificate Authority",
            "Generate a new encrypted CA certificate and private key for signing server and client certificates.",
            self.reset_create_section,
            "new Certificate Authority fields",
        )
        self.ca_type = QComboBox()
        self.ca_type.setObjectName("ca_type")
        self.ca_type.addItems(["Root Certificate Authority", "Intermediate Certificate Authority"])
        self.form.addRow("CA type", self.ca_type)
        self.parent_section = self.section(
            "Parent Root Certificate Authority",
            "Select a managed Root CA Profile or provide the Root certificate and key manually.",
        )
        self.parent_source = QComboBox()
        self.parent_source.setObjectName("intermediate_parent_source")
        self.parent_source.addItems(["Managed Root CA Profile — recommended", "Manual Root CA Files"])
        self.form.addRow("Parent source", self.parent_source)
        self.root_profile = BoundedProfileComboBox()
        self.root_profile.setObjectName("intermediate_root_profile")
        self.root_profile.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.root_profile.setMinimumContentsLength(24)
        self.form.addRow("Parent Root CA Profile", self.root_profile)
        self.root_cert = self.path("Parent Root CA certificate *", "intermediate_root_certificate", False, True)
        self.root_key = self.path("Parent Root CA private key *", "intermediate_root_key", False, True)
        self.root_passphrase = self.line("Root CA private-key passphrase *", "intermediate_root_passphrase", True)
        self.add_password_visibility_toggle(self.root_passphrase)
        self.details_section = self.section(
            "Certificate identity",
            "The Common Name is also the managed profile name. It is preserved exactly in the certificate.",
        )
        self.cn = self.line("Common Name *", "ca_common_name")
        self.org = self.line("Organisation", "ca_org")
        self.ou = self.line("Organisational Unit", "ca_ou")
        self.country = self.line("Country", "ca_country")
        self.state = self.line("State or Province", "ca_state")
        self.locality = self.line("Locality", "ca_locality")
        self.email = self.line("Email (optional)", "ca_email")
        self.settings_section = self.section(
            "Certificate settings",
            "Commercial values are applied initially; validity and RSA size remain editable.",
        )
        self.days = self.spin("Validity (days)", "ca_validity", 3650)
        self.size = rsa_key_size_combo(4096)
        self.form.addRow("RSA key size", self.size)
        self.protection_section = self.section(
            "Private-key protection",
            "The encrypted CA private key requires a matching passphrase of at least eight characters.",
        )
        self.password = self.line("Private-key passphrase *", "ca_passphrase", True)
        self.confirm = self.line("Confirm passphrase *", "ca_passphrase_confirm", True)
        self.add_password_visibility_toggle(self.password)
        self.add_password_visibility_toggle(self.confirm)
        self.output_section = self.section(
            "Output",
            "The managed directory is derived safely from the Common Name and cannot be edited here.",
        )
        self.output = QLineEdit()
        self.output.setObjectName("ca_output")
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Enter a Common Name to preview the managed profile directory")
        self.form.addRow("Managed profile directory", self.output)
        self._output_root = configured_workspace_root()
        self._update_output()
        self.generate = QPushButton("Create Root Certificate Authority")
        self.generate.setObjectName("generate_ca_button")
        self.generate.setProperty("primary", True)
        self.generate.setEnabled(False)
        self.form_card.layout().addWidget(self.generate)
        self.create_result = QLabel()
        self.create_result.setObjectName("successPanel")
        self.create_result.setWordWrap(True)
        self.create_result.hide()
        self.form_card.layout().addWidget(self.create_result)
        for w in (self.cn, self.password, self.confirm):
            w.textChanged.connect(self.validate)
        self.country.textChanged.connect(self.validate)
        self.size.editTextChanged.connect(self.validate)
        self.password.textChanged.connect(self._update_confirmation_state)
        self.confirm.textChanged.connect(self._update_confirmation_state)
        self.cn.textChanged.connect(self._update_output)
        self.generate.clicked.connect(self.create)
        self.ca_type.currentTextChanged.connect(self._ca_type_changed)
        for field in (self.root_cert, self.root_key, self.root_passphrase):
            field.textChanged.connect(self.validate)
        self.parent_source.currentTextChanged.connect(self._parent_source_changed)
        self.root_profile.currentIndexChanged.connect(self._managed_root_selected)
        self.root_warning = QLabel(
            "The Root CA should be stored offline or on a tightly controlled system. Use an Intermediate CA for routine server and client certificate issuance."
        )
        self.root_warning.setWordWrap(True)
        self.root_warning.setObjectName("warningPanel")
        self.form.addRow(self.root_warning)
        self.create_form = self.form
        self._ca_type_changed(self.ca_type.currentText())

        self.import_card = self.new_form_card()
        self.section(
            "Validate and Add Existing CA to Library",
            "For a CA created elsewhere or restored from backup. This validates and organises protected copies; it does not generate a new certificate or private key.",
            self.reset_import_section,
            "existing CA import fields",
        )
        self.import_name = self.line("Library profile name *", "import_ca_profile_name")
        self.import_cert = self.path("Existing CA certificate *", "import_ca_certificate", False)
        self.import_key = self.path("Matching CA private key *", "import_ca_key", False)
        self.import_chain = self.path("Optional intermediate chain", "import_ca_chain", False)
        self.import_password = self.line("Private-key passphrase *", "import_ca_passphrase", True)
        self.add_password_visibility_toggle(self.import_password)
        self.import_output = self.path("Managed library destination *", "import_ca_output")
        self._update_import_output()
        self.import_button = QPushButton("Validate and Add CA to Library")
        self.import_button.setObjectName("import_ca_button")
        self.import_button.setProperty("primary", True)
        self.import_button.setEnabled(False)
        self.import_card.layout().addWidget(self.import_button)
        self.import_result = QLabel()
        self.import_result.setObjectName("successPanel")
        self.import_result.setWordWrap(True)
        self.import_result.hide()
        self.import_card.layout().addWidget(self.import_result)
        for field in (
            self.import_name,
            self.import_cert,
            self.import_key,
            self.import_password,
            self.import_output,
        ):
            field.textChanged.connect(self._validate_import_form)
        self.import_name.textChanged.connect(self._update_import_output)
        self.import_button.clicked.connect(self.do_import)

    def validate(self):
        intermediate = self.ca_type.currentText().startswith("Intermediate")
        output_available = False
        subject_valid = False
        key_size_valid = False
        try:
            validate_subject(Subject(self.cn.text(), country=self.country.text()))
            subject_valid = True
            validate_key_size(int(self.size.currentText()))
            key_size_valid = True
            output = managed_profile_directory(
                self._output_root, "certificate-authorities", self.cn.text()
            )
            output_available = not output.exists() or not any(output.iterdir())
        except (OSError, ValueError, UnsafePathError):
            output_available = False
        ok = bool(
            subject_valid
            and key_size_valid
            and self.output.text().strip()
            and output_available
            and len(self.password.text()) >= 8
            and self.password.text() == self.confirm.text()
            and (
                not intermediate
                or (
                    self.selected_path(self.root_cert).is_file()
                    and not self.selected_path(self.root_cert).is_symlink()
                    and self.selected_path(self.root_key).is_file()
                    and not self.selected_path(self.root_key).is_symlink()
                    and bool(self.root_passphrase.text())
                )
            )
        )
        self.generate.setEnabled(ok)
        if ok:
            self.status.clear()
        elif self.output.text() and not output_available:
            self.status.setText(
                "A Certificate Authority profile already exists for this Common Name.\n"
                f"Existing directory: {self.output.text()}\n"
                "Change the Common Name before creating a separate Certificate Authority."
            )
        else:
            self.status.setText(
                "Select a Parent Root CA certificate/key, enter its passphrase, and complete matching Intermediate CA passphrases."
                if intermediate
                else "Enter a valid Common Name, RSA key size from 2048 to 16384 bits, and optional two-letter country code; passphrases must match and contain at least 8 characters."
            )

    def _update_output(self):
        try:
            output = managed_profile_directory(
                self._output_root, "certificate-authorities", self.cn.text()
            )
            self.output.setText(str(output))
        except (ValueError, UnsafePathError):
            self.output.clear()
        if hasattr(self, "generate"):
            self.validate()

    def _update_import_output(self) -> None:
        folder = safe_name(self.import_name.text(), "imported-ca").lower()
        self.import_output.setText(str(self._output_root / "certificate-authorities" / folder))

    def _validate_import_form(self) -> None:
        self.import_button.setEnabled(
            all(
                field.text().strip()
                for field in (
                    self.import_name,
                    self.import_cert,
                    self.import_key,
                    self.import_password,
                    self.import_output,
                )
            )
        )

    def _update_confirmation_state(self) -> None:
        confirmation = self.confirm.text()
        if not confirmation:
            state = ""
        elif confirmation == self.password.text() and len(self.password.text()) >= 8:
            state = "match"
        else:
            state = "mismatch"
        self.confirm.setProperty("validationState", state)
        self.confirm.style().unpolish(self.confirm)
        self.confirm.style().polish(self.confirm)

    def reset_create_section(self) -> None:
        for field in (
            self.cn,
            self.org,
            self.ou,
            self.country,
            self.state,
            self.locality,
            self.email,
            self.password,
            self.confirm,
            self.root_cert,
            self.root_key,
            self.root_passphrase,
        ):
            field.clear()
        self.password.setEchoMode(self.password.EchoMode.Password)
        self.confirm.setEchoMode(self.confirm.EchoMode.Password)
        self.ca_type.setCurrentText("Root Certificate Authority")
        self._apply_ca_defaults(False)
        self._update_output()
        self.create_result.clear()
        self.create_result.hide()
        self.status.clear()

    def reset_import_section(self) -> None:
        for field in (
            self.import_name,
            self.import_cert,
            self.import_key,
            self.import_chain,
            self.import_password,
        ):
            field.clear()
        self.import_password.setEchoMode(self.import_password.EchoMode.Password)
        self._update_import_output()
        self.import_result.clear()
        self.import_result.hide()
        self.status.clear()

    def set_output_root(self, root: Path) -> None:
        self._output_root = Path(root)
        self._update_output()
        self._update_import_output()
        self._load_managed_roots()

    def create(self):
        self.create_result.hide()
        self.create_result.clear()
        self.validate()
        if not self.generate.isEnabled():
            self.create_result.setProperty("messageType", "error")
            self.create_result.setText(self.status.text() or "Complete the required Certificate Authority fields.")
            self.create_result.show()
            return
        intermediate = self.ca_type.currentText().startswith("Intermediate")
        common_name = self.cn.text().strip()
        p = CAProfile(
            common_name,
            Subject(
                self.cn.text(),
                self.org.text(),
                self.ou.text(),
                self.country.text(),
                self.state.text(),
                self.locality.text(),
                self.email.text(),
            ),
            Path(self.output.text()),
            self.days.value(),
            int(self.size.currentText()),
            INTERMEDIATE_CA if intermediate else ROOT_CA,
            "commercial_default",
            self._parent_profile_name() if intermediate else None,
            self.selected_path(self.root_cert) if intermediate else None,
            self.selected_path(self.root_key) if intermediate else None,
            self.selected_path(self.root_cert) if intermediate else None,
        )
        if intermediate:
            worker = self.run_worker(
                self.generate,
                CAService().create_intermediate,
                p,
                self.root_passphrase.text(),
                self.password.text(),
                success=self._creation_succeeded,
                failure=self._creation_failed,
            )
        else:
            worker = self.run_worker(
                self.generate,
                CAService().create,
                p,
                self.password.text(),
                success=self._creation_succeeded,
                failure=self._creation_failed,
            )
        if worker is not None:
            worker.signals.finished.connect(self.validate)

    def _creation_succeeded(self, result) -> None:
        output = result.output_dir or Path(self.output.text())
        if self.ca_type.currentText().startswith("Intermediate"):
            issuer = self._parent_profile_name()
            self.create_result.setText(
                "Intermediate Certificate Authority created successfully\n\n"
                f"Profile:\n{self.cn.text().strip()}\n\n"
                f"Signed by:\n{issuer}\n\n"
                f"Output directory:\n{output}\n\n"
                "Generated files:\n- intermediate-ca.crt\n- intermediate-ca.key\n- intermediate-ca.csr\n- root-ca.crt\n- ca-chain.crt\n- manifest.json\n\n"
                "Validation:\n- Root signature verified\n- CA:TRUE and pathlen:0 verified\n- Certificate/key match verified\n- CSR/key match verified\n- Chain order verified\n- Private key protected with mode 0600"
            )
        else:
            self.create_result.setText(
                "Root Certificate Authority created successfully.\n"
                f"Profile: {self.cn.text().strip()}\n"
                f"Output directory: {output}\n"
                "Generated files: root-ca.crt, root-ca.key, manifest.json"
            )
        self.create_result.setProperty("messageType", "success")
        self.create_result.show()
        self.status.clear()

    def _creation_failed(self, _message: str, category: str) -> None:
        intermediate = self.ca_type.currentText().startswith("Intermediate")
        self.create_result.setProperty("messageType", "error")
        self.create_result.setText(
            ("Intermediate CA generation unsuccessful. " if intermediate else "Root CA generation unsuccessful. ")
            + self._friendly_failure(category)
        )
        self.create_result.style().unpolish(self.create_result)
        self.create_result.style().polish(self.create_result)
        self.create_result.show()
        self.status.clear()

    def _ca_type_changed(self, label: str) -> None:
        intermediate = label.startswith("Intermediate")
        for secret in (self.root_passphrase, self.password, self.confirm):
            secret.clear()
            secret.setEchoMode(secret.EchoMode.Password)
        self.create_result.clear()
        self.create_result.hide()
        self.parent_section.setVisible(intermediate)
        self.create_form.setRowVisible(self.parent_source, intermediate)
        self.create_form.setRowVisible(self.root_profile, intermediate)
        for field in (self.root_cert, self.root_key):
            self.create_form.setRowVisible(field.parentWidget(), intermediate)
        self.create_form.setRowVisible(self.root_passphrase, intermediate)
        self.root_warning.setVisible(not intermediate)
        self.details_section.findChild(QLabel, "sectionTitle").setText(
            "Intermediate CA identity" if intermediate else "Certificate identity"
        )
        self.protection_section.findChild(QLabel, "sectionTitle").setText(
            "Intermediate private-key protection" if intermediate else "Private-key protection"
        )
        self.create_form.labelForField(self.cn).setText("Intermediate CA Common Name *" if intermediate else "Root CA Common Name *")
        self.create_form.labelForField(self.password).setText(
            "Intermediate key passphrase *" if intermediate else "Private-key passphrase *"
        )
        self.create_form.labelForField(self.confirm).setText(
            "Confirm Intermediate key passphrase *" if intermediate else "Confirm passphrase *"
        )
        self.generate.setText("Generate Intermediate Certificate Authority" if intermediate else "Create Root Certificate Authority")
        if intermediate:
            self._load_managed_roots()
            self._parent_source_changed(self.parent_source.currentText())
        else:
            self.root_cert.clear()
            self.root_key.clear()
        self._apply_ca_defaults(intermediate)
        self._update_output()
        self.validate()

    def _load_managed_roots(self) -> None:
        current = self.root_profile.currentData()
        self.root_profile.blockSignals(True)
        self.root_profile.clear()
        self.root_profile.addItem("Select a managed Root CA Profile…", None)
        for profile in LibraryService(self._output_root).root_profiles():
            subject = profile.manifest.get("certificate_subject") or {}
            cn = subject.get("CN", "Unknown CN") if isinstance(subject, dict) else "Unknown CN"
            expiry = profile.manifest.get("not_after") or "Unknown expiry"
            size = profile.manifest.get("key_size") or "Unknown"
            label = f"{profile.name} — CN={cn} — {size}-bit — expires {expiry}"
            tooltip = (
                f"Profile: {profile.name}\nCommon Name: {cn}\nKey size: {size}-bit\n"
                f"Expiry: {expiry}\nDirectory: {profile.directory}"
            )
            self.root_profile.addItem(label, str(profile.directory))
            self.root_profile.setItemData(
                self.root_profile.count() - 1,
                tooltip,
                Qt.ItemDataRole.ToolTipRole,
            )
        if current:
            index = self.root_profile.findData(current)
            self.root_profile.setCurrentIndex(max(index, 0))
        self.root_profile.blockSignals(False)
        self._managed_root_selected(self.root_profile.currentIndex())

    def _managed_root_selected(self, _index: int) -> None:
        if not self.parent_source.currentText().startswith("Managed"):
            return
        raw = self.root_profile.currentData()
        resolved = resolve_root_ca_files(Path(raw)) if raw else None
        self.root_cert.setText(str(resolved[0]) if resolved else "")
        self.root_key.setText(str(resolved[1]) if resolved else "")
        self.validate()

    def _parent_source_changed(self, label: str) -> None:
        managed = label.startswith("Managed")
        self.create_form.setRowVisible(self.root_profile, managed)
        self.root_cert.parentWidget().setEnabled(not managed)
        self.root_key.parentWidget().setEnabled(not managed)
        if managed:
            self._managed_root_selected(self.root_profile.currentIndex())
        else:
            self.root_cert.clear()
            self.root_key.clear()
        self.root_passphrase.clear()
        self.validate()

    def _parent_profile_name(self) -> str:
        if self.parent_source.currentText().startswith("Managed") and self.root_profile.currentData():
            profile = next((item for item in LibraryService(self._output_root).root_profiles() if str(item.directory) == self.root_profile.currentData()), None)
            if profile:
                return profile.name
        return Path(self.root_cert.text()).parent.name if self.root_cert.text() else "Manual Root CA"

    @staticmethod
    def _friendly_failure(category: str) -> str:
        guidance = {
            "CertificateKeyMismatchError": "The selected Root certificate and private key do not match, or the Root passphrase is incorrect.",
            "OpenSSLExecutionError": "The selected key could not be opened. Verify the Root CA passphrase and input files.",
            "InvalidCertificatePurposeError": "The selected parent certificate is not a valid Root Certificate Authority.",
            "ValueError": "Review the parent Root CA, validity, passphrases, and Intermediate CA details.",
            "FileExistsError": "A Certificate Authority profile already exists for this Common Name. Change the Common Name before creating another profile.",
        }
        return guidance.get(category, "Review the selected files and passphrases, then try again.")

    def _apply_ca_defaults(self, intermediate: bool) -> None:
        self.days.setValue(1825 if intermediate else 3650)
        self.size.setCurrentText("3072" if intermediate else "4096")

    def do_import(self):
        self.import_result.hide()
        self.import_result.clear()
        chain = Path(self.import_chain.text()) if self.import_chain.text() else None
        self.run_worker(
            self.import_button,
            CAService().import_ca,
            Path(self.import_cert.text()),
            Path(self.import_key.text()),
            Path(self.import_output.text()),
            self.import_password.text(),
            chain,
            success=self._import_succeeded,
        )

    def _import_succeeded(self, result) -> None:
        output = result.output_dir or Path(self.import_output.text())
        managed_files = ["ca.crt", "ca.key", "manifest.json"]
        if "chain" in result.files:
            managed_files.append("ca-chain.crt")
        self.import_result.setText(
            "Existing Certificate Authority validated and added to the Certificate Library.\n"
            f"Managed copy: {output}\n"
            f"Managed files: {', '.join(managed_files)}\n"
            "Original source files were not changed. No new certificate or private key was generated."
        )
        self.import_result.show()
        self.status.clear()
