from pathlib import Path
from PySide6.QtWidgets import QCheckBox, QComboBox, QLabel, QLineEdit, QPushButton
from .common import BasePage, rsa_key_size_combo
from ...models.profiles import ClientProfile, Subject
from ...services.client_certificate_service import ClientCertificateService
from ...services.input_validation import validate_key_size, validate_subject
from ...exceptions import UnsafePathError
from ...security.secure_paths import managed_profile_directory
from ...settings import configured_workspace_root


class ClientCertificatePage(BasePage):
    def __init__(self):
        super().__init__(
            "Client Certificate",
            "Generate an MQTT client certificate and optional PKCS#12 bundle. Passphrases are never stored.",
        )
        self.section(
            "Client certificate configuration",
            "Configure the issuing authority, client identity, key protection, and managed output.",
            self.reset_section,
            "client certificate fields",
        )
        self.section("Issuing CA", "An Intermediate CA is recommended for routine leaf-certificate issuance.")
        self.issuing_type = QComboBox()
        self.issuing_type.setObjectName("client_issuing_ca_type")
        self.issuing_type.addItems(["Intermediate CA Profile — recommended", "Root CA Profile — allowed with warning", "External CA files"])
        self.form.addRow("Issuing CA type", self.issuing_type)
        self.ca_profile = self.path(
            "Issuing CA profile",
            "client_ca_profile",
            True,
            True,
            {"ca", "root_ca", "intermediate_ca", "certificate_authority"},
        )
        self.ca = self.path("Signing CA certificate *", "client_ca_cert", False, True)
        self.cakey = self.path("Signing CA private key *", "client_ca_key", False, True)
        self.root_ca = self.path("Root CA certificate", "client_root_ca", False, True)
        self.ca_chain = self.path("CA trust chain", "client_ca_chain", False, True)
        self.capass = self.line("CA passphrase *", "client_ca_passphrase", True)
        self.add_password_visibility_toggle(self.capass)
        self.section("Client identity", "The Common Name is also used as the managed profile name; MQTT Client Identifier remains separate metadata.")
        self.cn = self.line("Common Name *", "client_common_name")
        self.clientid = self.line("MQTT client identifier *", "client_identifier")
        self.org = self.line("Organisation", "client_org")
        self.ou = self.line("Organisational Unit", "client_ou")
        self.section("Certificate settings", "Commercial defaults are applied initially and remain editable.")
        self.days = self.spin("Validity (days)", "client_validity", 180)
        self.size = rsa_key_size_combo(3072)
        self.form.addRow("RSA key size", self.size)
        self.encrypt = QCheckBox("Encrypt client private key")
        self.encrypt.setObjectName("encrypt_client_private_key")
        self.encrypt.setToolTip("When selected, client.key requires this passphrase to open.")
        self.form.addRow(self.encrypt)
        self.keypass = self.line("Private-key passphrase", "client_key_passphrase", True)
        self.add_password_visibility_toggle(self.keypass)
        self.p12 = QCheckBox("Generate PKCS#12 bundle")
        self.p12.setObjectName("generate_client_pkcs12")
        self.p12.setToolTip("When selected, client.p12 is added to the generated profile.")
        self.form.addRow(self.p12)
        self.p12pass = self.line("PKCS#12 export passphrase", "client_p12_password", True)
        self.add_password_visibility_toggle(self.p12pass)
        self.output_preview = QLabel()
        self.output_preview.setObjectName("client_output_preview")
        self.output_preview.setWordWrap(True)
        self.form.addRow("Files to generate", self.output_preview)
        self.section("Output", "The managed directory is derived safely from the Common Name.")
        self.output = QLineEdit()
        self.output.setObjectName("client_output")
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Enter a Common Name to preview the managed profile directory")
        self.form.addRow("Managed profile directory", self.output)
        self._output_root = configured_workspace_root()
        self._update_output()
        self.generate = QPushButton("Generate Client Certificate")
        self.generate.setObjectName("generate_client_button")
        self.generate.setProperty("primary", True)
        self.generate.setEnabled(False)
        self.root.insertWidget(self.root.count() - 3, self.generate)
        self.status.setObjectName("actionMessage")
        for w in (
            self.clientid,
            self.ca,
            self.cakey,
            self.capass,
            self.cn,
            self.output,
            self.keypass,
            self.p12pass,
        ):
            w.textChanged.connect(self.validate)
        self.encrypt.toggled.connect(self._encryption_toggled)
        self.p12.toggled.connect(self._pkcs12_toggled)
        self.size.editTextChanged.connect(self.validate)
        self.generate.clicked.connect(self.create)
        self.cn.textChanged.connect(self._update_output)
        self.issuing_type.currentTextChanged.connect(self._issuing_type_changed)
        self.ca_profile.textChanged.connect(self._load_ca_profile)
        self._sync_option_state()
        self.signing_warning = QLabel("Commercial policy recommends an Intermediate CA. Direct Root CA leaf signing is allowed but exposes the Root CA for routine issuance.")
        self.signing_warning.setWordWrap(True)
        self.signing_warning.setObjectName("warningPanel")
        self.root.insertWidget(self.root.count() - 3, self.signing_warning)
        self._issuing_type_changed(self.issuing_type.currentText())

    def reset_section(self) -> None:
        for field in (
            self.clientid,
            self.ca,
            self.cakey,
            self.ca_profile,
            self.root_ca,
            self.ca_chain,
            self.capass,
            self.cn,
            self.org,
            self.ou,
            self.keypass,
            self.p12pass,
        ):
            field.clear()
        for field in (self.capass, self.keypass, self.p12pass):
            field.setEchoMode(field.EchoMode.Password)
        self.issuing_type.setCurrentIndex(0)
        self.days.setValue(180)
        self.size.setCurrentText("3072")
        self.encrypt.setChecked(False)
        self.p12.setChecked(False)
        self._update_output()
        self.status.clear()
        self.status.hide()

    def _encryption_toggled(self, enabled: bool) -> None:
        if not enabled:
            self.keypass.clear()
            self.keypass.setEchoMode(self.keypass.EchoMode.Password)
        self._sync_option_state()

    def _pkcs12_toggled(self, enabled: bool) -> None:
        if not enabled:
            self.p12pass.clear()
            self.p12pass.setEchoMode(self.p12pass.EchoMode.Password)
        self._sync_option_state()

    def _sync_option_state(self) -> None:
        self.keypass.setEnabled(self.encrypt.isChecked())
        self.p12pass.setEnabled(self.p12.isChecked())
        self.keypass.setPlaceholderText(
            "At least 8 characters" if self.encrypt.isChecked() else "Enable key encryption first"
        )
        self.p12pass.setPlaceholderText(
            "Required for client.p12"
            if self.p12.isChecked()
            else "Enable PKCS#12 generation first"
        )
        files = ["ca.crt", "client.crt", "client.key", "client.csr", "manifest.json"]
        if self.issuing_type.currentIndex() == 0:
            files[1:1] = ["root-ca.crt", "ca-chain.crt"]
        if self.p12.isChecked():
            files.insert(4, "client.p12")
        protection = "encrypted" if self.encrypt.isChecked() else "unencrypted"
        self.output_preview.setText(
            f"{', '.join(files)}\nclient.key: {protection}; client.p12: "
            f"{'included' if self.p12.isChecked() else 'not requested'}"
        )
        self.validate()

    def _update_output(self):
        try:
            output = managed_profile_directory(
                self._output_root, "client-certificates", self.cn.text()
            )
            self.output.setText(str(output))
        except (ValueError, UnsafePathError):
            self.output.clear()
        if hasattr(self, "generate"):
            self.validate()

    def set_output_root(self, root: Path) -> None:
        self._output_root = Path(root)
        self._update_output()

    def _issuing_type_changed(self, label: str) -> None:
        self.form.setRowVisible(self.ca_profile.parentWidget(), not label.startswith("External"))
        self.signing_warning.setVisible(label.startswith("Root"))
        self.validate()

    def _load_ca_profile(self, raw: str) -> None:
        directory = self.selected_path(self.ca_profile)
        if not directory.is_dir() or directory.is_symlink():
            return
        intermediate = directory / "intermediate-ca.crt"
        if intermediate.is_file():
            self.ca.setText(str(intermediate))
            self.cakey.setText(str(directory / "intermediate-ca.key"))
            self.root_ca.setText(str(directory / "root-ca.crt"))
            self.ca_chain.setText(str(directory / "ca-chain.crt"))
            self.issuing_type.setCurrentIndex(0)
        else:
            root = directory / "root-ca.crt"
            self.ca.setText(str(root if root.is_file() else directory / "ca.crt"))
            key = directory / "root-ca.key"
            self.cakey.setText(str(key if key.is_file() else directory / "ca.key"))
            self.root_ca.clear()
            self.ca_chain.clear()
            self.issuing_type.setCurrentIndex(1)

    def validate(self):
        output_available = False
        subject_valid = False
        key_size_valid = False
        try:
            validate_subject(Subject(self.cn.text()))
            subject_valid = True
            validate_key_size(int(self.size.currentText()))
            key_size_valid = True
            output = managed_profile_directory(
                self._output_root, "client-certificates", self.cn.text()
            )
            output_available = not output.exists() or not any(output.iterdir())
        except (OSError, ValueError, UnsafePathError):
            pass
        ok = (
            all(
                w.text()
                for w in (
                    self.clientid,
                    self.ca,
                    self.cakey,
                    self.capass,
                    self.cn,
                    self.output,
                )
            )
            and subject_valid
            and key_size_valid
            and output_available
            and (not self.encrypt.isChecked() or len(self.keypass.text()) >= 8)
            and (not self.p12.isChecked() or bool(self.p12pass.text()))
        )
        self.generate.setEnabled(ok)
        if ok:
            self.status.clear()
            self.status.hide()
        elif self.output.text() and not output_available:
            self.status.setProperty("messageType", "error")
            self.status.setText(
                "A Client Certificate profile already exists for this Common Name.\n"
                f"Existing directory: {self.output.text()}\nChange the Common Name before creating a separate profile."
            )
            self.status.show()
        else:
            self.status.setProperty("messageType", "info")
            self.status.setText(
                "Complete required fields, enter an RSA key size from 2048 to "
                "16384 bits, and complete requested passphrase fields."
            )
            self.status.show()

    def create(self):
        encrypt_key = self.encrypt.isChecked()
        generate_pkcs12 = self.p12.isChecked()
        p = ClientProfile(
            self.cn.text().strip(),
            self.clientid.text(),
            Subject(self.cn.text(), self.org.text(), self.ou.text()),
            self.selected_path(self.ca),
            self.selected_path(self.cakey),
            Path(self.output.text()),
            self.days.value(),
            int(self.size.currentText()),
            encrypt_key,
            generate_pkcs12,
            "commercial_default",
            "intermediate" if self.issuing_type.currentIndex() == 0 else "root",
            self.selected_path(self.root_ca) if self.root_ca.text() else None,
            self.selected_path(self.ca_chain) if self.ca_chain.text() else None,
        )
        self.run_worker(
            self.generate,
            ClientCertificateService().create,
            p,
            self.capass.text(),
            self.keypass.text() if encrypt_key else "",
            self.p12pass.text() if generate_pkcs12 else "",
            success=lambda result: self._generation_succeeded(result, generate_pkcs12),
            failure=self._generation_failed,
        )

    def _generation_succeeded(self, result, requested_pkcs12: bool) -> None:
        output_dir = result.output_dir
        expected = ["ca.crt", "client.crt", "client.key", "client.csr", "manifest.json"]
        if output_dir is not None and (output_dir / "root-ca.crt").is_file():
            expected[1:1] = ["root-ca.crt", "ca-chain.crt"]
        if requested_pkcs12:
            expected.insert(4, "client.p12")
        missing = [
            name for name in expected if output_dir is None or not (output_dir / name).is_file()
        ]
        if missing:
            self._generation_failed("", "OutputValidationError")
            return
        self.status.setProperty("messageType", "success")
        self.status.setText(
            "Client certificate generated successfully.\n"
            f"Profile: {self.cn.text().strip()}\n"
            f"Output: {output_dir}\n"
            f"Generated files: {', '.join(expected)}\n"
            f"PKCS#12 bundle: {'created as client.p12' if requested_pkcs12 else 'not requested'}"
            + ("\nWarning: this leaf was signed directly by a Root CA; an Intermediate CA is recommended for routine issuance." if self.issuing_type.currentIndex() == 1 else "")
        )
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)
        self.status.show()

    def _generation_failed(self, _message: str, _category: str) -> None:
        self.status.setProperty("messageType", "error")
        self.status.setText(
            "Client certificate generation unsuccessful. Check the selected CA files, "
            "passphrases, requested options, and output directory, then try again."
        )
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)
        self.status.show()
