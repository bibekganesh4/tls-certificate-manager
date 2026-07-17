from pathlib import Path
from PySide6.QtWidgets import QComboBox, QPushButton, QPlainTextEdit, QLabel, QLineEdit
from .common import BasePage, rsa_key_size_combo
from ...models.profiles import ServerProfile, Subject
from ...services.server_certificate_service import ServerCertificateService
from ...services.input_validation import (
    validate_dns,
    validate_ip,
    validate_key_size,
    validate_subject,
)
from ...exceptions import UnsafePathError
from ...security.secure_paths import managed_profile_directory
from ...settings import configured_workspace_root


class ServerCertificatePage(BasePage):
    def __init__(self):
        super().__init__(
            "Server Certificate",
            "Generate a TLS server certificate. The unencrypted key is set to 0600 and must remain filesystem-protected.",
        )
        self.section(
            "Server certificate configuration",
            "Configure the issuing authority, certificate identity, SANs, and managed output.",
            self.reset_section,
            "server certificate fields",
        )
        self.section("Issuing CA", "An Intermediate CA is recommended for routine leaf-certificate issuance.")
        self.issuing_type = QComboBox()
        self.issuing_type.setObjectName("server_issuing_ca_type")
        self.issuing_type.addItems(["Intermediate CA Profile — recommended", "Root CA Profile — allowed with warning", "External CA files"])
        self.form.addRow("Issuing CA type", self.issuing_type)
        self.ca_profile = self.path(
            "Issuing CA profile",
            "server_ca_profile",
            True,
            True,
            {"ca", "root_ca", "intermediate_ca", "certificate_authority"},
        )
        self.ca = self.path("Signing CA certificate *", "server_ca_cert", False, True)
        self.cakey = self.path("Signing CA private key *", "server_ca_key", False, True)
        self.root_ca = self.path("Root CA certificate", "server_root_ca", False, True)
        self.ca_chain = self.path("CA trust chain", "server_ca_chain", False, True)
        self.capass = self.line("CA passphrase *", "server_ca_passphrase", True)
        self.add_password_visibility_toggle(self.capass)
        self.section("Certificate identity", "The Common Name is also used as the managed profile name.")
        self.cn = self.line("Common Name *", "server_common_name")
        self.org = self.line("Organisation", "server_org")
        self.ou = self.line("Organisational Unit", "server_ou")
        self.country = self.line("Country", "server_country")
        self.state = self.line("State or Province", "server_state")
        self.locality = self.line("Locality", "server_locality")
        self.section("Subject Alternative Names", "Enter each DNS hostname or IP address clients actually use. At least one valid SAN is required.")
        guidance = QLabel(
            "One value per line. Whitespace and duplicate entries are removed. The Common Name does not replace SAN validation."
        )
        guidance.setWordWrap(True)
        guidance.setObjectName("sectionDescription")
        self.form.addRow(guidance)
        self.dns = QPlainTextEdit()
        self.dns.setMaximumHeight(72)
        self.dns.setObjectName("server_dns_sans")
        self.dns.setPlaceholderText("One DNS name per line")
        self.form.addRow("DNS SANs", self.dns)
        self.ips = QPlainTextEdit()
        self.ips.setMaximumHeight(72)
        self.ips.setObjectName("server_ip_sans")
        self.ips.setPlaceholderText("One IP address per line")
        self.form.addRow("IP SANs", self.ips)
        self.section("Certificate settings", "Commercial defaults are applied initially and remain editable.")
        self.days = self.spin("Validity (days)", "server_validity", 180)
        self.size = rsa_key_size_combo(3072)
        self.form.addRow("RSA key size", self.size)
        self.section("Output", "The managed directory is derived safely from the Common Name.")
        self.output = QLineEdit()
        self.output.setObjectName("server_output")
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Enter a Common Name to preview the managed profile directory")
        self.form.addRow("Managed profile directory", self.output)
        self._output_root = configured_workspace_root()
        self._update_output()
        self.generate = QPushButton("Generate Server Certificate")
        self.generate.setObjectName("generate_server_button")
        self.generate.setProperty("primary", True)
        self.generate.setEnabled(False)
        self.root.insertWidget(self.root.count() - 3, self.generate)
        self.generation_result = QLabel()
        self.generation_result.setObjectName("actionMessage")
        self.generation_result.setProperty("actionKey", "server_generation")
        self.generation_result.setWordWrap(True)
        self.generation_result.hide()
        self.root.insertWidget(self.root.count() - 3, self.generation_result)
        for w in (self.ca, self.cakey, self.capass, self.cn):
            w.textChanged.connect(self.validate)
        self.country.textChanged.connect(self.validate)
        self.dns.textChanged.connect(self.validate)
        self.ips.textChanged.connect(self.validate)
        self.size.editTextChanged.connect(self.validate)
        self.generate.clicked.connect(self.create)
        self.issuing_type.currentTextChanged.connect(self._issuing_type_changed)
        self.ca_profile.textChanged.connect(self._load_ca_profile)
        self.cn.textChanged.connect(self._update_output)
        notice = QLabel(
            "Security notice: server.key is intentionally unencrypted for unattended service startup. Keep it at 0600 and protect every deployed copy with authorised service-only access."
        )
        notice.setWordWrap(True)
        notice.setObjectName("warningPanel")
        self.root.insertWidget(self.root.count() - 3, notice)
        self.signing_warning = QLabel("Commercial policy recommends an Intermediate CA. Direct Root CA leaf signing is allowed but increases Root CA exposure.")
        self.signing_warning.setWordWrap(True)
        self.signing_warning.setObjectName("warningPanel")
        self.root.insertWidget(self.root.count() - 3, self.signing_warning)
        self._issuing_type_changed(self.issuing_type.currentText())

    def reset_section(self) -> None:
        for field in (
            self.ca,
            self.cakey,
            self.ca_profile,
            self.root_ca,
            self.ca_chain,
            self.capass,
            self.cn,
            self.org,
            self.ou,
            self.country,
            self.state,
            self.locality,
        ):
            field.clear()
        self.capass.setEchoMode(self.capass.EchoMode.Password)
        self.dns.clear()
        self.ips.clear()
        self.issuing_type.setCurrentIndex(0)
        self.days.setValue(180)
        self.size.setCurrentText("3072")
        self._update_output()
        self.generation_result.clear()
        self.generation_result.hide()
        self.status.clear()

    def _show_generation_result(self, text: str, kind: str) -> None:
        self.generation_result.setProperty("messageType", kind)
        self.generation_result.setText(text)
        self.generation_result.style().unpolish(self.generation_result)
        self.generation_result.style().polish(self.generation_result)
        self.generation_result.show()
        self.status.clear()

    def _generation_succeeded(self, result) -> None:
        output = result.output_dir or Path(self.output.text())
        files = ["ca.crt", "server.crt", "server.key", "server.csr", "manifest.json"]
        if self.issuing_type.currentIndex() == 0:
            files[1:1] = ["root-ca.crt", "ca-chain.crt"]
            files.insert(-1, "server-fullchain.crt")
        self._show_generation_result(
            "Server certificate generated successfully.\n"
            f"Profile: {self.cn.text().strip()}\n"
            f"Saved to: {output}\n"
            f"Generated files: {', '.join(files)}\n"
            "Validation passed: CA chain, server purpose, SAN requirement, and certificate/private-key match.\n"
            "Security: server.key is unencrypted for unattended startup and protected with mode 0600."
            + ("\nWarning: this leaf was signed directly by a Root CA; an Intermediate CA is recommended for routine issuance." if self.issuing_type.currentIndex() == 1 else ""),
            "success",
        )

    def _generation_failed(self, _message: str, _category: str) -> None:
        self._show_generation_result(
            "Server certificate generation unsuccessful. Check the CA certificate, CA private key, passphrase, SAN values, and output directory.",
            "error",
        )

    def _update_output(self):
        try:
            output = managed_profile_directory(
                self._output_root, "server-certificates", self.cn.text()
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
        managed = not label.startswith("External")
        self.form.setRowVisible(self.ca_profile.parentWidget(), managed)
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

    def values(self, w, casefold=False):
        values = []
        seen = set()
        for raw in w.toPlainText().splitlines():
            value = raw.strip()
            marker = value.casefold() if casefold else value
            if value and marker not in seen:
                values.append(value)
                seen.add(marker)
        return values

    def validate(self):
        dns, ips = self.values(self.dns, casefold=True), self.values(self.ips)
        output_available = False
        subject_valid = False
        key_size_valid = False
        try:
            validate_subject(Subject(self.cn.text(), country=self.country.text()))
            subject_valid = True
            validate_key_size(int(self.size.currentText()))
            key_size_valid = True
            output = managed_profile_directory(
                self._output_root, "server-certificates", self.cn.text()
            )
            output_available = not output.exists() or not any(output.iterdir())
        except (OSError, ValueError, UnsafePathError):
            pass
        ok = (
            all(
                [
                    self.ca.text(),
                    self.cakey.text(),
                    self.capass.text(),
                    self.cn.text(),
                    self.output.text(),
                ]
            )
            and subject_valid
            and key_size_valid
            and output_available
            and bool(dns or ips)
            and all(map(validate_dns, dns))
            and all(map(validate_ip, ips))
        )
        self.generate.setEnabled(ok)
        if ok:
            self.status.clear()
        elif self.output.text() and not output_available:
            self.status.setText(
                "A Server Certificate profile already exists for this Common Name.\n"
                f"Existing directory: {self.output.text()}\nChange the Common Name before creating a separate profile."
            )
        else:
            self.status.setText(
                "Complete required fields, enter an RSA key size from 2048 to "
                "16384 bits, and provide at least one valid DNS or IP SAN."
            )

    def create(self):
        self.generation_result.clear()
        self.generation_result.hide()
        p = ServerProfile(
            self.cn.text().strip(),
            Subject(
                self.cn.text(),
                self.org.text(),
                self.ou.text(),
                self.country.text(),
                self.state.text(),
                self.locality.text(),
            ),
            self.selected_path(self.ca),
            self.selected_path(self.cakey),
            Path(self.output.text()),
            self.values(self.dns, casefold=True),
            self.values(self.ips),
            self.days.value(),
            int(self.size.currentText()),
            "commercial_default",
            "intermediate" if self.issuing_type.currentIndex() == 0 else "root",
            self.selected_path(self.root_ca) if self.root_ca.text() else None,
            self.selected_path(self.ca_chain) if self.ca_chain.text() else None,
        )
        self.run_worker(
            self.generate,
            ServerCertificateService().create,
            p,
            self.capass.text(),
            success=self._generation_succeeded,
            failure=self._generation_failed,
        )
