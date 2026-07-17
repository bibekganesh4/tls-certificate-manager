from pathlib import Path
from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QWidget,
)
from .common import BasePage
from ...services.export_service import ExportService
from ...settings import configured_workspace_root


class ExportPage(BasePage):
    def __init__(self):
        super().__init__(
            "Export Bundles",
            "Create platform-neutral server or client bundles for manual deployment and download. CA private keys are never included.",
        )
        self.section(
            "Bundle configuration",
            "Select a managed or external profile and create a clean bundle for any compatible TLS platform.",
            self.reset_section,
            "bundle configuration",
        )
        self.kind = QComboBox()
        self.kind.addItems(["Server deployment", "Client certificate"])
        self.form.addRow("Bundle type", self.kind)
        self.source = self.path("Generated certificate profile", "export_source", True, True)
        self.dest = self.path("Export destination", "export_destination")
        self.dest.setText(str(configured_workspace_root() / "exports"))
        self.name = self.line("Client safe name", "export_client_name")
        self.name.setPlaceholderText("Optional — derived from the client profile when blank")
        self.p12 = QCheckBox("Include client.p12")
        self.form.addRow(self.p12)
        self.zip = QCheckBox("Also create ZIP")
        self.form.addRow(self.zip)
        self.button = QPushButton("Export Manual Deployment Bundle")
        self.button.setObjectName("export_button")
        self.button.setProperty("primary", True)
        self.button.setEnabled(False)
        self.open_button = QPushButton("Open Export Directory")
        self.open_button.setEnabled(False)
        actions = QWidget()
        action_layout = QHBoxLayout(actions)
        action_layout.setContentsMargins(0, 0, 0, 0)
        action_layout.setSpacing(8)
        for button in (self.button, self.open_button):
            button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            action_layout.addWidget(button)
        self.root.insertWidget(self.root.count() - 3, actions)
        self.preview = QLabel()
        self.preview.setObjectName("bundle_file_preview")
        self.preview.setWordWrap(True)
        self.root.insertWidget(self.root.count() - 3, self.preview)
        self.button.clicked.connect(self.export)
        self.open_button.clicked.connect(self.open_export)
        self.kind.currentIndexChanged.connect(self._update_form)
        self.source.textChanged.connect(self._update_form)
        self.dest.textChanged.connect(self._update_form)
        self.p12.toggled.connect(self._update_preview)
        self._last_export: Path | None = None
        self._update_form()

    def reset_section(self) -> None:
        self.kind.setCurrentIndex(0)
        self.source.clear()
        self.dest.setText(str(configured_workspace_root() / "exports"))
        self.name.clear()
        self.p12.setChecked(False)
        self.zip.setChecked(False)
        self._last_export = None
        self.open_button.setEnabled(False)
        self.status.clear()
        self._update_form()

    def set_output_root(self, root: Path) -> None:
        self.dest.setText(str(Path(root) / "exports"))

    def export(self):
        svc = ExportService()
        if self.kind.currentIndex() == 0:
            self.run_worker(
                self.button,
                svc.export_server,
                self.selected_path(self.source),
                Path(self.dest.text()),
                self.zip.isChecked(),
                success=self._export_complete,
            )
        else:
            self.run_worker(
                self.button,
                svc.export_client,
                self.selected_path(self.source),
                Path(self.dest.text()),
                self.name.text(),
                self.p12.isChecked(),
                self.zip.isChecked(),
                success=self._export_complete,
            )

    def _update_form(self) -> None:
        client = self.kind.currentIndex() == 1
        self.form.setRowVisible(self.name, client)
        self.form.setRowVisible(self.p12, client)
        self.button.setEnabled(
            bool(self.source.text().strip() and self.dest.text().strip())
        )
        self._last_export = None
        self.open_button.setEnabled(False)
        self._update_preview()

    def _update_preview(self) -> None:
        source = self.selected_path(self.source) if self.source.text().strip() else None
        if self.kind.currentIndex() == 0:
            files = ["ca.crt", "server.crt", "server.key", "manifest.json"]
            for name in ("root-ca.crt", "ca-chain.crt", "server-fullchain.crt"):
                if source is not None and (source / name).is_file():
                    files.append(name)
        else:
            files = ["ca.crt", "client.crt", "client.key", "manifest.json"]
            for name in ("root-ca.crt", "ca-chain.crt"):
                if source is not None and (source / name).is_file():
                    files.append(name)
            if self.p12.isChecked():
                files.append("client.p12")
        files += ["certificate-details.txt", "README.txt"]
        self.preview.setText("Downloadable bundle files: " + ", ".join(files))

    def _export_complete(self, path: Path) -> None:
        self._last_export = Path(path)
        self.status.setText(f"Bundle exported successfully:\n{path}")
        self.open_button.setEnabled(True)

    def open_export(self) -> None:
        if self._last_export:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._last_export)))
