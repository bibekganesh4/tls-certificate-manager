from pathlib import Path
import shutil

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHeaderView,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QWidget,
    QVBoxLayout,
)

from ...settings import configured_workspace_root
from ...services.inspection_service import InspectionService
from ...services.library_service import LibraryService
from ...services.profile_download_service import ProfileDownloadService
from ..workers import OperationWorker
from .common import BasePage


class LibraryPage(BasePage):
    def __init__(self):
        super().__init__(
            "Certificate Library",
            "Inspect organised profiles held in the protected managed workspace.",
        )
        source_section = self.section(
            "Library source",
            "The managed workspace is fixed by the application and cannot be redirected.",
        )
        heading_actions = source_section.layout().itemAt(0).layout()
        icon_dir = Path(__file__).parents[2] / "resources" / "icons"
        self.refresh_button = QPushButton()
        self.refresh_button.setObjectName("libraryRefreshButton")
        self.refresh_button.setIcon(QIcon(str(icon_dir / "refresh.svg")))
        self.refresh_button.setFixedSize(28, 28)
        self.refresh_button.setToolTip("Refresh Certificate Library")
        self.refresh_button.setAccessibleName("Refresh Certificate Library")
        self.refresh_button.clicked.connect(self.refresh)
        heading_actions.addWidget(self.refresh_button)
        self.download_button = QPushButton()
        self.download_button.setObjectName("libraryDownloadButton")
        self.download_button.setIcon(QIcon(str(icon_dir / "export.svg")))
        self.download_button.setFixedSize(28, 28)
        self.download_button.setToolTip("Download selected profile(s)")
        self.download_button.setAccessibleName("Download selected profile folders")
        self.download_button.clicked.connect(self.download_selected_profiles)
        heading_actions.addWidget(self.download_button)
        self.delete_button = QPushButton()
        self.delete_button.setObjectName("libraryDeleteButton")
        self.delete_button.setIcon(QIcon(str(icon_dir / "delete.svg")))
        self.delete_button.setFixedSize(28, 28)
        self.delete_button.setToolTip("Delete selected profile")
        self.delete_button.setAccessibleName("Delete selected profile")
        self.delete_button.setProperty("destructive", True)
        self.delete_button.clicked.connect(self.delete_selected_profile)
        heading_actions.addWidget(self.delete_button)
        self.root_path = self.path("Managed library directory", "library_root")
        self.root_path.setText(str(configured_workspace_root()))
        self.root_path.setReadOnly(True)
        path_container = self.root_path.parentWidget()
        if path_container and path_container.layout() and path_container.layout().count() > 1:
            path_container.layout().itemAt(1).widget().hide()
        self.tree = QTreeWidget()
        self.tree.setObjectName("certificate_library_tree")
        self.tree.setHeaderLabels(["Profile / file", "Type / policy", "Expiry", "Location"])
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.tree.setMinimumHeight(440)
        self.tree.header().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.tree.header().setStretchLastSection(True)
        self.root.insertWidget(self.root.count() - 3, self.tree)
        self.summary = QLabel()
        self.summary.setObjectName("library_summary")
        self.root.insertWidget(self.root.count() - 3, self.summary)
        self.actions = QWidget()
        action_layout = QGridLayout(self.actions)
        action_layout.setContentsMargins(0, 0, 0, 0)
        for index, (text, callback) in enumerate([
            ("Inspect Selected Certificate", self.inspect_selected),
            ("Display PEM", self.display_pem),
        ]):
            button = QPushButton(text)
            if text == "Display PEM":
                button.setObjectName("libraryDisplayPemButton")
            button.clicked.connect(callback)
            action_layout.addWidget(button, 0, index)
        action_layout.setColumnStretch(0, 1)
        action_layout.setColumnStretch(1, 1)
        self.root.insertWidget(self.root.count() - 3, self.actions)
        self.delete_toast = QWidget()
        self.delete_toast.setObjectName("deleteToast")
        toast_layout = QHBoxLayout(self.delete_toast)
        toast_layout.setContentsMargins(10, 8, 10, 8)
        toast_icon = QLabel()
        toast_icon.setPixmap(
            QIcon(
                str(Path(__file__).parents[2] / "resources" / "icons" / "delete.svg")
            ).pixmap(18, 18)
        )
        toast_layout.addWidget(toast_icon)
        self.delete_toast_message = QLabel()
        self.delete_toast_message.setObjectName("deleteToastMessage")
        self.delete_toast_message.setWordWrap(True)
        toast_layout.addWidget(self.delete_toast_message, 1)
        self.delete_toast.hide()
        self.root.insertWidget(self.root.count() - 3, self.delete_toast)
        self.delete_toast_timer = QTimer(self)
        self.delete_toast_timer.setSingleShot(True)
        self.delete_toast_timer.setInterval(5000)
        self.delete_toast_timer.timeout.connect(self.delete_toast.hide)
        self.pem_copy_timer = QTimer(self)
        self.pem_copy_timer.setSingleShot(True)
        self.pem_copy_timer.setInterval(3000)
        self.pem_copy_timer.timeout.connect(self._clear_pem_copy_message)
        self.inspection_output = QPlainTextEdit()
        self.inspection_output.setObjectName("library_inspection_result")
        self.inspection_output.setReadOnly(True)
        self.inspection_output.setMaximumHeight(260)
        self.inspection_output.hide()
        self.root.insertWidget(self.root.count() - 3, self.inspection_output)
        self.pem_panel = QWidget()
        self.pem_panel.setObjectName("libraryPemPanel")
        pem_layout = QVBoxLayout(self.pem_panel)
        pem_layout.setContentsMargins(0, 8, 0, 0)
        pem_header = QHBoxLayout()
        self.pem_label = QLabel("PEM")
        self.pem_label.setObjectName("sectionTitle")
        pem_header.addWidget(self.pem_label)
        pem_header.addStretch()
        self.copy_pem_button = QPushButton("Copy PEM")
        self.copy_pem_button.setObjectName("libraryCopyPemButton")
        self.copy_pem_button.clicked.connect(self.copy_pem)
        pem_header.addWidget(self.copy_pem_button)
        pem_layout.addLayout(pem_header)
        self.pem_output = QPlainTextEdit()
        self.pem_output.setObjectName("libraryPemOutput")
        self.pem_output.setReadOnly(True)
        self.pem_output.setMinimumHeight(260)
        pem_layout.addWidget(self.pem_output)
        self.pem_panel.hide()
        self.root.insertWidget(self.root.count() - 3, self.pem_panel)
        self.tree.currentItemChanged.connect(self._selection_changed)
        self.refresh()

    def reset_section(self) -> None:
        self.root_path.setText(str(configured_workspace_root()))
        self.inspection_output.clear()
        self.inspection_output.hide()
        self.delete_toast.hide()
        self.pem_copy_timer.stop()
        self._clear_pem()
        self.status.clear()
        self.refresh()

    def set_output_root(self, root: Path) -> None:
        self.root_path.setText(str(root))
        self.refresh()

    def refresh(self):
        self.inspection_output.clear()
        self.inspection_output.hide()
        self._clear_pem()
        self.pem_copy_timer.stop()
        self.delete_toast_timer.stop()
        self.delete_toast.hide()
        self.status.clear()
        service = LibraryService(Path(self.root_path.text()))
        service.ensure_structure()
        profiles = service.discover()
        self.tree.clear()
        categories = {}
        subcategories = {}
        for profile in profiles:
            parent = categories.get(profile.category)
            if parent is None:
                parent = QTreeWidgetItem([profile.category, "", "", ""])
                categories[profile.category] = parent
                self.tree.addTopLevelItem(parent)
            profile_parent = parent
            if profile.subcategory:
                key = (profile.category, profile.subcategory)
                profile_parent = subcategories.get(key)
                if profile_parent is None:
                    profile_parent = QTreeWidgetItem([profile.subcategory, "CA category", "", ""])
                    subcategories[key] = profile_parent
                    parent.addChild(profile_parent)
            expiry = str(profile.manifest.get("not_after", ""))
            ca_type = str(profile.manifest.get("ca_type") or "")
            type_text = profile.profile_type
            if ca_type in {"root", "intermediate"}:
                type_text = (
                    f"{ca_type.title()} CA • RSA {profile.manifest.get('key_size', 'Unknown')}"
                    f" • pathlen:{profile.manifest.get('path_length', 'Unknown')}"
                )
            item = QTreeWidgetItem(
                [profile.name, type_text, expiry, str(profile.directory)]
            )
            item.setData(0, Qt.ItemDataRole.UserRole, str(profile.directory))
            if ca_type in {"root", "intermediate"}:
                subject = profile.manifest.get("certificate_subject") or {}
                issuer = profile.manifest.get("certificate_issuer") or {}
                tooltip = (
                    f"Common Name: {profile.manifest.get('common_name') or subject.get('CN') or profile.name}\n"
                    f"CA type: {ca_type.title()}\nSubject: {subject}\nIssuer: {issuer}\n"
                    f"Parent Root CA: {profile.manifest.get('parent_ca_profile') or 'Not applicable'}\n"
                    f"Validity: {profile.manifest.get('validity_days') or 'Legacy/unknown'} days\n"
                    f"Expiry: {expiry or 'Unknown'}\nRSA key size: {profile.manifest.get('key_size') or 'Unknown'}\n"
                    f"Path length: {profile.manifest.get('path_length')}\n"
                    f"Directory name: {profile.directory.name}\nExact path: {profile.directory}"
                )
                for column in range(4):
                    item.setToolTip(column, tooltip)
            profile_parent.addChild(item)
            for path in profile.files:
                kind = self._file_kind(path)
                child = QTreeWidgetItem([path.name, kind, "", str(path)])
                child.setData(0, Qt.ItemDataRole.UserRole, str(path))
                item.addChild(child)
        self.tree.expandToDepth(1)
        self.summary.setText(
            f"{len(profiles)} managed certificate profile(s) found under {service.root}."
        )

    def selected_path(self):
        items = self.tree.selectedItems()
        if not items:
            return None
        raw = items[0].data(0, Qt.ItemDataRole.UserRole)
        return Path(raw) if raw else None

    def selected_profile_directories(self) -> list[Path]:
        profiles: list[Path] = []
        for item in self.tree.selectedItems():
            raw = item.data(0, Qt.ItemDataRole.UserRole)
            if not raw:
                continue
            selected = Path(raw)
            candidate = selected if selected.is_dir() else selected.parent
            profile = self._validated_profile_directory(candidate)
            if profile is not None and profile not in profiles:
                profiles.append(profile)
        return profiles

    def download_selected_profiles(self) -> None:
        profiles = self.selected_profile_directories()
        if not profiles:
            self.status.setText("Select one or more complete certificate profiles to download.")
            return
        destination = QFileDialog.getExistingDirectory(
            self,
            "Choose profile download destination",
            str(Path.home() / "Downloads"),
        )
        if not destination:
            return
        names = "\n".join(f"• {profile.name}" for profile in profiles)
        answer = QMessageBox.warning(
            self,
            "Download decrypted certificate profiles?",
            "The downloaded folders will contain normal readable certificate files and may "
            "include private keys or PKCS#12 bundles.\n\n"
            f"Selected profiles:\n{names}\n\n"
            "Store the downloaded copies securely. Continue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        worker = OperationWorker(
            ProfileDownloadService().download,
            profiles,
            Path(destination),
            Path(self.root_path.text()),
        )
        self.download_button.setEnabled(False)
        worker.signals.success.connect(self._download_succeeded)
        worker.signals.failure.connect(self._download_failed)
        worker.signals.finished.connect(lambda: self.download_button.setEnabled(True))
        self.start_operation_worker(worker)

    def _download_succeeded(self, paths: list[Path]) -> None:
        names = ", ".join(path.name for path in paths)
        self.status.setText(
            f"Downloaded {len(paths)} profile folder(s): {names}. "
            "These copies are plaintext; store them securely."
        )

    def _download_failed(self, message: str, _category: str) -> None:
        self.status.setText(f"Profile download failed: {message}")

    def open_selected(self):
        path = self.selected_path()
        if path:
            QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(path if path.is_dir() else path.parent))
            )

    def copy_path(self):
        path = self.selected_path()
        if path:
            QGuiApplication.clipboard().setText(str(path))

    def inspect_selected(self):
        path = self.selected_path()
        if not path or path.suffix.lower() not in {".crt", ".pem", ".cer", ".der"}:
            self.status.setText("Select a certificate file to inspect.")
            return
        worker = OperationWorker(InspectionService().inspect_file, path)
        self.inspection_output.clear()
        self.inspection_output.hide()
        worker.signals.success.connect(self._inspection_succeeded)
        worker.signals.failure.connect(
            lambda message, category: self.status.setText(f"{category}: {message}")
        )
        self.start_operation_worker(worker)

    def display_pem(self) -> None:
        path = self.selected_path()
        if not path or not path.is_file():
            self.status.setText("Select a public certificate, certificate chain, or CSR file.")
            return
        if path.is_symlink() or path.suffix.lower() in {".key", ".p12", ".pfx"}:
            self._clear_pem()
            self.status.setText(
                "Private keys and PKCS#12 contents cannot be displayed or copied."
            )
            return
        worker = OperationWorker(self._load_public_pem, path)
        worker.signals.success.connect(
            lambda pem: self._pem_succeeded(path, pem)
        )
        worker.signals.failure.connect(
            lambda _message, _category: self.status.setText(
                "The selected file does not contain displayable public PEM material."
            )
        )
        self.start_operation_worker(worker)

    @staticmethod
    def _load_public_pem(path: Path) -> str:
        data = path.read_bytes()
        if not data or len(data) > 10 * 1024 * 1024 or data.startswith(b"\xef\xbb\xbf"):
            raise ValueError("Unsafe or empty PEM file")
        if b"PRIVATE KEY" in data or b"PKCS12" in data or b"\x00" in data:
            raise ValueError("Private or binary material is not displayable")
        if not data.lstrip().startswith(b"-----BEGIN "):
            if path.suffix.lower() not in {".der", ".cer"}:
                raise ValueError("Not PEM encoded")
            data = InspectionService().inspect_certificate(path).pem.encode("ascii")
        allowed = (
            b"-----BEGIN CERTIFICATE-----",
            b"-----BEGIN CERTIFICATE REQUEST-----",
            b"-----BEGIN NEW CERTIFICATE REQUEST-----",
        )
        if not any(marker in data for marker in allowed):
            raise ValueError("Unsupported PEM type")
        text = data.decode("ascii").replace("\r\n", "\n").replace("\r", "\n")
        return text.rstrip("\n") + "\n"

    def _pem_succeeded(self, path: Path, pem: str) -> None:
        self.pem_label.setText(f"PEM — {path.name}")
        self.pem_label.setToolTip(str(path))
        self.pem_output.setPlainText(pem)
        self.pem_panel.show()
        self.status.setText(f"Displaying public PEM from {path.name}.")

    def copy_pem(self) -> None:
        pem = self.pem_output.toPlainText()
        if not pem or self.pem_panel.isHidden():
            self.status.setText("Display a public PEM file before copying.")
            return
        QGuiApplication.clipboard().setText(pem)
        self.status.setText("PEM copied to the clipboard.")
        self.pem_copy_timer.start()

    def _clear_pem_copy_message(self) -> None:
        if self.status.text() == "PEM copied to the clipboard.":
            self.status.clear()

    def _selection_changed(self, _current, _previous) -> None:
        self._clear_pem()

    def _clear_pem(self) -> None:
        self.pem_output.clear()
        self.pem_label.setText("PEM")
        self.pem_label.setToolTip("")
        self.pem_panel.hide()

    def delete_selected_profile(self) -> None:
        profile = self._selected_profile_directory()
        if profile is None:
            self._show_delete_toast(
                "Select a managed profile or one of its files before deleting.",
                failed=True,
            )
            return
        answer = QMessageBox.warning(
            self,
            "Delete certificate profile?",
            "This permanently deletes the complete profile directory and every file inside it:\n\n"
            f"{profile}\n\nThis action cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        name = profile.name
        try:
            if any(path.is_symlink() for path in profile.rglob("*")):
                raise ValueError("The profile contains symbolic links and was not deleted.")
            shutil.rmtree(profile)
            from ...security.vault import seal_active_vault

            seal_active_vault()
        except (OSError, ValueError) as exc:
            self._show_delete_toast(f"Profile deletion failed: {exc}", failed=True)
            return
        self.inspection_output.clear()
        self.inspection_output.hide()
        self._clear_pem()
        self.refresh()
        self._show_delete_toast(f"Profile deleted permanently: {name}")

    def _selected_profile_directory(self) -> Path | None:
        selected = self.selected_path()
        if selected is None:
            return None
        candidate = selected if selected.is_dir() else selected.parent
        return self._validated_profile_directory(candidate)

    def _validated_profile_directory(self, candidate: Path) -> Path | None:
        root = Path(self.root_path.text()).expanduser()
        if candidate.is_symlink() or root.is_symlink():
            return None
        try:
            resolved = candidate.resolve(strict=True)
            library_root = root.resolve(strict=True)
            relative = resolved.relative_to(library_root)
        except (OSError, ValueError):
            return None
        manifest = resolved / "manifest.json"
        if (
            resolved == library_root
            or len(relative.parts) < 2
            or not manifest.is_file()
            or manifest.is_symlink()
        ):
            return None
        return resolved

    def _show_delete_toast(self, message: str, failed: bool = False) -> None:
        self.delete_toast.setProperty("deleteState", "error" if failed else "deleted")
        self.delete_toast_message.setText(message)
        self.delete_toast.style().unpolish(self.delete_toast)
        self.delete_toast.style().polish(self.delete_toast)
        self.delete_toast.show()
        self.delete_toast_timer.start()

    def _inspection_succeeded(self, details: str) -> None:
        self.inspection_output.setPlainText(details)
        self.inspection_output.show()
        self.status.clear()

    @staticmethod
    def _file_kind(path):
        if path.suffix == ".key":
            return "Private key (hidden)"
        if path.suffix == ".crt":
            return "Certificate"
        if path.suffix == ".csr":
            return "CSR"
        if path.suffix == ".p12":
            return "PKCS#12 (hidden)"
        return "Metadata"
