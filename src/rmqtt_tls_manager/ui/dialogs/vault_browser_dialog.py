"""Application-only browser for profiles and files in the unlocked vault."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
)

from ...services.library_service import LibraryProfile, LibraryService
from ...settings import configured_workspace_root


@dataclass(frozen=True)
class VaultSelection:
    path: Path
    logical_name: str
    profile: LibraryProfile


class VaultBrowserDialog(QDialog):
    """Select a managed profile or one recognised file without a system dialog."""

    def __init__(
        self,
        *,
        select_directory: bool,
        allowed_profile_types: set[str] | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self.select_directory = select_directory
        self.allowed_profile_types = allowed_profile_types
        self.selection: VaultSelection | None = None
        self.setWindowTitle("Choose from Certificate Library")
        self.setMinimumSize(620, 430)
        self.resize(760, 520)

        layout = QVBoxLayout(self)
        guidance = QLabel(
            "Select a managed profile from the unlocked encrypted vault. "
            "Use External Browse in the form for files stored outside the app."
        )
        guidance.setWordWrap(True)
        guidance.setObjectName("sectionDescription")
        layout.addWidget(guidance)

        self.tree = QTreeWidget()
        self.tree.setObjectName("vaultBrowserTree")
        self.tree.setHeaderLabels(["Certificate Library", "Type", "File"])
        self.tree.setColumnWidth(0, 330)
        self.tree.setAlternatingRowColors(True)
        layout.addWidget(self.tree, 1)

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Open
            | QDialogButtonBox.StandardButton.Cancel
        )
        self.open_button = self.buttons.button(QDialogButtonBox.StandardButton.Open)
        self.open_button.setText("Select Profile" if select_directory else "Select File")
        self.open_button.setProperty("primary", True)
        self.open_button.setEnabled(False)
        self.buttons.accepted.connect(self._accept_selection)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

        self.tree.currentItemChanged.connect(self._selection_changed)
        self.tree.itemDoubleClicked.connect(lambda *_: self._accept_selection())
        self._populate()

    def _populate(self) -> None:
        categories: dict[tuple[str, str], QTreeWidgetItem] = {}
        for profile in LibraryService(configured_workspace_root()).discover():
            if (
                self.allowed_profile_types is not None
                and profile.profile_type not in self.allowed_profile_types
            ):
                continue
            key = (profile.category, profile.subcategory or "Profiles")
            parent = categories.get(key)
            if parent is None:
                category = next(
                    (
                        self.tree.topLevelItem(index)
                        for index in range(self.tree.topLevelItemCount())
                        if self.tree.topLevelItem(index).text(0) == key[0]
                    ),
                    None,
                )
                if category is None:
                    category = QTreeWidgetItem([key[0]])
                    category.setFlags(category.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                    self.tree.addTopLevelItem(category)
                parent = QTreeWidgetItem([key[1]])
                parent.setFlags(parent.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                category.addChild(parent)
                categories[key] = parent

            profile_item = QTreeWidgetItem(
                [profile.name, profile.profile_type.replace("_", " ").title(), ""]
            )
            profile_item.setData(0, Qt.ItemDataRole.UserRole, profile)
            profile_item.setToolTip(0, str(profile.directory))
            parent.addChild(profile_item)
            for path in profile.files:
                child = QTreeWidgetItem([path.name, "Managed file", path.name])
                child.setData(0, Qt.ItemDataRole.UserRole, (profile, path))
                child.setToolTip(0, str(path))
                profile_item.addChild(child)
        self.tree.expandToDepth(1)

    def _selection_changed(self, item: QTreeWidgetItem | None, _previous) -> None:
        data = item.data(0, Qt.ItemDataRole.UserRole) if item is not None else None
        valid = isinstance(data, LibraryProfile) if self.select_directory else (
            isinstance(data, tuple) and len(data) == 2
        )
        self.open_button.setEnabled(valid)

    def _accept_selection(self) -> None:
        item = self.tree.currentItem()
        data = item.data(0, Qt.ItemDataRole.UserRole) if item is not None else None
        if self.select_directory and isinstance(data, LibraryProfile):
            self.selection = VaultSelection(
                data.directory,
                f"Certificate Library / {data.category} / {data.name}",
                data,
            )
        elif not self.select_directory and isinstance(data, tuple) and len(data) == 2:
            profile, path = data
            self.selection = VaultSelection(
                path,
                f"Certificate Library / {profile.category} / {profile.name} / {path.name}",
                profile,
            )
        else:
            return
        self.accept()
