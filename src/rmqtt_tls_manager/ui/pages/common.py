from pathlib import Path

from PySide6.QtCore import Qt, QThreadPool, Signal, Slot
from PySide6.QtGui import QIcon, QIntValidator
from PySide6.QtWidgets import (
    QFileDialog,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QFrame,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QComboBox,
    QAbstractItemView,
    QVBoxLayout,
    QWidget,
    QSizePolicy,
)
from ..workers import OperationWorker
from ...constants import KEY_SIZES, MAX_RSA_KEY_SIZE, MIN_RSA_KEY_SIZE
from ..dialogs.vault_browser_dialog import VaultBrowserDialog


class BoundedComboBox(QComboBox):
    """A compact combo whose popup cannot expand beyond the visible control."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.setMinimumContentsLength(12)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)

    def showPopup(self) -> None:
        popup_width = max(120, self.width())
        view = self.view()
        view.setTextElideMode(Qt.TextElideMode.ElideRight)
        view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        view.setFixedWidth(popup_width)
        super().showPopup()
        popup = view.window()
        popup.setMaximumWidth(popup_width)
        popup.resize(popup_width, popup.height())


def rsa_key_size_combo(default: int) -> QComboBox:
    """Return an editable RSA-size selector with recommended presets."""
    combo = QComboBox()
    combo.setEditable(True)
    combo.addItems([str(size) for size in KEY_SIZES])
    combo.setCurrentText(str(default))
    combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
    combo.setToolTip(
        "Choose a recommended size or type a custom value from "
        f"{MIN_RSA_KEY_SIZE} to {MAX_RSA_KEY_SIZE} bits."
    )
    editor = combo.lineEdit()
    if editor is not None:
        editor.setValidator(
            QIntValidator(MIN_RSA_KEY_SIZE, MAX_RSA_KEY_SIZE, combo)
        )
        editor.setPlaceholderText(f"{MIN_RSA_KEY_SIZE}–{MAX_RSA_KEY_SIZE}")
        editor.setAccessibleName("RSA key size in bits")
    return combo


class VaultPathEdit(QLineEdit):
    """Display a logical vault reference while retaining its runtime path privately."""

    selectedPathChanged = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._selected_path: Path | None = None
        self.textEdited.connect(self._external_text_edited)

    def _external_text_edited(self, text: str) -> None:
        self._selected_path = Path(text).expanduser() if text.strip() else None
        self.selectedPathChanged.emit(str(self._selected_path or ""))

    def setText(self, text: str) -> None:
        self._selected_path = Path(text).expanduser() if text.strip() else None
        super().setText(text)

    def set_external_path(self, path: str | Path) -> None:
        self._selected_path = Path(path).expanduser() if str(path).strip() else None
        super().setText(str(path))
        self.setToolTip(str(path))
        self.selectedPathChanged.emit(str(self._selected_path or ""))

    def set_vault_selection(self, path: Path, logical_name: str) -> None:
        self._selected_path = Path(path)
        super().setText(logical_name)
        self.setToolTip("Managed inside encrypted vault\n" + logical_name)
        self.selectedPathChanged.emit(str(self._selected_path))

    def selected_path(self) -> Path:
        if self._selected_path is not None:
            return self._selected_path
        return Path(self.text()).expanduser()

    def clear(self) -> None:
        self._selected_path = None
        super().clear()
        self.setToolTip("")
        self.selectedPathChanged.emit("")


class BasePage(QWidget):
    def __init__(self, title, description):
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setObjectName("pageScroll")
        scroll.setWidgetResizable(True)
        content = QWidget()
        content.setObjectName("pageContent")
        self.root = QVBoxLayout(content)
        self.root.setContentsMargins(28, 18, 28, 24)
        self.root.setSpacing(9)
        scroll.setWidget(content)
        outer.addWidget(scroll)
        desc = QLabel(description)
        desc.setObjectName("pageDescription")
        desc.setWordWrap(True)
        self.root.addWidget(desc)
        self.form_card, self.form = self._create_form_card()
        self.root.addWidget(self.form_card)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.status.setObjectName("resultPanel")
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        self.root.addWidget(self.progress)
        self.root.addWidget(self.status)
        self.root.addStretch()
        self._active_workers: set[OperationWorker] = set()

    def start_operation_worker(self, worker: OperationWorker) -> None:
        """Retain a QRunnable until its queued completion reaches this page."""
        self._active_workers.add(worker)
        worker.signals.completed.connect(self._release_operation_worker)
        QThreadPool.globalInstance().start(worker)

    def set_compact_mode(self, compact: bool) -> None:
        """Adapt form cards to narrow tiled windows without horizontal overflow."""
        margins = (16, 14, 16, 18) if compact else (28, 18, 28, 24)
        self.root.setContentsMargins(*margins)
        for form in self.findChildren(QFormLayout):
            form.setRowWrapPolicy(
                QFormLayout.RowWrapPolicy.WrapLongRows
                if compact
                else QFormLayout.RowWrapPolicy.DontWrapRows
            )

    @Slot(object)
    def _release_operation_worker(self, worker: OperationWorker) -> None:
        self._active_workers.discard(worker)

    @staticmethod
    def _create_form_card():
        card = QFrame()
        card.setObjectName("contentCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 14, 18, 16)
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        form.setHorizontalSpacing(22)
        form.setVerticalSpacing(8)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        card_layout.addLayout(form)
        return card, form

    def new_form_card(self):
        """Start a visually separate form card and make it the active form target."""
        card, self.form = self._create_form_card()
        self.root.insertWidget(self.root.count() - 3, card)
        return card

    def line(self, label, name, password=False, placeholder=""):
        w = QLineEdit()
        w.setObjectName(name)
        w.setPlaceholderText(placeholder)
        if password:
            w.setEchoMode(QLineEdit.EchoMode.Password)
        self.form.addRow(label, w)
        return w

    def add_password_visibility_toggle(
        self, field: QLineEdit, secret_label: str = "passphrase"
    ) -> None:
        """Add an accessible local show/hide control without retaining the secret."""
        icon_dir = Path(__file__).parents[2] / "resources" / "icons"
        action = field.addAction(
            QIcon(str(icon_dir / "eye.svg")), QLineEdit.ActionPosition.TrailingPosition
        )
        action.setToolTip(f"Show {secret_label}")

        def toggle_visibility() -> None:
            showing = field.echoMode() == QLineEdit.EchoMode.Normal
            field.setEchoMode(
                QLineEdit.EchoMode.Password if showing else QLineEdit.EchoMode.Normal
            )
            action.setIcon(QIcon(str(icon_dir / ("eye.svg" if showing else "eye-off.svg"))))
            action.setToolTip(
                f"Show {secret_label}" if showing else f"Hide {secret_label}"
            )

        action.triggered.connect(toggle_visibility)

    def section(self, title, description="", reset_callback=None, reset_label="section"):
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 6, 0, 2)
        layout.setSpacing(1)
        heading_row = QHBoxLayout()
        heading_row.setContentsMargins(0, 0, 0, 0)
        heading = QLabel(title)
        heading.setObjectName("sectionTitle")
        heading_row.addWidget(heading)
        heading_row.addStretch()
        if reset_callback is not None:
            icon_dir = Path(__file__).parents[2] / "resources" / "icons"
            reset = QPushButton()
            reset.setObjectName("sectionResetButton")
            reset.setIcon(QIcon(str(icon_dir / "reset.svg")))
            reset.setFixedSize(28, 28)
            reset.setToolTip(f"Reset {reset_label}")
            reset.setAccessibleName(f"Reset {reset_label}")
            reset.clicked.connect(reset_callback)
            heading_row.addWidget(reset)
        layout.addLayout(heading_row)
        if description:
            detail = QLabel(description)
            detail.setObjectName("sectionDescription")
            detail.setWordWrap(True)
            layout.addWidget(detail)
        self.form.addRow(box)
        return box

    def spin(self, label, name, default, low=1, high=36500):
        w = QSpinBox()
        w.setObjectName(name)
        w.setRange(low, high)
        w.setValue(default)
        self.form.addRow(label, w)
        return w

    def path(
        self,
        label,
        name,
        directory=True,
        managed=False,
        managed_profile_types: set[str] | None = None,
    ):
        box = QWidget()
        lay = QHBoxLayout(box)
        lay.setContentsMargins(0, 0, 0, 0)
        edit = VaultPathEdit()
        edit.setObjectName(name)
        external = QPushButton("External…" if managed else "Browse…")
        library = None

        if managed:
            library = QPushButton("Library…")
            library.setObjectName(f"{name}_library_button")
            library.setToolTip("Choose from the unlocked encrypted Certificate Library")

            def browse_library():
                dialog = VaultBrowserDialog(
                    select_directory=directory,
                    allowed_profile_types=managed_profile_types,
                    parent=self,
                )
                if dialog.exec() == QDialog.DialogCode.Accepted and dialog.selection:
                    edit.set_vault_selection(
                        dialog.selection.path, dialog.selection.logical_name
                    )

            library.clicked.connect(browse_library)
            edit.setReadOnly(True)

        def browse_external():
            value = (
                QFileDialog.getExistingDirectory(self, "Select external directory", "")
                if directory
                else QFileDialog.getOpenFileName(self, "Select external file", "")[0]
            )
            if value:
                edit.set_external_path(value)

        external.setProperty("secondary", True)
        external.setObjectName(f"{name}_external_button")
        external.clicked.connect(browse_external)
        lay.addWidget(edit)
        if library is not None:
            lay.addWidget(library)
        lay.addWidget(external)
        self.form.addRow(label, box)
        return edit

    @staticmethod
    def selected_path(field: QLineEdit) -> Path:
        if isinstance(field, VaultPathEdit):
            return field.selected_path()
        return Path(field.text()).expanduser()

    def run_worker(self, button, fn, *args, success=None, failure=None, **kwargs):
        worker = OperationWorker(fn, *args, **kwargs)
        button.setProperty("primary", True)
        button.style().unpolish(button)
        button.style().polish(button)
        button.setEnabled(False)
        self.progress.show()
        self.status.setText("Starting…")
        worker.signals.progress.connect(self.status.setText)
        worker.signals.success.connect(
            success
            if success is not None
            else lambda r: self.status.setText(f"Success: {getattr(r, 'message', r)}")
        )
        worker.signals.failure.connect(
            failure if failure is not None else lambda m, c: self.status.setText(f"{c}: {m}")
        )
        worker.signals.finished.connect(lambda: (button.setEnabled(True), self.progress.hide()))
        self.start_operation_worker(worker)
        return worker


class InfoPage(BasePage):
    def __init__(self, title, description):
        super().__init__(title, description)
