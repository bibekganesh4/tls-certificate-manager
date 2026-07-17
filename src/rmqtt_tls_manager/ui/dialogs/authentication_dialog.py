from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ... import __version__
from ...constants import APP_NAME
from ...security.authentication import AuthenticationService
from .recovery_dialog import RecoveryDialog


class AuthenticationDialog(QDialog):
    MAX_ATTEMPTS = 5

    def __init__(self, service: AuthenticationService, parent=None):
        super().__init__(parent)
        self.service = service
        self.first_run = not service.is_configured()
        self.vault_key: bytes | None = None
        self.recovery_key_to_show: str | None = None
        self.attempts = 0
        self._icon_dir = Path(__file__).parents[2] / "resources" / "icons"
        self._image_dir = Path(__file__).parents[2] / "resources" / "images"

        self.setObjectName("authenticationWindow")
        self.setWindowTitle(
            f"Protect {APP_NAME}"
            if self.first_run
            else f"Unlock {APP_NAME}"
        )
        self.setWindowIcon(QIcon(str(self._image_dir / "app-icon.png")))
        self.setModal(True)
        self.setMinimumSize(900, 580)
        self.resize(1180, 680)
        self.setSizeGripEnabled(True)

        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_brand_panel(), 5)
        root.addWidget(self._build_authentication_panel(), 6)

        self.password.returnPressed.connect(self.authenticate)
        self.confirm.returnPressed.connect(self.authenticate)
        self.password.setFocus()

    def _build_brand_panel(self) -> QWidget:
        panel = QFrame()
        panel.setObjectName("authenticationBrandPanel")
        panel.setMinimumWidth(300)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(48, 46, 42, 40)
        layout.setSpacing(0)

        product = QLabel()
        product.setObjectName("authenticationBrandImage")
        product.setAlignment(Qt.AlignmentFlag.AlignCenter)
        product.setAccessibleName(f"{APP_NAME} brand logo")
        brand_source = QPixmap(str(self._image_dir / "brand-lockup.png"))
        product.setPixmap(
            brand_source.scaled(
                310,
                155,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        )
        product.setFixedSize(310, 155)
        layout.addWidget(product, alignment=Qt.AlignmentFlag.AlignHCenter)
        layout.addSpacing(18)

        lead = QLabel(
            "A protected, offline workspace for creating and managing "
            "TLS certificate infrastructure."
        )
        lead.setObjectName("authenticationProductLead")
        lead.setWordWrap(True)
        layout.addWidget(lead)
        layout.addSpacing(34)

        for text in (
            "Encrypted local certificate vault",
            "Offline OpenSSL certificate operations",
            "Manual, validated TLS deployment workflows",
        ):
            row = QHBoxLayout()
            row.setSpacing(11)
            marker = QLabel("✓")
            marker.setObjectName("authenticationFeatureIcon")
            marker.setFixedSize(24, 24)
            marker.setAlignment(Qt.AlignmentFlag.AlignCenter)
            feature = QLabel(text)
            feature.setObjectName("authenticationFeatureText")
            feature.setWordWrap(True)
            row.addWidget(marker)
            row.addWidget(feature, 1)
            layout.addLayout(row)
            layout.addSpacing(13)

        layout.addStretch()
        version = QLabel(f"Version {__version__}  •  Developed by Bibek Ganesh")
        version.setObjectName("authenticationVersion")
        layout.addWidget(version)
        return panel

    def _build_authentication_panel(self) -> QWidget:
        panel = QWidget()
        panel.setObjectName("authenticationFormPanel")
        outer = QVBoxLayout(panel)
        outer.setContentsMargins(34, 36, 42, 36)
        outer.addStretch()

        card = QFrame()
        card.setObjectName("authenticationCard")
        card.setMinimumWidth(390)
        card.setMaximumWidth(460)
        card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(38, 36, 38, 34)
        layout.setSpacing(0)

        eyebrow = QLabel("SECURE WORKSPACE")
        eyebrow.setObjectName("authenticationEyebrow")
        layout.addWidget(eyebrow)
        layout.addSpacing(10)

        title = QLabel(
            "Create master password"
            if self.first_run
            else "Welcome back"
        )
        title.setObjectName("authenticationTitle")
        title.setWordWrap(True)
        title.setMinimumHeight(38)
        layout.addWidget(title)
        layout.addSpacing(9)

        guidance = QLabel(
            "Set a strong password to protect access to this application and its "
            "encrypted certificate vault."
            if self.first_run
            else "Enter your master password to unlock the encrypted certificate workspace."
        )
        guidance.setObjectName("authenticationGuidance")
        guidance.setWordWrap(True)
        layout.addWidget(guidance)
        layout.addSpacing(27)

        layout.addWidget(self._field_label("Master password"))
        layout.addSpacing(7)
        self.password = QLineEdit()
        self.password.setObjectName("masterPassword")
        self.password.setPlaceholderText("Enter master password")
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setClearButtonEnabled(False)
        self.password.setMinimumHeight(42)
        self.password.setAccessibleName("Master password")
        self._add_password_visibility_toggle(self.password)
        layout.addWidget(self.password)

        self.confirm_label = self._field_label("Confirm master password")
        self.confirm = QLineEdit()
        self.confirm.setObjectName("masterPasswordConfirmation")
        self.confirm.setPlaceholderText("Re-enter master password")
        self.confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm.setClearButtonEnabled(False)
        self.confirm.setMinimumHeight(42)
        self.confirm.setAccessibleName("Confirm master password")
        self._add_password_visibility_toggle(self.confirm)
        if self.first_run:
            layout.addSpacing(18)
            layout.addWidget(self.confirm_label)
            layout.addSpacing(7)
            layout.addWidget(self.confirm)
        else:
            self.confirm_label.hide()
            self.confirm.hide()

        self.message = QLabel()
        self.message.setObjectName("authenticationMessage")
        self.message.setWordWrap(True)
        self.message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addSpacing(13)
        layout.addWidget(self.message)

        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        primary = self.buttons.button(QDialogButtonBox.StandardButton.Ok)
        primary.setText("Create Secure Workspace" if self.first_run else "Unlock Application")
        primary.setProperty("primary", True)
        primary.setMinimumHeight(40)
        cancel = self.buttons.button(QDialogButtonBox.StandardButton.Cancel)
        cancel.setMinimumHeight(40)
        self.buttons.setMinimumHeight(42)
        self.buttons.accepted.connect(self.authenticate)
        self.buttons.rejected.connect(self.reject)
        layout.addSpacing(17)
        layout.addWidget(self.buttons)

        self.forgot_button = QPushButton("Forgot your password?")
        self.forgot_button.setObjectName("forgotPasswordButton")
        self.forgot_button.setFlat(True)
        self.forgot_button.setMinimumHeight(34)
        self.forgot_button.clicked.connect(self.open_recovery)
        if not self.first_run:
            # Give account recovery its own visually separated area so it never
            # crowds or overlaps the primary Unlock/Cancel button row.
            layout.addSpacing(18)
            recovery_separator = QFrame()
            recovery_separator.setObjectName("authenticationRecoverySeparator")
            recovery_separator.setFrameShape(QFrame.Shape.HLine)
            recovery_separator.setFixedHeight(1)
            layout.addWidget(recovery_separator)
            layout.addSpacing(9)
            layout.addWidget(
                self.forgot_button,
                alignment=Qt.AlignmentFlag.AlignHCenter,
            )
        else:
            self.forgot_button.hide()

        if self.first_run:
            note = QLabel(
                "After setup, a personal recovery key will be shown. "
                "Store it somewhere safe and separate from this computer."
            )
            note.setObjectName("authenticationSecurityNote")
            note.setWordWrap(True)
            note.setMinimumHeight(62)
            layout.addSpacing(16)
            layout.addWidget(note)

        outer.addWidget(
            card,
            alignment=Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter,
        )
        outer.addStretch()
        return panel

    @staticmethod
    def _field_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("authenticationFieldLabel")
        return label

    def _add_password_visibility_toggle(self, field: QLineEdit) -> None:
        """Add an accessible eye action without retaining or copying the password."""
        action = field.addAction(
            QIcon(str(self._icon_dir / "eye.svg")),
            QLineEdit.ActionPosition.TrailingPosition,
        )
        action.setText("Show password")
        action.setToolTip("Show password")

        def toggle_visibility() -> None:
            showing = field.echoMode() == QLineEdit.EchoMode.Normal
            field.setEchoMode(
                QLineEdit.EchoMode.Password
                if showing
                else QLineEdit.EchoMode.Normal
            )
            label = "Show password" if showing else "Hide password"
            icon = "eye.svg" if showing else "eye-off.svg"
            action.setIcon(QIcon(str(self._icon_dir / icon)))
            action.setText(label)
            action.setToolTip(label)

        action.triggered.connect(toggle_visibility)

    def _show_error(self, text: str) -> None:
        self.message.setProperty("messageType", "error")
        self.message.setText(text)
        self.message.style().unpolish(self.message)
        self.message.style().polish(self.message)

    def authenticate(self) -> None:
        password = self.password.text()
        if self.first_run:
            if password != self.confirm.text():
                self._show_error("Master passwords do not match.")
                return
            try:
                self.recovery_key_to_show = self.service.configure(password)
                self.vault_key = self.service.vault_key(password)
            except (OSError, ValueError) as exc:
                self._show_error(str(exc))
                return
            self.password.clear()
            self.confirm.clear()
            self.accept()
            return

        if self.service.verify(password):
            self.vault_key = self.service.vault_key(password)
            self.recovery_key_to_show = self.service.migrate_legacy(password)
            self.password.clear()
            self.accept()
            return
        self.password.clear()
        self.attempts += 1
        remaining = self.MAX_ATTEMPTS - self.attempts
        if remaining <= 0:
            self._show_error("Too many failed attempts. The application will close.")
            self.buttons.setEnabled(False)
            self.reject()
            return
        self._show_error(
            f"Incorrect master password. {remaining} "
            f"attempt{'s' if remaining != 1 else ''} remaining."
        )

    def open_recovery(self) -> None:
        dialog = RecoveryDialog(self.service, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.vault_key = dialog.vault_key
            self.accept()
