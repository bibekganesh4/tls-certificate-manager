from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from ... import __version__
from ...constants import APP_NAME
from .common import BasePage


class AboutPage(BasePage):
    """Product identity, capabilities, and security boundaries."""

    def __init__(self):
        super().__init__(
            "About",
            "Product information, supported workflows, and the security model of this offline certificate-management application.",
        )
        self.form_card.hide()
        self.status.hide()

        details = self._card("Application details")
        details_content = QHBoxLayout()
        details_content.setContentsMargins(0, 2, 0, 0)
        details_content.setSpacing(34)

        details_table = QWidget()
        details_grid = QGridLayout(details_table)
        details_grid.setContentsMargins(0, 0, 0, 0)
        details_grid.setHorizontalSpacing(28)
        details_grid.setVerticalSpacing(9)
        rows = (
            ("Application", APP_NAME),
            ("Version", __version__),
            ("Developer", "Bibek Ganesh"),
            ("License", "MIT License"),
            ("Certificate backend", "System OpenSSL CLI"),
            ("Interface", "Python and PySide6 Qt Widgets"),
            ("Product scope", "General private PKI with specialised RMQTT export"),
            ("Deployment", "Manual administrator-controlled configuration"),
        )
        for row, (name, value) in enumerate(rows):
            key = QLabel(name)
            key.setObjectName("aboutDetailKey")
            detail = QLabel(value)
            detail.setObjectName("aboutDetailValue")
            detail.setWordWrap(True)
            detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            details_grid.addWidget(key, row, 0)
            details_grid.addWidget(detail, row, 1)
        details_grid.setColumnStretch(1, 1)
        details_content.addWidget(details_table, 1)

        self.about_logo = QLabel()
        self.about_logo.setObjectName("aboutLogo")
        self.about_logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.about_logo.setAccessibleName(f"{APP_NAME} logo")
        self.about_logo.setSizePolicy(
            QSizePolicy.Policy.Fixed,
            QSizePolicy.Policy.Fixed,
        )
        self._about_logo_source = QPixmap(
            str(
                Path(__file__).parents[2]
                / "resources"
                / "images"
                / "app-icon.png"
            )
        )
        self._set_logo_size(190)
        details_content.addWidget(
            self.about_logo,
            alignment=Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
        )
        details.layout().addLayout(details_content)
        # Keep application identity as the first visible content section,
        # immediately below the page description.
        self.root.insertWidget(1, details)

        hero = self._card("Offline PKI workspace")
        hero_text = QLabel(
            "Create, inspect, validate, organise, and export TLS certificates without "
            "cloud services or automatic deployment. Standard X.509/PEM outputs can "
            "support compatible MQTT brokers, web services, private infrastructure, "
            "and mutual-TLS clients. Certificate material remains under the "
            "administrator’s control."
        )
        hero_text.setObjectName("aboutLead")
        hero_text.setWordWrap(True)
        hero.layout().addWidget(hero_text)
        badge = QLabel("OFFLINE  •  LOCAL  •  ADMINISTRATOR CONTROLLED")
        badge.setObjectName("aboutBadge")
        badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hero.layout().addWidget(badge, alignment=Qt.AlignmentFlag.AlignLeft)
        self.root.insertWidget(2, hero)

        capabilities = self._card("Core capabilities")
        capabilities_text = QLabel(
            "• Root and Intermediate Certificate Authority workflows\n"
            "• General server and client certificate generation\n"
            "• Certificate, key, CSR, chain, and PKCS#12 inspection\n"
            "• Certificate-purpose, key-match, chain, SAN, and expiry validation\n"
            "• Organised Certificate Library and encrypted portable backups\n"
            "• Specialised manual RMQTT TLS Pane readiness and export bundles"
        )
        capabilities_text.setObjectName("aboutBody")
        capabilities_text.setWordWrap(True)
        capabilities.layout().addWidget(capabilities_text)
        self.root.insertWidget(3, capabilities)

        applicability = self._card("Where certificates can be used")
        applicability_text = QLabel(
            "Generated certificates use standard OpenSSL-compatible X.509 and PEM "
            "formats. They can be reviewed for manual use with compatible MQTT "
            "brokers, HTTPS/WSS servers, reverse proxies, internal APIs, IoT devices, "
            "and service-to-service mutual TLS. Target-specific file mapping, trust "
            "configuration, ownership, and activation remain administrator responsibilities."
        )
        applicability_text.setObjectName("aboutBody")
        applicability_text.setWordWrap(True)
        applicability.layout().addWidget(applicability_text)
        self.root.insertWidget(4, applicability)

        security = self._card("Security and deployment model")
        security_text = QLabel(
            "The application uses the system OpenSSL executable and never uploads or "
            "activates certificates automatically. It does not modify target services, "
            "deployment configuration, containers, or platform state. The dedicated "
            "RMQTT export workflow also never connects to the Admin Dashboard. Private "
            "keys and passphrases are not stored in history, manifests, settings, or logs."
        )
        security_text.setObjectName("aboutBody")
        security_text.setWordWrap(True)
        security.layout().addWidget(security_text)
        self.root.insertWidget(5, security)

    def set_compact_mode(self, compact: bool) -> None:
        """Keep the identity card balanced in split-screen layouts."""
        super().set_compact_mode(compact)
        self._set_logo_size(120 if compact else 190)

    def _set_logo_size(self, size: int) -> None:
        self.about_logo.setFixedSize(size, size)
        self.about_logo.setPixmap(
            self._about_logo_source.scaled(
                size,
                size,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        )

    @staticmethod
    def _card(title: str) -> QFrame:
        card = QFrame()
        card.setObjectName("contentCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(22, 17, 22, 19)
        layout.setSpacing(9)
        heading = QLabel(title)
        heading.setObjectName("sectionTitle")
        layout.addWidget(heading)
        return card
