from datetime import datetime, timezone

from PySide6.QtCore import Qt
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import QFrame, QGridLayout, QLabel, QVBoxLayout

from ...constants import DATA_DIR
from ...settings import configured_workspace_root
from ...services.history_service import HistoryService
from ...services.library_service import LibraryService
from ...services.openssl_service import OpenSSLService
from .common import BasePage


class OverviewPage(BasePage):
    """Live summary of the managed certificate library and operation activity."""

    def __init__(self):
        super().__init__("Overview", "A live summary of the managed certificate library.")
        self.form_card.hide()
        self.status.hide()
        self.service = OpenSSLService()
        self.metric_values: dict[str, QLabel] = {}
        self.health_values: dict[str, QLabel] = {}

        metrics = QGridLayout()
        metrics.setSpacing(14)
        definitions = [
            ("openssl", "OPENSSL", "Certificate-generation backend"),
            ("ca", "CERTIFICATE AUTHORITIES", "Profiles in Certificate Library"),
            ("server", "SERVER CERTIFICATES", "Profiles in Certificate Library"),
            ("client", "CLIENT CERTIFICATES", "Profiles in Certificate Library"),
        ]
        for index, (key, label, hint) in enumerate(definitions):
            card, value = self.metric(label, hint)
            self.metric_values[key] = value
            metrics.addWidget(card, index // 2, index % 2)
        self.root.insertLayout(2, metrics)

        health = QFrame()
        health.setObjectName("contentCard")
        health_layout = QVBoxLayout(health)
        health_layout.setContentsMargins(22, 18, 22, 20)
        health_layout.setSpacing(12)
        title = QLabel("Certificate health")
        title.setObjectName("sectionTitle")
        health_layout.addWidget(title)
        subtitle = QLabel("Validity status across certificates currently stored in the Certificate Library.")
        subtitle.setObjectName("sectionDescription")
        health_layout.addWidget(subtitle)

        health_grid = QGridLayout()
        health_grid.setHorizontalSpacing(10)
        health_grid.setVerticalSpacing(10)
        health_definitions = [
            ("expired", "EXPIRED", "Requires renewal"),
            ("7", "WITHIN 7 DAYS", "Immediate attention"),
            ("30", "WITHIN 30 DAYS", "Plan renewal"),
            ("90", "WITHIN 90 DAYS", "Upcoming renewal"),
        ]
        for index, (key, label, hint) in enumerate(health_definitions):
            card, value = self.health_metric(label, hint)
            self.health_values[key] = value
            health_grid.addWidget(card, index // 2, index % 2)
        health_layout.addLayout(health_grid)

        self.health_status = QLabel()
        self.health_status.setObjectName("overviewHealthStatus")
        self.health_status.setWordWrap(True)
        health_layout.addWidget(self.health_status)
        # Retained as a concise machine-readable summary for compatibility.
        self.expiry_summary = QLabel()
        self.expiry_summary.hide()
        health_layout.addWidget(self.expiry_summary)
        self.root.insertWidget(3, health)

        environment = QFrame()
        environment.setObjectName("contentCard")
        environment_layout = QVBoxLayout(environment)
        environment_layout.setContentsMargins(22, 18, 22, 20)
        environment_layout.setSpacing(10)
        environment_title = QLabel("Protected workspace and backend")
        environment_title.setObjectName("sectionTitle")
        environment_layout.addWidget(environment_title)
        self.detail = QLabel()
        self.detail.setObjectName("overviewDetails")
        self.detail.setWordWrap(True)
        self.detail.setTextInteractionFlags(
            self.detail.textInteractionFlags() | Qt.TextInteractionFlag.TextSelectableByMouse
        )
        environment_layout.addWidget(self.detail)
        self.root.insertWidget(4, environment)

        activity = QFrame()
        activity.setObjectName("contentCard")
        activity_layout = QVBoxLayout(activity)
        activity_layout.setContentsMargins(22, 18, 22, 20)
        activity_layout.setSpacing(8)
        activity_title = QLabel("Recent activity")
        activity_title.setObjectName("sectionTitle")
        activity_layout.addWidget(activity_title)
        self.recent_activity = QLabel()
        self.recent_activity.setObjectName("overviewActivity")
        self.recent_activity.setWordWrap(True)
        activity_layout.addWidget(self.recent_activity)
        self.root.insertWidget(5, activity)
        self.refresh()

    def showEvent(self, event: QShowEvent) -> None:
        self.refresh()
        super().showEvent(event)

    def refresh(self) -> None:
        history = HistoryService().load()
        library_root = configured_workspace_root()
        profiles = LibraryService(library_root).discover()
        self.metric_values["openssl"].setText("Ready" if self.service.available else "Missing")
        self.metric_values["ca"].setText(
            str(
                sum(
                    profile.profile_type
                    in {"ca", "root_ca", "intermediate_ca", "certificate_authority"}
                    for profile in profiles
                )
            )
        )
        self.metric_values["server"].setText(
            str(sum(profile.profile_type == "server" for profile in profiles))
        )
        self.metric_values["client"].setText(
            str(sum(profile.profile_type == "client" for profile in profiles))
        )

        expiring = {7: 0, 30: 0, 90: 0}
        expired = 0
        unknown = 0
        now = datetime.now(timezone.utc)
        for profile in profiles:
            try:
                expiry = self._parse_expiry(profile.manifest.get("not_after", ""))
                days = (expiry - now).days
                if days < 0:
                    expired += 1
                else:
                    for threshold in expiring:
                        if days <= threshold:
                            expiring[threshold] += 1
            except (TypeError, ValueError):
                unknown += 1
        self.health_values["expired"].setText(str(expired))
        for threshold in (7, 30, 90):
            self.health_values[str(threshold)].setText(str(expiring[threshold]))
        self.expiry_summary.setText(
            f"Expired: {expired}; 7 days: {expiring[7]}; 30 days: {expiring[30]}; 90 days: {expiring[90]}"
        )
        if expired or expiring[7]:
            health_kind = "critical"
            health_text = f"Attention required — {expired} expired and {expiring[7]} expiring within 7 days. Renew or replace affected certificates promptly."
        elif expiring[30]:
            health_kind = "warning"
            health_text = f"Renewal planning recommended — {expiring[30]} certificate(s) expire within 30 days."
        elif profiles:
            health_kind = "healthy"
            health_text = "Certificate health looks good — no certificates expire within the next 30 days."
        else:
            health_kind = "neutral"
            health_text = "No managed certificate profiles were found. Create or import a Certificate Authority to begin."
        if unknown:
            health_text += f" Expiry metadata is unavailable for {unknown} profile(s)."
        self.health_status.setProperty("healthState", health_kind)
        self.health_status.setText(health_text)
        self.health_status.style().unpolish(self.health_status)
        self.health_status.style().polish(self.health_status)
        version = (
            self.service.version()
            if self.service.available
            else "OpenSSL is unavailable — generation is disabled."
        )
        self.detail.setText(
            f"OpenSSL backend     {version}\n"
            f"Certificate Library     {library_root}\n"
            f"Application data     {DATA_DIR}\n"
            f"Managed profiles: {len(profiles)}\n"
            f"Recorded operations: {len(history)}"
        )
        if history:
            rows = []
            for entry in history[:5]:
                operation = str(entry.get("operation_type") or "Certificate operation").replace("_", " ").title()
                profile = str(entry.get("profile_name") or "Unnamed profile")
                timestamp = str(entry.get("timestamp") or "Time unavailable")
                outcome = "Succeeded" if entry.get("success") else "Failed"
                rows.append(f"{outcome}  •  {operation}  •  {profile}  •  {timestamp}")
            self.recent_activity.setText("\n".join(rows))
        else:
            self.recent_activity.setText("No certificate operations have been recorded yet.")

    @staticmethod
    def _parse_expiry(value: object) -> datetime:
        text = str(value).strip()
        if not text:
            raise ValueError("missing expiry")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(timezone.utc)
        except ValueError:
            return datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)

    @staticmethod
    def metric(label: str, hint: str) -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setObjectName("metricCard")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 17, 20, 18)
        layout.setSpacing(4)
        name = QLabel(label)
        name.setObjectName("metricLabel")
        value = QLabel("0")
        value.setObjectName("metricValue")
        description = QLabel(hint)
        description.setObjectName("sectionDescription")
        layout.addWidget(name)
        layout.addWidget(value)
        layout.addWidget(description)
        return card, value

    @staticmethod
    def health_metric(label: str, hint: str) -> tuple[QFrame, QLabel]:
        card = QFrame()
        card.setObjectName("healthMetricCard")
        layout = QGridLayout(card)
        layout.setContentsMargins(14, 11, 14, 11)
        layout.setHorizontalSpacing(12)
        value = QLabel("0")
        value.setObjectName("healthMetricValue")
        value.setMinimumWidth(34)
        name = QLabel(label)
        name.setObjectName("healthMetricLabel")
        description = QLabel(hint)
        description.setObjectName("sectionDescription")
        layout.addWidget(value, 0, 0, 2, 1)
        layout.addWidget(name, 0, 1)
        layout.addWidget(description, 1, 1)
        layout.setColumnStretch(1, 1)
        return card, value
