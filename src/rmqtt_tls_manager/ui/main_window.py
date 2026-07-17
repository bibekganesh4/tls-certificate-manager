from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon, QPalette, QPixmap, QRegion, QResizeEvent
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)
from pathlib import Path
from .. import __version__
from ..constants import APP_ID, APP_NAME
from ..settings import application_settings
from .pages import (
    AboutPage,
    BackupRestorePage,
    CAPage,
    ClientCertificatePage,
    ExportPage,
    HistoryPage,
    InspectorPage,
    LibraryPage,
    OverviewPage,
    RMQTTExportPage,
    ServerCertificatePage,
    SettingsPage,
)
from .theme import apply_theme


class MainWindow(QMainWindow):
    PAGE_NAMES = [
        "Overview",
        "Certificate Authority",
        "Server Certificate",
        "Client Certificate",
        "Certificate Inspector",
        "Certificate Library",
        "RMQTT TLS Pane Export",
        "Export Bundles",
        "History",
        "Settings",
        "Backup & Restore",
        "About",
    ]
    PAGE_ICONS = [
        "overview",
        "authority",
        "server",
        "client",
        "inspect",
        "library",
        "export",
        "export",
        "history",
        "settings",
        "export",
        "about",
    ]
    PAGE_GROUPS = (
        ("Dashboard", (0,)),
        ("Certificates", (1, 2, 3)),
        ("Inspect & Manage", (4, 5)),
        ("Deployment", (7, 6)),
        ("Application", (8, 9, 10, 11)),
    )

    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setProperty("desktopFileName", APP_ID)
        app_icon = Path(__file__).parents[1] / "resources" / "images" / "app-icon.png"
        if app_icon.is_file():
            self.setWindowIcon(QIcon(str(app_icon)))
        self.setMinimumSize(640, 520)
        self.resize(1180, 800)
        central = QWidget()
        central.setObjectName("appCentral")
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.sidebar = QWidget()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(238)
        side = QVBoxLayout(self.sidebar)
        side.setContentsMargins(14, 15, 14, 14)
        side.setSpacing(5)
        brand_image = Path(__file__).parents[1] / "resources" / "images" / "brand-lockup.png"
        mark = QLabel()
        mark.setObjectName("brandMark")
        brand_source = QPixmap(str(brand_image))
        visible_bounds = QRegion(brand_source.mask()).boundingRect()
        visible_brand = (
            brand_source.copy(visible_bounds)
            if not visible_bounds.isEmpty()
            else brand_source
        )
        brand_pixmap = visible_brand.scaled(
            162,
            66,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        mark.setPixmap(brand_pixmap)
        mark.setFixedSize(176, brand_pixmap.height() + 14)
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setAccessibleName("TLS Certificate Manager logo")
        side.addWidget(mark, alignment=Qt.AlignmentFlag.AlignHCenter)
        side.addSpacing(8)
        self.navigation = QListWidget()
        self.navigation.setObjectName("navigation")
        self.navigation.setIconSize(QSize(18, 18))
        self.navigation.setSpacing(0)
        self.navigation.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.navigation.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        side.addWidget(self.navigation, 1)
        footer = QLabel("Offline PKI utility\nOpenSSL backend")
        footer.setObjectName("sidebarFooter")
        side.addWidget(footer)
        self.stack = QStackedWidget()
        self.stack.setObjectName("page_stack")
        self.stack.setMinimumWidth(0)
        self.stack.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Expanding)
        settings_page = SettingsPage()
        pages = [
            OverviewPage(),
            CAPage(),
            ServerCertificatePage(),
            ClientCertificatePage(),
            InspectorPage(),
            LibraryPage(),
            RMQTTExportPage(),
            ExportPage(),
            HistoryPage(),
            settings_page,
            BackupRestorePage(),
            AboutPage(),
        ]
        icon_dir = Path(__file__).parents[1] / "resources" / "icons"
        for page in pages:
            self.stack.addWidget(page)
        for group_name, page_indexes in self.PAGE_GROUPS:
            header = QListWidgetItem(group_name.upper())
            header.setFlags(Qt.ItemFlag.NoItemFlags)
            header.setSizeHint(QSize(200, 31))
            self.navigation.addItem(header)
            for page_index in page_indexes:
                item = QListWidgetItem(
                    QIcon(str(icon_dir / f"{self.PAGE_ICONS[page_index]}.svg")),
                    self.PAGE_NAMES[page_index],
                )
                item.setData(Qt.ItemDataRole.UserRole, page_index)
                item.setSizeHint(QSize(200, 30))
                self.navigation.addItem(item)
        self.right_panel = QWidget()
        self.right_panel.setMinimumWidth(0)
        self.right_panel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        right_layout = QVBoxLayout(self.right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)
        topbar = QWidget()
        topbar.setObjectName("topBar")
        top = QHBoxLayout(topbar)
        top.setContentsMargins(28, 8, 28, 8)
        self.top_title = QLabel(self.PAGE_NAMES[0])
        self.top_title.setObjectName("topPageTitle")
        top.addWidget(self.top_title)
        top.addStretch()
        self.theme_toggle = QPushButton()
        self.theme_toggle.setObjectName("themeToggle")
        self.theme_toggle.setFixedSize(34, 34)
        self.theme_toggle.clicked.connect(self._toggle_theme)
        top.addWidget(self.theme_toggle)
        right_layout.addWidget(topbar)
        right_layout.addWidget(self.stack, 1)
        self.navigation.currentItemChanged.connect(self._navigation_changed)
        settings_page.theme_changed.connect(self.set_theme)
        self.select_page(0)
        layout.addWidget(self.sidebar)
        layout.addWidget(self.right_panel, 1)
        self.setCentralWidget(central)
        version_label = QLabel(f"Version {__version__}")
        version_label.setObjectName("statusVersion")
        self.statusBar().addPermanentWidget(version_label)
        self.set_theme(str(application_settings().value("appearance/theme", "Dark")))
        self._apply_responsive_layout(self.width())

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._apply_responsive_layout(event.size().width())

    def _apply_responsive_layout(self, width: int) -> None:
        compact = width < 900
        self.sidebar.setFixedWidth(188 if width < 720 else (204 if compact else 238))
        for index in range(self.stack.count()):
            page = self.stack.widget(index)
            setter = getattr(page, "set_compact_mode", None)
            if setter:
                setter(compact)

    def _navigation_changed(self, current: QListWidgetItem | None, _previous) -> None:
        if current is None:
            return
        page_index = current.data(Qt.ItemDataRole.UserRole)
        if page_index is None:
            return
        self.stack.setCurrentIndex(page_index)
        self.top_title.setText(self.PAGE_NAMES[page_index])

    def select_page(self, page_index: int) -> None:
        """Select a pane by its stable stack index, independent of group headers."""
        for row in range(self.navigation.count()):
            item = self.navigation.item(row)
            if item.data(Qt.ItemDataRole.UserRole) == page_index:
                self.navigation.setCurrentItem(item)
                return
        raise IndexError(f"Unknown page index: {page_index}")

    def set_theme(self, name):
        apply_theme(QApplication.instance(), name)
        dark = QApplication.palette().color(QPalette.ColorRole.Window).lightness() < 128
        icon_dir = Path(__file__).parents[1] / "resources" / "icons"
        self.theme_toggle.setIcon(QIcon(str(icon_dir / ("sun.svg" if dark else "moon.svg"))))
        self.theme_toggle.setIconSize(QSize(18, 18))
        self.theme_toggle.setToolTip("Switch to light theme" if dark else "Switch to dark theme")

    def _toggle_theme(self):
        dark = QApplication.palette().color(QPalette.ColorRole.Window).lightness() < 128
        name = "Light" if dark else "Dark"
        application_settings().setValue("appearance/theme", name)
        self.set_theme(name)
