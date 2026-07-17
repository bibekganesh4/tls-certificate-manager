"""Application-wide system, light, and dark appearance support."""

from pathlib import Path
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

THEMES = ("System", "Light", "Dark")


def _palette(dark: bool) -> QPalette:
    palette = QPalette()
    colors = {
        QPalette.ColorRole.Window: "#151a23" if dark else "#f4f6f9",
        QPalette.ColorRole.WindowText: "#edf2f7" if dark else "#172033",
        QPalette.ColorRole.Base: "#1d2430" if dark else "#ffffff",
        QPalette.ColorRole.AlternateBase: "#252e3c" if dark else "#f7f9fc",
        QPalette.ColorRole.ToolTipBase: "#252e3c" if dark else "#ffffff",
        QPalette.ColorRole.ToolTipText: "#edf2f7" if dark else "#172033",
        QPalette.ColorRole.Text: "#edf2f7" if dark else "#172033",
        QPalette.ColorRole.Button: "#252e3c" if dark else "#ffffff",
        QPalette.ColorRole.ButtonText: "#edf2f7" if dark else "#172033",
        QPalette.ColorRole.Highlight: "#4f8cff" if dark else "#2767d8",
        QPalette.ColorRole.HighlightedText: "#ffffff",
        QPalette.ColorRole.PlaceholderText: "#8994a7" if dark else "#7b8494",
    }
    for role, color in colors.items():
        palette.setColor(role, QColor(color))
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor("#667085"))
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor("#667085"))
    return palette


def apply_theme(app: QApplication, name: str) -> None:
    """Apply a persisted theme; System restores the desktop-provided palette."""
    mode = name if name in THEMES else "System"
    if mode == "System":
        app.setPalette(app.style().standardPalette())
        dark = app.palette().color(QPalette.ColorRole.Window).lightness() < 128
    else:
        dark = mode == "Dark"
        app.setPalette(_palette(dark))

    surface = "#1c2431" if dark else "#ffffff"
    border = "#303b4d" if dark else "#e4e8ef"
    muted = "#9da9bb" if dark else "#667085"
    sidebar = "#111722" if dark else "#ffffff"
    sidebar_text = "#dce5f3" if dark else "#344054"
    sidebar_muted = "#aebbd0" if dark else "#667085"
    navigation_group = "#69a0ff" if dark else "#2767d8"
    hover = "#202b3d" if dark else "#f0f4fa"
    input_bg = "#161d28" if dark else "#fbfcfe"
    result = "#202a39" if dark else "#f5f8fc"
    success_bg = "#163526" if dark else "#ecfdf3"
    success_border = "#2d8a57" if dark else "#86d7aa"
    success_text = "#9de5bb" if dark else "#166534"
    warning_bg = "#382f17" if dark else "#fffbeb"
    warning_border = "#9a7724" if dark else "#f4ca64"
    warning_text = "#f3d47a" if dark else "#92400e"
    error_bg = "#3a1d24" if dark else "#fff1f2"
    error_border = "#a84455" if dark else "#f0a0ad"
    error_text = "#f8a9b5" if dark else "#9f1239"
    info_bg = "#172d4d" if dark else "#eff6ff"
    info_border = "#3568a8" if dark else "#93c5fd"
    info_text = "#a9ccff" if dark else "#1d4ed8"
    topbar = "#171e29" if dark else "#ffffff"
    brand_background = surface if dark else "#343b46"
    brand_border = border if dark else "#4b5563"
    icon_dir = Path(__file__).parents[1] / "resources" / "icons"
    arrow_mode = "dark" if dark else "light"
    up_arrow = (icon_dir / f"chevron-up-{arrow_mode}.svg").as_posix()
    down_arrow = (icon_dir / f"chevron-down-{arrow_mode}.svg").as_posix()
    check_icon = (icon_dir / "check.svg").as_posix()
    app.setStyleSheet(f"""
        * {{ font-family: "Inter", "Ubuntu", "Noto Sans", sans-serif; }}
        QMainWindow, QWidget#appCentral {{ background: palette(window); }}
        QDialog#authenticationWindow {{ background: palette(window); }}
        QFrame#authenticationBrandPanel {{ background: {sidebar}; border-right: 1px solid {border}; }}
        QWidget#authenticationFormPanel {{ background: palette(window); }}
        QFrame#authenticationCard {{ background: {surface}; border: 1px solid {border}; border-radius: 16px; }}
        QLabel#authenticationBrandImage {{ background: transparent; border: none; }}
        QLabel#authenticationProductLead {{ color: {sidebar_muted}; font-size: 13px; line-height: 1.45; }}
        QLabel#authenticationFeatureIcon {{ color: #ffffff; background: #2767d8; border-radius: 12px; font-size: 13px; font-weight: 800; }}
        QLabel#authenticationFeatureText {{ color: {sidebar_text}; font-size: 12px; font-weight: 550; }}
        QLabel#authenticationVersion {{ color: {sidebar_muted}; font-size: 10px; }}
        QLabel#authenticationEyebrow {{ color: #4f8cff; font-size: 10px; font-weight: 800; letter-spacing: 1px; }}
        QLabel#authenticationTitle {{ font-family: "Inter", "Ubuntu", "Noto Sans", sans-serif; font-size: 22px; font-weight: 750; }}
        QLabel#authenticationGuidance {{ color: {muted}; font-size: 12px; line-height: 1.4; }}
        QLabel#authenticationFieldLabel {{ font-size: 11px; font-weight: 650; }}
        QLabel#authenticationMessage {{ border-radius: 8px; padding: 0; }}
        QLabel#authenticationMessage:empty {{ border: none; background: transparent; padding: 0; }}
        QLabel#authenticationMessage[messageType="error"] {{ color: {error_text}; background: {error_bg}; border: 1px solid {error_border}; padding: 9px 11px; }}
        QLabel#authenticationSecurityNote {{ color: {muted}; background: {result}; border: 1px solid {border}; border-radius: 8px; padding: 10px; font-size: 10px; }}
        QFrame#authenticationRecoverySeparator {{ color: {border}; background: {border}; border: none; }}
        QPushButton#forgotPasswordButton {{ color: #4f8cff; background: transparent; border: none; padding: 7px 12px; font-weight: 600; }}
        QPushButton#forgotPasswordButton:hover {{ color: #73a6ff; text-decoration: underline; }}
        QWidget#sidebar {{ background: {sidebar}; border-right: 1px solid {border}; }}
        QWidget#topBar {{ background: {topbar}; border-bottom: 1px solid {border}; }}
        QLabel#topPageTitle {{ font-size: 15px; font-weight: 650; }}
        QLabel#topContext {{ color: {muted}; font-size: 12px; }}
        QLabel#brandMark {{ background: {brand_background}; border: 1px solid {brand_border}; border-radius: 10px; padding: 0; }}
        QLabel#sidebarFooter {{ color: {sidebar_muted}; font-size: 11px; }}
        QListWidget#navigation {{ background: transparent; border: none; color: {sidebar_text}; outline: none; padding: 5px; }}
        QListWidget#navigation::item {{ border-radius: 8px; margin: 0 4px; padding: 5px 11px 5px 19px; }}
        QListWidget#navigation::item:disabled {{ color: {navigation_group}; background: transparent; font-family: "Liberation Sans Narrow", "Nimbus Sans Narrow", sans-serif; font-size: 7px; font-weight: 800; padding: 18px 11px 2px 11px; }}
        QListWidget#navigation::item:hover {{ background: {hover}; }}
        QListWidget#navigation::item:selected {{ background: #2767d8; color: #ffffff; }}
        QScrollArea#pageScroll {{ border: none; background: transparent; }}
        QWidget#pageContent {{ background: transparent; }}
        QLabel#pageDescription {{ color: {muted}; font-size: 12px; padding-bottom: 4px; }}
        QLabel#sectionTitle {{ font-size: 14px; font-weight: 650; }}
        QLabel#sectionDescription {{ color: {muted}; font-size: 12px; }}
        QFrame#contentCard, QFrame#metricCard {{ background: {surface}; border: 1px solid {border}; border-radius: 12px; }}
        QLabel#metricValue {{ font-size: 24px; font-weight: 700; }}
        QLabel#metricLabel {{ color: {muted}; font-size: 11px; font-weight: 550; }}
        QFrame#healthMetricCard {{ background: {input_bg}; border: 1px solid {border}; border-radius: 9px; }}
        QLabel#healthMetricValue {{ font-size: 21px; font-weight: 750; }}
        QLabel#healthMetricLabel {{ color: {muted}; font-size: 10px; font-weight: 700; }}
        QLabel#overviewHealthStatus {{ border-radius: 8px; padding: 10px 12px; font-weight: 600; }}
        QLabel#overviewHealthStatus[healthState="healthy"] {{ color: {success_text}; background: {success_bg}; border: 1px solid {success_border}; }}
        QLabel#overviewHealthStatus[healthState="warning"] {{ color: {warning_text}; background: {warning_bg}; border: 1px solid {warning_border}; }}
        QLabel#overviewHealthStatus[healthState="critical"] {{ color: {error_text}; background: {error_bg}; border: 1px solid {error_border}; }}
        QLabel#overviewHealthStatus[healthState="neutral"] {{ color: {info_text}; background: {info_bg}; border: 1px solid {info_border}; }}
        QLabel#overviewDetails, QLabel#overviewActivity {{ color: {muted}; font-size: 12px; line-height: 1.35; }}
        QLabel#aboutLead {{ font-size: 14px; font-weight: 550; }}
        QLabel#aboutBody {{ color: {muted}; font-size: 12px; line-height: 1.4; }}
        QLabel#aboutBadge {{ color: {info_text}; background: {info_bg}; border: 1px solid {info_border}; border-radius: 7px; padding: 5px 9px; font-size: 10px; font-weight: 700; }}
        QLabel#aboutDetailKey {{ color: {muted}; font-size: 11px; font-weight: 650; }}
        QLabel#aboutDetailValue {{ font-size: 12px; font-weight: 550; }}
        QLineEdit, QPlainTextEdit, QSpinBox, QComboBox {{ background: {input_bg}; border: 1px solid {border}; border-radius: 6px; padding: 5px 8px; min-height: 18px; selection-background-color: #2767d8; }}
        QLineEdit:hover, QPlainTextEdit:hover, QSpinBox:hover, QComboBox:hover {{ border-color: #98a2b3; }}
        QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus {{ border: 1px solid #4f8cff; background: {surface}; }}
        QLineEdit[validationState="mismatch"], QLineEdit[validationState="mismatch"]:focus {{ border: 1px solid #ef4444; }}
        QLineEdit[validationState="match"], QLineEdit[validationState="match"]:focus {{ border: 1px solid #22c55e; }}
        QComboBox {{ padding-right: 30px; }}
        QComboBox::drop-down {{ subcontrol-origin: padding; subcontrol-position: top right; border: none; border-left: 1px solid {border}; width: 28px; }}
        QComboBox::drop-down:hover {{ background: {result}; border-top-right-radius: 6px; border-bottom-right-radius: 6px; }}
        QComboBox::down-arrow {{ image: url("{down_arrow}"); width: 12px; height: 12px; }}
        QSpinBox {{ padding-right: 28px; }}
        QSpinBox::up-button {{ subcontrol-origin: border; subcontrol-position: top right; width: 24px; border-left: 1px solid {border}; border-bottom: 1px solid {border}; border-top-right-radius: 6px; background: {result}; }}
        QSpinBox::down-button {{ subcontrol-origin: border; subcontrol-position: bottom right; width: 24px; border-left: 1px solid {border}; border-bottom-right-radius: 6px; background: {result}; }}
        QSpinBox::up-button:hover, QSpinBox::down-button:hover {{ background: {border}; }}
        QSpinBox::up-arrow {{ image: url("{up_arrow}"); width: 12px; height: 12px; }}
        QSpinBox::down-arrow {{ image: url("{down_arrow}"); width: 12px; height: 12px; }}
        QPushButton {{ background: {surface}; border: 1px solid {border}; border-radius: 6px; padding: 6px 12px; min-height: 20px; font-weight: 550; }}
        QPushButton:hover {{ border-color: #4f8cff; }}
        QPushButton:pressed {{ background: {result}; }}
        QPushButton:disabled {{ color: #7b8494; background: {result}; }}
        QPushButton[primary="true"] {{ color: white; background: #2767d8; border-color: #2767d8; font-weight: 650; padding: 7px 15px; }}
        QPushButton[destructive="true"] {{ color: {error_text}; border-color: {error_border}; background: {error_bg}; }}
        QPushButton[destructive="true"]:hover {{ color: #ffffff; border-color: #dc3545; background: #b42336; }}
        QWidget#deleteToast {{ color: {error_text}; background: {error_bg}; border: 1px solid {error_border}; border-radius: 9px; }}
        QWidget#deleteToast QLabel {{ color: {error_text}; background: transparent; border: none; font-weight: 600; }}
        QPushButton#themeToggle {{ border: none; background: {result}; border-radius: 16px; font-size: 17px; padding: 2px; }}
        QPushButton#themeToggle:hover {{ background: {border}; }}
        QPushButton#sectionResetButton {{ border: none; background: transparent; border-radius: 6px; padding: 4px; }}
        QPushButton#sectionResetButton:hover {{ background: {result}; }}
        QPushButton#libraryRefreshButton, QPushButton#libraryDownloadButton, QPushButton#libraryDeleteButton {{ border: none; background: transparent; border-radius: 6px; padding: 4px; }}
        QPushButton#libraryRefreshButton:hover, QPushButton#libraryDownloadButton:hover {{ background: {result}; }}
        QPushButton#libraryDeleteButton:hover {{ background: {error_bg}; border: 1px solid {error_border}; }}
        QPushButton#sectionResetButton:pressed {{ background: {border}; }}
        QPushButton[primary="true"]:hover {{ background: #3478e5; border-color: #3478e5; }}
        QLabel#resultPanel {{ background: {result}; border: 1px solid {border}; border-radius: 9px; padding: 12px; }}
        QLabel#resultPanel:empty {{ border: none; background: transparent; padding: 0; }}
        QLabel#successPanel {{ color: {success_text}; background: {success_bg}; border: 1px solid {success_border}; border-radius: 9px; padding: 11px; font-weight: 600; }}
        QLabel#actionMessage {{ border-radius: 9px; padding: 10px; font-weight: 550; }}
        QLabel#actionMessage[messageType="success"] {{ color: {success_text}; background: {success_bg}; border: 1px solid {success_border}; }}
        QLabel#actionMessage[messageType="error"] {{ color: {error_text}; background: {error_bg}; border: 1px solid {error_border}; }}
        QLabel#actionMessage[messageType="info"] {{ color: {info_text}; background: {info_bg}; border: 1px solid {info_border}; }}
        QProgressBar {{ border: 1px solid {border}; border-radius: 5px; background: {input_bg}; height: 8px; text-align: center; }}
        QProgressBar::chunk {{ background: #2767d8; border-radius: 4px; }}
        QTableWidget {{ background: {surface}; alternate-background-color: {result}; border: 1px solid {border}; border-radius: 7px; gridline-color: {border}; }}
        QHeaderView::section {{ background: {result}; border: none; border-bottom: 1px solid {border}; padding: 8px; font-weight: 600; }}
        QCheckBox {{ spacing: 9px; font-weight: 550; }}
        QCheckBox::indicator {{ width: 17px; height: 17px; border: 2px solid #7f8ba0; border-radius: 4px; background: {input_bg}; }}
        QCheckBox::indicator:hover {{ border-color: #4f8cff; }}
        QCheckBox::indicator:checked {{ image: url("{check_icon}"); background: #2767d8; border-color: #4f8cff; }}
        QCheckBox::indicator:disabled {{ background: {result}; border-color: {border}; }}
        QStatusBar {{ border-top: 1px solid {border}; }}
        QLabel#statusVersion {{ color: {muted}; padding: 0 10px; font-size: 11px; }}
    """)
