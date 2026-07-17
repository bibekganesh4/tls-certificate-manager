import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QMessageBox,
    QSizePolicy,
    QTreeWidgetItemIterator,
)
from rmqtt_tls_manager.ui.main_window import MainWindow
from rmqtt_tls_manager.application import create_application, show_recovery_key_notice
from rmqtt_tls_manager.constants import APP_ID
from rmqtt_tls_manager.models.operation_result import OperationResult
from rmqtt_tls_manager.services.history_service import HistoryEntry, HistoryService
from rmqtt_tls_manager.ui.pages.overview_page import OverviewPage
from rmqtt_tls_manager.ui.pages.about_page import AboutPage
from rmqtt_tls_manager.ui.pages.ca_page import CAPage
from rmqtt_tls_manager.ui.pages.library_page import LibraryPage
from rmqtt_tls_manager.ui.pages.backup_restore_page import BackupRestorePage
from rmqtt_tls_manager.ui.pages.common import BasePage
from rmqtt_tls_manager.ui.pages.settings_page import SettingsPage
from rmqtt_tls_manager.ui.pages.common import VaultPathEdit
from rmqtt_tls_manager.ui.dialogs.vault_browser_dialog import VaultBrowserDialog

pytestmark = pytest.mark.gui


def test_application_exposes_linux_desktop_identity_and_icon(qapp):
    app = create_application([])

    assert QGuiApplication.desktopFileName() == APP_ID
    assert not app.windowIcon().isNull()


def test_sidebar_brand_uses_dark_container_in_light_theme(qapp, qtbot):
    from rmqtt_tls_manager.ui.theme import apply_theme

    apply_theme(qapp, "Light")
    light_stylesheet = qapp.styleSheet()
    assert "#343b46" in light_stylesheet
    assert "#4b5563" in light_stylesheet

    window = MainWindow()
    qtbot.addWidget(window)
    brand = window.findChild(QLabel, "brandMark")

    assert brand is not None

    apply_theme(qapp, "Dark")


def test_recovery_key_notice_is_parented_to_visible_application(
    qtbot, monkeypatch
):
    window = MainWindow()
    qtbot.addWidget(window)
    window.show()
    qtbot.wait(20)
    observed = {}

    def inspect_notice(message):
        observed["parent"] = message.parent()
        observed["modal"] = message.isModal()
        observed["text"] = message.informativeText()
        observed["button"] = message.button(
            QMessageBox.StandardButton.Ok
        ).text()
        observed["background_visible"] = window.isVisible()
        return QMessageBox.StandardButton.Ok

    monkeypatch.setattr(QMessageBox, "exec", inspect_notice)
    show_recovery_key_notice(window, "TEST-RECOVERY-KEY")

    assert observed["parent"] is window
    assert observed["modal"]
    assert observed["background_visible"]
    assert "TEST-RECOVERY-KEY" in observed["text"]
    assert observed["button"] == "I Have Saved the Key"


def test_background_worker_is_retained_until_gui_completion(qtbot):
    page = BasePage("Worker test", "")
    qtbot.addWidget(page)
    button = QPushButton("Run", page)
    results = []

    page.run_worker(
        button,
        lambda: OperationResult(True, "finished"),
        success=results.append,
    )
    assert len(page._active_workers) == 1
    qtbot.waitUntil(lambda: bool(results) and not page._active_workers, timeout=3000)
    assert button.isEnabled()
    assert results[0].message == "finished"


def test_main_window_and_navigation(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    w.show()
    assert w.windowTitle() == "TLS Certificate Manager"
    assert w.navigation.count() == 17
    assert w.stack.count() == 12
    brand_logo = w.findChild(QLabel, "brandMark")
    assert brand_logo is not None
    assert brand_logo.pixmap() is not None and not brand_logo.pixmap().isNull()
    assert brand_logo.width() == 176
    assert brand_logo.height() == brand_logo.pixmap().height() + 14
    assert w.findChild(QLabel, "brandTitle") is None
    assert w.findChild(QLabel, "brandSubtitle") is None
    assert (
        w.navigation.verticalScrollBarPolicy()
        == Qt.ScrollBarPolicy.ScrollBarAlwaysOff
    )


def test_about_page_has_professional_product_details(qtbot):
    page = AboutPage()
    qtbot.addWidget(page)
    labels = [label.text() for label in page.findChildren(QLabel)]

    assert "Developer" in labels
    assert "Bibek Ganesh" in labels
    assert "TLS Certificate Manager" in labels
    assert "Organisation" not in labels
    assert "Offline PKI workspace" in labels
    assert "Where certificates can be used" in labels
    assert "Security and deployment model" in labels
    assert "General private PKI with specialised RMQTT export" in labels
    logo = page.findChild(QLabel, "aboutLogo")
    assert logo is not None
    assert logo.pixmap() is not None and not logo.pixmap().isNull()
    first_section = page.root.itemAt(1).widget()
    assert first_section is not None
    assert first_section.findChild(QLabel, "sectionTitle").text() == "Application details"


def test_backup_restore_page_has_masked_portable_backup_workflows(qtbot):
    page = BackupRestorePage()
    qtbot.addWidget(page)
    assert page.backup_passphrase.echoMode() == QLineEdit.EchoMode.Password
    assert page.backup_confirm.echoMode() == QLineEdit.EchoMode.Password
    assert page.restore_passphrase.echoMode() == QLineEdit.EchoMode.Password
    assert page.create_button.text() == "Create Encrypted Backup"
    assert page.download_button.text() == "Download Backup File"
    assert not page.download_button.isEnabled()
    assert page.restore_button.text() == "Import and Restore Backup"

    page.create_backup()
    assert page.status.text() == "Backup passphrase cannot be blank."
    page.backup_passphrase.setText("Portable Backup Passphrase")
    page.backup_confirm.setText("Different Backup Passphrase")
    page.create_backup()
    assert page.status.text() == "Backup passphrases do not match."


def test_settings_change_master_password_workflow(qtbot, tmp_path, monkeypatch):
    from rmqtt_tls_manager.security.authentication import AuthenticationService
    import rmqtt_tls_manager.ui.pages.settings_page as settings_module

    service = AuthenticationService(tmp_path / "authentication.json")
    service.configure("Original Master Password")
    vault_key = service.vault_key("Original Master Password")
    monkeypatch.setattr(settings_module, "AuthenticationService", lambda: service)
    monkeypatch.setattr(settings_module, "active_vault_key", lambda: vault_key)

    page = SettingsPage()
    qtbot.addWidget(page)
    assert page.current_password.echoMode() == QLineEdit.EchoMode.Password
    assert page.new_password.echoMode() == QLineEdit.EchoMode.Password
    assert page.confirm_new_password.echoMode() == QLineEdit.EchoMode.Password
    assert not page.change_password_button.isEnabled()

    page.current_password.setText("Original Master Password")
    page.new_password.setText("Replacement Master Password")
    page.confirm_new_password.setText("Replacement Master Password")
    assert page.change_password_button.isEnabled()
    page.change_master_password()

    assert service.verify("Replacement Master Password")
    assert not service.verify("Original Master Password")
    assert "changed successfully" in page.password_change_result.text()
    assert page.password_change_result.property("messageType") == "success"
    assert page.current_password.text() == ""
    assert page.new_password.text() == ""
    assert page.confirm_new_password.text() == ""


def test_main_window_adapts_to_half_screen_width(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    w.show()
    w.resize(683, 700)
    qtbot.waitUntil(lambda: w.width() == 683)

    assert w.minimumWidth() <= 640
    assert w.sidebar.width() == 188
    assert w.right_panel.geometry().right() <= w.centralWidget().geometry().right()
    assert w.stack.sizePolicy().horizontalPolicy() == QSizePolicy.Policy.Ignored
    forms = w.stack.currentWidget().findChildren(QFormLayout)
    assert forms
    assert all(
        form.rowWrapPolicy() == QFormLayout.RowWrapPolicy.WrapLongRows for form in forms
    )
    assert [
        w.navigation.item(i).text()
        for i in range(w.navigation.count())
        if w.navigation.item(i).data(Qt.ItemDataRole.UserRole) is not None
    ] == [
        *w.PAGE_NAMES[:6],
        w.PAGE_NAMES[7],
        w.PAGE_NAMES[6],
        *w.PAGE_NAMES[8:],
    ]
    for i in range(12):
        w.select_page(i)
        assert w.stack.currentIndex() == i


def test_required_fields_and_passwords(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    assert w.findChild(QLineEdit, "ca_common_name")
    assert w.findChild(QComboBox, "ca_policy_preset") is None
    assert w.findChild(QLineEdit, "ca_display_name") is None
    assert w.findChild(QLineEdit, "ca_passphrase").echoMode() == QLineEdit.EchoMode.Password
    output = w.findChild(QLineEdit, "ca_output")
    assert output.isReadOnly()
    assert not w.findChild(QPushButton, "generate_ca_button").isEnabled()
    assert w.findChild(QComboBox, "server_policy_preset") is None
    assert w.findChild(QComboBox, "client_policy_preset") is None
    assert w.findChild(QLineEdit, "server_profile_name") is None
    assert w.findChild(QLineEdit, "client_name") is None
    assert w.findChild(QComboBox, "server_san_preset") is None
    assert w.findChild(QLineEdit, "server_output").isReadOnly()
    assert w.findChild(QLineEdit, "client_output").isReadOnly()


def test_ca_common_name_derives_managed_directory_and_rejects_duplicate(qtbot, tmp_path):
    page = CAPage()
    qtbot.addWidget(page)
    page.set_output_root(tmp_path / "TLS")
    page.cn.setText("  Test   Root / CA  ")
    expected = tmp_path / "TLS" / "certificate-authorities" / "test-root-ca"
    assert page.output.text() == str(expected)

    expected.mkdir(parents=True)
    (expected / "manifest.json").write_text("{}")
    page.password.setText("RootSecret-123")
    page.confirm.setText("RootSecret-123")
    assert not page.generate.isEnabled()
    assert "already exists" in page.status.text()


def test_ca_passphrase_live_match_and_visibility(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    page.password.setText("correct-secret")
    page.confirm.setText("correct")
    assert page.confirm.property("validationState") == "mismatch"
    page.confirm.setText("correct-secret")
    assert page.confirm.property("validationState") == "match"

    action = next(a for a in page.password.actions() if a.toolTip() == "Show passphrase")
    action.trigger()
    assert page.password.echoMode() == QLineEdit.EchoMode.Normal
    assert action.toolTip() == "Hide passphrase"
    action.trigger()
    assert page.password.echoMode() == QLineEdit.EchoMode.Password
    assert any(a.toolTip() == "Show passphrase" for a in page.confirm.actions())
    assert any(a.toolTip() == "Show passphrase" for a in page.import_password.actions())


def test_ca_create_and_import_are_separate_sections(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    assert len(page.findChildren(QFrame, "contentCard")) == 2
    section_titles = [
        label.text() for label in page.findChildren(QLabel, "sectionTitle")
    ]
    assert section_titles == [
        "Create a new Certificate Authority",
        "Parent Root Certificate Authority",
        "Certificate identity",
        "Certificate settings",
        "Private-key protection",
        "Output",
        "Validate and Add Existing CA to Library",
    ]
    assert page.generate.parent() is page.form_card
    assert page.import_button.parent() is page.import_card


def test_ca_creation_success_panel(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    assert page.create_result.isHidden()
    page._creation_succeeded(
        OperationResult(True, "Certificate Authority created", tmp_path / "test-ca")
    )
    assert not page.create_result.isHidden()
    assert "Certificate Authority created successfully" in page.create_result.text()
    assert str(tmp_path / "test-ca") in page.create_result.text()
    assert "root-ca.crt, root-ca.key, manifest.json" in page.create_result.text()


def test_ca_type_switch_exposes_complete_intermediate_workflow_and_clears_secrets(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    assert page.generate.text() == "Create Root Certificate Authority"
    assert page.days.value() == 3650
    assert page.size.currentText() == "4096"
    assert page.parent_section.isHidden()
    page.password.setText("RootSecret-123")
    page.confirm.setText("RootSecret-123")
    page.ca_type.setCurrentText("Intermediate Certificate Authority")
    assert page.generate.text() == "Generate Intermediate Certificate Authority"
    assert page.days.value() == 1825
    assert page.size.currentText() == "3072"
    assert not page.parent_section.isHidden()
    assert not page.root_passphrase.isHidden()
    assert page.root_passphrase.echoMode() == QLineEdit.EchoMode.Password
    assert page.password.text() == "" and page.confirm.text() == ""
    page.root_passphrase.setText("ParentSecret-123")
    page.password.setText("IntermediateSecret-123")
    page.confirm.setText("IntermediateSecret-123")
    page.ca_type.setCurrentText("Root Certificate Authority")
    assert page.root_passphrase.text() == ""
    assert page.password.text() == "" and page.confirm.text() == ""
    assert page.parent_section.isHidden()


def test_managed_root_profile_resolves_canonical_then_legacy_files(qtbot, tmp_path):
    root = tmp_path / "certificate-authorities" / "managed-root"
    root.mkdir(parents=True)
    (root / "root-ca.crt").write_text("canonical")
    (root / "root-ca.key").write_text("canonical-key")
    (root / "ca.crt").write_text("legacy")
    (root / "ca.key").write_text("legacy-key")
    (root / "manifest.json").write_text(json.dumps({
        "profile_type": "certificate_authority", "profile_name": "Managed Root",
        "ca_type": "root", "certificate_subject": {"CN": "Managed Root"},
        "not_after": "2036", "key_size": 4096,
    }))
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    page.set_output_root(tmp_path)
    page.ca_type.setCurrentText("Intermediate Certificate Authority")
    page.root_profile.setCurrentIndex(1)
    assert page.root_cert.text() == str(root / "root-ca.crt")
    assert page.root_key.text() == str(root / "root-ca.key")


def test_parent_root_profile_popup_is_bounded_to_combo_width(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    page.ca_type.setCurrentText("Intermediate Certificate Authority")
    page.root_profile.resize(420, page.root_profile.height())
    page.root_profile.addItem(
        "An extremely long managed Root CA profile name with metadata that must not widen the popup",
        str(tmp_path),
    )
    page.root_profile.showPopup()
    assert page.root_profile.view().width() == page.root_profile.width()
    assert page.root_profile.view().window().maximumWidth() == page.root_profile.width()
    assert page.root_profile.view().horizontalScrollBarPolicy() == Qt.ScrollBarPolicy.ScrollBarAlwaysOff
    page.root_profile.hidePopup()


def test_library_uses_tree_space_and_shows_inspection_below_actions(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = next(
        w.stack.widget(index)
        for index in range(w.stack.count())
        if w.stack.widget(index).__class__.__name__ == "LibraryPage"
    )
    assert page.tree.minimumHeight() == 440
    assert not hasattr(page, "details")
    assert page.inspection_output.isHidden()
    assert page.root.indexOf(page.actions) < page.root.indexOf(page.inspection_output)
    page._inspection_succeeded("Certificate inspection result")
    assert not page.inspection_output.isHidden()
    assert page.inspection_output.toPlainText() == "Certificate inspection result"


def test_library_deletes_selected_complete_profile_with_confirmation(qtbot, tmp_path, monkeypatch):
    managed = tmp_path / "TLS"
    profile = managed / "server-certificates" / "obsolete-server"
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_text(json.dumps({
        "profile_type": "server", "profile_name": "obsolete-server",
    }))
    (profile / "server.crt").write_text("certificate")
    (profile / "server.key").write_text("private key")
    w = MainWindow()
    qtbot.addWidget(w)
    page = next(
        w.stack.widget(index)
        for index in range(w.stack.count())
        if w.stack.widget(index).__class__.__name__ == "LibraryPage"
    )
    page.set_output_root(managed)
    server_category = next(
        page.tree.topLevelItem(index)
        for index in range(page.tree.topLevelItemCount())
        if page.tree.topLevelItem(index).text(0) == "Server Certificates"
    )
    page.tree.setCurrentItem(server_category.child(0))
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes,
    )
    page.delete_selected_profile()
    assert not profile.exists()
    assert not page.delete_toast.isHidden()
    assert "Profile deleted permanently: obsolete-server" in page.delete_toast_message.text()
    assert page.delete_toast_timer.isActive()
    assert page.delete_toast_timer.interval() == 5000
    page.delete_toast_timer.stop()
    page.delete_toast_timer.timeout.emit()
    assert page.delete_toast.isHidden()


def test_library_delete_without_profile_shows_delete_toast(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = next(
        w.stack.widget(index)
        for index in range(w.stack.count())
        if w.stack.widget(index).__class__.__name__ == "LibraryPage"
    )
    page.tree.clearSelection()
    page.delete_selected_profile()
    assert not page.delete_toast.isHidden()
    assert "Select a managed profile" in page.delete_toast_message.text()


def test_library_refresh_and_delete_are_header_actions_not_lower_buttons(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = next(
        w.stack.widget(index)
        for index in range(w.stack.count())
        if w.stack.widget(index).__class__.__name__ == "LibraryPage"
    )
    assert page.refresh_button.toolTip() == "Refresh Certificate Library"
    assert page.download_button.toolTip() == "Download selected profile(s)"
    assert page.delete_button.toolTip() == "Delete selected profile"
    assert page.findChildren(QPushButton, "sectionResetButton") == []
    lower_labels = {button.text() for button in page.actions.findChildren(QPushButton)}
    assert "Refresh Library" not in lower_labels
    assert "Delete Selected Profile" not in lower_labels
    assert lower_labels == {"Inspect Selected Certificate", "Display PEM"}


def test_library_downloads_multiple_selected_profiles(
    qtbot, tmp_path, monkeypatch
):
    root = tmp_path / "managed"
    for category, name, profile_type in (
        ("server-certificates", "broker", "server"),
        ("client-certificates", "client", "client"),
    ):
        profile = root / category / name
        profile.mkdir(parents=True)
        (profile / "manifest.json").write_text(
            json.dumps({"profile_name": name, "profile_type": profile_type})
        )
        (profile / f"{'server' if profile_type == 'server' else 'client'}.crt").write_text(
            "certificate"
        )
        (profile / f"{'server' if profile_type == 'server' else 'client'}.key").write_text(
            "private"
        )
    destination = tmp_path / "downloads"
    destination.mkdir()
    page = LibraryPage()
    qtbot.addWidget(page)
    page.set_output_root(root)
    selected = []
    iterator = QTreeWidgetItemIterator(page.tree)
    while iterator.value():
        item = iterator.value()
        raw = item.data(0, Qt.ItemDataRole.UserRole)
        if raw and Path(raw).is_dir():
            selected.append(item)
        iterator += 1
    assert len(selected) == 2
    for item in selected:
        item.setSelected(True)
    monkeypatch.setattr(
        QFileDialog, "getExistingDirectory", lambda *_args, **_kwargs: str(destination)
    )
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes,
    )
    page.download_selected_profiles()
    qtbot.waitUntil(
        lambda: "Downloaded 2 profile folder(s)" in page.status.text(),
        timeout=3000,
    )
    assert (destination / "broker").is_dir()
    assert (destination / "client").is_dir()
    assert "Downloaded 2 profile folder(s)" in page.status.text()


def test_library_refresh_clears_all_content_below_actions(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(5)
    page.inspection_output.setPlainText("Old inspection")
    page.inspection_output.show()
    page._pem_succeeded(
        Path("server.crt"),
        "-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----\n",
    )
    page.status.setText("Old status")
    page.delete_toast_message.setText("Old toast")
    page.delete_toast.show()
    page.pem_copy_timer.start()
    page.refresh_button.click()
    assert page.inspection_output.isHidden()
    assert page.inspection_output.toPlainText() == ""
    assert page.pem_panel.isHidden()
    assert page.pem_output.toPlainText() == ""
    assert page.delete_toast.isHidden()
    assert not page.pem_copy_timer.isActive()
    assert not page.delete_toast_timer.isActive()
    assert page.status.text() == ""


def test_library_displays_and_copies_public_pem_but_blocks_private_keys(
    qtbot, tmp_path
):
    managed = tmp_path / "TLS"
    profile = managed / "server-certificates" / "broker"
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_text(
        json.dumps({"profile_type": "server", "profile_name": "broker"})
    )
    public_pem = (
        "-----BEGIN CERTIFICATE-----\nPUBLIC-CERTIFICATE-DATA\n"
        "-----END CERTIFICATE-----\n"
    )
    (profile / "server.crt").write_text(public_pem)
    (profile / "server.key").write_text(
        "-----BEGIN PRIVATE KEY-----\nPRIVATE-MARKER\n-----END PRIVATE KEY-----\n"
    )
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(5)
    page.set_output_root(managed)
    server_category = next(
        page.tree.topLevelItem(index)
        for index in range(page.tree.topLevelItemCount())
        if page.tree.topLevelItem(index).text(0) == "Server Certificates"
    )
    profile_item = server_category.child(0)
    certificate_item = next(
        profile_item.child(index)
        for index in range(profile_item.childCount())
        if profile_item.child(index).text(0) == "server.crt"
    )
    key_item = next(
        profile_item.child(index)
        for index in range(profile_item.childCount())
        if profile_item.child(index).text(0) == "server.key"
    )
    page.tree.setCurrentItem(certificate_item)
    page.display_pem()
    qtbot.waitUntil(lambda: not page.pem_panel.isHidden())
    assert page.pem_label.text() == "PEM — server.crt"
    assert page.pem_output.toPlainText() == public_pem
    page.copy_pem_button.click()
    assert QGuiApplication.clipboard().text() == public_pem
    assert page.pem_copy_timer.isActive()
    assert page.pem_copy_timer.interval() == 3000
    page.pem_copy_timer.stop()
    page.pem_copy_timer.timeout.emit()
    assert page.status.text() == ""

    page.tree.setCurrentItem(key_item)
    assert page.pem_panel.isHidden()
    page.display_pem()
    assert "cannot be displayed" in page.status.text()
    assert "PRIVATE-MARKER" not in QGuiApplication.clipboard().text()


def test_intermediate_button_invokes_intermediate_worker(qtbot, monkeypatch, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    page.ca_type.setCurrentText("Intermediate Certificate Authority")
    page.parent_source.setCurrentText("Manual Root CA Files")
    page.cn.setText("Issuing CA")
    (tmp_path / "root-ca.crt").write_text("certificate")
    (tmp_path / "root-ca.key").write_text("key")
    page.root_cert.setText(str(tmp_path / "root-ca.crt"))
    page.root_key.setText(str(tmp_path / "root-ca.key"))
    page.root_passphrase.setText("ParentSecret-123")
    page.password.setText("IntermediateSecret-123")
    page.confirm.setText("IntermediateSecret-123")
    called = []
    monkeypatch.setattr(page, "run_worker", lambda _button, function, *_args, **_kwargs: called.append(function.__name__))
    assert page.generate.isEnabled()
    qtbot.mouseClick(page.generate, Qt.MouseButton.LeftButton)
    assert called == ["create_intermediate"]


def test_ca_import_form_and_success_panel(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    assert not page.import_button.isEnabled()
    page.import_name.setText("Restored Company CA")
    page.import_cert.setText("/backup/ca.crt")
    page.import_key.setText("/backup/ca.key")
    page.import_password.setText("test-passphrase")
    assert page.import_button.isEnabled()
    assert page.import_output.text().endswith(
        "/certificate-authorities/restored-company-ca"
    )
    page._import_succeeded(
        OperationResult(
            True,
            "Added",
            tmp_path / "restored-company-ca",
            {"chain": tmp_path / "restored-company-ca" / "ca-chain.crt"},
        )
    )
    assert not page.import_result.isHidden()
    assert "No new certificate or private key was generated" in page.import_result.text()
    assert "ca-chain.crt" in page.import_result.text()


def test_rmqtt_export_controls_and_readiness(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    assert w.findChild(QLineEdit, "rmqtt_export_source")
    assert w.findChild(QLineEdit, "rmqtt_export_profile") is None
    selector = w.findChild(QComboBox, "rmqtt_server_profile_selector")
    assert selector is not None
    assert selector.itemText(0) == "Select a managed server profile…"
    listener = w.findChild(QComboBox, "rmqtt_listener_target")
    assert listener.count() == 4
    assert listener.itemText(2) == "Both MQTTS and WSS"
    assert w.findChild(QLabel, "bundle_file_preview")
    assert w.findChild(QLabel, "rmqtt_readiness").text() == "Not validated"
    assert not w.findChild(QPushButton, "rmqtt_export_button").isEnabled()


def test_rmqtt_export_managed_server_profile_selection(qtbot, tmp_path):
    root = tmp_path / "TLS"
    profile = root / "server-certificates" / "managed-broker"
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_text(
        '{"profile_type":"server","profile_name":"Managed Broker"}'
    )
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(6)
    page.set_output_root(root)
    assert page.profile_selector.count() == 2
    page.profile_selector.setCurrentIndex(1)
    assert page.source.text() == str(profile)
    assert not page.export_button.isEnabled()


def test_rmqtt_export_dropdowns_are_bounded_in_split_mode(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    w.resize(700, 720)
    w.select_page(6)
    w.show()
    qtbot.wait(50)
    page = w.stack.widget(6)
    page.profile_selector.addItem(
        "A very long production server certificate profile name that must be elided inside split mode",
        str(tmp_path),
    )
    for combo in (page.profile_selector, page.listener):
        assert combo.minimumWidth() == 0
        assert combo.width() <= page.form_card.width()
        combo.showPopup()
        assert combo.view().width() == combo.width()
        assert combo.view().window().maximumWidth() == combo.width()
        assert (
            combo.view().horizontalScrollBarPolicy()
            == Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        combo.hidePopup()


def test_rmqtt_validation_completion_replaces_progress_status(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(6)
    readiness = type(
        "Readiness",
        (),
        {
            "ready": True,
            "headline": "Ready for RMQTT TLS Pane",
            "structured_text": lambda self: "Overall: READY",
            "pass_fail_text": lambda self: "Certificate parse: PASS\nRMQTT TLS Pane readiness: PASS",
            "server_info": None,
            "hierarchy_text": "Direct Root CA → Server Certificate",
            "upload_mapping": {
                "ca_certificate": "ca.crt",
                "server_certificate": "server.crt",
                "server_private_key": "server.key",
            },
            "hierarchy_type": "root",
        },
    )()
    page.status.setText("Validating with OpenSSL…")
    page._validation_complete(readiness)
    assert page.status.text() == (
        "Compatibility validation completed successfully. Ready to export."
    )
    assert page.export_button.isEnabled()
    assert page.readiness.text() == (
        "Certificate parse: PASS\nRMQTT TLS Pane readiness: PASS"
    )
    assert "Common Name" not in page.readiness.text()
    assert not hasattr(page, "inspect_exported")
    workflow_layout = page.workflow_card.layout()
    assert workflow_layout.indexOf(page.results_card) > workflow_layout.indexOf(
        page.action_row
    )
    assert page.results_title.parentWidget() is page.results_card
    assert page.readiness.parentWidget() is page.results_card


def test_rmqtt_export_remaining_actions_share_one_horizontal_row(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(6)
    buttons = (
        page.validate_button,
        page.export_button,
        page.copy_fingerprint,
        page.open_directory,
    )
    assert all(button.parentWidget() is page.action_row for button in buttons)
    assert not any(
        button.text() == "Inspect Exported Bundle"
        for button in page.findChildren(QPushButton)
    )
    assert len({page.action_row.layout().indexOf(button) for button in buttons}) == 4
    assert isinstance(page.action_row, QFrame)
    assert isinstance(page.results_card, QFrame)


def test_general_export_pane_uses_dynamic_fields_and_prevents_empty_submission(
    qtbot, tmp_path
):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(7)

    assert not page.button.isEnabled()
    assert not page.form.isRowVisible(page.name)
    assert not page.form.isRowVisible(page.p12)
    assert "server.key" in page.preview.text()

    page.kind.setCurrentText("Client certificate")
    assert page.form.isRowVisible(page.name)
    assert page.form.isRowVisible(page.p12)
    assert "client.key" in page.preview.text()
    page.p12.setChecked(True)
    assert "client.p12" in page.preview.text()

    page.source.setText(str(tmp_path / "client"))
    page.dest.setText(str(tmp_path / "exports"))
    assert page.button.isEnabled()


def test_rmqtt_export_wraps_workflow_and_provides_safe_pem_section(
    qtbot, tmp_path, monkeypatch
):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(6)
    assert page.form_card.parentWidget() is page.workflow_card
    assert page.action_row.parentWidget() is page.workflow_card
    assert page.results_card.parentWidget() is page.workflow_card
    assert page.root.indexOf(page.pem_card) > page.root.indexOf(page.workflow_card)
    assert set(page.pem_file_buttons) == {
        "server",
        "private_key",
        "managed_ca",
        "root",
        "intermediate",
    }

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    certificate_pem = (
        "-----BEGIN CERTIFICATE-----\nUFVCTElDLUNFUlRJRklDQVRF\n"
        "-----END CERTIFICATE-----\n"
    )
    for filename in ("server.crt", "ca.crt", "root-ca.crt"):
        (bundle / filename).write_text(certificate_pem)
    private_key_pem = (
        "-----BEGIN PRIVATE KEY-----\nUFJJVkFURS1NQVJLRVI=\n"
        "-----END PRIVATE KEY-----\n"
    )
    (bundle / "server.key").write_text(private_key_pem)
    page.pem_directory.setText(str(bundle))
    assert page.pem_folder_name.text() == "Selected folder: bundle"
    assert page.pem_folder_name.toolTip() == str(bundle.resolve())
    assert page.copy_folder_name_button.isEnabled()
    page.copy_folder_name_button.click()
    assert QGuiApplication.clipboard().text() == "bundle"
    assert all(button.isEnabled() for button in page.pem_file_buttons.values())

    page.display_exported_pem("server.crt")
    assert page.pem_output.toPlainText() == certificate_pem
    assert page.copy_pem_button.isEnabled()
    page.copy_pem_button.click()
    assert QGuiApplication.clipboard().text() == certificate_pem

    page.display_exported_pem("server.key")
    assert page.pem_output.toPlainText() == private_key_pem
    assert page.copy_pem_button.isEnabled()
    assert "sensitive private key" in page.pem_display_label.text()
    monkeypatch.setattr(
        QMessageBox,
        "warning",
        lambda *_args, **_kwargs: QMessageBox.StandardButton.Yes,
    )
    page.copy_pem_button.click()
    assert QGuiApplication.clipboard().text() == private_key_pem
    assert "Clear the clipboard" in page.status.text()


def test_rmqtt_private_key_pem_displays_immediately(qtbot, tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    private_key_pem = (
        "-----BEGIN PRIVATE KEY-----\nUFJJVkFURS1LRVk=\n"
        "-----END PRIVATE KEY-----\n"
    )
    (bundle / "server.key").write_text(private_key_pem)
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(6)
    page.pem_directory.setText(str(bundle))
    page.display_exported_pem("server.key")
    assert page.pem_output.toPlainText() == private_key_pem
    assert page.copy_pem_button.isEnabled()
    assert "Displaying sensitive server private-key PEM" in page.status.text()


def test_rmqtt_get_pems_uses_manually_chosen_export_directory(qtbot, tmp_path):
    first = tmp_path / "first-export"
    second = tmp_path / "selected-export"
    first.mkdir()
    second.mkdir()
    pem = (
        "-----BEGIN CERTIFICATE-----\nU0VMRUNURUQtRVhQT1JU\n"
        "-----END CERTIFICATE-----\n"
    )
    (second / "server.crt").write_text(pem)
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(6)
    page._last_export = first
    page.pem_directory.setText(str(second))
    assert page.pem_folder_name.text() == "Selected folder: selected-export"
    assert page.pem_file_buttons["server"].isEnabled()
    assert not page.pem_file_buttons["root"].isEnabled()
    page.display_exported_pem("server.crt")
    assert page.pem_output.toPlainText() == pem


def test_inspector_action_messages_and_reset(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(4)
    assert page.passphrase.objectName() == "inspect_passphrase"
    assert page.passphrase.echoMode() == QLineEdit.EchoMode.Password
    reset_button = next(
        button
        for button in page.findChildren(QPushButton, "sectionResetButton")
        if button.toolTip() == "Reset inspection inputs"
    )
    assert not reset_button.icon().isNull()

    page.run_tests()
    assert page.message.property("messageType") == "error"
    assert "certificate file" in page.message.text()

    page.file.setText("/tmp/example.crt")
    page.passphrase.setText("temporary-secret")
    page.ca.setText("/tmp/ca.crt")
    page.key.setText("/tmp/example.key")
    page.output.setPlainText("temporary details")
    reset_button.click()
    assert not any(
        field.text() for field in (page.file, page.passphrase, page.ca, page.key)
    )
    assert page.output.toPlainText() == ""
    assert page.message.isHidden()


def test_every_input_section_has_compact_reset_control(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    expected_counts = {
        1: 2,  # Create CA and add existing CA
        2: 1,  # Server certificate
        3: 1,  # Client certificate
        4: 1,  # Inspector
            6: 1,  # RMQTT export
        7: 1,  # General export
            9: 2,  # Settings preferences and password change
    }
    for page_index, expected in expected_counts.items():
        buttons = w.stack.widget(page_index).findChildren(
            QPushButton, "sectionResetButton"
        )
        assert len(buttons) == expected
        assert all(button.size().width() == 28 for button in buttons)
        assert all(not button.icon().isNull() for button in buttons)


def test_ca_section_resets_are_independent_and_silent(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(1)
    page.cn.setText("New CA")
    page.import_name.setText("Imported CA")
    reset_create = next(
        button
        for button in page.findChildren(QPushButton, "sectionResetButton")
        if button.toolTip() == "Reset new Certificate Authority fields"
    )
    reset_create.click()
    assert page.cn.text() == ""
    assert page.import_name.text() == "Imported CA"
    assert page.status.text() == ""

    reset_import = next(
        button
        for button in page.findChildren(QPushButton, "sectionResetButton")
        if button.toolTip() == "Reset existing CA import fields"
    )
    reset_import.click()
    assert page.import_name.text() == ""
    assert page.status.text() == ""


def test_inspector_mode_specific_fields_and_advanced_collapsed(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(4)
    assert not page.advanced_group.isChecked()
    assert page.advanced.isHidden()
    assert page.role_mode.count() == 4
    assert [page.role_mode.itemText(i) for i in range(4)] == [
        "Root Certificate Authority Files",
        "Intermediate Certificate Authority Files",
        "Server Certificate Files",
        "Client Certificate Files",
    ]
    assert page.ca.parentWidget().isHidden()
    assert page.issuing_hierarchy.isHidden()
    assert page.csr.parentWidget().isHidden()
    assert not page.chain.parentWidget().isHidden()
    assert page.passphrase.isHidden()
    encrypted_key = tmp_path / "root-ca.key"
    encrypted_key.write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
    page.key.setText(str(encrypted_key))
    assert page.form.isRowVisible(page.passphrase)

    page.role_mode.setCurrentText("Intermediate Certificate Authority Files")
    assert not page.ca.parentWidget().isHidden()
    assert not page.csr.parentWidget().isHidden()
    assert page.root_ca.parentWidget().isHidden()

    page.role_mode.setCurrentText("Server Certificate Files")
    assert not page.issuing_hierarchy.isHidden()
    assert page.issuing_hierarchy.currentText() == "Auto-detect — default and recommended"
    assert [page.issuing_hierarchy.itemText(index) for index in range(3)] == [
        "Auto-detect — default and recommended",
        "Direct Root CA Profile",
        "Intermediate CA Profile",
    ]
    assert not page.ca.parentWidget().isHidden()
    assert not page.csr.parentWidget().isHidden()
    assert not page.root_ca.parentWidget().isHidden()
    assert not page.fullchain.parentWidget().isHidden()
    assert page.p12.parentWidget().isHidden()
    assert "rmqtt" not in page.buttons

    page.role_mode.setCurrentText("Client Certificate Files")
    assert not page.p12.parentWidget().isHidden()
    assert not page.chain.parentWidget().isHidden()
    assert page.fullchain.parentWidget().isHidden()
    assert "pkcs12" not in page.buttons
    assert not page.form.isRowVisible(page.p12pass)
    page.p12.setText("/tmp/client.p12")
    assert page.form.isRowVisible(page.p12pass)
    assert page.buttons["complete"].text() == "Run Complete Test"
    assert not {
        "inspect",
        "verify",
        "certificate_match",
        "csr_match",
        "chain",
        "rmqtt",
        "pkcs12",
    } & page.buttons.keys()


def test_inspector_mode_change_clears_hidden_files_and_secrets(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(4)
    page.key.setText("/tmp/root-ca.key")
    page.passphrase.setText("secret-marker")
    page.chain.setText("/tmp/ca-chain.crt")
    page.role_mode.setCurrentText("Client Certificate Files")
    assert page.key.text() == ""
    assert page.chain.text() == ""
    assert page.passphrase.text() == ""
    page.p12.setText("/tmp/client.p12")
    page.p12pass.setText("p12-secret-marker")
    page.role_mode.setCurrentText("Server Certificate Files")
    assert page.p12.text() == ""
    assert page.p12pass.text() == ""


def test_inspector_profile_directory_populates_role_files(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(4)

    ca_profile = tmp_path / "ca-profile"
    ca_profile.mkdir()
    for name in ("ca.crt", "ca.key", "ca-chain.crt"):
        (ca_profile / name).write_text(name)
    page.profile.setText(str(ca_profile))
    assert page.file.text() == str(ca_profile / "ca.crt")
    assert page.key.text() == str(ca_profile / "ca.key")
    assert page.chain.text() == str(ca_profile / "ca-chain.crt")
    assert "Passphrases must be entered manually" in page.message.text()

    server_profile = tmp_path / "server-profile"
    server_profile.mkdir()
    for name in ("server.crt", "ca.crt", "server.key", "server.csr", "server-fullchain.crt", "ca-chain.crt", "root-ca.crt"):
        (server_profile / name).write_text(name)
    (server_profile / "manifest.json").write_text('{"issuing_ca_type":"intermediate"}')
    page.role_mode.setCurrentText("Server Certificate Files")
    assert not page.file.text()
    page.profile.setText(str(server_profile))
    assert page.file.text() == str(server_profile / "server.crt")
    assert page.ca.text() == str(server_profile / "ca.crt")
    assert page.key.text() == str(server_profile / "server.key")
    assert page.csr.text() == str(server_profile / "server.csr")
    assert page.chain.text() == str(server_profile / "ca-chain.crt")
    assert page.fullchain.text() == str(server_profile / "server-fullchain.crt")
    assert page.root_ca.text() == str(server_profile / "root-ca.crt")
    assert page._profile_issuing_ca_type == "intermediate"

    client_profile = tmp_path / "client-profile"
    client_profile.mkdir()
    for name in ("client.crt", "ca.crt", "client.key", "client.csr", "client.p12"):
        (client_profile / name).write_text(name)
    page.role_mode.setCurrentText("Client Certificate Files")
    page.profile.setText(str(client_profile))
    assert page.file.text() == str(client_profile / "client.crt")
    assert page.ca.text() == str(client_profile / "ca.crt")
    assert page.key.text() == str(client_profile / "client.key")
    assert page.csr.text() == str(client_profile / "client.csr")
    assert page.p12.text() == str(client_profile / "client.p12")
    assert page.form.isRowVisible(page.p12pass)


def test_inspector_copy_and_export_buttons_use_separate_rows(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(4)
    copy_parents = {
        page.buttons[key].parentWidget() for key in ("copy", "fingerprint", "copy_advanced")
    }
    export_parents = {
        page.buttons[key].parentWidget() for key in ("export", "technical")
    }
    assert len(copy_parents) == 1
    assert len(export_parents) == 1
    assert copy_parents.isdisjoint(export_parents)


def test_server_sans_are_manual_empty_and_required(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(2)
    assert w.findChild(QComboBox, "server_san_preset") is None
    assert page.dns.toPlainText() == ""
    assert page.ips.toPlainText() == ""
    assert not page.generate.isEnabled()
    page.dns.setPlainText(" mqtt.example.com\nMQTT.EXAMPLE.COM\n")
    page.ips.setPlainText(" 127.0.0.1\n127.0.0.1\n2001:db8::1 ")
    assert page.values(page.dns, casefold=True) == ["mqtt.example.com"]
    assert page.values(page.ips) == ["127.0.0.1", "2001:db8::1"]


def test_leaf_defaults_and_common_name_managed_directories(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    root = tmp_path / "TLS"
    server = w.stack.widget(2)
    client = w.stack.widget(3)
    server.set_output_root(root)
    client.set_output_root(root)
    server.cn.setText("RMQTT Production Broker")
    client.cn.setText("RMQTT Device 001")

    assert (server.days.value(), server.size.currentText()) == (180, "3072")
    assert (client.days.value(), client.size.currentText()) == (180, "3072")
    assert server.output.text() == str(root / "server-certificates" / "rmqtt-production-broker")
    assert client.output.text() == str(root / "client-certificates" / "rmqtt-device-001")
    assert client.clientid.objectName() == "client_identifier"

    Path(server.output.text()).mkdir(parents=True)
    (Path(server.output.text()) / "manifest.json").write_text("{}")
    Path(client.output.text()).mkdir(parents=True)
    (Path(client.output.text()) / "manifest.json").write_text("{}")
    server.validate()
    client.validate()
    assert "already exists" in server.status.text()
    assert "already exists" in client.status.text()


def test_rsa_key_size_selectors_accept_recommended_and_custom_values(qtbot):
    window = MainWindow()
    qtbot.addWidget(window)
    ca = window.stack.widget(1)
    server = window.stack.widget(2)
    client = window.stack.widget(3)

    for page, expected_default in (
        (ca, "4096"),
        (server, "3072"),
        (client, "3072"),
    ):
        assert page.size.isEditable()
        assert page.size.currentText() == expected_default
        assert [page.size.itemText(index) for index in range(page.size.count())] == [
            "2048",
            "3072",
            "4096",
        ]
        page.size.setEditText("8192")
        assert page.size.currentText() == "8192"
        assert page.size.lineEdit().hasAcceptableInput()

        page.size.setEditText("1024")
        assert not page.size.lineEdit().hasAcceptableInput()


def test_vault_path_edit_displays_logical_reference_but_resolves_runtime_path(
    qtbot, tmp_path
):
    field = VaultPathEdit()
    qtbot.addWidget(field)
    managed_file = tmp_path / "server.crt"
    field.set_vault_selection(
        managed_file,
        "Certificate Library / Server Certificates / Broker / server.crt",
    )

    assert field.text().startswith("Certificate Library /")
    assert field.selected_path() == managed_file
    assert str(tmp_path) not in field.text()

    external = tmp_path / "external.crt"
    field.setText(str(external))
    assert field.selected_path() == external


def test_vault_browser_lists_managed_profiles_and_files(
    qapp, qtbot, tmp_path, monkeypatch
):
    profile = tmp_path / "server-certificates" / "broker"
    profile.mkdir(parents=True)
    (profile / "server.crt").write_text("certificate", encoding="utf-8")
    (profile / "manifest.json").write_text(
        json.dumps({"profile_type": "server", "profile_name": "Broker"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        "rmqtt_tls_manager.ui.dialogs.vault_browser_dialog.configured_workspace_root",
        lambda: tmp_path,
    )

    dialog = VaultBrowserDialog(select_directory=False)
    qtbot.addWidget(dialog)
    matches = dialog.tree.findItems(
        "server.crt", Qt.MatchFlag.MatchExactly | Qt.MatchFlag.MatchRecursive, 0
    )
    assert len(matches) == 1
    dialog.tree.setCurrentItem(matches[0])
    dialog._accept_selection()

    assert dialog.selection is not None
    assert dialog.selection.path == profile / "server.crt"
    assert dialog.selection.logical_name.endswith("Broker / server.crt")


def test_certificate_workflows_offer_library_and_external_sources(qtbot):
    window = MainWindow()
    qtbot.addWidget(window)

    for object_name in (
        "intermediate_root_certificate",
        "server_ca_profile",
        "client_ca_profile",
        "inspect_profile_directory",
        "export_source",
    ):
        assert window.findChild(QPushButton, f"{object_name}_library_button")
        assert window.findChild(QPushButton, f"{object_name}_external_button")


def test_server_passphrase_visibility_and_generation_messages(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(2)
    action = next(a for a in page.capass.actions() if a.toolTip() == "Show passphrase")
    action.trigger()
    assert page.capass.echoMode() == QLineEdit.EchoMode.Normal
    action.trigger()
    assert page.capass.echoMode() == QLineEdit.EchoMode.Password

    page._generation_succeeded(
        OperationResult(True, "Created", tmp_path / "server-profile")
    )
    success = page.generation_result.text()
    assert page.generation_result.property("messageType") == "success"
    assert "Server certificate generated successfully" in success
    assert "server.crt, server.key, server.csr" in success
    assert "mode 0600" in success

    page._generation_failed("LONG_OPENSSL_ERROR", "OpenSSLExecutionError")
    assert page.generation_result.property("messageType") == "error"
    assert "generation unsuccessful" in page.generation_result.text()
    assert "LONG_OPENSSL_ERROR" not in page.generation_result.text()


def test_client_optional_controls_have_explicit_dependent_state(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(3)

    assert not page.encrypt.isChecked()
    assert not page.p12.isChecked()
    assert not page.keypass.isEnabled()
    assert not page.p12pass.isEnabled()
    assert "client.p12: not requested" in page.output_preview.text()
    assert w.findChild(QCheckBox, "encrypt_client_private_key") is page.encrypt
    assert w.findChild(QCheckBox, "generate_client_pkcs12") is page.p12

    page.encrypt.setChecked(True)
    page.p12.setChecked(True)
    assert page.keypass.isEnabled()
    assert page.p12pass.isEnabled()
    assert "client.p12" in page.output_preview.text().splitlines()[0]
    assert "client.key: encrypted" in page.output_preview.text()

    page.keypass.setText("temporary-key-secret")
    page.p12pass.setText("temporary-p12-secret")
    page.encrypt.setChecked(False)
    page.p12.setChecked(False)
    assert not page.keypass.text()
    assert not page.p12pass.text()
    assert not page.keypass.isEnabled()
    assert not page.p12pass.isEnabled()


def test_client_success_reports_exact_generated_files(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    page = w.stack.widget(3)
    output = tmp_path / "client"
    output.mkdir()
    expected = ["ca.crt", "client.crt", "client.key", "client.csr", "client.p12", "manifest.json"]
    for name in expected:
        (output / name).write_bytes(b"test")

    page._generation_succeeded(OperationResult(True, "Created", output), True)
    assert "Client certificate generated successfully" in page.status.text()
    assert "client.p12" in page.status.text()
    assert "created as client.p12" in page.status.text()


def test_overview_inventory_is_independent_of_history_clear(qtbot, tmp_path, monkeypatch):
    history = HistoryService(tmp_path / "history.json")
    history.add(HistoryEntry("ca", "test", "now", True))
    monkeypatch.setattr("rmqtt_tls_manager.ui.pages.overview_page.HistoryService", lambda: history)
    library_root = tmp_path / "TLS"
    profile = library_root / "certificate-authorities" / "test-ca"
    profile.mkdir(parents=True)
    (profile / "manifest.json").write_text(
        json.dumps(
            {
                "profile_type": "ca",
                "profile_name": "test-ca",
                "not_after": "Jul 13 22:51:15 2030 GMT",
            }
        )
    )
    monkeypatch.setattr(
        "rmqtt_tls_manager.ui.pages.overview_page.configured_workspace_root",
        lambda: library_root,
    )
    page = OverviewPage()
    qtbot.addWidget(page)
    assert page.metric_values["ca"].text() == "1"
    history.clear()
    page.refresh()
    assert page.metric_values["ca"].text() == "1"
    assert "Recorded operations: 0" in page.detail.text()


def test_overview_health_cards_are_aligned_and_report_attention(qtbot, tmp_path, monkeypatch):
    library_root = tmp_path / "TLS"
    expiries = [
        datetime.now(timezone.utc) - timedelta(days=2),
        datetime.now(timezone.utc) + timedelta(days=5),
        datetime.now(timezone.utc) + timedelta(days=20),
        datetime.now(timezone.utc) + timedelta(days=70),
    ]
    for index, expiry in enumerate(expiries):
        profile = library_root / "server-certificates" / f"server-{index}"
        profile.mkdir(parents=True)
        (profile / "manifest.json").write_text(
            json.dumps(
                {
                    "profile_type": "server",
                    "profile_name": f"server-{index}",
                    "not_after": expiry.isoformat(),
                }
            )
        )
    monkeypatch.setattr(
        "rmqtt_tls_manager.ui.pages.overview_page.configured_workspace_root",
        lambda: library_root,
    )
    monkeypatch.setattr(
        "rmqtt_tls_manager.ui.pages.overview_page.HistoryService",
        lambda: HistoryService(tmp_path / "history.json"),
    )
    page = OverviewPage()
    qtbot.addWidget(page)

    assert page.health_values["expired"].text() == "1"
    assert page.health_values["7"].text() == "1"
    assert page.health_values["30"].text() == "2"
    assert page.health_values["90"].text() == "3"
    assert page.health_status.property("healthState") == "critical"
    assert "Attention required" in page.health_status.text()


def test_certificate_library_pane_exists(qtbot):
    w = MainWindow()
    qtbot.addWidget(w)
    library_index = next(
        i
        for i in range(w.navigation.count())
        if w.navigation.item(i).text() == "Certificate Library"
    )
    library_item = w.navigation.item(library_index)
    assert not library_item.icon().isNull()
    assert w.PAGE_ICONS[library_item.data(Qt.ItemDataRole.UserRole)] == "library"
    assert w.findChild(QLineEdit, "library_root")
    assert w.findChild(QLabel, "library_summary")


def test_profile_names_are_sanitised_for_managed_root(qtbot, tmp_path):
    w = MainWindow()
    qtbot.addWidget(w)
    root = tmp_path / "TLS"
    for index in range(w.stack.count()):
        setter = getattr(w.stack.widget(index), "set_output_root", None)
        if setter:
            setter(root)

    ca_page = w.stack.widget(1)
    ca_page.cn.setText("RMQTT Local Test CA 2026")
    assert ca_page.output.text() == str(
        root / "certificate-authorities" / "rmqtt-local-test-ca-2026"
    )

    server_page = w.stack.widget(2)
    server_page.cn.setText("Primary Broker")
    assert server_page.output.text() == str(
        root / "server-certificates" / "primary-broker"
    )

    client_page = w.stack.widget(3)
    client_page.cn.setText("Operations Client")
    assert client_page.output.text() == str(
        root / "client-certificates" / "operations-client"
    )
    assert w.stack.widget(5).root_path.text() == str(root)
    assert w.stack.widget(6).destination.text() == str(root / "rmqtt-tls-pane-exports")
    assert w.stack.widget(7).dest.text() == str(root / "exports")
