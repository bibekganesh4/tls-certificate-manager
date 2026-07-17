import pytest

pytest.importorskip("PySide6")
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QLabel,
    QLineEdit,
    QPushButton,
)

from rmqtt_tls_manager.security.authentication import AuthenticationService
from rmqtt_tls_manager.ui.dialogs.authentication_dialog import AuthenticationDialog
from rmqtt_tls_manager.ui.dialogs.recovery_dialog import RecoveryDialog

pytestmark = pytest.mark.gui


def test_first_run_creates_master_password(qtbot, tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    dialog = AuthenticationDialog(service)
    qtbot.addWidget(dialog)
    assert dialog.first_run
    assert dialog.minimumWidth() >= 760
    assert dialog.findChild(QFrame, "authenticationBrandPanel") is not None
    assert dialog.findChild(QFrame, "authenticationCard") is not None
    brand = dialog.findChild(QLabel, "authenticationBrandImage")
    assert brand is not None
    assert brand.pixmap() is not None and not brand.pixmap().isNull()
    assert dialog.findChild(QLabel, "authenticationHeroImage") is None
    assert dialog.findChild(QLabel, "authenticationLogo") is None
    assert dialog.password.echoMode() == QLineEdit.EchoMode.Password
    assert not dialog.password.isClearButtonEnabled()
    assert not dialog.confirm.isClearButtonEnabled()
    dialog.password.setText("Strong Master Password 2026")
    dialog.confirm.setText("Strong Master Password 2026")
    dialog.authenticate()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert service.verify("Strong Master Password 2026")


def test_login_rejects_wrong_password_and_accepts_correct_one(qtbot, tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    service.configure("Strong Master Password 2026")
    dialog = AuthenticationDialog(service)
    qtbot.addWidget(dialog)
    assert not dialog.first_run
    assert dialog.password.echoMode() == QLineEdit.EchoMode.Password
    forgot = dialog.findChild(QPushButton, "forgotPasswordButton")
    assert forgot is not None
    assert forgot.isVisibleTo(dialog)
    separator = dialog.findChild(QFrame, "authenticationRecoverySeparator")
    assert separator is not None and separator.isVisibleTo(dialog)
    dialog.show()
    qtbot.wait(20)
    button_box_bottom = dialog.buttons.mapTo(
        dialog, dialog.buttons.rect().bottomLeft()
    ).y()
    forgot_top = forgot.mapTo(dialog, forgot.rect().topLeft()).y()
    assert forgot_top - button_box_bottom >= 20
    dialog.password.setText("wrong password")
    dialog.authenticate()
    assert "Incorrect master password" in dialog.message.text()
    dialog.password.setText("Strong Master Password 2026")
    dialog.authenticate()
    assert dialog.result() == QDialog.DialogCode.Accepted


def test_password_confirmation_must_match(qtbot, tmp_path):
    dialog = AuthenticationDialog(
        AuthenticationService(tmp_path / "authentication.json")
    )
    qtbot.addWidget(dialog)
    dialog.password.setText("Strong Master Password 2026")
    dialog.confirm.setText("different password")
    dialog.authenticate()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert "do not match" in dialog.message.text()


def test_authentication_password_fields_have_view_hide_controls(qtbot, tmp_path):
    dialog = AuthenticationDialog(
        AuthenticationService(tmp_path / "authentication.json")
    )
    qtbot.addWidget(dialog)

    for field in (dialog.password, dialog.confirm):
        action = next(
            action
            for action in field.actions()
            if action.toolTip() == "Show password"
        )
        action.trigger()
        assert field.echoMode() == QLineEdit.EchoMode.Normal
        assert action.toolTip() == "Hide password"
        action.trigger()
        assert field.echoMode() == QLineEdit.EchoMode.Password
        assert action.toolTip() == "Show password"


def test_forgot_password_recovery_key_resets_master_password(qtbot, tmp_path):
    service = AuthenticationService(tmp_path / "authentication.json")
    recovery_key = service.configure("Original Master Password")
    expected_vault_key = service.vault_key("Original Master Password")
    dialog = RecoveryDialog(service)
    qtbot.addWidget(dialog)
    dialog.recovery_key.setText(recovery_key)
    dialog.new_password.setText("Replacement Master Password")
    dialog.confirm.setText("Replacement Master Password")
    dialog.recover()
    assert dialog.result() == QDialog.DialogCode.Accepted
    assert dialog.vault_key == expected_vault_key
    assert service.verify("Replacement Master Password")


def test_security_question_recovery_option_appears_only_when_configured(
    qtbot, tmp_path
):
    service = AuthenticationService(tmp_path / "authentication.json")
    service.configure("Original Master Password")
    assert RecoveryDialog(service).method.count() == 1
    vault_key = service.vault_key("Original Master Password")
    service.configure_security_questions(
        vault_key,
        [
            ("What was the name of your first school?", "School"),
            ("What city were you born in?", "City"),
            ("What was the name of your first pet?", "Pet"),
            ("What was your childhood nickname?", "Nickname"),
            ("What street did you grow up on?", "Street"),
        ],
    )
    dialog = RecoveryDialog(service)
    qtbot.addWidget(dialog)
    assert dialog.method.count() == 2
    assert dialog.method.itemText(1) == "Security questions"
