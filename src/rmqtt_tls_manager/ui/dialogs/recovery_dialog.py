from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ...security.authentication import AuthenticationService


class RecoveryDialog(QDialog):
    def __init__(self, service: AuthenticationService, parent=None):
        super().__init__(parent)
        self.service = service
        self.vault_key: bytes | None = None
        self.setWindowTitle("Recover application access")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Choose an offline recovery method"))
        self.method = QComboBox()
        self.method.addItem("Personal recovery key")
        if service.security_questions():
            self.method.addItem("Security questions")
        layout.addWidget(self.method)
        self.stack = QStackedWidget()
        layout.addWidget(self.stack)

        key_page = QWidget()
        key_form = QFormLayout(key_page)
        self.recovery_key = QLineEdit()
        self.recovery_key.setObjectName("forgotRecoveryKey")
        key_form.addRow("Recovery key", self.recovery_key)
        self.stack.addWidget(key_page)

        questions_page = QWidget()
        questions_form = QFormLayout(questions_page)
        self.answer_fields = []
        for question in service.security_questions():
            field = QLineEdit()
            field.setEchoMode(QLineEdit.EchoMode.Password)
            questions_form.addRow(question, field)
            self.answer_fields.append(field)
        self.stack.addWidget(questions_page)

        password_form = QFormLayout()
        self.new_password = QLineEdit()
        self.new_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm = QLineEdit()
        self.confirm.setEchoMode(QLineEdit.EchoMode.Password)
        password_form.addRow("New master password", self.new_password)
        password_form.addRow("Confirm new password", self.confirm)
        layout.addLayout(password_form)
        self.message = QLabel()
        self.message.setWordWrap(True)
        layout.addWidget(self.message)
        recover = QPushButton("Reset Master Password")
        recover.setProperty("primary", True)
        recover.clicked.connect(self.recover)
        layout.addWidget(recover)
        self.method.currentIndexChanged.connect(self.stack.setCurrentIndex)

    def recover(self) -> None:
        if self.new_password.text() != self.confirm.text():
            self.message.setText("New master passwords do not match.")
            return
        try:
            if self.method.currentIndex() == 0:
                self.vault_key = self.service.recover_with_key(
                    self.recovery_key.text(), self.new_password.text()
                )
            else:
                self.vault_key = self.service.recover_with_answers(
                    [field.text() for field in self.answer_fields],
                    self.new_password.text(),
                )
        except (OSError, ValueError) as exc:
            self.message.setText(str(exc))
            return
        self.new_password.clear()
        self.confirm.clear()
        self.recovery_key.clear()
        for field in self.answer_fields:
            field.clear()
        self.accept()
