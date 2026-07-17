from PySide6.QtWidgets import QHeaderView, QMessageBox, QPushButton, QTableWidget, QTableWidgetItem
from .common import BasePage
from ...services.history_service import HistoryService


class HistoryPage(BasePage):
    def __init__(self):
        super().__init__(
            "History",
            "Non-sensitive local certificate-generation history. Removing history never deletes certificate files.",
        )
        self.service = HistoryService()
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Operation", "Profile", "Date", "Result", "Storage", "Expiry"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.root.insertWidget(2, self.table)
        self.refresh()
        clear = QPushButton("Clear All History")
        clear.clicked.connect(self.clear)
        self.root.insertWidget(self.root.count() - 3, clear)

    def refresh(self):
        rows = self.service.load()
        self.table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, key in enumerate(
                (
                    "operation_type",
                    "profile_name",
                    "timestamp",
                    "success",
                    "output_directory",
                    "expiry_date",
                )
            ):
                value = row.get(key, "")
                if key == "output_directory" and value:
                    value = "Protected managed workspace"
                self.table.setItem(i, j, QTableWidgetItem(str(value)))

    def clear(self):
        if (
            QMessageBox.question(
                self,
                "Clear history",
                "Clear all history entries? Certificate files will not be deleted.",
            )
            == QMessageBox.StandardButton.Yes
        ):
            self.service.clear()
            self.refresh()
