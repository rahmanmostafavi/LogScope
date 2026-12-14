import sys
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from logscope.engine import analyze, filter_entries
from logscope.parsers import iter_entries

_MAX_DISPLAY_ROWS = 5000


class AnalysisWorker(QThread):
    completed = Signal(object, object, int)
    failed = Signal(str)

    def __init__(
        self,
        path: Path,
        levels: list[str],
        contains: str,
        regex: str,
        since: str,
        until: str,
    ) -> None:
        super().__init__()
        self.path = path
        self.levels = levels
        self.contains = contains or None
        self.regex = regex or None
        self.since = since or None
        self.until = until or None

    def _entries(self):
        return filter_entries(
            iter_entries(self.path),
            levels=self.levels,
            contains=self.contains,
            regex=self.regex,
            since=self.since,
            until=self.until,
        )

    def run(self) -> None:
        try:
            summary = analyze(self.path, self._entries())
            rows = []
            for entry in self._entries():
                if len(rows) < _MAX_DISPLAY_ROWS:
                    rows.append(entry)
            self.completed.emit(summary, rows, summary.total_entries)
        except Exception as exc:
            self.failed.emit(str(exc))


class LogScopeWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("LogScope — Log Analysis")
        self.resize(1180, 760)
        self._worker: AnalysisWorker | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QWidget()
        layout = QVBoxLayout(root)

        file_row = QHBoxLayout()
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Select a TXT, LOG, JSON, or JSONL file")
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse)
        file_row.addWidget(self.path_input, 1)
        file_row.addWidget(browse)
        layout.addLayout(file_row)

        filters = QGridLayout()
        self.level_input = QLineEdit()
        self.level_input.setPlaceholderText("ERROR, CRITICAL")
        self.contains_input = QLineEdit()
        self.contains_input.setPlaceholderText("Text contains…")
        self.regex_input = QLineEdit()
        self.regex_input.setPlaceholderText("Regular expression…")
        self.since_input = QLineEdit()
        self.since_input.setPlaceholderText("Since (ISO 8601)")
        self.until_input = QLineEdit()
        self.until_input.setPlaceholderText("Until (ISO 8601 or YYYY-MM-DD)")
        filters.addWidget(QLabel("Levels"), 0, 0)
        filters.addWidget(self.level_input, 0, 1)
        filters.addWidget(QLabel("Contains"), 0, 2)
        filters.addWidget(self.contains_input, 0, 3)
        filters.addWidget(QLabel("Regex"), 1, 0)
        filters.addWidget(self.regex_input, 1, 1)
        filters.addWidget(QLabel("Since"), 1, 2)
        filters.addWidget(self.since_input, 1, 3)
        filters.addWidget(QLabel("Until"), 2, 0)
        filters.addWidget(self.until_input, 2, 1, 1, 3)
        layout.addLayout(filters)

        actions = QHBoxLayout()
        self.run_button = QPushButton("Analyze")
        self.run_button.clicked.connect(self._analyze)
        self.clear_button = QPushButton("Clear filters")
        self.clear_button.clicked.connect(self._clear_filters)
        actions.addWidget(self.run_button)
        actions.addWidget(self.clear_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.summary_label = QLabel("Select a log file and run an analysis.")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Timestamp", "Level", "Message", "Line"])
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table, 1)

        self.status_label = QLabel("Ready")
        layout.addWidget(self.status_label)
        self.setCentralWidget(root)

    def _browse(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Open log file",
            "",
            "Log files (*.log *.txt *.json *.jsonl);;All files (*)",
        )
        if selected:
            self.path_input.setText(selected)

    def _clear_filters(self) -> None:
        for field in (
            self.level_input,
            self.contains_input,
            self.regex_input,
            self.since_input,
            self.until_input,
        ):
            field.clear()

    def _analyze(self) -> None:
        path = Path(self.path_input.text()).expanduser()
        if not path.is_file():
            QMessageBox.warning(self, "LogScope", "Select an existing log file.")
            return

        levels = [item.strip() for item in self.level_input.text().split(",") if item.strip()]
        self.run_button.setEnabled(False)
        self.status_label.setText("Analyzing…")
        self._worker = AnalysisWorker(
            path,
            levels,
            self.contains_input.text().strip(),
            self.regex_input.text().strip(),
            self.since_input.text().strip(),
            self.until_input.text().strip(),
        )
        self._worker.completed.connect(self._show_results)
        self._worker.failed.connect(self._show_error)
        self._worker.finished.connect(lambda: self.run_button.setEnabled(True))
        self._worker.start()

    def _show_results(self, summary, entries, total: int) -> None:
        self.table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            values = (
                entry.timestamp or "",
                entry.level,
                entry.message,
                str(entry.line_number),
            )
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(value))
        levels = ", ".join(f"{key}: {value}" for key, value in summary.level_counts.items())
        displayed = min(total, _MAX_DISPLAY_ROWS)
        self.summary_label.setText(
            f"Matched: {total:,}    Displayed: {displayed:,}    Severity: {levels or 'None'}"
        )
        self.status_label.setText(
            f"Analysis complete. {total:,} matching entries; "
            f"display limited to {_MAX_DISPLAY_ROWS:,} rows."
            if total > _MAX_DISPLAY_ROWS
            else f"Analysis complete. {total:,} matching entries."
        )

    def _show_error(self, message: str) -> None:
        self.status_label.setText("Analysis failed.")
        QMessageBox.critical(self, "Analysis failed", message)


def main() -> None:
    app = QApplication.instance() or QApplication(sys.argv)
    window = LogScopeWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
