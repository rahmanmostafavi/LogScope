import json
import sys
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QPainter, QPalette
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from logscope.analytics import build_error_groups, build_timeline, detect_anomalies
from logscope.engine import analyze, filter_entries
from logscope.exports import (
    export_anomalies_html,
    export_anomalies_json,
    export_error_groups_csv,
    export_error_groups_html,
    export_incidents_html,
    export_incidents_json,
    export_investigation_html,
    export_investigation_json,
    export_root_cause_html,
    export_root_cause_json,
    export_summary_csv,
    export_summary_html,
    export_timeline_csv,
    export_timeline_html,
)
from logscope.incidents import correlate_incidents
from logscope.markdown_export import export_investigation_markdown
from logscope.parsers import iter_entries
from logscope.root_cause import analyze_root_causes

_MAX_DISPLAY_ROWS = 5000


class TimelineChart(QWidget):
    """Render timeline totals as a compact, palette-aware bar chart."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._buckets = []
        self.setMinimumHeight(220)

    def set_buckets(self, buckets: list[dict]) -> None:
        self._buckets = list(buckets)
        self.update()

    def paintEvent(self, event) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        text_color = self.palette().color(QPalette.ColorRole.Text)
        muted_color = self.palette().color(QPalette.ColorRole.Mid)
        bar_color = self.palette().color(QPalette.ColorRole.Highlight)
        plot = self.rect().adjusted(52, 16, -16, -38)

        painter.setPen(text_color)
        if not self._buckets:
            painter.drawText(
                plot, Qt.AlignmentFlag.AlignCenter, "Run an analysis to view the timeline."
            )
            return

        # Aggregate long timelines into at most 60 visual bars without changing report data.
        step = max(1, (len(self._buckets) + 59) // 60)
        points = []
        for start in range(0, len(self._buckets), step):
            chunk = self._buckets[start : start + step]
            points.append((chunk[0]["timestamp"], sum(item["total"] for item in chunk)))

        maximum = max(value for _, value in points) or 1
        painter.setPen(muted_color)
        painter.drawLine(plot.left(), plot.bottom(), plot.right(), plot.bottom())
        painter.drawLine(plot.left(), plot.top(), plot.left(), plot.bottom())

        slot_width = plot.width() / len(points)
        bar_width = max(1.0, slot_width * 0.72)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(bar_color)
        for index, (_, value) in enumerate(points):
            bar_height = plot.height() * value / maximum
            x = plot.left() + index * slot_width + (slot_width - bar_width) / 2
            y = plot.bottom() - bar_height
            painter.drawRect(round(x), round(y), max(1, round(bar_width)), round(bar_height))

        painter.setPen(text_color)
        painter.drawText(4, plot.top() + 5, str(maximum))
        painter.drawText(4, plot.bottom(), "0")
        label_count = min(6, len(points))
        for index in range(label_count):
            point_index = round(index * (len(points) - 1) / max(1, label_count - 1))
            x = plot.left() + point_index * slot_width
            painter.drawText(
                round(x - 35),
                plot.bottom() + 22,
                70,
                16,
                Qt.AlignmentFlag.AlignHCenter,
                points[point_index][0],
            )


class AnalysisWorker(QThread):
    completed = Signal(object, object, int, object, object, object, object)
    failed = Signal(str)

    def __init__(
        self,
        path: Path,
        levels: list[str],
        contains: str,
        regex: str,
        since: str,
        until: str,
        interval: str,
        seasonal: bool = False,
        seasonal_cycles: int = 3,
    ) -> None:
        super().__init__()
        self.path = path
        self.levels = levels
        self.contains = contains or None
        self.regex = regex or None
        self.since = since or None
        self.until = until or None
        self.interval = interval
        self.seasonal = seasonal
        self.seasonal_cycles = seasonal_cycles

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
            timeline = build_timeline(self._entries(), interval=self.interval)
            groups = build_error_groups(self._entries())
            anomalies = detect_anomalies(
                self._entries(),
                interval=self.interval,
                seasonal=self.seasonal,
                seasonal_cycles=self.seasonal_cycles,
            )
            incidents = correlate_incidents(anomalies, interval=self.interval)
            incidents = analyze_root_causes(
                incidents, self._entries(), interval=self.interval, lookback_buckets=2
            )
            self.completed.emit(
                summary, rows, summary.total_entries, timeline, groups, anomalies, incidents
            )
        except Exception as exc:
            self.failed.emit(str(exc))


class LogScopeWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("LogScope — Log Analysis")
        self.resize(1280, 820)
        self._worker: AnalysisWorker | None = None
        self._summary = None
        self._timeline = []
        self._groups = []
        self._anomalies = []
        self._incidents = []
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
        self.interval_input = QComboBox()
        self.interval_input.addItems(["minute", "hour", "day"])
        self.seasonal_input = QCheckBox("Seasonal baseline")
        self.seasonal_cycles_input = QSpinBox()
        self.seasonal_cycles_input.setRange(3, 100)
        self.seasonal_cycles_input.setValue(3)
        self.seasonal_cycles_input.setToolTip("Number of previous daily or weekly cycles")
        filters.addWidget(QLabel("Levels"), 0, 0)
        filters.addWidget(self.level_input, 0, 1)
        filters.addWidget(QLabel("Contains"), 0, 2)
        filters.addWidget(self.contains_input, 0, 3)
        filters.addWidget(QLabel("Regex"), 1, 0)
        filters.addWidget(self.regex_input, 1, 1)
        filters.addWidget(QLabel("Since"), 1, 2)
        filters.addWidget(self.since_input, 1, 3)
        filters.addWidget(QLabel("Until"), 2, 0)
        filters.addWidget(self.until_input, 2, 1)
        filters.addWidget(QLabel("Timeline interval"), 2, 2)
        filters.addWidget(self.interval_input, 2, 3)
        filters.addWidget(self.seasonal_input, 3, 0, 1, 2)
        filters.addWidget(QLabel("Seasonal cycles"), 3, 2)
        filters.addWidget(self.seasonal_cycles_input, 3, 3)
        layout.addLayout(filters)

        actions = QHBoxLayout()
        self.run_button = QPushButton("Analyze")
        self.run_button.clicked.connect(self._analyze)
        self.clear_button = QPushButton("Clear filters")
        self.clear_button.clicked.connect(self._clear_filters)
        self.export_summary_csv_button = QPushButton("Summary CSV")
        self.export_summary_csv_button.clicked.connect(lambda: self._export_summary("csv"))
        self.export_summary_html_button = QPushButton("Summary HTML")
        self.export_summary_html_button.clicked.connect(lambda: self._export_summary("html"))
        self.export_timeline_csv_button = QPushButton("Timeline CSV")
        self.export_timeline_csv_button.clicked.connect(lambda: self._export_timeline("csv"))
        self.export_timeline_html_button = QPushButton("Timeline HTML")
        self.export_timeline_html_button.clicked.connect(lambda: self._export_timeline("html"))
        self.export_groups_json_button = QPushButton("Error Groups JSON")
        self.export_groups_json_button.clicked.connect(lambda: self._export_groups("json"))
        self.export_groups_csv_button = QPushButton("Error Groups CSV")
        self.export_groups_csv_button.clicked.connect(lambda: self._export_groups("csv"))
        self.export_groups_html_button = QPushButton("Error Groups HTML")
        self.export_groups_html_button.clicked.connect(lambda: self._export_groups("html"))
        self.export_anomalies_json_button = QPushButton("Anomalies JSON")
        self.export_anomalies_json_button.clicked.connect(lambda: self._export_anomalies("json"))
        self.export_anomalies_html_button = QPushButton("Anomalies HTML")
        self.export_anomalies_html_button.clicked.connect(lambda: self._export_anomalies("html"))
        self.export_incidents_json_button = QPushButton("Incidents JSON")
        self.export_incidents_json_button.clicked.connect(lambda: self._export_incidents("json"))
        self.export_incidents_html_button = QPushButton("Incidents HTML")
        self.export_incidents_html_button.clicked.connect(lambda: self._export_incidents("html"))
        self.export_root_cause_json_button = QPushButton("Root Cause JSON")
        self.export_root_cause_json_button.clicked.connect(lambda: self._export_root_cause("json"))
        self.export_root_cause_html_button = QPushButton("Root Cause HTML")
        self.export_root_cause_html_button.clicked.connect(lambda: self._export_root_cause("html"))
        self.export_investigation_html_button = QPushButton("Investigation HTML")
        self.export_investigation_html_button.clicked.connect(self._export_investigation)
        self.export_investigation_json_button = QPushButton("Investigation JSON")
        self.export_investigation_json_button.clicked.connect(self._export_investigation_json)
        self.export_investigation_markdown_button = QPushButton("Investigation Markdown")
        self.export_investigation_markdown_button.clicked.connect(
            self._export_investigation_markdown
        )
        for button in (
            self.run_button,
            self.clear_button,
            self.export_summary_csv_button,
            self.export_summary_html_button,
            self.export_timeline_csv_button,
            self.export_timeline_html_button,
            self.export_groups_json_button,
            self.export_groups_csv_button,
            self.export_groups_html_button,
            self.export_anomalies_json_button,
            self.export_anomalies_html_button,
            self.export_incidents_json_button,
            self.export_incidents_html_button,
            self.export_root_cause_json_button,
            self.export_root_cause_html_button,
            self.export_investigation_html_button,
            self.export_investigation_json_button,
            self.export_investigation_markdown_button,
        ):
            actions.addWidget(button)
        layout.addLayout(actions)

        self.summary_label = QLabel("Select a log file and run an analysis.")
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.tabs = QTabWidget()
        self.log_table = self._create_table(["Timestamp", "Level", "Message", "Line"])
        self.timeline_table = self._create_table(["Time bucket", "Total", "Severity breakdown"])
        self.anomalies_table = self._create_table(
            [
                "Time",
                "Type",
                "Metric",
                "Observed",
                "Baseline median",
                "Threshold",
                "Baseline mode",
                "Samples",
                "Score",
                "Impact",
                "Explanation",
                "Message",
            ]
        )
        self.groups_table = self._create_table(
            [
                "Occurrences",
                "Severity breakdown",
                "First seen",
                "Last seen",
                "Message",
                "Fingerprint",
            ]
        )
        self.incidents_table = self._create_table(
            ["Incident", "Start", "End", "Signals", "Score", "Severity", "Anomaly types", "Summary"]
        )
        self.root_cause_table = self._create_table(
            [
                "Incident",
                "Status",
                "Position",
                "Evidence score",
                "First seen",
                "Count",
                "Levels",
                "Message",
                "Evidence",
            ]
        )
        self.timeline_chart = TimelineChart()
        timeline_page = QWidget()
        timeline_layout = QVBoxLayout(timeline_page)
        timeline_layout.addWidget(self.timeline_chart)
        timeline_layout.addWidget(self.timeline_table, 1)
        self.tabs.addTab(self.log_table, "Log entries")
        self.tabs.addTab(timeline_page, "Timeline")
        self.tabs.addTab(self.groups_table, "Recurring errors")
        self.tabs.addTab(self.anomalies_table, "Anomalies")
        self.tabs.addTab(self.incidents_table, "Incidents")
        self.tabs.addTab(self.root_cause_table, "Root cause")
        layout.addWidget(self.tabs, 1)

        self.status_label = QLabel("Ready")
        layout.addWidget(self.status_label)
        self.setCentralWidget(root)
        self._set_export_enabled(False)

    @staticmethod
    def _create_table(headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setAlternatingRowColors(True)
        table.setWordWrap(False)
        table.horizontalHeader().setSectionResizeMode(
            len(headers) - 1, QHeaderView.ResizeMode.Stretch
        )
        return table

    def _set_export_enabled(self, enabled: bool) -> None:
        for button in (
            self.export_summary_csv_button,
            self.export_summary_html_button,
            self.export_timeline_csv_button,
            self.export_timeline_html_button,
            self.export_groups_json_button,
            self.export_groups_csv_button,
            self.export_groups_html_button,
            self.export_anomalies_json_button,
            self.export_anomalies_html_button,
            self.export_incidents_json_button,
            self.export_incidents_html_button,
            self.export_root_cause_json_button,
            self.export_root_cause_html_button,
            self.export_investigation_html_button,
            self.export_investigation_json_button,
            self.export_investigation_markdown_button,
        ):
            button.setEnabled(enabled)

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
        self._set_export_enabled(False)
        self.status_label.setText("Analyzing…")
        self._analysis_interval = self.interval_input.currentText()
        self._worker = AnalysisWorker(
            path,
            levels,
            self.contains_input.text().strip(),
            self.regex_input.text().strip(),
            self.since_input.text().strip(),
            self.until_input.text().strip(),
            self.interval_input.currentText(),
            self.seasonal_input.isChecked(),
            self.seasonal_cycles_input.value(),
        )
        self._worker.completed.connect(self._show_results)
        self._worker.failed.connect(self._show_error)
        self._worker.finished.connect(lambda: self.run_button.setEnabled(True))
        self._worker.start()

    def _show_results(
        self, summary, entries, total: int, timeline, groups, anomalies, incidents
    ) -> None:
        self._summary = summary
        self._timeline = timeline
        self._groups = groups
        self._anomalies = anomalies
        self._incidents = incidents
        self.timeline_chart.set_buckets(timeline)

        self.log_table.setRowCount(len(entries))
        for row, entry in enumerate(entries):
            values = (
                entry.timestamp or "",
                entry.level,
                entry.message,
                str(entry.line_number),
            )
            for column, value in enumerate(values):
                self.log_table.setItem(row, column, QTableWidgetItem(value))

        self.timeline_table.setRowCount(len(timeline))
        for row, bucket in enumerate(timeline):
            values = (
                bucket["timestamp"],
                str(bucket["total"]),
                ", ".join(f"{level}: {count}" for level, count in bucket["level_counts"].items()),
            )
            for column, value in enumerate(values):
                self.timeline_table.setItem(row, column, QTableWidgetItem(value))

        self.groups_table.setRowCount(len(groups))
        for row, group in enumerate(groups):
            values = (
                str(group["count"]),
                ", ".join(f"{level}: {count}" for level, count in group["level_counts"].items()),
                group["first_timestamp"] or "",
                group["last_timestamp"] or "",
                group["message"],
                group["fingerprint"],
            )
            for column, value in enumerate(values):
                self.groups_table.setItem(row, column, QTableWidgetItem(value))

        self.anomalies_table.setRowCount(len(anomalies))
        for row, item in enumerate(anomalies):
            values = (
                item["timestamp"],
                item["type"],
                item["metric"],
                str(item["observed"]),
                str(item["baseline_median"]),
                str(item["threshold"]),
                item.get("baseline_mode", "rolling"),
                str(item.get("baseline_samples", "")),
                str(item.get("score", "")),
                item.get("severity", ""),
                item.get("explanation", ""),
                item["message"] or "",
            )
            for column, value in enumerate(values):
                self.anomalies_table.setItem(row, column, QTableWidgetItem(value))

        self.incidents_table.setRowCount(len(incidents))
        for row, incident in enumerate(incidents):
            values = (
                incident["incident_id"],
                incident["start_timestamp"],
                incident["end_timestamp"],
                str(incident["signal_count"]),
                str(incident["score"]),
                incident["severity"],
                ", ".join(incident["anomaly_types"]),
                incident["summary"],
            )
            for column, value in enumerate(values):
                self.incidents_table.setItem(row, column, QTableWidgetItem(value))

        root_cause_rows = [
            (incident, candidate)
            for incident in incidents
            for candidate in incident.get("root_cause_candidates", [])
        ]
        self.root_cause_table.setRowCount(len(root_cause_rows))
        for row, (incident, candidate) in enumerate(root_cause_rows):
            values = (
                incident["incident_id"],
                incident.get("root_cause_status", ""),
                candidate["temporal_position"],
                str(candidate["evidence_score"]),
                candidate["first_timestamp"],
                str(candidate["count"]),
                ", ".join(f"{key}: {value}" for key, value in candidate["level_counts"].items()),
                candidate["message"],
                " ".join(candidate["evidence"]),
            )
            for column, value in enumerate(values):
                self.root_cause_table.setItem(row, column, QTableWidgetItem(value))

        levels = ", ".join(f"{key}: {value}" for key, value in summary.level_counts.items())
        displayed = min(total, _MAX_DISPLAY_ROWS)
        self.summary_label.setText(
            f"Matched: {total:,}    Displayed: {displayed:,}    "
            f"Severity: {levels or 'None'}    "
            f"Timeline buckets: {len(timeline):,}    Error groups: {len(groups):,}    "
            f"Anomalies: {len(anomalies):,}    Incidents: {len(incidents):,}"
        )
        self.status_label.setText(
            f"Analysis complete. {total:,} matching entries; "
            f"display limited to {_MAX_DISPLAY_ROWS:,} rows."
            if total > _MAX_DISPLAY_ROWS
            else f"Analysis complete. {total:,} matching entries."
        )
        self._set_export_enabled(True)

    def _show_error(self, message: str) -> None:
        self.status_label.setText("Analysis failed.")
        QMessageBox.critical(self, "Analysis failed", message)

    def _save_path(self, title: str, file_filter: str) -> Path | None:
        selected, _ = QFileDialog.getSaveFileName(self, title, "", file_filter)
        return Path(selected) if selected else None

    def _export_summary(self, file_type: str) -> None:
        if self._summary is None:
            return
        extension = "csv" if file_type == "csv" else "html"
        path = self._save_path(
            "Export summary",
            f"{extension.upper()} files (*.{extension})",
        )
        if path is None:
            return
        try:
            if file_type == "csv":
                export_summary_csv(self._summary, path)
            else:
                export_summary_html(self._summary, path)
            self.status_label.setText(f"Summary report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_timeline(self, file_type: str) -> None:
        if not self._timeline:
            QMessageBox.information(self, "LogScope", "No timeline data is available.")
            return
        extension = "csv" if file_type == "csv" else "html"
        path = self._save_path(
            "Export timeline",
            f"{extension.upper()} files (*.{extension})",
        )
        if path is None:
            return
        try:
            if file_type == "csv":
                export_timeline_csv(self._timeline, path)
            else:
                export_timeline_html(
                    self._timeline,
                    path,
                    source=self._summary.source if self._summary else "",
                )
            self.status_label.setText(f"Timeline report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_groups(self, file_type: str) -> None:
        if not self._groups:
            QMessageBox.information(self, "LogScope", "No recurring error groups are available.")
            return
        extension = file_type
        path = self._save_path(
            "Export error groups",
            f"{extension.upper()} files (*.{extension})",
        )
        if path is None:
            return
        try:
            if file_type == "json":
                payload = {
                    "source": self._summary.source if self._summary else "",
                    "groups": self._groups,
                }
                path.write_text(
                    json.dumps(payload, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            elif file_type == "csv":
                export_error_groups_csv(self._groups, path)
            else:
                export_error_groups_html(
                    self._groups,
                    path,
                    source=self._summary.source if self._summary else "",
                )
            self.status_label.setText(f"Error groups report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_anomalies(self, file_type: str) -> None:
        if not self._anomalies:
            QMessageBox.information(self, "LogScope", "No anomaly findings are available.")
            return
        path = self._save_path(
            "Export anomalies",
            f"{file_type.upper()} files (*.{file_type})",
        )
        if path is None:
            return
        try:
            source = self._summary.source if self._summary else ""
            if file_type == "json":
                export_anomalies_json(self._anomalies, path, source=source)
            else:
                export_anomalies_html(self._anomalies, path, source=source)
            self.status_label.setText(f"Anomaly report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_root_cause(self, file_type: str) -> None:
        if not self._incidents:
            QMessageBox.information(self, "LogScope", "No root-cause analysis is available.")
            return
        path = self._save_path(
            "Export root-cause evidence",
            f"{file_type.upper()} files (*.{file_type})",
        )
        if path is None:
            return
        try:
            source = self._summary.source if self._summary else ""
            if file_type == "json":
                export_root_cause_json(self._incidents, path, source=source)
            else:
                export_root_cause_html(self._incidents, path, source=source)
            self.status_label.setText(f"Root-cause report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_investigation(self) -> None:
        if self._summary is None:
            return
        path = self._save_path(
            "Export incident investigation",
            "HTML files (*.html)",
        )
        if path is None:
            return
        try:
            export_investigation_html(
                self._summary,
                self._timeline,
                self._anomalies,
                self._incidents,
                path,
                interval=getattr(self, "_analysis_interval", self.interval_input.currentText()),
            )
            self.status_label.setText(f"Investigation report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_investigation_markdown(self) -> None:
        if self._summary is None:
            return
        path = self._save_path(
            "Export incident investigation",
            "Markdown files (*.md)",
        )
        if path is None:
            return
        try:
            export_investigation_markdown(
                self._summary,
                self._timeline,
                self._anomalies,
                self._incidents,
                path,
                interval=getattr(self, "_analysis_interval", self.interval_input.currentText()),
            )
            self.status_label.setText(f"Investigation Markdown saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_investigation_json(self) -> None:
        if self._summary is None:
            return
        path = self._save_path(
            "Export incident investigation",
            "JSON files (*.json)",
        )
        if path is None:
            return
        try:
            export_investigation_json(
                self._summary,
                self._timeline,
                self._anomalies,
                self._incidents,
                path,
                interval=getattr(self, "_analysis_interval", self.interval_input.currentText()),
            )
            self.status_label.setText(f"Investigation JSON saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))

    def _export_incidents(self, file_type: str) -> None:
        if not self._incidents:
            QMessageBox.information(self, "LogScope", "No correlated incidents are available.")
            return
        path = self._save_path(
            "Export incidents",
            f"{file_type.upper()} files (*.{file_type})",
        )
        if path is None:
            return
        try:
            source = self._summary.source if self._summary else ""
            if file_type == "json":
                export_incidents_json(self._incidents, path, source=source)
            else:
                export_incidents_html(self._incidents, path, source=source)
            self.status_label.setText(f"Incident report saved: {path}")
        except OSError as exc:
            self._show_error(str(exc))


def main() -> None:
    app = QApplication.instance() or QApplication(sys.argv)
    window = LogScopeWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
