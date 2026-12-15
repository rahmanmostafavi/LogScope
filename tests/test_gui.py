from PySide6.QtWidgets import QApplication

from logscope.gui import AnalysisWorker, LogScopeWindow, TimelineChart


def _app():
    return QApplication.instance() or QApplication([])


def test_logscope_window_initializes_and_clears_filters():
    _app()
    window = LogScopeWindow()
    window.level_input.setText("ERROR, CRITICAL")
    window.contains_input.setText("database")
    window.regex_input.setText("timeout")
    window.since_input.setText("2026-12-14")
    window.until_input.setText("2026-12-15")

    window._clear_filters()

    assert window.level_input.text() == ""
    assert window.contains_input.text() == ""
    assert window.regex_input.text() == ""
    assert window.since_input.text() == ""
    assert window.until_input.text() == ""
    assert window.tabs.count() == 6
    assert window.log_table.columnCount() == 4
    assert window.timeline_table.columnCount() == 3
    assert window.timeline_chart._buckets == []
    assert window.groups_table.columnCount() == 6
    assert window.anomalies_table.columnCount() == 12
    assert window.incidents_table.columnCount() == 8
    assert window.root_cause_table.columnCount() == 9
    assert not window.seasonal_input.isChecked()
    assert window.seasonal_cycles_input.value() == 3
    assert not window.export_summary_csv_button.isEnabled()
    assert not window.export_groups_json_button.isEnabled()
    assert not window.export_groups_csv_button.isEnabled()
    assert not window.export_groups_html_button.isEnabled()
    assert not window.export_investigation_html_button.isEnabled()
    assert not window.export_investigation_json_button.isEnabled()
    assert not window.export_investigation_markdown_button.isEnabled()


def test_analysis_worker_returns_filtered_entries_and_analytics(tmp_path):
    _app()
    source = tmp_path / "events.log"
    log_lines = [
        "2026-12-14T10:00:00 ERROR database timeout 123",
        "2026-12-14T10:05:00 ERROR database timeout 456",
        "2026-12-14T10:10:00 INFO service started",
    ]
    source.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    worker = AnalysisWorker(
        source,
        ["ERROR"],
        "database",
        "timeout",
        "2026-12-14",
        "2026-12-14",
        "hour",
    )
    results = []
    errors = []
    worker.completed.connect(
        lambda summary, entries, total, timeline, groups, anomalies, incidents: results.append(
            (summary, entries, total, timeline, groups, anomalies, incidents)
        )
    )
    worker.failed.connect(errors.append)

    worker.run()

    assert not errors
    assert len(results) == 1
    summary, entries, total, timeline, groups, anomalies, incidents = results[0]
    assert summary.total_entries == 2
    assert total == 2
    assert len(entries) == 2
    assert entries[0].level == "ERROR"
    assert len(timeline) == 1
    assert timeline[0]["total"] == 2
    assert len(groups) == 1
    assert groups[0]["count"] == 2
    assert anomalies == []
    assert incidents == []


def test_timeline_chart_accepts_buckets():
    _app()
    chart = TimelineChart()
    buckets = [
        {"timestamp": "2026-12-14T10", "total": 4, "level_counts": {"ERROR": 4}},
        {"timestamp": "2026-12-14T11", "total": 7, "level_counts": {"WARNING": 7}},
    ]

    chart.set_buckets(buckets)

    assert chart._buckets == buckets


def test_error_group_export_buttons_enable_after_analysis_results():
    _app()
    window = LogScopeWindow()
    window._show_results(
        type(
            "Summary",
            (),
            {"source": "sample.log", "total_entries": 1, "level_counts": {"ERROR": 1}},
        )(),
        [],
        1,
        [],
        [
            {
                "fingerprint": "abc123",
                "count": 1,
                "level_counts": {"ERROR": 1},
                "first_timestamp": None,
                "last_timestamp": None,
                "message": "database failed",
            }
        ],
        [],
        [],
    )

    assert window.export_groups_json_button.isEnabled()
    assert window.export_groups_csv_button.isEnabled()
    assert window.export_groups_html_button.isEnabled()
    assert window.export_anomalies_json_button.isEnabled()
    assert window.export_anomalies_html_button.isEnabled()
    assert window.export_incidents_json_button.isEnabled()
    assert window.export_incidents_html_button.isEnabled()


def test_investigation_report_export_from_desktop(tmp_path, monkeypatch):
    _app()
    window = LogScopeWindow()
    window._summary = type(
        "Summary",
        (),
        {
            "source": "service<script>.log",
            "total_entries": 0,
            "level_counts": {},
            "first_timestamp": None,
            "last_timestamp": None,
        },
    )()
    window._timeline = []
    window._anomalies = []
    window._incidents = []
    window._analysis_interval = "day"
    output = tmp_path / "investigation.html"
    monkeypatch.setattr(window, "_save_path", lambda *args: output)

    window._export_investigation()

    report = output.read_text(encoding="utf-8")
    assert "LogScope Incident Investigation Report" in report
    assert "Analysis interval: day" in report
    assert "service&lt;script&gt;.log" in report
    assert "<script>" not in report
    assert window.status_label.text().startswith("Investigation report saved:")


def test_investigation_json_export_from_desktop(tmp_path, monkeypatch):
    _app()
    window = LogScopeWindow()
    window._summary = type(
        "Summary",
        (),
        {
            "source": "service.log",
            "total_entries": 12,
            "level_counts": {"ERROR": 2, "INFO": 10},
            "first_timestamp": "2026-01-01T00:00:00Z",
            "last_timestamp": "2026-01-01T01:00:00Z",
            "to_dict": lambda self: {
                "source": self.source,
                "total_entries": self.total_entries,
                "level_counts": self.level_counts,
                "top_messages": [],
                "first_timestamp": self.first_timestamp,
                "last_timestamp": self.last_timestamp,
            },
        },
    )()
    window._timeline = [
        {
            "timestamp": "2026-01-01T00:00:00Z",
            "total": 12,
            "level_counts": {"INFO": 10, "ERROR": 2},
        }
    ]
    window._anomalies = []
    window._incidents = []
    window._analysis_interval = "hour"
    output = tmp_path / "investigation.json"
    monkeypatch.setattr(window, "_save_path", lambda *args: output)

    window._export_investigation_json()

    import json

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["report_type"] == "logscope_incident_investigation"
    assert payload["summary"]["total_entries"] == 12
    assert payload["timeline"]["bucket_count"] == 1
    assert payload["interval"] == "hour"
    assert window.status_label.text().startswith("Investigation JSON saved:")



def test_investigation_markdown_export_from_desktop(tmp_path, monkeypatch):
    _app()
    window = LogScopeWindow()
    window._summary = type(
        "Summary",
        (),
        {
            "source": "service|production.log",
            "total_entries": 2,
            "level_counts": {"ERROR": 1, "INFO": 1},
            "first_timestamp": "2026-01-01T00:00:00Z",
            "last_timestamp": "2026-01-01T01:00:00Z",
            "top_messages": [("database timeout", 1)],
        },
    )()
    window._timeline = [
        {"timestamp": "2026-01-01T00:00:00Z", "total": 2, "level_counts": {"ERROR": 1, "INFO": 1}}
    ]
    window._anomalies = []
    window._incidents = []
    window._analysis_interval = "hour"
    output = tmp_path / "investigation.md"
    monkeypatch.setattr(window, "_save_path", lambda *args: output)

    window._export_investigation_markdown()

    report = output.read_text(encoding="utf-8")
    assert "# LogScope Incident Investigation Report" in report
    assert "- **Analysis interval:** hour" in report
    assert "service\\|production.log" in report
    assert "database timeout" in report
    assert "Temporal correlation and precedence do not prove causation." in report
    assert window.status_label.text().startswith("Investigation Markdown saved:")
