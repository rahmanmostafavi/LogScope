import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from logscope.gui import AnalysisWorker, LogScopeWindow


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
    assert window.table.columnCount() == 4


def test_analysis_worker_returns_filtered_entries(tmp_path):
    _app()
    source = tmp_path / "events.log"
    source.write_text(
        "2026-12-14T10:00:00 ERROR database timeout\n"
        "2026-12-14T10:05:00 INFO service started\n",
        encoding="utf-8",
    )
    worker = AnalysisWorker(
        source,
        ["ERROR"],
        "database",
        "timeout",
        "2026-12-14",
        "2026-12-14",
    )
    results = []
    errors = []
    worker.completed.connect(lambda summary, entries, total: results.append((summary, entries, total)))
    worker.failed.connect(errors.append)

    worker.run()

    assert not errors
    assert len(results) == 1
    summary, entries, total = results[0]
    assert summary.total_entries == 1
    assert total == 1
    assert len(entries) == 1
    assert entries[0].level == "ERROR"
