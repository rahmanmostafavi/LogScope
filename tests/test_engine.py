from logscope.engine import analyze, filter_entries
from logscope.models import LogEntry


def sample_entries():
    return [
        LogEntry(1, None, "ERROR", "database unavailable", "x"),
        LogEntry(2, None, "INFO", "service started", "x"),
        LogEntry(3, None, "ERROR", "database unavailable", "x"),
    ]


def test_filter_by_level_and_text():
    result = list(filter_entries(sample_entries(), level="error", contains="DATABASE"))
    assert len(result) == 2


def test_filter_by_regex():
    result = list(filter_entries(sample_entries(), regex="service|database"))
    assert len(result) == 3


def test_analyze_counts_and_top_messages(tmp_path):
    summary = analyze(tmp_path / "sample.log", sample_entries())
    assert summary.total_entries == 3
    assert summary.level_counts == {"ERROR": 2, "INFO": 1}
    assert summary.top_messages[0] == ("database unavailable", 2)
