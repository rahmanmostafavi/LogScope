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


def test_combined_filters_apply_all_conditions():
    records = [
        LogEntry(1, "2026-12-14T09:59:59Z", "ERROR", "database timeout", "app"),
        LogEntry(2, "2026-12-14T10:00:00Z", "ERROR", "Database timeout", "app"),
        LogEntry(3, "2026-12-14T10:30:00+00:00", "CRITICAL", "database unavailable", "app"),
        LogEntry(4, "2026-12-14T10:45:00Z", "INFO", "database timeout", "app"),
        LogEntry(5, "2026-12-15T10:00:00Z", "ERROR", "database timeout", "app"),
        LogEntry(6, None, "ERROR", "database timeout", "app"),
    ]

    result = list(
        filter_entries(
            records,
            levels=["ERROR", "CRITICAL"],
            contains="DATABASE",
            regex="timeout|unavailable",
            since="2026-12-14T10:00:00Z",
            until="2026-12-14",
        )
    )

    assert [entry.line_number for entry in result] == [2, 3]


def test_filter_accepts_multiple_levels_and_case_insensitive_regex():
    result = list(
        filter_entries(
            sample_entries(),
            levels=["error", "info"],
            regex="DATABASE|SERVICE",
        )
    )
    assert len(result) == 3


def test_filter_rejects_reversed_date_range():
    try:
        list(
            filter_entries(
                sample_entries(),
                since="2026-12-15",
                until="2026-12-14",
            )
        )
    except ValueError as exc:
        assert "--since must be earlier" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_filter_rejects_invalid_date():
    try:
        list(filter_entries(sample_entries(), since="not-a-date"))
    except ValueError as exc:
        assert "Invalid ISO 8601 timestamp" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
