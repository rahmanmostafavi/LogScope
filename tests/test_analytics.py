from logscope.analytics import build_error_groups, build_timeline
from logscope.models import LogEntry


def entries():
    return [
        LogEntry(1, "2026-12-14T10:05:00", "ERROR", "failed", "app"),
        LogEntry(2, "2026-12-14T10:42:00", "INFO", "started", "app"),
        LogEntry(3, "2026-12-14T11:10:00", "ERROR", "failed", "app"),
        LogEntry(4, "not-a-timestamp", "WARNING", "warning", "app"),
        LogEntry(5, None, "INFO", "no timestamp", "app"),
    ]


def test_build_hourly_timeline():
    result = build_timeline(entries(), interval="hour")
    assert result == [
        {
            "timestamp": "2026-12-14T10",
            "total": 2,
            "level_counts": {"ERROR": 1, "INFO": 1},
        },
        {
            "timestamp": "2026-12-14T11",
            "total": 1,
            "level_counts": {"ERROR": 1},
        },
    ]


def test_build_daily_timeline():
    result = build_timeline(entries(), interval="day")
    assert len(result) == 1
    assert result[0]["total"] == 3


def test_timezone_aware_timestamps_are_normalized_to_utc():
    records = [
        LogEntry(1, "2026-12-14T12:00:00+02:00", "INFO", "a", "app"),
        LogEntry(2, "2026-12-14T10:30:00Z", "INFO", "b", "app"),
    ]
    result = build_timeline(records, interval="hour")
    assert result[0]["timestamp"] == "2026-12-14T10"
    assert result[0]["total"] == 2


def test_invalid_interval_is_rejected():
    try:
        build_timeline(entries(), interval="week")
    except ValueError as exc:
        assert "Unsupported interval" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_build_error_groups_normalizes_volatile_values():
    records = [
        LogEntry(1, "2026-12-14T10:00:00", "ERROR", "Request 123 failed for user 456", "app"),
        LogEntry(2, "2026-12-14T10:05:00", "CRITICAL", "Request 987 failed for user 654", "app"),
        LogEntry(3, "2026-12-14T10:10:00", "INFO", "Request 111 succeeded", "app"),
    ]

    result = build_error_groups(records)

    assert len(result) == 1
    assert result[0]["count"] == 2
    assert result[0]["level_counts"] == {"CRITICAL": 1, "ERROR": 1}
    assert result[0]["first_timestamp"] == "2026-12-14T10:00:00"
    assert result[0]["last_timestamp"] == "2026-12-14T10:05:00"


def test_build_error_groups_respects_limit_and_orders_by_frequency():
    records = [
        LogEntry(1, None, "ERROR", "alpha 1", "app"),
        LogEntry(2, None, "ERROR", "beta 1", "app"),
        LogEntry(3, None, "ERROR", "beta 2", "app"),
    ]

    result = build_error_groups(records, limit=1)

    assert len(result) == 1
    assert result[0]["message"] == "beta 1"
    assert result[0]["count"] == 2


def test_build_error_groups_rejects_invalid_limit():
    try:
        build_error_groups([], limit=0)
    except ValueError as exc:
        assert "at least 1" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
