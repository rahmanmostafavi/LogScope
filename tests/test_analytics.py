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


def test_detect_anomalies_finds_error_and_message_spikes():
    from logscope.analytics import detect_anomalies

    records = []
    for hour in range(5):
        records.extend(
            LogEntry(index + 1, f"2026-01-01T{hour:02d}:00:00", "INFO", "routine", "app")
            for index in range(9)
        )
        records.append(
            LogEntry(
                100 + hour,
                f"2026-01-01T{hour:02d}:30:00",
                "ERROR",
                "database timeout 123",
                "app",
            )
        )
    for index in range(4):
        records.append(
            LogEntry(200 + index, "2026-01-01T05:10:00", "ERROR", "database timeout 987", "app")
        )

    findings = detect_anomalies(records, interval="hour", baseline_buckets=5)
    kinds = {item["type"] for item in findings}

    assert "error_spike" in kinds
    assert "message_spike" in kinds
    assert all(item["timestamp"] == "2026-01-01T05" for item in findings)
    assert all(50 <= item["score"] <= 100 for item in findings)
    assert all(item["severity"] in {"medium", "high", "critical"} for item in findings)
    assert all("baseline median" in item["explanation"] for item in findings)


def test_detect_anomalies_finds_event_volume_drop():
    from logscope.analytics import detect_anomalies

    records = []
    for hour in range(5):
        records.extend(
            LogEntry(hour * 10 + index, f"2026-01-01T{hour:02d}:00:00", "INFO", "routine", "app")
            for index in range(10)
        )
    records.append(LogEntry(999, "2026-01-01T05:00:00", "INFO", "single event", "app"))

    findings = detect_anomalies(records, interval="hour", baseline_buckets=5)

    assert len(findings) == 1
    assert findings[0]["type"] == "event_drop"
    assert findings[0]["observed"] == 1
    assert findings[0]["score"] == 100
    assert findings[0]["severity"] == "critical"
    assert "dropped to 1" in findings[0]["explanation"]


def test_detect_anomalies_does_not_flag_stable_activity():
    from logscope.analytics import detect_anomalies

    records = [
        LogEntry(hour * 10 + index, f"2026-01-01T{hour:02d}:00:00", "INFO", "routine", "app")
        for hour in range(8)
        for index in range(10)
    ]

    assert detect_anomalies(records, interval="hour", baseline_buckets=5) == []


def test_detect_anomalies_validates_configuration():
    from logscope.analytics import detect_anomalies

    try:
        detect_anomalies([], baseline_buckets=2)
    except ValueError as exc:
        assert "at least 3" in str(exc)
    else:
        raise AssertionError("Expected ValueError")


def test_detect_anomalies_uses_independent_group_baselines():
    from logscope.analytics import detect_anomalies

    records = []
    line_number = 1
    for hour in range(6):
        alpha_count = 1 if hour < 5 else 4
        beta_count = 10
        for service, count in (("alpha", alpha_count), ("beta", beta_count)):
            records.extend(
                LogEntry(
                    line_number + index,
                    f"2026-01-01T{hour:02d}:00:00",
                    "ERROR",
                    "database timeout",
                    "app",
                    {"service": service},
                )
                for index in range(count)
            )
            line_number += count

    findings = detect_anomalies(
        records,
        interval="hour",
        baseline_buckets=5,
        group_by="service",
    )

    assert findings
    assert {item["group"] for item in findings} == {"alpha"}
    assert all(item["group_by"] == "service" for item in findings)
    assert any(item["type"] == "error_spike" for item in findings)
    assert all(item["timestamp"] == "2026-01-01T05" for item in findings)


def test_detect_anomalies_uses_matching_daily_seasonal_slots():
    from logscope.analytics import detect_anomalies

    records = []
    line_number = 1
    for day in range(4):
        for hour in range(24):
            count = 20 if day == 3 and hour == 10 else 8 if hour == 10 else 1
            records.extend(
                LogEntry(
                    line_number + index,
                    f"2026-01-{day + 1:02d}T{hour:02d}:00:00",
                    "ERROR" if hour == 10 else "INFO",
                    "database timeout" if hour == 10 else "routine event",
                    "app",
                )
                for index in range(count)
            )
            line_number += count

    findings = detect_anomalies(
        records,
        interval="hour",
        seasonal=True,
        seasonal_cycles=3,
    )

    assert findings
    assert {item["timestamp"] for item in findings} == {"2026-01-04T10"}
    assert all(item["baseline_mode"] == "seasonal" for item in findings)
    assert all(item["baseline_samples"] == 3 for item in findings)
    assert any(item["type"] == "error_spike" for item in findings)


def test_detect_anomalies_rejects_too_few_seasonal_cycles():
    from logscope.analytics import detect_anomalies

    try:
        detect_anomalies([], seasonal=True, seasonal_cycles=2)
    except ValueError as exc:
        assert "at least 3 cycles" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
