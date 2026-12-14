from logscope.incidents import correlate_incidents


def finding(timestamp, kind="error_spike", score=70, group=None):
    item = {
        "timestamp": timestamp,
        "type": kind,
        "score": score,
        "severity": "high",
        "observed": 8,
        "baseline_median": 1,
        "threshold": 4,
        "message": "database timeout",
    }
    if group:
        item["group"] = group
    return item


def test_correlates_signals_in_same_or_adjacent_buckets():
    anomalies = [
        finding("2026-01-01T10", "error_spike", 75, "api"),
        finding("2026-01-01T11", "message_spike", 80, "worker"),
        finding("2026-01-01T13", "event_drop", 90, "gateway"),
    ]

    incidents = correlate_incidents(anomalies, interval="hour", window_buckets=1)

    assert len(incidents) == 2
    correlated = next(item for item in incidents if item["signal_count"] == 2)
    assert correlated["incident_id"] == "INC-0001"
    assert correlated["anomaly_types"] == ["error_spike", "message_spike"]
    assert correlated["groups"] == ["api", "worker"]
    assert correlated["score"] == 85
    assert correlated["severity"] == "critical"
    assert "does not establish" in correlated["causality_note"]


def test_correlation_window_zero_only_groups_same_bucket():
    incidents = correlate_incidents(
        [
            finding("2026-01-01T10", "error_spike"),
            finding("2026-01-01T10", "message_spike"),
            finding("2026-01-01T11", "event_drop"),
        ],
        interval="hour",
        window_buckets=0,
    )

    assert [item["signal_count"] for item in incidents] == [2, 1]


def test_empty_anomalies_return_no_incidents():
    assert correlate_incidents([]) == []


def test_invalid_correlation_configuration_is_rejected():
    try:
        correlate_incidents([], interval="week")
    except ValueError as exc:
        assert "Interval must be one of" in str(exc)
    else:
        raise AssertionError("Expected invalid interval to fail")

    try:
        correlate_incidents([], window_buckets=-1)
    except ValueError as exc:
        assert "zero or greater" in str(exc)
    else:
        raise AssertionError("Expected negative window to fail")
