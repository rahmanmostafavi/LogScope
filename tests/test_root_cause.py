from logscope.models import LogEntry
from logscope.root_cause import analyze_root_causes


def test_root_cause_ranks_repeated_precursor_and_explains_evidence():
    incidents = [
        {
            "incident_id": "INC-0001",
            "start_timestamp": "2026-01-01T10",
            "end_timestamp": "2026-01-01T10",
            "groups": ["payments"],
        }
    ]
    entries = [
        LogEntry(
            1,
            "2026-01-01T09:35:00Z",
            "WARNING",
            "Connection pool low 12",
            "app",
            {"service": "payments"},
        ),
        LogEntry(
            2,
            "2026-01-01T09:40:00Z",
            "WARNING",
            "Connection pool low 18",
            "app",
            {"service": "payments"},
        ),
        LogEntry(
            3, "2026-01-01T10:05:00Z", "ERROR", "Request failed 123", "app", {"service": "payments"}
        ),
    ]

    result = analyze_root_causes(incidents, entries, interval="hour", lookback_buckets=1)

    candidates = result[0]["root_cause_candidates"]
    assert result[0]["root_cause_status"] == "candidate_found"
    assert candidates[0]["temporal_position"] == "precursor"
    assert candidates[0]["count"] == 2
    assert candidates[0]["context"] == {"service": "payments"}
    assert candidates[0]["evidence_score"] > candidates[-1]["evidence_score"]
    assert any("before the first anomaly" in item for item in candidates[0]["evidence"])
    assert "do not prove causation" in result[0]["root_cause_note"]


def test_root_cause_does_not_claim_cause_without_preceding_evidence():
    incidents = [
        {
            "incident_id": "INC-0001",
            "start_timestamp": "2026-01-01T10",
            "end_timestamp": "2026-01-01T10",
            "groups": [],
        }
    ]
    entries = [
        LogEntry(1, "2026-01-01T10:10:00", "ERROR", "Database failed", "app"),
    ]

    result = analyze_root_causes(incidents, entries, interval="hour")

    assert result[0]["root_cause_status"] == "no_preceding_evidence"
    assert result[0]["root_cause_candidates"][0]["temporal_position"] == "concurrent"


def test_root_cause_reports_insufficient_evidence_and_validates_options():
    incident = {
        "incident_id": "INC-0001",
        "start_timestamp": "2026-01-01T10",
        "end_timestamp": "2026-01-01T10",
    }
    result = analyze_root_causes([incident], [], interval="hour")
    assert result[0]["root_cause_status"] == "insufficient_evidence"
    try:
        analyze_root_causes([], [], lookback_buckets=-1)
    except ValueError as exc:
        assert "zero or greater" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
