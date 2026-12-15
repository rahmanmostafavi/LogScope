import json

from typer.testing import CliRunner

from logscope.cli import app

runner = CliRunner()


def _report(total, errors, anomaly_type, incident_severity, first, last):
    anomalies = []
    if anomaly_type:
        anomalies.append(
            {
                "timestamp": last,
                "type": anomaly_type,
                "metric": "error_count",
                "observed": 5,
                "baseline_median": 1,
                "threshold": 3,
                "baseline_mode": "rolling",
                "baseline_samples": 5,
                "score": 75,
                "severity": "high",
                "explanation": "Synthetic test finding.",
                "message": "database timeout",
            }
        )
    incidents = []
    if incident_severity:
        incidents.append(
            {
                "incident_id": "INC-0001",
                "start_timestamp": last,
                "end_timestamp": last,
                "duration_buckets": 1,
                "signal_count": 1,
                "anomaly_types": [anomaly_type or "error_spike"],
                "groups": [],
                "score": 75,
                "severity": incident_severity,
                "summary": "Synthetic incident",
                "correlation_basis": "temporal",
                "causality_note": "Correlation does not prove causation.",
                "signals": [],
                "root_cause_status": "candidate_found",
                "root_cause_candidates": [{"message": "database timeout"}],
            }
        )
    return {
        "report_type": "logscope_incident_investigation",
        "format_version": 1,
        "source": "service.log",
        "interval": "hour",
        "summary": {
            "source": "service.log",
            "total_entries": total,
            "level_counts": {"INFO": total - errors, "ERROR": errors},
            "top_messages": [],
            "first_timestamp": first,
            "last_timestamp": last,
        },
        "timeline": {
            "bucket_count": 1,
            "buckets": [{"timestamp": first, "total": total, "level_counts": {"ERROR": errors}}],
        },
        "anomalies": {"count": len(anomalies), "items": anomalies},
        "incidents": {"count": len(incidents), "items": incidents},
        "interpretation": {
            "scores_are_probabilities": False,
            "temporal_correlation_proves_causation": False,
            "note": "Heuristic evidence only.",
        },
    }


def test_compare_investigations_reports_deltas_and_json_export(tmp_path):
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    output = tmp_path / "comparison.json"
    html_output = tmp_path / "comparison.html"
    baseline_payload = _report(100, 5, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")
    current_payload = _report(
        140, 12, "error_spike", "high", "2026-01-02T00:00:00Z", "2026-01-02T00:59:59Z"
    )
    baseline_payload["source"] = "<service>"
    current_payload["source"] = "<service>"
    baseline.write_text(json.dumps(baseline_payload), encoding="utf-8")
    current.write_text(json.dumps(current_payload), encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "compare-investigations",
            str(baseline),
            str(current),
            "--json",
            str(output),
            "--html",
            str(html_output),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "summary.total_entries" in result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    metrics = {item["name"]: item for item in payload["metrics"]}
    assert metrics["summary.total_entries"]["delta"] == 40
    assert metrics["summary.level.ERROR"]["delta"] == 7
    assert metrics["anomalies.type.error_spike"]["current"] == 1
    assert metrics["incidents.severity.high"]["current"] == 1
    assert metrics["root_cause.candidate_count"]["current"] == 1
    assert payload["source_matches"] is True
    assert payload["interpretation"]["deltas_are_causal"] is False
    html_report = html_output.read_text(encoding="utf-8")
    assert "LogScope Investigation Comparison" in html_report
    assert "summary.total_entries" in html_report
    assert "&lt;service&gt;" in html_report
    assert "<service>" not in html_report


def test_compare_investigations_rejects_different_intervals(tmp_path):
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    first = _report(10, 1, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")
    second = _report(10, 1, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")
    second["interval"] = "day"
    baseline.write_text(json.dumps(first), encoding="utf-8")
    current.write_text(json.dumps(second), encoding="utf-8")

    result = runner.invoke(app, ["compare-investigations", str(baseline), str(current)])

    assert result.exit_code == 2
    assert "different intervals" in result.output


def test_compare_investigations_rejects_invalid_report_count(tmp_path):
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    payload = _report(10, 1, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")
    payload["anomalies"]["count"] = 1
    baseline.write_text(json.dumps(payload), encoding="utf-8")
    current.write_text(json.dumps(payload), encoding="utf-8")

    result = runner.invoke(app, ["compare-investigations", str(baseline), str(current)])

    assert result.exit_code == 2
    assert "anomalies.count declares 1" in result.output


def test_compare_investigations_filters_metrics(tmp_path):
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    output = tmp_path / "filtered-comparison.json"
    first = _report(100, 5, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")
    second = _report(140, 12, "error_spike", "high", "2026-01-02T00:00:00Z", "2026-01-02T00:59:59Z")
    baseline.write_text(json.dumps(first), encoding="utf-8")
    current.write_text(json.dumps(second), encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "compare-investigations",
            str(baseline),
            str(current),
            "--search",
            "summary.level",
            "--change",
            "increased",
            "--min-abs-delta",
            "5",
            "--json",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Metrics shown: 2 /" in result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert [item["name"] for item in payload["metrics"]] == [
        "summary.level.ERROR",
        "summary.level.INFO",
    ]
    assert payload["metric_filter"]["matched_count"] == 2
    assert payload["metric_filter"]["search"] == "summary.level"


def test_validate_comparison_cli_accepts_valid_report(tmp_path):
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    comparison = tmp_path / "comparison.json"
    baseline.write_text(
        json.dumps(_report(100, 5, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")),
        encoding="utf-8",
    )
    current.write_text(
        json.dumps(
            _report(140, 12, "error_spike", "high", "2026-01-02T00:00:00Z", "2026-01-02T00:59:59Z")
        ),
        encoding="utf-8",
    )

    compare_result = runner.invoke(
        app, ["compare-investigations", str(baseline), str(current), "--json", str(comparison)]
    )
    assert compare_result.exit_code == 0, compare_result.output

    result = runner.invoke(app, ["validate-comparison", str(comparison)])

    assert result.exit_code == 0, result.output
    assert "Valid comparison report" in result.output


def test_validate_comparison_cli_rejects_invalid_filter_count(tmp_path):
    report = {
        "comparison_type": "logscope_investigation_comparison",
        "format_version": 1,
        "interval": "hour",
        "baseline": {
            "source": "before.log",
            "first_timestamp": None,
            "last_timestamp": None,
        },
        "current": {
            "source": "after.log",
            "first_timestamp": None,
            "last_timestamp": None,
        },
        "source_matches": False,
        "metrics": [],
        "metric_filter": {
            "search": None,
            "change": None,
            "min_abs_delta": 0,
            "total_count": 1,
            "matched_count": 1,
        },
        "interpretation": {
            "deltas_are_causal": False,
            "note": "Aggregate comparison only.",
        },
    }
    path = tmp_path / "invalid-comparison.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    result = runner.invoke(app, ["validate-comparison", str(path)])

    assert result.exit_code == 2
    assert "$.metric_filter.matched_count" in result.output
    assert "Validation failed" in result.output


def test_validate_comparison_cli_rejects_malformed_json(tmp_path):
    path = tmp_path / "broken-comparison.json"
    path.write_text('{"comparison_type":', encoding="utf-8")

    result = runner.invoke(app, ["validate-comparison", str(path)])

    assert result.exit_code == 2
    assert "Validation failed" in result.output


def test_compare_investigations_validates_before_writing_json(tmp_path, monkeypatch):
    import logscope.cli as cli

    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    output = tmp_path / "comparison.json"
    html_output = tmp_path / "comparison.html"
    baseline.write_text(
        json.dumps(_report(100, 5, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")),
        encoding="utf-8",
    )
    current.write_text(
        json.dumps(
            _report(140, 12, "error_spike", "high", "2026-01-02T00:00:00Z", "2026-01-02T00:59:59Z")
        ),
        encoding="utf-8",
    )

    def reject_payload(_payload):
        raise ValueError("synthetic schema validation failure")

    monkeypatch.setattr(cli, "validate_comparison_payload", reject_payload)
    result = runner.invoke(
        app,
        [
            "compare-investigations",
            str(baseline),
            str(current),
            "--json",
            str(output),
            "--html",
            str(html_output),
        ],
    )

    assert result.exit_code == 2
    assert "synthetic schema validation failure" in result.output
    assert not output.exists()
    assert not html_output.exists()


def test_validate_comparison_payload_accepts_filtered_report(tmp_path):
    from logscope.comparison import (
        compare_investigation_reports,
        filter_comparison_metrics,
        validate_comparison_payload,
    )

    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    baseline.write_text(
        json.dumps(_report(100, 5, None, None, "2026-01-01T00:00:00Z", "2026-01-01T00:59:59Z")),
        encoding="utf-8",
    )
    current.write_text(
        json.dumps(
            _report(140, 12, "error_spike", "high", "2026-01-02T00:00:00Z", "2026-01-02T00:59:59Z")
        ),
        encoding="utf-8",
    )

    payload = filter_comparison_metrics(
        compare_investigation_reports(baseline, current),
        search="summary.level",
        change="increased",
    )

    validate_comparison_payload(payload)


def test_validate_comparison_payload_rejects_metric_count_mismatch():
    import pytest

    from logscope.comparison import validate_comparison_payload

    payload = {
        "comparison_type": "logscope_investigation_comparison",
        "format_version": 1,
        "interval": "hour",
        "baseline": {
            "source": "before.log",
            "first_timestamp": None,
            "last_timestamp": None,
        },
        "current": {
            "source": "after.log",
            "first_timestamp": None,
            "last_timestamp": None,
        },
        "source_matches": False,
        "metrics": [],
        "metric_filter": {
            "search": None,
            "change": None,
            "min_abs_delta": 0,
            "total_count": 1,
            "matched_count": 1,
        },
        "interpretation": {
            "deltas_are_causal": False,
            "note": "Aggregate comparison only.",
        },
    }

    with pytest.raises(ValueError, match="matched_count"):
        validate_comparison_payload(payload)
