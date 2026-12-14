import csv

from logscope.exports import (
    export_error_groups_csv,
    export_error_groups_html,
    export_summary_csv,
    export_summary_html,
    export_timeline_csv,
    export_timeline_html,
)
from logscope.models import AnalysisSummary


def sample_summary():
    return AnalysisSummary(
        source="sample.log",
        total_entries=3,
        level_counts={"ERROR": 2, "INFO": 1},
        top_messages=[("<script>alert('x')</script>", 2)],
        first_timestamp="2026-01-01T10:00:00",
        last_timestamp="2026-01-01T11:00:00",
    )


def test_export_summary_csv(tmp_path):
    path = tmp_path / "summary.csv"
    export_summary_csv(sample_summary(), path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream))
    assert rows[0] == ["section", "item", "count"]
    assert ["summary", "total_entries", "3"] in rows


def test_export_timeline_csv_includes_all_levels(tmp_path):
    path = tmp_path / "timeline.csv"
    buckets = [
        {"timestamp": "2026-01-01T10", "total": 2, "level_counts": {"ERROR": 2}},
        {"timestamp": "2026-01-01T11", "total": 1, "level_counts": {"INFO": 1}},
    ]
    export_timeline_csv(buckets, path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream))
    assert rows[0] == ["timestamp", "total", "ERROR", "INFO"]
    assert rows[2] == ["2026-01-01T11", "1", "0", "1"]


def test_html_exports_escape_untrusted_content(tmp_path):
    summary_path = tmp_path / "summary.html"
    timeline_path = tmp_path / "timeline.html"
    export_summary_html(sample_summary(), summary_path)
    export_timeline_html(
        [{"timestamp": "<bad>", "total": 1, "level_counts": {"ERROR": 1}}],
        timeline_path,
        source="<source>",
    )
    summary_html = summary_path.read_text(encoding="utf-8")
    timeline_html = timeline_path.read_text(encoding="utf-8")
    assert "<script>" not in summary_html
    assert "&lt;script&gt;" in summary_html
    assert "&lt;bad&gt;" in timeline_html
    assert "&lt;source&gt;" in timeline_html


def test_error_group_exports_include_details_and_escape_html(tmp_path):
    groups = [
        {
            "fingerprint": "abc123",
            "count": 2,
            "level_counts": {"ERROR": 1, "CRITICAL": 1},
            "first_timestamp": "2026-01-01T10:00:00",
            "last_timestamp": "2026-01-01T11:00:00",
            "message": "<script>alert('x')</script>",
        }
    ]
    csv_path = tmp_path / "groups.csv"
    html_path = tmp_path / "groups.html"

    export_error_groups_csv(groups, csv_path)
    export_error_groups_html(groups, html_path, source="<application.log>")

    with csv_path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream))
    assert rows[0] == [
        "fingerprint",
        "count",
        "severity_breakdown",
        "first_timestamp",
        "last_timestamp",
        "message",
    ]
    assert rows[1][0:2] == ["abc123", "2"]
    assert "CRITICAL: 1" in rows[1][2]
    assert rows[1][-1] == "<script>alert('x')</script>"

    report = html_path.read_text(encoding="utf-8")
    assert "&lt;script&gt;" in report
    assert "&lt;application.log&gt;" in report
    assert "<script>" not in report


def test_anomaly_exports_write_json_and_escape_html(tmp_path):
    import json

    from logscope.exports import export_anomalies_html, export_anomalies_json

    findings = [
        {
            "timestamp": "2026-01-01T10",
            "type": "message_spike",
            "metric": "message_count",
            "observed": 5,
            "baseline_median": 1,
            "threshold": 4,
            "baseline_mode": "rolling",
            "baseline_samples": 5,
            "score": 85,
            "severity": "critical",
            "explanation": "matching message occurrences rose above baseline",
            "message": "<script>alert('x')</script>",
        }
    ]
    json_path = tmp_path / "anomalies.json"
    html_path = tmp_path / "anomalies.html"

    export_anomalies_json(findings, json_path, source="sample.log", interval="hour")
    export_anomalies_html(findings, html_path, source="<sample.log>", interval="hour")

    report = json.loads(json_path.read_text(encoding="utf-8"))
    html_report = html_path.read_text(encoding="utf-8")
    assert report["anomaly_count"] == 1
    assert report["anomalies"][0]["observed"] == 5
    assert "&lt;script&gt;" in html_report
    assert "&lt;sample.log&gt;" in html_report
    assert "<th>Score</th>" in html_report
    assert "<th>Severity</th>" in html_report
    assert "<th>Explanation</th>" in html_report
    assert "matching message occurrences rose above baseline" in html_report
    assert "<script>" not in html_report
