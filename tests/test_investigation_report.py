import json
from pathlib import Path

from jsonschema import Draft202012Validator
from typer.testing import CliRunner

from logscope.cli import app

runner = CliRunner()


def test_cli_builds_consolidated_investigation_report(tmp_path):
    source = tmp_path / "service.log"
    lines = []
    for hour in range(5):
        lines.extend(
            f"2026-01-01T{hour:02d}:{minute:02d}:00 INFO routine event" for minute in range(5)
        )
    lines.extend(
        [
            "2026-01-01T04:35:00 WARNING connection pool low <script>alert('x')</script>",
            "2026-01-01T04:45:00 WARNING connection pool low <script>alert('x')</script>",
        ]
    )
    lines.extend(f"2026-01-01T05:{minute:02d}:00 ERROR database timeout" for minute in range(4))
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report_path = tmp_path / "investigation.html"
    json_path = tmp_path / "investigation.json"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(source),
            "--investigation-html",
            str(report_path),
            "--interval",
            "hour",
            "--investigation-json",
            str(json_path),
        ],
    )

    assert result.exit_code == 0, result.output
    report = report_path.read_text(encoding="utf-8")
    assert "LogScope Incident Investigation Report" in report
    assert "Executive summary" in report
    assert "Event timeline" in report
    assert "Detected anomalies" in report
    assert "Correlated incidents" in report
    assert "Root-cause evidence review" in report
    assert "connection pool low" in report
    assert "&lt;script&gt;" in report
    assert "<script>" not in report
    assert "do not prove causation" in report
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["report_type"] == "logscope_incident_investigation"
    assert payload["format_version"] == 1
    assert payload["source"] == str(source)
    assert payload["interval"] == "hour"
    assert payload["summary"]["total_entries"] == len(lines)
    assert payload["timeline"]["bucket_count"] > 0
    assert payload["anomalies"]["count"] == len(payload["anomalies"]["items"])
    assert payload["incidents"]["count"] == len(payload["incidents"]["items"])
    assert payload["interpretation"]["scores_are_probabilities"] is False

    schema_path = (
        Path(__file__).parents[1]
        / "src"
        / "logscope"
        / "schemas"
        / "investigation-report-v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(payload), key=lambda error: list(error.path))
    assert not errors, [error.message for error in errors]

    assert payload["timeline"]["bucket_count"] == len(payload["timeline"]["buckets"])
    assert payload["anomalies"]["count"] == len(payload["anomalies"]["items"])
    assert payload["incidents"]["count"] == len(payload["incidents"]["items"])

    unsupported_version = {**payload, "format_version": 2}
    assert not validator.is_valid(unsupported_version)
    missing_interval = {key: value for key, value in payload.items() if key != "interval"}
    assert not validator.is_valid(missing_interval)
    invalid_summary = {**payload, "summary": {**payload["summary"], "total_entries": "many"}}
    assert not validator.is_valid(invalid_summary)


def test_validate_investigation_cli_accepts_valid_report(tmp_path):
    source = tmp_path / "service.log"
    source.write_text(
        "2026-01-01T00:00:00 INFO service started\n"
        "2026-01-01T01:00:00 ERROR database unavailable\n",
        encoding="utf-8",
    )
    report = tmp_path / "investigation.json"

    export_result = runner.invoke(
        app,
        ["analyze", str(source), "--investigation-json", str(report), "--interval", "hour"],
    )
    assert export_result.exit_code == 0, export_result.output

    result = runner.invoke(app, ["validate-investigation", str(report)])

    assert result.exit_code == 0, result.output
    assert "Valid investigation report" in result.output


def test_validate_investigation_cli_reports_schema_and_count_errors(tmp_path):
    report = tmp_path / "invalid-investigation.json"
    report.write_text(
        json.dumps(
            {
                "report_type": "logscope_incident_investigation",
                "format_version": 1,
                "source": "service.log",
                "interval": "hour",
                "summary": {
                    "source": "service.log",
                    "total_entries": "two",
                    "level_counts": {},
                    "top_messages": [],
                    "first_timestamp": None,
                    "last_timestamp": None,
                },
                "timeline": {"bucket_count": 2, "buckets": []},
                "anomalies": {"count": 0, "items": []},
                "incidents": {"count": 0, "items": []},
                "interpretation": {
                    "scores_are_probabilities": False,
                    "temporal_correlation_proves_causation": False,
                    "note": "Heuristic evidence only.",
                },
            }
        ),
        encoding="utf-8",
    )

    result = runner.invoke(app, ["validate-investigation", str(report)])

    assert result.exit_code == 2
    assert "$.summary.total_entries" in result.output
    assert "$.timeline.bucket_count" in result.output
    assert "Validation failed" in result.output


def test_validate_investigation_cli_rejects_malformed_json(tmp_path):
    report = tmp_path / "broken.json"
    report.write_text('{"report_type":', encoding="utf-8")

    result = runner.invoke(app, ["validate-investigation", str(report)])

    assert result.exit_code == 2
    assert "Validation failed" in result.output


def test_analyze_cli_runs_end_to_end_and_exports_all_investigation_artifacts(
    tmp_path,
):
    source = tmp_path / "service.jsonl"
    records = []
    for hour in range(5):
        for minute in range(5):
            records.append(
                {
                    "timestamp": f"2026-01-01T{hour:02d}:{minute * 10:02d}:00Z",
                    "level": "INFO",
                    "message": "routine service event",
                    "service": "gateway",
                }
            )
    records.extend(
        [
            {
                "timestamp": "2026-01-01T04:50:00Z",
                "level": "WARNING",
                "message": "connection pool degraded <script>alert('x')</script>",
                "service": "gateway",
            },
            {
                "timestamp": "2026-01-01T04:55:00Z",
                "level": "WARNING",
                "message": "connection pool degraded <script>alert('x')</script>",
                "service": "gateway",
            },
        ]
    )
    for minute in range(6):
        records.append(
            {
                "timestamp": f"2026-01-01T05:{minute * 5:02d}:00Z",
                "level": "ERROR" if minute < 4 else "CRITICAL",
                "message": "database request failed",
                "service": "gateway",
            }
        )
    source.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )

    outputs = {
        name: tmp_path / filename
        for name, filename in (
            ("summary", "summary.json"),
            ("timeline", "timeline.json"),
            ("groups", "groups.json"),
            ("anomalies", "anomalies.json"),
            ("incidents", "incidents.json"),
            ("root_cause", "root-cause.json"),
            ("investigation", "investigation.json"),
            ("summary_html", "summary.html"),
            ("timeline_html", "timeline.html"),
            ("groups_html", "groups.html"),
            ("anomalies_html", "anomalies.html"),
            ("incidents_html", "incidents.html"),
            ("root_cause_html", "root-cause.html"),
            ("investigation_html", "investigation.html"),
        )
    }
    arguments = [
        "analyze",
        str(source),
        "--interval",
        "hour",
        "--json",
        str(outputs["summary"]),
        "--timeline-json",
        str(outputs["timeline"]),
        "--groups-json",
        str(outputs["groups"]),
        "--anomalies-json",
        str(outputs["anomalies"]),
        "--incidents-json",
        str(outputs["incidents"]),
        "--root-cause-json",
        str(outputs["root_cause"]),
        "--investigation-json",
        str(outputs["investigation"]),
        "--html",
        str(outputs["summary_html"]),
        "--timeline-html",
        str(outputs["timeline_html"]),
        "--groups-html",
        str(outputs["groups_html"]),
        "--anomalies-html",
        str(outputs["anomalies_html"]),
        "--incidents-html",
        str(outputs["incidents_html"]),
        "--root-cause-html",
        str(outputs["root_cause_html"]),
        "--investigation-html",
        str(outputs["investigation_html"]),
    ]

    result = runner.invoke(app, arguments)

    assert result.exit_code == 0, result.output
    assert all(path.is_file() and path.stat().st_size > 0 for path in outputs.values())

    summary = json.loads(outputs["summary"].read_text(encoding="utf-8"))
    assert summary["total_entries"] == len(records)
    assert summary["level_counts"] == {"CRITICAL": 2, "ERROR": 4, "INFO": 25, "WARNING": 2}

    timeline = json.loads(outputs["timeline"].read_text(encoding="utf-8"))
    assert timeline["interval"] == "hour"
    assert sum(bucket["total"] for bucket in timeline["buckets"]) == len(records)

    groups = json.loads(outputs["groups"].read_text(encoding="utf-8"))
    assert groups["groups"]
    assert any(group["count"] >= 4 for group in groups["groups"])

    anomalies = json.loads(outputs["anomalies"].read_text(encoding="utf-8"))
    assert anomalies["anomaly_count"] == len(anomalies["anomalies"])
    assert any(item["type"] == "error_spike" for item in anomalies["anomalies"])

    incidents = json.loads(outputs["incidents"].read_text(encoding="utf-8"))
    assert incidents["incident_count"] == len(incidents["incidents"])
    assert incidents["incidents"]

    root_cause = json.loads(outputs["root_cause"].read_text(encoding="utf-8"))
    assert root_cause["incident_count"] == len(root_cause["incidents"])
    assert root_cause["incidents"]

    investigation = json.loads(outputs["investigation"].read_text(encoding="utf-8"))
    assert investigation["summary"]["total_entries"] == len(records)
    assert investigation["timeline"]["bucket_count"] == len(investigation["timeline"]["buckets"])
    assert investigation["anomalies"]["count"] == len(investigation["anomalies"]["items"])
    assert investigation["incidents"]["count"] == len(investigation["incidents"]["items"])

    validation = runner.invoke(app, ["validate-investigation", str(outputs["investigation"])])
    assert validation.exit_code == 0, validation.output

    for html_path in (
        outputs["groups_html"],
        outputs["anomalies_html"],
        outputs["incidents_html"],
        outputs["root_cause_html"],
        outputs["investigation_html"],
    ):
        html_report = html_path.read_text(encoding="utf-8")
        assert "<script>" not in html_report
    assert "&lt;script&gt;" in outputs["investigation_html"].read_text(encoding="utf-8")


def test_cli_exports_consolidated_investigation_markdown(tmp_path):
    source = tmp_path / "service.log"
    source.write_text(
        "2026-01-01T00:00:00 INFO service started | node-a\n"
        "2026-01-01T01:00:00 ERROR database unavailable\n",
        encoding="utf-8",
    )
    report = tmp_path / "investigation.md"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(source),
            "--investigation-markdown",
            str(report),
            "--interval",
            "hour",
        ],
    )

    assert result.exit_code == 0, result.output
    markdown = report.read_text(encoding="utf-8")
    assert "# LogScope Incident Investigation Report" in markdown
    assert "## 1. Executive summary" in markdown
    assert "## 2. Event timeline" in markdown
    assert "## 3. Detected anomalies" in markdown
    assert "## 4. Correlated incidents" in markdown
    assert "## 5. Root-cause evidence review" in markdown
    assert r"service started \| node-a" in markdown
    assert "Temporal correlation and precedence do not prove causation." in markdown



def test_markdown_investigation_includes_root_cause_evidence(tmp_path):
    source = tmp_path / "service.log"
    lines = []
    for hour in range(5):
        lines.extend(
            f"2026-01-01T{hour:02d}:{minute:02d}:00 INFO routine event"
            for minute in range(5)
        )
    lines.extend(
        [
            "2026-01-01T04:50:00 WARNING connection pool degraded",
            "2026-01-01T04:55:00 WARNING connection pool degraded",
        ]
    )
    lines.extend(
        f"2026-01-01T05:{minute:02d}:00 ERROR database timeout"
        for minute in range(6)
    )
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = tmp_path / "investigation.md"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(source),
            "--investigation-markdown",
            str(report),
            "--interval",
            "hour",
        ],
    )

    assert result.exit_code == 0, result.output
    markdown = report.read_text(encoding="utf-8")
    assert "## 5. Root-cause evidence review" in markdown
    assert "candidate_found" in markdown
    assert "connection pool degraded" in markdown
    assert "precursor" in markdown
    assert "Occurred before the first anomaly signal." in markdown
