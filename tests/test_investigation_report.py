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
