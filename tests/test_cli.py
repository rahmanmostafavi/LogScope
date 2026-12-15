import json

from typer.testing import CliRunner

from logscope.cli import app

runner = CliRunner()


def test_analyze_cli_writes_all_report_formats(tmp_path):
    log_file = tmp_path / "application.log"
    log_file.write_text(
        "2026-01-01T10:00:00 ERROR database unavailable\n"
        "2026-01-01T10:15:00 INFO service started\n"
        "2026-01-01T11:00:00 ERROR database unavailable\n",
        encoding="utf-8",
    )
    summary_json = tmp_path / "summary.json"
    summary_csv = tmp_path / "summary.csv"
    summary_html = tmp_path / "summary.html"
    timeline_json = tmp_path / "timeline.json"
    timeline_csv = tmp_path / "timeline.csv"
    timeline_html = tmp_path / "timeline.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--contains",
            "database",
            "--json",
            str(summary_json),
            "--csv",
            str(summary_csv),
            "--html",
            str(summary_html),
            "--timeline-json",
            str(timeline_json),
            "--timeline-csv",
            str(timeline_csv),
            "--timeline-html",
            str(timeline_html),
            "--interval",
            "hour",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Entries: 2" in result.output
    assert summary_json.exists()
    assert summary_csv.exists()
    assert summary_html.exists()
    assert timeline_json.exists()
    assert timeline_csv.exists()
    assert timeline_html.exists()

    summary = json.loads(summary_json.read_text(encoding="utf-8"))
    assert summary["total_entries"] == 2
    assert summary["level_counts"] == {"ERROR": 2}

    timeline = json.loads(timeline_json.read_text(encoding="utf-8"))
    assert timeline["interval"] == "hour"
    assert len(timeline["buckets"]) == 2
    assert [bucket["total"] for bucket in timeline["buckets"]] == [1, 1]


def test_analyze_cli_filters_by_level(tmp_path):
    log_file = tmp_path / "application.log"
    log_file.write_text(
        "2026-01-01T10:00:00 ERROR database unavailable\n"
        "2026-01-01T10:15:00 INFO service started\n",
        encoding="utf-8",
    )
    output = tmp_path / "filtered.json"

    result = runner.invoke(
        app,
        ["analyze", str(log_file), "--level", "INFO", "--json", str(output)],
    )

    assert result.exit_code == 0, result.output
    summary = json.loads(output.read_text(encoding="utf-8"))
    assert summary["total_entries"] == 1
    assert summary["level_counts"] == {"INFO": 1}


def test_analyze_cli_reports_invalid_regex(tmp_path):
    log_file = tmp_path / "application.log"
    log_file.write_text("ERROR database unavailable\n", encoding="utf-8")

    result = runner.invoke(app, ["analyze", str(log_file), "--regex", "["])

    assert result.exit_code == 2
    assert "Analysis failed:" in result.output


def test_analyze_cli_exports_recurring_error_groups(tmp_path):
    log_file = tmp_path / "application.jsonl"
    log_file.write_text(
        '{"timestamp":"2026-01-01T10:00:00","level":"ERROR",'
        '"message":"Request 123 failed for user 456"}\n'
        '{"timestamp":"2026-01-01T10:05:00","level":"CRITICAL",'
        '"message":"Request 987 failed for user 654"}\n'
        '{"timestamp":"2026-01-01T10:10:00","level":"INFO","message":"service started"}\n',
        encoding="utf-8",
    )
    output = tmp_path / "error-groups.json"

    result = runner.invoke(
        app,
        ["analyze", str(log_file), "--groups-json", str(output)],
    )

    assert result.exit_code == 0, result.output
    assert output.exists()
    report = json.loads(output.read_text(encoding="utf-8"))
    assert len(report["groups"]) == 1
    assert report["groups"][0]["count"] == 2
    assert report["groups"][0]["level_counts"] == {"CRITICAL": 1, "ERROR": 1}
    assert "Recurring errors" in result.output


def test_analyze_cli_combines_levels_text_regex_and_date_range(tmp_path):
    log_file = tmp_path / "combined.jsonl"
    log_file.write_text(
        '{"timestamp":"2026-12-14T09:59:59Z","level":"ERROR","message":"database timeout"}\n'
        '{"timestamp":"2026-12-14T10:00:00Z","level":"ERROR","message":"Database timeout"}\n'
        '{"timestamp":"2026-12-14T10:30:00Z","level":"CRITICAL","message":"database unavailable"}\n'
        '{"timestamp":"2026-12-14T10:45:00Z","level":"INFO","message":"database timeout"}\n'
        '{"timestamp":"2026-12-15T10:00:00Z","level":"ERROR","message":"database timeout"}\n',
        encoding="utf-8",
    )
    output = tmp_path / "combined.json"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--level",
            "ERROR",
            "--level",
            "CRITICAL",
            "--contains",
            "DATABASE",
            "--regex",
            "timeout|unavailable",
            "--since",
            "2026-12-14T10:00:00Z",
            "--until",
            "2026-12-14",
            "--json",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["total_entries"] == 2
    assert report["level_counts"] == {"CRITICAL": 1, "ERROR": 1}


def test_analyze_cli_rejects_invalid_date_range(tmp_path):
    log_file = tmp_path / "application.log"
    log_file.write_text("ERROR database unavailable\n", encoding="utf-8")

    result = runner.invoke(
        app,
        ["analyze", str(log_file), "--since", "2026-12-15", "--until", "2026-12-14"],
    )

    assert result.exit_code == 2
    assert "--since must be earlier" in result.output


def test_analyze_cli_exports_recurring_error_groups_as_csv_and_html(tmp_path):
    log_file = tmp_path / "application.log"
    log_file.write_text(
        "2026-01-01T10:00:00 ERROR database request 123 failed\n"
        "2026-01-01T10:05:00 CRITICAL database request 456 failed\n",
        encoding="utf-8",
    )
    csv_output = tmp_path / "groups.csv"
    html_output = tmp_path / "groups.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--groups-csv",
            str(csv_output),
            "--groups-html",
            str(html_output),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Error groups CSV written:" in result.output
    assert "Error groups HTML written:" in result.output
    assert csv_output.exists()
    assert html_output.exists()
    assert "database request 123 failed" in csv_output.read_text(encoding="utf-8-sig")
    assert "LogScope Recurring Errors" in html_output.read_text(encoding="utf-8")


def test_analyze_cli_exports_anomaly_reports(tmp_path):
    log_file = tmp_path / "anomaly.log"
    lines = []
    for hour in range(5):
        lines.extend(
            f"2026-01-01T{hour:02d}:{minute:02d}:00 INFO routine event" for minute in range(10)
        )
    lines.extend(f"2026-01-01T05:{minute:02d}:00 ERROR database timeout" for minute in range(5))
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    json_output = tmp_path / "anomalies.json"
    html_output = tmp_path / "anomalies.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--anomalies-json",
            str(json_output),
            "--anomalies-html",
            str(html_output),
            "--interval",
            "hour",
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(json_output.read_text(encoding="utf-8"))
    assert report["anomaly_count"] >= 1
    assert any(item["type"] == "error_spike" for item in report["anomalies"])
    assert all(50 <= item["score"] <= 100 for item in report["anomalies"])
    assert all(item["severity"] in {"medium", "high", "critical"} for item in report["anomalies"])
    assert all(item["explanation"] for item in report["anomalies"])
    assert html_output.exists()
    html_report = html_output.read_text(encoding="utf-8")
    assert "LogScope Anomaly Report" in html_report
    assert "<th>Score</th>" in html_report
    assert "<th>Explanation</th>" in html_report


def test_analyze_cli_groups_anomalies_by_json_field(tmp_path):
    log_file = tmp_path / "services.jsonl"
    records = []
    for hour in range(6):
        for service, count in (("alpha", 1 if hour < 5 else 4), ("beta", 10)):
            records.extend(
                {
                    "timestamp": f"2026-01-01T{hour:02d}:00:00",
                    "level": "ERROR",
                    "message": "database timeout",
                    "service": service,
                }
                for _ in range(count)
            )
    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    output = tmp_path / "service-anomalies.json"
    html_output = tmp_path / "service-anomalies.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--anomalies-json",
            str(output),
            "--anomalies-html",
            str(html_output),
            "--anomaly-group-by",
            "service",
            "--interval",
            "hour",
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["anomaly_count"] >= 1
    assert {item["group"] for item in report["anomalies"]} == {"alpha"}
    assert all(item["group_by"] == "service" for item in report["anomalies"])
    assert "<th>Group</th>" in html_output.read_text(encoding="utf-8")


def test_analyze_cli_enables_seasonal_anomaly_detection(tmp_path):
    log_file = tmp_path / "seasonal.jsonl"
    records = []
    for day in range(4):
        for hour in range(24):
            count = 20 if day == 3 and hour == 10 else 8 if hour == 10 else 1
            records.extend(
                {
                    "timestamp": f"2026-01-{day + 1:02d}T{hour:02d}:00:00",
                    "level": "ERROR" if hour == 10 else "INFO",
                    "message": "database timeout" if hour == 10 else "routine event",
                }
                for _ in range(count)
            )
    log_file.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    output = tmp_path / "seasonal-anomalies.json"
    html_output = tmp_path / "seasonal-anomalies.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--anomalies-json",
            str(output),
            "--anomalies-html",
            str(html_output),
            "--interval",
            "hour",
            "--anomaly-seasonal",
            "--anomaly-seasonal-cycles",
            "3",
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["anomaly_count"] >= 1
    assert {item["timestamp"] for item in report["anomalies"]} == {"2026-01-04T10"}
    assert all(item["baseline_mode"] == "seasonal" for item in report["anomalies"])
    html_report = html_output.read_text(encoding="utf-8")
    assert "<th>Baseline mode</th>" in html_report
    assert "<th>Baseline samples</th>" in html_report
    assert "seasonal" in html_report


def test_analyze_cli_preserves_mixed_jsonl_records_and_utf8_bom(tmp_path):
    log_file = tmp_path / "mixed.jsonl"
    log_file.write_text(
        "\ufeff"
        + json.dumps(
            {
                "timestamp": "2026-01-01T10:00:00Z",
                "level": "INFO",
                "message": "valid event",
            }
        )
        + "\n\nnot-json ERROR malformed event\n42\n"
        + json.dumps(
            {
                "timestamp": "2026-01-01T10:05:00Z",
                "level": "warn",
                "message": "warning event",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    output = tmp_path / "mixed-summary.json"

    result = runner.invoke(app, ["analyze", str(log_file), "--json", str(output)])

    assert result.exit_code == 0, result.output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["total_entries"] == 4
    assert report["level_counts"] == {
        "ERROR": 1,
        "INFO": 1,
        "UNKNOWN": 1,
        "WARNING": 1,
    }
    messages = {item["message"] for item in report["top_messages"]}
    assert "not-json ERROR malformed event" in messages
    assert "42" in messages

