import json

from typer.testing import CliRunner

from logscope.cli import app

runner = CliRunner()


def test_cli_exports_correlated_incident_reports(tmp_path):
    log_file = tmp_path / "services.log"
    lines = []
    for hour in range(5):
        lines.extend(
            f"2026-01-01T{hour:02d}:{minute:02d}:00 INFO routine event" for minute in range(5)
        )
    lines.extend(f"2026-01-01T05:{minute:02d}:00 ERROR database timeout" for minute in range(4))
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    json_path = tmp_path / "incidents.json"
    html_path = tmp_path / "incidents.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--incidents-json",
            str(json_path),
            "--incidents-html",
            str(html_path),
            "--interval",
            "hour",
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["incident_count"] == 1
    assert report["incidents"][0]["signal_count"] >= 2
    assert "error_spike" in report["incidents"][0]["anomaly_types"]
    assert "message_spike" in report["incidents"][0]["anomaly_types"]
    html = html_path.read_text(encoding="utf-8")
    assert "LogScope Incident Report" in html
    assert "Temporal correlation only" in html


def test_cli_incident_window_must_be_non_negative(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    result = runner.invoke(
        app,
        [
            "analyze",
            str(log_file),
            "--incidents-json",
            str(tmp_path / "out.json"),
            "--incident-window",
            "-1",
        ],
    )

    assert result.exit_code != 0
