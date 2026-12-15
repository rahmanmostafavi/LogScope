import json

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

    result = runner.invoke(
        app,
        [
            "analyze",
            str(source),
            "--investigation-html",
            str(report_path),
            "--interval",
            "hour",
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
