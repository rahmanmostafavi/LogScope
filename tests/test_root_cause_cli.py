import json

from typer.testing import CliRunner

from logscope.cli import app

runner = CliRunner()


def test_cli_exports_root_cause_evidence_for_detected_incident(tmp_path):
    source = tmp_path / "service.log"
    lines = []
    for hour in range(5):
        lines.extend(
            f"2026-01-01T{hour:02d}:{minute:02d}:00 INFO routine event" for minute in range(5)
        )
    lines.extend(
        [
            "2026-01-01T04:35:00 WARNING connection pool low",
            "2026-01-01T04:45:00 WARNING connection pool low",
        ]
    )
    lines.extend(f"2026-01-01T05:{minute:02d}:00 ERROR database timeout" for minute in range(4))
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    json_path = tmp_path / "root-cause.json"
    html_path = tmp_path / "root-cause.html"

    result = runner.invoke(
        app,
        [
            "analyze",
            str(source),
            "--root-cause-json",
            str(json_path),
            "--root-cause-html",
            str(html_path),
            "--interval",
            "hour",
            "--root-cause-lookback",
            "2",
        ],
    )

    assert result.exit_code == 0, result.output
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["incident_count"] == 1
    incident = report["incidents"][0]
    assert incident["root_cause_status"] == "candidate_found"
    assert incident["root_cause_candidates"][0]["temporal_position"] == "precursor"
    assert "connection pool low" in incident["root_cause_candidates"][0]["message"]
    html = html_path.read_text(encoding="utf-8")
    assert "LogScope Root Cause Evidence" in html
    assert "Temporal precedence does not prove causation" in html
