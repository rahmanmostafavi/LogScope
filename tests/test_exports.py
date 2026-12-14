import csv

from logscope.exports import (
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
