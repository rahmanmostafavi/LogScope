from pathlib import Path
from typing import Any

from logscope.models import AnalysisSummary


def _cell(value: Any) -> str:
    """Escape untrusted values for a Markdown table cell."""
    return (
        str(value if value is not None else "")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def export_investigation_markdown(
    summary: AnalysisSummary,
    timeline: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    path: str | Path,
    *,
    interval: str = "hour",
) -> None:
    """Write a portable Markdown version of a consolidated investigation."""
    lines = [
        "# LogScope Incident Investigation Report",
        "",
        f"- **Source:** {_cell(summary.source)}",
        f"- **Analysis interval:** {interval}",
        f"- **Total entries:** {summary.total_entries}",
        f"- **Anomalies:** {len(anomalies)}",
        f"- **Incidents:** {len(incidents)}",
        "",
        "## 1. Executive summary",
        "",
        f"- **First timestamp:** {_cell(summary.first_timestamp or 'N/A')}",
        f"- **Last timestamp:** {_cell(summary.last_timestamp or 'N/A')}",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    lines.extend(
        f"| {_cell(level)} | {count} |"
        for level, count in sorted(summary.level_counts.items())
    )
    if not summary.level_counts:
        lines.append("| No entries | 0 |")

    lines.extend(["", "### Top messages", "", "| Message | Count |", "|---|---:|"])
    for message, count in summary.top_messages:
        lines.append(f"| {_cell(message)} | {count} |")
    if not summary.top_messages:
        lines.append("| No repeated messages | 0 |")

    lines.extend(
        [
            "",
            "## 2. Event timeline",
            "",
            "| Timestamp | Total | Severity breakdown |",
            "|---|---:|---|",
        ]
    )
    for bucket in timeline:
        breakdown = ", ".join(
            f"{_cell(level)}: {count}"
            for level, count in sorted(bucket.get("level_counts", {}).items())
        ) or "—"
        timestamp = _cell(bucket.get("timestamp", ""))
        total = bucket.get("total", 0)
        lines.append(f"| {timestamp} | {total} | {breakdown} |")
    if not timeline:
        lines.append("| No timestamped events | 0 | — |")

    lines.extend(
        [
            "",
            "## 3. Detected anomalies",
            "",
            "| Time | Type | Metric | Observed | Baseline median | Severity | Explanation |",
            "|---|---|---|---:|---:|---|---|",
        ]
    )
    anomaly_fields = (
        "timestamp",
        "type",
        "metric",
        "observed",
        "baseline_median",
        "severity",
        "explanation",
    )
    for item in anomalies:
        cells = [_cell(item.get(key, "")) for key in anomaly_fields]
        lines.append("| " + " | ".join(cells) + " |")
    if not anomalies:
        lines.append("| No anomalies detected | — | — | — | — | — | — |")

    lines.extend(
        [
            "",
            "## 4. Correlated incidents",
            "",
            "| Incident | Start | End | Signals | Score | Severity | Anomaly types | Summary |",
            "|---|---|---|---:|---:|---|---|---|",
        ]
    )
    for item in incidents:
        cells = [
            _cell(item.get("incident_id", "")),
            _cell(item.get("start_timestamp", "")),
            _cell(item.get("end_timestamp", "")),
            str(item.get("signal_count", "")),
            str(item.get("score", "")),
            _cell(item.get("severity", "")),
            _cell(", ".join(item.get("anomaly_types", []))),
            _cell(item.get("summary", "")),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    if not incidents:
        lines.append("| No correlated incidents | — | — | 0 | — | — | — | — |")

    lines.extend(["", "## 5. Root-cause evidence review", ""])
    for incident in incidents:
        incident_id = _cell(incident.get("incident_id", "Incident"))
        evidence_status = _cell(incident.get("root_cause_status", "unknown"))
        review_note = _cell(
            incident.get("root_cause_note", "No interpretation available.")
        )
        lines.extend(
            [
                f"### {incident_id}",
                "",
                f"- **Evidence status:** {evidence_status}",
                f"- **Review note:** {review_note}",
                "",
            ]
        )
        candidates = incident.get("root_cause_candidates", [])
        if not candidates:
            lines.extend(["No usable root-cause evidence candidates.", ""])
            continue
        lines.extend(
            [
                "| Position | Score | First seen | Count | Levels | Message / context | Evidence |",
                "|---|---:|---|---:|---|---|---|",
            ]
        )
        for candidate in candidates:
            levels = ", ".join(
                f"{_cell(level)}: {count}"
                for level, count in candidate.get("level_counts", {}).items()
            )
            context = ", ".join(
                f"{_cell(key)}={_cell(value)}"
                for key, value in candidate.get("context", {}).items()
            )
            message = _cell(candidate.get("message", ""))
            if context:
                message = f"{message} ({context})"
            evidence = "; ".join(
                _cell(reason) for reason in candidate.get("evidence", [])
            )
            cells = [
                _cell(candidate.get("temporal_position", "")),
                str(candidate.get("evidence_score", "")),
                _cell(candidate.get("first_timestamp", "")),
                str(candidate.get("count", "")),
                levels,
                message,
                evidence,
            ]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")

    lines.extend(
        [
            "## Interpretation and limitations",
            "",
            "Evidence and impact scores are heuristic triage aids, not probabilities. "
            "Temporal correlation and precedence do not prove causation. Validate candidates "
            "against traces, deployments, metrics, and operational context.",
            "",
        ]
    )
    Path(path).write_text("\\n".join(lines), encoding="utf-8")
