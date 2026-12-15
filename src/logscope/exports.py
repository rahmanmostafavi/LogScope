import csv
import html
from pathlib import Path
from typing import Any

from logscope.models import AnalysisSummary


def export_summary_csv(summary: AnalysisSummary, path: str | Path) -> None:
    with Path(path).open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["section", "item", "count"])
        writer.writerow(["summary", "total_entries", summary.total_entries])
        writer.writerow(["summary", "first_timestamp", summary.first_timestamp or ""])
        writer.writerow(["summary", "last_timestamp", summary.last_timestamp or ""])
        for level, count in sorted(summary.level_counts.items()):
            writer.writerow(["severity", level, count])
        for message, count in summary.top_messages:
            writer.writerow(["top_message", message, count])


def export_timeline_csv(buckets: list[dict[str, Any]], path: str | Path) -> None:
    levels = sorted({level for bucket in buckets for level in bucket["level_counts"]})
    with Path(path).open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["timestamp", "total", *levels])
        for bucket in buckets:
            writer.writerow(
                [
                    bucket["timestamp"],
                    bucket["total"],
                    *(bucket["level_counts"].get(level, 0) for level in levels),
                ]
            )


def _document(title: str, body: str) -> str:
    safe_title = html.escape(title)
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{safe_title}</title>"
        "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#222}"
        "table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ddd;"
        "padding:.55rem;text-align:left}th{background:#f2f2f2}code{overflow-wrap:anywhere}</style>"
        f"</head><body><h1>{safe_title}</h1>{body}</body></html>"
    )


def export_summary_html(summary: AnalysisSummary, path: str | Path) -> None:
    rows = "".join(
        f"<tr><td>{html.escape(level)}</td><td>{count}</td></tr>"
        for level, count in sorted(summary.level_counts.items())
    )
    messages = "".join(
        f"<tr><td>{html.escape(message)}</td><td>{count}</td></tr>"
        for message, count in summary.top_messages
    )
    body = (
        f"<p>Source: <code>{html.escape(summary.source)}</code></p>"
        f"<p>Total entries: <strong>{summary.total_entries}</strong></p>"
        f"<p>First timestamp: {html.escape(summary.first_timestamp or 'N/A')}</p>"
        f"<p>Last timestamp: {html.escape(summary.last_timestamp or 'N/A')}</p>"
        f"<h2>Severity counts</h2><table><tr><th>Level</th><th>Count</th></tr>{rows}</table>"
        "<h2>Most frequent messages</h2>"
        f"<table><tr><th>Message</th><th>Count</th></tr>{messages}</table>"
    )
    Path(path).write_text(_document("LogScope Summary", body), encoding="utf-8")


def export_timeline_html(
    buckets: list[dict[str, Any]], path: str | Path, *, source: str = ""
) -> None:
    levels = sorted({level for bucket in buckets for level in bucket["level_counts"]})
    headers = "".join(f"<th>{html.escape(level)}</th>" for level in levels)
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(bucket['timestamp']))}</td><td>{bucket['total']}</td>"
        + "".join(f"<td>{bucket['level_counts'].get(level, 0)}</td>" for level in levels)
        + "</tr>"
        for bucket in buckets
    )
    body = (
        f"<p>Source: <code>{html.escape(source)}</code></p>"
        f"<table><tr><th>Timestamp</th><th>Total</th>{headers}</tr>{rows}</table>"
    )
    Path(path).write_text(_document("LogScope Timeline", body), encoding="utf-8")


def export_error_groups_csv(groups: list[dict[str, Any]], path: str | Path) -> None:
    with Path(path).open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            [
                "fingerprint",
                "count",
                "severity_breakdown",
                "first_timestamp",
                "last_timestamp",
                "message",
            ]
        )
        for group in groups:
            severity = ", ".join(
                f"{level}: {count}" for level, count in sorted(group["level_counts"].items())
            )
            writer.writerow(
                [
                    group["fingerprint"],
                    group["count"],
                    severity,
                    group["first_timestamp"] or "",
                    group["last_timestamp"] or "",
                    group["message"],
                ]
            )


def export_error_groups_html(
    groups: list[dict[str, Any]], path: str | Path, *, source: str = ""
) -> None:
    rows = ""
    for group in groups:
        severity = ", ".join(
            f"{html.escape(level)}: {count}"
            for level, count in sorted(group["level_counts"].items())
        )
        rows += (
            "<tr>"
            f"<td>{html.escape(group['fingerprint'])}</td>"
            f"<td>{group['count']}</td>"
            f"<td>{severity}</td>"
            f"<td>{html.escape(group['first_timestamp'] or '')}</td>"
            f"<td>{html.escape(group['last_timestamp'] or '')}</td>"
            f"<td><code>{html.escape(group['message'])}</code></td>"
            "</tr>"
        )
    body = (
        f"<p>Source: <code>{html.escape(source)}</code></p>"
        "<table><tr><th>Fingerprint</th><th>Occurrences</th>"
        "<th>Severity</th><th>First seen</th><th>Last seen</th><th>Message</th></tr>"
        f"{rows}</table>"
    )
    Path(path).write_text(_document("LogScope Recurring Errors", body), encoding="utf-8")


def export_anomalies_json(
    anomalies: list[dict[str, Any]], path: str | Path, *, source: str = "", interval: str = "hour"
) -> None:
    import json

    payload = {
        "source": source,
        "interval": interval,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
    }
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def export_anomalies_html(
    anomalies: list[dict[str, Any]], path: str | Path, *, source: str = "", interval: str = "hour"
) -> None:
    grouped = any("group" in item for item in anomalies)
    group_header = "<th>Group</th>" if grouped else ""
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item['timestamp']))}</td>"
        f"<td>{html.escape(str(item['type']))}</td>"
        f"<td>{html.escape(str(item['metric']))}</td>"
        f"<td>{item['observed']}</td>"
        f"<td>{item['baseline_median']}</td>"
        f"<td>{item['threshold']}</td>"
        f"<td>{html.escape(str(item.get('baseline_mode', 'rolling')))}</td>"
        f"<td>{item.get('baseline_samples', '')}</td>"
        f"<td>{item.get('score', '')}</td>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        + (f"<td>{html.escape(str(item.get('group', '')))}</td>" if grouped else "")
        + f"<td>{html.escape(str(item.get('explanation', '')))}</td>"
        + f"<td><code>{html.escape(item['message'] or '')}</code></td>"
        "</tr>"
        for item in anomalies
    )
    body = (
        f"<p>Source: <code>{html.escape(source)}</code></p>"
        f"<p>Interval: {html.escape(interval)}; anomalies: {len(anomalies)}</p>"
        "<table><tr><th>Time</th><th>Type</th><th>Metric</th><th>Observed</th>"
        f"<th>Baseline median</th><th>Threshold</th><th>Baseline mode</th>"
        f"<th>Baseline samples</th><th>Score</th><th>Severity</th>{group_header}"
        f"<th>Explanation</th><th>Message</th></tr>{rows}</table>"
    )
    Path(path).write_text(_document("LogScope Anomaly Report", body), encoding="utf-8")


def export_incidents_json(
    incidents: list[dict[str, Any]],
    path: str | Path,
    *,
    source: str = "",
    interval: str = "hour",
) -> None:
    import json

    payload = {
        "source": source,
        "interval": interval,
        "incident_count": len(incidents),
        "incidents": incidents,
    }
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def export_incidents_html(
    incidents: list[dict[str, Any]], path: str | Path, *, source: str = "", interval: str = "hour"
) -> None:
    rows = []
    for incident in incidents:
        types = ", ".join(html.escape(value) for value in incident["anomaly_types"])
        groups = ", ".join(html.escape(value) for value in incident.get("groups", []))
        rows.append(
            "<tr>"
            f"<td>{html.escape(incident['incident_id'])}</td>"
            f"<td>{html.escape(incident['start_timestamp'])}</td>"
            f"<td>{html.escape(incident['end_timestamp'])}</td>"
            f"<td>{incident['signal_count']}</td>"
            f"<td>{incident['score']}</td>"
            f"<td>{html.escape(incident['severity'])}</td>"
            f"<td>{types}</td>"
            f"<td>{groups}</td>"
            f"<td>{html.escape(incident['summary'])}</td>"
            f"<td>{html.escape(incident['causality_note'])}</td>"
            "</tr>"
        )
    body = (
        f"<p>Source: <code>{html.escape(source)}</code></p>"
        f"<p>Interval: {html.escape(interval)}; incidents: {len(incidents)}</p>"
        "<table><tr><th>Incident</th><th>Start</th><th>End</th>"
        "<th>Signals</th><th>Score</th><th>Severity</th><th>Anomaly types</th>"
        f"<th>Groups</th><th>Summary</th><th>Interpretation</th></tr>"
        f"{''.join(rows)}</table>"
    )
    Path(path).write_text(_document("LogScope Incident Report", body), encoding="utf-8")


def export_root_cause_json(
    incidents: list[dict[str, Any]], path: str | Path, *, source: str = "", interval: str = "hour"
) -> None:
    import json

    payload = {
        "source": source,
        "interval": interval,
        "analysis": "heuristic evidence ranking; not causal proof",
        "incident_count": len(incidents),
        "incidents": incidents,
    }
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def export_root_cause_html(
    incidents: list[dict[str, Any]], path: str | Path, *, source: str = "", interval: str = "hour"
) -> None:
    sections = []
    for incident in incidents:
        rows = []
        for candidate in incident.get("root_cause_candidates", []):
            evidence = (
                "<ul>"
                + "".join(f"<li>{html.escape(item)}</li>" for item in candidate.get("evidence", []))
                + "</ul>"
            )
            context = ", ".join(
                f"{html.escape(key)}={html.escape(value)}"
                for key, value in candidate.get("context", {}).items()
            )
            levels = ", ".join(
                f"{html.escape(level)}: {count}"
                for level, count in candidate.get("level_counts", {}).items()
            )
            rows.append(
                "<tr>"
                f"<td>{html.escape(candidate['temporal_position'])}</td>"
                f"<td>{candidate['evidence_score']}/100</td>"
                f"<td>{html.escape(candidate['first_timestamp'])}</td>"
                f"<td>{candidate['count']}</td>"
                f"<td>{html.escape(levels)}</td>"
                f"<td>{html.escape(candidate['message'])}<br>{context}</td>"
                f"<td>{evidence}</td>"
                "</tr>"
            )
        sections.append(
            f"<h2>{html.escape(incident['incident_id'])}</h2>"
            f"<p>Status: {html.escape(incident.get('root_cause_status', 'unknown'))}; "
            f"window: {html.escape(incident['start_timestamp'])} – "
            f"{html.escape(incident['end_timestamp'])}</p>"
            "<table><tr><th>Position</th><th>Evidence score</th><th>First seen</th>"
            "<th>Count</th><th>Levels</th><th>Message / context</th><th>Evidence</th></tr>"
            f"{''.join(rows)}</table>"
            f"<p>{html.escape(incident.get('root_cause_note', 'No interpretation available.'))}</p>"
        )
    body = (
        f"<p>Source: <code>{html.escape(source)}</code></p>"
        f"<p>Interval: {html.escape(interval)}; incidents: {len(incidents)}</p>"
        "<p>Evidence scores are heuristic triage aids, not causal probabilities. "
        "Temporal precedence does not prove causation.</p>" + "".join(sections)
    )
    Path(path).write_text(_document("LogScope Root Cause Evidence", body), encoding="utf-8")


def export_investigation_html(
    summary: AnalysisSummary,
    timeline: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    path: str | Path,
    *,
    interval: str = "hour",
) -> None:
    """Write a consolidated investigation report from existing analysis results."""
    severity_rows = "".join(
        f"<tr><td>{html.escape(level)}</td><td>{count}</td></tr>"
        for level, count in sorted(summary.level_counts.items())
    )
    timeline_levels = sorted(
        {level for bucket in timeline for level in bucket.get("level_counts", {})}
    )
    timeline_header = "".join(f"<th>{html.escape(level)}</th>" for level in timeline_levels)
    timeline_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(bucket.get('timestamp', '')))}</td>"
        f"<td>{bucket.get('total', 0)}</td>"
        + "".join(
            f"<td>{bucket.get('level_counts', {}).get(level, 0)}</td>" for level in timeline_levels
        )
        + "</tr>"
        for bucket in timeline
    )
    if not timeline_rows:
        timeline_rows = (
            f'<tr><td colspan="{2 + len(timeline_levels)}">No timestamped events.</td></tr>'
        )

    anomaly_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('timestamp', '')))}</td>"
        f"<td>{html.escape(str(item.get('type', '')))}</td>"
        f"<td>{html.escape(str(item.get('metric', '')))}</td>"
        f"<td>{html.escape(str(item.get('observed', '')))}</td>"
        f"<td>{html.escape(str(item.get('baseline_median', '')))}</td>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        f"<td>{html.escape(str(item.get('explanation', '')))}</td>"
        "</tr>"
        for item in anomalies
    )
    if not anomaly_rows:
        anomaly_rows = '<tr><td colspan="7">No anomalies detected.</td></tr>'

    incident_sections = []
    for incident in incidents:
        candidate_rows = []
        for candidate in incident.get("root_cause_candidates", []):
            evidence = "".join(
                f"<li>{html.escape(str(reason))}</li>" for reason in candidate.get("evidence", [])
            )
            context = ", ".join(
                f"{html.escape(str(key))}={html.escape(str(value))}"
                for key, value in candidate.get("context", {}).items()
            )
            levels = ", ".join(
                f"{html.escape(str(level))}: {count}"
                for level, count in candidate.get("level_counts", {}).items()
            )
            candidate_rows.append(
                "<tr>"
                f"<td>{html.escape(str(candidate.get('temporal_position', '')))}</td>"
                f"<td>{candidate.get('evidence_score', '')}/100</td>"
                f"<td>{html.escape(str(candidate.get('first_timestamp', '')))}</td>"
                f"<td>{candidate.get('count', '')}</td>"
                f"<td>{html.escape(levels)}</td>"
                f"<td>{html.escape(str(candidate.get('message', '')))}"
                f"<br>{context}</td>"
                f"<td><ul>{evidence}</ul></td>"
                "</tr>"
            )
        if not candidate_rows:
            candidate_rows.append(
                '<tr><td colspan="7">No usable root-cause evidence candidates.</td></tr>'
            )
        incident_sections.append(
            f"<h3>{html.escape(str(incident.get('incident_id', 'Incident')))} — "
            f"{html.escape(str(incident.get('severity', 'unknown')).upper())} "
            f"({incident.get('score', '')}/100)</h3>"
            f"<p>{html.escape(str(incident.get('start_timestamp', '')))} – "
            f"{html.escape(str(incident.get('end_timestamp', '')))}; "
            f"{html.escape(str(incident.get('summary', '')))}</p>"
            f"<p>Root-cause evidence status: "
            f"{html.escape(str(incident.get('root_cause_status', 'unknown')))}</p>"
            "<table><tr><th>Position</th><th>Evidence score</th><th>First seen</th>"
            "<th>Count</th><th>Levels</th><th>Message / context</th><th>Evidence</th></tr>"
            f"{''.join(candidate_rows)}</table>"
            f"<p>{html.escape(str(incident.get('causality_note', '')))} "
            f"{html.escape(str(incident.get('root_cause_note', '')))}</p>"
        )

    incident_table_rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(item.get('incident_id', '')))}</td>"
        f"<td>{html.escape(str(item.get('start_timestamp', '')))}</td>"
        f"<td>{html.escape(str(item.get('end_timestamp', '')))}</td>"
        f"<td>{item.get('signal_count', '')}</td>"
        f"<td>{item.get('score', '')}</td>"
        f"<td>{html.escape(str(item.get('severity', '')))}</td>"
        f"<td>{html.escape(', '.join(item.get('anomaly_types', [])))}</td>"
        "</tr>"
        for item in incidents
    )
    if not incident_table_rows:
        incident_table_rows = '<tr><td colspan="7">No correlated incidents.</td></tr>'

    body = (
        f"<p>Source: <code>{html.escape(summary.source)}</code></p>"
        f"<p>Analysis interval: {html.escape(interval)}; "
        f"total entries: <strong>{summary.total_entries}</strong>; "
        f"anomalies: <strong>{len(anomalies)}</strong>; "
        f"incidents: <strong>{len(incidents)}</strong></p>"
        "<h2>1. Executive summary</h2>"
        f"<p>First timestamp: {html.escape(summary.first_timestamp or 'N/A')}; "
        f"last timestamp: {html.escape(summary.last_timestamp or 'N/A')}.</p>"
        "<table><tr><th>Severity</th><th>Count</th></tr>"
        f"{severity_rows or '<tr><td colspan=&quot;2&quot;>No entries.</td></tr>'}</table>"
        "<h2>2. Event timeline</h2>"
        "<table><tr><th>Timestamp</th><th>Total</th>"
        f"{timeline_header}</tr>{timeline_rows}</table>"
        "<h2>3. Detected anomalies</h2>"
        "<table><tr><th>Time</th><th>Type</th><th>Metric</th><th>Observed</th>"
        "<th>Baseline</th><th>Severity</th><th>Explanation</th></tr>"
        f"{anomaly_rows}</table>"
        "<h2>4. Correlated incidents</h2>"
        "<table><tr><th>Incident</th><th>Start</th><th>End</th><th>Signals</th>"
        "<th>Score</th><th>Severity</th><th>Anomaly types</th></tr>"
        f"{incident_table_rows}</table>"
        "<h2>5. Root-cause evidence review</h2>"
        + "".join(incident_sections)
        + "<p><strong>Interpretation:</strong> Scores are heuristic triage aids, not "
        "causal probabilities. Temporal precedence and correlation do not prove causation. "
        "Validate candidates against traces, deployments, metrics, and operational context.</p>"
    )
    document = _document("LogScope Incident Investigation Report", body)
    Path(path).write_text(document, encoding="utf-8")


def export_investigation_json(
    summary: AnalysisSummary,
    timeline: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    incidents: list[dict[str, Any]],
    path: str | Path,
    *,
    interval: str = "hour",
) -> None:
    """Write a versioned, machine-readable consolidated investigation report."""
    import json

    payload = {
        "report_type": "logscope_incident_investigation",
        "format_version": 1,
        "source": summary.source,
        "interval": interval,
        "summary": summary.to_dict(),
        "timeline": {
            "bucket_count": len(timeline),
            "buckets": timeline,
        },
        "anomalies": {
            "count": len(anomalies),
            "items": anomalies,
        },
        "incidents": {
            "count": len(incidents),
            "items": incidents,
        },
        "interpretation": {
            "scores_are_probabilities": False,
            "temporal_correlation_proves_causation": False,
            "note": (
                "Scores are heuristic triage aids. Temporal correlation and precedence "
                "do not establish causation."
            ),
        },
    }
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def export_comparison_html(result: dict[str, Any], path: str | Path) -> None:
    """Write a standalone HTML report for an investigation comparison."""
    rows = []
    for metric in result["metrics"]:
        delta = metric["delta"]
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(metric['name']))}</td>"
            f"<td>{html.escape(str(metric['baseline']))}</td>"
            f"<td>{html.escape(str(metric['current']))}</td>"
            f"<td>{html.escape(f'{delta:+}')}</td>"
            f"<td>{html.escape(str(metric['change']))}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="5">No comparable metrics.</td></tr>')

    baseline = result["baseline"]
    current = result["current"]
    source_warning = (
        "<p><strong>Warning:</strong> source labels differ between reports.</p>"
        if not result["source_matches"]
        else ""
    )
    metric_filter = result.get("metric_filter")
    filter_summary = ""
    if metric_filter:
        filter_summary = (
            f"<p>Metrics shown: {metric_filter['matched_count']} / "
            f"{metric_filter['total_count']}</p>"
        )
    body = (
        f"<p>Interval: {html.escape(str(result['interval']))}</p>"
        f"{filter_summary}"
        "<h2>Baseline report</h2>"
        f"<p>Source: <code>{html.escape(str(baseline['source']))}</code><br>"
        f"Range: {html.escape(str(baseline['first_timestamp'] or 'N/A'))} – "
        f"{html.escape(str(baseline['last_timestamp'] or 'N/A'))}</p>"
        "<h2>Current report</h2>"
        f"<p>Source: <code>{html.escape(str(current['source']))}</code><br>"
        f"Range: {html.escape(str(current['first_timestamp'] or 'N/A'))} – "
        f"{html.escape(str(current['last_timestamp'] or 'N/A'))}</p>"
        f"{source_warning}"
        "<h2>Metric comparison</h2>"
        "<table><tr><th>Metric</th><th>Baseline</th><th>Current</th>"
        f"<th>Delta</th><th>Change</th></tr>{''.join(rows)}</table>"
        "<h2>Interpretation</h2>"
        f"<p>{html.escape(str(result['interpretation']['note']))}</p>"
        "<p>Aggregate differences are descriptive and do not establish causation.</p>"
    )
    Path(path).write_text(_document("LogScope Investigation Comparison", body), encoding="utf-8")
