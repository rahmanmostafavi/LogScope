import json
import re
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from logscope.analytics import build_error_groups, build_timeline, detect_anomalies
from logscope.comparison import (
    compare_investigation_reports,
    filter_comparison_metrics,
    validate_comparison_payload,
)
from logscope.engine import analyze, filter_entries
from logscope.exports import (
    export_anomalies_html,
    export_anomalies_json,
    export_comparison_html,
    export_error_groups_csv,
    export_error_groups_html,
    export_incidents_html,
    export_incidents_json,
    export_investigation_html,
    export_investigation_json,
    export_root_cause_html,
    export_root_cause_json,
    export_summary_csv,
    export_summary_html,
    export_timeline_csv,
    export_timeline_html,
)
from logscope.incidents import correlate_incidents
from logscope.markdown_export import export_investigation_markdown
from logscope.parsers import iter_entries
from logscope.root_cause import analyze_root_causes

app = typer.Typer(help="Stream, filter, and summarize application log files.")
console = Console()


@app.callback()
def main() -> None:
    """Analyze and report on application log files."""


def _filtered_entries(
    path: Path,
    levels: list[str] | None,
    contains: str | None,
    regex: str | None,
    since: str | None,
    until: str | None,
):
    return filter_entries(
        iter_entries(path),
        levels=levels,
        contains=contains,
        regex=regex,
        since=since,
        until=until,
    )


@app.command("validate-investigation")
def validate_investigation(
    path: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, dir_okay=False, help="Investigation JSON file."),
    ],
    schema_path: Annotated[
        Path | None,
        typer.Option(
            "--schema",
            exists=True,
            readable=True,
            dir_okay=False,
            help="Optional custom JSON Schema; defaults to the bundled v1 schema.",
        ),
    ] = None,
) -> None:
    """Validate a consolidated investigation JSON report."""
    from jsonschema import Draft202012Validator, SchemaError

    selected_schema = (
        schema_path
        if schema_path is not None
        else Path(__file__).parent / "schemas" / "investigation-report-v1.schema.json"
    )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        schema = json.loads(selected_schema.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        if not isinstance(payload, dict):
            raise ValueError("The report root must be a JSON object.")

        validator = Draft202012Validator(schema)
        errors = sorted(
            validator.iter_errors(payload),
            key=lambda error: (list(map(str, error.absolute_path)), error.message),
        )
        issues = []
        for error in errors:
            location = "$" + "".join(
                f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.absolute_path
            )
            issues.append(f"{location}: {error.message}")
            console.print(f"[red]Invalid:[/red] {location}: {error.message}")

        consistency_checks = (
            ("timeline.bucket_count", ("timeline", "bucket_count"), ("timeline", "buckets")),
            ("anomalies.count", ("anomalies", "count"), ("anomalies", "items")),
            ("incidents.count", ("incidents", "count"), ("incidents", "items")),
        )
        for label, count_path, items_path in consistency_checks:
            count_value = payload
            items_value = payload
            try:
                for part in count_path:
                    count_value = count_value[part]
                for part in items_path:
                    items_value = items_value[part]
            except (KeyError, TypeError):
                continue
            if isinstance(items_value, list) and count_value != len(items_value):
                issue = (
                    f"$.{label}: declared count {count_value!r} "
                    f"does not match {len(items_value)} item(s)."
                )
                issues.append(issue)
                console.print(f"[red]Invalid:[/red] {issue}")

    except (OSError, json.JSONDecodeError, SchemaError, ValueError) as exc:
        console.print(f"[red]Validation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if issues:
        console.print(f"[red]Validation failed:[/red] {len(issues)} issue(s) found.")
        raise typer.Exit(code=2)

    console.print(f"[green]Valid investigation report:[/green] {path} (schema version 1)")


@app.command("validate-comparison")
def validate_comparison(
    path: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, dir_okay=False, help="Comparison JSON file."),
    ],
    schema_path: Annotated[
        Path | None,
        typer.Option(
            "--schema",
            exists=True,
            readable=True,
            dir_okay=False,
            help="Optional custom JSON Schema; defaults to the bundled v1 schema.",
        ),
    ] = None,
) -> None:
    """Validate a version 1 investigation comparison JSON report."""
    from jsonschema import Draft202012Validator, SchemaError

    selected_schema = (
        schema_path
        if schema_path is not None
        else Path(__file__).parent / "schemas" / "comparison-report-v1.schema.json"
    )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        schema = json.loads(selected_schema.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        if not isinstance(payload, dict):
            raise ValueError("The report root must be a JSON object.")

        validator = Draft202012Validator(schema)
        errors = sorted(
            validator.iter_errors(payload),
            key=lambda error: (list(map(str, error.absolute_path)), error.message),
        )
        issues = []
        for error in errors:
            location = "$" + "".join(
                f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.absolute_path
            )
            issues.append(f"{location}: {error.message}")
            console.print(f"[red]Invalid:[/red] {location}: {error.message}")

        metric_filter = payload.get("metric_filter")
        if isinstance(metric_filter, dict):
            total = metric_filter.get("total_count")
            matched = metric_filter.get("matched_count")
            if isinstance(total, int) and isinstance(matched, int) and matched > total:
                issue = "$.metric_filter.matched_count cannot exceed total_count."
                issues.append(issue)
                console.print(f"[red]Invalid:[/red] {issue}")
            if isinstance(matched, int) and matched != len(payload.get("metrics", [])):
                issue = (
                    "$.metric_filter.matched_count does not match the number of exported metrics."
                )
                issues.append(issue)
                console.print(f"[red]Invalid:[/red] {issue}")

    except (OSError, json.JSONDecodeError, SchemaError, ValueError) as exc:
        console.print(f"[red]Validation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if issues:
        console.print(f"[red]Validation failed:[/red] {len(issues)} issue(s) found.")
        raise typer.Exit(code=2)

    console.print(f"[green]Valid comparison report:[/green] {path} (schema version 1)")


@app.command("compare-investigations")
def compare_investigations(
    baseline_path: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, dir_okay=False, help="Earlier/baseline report."),
    ],
    current_path: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, dir_okay=False, help="Later/current report."),
    ],
    json_output: Annotated[
        Path | None, typer.Option("--json", help="Write comparison JSON to this path.")
    ] = None,
    html_output: Annotated[
        Path | None, typer.Option("--html", help="Write comparison HTML to this path.")
    ] = None,
    search: Annotated[
        str | None,
        typer.Option(
            "--search",
            help="Show metrics whose names contain this text (case-insensitive).",
        ),
    ] = None,
    change: Annotated[
        str | None,
        typer.Option("--change", help="Filter by increased, decreased, or unchanged."),
    ] = None,
    min_abs_delta: Annotated[
        float,
        typer.Option(
            "--min-abs-delta",
            min=0,
            help="Show only metrics with at least this absolute delta.",
        ),
    ] = 0,
) -> None:
    """Compare two version 1 investigation reports with optional metric filters."""
    try:
        result = compare_investigation_reports(baseline_path, current_path)
        result = filter_comparison_metrics(
            result, search=search, change=change, min_abs_delta=min_abs_delta
        )
        validate_comparison_payload(result)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        console.print(f"[red]Comparison failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    table = Table(title="LogScope — Investigation comparison")
    table.add_column("Metric")
    table.add_column("Baseline", justify="right")
    table.add_column("Current", justify="right")
    table.add_column("Delta", justify="right")
    table.add_column("Change")
    for item in result["metrics"]:
        table.add_row(
            item["name"],
            str(item["baseline"]),
            str(item["current"]),
            f"{item['delta']:+}",
            item["change"],
        )
    console.print(
        f"Metrics shown: {result['metric_filter']['matched_count']} / "
        f"{result['metric_filter']['total_count']}"
    )
    console.print(f"Interval: {result['interval']}")
    console.print(
        f"Baseline: {result['baseline']['first_timestamp']} – "
        f"{result['baseline']['last_timestamp']}"
    )
    console.print(
        f"Current: {result['current']['first_timestamp']} – {result['current']['last_timestamp']}"
    )
    if not result["source_matches"]:
        console.print("[yellow]Warning:[/yellow] report source labels differ.")
    console.print(table)
    console.print(result["interpretation"]["note"])
    if json_output:
        json_output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        console.print(f"[green]Comparison JSON written:[/green] {json_output}")
    if html_output:
        export_comparison_html(result, html_output)
        console.print(f"[green]Comparison HTML written:[/green] {html_output}")


@app.command("analyze")
def analyze_file(
    path: Annotated[Path, typer.Argument(exists=True, readable=True, dir_okay=False)],
    level: Annotated[
        list[str] | None,
        typer.Option("--level", help="Filter by severity; repeat to select multiple levels."),
    ] = None,
    contains: Annotated[
        str | None, typer.Option("--contains", help="Case-insensitive text filter.")
    ] = None,
    regex: Annotated[
        str | None, typer.Option("--regex", help="Case-insensitive regular expression filter.")
    ] = None,
    since: Annotated[
        str | None,
        typer.Option("--since", help="Include entries at or after this ISO 8601 timestamp."),
    ] = None,
    until: Annotated[
        str | None,
        typer.Option(
            "--until",
            help="Include entries through this ISO 8601 timestamp or date (inclusive).",
        ),
    ] = None,
    json_output: Annotated[
        Path | None, typer.Option("--json", help="Write summary JSON to this path.")
    ] = None,
    csv_output: Annotated[
        Path | None, typer.Option("--csv", help="Write summary CSV to this path.")
    ] = None,
    html_output: Annotated[
        Path | None, typer.Option("--html", help="Write summary HTML to this path.")
    ] = None,
    timeline_output: Annotated[
        Path | None, typer.Option("--timeline-json", help="Write timeline JSON to this path.")
    ] = None,
    timeline_csv: Annotated[
        Path | None, typer.Option("--timeline-csv", help="Write timeline CSV to this path.")
    ] = None,
    timeline_html: Annotated[
        Path | None, typer.Option("--timeline-html", help="Write timeline HTML to this path.")
    ] = None,
    interval: Annotated[
        str, typer.Option("--interval", help="Timeline bucket: minute, hour, or day.")
    ] = "hour",
    groups_json: Annotated[
        Path | None, typer.Option("--groups-json", help="Write recurring error groups as JSON.")
    ] = None,
    groups_csv: Annotated[
        Path | None, typer.Option("--groups-csv", help="Write recurring error groups as CSV.")
    ] = None,
    groups_html: Annotated[
        Path | None, typer.Option("--groups-html", help="Write recurring error groups as HTML.")
    ] = None,
    anomalies_json: Annotated[
        Path | None, typer.Option("--anomalies-json", help="Write anomaly findings as JSON.")
    ] = None,
    anomalies_html: Annotated[
        Path | None, typer.Option("--anomalies-html", help="Write anomaly findings as HTML.")
    ] = None,
    incidents_json: Annotated[
        Path | None,
        typer.Option("--incidents-json", help="Write correlated incident groups as JSON."),
    ] = None,
    incidents_html: Annotated[
        Path | None,
        typer.Option("--incidents-html", help="Write correlated incident groups as HTML."),
    ] = None,
    incident_window: Annotated[
        int,
        typer.Option(
            "--incident-window", min=0, help="Maximum bucket distance from incident start."
        ),
    ] = 1,
    root_cause_json: Annotated[
        Path | None,
        typer.Option("--root-cause-json", help="Write ranked root-cause evidence as JSON."),
    ] = None,
    root_cause_html: Annotated[
        Path | None,
        typer.Option("--root-cause-html", help="Write ranked root-cause evidence as HTML."),
    ] = None,
    investigation_html: Annotated[
        Path | None,
        typer.Option(
            "--investigation-html",
            help="Write one consolidated incident investigation report as HTML.",
        ),
    ] = None,
    investigation_json: Annotated[
        Path | None,
        typer.Option(
            "--investigation-json",
            help="Write one consolidated incident investigation report as JSON.",
        ),
    ] = None,
    investigation_markdown: Annotated[\n        Path | None,\n        typer.Option(\n            "--investigation-markdown",\n            help="Write one consolidated incident investigation report as Markdown.",\n        ),\n    ] = None,\n    root_cause_lookback: Annotated[
        int,
        typer.Option(
            "--root-cause-lookback", min=0, help="Buckets to inspect before each incident."
        ),
    ] = 2,
    baseline_buckets: Annotated[
        int,
        typer.Option(
            "--baseline-buckets",
            min=3,
            help="Number of prior buckets used as baseline.",
        ),
    ] = 5,
    sensitivity: Annotated[
        float,
        typer.Option(
            "--sensitivity",
            min=0.1,
            help="Anomaly sensitivity; higher values reduce alerts.",
        ),
    ] = 3.0,
    minimum_anomaly_count: Annotated[
        int,
        typer.Option(
            "--minimum-anomaly-count",
            min=1,
            help="Minimum count required for spike alerts.",
        ),
    ] = 3,
    anomaly_group_by: Annotated[
        str | None,
        typer.Option(
            "--anomaly-group-by",
            help="Group anomaly baselines by a JSON field such as service or host.",
        ),
    ] = None,
    anomaly_seasonal: Annotated[
        bool,
        typer.Option(
            "--anomaly-seasonal",
            help="Compare each bucket with the same time slot in prior seasonal cycles.",
        ),
    ] = False,
    anomaly_seasonal_cycles: Annotated[
        int,
        typer.Option(
            "--anomaly-seasonal-cycles",
            min=3,
            help="Number of prior daily or weekly cycles used by seasonal detection.",
        ),
    ] = 3,
) -> None:
    """Analyze a log file and optionally export summary and timeline reports."""
    investigation_requested = any((investigation_html, investigation_json, investigation_markdown))
    timeline_requested = (
        any((timeline_output, timeline_csv, timeline_html)) or investigation_requested
    )
    root_cause_requested = any((root_cause_json, root_cause_html)) or investigation_requested
    incidents_requested = any((incidents_json, incidents_html, root_cause_requested))
    anomalies_requested = any((anomalies_json, anomalies_html, incidents_requested))
    try:
        if timeline_requested and interval not in {"minute", "hour", "day"}:
            raise ValueError("Interval must be one of: minute, hour, day.")

        summary = analyze(
            path,
            _filtered_entries(path, level, contains, regex, since, until),
        )
        error_groups = None
        if any((groups_json, groups_csv, groups_html)):
            error_groups = build_error_groups(
                _filtered_entries(path, level, contains, regex, since, until)
            )
        anomalies = None
        if anomalies_requested:
            anomalies = detect_anomalies(
                _filtered_entries(path, level, contains, regex, since, until),
                interval=interval,
                baseline_buckets=baseline_buckets,
                sensitivity=sensitivity,
                minimum_count=minimum_anomaly_count,
                group_by=anomaly_group_by,
                seasonal=anomaly_seasonal,
                seasonal_cycles=anomaly_seasonal_cycles,
            )
        incidents = None
        if incidents_requested:
            if anomalies is None:
                anomalies = detect_anomalies(
                    _filtered_entries(path, level, contains, regex, since, until),
                    interval=interval,
                    baseline_buckets=baseline_buckets,
                    sensitivity=sensitivity,
                    minimum_count=minimum_anomaly_count,
                    group_by=anomaly_group_by,
                    seasonal=anomaly_seasonal,
                    seasonal_cycles=anomaly_seasonal_cycles,
                )
            incidents = correlate_incidents(
                anomalies,
                interval=interval,
                window_buckets=incident_window,
            )
            if root_cause_requested:
                incidents = analyze_root_causes(
                    incidents,
                    _filtered_entries(path, level, contains, regex, since, until),
                    interval=interval,
                    lookback_buckets=root_cause_lookback,
                )
        timeline = None
        if timeline_requested:
            timeline = build_timeline(
                _filtered_entries(path, level, contains, regex, since, until),
                interval=interval,
            )
    except (OSError, ValueError, json.JSONDecodeError, re.error) as exc:
        console.print(f"[red]Analysis failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    table = Table(title=f"LogScope — {path.name}")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for severity, count in summary.level_counts.items():
        table.add_row(severity, str(count))
    console.print(f"Entries: [bold]{summary.total_entries}[/bold]")
    console.print(table)

    if summary.top_messages:
        frequent = Table(title="Most frequent messages")
        frequent.add_column("Count", justify="right")
        frequent.add_column("Message")
        for message, count in summary.top_messages:
            frequent.add_row(str(count), message[:180])
        console.print(frequent)

    if json_output:
        json_output.write_text(
            json.dumps(summary.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        console.print(f"[green]JSON report written:[/green] {json_output}")

    if csv_output:
        export_summary_csv(summary, csv_output)
        console.print(f"[green]CSV report written:[/green] {csv_output}")

    if html_output:
        export_summary_html(summary, html_output)
        console.print(f"[green]HTML report written:[/green] {html_output}")

    if error_groups is not None:
        if groups_json:
            groups_json.write_text(
                json.dumps(
                    {"source": str(path), "groups": error_groups},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            console.print(f"[green]Error groups JSON written:[/green] {groups_json}")
        if groups_csv:
            export_error_groups_csv(error_groups, groups_csv)
            console.print(f"[green]Error groups CSV written:[/green] {groups_csv}")
        if groups_html:
            export_error_groups_html(error_groups, groups_html, source=str(path))
            console.print(f"[green]Error groups HTML written:[/green] {groups_html}")
        if error_groups:
            groups_table = Table(title="Recurring errors")
            groups_table.add_column("Count", justify="right")
            groups_table.add_column("Levels")
            groups_table.add_column("Message")
            for group in error_groups:
                groups_table.add_row(
                    str(group["count"]),
                    ", ".join(f"{name}: {count}" for name, count in group["level_counts"].items()),
                    group["message"][:180],
                )
            console.print(groups_table)

    if anomalies is not None:
        console.print(f"Anomalies detected: [bold]{len(anomalies)}[/bold]")
        if anomalies:
            anomaly_table = Table(title="Detected anomalies")
            anomaly_table.add_column("Time")
            anomaly_table.add_column("Type")
            anomaly_table.add_column("Observed", justify="right")
            anomaly_table.add_column("Baseline", justify="right")
            if anomaly_group_by:
                anomaly_table.add_column(anomaly_group_by)
            anomaly_table.add_column("Message")
            for item in anomalies:
                anomaly_table.add_row(
                    item["timestamp"],
                    item["type"],
                    str(item["observed"]),
                    str(item["baseline_median"]),
                    *([item.get("group", "")] if anomaly_group_by else []),
                    (item["message"] or "")[:100],
                )
            console.print(anomaly_table)
        if anomalies_json:
            export_anomalies_json(anomalies, anomalies_json, source=str(path), interval=interval)
            console.print(f"[green]Anomaly JSON written:[/green] {anomalies_json}")
        if anomalies_html:
            export_anomalies_html(anomalies, anomalies_html, source=str(path), interval=interval)
            console.print(f"[green]Anomaly HTML written:[/green] {anomalies_html}")

    if incidents is not None:
        console.print(f"Correlated incidents: [bold]{len(incidents)}[/bold]")
        for incident in incidents:
            console.print(
                f"{incident['incident_id']}  {incident['severity'].upper()} "
                f"({incident['score']}/100)  {incident['summary']}"
            )
        if incidents_json:
            export_incidents_json(incidents, incidents_json, source=str(path), interval=interval)
            console.print(f"[green]Incident JSON written:[/green] {incidents_json}")
        if incidents_html:
            export_incidents_html(incidents, incidents_html, source=str(path), interval=interval)
            console.print(f"[green]Incident HTML written:[/green] {incidents_html}")
        if root_cause_json:
            export_root_cause_json(incidents, root_cause_json, source=str(path), interval=interval)
            console.print(f"[green]Root-cause JSON written:[/green] {root_cause_json}")
        if root_cause_html:
            export_root_cause_html(incidents, root_cause_html, source=str(path), interval=interval)
            console.print(f"[green]Root-cause HTML written:[/green] {root_cause_html}")

    if timeline is not None:
        if timeline_output:
            timeline_output.write_text(
                json.dumps(
                    {"source": str(path), "interval": interval, "buckets": timeline},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
            console.print(f"[green]Timeline JSON written:[/green] {timeline_output}")
        if timeline_csv:
            export_timeline_csv(timeline, timeline_csv)
            console.print(f"[green]Timeline CSV written:[/green] {timeline_csv}")
        if timeline_html:
            export_timeline_html(timeline, timeline_html, source=str(path))
            console.print(f"[green]Timeline HTML written:[/green] {timeline_html}")

    if investigation_html:
        export_investigation_html(
            summary,
            timeline or [],
            anomalies or [],
            incidents or [],
            investigation_html,
            interval=interval,
        )
        console.print(f"[green]Investigation report written:[/green] {investigation_html}")

    if investigation_json:
        export_investigation_json(
            summary,
            timeline or [],
            anomalies or [],
            incidents or [],
            investigation_json,
            interval=interval,
        )
        console.print(f"[green]Investigation JSON written:[/green] {investigation_json}")\n\n    if investigation_markdown:\n        export_investigation_markdown(\n            summary,\n            timeline or [],\n            anomalies or [],\n            incidents or [],\n            investigation_markdown,\n            interval=interval,\n        )\n        console.print(\n            f"[green]Investigation Markdown written:[/green] {investigation_markdown}"\n        )


if __name__ == "__main__":
    app()
