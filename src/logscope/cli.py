import json
import re
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from logscope.analytics import build_timeline
from logscope.engine import analyze, filter_entries
from logscope.parsers import iter_entries

app = typer.Typer(help="Stream, filter, and summarize application log files.")
console = Console()


@app.command("analyze")
def analyze_file(
    path: Annotated[Path, typer.Argument(exists=True, readable=True, dir_okay=False)],
    level: Annotated[str | None, typer.Option("--level", help="Filter by severity.")] = None,
    contains: Annotated[
        str | None, typer.Option("--contains", help="Case-insensitive text filter.")
    ] = None,
    regex: Annotated[str | None, typer.Option("--regex", help="Regular expression filter.")] = None,
    json_output: Annotated[
        Path | None, typer.Option("--json", help="Write summary JSON to this path.")
    ] = None,
    timeline_output: Annotated[
        Path | None, typer.Option("--timeline-json", help="Write time-bucket statistics to JSON.")
    ] = None,
    interval: Annotated[
        str, typer.Option("--interval", help="Timeline bucket: minute, hour, or day.")
    ] = "hour",
) -> None:
    """Analyze a log file and optionally export summary and timeline reports."""
    try:
        if timeline_output and interval not in {"minute", "hour", "day"}:
            raise ValueError("Interval must be one of: minute, hour, day.")

        summary = analyze(
            path,
            filter_entries(iter_entries(path), level=level, contains=contains, regex=regex),
        )
        timeline = None
        if timeline_output:
            timeline = build_timeline(
                filter_entries(iter_entries(path), level=level, contains=contains, regex=regex),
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

    if timeline_output and timeline is not None:
        timeline_output.write_text(
            json.dumps(
                {"source": str(path), "interval": interval, "buckets": timeline},
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        console.print(f"[green]Timeline report written:[/green] {timeline_output}")


if __name__ == "__main__":
    app()
