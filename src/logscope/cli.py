import json
import re
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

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
    regex: Annotated[
        str | None, typer.Option("--regex", help="Regular expression filter.")
    ] = None,
    json_output: Annotated[
        Path | None, typer.Option("--json", help="Write summary JSON to this path.")
    ] = None,
) -> None:
    """Analyze a log file and optionally filter the records included in the summary."""
    try:
        entries = filter_entries(iter_entries(path), level=level, contains=contains, regex=regex)
        summary = analyze(path, entries)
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


if __name__ == "__main__":
    app()
