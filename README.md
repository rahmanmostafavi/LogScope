# LogScope

LogScope is a streaming log analysis and diagnostics tool for developers and operations teams. It is designed to inspect large log files without loading the entire file into memory.

## Features

- Stream processing for large TXT, LOG, and JSONL files
- TXT, LOG, JSON, and JSONL input
- Combined filters for severity, timestamp range, text, and regular expressions
- Basic statistics: total entries, severity counts, and frequent messages
- Time-bucket analysis by minute, hour, or day
- Desktop timeline bar chart with automatic aggregation for long timelines
- Summary reports in JSON, CSV, and HTML
- Timeline reports in JSON, CSV, and HTML
- Recurring ERROR/CRITICAL grouping using stable message fingerprints
- Recurring error reports in JSON, CSV, and HTML
- Statistical anomaly detection for error spikes, repeated-message spikes, and event-volume drops
- Independent anomaly baselines by structured fields such as service, host, or logger
- Anomaly findings in the desktop interface and JSON/HTML reports
- Temporal correlation of nearby anomaly signals into prioritized incident groups
- Incident summaries in the desktop interface and JSON/HTML reports
- Evidence-ranked root-cause candidates using preceding and concurrent warning/error events
- Root-cause evidence reports in the desktop interface and JSON/HTML
- Consolidated incident investigation reports in standalone HTML and versioned JSON, combining summary, timeline, anomalies, incidents, and root-cause evidence
- Investigation comparison reports in terminal, JSON, and standalone HTML formats
- CLI output designed for terminal use
- PySide6 desktop interface with background analysis worker
- Extensible parser architecture

## Requirements

- Python 3.12+
- [uv](https://docs.astral.sh/uv/)

## Install

```powershell
uv sync --extra dev
```

## Usage

Analyze a log file:

```powershell
uv run logscope analyze path\to\application.log
```

Combine multiple filters in a single query:

```powershell
uv run logscope analyze path\to\application.jsonl --level ERROR --level CRITICAL --since 2026-12-14T08:00:00Z --until 2026-12-14 --contains "database" --regex "timeout|unavailable" --json filtered-report.json
```

- Repeat `--level` to select multiple severities.
- `--since` is inclusive; `--until` is inclusive. A date-only `--until` value includes the entire day.
- Timestamps without a timezone offset are interpreted as UTC. Offset-aware timestamps are normalized to UTC for comparison.
- Records with missing or invalid timestamps are excluded only when a time filter is active.
- Text matching is case-insensitive. Regex matching is also case-insensitive.
- All supplied filters are combined with AND logic.

Other examples:

```powershell
uv run logscope analyze path\to\application.log --contains "connection refused"
uv run logscope analyze path\to\application.log --regex "timeout|unavailable"
uv run logscope analyze path\to\application.log --json report.json
uv run logscope analyze path\to\application.log --timeline-json timeline.json --interval hour
uv run logscope analyze path\to\application.jsonl --groups-json recurring-errors.json
uv run logscope analyze path\to\application.jsonl --anomalies-json anomalies.json --interval hour --anomaly-seasonal --anomaly-seasonal-cycles 7
uv run logscope analyze path\\to\\application.jsonl --root-cause-json root-cause.json --root-cause-html root-cause.html --interval hour --root-cause-lookback 2
uv run logscope analyze path\\to\\application.jsonl --investigation-html investigation-report.html --investigation-json investigation-report.json --investigation-markdown investigation-report.md --interval hour
uv run logscope validate-investigation investigation-report.json
uv run logscope compare-investigations previous-report.json current-report.json --json comparison.json --html comparison.html
```

Supported severity names are TRACE, DEBUG, INFO, WARNING, WARN, ERROR, and CRITICAL. Unrecognized text-log lines are retained as entries with an UNKNOWN level rather than discarded.

## Timeline analysis

Timeline output groups timestamped records into minute, hour, or day buckets. Each bucket includes the total number of events and a severity breakdown. Timestamps with timezone offsets are normalized to UTC; records with missing or invalid timestamps are excluded from the timeline but remain included in the overall summary.

Timeline generation performs a second streaming pass over the source file when requested. It does not retain individual log records in memory. CSV exports use UTF-8 with a BOM for spreadsheet compatibility. HTML exports escape log messages and source values before rendering.

## Recurring error groups

Use `--groups-json` to group ERROR and CRITICAL entries by normalized message fingerprint. Reports include a stable fingerprint, representative message, occurrence count, severity breakdown, and first/last timestamps. Use `--groups-json`, `--groups-csv`, or `--groups-html` to select one or more output formats. CSV uses UTF-8 with a BOM for spreadsheet compatibility; HTML escapes log messages and source values. Grouping performs an additional streaming pass and retains one aggregate per distinct normalized message. Review representative messages because normalization of numeric and hexadecimal tokens may combine distinct errors.


## Anomaly detection

Use `--anomalies-json` and/or `--anomalies-html` to detect unusual activity in time buckets. LogScope compares each bucket with the immediately preceding baseline window and uses the median and median absolute deviation (MAD), rather than the average, to reduce sensitivity to isolated historical spikes.

The detector reports:
- **Error spikes:** unusual increases in ERROR and CRITICAL entries.
- **Repeated-message spikes:** unusual increases in the count of a normalized message fingerprint.
- **Event-volume drops:** a reduction in total entries relative to the historical median, provided the baseline has enough activity.

Configure the rolling baseline and spike sensitivity with `--baseline-buckets` (minimum 3, default 5), `--sensitivity` (default 3.0), and `--minimum-anomaly-count` (default 3). The existing `--interval` option controls minute, hour, or day buckets. For recurring traffic patterns, enable `--anomaly-seasonal`: minute buckets are compared with the same minute of prior days, hourly buckets with the same hour of prior days, and daily buckets with the same weekday of prior weeks. Seasonal analysis requires at least three complete prior cycles; configure the number with `--anomaly-seasonal-cycles` (minimum 3, default 3). Without this flag, the existing rolling baseline remains unchanged. Each finding records its baseline mode and sample count, plus an impact score from 50 to 100, a severity label (medium, high, or critical), and a plain-language explanation comparing the observed value, historical median, and detection threshold. For upward spikes, the score increases with the amount by which the observation exceeds the threshold; for event drops, it increases with the relative drop from the baseline. Scores are heuristic prioritization aids, not probabilities or predictions. Missing buckets between the first and last valid timestamps are treated as zero activity. Analysis is limited to 100,000 buckets to prevent accidental excessive ranges. For structured JSON/JSONL logs, use `--anomaly-group-by service` (or another field name such as `host` or `logger`) to calculate separate baselines for each field value. Findings include the selected field and group value; records without that field are evaluated together in a `(missing)` group. Grouped analysis retains aggregate counters rather than raw records.

Anomaly detection is heuristic, not a diagnosis of root cause. It requires sufficient timestamped history, and its results should be reviewed in the context of normal workload patterns. The desktop interface displays findings in the Anomalies tab and provides JSON/HTML export.


## Incident correlation

Use `--incidents-json` and/or `--incidents-html` to group anomaly findings that occur in the same or nearby time buckets. The default `--incident-window 1` allows signals within one interval of the incident's first signal; set it to `0` to group only signals in the same bucket. Incident reports include a stable report-local ID, time range, signal count, anomaly types, optional structured groups, and a prioritization score. The incident score starts from the strongest signal and adds a small corroboration increment for additional signals, capped at 100. This is a triage heuristic, not a probability. Correlation is temporal only: it does not prove causation or identify a root cause. The desktop interface includes an Incidents tab and JSON/HTML export.

## Root-cause evidence analysis

Use `--root-cause-json` and/or `--root-cause-html` to rank warning, error, and critical log evidence around each detected incident. The default `--root-cause-lookback 2` inspects two complete time buckets before the incident start and includes the incident's full final bucket. Candidate evidence is grouped by normalized message fingerprint and structured context (service, host, logger, component, and module). Ranking considers severity, repetition, temporal precedence, and a structured-value match when incident grouping provides one. The report includes the first/last occurrence, source line, counts, context, evidence score, and the reasons for the ranking.

A candidate observed before the first anomaly signal is labeled **precursor**; one first observed during the incident is labeled **concurrent**. A concurrent error may be a symptom rather than a cause. If no preceding evidence is found, the report explicitly says so; if no usable warning/error records exist, it reports insufficient evidence. Evidence scores are heuristic triage aids, not causal probabilities. Temporal precedence, repeated messages, and matching fields do not prove causation. Validate candidates against distributed traces, deployment history, service metrics, dependency health, and operational context. The desktop interface includes a Root cause tab and JSON/HTML export.

## Consolidated incident investigation report

Validate a generated or received version 1 JSON report with `uv run logscope validate-investigation path\\to\\investigation-report.json`. The command checks the bundled JSON Schema, report type and version, required fields, data types, and consistency between declared item counts and array lengths. It exits with code `0` for a valid report and `2` when the report cannot be parsed or fails validation. Supply `--schema path\\to\\custom.schema.json` to validate against a custom Draft 2020-12 schema.

Use `--investigation-html` and/or `--investigation-json` in the CLI to generate consolidated reports combining the analysis summary, severity counts, event timeline, detected anomalies, correlated incidents, and ranked root-cause evidence. The JSON format includes a report type and format version for downstream integrations, along with explicit interpretation metadata. A Draft 2020-12 JSON Schema for version 1 is published at `src/logscope/schemas/investigation-report-v1.schema.json`; the test suite validates generated reports against it. Consumers should check `report_type` and `format_version` before processing. Version 1 permits additive unknown properties; incompatible structural changes require a new format version and schema. The CLI also supports `--investigation-markdown` to create a portable Markdown report containing the same sections, including severity summary, timeline, anomaly details, incident groups, and root-cause evidence. Table-cell values are escaped to preserve Markdown table structure. The desktop application provides the same outputs through the **Investigation HTML** and **Investigation JSON** export buttons after an analysis has completed. Both paths use the selected analysis interval and the configured anomaly and incident defaults. Evidence scores are heuristic triage aids, and temporal correlation or precedence does not establish causation. HTML content derived from log data is escaped before rendering.

## Comparing investigation reports

Validate a version 1 comparison export with `uv run logscope validate-comparison comparison.json`. The command checks the bundled Draft 2020-12 JSON Schema, metric field types, report version, and consistency between the filtered metric count and exported metric array. Use `--schema path\\to\\custom.schema.json` to provide a custom schema. It exits with code `0` for a valid report and `2` when parsing or validation fails. The comparison schema is included in built wheel packages.


Use `compare-investigations` to compare two validated version 1 JSON reports:

```powershell
uv run logscope compare-investigations previous-report.json current-report.json --json comparison.json --html comparison.html
uv run logscope compare-investigations previous-report.json current-report.json --search summary.level --change increased --min-abs-delta 5 --json filtered-comparison.json
```

Use `--search` for a case-insensitive substring match against metric names, `--change` to select `increased`, `decreased`, or `unchanged`, and `--min-abs-delta` to require a minimum absolute difference. Filters are combined with AND logic. The terminal, JSON, and HTML outputs contain the matching metrics; JSON and HTML also report how many metrics matched out of the total. Before either JSON or HTML output is written, the generated in-memory comparison is checked against the bundled comparison schema and filter-count consistency rules; invalid generated data stops the command without writing either export.

The first report is the baseline and the second is the current snapshot. Reports must use the same timeline interval. The comparison includes total entries, timeline buckets, severity counts, anomaly counts by type and severity, incident counts by severity, and root-cause evidence status/candidate counts when present. It reports absolute deltas and identifies increases, decreases, or unchanged values. Different source labels are allowed but produce a warning. Both reports are checked against the bundled v1 schema and their declared array counts are verified. Use `--json` and/or `--html` to save machine-readable or standalone HTML output. The HTML report escapes source labels and report-derived text. Use comparable time windows, filters, and collection coverage; differences are descriptive and do not establish causation.

## Input formats

- **TXT / LOG:** one event per line. A timestamp and severity are detected when present.
- **JSON:** a JSON array or a single JSON object. Standard JSON documents are parsed as a whole; use JSONL for very large structured logs.
- **JSONL:** one JSON object per line.

For structured records, LogScope looks for common fields such as `timestamp`, `time`, `level`, `severity`, `message`, and `msg`. Unrecognized fields are preserved in the entry's `fields` mapping.

## Desktop application

Install the desktop dependencies and launch the graphical interface:

```powershell
uv sync --extra desktop
uv run logscope-gui
```

The desktop interface supports file selection, combined severity/text/regex/time filters, and tabbed results for log entries, a timeline chart with its detailed bucket table, recurring error groups, anomaly findings, correlated incidents, and root-cause evidence. Choose minute, hour, or day timeline buckets. The chart aggregates long timelines into at most 60 visual bars; exported timeline data retains the original bucket granularity. Analysis runs in a worker thread to keep the interface responsive. To keep very large result sets manageable, the log table displays at most 5,000 matching entries while the summary reports the full match count. Export summary reports as CSV or HTML, timeline reports as CSV or HTML, recurring error groups as JSON, CSV, or HTML, and anomaly, incident, and root-cause findings as JSON or HTML. Export the consolidated incident investigation report as standalone HTML, versioned JSON, or portable Markdown using the **Investigation HTML**, **Investigation JSON**, and **Investigation Markdown** buttons.

## Development

```powershell
uv run pytest
uv run ruff check .
uv run ruff format --check .
```

## Current scope

Error grouping performs a streaming pass and retains one aggregate per distinct normalized error message. Fingerprints normalize UUIDs, hexadecimal values, and integer tokens; this can combine messages whose changing numeric values are incidental, so review the sample message before treating groups as identical. Only ERROR and CRITICAL entries are included. The desktop interface is an initial release; pagination for very large result tables and richer interactive drill-down remain future work.

## License

MIT
