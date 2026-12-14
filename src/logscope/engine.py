import re
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

from logscope.models import AnalysisSummary, LogEntry
from logscope.parsers import iter_entries


def _parse_datetime(value: str, *, end_of_day: bool = False) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid ISO 8601 timestamp: {value!r}.") from exc

    if end_of_day and len(value) == 10:
        parsed += timedelta(days=1, microseconds=-1)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def filter_entries(
    entries: Iterable[LogEntry],
    *,
    level: str | None = None,
    levels: Iterable[str] | None = None,
    contains: str | None = None,
    regex: str | None = None,
    since: str | None = None,
    until: str | None = None,
) -> Iterator[LogEntry]:
    selected_levels = {item.upper() for item in levels or ()}
    if level:
        selected_levels.add(level.upper())
    selected_levels = {
        {"WARN": "WARNING", "FATAL": "CRITICAL"}.get(item, item)
        for item in selected_levels
    }
    pattern = re.compile(regex, re.IGNORECASE) if regex else None
    needle = contains.casefold() if contains else None
    start = _parse_datetime(since) if since else None
    end = _parse_datetime(until, end_of_day=True) if until else None

    if start and end and start > end:
        raise ValueError("--since must be earlier than or equal to --until.")

    for entry in entries:
        if selected_levels and entry.level not in selected_levels:
            continue
        if needle and needle not in entry.message.casefold():
            continue
        if pattern and not pattern.search(entry.message):
            continue
        if start or end:
            if not entry.timestamp:
                continue
            try:
                timestamp = _parse_datetime(entry.timestamp)
            except ValueError:
                continue
            if start and timestamp < start:
                continue
            if end and timestamp > end:
                continue
        yield entry


def analyze(path: str | Path, entries: Iterable[LogEntry] | None = None) -> AnalysisSummary:
    source = str(path)
    counts: Counter[str] = Counter()
    messages: Counter[str] = Counter()
    total = 0
    first_timestamp = None
    last_timestamp = None

    for entry in entries if entries is not None else iter_entries(path):
        total += 1
        counts[entry.level] += 1
        messages[entry.message] += 1
        if entry.timestamp:
            first_timestamp = first_timestamp or entry.timestamp
            last_timestamp = entry.timestamp

    return AnalysisSummary(
        source=source,
        total_entries=total,
        level_counts=dict(sorted(counts.items())),
        top_messages=messages.most_common(10),
        first_timestamp=first_timestamp,
        last_timestamp=last_timestamp,
    )
