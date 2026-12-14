import re
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path

from logscope.models import AnalysisSummary, LogEntry
from logscope.parsers import iter_entries


def filter_entries(
    entries: Iterable[LogEntry],
    *,
    level: str | None = None,
    contains: str | None = None,
    regex: str | None = None,
) -> Iterator[LogEntry]:
    wanted_level = level.upper() if level else None
    pattern = re.compile(regex, re.IGNORECASE) if regex else None
    needle = contains.casefold() if contains else None

    for entry in entries:
        if wanted_level and entry.level != wanted_level:
            continue
        if needle and needle not in entry.message.casefold():
            continue
        if pattern and not pattern.search(entry.message):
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
