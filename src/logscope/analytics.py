from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from logscope.models import LogEntry

_INTERVAL_FORMATS = {
    "minute": ("minute", "%Y-%m-%dT%H:%M"),
    "hour": ("hour", "%Y-%m-%dT%H"),
    "day": ("day", "%Y-%m-%d"),
}


def build_timeline(
    entries: Iterable[LogEntry], *, interval: str = "hour"
) -> list[dict[str, Any]]:
    """Aggregate entries into time buckets without retaining individual log records."""
    if interval not in _INTERVAL_FORMATS:
        choices = ", ".join(_INTERVAL_FORMATS)
        raise ValueError(f"Unsupported interval {interval!r}. Choose from: {choices}.")

    unit, timestamp_format = _INTERVAL_FORMATS[interval]
    totals: Counter[str] = Counter()
    levels: dict[str, Counter[str]] = defaultdict(Counter)

    for entry in entries:
        if not entry.timestamp:
            continue
        try:
            timestamp = datetime.fromisoformat(entry.timestamp.replace("Z", "+00:00"))
        except ValueError:
            continue

        if timestamp.tzinfo is not None:
            timestamp = timestamp.astimezone(timezone.utc)
        bucket = timestamp.strftime(timestamp_format)
        totals[bucket] += 1
        levels[bucket][entry.level] += 1

    return [
        {
            "timestamp": bucket,
            "total": totals[bucket],
            "level_counts": dict(sorted(levels[bucket].items())),
        }
        for bucket in sorted(totals)
    ]
