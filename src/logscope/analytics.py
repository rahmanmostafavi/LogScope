import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from logscope.models import LogEntry

_INTERVAL_FORMATS = {
    "minute": ("minute", "%Y-%m-%dT%H:%M"),
    "hour": ("hour", "%Y-%m-%dT%H"),
    "day": ("day", "%Y-%m-%d"),
}
_UUID_PATTERN = re.compile(
    r"\\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\b",
    re.IGNORECASE,
)
_HEX_PATTERN = re.compile(r"\\b0x[0-9a-f]+\\b", re.IGNORECASE)
_NUMBER_PATTERN = re.compile(r"\\b\\d+\\b")


def build_timeline(entries: Iterable[LogEntry], *, interval: str = "hour") -> list[dict[str, Any]]:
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
            timestamp = timestamp.astimezone(UTC)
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


def _normalize_error_message(message: str) -> str:
    """Replace common volatile tokens so equivalent errors share a fingerprint."""
    normalized = message.strip().casefold()
    normalized = _UUID_PATTERN.sub("<uuid>", normalized)
    normalized = _HEX_PATTERN.sub("<hex>", normalized)
    normalized = _NUMBER_PATTERN.sub("<n>", normalized)
    return " ".join(normalized.split())


def build_error_groups(
    entries: Iterable[LogEntry], *, limit: int = 20
) -> list[dict[str, Any]]:
    """Group ERROR and CRITICAL entries by normalized message fingerprint."""
    if limit < 1:
        raise ValueError("Group limit must be at least 1.")

    groups: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if entry.level not in {"ERROR", "CRITICAL"}:
            continue
        normalized = _normalize_error_message(entry.message)
        if not normalized:
            continue
        fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
        group = groups.get(fingerprint)
        if group is None:
            group = {
                "fingerprint": fingerprint,
                "message": entry.message,
                "normalized_message": normalized,
                "count": 0,
                "level_counts": Counter(),
                "first_timestamp": entry.timestamp,
                "last_timestamp": entry.timestamp,
            }
            groups[fingerprint] = group
        group["count"] += 1
        group["level_counts"][entry.level] += 1
        if entry.timestamp:
            if group["first_timestamp"] is None:
                group["first_timestamp"] = entry.timestamp
            group["last_timestamp"] = entry.timestamp

    ordered = sorted(
        groups.values(),
        key=lambda group: (-group["count"], group["fingerprint"]),
    )
    return [
        {
            "fingerprint": group["fingerprint"],
            "message": group["message"],
            "count": group["count"],
            "level_counts": dict(sorted(group["level_counts"].items())),
            "first_timestamp": group["first_timestamp"],
            "last_timestamp": group["last_timestamp"],
        }
        for group in ordered[:limit]
    ]
