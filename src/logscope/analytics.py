import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from statistics import median
from typing import Any

from logscope.models import LogEntry

_INTERVAL_FORMATS = {
    "minute": ("minute", "%Y-%m-%dT%H:%M"),
    "hour": ("hour", "%Y-%m-%dT%H"),
    "day": ("day", "%Y-%m-%d"),
}
_INTERVAL_DELTAS = {
    "minute": timedelta(minutes=1),
    "hour": timedelta(hours=1),
    "day": timedelta(days=1),
}
_UUID_PATTERN = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_HEX_PATTERN = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
_NUMBER_PATTERN = re.compile(r"\b\d+\b")


def _normalize_error_message(message: str) -> str:
    """Replace common volatile tokens so equivalent messages share a fingerprint."""
    normalized = message.strip().casefold()
    normalized = _UUID_PATTERN.sub("<uuid>", normalized)
    normalized = _HEX_PATTERN.sub("<hex>", normalized)
    normalized = _NUMBER_PATTERN.sub("<n>", normalized)
    return " ".join(normalized.split())


def _fingerprint(message: str) -> str:
    normalized = _normalize_error_message(message)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _parse_utc_timestamp(value: str) -> datetime | None:
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is not None:
        timestamp = timestamp.astimezone(UTC).replace(tzinfo=None)
    return timestamp


def _bucket_start(timestamp: datetime, interval: str) -> datetime:
    if interval == "minute":
        return timestamp.replace(second=0, microsecond=0)
    if interval == "hour":
        return timestamp.replace(minute=0, second=0, microsecond=0)
    return timestamp.replace(hour=0, minute=0, second=0, microsecond=0)


def build_timeline(entries: Iterable[LogEntry], *, interval: str = "hour") -> list[dict[str, Any]]:
    """Aggregate entries into time buckets without retaining individual log records."""
    if interval not in _INTERVAL_FORMATS:
        choices = ", ".join(_INTERVAL_FORMATS)
        raise ValueError(f"Unsupported interval {interval!r}. Choose from: {choices}.")

    _, timestamp_format = _INTERVAL_FORMATS[interval]
    totals: Counter[str] = Counter()
    levels: dict[str, Counter[str]] = defaultdict(Counter)

    for entry in entries:
        if not entry.timestamp:
            continue
        timestamp = _parse_utc_timestamp(entry.timestamp)
        if timestamp is None:
            continue
        bucket = _bucket_start(timestamp, interval).strftime(timestamp_format)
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


def build_error_groups(entries: Iterable[LogEntry], *, limit: int = 20) -> list[dict[str, Any]]:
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
        fingerprint = _fingerprint(entry.message)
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



def _annotate_anomaly(finding: dict[str, Any]) -> dict[str, Any]:
    """Add a transparent 0-100 impact score and a human-readable explanation."""
    observed = float(finding["observed"])
    baseline = float(finding["baseline_median"])
    threshold = float(finding["threshold"])
    if finding["type"] == "event_drop":
        deviation = max(0.0, 1.0 - observed / max(baseline, 1.0))
        score = min(100, round(50 + deviation * 100))
        direction = "dropped"
    else:
        excess = max(0.0, observed / max(threshold, 1.0) - 1.0)
        score = min(100, round(50 + excess * 50))
        direction = "rose"

    severity = "critical" if score >= 85 else "high" if score >= 70 else "medium"
    metric_labels = {
        "error_spike": "ERROR/CRITICAL events",
        "message_spike": "matching message occurrences",
        "event_drop": "total events",
    }
    metric_label = metric_labels.get(finding["type"], finding["metric"])
    mode = finding.get("baseline_mode", "rolling")
    finding["score"] = score
    finding["severity"] = severity
    finding["explanation"] = (
        f"{metric_label} {direction} to {observed:g}; "
        f"baseline median is {baseline:g} and detection threshold is {threshold:g}. "
        f"Impact score: {score}/100 ({severity}); baseline: {mode}."
    )
    return finding


def detect_anomalies(
    entries: Iterable[LogEntry],
    *,
    interval: str = "hour",
    baseline_buckets: int = 5,
    sensitivity: float = 3.0,
    minimum_count: int = 3,
    drop_ratio: float = 0.5,
    minimum_baseline_events: int = 5,
    group_by: str | None = None,
    seasonal: bool = False,
    seasonal_cycles: int = 3,
) -> list[dict[str, Any]]:
    """Detect anomalies globally or against independent per-field baselines.

    When group_by is set, its value is read from LogEntry.fields.
    Missing values share a dedicated (missing) group. Only aggregate
    counters are retained, so memory use does not scale with raw log volume.
    """
    if interval not in _INTERVAL_FORMATS:
        raise ValueError("Interval must be one of: minute, hour, day.")
    if baseline_buckets < 3:
        raise ValueError("Baseline must contain at least 3 buckets.")
    if sensitivity <= 0:
        raise ValueError("Sensitivity must be greater than zero.")
    if minimum_count < 1:
        raise ValueError("Minimum count must be at least 1.")
    if not 0 < drop_ratio < 1:
        raise ValueError("Drop ratio must be between 0 and 1.")
    if minimum_baseline_events < 1:
        raise ValueError("Minimum baseline events must be at least 1.")
    if group_by is not None and not group_by.strip():
        raise ValueError("Group-by field must not be empty.")
    if seasonal and seasonal_cycles < 3:
        raise ValueError("Seasonal baseline must contain at least 3 cycles.")

    seasonal_periods = {"minute": 1440, "hour": 24, "day": 7}
    seasonal_period = seasonal_periods[interval]
    _, timestamp_format = _INTERVAL_FORMATS[interval]
    delta = _INTERVAL_DELTAS[interval]
    grouped_buckets: dict[str, dict[datetime, dict[str, Any]]] = {}
    message_samples: dict[str, str] = {}

    for entry in entries:
        if not entry.timestamp:
            continue
        timestamp = _parse_utc_timestamp(entry.timestamp)
        if timestamp is None:
            continue

        group_value = "(all)"
        if group_by is not None:
            raw_value = entry.fields.get(group_by)
            group_value = (
                "(missing)" if raw_value is None or str(raw_value).strip() == "" else str(raw_value)
            )

        buckets = grouped_buckets.setdefault(group_value, {})
        key = _bucket_start(timestamp, interval)
        bucket = buckets.setdefault(key, {"total": 0, "errors": 0, "messages": Counter()})
        bucket["total"] += 1
        if entry.level in {"ERROR", "CRITICAL"}:
            bucket["errors"] += 1
        if entry.message.strip():
            fingerprint = _fingerprint(entry.message)
            bucket["messages"][fingerprint] += 1
            message_samples.setdefault(fingerprint, entry.message)

    anomalies: list[dict[str, Any]] = []
    for group_value, buckets in grouped_buckets.items():
        first, last = min(buckets), max(buckets)
        bucket_count = int((last - first) / delta) + 1
        if bucket_count > 100_000:
            raise ValueError("Anomaly analysis range exceeds 100,000 time buckets.")

        timeline = []
        current = first
        while current <= last:
            timeline.append(
                (
                    current,
                    buckets.get(current, {"total": 0, "errors": 0, "messages": Counter()}),
                )
            )
            current += delta

        minimum_history = seasonal_period * seasonal_cycles if seasonal else baseline_buckets
        for index in range(minimum_history, len(timeline)):
            timestamp, current_bucket = timeline[index]
            if seasonal:
                history = [
                    timeline[index - seasonal_period * cycle][1]
                    for cycle in range(seasonal_cycles, 0, -1)
                ]
            else:
                history = [item[1] for item in timeline[index - baseline_buckets : index]]
            label = timestamp.strftime(timestamp_format)
            baseline_metadata = {
                "baseline_mode": "seasonal" if seasonal else "rolling",
                "baseline_samples": len(history),
            }

            error_history = [item["errors"] for item in history]
            error_median = median(error_history)
            error_mad = median(abs(value - error_median) for value in error_history)
            error_scale = max(1.0, 1.4826 * error_mad, error_median * 0.5)
            error_threshold = max(
                minimum_count,
                int(error_median + sensitivity * error_scale + 0.999),
                int(error_median * 2 + 0.999),
            )
            if current_bucket["errors"] >= error_threshold:
                finding = {
                    "timestamp": label,
                    "type": "error_spike",
                    "metric": "error_count",
                    "observed": current_bucket["errors"],
                    "baseline_median": error_median,
                    "threshold": error_threshold,
                    "message": None,
                }
                finding.update(baseline_metadata)
                if group_by is not None:
                    finding.update({"group_by": group_by, "group": group_value})
                anomalies.append(_annotate_anomaly(finding))

            message_keys = set(current_bucket["messages"])
            for item in history:
                message_keys.update(item["messages"])
            for fingerprint in sorted(message_keys):
                message_history = [item["messages"].get(fingerprint, 0) for item in history]
                message_median = median(message_history)
                message_mad = median(abs(value - message_median) for value in message_history)
                scale = max(1.0, 1.4826 * message_mad, message_median * 0.5)
                threshold = max(
                    minimum_count,
                    int(message_median + sensitivity * scale + 0.999),
                    int(message_median * 2 + 0.999),
                )
                observed = current_bucket["messages"].get(fingerprint, 0)
                if observed >= threshold:
                    finding = {
                        "timestamp": label,
                        "type": "message_spike",
                        "metric": "message_count",
                        "observed": observed,
                        "baseline_median": message_median,
                        "threshold": threshold,
                        "message": message_samples.get(fingerprint, fingerprint),
                    }
                    finding.update(baseline_metadata)
                    if group_by is not None:
                        finding.update({"group_by": group_by, "group": group_value})
                    anomalies.append(_annotate_anomaly(finding))

            total_history = [item["total"] for item in history]
            total_median = median(total_history)
            if total_median >= minimum_baseline_events and current_bucket["total"] <= (
                total_median * (1 - drop_ratio)
            ):
                finding = {
                    "timestamp": label,
                    "type": "event_drop",
                    "metric": "event_count",
                    "observed": current_bucket["total"],
                    "baseline_median": total_median,
                    "threshold": total_median * (1 - drop_ratio),
                    "message": None,
                }
                finding.update(baseline_metadata)
                if group_by is not None:
                    finding.update({"group_by": group_by, "group": group_value})
                anomalies.append(_annotate_anomaly(finding))

    return sorted(
        anomalies,
        key=lambda item: (
            item["timestamp"],
            item["type"],
            item.get("group", ""),
            item["message"] or "",
        ),
    )
