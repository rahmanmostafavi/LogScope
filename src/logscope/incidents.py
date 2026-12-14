from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

_INTERVAL_DELTAS = {
    "minute": timedelta(minutes=1),
    "hour": timedelta(hours=1),
    "day": timedelta(days=1),
}
_SEVERITY_RANK = {"medium": 1, "high": 2, "critical": 3}


def _parse_bucket(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid anomaly timestamp: {value!r}.") from exc


def correlate_incidents(
    anomalies: Iterable[dict[str, Any]],
    *,
    interval: str = "hour",
    window_buckets: int = 1,
) -> list[dict[str, Any]]:
    """Cluster temporally adjacent anomaly signals into reviewable incidents.

    Correlation is temporal only. It groups signals for investigation and does
    not establish that one signal caused another.
    """
    if interval not in _INTERVAL_DELTAS:
        raise ValueError("Interval must be one of: minute, hour, day.")
    if window_buckets < 0:
        raise ValueError("Correlation window must be zero or greater.")

    ordered = sorted(
        anomalies,
        key=lambda item: (_parse_bucket(item["timestamp"]), item.get("type", "")),
    )
    if not ordered:
        return []

    delta = _INTERVAL_DELTAS[interval] * window_buckets
    clusters: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    cluster_start: datetime | None = None

    for finding in ordered:
        timestamp = _parse_bucket(finding["timestamp"])
        if current and cluster_start is not None and timestamp - cluster_start > delta:
            clusters.append(current)
            current = []
            cluster_start = None
        if not current:
            cluster_start = timestamp
        current.append(finding)
    if current:
        clusters.append(current)

    incidents = []
    for index, signals in enumerate(clusters, start=1):
        timestamps = [_parse_bucket(item["timestamp"]) for item in signals]
        types = sorted({item["type"] for item in signals})
        scores = [int(item.get("score", 50)) for item in signals]
        score = min(100, max(scores) + max(0, len(signals) - 1) * 5)
        severity = (
            "critical" if score >= 85 else "high" if score >= 70 else "medium"
        )
        groups = sorted({str(item["group"]) for item in signals if item.get("group")})
        span = int((max(timestamps) - min(timestamps)) / _INTERVAL_DELTAS[interval]) + 1
        incidents.append(
            {
                "incident_id": f"INC-{index:04d}",
                "start_timestamp": signals[0]["timestamp"],
                "end_timestamp": signals[-1]["timestamp"],
                "duration_buckets": span,
                "signal_count": len(signals),
                "anomaly_types": types,
                "groups": groups,
                "score": score,
                "severity": severity,
                "summary": (
                    f"{len(signals)} correlated anomaly signal(s) across {span} "
                    f"{interval} bucket(s): {', '.join(types)}."
                ),
                "correlation_basis": (
                    f"Signals occurred within {window_buckets} {interval} "
                    "bucket(s) of the incident start."
                ),
                "causality_note": (
                    "Temporal correlation only; this report does not establish "
                    "a causal relationship or identify a root cause."
                ),
                "signals": signals,
            }
        )

    return sorted(incidents, key=lambda item: (-item["score"], item["start_timestamp"]))
