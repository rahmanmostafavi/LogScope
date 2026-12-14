from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from logscope.models import LogEntry

_INTERVAL_DELTAS = {
    "minute": timedelta(minutes=1),
    "hour": timedelta(hours=1),
    "day": timedelta(days=1),
}
_UUID = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.I,
)
_HEX = re.compile(r"\b0x[0-9a-f]+\b", re.I)
_NUMBER = re.compile(r"\b\d+\b")


def _timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def _fingerprint(message: str) -> str:
    normalized = _UUID.sub("<uuid>", message.casefold().strip())
    normalized = _HEX.sub("<hex>", normalized)
    normalized = _NUMBER.sub("<n>", normalized)
    normalized = " ".join(normalized.split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def analyze_root_causes(
    incidents: list[dict[str, Any]],
    entries: Iterable[LogEntry],
    *,
    interval: str = "hour",
    lookback_buckets: int = 2,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Rank log evidence that may precede or accompany correlated incidents.

    Scores measure evidence strength for triage, not causal probability.
    Only WARNING, ERROR, and CRITICAL entries with valid timestamps are considered.
    """
    if interval not in _INTERVAL_DELTAS:
        raise ValueError("Interval must be one of: minute, hour, day.")
    if lookback_buckets < 0:
        raise ValueError("Root-cause lookback must be zero or greater.")
    if limit < 1:
        raise ValueError("Root-cause candidate limit must be at least 1.")
    if not incidents:
        return incidents

    delta = _INTERVAL_DELTAS[interval]
    windows = []
    for incident in incidents:
        start = _timestamp(incident.get("start_timestamp"))
        end = _timestamp(incident.get("end_timestamp"))
        if start is None or end is None:
            incident["root_cause_candidates"] = []
            incident["root_cause_status"] = "insufficient_evidence"
            continue
        inclusive_end = end + delta - timedelta(microseconds=1)
        windows.append((incident, start - delta * lookback_buckets, inclusive_end, start, {}))

    for entry in entries:
        if entry.level not in {"WARNING", "ERROR", "CRITICAL"}:
            continue
        timestamp = _timestamp(entry.timestamp)
        if timestamp is None or not entry.message.strip():
            continue
        fingerprint = _fingerprint(entry.message)
        for _incident, window_start, window_end, _incident_start, candidates in windows:
            if not window_start <= timestamp <= window_end:
                continue
            context = {
                key: str(entry.fields[key])
                for key in ("service", "host", "logger", "component", "module")
                if entry.fields.get(key) is not None
            }
            key = (fingerprint, tuple(sorted(context.items())))
            candidate = candidates.get(key)
            if candidate is None:
                candidate = {
                    "fingerprint": fingerprint,
                    "message": entry.message,
                    "first_timestamp": entry.timestamp,
                    "last_timestamp": entry.timestamp,
                    "first_line": entry.line_number,
                    "count": 0,
                    "level_counts": Counter(),
                    "context": context,
                    "_first_dt": timestamp,
                }
                candidates[key] = candidate
            candidate["count"] += 1
            candidate["level_counts"][entry.level] += 1
            if timestamp < candidate["_first_dt"]:
                candidate["_first_dt"] = timestamp
                candidate["first_timestamp"] = entry.timestamp
                candidate["first_line"] = entry.line_number
                candidate["message"] = entry.message
            if timestamp > _timestamp(candidate["last_timestamp"]):
                candidate["last_timestamp"] = entry.timestamp

    for incident, _, _, incident_start, candidates in windows:
        ranked = []
        incident_groups = {str(value) for value in incident.get("groups", [])}
        for candidate in candidates.values():
            precursor = candidate["_first_dt"] < incident_start
            strongest = (
                "CRITICAL"
                if candidate["level_counts"]["CRITICAL"]
                else "ERROR"
                if candidate["level_counts"]["ERROR"]
                else "WARNING"
            )
            score = {"WARNING": 15, "ERROR": 25, "CRITICAL": 35}[strongest]
            score += min(20, max(0, candidate["count"] - 1) * 5)
            if precursor:
                score += 25
            matched_context = sorted(
                key for key, value in candidate["context"].items() if value in incident_groups
            )
            if matched_context:
                score += 10
            score = min(100, score)
            evidence = [
                f"First observed at {candidate['first_timestamp']} "
                f"(line {candidate['first_line']}).",
                f"{candidate['count']} matching warning/error event(s) in the incident window.",
                f"Highest observed severity: {strongest}.",
                "Occurred before the first anomaly signal."
                if precursor
                else "First observed at or after the first anomaly signal.",
            ]
            if matched_context:
                evidence.append(
                    "Structured context matched incident group value(s): "
                    + ", ".join(f"{key}={candidate['context'][key]}" for key in matched_context)
                    + "."
                )
            ranked.append(
                {
                    "fingerprint": candidate["fingerprint"],
                    "message": candidate["message"],
                    "first_timestamp": candidate["first_timestamp"],
                    "last_timestamp": candidate["last_timestamp"],
                    "first_line": candidate["first_line"],
                    "count": candidate["count"],
                    "level_counts": dict(sorted(candidate["level_counts"].items())),
                    "context": candidate["context"],
                    "temporal_position": "precursor" if precursor else "concurrent",
                    "evidence_score": score,
                    "evidence": evidence,
                }
            )
        ranked.sort(
            key=lambda item: (
                item["temporal_position"] != "precursor",
                -item["evidence_score"],
                item["first_timestamp"],
                item["fingerprint"],
            )
        )
        incident["root_cause_candidates"] = ranked[:limit]
        incident["root_cause_status"] = (
            "candidate_found"
            if any(item["temporal_position"] == "precursor" for item in ranked)
            else "no_preceding_evidence"
            if ranked
            else "insufficient_evidence"
        )
        incident["root_cause_note"] = (
            "Ranked log evidence is heuristic. Temporal precedence and repeated messages "
            "do not prove causation; verify against traces, deployments, metrics, "
            "and system context."
        )
        for candidate in incident["root_cause_candidates"]:
            candidate.pop("_first_dt", None)
    return incidents
