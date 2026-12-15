import json
from collections import Counter
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator


def _load_report(path: str | Path) -> dict[str, Any]:
    report_path = Path(path)
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{report_path}: report root must be a JSON object.")
    schema_path = Path(__file__).parent / "schemas" / "investigation-report-v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        Draft202012Validator(schema).iter_errors(payload),
        key=lambda error: (list(map(str, error.absolute_path)), error.message),
    )
    if errors:
        error = errors[0]
        location = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.absolute_path
        )
        raise ValueError(
            f"{report_path}: invalid investigation report at {location}: {error.message}"
        )
    for label, declared, items in (
        (
            "timeline.bucket_count",
            payload["timeline"]["bucket_count"],
            payload["timeline"]["buckets"],
        ),
        ("anomalies.count", payload["anomalies"]["count"], payload["anomalies"]["items"]),
        ("incidents.count", payload["incidents"]["count"], payload["incidents"]["items"]),
    ):
        if declared != len(items):
            raise ValueError(
                f"{report_path}: {label} declares {declared}, but contains {len(items)} item(s)."
            )
    return payload


def _metric(name: str, baseline: int | float, current: int | float) -> dict[str, Any]:
    delta = current - baseline
    return {
        "name": name,
        "baseline": baseline,
        "current": current,
        "delta": delta,
        "change": "increased" if delta > 0 else "decreased" if delta < 0 else "unchanged",
    }


def _distribution(items: list[dict[str, Any]], field: str) -> dict[str, int]:
    return dict(sorted(Counter(str(item.get(field, "unknown")) for item in items).items()))


def _distribution_metrics(
    prefix: str, baseline: dict[str, int], current: dict[str, int]
) -> list[dict[str, Any]]:
    return [
        _metric(f"{prefix}.{key}", baseline.get(key, 0), current.get(key, 0))
        for key in sorted(set(baseline) | set(current))
    ]


def compare_investigation_reports(
    baseline_path: str | Path, current_path: str | Path
) -> dict[str, Any]:
    """Compare two validated version 1 investigation reports."""
    baseline = _load_report(baseline_path)
    current = _load_report(current_path)
    if baseline["interval"] != current["interval"]:
        raise ValueError(
            "Cannot compare reports with different intervals "
            f"({baseline['interval']} vs {current['interval']})."
        )

    baseline_anomalies = baseline["anomalies"]["items"]
    current_anomalies = current["anomalies"]["items"]
    baseline_incidents = baseline["incidents"]["items"]
    current_incidents = current["incidents"]["items"]
    metrics = [
        _metric(
            "summary.total_entries",
            baseline["summary"]["total_entries"],
            current["summary"]["total_entries"],
        ),
        _metric(
            "timeline.bucket_count",
            baseline["timeline"]["bucket_count"],
            current["timeline"]["bucket_count"],
        ),
        _metric("anomalies.count", len(baseline_anomalies), len(current_anomalies)),
        _metric("incidents.count", len(baseline_incidents), len(current_incidents)),
    ]
    metrics.extend(
        _distribution_metrics(
            "summary.level", baseline["summary"]["level_counts"], current["summary"]["level_counts"]
        )
    )
    for prefix, field, before, after in (
        ("anomalies.type", "type", baseline_anomalies, current_anomalies),
        ("anomalies.severity", "severity", baseline_anomalies, current_anomalies),
        ("incidents.severity", "severity", baseline_incidents, current_incidents),
    ):
        metrics.extend(
            _distribution_metrics(prefix, _distribution(before, field), _distribution(after, field))
        )

    def root_cause_counts(report: dict[str, Any]) -> tuple[dict[str, int], int]:
        incidents = report["incidents"]["items"]
        statuses = Counter(str(item.get("root_cause_status", "not_included")) for item in incidents)
        candidates = sum(len(item.get("root_cause_candidates", [])) for item in incidents)
        return dict(sorted(statuses.items())), candidates

    before_status, before_candidates = root_cause_counts(baseline)
    after_status, after_candidates = root_cause_counts(current)
    metrics.extend(_distribution_metrics("root_cause.status", before_status, after_status))
    metrics.append(_metric("root_cause.candidate_count", before_candidates, after_candidates))

    return {
        "comparison_type": "logscope_investigation_comparison",
        "format_version": 1,
        "interval": baseline["interval"],
        "baseline": {
            "source": baseline["source"],
            "first_timestamp": baseline["summary"]["first_timestamp"],
            "last_timestamp": baseline["summary"]["last_timestamp"],
        },
        "current": {
            "source": current["source"],
            "first_timestamp": current["summary"]["first_timestamp"],
            "last_timestamp": current["summary"]["last_timestamp"],
        },
        "source_matches": baseline["source"] == current["source"],
        "metrics": metrics,
        "interpretation": {
            "deltas_are_causal": False,
            "note": (
                "This report compares aggregate observations only. Changes do not establish "
                "causation; review time ranges, workload, filters, and collection coverage."
            ),
        },
    }


def filter_comparison_metrics(
    result: dict[str, Any],
    *,
    search: str | None = None,
    change: str | None = None,
    min_abs_delta: float = 0,
) -> dict[str, Any]:
    """Return a comparison result with metrics narrowed by name, direction, and delta."""
    normalized_change = change.casefold() if change else None
    allowed_changes = {"increased", "decreased", "unchanged"}
    if normalized_change is not None and normalized_change not in allowed_changes:
        choices = ", ".join(sorted(allowed_changes))
        raise ValueError(f"Change filter must be one of: {choices}.")
    if min_abs_delta < 0:
        raise ValueError("Minimum absolute delta cannot be negative.")

    query = search.casefold().strip() if search else ""
    all_metrics = result["metrics"]
    matched = [
        metric
        for metric in all_metrics
        if (not query or query in metric["name"].casefold())
        and (normalized_change is None or metric["change"] == normalized_change)
        and abs(metric["delta"]) >= min_abs_delta
    ]
    filtered_result = dict(result)
    filtered_result["metrics"] = matched
    filtered_result["metric_filter"] = {
        "search": search,
        "change": normalized_change,
        "min_abs_delta": min_abs_delta,
        "total_count": len(all_metrics),
        "matched_count": len(matched),
    }
    return filtered_result


def validate_comparison_payload(payload: dict[str, Any]) -> None:
    """Validate an in-memory comparison payload before it is exported."""
    schema_path = Path(__file__).parent / "schemas" / "comparison-report-v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        Draft202012Validator(schema).iter_errors(payload),
        key=lambda error: (list(map(str, error.absolute_path)), error.message),
    )
    if errors:
        error = errors[0]
        location = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.absolute_path
        )
        raise ValueError(f"Generated comparison report is invalid at {location}: {error.message}")

    metric_filter = payload.get("metric_filter")
    if isinstance(metric_filter, dict):
        total = metric_filter.get("total_count")
        matched = metric_filter.get("matched_count")
        if isinstance(total, int) and isinstance(matched, int) and matched > total:
            raise ValueError(
                "Generated comparison report has matched_count greater than total_count."
            )
        if isinstance(matched, int) and matched != len(payload.get("metrics", [])):
            raise ValueError(
                "Generated comparison report metric_filter.matched_count does not match "
                "the number of exported metrics."
            )
